#!/usr/bin/env node
// ============================================================================
// ces/deploy.mjs — Zero-VPS Asset Packager & CES/Lichen Deployer for `spell`
//
// Builds immutable `/c/<sha256>` runtime blobs + manifest + stamped
// `ces/dist/spell_service.lua` strictly inside `spell` (zero edits to CES,
// cesweb, cesdk, or Shimu).
//
// Usage:
//   node ces/deploy.mjs                         # Build-only (0 network, 0 spend)
//   node ces/deploy.mjs --live [--service spell] [--ep ces.pubcom.org:53830]
//                              [--alias my-spell] [--deposit 100M] [--use-lichen]
// ============================================================================

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import {
  loadSpellPayload,
  locateShimuAssets,
  sha256Hex,
} from '../host/build_lib.mjs';
import {
  MAGIC_PACK_ALLOWLIST,
  buildAtlas,
  buildPack,
  exportCompactIndex,
} from '../host/atlas.mjs';
import { SPELL_GUIDE_SECTIONS } from '../host/guide.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);
const DIST_DIR = path.join(__dirname, 'dist');
const ASSETS_DIR = path.join(DIST_DIR, 'assets');

function parseArgs(argv) {
  const opts = {
    live: false,
    dryRun: false,
    useLichen: false,
    allowScratch: false,
    service: 'spell',
    ep: '',
    alias: '',
    deposit: '100M',
    fund: '',
    ttl: '30d',
    idleSleep: '600',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--live') opts.live = true;
    else if (a === '--dry-run') opts.dryRun = true;
    else if (a === '--build-only') opts.live = false;
    else if (a === '--use-lichen') opts.useLichen = true;
    else if (a === '--allow-scratch') opts.allowScratch = true;
    else if (a === '--service' && i + 1 < argv.length) opts.service = argv[++i];
    else if (a === '--ep' && i + 1 < argv.length) opts.ep = argv[++i];
    else if (a === '--alias' && i + 1 < argv.length) opts.alias = argv[++i];
    else if (a === '--deposit' && i + 1 < argv.length) opts.deposit = argv[++i];
    else if (a === '--fund' && i + 1 < argv.length) opts.fund = argv[++i];
    else if (a === '--ttl' && i + 1 < argv.length) opts.ttl = argv[++i];
    else if (a === '--idle-sleep' && i + 1 < argv.length) opts.idleSleep = argv[++i];
    else if (a === '-h' || a === '--help') {
      console.log(`Usage: ./dev.sh deploy-ces [--build-only | --dry-run | --live] [options]
  --build-only          Package 3 immutable /c/ files (wasm, host, pack) & service Lua (default, 0 spend)
  --dry-run             Query live CES server for exact upload/rent cost estimate (0 spend)
  --live                Auto-mine if needed, publish /c/ files & create/upgrade CES service
  --use-lichen          Publish /c/ files via 'shimu -x lichen share --public --ttl <ttl>' (default: ces commons put)
  --service <name>      CES service target name (default: spell)
  --ep <host:port>      Optional CES endpoint override (default: wallet home server)
  --alias <name>        Optional unique node-local alias (e.g. --alias my-spell -> /service/my-spell/)
  --deposit <amt>       Initial service wallet deposit on create (default: 100M = 1.00 cr)
  --fund <amt>          Optional top-up deposit on existing service upgrade (e.g. --fund 100M)
  --ttl <dur>           Lichen /c/ share TTL (default: 30d)
  --idle-sleep <secs>   Idle sleep timeout in seconds (default: 600)`);
      process.exit(0);
    } else {
      throw new Error('Unknown option: ' + a);
    }
  }
  return opts;
}

function findShimu() {
  const cands = [
    process.env.SHIMU_BIN,
    path.join(ROOT, '.deps', 'shimu', 'shimu'),
    path.join(ROOT, '..', 'shimu', 'shimu'),
  ].filter(Boolean);
  for (const c of cands) {
    if (fs.existsSync(c)) return c;
  }
  return 'shimu';
}

function runShimu(shimuBin, args, { allowFail = false, streamStderr = false } = {}) {
  const r = spawnSync(shimuBin, args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', streamStderr ? 'inherit' : 'pipe'],
  });
  if (r.status !== 0 && !allowFail) {
    throw new Error(`Command failed (${r.status}): ${shimuBin} ${args.join(' ')}\n${r.stderr || r.stdout}`);
  }
  return r;
}

function preflightCes(shimuBin, opts) {
  const doc = runShimu(shimuBin, ['-x', 'ces', 'doctor', '--json'], { allowFail: true });
  let checks = [];
  try {
    const parsed = JSON.parse((doc.stdout || '{}').trim());
    checks = Array.isArray(parsed.checks) ? parsed.checks : [];
  } catch {}
  const ceshChk = checks.find((c) => c.name === 'cesh');
  if (ceshChk && ceshChk.status === 'FAIL') {
    throw new Error('cesh binary not installed yet. Run:\n  ./dev.sh shimu -x ext install cesh');
  }
  const srvChk = checks.find((c) => c.name === 'servers');
  if (!opts.ep && srvChk && (srvChk.status === 'FAIL' || String(srvChk.detail || '').startsWith('0/0'))) {
    throw new Error('No CES server configured yet. Run:\n  ./dev.sh shimu -x ces server add ces.pubcom.org:53830');
  }
  if (opts.live) {
    const st = runShimu(shimuBin, ['-x', 'ces', 'status', '--json'], { allowFail: true });
    try {
      const sj = JSON.parse((st.stdout || '{}').trim());
      if (sj && sj.gear === 'off') {
        console.warn("Warning: CES PoW mining level is 'off'. If your wallet lacks credits, run: ./dev.sh shimu -x ces mine full");
      } else if (sj && sj.gear === 'low') {
        console.log("Note: CES PoW auto-mining is at level 'low' (1 thread). For faster first-time funding, run: ./dev.sh shimu -x ces mine full");
      }
    } catch {}
  }
}

function buildBundle(opts) {
  const shimuAssets = locateShimuAssets(ROOT, { allowScratch: opts.allowScratch });
  const payload = loadSpellPayload(ROOT, { filter: (f) => MAGIC_PACK_ALLOWLIST.has(f) });

  const wasmBuf = Buffer.from(shimuAssets.wasmDeflateB64.trim(), 'base64');

  // Strictly separate the pure browser host (ZERO .spell files, ZERO 01_engine.js dead weight, ZERO UI chrome)
  // from the deterministic content-addressed `spell-pack/1` bundle of .spell files!
  const { spells, hashes: _spellHashes, ...kernelOnly } = payload;
  const hostObj = {
    wasm_host: shimuAssets.wasmHostJs,
    sha256: fs.readFileSync(path.join(ROOT, 'host', 'sha256.js'), 'utf8'),
    worker: fs.readFileSync(path.join(ROOT, 'host', 'worker_src.js'), 'utf8'),
    runtime: fs.readFileSync(path.join(ROOT, 'host', 'runtime_src.js'), 'utf8'),
    kernel: kernelOnly,
    app_css: fs.readFileSync(path.join(ROOT, 'magic', 'app.css'), 'utf8'),
    app_js: fs.readFileSync(path.join(ROOT, 'magic', 'app.js'), 'utf8'),
  };
  const hostGzBuf = zlib.gzipSync(Buffer.from(JSON.stringify(hostObj), 'utf8'), { level: 9, mtime: 0 });

  // Deterministic `spell-pack/1` matching `web/build.mjs --pages` byte-for-byte!
  const magicPack = buildPack(spells);
  const packGzBuf = magicPack.gzBuf;
  const compactIndex = exportCompactIndex(buildAtlas({ spells }));
  const compactIndexJson = JSON.stringify(compactIndex);
  if (compactIndexJson.includes(']===]')) {
    throw new Error('compact pack index contains Lua long-bracket terminator');
  }

  const rawAssets = {
    wasm: wasmBuf,
    host: hostGzBuf,
    pack: packGzBuf,
  };

  // Seal standalone sandboxed Lua 5.4.7 reactor (`machine05.wasm`) as an immutable
  // `/c/<sha256>` UTF-8 base64 asset alongside `shimu.wasm` (zero bloat to `spell-pack/1`!).
  const m05WasmPath = path.join(ROOT, 'tools', 'machine05', 'machine05.wasm');
  let m05Meta = null;
  if (fs.existsSync(m05WasmPath)) {
    const m05Raw = fs.readFileSync(m05WasmPath);
    const m05B64Buf = Buffer.from(m05Raw.toString('base64'), 'utf8');
    rawAssets.machine05 = m05B64Buf;
    m05Meta = {
      wasm_bytes: m05Raw.length,
      wasm_sha256: sha256Hex(m05Raw),
      cas_b64_bytes: m05B64Buf.length,
      cas_b64_sha256: sha256Hex(m05B64Buf),
    };
  }

  fs.mkdirSync(ASSETS_DIR, { recursive: true });
  const hashes = {};
  const sizes = {};
  let totalBytes = 0;

  for (const [k, buf] of Object.entries(rawAssets)) {
    const h = sha256Hex(buf);
    hashes[k] = h;
    sizes[k] = buf.length;
    totalBytes += buf.length;
    fs.writeFileSync(path.join(ASSETS_DIR, h), buf);
  }

  // Stamp exact 3-file /c/<sha256> hashes + monotonic rev + compact pack atlas index into ces/dist/spell_service.lua
  const rev = Date.now();
  const srcLua = fs.readFileSync(path.join(__dirname, 'spell_service.lua'), 'utf8');
  const luaTable = [
    '--SPELL_DEFAULT_ASSETS_BEGIN--',
    `local DEFAULT_ASSETS_REV = ${rev}`,
    'local DEFAULT_ASSETS = {',
    `  wasm = ${JSON.stringify(hashes.wasm)},`,
    `  host = ${JSON.stringify(hashes.host)},`,
    `  pack = ${JSON.stringify(hashes.pack)},`,
    '}',
    '--SPELL_DEFAULT_ASSETS_END--',
  ].join('\n');
  let stampedLua = srcLua.replace(
    /--SPELL_DEFAULT_ASSETS_BEGIN--[\s\S]*?--SPELL_DEFAULT_ASSETS_END--/,
    () => luaTable,
  );
  if (stampedLua === srcLua) {
    throw new Error('Failed to stamp DEFAULT_ASSETS marker in ces/spell_service.lua');
  }
  const luaPackIdx = [
    '--SPELL_DEFAULT_PACK_INDEX_BEGIN--',
    `local DEFAULT_PACK_INDEX_JSON = [===[${compactIndexJson}]===]`,
    '--SPELL_DEFAULT_PACK_INDEX_END--',
  ].join('\n');
  const beforeIdx = stampedLua;
  stampedLua = stampedLua.replace(
    /--SPELL_DEFAULT_PACK_INDEX_BEGIN--[\s\S]*?--SPELL_DEFAULT_PACK_INDEX_END--/,
    () => luaPackIdx,
  );
  if (stampedLua === beforeIdx) {
    throw new Error('Failed to stamp DEFAULT_PACK_INDEX marker in ces/spell_service.lua');
  }
  const guideJson = JSON.stringify(SPELL_GUIDE_SECTIONS);
  if (guideJson.includes(']===]')) {
    throw new Error('guide JSON contains Lua long-bracket terminator');
  }
  const luaGuide = [
    '--SPELL_DEFAULT_GUIDE_BEGIN--',
    `local DEFAULT_GUIDE_JSON = [===[${guideJson}]===]`,
    '--SPELL_DEFAULT_GUIDE_END--',
  ].join('\n');
  const beforeGuide = stampedLua;
  stampedLua = stampedLua.replace(
    /--SPELL_DEFAULT_GUIDE_BEGIN--[\s\S]*?--SPELL_DEFAULT_GUIDE_END--/,
    () => luaGuide,
  );
  if (stampedLua === beforeGuide) {
    throw new Error('Failed to stamp DEFAULT_GUIDE marker in ces/spell_service.lua');
  }

  const outLuaPath = path.join(DIST_DIR, 'spell_service.lua');
  const outManifestPath = path.join(DIST_DIR, 'manifest.json');
  fs.writeFileSync(outLuaPath, stampedLua, 'utf8');
  const manifest = {
    spec: 'SPELL/1',
    rev,
    built_at: new Date(rev).toISOString(),
    total_asset_bytes: totalBytes,
    service_lua_bytes: Buffer.byteLength(stampedLua, 'utf8'),
    pack_index_entries: compactIndex.length,
    pack_index_bytes: Buffer.byteLength(compactIndexJson, 'utf8'),
    assets: hashes,
    sizes,
    ...(m05Meta ? { machine05_wasm: m05Meta } : {}),
  };
  fs.writeFileSync(outManifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  return { manifest, outLuaPath, outManifestPath };
}

const opts = parseArgs(process.argv.slice(2));
const { manifest, outLuaPath, outManifestPath } = buildBundle(opts);

console.log(`Built CES zero-VPS bundle in ${DIST_DIR}:`);
console.log(`  Service Lua : ${outLuaPath} (${(manifest.service_lua_bytes / 1024).toFixed(1)} KiB — micro-tier 8 MiB safe)`);
const assetSummary = Object.entries(manifest.sizes)
  .map(([k, sz]) => `${k} ${(sz / 1024).toFixed(1)} KiB`)
  .join(' + ');
console.log(`  /c/ Files   : ${Object.keys(manifest.assets).length} immutable files (${(manifest.total_asset_bytes / 1024).toFixed(1)} KiB total: ${assetSummary})`);
console.log(`  Manifest    : ${outManifestPath}`);

const shimuBin = findShimu();
const epArgs = opts.ep ? ['--ep', opts.ep] : [];

if (opts.dryRun && !opts.live) {
  preflightCes(shimuBin, opts);
  console.log('\nQuerying live CES upload cost (--dry-run, 0 spend)...');
  let estRaw = 0;
  for (const [k, h] of Object.entries(manifest.assets)) {
    const fp = path.join(ASSETS_DIR, h);
    const r = runShimu(shimuBin, ['-x', 'ces', 'commons', 'put', fp, '--dry-run', ...epArgs]);
    const j = JSON.parse((r.stdout || '{}').trim());
    estRaw += Number(j.estimated_current_raw || 0);
    console.log(`  [${k}] /c/${h.slice(0, 12)}… (${(manifest.sizes[k] / 1024).toFixed(1)} KiB) -> est ${j.estimated_current_cr || '?'} (${j.estimated_current_raw || 0} raw, 30d)`);
  }
  console.log(`  TOTAL /c/ blobs est: ${(estRaw / 1e8).toFixed(4)} cr (${estRaw} raw) + service deposit ${opts.deposit}`);
  process.exit(0);
}

if (!opts.live) {
  console.log('\nDry build complete (0 network, 0 CES spend).');
  console.log('To estimate live CES cost (0 spend):  ./dev.sh deploy-ces --dry-run');
  console.log(`To deploy live onto CES (zero VPS):   ./dev.sh deploy-ces --live --service ${opts.service}${opts.ep ? ' --ep ' + opts.ep : ''}${opts.alias ? ' --alias ' + opts.alias : ''}`);
  process.exit(0);
}

preflightCes(shimuBin, opts);

function sealViaCeshCli(ep, localPath, sha) {
  const home = process.env.HOME || '';
  const stateDir = path.join(home, '.shimu', 'ces');
  const wallet = path.join(stateDir, 'wallet');
  const cachePath = path.join(stateDir, 'cache.json');
  const ledgerPath = path.join(stateDir, 'ledger.json');
  const ceshCands = [
    process.env.CESH_BIN,
    path.join(ROOT, '..', 'pc', 'ces', 'build', 'debug', 'cesh'),
    path.join(ROOT, '..', 'pc', 'ces', 'build', 'release', 'cesh'),
    path.join(home, '.shimu', 'ext', '_data', 'cesh', 'build', 'cesh'),
    'cesh',
  ].filter(Boolean);
  const ceshBin = ceshCands.find((c) => {
    if (c !== 'cesh' && !fs.existsSync(c)) return false;
    const h = spawnSync(c, ['file', '--help'], { encoding: 'utf8' });
    return (h.stdout || '').includes('seal') || (h.stderr || '').includes('seal');
  }) || 'cesh';
  const cache = fs.existsSync(cachePath) ? JSON.parse(fs.readFileSync(cachePath, 'utf8')) : {};
  const targetEp = ep || Object.keys(cache)[0];
  const info = cache[targetEp] || {};
  const baseArgs = ['--server', targetEp];
  if (info.rpc_port) baseArgs.push('--rpc-port', String(info.rpc_port));
  if (info.server_key) baseArgs.push('--server-key', String(info.server_key));
  baseArgs.push('-r', wallet);

  // If `ces commons put` already uploaded a stage file before `cesh rpc file_seal` failed, seal it directly (0 double spend!)
  let stagePath = '';
  if (fs.existsSync(ledgerPath)) {
    try {
      const ledger = JSON.parse(fs.readFileSync(ledgerPath, 'utf8'));
      const hit = (ledger.cas_stages || []).find((s) => s.sha256 === sha && s.endpoint === targetEp);
      if (hit && hit.stage_path) stagePath = hit.stage_path;
    } catch {}
  }
  if (!stagePath) {
    stagePath = `stage/spell-${sha.slice(0, 12)}-${Date.now().toString(16)}`;
    const put = spawnSync(ceshBin, [...baseArgs, 'file', 'put', localPath, stagePath, '--deposit', '4000000'], { encoding: 'utf8' });
    if (put.status !== 0) throw new Error(`cesh file put failed:\n${put.stderr || put.stdout}`);
  }
  const seal = spawnSync(ceshBin, [...baseArgs, 'file', 'seal', stagePath], { encoding: 'utf8' });
  if (seal.status !== 0) throw new Error(`cesh file seal failed:\n${seal.stderr || seal.stdout}`);
  return (seal.stdout || '').trim();
}

console.log(`\nPublishing 3 immutable /c/<sha256> files (wasm, host, spell-pack/1) via ${opts.useLichen ? 'shimu -x lichen share --public' : 'shimu -x ces commons put'}...`);
console.log('(If your wallet needs credits, shimu -x ces auto-mines RandomX PoW automatically; existing /c/ files deduplicate for 0 cr.)');
for (const [k, h] of Object.entries(manifest.assets)) {
  const fp = path.join(ASSETS_DIR, h);
  const cmd = opts.useLichen
    ? ['-x', 'lichen', 'share', fp, '--public', '--ttl', opts.ttl, '--json']
    : ['-x', 'ces', 'commons', 'put', fp, ...epArgs];
  const r = runShimu(shimuBin, cmd, { allowFail: !opts.useLichen, streamStderr: opts.useLichen });
  if (r.status !== 0) {
    const combined = `${r.stderr || ''}\n${r.stdout || ''}`;
    if (!opts.useLichen && combined.includes('does not support file_seal')) {
      const out = sealViaCeshCli(opts.ep, fp, h);
      console.log(`  [${k}] /c/${h.slice(0, 12)}… (${(manifest.sizes[k] / 1024).toFixed(1)} KiB) -> sealed via cesh CLI fallback (${out.split('\n').find((l) => l.includes('SHA-256')) || 'ok'})`);
    } else {
      throw new Error(`Command failed (${r.status}): ${shimuBin} ${cmd.join(' ')}\n${combined}`);
    }
  } else {
    const out = (r.stdout || '').trim();
    const dedup = out.includes('"deduplicated": true') || out.includes('"deduplicated":true');
    console.log(`  [${k}] /c/${h.slice(0, 12)}… (${(manifest.sizes[k] / 1024).toFixed(1)} KiB) -> ${dedup ? 'already sealed on server (0 cr deduplicated)' : 'sealed'}`);
  }
}

console.log(`\nDeploying CES Compute Service '${opts.service}'...`);
const probe = runShimu(shimuBin, ['-x', 'ces', 'service', 'resolve', opts.service, ...epArgs], { allowFail: true });
if (probe.status === 0) {
  runShimu(shimuBin, ['-x', 'ces', 'service', 'upgrade', opts.service, '--code', outLuaPath, ...epArgs], { streamStderr: true });
  console.log(`Upgraded existing CES service '${opts.service}' (wallet & ces.kv preserved).`);
  if (opts.fund) {
    runShimu(shimuBin, ['-x', 'ces', 'service', 'fund', opts.service, opts.fund, ...epArgs], { streamStderr: true });
    console.log(`Funded existing CES service '${opts.service}' (+${opts.fund}).`);
  }
} else {
  runShimu(shimuBin, [
    '-x', 'ces', 'service', 'create', opts.service,
    '--code', outLuaPath,
    '--deposit', opts.deposit,
    '--wake', 'wake_on_call',
    '--idle-sleep', opts.idleSleep,
    '--tier', 'micro',
    '--start',
    ...epArgs,
  ], { streamStderr: true });
  console.log(`Created & started micro-tier CES service '${opts.service}' (deposit=${opts.deposit}).`);
}

const resolvedPre = runShimu(shimuBin, ['-x', 'ces', 'service', 'resolve', opts.service, ...epArgs]);
let callTarget = opts.service;
try {
  const rp = JSON.parse((resolvedPre.stdout || '').trim());
  if (rp && rp.path) callTarget = rp.path;
} catch {}

const pinPayload = {
  wasm: manifest.assets.wasm,
  host: manifest.assets.host,
  pack: manifest.assets.pack,
};
runShimu(shimuBin, [
  '-x', 'ces', 'call', callTarget,
  'pin-assets ' + JSON.stringify(pinPayload),
  ...epArgs,
]);

let aliasWired = false;
if (opts.alias) {
  const ar = runShimu(shimuBin, ['-x', 'ces', 'service', 'alias', opts.alias, callTarget, ...epArgs], { allowFail: true });
  if (ar.status === 0) {
    aliasWired = true;
    console.log(`Wired alias '${opts.alias}' -> '${callTarget}'.`);
  } else {
    console.warn(`Warning: could not claim node-wide alias '${opts.alias}' (likely already owned by another key): ${(ar.stderr || ar.stdout || '').trim()}`);
    console.warn(`Your service is still live under your own /h/<pubkey>/${opts.service} namespace; pick a unique --alias <slug> if you want a short URL.`);
  }
}

const resolved = runShimu(shimuBin, ['-x', 'ces', 'service', 'resolve', opts.service, ...epArgs]);
console.log('\n=== LIVE ZERO-VPS SPELL SERVICE ===');
console.log(resolved.stdout.trim());
try {
  const rj = JSON.parse(resolved.stdout.trim());
  const baseUrl = String(rj.url || '').replace(/\/$/, '');
  if (baseUrl) {
    console.log(`\nMachine URL     : ${baseUrl}/`);
    console.log(`Agent Manifest  : ${baseUrl}/agent.json`);
    console.log(`World Atlas     : ${baseUrl}/atlas`);
  }
  if (aliasWired && opts.alias && baseUrl) {
    const origin = new URL(baseUrl).origin;
    console.log(`Alias URL       : ${origin}/service/${opts.alias}/`);
  }
} catch {}
