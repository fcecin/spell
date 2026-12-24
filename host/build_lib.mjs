// host/build_lib.mjs — Shared build-time asset & payload loader for `web/` and `magic/`
//
// Zero silent fallback to scratch files: requires an explicit Shimu engine
// unless `--allow-scratch` or `SPELL_ALLOW_SCRATCH=1` is passed.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

export const sha256Hex = (str) => crypto.createHash('sha256').update(str, 'utf8').digest('hex');

export const escScript = (val) =>
  JSON.stringify(val)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');

export const escInlineJs = (src) => String(src).replace(/<\/script>/gi, '<\\/script>');

export function locateShimuAssets(root, opts = {}) {
  const allowScratch = Boolean(opts.allowScratch || process.env.SPELL_ALLOW_SCRATCH === '1');
  const engineCands = [
    process.env.SHIMU_ENGINE_JS,
    path.join(root, '.deps', 'shimu', 'src', 'web', '01_engine.js'),
    path.join(root, '..', 'shimu', 'src', 'web', '01_engine.js'),
    ...(allowScratch ? [path.join(root, 'lab', 'scratch_01_engine_v2.js')] : []),
  ].filter(Boolean);

  const enginePath = engineCands.find((p) => fs.existsSync(p));
  if (!enginePath) {
    throw new Error(
      'Shimu web engine (01_engine.js) not found. Set SHIMU_ENGINE_JS or clone shimu under .deps/shimu or ../shimu (pass --allow-scratch to use lab/scratch_01_engine_v2.js).'
    );
  }

  const wasmCands = [
    process.env.SHIMU_WASM,
    path.join(root, '.deps', 'shimu', 'dist', 'shimu.wasm'),
    path.join(root, '..', 'shimu', 'dist', 'shimu.wasm'),
  ].filter(Boolean);
  const wasmHostCands = [
    process.env.SHIMU_WASM_HOST_JS,
    path.join(root, '.deps', 'shimu', 'src', 'web', '03_wasm_host.js'),
    path.join(root, '..', 'shimu', 'src', 'web', '03_wasm_host.js'),
  ].filter(Boolean);

  const wasmPath = wasmCands.find((p) => fs.existsSync(p)) || null;
  const wasmHostPath = wasmHostCands.find((p) => fs.existsSync(p)) || null;
  const hasWasm = Boolean(wasmPath && wasmHostPath);

  return {
    enginePath,
    wasmPath,
    wasmHostPath,
    hasWasm,
    engineJs: fs.readFileSync(enginePath, 'utf8'),
    wasmHostJs: hasWasm ? fs.readFileSync(wasmHostPath, 'utf8') : '',
    wasmDeflateB64: hasWasm
      ? zlib.deflateRawSync(fs.readFileSync(wasmPath), { level: 9 }).toString('base64')
      : '',
  };
}

export function loadSpellPayload(root, opts = {}) {
  const extDir = path.join(root, 'ext', 'spell');
  const spellsDir = path.join(extDir, 'spells');
  const filter = typeof opts.filter === 'function' ? opts.filter : () => true;

  const spells = {};
  const hashes = {};
  for (const f of fs.readdirSync(spellsDir).sort()) {
    if (f.endsWith('.spell') && filter(f)) {
      const txt = fs.readFileSync(path.join(spellsDir, f), 'utf8');
      spells[f] = txt;
      hashes[f] = sha256Hex(txt);
    }
  }

  return {
    vmsdk: fs.readFileSync(path.join(extDir, 'vmsdk.shimu'), 'utf8'),
    machine: fs.readFileSync(path.join(extDir, 'machine.shimu'), 'utf8'),
    boot: fs.readFileSync(path.join(extDir, 'boot.shimu'), 'utf8'),
    cloud: fs.readFileSync(path.join(extDir, 'cloud.shimu'), 'utf8'),
    harness: fs.readFileSync(path.join(root, 'host', 'harness.shimu'), 'utf8'),
    spells,
    hashes,
  };
}

export function buildHostScriptTags(root, assets) {
  const sha256Src = fs.readFileSync(path.join(root, 'host', 'sha256.js'), 'utf8');
  const workerSrc = fs.readFileSync(path.join(root, 'host', 'worker_src.js'), 'utf8');
  const runtimeSrc = fs.readFileSync(path.join(root, 'host', 'runtime_src.js'), 'utf8');
  return [
    `<script id="shimu-engine-src">${escInlineJs(assets.engineJs)}</script>`,
    assets.hasWasm ? `<script id="shimu-wasm-host-src">${escInlineJs(assets.wasmHostJs)}</script>` : '',
    `<script id="spell-sha256-src">${escInlineJs(sha256Src)}</script>`,
    `<script type="text/plain" id="spell-worker-src">${escInlineJs(workerSrc)}</script>`,
    `<script id="spell-runtime-src">${escInlineJs(runtimeSrc)}</script>`,
  ]
    .filter(Boolean)
    .join('\n');
}
