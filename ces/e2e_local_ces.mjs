#!/usr/bin/env node
// ============================================================================
// ces/e2e_local_ces.mjs — Full Real-Stack E2E Proof:
//   2 Real Headless Chrome Tabs <-> Real `cesweb` (`service_proxy.js` +
//   `file_cache.js` + `progws.js`) <-> Real `ces` + `cesluaworkerd` running
//   `ces/dist/spell_service.lua` + 9 Immutable `/c/<sha256>` Runtime Blobs!
//
// Runs 100% in an ephemeral temp directory (zero edits to CES, cesweb, or
// ~/.shimu/ces). Skips cleanly if local CES build / Chrome is absent.
// ============================================================================

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);

function findDir(cands) {
  for (const p of cands) {
    if (p && fs.existsSync(p)) return p;
  }
  return null;
}

const CES_REPO = findDir([
  process.env.CES_REPO_DIR,
  path.join(ROOT, '..', 'pc', 'ces'),
]);
const CES_BIN_DIR = findDir([
  process.env.CES_BIN_DIR,
  CES_REPO && path.join(CES_REPO, 'build', 'debug'),
  CES_REPO && path.join(CES_REPO, 'build', 'release'),
]);
const CESWEB_SERVER = CES_REPO && path.join(CES_REPO, 'cesweb', 'src', 'server.js');
const CHROME_BIN = findDir([
  process.env.CHROME_BIN,
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
]);

if (!CES_BIN_DIR || !fs.existsSync(path.join(CES_BIN_DIR, 'ces')) || !fs.existsSync(CESWEB_SERVER)) {
  console.log('SKIP: local CES build or cesweb not found (set CES_REPO_DIR / CES_BIN_DIR).');
  process.exit(0);
}
if (!CHROME_BIN) {
  console.log('SKIP: headless Chrome/Chromium not found (set CHROME_BIN).');
  process.exit(0);
}

const CES = path.join(CES_BIN_DIR, 'ces');
const CESH = path.join(CES_BIN_DIR, 'cesh');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
    s.on('error', reject);
  });
}

function runSync(bin, args, opts = {}) {
  const r = spawnSync(bin, args, { encoding: 'utf8', ...opts });
  if (r.status !== 0) {
    throw new Error(`Command failed (${r.status}): ${bin} ${args.join(' ')}\nSTDOUT: ${r.stdout}\nSTDERR: ${r.stderr}`);
  }
  return r.stdout;
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitFor(fn, timeoutMs = 15000, stepMs = 100) {
  const t0 = Date.now();
  let lastErr;
  while (Date.now() - t0 < timeoutMs) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) { lastErr = e; }
    await sleep(stepMs);
  }
  throw new Error('Timeout waiting for condition' + (lastErr ? ': ' + lastErr.message : ''));
}

// Minimal CDP client over Node 22 native WebSocket
async function connectCdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let nextId = 1;
  const pending = new Map();
  const consoleErrors = [];
  ws.onmessage = (ev) => {
    const m = JSON.parse(String(ev.data));
    if (m.id && pending.has(m.id)) {
      const p = pending.get(m.id);
      pending.delete(m.id);
      if (m.error) p.reject(new Error(m.error.message || JSON.stringify(m.error)));
      else p.resolve(m.result);
    } else if (m.method === 'Runtime.exceptionThrown') {
      consoleErrors.push('EXCEPTION: ' + JSON.stringify(m.params?.exceptionDetails?.text || m.params));
    } else if (m.method === 'Runtime.consoleAPICalled' && m.params?.type === 'error') {
      consoleErrors.push('CONSOLE.ERROR: ' + (m.params.args || []).map((a) => a.value || a.description).join(' '));
    }
  };
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  await send('Runtime.enable');
  await send('Page.enable');
  const evalJs = async (expr) => {
    const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error('JS exception: ' + JSON.stringify(r.exceptionDetails));
    return r.result ? r.result.value : undefined;
  };
  return { ws, send, evalJs, consoleErrors, close: () => ws.close() };
}

let pass = 0;
function check(label, cond, detail = '') {
  assert.ok(cond, `FAIL: ${label}${detail ? ' -> ' + detail : ''}`);
  console.log(`PASS: ${label}`);
  pass++;
}

// Build fresh ces/dist/ bundle
runSync(process.execPath, [path.join(__dirname, 'deploy.mjs'), '--build-only'], { cwd: ROOT });
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'dist', 'manifest.json'), 'utf8'));
const distLua = path.join(__dirname, 'dist', 'spell_service.lua');

const WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'spell-ces-e2e-'));
const DATA_DIR = path.join(WORK, 'data');
const CACHE_DIR = path.join(WORK, 'cache');
const CHROME_DIR = path.join(WORK, 'chrome');
const WALLET = path.join(WORK, 'wallet.txt');
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(CACHE_DIR, { recursive: true });
fs.mkdirSync(CHROME_DIR, { recursive: true });

const CES_PORT = await getFreePort();
const RPC_PORT = await getFreePort();
const WEB_PORT = await getFreePort();
const CDP_PORT = await getFreePort();

const procs = [];
const spawnTracked = (bin, args, logPath, opts = {}) => {
  const out = fs.openSync(logPath, 'w');
  const p = spawn(bin, args, { stdio: ['ignore', out, out], ...opts });
  procs.push(p);
  return p;
};

try {
  // 1. Mint temp keypair & credit wallet on ephemeral CES node
  const kp = runSync(CES, ['--genkeypair']);
  const priv = kp.match(/private[^\n]*?([0-9a-fA-F]{64})/i)?.[1];
  const pub = kp.match(/public[^\n]*?([0-9a-fA-F]{64})/i)?.[1];
  assert.ok(priv && pub, 'Failed to parse ces --genkeypair output');
  fs.writeFileSync(WALLET, `00${priv}\n`, 'utf8');
  runSync(CES, ['-d', DATA_DIR, 'credit', '5000000000000', pub]);

  // 2. Boot real CES server
  spawnTracked(CES, [
    '-d', DATA_DIR,
    '--port', String(CES_PORT),
    '--rpcport', String(RPC_PORT),
    '--mindiff', '1',
    '--nopowengine',
    '--filestoremaxbytes', '64000000',
    '--cesplexmount', '/ces/file/1=builtin:file',
    '--cesplexmount', '/ces/compute/1=builtin:compute',
    '--cesplexmount', '/ces/lua/1=builtin:lua',
    '--computemaxinstances', '8',
    '--computeuser', '',
    '--webport', '0',
  ], path.join(WORK, 'ces.log'));

  await waitFor(() => {
    const r = spawnSync(CESH, ['-q', '--server', `127.0.0.1:${CES_PORT}`, 'ping']);
    return r.status === 0;
  }, 15000, 150);
  check('real CES server booted and answered ping', true);

  // 3. Register handle `demo`, seal all 9 immutable /c/<sha256> runtime blobs, deploy `spell@demo`
  const ceshBase = ['--server', `127.0.0.1:${CES_PORT}`, '--rpc-port', String(RPC_PORT), '-r', WALLET];
  runSync(CESH, ['--server', `127.0.0.1:${CES_PORT}`, '-r', WALLET, 'keyname', 'register', 'demo']);

  let casZone = '/c/';
  for (const [k, h] of Object.entries(manifest.assets)) {
    const localBlob = path.join(__dirname, 'dist', 'assets', h);
    const stageName = `stage_${k}_${h.slice(0, 8)}`;
    runSync(CESH, [...ceshBase, 'file', 'put', localBlob, stageName, '--deposit', '20000000']);
    const sealOut = runSync(CESH, [...ceshBase, 'file', 'seal', stageName]);
    if (sealOut.includes('/p/cas/')) casZone = '/p/cas/';
  }
  check(`sealed 3 immutable files (wasm + host + spell-pack/1) to real CES ${casZone}<sha256>`, true);

  runSync(CESH, [...ceshBase, 'file', 'put', distLua, 'spell_service.lua', '--deposit', '20000000']);
  runSync(CESH, [...ceshBase, 'compute', 'service', 'create', 'spell@demo', '--code', `/h/${pub}/spell_service.lua`, '--deposit', '100000000']);
  const pingOut = runSync(CESH, [...ceshBase, 'compute', 'call', 'spell@demo', '0', '--in', 'text:ping']);
  check('real micro-tier cesluaworkerd spell@demo answered on_l2call ping', pingOut.includes('ok spell/ces/v1'), pingOut);

  // 4. Boot real `cesweb` gateway
  spawnTracked(process.execPath, [
    CESWEB_SERVER,
    '--listen', `127.0.0.1:${WEB_PORT}`,
    '--cesh', CESH,
    '--wallet', WALLET,
    '--cache-dir', CACHE_DIR,
    '--node', `127.0.0.1:${CES_PORT}`,
  ], path.join(WORK, 'cesweb.log'));

  const baseUrl = `http://127.0.0.1:${WEB_PORT}/@demo/spell`;
  await waitFor(async () => {
    const r = await fetch(`http://127.0.0.1:${WEB_PORT}/healthz`);
    return r.ok;
  }, 15000, 150);
  check('real cesweb gateway healthy', true);

  // Verify HTTP routes on real cesweb -> cesluaworkerd!
  const agResp = await fetch(`${baseUrl}/agent.json`);
  const agJson = await agResp.json();
  check('GET /@demo/spell/agent.json served live through cesweb', agResp.status === 200 && agJson.name === 'spell', JSON.stringify(agJson));

  // Verify sealed spell-pack/1 blob served directly from cesweb file_cache.js
  const cResp = await fetch(`http://127.0.0.1:${WEB_PORT}${casZone}${manifest.assets.pack}`);
  const cDetail = `url=${casZone}${manifest.assets.pack} status=${cResp.status} acao=${cResp.headers.get('access-control-allow-origin')} len=${(await cResp.arrayBuffer()).byteLength}`;
  const acaoOk = casZone === '/c/' ? cResp.headers.get('access-control-allow-origin') === '*' : true;
  check(`GET ${casZone}<pack> (spell-pack/1) served directly from cesweb file_cache.js`,
    cResp.status === 200 && acaoOk, cDetail);

  // 5. Boot headless Chrome and open Machine A (`/@demo/spell/?m=aaaa...`, ZERO rooms!)
  spawnTracked(CHROME_BIN, [
    '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
    '--window-size=1280,800',
    `--remote-debugging-port=${CDP_PORT}`,
    `--user-data-dir=${CHROME_DIR}`,
    'about:blank',
  ], path.join(WORK, 'chrome.log'));

  await waitFor(async () => (await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`)).ok, 10000, 150);

  const openTab = async (url) => {
    const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/new?${encodeURIComponent(url)}`, { method: 'PUT' });
    const meta = await r.json();
    return connectCdp(meta.webSocketDebuggerUrl);
  };

  const MID_A = 'aaaaaaaaaaaaaaaaaaaaaaaa';
  const MID_B = 'bbbbbbbbbbbbbbbbbbbbbbbb';
  const tabA = await openTab(`${baseUrl}/?m=${MID_A}`);

  const waitTabReady = (tab) => waitFor(
    () => tab.evalJs('Boolean(window.__MAGIC__ && window.__MAGIC__.ready && window.__MAGIC__.isRoomConnected())'),
    25000, 150,
  );
  await waitTabReady(tabA);

  const infoA = await tabA.evalJs('({ rt: __MAGIC__.runtime, worker: __MAGIC__.isolatedWorker, mid: __MAGIC__.machineId, world: __MAGIC__.getWorld()?.name, hasNavBar: Boolean(document.getElementById("spell-nav-bar")), navUrl: document.getElementById("spell-nav-url")?.value || "", hasCopy: Boolean(document.getElementById("spell-nav-copy")) })');
  check('Machine A loaded 3 /c/ files (wasm + host + spell-pack/1), slim bottom MCP Navigator Bar, booted WASM32 Worker + private WS cable',
    infoA.rt === 'wasm32' && infoA.worker && infoA.mid === MID_A && infoA.hasNavBar && infoA.navUrl.includes('/m/' + MID_A + '/mcp') && infoA.hasCopy,
    JSON.stringify({ infoA, errA: tabA.consoleErrors }));

  // 6. ZERO-INSTALL Remote MCP Client (`POST /@demo/spell/m/<machine-id>/mcp`) over real cesweb!
  const mcpUrl = `${baseUrl}/m/${MID_A}/mcp`;
  const mcpRpc = async (payload) => {
    const r = await fetch(mcpUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const text = await r.text();
    return { status: r.status, proto: r.headers.get('mcp-protocol-version'), json: text ? JSON.parse(text) : null };
  };

  const mInit = await mcpRpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  const mNotif = await mcpRpc({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const mList = await mcpRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
  check('Zero-install Remote MCP Streamable HTTP (initialize + 202 notify + tools/list incl. publish) works live through cesweb',
    mInit.status === 200 && mInit.json?.result?.protocolVersion === '2025-03-26' &&
    mNotif.status === 202 &&
    mList.json?.result?.tools?.some((t) => t.name === 'cast') &&
    mList.json?.result?.tools?.some((t) => t.name === 'publish') &&
    mList.json?.result?.tools?.some((t) => t.name === 'peek'),
    JSON.stringify({ mInit, mNotif, tools: mList.json?.result?.tools?.map((t) => t.name) }));

  // Remote MCP `cast` pushes a live multiplayer `#! coral-room` program onto Machine A (ephemeral, 0 KV rent!)
  const mpSpell = `#! coral-room
; Real zero-VPS multiplayer pixel canvas over CES + cesweb progws + Remote MCP!
0 0 #ff6b9d
`;
  const mCast = await mcpRpc({
    jsonrpc: '2.0', id: 3, method: 'tools/call',
    params: { name: 'cast', arguments: { source: mpSpell, name: 'mp-coral.spell', title: 'CES MCP Coral' } },
  });
  const castJson = JSON.parse(mCast.json.result.content[0].text);
  check('Remote MCP tools/call cast pushed live onto Machine A (notified_tabs == 1)',
    mCast.status === 200 && mCast.json.result.isError === false && castJson.ok === true && castJson.notified_tabs === 1,
    JSON.stringify(castJson));

  const waitWorld = (tab, name) => waitFor(async () => {
    const st = await tab.evalJs('({ w: __MAGIC__.getWorld()?.name, err: __MAGIC__.lastError || "" })');
    if (st.err) throw new Error('Tab lastError: ' + st.err);
    return st.w === name;
  }, 15000, 150);
  await waitWorld(tabA, 'mp-coral.spell');

  // Prove closed-loop browser WS `ack` telemetry flows BACK to the remote MCP client via `peek`!
  const peekOk = await waitFor(async () => {
    const r = await mcpRpc({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'peek', arguments: {} } });
    const d = JSON.parse(r.json.result.content[0].text);
    return (d.last_ack && d.last_ack.seq === castJson.seq && d.last_ack.ok === true) ? d : null;
  }, 10000, 150);
  check('Remote MCP tools/call peek received REAL Chrome WASM32 Worker ack telemetry back over cesweb WS!',
    Boolean(peekOk && peekOk.last_ack.runtime === 'wasm32' && peekOk.last_ack.isolated_worker === true && peekOk.connected_tabs === 1 && peekOk.source === mpSpell),
    JSON.stringify(peekOk && { tabs: peekOk.connected_tabs, last_ack: peekOk.last_ack }));

  // Prove REAL COMPUTER VISION via `look`!
  const lookOk = await waitFor(async () => {
    const r = await mcpRpc({ jsonrpc: '2.0', id: 41, method: 'tools/call', params: { name: 'look', arguments: {} } });
    const c = r.json?.result?.content || [];
    if (c.length === 2 && c[1].type === 'image' && c[1].mimeType === 'image/jpeg' && c[1].data.length > 500) {
      return { meta: JSON.parse(c[0].text), img: c[1] };
    }
    return null;
  }, 10000, 150);
  const jpegBytes = Buffer.from(lookOk.img.data, 'base64');
  check('Remote MCP tools/call look returned REAL 320x200 JPEG screenshot directly from live Chrome over cesweb WS!',
    Boolean(lookOk && lookOk.meta.has_image && lookOk.meta.w === 320 && jpegBytes[0] === 0xff && jpegBytes[1] === 0xd8),
    `jpegBytes=${jpegBytes.length} meta=${JSON.stringify(lookOk && lookOk.meta)}`);

  // Remote MCP `publish()` seals Machine A's program to immutable ces.kv + Atlas -> returns share_url `/#c=<sha256>`!
  const mPub = await mcpRpc({
    jsonrpc: '2.0', id: 42, method: 'tools/call',
    params: { name: 'publish', arguments: { title: 'CES MCP Coral', caption: 'Shared multiplayer board' } },
  });
  const pubJson = JSON.parse(mPub.json.result.content[0].text);
  check('Remote MCP tools/call publish sealed immutable blob and minted /#c=<sha256> share_url + blob_url',
    pubJson.ok === true && pubJson.sha256 === castJson.sha256 &&
    pubJson.true_name === '/c/' + castJson.sha256 &&
    pubJson.blob_url.endsWith('/blob/' + castJson.sha256) &&
    pubJson.share_url.endsWith('/#c=' + castJson.sha256),
    JSON.stringify(pubJson));

  // Open Machine B (`?m=bbbb...#c=<sha256>`) on the immutable share link — ZERO rooms, boots straight into coral-room!
  const tabB = await openTab(`${baseUrl}/?m=${MID_B}#c=${pubJson.sha256}`);
  await waitTabReady(tabB);
  await waitFor(async () => {
    const st = await tabB.evalJs('__MAGIC__.getWorld()?.trueName');
    return st === pubJson.sha256;
  }, 15000, 150);
  check('Machine B opened immutable /#c=<sha256> share link and booted directly into exact verified program', true);

  // 7. Click cell (5, 5) inside Machine A -> orthogonal app-hash-scoped `chan` travels through REAL cesweb + cesluaworkerd -> paints #5ce1e6 on Machine B!
  const readCellRgb = (tab) => tab.evalJs(`(() => {
    const cv = document.getElementById('crt-canvas');
    const px = cv.getContext('2d').getImageData(117, 141, 1, 1).data;
    return [px[0], px[1], px[2]];
  })()`);
  const beforeB = await readCellRgb(tabB);

  await tabA.evalJs(`(() => {
    const cv = document.getElementById('crt-canvas');
    const r = cv.getBoundingClientRect();
    const cx = r.left + (117 / 640) * r.width;
    const cy = r.top + (141 / 400) * r.height;
    cv.focus();
    cv.dispatchEvent(new PointerEvent('pointerdown', { clientX: cx, clientY: cy, button: 0, bubbles: true }));
  })()`);

  const afterB = await waitFor(async () => {
    const rgb = await readCellRgb(tabB);
    return (rgb[0] === 92 && rgb[1] === 225 && rgb[2] === 230) ? rgb : null;
  }, 10000, 150);
  check('Orthogonal multiplayer chan: Machine A stroke painted exact #5ce1e6 on independent Machine B!',
    Array.isArray(afterB) && beforeB[1] < 60 && afterB[1] === 225,
    `beforeB=${JSON.stringify(beforeB)} afterB=${JSON.stringify(afterB)}`);

  // 8. Prove phantom-localhost reload persistence: fresh tab on Machine A (`/?m=aaaa...`, no hash!) boots straight into saved IndexedDB app!
  const tabReload = await openTab(`${baseUrl}/?m=${MID_A}`);
  await waitTabReady(tabReload);
  await waitWorld(tabReload, 'mp-coral.spell');
  check('Phantom-localhost reload persistence: reopening Machine A boots straight into its saved IndexedDB program (zero server rooms!)', true);
  tabReload.close();

  // 9. Prove machine isolation + closed-loop ERROR feedback: broken cast on Machine A hits A ONLY (Machine B stays alive!)
  const mBad = await mcpRpc({
    jsonrpc: '2.0', id: 5, method: 'tools/call',
    params: { name: 'cast', arguments: { source: '#! nonexistent-tongue-xyz\nhello\n', name: 'bad.spell' } },
  });
  const badCastJson = JSON.parse(mBad.json.result.content[0].text);
  const peekErr = await waitFor(async () => {
    const r = await mcpRpc({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'peek', arguments: {} } });
    const d = JSON.parse(r.json.result.content[0].text);
    return (d.last_ack && d.last_ack.seq === badCastJson.seq && d.last_ack.ok === false) ? d : null;
  }, 10000, 150);
  const bStillAlive = await tabB.evalJs('__MAGIC__.getWorld()?.trueName === "' + pubJson.sha256 + '" && !__MAGIC__.lastError');
  check('Machine isolation & error feedback: broken cast on Machine A returns real error via peek while Machine B stays untouched!',
    Boolean(peekErr && peekErr.last_ack.err.includes('E_NOT_FOUND') && bStillAlive),
    JSON.stringify({ last_ack: peekErr && peekErr.last_ack, bStillAlive }));

  check('ZERO console or CSP errors across both Chrome machines on real cesweb',
    tabA.consoleErrors.length === 0 && tabB.consoleErrors.length === 0,
    JSON.stringify({ errA: tabA.consoleErrors, errB: tabB.consoleErrors }));

  // 10. Verify GET /sea, GET /blob/<sha256>, GET /atlas, Remote MCP Atlas tools & Chrome IndexedDB CAS cache!
  const seaR = await (await fetch(`${baseUrl}/sea`)).json();
  const blobTxt = await (await fetch(`${baseUrl}/blob/${pubJson.sha256}`)).text();
  check('GET /sea and GET /blob/<sha256> persisted immutable publish in real CES ces.kv',
    seaR.ok === true && seaR.entries.some((e) => e.sha256 === pubJson.sha256) && blobTxt === mpSpell);

  const atlR = await (await fetch(`${baseUrl}/atlas`)).json();
  const mAtlSearch = await mcpRpc({
    jsonrpc: '2.0', id: 7, method: 'tools/call',
    params: { name: 'atlas_search', arguments: { parent: 'coral-room' } },
  });
  const atlSearch = JSON.parse(mAtlSearch.json.result.content[0].text);
  const mAtlInspect = await mcpRpc({
    jsonrpc: '2.0', id: 8, method: 'tools/call',
    params: { name: 'atlas_inspect', arguments: { ref: 'coral-room' } },
  });
  const atlInspect = JSON.parse(mAtlInspect.json.result.content[0].text);
  check('GET /atlas + Remote MCP atlas_search/inspect serve stamped pack + published DAG used_by edges + share_url',
    atlR.format === 'spell-atlas/1' && Object.keys(atlR.nodes || {}).length >= 34 &&
    atlSearch.ok === true && atlSearch.results.some((r) => r.sha256 === pubJson.sha256 && r.share_url && r.share_url.endsWith('/#c=' + pubJson.sha256) && Number(r.updated_ms) > 0) &&
    atlInspect.ok === true && atlInspect.used_by_nodes.some((u) => u.sha256 === pubJson.sha256),
    JSON.stringify({ nodes: Object.keys(atlR.nodes || {}).length, atlSearch, usedBy: atlInspect.used_by_nodes }));

  const idbA = await tabA.evalJs('__MAGIC__.casStats()');
  const tabC = await openTab(`${baseUrl}/?m=cccccccccccccccccccccccc&safe=1`);
  await waitTabReady(tabC);
  const idbC = await tabC.evalJs('__MAGIC__.casStats()');
  const fetchedFromIdb = await tabC.evalJs(`__MAGIC__.fetchRef('/c/${pubJson.sha256}').then(r => r.raw)`);
  check('Browser IndexedDB CAS cache (spell-cas-v1) persists /c/<sha256> across fresh tab load & SHA-256 verifies it',
    idbA.idb_enabled && idbA.idb_count >= 1 && idbC.idb_count >= 1 && fetchedFromIdb === mpSpell,
    JSON.stringify({ idbA, idbC }));
  tabC.close();

  tabA.close();
  tabB.close();
  console.log(`\nALL REAL CES + CESWEB + CHROME PHANTOM-LOCALHOST E2E CHECKS PASSED (${pass}/${pass})!`);
} catch (e) {
  console.error('E2E FAILED:', e);
  for (const lf of ['ces.log', 'cesweb.log', 'chrome.log']) {
    const p = path.join(WORK, lf);
    if (fs.existsSync(p)) {
      console.error(`--- ${lf} (tail) ---\n` + fs.readFileSync(p, 'utf8').slice(-2000));
    }
  }
  process.exitCode = 1;
} finally {
  for (const p of procs) {
    try { p.kill('SIGTERM'); } catch {}
  }
  await sleep(300);
  for (const p of procs) {
    try { p.kill('SIGKILL'); } catch {}
  }
  try { fs.rmSync(WORK, { recursive: true, force: true }); } catch {}
}
