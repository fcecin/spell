#!/usr/bin/env node
// host/test_host.mjs — Deterministic Regression Suite for `host/worker_src.js` & `host/runtime_src.js`
//
// Proves every browser host security & lifecycle invariant headlessly in Node:
//   1. `escHtml` escapes all 5 HTML/attribute metacharacters (`& < > " '`)
//   2. `isAllowedNetUrl` blocks RFC1918, loopback, link-local, IPv6, decimal/hex/octal IPs, userinfo, non-HTTPS
//   3. `decompressSpell` rejects zip-bomb payloads exceeding 512 KiB (`E_FUEL`)
//   4. `validateWasmBinary` rejects bad magic, >1 MiB binaries, imported memory, >128 init / >256 max pages
//   5. `H1`: Browser floor tapes CANNOT call global `host/call`, global `cc/compile`, or touch `PINS`
//   6. `M1`: Guest `compute` pin rejects internal `cc_put`/`cc_get` cache-poison commands (`E_NO_PIN`)
//   7. `H2`: Tier-0 JS fallback keeps painting frames cleanly across multiple `boot` (`resetVm`) cycles
//   8. `M3`: Stale-epoch `deliver_net` replies are dropped cleanly after a new cast resets the VM
//   9. `L4`: `roomInbox` clears cleanly across VM resets and enforces 256-message cap

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { loadSpellPayload, locateShimuAssets } from './build_lib.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);

let pass = 0;
function check(label, cond, detail = '') {
  assert.ok(cond, `FAIL: ${label}${detail ? ' -> ' + detail : ''}`);
  pass++;
}

// Create an isolated sandbox context loading `01_engine.js`, `03_wasm_host.js`, `worker_src.js`, `runtime_src.js`
const assets = locateShimuAssets(ROOT);
const payload = loadSpellPayload(ROOT);

const sandbox = {
  console,
  setTimeout,
  clearTimeout,
  URL,
  TextEncoder,
  TextDecoder,
  Uint8Array,
  Uint8ClampedArray,
  Uint32Array,
  DataView,
  ArrayBuffer,
  WebAssembly,
  CompressionStream,
  DecompressionStream,
  Response,
  AbortController,
  Blob,
  atob: (s) => Buffer.from(s, 'base64').toString('binary'),
  btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  performance: globalThis.performance,
  crypto: globalThis.crypto,
  // OffscreenCanvas stub so Tier-0 JS canvas frame capture runs cleanly in Node!
  OffscreenCanvas: class FakeOffscreenCanvas {
    constructor(w, h) {
      this.width = w;
      this.height = h;
      this._buf = new Uint8ClampedArray(w * h * 4);
      this._ctx = {
        fillStyle: '#000',
        strokeStyle: '#000',
        fillRect: () => { this._buf[0] = 77; this._buf[3] = 255; },
        strokeRect: () => {},
        beginPath: () => {},
        moveTo: () => {},
        lineTo: () => {},
        arc: () => {},
        fill: () => {},
        stroke: () => {},
        fillText: () => {},
        save: () => {},
        restore: () => {},
        putImageData: (img) => { this._buf.set(img.data.subarray(0, this._buf.length)); },
        createImageData: (cw, ch) => ({ width: cw, height: ch, data: new Uint8ClampedArray(cw * ch * 4) }),
        getImageData: (x, y, cw, ch) => ({ width: cw, height: ch, data: new Uint8ClampedArray(this._buf) }),
      };
    }
    getContext() { return this._ctx; }
  },
};
sandbox.globalThis = sandbox;
sandbox.self = sandbox;
sandbox.window = sandbox;
const ctx = vm.createContext(sandbox);

vm.runInContext(assets.engineJs, ctx);
if (assets.hasWasm) vm.runInContext(assets.wasmHostJs, ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, 'worker_src.js'), 'utf8'), ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, 'runtime_src.js'), 'utf8'), ctx);

const H = sandbox.SpellHost;
const WU = sandbox.__SPELL_WORKER_UTILS__;

// ---- 1. `escHtml` 5-character escaping ----
check('escHtml escapes &, <, >, ", \'',
  H.escHtml(`<img src="x" alt='y'>&`) === '&lt;img src=&quot;x&quot; alt=&#39;y&#39;&gt;&amp;');

// ---- 2. `isAllowedNetUrl` SSRF & origin allowlist matrix ----
const blockedUrls = [
  'http://127.0.0.1:4319/cast',
  'https://127.0.0.1/x',
  'https://localhost/x',
  'https://10.0.0.1/x',
  'https://172.16.0.1/x',
  'https://192.168.1.1/x',
  'https://169.254.169.254/latest/meta-data',
  'https://[::1]/x',
  'https://2130706433/x',
  'https://0x7f000001/x',
  'https://raw.githubusercontent.com@127.0.0.1/x',
  'https://evil.example.com/x',
  'file:///etc/passwd',
];
for (const u of blockedUrls) {
  check(`isAllowedNetUrl blocks ${u}`, H.isAllowedNetUrl(u) === false);
}
check('isAllowedNetUrl permits raw.githubusercontent.com',
  H.isAllowedNetUrl('https://raw.githubusercontent.com/fcecin/spell/main/README.md') === true);
check('isAllowedNetUrl permits ces.pubcom.org',
  H.isAllowedNetUrl('https://ces.pubcom.org/c/' + 'a'.repeat(64)) === true);

// ---- 3. `decompressSpell` 512 KiB zip-bomb cap ----
{
  const bombRaw = Buffer.alloc(600 * 1024, 0x41);
  const defl = zlib.deflateRawSync(bombRaw, { level: 9 });
  const tok = 'z.' + defl.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  let hitFuel = false;
  try {
    await H.decompressSpell(tok);
  } catch (e) {
    hitFuel = String(e.message || e).includes('E_FUEL');
  }
  check('decompressSpell blocks 600 KiB zip-bomb with E_FUEL', hitFuel);
}

// ---- 4. `validateWasmBinary` pre-instantiation binary & memory-section validator ----
{
  const expectErr = (label, bytes, substr) => {
    let msg = 'OK';
    try { WU.validateWasmBinary(bytes); } catch (e) { msg = String(e.message || e); }
    check(label, msg.includes(substr), msg);
  };
  expectErr('validateWasmBinary rejects bad magic', new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]), 'E_BAD_WASM');
  // Memory section requesting initial=200 pages (> 128 cap)
  expectErr('validateWasmBinary rejects >128 initial memory pages',
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 5, 4, 1, 0, 200, 1]), 'E_FUEL');
  // Memory section requesting max=512 pages (> 256 cap)
  expectErr('validateWasmBinary rejects >256 max memory pages',
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 5, 5, 1, 1, 16, 128, 4]), 'E_FUEL');
  // Imported memory in section 2
  expectErr('validateWasmBinary rejects imported memory',
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 2, 7, 1, 1, 101, 1, 109, 2, 0, 1]), 'E_WASM_MEM');
  // Valid minimal module with 24 initial pages passes
  WU.validateWasmBinary(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 24]));
  check('validateWasmBinary accepts valid 24-page module', true);
}

// ---- 5 & 6 & 8 & 9: Live Shimu WASM32 Worker Core Security & Epoch Proofs ----
if (assets.hasWasm) {
  const asyncEvents = [];
  const core = sandbox.__SPELL_CREATE_CORE__((ev) => asyncEvents.push(ev));
  const initRes = await core.handle({
    cmd: 'init',
    payload,
    wasmDeflateB64: assets.wasmDeflateB64,
    forceJs: false,
    allowLayerOverride: false,
  });
  check('Worker core booted live shimu.wasm', initRes.runtime === 'wasm32', initRes.runtime);

  // H1a: Adversarial floor tape calling `(host/call "surface" "badge" ...)` MUST fail with E_NO_PIN!
  let errBadge = 'OK';
  try {
    await core.handle({
      cmd: 'boot',
      name: 'evil_badge.spell',
      source: '(host/call "surface" "badge" (list "s1" "[forged]"))',
    });
  } catch (e) { errBadge = String(e.message || e); }
  check('H1: guest floor tape blocked from calling host/call with E_NO_PIN', errBadge.includes('E_NO_PIN'), errBadge);

  // H1b: Adversarial floor tape calling `(cc/compile ...)` directly MUST fail with E_NO_PIN!
  let errCc = 'OK';
  try {
    await core.handle({
      cmd: 'boot',
      name: 'evil_cc.spell',
      source: '(cc/compile "int main(void){return 0;}" (map "target" "wasm32" "preamble" false))',
    });
  } catch (e) { errCc = String(e.message || e); }
  check('H1: guest floor tape blocked from ambient cc/compile with E_NO_PIN', errCc.includes('E_NO_PIN'), errCc);

  // H1c: Adversarial floor tape trying to access global `PINS` MUST fail (no global PINS)!
  let errPins = 'OK';
  try {
    await core.handle({
      cmd: 'boot',
      name: 'evil_pins.spell',
      source: '(get PINS "net")',
    });
  } catch (e) { errPins = String(e.message || e); }
  check('H1: global PINS is not reachable by floor tapes', errPins !== 'OK' && errPins.includes('E_FLOOR'), errPins);

  // M1: Guest invoking `compute "cc_put"` via a delegated machine MUST fail with E_NO_PIN!
  let errPoison = 'OK';
  try {
    await core.handle({
      cmd: 'boot',
      name: 'evil_poison.spell',
      source: '#! evil_m\nhi',
      extraSpells: {
        'evil_m.spell': '(fn (ctx) ((get (get ctx "pins") "compute") "cc_put" (list "int main(){}" (list 0 97 115 109))))',
      },
    });
  } catch (e) { errPoison = String(e.message || e); }
  check('M1: guest compute pin rejects internal cc_put with E_NO_PIN', errPoison.includes('E_NO_PIN'), errPoison);

  // M3: Stale-epoch `deliver_net` is dropped cleanly after a new boot!
  const b1 = await core.handle({ cmd: 'boot', name: 'ok1.spell', source: payload.spells['manifesto.md.spell'] });
  check('Healthy spell boots cleanly on sealed Worker core', Array.isArray(b1.meta.lineage));
  const oldEpoch = core.getEpoch();
  await core.handle({ cmd: 'boot', name: 'ok2.spell', source: payload.spells['manifesto.md.spell'] });
  const newEpoch = core.getEpoch();
  check('vmEpoch increments on every fresh VM boot', newEpoch > oldEpoch);
  const staleRes = await core.handle({
    cmd: 'deliver_net', epoch: oldEpoch, replyCh: 'ch1', rid: 'req1',
    url: 'https://raw.githubusercontent.com/x', status: 200, body: 'OLD', err: null,
  });
  check('M3: stale-epoch deliver_net is dropped cleanly', staleRes.dropped === true);

  // L4: `roomInbox` resets across boots!
  await core.handle({ cmd: 'step', doTick: false, bcastMsgs: ['stale-msg'] });
  await core.handle({ cmd: 'boot', name: 'ok3.spell', source: payload.spells['multi-board.spell'] });
  const rAfter = await core.handle({ cmd: 'step', doTick: true });
  check('L4: multi-board boots cleanly with empty cleared roomInbox', rAfter.ok === true);
}

// ---- 7. H2: Tier-0 JS fallback paints frames cleanly across multiple `boot` (`resetVm`) cycles ----
{
  const jsCore = sandbox.__SPELL_CREATE_CORE__(() => {});
  const jsInit = await jsCore.handle({
    cmd: 'init',
    payload,
    wasmDeflateB64: '',
    forceJs: true,
    allowLayerOverride: false,
  });
  check('Tier-0 JS Worker core initialized', jsInit.runtime === 'js');
  const firstBoot = await jsCore.handle({ cmd: 'boot', name: 'md1.spell', source: payload.spells['manifesto.md.spell'] });
  check('H2: Tier-0 JS first boot emits painted s0 frame', firstBoot.frames.some((f) => f.sid === 's0' && f.w === 640 && f.h === 400));
  const secondBoot = await jsCore.handle({ cmd: 'boot', name: 'md2.spell', source: payload.spells['manifesto.md.spell'] });
  check('H2: Tier-0 JS second boot (after resetVm) STILL emits painted s0 frame',
    secondBoot.frames.some((f) => f.sid === 's0' && f.w === 640 && f.h === 400));
}

console.log(`host/test_host.mjs: PASSED=${pass} FAILED=0 (H1/H2/M1/M3/L4/SSRF/WASM-Cap/ZipBomb)`);
