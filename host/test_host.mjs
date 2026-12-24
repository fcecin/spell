#!/usr/bin/env node
// host/test_host.mjs — Deterministic Regression Suite for `host/worker_src.js` & `host/runtime_src.js`
//
// Proves every browser host security & lifecycle invariant headlessly in Node:
//   1. `escHtml` escapes all 5 HTML/attribute metacharacters (`& < > " '`)
//   2. `isAllowedNetUrl` blocks RFC1918, loopback, link-local, IPv6, decimal/hex/octal IPs, userinfo, non-HTTPS
//   3. `decompressSpell` rejects zip-bomb payloads exceeding 512 KiB (`E_FUEL`)
//   4. `validateWasmBinary` rejects bad magic/imported memory/oversized pages AND injects max=256 so real V8 blocks `memory.grow(300)`
//   5. Browser VM confinement: sealed `host/call`, `cc/compile`, `sys/mono-ms`, `sys/time-ms`, zero `host/*` globals, lexical `_sha256` immunity, core-tongue shadow guard
//   6. Guest `compute` pin rejects internal `cc_put`/`cc_get` cache-poison commands (`E_NO_PIN`)
//   7. Tier-0 JS fallback paints frames cleanly across multiple `boot` (`resetVm`) cycles
//   8. Stale-epoch `deliver_net` AND host-side `workerGen` after watchdog respawn drop stale replies
//   9. `roomInbox` enforces 256-message cap AND drains/clears to 0 across VM resets
//  10. `createHost` watchdog terminates hung Worker RPC with `E_FUEL`, respawns cleanly, and drops stale-gen `net_req`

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

const assets = locateShimuAssets(ROOT);
check('shimu.wasm asset is present (live WASM security tests must never skip silently)', assets.hasWasm);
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
vm.runInContext(assets.wasmHostJs, ctx);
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

// ---- 4. `validateWasmBinary` + Live V8 `memory.grow` 16 MiB Hard Cap Enforcement ----
{
  const expectErr = (label, bytes, substr) => {
    let msg = 'OK';
    try { WU.validateWasmBinary(bytes); } catch (e) { msg = String(e.message || e); }
    check(label, msg.includes(substr), msg);
  };
  expectErr('validateWasmBinary rejects bad magic', new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]), 'E_BAD_WASM');
  expectErr('validateWasmBinary rejects >128 initial memory pages',
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 5, 4, 1, 0, 200, 1]), 'E_FUEL');
  expectErr('validateWasmBinary rejects >256 max memory pages',
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 5, 5, 1, 1, 16, 128, 4]), 'E_FUEL');
  expectErr('validateWasmBinary rejects imported memory',
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 2, 7, 1, 1, 101, 1, 109, 2, 0, 1]), 'E_WASM_MEM');

  // Real valid WASM module with fl=0 (no declared max) that calls `(memory.grow (i32.const 300))`!
  // Type: () -> i32; Func: [0]; Memory: min=1 (no max); Export: "memory", "grow"; Code: i32.const 300; memory.grow 0; end
  const growBomb = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,                   // Type 0: () -> i32
    0x03, 0x02, 0x01, 0x00,                                     // Func 0 -> Type 0
    0x05, 0x03, 0x01, 0x00, 0x01,                               // Memory 0: fl=0, min=1 (UNBOUNDED!)
    0x07, 0x11, 0x02,
      0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,     // export "memory"
      0x04, 0x67, 0x72, 0x6f, 0x77, 0x00, 0x00,                 // export "grow"
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x41, 0xac, 0x02, 0x40, 0x00, 0x0b, // i32.const 300; memory.grow 0; end
  ]);
  const patched = WU.validateWasmBinary(growBomb);
  const inst = new WebAssembly.Instance(new WebAssembly.Module(patched));
  const growRes = inst.exports.grow();
  check('validateWasmBinary injects max=256 so live V8 rejects memory.grow(300) with -1',
    growRes === -1 && inst.exports.memory.buffer.byteLength === 65536,
    `growRes=${growRes} bytes=${inst.exports.memory.buffer.byteLength}`);
}

// ---- 5 & 6 & 8 & 9: Live Shimu WASM32 Worker Core Confinement, Epoch & Inbox Proofs ----
{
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

  const expectBootErr = async (label, name, source, substr, extraSpells) => {
    let msg = 'OK';
    try {
      await core.handle({ cmd: 'boot', name, source, extraSpells });
    } catch (e) { msg = String(e.message || e); }
    check(label, msg.includes(substr), msg);
  };

  await expectBootErr('guest floor tape blocked from host/call (E_NO_PIN)',
    'evil_badge.spell', '(host/call "surface" "badge" (list "s1" "[forged]"))', 'E_NO_PIN');
  await expectBootErr('guest floor tape blocked from ambient cc/compile (E_NO_PIN)',
    'evil_cc.spell', '(cc/compile "int main(void){return 0;}" (map "target" "wasm32" "preamble" false))', 'E_NO_PIN');
  await expectBootErr('guest floor tape blocked from ambient sys/mono-ms (E_NO_PIN)',
    'evil_clock1.spell', '(sys/mono-ms)', 'E_NO_PIN');
  await expectBootErr('guest floor tape blocked from ambient sys/time-ms (E_NO_PIN)',
    'evil_clock2.spell', '(sys/time-ms)', 'E_NO_PIN');
  await expectBootErr('global PINS is unreachable by floor tapes',
    'evil_pins.spell', '(get PINS "net")', 'E_FLOOR');
  await expectBootErr('host/boot-spell! global does not exist (per-VM random harness symbols)',
    'evil_reentry.spell', '(host/boot-spell! "#! md\\nhi" "x")', 'E_FLOOR');
  await expectBootErr('host/deliver-net! global does not exist (forged net replies blocked)',
    'evil_netforge.spell', '(host/deliver-net! "ch1" "r1" "https://x" 200 "PWN" nil)', 'E_FLOOR');
  await expectBootErr('lexical _sha256 in boot.shimu is unreachable by floor tapes',
    'evil_lexsha.spell', '(set! _sha256 (fn (_) "0000"))', 'E_FLOOR');
  await expectBootErr('guest compute pin rejects internal cc_put (E_NO_PIN)',
    'evil_poison.spell', '#! evil_m\nhi', 'E_NO_PIN', {
      'evil_m.spell': '(fn (ctx) ((get (get ctx "pins") "compute") "cc_put" (list "int main(){}" (list 0 97 115 109))))',
    });

  // L-3: extra_spells key `"md"` (without `.spell`) MUST NOT shadow core `md.spell`!
  const noShadow = await core.handle({
    cmd: 'boot',
    name: 'md',
    source: '#! md\n# Real Markdown\n',
    extraSpells: { md: '(fn (ctx) (error "SHADOWED_CORE_TONGUE"))' },
  });
  check('extra_spells key without .spell cannot shadow core md.spell (nor trigger E_CYCLE on name="md")',
    Array.isArray(noShadow.meta.lineage) && noShadow.meta.lineage.includes('md.spell'),
    JSON.stringify(noShadow.meta));

  // M3: Stale-epoch `deliver_net` dropped cleanly
  const oldEpoch = core.getEpoch();
  await core.handle({ cmd: 'boot', name: 'ok2.spell', source: payload.spells['manifesto.md.spell'] });
  const newEpoch = core.getEpoch();
  check('vmEpoch increments on every fresh VM boot', newEpoch > oldEpoch);
  const staleRes = await core.handle({
    cmd: 'deliver_net', epoch: oldEpoch, replyCh: 'ch1', rid: 'req1',
    url: 'https://raw.githubusercontent.com/x', status: 200, body: 'OLD', err: null,
  });
  check('stale-epoch deliver_net is dropped cleanly', staleRes.dropped === true);

  // L4: PROVE roomInbox enforces exact 256-message cap AND clears to 0 on fresh boot!
  const inboxProbe = `(fn (ctx)
    (let ((ch (get (get ctx "pins") "chan")) (s (get (get ctx "pins") "surface")) (seen 0))
      (map "has-hook?" (fn (h) (or (= h "tick") (= h "draw")))
           "hook!" (fn (h _a)
                     (when (= h "tick")
                       (let ((ms (ch "poll" (list))))
                         (set! seen (len ms))
                         (s "title" (list (str "INBOX=" seen))))))
           "lineage" (fn () (list "probe")) "pins" (fn () (list "chan"))
           "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
  await core.handle({ cmd: 'boot', name: 'probe_top.spell', source: '#! probe_m\n', extraSpells: { 'probe_m.spell': inboxProbe } });
  const flood300 = Array.from({ length: 300 }, (_, i) => 'm' + i);
  const floodStep = await core.handle({ cmd: 'step', doTick: true, bcastMsgs: flood300 });
  const titleOp1 = floodStep.ops.find((o) => o.kind === 'surface_title');
  check('roomInbox enforces exact 256-message cap under 300-message flood',
    titleOp1 && titleOp1.title === 'INBOX=256', JSON.stringify(titleOp1));

  // Queue stale messages, then boot a fresh cast -> MUST observe INBOX=0!
  await core.handle({ cmd: 'step', doTick: false, bcastMsgs: ['stale-1', 'stale-2'] });
  await core.handle({ cmd: 'boot', name: 'probe_top2.spell', source: '#! probe_m\n', extraSpells: { 'probe_m.spell': inboxProbe } });
  const cleanStep = await core.handle({ cmd: 'step', doTick: true });
  const titleOp2 = cleanStep.ops.find((o) => o.kind === 'surface_title');
  check('roomInbox clears stale messages completely across VM reset (INBOX=0)',
    titleOp2 && titleOp2.title === 'INBOX=0', JSON.stringify(titleOp2));
}

// ---- 7. Tier-0 JS fallback paints frames cleanly across multiple `boot` (`resetVm`) cycles ----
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
  check('Tier-0 JS first boot emits painted s0 frame', firstBoot.frames.some((f) => f.sid === 's0' && f.w === 640 && f.h === 400));
  const secondBoot = await jsCore.handle({ cmd: 'boot', name: 'md2.spell', source: payload.spells['manifesto.md.spell'] });
  check('Tier-0 JS second boot (after resetVm) STILL emits painted s0 frame',
    secondBoot.frames.some((f) => f.sid === 's0' && f.w === 640 && f.h === 400));
}

// ---- 10. `createHost` Watchdog Terminate + Respawn + Host-Side `workerGen` Stale-Net Drop (M-1) ----
{
  let spawned = 0;
  let terminated = 0;
  const deliveredToWorker = [];
  let releaseSlowFetch = null;

  class MockWorker {
    constructor() {
      this.idx = ++spawned;
      this.onmessage = null;
      this.onerror = null;
    }
    postMessage(msg) {
      if (msg.cmd === 'init') {
        setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { runtime: 'wasm32', bootMs: 1, ops: [], frames: [], beeps: [] } } }), 5);
      } else if (msg.cmd === 'boot') {
        setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { meta: { tick: true, fps: 60 }, ops: [], frames: [], beeps: [] } } }), 5);
      } else if (msg.cmd === 'step' && this.idx === 1) {
        // Emit a slow net_req at epoch 2, then HANG forever so the watchdog terminates Worker #1!
        this.onmessage?.({
          data: {
            type: 'net_req', epoch: 2, rid: 'r1', method: 'GET',
            url: 'https://raw.githubusercontent.com/fcecin/spell/main/README.md',
            hdrs: {}, body: '', replyCh: 'ch1',
          },
        });
        // Intentionally never reply to trigger E_FUEL watchdog!
      } else if (msg.cmd === 'deliver_net') {
        deliveredToWorker.push({ workerIdx: this.idx, rid: msg.rid, epoch: msg.epoch });
        setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { ok: true, ops: [], frames: [], beeps: [] } } }), 1);
      } else {
        setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { ok: true, ops: [], frames: [], beeps: [] } } }), 5);
      }
    }
    terminate() { terminated++; }
  }

  const origWorker = sandbox.Worker;
  const origDoc = sandbox.document;
  const origUrlCreate = URL.createObjectURL;
  const origUrlRevoke = URL.revokeObjectURL;
  const origFetch = sandbox.fetch;
  try {
    sandbox.Worker = MockWorker;
    sandbox.document = { getElementById: () => ({ textContent: '' }), createElement: () => new sandbox.OffscreenCanvas(640, 400) };
    URL.createObjectURL = () => 'blob:mock';
    URL.revokeObjectURL = () => {};
    sandbox.fetch = () => new Promise((resolve) => {
      releaseSlowFetch = () => resolve({
        ok: true, status: 200,
        body: null,
        arrayBuffer: async () => new TextEncoder().encode('STALE_FROM_WORKER_1').buffer,
      });
    });

    const host = await H.createHost({
      payload,
      canvas: new sandbox.OffscreenCanvas(640, 400),
      stepTimeoutMs: 60,
      bootTimeoutMs: 200,
    });
    check('createHost booted isolated mock Worker #1 (workerGen=1)', host.isolatedWorker === true && host.workerGen === 1);
    await host.boot('#! md\nhi', 'a.spell');
    let fuelErr = '';
    try {
      await host.step(true);
    } catch (e) { fuelErr = String(e.message || e); }
    check('createHost watchdog terminates hung Worker with E_FUEL', fuelErr.includes('E_FUEL') && terminated === 1, `${fuelErr} term=${terminated}`);

    // Wait briefly for respawn to finish, then boot B on Worker #2 (also epoch 2!)
    await new Promise((r) => setTimeout(r, 40));
    await host.boot('#! md\nb', 'b.spell');
    check('createHost respawned fresh Worker #2 with incremented workerGen=2', host.workerGen === 2 && spawned === 2);

    // Now release Worker #1's slow fetch -> host MUST drop it because workerGen changed!
    releaseSlowFetch?.();
    await new Promise((r) => setTimeout(r, 40));
    check('M-1: stale net_req from terminated Worker #1 is NEVER delivered to respawned Worker #2',
      deliveredToWorker.length === 0, JSON.stringify(deliveredToWorker));
  } finally {
    sandbox.Worker = origWorker;
    sandbox.document = origDoc;
    URL.createObjectURL = origUrlCreate;
    URL.revokeObjectURL = origUrlRevoke;
    sandbox.fetch = origFetch;
  }
}

console.log(`host/test_host.mjs: PASSED=${pass} FAILED=0 (Confinement/Watchdog/WorkerGen/WasmGrowCap/InboxCap/SSRF/ZipBomb)`);
