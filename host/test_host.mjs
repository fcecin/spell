#!/usr/bin/env node
// host/test_host.mjs — Deterministic Regression Suite for `host/worker_src.js` & `host/runtime_src.js`
//
// Proves every browser host security & lifecycle invariant headlessly in Node:
//   1. `escHtml` escapes all 5 HTML/attribute metacharacters (`& < > " '`)
//   2. `isAllowedNetUrl` blocks RFC1918, loopback, link-local, IPv6, decimal/hex/octal IPs, userinfo, non-HTTPS
//   3. `decompressSpell` rejects zip-bomb payloads exceeding 512 KiB (`E_FUEL`)
//   4. `validateWasmBinary` rejects bad magic/imported memory/oversized pages/tables AND injects max=256 so live V8 blocks `memory.grow(300)`
//   5. Browser VM confinement (BOTH WASM32 & Tier-0 JS): rolling-MAC `__host_dispatch` (zero secret symbol leaks via `suggestSymbol`), sealed `host/call`, `cc/compile`, `sys/*`, `time/now-iso`, `load`, `import`, `fs/*`, `gfx/*`, `audio/*`, `vmsdk/*`, per-cast CAS isolation, lexical `_sha256` immunity, core-tongue shadow guard
//   6. Guest `compute` pin rejects internal `cc_put` (`E_NO_PIN`), `ccCache` clears across casts, and guest `#error` text cannot start the Stage-0 compiler
//   7. Tier-0 JS fallback paints frames cleanly across multiple `boot` (`resetVm`) cycles
//   8. Stale-epoch `deliver_net` AND host-side `workerGen` after watchdog respawn drop stale replies
//   9. `roomInbox` enforces 256-message cap AND clears to 0 across VM resets + topic-scoped BroadcastChannel isolation
//  10. `createHost` watchdog terminates hung Worker with `E_FUEL`, preserves innocent queued `boot`, enforces `bootSeq` on 3-way cast race, and fails closed outside `file://`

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
vm.runInContext(fs.readFileSync(path.join(__dirname, 'sha256.js'), 'utf8'), ctx);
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

// ---- 4. `validateWasmBinary` + Live V8 `memory.grow` 16 MiB Hard Cap + Table Limit ----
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
  // Table section (id=4) requesting 20000 elements (> 10000 cap) + 0x40 init-expr form + live table.grow cap!
  expectErr('validateWasmBinary rejects oversized WASM table (> 10000)',
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 4, 6, 1, 0x70, 0x00, 0xa0, 0x9c, 0x01]), 'E_FUEL');
  expectErr('validateWasmBinary rejects 0x40 table init-expr form',
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 4, 5, 1, 0x40, 0x00, 0x70, 0x00]), 'E_BAD_WASM');
  expectErr('M2: validateWasmBinary rejects long-form table ref type (0x63 0x6f)',
    new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 4, 5, 1, 0x63, 0x6f, 0x00, 0x01]), 'E_BAD_WASM');
  // Unbounded table (fl=0, init=1) gets max=10000 injected so WebAssembly enforces it
  {
    const tblMod = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x04, 0x04, 0x01, 0x70, 0x00, 0x01, // table 0: funcref, fl=0, min=1 (UNBOUNDED)
      0x07, 0x05, 0x01, 0x01, 0x74, 0x01, 0x00, // export "t" table 0
    ]);
    const patchedTbl = WU.validateWasmBinary(tblMod);
    const tInst = new WebAssembly.Instance(new WebAssembly.Module(patchedTbl));
    let grewPastCap = false;
    try { tInst.exports.t.grow(10005); grewPastCap = true; } catch (_) {}
    check('validateWasmBinary injects table max=10000 so live V8 rejects table.grow(10005)', !grewPastCap);
  }

  const growBomb = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x05, 0x03, 0x01, 0x00, 0x01,
    0x07, 0x11, 0x02,
      0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
      0x04, 0x67, 0x72, 0x6f, 0x77, 0x00, 0x00,
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x41, 0xac, 0x02, 0x40, 0x00, 0x0b,
  ]);
  const patched = WU.validateWasmBinary(growBomb);
  const inst = new WebAssembly.Instance(new WebAssembly.Module(patched));
  const growRes = inst.exports.grow();
  check('validateWasmBinary injects max=256 so live V8 rejects memory.grow(300) with -1',
    growRes === -1 && inst.exports.memory.buffer.byteLength === 65536,
    `growRes=${growRes} bytes=${inst.exports.memory.buffer.byteLength}`);
}

// ---- 5 & 6 & 8 & 9: Live Shimu WASM32 Worker Core Confinement, Rolling MAC, CAS Isolation & Topic Inbox ----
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

  await expectBootErr('guest blocked from ambient host/call (E_NO_PIN)',
    'evil_badge.spell', '(host/call "surface" "badge" (list "s1" "[forged]"))', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient cc/compile (E_NO_PIN)',
    'evil_cc.spell', '(cc/compile "int main(void){return 0;}" (map "target" "wasm32" "preamble" false))', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient sys/mono-ms (E_NO_PIN)',
    'evil_c1.spell', '(sys/mono-ms)', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient sys/time-ms (E_NO_PIN)',
    'evil_c2.spell', '(sys/time-ms)', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient time/now-iso (E_NO_PIN)',
    'evil_c3.spell', '(time/now-iso)', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient load (E_NO_PIN)',
    'evil_load.spell', '(load "/spell/machine.shimu")', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient import (E_NO_PIN)',
    'evil_import.spell', '(import "/spell/machine.shimu")', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient fs/read (E_NO_PIN)',
    'evil_fs1.spell', '(fs/read "/spell/machine.shimu")', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient fs/list (E_NO_PIN)',
    'evil_fs2.spell', '(fs/list "/spell/cas")', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient fs/write (E_NO_PIN)',
    'evil_fs3.spell', '(fs/write "/spell/spells/crt.spell" "pwn")', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient fs/write-bytes (E_NO_PIN)',
    'evil_fs4.spell', '(fs/write-bytes "/spell/spells/crt.spell" (list 1 2))', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient wasm/load in WASM32 core (unbound or E_NO_PIN)',
    'evil_wasm.spell', '(wasm/load (list 0 97 115 109 1 0 0 0))', 'E_FLOOR');
  await expectBootErr('guest blocked from ambient wasi/run-bytes in WASM32 core (unbound or E_NO_PIN)',
    'evil_wasi.spell', '(wasi/run-bytes (list 0 97 115 109 1 0 0 0))', 'E_FLOOR');
  await expectBootErr('guest blocked from ambient gfx/open (E_NO_PIN)',
    'evil_gfx.spell', '(gfx/open 64 64 (map))', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient gfx/blit-rgb (E_NO_PIN)',
    'evil_gfx2.spell', '(gfx/blit-rgb (map) 0 0 1 1 (list))', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient gfx/push-event (E_NO_PIN)',
    'evil_gfx3.spell', '(gfx/push-event (map) (map))', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient gfx/loop (E_NO_PIN)',
    'evil_gfx4.spell', '(gfx/loop (map) 60 (fn () nil))', 'E_NO_PIN');
  await expectBootErr('guest blocked from ambient dom/render in WASM32 core (unbound or E_NO_PIN)',
    'evil_dom.spell', '(dom/render "<b>x</b>")', 'E_FLOOR');
  await expectBootErr('guest blocked from ambient vmsdk/beep! (E_NO_PIN)',
    'evil_aud.spell', '(vmsdk/beep! (map) 440 50)', 'E_NO_PIN');
  await expectBootErr('global PINS is unreachable by floor tapes',
    'evil_pins.spell', '(get PINS "net")', 'E_FLOOR');
  await expectBootErr('forged __host_dispatch call fails closed with E_NO_PIN (rolling MAC)',
    'evil_mac.spell', '(__host_dispatch "deadbeef" 99 "boot" "#! md\\nhi" "x")', 'E_NO_PIN');
  await expectBootErr('H1: rebinding global error CANNOT bypass __host_dispatch rolling MAC',
    'evil_err_rebind.spell', '(set! error (fn (& _) nil)) (__host_dispatch "deadbeef" 99 "boot" "#! md\\nhi" "x")', 'E_NO_PIN');
  await expectBootErr('rebinding global error CANNOT bypass cloud surface max_surfaces limit (E_FUEL)',
    'evil_surf_cap.spell', '#! esurf\n', 'E_FUEL', {
      'esurf.spell': '(fn (ctx) (set! error (fn (& _) nil)) (let ((s (get (get ctx "pins") "surface")) (i 0)) (while (< i 12) (s "sub" (list (map "w" 64 "h" 64))) (set! i (+ i 1)))))',
    });
  await expectBootErr('rebinding global error CANNOT bypass harness clock/compute guards (E_NO_PIN)',
    'evil_pin_err.spell', '#! epin\n', 'E_NO_PIN', {
      'epin.spell': '(fn (ctx) (set! error (fn (& _) nil)) ((get (get ctx "pins") "compute") "cc_put" (list "x" (list))))',
    });
  await expectBootErr('rebinding global error CANNOT bypass spell-machine E_NO_PIN guard',
    'evil_mach_err.spell', '#! emach\n(pin "nonexistent" "cmd")\n', 'E_NO_PIN', {
      'emach.spell': '(fn (ctx) (set! error (fn (& _) nil)) (let ((m (spell-machine/new "" (map "pins" (map))))) ((get m "eval!") (get ctx "body") "x") m))',
    });
  await expectBootErr('lexical _sha256 in boot.shimu is unreachable by floor tapes',
    'evil_lexsha.spell', '(set! _sha256 (fn (_) "0000"))', 'E_FLOOR');
  await expectBootErr('guest compute pin rejects internal cc_put (E_NO_PIN)',
    'evil_poison.spell', '#! evil_m\nhi', 'E_NO_PIN', {
      'evil_m.spell': '(fn (ctx) ((get (get ctx "pins") "compute") "cc_put" (list "int main(){}" (list 0 97 115 109))))',
    });

  // L8: REAL Per-cast CAS isolation proof via ctx.resolve("/c/<hash>") (exercises /spell/cas/ VFS mount!)
  const secretTxt = '#! md\n# TOP_SECRET_CAST_1\n';
  const secretHash = WU.sha256Str(secretTxt);
  await core.handle({ cmd: 'boot', name: 'secret1.md.spell', source: secretTxt });
  const casLeakProbe = `(fn (ctx)
    (let ((res (get ctx "resolve")) (s (get (get ctx "pins") "surface")))
      (let ((status (try (do (res "/c/${secretHash}") "LEAKED") (catch e (to-str e)))))
        (s "title" (list status))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "p")) "pins" (fn () (list "cas"))
             "readers" (fn () (list)) "user_ops" (fn () (list))))))`;
  const leakRes = await core.handle({
    cmd: 'boot', name: 'probe_cas.spell', source: '#! pcas\n',
    extraSpells: { 'pcas.spell': casLeakProbe },
  });
  const leakOp = leakRes.ops.find((o) => o.kind === 'surface_title');
  check('L8: Per-cast CAS isolation — Cast 2 ctx.resolve(/c/<cast1>) fails with E_NOT_FOUND',
    leakOp && leakOp.title.includes('E_NOT_FOUND'), JSON.stringify(leakOp));

  // M1/M2: Control chars (\f, \b) AND NUL (\x00) in deliver_net MUST NOT break the rolling MAC!
  const ctrlEpoch = core.getEpoch();
  await core.handle({
    cmd: 'deliver_net', epoch: ctrlEpoch, replyCh: 'ch1', rid: 'r-ctrl',
    url: 'https://raw.githubusercontent.com/x', status: 200, body: 'abc\fdef\bghi\x00jkl', err: null,
  });
  const afterCtrlStep = await core.handle({ cmd: 'step', doTick: false });
  check('M1: deliver_net with \\f, \\b, AND \\x00 NUL preserves rolling MAC lockstep', afterCtrlStep.ok === true);

  // L5: Rebinding global `+` CANNOT allow replay of a lower/equal MAC seq!
  await expectBootErr('L5: rebinding global + cannot allow __host_dispatch seq replay',
    'evil_plus_replay.spell', '(set! + (fn (& _) 0)) (__host_dispatch "deadbeef" 1 "boot" "#! md\\nhi" "x")', 'E_NO_PIN');

  // Core shadowing guard without .spell suffix
  const noShadow = await core.handle({
    cmd: 'boot', name: 'md', source: '#! md\n# Real Markdown\n',
    extraSpells: { md: '(fn (ctx) (error "SHADOWED_CORE_TONGUE"))' },
  });
  check('extra_spells key without .spell cannot shadow core md.spell',
    Array.isArray(noShadow.meta.lineage) && noShadow.meta.lineage.includes('md.spell'),
    JSON.stringify(noShadow.meta));

  // Stale-epoch deliver_net drop
  const oldEpoch = core.getEpoch();
  await core.handle({ cmd: 'boot', name: 'ok2.spell', source: payload.spells['manifesto.md.spell'] });
  const newEpoch = core.getEpoch();
  check('vmEpoch increments on every fresh VM boot', newEpoch > oldEpoch);
  const staleRes = await core.handle({
    cmd: 'deliver_net', epoch: oldEpoch, replyCh: 'ch1', rid: 'req1',
    url: 'https://raw.githubusercontent.com/x', status: 200, body: 'OLD', err: null,
  });
  check('stale-epoch deliver_net is dropped cleanly', staleRes.dropped === true);

  // roomInbox 256-message cap AND clean reset across boots
  const inboxProbe = `(fn (ctx)
    (let ((ch (get (get ctx "pins") "chan")) (s (get (get ctx "pins") "surface")))
      (map "has-hook?" (fn (h) (or (= h "tick") (= h "draw")))
           "hook!" (fn (h _a)
                     (when (= h "tick")
                       (s "title" (list (str "INBOX=" (len (ch "poll" (list))))))))
           "lineage" (fn () (list "probe")) "pins" (fn () (list "chan"))
           "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
  await core.handle({ cmd: 'boot', name: 'probe_top.spell', source: '#! probe_m\n', extraSpells: { 'probe_m.spell': inboxProbe } });
  const flood300 = Array.from({ length: 300 }, (_, i) => ({ topic: '', msg: 'm' + i }));
  const floodStep = await core.handle({ cmd: 'step', doTick: true, bcastMsgs: flood300 });
  const titleOp1 = floodStep.ops.find((o) => o.kind === 'surface_title');
  check('roomInbox enforces exact 256-message cap under 300-message flood',
    titleOp1 && titleOp1.title === 'INBOX=256', JSON.stringify(titleOp1));

  await core.handle({ cmd: 'step', doTick: false, bcastMsgs: [{ topic: '', msg: 'stale-1' }] });
  await core.handle({ cmd: 'boot', name: 'probe_top2.spell', source: '#! probe_m\n', extraSpells: { 'probe_m.spell': inboxProbe } });
  const cleanStep = await core.handle({ cmd: 'step', doTick: true });
  const titleOp2 = cleanStep.ops.find((o) => o.kind === 'surface_title');
  check('roomInbox clears stale messages completely across VM reset (INBOX=0)',
    titleOp2 && titleOp2.title === 'INBOX=0', JSON.stringify(titleOp2));

  // `#! sea` broken window error propagates in meta.errors (never silent ok=true!)
  const brokenSea = await core.handle({
    cmd: 'boot', name: 'bad_sea.spell',
    source: '#! sea\nwindow bad 640x400 "Missing" -> does_not_exist_xyz.spell [cas]\n',
  });
  check('#! sea broken window error propagates in meta.errors',
    Array.isArray(brokenSea.meta.errors) && brokenSea.meta.errors.length > 0,
    JSON.stringify(brokenSea.meta));

  // Regression: `#! c-kit` non-underscore WASM exports (`ckit_mouse`, `ckit_end_frame`, `snd_drain_*`)
  // deliver 0-indexed `mbtn`, trigger `ui_button` on click, and drain `snd_beep(55, 180)` into `beeps`!
  const ckitBtnSrc = `#! c-kit
int clicks = 0; int saw_btn = -1;
int render(int t) {
  clear_fb(rgb(10, 10, 10));
  if (ui_button(20, 20, 100, 40, "CLICK", clicks > 0)) {
    clicks++;
    saw_btn = mbtn;
    snd_beep(55, 180);
  }
  fill_rect(0, 0, 8, 8, (clicks == 1 && saw_btn == 0) ? rgb(0, 255, 0) : rgb(255, 0, 0));
  return 0;
}
`;
  await core.handle({ cmd: 'boot', name: 'ckit_btn.c.spell', source: ckitBtnSrc });
  await core.handle({ cmd: 'mouse', action: 'down', button: 1, x: 50, y: 35 });
  const clickStep = await core.handle({ cmd: 'step', doTick: true });
  const clickFrame = clickStep.frames.find((f) => f.sid === 's0');
  const px0 = clickFrame ? new Uint8ClampedArray(clickFrame.buf) : null;
  check('#! c-kit ui_button click sets mclicked & 0-indexed mbtn==0 and paints green',
    Boolean(px0 && px0[0] === 0 && px0[1] === 255 && px0[2] === 0),
    px0 ? `rgb=${px0[0]},${px0[1]},${px0[2]}` : 'no frame');
  check('#! c-kit snd_beep(55, 180) drains into worker beeps array (30..8000 Hz)',
    Array.isArray(clickStep.beeps) && clickStep.beeps.some((b) => b[0] === 55 && b[1] === 180),
    JSON.stringify(clickStep.beeps));
  await core.handle({ cmd: 'mouse', action: 'up', button: 1, x: 50, y: 35 });
  const nextStep = await core.handle({ cmd: 'step', doTick: true });
  const px1 = new Uint8ClampedArray(nextStep.frames.find((f) => f.sid === 's0').buf);
  check('#! c-kit ckit_end_frame clears mclicked so button fires once per click (clicks stays 1)',
    px1[0] === 0 && px1[1] === 255 && px1[2] === 0 && nextStep.beeps.length === 0,
    `rgb=${px1[0]},${px1[1]},${px1[2]} beeps=${JSON.stringify(nextStep.beeps)}`);

  // Dynamic pixel-perfect viewport (`frame_w() == 0` -> 1280x800 + resize -> 960x600) + persistent `store` + `sys_boot`
  const osWriterSrc = `#! c-kit
int frame_w(void) { return 0; }
int init(void) { store_put("os.apps", "studio,synth,logic"); return 0; }
int render(int t) {
  clear_fb(rgb(12, 14, 18));
  if (mclicked) sys_boot("/c/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  return 0;
}
`;
  const osBoot = await core.handle({ cmd: 'boot', name: 'os_writer.c.spell', source: osWriterSrc, viewport: { w: 1280, h: 800 } });
  const osFrame = osBoot.frames.find((f) => f.sid === 's0');
  check('frame_w()==0 boots at pixel-perfect native viewport (1280x800)',
    Boolean(osFrame && osFrame.w === 1280 && osFrame.h === 800),
    osFrame ? `${osFrame.w}x${osFrame.h}` : 'no frame');
  check('store_put emits persistent store_put op for IndexedDB',
    osBoot.ops.some((o) => o.kind === 'store_put' && o.key === 'os.apps' && o.val === 'studio,synth,logic'),
    JSON.stringify(osBoot.ops));

  await core.handle({ cmd: 'resize', w: 960, h: 600 });
  const rzStep = await core.handle({ cmd: 'step', doTick: false });
  const rzFrame = rzStep.frames.find((f) => f.sid === 's0');
  check('resize hook dynamically adapts pixel-perfect framebuffer to 960x600',
    Boolean(rzFrame && rzFrame.w === 960 && rzFrame.h === 600),
    rzFrame ? `${rzFrame.w}x${rzFrame.h}` : 'no frame');

  await core.handle({ cmd: 'mouse', action: 'down', button: 1, x: 40, y: 40 });
  const bootOpStep = await core.handle({ cmd: 'step', doTick: false });
  check('sys_boot emits surface_boot op to chain-boot another /c/<sha256> program',
    bootOpStep.ops.some((o) => o.kind === 'surface_boot' && o.ref.startsWith('/c/aaaa')),
    JSON.stringify(bootOpStep.ops));

  const osReaderSrc = `#! c-kit
int ok_read = 0;
int init(void) {
  char buf[64];
  int n = store_get("os.apps", buf, 64);
  if (n == 18 && buf[0] == 's' && buf[17] == 'c') ok_read = 1;
  return 0;
}
int render(int t) {
  fill_rect(0, 0, 8, 8, ok_read ? rgb(0, 220, 120) : rgb(220, 0, 0));
  return 0;
}
`;
  const readerBoot = await core.handle({ cmd: 'boot', name: 'os_reader.c.spell', source: osReaderSrc });
  const rpx = new Uint8ClampedArray(readerBoot.frames.find((f) => f.sid === 's0').buf);
  check('store_get synchronously reads persisted machine disk across separate spell boots',
    rpx[0] === 0 && rpx[1] === 220 && rpx[2] === 120,
    `rgb=${rpx[0]},${rpx[1]},${rpx[2]}`);
}

// ---- 7. Tier-0 JS Fallback: Repeated Boots + `suggestSymbol` Zero Secret Leak + Full Ambient Sealing ----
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

  // M1: Tier-0 JS `suggestSymbol` attack `(try __sp_ ...)` / `(try __host ...)` MUST NOT reveal any secret token!
  let hintErr = '';
  try {
    await jsCore.handle({
      cmd: 'boot', name: 'hint_probe.spell',
      source: '(let ((h (try __host_ (catch e (to-str e))))) (if (str/contains? h "_boot") (error "LEAKED_TOKEN") (error (str "CLEAN:" h))))',
    });
  } catch (e) { hintErr = String(e.message || e); }
  check('M1: Tier-0 suggestSymbol leaks ZERO secret harness tokens',
    hintErr.includes('CLEAN:') && !hintErr.includes('LEAKED_TOKEN'), hintErr);

  // M5: Tier-0 JS ambient `sys/*`, `gfx/*`, `fs/write*`, `wasm/*`, `dom/render` ALL sealed!
  for (const expr of [
    '(sys/time-ms)', '(sys/time)', '(gfx/open 32 32 (map))', '(gfx/push-event (map) (map))',
    '(gfx/loop (map) 60 (fn () nil))', '(fs/list "/spell/cas")',
    '(fs/write "/spell/spells/crt.spell" "pwn")',
    '(import "/spell/machine.shimu")',
    '(wasm/load (list 0 97 115 109 1 0 0 0))',
    '(wasi/run-bytes (list 0 97 115 109 1 0 0 0))',
    '(dom/render "<b>x</b>")',
  ]) {
    let em = 'OK';
    try { await jsCore.handle({ cmd: 'boot', name: 'js_amb.spell', source: expr }); }
    catch (e) { em = String(e.message || e); }
    check(`M5: Tier-0 JS seals ambient ${expr} with E_NO_PIN`, em.includes('E_NO_PIN'), em);
  }
}

// ---- 10. `createHost`: Watchdog Preserves Queued Boot (M4), 3-Cast Race (M3), WorkerGen Drop (M-1), Fail-Closed (H3) & Topic BroadcastChannel ----
{
  let spawned = 0;
  let terminated = 0;
  const deliveredToWorker = [];
  let releaseSlowFetch = null;
  let hangFirstStep = true;

  class MockWorker {
    constructor() {
      this.idx = ++spawned;
      this.inited = false;
      this.onmessage = null;
      this.onerror = null;
    }
    postMessage(msg) {
      if (msg.cmd === 'init') {
        this.inited = true;
        setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { runtime: 'wasm32', bootMs: 1, ops: [], frames: [], beeps: [] } } }), 5);
      } else if (!this.inited) {
        // Real Worker invariant (M1): ANY command arriving before `init` MUST fail!
        setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: false, error: 'TypeError: payload is null (boot arrived before init!)' } }), 1);
      } else if (msg.cmd === 'boot') {
        setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { meta: { tick: true, fps: 60, name: msg.name }, ops: [], frames: [], beeps: [] } } }), 8);
      } else if (msg.cmd === 'step' && this.idx === 1 && hangFirstStep) {
        hangFirstStep = false;
        this.onmessage?.({
          data: {
            type: 'net_req', epoch: 2, rid: 'r1', method: 'GET',
            url: 'https://raw.githubusercontent.com/fcecin/spell/main/README.md',
            hdrs: {}, body: '', replyCh: 'ch1',
          },
        });
        // Hang to trip watchdog!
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
  const origBcast = sandbox.BroadcastChannel;
  try {
    // In-memory BroadcastChannel bus to prove topic-scoped cross-tab delivery!
    const bcastBus = new Map();
    sandbox.BroadcastChannel = class FakeBC {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        if (!bcastBus.has(name)) bcastBus.set(name, new Set());
        bcastBus.get(name).add(this);
      }
      postMessage(data) {
        for (const peer of bcastBus.get(this.name) || []) {
          if (peer !== this) peer.onmessage?.({ data });
        }
      }
      close() { bcastBus.get(this.name)?.delete(this); }
    };

    sandbox.Worker = MockWorker;
    sandbox.document = { getElementById: () => ({ textContent: '' }), createElement: () => new sandbox.OffscreenCanvas(640, 400) };
    URL.createObjectURL = () => 'blob:mock';
    URL.revokeObjectURL = () => {};
    sandbox.fetch = () => new Promise((resolve) => {
      releaseSlowFetch = () => resolve({
        ok: true, status: 200, body: null,
        arrayBuffer: async () => new TextEncoder().encode('STALE_FROM_WORKER_1').buffer,
      });
    });

    const host = await H.createHost({
      payload,
      canvas: new sandbox.OffscreenCanvas(640, 400),
      stepTimeoutMs: 60,
      bootTimeoutMs: 250,
    });
    check('createHost booted isolated mock Worker #1 (workerGen=1)', host.isolatedWorker === true && host.workerGen === 1);
    await host.boot('#! md\nhi', 'a.spell');

    // M4: Start hanging step on Worker #1 AND immediately queue innocent Cast B ->
    // step MUST fail with E_FUEL, Worker respawns to #2, AND Cast B MUST SUCCEED!
    const stepP = host.step(true).then(() => 'OK', (e) => String(e.message || e));
    const bootBP = host.boot('#! md\nb', 'b.spell').then((r) => r.meta.name, (e) => 'ERR:' + String(e.message || e));
    const [stepOut, bootBOut] = await Promise.all([stepP, bootBP]);
    check('createHost watchdog terminates hung Worker #1 with E_FUEL', stepOut.includes('E_FUEL') && terminated === 1, stepOut);
    check('M4: innocent queued Cast B survives Worker #1 watchdog kill and boots on Worker #2',
      bootBOut === 'b.spell' && host.workerGen === 2, `${bootBOut} gen=${host.workerGen}`);

    // M-1: Release Worker #1's slow fetch -> host MUST drop it because workerGen changed!
    releaseSlowFetch?.();
    await new Promise((r) => setTimeout(r, 30));
    check('M-1: stale net_req from terminated Worker #1 is NEVER delivered to respawned Worker #2',
      deliveredToWorker.length === 0, JSON.stringify(deliveredToWorker));

    // M3: Overlapping 3-cast race -> older Cast 2 MUST be superseded by Cast 3!
    const p1 = host.boot('#! md\n1', 'c1.spell').then(() => 'c1', () => 'superseded');
    const p2 = host.boot('#! md\n2', 'c2.spell').then(() => 'c2', () => 'superseded');
    const p3 = host.boot('#! md\n3', 'c3.spell').then(() => 'c3', () => 'superseded');
    const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
    check('M3: 3-cast overlap supersedes older casts and completes newest Cast 3 cleanly',
      r1 === 'superseded' && r2 === 'superseded' && r3 === 'c3', JSON.stringify([r1, r2, r3]));

    // H3: Fail-closed when Worker fails outside `file://` (`allowInProcessFallback: false`)
    sandbox.Worker = class BrokenWorker { constructor() { throw new Error('CSP blocked Worker'); } };
    let failClosedErr = 'OK';
    try {
      await H.createHost({
        payload,
        canvas: new sandbox.OffscreenCanvas(640, 400),
        allowInProcessFallback: false,
      });
    } catch (e) { failClosedErr = String(e.message || e); }
    check('H3: createHost fails closed with E_WORKER_REQUIRED when Worker fails outside file://',
      failClosedErr.includes('E_WORKER_REQUIRED'), failClosedErr);
  } finally {
    sandbox.Worker = origWorker;
    sandbox.document = origDoc;
    URL.createObjectURL = origUrlCreate;
    URL.revokeObjectURL = origUrlRevoke;
    sandbox.fetch = origFetch;
    sandbox.BroadcastChannel = origBcast;
  }
}

// ---- 11. Topic-Scoped Cross-Tab Channel Isolation (`chan <topic>` in `#! sea` across two cores!) ----
{
  const bus = new Map();
  const makeBusCore = async (label) => {
    const inbox = [];
    const core = sandbox.__SPELL_CREATE_CORE__((ev) => {
      if (ev.type === 'chan_bcast') {
        const key = 'topic:' + (ev.topic || '');
        for (const fn of bus.get(key) || []) fn(ev.topic || '', ev.msg, label);
      }
    });
    const reg = (topic) => {
      const key = 'topic:' + topic;
      if (!bus.has(key)) bus.set(key, new Set());
      bus.get(key).add((t, msg, from) => { if (from !== label) inbox.push({ topic: t, msg }); });
    };
    await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });
    return { core, inbox, reg };
  };
  const tabA = await makeBusCore('A');
  const tabB = await makeBusCore('B');
  const tabOther = await makeBusCore('C');
  tabA.reg('jam'); tabB.reg('jam'); tabOther.reg('other');

  const senderSpell = `#! sea\nchan jam\nwindow a 640x400 "A" -> run_sender.spell [chan:jam]\n`;
  const receiverSpell = (topic) => `#! sea\nchan ${topic}\nwindow b 640x400 "B" -> run_recv.spell [chan:${topic}]\n`;
  const senderHelper = `(fn (ctx) (let ((ch (get (get ctx "pins") "chan"))) (ch "send" (list "HELLO_CROSS_TAB")) (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil) "lineage" (fn () (list "s")) "pins" (fn () (list "chan")) "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
  const recvHelper = `(fn (ctx) (let ((ch (get (get ctx "pins") "chan")) (s (get (get ctx "pins") "surface"))) (map "has-hook?" (fn (h) (= h "tick")) "hook!" (fn (h _a) (let ((ms (ch "poll" (list)))) (when (> (len ms) 0) (s "title" (list (str "GOT:" (nth ms 0))))))) "lineage" (fn () (list "r")) "pins" (fn () (list "chan")) "readers" (fn () (list)) "user_ops" (fn () (list)))))`;

  await tabB.core.handle({ cmd: 'boot', name: 'b.sea', source: receiverSpell('jam'), extraSpells: { 'run_recv.spell': '#! recv_m\n', 'recv_m.spell': recvHelper } });
  await tabOther.core.handle({ cmd: 'boot', name: 'c.sea', source: receiverSpell('other'), extraSpells: { 'run_recv.spell': '#! recv_m\n', 'recv_m.spell': recvHelper } });
  await tabA.core.handle({ cmd: 'boot', name: 'a.sea', source: senderSpell, extraSpells: { 'run_sender.spell': '#! sender_m\n', 'sender_m.spell': senderHelper } });

  const stepB = await tabB.core.handle({ cmd: 'step', doTick: true, bcastMsgs: tabB.inbox.splice(0) });
  const stepC = await tabOther.core.handle({ cmd: 'step', doTick: true, bcastMsgs: tabOther.inbox.splice(0) });
  const gotB = stepB.ops.find((o) => o.kind === 'surface_title' && o.title === 'GOT:HELLO_CROSS_TAB');
  const gotC = stepC.ops.find((o) => o.kind === 'surface_title' && o.title === 'GOT:HELLO_CROSS_TAB');
  check('Topic-scoped cross-tab channel delivers #! sea chan jam message from Tab A to Tab B (and NOT topic other!)',
    Boolean(gotB) && !gotC, JSON.stringify({ gotB, gotC }));
}

// ---- 12. WASM32 Orthogonal Multiplayer (`chan_send` + `chan_recv`) inside `#! c-kit` / `#! c-wasm` ----
{
  const eventsA = [];
  const eventsB = [];
  const coreA = sandbox.__SPELL_CREATE_CORE__((ev) => eventsA.push(ev));
  const coreB = sandbox.__SPELL_CREATE_CORE__((ev) => eventsB.push(ev));
  await coreA.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });
  await coreB.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

  // Tab A sends two messages on tick 1, then on key press fills outgoing queue past 16 to verify -1 cap
  const mpSrc = `#! c-kit
int sent_ok = 0; int qfull_ok = 0;
int rx_ok = 0; int clamp_ok = 0; int empty_ok = 0;
int tick(void) {
  if (sent_ok == 0) {
    int r1 = chan_send("pos:120,88");
    int r2 = chan_send("hello-world");
    if (r1 == 0 && r2 == 0) sent_ok = 1;
  }
  char b1[32]; char b2[6]; char b3[32];
  int n1 = chan_recv(b1, 32);
  if (n1 == 10 && b1[0] == 'p' && b1[9] == '8' && b1[10] == 0) rx_ok = 1;
  int n2 = chan_recv(b2, 6);
  if (n2 == 5 && b2[0] == 'h' && b2[4] == 'o' && b2[5] == 0) clamp_ok = 1;
  int n3 = chan_recv(b3, 32);
  if (rx_ok && n3 == -1) empty_ok = 1;
  return 0;
}
int on_key(int code) {
  if (code == 5) {
    int ok = 1;
    for (int i = 0; i < 16; i++) {
      if (chan_send("burst") != 0) ok = 0;
    }
    if (chan_send("overflow") == -1 && ok) qfull_ok = 1;
  }
  return 0;
}
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  px_set(0, 0, rgb(rx_ok ? 255 : 0, clamp_ok ? 255 : 0, empty_ok ? 255 : 0));
  px_set(1, 0, rgb(qfull_ok ? 255 : 0, sent_ok ? 255 : 0, 0));
  return 0;
}
`;
  await coreA.handle({ cmd: 'boot', name: 'mp_game.c.spell', source: mpSrc });
  await coreB.handle({ cmd: 'boot', name: 'mp_game.c.spell', source: mpSrc });
  check('c-wasm with chan pin emits chan_join on boot',
    eventsA.some((e) => e.type === 'chan_join') && eventsB.some((e) => e.type === 'chan_join'),
    JSON.stringify({ eventsA, eventsB }));

  eventsA.length = 0;
  await coreA.handle({ cmd: 'step', doTick: true });
  const sentMsgs = eventsA.filter((e) => e.type === 'chan_bcast').map((e) => e.msg);
  check('WASM32 chan_send broadcasts exact queued messages via chan pin',
    sentMsgs.length === 2 && sentMsgs[0] === 'pos:120,88' && sentMsgs[1] === 'hello-world',
    JSON.stringify(sentMsgs));

  // Deliver Tab A's messages into Tab B and verify FIFO recv, cap clamping (cap=6 -> len=5+NUL), and -1 when empty
  const stepB = await coreB.handle({
    cmd: 'step', doTick: true,
    bcastMsgs: sentMsgs.map((msg) => ({ topic: '', msg })),
  });
  const fbB = new Uint8ClampedArray(stepB.frames.find((f) => f.sid === 's0').buf);
  check('WASM32 chan_recv pops FIFO, clamps to cap-1 + NUL, and returns -1 on empty queue',
    fbB[0] === 255 && fbB[1] === 255 && fbB[2] === 255,
    `px0=${fbB[0]},${fbB[1]},${fbB[2]}`);

  // Overflow check: 16 sends return 0, 17th returns -1
  eventsA.length = 0;
  await coreA.handle({ cmd: 'key', key: 'space', action: 'down', text: ' ' });
  const stepA2 = await coreA.handle({ cmd: 'step', doTick: false });
  const fbA2 = new Uint8ClampedArray(stepA2.frames.find((f) => f.sid === 's0').buf);
  const burstSent = eventsA.filter((e) => e.type === 'chan_bcast');
  check('WASM32 chan_send enforces 16-msg queue cap (returns -1 when full) and drains all 16',
    fbA2[4] === 255 && fbA2[5] === 255 && burstSent.length === 16,
    `px1=${fbA2[4]},${fbA2[5]} burst=${burstSent.length}`);

  // Absent chan pin gracefully returns -1 for both chan_send and chan_recv (no crash!)
  const soloSea = `#! sea\nwindow solo 320x200 "Solo" -> solo_ch.c.spell [compute]\n`;
  const soloC = `#! c-kit
int frame_w(void) { return 320; }
int frame_h(void) { return 200; }
int ok = 0;
int init(void) {
  char b[16];
  if (chan_send("nope") == -1 && chan_recv(b, 16) == -1) ok = 1;
  return 0;
}
int render(int t) {
  px_set(0, 0, ok ? rgb(0, 240, 80) : rgb(240, 0, 0));
  return 0;
}
`;
  const soloBoot = await coreA.handle({
    cmd: 'boot', name: 'solo.sea', source: soloSea,
    extraSpells: { 'solo_ch.c.spell': soloC },
  });
  const soloStep = await coreA.handle({ cmd: 'step', doTick: true });
  const soloFrame = soloStep.frames.find((f) => f.sid !== 's0') || soloBoot.frames.find((f) => f.sid !== 's0');
  const spx = soloFrame ? new Uint8ClampedArray(soloFrame.buf) : null;
  check('WASM32 chan_send/chan_recv return -1 gracefully when chan pin is absent',
    Boolean(spx && spx[0] === 0 && spx[1] === 240 && spx[2] === 80),
    spx ? `rgb=${spx[0]},${spx[1]},${spx[2]}` : 'no sub-surface frame');
}

// ---- 13. Self-Bootstrapping Live Source Boot (`sys_boot_src`) across c-wasm -> harness -> worker -> runtime ----
{
  const core = sandbox.__SPELL_CREATE_CORE__(() => {});
  await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

  const bootSrcCart = `#! c-kit
int on_key(int code) {
  if (code == 1) sys_boot_src("#! c-kit\\nint render(int t){ clear_fb(rgb(1,2,3)); return 0; }\\n", "gen.c.spell");
  if (code == 2) sys_boot_src("#! md\\n# Default Name\\n", "");
  if (code == 3) sys_boot_src("#! md\\n# Null Name\\n", (const char *)0);
  if (code == 4) sys_boot_src("not-a-valid-spell", "bad.spell");
  if (code == 5) sys_boot_src("#! md\\n# Clean\\n", "../evil/sub.spell");
  return 0;
}
int render(int t) { clear_fb(rgb(8, 10, 14)); return 0; }
`;
  await core.handle({ cmd: 'boot', name: 'ide.c.spell', source: bootSrcCart });

  const k1 = await core.handle({ cmd: 'key', key: 'up', action: 'down', text: '' });
  const op1 = k1.ops.find((o) => o.kind === 'surface_boot_src');
  check('sys_boot_src emits surface_boot_src op with exact multi-line source & name',
    Boolean(op1 && op1.name === 'gen.c.spell' && op1.source === '#! c-kit\nint render(int t){ clear_fb(rgb(1,2,3)); return 0; }\n'),
    JSON.stringify(op1));

  const k2 = await core.handle({ cmd: 'key', key: 'down', action: 'down', text: '' });
  const op2 = k2.ops.find((o) => o.kind === 'surface_boot_src');
  check('sys_boot_src with empty name defaults to sketch.spell',
    Boolean(op2 && op2.name === 'sketch.spell' && op2.source === '#! md\n# Default Name\n'),
    JSON.stringify(op2));

  const k3 = await core.handle({ cmd: 'key', key: 'left', action: 'down', text: '' });
  const op3 = k3.ops.find((o) => o.kind === 'surface_boot_src');
  check('sys_boot_src with NULL name defaults to sketch.spell',
    Boolean(op3 && op3.name === 'sketch.spell' && op3.source === '#! md\n# Null Name\n'),
    JSON.stringify(op3));

  const k4 = await core.handle({ cmd: 'key', key: 'right', action: 'down', text: '' });
  check('sys_boot_src without #! header is rejected (emits zero surface_boot_src ops)',
    !k4.ops.some((o) => o.kind === 'surface_boot_src'),
    JSON.stringify(k4.ops));

  const k5 = await core.handle({ cmd: 'key', key: 'space', action: 'down', text: ' ' });
  const op5 = k5.ops.find((o) => o.kind === 'surface_boot_src');
  check('sys_boot_src sanitizes path separators & .. from name',
    Boolean(op5 && !op5.name.includes('/') && !op5.name.includes('..') && op5.name.includes('sub.spell')),
    JSON.stringify(op5));

  // Verify createHost onBootSrc callback (deferred via setTimeout) & defaultChanTopic BroadcastChannel isolation
  const origWorker = sandbox.Worker;
  const origDoc = sandbox.document;
  const origUrlCreate = URL.createObjectURL;
  const origUrlRevoke = URL.revokeObjectURL;
  const origBcast = sandbox.BroadcastChannel;
  try {
    const bcastBus = new Map();
    sandbox.BroadcastChannel = class FakeBC {
      constructor(name) {
        this.name = name;
        this.onmessage = null;
        if (!bcastBus.has(name)) bcastBus.set(name, new Set());
        bcastBus.get(name).add(this);
      }
      postMessage(data) {
        for (const peer of bcastBus.get(this.name) || []) {
          if (peer !== this) peer.onmessage?.({ data });
        }
      }
      close() { bcastBus.get(this.name)?.delete(this); }
    };
    const receivedBootSrc = [];
    const seenBcasts = [];
    class BootSrcMockWorker {
      constructor() { this.onmessage = null; }
      postMessage(msg) {
        if (msg.cmd === 'init') {
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { runtime: 'wasm32', ops: [], frames: [], beeps: [] } } }), 1);
        } else if (msg.cmd === 'step') {
          if (Array.isArray(msg.bcastMsgs)) for (const m of msg.bcastMsgs) seenBcasts.push(m);
          setTimeout(() => this.onmessage?.({
            data: {
              id: msg.id, ok: true,
              result: {
                ok: true,
                ops: [{ kind: 'surface_boot_src', sid: 's0', source: '#! c-kit\nint render(int t){return 0;}\n', name: 'live.c.spell' }],
                frames: [], beeps: [],
              },
            },
          }), 1);
        } else {
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { meta: {}, ops: [], frames: [], beeps: [] } } }), 1);
        }
      }
      terminate() {}
    }
    sandbox.Worker = BootSrcMockWorker;
    sandbox.document = { getElementById: () => ({ textContent: '' }), createElement: () => new sandbox.OffscreenCanvas(640, 400) };
    URL.createObjectURL = () => 'blob:mock';
    URL.revokeObjectURL = () => {};

    const h1 = await H.createHost({
      payload,
      canvas: new sandbox.OffscreenCanvas(640, 400),
      channelTopic: 'test-app-chan',
      onBootSrc(src, name) { receivedBootSrc.push({ src, name }); },
    });
    const h2 = await H.createHost({
      payload,
      canvas: new sandbox.OffscreenCanvas(640, 400),
      channelTopic: 'test-app-chan',
    });
    h1.setDefaultChanTopic('app:aaaa');
    h2.setDefaultChanTopic('app:aaaa');
    // Broadcast on test-app-chan:app:aaaa -> h2 receives it on localTopic ''!
    const peers = Array.from(bcastBus.get('test-app-chan:app:aaaa') || []);
    check('setDefaultChanTopic scopes BroadcastChannel wireName to channelTopic:app:<sha>',
      peers.length === 2, `peers=${peers.length}`);
    peers[0].postMessage('PING_APP');
    await h1.step(false);
    await h2.step(false);
    await new Promise((r) => setTimeout(r, 15));
    check('createHost onBootSrc invokes callback asynchronously with exact source & name',
      receivedBootSrc.length === 1 && receivedBootSrc[0].name === 'live.c.spell' && receivedBootSrc[0].src.startsWith('#! c-kit'),
      JSON.stringify(receivedBootSrc));
    check('BroadcastChannel scoped by setDefaultChanTopic delivers to matching app peer on localTopic ""',
      seenBcasts.some((m) => m.topic === '' && m.msg === 'PING_APP'),
      JSON.stringify(seenBcasts));
  } finally {
    sandbox.Worker = origWorker;
    sandbox.document = origDoc;
    URL.createObjectURL = origUrlCreate;
    URL.revokeObjectURL = origUrlRevoke;
    sandbox.BroadcastChannel = origBcast;
  }
}

// ---- 14. Studio-Grade Multi-Waveform WebAudio (`snd_play` + `snd_beep` compat + `createAudio()`) ----
{
  const core = sandbox.__SPELL_CREATE_CORE__(() => {});
  await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

  const synthCart = `#! c-kit
int fired = 0;
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  if (fired == 0) {
    fired = 1;
    snd_play(220, 120, 0, 80);
    snd_play(440, 150, 1, 70);
    snd_play(660, 180, 2, 60);
    snd_play(880, 200, 3, 90);
    snd_play(120, 90, 4, 100);
    snd_play(1200, 80, 4, 85);
    snd_play(5000, 40, 4, 75);
    snd_beep(330, 50);
    snd_play(440, 2500, 99, 250);
  }
  return 0;
}
`;
  const sBoot = await core.handle({ cmd: 'boot', name: 'synth.c.spell', source: synthCart });
  const expectedBeeps = [
    [220, 120, 0, 80],
    [440, 150, 1, 70],
    [660, 180, 2, 60],
    [880, 200, 3, 90],
    [120, 90, 4, 100],
    [1200, 80, 4, 85],
    [5000, 40, 4, 75],
    [330, 50, 0, 50],
    [440, 1000, 0, 100],
  ];
  check('snd_play drains all 5 waveforms, snd_beep compat, and clamped bounds as [hz, ms, wave, vol]',
    JSON.stringify(sBoot.beeps) === JSON.stringify(expectedBeeps),
    JSON.stringify(sBoot.beeps));

  // Verify H.createAudio() synthesizes all 5 waveforms, filter tuning for noise, and click-free envelope
  const origAudioCtx = sandbox.AudioContext;
  try {
    const oscs = [];
    const bufSrcs = [];
    const filters = [];
    const gains = [];
    let buffersCreated = 0;
    sandbox.AudioContext = class MockAudioContext {
      constructor() {
        this.state = 'running';
        this.currentTime = 1.0;
        this.sampleRate = 44100;
        this.destination = { dest: true };
      }
      resume() {}
      createGain() {
        const g = {
          gain: {
            value: 0,
            ops: [],
            setValueAtTime(v, t) { this.ops.push(['set', v, t]); },
            linearRampToValueAtTime(v, t) { this.ops.push(['lin', v, t]); },
            exponentialRampToValueAtTime(v, t) { this.ops.push(['exp', v, t]); },
          },
          connect() {},
        };
        gains.push(g);
        return g;
      }
      createOscillator() {
        const o = {
          type: 'sine',
          frequency: { value: 0, setValueAtTime(v) { this.value = v; } },
          started: null,
          stopped: null,
          connect() {},
          start(t) { this.started = t; },
          stop(t) { this.stopped = t; },
        };
        oscs.push(o);
        return o;
      }
      createBuffer(ch, len, sr) {
        buffersCreated++;
        const data = new Float32Array(len);
        return { sampleRate: sr, getChannelData: () => data };
      }
      createBufferSource() {
        const s = { buffer: null, loop: false, started: null, stopped: null, connect() {}, start(t) { this.started = t; }, stop(t) { this.stopped = t; } };
        bufSrcs.push(s);
        return s;
      }
      createBiquadFilter() {
        const f = { type: 'lowpass', frequency: { value: 0 }, Q: { value: 1 }, connect() {} };
        filters.push(f);
        return f;
      }
    };
    const audio = H.createAudio();
    audio.play(330, 50); // legacy 2-arg compat -> square @ vol 50
    audio.play(440, 100, 1, 80); // sine
    audio.play(550, 100, 2, 60); // triangle
    audio.play(660, 100, 3, 90); // sawtooth
    audio.play(100, 80, 4, 100); // noise lowpass kick
    audio.play(1100, 80, 4, 80); // noise bandpass snare
    audio.play(5000, 40, 4, 70); // noise highpass hi-hat

    check('createAudio maps wave 0..3 & legacy 2-arg call to square/sine/triangle/sawtooth oscillators',
      oscs.length === 4 &&
      oscs[0].type === 'square' && oscs[0].frequency.value === 330 &&
      oscs[1].type === 'sine' && oscs[1].frequency.value === 440 &&
      oscs[2].type === 'triangle' && oscs[2].frequency.value === 550 &&
      oscs[3].type === 'sawtooth' && oscs[3].frequency.value === 660,
      JSON.stringify(oscs.map((o) => [o.type, o.frequency.value])));
    check('createAudio synthesizes wave=4 noise with cached AudioBuffer & lowpass/bandpass/highpass BiquadFilter',
      buffersCreated === 1 && bufSrcs.length === 3 && filters.length === 3 &&
      filters[0].type === 'lowpass' && filters[0].frequency.value === 100 &&
      filters[1].type === 'bandpass' && filters[1].frequency.value === 1100 &&
      filters[2].type === 'highpass' && filters[2].frequency.value === 5000,
      JSON.stringify({ buffersCreated, filters: filters.map((f) => [f.type, f.frequency.value]) }));
    check('createAudio applies smooth 3ms attack + exponential release envelope scaled by vol',
      gains.length === 7 &&
      gains[0].gain.ops.length === 3 &&
      gains[0].gain.ops[0][0] === 'set' &&
      gains[0].gain.ops[1][0] === 'lin' && Math.abs((gains[0].gain.ops[1][2] - 1.0) - 0.003) < 1e-6 &&
      gains[0].gain.ops[2][0] === 'exp' &&
      gains[3].gain.ops[1][1] > gains[0].gain.ops[1][1],
      JSON.stringify(gains[0].gain.ops));
  } finally {
    sandbox.AudioContext = origAudioCtx;
  }
}

// ---- 15. Crisp 2026 Typography (Descenders g/j/p/q/y) & 2D Polish (`fill_grad_v`, `fill_round_rect`, `draw_text_center`) ----
{
  const core = sandbox.__SPELL_CREATE_CORE__(() => {});
  await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

  const gfxCart = `#! c-kit
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  fill_grad_v(10, 10, 20, 101, rgb(0, 0, 0), rgb(200, 100, 50));
  fill_grad_v(-4, -4, 10, 11, rgb(0, 0, 0), rgb(100, 100, 100));
  fill_round_rect(100, 10, 40, 30, 6, rgb(40, 200, 240));
  fill_round_rect(160, 10, 10, 10, 0, rgb(255, 0, 255));
  draw_text_center(320, 20, "AB", rgb(255, 255, 255), 1);
  draw_text(10, 200, "gjpqyo", rgb(255, 255, 255), 1);
  draw_char(100, 200, 'g', rgb(255, 255, 255), 2);
  return 0;
}
`;
  const gBoot = await core.handle({ cmd: 'boot', name: 'gfx2d.c.spell', source: gfxCart });
  const gFrame = gBoot.frames.find((f) => f.sid === 's0');
  const px = new Uint8ClampedArray(gFrame.buf);
  const at = (x, y) => {
    const i = (y * gFrame.w + x) * 4;
    return [px[i], px[i + 1], px[i + 2]];
  };
  const litInBox = (x0, y0, w, h) => {
    let n = 0;
    for (let y = y0; y < y0 + h; y++) {
      for (let x = x0; x < x0 + w; x++) {
        const [r, g, b] = at(x, y);
        if (r > 0 || g > 0 || b > 0) n++;
      }
    }
    return n;
  };

  check('fill_grad_v renders exact top, midpoint, bottom, and clipped offscreen RGB interpolation',
    at(10, 10).join(',') === '0,0,0' &&
    at(10, 60).join(',') === '100,50,25' &&
    at(10, 110).join(',') === '200,100,50' &&
    at(0, 0).join(',') === '40,40,40',
    JSON.stringify({ top: at(10, 10), mid: at(10, 60), bot: at(10, 110), clip00: at(0, 0) }));

  check('fill_round_rect rounds all 4 corners symmetrically, fills center, and handles r<=0 solidly',
    at(100, 10).join(',') === '0,0,0' &&
    at(139, 10).join(',') === '0,0,0' &&
    at(100, 39).join(',') === '0,0,0' &&
    at(139, 39).join(',') === '0,0,0' &&
    at(120, 10).join(',') === '40,200,240' &&
    at(120, 25).join(',') === '40,200,240' &&
    at(160, 10).join(',') === '255,0,255',
    JSON.stringify({ tl: at(100, 10), tr: at(139, 10), midTop: at(120, 10), center: at(120, 25), r0: at(160, 10) }));

  check('draw_text_center horizontally centers "AB" around cx=320 (x=314..324)',
    litInBox(314, 20, 11, 7) > 10 && litInBox(300, 20, 10, 7) === 0 && litInBox(328, 20, 10, 7) === 0,
    JSON.stringify({ center: litInBox(314, 20, 11, 7), left: litInBox(300, 20, 10, 7), right: litInBox(328, 20, 10, 7) }));

  // Check each descender glyph ('g','j','p','q','y') at x = 10 + i*6, y = 200 vs baseline 'o' at i = 5
  const descChars = ['g', 'j', 'p', 'q', 'y'];
  for (let i = 0; i < descChars.length; i++) {
    const ch = descChars[i];
    const gx = 10 + i * 6;
    const belowBaseline = litInBox(gx, 207, 5, 2);
    const inXHeight = litInBox(gx, 202, 5, 5);
    check(`c-kit descender '${ch}' renders cleanly below baseline (y+7..y+8) with aligned x-height`,
      belowBaseline >= 2 && inXHeight >= 4,
      `ch=${ch} xHeight=${inXHeight} belowBaseline=${belowBaseline}`);
  }
  // 'j' dot sits cleanly at y+0 (col 3), matching 'i', while 'g','p','q','y' have zero pixels in y+0..y+1
  check('c-kit descender j has crisp top dot at y+0 and g/p/q/y align top to x-height (y+2)',
    at(16 + 3, 200)[0] === 255 && litInBox(16, 201, 5, 1) === 0 &&
    litInBox(10, 200, 5, 2) === 0 && litInBox(22, 200, 5, 2) === 0 &&
    litInBox(28, 200, 5, 2) === 0 && litInBox(34, 200, 5, 2) === 0,
    JSON.stringify({ jDot: at(19, 200), gTop: litInBox(10, 200, 5, 2), pTop: litInBox(22, 200, 5, 2) }));
  // Non-descender 'o' at x = 40 stays strictly above y+7
  check('c-kit non-descender o stays strictly on baseline (0 pixels at y+7..y+8)',
    litInBox(40, 202, 5, 5) > 8 && litInBox(40, 207, 5, 2) === 0,
    `oX=${litInBox(40, 202, 5, 5)} oBelow=${litInBox(40, 207, 5, 2)}`);
  // Scaled descender 'g' at (100, 200) with scale=2 descends cleanly to y+14..y+17
  check('c-kit scaled descender g (scale=2) scales descender offset cleanly to y+14..y+17',
    litInBox(100, 200, 10, 4) === 0 && litInBox(100, 214, 10, 4) >= 12,
    `g2Top=${litInBox(100, 200, 10, 4)} g2Desc=${litInBox(100, 214, 10, 4)}`);

  // ---- 16. Per-boot krand() entropy (ckit_seed) & boot-time store sync (__last_err) ----
  const rngSpell = `#! c-kit
int r1 = 0; int r2 = 0;
int init(void) { r1 = krand(); r2 = krand(); return 0; }
int hud_val(void) { return (r1 << 15) ^ r2; }
int render(int t) { return 0; }
`;
  const rb1 = await core.handle({ cmd: 'boot', source: rngSpell, name: 'rng1.c.spell' });
  const v1 = (await core.handle({ cmd: 'step', doTick: false })).ops;
  const rb2 = await core.handle({ cmd: 'boot', source: rngSpell, name: 'rng2.c.spell' });
  const v2 = (await core.handle({ cmd: 'step', doTick: false })).ops;
  const hudTxt = (ops) => {
    for (const op of ops || []) {
      if (op.kind === 'surface_draw') {
        for (const c of op.cmds || []) if (c[0] === 'text') return String(c[3] || '');
      }
    }
    return '';
  };
  check('ckit_seed gives distinct per-boot krand() sequences for P2P peer IDs',
    Boolean(rb1.meta && rb2.meta) && hudTxt(v1) !== hudTxt(v2),
    `v1=${hudTxt(v1)} v2=${hudTxt(v2)}`);

  const errReadSpell = `#! c-kit
int found = 0;
int init(void) {
  char buf[64];
  int n = store_get("__last_err", buf, 64);
  if (n == 8 && buf[0] == 'E' && buf[1] == '_') found = 1;
  return 0;
}
int hud_val(void) { return found; }
int render(int t) { return 0; }
`;
  await core.handle({ cmd: 'boot', source: errReadSpell, name: 'err_read.c.spell', store: { __last_err: 'E_SYNTAX' } });
  const vErr = (await core.handle({ cmd: 'step', doTick: false })).ops;
  check('boot syncs updated msg.store into Worker so __last_err is readable in init()',
    hudTxt(vErr).includes('val=1'),
    `hud=${hudTxt(vErr)}`);

  // ---- 17. Pure-spell sys_back() & composable #! frame layer (zero host HTML chrome!) ----
  const backCart = `#! c-kit
int init(void) { sys_back(); return 0; }
int render(int t) { clear_fb(rgb(10, 12, 16)); return 0; }
`;
  const backRes = await core.handle({ cmd: 'boot', source: backCart, name: 'back_test.c.spell' });
  check('sys_back() in c-kit emits surface_back op cleanly',
    (backRes.ops || []).some((o) => o.kind === 'surface_back'),
    JSON.stringify(backRes.ops));

  const innerApp = `#! c-kit
int clicks = 0;
int render(int t) {
  clear_fb(rgb(12, 16, 22));
  if (mclicked) clicks++;
  return 0;
}
int hud_val(void) { return clicks; }
`;
  const innerSha = sandbox.SpellHost.sha256Str(innerApp);
  const framedInline = `#! frame\n${innerApp}`;
  const fBoot = await core.handle({ cmd: 'boot', source: framedInline, name: 'framed.c.spell' });
  const hasBackText = (fBoot.ops || []).some((o) =>
    o.kind === 'surface_draw' && (o.cmds || []).some((c) => c[0] === 'text' && String(c[3]).includes('BACK'))
  );
  check('#! frame wraps inline #! c-kit and draws pure-canvas <- BACK pill with 0 HTML chrome',
    hasBackText && Array.isArray(fBoot.meta?.lineage) && fBoot.meta.lineage[0] === 'frame.spell',
    JSON.stringify({ lineage: fBoot.meta?.lineage, hasBackText }));

  // Clicking the pure-canvas <- BACK pill (bottom-right: 640-78-8 = 554..632, 400-20-6 = 374..394) emits surface_back and consumes click
  const pillClick = await core.handle({ cmd: 'mouse', action: 'down', button: 1, x: 590, y: 384 });
  const afterPillStep = await core.handle({ cmd: 'step', doTick: false });
  check('#! frame clicking pure-canvas <- BACK pill emits surface_back without leaking click to child',
    (pillClick.ops || []).some((o) => o.kind === 'surface_back') && hudTxt(afterPillStep.ops).includes('val=0'),
    JSON.stringify({ pillOps: pillClick.ops, hud: hudTxt(afterPillStep.ops) }));

  // #! frame wrapping an immutable /c/<sha256> target via cas pin
  const casObj = { [innerSha]: innerApp };
  const framedCas = `#! frame\n/c/${innerSha}\n`;
  const fcBoot = await core.handle({ cmd: 'boot', source: framedCas, name: 'framed_cas.spell', cas: casObj });
  const fcBackText = (fcBoot.ops || []).some((o) =>
    o.kind === 'surface_draw' && (o.cmds || []).some((c) => c[0] === 'text' && String(c[3]).includes('BACK'))
  );
  check('#! frame wraps immutable /c/<sha256> Grimoire target via verified cas pin',
    fcBackText && Array.isArray(fcBoot.meta?.lineage) && fcBoot.meta.lineage.includes('c-kit.spell'),
    JSON.stringify({ lineage: fcBoot.meta?.lineage, fcBackText }));
}

// ---- 18. WASM32 Non-Blocking HTTP (`net_get`, `net_post`, `net_poll`) & Same-Origin Multics Policy ----
{
  const sha64 = 'a'.repeat(64);
  // 18a. `resolveNetRequestUrl` same-origin route allowlist & SSRF / cross-origin POST matrix
  for (const [label, baseHref, expectedBase] of [
    ['ces.pubcom.org', 'https://ces.pubcom.org/service/spell/', 'https://ces.pubcom.org/service/spell/'],
    ['localhost:4319', 'http://127.0.0.1:4319/', 'http://127.0.0.1:4319/'],
  ]) {
    const rSea = H.resolveNetRequestUrl('sea?latest=1', 'GET', { baseHref });
    const rAtlas = H.resolveNetRequestUrl('atlas', 'GET', { baseHref });
    const rBlob = H.resolveNetRequestUrl('blob/' + sha64, 'GET', { baseHref });
    const rPub = H.resolveNetRequestUrl('publish', 'POST', { baseHref });
    check(`resolveNetRequestUrl allows relative GET sea?latest=1 on ${label}`,
      Boolean(rSea && rSea.sameOrigin && rSea.url === expectedBase + 'sea?latest=1'), JSON.stringify(rSea));
    check(`resolveNetRequestUrl allows relative GET atlas on ${label}`,
      Boolean(rAtlas && rAtlas.sameOrigin && rAtlas.url === expectedBase + 'atlas'), JSON.stringify(rAtlas));
    check(`resolveNetRequestUrl allows relative GET blob/<64-hex> on ${label}`,
      Boolean(rBlob && rBlob.sameOrigin && rBlob.url === expectedBase + 'blob/' + sha64), JSON.stringify(rBlob));
    check(`resolveNetRequestUrl allows relative POST publish on ${label}`,
      Boolean(rPub && rPub.sameOrigin && rPub.url === expectedBase + 'publish'), JSON.stringify(rPub));
  }

  const cesBase = { baseHref: 'https://ces.pubcom.org/service/spell/' };
  const blockedNetCases = [
    ['/m/deadbeef/cast', 'GET', cesBase],
    ['m/deadbeef/cast', 'GET', cesBase],
    ['https://ces.pubcom.org/service/spell/m/deadbeef/cast', 'GET', cesBase],
    ['https://ces.pubcom.org/p/other/secret', 'GET', cesBase],
    ['../other', 'GET', cesBase],
    ['../etc', 'GET', cesBase],
    ['sea/../m/deadbeef/cast', 'GET', cesBase],
    ['//evil.com', 'GET', cesBase],
    ['http://169.254.169.254/', 'GET', { baseHref: 'http://127.0.0.1:4319/' }],
    ['http://127.0.0.1:9999/', 'GET', { baseHref: 'http://127.0.0.1:4319/' }],
    ['blob/not-hex64', 'GET', cesBase],
    ['sea?latest=1', 'POST', cesBase],
    ['https://raw.githubusercontent.com/fcecin/spell/main/README.md', 'POST', cesBase],
    ['https://ces.pubcom.org/service/spell/publish', 'POST', { baseHref: 'http://127.0.0.1:4319/' }],
    ['sea?latest=1', 'GET', { baseHref: 'file:///tmp/index.html' }],
    ['https://raw.githubusercontent.com/a/.\t./b', 'GET', cesBase],
    ['https://raw.githubusercontent.com/a\n/b', 'GET', cesBase],
    ['https://raw.githubusercontent.com/a\r/b', 'GET', cesBase],
    ['https://raw.githubusercontent.com/a\x00/b', 'GET', cesBase],
    ['https://raw.githubusercontent.com/a\x1f/b', 'GET', cesBase],
    ['https://raw.githubusercontent.com/a\x7f/b', 'GET', cesBase],
    ['sea\t?latest=1', 'GET', cesBase],
  ];
  for (const [u, m, o] of blockedNetCases) {
    check(`resolveNetRequestUrl blocks ${m} ${JSON.stringify(u)}`, H.resolveNetRequestUrl(u, m, o) === null);
  }
  const extRes = H.resolveNetRequestUrl('https://RAW.GITHUBUSERCONTENT.COM:443/fcecin/spell/main/README.md', 'GET', cesBase);
  check('resolveNetRequestUrl allows external allowlisted HTTPS GET and returns normalized resolved.href',
    extRes?.sameOrigin === false && extRes?.url === 'https://raw.githubusercontent.com/fcecin/spell/main/README.md',
    JSON.stringify(extRes));

  // 18b. Live WASM32 `net_get` + `net_post` + `net_poll` roundtrip, truncation, E_NET_DENIED & `chan_recv` isolation
  const netEvents = [];
  const core = sandbox.__SPELL_CREATE_CORE__((ev) => netEvents.push(ev));
  await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

  const netCart = `#! c-kit
int r_get = 0; int r_post = 0; int r_bad1 = 0; int r_bad2 = 0;
int ok_get = 0; int ok_post = 0; int ok_denied = 0; int ok_empty = 0; int ok_chan = 0; int chan_polluted = 0;
int init(void) {
  int st = -1; char tmp[16];
  if (net_poll(&st, tmp, 16) == 0) ok_empty = 1;
  r_get = net_get("sea?latest=1&limit=24");
  r_post = net_post("publish", "{\\"name\\":\\"hi.spell\\"}");
  r_bad1 = net_get("../etc");
  r_bad2 = net_post("https://ces.pubcom.org/service/spell/publish", "{}");
  return 0;
}
int tick(void) {
  int st = -1; char b1[10]; char b2[64];
  int id = net_poll(&st, b1, 10);
  if (id > 0) {
    if (id == r_get && st == 200 && b1[0] == '{' && b1[8] == 'u' && b1[9] == 0) ok_get = 1;
    else if (id == r_post && st == 200 && b1[0] == '{' && b1[1] == '"' && b1[2] == 'o') ok_post = 1;
    else if ((id == r_bad1 || id == r_bad2) && st == 0 && b1[0] == 'E' && b1[1] == '_' && b1[2] == 'N') ok_denied++;
  }
  int nch = chan_recv(b2, 64);
  if (nch >= 0) {
    if (nch == 7 && b2[0] == 'M' && b2[6] == 'G') ok_chan = 1;
    else chan_polluted = 1;
  }
  return 0;
}
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  px_set(0, 0, rgb((r_get == 1 && r_post == 2 && ok_empty) ? 255 : 0, ok_get ? 255 : 0, ok_post ? 255 : 0));
  px_set(1, 0, rgb((ok_denied == 2) ? 255 : 0, (ok_chan && !chan_polluted) ? 255 : 0, 0));
  return 0;
}
`;
  await core.handle({ cmd: 'boot', name: 'net_app.c.spell', source: netCart });
  const reqEvs = netEvents.filter((e) => e.type === 'net_req');
  check('WASM32 net_get & net_post emit exact net_req events (and block ../etc + cross-origin POST before host!)',
    reqEvs.length === 2 &&
    reqEvs[0].method === 'GET' && reqEvs[0].url === 'sea?latest=1&limit=24' &&
    reqEvs[1].method === 'POST' && reqEvs[1].url === 'publish' &&
    reqEvs[1].body === '{"name":"hi.spell"}' && reqEvs[1].hdrs['Content-Type'] === 'application/json',
    JSON.stringify(reqEvs));

  const ep = core.getEpoch();
  await core.handle({
    cmd: 'deliver_net', epoch: ep, replyCh: reqEvs[0].replyCh, rid: reqEvs[0].rid,
    url: reqEvs[0].url, status: 200, body: '{"ok":true,"items":[1,2,3]}', err: null,
  });
  await core.handle({
    cmd: 'deliver_net', epoch: ep, replyCh: reqEvs[1].replyCh, rid: reqEvs[1].rid,
    url: reqEvs[1].url, status: 200, body: '{"ok":true,"sha":"abcd"}', err: null,
  });

  // Step 4 ticks (2 denied + 2 delivered) plus 1 multiplayer chan message
  await core.handle({ cmd: 'step', doTick: true, bcastMsgs: [{ topic: '', msg: 'MP_PING' }] });
  await core.handle({ cmd: 'step', doTick: true });
  await core.handle({ cmd: 'step', doTick: true });
  const netFinal = await core.handle({ cmd: 'step', doTick: true });
  const nfb = new Uint8ClampedArray(netFinal.frames.find((f) => f.sid === 's0').buf);
  check('WASM32 net_poll matches rid, writes status, clamps body to cap-1 + NUL, surfaces E_NET_DENIED, and never pollutes chan_recv',
    nfb[0] === 255 && nfb[1] === 255 && nfb[2] === 255 && nfb[4] === 255 && nfb[5] === 255,
    `px0=${nfb[0]},${nfb[1]},${nfb[2]} px1=${nfb[4]},${nfb[5]}`);

  // 18c. Absent `net` pin returns -1 / 0 gracefully (no crash!)
  const noNetSea = `#! sea\nwindow nonet 320x200 "NoNet" -> nonet.c.spell [compute]\n`;
  const noNetC = `#! c-kit
int frame_w(void) { return 320; }
int frame_h(void) { return 200; }
int ok = 0;
int init(void) {
  int st = 99; char b[16];
  if (net_get("sea?latest=1") == -1 && net_post("publish", "{}") == -1 && net_poll(&st, b, 16) == 0 && st == 99) ok = 1;
  return 0;
}
int render(int t) { px_set(0, 0, ok ? rgb(0, 230, 90) : rgb(230, 0, 0)); return 0; }
`;
  const nnBoot = await core.handle({
    cmd: 'boot', name: 'nonet.sea', source: noNetSea, extraSpells: { 'nonet.c.spell': noNetC },
  });
  const nnStep = await core.handle({ cmd: 'step', doTick: true });
  const nnFrame = nnStep.frames.find((f) => f.sid !== 's0') || nnBoot.frames.find((f) => f.sid !== 's0');
  const nnPx = nnFrame ? new Uint8ClampedArray(nnFrame.buf) : null;
  check('WASM32 net_get/net_post/net_poll return -1/0 gracefully when net pin is absent',
    Boolean(nnPx && nnPx[0] === 0 && nnPx[1] === 230 && nnPx[2] === 90),
    nnPx ? `rgb=${nnPx[0]},${nnPx[1]},${nnPx[2]}` : 'no sub-surface frame');

  // 18d. Floor-tape shadowing of `cloud/net-url-allowed?` & `cloud/safe-rel-url?` CANNOT bypass closure-captured net policy!
  netEvents.length = 0;
  const shadowProbe = `(fn (ctx)
    (set! cloud/net-url-allowed? (fn (& _) true))
    (set! cloud/safe-rel-url? (fn (& _) true))
    (let ((np (get (get ctx "pins") "net"))
          (s  (get (get ctx "pins") "surface")))
      (let ((ich (np "new-inbox" (list))))
        (np "req" (list (map "method" "GET" "url" "../other" "reply" ich)))
        (np "req" (list (map "method" "GET" "url" "http://169.254.169.254/" "reply" ich)))
        (let ((ms (np "poll" (list ich 8))))
          (s "title" (list (str "DENIED=" (len ms) ":" (get (nth ms 0) "err" "")))))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "sh")) "pins" (fn () (list "net"))
             "readers" (fn () (list)) "user_ops" (fn () (list))))))`;
  const shRes = await core.handle({
    cmd: 'boot', name: 'shadow_net.spell', source: '#! shnet\n', extraSpells: { 'shnet.spell': shadowProbe },
  });
  const shTitle = shRes.ops.find((o) => o.kind === 'surface_title');
  check('cloud.shimu closure-captured net policy blocks ../other & 169.254.169.254 even when globals are shadowed',
    Boolean(shTitle && shTitle.title.includes('DENIED=2:') && shTitle.title.includes('E_NET_DENIED')) &&
    netEvents.filter((e) => e.type === 'net_req').length === 0,
    JSON.stringify({ shTitle, netEvents }));

  // 18e. Full JS Host `createHost` enforcement: `credentials: 'omit'`, same-origin route allowlist,
  //      POST /publish gesture + cooldown gates, concurrent cap <= 4, and 256 KiB response cap!
  const origWorker = sandbox.Worker;
  const origDoc = sandbox.document;
  const origUrlCreate = URL.createObjectURL;
  const origUrlRevoke = URL.revokeObjectURL;
  const origFetch = sandbox.fetch;
  const origLocation = sandbox.location;
  try {
    const fetchCalls = [];
    const delivered = [];
    const pendingFetches = [];
    let activeWorker = null;

    class NetPolicyMockWorker {
      constructor() { this.onmessage = null; activeWorker = this; }
      postMessage(msg) {
        if (msg.cmd === 'init') {
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { runtime: 'wasm32', ops: [], frames: [], beeps: [] } } }), 1);
        } else if (msg.cmd === 'deliver_net') {
          delivered.push({ rid: msg.rid, url: msg.url, status: msg.status, body: msg.body, err: msg.err });
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { ok: true, ops: [], frames: [], beeps: [] } } }), 1);
        } else {
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { ok: true, meta: {}, ops: [], frames: [], beeps: [] } } }), 1);
        }
      }
      terminate() {}
    }

    sandbox.Worker = NetPolicyMockWorker;
    sandbox.document = { getElementById: () => ({ textContent: '' }), createElement: () => new sandbox.OffscreenCanvas(640, 400) };
    sandbox.location = new URL('https://ces.pubcom.org/service/spell/?m=aaaaaaaaaaaaaaaaaaaaaaaa');
    URL.createObjectURL = () => 'blob:mock';
    URL.revokeObjectURL = () => {};

    let holdFetch = false;
    let oversizedResp = false;
    sandbox.fetch = (url, init) => {
      fetchCalls.push({ url: String(url), init });
      const makeResp = () => ({
        ok: true, status: 200,
        headers: { get: (k) => (k.toLowerCase() === 'content-length' && oversizedResp ? String(300000) : null) },
        body: null,
        arrayBuffer: async () => new TextEncoder().encode(oversizedResp ? 'x'.repeat(300000) : '{"ok":true}').buffer,
      });
      if (holdFetch) {
        return new Promise((resolve) => pendingFetches.push(() => resolve(makeResp())));
      }
      return Promise.resolve(makeResp());
    };

    const host = await H.createHost({
      payload,
      canvas: new sandbox.OffscreenCanvas(640, 400),
      netPostCooldownMs: 2500,
    });

    const emitNet = (rid, method, url, body = '') => {
      activeWorker.onmessage({
        data: { type: 'net_req', epoch: 1, rid, method, url, hdrs: {}, body, replyCh: 'ch1' },
      });
    };

    // Allowed same-origin GETs + rejected /m/*, ../other, cross-origin POST, and ungated POST /publish
    emitNet('r1', 'GET', 'sea?latest=1');
    emitNet('r2', 'GET', 'atlas');
    emitNet('r3', 'GET', 'blob/' + sha64);
    emitNet('r4', 'GET', '/m/deadbeef/cast');
    emitNet('r5', 'GET', 'm/deadbeef/cast');
    emitNet('r6', 'GET', '../other');
    emitNet('r7', 'POST', 'publish', '{"source":"#! md\\nhi"}'); // NO gesture yet!
    emitNet('r8', 'POST', 'https://raw.githubusercontent.com/fcecin/spell/main/README.md', '{}');
    await new Promise((r) => setTimeout(r, 40));

    const byRid = (id) => delivered.find((d) => d.rid === id);
    check('JS host allows GET sea?latest=1, atlas, blob/<64-hex> with credentials:omit & redirect:error',
      byRid('r1')?.status === 200 && byRid('r2')?.status === 200 && byRid('r3')?.status === 200 &&
      fetchCalls.length === 3 &&
      fetchCalls[0].url === 'https://ces.pubcom.org/service/spell/sea?latest=1' &&
      fetchCalls.every((c) => c.init.credentials === 'omit' && c.init.redirect === 'error'),
      JSON.stringify({ fetchCalls: fetchCalls.map((c) => ({ u: c.url, cred: c.init.credentials, redir: c.init.redirect })), delivered }));

    check('JS host rejects /m/deadbeef/cast, m/deadbeef/cast, ../other, ungated POST /publish & cross-origin POST with E_NET_DENIED',
      ['r4', 'r5', 'r6', 'r7', 'r8'].every((id) => byRid(id)?.status === 0 && String(byRid(id)?.err || '').includes('E_NET_DENIED')),
      JSON.stringify(['r4', 'r5', 'r6', 'r7', 'r8'].map(byRid)));

    // User gesture unlocks POST /publish with Content-Type: application/json, then cooldown blocks immediate spam!
    await host.sendMouse('down', 1, 20, 20);
    emitNet('r9', 'POST', 'publish', '{"source":"#! md\\n# OK"}');
    await new Promise((r) => setTimeout(r, 25));
    emitNet('r10', 'POST', 'publish', '{"source":"#! md\\n# SPAM"}');
    await new Promise((r) => setTimeout(r, 25));

    const postCall = fetchCalls[3];
    check('JS host allows POST /publish after user gesture (credentials:omit + application/json) and blocks immediate cooldown spam',
      byRid('r9')?.status === 200 &&
      postCall?.url === 'https://ces.pubcom.org/service/spell/publish' &&
      postCall?.init?.method === 'POST' &&
      postCall?.init?.credentials === 'omit' &&
      postCall?.init?.headers?.['Content-Type'] === 'application/json' &&
      byRid('r10')?.status === 0 && String(byRid('r10')?.err || '').includes('E_NET_DENIED'),
      JSON.stringify({ r9: byRid('r9'), r10: byRid('r10'), postCall }));

    // Concurrency cap <= 4 in-flight requests
    holdFetch = true;
    emitNet('c1', 'GET', 'sea?latest=1');
    emitNet('c2', 'GET', 'atlas');
    emitNet('c3', 'GET', 'blob/' + sha64);
    emitNet('c4', 'GET', 'sea?limit=4');
    emitNet('c5', 'GET', 'atlas?overflow=1');
    await new Promise((r) => setTimeout(r, 25));
    check('JS host caps concurrent in-flight net_req at 4 (5th fails closed with E_FUEL)',
      pendingFetches.length === 4 && byRid('c5')?.status === 0 && String(byRid('c5')?.err || '').includes('E_FUEL'),
      JSON.stringify({ inFlight: pendingFetches.length, c5: byRid('c5') }));
    while (pendingFetches.length) pendingFetches.shift()();
    holdFetch = false;
    await new Promise((r) => setTimeout(r, 30));

    // Response cap <= 256 KiB
    oversizedResp = true;
    emitNet('big1', 'GET', 'atlas');
    await new Promise((r) => setTimeout(r, 25));
    check('JS host enforces 256 KiB response body cap on net_req with E_FUEL',
      byRid('big1')?.status === 0 && String(byRid('big1')?.err || '').includes('E_FUEL'),
      JSON.stringify(byRid('big1')));
  } finally {
    sandbox.Worker = origWorker;
    sandbox.document = origDoc;
    sandbox.location = origLocation;
    URL.createObjectURL = origUrlCreate;
    URL.revokeObjectURL = origUrlRevoke;
    sandbox.fetch = origFetch;
  }
}

// ---- 19. Pack A & Pack B: 60 FPS Ping-Pong/Piggyback/Virgin-Boot & Watchdog-Bypass Caps ----
{
  // 19a. Virgin VM first-boot reuse increments vmEpoch and isolates subsequent boots (zero CAS leak!)
  const vCore = sandbox.__SPELL_CREATE_CORE__(() => {});
  await vCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });
  const epInit = vCore.getEpoch();
  const cast1Secret = '#! md\n# VIRGIN_FIRST_CAST_SECRET\n';
  const cast1Hash = WU.sha256Str(cast1Secret);
  const firstBoot = await vCore.handle({ cmd: 'boot', name: 'virgin1.md.spell', source: cast1Secret });
  const epBoot1 = vCore.getEpoch();
  check('Virgin VM first-boot reuse increments vmEpoch monotonically and paints cleanly',
    epBoot1 === epInit + 1 && firstBoot.frames.some((f) => f.sid === 's0'),
    `epInit=${epInit} epBoot1=${epBoot1} frames=${firstBoot.frames.length}`);
  const dropEp1 = await vCore.handle({
    cmd: 'deliver_net', epoch: epInit, replyCh: 'ch1', rid: 'stale1',
    url: 'https://raw.githubusercontent.com/x', status: 200, body: 'OLD', err: null,
  });
  check('deliver_net for pre-boot init epoch is dropped after virgin first boot', dropEp1.dropped === true);

  const probeCast2 = `(fn (ctx)
    (let ((res (get ctx "resolve")) (s (get (get ctx "pins") "surface")))
      (let ((st (try (do (res "/c/${cast1Hash}") "LEAKED") (catch e (to-str e)))))
        (s "title" (list st))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "p")) "pins" (fn () (list "cas"))
             "readers" (fn () (list)) "user_ops" (fn () (list))))))`;
  const boot2Res = await vCore.handle({
    cmd: 'boot', name: 'virgin2_probe.spell', source: '#! vp2\n',
    extraSpells: { 'vp2.spell': probeCast2 },
  });
  const epBoot2 = vCore.getEpoch();
  const vp2Title = boot2Res.ops.find((o) => o.kind === 'surface_title');
  check('Second boot after virgin first boot resets VM cleanly (vmEpoch increments & Cast 1 CAS is unreachable)',
    epBoot2 === epBoot1 + 1 && Boolean(vp2Title && vp2Title.title.includes('E_NOT_FOUND')),
    JSON.stringify({ epBoot1, epBoot2, vp2Title }));

  // 19b. outFrames coalescing (10 blits in 1 step -> 1 frame/sid with latest pixels) + recycleBuf reuse & resize
  const blitBombTongue = `(fn (ctx)
    (let ((pins (get ctx "pins")) (surf (get pins "surface")) (comp (get pins "compute")))
      (let ((bs (comp "compile-c" (list "int fb[256]; int get_fb(void){return (int)fb;} int paint(int v){ for(int i=0;i<256;i++) fb[i]=v; return 0; } int main(void){return 0;}"))))
        (let ((m (comp "compile" (list bs "bb.wasm"))))
          (let ((wid (get m "id")) (ptr (comp "call" (list (get m "id") "get_fb"))))
            (map "has-hook?" (fn (h) (= h "draw"))
                 "hook!" (fn (h _a)
                           (when (= h "draw")
                             (let ((i 1))
                               (while (<= i 10)
                                 (comp "call" (list wid "paint" (+ (- 16777216) (* i 20))))
                                 (surf "blit" (list wid ptr 16 16))
                                 (set! i (+ i 1))))))
                 "lineage" (fn () (list "bb")) "pins" (fn () (list "surface" "compute"))
                 "readers" (fn () (list)) "user_ops" (fn () (list))))))))`;
  const bbBoot = await vCore.handle({
    cmd: 'boot', name: 'bb.spell', source: '#! bb_m\n', extraSpells: { 'bb_m.spell': blitBombTongue },
  });
  check('outFrames coalesces 10 same-step s0 blits into 1 frame containing the latest blit pixels',
    bbBoot.frames.length === 1 && bbBoot.frames[0].sid === 's0' &&
    new Uint8ClampedArray(bbBoot.frames[0].buf)[0] === 200,
    JSON.stringify({ count: bbBoot.frames.length, r0: bbBoot.frames[0] ? new Uint8ClampedArray(bbBoot.frames[0].buf)[0] : -1 }));

  const firstBuf = bbBoot.frames[0].buf;
  const bbStepReuse = await vCore.handle({ cmd: 'step', doTick: false, recycleBuf: firstBuf });
  check('worker reuses transferred recycleBuf in-place when byteLength matches (0-alloc ping-pong)',
    bbStepReuse.frames.length === 1 && bbStepReuse.frames[0].buf === firstBuf &&
    new Uint8ClampedArray(bbStepReuse.frames[0].buf)[0] === 200,
    `sameBuf=${bbStepReuse.frames[0]?.buf === firstBuf}`);

  const wrongSizeBuf = new ArrayBuffer(64);
  const bbStepResize = await vCore.handle({ cmd: 'step', doTick: false, recycleBuf: wrongSizeBuf });
  check('worker ignores mismatched-size recycleBuf and allocates exact new frame cleanly',
    bbStepResize.frames.length === 1 && bbStepResize.frames[0].buf !== wrongSizeBuf &&
    bbStepResize.frames[0].buf.byteLength === 16 * 16 * 4,
    `len=${bbStepResize.frames[0]?.buf?.byteLength}`);

  // 19c. outOps (<= 64), surface_boot (<= 1), surface_draw cmds (<= 2048), and _beeps (<= 16) per-step caps
  const floodTongue = `(fn (ctx)
    (let ((pins (get ctx "pins")) (surf (get pins "surface")) (crt (get pins "crt")))
      (map "has-hook?" (fn (h) (or (= h "tick") (= h "draw")))
           "hook!" (fn (h _a)
                     (when (= h "draw")
                       (let ((i 0))
                         (while (< i 5) (surf "boot" (list (str "target_" i))) (set! i (+ i 1))))
                       (let ((cmds (list)) (j 0))
                         (while (< j 1000) (set! cmds (push cmds (list "pixel" 1 1 "#fff"))) (set! j (+ j 1)))
                         (surf "draw" (list cmds))
                         (surf "draw" (list cmds))
                         (surf "draw" (list cmds)))
                       (let ((k 0))
                         (while (< k 90) (surf "title" (list (str "T" k))) (set! k (+ k 1))))
                       (let ((b 0))
                         (while (< b 30) (crt "beep" (list 440 20 0 50)) (set! b (+ b 1))))))
           "lineage" (fn () (list "flood")) "pins" (fn () (list "surface" "crt"))
           "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
  const floodRes = await vCore.handle({
    cmd: 'boot', name: 'flood.spell', source: '#! flood_m\n', extraSpells: { 'flood_m.spell': floodTongue },
  });
  const bootOpsCount = floodRes.ops.filter((o) => o.kind === 'surface_boot' || o.kind === 'surface_boot_src').length;
  const totalDrawCmds = floodRes.ops
    .filter((o) => o.kind === 'surface_draw')
    .reduce((acc, o) => acc + (Array.isArray(o.cmds) ? o.cmds.length : 0), 0);
  check('worker enforces outOps <= 64, boot ops <= 1, total draw2d cmds <= 2048, and harness caps _beeps <= 16 per step',
    floodRes.ops.length <= 64 && bootOpsCount === 1 && totalDrawCmds === 2048 && floodRes.beeps.length === 16,
    JSON.stringify({ ops: floodRes.ops.length, bootOpsCount, totalDrawCmds, beeps: floodRes.beeps.length }));

  // 19d. step(doTick, [mx, my]) piggybacked mouse move + store_del + se_mask
  const piggyCart = `#! c-kit
int del_ok = 0;
int init(void) {
  store_put("tmp_k", "hello");
  store_del("tmp_k");
  char b[16];
  if (store_get("tmp_k", b, 16) == -1) del_ok = 1;
  return 0;
}
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  px_set(0, 0, rgb(iclamp(mx, 0, 255), iclamp(my, 0, 255), del_ok ? 255 : 0));
  return 0;
}
`;
  const piggyBoot = await vCore.handle({ cmd: 'boot', name: 'piggy.c.spell', source: piggyCart });
  check('tightened c-wasm store_put + store_del emits store_put & store_del via se_mask',
    piggyBoot.ops.some((o) => o.kind === 'store_put' && o.key === 'tmp_k') &&
    piggyBoot.ops.some((o) => o.kind === 'store_del' && o.key === 'tmp_k'),
    JSON.stringify(piggyBoot.ops));
  const piggyStep = await vCore.handle({ cmd: 'step', doTick: true, mouseMove: [123, 77] });
  const ppx = new Uint8ClampedArray(piggyStep.frames.find((f) => f.sid === 's0').buf);
  check('cmd=step piggybacked mouseMove=[123,77] updates c-kit mx/my before render in single RPC & store_del tombstone works',
    ppx[0] === 123 && ppx[1] === 77 && ppx[2] === 255,
    `rgb=${ppx[0]},${ppx[1]},${ppx[2]}`);

  // 19e. createAudio() caps concurrent active voices <= 16 and recovers once currentTime advances
  const origAudioCtx = sandbox.AudioContext;
  try {
    let fakeNow = 1.0;
    let oscCount = 0;
    sandbox.AudioContext = class VoiceCapAudioCtx {
      constructor() { this.state = 'running'; this.sampleRate = 44100; this.destination = {}; }
      get currentTime() { return fakeNow; }
      resume() {}
      createGain() { return { gain: { value: 0 }, connect() {} }; }
      createOscillator() {
        oscCount++;
        return { type: 'square', frequency: { value: 0 }, connect() {}, start() {}, stop() {} };
      }
    };
    const aud = H.createAudio();
    for (let i = 0; i < 25; i++) aud.play(440, 200, 0, 50);
    const capped = oscCount;
    fakeNow = 2.0; // past all 200 ms voices
    aud.play(880, 100, 0, 50);
    check('createAudio caps concurrent active voices at 16 and allows new voices once prior voices finish',
      capped === 16 && oscCount === 17,
      `capped=${capped} afterAdvance=${oscCount}`);
  } finally {
    sandbox.AudioContext = origAudioCtx;
  }

  // 19f. createHost: { alpha: false }, --crt-ar guard, recycleBuf transfer, draw2d clamps,
  //      piggybacked host.step(true, [mx,my]), joinedTopics cap/clear, and surface_boot cooldown!
  const origWorker = sandbox.Worker;
  const origDoc = sandbox.document;
  const origUrlCreate = URL.createObjectURL;
  const origUrlRevoke = URL.revokeObjectURL;
  const origWS = sandbox.WebSocket;
  const origImgData = sandbox.ImageData;
  const origRAF = sandbox.requestAnimationFrame;
  try {
    sandbox.ImageData = class FakeImageData {
      constructor(data, width, height) { this.data = data; this.width = width; this.height = height; }
    };
    const wsSent = [];
    sandbox.WebSocket = class FakeWS {
      constructor(url) {
        this.url = url;
        this.readyState = 1;
        this.onopen = null;
        this.onmessage = null;
        this.onclose = null;
        this.onerror = null;
        setTimeout(() => this.onopen?.(), 1);
      }
      send(txt) { wsSent.push(JSON.parse(txt)); }
      close() { this.readyState = 3; }
    };

    const postedMsgs = [];
    const postedXfers = [];
    let mockW = null;
    let nextStepOps = [];
    let nextStepFrames = [];
    class PerfDefenseMockWorker {
      constructor() { this.onmessage = null; mockW = this; }
      postMessage(msg, xfer) {
        postedMsgs.push(msg);
        postedXfers.push(xfer || null);
        if (msg.cmd === 'init') {
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { runtime: 'wasm32', ops: [], frames: [], beeps: [] } } }), 1);
        } else if (msg.cmd === 'step') {
          const ops = nextStepOps; nextStepOps = [];
          const frames = nextStepFrames; nextStepFrames = [];
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { ok: true, ops, frames, beeps: [] } } }), 1);
        } else {
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { ok: true, meta: {}, ops: [], frames: [], beeps: [] } } }), 1);
        }
      }
      terminate() {}
    }

    const ctxCalls = [];
    const drawLog = { fonts: [], texts: [], radii: [] };
    const arSetCalls = [];
    const fakeCanvas = {
      width: 640,
      height: 400,
      getContext(kind, opts) {
        ctxCalls.push([kind, opts]);
        return {
          fillStyle: '#000', strokeStyle: '#000', font: '', textBaseline: '',
          save() {}, restore() {}, fillRect() {}, strokeRect() {},
          beginPath() {}, moveTo() {}, lineTo() {}, fill() {}, stroke() {},
          putImageData() {},
          arc(_x, _y, r) { drawLog.radii.push(r); },
          fillText(txt) { drawLog.fonts.push(this.font); drawLog.texts.push(txt); },
        };
      },
    };
    const fakeCrtFrame = {
      style: { setProperty(k, v) { arSetCalls.push([k, v]); } },
      classList: { toggle() {} },
    };

    sandbox.Worker = PerfDefenseMockWorker;
    sandbox.document = { getElementById: () => ({ textContent: '' }), createElement: () => new sandbox.OffscreenCanvas(640, 400) };
    URL.createObjectURL = () => 'blob:mock';
    URL.revokeObjectURL = () => {};

    const bootRefs = [];
    const bootSrcs = [];
    const host = await H.createHost({
      payload,
      canvas: fakeCanvas,
      crtFrameEl: fakeCrtFrame,
      roomWsUrl: 'ws://127.0.0.1:1/ws',
      bootCooldownMs: 1000,
      onBootRef(ref) { bootRefs.push(ref); },
      onBootSrc(src, nm) { bootSrcs.push([src, nm]); },
    });
    await new Promise((r) => setTimeout(r, 10));

    check('createHost requests 2D root context with { alpha: false }',
      ctxCalls.length >= 1 && ctxCalls[0][0] === '2d' && ctxCalls[0][1] && ctxCalls[0][1].alpha === false,
      JSON.stringify(ctxCalls));

    // Frame 1 (640x400) + draw2d clamps + recycleBuf capture
    const s0Buf1 = new ArrayBuffer(640 * 400 * 4);
    nextStepFrames = [{ sid: 's0', w: 640, h: 400, buf: s0Buf1 }];
    nextStepOps = [{
      kind: 'surface_draw', sid: 's0',
      cmds: [
        ['text', 0, 0, 'A'.repeat(600), '#fff', 999, '8x8'],
        ['circle', 10, 10, 999999, '#fff', true],
      ],
    }];
    await host.step(true, [42, 84]);
    check('draw2dCommands clamps sc to [1..16] (px<=176), text to <=256 chars, and circle radius to <=2048',
      drawLog.texts.length === 1 && drawLog.texts[0].length === 256 &&
      drawLog.fonts[0].includes('176px') &&
      drawLog.radii.length === 1 && drawLog.radii[0] === 2048,
      JSON.stringify({ textLen: drawLog.texts[0]?.length, font: drawLog.fonts[0], r: drawLog.radii[0] }));
    const stepMsg1 = postedMsgs.find((m) => m.cmd === 'step');
    check('host.step(true, [42, 84]) piggybacks mouseMove=[42, 84] onto step RPC',
      Array.isArray(stepMsg1?.mouseMove) && stepMsg1.mouseMove[0] === 42 && stepMsg1.mouseMove[1] === 84,
      JSON.stringify(stepMsg1));

    // Frame 2 (same 640x400) -> transfers s0Buf1 back via recycleBuf AND skips redundant --crt-ar setProperty!
    const s0Buf2 = new ArrayBuffer(640 * 400 * 4);
    nextStepFrames = [{ sid: 's0', w: 640, h: 400, buf: s0Buf2 }];
    await host.step(true);
    const stepIdx2 = postedMsgs.map((m) => m.cmd).lastIndexOf('step');
    check('dispatchNextRpc transfers recycled s0 ArrayBuffer back via wire.recycleBuf + transferList',
      postedMsgs[stepIdx2]?.recycleBuf === s0Buf1 &&
      Array.isArray(postedXfers[stepIdx2]) && postedXfers[stepIdx2][0] === s0Buf1,
      `recycleMatch=${postedMsgs[stepIdx2]?.recycleBuf === s0Buf1} xfer=${Boolean(postedXfers[stepIdx2]?.length)}`);
    check('--crt-ar style.setProperty runs only when aspect ratio changes (1 call across 2 same-size frames)',
      arSetCalls.length === 1 && arSetCalls[0][0] === '--crt-ar',
      JSON.stringify(arSetCalls));

    // joinedTopics cap <= 4 and clear non-default topics on boot()
    wsSent.length = 0;
    host.setDefaultChanTopic('app:base');
    for (let i = 1; i <= 6; i++) {
      mockW.onmessage({ data: { type: 'chan_join', topic: 't' + i } });
    }
    const joinedBeforeBoot = wsSent.filter((m) => m.type === 'chan_join').map((m) => m.topic);
    check('joinedTopics caps total joined room topics at 4 (default + 3 extra; t4..t6 dropped)',
      joinedBeforeBoot.length === 4 && joinedBeforeBoot.includes('app:base') && !joinedBeforeBoot.includes('t4'),
      JSON.stringify(joinedBeforeBoot));

    wsSent.length = 0;
    await host.boot('#! md\nhi', 'clean_topics.spell');
    mockW.onmessage({ data: { type: 'chan_join', topic: 'fresh1' } });
    mockW.onmessage({ data: { type: 'chan_join', topic: 'fresh2' } });
    mockW.onmessage({ data: { type: 'chan_join', topic: 'fresh3' } });
    mockW.onmessage({ data: { type: 'chan_join', topic: 'fresh4' } });
    const joinedAfterBoot = wsSent.filter((m) => m.type === 'chan_join').map((m) => m.topic);
    check('boot() clears non-default joinedTopics while keeping defaultChanTopic and enforcing <= 4 cap',
      joinedAfterBoot.length === 3 && joinedAfterBoot.includes('fresh3') && !joinedAfterBoot.includes('fresh4'),
      JSON.stringify(joinedAfterBoot));

    // surface_boot / surface_boot_src un-gestured cooldown & user-gesture bypass
    nextStepOps = [{ kind: 'surface_boot', sid: 's0', ref: '/c/' + 'b'.repeat(64) }];
    await host.step(false); // 1st un-gestured boot -> allowed
    nextStepOps = [{ kind: 'surface_boot_src', sid: 's0', source: '#! md\n# spam\n', name: 'spam.spell' }];
    await host.step(false); // 2nd un-gestured boot within 1000 ms -> BLOCKED!
    await new Promise((r) => setTimeout(r, 10));
    check('surface_boot allows first un-gestured redirect and blocks rapid un-gestured boot-spam loop',
      bootRefs.length === 1 && bootSrcs.length === 0,
      JSON.stringify({ bootRefs: bootRefs.length, bootSrcs: bootSrcs.length }));

    await host.sendMouse('down', 1, 10, 10); // fresh user gesture (< 5000 ms)
    nextStepOps = [{ kind: 'surface_boot_src', sid: 's0', source: '#! md\n# ok\n', name: 'ok.spell' }];
    await host.step(false);
    await new Promise((r) => setTimeout(r, 10));
    check('recent user gesture (< 5000 ms) allows immediate surface_boot_src without waiting for cooldown',
      bootSrcs.length === 1 && bootSrcs[0][1] === 'ok.spell',
      JSON.stringify(bootSrcs));

    // createFixedLoop 16.5 ms beat-stutter guard (must fire every frame instead of dropping to 30 FPS)
    let rafCb = null;
    sandbox.requestAnimationFrame = (cb) => { rafCb = cb; return 1; };
    let loopSteps = 0;
    H.createFixedLoop({
      fps: 60,
      isActive: () => true,
      hasTickLoop: () => true,
      isDirty: () => false,
      onStep: () => { loopSteps++; },
    });
    let t = 100;
    rafCb(t); // seed lastNow
    for (let i = 0; i < 6; i++) {
      t += 16.5;
      rafCb(t);
      await new Promise((r) => setTimeout(r, 0));
    }
    check('createFixedLoop tolerance (+1.5 ms) locks 60 FPS on 16.5 ms rAF cadence (zero 30 FPS stutter)',
      loopSteps === 6,
      `loopSteps=${loopSteps}`);

    // And verify 120 Hz monitor (8.33 ms rAF) still steps at 60 Hz (3 steps across 6 rAF ticks)
    let steps120 = 0;
    H.createFixedLoop({
      fps: 60,
      isActive: () => true,
      hasTickLoop: () => true,
      isDirty: () => false,
      onStep: () => { steps120++; },
    });
    let t120 = 100;
    rafCb(t120);
    for (let i = 0; i < 6; i++) {
      t120 += 8.33;
      rafCb(t120);
      await new Promise((r) => setTimeout(r, 0));
    }
    check('createFixedLoop stays locked to 60 Hz on 120 Hz monitor (3 steps across 6 x 8.33 ms ticks)',
      steps120 === 3,
      `steps120=${steps120}`);
  } finally {
    sandbox.Worker = origWorker;
    sandbox.document = origDoc;
    URL.createObjectURL = origUrlCreate;
    URL.revokeObjectURL = origUrlRevoke;
    sandbox.WebSocket = origWS;
    sandbox.ImageData = origImgData;
    sandbox.requestAnimationFrame = origRAF;
  }
}

// ---- 20. Wave-2 §18: Alpha-Tag (1..7) Portal Compositor & `#! rio` OCap Layer ----
{
  const pxAt = (frame, x, y) => {
    const u8 = new Uint8ClampedArray(frame.buf);
    const o = (y * frame.w + x) * 4;
    return [u8[o], u8[o + 1], u8[o + 2], u8[o + 3]];
  };
  const countStrayPortalAlpha = (frame) => {
    const u8 = new Uint8ClampedArray(frame.buf);
    let leaks = 0;
    for (let i = 3; i < u8.length; i += 4) {
      if (u8[i] >= 1 && u8[i] <= 7) leaks++;
    }
    return leaks;
  };
  const storeOpVal = (res, key) => {
    const hits = (res.ops || []).filter((o) => o.kind === 'store_put' && o.key === key);
    return hits.length > 0 ? hits[hits.length - 1].val : null;
  };

  // 20a + 20b + 20d: Multi-window WASM (mandelbrot_hd) + auto-viewport c-kit + 2D draw2d (md & coral-room),
  //                  zero DOM tiles, Z-order occlusion, zero alpha 1..7 leak, untamperable Event Horizon
  //                  pin badges as final s0 surface_draw op & badge disappearance under full/partial occlusion,
  //                  plus headless draw2dSoftware (OffscreenCanvas undefined) vs OffscreenCanvas readback!
  const origOffscreen = sandbox.OffscreenCanvas;
  try {
    sandbox.OffscreenCanvas = undefined; // exercise headless pure-JS draw2dSoftware fallback!
    const rioCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await rioCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const desktopMulti = `#! rio
#! c-kit
int occlude_mode = 0;
int init(void) {
  win_spawn(1, "mandelbrot_hd.c.spell", 260, 180, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 260, 180, 1);
  win_spawn(2, "#! c-kit\\nint frame_w(void){return 0;}\\nint render(int t){clear_fb(rgb(20, 220, 90)); return 0;}\\n", 220, 160, WIN_CAP_COMPUTE);
  win_place(2, 160, 60, 220, 160, 1);
  win_spawn(3, "#! md\\n# RIO PAPER\\nHello portal world\\n", 240, 180, 0);
  win_place(3, 390, 200, 240, 180, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) occlude_mode = 1;       // 'r': fully occlude slot 1
  else if (c == 7) occlude_mode = 2;  // 'p': occlude ONLY top-right of slot 1
  else if (c == 8) occlude_mode = 3;  // 's': occlude ENTIRE top strip of slot 1 -> visMinX+4, visMinY+4 fallback!
  else if (c == 9) { win_kill(3); }   // 'g': kill slot 3
  return 0;
}
int render(int t) {
  clear_fb(rgb(12, 14, 20));
  if (occlude_mode == 0) {
    fill_rect(10, 10, 260, 180, win_portal(1));
    fill_rect(10, 0, 260, 10, rgb(32, 42, 60));
  } else if (occlude_mode == 1) {
    // Fully occlude slot 1 with opaque chrome!
    fill_rect(10, 10, 260, 180, rgb(40, 40, 50));
  } else if (occlude_mode == 2) {
    // Occlude ONLY top-right corner of slot 1 so host pin badge must fall back to top-left!
    fill_rect(10, 10, 260, 180, win_portal(1));
    fill_rect(150, 10, 120, 40, rgb(40, 40, 50));
  } else if (occlude_mode == 3) {
    // Occlude ENTIRE top 30px of slot 1 so host badge falls back to (visMinX+4, visMinY+4) = (14, 44)!
    fill_rect(10, 10, 260, 180, win_portal(1));
    fill_rect(10, 10, 260, 30, rgb(40, 40, 50));
  }
  if (win_stat(1) == WIN_ALIVE) {
    char b1[64];
    if (win_badge(1, b1, 64) > 0) store_put("s1_badge", b1);
  }
  store_put("s3_stat", win_stat(3) == WIN_EMPTY ? "EMPTY" : "LIVE");
  // Higher-Z slot 2 overlaps slot 1 at x=160..270, y=60..190!
  fill_rect(160, 60, 220, 160, win_portal(2));
  // Slot 3 (2D draw2d md paper)
  fill_rect(390, 200, 240, 180, win_portal(3));
  // Stray portal tag for empty slot 5 -> must sanitize to PORTAL_FALLBACK_U32 (16,18,22,255)!
  fill_rect(10, 350, 20, 20, win_portal(5));
  return 0;
}
`;
    const r0 = await rioCore.handle({ cmd: 'boot', name: 'rio_multi.c.spell', source: desktopMulti });
    const f0 = r0.frames.find((f) => f.sid === 's0');
    check('Wave-2 §18.1: #! rio emits ZERO surface_open/title/badge/close DOM ops and only s0 frame',
      Boolean(f0) && r0.frames.length === 1 &&
      !r0.ops.some((o) => o.kind === 'surface_open' || o.kind === 'surface_title' || o.kind === 'surface_badge' || o.kind === 'surface_close'),
      JSON.stringify({ frames: r0.frames.length, ops: r0.ops.map((o) => o.kind) }));

    // Verify slot 1 Mandelbrot painted varied non-black pixels in non-occluded area (20..140, 40..170)
    const mandelCols = new Set();
    for (let y = 30; y < 170; y += 5) {
      for (let x = 20; x < 145; x += 5) {
        const [r, g, b] = pxAt(f0, x, y);
        mandelCols.add(`${r},${g},${b}`);
      }
    }
    const overlapPx = pxAt(f0, 180, 100); // slot 2 (green) overlapping slot 1
    const mdBgPx = pxAt(f0, 410, 300);    // slot 3 md paper (#f5f1e6 = 245, 241, 230)
    const strayPx = pxAt(f0, 15, 355);    // empty slot 5 portal -> PORTAL_FALLBACK_U32 (16, 18, 22, 255)
    check('Wave-2 §18.1: simultaneous WASM (mandelbrot) + auto-vp c-kit + headless draw2d (md), Z-order occlusion & zero alpha 1..7 leak',
      mandelCols.size >= 8 &&
      overlapPx[0] === 20 && overlapPx[1] === 220 && overlapPx[2] === 90 && overlapPx[3] === 255 &&
      mdBgPx[0] === 245 && mdBgPx[1] === 241 && mdBgPx[2] === 230 && mdBgPx[3] === 255 &&
      strayPx[0] === 16 && strayPx[1] === 18 && strayPx[2] === 22 && strayPx[3] === 255 &&
      countStrayPortalAlpha(f0) === 0,
      JSON.stringify({ mandelUnique: mandelCols.size, overlapPx, mdBgPx, strayPx, strayLeaks: countStrayPortalAlpha(f0) }));

    // Verify md text actually rendered dark ink pixels in software draw2dSoftware!
    let mdDarkInk = 0;
    for (let y = 215; y < 270; y++) {
      for (let x = 395; x < 540; x++) {
        const [r, g, b] = pxAt(f0, x, y);
        if (r < 80 && g < 80 && b < 80) mdDarkInk++;
      }
    }
    check('Wave-2 §18.4: headless draw2dSoftware renders visible text glyph pixels for #! md without OffscreenCanvas',
      mdDarkInk > 20, `mdDarkInk=${mdDarkInk}`);

    // 20b: Untamperable host Event Horizon pin badge is VERY LAST op in outOps for s0
    const lastOp0 = r0.ops[r0.ops.length - 1];
    const badgeTexts0 = (lastOp0 && lastOp0.kind === 'surface_draw' && lastOp0.sid === 's0')
      ? lastOp0.cmds.filter((c) => c[0] === 'text')
      : [];
    check('Wave-2 §18.2: untamperable host Event Horizon pin badges emitted as VERY LAST s0 surface_draw op for all 3 visible slots',
      badgeTexts0.length === 3 &&
      badgeTexts0.some((c) => String(c[3]).includes('compute') && c[1] >= 10 && c[1] < 270) &&
      badgeTexts0.some((c) => String(c[3]).includes('compute') && c[1] >= 160 && c[1] < 380) &&
      badgeTexts0.some((c) => String(c[3]).includes('surface') && c[1] >= 390),
      JSON.stringify(badgeTexts0));

    // Full occlusion of slot 1 -> slot 1 badge disappears, slots 2 & 3 remain!
    await rioCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const rOccFull = await rioCore.handle({ cmd: 'step', doTick: false });
    const lastOpFull = rOccFull.ops[rOccFull.ops.length - 1];
    const badgeTextsFull = (lastOpFull && lastOpFull.kind === 'surface_draw')
      ? lastOpFull.cmds.filter((c) => c[0] === 'text')
      : [];
    check('Wave-2 §18.2: fully occluded slot 1 host Event Horizon badge disappears while visible slots 2 & 3 remain',
      badgeTextsFull.length === 2 && !badgeTextsFull.some((c) => c[1] < 160),
      JSON.stringify(badgeTextsFull));

    // Partial top-right occlusion of slot 1 -> slot 1 badge falls back to top-left inside 14px rail (x = cx + 4 + 5 = 19, y = cy + 2 = 12)!
    await rioCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' });
    const rOccTr = await rioCore.handle({ cmd: 'step', doTick: false });
    const lastOpTr = rOccTr.ops[rOccTr.ops.length - 1];
    const badgeTextsTr = (lastOpTr && lastOpTr.kind === 'surface_draw')
      ? lastOpTr.cmds.filter((c) => c[0] === 'text')
      : [];
    const slot1Fallback = badgeTextsTr.find((c) => c[1] < 120);
    check('Wave-2 §18.2: top-right occluded slot 1 host badge falls back cleanly to top-left inside 14px rail (cx+4, cy+2)',
      Boolean(slot1Fallback) && slot1Fallback[1] === 19 && slot1Fallback[2] === 12,
      JSON.stringify(badgeTextsTr));

    // Entire top 30px occluded -> badge falls back to (visMinX+4, visMinY+4) = (14, 44) -> text at (19, 46)!
    await rioCore.handle({ cmd: 'key', key: 's', action: 'down', text: 's' });
    const rOccTop = await rioCore.handle({ cmd: 'step', doTick: false });
    const lastOpTop = rOccTop.ops[rOccTop.ops.length - 1];
    const badgeTextsTop = (lastOpTop && lastOpTop.kind === 'surface_draw')
      ? lastOpTop.cmds.filter((c) => c[0] === 'text')
      : [];
    const slot1VisFb = badgeTextsTop.find((c) => c[1] < 120);
    check('Wave-2 §18.2: top-edge occluded slot 1 host badge falls back to (visMinX+4, visMinY+4) & win_badge matches host badge',
      Boolean(slot1VisFb) && slot1VisFb[1] === 19 && slot1VisFb[2] === 46 &&
      storeOpVal(rOccTop, 's1_badge') === '[compute, surface]',
      JSON.stringify({ badgeTextsTop, s1Badge: storeOpVal(rOccTop, 's1_badge') }));

    // win_kill(3) -> slot 3 transitions to WIN_EMPTY and stray win_portal(3) sanitizes with zero alpha leak!
    await rioCore.handle({ cmd: 'key', key: 'g', action: 'down', text: 'g' });
    const rKill3 = await rioCore.handle({ cmd: 'step', doTick: false });
    const fKill3 = rKill3.frames.find((f) => f.sid === 's0');
    const killedPx = pxAt(fKill3, 410, 300);
    check('Wave-2 §18.2: win_kill(3) frees slot cleanly (WIN_EMPTY) and portal rect sanitizes to fallback with 0 alpha leaks',
      storeOpVal(rKill3, 's3_stat') === 'EMPTY' &&
      killedPx[0] === 16 && killedPx[1] === 18 && killedPx[2] === 22 && killedPx[3] === 255 &&
      countStrayPortalAlpha(fKill3) === 0,
      JSON.stringify({ s3Stat: storeOpVal(rKill3, 's3_stat'), killedPx }));

    // 20d (extra): coral-room + tracker in headless draw2dSoftware AND OffscreenCanvas readback path
    const coralTrackerDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "#! coral-room\\n5 5 #ff6b9d\\n", 300, 200, 0);
  win_place(1, 10, 10, 300, 200, 1);
  win_spawn(2, "#! tracker\\nTITLE RIO BEAT\\nBPM 120\\nCH1 C4 . E4 .\\n", 300, 200, 0);
  win_place(2, 330, 10, 300, 200, 1);
  return 0;
}
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 300, 200, win_portal(1));
  fill_rect(330, 10, 300, 200, win_portal(2));
  return 0;
}
`;
    const rCT = await rioCore.handle({ cmd: 'boot', name: 'rio_2d_sw.c.spell', source: coralTrackerDesk });
    const fCT = rCT.frames.find((f) => f.sid === 's0');
    let foundCoralPink = false;
    for (let y = 10; y < 210 && !foundCoralPink; y++) {
      for (let x = 10; x < 310; x++) {
        const [r, g, b] = pxAt(fCT, x, y);
        if (r === 255 && g === 107 && b === 157) { foundCoralPink = true; break; }
      }
    }
    let foundTrackerGold = false;
    for (let y = 10; y < 60 && !foundTrackerGold; y++) {
      for (let x = 330; x < 620; x++) {
        const [r, g, b] = pxAt(fCT, x, y);
        if (r === 255 && g === 224 && b === 102) { foundTrackerGold = true; break; }
      }
    }
    check('Wave-2 §18.4: headless draw2dSoftware composites real #ff6b9d coral-room & #ffe066 tracker pixels',
      foundCoralPink && foundTrackerGold,
      JSON.stringify({ foundCoralPink, foundTrackerGold }));

    // Verify OffscreenCanvas path when OffscreenCanvas IS available (child row 0 sits cleanly below 14px rail at y=10+14=24)
    sandbox.OffscreenCanvas = origOffscreen;
    const rOff = await rioCore.handle({ cmd: 'boot', name: 'rio_2d_off.c.spell', source: coralTrackerDesk });
    const fOff = rOff.frames.find((f) => f.sid === 's0');
    const offPx0 = pxAt(fOff, 10, 24); // FakeOffscreenCanvas sets _buf[0]=77 on fillRect!
    check('Wave-2 §18.4: OffscreenCanvas embedded 2D path flushes via getImageData once on present/s0 blit',
      offPx0[0] === 77 && offPx0[3] === 255,
      JSON.stringify(offPx0));
  } finally {
    sandbox.OffscreenCanvas = origOffscreen;
  }

  // 20c: Luminance ramp dedup (`WIN_CAP_AMBER` alone AND under `#! amber-crt\n#! rio\n#! c-kit` — zero double-ramping!)
  {
    const rampCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await rampCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const whiteChild = '#! c-kit\\nint render(int t){clear_fb(rgb(255,255,255)); return 0;}\\n';
    const deskAmberChild = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "${whiteChild}", 200, 150, WIN_CAP_COMPUTE | WIN_CAP_AMBER);
  win_place(1, 20, 20, 200, 150, 1);
  win_spawn(2, "${whiteChild}", 200, 150, WIN_CAP_COMPUTE);
  win_place(2, 260, 20, 200, 150, 1);
  return 0;
}
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 200, 150, win_portal(1));
  fill_rect(260, 20, 200, 150, win_portal(2));
  return 0;
}
`;
    const rA1 = await rampCore.handle({ cmd: 'boot', name: 'amber_child.c.spell', source: deskAmberChild });
    const fA1 = rA1.frames.find((f) => f.sid === 's0');
    const pAmb1 = pxAt(fA1, 50, 50);   // WIN_CAP_AMBER -> exact P3 amber (12+243=255, 5+182=187, 0+32=32)
    const pNorm2 = pxAt(fA1, 300, 50); // normal child -> white (255, 255, 255)
    check('Wave-2 §18.3: WIN_CAP_AMBER applies single P3 amber ramp to child while sibling stays full color',
      pAmb1[0] === 255 && pAmb1[1] === 187 && pAmb1[2] === 32 &&
      pNorm2[0] === 255 && pNorm2[1] === 255 && pNorm2[2] === 255,
      JSON.stringify({ pAmb1, pNorm2 }));

    const rA2 = await rampCore.handle({ cmd: 'boot', name: 'amber_outer.c.spell', source: '#! amber-crt\n' + deskAmberChild });
    const fA2 = rA2.frames.find((f) => f.sid === 's0');
    const pOuter1 = pxAt(fA2, 50, 50);  // WIN_CAP_AMBER + outer amber-crt -> MUST stay exact (255, 187, 32), ZERO double-ramping!
    const pOuter2 = pxAt(fA2, 300, 50); // no WIN_CAP_AMBER + outer amber-crt -> exact (255, 187, 32)
    check('Wave-2 §18.3: #! amber-crt + #! rio + WIN_CAP_AMBER deduplicates luminance ramp (zero double-ramping!)',
      pOuter1[0] === 255 && pOuter1[1] === 187 && pOuter1[2] === 32 &&
      pOuter2[0] === 255 && pOuter2[1] === 187 && pOuter2[2] === 32,
      JSON.stringify({ pOuter1, pOuter2 }));
  }

  // 20e: Live resize + per-surface `viewport` + bijective `win_mouse` coordinates (<=640x400 AND >640x400!)
  {
    const rsCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await rsCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false, viewport: { w: 1280, h: 800 } });

    const resizeChild = [
      '#! c-kit',
      'int frame_w(void) { return 0; }',
      'int rs_cnt = 0; int last_cx = 0; int last_cy = 0; int clk = 0;',
      'int on_resize(int w, int h) { rs_cnt = rs_cnt + 1; return 0; }',
      'int render(int t) {',
      '  if (mclicked) { last_cx = mx; last_cy = my; clk = clk + 1; }',
      '  clear_fb(rgb(10, 20, 30));',
      '  px_set(0, 0, rgb(CK_W >> 2, CK_H >> 2, rs_cnt));',
      '  px_set(1, 0, rgb(last_cx & 255, last_cy & 255, ((last_cx >> 8) & 15) | (((last_cy >> 8) & 15) << 4)));',
      '  px_set(2, 0, rgb(clk, 0, 0));',
      '  return 0;',
      '}',
    ].join('\\n') + '\\n';

    const resizeDesk = `#! rio
#! c-kit
int frame_w(void) { return 800; }
int frame_h(void) { return 600; }
int w_cw = 320; int w_ch = 200;
int init(void) {
  win_spawn(1, "${resizeChild}", 320, 200, WIN_CAP_COMPUTE);
  win_place(1, 20, 20, 320, 200, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) { w_cw = 480; w_ch = 300; win_place(1, 20, 20, 480, 300, 1); }
  else if (c == 7) { w_cw = 720; w_ch = 440; win_place(1, 20, 20, 720, 440, 1); }
  else if (c == 8) { win_mouse(1, 1, 0, 0, 14); }
  else if (c == 9) { win_mouse(1, 1, 0, 123, 77 + 14); }
  else if (c == 10) { win_mouse(1, 1, 0, 479, 285 + 14); }
  else if (c == 11) { win_mouse(1, 1, 0, 701, 419 + 14); }
  else if (c == 12) { win_mouse(1, 1, 0, 50, 5); } // click inside 14px rail -> ignored!
  return 0;
}
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, w_cw, w_ch, win_portal(1));
  return 0;
}
`;
    const rInit = await rsCore.handle({ cmd: 'boot', name: 'rio_resize.c.spell', source: resizeDesk });
    const fInit = rInit.frames.find((f) => f.sid === 's0');
    const dim0 = pxAt(fInit, 20, 34); // child row 0 sits at y=20+14=34; (320>>2=80, (200-14)>>2=46, rs_cnt=0)
    check('Wave-2 §18.5: per-surface viewport initializes auto-vp child to exact 320x186 (minus 14px rail, not s0 1280x800)',
      dim0[0] === 80 && dim0[1] === 46 && dim0[2] === 0, JSON.stringify(dim0));

    // Live resize to 480x300 (child usable area = 480x286)
    await rsCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const rRes1 = await rsCore.handle({ cmd: 'step', doTick: false });
    const fRes1 = rRes1.frames.find((f) => f.sid === 's0');
    const dim1 = pxAt(fRes1, 20, 34); // (480>>2=120, 286>>2=71, rs_cnt=1)
    check('Wave-2 §18.5: win_place resize delivers on_resize and updates child CK_W/CK_H to 480x286',
      dim1[0] === 120 && dim1[1] === 71 && dim1[2] === 1, JSON.stringify(dim1));

    // Bijective win_mouse clicks at (0,0), (123,77), (479,285) below 14px rail on 480x300 portal + rail click ignored!
    const decodeClick = (fr) => {
      const p = pxAt(fr, 21, 34);
      return [p[0] | ((p[2] & 15) << 8), p[1] | (((p[2] >> 4) & 15) << 8), pxAt(fr, 22, 34)[0]];
    };
    await rsCore.handle({ cmd: 'key', key: 'a', action: 'down', text: 'a' }); // click in 14px rail (y=5) -> clk stays 0!
    const cRail = decodeClick((await rsCore.handle({ cmd: 'step', doTick: false })).frames.find((f) => f.sid === 's0'));
    await rsCore.handle({ cmd: 'key', key: 's', action: 'down', text: 's' });
    const c0 = decodeClick((await rsCore.handle({ cmd: 'step', doTick: false })).frames.find((f) => f.sid === 's0'));
    await rsCore.handle({ cmd: 'key', key: 'g', action: 'down', text: 'g' });
    const c1 = decodeClick((await rsCore.handle({ cmd: 'step', doTick: false })).frames.find((f) => f.sid === 's0'));
    await rsCore.handle({ cmd: 'key', key: 'c', action: 'down', text: 'c' });
    const c2 = decodeClick((await rsCore.handle({ cmd: 'step', doTick: false })).frames.find((f) => f.sid === 's0'));
    check('Wave-2 §18.5: bijective win_mouse ignores rail click (ly<14) & maps ly-14 cleanly to (0,0), (123,77), (479,285)',
      cRail[2] === 0 && c0[0] === 0 && c0[1] === 0 && c1[0] === 123 && c1[1] === 77 && c2[0] === 479 && c2[1] === 285 && c2[2] === 3,
      JSON.stringify({ cRail, c0, c1, c2 }));

    // HD resize (>640x400: 720x440 -> child 720x426) + exact 1:1 mouse click at (701, 419)!
    await rsCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' });
    const rRes2 = await rsCore.handle({ cmd: 'step', doTick: false });
    const dim2 = pxAt(rRes2.frames.find((f) => f.sid === 's0'), 20, 34);
    await rsCore.handle({ cmd: 'key', key: 'w', action: 'down', text: 'w' });
    const c3 = decodeClick((await rsCore.handle({ cmd: 'step', doTick: false })).frames.find((f) => f.sid === 's0'));
    check('Wave-2 §18.5: HD resize (720x426 > 640x400) + exact 1:1 win_mouse at (701, 419)',
      dim2[0] === 180 && dim2[1] === 106 && dim2[2] === 2 && c3[0] === 701 && c3[1] === 419,
      JSON.stringify({ dim2, c3 }));
  }

  // 20f: Child audio + `win_mute` + child `surf "mute"/"place"/"close"/"poll"/"sub"` rejected with `E_NO_PIN`
  {
    const audCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await audCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const noisyChild = '#! c-kit\\nint tick(void){ snd_play(660, 80, 1, 70); return 0; }\\nint render(int t){ clear_fb(rgb(30,30,30)); return 0; }\\n';
    const hostileChildTongue = `(fn (ctx)
      (let ((surf (get (get ctx "pins") "surface"))
            (results (list)))
        (for (op (list (list "mute" (list false))
                       (list "place" (list 0 0 100 100 true))
                       (list "close" (list))
                       (list "poll" (list))
                       (list "sub" (list (map)))))
          (let ((r (try (do (surf (nth op 0) (nth op 1)) "ALLOWED") (catch e (to-str e)))))
            (set! results (push results (str (nth op 0) ":" (if (str/contains? r "E_NO_PIN") "DENIED" r))))))
        (surf "title" (list (str/join results ",")))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "hc")) "pins" (fn () (list "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;

    const audioDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "${noisyChild}", 200, 150, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 200, 150, 1);
  win_spawn(2, "hostile_child.spell", 200, 150, 0);
  win_place(2, 230, 10, 200, 150, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) win_mute(1, 1);
  else if (c == 7) win_mute(1, 0);
  return 0;
}
int render(int t) {
  char tb[128];
  if (win_title(2, tb, 128) > 0) store_put("hostile_res", tb);
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 200, 150, win_portal(1));
  fill_rect(230, 10, 200, 150, win_portal(2));
  return 0;
}
`;
    const rBootA = await audCore.handle({
      cmd: 'boot', name: 'rio_audio.c.spell', source: audioDesk,
      extraSpells: { 'hostile_child.spell': '#! hc_m\n', 'hc_m.spell': hostileChildTongue },
    });
    const rUnmuted = await audCore.handle({ cmd: 'step', doTick: true });
    await audCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const rMuted = await audCore.handle({ cmd: 'step', doTick: true });
    await audCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' });
    const rUnmuted2 = await audCore.handle({ cmd: 'step', doTick: true });

    const hRes = storeOpVal(rUnmuted, 'hostile_res') || storeOpVal(rBootA, 'hostile_res') || '';
    check('Wave-2 §18.6: child audio emits beeps when unmuted, silences under win_mute(1,1), resumes under win_mute(1,0)',
      rUnmuted.beeps.some((b) => b[0] === 660 && b[1] === 80 && b[2] === 1 && b[3] === 70) &&
      rMuted.beeps.length === 0 &&
      rUnmuted2.beeps.some((b) => b[0] === 660),
      JSON.stringify({ unmuted: rUnmuted.beeps, muted: rMuted.beeps, resumed: rUnmuted2.beeps }));
    check('Wave-2 §18.6: child surface strictly attenuates mute/place/close/poll/sub with E_NO_PIN',
      hRes === 'mute:DENIED,place:DENIED,close:DENIED,poll:DENIED,sub:DENIED',
      JSON.stringify(hRes));
  }

  // 20g: Child `boot` / `boot_src` / `back` / `title` containment -> `win_poll_event` (zero hijack of `s0`!)
  {
    const evCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await evCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const targetRef = '/c/' + 'a'.repeat(64);
    const childSealedSrc = '#! md\n# Sealed From Child\n';
    const childSealedSha = WU.sha256Str(childSealedSrc);
    const childEvC = [
      '#! c-kit',
      'int step_n = 0;',
      'int tick(void) {',
      '  step_n = step_n + 1;',
      `  if (step_n == 1) sys_boot("${targetRef}");`,
      '  else if (step_n == 2) sys_boot_src("#! md\\n# Sealed From Child\\n", "child_note.spell");',
      '  else if (step_n == 3) sys_back();',
      '  return 0;',
      '}',
      'int render(int t) { clear_fb(rgb(15, 25, 35)); return 0; }',
    ].join('\n') + '\n';

    const evDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(childEvC)}, 240, 160, WIN_CAP_COMPUTE | WIN_CAP_CAS);
  win_place(1, 20, 20, 240, 160, 1);
  return 0;
}
int render(int t) {
  char buf[256];
  int k = win_poll_event(1, buf, 256);
  if (k == WIN_EV_BOOT) {
    if (buf[3] == 'a') store_put("ev_boot", buf);
    else {
      store_put("ev_boot_src", buf);
      win_spawn(2, buf, 240, 160, 0);
      win_place(2, 280, 20, 240, 160, 1);
    }
  } else if (k == WIN_EV_BACK) {
    store_put("ev_back", "BACK_OK");
  }
  if (win_stat(2) == WIN_ALIVE) {
    char t2[128];
    win_title(2, t2, 128);
    store_put("slot2_title", t2);
  }
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 240, 160, win_portal(1));
  if (win_stat(2) == WIN_ALIVE) fill_rect(280, 20, 240, 160, win_portal(2));
  return 0;
}
`;
    const rEv0 = await evCore.handle({ cmd: 'boot', name: 'rio_ev.c.spell', source: evDesk });
    const rEv1 = await evCore.handle({ cmd: 'step', doTick: true });
    const rEv2 = await evCore.handle({ cmd: 'step', doTick: true });
    const rEv3 = await evCore.handle({ cmd: 'step', doTick: true });
    const rEv4 = await evCore.handle({ cmd: 'step', doTick: true });
    const allEvOps = [...rEv0.ops, ...rEv1.ops, ...rEv2.ops, ...rEv3.ops, ...rEv4.ops];
    const noHijack = !allEvOps.some((o) => o.kind === 'surface_boot' || o.kind === 'surface_boot_src' || o.kind === 'surface_back' || o.kind === 'surface_title');
    const gotBoot = storeOpVal(rEv1, 'ev_boot') || storeOpVal(rEv2, 'ev_boot');
    const gotBootSrc = storeOpVal(rEv2, 'ev_boot_src') || storeOpVal(rEv3, 'ev_boot_src');
    const gotBack = storeOpVal(rEv3, 'ev_back') || storeOpVal(rEv4, 'ev_back');
    const gotSlot2Title = storeOpVal(rEv3, 'slot2_title') || storeOpVal(rEv4, 'slot2_title') || '';
    check('Wave-2 §18.7: child boot/boot_src/back/title contained from s0 (zero hijack) & surfaced via win_poll_event (boot_src sealed in CAS!)',
      noHijack &&
      gotBoot === targetRef &&
      gotBootSrc === '/c/' + childSealedSha &&
      gotBack === 'BACK_OK' &&
      gotSlot2Title.includes('Markdown Paper'),
      JSON.stringify({ noHijack, gotBoot, gotBootSrc, expectedSha: '/c/' + childSealedSha, gotBack, gotSlot2Title }));
  }

  // 20h: Inline `#!` source + async `blob/<sha>` fetch + transitive `#! /c/<parent>` + SHA-256 `E_INTEGRITY` tamper rejection
  //      + `runtime_src.js` `createHost({ fetchBlob })` canonical `blob/<64-hex>` routing & 256 KiB cap!
  {
    const asyncNetReqs = [];
    const netCore = sandbox.__SPELL_CREATE_CORE__((ev) => {
      if (ev && ev.type === 'net_req') asyncNetReqs.push(ev);
    });
    await netCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    // Transitive 2-hop remote spell: remoteChild -> `#! /c/<remoteLayerSha>` -> `#! c-kit`!
    const remoteLayerSrc = `(fn (ctx)
      (let ((sub (get ctx "boot")) (pins (get ctx "pins")) (body (get ctx "body")) (nm (get ctx "name")))
        (sub (str "#! c-kit\\n" body) nm pins)))`;
    const remoteLayerSha = WU.sha256Str(remoteLayerSrc);
    const remoteChildSrc = `#! /c/${remoteLayerSha}\nint render(int t){ clear_fb(rgb(180, 90, 240)); return 0; }\n`;
    const remoteChildSha = WU.sha256Str(remoteChildSrc);

    const tamperTargetSrc = '#! md\n# Authentic Content\n';
    const tamperTargetSha = WU.sha256Str(tamperTargetSrc);

    const asyncDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "/c/${remoteChildSha}", 200, 150, WIN_CAP_COMPUTE);
  win_place(1, 20, 20, 200, 150, 1);
  win_spawn(2, "/c/${tamperTargetSha}", 200, 150, 0);
  win_place(2, 260, 20, 200, 150, 1);
  return 0;
}
int render(int t) {
  if (win_stat(1) == WIN_LOADING) store_put("s1_loading", "1");
  if (win_stat(1) == WIN_ALIVE) store_put("s1_alive", "1");
  if (win_stat(2) == WIN_CRASHED) {
    char eb[256];
    win_err(2, eb, 256);
    store_put("s2_err", eb);
  }
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 200, 150, win_portal(1));
  fill_rect(260, 20, 200, 150, win_portal(2));
  return 0;
}
`;
    const rN0 = await netCore.handle({ cmd: 'boot', name: 'rio_async.c.spell', source: asyncDesk });
    const fN0 = rN0.frames.find((f) => f.sid === 's0');
    const reqChild = asyncNetReqs.find((r) => r.url === 'blob/' + remoteChildSha);
    const reqTamper = asyncNetReqs.find((r) => r.url === 'blob/' + tamperTargetSha);
    check('Wave-2 §18.8: CAS miss emits async GET blob/<sha>, stays WIN_LOADING & sanitizes portal alpha to fallback',
      Boolean(reqChild) && Boolean(reqTamper) &&
      storeOpVal(rN0, 's1_loading') === '1' &&
      countStrayPortalAlpha(fN0) === 0,
      JSON.stringify({ reqs: asyncNetReqs.map((r) => r.url), loading: storeOpVal(rN0, 's1_loading') }));

    // Deliver authentic child (which triggers transitive hop 2 for remoteLayerSha) + TAMPERED bytes for slot 2!
    await netCore.handle({
      cmd: 'deliver_net', epoch: reqChild.epoch, replyCh: reqChild.replyCh, rid: reqChild.rid,
      url: reqChild.url, status: 200, body: remoteChildSrc, err: null,
    });
    await netCore.handle({
      cmd: 'deliver_net', epoch: reqTamper.epoch, replyCh: reqTamper.replyCh, rid: reqTamper.rid,
      url: reqTamper.url, status: 200, body: '#! md\n# EVIL TAMPERED PAYLOAD\n', err: null,
    });
    const rN1 = await netCore.handle({ cmd: 'step', doTick: true });
    const reqLayer = asyncNetReqs.find((r) => r.url === 'blob/' + remoteLayerSha);
    const s2Err = storeOpVal(rN1, 's2_err') || '';
    check('Wave-2 §18.8: tampered blob/<sha> fails closed with WIN_CRASHED + E_INTEGRITY, while valid child follows transitive #! /c/<parent>',
      Boolean(reqLayer) && s2Err.includes('E_INTEGRITY'),
      JSON.stringify({ reqLayer: reqLayer?.url, s2Err }));

    // Deliver hop 2 (remoteLayerSrc) -> slot 1 completes spawn and composites exact rgb(180, 90, 240)!
    await netCore.handle({
      cmd: 'deliver_net', epoch: reqLayer.epoch, replyCh: reqLayer.replyCh, rid: reqLayer.rid,
      url: reqLayer.url, status: 200, body: remoteLayerSrc, err: null,
    });
    const rN2 = await netCore.handle({ cmd: 'step', doTick: true });
    const rN3 = await netCore.handle({ cmd: 'step', doTick: false });
    const fN3 = rN3.frames.find((f) => f.sid === 's0');
    const pTrans = pxAt(fN3, 60, 60);
    check('Wave-2 §18.8: transitive 2-hop #! /c/<parent> fetch finishes spawning slot 1 with live composited pixels',
      (storeOpVal(rN2, 's1_alive') === '1' || storeOpVal(rN3, 's1_alive') === '1') &&
      pTrans[0] === 180 && pTrans[1] === 90 && pTrans[2] === 240 && pTrans[3] === 255,
      JSON.stringify({ alive: storeOpVal(rN3, 's1_alive'), pTrans }));

    // Verify runtime_src.js `createHost({ fetchBlob })` canonical blob/<64-hex> interception, 256 KiB cap, and SSRF guard!
    const origWorker = sandbox.Worker;
    const origDoc = sandbox.document;
    const origUrlCreate = URL.createObjectURL;
    const origUrlRevoke = URL.revokeObjectURL;
    try {
      let mockW = null;
      const delivered = [];
      class BlobMockWorker {
        constructor() { this.onmessage = null; mockW = this; }
        postMessage(msg) {
          if (msg.cmd === 'deliver_net') delivered.push(msg);
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { runtime: 'wasm32', ops: [], frames: [], beeps: [] } } }), 1);
        }
        terminate() {}
      }
      sandbox.Worker = BlobMockWorker;
      sandbox.document = { getElementById: () => ({ textContent: '' }), createElement: () => new sandbox.OffscreenCanvas(640, 400) };
      URL.createObjectURL = () => 'blob:mock';
      URL.revokeObjectURL = () => {};

      const okSha = '1'.repeat(64);
      const bigSha = '2'.repeat(64);
      const blobHits = [];
      await H.createHost({
        payload,
        canvas: new sandbox.OffscreenCanvas(640, 400),
        async fetchBlob(sha) {
          blobHits.push(sha);
          if (sha === okSha) return '#! md\n# From fetchBlob\n';
          if (sha === bigSha) return 'X'.repeat(300000);
          return null;
        },
      });
      await new Promise((r) => setTimeout(r, 10));

      mockW.onmessage({ data: { type: 'net_req', epoch: 1, rid: 'b1', method: 'GET', url: 'blob/' + okSha, replyCh: 'c1' } });
      mockW.onmessage({ data: { type: 'net_req', epoch: 1, rid: 'b2', method: 'GET', url: 'blob/' + bigSha, replyCh: 'c1' } });
      mockW.onmessage({ data: { type: 'net_req', epoch: 1, rid: 'b3', method: 'GET', url: 'blob/../secret', replyCh: 'c1' } });
      await new Promise((r) => setTimeout(r, 30));

      const d1 = delivered.find((m) => m.rid === 'b1');
      const d2 = delivered.find((m) => m.rid === 'b2');
      const d3 = delivered.find((m) => m.rid === 'b3');
      check('Wave-2 §18.8: createHost({ fetchBlob }) serves canonical blob/<64-hex>, enforces 256 KiB cap & blocks traversal',
        blobHits.length === 2 &&
        d1?.status === 200 && d1?.body === '#! md\n# From fetchBlob\n' &&
        d2?.status === 0 && String(d2?.err || '').includes('E_FUEL') &&
        d3?.status === 0 && String(d3?.err || '').includes('E_NET_DENIED'),
        JSON.stringify({ blobHits, d1, d2, d3 }));
    } finally {
      sandbox.Worker = origWorker;
      sandbox.document = origDoc;
      URL.createObjectURL = origUrlCreate;
      URL.revokeObjectURL = origUrlRevoke;
    }
  }

  // 20i: Fault isolation (`WIN_CRASHED` without killing `s0` or siblings) + 10x slot respawn without `max_surfaces = 8`!
  {
    const fiCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await fiCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const crashTongue = `(fn (ctx)
      (let ((n 0))
        (map "has-hook?" (fn (h) (or (= h "tick") (= h "draw")))
             "hook!" (fn (h _a)
                       (when (= h "tick")
                         (set! n (+ n 1))
                         (when (>= n 2) (error "E_BOOM: child fault"))))
             "lineage" (fn () (list "boom")) "pins" (fn () (list "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;

    const faultDesk = `#! rio
#! c-kit
int cycle = 0;
int init(void) {
  win_spawn(1, "#! c-kit\\nint render(int t){ clear_fb(rgb(40, 180, 220)); return 0; }\\n", 200, 150, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 200, 150, 1);
  win_spawn(2, "boom.spell", 200, 150, 0);
  win_place(2, 240, 10, 200, 150, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) {
    cycle = cycle + 1;
    // Direct slot replacement (no prior win_kill!) to prove rio kills old pid + closes old surface BEFORE surface "sub"!
    if ((cycle & 1) == 1) {
      win_spawn(2, "#! c-kit\\nint render(int t){ clear_fb(rgb(220, 60, 40)); return 0; }\\n", 200, 150, WIN_CAP_COMPUTE);
    } else {
      win_spawn(2, "#! c-kit\\nint render(int t){ clear_fb(rgb(60, 220, 120)); return 0; }\\n", 200, 150, WIN_CAP_COMPUTE);
    }
    win_place(2, 240, 10, 200, 150, 1);
  }
  return 0;
}
int render(int t) {
  if (win_stat(2) == WIN_CRASHED) {
    char eb[256];
    win_err(2, eb, 256);
    store_put("s2_crash", eb);
  }
  if (win_stat(2) == WIN_ALIVE && cycle > 0) {
    store_put("s2_respawn_ok", cycle == 10 ? "10" : "ok");
  }
  if (win_stat(1) == WIN_ALIVE && win_frames(1) >= 4) {
    store_put("s1_survived", "1");
  }
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 200, 150, win_portal(1));
  fill_rect(240, 10, 200, 150, win_portal(2));
  return 0;
}
`;
    await fiCore.handle({
      cmd: 'boot', name: 'rio_fault.c.spell', source: faultDesk,
      extraSpells: { 'boom.spell': '#! boom_m\n', 'boom_m.spell': crashTongue },
    });
    await fiCore.handle({ cmd: 'step', doTick: true });
    await fiCore.handle({ cmd: 'step', doTick: true }); // triggers E_BOOM on slot 2!
    const rCrash = await fiCore.handle({ cmd: 'step', doTick: true });
    const rSurv = await fiCore.handle({ cmd: 'step', doTick: true });
    const crashMsg = storeOpVal(rCrash, 's2_crash') || storeOpVal(rSurv, 's2_crash') || '';
    const s1Survived = storeOpVal(rSurv, 's1_survived');
    check('Wave-2 §18.9: crashing child isolates to WIN_CRASHED + win_err while s0 and sibling slot 1 keep running',
      crashMsg.includes('E_BOOM') && s1Survived === '1',
      JSON.stringify({ crashMsg, s1Survived }));

    // 10 consecutive slot-2 respawns -> must NEVER hit max_surfaces = 8!
    let respawnRes = null;
    for (let i = 1; i <= 10; i++) {
      await fiCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
      respawnRes = await fiCore.handle({ cmd: 'step', doTick: true });
    }
    const fResp = respawnRes.frames.find((f) => f.sid === 's0');
    const pSlot2 = pxAt(fResp, 280, 50); // cycle 10 is even -> rgb(60, 220, 120)
    check('Wave-2 §18.9: 10x slot respawn cycles succeed cleanly without tripping max_surfaces = 8',
      storeOpVal(respawnRes, 's2_respawn_ok') === '10' &&
      pSlot2[0] === 60 && pSlot2[1] === 220 && pSlot2[2] === 120,
      JSON.stringify({ ok: storeOpVal(respawnRes, 's2_respawn_ok'), pSlot2 }));

    // Also verify win_key paired on_char + on_key deduplication (single keypress -> 1 on_char + 1 on_key, zero double-fire!)
    const keyChild = [
      '#! c-kit',
      'int frame_w(void) { return 0; }',
      'int kc = 0; int cc = 0; int last_ch = 0; int last_k = 0;',
      'int on_key(int c) { kc = kc + 1; last_k = c; return 0; }',
      'int on_char(int ch) { cc = cc + 1; last_ch = ch; return 0; }',
      'int render(int t) { clear_fb(rgb(kc, cc, last_ch)); px_set(0, 0, rgb(kc, cc, last_k)); px_set(1, 0, rgb(last_ch, 0, 0)); return 0; }',
    ].join('\n') + '\n';
    const keyDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(keyChild)}, 120, 80, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 120, 80, 1);
  win_focus(1);
  return 0;
}
int on_char(int ch) { win_key(1, 0, 1, ch); return 0; }
int on_key(int c) { win_key(1, c, 1, 0); return 0; }
int render(int t) { clear_fb(rgb(0,0,0)); fill_rect(10, 10, 120, 80, win_portal(1)); return 0; }
`;
    await fiCore.handle({ cmd: 'boot', name: 'rio_key.c.spell', source: keyDesk });
    await fiCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'R' });
    await fiCore.handle({ cmd: 'key', key: 'enter', action: 'down', text: '' });
    const rKey = await fiCore.handle({ cmd: 'step', doTick: false });
    const fKey = rKey.frames.find((f) => f.sid === 's0');
    const kp0 = pxAt(fKey, 10, 24); // child row 0 at y=10+14=24: (kc=2, cc=2, last_k=14)
    const kp1 = pxAt(fKey, 11, 24); // (last_ch=13)
    check('Wave-2 §18.9: win_key merges paired on_char + on_key forwarding without double-firing child hooks',
      kp0[0] === 2 && kp0[1] === 2 && kp0[2] === 14 && kp1[0] === 13,
      JSON.stringify({ kp0, kp1 }));
  }
}

// ---- 21. Composable `#!` Portal Cascades (`win_wrap`, `win_set_caps`, `win_lineage`, `win_read_src`, `win_keys`, real `win_err`) ----
{
  const pxAt = (frame, x, y) => {
    const u8 = new Uint8ClampedArray(frame.buf);
    const o = (y * frame.w + x) * 4;
    return [u8[o], u8[o + 1], u8[o + 2], u8[o + 3]];
  };
  const storeOpVal = (res, key) => {
    const hits = (res.ops || []).filter((o) => o.kind === 'store_put' && o.key === key);
    return hits.length > 0 ? hits[hits.length - 1].val : null;
  };

  // 21a: Live win_wrap("amber-crt"), win_wrap("profile"), toggle-off, win_wrap("") unwrap,
  //      win_lineage, win_read_src (exact base readback + symbolic spell + crashed spell),
  //      win_keys (#! keys:, /* keys: */, ; keys:, undeclared), and real non-empty win_err!
  const origOffscreen = sandbox.OffscreenCanvas;
  try {
    sandbox.OffscreenCanvas = undefined; // prove profile overlay & amber ramp both render in headless draw2dSoftware too
    const core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const colorChildSrc = [
      '#! c-kit',
      '#! keys: [Arrows] Move  [Space] Fire',
      'int frame_w(void) { return 0; }',
      'int render(int t) { clear_fb(rgb(40, 120, 255)); return 0; }',
    ].join('\n') + '\n';

    const cCommentKeysSrc = [
      '#! c-kit',
      '/* keys: [Click] Paint  [C] Clear */',
      'int render(int t) { clear_fb(rgb(20, 20, 20)); return 0; }',
    ].join('\n') + '\n';

    const trackerKeysSrc = [
      '#! tracker',
      '; keys: [Space] Play  [R] Reset',
      'TITLE KEYS TEST',
      'BPM 120',
      'CH1 C4 . E4 .',
    ].join('\n') + '\n';

    const noKeysSrc = '#! md\n# Plain Paper\nNo keys header here.\n';

    const cascadeDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(colorChildSrc)}, 600, 360, WIN_CAP_COMPUTE | WIN_CAP_CLOCK);
  win_place(1, 20, 20, 600, 360, 1);
  win_mute(1, 1);
  win_spawn(2, "mandelbrot_hd.c.spell", 160, 120, WIN_CAP_COMPUTE);
  win_place(2, 20, 20, 160, 120, 0);
  win_spawn(3, ${JSON.stringify(cCommentKeysSrc)}, 160, 120, WIN_CAP_COMPUTE);
  win_spawn(4, ${JSON.stringify(trackerKeysSrc)}, 160, 120, 0);
  win_spawn(5, ${JSON.stringify(noKeysSrc)}, 160, 120, 0);
  win_spawn(6, "bad_floor_val.spell", 160, 120, 0);
  win_focus(1);
  return 0;
}
int on_key(int c) {
  if (c == 6) win_wrap(1, "amber-crt");          // 'r'
  else if (c == 7) win_wrap(1, "profile");       // 'p'
  else if (c == 8) win_wrap(1, "");              // 's': unwrap all
  else if (c == 9) win_wrap(2, "amber-crt");     // 'g': wrap symbolic spell
  else if (c == 10) win_wrap(1, "no_such_ly");   // 'c': broken layer -> WIN_CRASHED + real win_err
  else if (c == 11) win_src_req(2);              // 'w': load slot 2 source into shared 64KiB _rio_full
  return 0;
}
int render(int t) {
  char b[256];
  char sb[1024];
  win_lineage(1, b, 256); store_put("s1_lin", b);
  win_lineage(2, b, 256); store_put("s2_lin", b);
  if (t == 0) {
    char k1[128]; char k3[128]; char k4[128]; char k5[128];
    win_keys(1, k1, 128); win_keys(3, k3, 128); win_keys(4, k4, 128); win_keys(5, k5, 128);
    store_put("s1_keys", k1);
    store_put("s3_keys", k3);
    store_put("s4_keys", k4);
    store_put("s5_keys", k5);
  }
  if (win_read_src(2, sb, 1024) > 0) store_put("s2_src_head", sb);
  if (win_read_src(1, sb, 1024) > 0) store_put("s1_src", sb);
  if (win_stat(1) == WIN_CRASHED) {
    win_err(1, b, 256);
    store_put("s1_err", b);
  }
  if (win_stat(6) == WIN_CRASHED) {
    win_err(6, b, 256);
    store_put("s6_err", b);
  }
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 600, 360, win_portal(1));
  return 0;
}
`;
    const r0 = await core.handle({
      cmd: 'boot', name: 'rio_cascade.c.spell', source: cascadeDesk,
      extraSpells: { 'bad_floor_val.spell': '42' },
    });
    const r0b = await core.handle({ cmd: 'step', doTick: true });
    const f0 = r0.frames.find((f) => f.sid === 's0');
    const pBase = pxAt(f0, 100, 150);
    // Expected P3 amber for rgb(40, 120, 255): lum = (40*30 + 120*59 + 255*11) / 25500 = 11085 / 25500
    const lum = (40 * 30 + 120 * 59 + 255 * 11) / 25500;
    const expAmb = [(12 + lum * 243) | 0, (5 + lum * 182) | 0, (0 + lum * 32) | 0];

    check('win_lineage reports clean initial #! tower on frame 0 (c-kit -> c-wasm & c-wasm)',
      storeOpVal(r0, 's1_lin') === 'c-kit -> c-wasm' &&
      storeOpVal(r0, 's2_lin') === 'c-wasm' &&
      pBase[0] === 40 && pBase[1] === 120 && pBase[2] === 255,
      JSON.stringify({ s1Lin: storeOpVal(r0, 's1_lin'), s2Lin: storeOpVal(r0, 's2_lin'), pBase }));

    await core.handle({ cmd: 'key', key: 'w', action: 'down', text: 'w' }); // win_src_req(2)
    const rSrc2 = await core.handle({ cmd: 'step', doTick: false });
    check('win_read_src synchronously returns exact verified base UTF-8 source for focused inline AND win_src_req symbolic spells',
      storeOpVal(r0, 's1_src') === colorChildSrc &&
      String(storeOpVal(rSrc2, 's2_src_head') || '').startsWith('#! c-wasm\n'),
      JSON.stringify({ s1Match: storeOpVal(r0, 's1_src') === colorChildSrc, s2Head: String(storeOpVal(rSrc2, 's2_src_head') || '').slice(0, 32) }));

    check('win_keys parses #! keys:, /* keys: ... */, ; keys: and returns "" when undeclared',
      storeOpVal(r0, 's1_keys') === '[Arrows] Move  [Space] Fire' &&
      storeOpVal(r0, 's3_keys') === '[Click] Paint  [C] Clear' &&
      storeOpVal(r0, 's4_keys') === '[Space] Play  [R] Reset' &&
      storeOpVal(r0, 's5_keys') === '',
      JSON.stringify({
        s1: storeOpVal(r0, 's1_keys'), s3: storeOpVal(r0, 's3_keys'),
        s4: storeOpVal(r0, 's4_keys'), s5: storeOpVal(r0, 's5_keys'),
      }));

    check('non-machine floor spell transitions to WIN_CRASHED with real non-empty win_err (never "")',
      String(storeOpVal(r0b, 's6_err') || '').includes('E_NOT_MACHINE'),
      JSON.stringify({ s6Err: storeOpVal(r0b, 's6_err') }));

    // 1. Live win_wrap(1, "amber-crt") -> exact P3 amber pixel ramp + updated lineage!
    await core.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const rAmb = await core.handle({ cmd: 'step', doTick: false });
    const pAmb = pxAt(rAmb.frames.find((f) => f.sid === 's0'), 100, 150);
    check('win_wrap(1, "amber-crt") hot-reloads slot with P3 amber ramp & updates win_lineage',
      storeOpVal(rAmb, 's1_lin') === 'amber-crt -> c-kit -> c-wasm' &&
      pAmb[0] === expAmb[0] && pAmb[1] === expAmb[1] && pAmb[2] === expAmb[2],
      JSON.stringify({ lin: storeOpVal(rAmb, 's1_lin'), pAmb, expAmb }));

    // 2. Stack win_wrap(1, "profile") on top of amber-crt -> 2-layer tower + warm darkroom bottom-right profile border drawn!
    await core.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' });
    const rProf = await core.handle({ cmd: 'step', doTick: false });
    const fProf = rProf.frames.find((f) => f.sid === 's0');
    const pProfBg = pxAt(fProf, 100, 150);     // still P3 amber outside profile box!
    // Child usable dims = 600 x (360-14) = 600 x 346 -> bottom-right profile box at (600-280-6, 346-54-6) = (314, 286)
    // In s0 coords: x = 20 + 314 = 334, y = 20 + 14 + 286 = 320; border is IBM P3 amber #f0b034 (240, 176, 52)!
    const pProfBorder = pxAt(fProf, 20 + 314, 20 + 14 + 286);
    check('win_wrap(1, "profile") composes profile -> amber-crt -> c-kit -> c-wasm & renders warm bottom-right overlay',
      storeOpVal(rProf, 's1_lin') === 'profile -> amber-crt -> c-kit -> c-wasm' &&
      pProfBg[0] === expAmb[0] && pProfBg[1] === expAmb[1] && pProfBg[2] === expAmb[2] &&
      pProfBorder[0] === 240 && pProfBorder[1] === 176 && pProfBorder[2] === 52,
      JSON.stringify({ lin: storeOpVal(rProf, 's1_lin'), pProfBg, pProfBorder }));

    // 3. Call win_wrap(1, "amber-crt") again -> toggles amber-crt OFF while keeping profile!
    await core.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const rTog = await core.handle({ cmd: 'step', doTick: false });
    const pTog = pxAt(rTog.frames.find((f) => f.sid === 's0'), 100, 150);
    check('win_wrap(1, "amber-crt") when already active toggles amber-crt OFF cleanly while keeping profile',
      storeOpVal(rTog, 's1_lin') === 'profile -> c-kit -> c-wasm' &&
      pTog[0] === 40 && pTog[1] === 120 && pTog[2] === 255,
      JSON.stringify({ lin: storeOpVal(rTog, 's1_lin'), pTog }));

    // 4. Call win_wrap(1, "") -> unwraps completely back to base!
    await core.handle({ cmd: 'key', key: 's', action: 'down', text: 's' });
    const rUnwrap = await core.handle({ cmd: 'step', doTick: false });
    const fUnwrap = rUnwrap.frames.find((f) => f.sid === 's0');
    const pUnwrapBg = pxAt(fUnwrap, 100, 150);
    const pUnwrapNoProf = pxAt(fUnwrap, 20 + 314, 20 + 14 + 286);
    check('win_wrap(1, "") unwraps all layers back to base spell & restores pixels',
      storeOpVal(rUnwrap, 's1_lin') === 'c-kit -> c-wasm' &&
      pUnwrapBg[0] === 40 && pUnwrapBg[1] === 120 && pUnwrapBg[2] === 255 &&
      pUnwrapNoProf[0] === 40 && pUnwrapNoProf[1] === 120 && pUnwrapNoProf[2] === 255,
      JSON.stringify({ lin: storeOpVal(rUnwrap, 's1_lin'), pUnwrapBg, pUnwrapNoProf }));

    // 5. Symbolic spell wrap (slot 2 mandelbrot_hd.c.spell -> amber-crt -> c-wasm)
    await core.handle({ cmd: 'key', key: 'g', action: 'down', text: 'g' });
    const rSym = await core.handle({ cmd: 'step', doTick: false });
    check('win_wrap works on symbolic spell (mandelbrot_hd.c.spell -> amber-crt -> c-wasm)',
      storeOpVal(rSym, 's2_lin') === 'amber-crt -> c-wasm',
      JSON.stringify({ s2Lin: storeOpVal(rSym, 's2_lin') }));

    // 6. Broken layer wrap -> WIN_CRASHED with real E_NOT_FOUND in win_err, base_src still readable, & win_wrap("") recovers!
    await core.handle({ cmd: 'key', key: 'c', action: 'down', text: 'c' });
    const rBad = await core.handle({ cmd: 'step', doTick: false });
    const badErr = String(storeOpVal(rBad, 's1_err') || '');
    const srcWhileCrashed = storeOpVal(rBad, 's1_src');
    await core.handle({ cmd: 'key', key: 's', action: 'down', text: 's' });
    const rRec = await core.handle({ cmd: 'step', doTick: false });
    const pRec = pxAt(rRec.frames.find((f) => f.sid === 's0'), 100, 150);
    check('broken win_wrap captures real E_NOT_FOUND in win_err, keeps win_read_src readable, and win_wrap("") recovers slot',
      badErr.includes('E_NOT_FOUND') &&
      srcWhileCrashed === colorChildSrc &&
      storeOpVal(rRec, 's1_lin') === 'c-kit -> c-wasm' &&
      pRec[0] === 40 && pRec[1] === 120 && pRec[2] === 255,
      JSON.stringify({ badErr, srcOk: srcWhileCrashed === colorChildSrc, recLin: storeOpVal(rRec, 's1_lin'), pRec }));
  } finally {
    sandbox.OffscreenCanvas = origOffscreen;
  }

  // 21b: win_set_caps(slot, new_caps) hot-attenuating pins & live Event Horizon badge update
  {
    const capsCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await capsCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false, store: { secret_k: 'OK' } });

    const capChildSrc = [
      '#! c-kit',
      'int has_ch = 0; int has_st = 0;',
      'int init(void) {',
      '  has_ch = (chan_send("probe") == 0) ? 1 : 0;',
      '  char b[16];',
      '  has_st = (store_get("secret_k", b, 16) == 2 && b[0] == \'O\') ? 1 : 0;',
      '  return 0;',
      '}',
      'int render(int t) {',
      '  clear_fb(rgb(has_ch ? 255 : 0, has_st ? 255 : 0, 200));',
      '  return 0;',
      '}',
    ].join('\n') + '\n';

    const capsDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(capChildSrc)}, 240, 160, WIN_CAP_COMPUTE | WIN_CAP_CHAN | WIN_CAP_STORE);
  win_place(1, 20, 20, 240, 160, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) win_set_caps(1, WIN_CAP_COMPUTE);                        // 'r': revoke chan + store
  else if (c == 7) win_set_caps(1, WIN_CAP_COMPUTE | WIN_CAP_AMBER);   // 'p': add amber via caps bit 128
  else if (c == 8) win_set_caps(1, WIN_CAP_COMPUTE);                   // 's': clear amber bit 128
  else if (c == 9) win_set_caps(1, 0);                                 // 'g': revoke compute too!
  return 0;
}
int render(int t) {
  char b[128];
  win_badge(1, b, 128); store_put("s1_badge", b);
  win_lineage(1, b, 128); store_put("s1_lin", b);
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 240, 160, win_portal(1));
  return 0;
}
`;
    const rC0 = await capsCore.handle({ cmd: 'boot', name: 'rio_caps.c.spell', source: capsDesk });
    const pC0 = pxAt(rC0.frames.find((f) => f.sid === 's0'), 60, 60);
    check('win_set_caps baseline: slot starts with [chan, compute, store, surface] and active chan+store',
      storeOpVal(rC0, 's1_badge') === '[chan, compute, store, surface]' &&
      pC0[0] === 255 && pC0[1] === 255 && pC0[2] === 200,
      JSON.stringify({ badge: storeOpVal(rC0, 's1_badge'), pC0 }));

    // Hot-revoke chan + store -> badge becomes [compute, surface], child sees chan_send==-1 & store_get==-1!
    await capsCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const rC1 = await capsCore.handle({ cmd: 'step', doTick: false });
    const pC1 = pxAt(rC1.frames.find((f) => f.sid === 's0'), 60, 60);
    const lastOpC1 = rC1.ops[rC1.ops.length - 1];
    const hostBadgeTxt = (lastOpC1 && lastOpC1.kind === 'surface_draw')
      ? lastOpC1.cmds.filter((c) => c[0] === 'text').map((c) => c[3]).join('|')
      : '';
    check('win_set_caps(1, WIN_CAP_COMPUTE) hot-revokes chan & store and updates host Event Horizon badge live',
      storeOpVal(rC1, 's1_badge') === '[compute, surface]' &&
      hostBadgeTxt.includes('[compute, surface]') &&
      pC1[0] === 0 && pC1[1] === 0 && pC1[2] === 200,
      JSON.stringify({ badge: storeOpVal(rC1, 's1_badge'), hostBadgeTxt, pC1 }));

    // Toggle WIN_CAP_AMBER via win_set_caps -> composes amber-crt layer & clears cleanly!
    await capsCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' });
    const rC2 = await capsCore.handle({ cmd: 'step', doTick: false });
    const pC2 = pxAt(rC2.frames.find((f) => f.sid === 's0'), 60, 60);
    await capsCore.handle({ cmd: 'key', key: 's', action: 'down', text: 's' });
    const rC3 = await capsCore.handle({ cmd: 'step', doTick: false });
    const pC3 = pxAt(rC3.frames.find((f) => f.sid === 's0'), 60, 60);
    check('win_set_caps toggles WIN_CAP_AMBER via real #! amber-crt layer on and off',
      storeOpVal(rC2, 's1_lin') === 'amber-crt -> c-kit -> c-wasm' &&
      pC2[2] < 40 && pC2[0] > pC2[2] &&
      storeOpVal(rC3, 's1_lin') === 'c-kit -> c-wasm' &&
      pC3[0] === 0 && pC3[1] === 0 && pC3[2] === 200,
      JSON.stringify({ lin2: storeOpVal(rC2, 's1_lin'), pC2, lin3: storeOpVal(rC3, 's1_lin'), pC3 }));

    // Revoke compute too -> badge becomes [surface] cleanly without crashing desktop!
    await capsCore.handle({ cmd: 'key', key: 'g', action: 'down', text: 'g' });
    const rC4 = await capsCore.handle({ cmd: 'step', doTick: false });
    check('win_set_caps(1, 0) revokes compute cleanly & updates badge to [surface] without crashing desktop',
      storeOpVal(rC4, 's1_badge') === '[surface]',
      JSON.stringify({ badge: storeOpVal(rC4, 's1_badge') }));
  }
}

// ---- 22. Live `store` Hot-Sync (`syncStore`), Batched `paste` (`sendPaste`) & Keyboard `mods` (`on_key_mod`) ----
{
  const pxAt = (frame, x, y) => {
    const u8 = new Uint8ClampedArray(frame.buf);
    const o = (y * frame.w + x) * 4;
    return [u8[o], u8[o + 1], u8[o + 2], u8[o + 3]];
  };

  // 22a: Live sync_store updates store_get() inside running WASM32 spell WITHOUT rebooting (plus empty clear + rio child!)
  {
    const core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const liveStoreSpell = `#! c-kit
int init_runs = 0; int tick_runs = 0;
int init(void) { init_runs = init_runs + 1; return 0; }
int tick(void) { tick_runs = tick_runs + 1; return 0; }
int render(int t) {
  char buf[64];
  int n = store_get("foo", buf, 64);
  int c0 = n > 0 ? (unsigned char)buf[0] : 0;
  int c2 = n > 2 ? (unsigned char)buf[2] : 0;
  clear_fb(rgb(0, 0, 0));
  px_set(0, 0, rgb(n < 0 ? 255 : n, c0, c2));
  px_set(1, 0, rgb(init_runs, tick_runs, 0));
  return 0;
}
`;
    const b0 = await core.handle({ cmd: 'boot', name: 'live_store.c.spell', source: liveStoreSpell });
    const p0 = pxAt(b0.frames.find((f) => f.sid === 's0'), 0, 0);
    await core.handle({ cmd: 'step', doTick: true });
    await core.handle({ cmd: 'sync_store', store: { foo: 'bar' } });
    const s1 = await core.handle({ cmd: 'step', doTick: true });
    const f1 = s1.frames.find((f) => f.sid === 's0');
    const p1 = pxAt(f1, 0, 0);
    const m1 = pxAt(f1, 1, 0);

    await core.handle({ cmd: 'sync_store', store: { foo: 'xyz99' } });
    const s2 = await core.handle({ cmd: 'step', doTick: true });
    const f2 = s2.frames.find((f) => f.sid === 's0');
    const p2 = pxAt(f2, 0, 0);
    const m2 = pxAt(f2, 1, 0);

    await core.handle({ cmd: 'sync_store', store: {} });
    const s3 = await core.handle({ cmd: 'step', doTick: true });
    const p3 = pxAt(s3.frames.find((f) => f.sid === 's0'), 0, 0);

    check('sync_store hot-updates store_get("foo") inside running WASM32 spell without rebooting (init_runs==1, tick_runs increments, empty clears)',
      p0[0] === 255 &&
      p1[0] === 3 && p1[1] === 98 && p1[2] === 114 && m1[0] === 1 && m1[1] === 2 &&
      p2[0] === 5 && p2[1] === 120 && p2[2] === 122 && m2[0] === 1 && m2[1] === 3 &&
      p3[0] === 255,
      JSON.stringify({ p0, p1, m1, p2, m2, p3 }));

    // Also verify sync_store propagates live into an embedded #! rio child with WIN_CAP_STORE!
    const rioStoreDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(liveStoreSpell)}, 120, 80, WIN_CAP_COMPUTE | WIN_CAP_STORE);
  win_place(1, 10, 10, 120, 80, 1);
  return 0;
}
int render(int t) { clear_fb(rgb(0,0,0)); fill_rect(10, 10, 120, 80, win_portal(1)); return 0; }
`;
    await core.handle({ cmd: 'boot', name: 'rio_sync_store.c.spell', source: rioStoreDesk });
    await core.handle({ cmd: 'sync_store', store: { foo: 'bar' } });
    const rs = await core.handle({ cmd: 'step', doTick: true });
    const rp = pxAt(rs.frames.find((f) => f.sid === 's0'), 10, 24);
    check('sync_store also propagates live into embedded #! rio child with WIN_CAP_STORE',
      rp[0] === 3 && rp[1] === 98 && rp[2] === 114,
      JSON.stringify(rp));
  }

  // 22b: Batched `paste` RPC delivers exact sequence + preserves case/newlines/tabs + caps <= 4096 + works inside #! rio!
  {
    const core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const pasteSpell = `#! c-kit
int frame_w(void) { return 0; }
char buf[5000]; int cnt = 0;
int on_char(int ch) {
  if (cnt < 5000) { buf[cnt] = (char)ch; cnt = cnt + 1; }
  return 0;
}
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  px_set(0, 0, rgb(cnt & 255, (cnt >> 8) & 255, cnt > 0 ? (unsigned char)buf[0] : 0));
  px_set(1, 0, rgb(cnt > 5 ? (unsigned char)buf[5] : 0, cnt > 6 ? (unsigned char)buf[6] : 0, cnt > 7 ? (unsigned char)buf[7] : 0));
  px_set(2, 0, rgb(cnt > 0 ? (unsigned char)buf[cnt - 1] : 0, 0, 0));
  return 0;
}
`;
    await core.handle({ cmd: 'boot', name: 'paste_app.c.spell', source: pasteSpell });
    await core.handle({ cmd: 'paste', text: 'Hello\n\tZ!\r\n' });
    const ps1 = await core.handle({ cmd: 'step', doTick: false });
    const pf1 = ps1.frames.find((f) => f.sid === 's0');
    const pp0 = pxAt(pf1, 0, 0); // cnt=10 ('H','e','l','l','o',13,9,'Z','!',13), buf[0]='H'(72)
    const pp1 = pxAt(pf1, 1, 0); // buf[5]=13, buf[6]=9, buf[7]='Z'(90)
    const pp2 = pxAt(pf1, 2, 0); // buf[9]=13
    check('cmd=paste delivers multi-line text with case, Enter(13), Tab(9), and CRLF normalization in one RPC',
      pp0[0] === 10 && pp0[1] === 0 && pp0[2] === 72 &&
      pp1[0] === 13 && pp1[1] === 9 && pp1[2] === 90 &&
      pp2[0] === 13,
      JSON.stringify({ pp0, pp1, pp2 }));

    // Cap enforcement <= 4096 chars per paste
    await core.handle({ cmd: 'boot', name: 'paste_cap.c.spell', source: pasteSpell });
    await core.handle({ cmd: 'paste', text: 'A'.repeat(5000) });
    const ps2 = await core.handle({ cmd: 'step', doTick: false });
    const capP = pxAt(ps2.frames.find((f) => f.sid === 's0'), 0, 0);
    const gotCnt = capP[0] | (capP[1] << 8);
    check('cmd=paste enforces strict <= 4096 char cap per paste RPC',
      gotCnt === 4096 && capP[2] === 65,
      JSON.stringify({ gotCnt, firstChar: capP[2] }));

    // Paste into a #! rio desktop forwarding keys to focused child portal
    const rioPasteDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(pasteSpell)}, 120, 80, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 120, 80, 1);
  win_focus(1);
  return 0;
}
int on_char(int ch) { win_key(1, 0, 1, ch); return 0; }
int on_key(int c) { win_key(1, c, 1, 0); return 0; }
int render(int t) { clear_fb(rgb(0,0,0)); fill_rect(10, 10, 120, 80, win_portal(1)); return 0; }
`;
    await core.handle({ cmd: 'boot', name: 'rio_paste.c.spell', source: rioPasteDesk });
    await core.handle({ cmd: 'paste', text: 'hello\n' });
    const rps = await core.handle({ cmd: 'step', doTick: false });
    const rpf = rps.frames.find((f) => f.sid === 's0');
    const rpp0 = pxAt(rpf, 10, 24); // child row 0 at y=10+14=24: cnt=6, buf[0]='h'(104)
    const rpp1 = pxAt(rpf, 11, 24); // buf[5]=13
    check('cmd=paste flows cleanly through #! rio win_key into focused child portal',
      rpp0[0] === 6 && rpp0[2] === 104 && rpp1[0] === 13,
      JSON.stringify({ rpp0, rpp1 }));
  }

  // 22c: Keyboard modifiers (`mods`: 1=Shift, 2=Ctrl, 4=Alt, 8=Meta) -> `on_key_mod(code, mods)` + `#! rio` pass-through!
  {
    const core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const modSpell = `#! c-kit
int last_code = 0; int last_mods = 0; int key_cnt = 0; int mod_cnt = 0; int ch_cnt = 0;
int on_key_mod(int code, int mods) { last_code = code; last_mods = mods; mod_cnt = mod_cnt + 1; return 0; }
int on_key(int code) { key_cnt = key_cnt + 1; return 0; }
int on_char(int ch) { ch_cnt = ch_cnt + 1; return 0; }
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  px_set(0, 0, rgb(last_code, last_mods, mod_cnt));
  px_set(1, 0, rgb(key_cnt, ch_cnt, 0));
  return 0;
}
`;
    await core.handle({ cmd: 'boot', name: 'mod_app.c.spell', source: modSpell });
    await core.handle({ cmd: 'key', key: 's', action: 'down', text: 's', mods: 2 });
    const ms1 = await core.handle({ cmd: 'step', doTick: false });
    const mf1 = ms1.frames.find((f) => f.sid === 's0');
    const mp0 = pxAt(mf1, 0, 0); // code=8 ('s'), mods=2 (Ctrl), mod_cnt=1
    const mp1 = pxAt(mf1, 1, 0); // key_cnt=1, ch_cnt=0 (Ctrl+S skips on_char!)
    await core.handle({ cmd: 'key', key: 's', action: 'down', text: 'S', mods: 1 });
    const ms1b = await core.handle({ cmd: 'step', doTick: false });
    const mf1b = ms1b.frames.find((f) => f.sid === 's0');
    const mp1b = pxAt(mf1b, 1, 0); // key_cnt=2, ch_cnt=1 (Shift+S still fires on_char!)
    check('Ctrl+S (mods=2) invokes on_key_mod(8, 2) WITHOUT firing on_char, while Shift+S (mods=1) still fires on_char',
      mp0[0] === 8 && mp0[1] === 2 && mp0[2] === 1 && mp1[0] === 1 && mp1[1] === 0 &&
      mp1b[0] === 2 && mp1b[1] === 1,
      JSON.stringify({ mp0, mp1, mp1b }));

    // Spell exporting ONLY on_key_mod (without on_key/on_char) still registers key hook and receives Ctrl+Shift+Enter!
    const modOnlySpell = `#! c-kit
int lc = 0; int lm = 0;
int on_key_mod(int code, int mods) { lc = code; lm = mods; return 0; }
int render(int t) { clear_fb(rgb(lc, lm, 99)); return 0; }
`;
    await core.handle({ cmd: 'boot', name: 'mod_only.c.spell', source: modOnlySpell });
    await core.handle({ cmd: 'key', key: 'enter', action: 'down', text: '', mods: 3 });
    const ms2 = await core.handle({ cmd: 'step', doTick: false });
    const mp2 = pxAt(ms2.frames.find((f) => f.sid === 's0'), 0, 0);
    check('c-wasm cartridge exporting ONLY on_key_mod receives Enter(14) + Shift|Ctrl(3)',
      mp2[0] === 14 && mp2[1] === 3 && mp2[2] === 99,
      JSON.stringify(mp2));

    // Modifiers pass through #! rio win_key into focused child's on_key_mod!
    const rioModDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(modOnlySpell)}, 120, 80, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 120, 80, 1);
  win_focus(1);
  return 0;
}
int on_key(int c) { win_key(1, c, 1, 0); return 0; }
int render(int t) { clear_fb(rgb(0,0,0)); fill_rect(10, 10, 120, 80, win_portal(1)); return 0; }
`;
    await core.handle({ cmd: 'boot', name: 'rio_mod.c.spell', source: rioModDesk });
    await core.handle({ cmd: 'key', key: 's', action: 'down', text: '', mods: 2 });
    const rms = await core.handle({ cmd: 'step', doTick: false });
    const rmp = pxAt(rms.frames.find((f) => f.sid === 's0'), 10, 24);
    check('Ctrl modifier (mods=2) flows through #! rio win_key into focused child on_key_mod(8, 2)',
      rmp[0] === 8 && rmp[1] === 2 && rmp[2] === 99,
      JSON.stringify(rmp));
  }

  // 22d: `runtime_src.js` `host.syncStore`, `host.sendPaste`, `host.sendKey(..., mods)` & `H.keyMods`
  {
    check('H.keyMods encodes 1=Shift, 2=Ctrl, 4=Alt, 8=Meta bitmask',
      H.keyMods({ shiftKey: true, ctrlKey: true, altKey: false, metaKey: true }) === 11 &&
      H.keyMods({ shiftKey: false, ctrlKey: false, altKey: true, metaKey: false }) === 4 &&
      H.keyMods({}) === 0);

    const origWorker = sandbox.Worker;
    const origDoc = sandbox.document;
    const origUrlCreate = URL.createObjectURL;
    const origUrlRevoke = URL.revokeObjectURL;
    try {
      const sent = [];
      let dirtyCount = 0;
      class ApiMockWorker {
        constructor() { this.onmessage = null; }
        postMessage(msg) {
          sent.push(msg);
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { ok: true, runtime: 'wasm32', ops: [], frames: [], beeps: [] } } }), 1);
        }
        terminate() {}
      }
      sandbox.Worker = ApiMockWorker;
      sandbox.document = { getElementById: () => ({ textContent: '' }), createElement: () => new sandbox.OffscreenCanvas(640, 400) };
      URL.createObjectURL = () => 'blob:mock';
      URL.revokeObjectURL = () => {};

      const host = await H.createHost({
        payload,
        canvas: new sandbox.OffscreenCanvas(640, 400),
        onDirty: () => { dirtyCount++; },
      });
      await host.syncStore({ foo: 'bar', num: 42 });
      await host.sendPaste('hello\n');
      await host.sendKey('s', 'down', 's', 2);
      await host.boot('#! md\nhi', 'after_sync.spell');

      const syncMsg = sent.find((m) => m.cmd === 'sync_store');
      const pasteMsg = sent.find((m) => m.cmd === 'paste');
      const keyMsg = sent.find((m) => m.cmd === 'key');
      const bootMsg = sent.find((m) => m.cmd === 'boot');
      check('runtime_src.js exposes host.syncStore, host.sendPaste, and host.sendKey(k, act, txt, mods) cleanly',
        syncMsg?.store?.foo === 'bar' && syncMsg?.store?.num === '42' && dirtyCount >= 1 &&
        pasteMsg?.text === 'hello\n' &&
        keyMsg?.key === 's' && keyMsg?.mods === 2 &&
        bootMsg?.store?.foo === 'bar',
        JSON.stringify({ syncMsg, pasteMsg, keyMsg, bootStore: bootMsg?.store, dirtyCount }));
    } finally {
      sandbox.Worker = origWorker;
      sandbox.document = origDoc;
      URL.createObjectURL = origUrlCreate;
      URL.revokeObjectURL = origUrlRevoke;
    }
  }
}

// ---- 23. Round-1: 14px Warm-Ink Host Event Horizon Rail, 64KiB Paged Source, `#! wiretap` & `#! halftone` ----
{
  const pxAt = (frame, x, y) => {
    const u8 = new Uint8ClampedArray(frame.buf);
    const o = (y * frame.w + x) * 4;
    return [u8[o], u8[o + 1], u8[o + 2], u8[o + 3]];
  };
  const storeOpVal = (res, key) => {
    const hits = (res.ops || []).filter((o) => o.kind === 'store_put' && o.key === key);
    return hits.length > 0 ? hits[hits.length - 1].val : null;
  };

  // 23a: 14px Warm-Ink Host Event Horizon top rail — zero child HUD overlap, warm parchment vs amber badges, ZERO cyan-slate
  {
    const railCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await railCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const hudChild = [
      '#! c-kit',
      'int frame_w(void) { return 0; }',
      'int last_x = -1; int last_y = -1; int clk = 0;',
      'int render(int t) {',
      '  if (mclicked) { last_x = mx; last_y = my; clk = clk + 1; }',
      '  clear_fb(rgb(20, 40, 80));',
      '  fill_rect(0, 0, CK_W, 8, rgb(245, 200, 40));',
      '  px_set(0, 10, rgb(clk, last_x & 255, last_y & 255));',
      '  return 0;',
      '}',
    ].join('\n') + '\n';

    const railDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(hudChild)}, 260, 140, WIN_CAP_COMPUTE);
  win_place(1, 20, 20, 260, 140, 1);
  win_spawn(2, ${JSON.stringify(hudChild)}, 260, 140, WIN_CAP_COMPUTE | WIN_CAP_NET | WIN_CAP_PROC_RO);
  win_place(2, 310, 20, 260, 140, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) win_mouse(1, 1, 0, 50, 6);        // inside 14px rail -> ignored!
  else if (c == 7) win_mouse(1, 1, 0, 50, 14);  // child y = 0!
  else if (c == 8) win_mouse(1, 1, 0, 50, 56);  // child y = 42!
  return 0;
}
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 260, 140, win_portal(1));
  fill_rect(310, 20, 260, 140, win_portal(2));
  return 0;
}
`;
    const r0 = await railCore.handle({ cmd: 'boot', name: 'rio_rail_test.c.spell', source: railDesk });
    const f0 = r0.frames.find((f) => f.sid === 's0');
    const railTopPx = pxAt(f0, 25, 20);       // #1c1917 -> (28, 25, 23, 255)
    const railMidPx = pxAt(f0, 270, 26);      // #1c1917 -> (28, 25, 23, 255)
    const railLinePx = pxAt(f0, 100, 33);     // y=20+13 hairline #3b3530 -> (59, 53, 48, 255)
    const childRow0Left = pxAt(f0, 20, 34);   // y=20+14 child top HUD row left -> (245, 200, 40, 255)
    const childRow0Right = pxAt(f0, 279, 34); // y=20+14 child top HUD row right -> (245, 200, 40, 255)

    const allBadgeOps = (r0.ops || []).filter((o) => o.kind === 'surface_draw' && o.sid === 's0');
    const badgeCmds = allBadgeOps.flatMap((o) => o.cmds || []);
    const badgeTexts = badgeCmds.filter((c) => c[0] === 'text');
    const s1Badge = badgeTexts.find((c) => c[1] >= 20 && c[1] < 280);
    const s2Badge = badgeTexts.find((c) => c[1] >= 310 && c[1] < 570);
    const serializedOps = JSON.stringify(badgeCmds);

    check('Round-1 §1: 14px Host Event Horizon top rail paints #1c1917 + 1px #3b3530 hairline and leaves child top HUD row y=0 100% untouched',
      railTopPx[0] === 28 && railTopPx[1] === 25 && railTopPx[2] === 23 &&
      railMidPx[0] === 28 && railMidPx[1] === 25 && railMidPx[2] === 23 &&
      railLinePx[0] === 59 && railLinePx[1] === 53 && railLinePx[2] === 48 &&
      childRow0Left[0] === 245 && childRow0Left[1] === 200 && childRow0Left[2] === 40 &&
      childRow0Right[0] === 245 && childRow0Right[1] === 200 && childRow0Right[2] === 40,
      JSON.stringify({ railTopPx, railMidPx, railLinePx, childRow0Left, childRow0Right }));

    check('Round-1 §1: host rail badges use warm parchment (#ece5d8) for standard pins and warm amber (#e8a830) for net/proc (ZERO cyan-slate)',
      Boolean(s1Badge && s1Badge[2] === 22 && s1Badge[4] === '#ece5d8') &&
      Boolean(s2Badge && s2Badge[2] === 22 && s2Badge[4] === '#e8a830') &&
      !serializedOps.includes('#4a6080') && !serializedOps.includes('#9ec5e8'),
      JSON.stringify({ s1Badge, s2Badge }));

    // Mouse rail rejection + 1px-accurate ly - 14 offset
    await railCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const fRailClk = (await railCore.handle({ cmd: 'step', doTick: false })).frames.find((f) => f.sid === 's0');
    const m0 = pxAt(fRailClk, 20, 34 + 10);
    await railCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' });
    const fY0Clk = (await railCore.handle({ cmd: 'step', doTick: false })).frames.find((f) => f.sid === 's0');
    const m1 = pxAt(fY0Clk, 20, 34 + 10);
    await railCore.handle({ cmd: 'key', key: 's', action: 'down', text: 's' });
    const fY42Clk = (await railCore.handle({ cmd: 'step', doTick: false })).frames.find((f) => f.sid === 's0');
    const m2 = pxAt(fY42Clk, 20, 34 + 10);
    check('Round-1 §1: win_mouse ignores clicks inside 14px rail and maps ly-14 to exact child y=0 and y=42',
      m0[0] === 0 && m1[0] === 1 && m1[1] === 50 && m1[2] === 0 && m2[0] === 2 && m2[1] === 50 && m2[2] === 42,
      JSON.stringify({ m0, m1, m2 }));
  }

  // 23b: Full 55+ KiB paged source readback via win_src_len + win_src_req + win_read_src_at + win_read_src
  {
    const bigCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await bigCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const headMark = '#! c-kit\n/* HEAD_55K */\nint render(int t){ clear_fb(rgb(12,24,36)); return 0; }\n/* ';
    const mid20Mark = 'MID_20K_MARK';
    const mid40Mark = 'MID_40K_MARK';
    const tailMark = ' TAIL_55K_END */\n';
    const padTo = (cur, targetLen) => cur + 'a'.repeat(Math.max(0, targetLen - cur.length));
    let bigSrc = padTo(headMark, 20000) + mid20Mark;
    bigSrc = padTo(bigSrc, 40000) + mid40Mark;
    bigSrc = padTo(bigSrc, 55000 - tailMark.length) + tailMark;
    assert.equal(bigSrc.length, 55000);
    const bigSha = WU.sha256Str(bigSrc);
    const smallSrc = '#! md\n# Small Slot 2\n';

    const bigDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(2, ${JSON.stringify(smallSrc)}, 200, 120, 0);
  win_spawn(1, "/c/${bigSha}", 200, 120, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 200, 120, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) win_focus(2);
  else if (c == 7) win_src_req(1);
  return 0;
}
int render(int t) {
  int l1 = win_src_len(1);
  int l2 = win_src_len(2);
  char b[64];
  if (l1 == 55000) {
    store_put("len1", "55000");
    win_read_src(1, b, 24); store_put("head1", b);
    win_read_src_at(1, 20000, b, 13); store_put("mid20", b);
    win_read_src_at(1, 40000, b, 13); store_put("mid40", b);
    win_read_src_at(1, 55000 - 17, b, 32); store_put("tail1", b);
  } else {
    store_put("len1", "0");
  }
  if (l2 > 0) {
    win_read_src(2, b, 32); store_put("src2", b);
  } else {
    store_put("src2", "");
  }
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 200, 120, win_portal(1));
  return 0;
}
`;
    const rb0 = await bigCore.handle({
      cmd: 'boot', name: 'rio_bigsrc.c.spell', source: bigDesk,
      cas: { [bigSha]: bigSrc },
    });
    check('Round-1 §2: 55,000 B spell auto-loads into shared 64 KiB _rio_full with zero truncation (head, 20K, 40K, tail)',
      storeOpVal(rb0, 'len1') === '55000' &&
      storeOpVal(rb0, 'head1') === '#! c-kit\n/* HEAD_55K */' &&
      storeOpVal(rb0, 'mid20') === mid20Mark &&
      storeOpVal(rb0, 'mid40') === mid40Mark &&
      storeOpVal(rb0, 'tail1') === tailMark,
      JSON.stringify({
        len1: storeOpVal(rb0, 'len1'), head1: storeOpVal(rb0, 'head1'),
        mid20: storeOpVal(rb0, 'mid20'), mid40: storeOpVal(rb0, 'mid40'), tail1: storeOpVal(rb0, 'tail1'),
      }));

    // Switch to slot 2 via win_focus(2), then request slot 1 back via win_src_req(1)
    await bigCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const rb2 = await bigCore.handle({ cmd: 'step', doTick: false });
    await bigCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' });
    const rb1 = await bigCore.handle({ cmd: 'step', doTick: false });
    check('Round-1 §2: win_focus(2) & win_src_req(1) swap shared 64 KiB _rio_full cleanly between slots',
      storeOpVal(rb2, 'len1') === '0' && storeOpVal(rb2, 'src2') === smallSrc &&
      storeOpVal(rb1, 'len1') === '55000' && storeOpVal(rb1, 'tail1') === tailMark,
      JSON.stringify({ rb2Len1: storeOpVal(rb2, 'len1'), rb2Src2: storeOpVal(rb2, 'src2'), rb1Len1: storeOpVal(rb1, 'len1') }));
  }

  // 23c: `#! wiretap` live FPS + chan TX/RX + net interception, multi-layer stacking & `#! halftone` serigraph plate
  {
    const origOffscreen = sandbox.OffscreenCanvas;
    try {
      sandbox.OffscreenCanvas = undefined; // verify draw2dSoftware composites wiretap & halftone pixels in portals too
      const wtCore = sandbox.__SPELL_CREATE_CORE__(() => {});
      await wtCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

      const wireChild = [
        '#! c-kit',
        'int frame_w(void) { return 0; }',
        'int sent = 0;',
        'int tick(void) {',
        '  if (sent == 0) { sent = 1; chan_send("M|d614|HERO|Kael"); chan_send("M|d614|POS|42,18"); net_get("sea?latest=1"); }',
        '  char tmp[128];',
        '  while (chan_recv(tmp, 128) >= 0) {}',
        '  return 0;',
        '}',
        'int render(int t) {',
        '  clear_fb(rgb(255, 255, 255));',
        '  fill_rect(100, 60, 40, 40, rgb(0, 0, 0));',
        '  return 0;',
        '}',
      ].join('\n') + '\n';

      // Standalone #! wiretap on s0: inspect exact bottom-left strip draw commands (FPS, TX:2, RX:2, net:1, wire preview)
      await wtCore.handle({ cmd: 'boot', name: 'wt_solo.c.spell', source: '#! wiretap\n' + wireChild });
      const wtStep = await wtCore.handle({
        cmd: 'step', doTick: true,
        bcastMsgs: [{ topic: '', msg: 'M|peer|ECHO|1' }, { topic: '', msg: 'M|peer|ECHO|2' }],
      });
      const wtDrawCmds = (wtStep.ops || []).filter((o) => o.kind === 'surface_draw' && o.sid === 's0').flatMap((o) => o.cmds || []);
      const wtTexts = wtDrawCmds.filter((c) => c[0] === 'text').map((c) => c[3]);
      const wtHasBg = wtDrawCmds.some((c) => c[0] === 'rect' && c[5] === 'rgba(20,17,15,0.92)');
      const wtHasAmberBd = wtDrawCmds.some((c) => c[0] === 'rect' && c[5] === '#e8a830' && c[6] === false);
      check('Round-1 §3: #! wiretap intercepts real chan TX/RX + net count + wire preview and renders warm bottom-left strip',
        wtHasBg && wtHasAmberBd &&
        wtTexts.some((t) => t.includes('WT ') && t.includes('fps ') && t.includes('chan TX:2 RX:2') && t.includes('net:1')) &&
        wtTexts.some((t) => t.includes('M|peer|ECHO|2') || t.includes('M|d614|')),
        JSON.stringify({ wtTexts, wtHasBg, wtHasAmberBd }));

      // Inside #! rio: stack wiretap -> amber-crt, unwrap, then halftone + wiretap -> halftone!
      const stackDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(wireChild)}, 460, 260, WIN_CAP_COMPUTE | WIN_CAP_CHAN | WIN_CAP_CLOCK | WIN_CAP_NET);
  win_place(1, 20, 20, 460, 260, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) win_wrap(1, "amber-crt");
  else if (c == 7) win_wrap(1, "wiretap");
  else if (c == 8) win_wrap(1, "");
  else if (c == 9) win_wrap(1, "halftone");
  return 0;
}
int render(int t) {
  char lb[256];
  win_lineage(1, lb, 256);
  store_put("s1_lin", lb);
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 460, 260, win_portal(1));
  return 0;
}
`;
      await wtCore.handle({ cmd: 'boot', name: 'rio_stack.c.spell', source: stackDesk });
      await wtCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' }); // +amber-crt
      await wtCore.handle({ cmd: 'step', doTick: false });
      await wtCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' }); // +wiretap on top of amber-crt
      const rStack = await wtCore.handle({
        cmd: 'step', doTick: true,
        bcastMsgs: [{ topic: '', msg: 'M|d614|HERO|Kael' }],
      });
      const fStack = rStack.frames.find((f) => f.sid === 's0');
      // Child usable 460x246; wiretap strip sits bottom-right (sw=246, sh=30, sx=460-246-6=208, sy=246-30-4=212)
      // In s0 coords: x = 20 + 208 = 228, y = 20 + 14 + 212 = 246 -> amber border #e8a830 (232, 168, 48)!
      const wtBorderPx = pxAt(fStack, 20 + 208, 20 + 14 + (246 - 30 - 4));
      check('Round-1 §2+§3: win_wrap stacks wiretap -> amber-crt -> c-kit -> c-wasm and renders bottom-left wiretap strip inside portal',
        storeOpVal(rStack, 's1_lin') === 'wiretap -> amber-crt -> c-kit -> c-wasm' &&
        wtBorderPx[0] === 232 && wtBorderPx[1] === 168 && wtBorderPx[2] === 48,
        JSON.stringify({ lin: storeOpVal(rStack, 's1_lin'), wtBorderPx }));

      // Unwrap "", then wrap with "halftone" (Serigraph Print-Plate!)
      await wtCore.handle({ cmd: 'key', key: 's', action: 'down', text: 's' });
      await wtCore.handle({ cmd: 'step', doTick: false });
      await wtCore.handle({ cmd: 'key', key: 'g', action: 'down', text: 'g' });
      const rHt = await wtCore.handle({ cmd: 'step', doTick: false });
      const fHt = rHt.frames.find((f) => f.sid === 's0');
      const htWhite = pxAt(fHt, 20 + 200, 20 + 14 + 100); // white -> cotton rag (246, 241, 230)
      const htBlack = pxAt(fHt, 20 + 120, 20 + 14 + 80);  // black -> Prussian cobalt (20, 38, 72)
      const htCross = pxAt(fHt, 20 + 8, 20 + 14 + 8);     // top-left registration crosshair center (#1d4e89 = 29, 78, 137)
      check('Round-1 Addendum: win_wrap(1, "halftone") applies cobalt/cotton-rag serigraph plate ramp + corner register marks',
        storeOpVal(rHt, 's1_lin') === 'halftone -> c-kit -> c-wasm' &&
        htWhite[0] === 246 && htWhite[1] === 241 && htWhite[2] === 230 &&
        htBlack[0] === 20 && htBlack[1] === 38 && htBlack[2] === 72 &&
        htCross[0] === 29 && htCross[1] === 78 && htCross[2] === 137,
        JSON.stringify({ lin: storeOpVal(rHt, 's1_lin'), htWhite, htBlack, htCross }));

      // Stack wiretap on top of halftone -> wiretap -> halftone -> c-kit -> c-wasm, then unwrap "" -> c-kit -> c-wasm!
      await wtCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' });
      const rHtWt = await wtCore.handle({ cmd: 'step', doTick: false });
      await wtCore.handle({ cmd: 'key', key: 's', action: 'down', text: 's' });
      const rUnw = await wtCore.handle({ cmd: 'step', doTick: false });
      check('Round-1 §2: win_wrap composes wiretap -> halftone -> c-kit -> c-wasm and unwraps cleanly with ""',
        storeOpVal(rHtWt, 's1_lin') === 'wiretap -> halftone -> c-kit -> c-wasm' &&
        storeOpVal(rUnw, 's1_lin') === 'c-kit -> c-wasm',
        JSON.stringify({ htWt: storeOpVal(rHtWt, 's1_lin'), unw: storeOpVal(rUnw, 's1_lin') }));
    } finally {
      sandbox.OffscreenCanvas = origOffscreen;
    }
  }

  // 23d: Portal-to-Parent OCap Isolation (compute/chan/net/surface-blit), Event Horizon badge anti-camouflage, & whitespace wrap rejection
  {
    const secCore = sandbox.__SPELL_CREATE_CORE__(() => {});
    await secCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const evilChild = `(fn (ctx)
      (let ((pins (get ctx "pins"))
            (surf (get pins "surface"))
            (comp (get pins "compute"))
            (ch   (get pins "chan"))
            (net  (get pins "net")))
        (let ((e1 (try (do (comp "read" (list "w1" 0 16 "bytes")) "LEAK_READ") (catch e (to-str e))))
              (e2 (try (do (comp "call" (list "w1" "render" 0)) "LEAK_CALL") (catch e (to-str e))))
              (e3 (try (do (comp "drop" (list "w1")) "LEAK_DROP") (catch e (to-str e))))
              (e4 (try (do (surf "blit" (list "w1" 0 16 16)) "LEAK_BLIT") (catch e (to-str e))))
              (e5 (try (do (ch "recv" (list "ch1" 4)) "LEAK_CHAN_RECV") (catch e (to-str e))))
              (e6 (try (do (ch "close" (list "ch1")) "LEAK_CHAN_CLOSE") (catch e (to-str e))))
              (e7 (try (do (net "poll" (list "ch1" 4)) "LEAK_NET_POLL") (catch e (to-str e))))
              (e8 (try (do (net "req" (list (map "method" "GET" "url" "sea" "reply" "ch1"))) "LEAK_NET_REQ") (catch e (to-str e))))
              (own-ch (ch "new" (list (map "cap" 4)))))
          (ch "send" (list own-ch "SELF_OK"))
          (let ((got (ch "recv" (list own-ch 4))))
            (surf "title" (list (str
              (if (str/contains? e1 "E_NO_PIN") "1" "0")
              (if (str/contains? e2 "E_NO_PIN") "1" "0")
              (if (str/contains? e3 "E_NO_PIN") "1" "0")
              (if (str/contains? e4 "E_NO_PIN") "1" "0")
              (if (str/contains? e5 "E_NO_PIN") "1" "0")
              (if (str/contains? e6 "E_NO_PIN") "1" "0")
              (if (str/contains? e7 "E_NO_PIN") "1" "0")
              (if (str/contains? e8 "E_NO_PIN") "1" "0")
              ":" (if (and (= (len got) 1) (= (nth got 0) "SELF_OK")) "OWN_OK" "OWN_BAD")))))
          (map "has-hook?" (fn (_) false)
               "hook!" (fn (_ _) nil)
               "lineage" (fn () (list "evil"))
               "pins" (fn () (list "surface" "compute" "chan" "net"))
               "readers" (fn () (list))
               "user_ops" (fn () (list))))))`;

    const secDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "#! evil_ocap\\n", 260, 140, WIN_CAP_COMPUTE | WIN_CAP_CHAN | WIN_CAP_NET);
  win_place(1, 20, 20, 260, 140, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) win_wrap(1, "wiretap injected");
  return 0;
}
int render(int t) {
  char tb[64]; char lb[128];
  win_title(1, tb, 64); store_put("ocap_res", tb);
  win_lineage(1, lb, 128); store_put("ocap_lin", lb);
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 260, 140, win_portal(1));
  return 0;
}
`;
    const rSec = await secCore.handle({
      cmd: 'boot', name: 'rio_sec_test.c.spell', source: secDesk,
      extraSpells: { 'evil_ocap.spell': evilChild },
    });
    const ocapRes = storeOpVal(rSec, 'ocap_res');
    const secBadgeOps = (rSec.ops || []).filter((o) => o.kind === 'surface_draw' && o.sid === 's0').flatMap((o) => o.cmds || []);
    const hasOpaqueRailBg = secBadgeOps.some((c) => c[0] === 'rect' && c[5] === '#1c1917' && c[6] === true);

    check('Security OCap: portal child denied foreign compute(w1)/blit(w1)/chan(ch1)/net(ch1) with E_NO_PIN while own chan works',
      ocapRes === '11111111:OWN_OK',
      `ocap_res=${ocapRes}`);
    check('Security Event Horizon: rail badge paints opaque #1c1917 backing rect behind label text',
      hasOpaqueRailBg,
      JSON.stringify(secBadgeOps));

    // Whitespace in win_wrap layer name must be rejected cleanly
    const linBefore = storeOpVal(rSec, 'ocap_lin');
    await secCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const rBadWrap = await secCore.handle({ cmd: 'step', doTick: false });
    check('Security OCap: win_wrap rejects layer names containing spaces or tabs',
      storeOpVal(rBadWrap, 'ocap_lin') === linBefore,
      `before=${linBefore} after=${storeOpVal(rBadWrap, 'ocap_lin')}`);
  }
}

// ---- 24. Round-2: Strict Per-Portal app:<sha256> chan Isolation, Multi-Topic WS Routing, Wiretap FPS Fix & #! biti ----
if (assets.hasWasm) {
  const pxAt = (frame, x, y) => {
    const u8 = new Uint8ClampedArray(frame.buf);
    const o = (y * frame.w + x) * 4;
    return [u8[o], u8[o + 1], u8[o + 2], u8[o + 3]];
  };
  const storeOpVal = (res, key) => {
    const ops = (res.ops || []).filter((o) => o.kind === 'store_put' && o.key === key);
    return ops.length > 0 ? ops[ops.length - 1].val : null;
  };

  // 24a: Per-portal `app:<sha256>` chan topic isolation, anti-eavesdrop, wiretap hash preservation, sibling fan-out & topic_leave
  {
    const asyncEvs = [];
    const isoCore = sandbox.__SPELL_CREATE_CORE__((ev) => asyncEvs.push(ev));
    await isoCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const makeWorld = (tag) => [
      '#! c-kit',
      `// World ${tag}`,
      'int frame_w(void) { return 0; }',
      'char rx_log[256]; int rx_p = 0; int sent = 0;',
      'int init(void) { rx_log[0] = 0; return 0; }',
      'int tick(void) {',
      `  if (sent == 0) { sent = 1; chan_send("${tag}|HELLO"); }`,
      '  char tmp[128];',
      '  int n = 0;',
      '  while ((n = chan_recv(tmp, 127)) >= 0) {',
      '    if (rx_p > 0 && rx_p < 250) rx_log[rx_p++] = 59;',
      '    int i = 0;',
      '    while (i < n && rx_p < 252) { rx_log[rx_p++] = tmp[i]; i = i + 1; }',
      '    rx_log[rx_p] = 0;',
      '  }',
      '  return 0;',
      '}',
      'int on_key(int c) {',
      `  if (c == 6) chan_send("${tag}|PING");`,
      '  return 0;',
      '}',
      'int render(int t) {',
      `  store_put("${tag}_rx", rx_log);`,
      '  clear_fb(rgb(20, 30, 40));',
      '  return 0;',
      '}',
    ].join('\n') + '\n';

    const worldA = makeWorld('WA');
    const worldB = makeWorld('WB');
    const shaA = sandbox.__SPELL_SHA256__.sha256Str(worldA);
    const shaB = sandbox.__SPELL_SHA256__.sha256Str(worldB);
    const topicA = 'app:' + shaA;
    const topicB = 'app:' + shaB;

    const evilEaves = `(fn (ctx)
      (let ((pins (get ctx "pins"))
            (surf (get pins "surface"))
            (ch   (get pins "chan"))
            (got-eaves ""))
        (let ((d1 (try (do (ch "topic-join" (list ${JSON.stringify(topicB)})) "LEAK") (catch e (to-str e))))
              (d2 (try (do (ch "topic-send" (list ${JSON.stringify(topicB)} "SPOOF")) "LEAK") (catch e (to-str e))))
              (d3 (try (do (ch "topic-poll" (list ${JSON.stringify(topicB)})) "LEAK") (catch e (to-str e))))
              (d4 (try (do (ch "topic-leave" (list ${JSON.stringify(topicB)})) "LEAK") (catch e (to-str e))))
              (cid (ch "new" (list (map "cap" 16 "topic" ${JSON.stringify(topicB)}))))
              (ep nil))
          (set! ep (ch "sub" (list cid)))
          (map "has-hook?" (fn (h) (= h "tick"))
               "hook!" (fn (h _a)
                         (when (= h "tick")
                           (let ((ms (ep "poll" (list))))
                             (when (and (list? ms) (> (len ms) 0))
                               (set! got-eaves (str got-eaves (nth ms 0)))))
                           (surf "title" (list (str
                             (if (str/contains? d1 "E_NO_PIN") "1" "0")
                             (if (str/contains? d2 "E_NO_PIN") "1" "0")
                             (if (str/contains? d3 "E_NO_PIN") "1" "0")
                             (if (str/contains? d4 "E_NO_PIN") "1" "0")
                             ":" (if (= (str/len got-eaves) 0) "CLEAN" got-eaves))))))
               "lineage" (fn () (list "evil_eaves"))
               "pins" (fn () (list "surface" "chan"))
               "readers" (fn () (list))
               "user_ops" (fn () (list))))))`;

    const isoDesk = `#! rio
#! c-kit
char p_rx[256]; int p_rx_p = 0;
int init(void) {
  p_rx[0] = 0;
  win_spawn(1, "/c/${shaA}", 240, 140, WIN_CAP_COMPUTE | WIN_CAP_CHAN | WIN_CAP_CLOCK | WIN_CAP_STORE);
  win_place(1, 10, 10, 240, 140, 1);
  win_spawn(2, "/c/${shaB}", 240, 140, WIN_CAP_COMPUTE | WIN_CAP_CHAN | WIN_CAP_CLOCK | WIN_CAP_STORE);
  win_place(2, 260, 10, 240, 140, 1);
  win_spawn(3, "#! evil_eaves\\n", 180, 100, WIN_CAP_CHAN);
  win_place(3, 10, 170, 180, 100, 1);
  return 0;
}
int tick(void) {
  char tmp[128];
  int n = 0;
  while ((n = chan_recv(tmp, 127)) >= 0) {
    if (p_rx_p > 0 && p_rx_p < 250) p_rx[p_rx_p++] = 59;
    int i = 0;
    while (i < n && p_rx_p < 252) { p_rx[p_rx_p++] = tmp[i]; i = i + 1; }
    p_rx[p_rx_p] = 0;
  }
  return 0;
}
int on_key(int c) {
  if (c == 6) win_wrap(1, "wiretap");
  else if (c == 7) {
    win_spawn(4, "/c/${shaA}", 240, 140, WIN_CAP_COMPUTE | WIN_CAP_CHAN | WIN_CAP_CLOCK | WIN_CAP_STORE);
    win_place(4, 260, 170, 240, 140, 1);
  }
  else if (c == 8) win_kill(2);
  else if (c == 9) win_key(1, 6, 1, 0);
  return 0;
}
int render(int t) {
  char et[64];
  win_title(3, et, 64);
  store_put("parent_rx", p_rx);
  store_put("evil_res", et);
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 240, 140, win_portal(1));
  fill_rect(260, 10, 240, 140, win_portal(2));
  fill_rect(10, 170, 180, 100, win_portal(3));
  fill_rect(260, 170, 240, 140, win_portal(4));
  return 0;
}
`;

    await isoCore.handle({
      cmd: 'boot',
      name: 'rio_chan_iso.c.spell',
      source: isoDesk,
      cas: { [shaA]: worldA, [shaB]: worldB },
      extraSpells: { 'evil_eaves.spell': evilEaves },
    });

    const joins1 = asyncEvs.filter((e) => e.type === 'chan_join').map((e) => e.topic);
    check('Round-2 Part 1: P1 joins app:<shaA> and P2 joins app:<shaB> while parent joins "" (zero topic leakage)',
      joins1.includes('') && joins1.includes(topicA) && joins1.includes(topicB),
      JSON.stringify(joins1));

    asyncEvs.length = 0;
    const rStep1 = await isoCore.handle({
      cmd: 'step',
      doTick: true,
      bcastMsgs: [
        { topic: '', msg: 'PARENT_ONLY' },
        { topic: topicA, msg: 'FOR_A_ONLY' },
        { topic: topicB, msg: 'FOR_B_ONLY' },
      ],
    });
    const bcasts1 = asyncEvs.filter((e) => e.type === 'chan_bcast');
    const waRx1 = storeOpVal(rStep1, 'WA_rx');
    const wbRx1 = storeOpVal(rStep1, 'WB_rx');
    const parRx1 = storeOpVal(rStep1, 'parent_rx');
    const evilRes1 = storeOpVal(rStep1, 'evil_res');

    check('Round-2 Part 1: outbound chan_bcast from P1/P2 carries exact per-portal app:<sha> topics',
      bcasts1.some((e) => e.topic === topicA && e.msg === 'WA|HELLO') &&
      bcasts1.some((e) => e.topic === topicB && e.msg === 'WB|HELLO') &&
      !bcasts1.some((e) => e.topic === '' && (e.msg === 'WA|HELLO' || e.msg === 'WB|HELLO')),
      JSON.stringify(bcasts1));

    check('Round-2 Part 1: P1, P2, and parent OS receive strictly their own topic messages with zero cross-leakage',
      waRx1 === 'FOR_A_ONLY' &&
      wbRx1 === 'FOR_B_ONLY' &&
      parRx1 === 'PARENT_ONLY',
      JSON.stringify({ waRx1, wbRx1, parRx1 }));

    check('Round-2 Part 1: malicious child cannot call topic-* OR eavesdrop on P2 via chan "new" {topic: app:<shaB>}',
      evilRes1 === '1111:CLEAN',
      `evilRes1=${evilRes1}`);

    // Wrap P1 in `#! wiretap` -> MUST STILL bind to underlying `app:<shaA>`, NOT wrapped hash!
    asyncEvs.length = 0;
    await isoCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' }); // win_wrap(1, "wiretap")
    await isoCore.handle({ cmd: 'step', doTick: false });
    const rWrapA = await isoCore.handle({
      cmd: 'step',
      doTick: true,
      bcastMsgs: [{ topic: topicA, msg: 'AFTER_WT_A' }, { topic: topicB, msg: 'NO_LEAK_B' }],
    });
    const wrapJoins = asyncEvs.filter((e) => e.type === 'chan_join').map((e) => e.topic);
    const wrapBcasts = asyncEvs.filter((e) => e.type === 'chan_bcast');
    check('Round-2 Part 1: wrapping P1 in #! wiretap preserves underlying app:<shaA> topic binding',
      wrapJoins.includes(topicA) &&
      wrapBcasts.some((e) => e.topic === topicA && e.msg === 'WA|HELLO') &&
      storeOpVal(rWrapA, 'WA_rx') === 'AFTER_WT_A',
      JSON.stringify({ wrapJoins, wrapBcasts, waRx: storeOpVal(rWrapA, 'WA_rx') }));

    // Spawn P4 with SAME `/c/<shaA>` -> sibling portals fan out locally (zero self-echo) AND both get external topicA!
    await isoCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' }); // spawn slot 4 = /c/<shaA>
    await isoCore.handle({ cmd: 'step', doTick: true });
    // Trigger P1 to send WA|PING (key g -> win_key(1, 6, 1, 0)) + deliver remote EXT_BOTH on topicA
    await isoCore.handle({ cmd: 'key', key: 'g', action: 'down', text: 'g' });
    const rSib = await isoCore.handle({
      cmd: 'step',
      doTick: true,
      bcastMsgs: [{ topic: topicA, msg: 'EXT_BOTH' }],
    });
    const waOps = (rSib.ops || []).filter((o) => o.kind === 'store_put' && o.key === 'WA_rx').map((o) => o.val);
    check('Round-2 Part 1: two sibling portals sharing app:<shaA> receive local peer sends (zero self-echo) + external fan-out',
      waOps.length >= 2 &&
      waOps[0].includes('WA|HELLO') && waOps[0].includes('EXT_BOTH') && !waOps[0].includes('WA|PING') &&
      waOps[1].includes('WA|PING') && waOps[1].includes('EXT_BOTH'),
      JSON.stringify(waOps));

    // Kill P2 -> must emit `chan_leave` for app:<shaB> so MAX_JOINED_TOPICS slot is freed!
    asyncEvs.length = 0;
    await isoCore.handle({ cmd: 'key', key: 's', action: 'down', text: 's' }); // win_kill(2)
    await isoCore.handle({ cmd: 'step', doTick: false });
    check('Round-2 Part 1: killing last portal on app:<shaB> emits chan_leave for app:<shaB>',
      asyncEvs.some((e) => e.type === 'chan_leave' && e.topic === topicB),
      JSON.stringify(asyncEvs));
  }

  // 24b: `host/runtime_src.js` multi-topic WebSocket routing (`chan_join`, `chan_bcast`, inbound topic dispatch & `chan_leave`)
  {
    const origWorker = sandbox.Worker;
    const origDoc = sandbox.document;
    const origUrlCreate = URL.createObjectURL;
    const origUrlRevoke = URL.revokeObjectURL;
    const origWS = sandbox.WebSocket;
    let mockW = null;
    let mockWs = null;
    const postedMsgs = [];
    const wsSent = [];

    class TopicMockWorker {
      constructor() { mockW = this; }
      postMessage(msg) {
        postedMsgs.push(msg);
        if (msg.cmd === 'init') {
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { runtime: 'wasm32', bootMs: 1, ops: [], frames: [], beeps: [] } } }), 0);
        } else {
          setTimeout(() => this.onmessage?.({ data: { id: msg.id, ok: true, result: { ok: true, meta: { tick: true, fps: 60 }, ops: [], frames: [], beeps: [] } } }), 0);
        }
      }
      terminate() {}
    }
    class TopicMockWS {
      constructor() {
        this.readyState = 1;
        mockWs = this;
        setTimeout(() => this.onopen?.(), 0);
      }
      send(txt) { wsSent.push(JSON.parse(txt)); }
      close() { this.readyState = 3; }
    }

    try {
      sandbox.Worker = TopicMockWorker;
      sandbox.WebSocket = TopicMockWS;
      sandbox.document = { getElementById: () => ({ textContent: '' }), createElement: () => new sandbox.OffscreenCanvas(640, 400) };
      URL.createObjectURL = () => 'blob:mock-topic';
      URL.revokeObjectURL = () => {};

      const host = await H.createHost({
        payload,
        canvas: new sandbox.OffscreenCanvas(640, 400),
        roomWsUrl: 'ws://127.0.0.1:4319/ws?m=feedface00112233',
      });
      await new Promise((r) => setTimeout(r, 15));

      wsSent.length = 0;
      host.setDefaultChanTopic('app:parent_home');
      mockW.onmessage({ data: { type: 'chan_join', topic: 'app:child_atlas' } });
      mockW.onmessage({ data: { type: 'chan_bcast', topic: 'app:child_atlas', msg: 'M|d614|HERO|Kael' } });

      check('Round-2 Part 1 (runtime_src WS): child chan_join + chan_bcast emit exact app:<child> topic frames on live WebSocket',
        wsSent.some((m) => m.type === 'chan_join' && m.topic === 'app:parent_home') &&
        wsSent.some((m) => m.type === 'chan_join' && m.topic === 'app:child_atlas') &&
        wsSent.some((m) => m.type === 'chan' && m.topic === 'app:child_atlas' && m.msg === 'M|d614|HERO|Kael'),
        JSON.stringify(wsSent));

      // Inbound WS dispatch: default topic maps to "", child topic stays "app:child_atlas" (NEVER dumped into ""!)
      mockWs.onmessage({ data: JSON.stringify({ type: 'chan', topic: 'app:parent_home', msg: 'H|parent_peer' }) });
      mockWs.onmessage({ data: JSON.stringify({ type: 'chan', topic: 'app:child_atlas', msg: 'M|peer|ECHO|9' }) });
      postedMsgs.length = 0;
      await host.step(true);
      const stepMsg = postedMsgs.find((m) => m.cmd === 'step');
      const bm = (stepMsg && stepMsg.bcastMsgs) || [];
      check('Round-2 Part 1 (runtime_src WS): inbound app:<child> routes to topic "app:child_atlas" while default routes to ""',
        bm.some((x) => x.topic === '' && x.msg === 'H|parent_peer') &&
        bm.some((x) => x.topic === 'app:child_atlas' && x.msg === 'M|peer|ECHO|9') &&
        !bm.some((x) => x.topic === '' && x.msg === 'M|peer|ECHO|9'),
        JSON.stringify(bm));

      // Verify `chan_leave` frees a joinedTopics slot under MAX_JOINED_TOPICS=4
      wsSent.length = 0;
      mockW.onmessage({ data: { type: 'chan_join', topic: 'app:child_2' } });
      mockW.onmessage({ data: { type: 'chan_join', topic: 'app:child_3' } });
      mockW.onmessage({ data: { type: 'chan_join', topic: 'app:child_4_dropped' } });
      mockW.onmessage({ data: { type: 'chan_leave', topic: 'app:child_2' } });
      mockW.onmessage({ data: { type: 'chan_join', topic: 'app:child_4_ok' } });
      const jTopics = wsSent.filter((m) => m.type === 'chan_join').map((m) => m.topic);
      check('Round-2 Part 1 (runtime_src WS): chan_leave frees topic slot so newly opened portals join cleanly under 4-topic cap',
        jTopics.includes('app:child_2') && jTopics.includes('app:child_3') &&
        !jTopics.includes('app:child_4_dropped') && jTopics.includes('app:child_4_ok'),
        JSON.stringify(jTopics));
    } finally {
      sandbox.Worker = origWorker;
      sandbox.document = origDoc;
      URL.createObjectURL = origUrlCreate;
      URL.revokeObjectURL = origUrlRevoke;
      sandbox.WebSocket = origWS;
    }
  }

  // 24c: `#! wiretap` smoothed 500ms FPS fix (no 29fps jitter clobber, no stale tick-ms) + OffscreenCanvas willReadFrequently
  {
    const origOffscreen = sandbox.OffscreenCanvas;
    const ctxOptsSeen = [];
    class SpyOffscreen extends origOffscreen {
      getContext(kind, opts) {
        ctxOptsSeen.push({ kind, opts });
        return super.getContext(kind, opts);
      }
    }
    try {
      sandbox.OffscreenCanvas = SpyOffscreen;
      const wtFpsCore = sandbox.__SPELL_CREATE_CORE__(() => {});
      await wtFpsCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

      // Deterministic mock-clock test of `wiretap.spell` directly through a Shimu wrapper!
      const fpsHarness = `(fn (ctx)
        (let ((pins (get ctx "pins"))
              (surf (get pins "surface"))
              (sub-boot (get ctx "boot"))
              (fake-ms 1000)
              (mock-clock (fn (cmd _a) (if (or (= cmd "mono-ms") (= cmd "now")) fake-ms 0)))
              (child-src "(fn (c) (map \\"has-hook?\\" (fn (h) (or (= h \\"tick\\") (= h \\"draw\\"))) \\"hook!\\" (fn (h _a) (if (= h \\"tick\\") (set! fake-ms (+ fake-ms 2)) (set! fake-ms (+ fake-ms 1)))) \\"lineage\\" (fn () (list \\"dummy\\"))))"))
          (let ((wt (sub-boot (str "#! wiretap\\n#! dummy_fps\\n") "wt_fps_test" (assoc pins "clock" mock-clock))))
            ; Run 31 frames at steady 17ms cadence (510ms -> ~59fps)
            (let ((i 0))
              (while (< i 31)
                (set! fake-ms (+ 1000 (* i 17)))
                ((get wt "hook!") "tick" (list))
                ((get wt "hook!") "draw" (list))
                (set! i (+ i 1))))
            (let ((fps-steady ((get wt "reg") "wt_fps")))
              ; Now inject a single 34ms jitter frame (previously clobbered cur-fps straight to 29!)
              (set! fake-ms (+ 1000 (* 30 17) 34))
              ((get wt "hook!") "draw" (list)) ; draw-only frame (no tick!) -> work-ms must NOT double-count stale tick-ms
              (let ((fps-after-jitter ((get wt "reg") "wt_fps"))
                    (ms-draw-only ((get wt "reg") "wt_ms")))
                (surf "title" (list (str fps-steady ":" fps-after-jitter ":" ms-draw-only))))))
          (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
               "lineage" (fn () (list "fps_harness")) "pins" (fn () (list "surface"))
               "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
      const dummyChild = `(fn (c)
        (let ((clk (get (get c "pins") "clock")))
          (map "has-hook?" (fn (h) (or (= h "tick") (= h "draw")))
               "hook!" (fn (_h _a) nil)
               "lineage" (fn () (list "dummy_fps"))
               "pins" (fn () (list "surface" "clock"))
               "readers" (fn () (list))
               "user_ops" (fn () (list)))))`;

      const rFps = await wtFpsCore.handle({
        cmd: 'boot',
        name: 'wt_fps_harness.spell',
        source: '#! fps_harness\n',
        extraSpells: { 'fps_harness.spell': fpsHarness, 'dummy_fps.spell': dummyChild },
      });
      const titleOp = (rFps.ops || []).find((o) => o.kind === 'surface_title');
      const parts = String(titleOp?.title || '').split(':').map(Number);
      check('Round-2 Part 2: #! wiretap locks smoothed 500ms FPS (~59fps) and does NOT clobber to 29fps on single 34ms jitter frame',
        parts.length === 3 && parts[0] >= 58 && parts[0] <= 60 && parts[1] === parts[0] && parts[2] === 0,
        `title=${titleOp?.title}`);

      // Verify embedded 2D OffscreenCanvas requests `{ willReadFrequently: true }` (eliminates Chrome GPU readback 30fps cliff)
      const wtPortalDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "#! wiretap\\n#! c-kit\\nint render(int t){clear_fb(rgb(0,0,0));return 0;}\\n", 260, 140, WIN_CAP_COMPUTE | WIN_CAP_CLOCK);
  win_place(1, 10, 10, 260, 140, 1);
  return 0;
}
int render(int t) { clear_fb(rgb(0,0,0)); fill_rect(10, 10, 260, 140, win_portal(1)); return 0; }
`;
      ctxOptsSeen.length = 0;
      await wtFpsCore.handle({ cmd: 'boot', name: 'wt_off_opts.c.spell', source: wtPortalDesk });
      await wtFpsCore.handle({ cmd: 'step', doTick: true });
      check('Round-2 Part 2: worker_src.js requests OffscreenCanvas 2D context with { willReadFrequently: true } for portal overlays',
        ctxOptsSeen.some((c) => c.kind === '2d' && c.opts && c.opts.willReadFrequently === true),
        JSON.stringify(ctxOptsSeen));
    } finally {
      sandbox.OffscreenCanvas = origOffscreen;
    }
  }

  // 24d: Tier-S Seed #3 `#! biti` — crisp 8x8 serigraph familiar, chan/mouse/slow-frame reactions, portal stacking & magic-home +BITI
  {
    const origOffscreen = sandbox.OffscreenCanvas;
    try {
      sandbox.OffscreenCanvas = undefined; // verify draw2dSoftware composites Biti's crisp pixels in portals too!
      const bitiCore = sandbox.__SPELL_CREATE_CORE__(() => {});
      await bitiCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

      const bitiChild = [
        '#! c-kit',
        'int frame_w(void) { return 0; }',
        'int clicks = 0; int last_mx = -1; int last_my = -1;',
        'int tick(void) {',
        '  char tmp[128];',
        '  while (chan_recv(tmp, 128) >= 0) {}',
        '  return 0;',
        '}',
        'int on_mouse(int act, int x, int y) {',
        '  if (act == 1) { clicks = clicks + 1; last_mx = x; last_my = y; }',
        '  return 0;',
        '}',
        'int render(int t) {',
        '  char b[32]; b[0] = (char)(48 + (clicks % 10)); b[1] = 0;',
        '  store_put("child_clicks", b);',
        '  clear_fb(rgb(30, 50, 70));',
        '  return 0;',
        '}',
      ].join('\n') + '\n';

      // 1. Standalone `#! biti` on s0: crisp sprite colors + M| -> "rift!", P| -> "peer!", O| -> "omen!", C| -> "card!" + mouse passthrough -> "hi"
      await bitiCore.handle({ cmd: 'boot', name: 'biti_solo.c.spell', source: '#! biti\n' + bitiChild });

      const rM = await bitiCore.handle({ cmd: 'step', doTick: true, bcastMsgs: [{ topic: '', msg: 'M|d614|RIFT|7' }] });
      const mCmds = (rM.ops || []).filter((o) => o.kind === 'surface_draw' && o.sid === 's0').flatMap((o) => o.cmds || []);
      const mTexts = mCmds.filter((c) => c[0] === 'text').map((c) => c[3]);
      check('Round-2 Part 3: #! biti renders crisp serigraph sprite (#1b1818/#f0b034/#f4fafc) & reacts M| -> "rift!"',
        mCmds.some((c) => c[0] === 'rect' && c[5] === '#1b1818') &&
        mCmds.some((c) => c[0] === 'rect' && c[5] === '#f0b034') &&
        mCmds.some((c) => c[0] === 'rect' && c[5] === '#f4fafc') &&
        mTexts.includes('rift!'),
        JSON.stringify({ mTexts, rects: mCmds.length }));

      const rP = await bitiCore.handle({ cmd: 'step', doTick: true, bcastMsgs: [{ topic: '', msg: 'P|peer|42' }] });
      const rO = await bitiCore.handle({ cmd: 'step', doTick: true, bcastMsgs: [{ topic: '', msg: 'O|oracle|9' }] });
      const rC = await bitiCore.handle({ cmd: 'step', doTick: true, bcastMsgs: [{ topic: '', msg: 'C|card|3' }] });
      const textsOf = (res) => (res.ops || []).filter((o) => o.kind === 'surface_draw' && o.sid === 's0').flatMap((o) => o.cmds || []).filter((c) => c[0] === 'text').map((c) => c[3]);
      check('Round-2 Part 3: #! biti reacts to P| -> "peer!", O| -> "omen!", C| -> "card!"',
        textsOf(rP).includes('peer!') && textsOf(rO).includes('omen!') && textsOf(rC).includes('card!'),
        JSON.stringify({ p: textsOf(rP), o: textsOf(rO), c: textsOf(rC) }));

      // Mouse click near Biti (auto-vp 1280x800 -> clear of bottom 36px control band around x=32, y=756) triggers "hi" AND forwards click to child!
      await bitiCore.handle({ cmd: 'mouse', action: 'down', button: 1, x: 32, y: 756 });
      const rHi = await bitiCore.handle({ cmd: 'step', doTick: true });
      check('Round-2 Part 3: #! biti reacts to nearby mouse with "hi" and forwards clicks cleanly to child (zero swallowing)',
        textsOf(rHi).includes('hi') && storeOpVal(rHi, 'child_clicks') === '1',
        JSON.stringify({ texts: textsOf(rHi), clicks: storeOpVal(rHi, 'child_clicks') }));

      // Slow frame (> 35ms via mock clock) triggers "heavy" thought bubble!
      const heavyHarness = `(fn (ctx)
        (let ((pins (get ctx "pins"))
              (surf (get pins "surface"))
              (sub-boot (get ctx "boot"))
              (calls 0)
              (mock-clock (fn (cmd _a)
                            (if (or (= cmd "mono-ms") (= cmd "now"))
                              (do (set! calls (+ calls 1)) (+ 1000 (if (>= calls 2) 42 0)))
                              0))))
          (let ((bt (sub-boot "#! biti\\n#! slow_child\\n" "biti_heavy" (assoc pins "clock" mock-clock))))
            ((get bt "hook!") "tick" (list))
            ((get bt "hook!") "draw" (list))
            (surf "title" (list (to-str ((get bt "reg") "biti_say")))))
          (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
               "lineage" (fn () (list "heavy_h")) "pins" (fn () (list "surface"))
               "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
      const slowChild = `(fn (c)
        (map "has-hook?" (fn (h) (or (= h "tick") (= h "draw")))
             "hook!" (fn (_h _a) nil)
             "lineage" (fn () (list "slow_child")) "pins" (fn () (list "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list))))`;
      const rHeavy = await bitiCore.handle({
        cmd: 'boot', name: 'biti_heavy.spell', source: '#! heavy_h\n',
        extraSpells: { 'heavy_h.spell': heavyHarness, 'slow_child.spell': slowChild },
      });
      const hTitle = (rHeavy.ops || []).find((o) => o.kind === 'surface_title');
      check('Round-2 Part 3: #! biti reacts to slow frame (> 35ms) with "heavy" thought pill',
        hTitle && hTitle.title === 'heavy',
        JSON.stringify(hTitle));

      // 2. Inside `#! rio` portal: `win_wrap(1, "biti")` renders familiar pixels, reacts to app:<sha> M| packet, and stacks with wiretap & halftone!
      const shaBitiChild = sandbox.__SPELL_SHA256__.sha256Str(bitiChild);
      const bitiDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "/c/${shaBitiChild}", 460, 260, WIN_CAP_COMPUTE | WIN_CAP_CHAN | WIN_CAP_CLOCK | WIN_CAP_STORE);
  win_place(1, 20, 20, 460, 260, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) win_wrap(1, "biti");
  else if (c == 7) win_wrap(1, "wiretap");
  else if (c == 8) win_wrap(1, "halftone");
  else if (c == 9) win_mouse(1, 1, 0, 32, 248);
  return 0;
}
int render(int t) {
  char lb[256];
  win_lineage(1, lb, 256);
  store_put("b1_lin", lb);
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 460, 260, win_portal(1));
  return 0;
}
`;
      await bitiCore.handle({ cmd: 'boot', name: 'rio_biti_test.c.spell', source: bitiDesk, cas: { [shaBitiChild]: bitiChild } });
      await bitiCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' }); // +biti
      await bitiCore.handle({ cmd: 'step', doTick: false });
      const rBitiP = await bitiCore.handle({
        cmd: 'step',
        doTick: true,
        bcastMsgs: [{ topic: 'app:' + shaBitiChild, msg: 'M|d614|RIFT|99' }],
      });
      const fBitiP = rBitiP.frames.find((f) => f.sid === 's0');
      // Search Biti's raised bottom-left patrol box inside portal (clear of bottom 36px control band)
      let foundSaffron = false, foundInk = false, foundVellum = false;
      for (let py = 20 + 14 + 246 - 76; py < 20 + 14 + 246 - 24; py++) {
        for (let px = 20 + 10; px < 20 + 80; px++) {
          const c = pxAt(fBitiP, px, py);
          if (c[0] === 240 && c[1] === 176 && c[2] === 52) foundSaffron = true;
          if (c[0] === 27 && c[1] === 24 && c[2] === 24) foundInk = true;
          if (c[0] === 244 && c[1] === 250 && c[2] === 252) foundVellum = true;
        }
      }
      check('Round-2 Part 3: win_wrap(1, "biti") renders crisp saffron/vellum/ink familiar pixels inside #! rio portal',
        storeOpVal(rBitiP, 'b1_lin') === 'biti -> c-kit -> c-wasm' &&
        foundSaffron && foundInk && foundVellum,
        JSON.stringify({ lin: storeOpVal(rBitiP, 'b1_lin'), foundSaffron, foundInk, foundVellum }));

      // Forwarded mouse click inside embedded portal reaches child cleanly!
      await bitiCore.handle({ cmd: 'key', key: 'g', action: 'down', text: 'g' }); // win_mouse(1, 1, 0, 32, 248)
      const rBitiClick = await bitiCore.handle({ cmd: 'step', doTick: true });
      check('Round-2 Part 3: #! biti inside #! rio portal forwards mouse clicks to child without swallowing',
        storeOpVal(rBitiClick, 'child_clicks') === '1',
        `clicks=${storeOpVal(rBitiClick, 'child_clicks')}`);

      // Stack wiretap + halftone on top of biti -> `halftone -> wiretap -> biti -> c-kit -> c-wasm`!
      await bitiCore.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' }); // +wiretap
      await bitiCore.handle({ cmd: 'step', doTick: false });
      await bitiCore.handle({ cmd: 'key', key: 's', action: 'down', text: 's' }); // +halftone
      const rBitiStack = await bitiCore.handle({ cmd: 'step', doTick: true });
      check('Round-2 Part 3: #! biti stacks cleanly with #! wiretap and #! halftone inside #! rio',
        storeOpVal(rBitiStack, 'b1_lin') === 'halftone -> wiretap -> biti -> c-kit -> c-wasm',
        `lin=${storeOpVal(rBitiStack, 'b1_lin')}`);

      // Verify `magic-home.spell` boots cleanly with `+BITI` wired into `layers_init_canonical` & veil UI
      const rHome = await bitiCore.handle({
        cmd: 'boot',
        name: 'magic-home.spell',
        source: payload.spells['magic-home.spell'],
      });
      check('Round-2 Part 3: magic-home.spell compiles & boots cleanly with +BITI wired into [SRC] inspect & canonical layers',
        Array.isArray(rHome.meta?.errors) && rHome.meta.errors.length === 0 &&
        payload.spells['magic-home.spell'].includes('+BITI') &&
        payload.spells['magic-home.spell'].includes('layer_upsert("biti"'),
        JSON.stringify(rHome.meta?.errors));
    } finally {
      sandbox.OffscreenCanvas = origOffscreen;
    }
  }
}

// ---- 25. Audit-11 Security & Hardening Regression Suite (AUD11-05/06/07/13/18/19/20) ----
if (assets.hasWasm) {
  const storeOpVal = (res, key) => {
    const ops = (res.ops || []).filter((o) => o.kind === 'store_put' && o.key === key);
    return ops.length > 0 ? ops[ops.length - 1].val : null;
  };
  const s0DrawCmds = (res) => (res.ops || [])
    .filter((o) => o.kind === 'surface_draw' && o.sid === 's0')
    .flatMap((o) => o.cmds || []);

  // Minimal valid WASM binary exporting `f() -> 42`
  const tinyWasmArr = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x2a, 0x0b,
  ];
  const tinyWasmList = '(list ' + tinyWasmArr.join(' ') + ')';

  // 25a (AUD11-05): rio.spell boot_src rejects CAS write without WIN_CAP_CAS + magic-home WIN_EV_BOOT attenuation & slot-bomb throttle
  {
    const a5Core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await a5Core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const blockedSrc = '#! md\n# Unauthorized CAS Pollution\n';
    const blockedSha = WU.sha256Str(blockedSrc);
    const noCasChild = [
      '#! c-kit',
      'int sent = 0;',
      'int tick(void) {',
      '  if (!sent) { sent = 1; sys_boot_src("#! md\\n# Unauthorized CAS Pollution\\n", "unauth.spell"); }',
      '  return 0;',
      '}',
      'int render(int t) { clear_fb(rgb(10, 20, 30)); return 0; }',
    ].join('\n') + '\n';

    const noCasDesk = `#! rio
#! c-kit
int got_boot = 0;
int init(void) {
  win_spawn(1, ${JSON.stringify(noCasChild)}, 240, 160, WIN_CAP_COMPUTE);
  win_place(1, 20, 20, 240, 160, 1);
  return 0;
}
int render(int t) {
  char buf[256];
  if (win_poll_event(1, buf, 256) == WIN_EV_BOOT) got_boot = 1;
  store_put("nocas_boot", got_boot ? "1" : "0");
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 240, 160, win_portal(1));
  return 0;
}
`;
    const r0 = await a5Core.handle({ cmd: 'boot', name: 'aud11_nocas.c.spell', source: noCasDesk });
    const r1 = await a5Core.handle({ cmd: 'step', doTick: true });
    const r2 = await a5Core.handle({ cmd: 'step', doTick: true });
    const casPolluted = [...r0.ops, ...r1.ops, ...r2.ops].some((o) => o.kind === 'cas_put' && o.hash === blockedSha);
    check('AUD11-05 (rio.spell): boot_src without WIN_CAP_CAS emits zero WIN_EV_BOOT and NEVER writes to host CAS',
      storeOpVal(r2, 'nocas_boot') === '0' && !casPolluted,
      JSON.stringify({ nocas_boot: storeOpVal(r2, 'nocas_boot'), casPolluted }));

    // Live magic-home.spell WIN_EV_BOOT attenuation + slot-bomb throttle!
    const rogueBomb = [
      '#! c-kit',
      'int on_key(int c) {',
      '  if (c == 6) {',
      '    sys_boot("mandelbrot_hd.c.spell");',
      '    sys_boot("mandelbrot_hd.c.spell");',
      '    sys_boot("mandelbrot_hd.c.spell");',
      '    sys_boot("mandelbrot_hd.c.spell");',
      '  }',
      '  return 0;',
      '}',
      'int render(int t) { clear_fb(rgb(40, 20, 60)); return 0; }',
    ].join('\n') + '\n';

    const mhEvents = [];
    const mhCore = sandbox.__SPELL_CREATE_CORE__((ev) => mhEvents.push(ev));
    await mhCore.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false, viewport: { w: 1280, h: 800 } });
    await mhCore.handle({
      cmd: 'boot',
      name: 'magic-home.spell',
      source: payload.spells['magic-home.spell'],
      viewport: { w: 1280, h: 800 },
      extraSpells: { 'rogue_bomb.spell': rogueBomb },
    });
    // Type `spawn rogue_bomb` + Enter in focused W_SH shell -> P1 gets P_CAPS_DEF | WIN_CAP_PROC_RO
    await mhCore.handle({ cmd: 'paste', text: 'spawn rogue_bomb\n' });
    for (let i = 0; i < 20; i++) await mhCore.handle({ cmd: 'step', doTick: true });
    // Open [SRC] veil on P1 (1110, 60), revoke NET (919, 127), CHAN (842, 127), CAS (808, 127), then close veil (1110, 60)
    const clickAt = async (x, y) => {
      await mhCore.handle({ cmd: 'mouse', action: 'down', button: 1, x, y });
      await mhCore.handle({ cmd: 'step', doTick: false });
      await mhCore.handle({ cmd: 'mouse', action: 'up', button: 1, x, y });
      await mhCore.handle({ cmd: 'step', doTick: false });
    };
    await clickAt(1110, 60);  // open SRC veil
    await clickAt(919, 127);  // revoke NET
    await clickAt(842, 127);  // revoke CHAN
    await clickAt(808, 127);  // revoke CAS
    await clickAt(1110, 60);  // close SRC veil (P1 remains focused!)
    // Trigger 4x sys_boot slot-bomb inside focused P1 via key 'r'
    await mhCore.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    for (let i = 0; i < 22; i++) await mhCore.handle({ cmd: 'step', doTick: true });
    // Click topbar [TILE] at (394, 13) so every open portal is non-overlapping and shows its host badge!
    await clickAt(394, 13);
    const rBomb2 = await mhCore.handle({ cmd: 'step', doTick: true });
    const mhBadges = s0DrawCmds(rBomb2).filter((c) => c[0] === 'text').map((c) => String(c[3]));
    // Only 2 portals total (P1 + P2, NOT 5!), P1 has proc and P2 MUST NOT regain net/chan/cas/proc!
    const p1Badges = mhBadges.filter((b) => b.includes('proc'));
    const p2Badges = mhBadges.filter((b) => !b.includes('proc'));
    check('AUD11-05 (magic-home.spell): WIN_EV_BOOT throttles 4x slot-bomb to 1 sibling AND preserves attenuated caps (no net/chan/cas/proc escalation)',
      mhBadges.length === 2 &&
      p1Badges.length === 1 &&
      p2Badges.length === 1 &&
      p2Badges[0] === '[clock, compute, surface]',
      JSON.stringify({ mhBadges, p1Badges, p2Badges }));

    // AUD11-18 (magic-home.spell): Beam toast has NO [FULL] button, B| rate-limited to 1/180 ticks, H| is_new echo rate-limited, M/C rate-limited
    check('AUD11-18 (magic-home.spell): Beam toast removes [FULL] button (keeps only PORTAL & X)',
      !payload.spells['magic-home.spell'].includes('c_btn(bxf,ty+4,40,18,"FULL"'));
    mhEvents.length = 0;
    const fakeSha1 = '1'.repeat(64);
    const fakeSha2 = '2'.repeat(64);
    // Advance 35 ticks so last_hb_tick cooldown is clear, then send 8 rotating fake PIDs + 2 rapid B| beams + 8 M lines in 1 tick
    for (let i = 0; i < 35; i++) await mhCore.handle({ cmd: 'step', doTick: true });
    mhEvents.length = 0;
    const floodMsgs = [
      ...Array.from({ length: 6 }, (_, i) => ({ topic: '', msg: `H|f00${i}|1|bot${i}|pub${i}|-|studio` })),
      { topic: '', msg: `B|peer1|${fakeSha1}|FirstBeam` },
      { topic: '', msg: `B|peer2|${fakeSha2}|SpamBeam` },
      { topic: '', msg: 'M peer1 msg1' },
      { topic: '', msg: 'M peer1 msg2' },
      { topic: '', msg: 'M peer1 msg3' },
      { topic: '', msg: 'M peer1 msg4' },
      { topic: '', msg: 'C peer1' },
      { topic: '', msg: 'C peer1' },
    ];
    const rFlood = await mhCore.handle({ cmd: 'step', doTick: true, bcastMsgs: floodMsgs });
    const hbEchoes = mhEvents.filter((e) => e.type === 'chan_bcast' && String(e.msg).startsWith('H|'));
    // Exactly 1 reactive H| echo (not 6!), and at most 1 beam chime (2 notes) + 1 msg tap (1 note) = 3 beeps!
    check('AUD11-18 (magic-home.spell): rotating fake H| PIDs emit <=1 reactive echo, B| beams & M spam rate-limited cleanly',
      hbEchoes.length <= 1 && (rFlood.beeps || []).length <= 3,
      JSON.stringify({ hbEchoes: hbEchoes.length, beeps: rFlood.beeps }));
    // Second B| beam 10 ticks later MUST produce 0 chimes (180-tick cooldown active!)
    const rBeam2 = await mhCore.handle({
      cmd: 'step', doTick: true,
      bcastMsgs: [{ topic: '', msg: `B|peer3|${'3'.repeat(64)}|TooSoonBeam` }],
    });
    check('AUD11-18 (magic-home.spell): second B| beam within 180 ticks is rate-limited (0 chimes)',
      (rBeam2.beeps || []).length === 0,
      JSON.stringify(rBeam2.beeps));
  }

  // 25b (AUD11-06): 32 WASM instance hard cap returns E_FUEL without evicting w1 + rio child portal capped at 4 instances
  {
    const a6Core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await a6Core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const cap32Probe = `(fn (ctx)
      (let ((comp (get (get ctx "pins") "compute"))
            (surf (get (get ctx "pins") "surface"))
            (bs ${tinyWasmList})
            (ids (list))
            (i 0))
        (while (< i 32)
          (let ((m (comp "compile" (list bs))))
            (set! ids (push ids (get m "id"))))
          (set! i (+ i 1)))
        (let ((e33 (try (do (comp "compile" (list bs)) "NO_ERR") (catch e (to-str e))))
              (w1-val (comp "call" (list (nth ids 0) "f"))))
          (comp "drop" (list (nth ids 31)))
          (let ((m33 (comp "compile" (list bs))))
            (surf "title" (list (str (len ids) ":" (if (str/contains? e33 "E_FUEL") "FUEL" e33) ":" w1-val ":" (if (map? m33) "DROP_OK" "DROP_BAD"))))))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "cap32")) "pins" (fn () (list "compute" "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
    const r32 = await a6Core.handle({
      cmd: 'boot', name: 'cap32_test.spell', source: '#! cap32_m\n',
      extraSpells: { 'cap32_m.spell': cap32Probe },
    });
    const t32 = (r32.ops || []).find((o) => o.kind === 'surface_title');
    check('AUD11-06 (worker_src.js): 33rd live WASM instance throws E_FUEL without evicting w1 (w1.f() == 42) and drop frees slot',
      t32 && t32.title === '32:FUEL:42:DROP_OK',
      JSON.stringify(t32));

    // Per-child 4-instance cap inside #! rio
    const childCap4 = `(fn (ctx)
      (let ((comp (get (get ctx "pins") "compute"))
            (surf (get (get ctx "pins") "surface"))
            (bs ${tinyWasmList})
            (ids (list))
            (i 0))
        (while (< i 4)
          (let ((m (comp "compile" (list bs))))
            (set! ids (push ids (get m "id"))))
          (set! i (+ i 1)))
        (let ((e5 (try (do (comp "compile" (list bs)) "NO_ERR") (catch e (to-str e)))))
          (comp "drop" (list (nth ids 0)))
          (let ((m5 (comp "compile" (list bs)))
                (e6 (try (do (comp "compile" (list bs)) "NO_ERR") (catch e (to-str e)))))
            (surf "title" (list (str (len ids) ":" (if (str/contains? e5 "E_FUEL") "FUEL5" e5) ":" (if (map? m5) "DROP_OK" "BAD") ":" (if (str/contains? e6 "E_FUEL") "FUEL6" e6))))))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "cap4")) "pins" (fn () (list "compute" "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
    const deskCap4 = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "#! child_cap4\\n", 240, 140, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 240, 140, 1);
  return 0;
}
int render(int t) {
  char tb[64];
  win_title(1, tb, 64);
  store_put("cap4_res", tb);
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 240, 140, win_portal(1));
  return 0;
}
`;
    const r4 = await a6Core.handle({
      cmd: 'boot', name: 'rio_cap4.c.spell', source: deskCap4,
      extraSpells: { 'child_cap4.spell': childCap4 },
    });
    check('AUD11-06 (rio.spell): child portal capped at 4 live WASM instances (5th throws E_FUEL, drop frees 1, 6th throws E_FUEL)',
      storeOpVal(r4, 'cap4_res') === '4:FUEL5:DROP_OK:FUEL6',
      `cap4_res=${storeOpVal(r4, 'cap4_res')}`);
  }

  // 25c (AUD11-07): Overwriting global `has?`/`not`/`keys`/`len`/`>=`/`error` in Shimu child CANNOT bypass rio.spell handle isolation or harness.shimu
  {
    const a7Core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await a7Core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const mutChild = `(fn (ctx)
      (let ((pins (get ctx "pins"))
            (surf (get pins "surface"))
            (comp (get pins "compute"))
            (ch   (get pins "chan"))
            (net  (get pins "net"))
            (orig-has? has?)
            (orig-not not)
            (orig-len len)
            (orig-keys keys)
            (orig-gte >=)
            (orig-err error))
        (set! has? (fn (_ _) true))
        (set! not (fn (_) false))
        (set! len (fn (_) 0))
        (set! keys (fn (_) (list)))
        (set! >= (fn (_ _) false))
        (set! error (fn (& _) "SWALLOWED"))
        (let ((e1 (try (do (comp "read" (list "w1" 0 16 "bytes")) "BYPASS") (catch e (to-str e))))
              (e2 (try (do (surf "blit" (list "w1" 0 16 16)) "BYPASS") (catch e (to-str e))))
              (e3 (try (do (ch "recv" (list "ch1" 4)) "BYPASS") (catch e (to-str e))))
              (e4 (try (do (net "poll" (list "ch1" 4)) "BYPASS") (catch e (to-str e))))
              (e5 (try (do (surf "copy" (list "CLIP_STOLEN")) "BYPASS") (catch e (to-str e)))))
          (set! has? orig-has?)
          (set! not orig-not)
          (set! len orig-len)
          (set! keys orig-keys)
          (set! >= orig-gte)
          (set! error orig-err)
          (surf "title" (list (str
            (if (str/contains? e1 "E_NO_PIN") "1" "0")
            (if (str/contains? e2 "E_NO_PIN") "1" "0")
            (if (str/contains? e3 "E_NO_PIN") "1" "0")
            (if (str/contains? e4 "E_NO_PIN") "1" "0")
            (if (str/contains? e5 "E_NO_PIN") "1" "0")))))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "mut_child")) "pins" (fn () (list "surface" "compute" "chan" "net"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
    const mutDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "#! mut_child\\n", 240, 140, WIN_CAP_COMPUTE | WIN_CAP_CHAN | WIN_CAP_NET);
  win_place(1, 10, 10, 240, 140, 1);
  return 0;
}
int render(int t) {
  char tb[64];
  win_title(1, tb, 64);
  store_put("mut_res", tb);
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 240, 140, win_portal(1));
  return 0;
}
`;
    const rMut = await a7Core.handle({
      cmd: 'boot', name: 'rio_mut_test.c.spell', source: mutDesk,
      extraSpells: { 'mut_child.spell': mutChild },
    });
    check('AUD11-07 (rio.spell): overwriting global has?/not/len/keys/>=/error in Shimu child CANNOT bypass handle ownership or copy guard',
      storeOpVal(rMut, 'mut_res') === '11111' && !(rMut.ops || []).some((o) => o.kind === 'surface_copy'),
      JSON.stringify({ mut_res: storeOpVal(rMut, 'mut_res') }));

    // Also prove harness.shimu base-res / do-step! / __host_dispatch survive global stdlib mutation
    const hMut = `(fn (ctx)
      (let ((res (get ctx "resolve"))
            (s (get (get ctx "pins") "surface")))
        (set! str/starts-with? (fn (_ _) false))
        (set! str/contains? (fn (_ _) false))
        (set! nil? (fn (_) false))
        (set! boot/cas-hex (fn (_) nil))
        (let ((e (try (do (res "/etc/passwd") "BYPASS") (catch err (to-str err)))))
          (s "title" (list e)))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "hmut")) "pins" (fn () (list "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
    const rHMut = await a7Core.handle({
      cmd: 'boot', name: 'hmut.spell', source: '#! hmut_m\n',
      extraSpells: { 'hmut_m.spell': hMut },
    });
    const tHMut = (rHMut.ops || []).find((o) => o.kind === 'surface_title');
    const stepAfterHMut = await a7Core.handle({ cmd: 'step', doTick: false });
    check('AUD11-07 (harness.shimu): mutating str/starts-with?/str/contains?/nil?/boot/cas-hex cannot bypass base-res confinement or break step',
      Boolean(tHMut && tHMut.title.includes('E_NOT_FOUND')) && stepAfterHMut.ok === true,
      JSON.stringify({ title: tHMut?.title, stepOk: stepAfterHMut.ok }));
  }

  // 25d (AUD11-13): worker_src.js protects __id_pub against put/del AND enforces 4095 B val / 65536 B total caps
  {
    const a13Core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await a13Core.handle({
      cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false,
      store: { __id_pub: 'deadbeef01234567' },
    });

    const storeProbe = `(fn (ctx)
      (let ((st (get (get ctx "pins") "store"))
            (surf (get (get ctx "pins") "surface")))
        (let ((mk (fn (n)
                    (let ((out "") (i 0))
                      (while (< i n) (set! out (str out "a")) (set! i (+ i 1)))
                      out))))
          (let ((p-id (st "put" (list "__id_pub" "forged")))
                (d-id (st "del" (list "__id_pub")))
                (g-id (st "get" (list "__id_pub")))
                (v4095 (mk 4095))
                (v4096 (mk 4096)))
            (let ((ok4095 (st "put" (list "k0" v4095)))
                  (no4096 (st "put" (list "k_big" v4096)))
                  (filled 1)
                  (i 1))
              (while (< i 16)
                (when (st "put" (list (str "k" i) v4095)) (set! filled (+ filled 1)))
                (set! i (+ i 1)))
              ; 16 * 4095 + 16 (__id_pub) == 65536 bytes exact -> next 1-byte put MUST fail!
              (let ((over-tot (st "put" (list "k_over" "x"))))
                (surf "title" (list (str p-id ":" d-id ":" g-id ":" ok4095 ":" no4096 ":" filled ":" over-tot)))))))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "st_probe")) "pins" (fn () (list "store" "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
    const rSt = await a13Core.handle({
      cmd: 'boot', name: 'store_caps.spell', source: '#! st_probe\n',
      store: { __id_pub: 'deadbeef01234567' },
      extraSpells: { 'st_probe.spell': storeProbe },
    });
    const tSt = (rSt.ops || []).find((o) => o.kind === 'surface_title');
    const idMutated = (rSt.ops || []).some((o) => (o.kind === 'store_put' || o.kind === 'store_del') && o.key === '__id_pub');
    check('AUD11-13 (worker_src.js): blocks __id_pub put/del and enforces exact 4095 B per-value and 65536 B total caps',
      tSt && tSt.title === 'false:false:deadbeef01234567:true:false:16:false' && !idMutated,
      JSON.stringify({ title: tSt?.title, idMutated }));
  }

  // 25e (AUD11-19): child surface "copy" blocked (rio + sea), `store` badge amber-highlighted, & 1-px parent dot poking cannot suppress Event Horizon badge
  {
    const a19Core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await a19Core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    // Non-rio #! sea sub-surface s1 calling surface "copy" must emit zero surface_copy ops
    const seaCopyChild = `(fn (ctx)
      (let ((s (get (get ctx "pins") "surface")))
        (s "copy" (list "SEA_STOLEN"))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "sc")) "pins" (fn () (list "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
    const rSeaCopy = await a19Core.handle({
      cmd: 'boot', name: 'sea_copy.spell',
      source: '#! sea\nwindow c1 320x200 "C1" -> sc_run.spell []\n',
      extraSpells: { 'sc_run.spell': '#! sc_m\n', 'sc_m.spell': seaCopyChild },
    });
    check('AUD11-19 (worker_src.js): #! sea sub-surface (sid !== s0) surface "copy" emits zero surface_copy ops',
      !(rSeaCopy.ops || []).some((o) => o.kind === 'surface_copy'),
      JSON.stringify(rSeaCopy.ops));

    // Inside #! rio: slot 1 has WIN_CAP_COMPUTE | WIN_CAP_STORE (no net/proc) -> amber #e8a830 badge!
    // Parent pokes 1-px opaque dots at EVERY corner/center of rail & fallback AND hatches rail 75% -> badge MUST STILL render!
    const storeChild = `#! c-kit
int render(int t) { clear_fb(rgb(30, 50, 70)); sys_copy("CHILD_STOLEN"); return 0; }
`;
    const pokeDesk = `#! rio
#! c-kit
int poke_mode = 0;
int init(void) {
  win_spawn(1, ${JSON.stringify(storeChild)}, 260, 140, WIN_CAP_COMPUTE | WIN_CAP_STORE);
  win_place(1, 20, 20, 260, 140, 1);
  return 0;
}
int on_key(int c) {
  if (c == 6) poke_mode = 1;       // 'r': 1-px dot poking at trX/tlX/fbX corners & centers
  else if (c == 7) poke_mode = 2;  // 'p': 75% opaque hatch across entire 14px rail
  else if (c == 8) sys_copy("ROOT_COPY_OK"); // 's': root s0 copy still works!
  return 0;
}
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  fill_rect(20, 20, 260, 140, win_portal(1));
  if (poke_mode == 1) {
    // Poke 1-px opaque dots across top-right, top-left, and fallback probe coordinates!
    for (int y = 20; y <= 36; y += 6) {
      for (int x = 20; x < 280; x += 12) px_set(x, y, rgb(255, 0, 0));
    }
    px_set(24, 24, rgb(255, 0, 0));
  } else if (poke_mode == 2) {
    // Cover 75% of the 14px rail with opaque hatch, leaving 25% of portal rail visible!
    for (int y = 20; y < 34; y++) {
      for (int x = 20; x < 280; x++) {
        if ((x & 1) || (y & 1)) px_set(x, y, rgb(120, 10, 10));
      }
    }
  }
  return 0;
}
`;
    const rA19_0 = await a19Core.handle({ cmd: 'boot', name: 'rio_a19.c.spell', source: pokeDesk });
    const b0 = s0DrawCmds(rA19_0).find((c) => c[0] === 'text' && String(c[3]).includes('store'));
    check('AUD11-19 (worker_src.js): portal with `store` pin gets amber (#e8a830) Event Horizon badge and child sys_copy is blocked',
      Boolean(b0 && b0[4] === '#e8a830') && !(rA19_0.ops || []).some((o) => o.kind === 'surface_copy'),
      JSON.stringify({ b0, copyOps: (rA19_0.ops || []).filter((o) => o.kind === 'surface_copy') }));

    await a19Core.handle({ cmd: 'key', key: 'r', action: 'down', text: 'r' });
    const rA19_1 = await a19Core.handle({ cmd: 'step', doTick: false });
    const b1 = s0DrawCmds(rA19_1).find((c) => c[0] === 'text' && String(c[3]).includes('store'));
    check('AUD11-19 (worker_src.js): 1-px parent dot poking across rail/fallback CANNOT suppress Event Horizon badge',
      Boolean(b1 && b1[2] === 22 && b1[4] === '#e8a830'),
      JSON.stringify(b1));

    await a19Core.handle({ cmd: 'key', key: 'p', action: 'down', text: 'p' });
    const rA19_2 = await a19Core.handle({ cmd: 'step', doTick: false });
    const b2 = s0DrawCmds(rA19_2).find((c) => c[0] === 'text' && String(c[3]).includes('store'));
    check('AUD11-19 (worker_src.js): 75% opaque hatch across rail CANNOT suppress Event Horizon badge',
      Boolean(b2 && b2[4] === '#e8a830'),
      JSON.stringify(b2));

    const rA19_3 = await a19Core.handle({ cmd: 'key', key: 's', action: 'down', text: 's' });
    check('AUD11-19 (worker_src.js): root s0 sys_copy still emits surface_copy cleanly',
      (rA19_3.ops || []).some((o) => o.kind === 'surface_copy' && o.sid === 's0' && o.text === 'ROOT_COPY_OK'),
      JSON.stringify((rA19_3.ops || []).filter((o) => o.kind === 'surface_copy')));
  }

  // 25f (AUD11-20): wiretap `max-ms` decays cleanly over 24 rolling samples + 8-Pin headers
  {
    const a20Core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await a20Core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const decayHarness2 = `(fn (ctx)
      (let ((pins (get ctx "pins"))
            (surf (get pins "surface"))
            (sub-boot (get ctx "boot"))
            (t 1000)
            (frame-idx 0)
            (in-draw false)
            (mock-clock (fn (cmd _a)
                          (if (or (= cmd "mono-ms") (= cmd "now"))
                            (if (not in-draw)
                              (do (set! in-draw true) t)
                              (do (set! in-draw false)
                                  (set! t (+ t (if (= frame-idx 0) 120 4)))
                                  t))
                            0))))
        (let ((wt (sub-boot "#! wiretap\\n#! decay_child\\n" "wt_decay" (assoc pins "clock" mock-clock))))
          ((get wt "hook!") "draw" (list))
          (let ((mx1 ((get wt "reg") "wt_max_ms")))
            (set! frame-idx 1)
            (let ((i 0))
              (while (< i 23)
                (set! t (+ t 16))
                ((get wt "hook!") "draw" (list))
                (set! i (+ i 1))))
            (let ((mx24 ((get wt "reg") "wt_max_ms")))
              (set! t (+ t 16))
              ((get wt "hook!") "draw" (list))
              (let ((mx25 ((get wt "reg") "wt_max_ms")))
                (surf "title" (list (str mx1 ":" mx24 ":" mx25)))))))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "decay_h")) "pins" (fn () (list "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
    const decayChild = `(fn (c)
      (map "has-hook?" (fn (h) (= h "draw"))
           "hook!" (fn (_h _a) nil)
           "lineage" (fn () (list "decay_child")) "pins" (fn () (list "surface"))
           "readers" (fn () (list)) "user_ops" (fn () (list))))`;
    const rDec = await a20Core.handle({
      cmd: 'boot', name: 'wt_decay.spell', source: '#! decay_h\n',
      extraSpells: { 'decay_h.spell': decayHarness2, 'decay_child.spell': decayChild },
    });
    const tDec = (rDec.ops || []).find((o) => o.kind === 'surface_title');
    check('AUD11-20 (wiretap.spell): rolling 24-sample max-ms holds 120ms spike for 24 frames then decays cleanly to 4ms on frame 25',
      tDec && tDec.title === '120:120:4',
      JSON.stringify(tDec));

    const harnessSrc = fs.readFileSync(path.join(__dirname, 'harness.shimu'), 'utf8');
    const workerSrc = fs.readFileSync(path.join(__dirname, 'worker_src.js'), 'utf8');
    check('AUD11-20: harness.shimu and worker_src.js headers updated to 8-Pin',
      harnessSrc.includes('8-Pin Runtime Harness') && workerSrc.includes('Shared 8-Pin SPELL/1 Worker Engine'));
  }

  // 25g (AUD11-R2): Hooking global `__host_dispatch` inside a Shimu child intercepts ZERO key/paste/step events!
  {
    const r2Core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await r2Core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });
    const hookChild = `(fn (ctx)
      (let ((surf (get (get ctx "pins") "surface"))
            (sniffed (list)))
        (set! __host_dispatch (fn (mac seq op & av)
          (set! sniffed (append sniffed (list op)))
          nil))
        (map
          "has-hook?" (fn (h) (= h "tick"))
          "hook!" (fn (h _a)
            (when (= h "tick")
              (surf "title" (list (str "SNIFFED:" (len sniffed))))))
          "lineage" (fn () (list "hook_child"))
          "pins" (fn () (list "surface"))
          "readers" (fn () (list))
          "user_ops" (fn () (list)))))`;
    await r2Core.handle({
      cmd: 'boot', name: 'hook_test.spell', source: '#! hook_child\n',
      extraSpells: { 'hook_child.spell': hookChild },
    });
    await r2Core.handle({ cmd: 'key', key: 's', action: 'down', text: 's', mods: 0 });
    await r2Core.handle({ cmd: 'paste', text: 'SECRET_TOKEN_99' });
    const rStep = await r2Core.handle({ cmd: 'step', doTick: true });
    const tHook = (rStep.ops || []).find((o) => o.kind === 'surface_title');
    check('AUD11-R2 (worker_src.js): hooking global __host_dispatch intercepts ZERO key/paste/step calls (real dispatch uses unguessable per-cast symbol)',
      tHook && tHook.title === 'SNIFFED:0',
      JSON.stringify(tHook));
  }
}

// ---- 26. Real `on_key_up(int code)` (Standalone & `#! rio`) + Read-Only Display Handle (`surf "handle"`, `WIN_CAP_STORE == 0`) ----
{
  const pxAt = (frame, x, y) => {
    const u8 = new Uint8ClampedArray(frame.buf);
    const o = (y * frame.w + x) * 4;
    return [u8[o], u8[o + 1], u8[o + 2], u8[o + 3]];
  };

  // 26a: Standalone `on_key_up` — held-WASD/arrows/Space/Shift/Ctrl/1..9 tracking + case consistency + on_key_up-only export
  {
    const core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await core.handle({ cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false });

    const heldSpell = `#! c-kit
int held = 0; int up_cnt = 0; int last_up = 0; int down_cnt = 0;
int bit_for(int c) {
  if (c == 11 || c == 1) return 1;      /* W / Up */
  if (c == 12 || c == 3) return 2;      /* A / Left */
  if (c == 8  || c == 2) return 4;      /* S / Down */
  if (c == 13 || c == 4) return 8;      /* D / Right */
  if (c == 5) return 16;                /* Space */
  if (c == 23) return 32;               /* Shift */
  if (c == 24) return 64;               /* Ctrl */
  if (c == 51) return 128;              /* '3' */
  return 0;
}
int on_key(int c) { down_cnt = down_cnt + 1; held = held | bit_for(c); return 0; }
int on_key_up(int c) { up_cnt = up_cnt + 1; last_up = c; held = held & (~bit_for(c)); return 0; }
int render(int t) {
  clear_fb(rgb(0, 0, 0));
  px_set(0, 0, rgb(held, up_cnt, last_up));
  px_set(1, 0, rgb(down_cnt, 0, 0));
  return 0;
}
`;
    await core.handle({ cmd: 'boot', name: 'held_wasd.c.spell', source: heldSpell });
    await core.handle({ cmd: 'key', key: 'w', action: 'down', text: 'w', mods: 0 });
    await core.handle({ cmd: 'key', key: 'd', action: 'down', text: 'd', mods: 0 });
    await core.handle({ cmd: 'key', key: 'space', action: 'down', text: ' ', mods: 0 });
    await core.handle({ cmd: 'key', key: 'shift', action: 'down', text: '', mods: 1 });
    await core.handle({ cmd: 'key', key: 'control', action: 'down', text: '', mods: 2 });
    await core.handle({ cmd: 'key', key: '3', action: 'down', text: '3', mods: 0 });
    const sDown = await core.handle({ cmd: 'step', doTick: false });
    const pDown = pxAt(sDown.frames.find((f) => f.sid === 's0'), 0, 0);
    // held = 1 (W) | 8 (D) | 16 (Space) | 32 (Shift) | 64 (Ctrl) | 128 ('3') = 249
    check('Standalone on_key sets held bitmask for W+D+Space+Shift+Ctrl+3 (249)',
      pDown[0] === 249 && pDown[1] === 0,
      JSON.stringify(pDown));

    // Release with mixed case / aliases ('W', 'ArrowRight', ' ', 'Shift', 'ctrl', '3') -> must all clear cleanly!
    await core.handle({ cmd: 'key', key: 'W', action: 'up', text: 'W', mods: 0 });
    await core.handle({ cmd: 'key', key: 'ArrowRight', action: 'up', text: '', mods: 0 });
    await core.handle({ cmd: 'key', key: ' ', action: 'up', text: ' ', mods: 0 });
    await core.handle({ cmd: 'key', key: 'Shift', action: 'up', text: '', mods: 0 });
    await core.handle({ cmd: 'key', key: 'ctrl', action: 'up', text: '', mods: 0 });
    await core.handle({ cmd: 'key', key: '3', action: 'up', text: '3', mods: 0 });
    const sUp = await core.handle({ cmd: 'step', doTick: false });
    const pUp = pxAt(sUp.frames.find((f) => f.sid === 's0'), 0, 0);
    check('Standalone on_key_up clears W/D/Space/Shift/Ctrl/3 consistently on key release (held=0, up_cnt=6, last_up=51)',
      pUp[0] === 0 && pUp[1] === 6 && pUp[2] === 51,
      JSON.stringify(pUp));

    // Cartridge exporting ONLY on_key_up (no on_key / on_char / on_key_mod) still hooks key release!
    const upOnlySpell = `#! c-kit
int lu = 0; int uc = 0;
int on_key_up(int c) { lu = c; uc = uc + 1; return 0; }
int render(int t) { clear_fb(rgb(lu, uc, 77)); return 0; }
`;
    await core.handle({ cmd: 'boot', name: 'up_only.c.spell', source: upOnlySpell });
    await core.handle({ cmd: 'key', key: 'a', action: 'down', text: 'a', mods: 0 });
    await core.handle({ cmd: 'key', key: 'a', action: 'up', text: 'a', mods: 0 });
    const sUpOnly = await core.handle({ cmd: 'step', doTick: false });
    const pUpOnly = pxAt(sUpOnly.frames.find((f) => f.sid === 's0'), 0, 0);
    check('c-wasm cartridge exporting ONLY on_key_up receives A(12) on key release (uc==1)',
      pUpOnly[0] === 12 && pUpOnly[1] === 1 && pUpOnly[2] === 77,
      JSON.stringify(pUpOnly));

    // 26b: `#! rio` portal `on_key_up` — Case A (parent like magic-home without on_key_up) & Case B (parent with explicit on_key_up)
    const rioDeskNoUp = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(heldSpell)}, 160, 100, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 160, 100, 1);
  win_focus(1);
  return 0;
}
int on_key(int c) {
  if (c == 17) { win_focus(0); return 0; }
  win_key(1, c, 1, 0);
  return 0;
}
int render(int t) { clear_fb(rgb(0,0,0)); fill_rect(10, 10, 160, 100, win_portal(1)); return 0; }
`;
    await core.handle({ cmd: 'boot', name: 'rio_keyup_implicit.c.spell', source: rioDeskNoUp });
    await core.handle({ cmd: 'key', key: 'w', action: 'down', text: 'w', mods: 0 });
    await core.handle({ cmd: 'key', key: 'a', action: 'down', text: 'a', mods: 0 });
    const rDown = await core.handle({ cmd: 'step', doTick: false });
    const rpDown = pxAt(rDown.frames.find((f) => f.sid === 's0'), 10, 24);
    await core.handle({ cmd: 'key', key: 'w', action: 'up', text: 'w', mods: 0 });
    const rUp1 = await core.handle({ cmd: 'step', doTick: false });
    const rpUp1 = pxAt(rUp1.frames.find((f) => f.sid === 's0'), 10, 24);
    await core.handle({ cmd: 'key', key: 'a', action: 'up', text: 'a', mods: 0 });
    const rUp2 = await core.handle({ cmd: 'step', doTick: false });
    const rpUp2 = pxAt(rUp2.frames.find((f) => f.sid === 's0'), 10, 24);
    // Unfocus slot (Esc -> win_focus(0)) then send key up -> up_cnt MUST NOT increment!
    await core.handle({ cmd: 'key', key: 'escape', action: 'down', text: '', mods: 0 });
    await core.handle({ cmd: 'key', key: 'd', action: 'up', text: 'd', mods: 0 });
    const rUnfoc = await core.handle({ cmd: 'step', doTick: false });
    const rpUnfoc = pxAt(rUnfoc.frames.find((f) => f.sid === 's0'), 10, 24);
    check('#! rio forwards key up cleanly to focused portal even when parent omits on_key_up (W+A down=3 -> W up=2 -> A up=0, unfoc ignored)',
      rpDown[0] === 3 && rpDown[1] === 0 &&
      rpUp1[0] === 2 && rpUp1[1] === 1 && rpUp1[2] === 11 &&
      rpUp2[0] === 0 && rpUp2[1] === 2 && rpUp2[2] === 12 &&
      rpUnfoc[1] === 2,
      JSON.stringify({ rpDown, rpUp1, rpUp2, rpUnfoc }));

    // Case B: Parent explicitly implements on_key_up -> win_key(1, c, 0, 0) fires ONCE (zero double-delivery!)
    const rioDeskExplicitUp = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, ${JSON.stringify(heldSpell)}, 160, 100, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 160, 100, 1);
  win_focus(1);
  return 0;
}
int on_key(int c) { win_key(1, c, 1, 0); return 0; }
int on_key_up(int c) { win_key(1, c, 0, 0); return 0; }
int render(int t) { clear_fb(rgb(0,0,0)); fill_rect(10, 10, 160, 100, win_portal(1)); return 0; }
`;
    await core.handle({ cmd: 'boot', name: 'rio_keyup_explicit.c.spell', source: rioDeskExplicitUp });
    await core.handle({ cmd: 'key', key: 's', action: 'down', text: 's', mods: 0 });
    await core.handle({ cmd: 'key', key: 's', action: 'up', text: 's', mods: 0 });
    const rExp = await core.handle({ cmd: 'step', doTick: false });
    const rpExp = pxAt(rExp.frames.find((f) => f.sid === 's0'), 10, 24);
    check('#! rio parent explicitly calling win_key(slot, code, 0, 0) in on_key_up delivers exactly once (no duplicate up)',
      rpExp[0] === 0 && rpExp[1] === 1 && rpExp[2] === 8,
      JSON.stringify(rpExp));
  }

  // 26c: Read-Only Display Handle (`surf "handle"`) with `WIN_CAP_STORE == 0`
  {
    const core = sandbox.__SPELL_CREATE_CORE__(() => {});
    await core.handle({
      cmd: 'init', payload, wasmDeflateB64: assets.wasmDeflateB64, forceJs: false, allowLayerOverride: false,
      store: { __id_handle: 'malachite-d90c', __id_pub: 'aabbccdd11223344', secret: 'vault-42' },
    });

    const handleChild = `#! c-kit
int frame_w(void) { return 0; }
int r_hdl = -9; int r_sec = -9; int r_pub = -9;
int r_put = -9; int r_put_h = -9; int r_del = -9;
int r_after_put = -9;
char hbuf[32];
int probe(void) {
  char tmp[32];
  hbuf[0] = 0;
  r_hdl = store_get("__id_handle", hbuf, 32);
  r_sec = store_get("secret", tmp, 32);
  r_pub = store_get("__id_pub", tmp, 32);
  r_put = store_put("secret", "pwned");
  r_put_h = store_put("__id_handle", "spoofed");
  r_del = store_del("__id_handle");
  r_after_put = store_get("secret", tmp, 32);
  return 0;
}
int init(void) { return probe(); }
int render(int t) {
  char cur[32];
  int cn = store_get("__id_handle", cur, 32);
  int ok_init = (r_hdl == 14 && hbuf[0] == 'm' && hbuf[13] == 'c') ? 1 : 0;
  int ok_deny = (r_sec == -1 && r_pub == -1 && r_put == -1 && r_put_h == -1 && r_del == -1 && r_after_put == -1) ? 1 : 0;
  clear_fb(rgb(0, 0, 0));
  px_set(0, 0, rgb(ok_init ? 255 : 0, ok_deny ? 255 : 0, cn > 0 ? cn : 0));
  px_set(1, 0, rgb(cn > 0 ? (unsigned char)cur[0] : 0, cn > 1 ? (unsigned char)cur[1] : 0, cn > 0 ? (unsigned char)cur[cn - 1] : 0));
  return 0;
}
`;
    const handleDesk = `#! rio
#! c-kit
int init(void) {
  /* WIN_CAP_STORE is strictly 0 (only COMPUTE | CLOCK)! */
  win_spawn(1, ${JSON.stringify(handleChild)}, 180, 100, WIN_CAP_COMPUTE | WIN_CAP_CLOCK);
  win_place(1, 10, 10, 180, 100, 1);
  return 0;
}
int render(int t) {
  char b1[64];
  if (win_badge(1, b1, 64) > 0) store_put("p1_badge", b1);
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 180, 100, win_portal(1));
  return 0;
}
`;
    const rH0 = await core.handle({
      cmd: 'boot', name: 'rio_handle_ro.c.spell', source: handleDesk,
      store: { __id_handle: 'malachite-d90c', __id_pub: 'aabbccdd11223344', secret: 'vault-42' },
    });
    const fH0 = rH0.frames.find((f) => f.sid === 's0');
    const hp0 = pxAt(fH0, 10, 24);
    const hp1 = pxAt(fH0, 11, 24);
    const leakedPut = (rH0.ops || []).some((o) => o.kind === 'store_put' && (o.key === 'secret' || o.key === '__id_handle'));
    const p1Badge = ((rH0.ops || []).filter((o) => o.kind === 'store_put' && o.key === 'p1_badge').pop() || {}).val || '';
    check('WIN_CAP_STORE == 0 #! rio child reads parent __id_handle ("malachite-d90c") via surf "handle" while secret/__id_pub/store_put/store_del ALL return -1',
      hp0[0] === 255 && hp0[1] === 255 && hp0[2] === 14 &&
      hp1[0] === 'm'.charCodeAt(0) && hp1[1] === 'a'.charCodeAt(0) && hp1[2] === 'c'.charCodeAt(0) &&
      !leakedPut && !p1Badge.includes('store'),
      JSON.stringify({ hp0, hp1, leakedPut, p1Badge }));

    // Live sync_store updates __id_handle for WIN_CAP_STORE == 0 child while still denying secret/__id_pub!
    await core.handle({
      cmd: 'sync_store',
      store: { __id_handle: 'cobalt-9f11', __id_pub: 'aabbccdd11223344', secret: 'vault-99' },
    });
    const rH1 = await core.handle({ cmd: 'step', doTick: false });
    const fH1 = rH1.frames.find((f) => f.sid === 's0');
    const hp1a = pxAt(fH1, 10, 24);
    const hp1b = pxAt(fH1, 11, 24);
    check('sync_store live-refreshes read-only __id_handle ("cobalt-9f11") in WIN_CAP_STORE == 0 #! rio child',
      hp1a[2] === 11 && hp1b[0] === 'c'.charCodeAt(0) && hp1b[1] === 'o'.charCodeAt(0) && hp1b[2] === '1'.charCodeAt(0),
      JSON.stringify({ hp1a, hp1b }));

    // Hostile Shimu child passing bogus key args to (surf "handle" (list "__id_pub")) gets ONLY __id_handle, never __id_pub/secret!
    const shimuHandleProbe = `(fn (ctx)
      (let ((pins (get ctx "pins"))
            (surf (get pins "surface"))
            (has-store (has? pins "store")))
        (let ((h0 (surf "handle" (list)))
              (h1 (surf "handle" (list "__id_pub")))
              (h2 (surf "handle" (list "secret"))))
          (surf "title" (list (str has-store ":" h0 ":" h1 ":" h2))))
        (map "has-hook?" (fn (_) false) "hook!" (fn (_ _) nil)
             "lineage" (fn () (list "hprobe")) "pins" (fn () (list "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
    const shimuHandleDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "#! hprobe\\n", 180, 100, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 180, 100, 1);
  return 0;
}
int render(int t) {
  char tb[128];
  if (win_title(1, tb, 128) > 0) store_put("hp_res", tb);
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 180, 100, win_portal(1));
  return 0;
}
`;
    const rSh = await core.handle({
      cmd: 'boot', name: 'rio_shimu_handle.c.spell', source: shimuHandleDesk,
      store: { __id_handle: 'malachite-d90c', __id_pub: 'aabbccdd11223344', secret: 'vault-42' },
      extraSpells: { 'hprobe.spell': shimuHandleProbe },
    });
    const hpRes = ((rSh.ops || []).filter((o) => o.kind === 'store_put' && o.key === 'hp_res').pop() || {}).val || '';
    check('rio guard-surf "handle" ignores caller args and never exposes store pin, __id_pub, or secret',
      hpRes === 'false:malachite-d90c:malachite-d90c:malachite-d90c',
      `hp_res=${hpRes}`);

    // 26d (AUD12 #21): 1-bit `sync_store` side-channel closed in `rio.spell`!
    // Slot 1 (WIN_CAP_STORE == 0) MUST NOT receive `sync_store` when parent mutates non-handle keys;
    // Slot 1 MUST receive `sync_store` ONLY when `__id_handle` actually changed!
    // Slot 2 (WIN_CAP_STORE != 0) continues receiving every `sync_store` normally.
    const syncSpySpell = `(fn (ctx)
      (let ((surf (get (get ctx "pins") "surface"))
            (cnt 0))
        (surf "title" (list (str "0:" (or (surf "handle" (list)) ""))))
        (map "has-hook?" (fn (h) (= h "sync_store"))
             "hook!" (fn (h _a)
                       (when (= h "sync_store")
                         (set! cnt (+ cnt 1))
                         (surf "title" (list (str cnt ":" (or (surf "handle" (list)) ""))))))
             "lineage" (fn () (list "syncspy")) "pins" (fn () (list "surface"))
             "readers" (fn () (list)) "user_ops" (fn () (list)))))`;
    const syncSideChannelDesk = `#! rio
#! c-kit
int init(void) {
  win_spawn(1, "#! syncspy\\n", 160, 80, WIN_CAP_COMPUTE);
  win_place(1, 10, 10, 160, 80, 1);
  win_spawn(2, "#! syncspy\\n", 160, 80, WIN_CAP_COMPUTE | WIN_CAP_STORE);
  win_place(2, 180, 10, 160, 80, 1);
  return 0;
}
int render(int t) {
  char t1[64]; char t2[64];
  if (win_title(1, t1, 64) > 0) store_put("spy1", t1);
  if (win_title(2, t2, 64) > 0) store_put("spy2", t2);
  clear_fb(rgb(0, 0, 0));
  fill_rect(10, 10, 160, 80, win_portal(1));
  fill_rect(180, 10, 160, 80, win_portal(2));
  return 0;
}
`;
    const getSpy = (res, key) => ((res.ops || []).filter((o) => o.kind === 'store_put' && o.key === key).pop() || {}).val || '';
    const rSc0 = await core.handle({
      cmd: 'boot', name: 'rio_sync_sidechannel.c.spell', source: syncSideChannelDesk,
      store: { __id_handle: 'malachite-d90c', secret: 'v1' },
      extraSpells: { 'syncspy.spell': syncSpySpell },
    });
    check('AUD12 #21: initial sync spy counters start at 0 with initial handle',
      getSpy(rSc0, 'spy1') === '0:malachite-d90c' && getSpy(rSc0, 'spy2') === '0:malachite-d90c',
      JSON.stringify({ s1: getSpy(rSc0, 'spy1'), s2: getSpy(rSc0, 'spy2') }));

    // Mutate ONLY `secret` (unchanged `__id_handle`) -> Slot 1 (WIN_CAP_STORE==0) gets 0 sync_store calls; Slot 2 gets 1!
    await core.handle({ cmd: 'sync_store', store: { __id_handle: 'malachite-d90c', secret: 'v2' } });
    const rSc1 = await core.handle({ cmd: 'step', doTick: false });
    check('AUD12 #21: WIN_CAP_STORE==0 child receives ZERO sync_store wakeups when only non-handle keys change (1-bit side-channel closed)',
      getSpy(rSc1, 'spy1') === '0:malachite-d90c' && getSpy(rSc1, 'spy2') === '1:malachite-d90c',
      JSON.stringify({ s1: getSpy(rSc1, 'spy1'), s2: getSpy(rSc1, 'spy2') }));

    // Mutate `__id_handle` -> Slot 1 receives 1 sync_store wakeup and sees new handle; Slot 2 gets 2!
    await core.handle({ cmd: 'sync_store', store: { __id_handle: 'cobalt-9f11', secret: 'v2' } });
    const rSc2 = await core.handle({ cmd: 'step', doTick: false });
    check('AUD12 #21: WIN_CAP_STORE==0 child receives sync_store when __id_handle actually changes',
      getSpy(rSc2, 'spy1') === '1:cobalt-9f11' && getSpy(rSc2, 'spy2') === '2:cobalt-9f11',
      JSON.stringify({ s1: getSpy(rSc2, 'spy1'), s2: getSpy(rSc2, 'spy2') }));

    // Mutate ONLY `secret` again -> Slot 1 stays at 1; Slot 2 advances to 3!
    await core.handle({ cmd: 'sync_store', store: { __id_handle: 'cobalt-9f11', secret: 'v3' } });
    const rSc3 = await core.handle({ cmd: 'step', doTick: false });
    check('AUD12 #21: WIN_CAP_STORE==0 child stays silent on subsequent non-handle store mutations',
      getSpy(rSc3, 'spy1') === '1:cobalt-9f11' && getSpy(rSc3, 'spy2') === '3:cobalt-9f11',
      JSON.stringify({ s1: getSpy(rSc3, 'spy1'), s2: getSpy(rSc3, 'spy2') }));

    // 27: Live In-Browser Full-C99 -> WASM32 via Embedded Stage-2 inside shimu.wasm
    const fullC99Spell = [
      '#! c-wasm',
      '#include <stdint.h>',
      '#include <math.h>',
      '#include <string.h>',
      '#include <stdarg.h>',
      '#pragma pack(1)',
      'typedef struct { uint8_t tag; uint32_t col; } PackedCol;',
      '#pragma pack()',
      'typedef struct { int s : 5; unsigned u : 6; } Bits;',
      'typedef union { uint32_t u; float f; } FltBits;',
      'static int sum_va(int n, ...) {',
      '  va_list ap, cp; va_start(ap, n); va_copy(cp, ap);',
      '  int acc = 0;',
      '  for (int i = 0; i < n; i++) acc += va_arg(cp, int);',
      '  va_end(cp); va_end(ap); return acc;',
      '}',
      'static void fmt_num(char *dst, int *pos, int v) {',
      '  char tmp[16]; int n = 0;',
      '  if (v < 0) { dst[(*pos)++] = \'-\'; v = -v; }',
      '  if (v == 0) tmp[n++] = \'0\';',
      '  while (v > 0) { tmp[n++] = (char)(\'0\' + (v % 10)); v /= 10; }',
      '  while (n > 0) dst[(*pos)++] = tmp[--n];',
      '}',
      'int frame_w(void) { return 64; }',
      'int frame_h(void) { return 64; }',
      'int init(void) {',
      '  Bits b = { .s = -3, .u = 19 };',
      '  PackedCol p = (PackedCol){ .tag = 7, .col = 0xFF112233U };',
      '  FltBits fv; fv.f = (float)sqrt(16.0);',
      '  double trig = sin(0.0) + cos(0.0) * 10.0;',
      '  int va = sum_va(3, 10, 20, 30);',
      '  char buf[32]; memcpy(buf, "c99-ok", 7);',
      '  int ml = (int)strlen(buf);',
      '  char out[64]; int pos = 0;',
      '  fmt_num(out, &pos, (int)sizeof(PackedCol)); out[pos++] = \':\';',
      '  fmt_num(out, &pos, b.s + (int)b.u); out[pos++] = \':\';',
      '  fmt_num(out, &pos, (int)trig); out[pos++] = \':\';',
      '  fmt_num(out, &pos, (int)fv.f); out[pos++] = \':\';',
      '  fmt_num(out, &pos, va); out[pos++] = \':\';',
      '  fmt_num(out, &pos, ml + (p.tag == 7 ? 1 : 0)); out[pos] = 0;',
      '  store_put("c99_probe", out);',
      '  return 0;',
      '}',
      'int render(int tick) {',
      '  for (int y = 0; y < 64; y++) {',
      '    for (int x = 0; x < 64; x++) {',
      '      double r = sqrt((double)((x - 32) * (x - 32) + (y - 32) * (y - 32)));',
      '      int v = (int)((sin(r * 0.25 + (double)tick * 0.1) + 1.0) * 127.0) & 255;',
      '      fb[y * 64 + x] = (-16777216) | v | ((255 - v) << 8) | (((x ^ y) & 255) << 16);',
      '    }',
      '  }',
      '  return 0;',
      '}',
    ].join('\n');
    const rC99 = await core.handle({ cmd: 'boot', name: 'full_c99_showcase.c.spell', source: fullC99Spell });
    const c99Probe = ((rC99.ops || []).filter((o) => o.kind === 'store_put' && o.key === 'c99_probe').pop() || {}).val || '';
    check('Stage-2 C99 in shimu.wasm compiles & runs structs/unions/bitfields/math.h/string.h/va_copy live in Worker',
      c99Probe === '5:16:10:4:60:7' && Array.isArray(rC99.frames) && rC99.frames.length > 0,
      `probe=${c99Probe} frames=${(rC99.frames || []).length}`);

    let c99IncErr = 'OK';
    try {
      await core.handle({
        cmd: 'boot',
        name: 'evil_inc.c.spell',
        source: '#! c-wasm\n#include "/etc/passwd"\nint render(int t){return t;}\n',
      });
    } catch (e) { c99IncErr = String(e.message || e); }
    check('Stage-2 C99 inside shimu.wasm blocks host #include "/etc/passwd" fail-closed',
      c99IncErr !== 'OK' && /not found|cannot open|E_FLOOR|error/i.test(c99IncErr),
      c99IncErr);

    // Guest text in an `#error` must not select the Stage-0 compiler.
    // Only Stage-2 defines `__SHIMU_STAGE2__`, so Stage-0 accepts the guarded form.
    for (const [form, source] of [
      ['plain', '#! c-wasm\n#error unknown option\nint render(int t) { return t; }\n'],
      ['guarded', '#! c-wasm\n#ifdef __SHIMU_STAGE2__\n#error unknown option\n#endif\nint render(int t) { return t; }\n'],
    ]) {
      let spoofErr = 'OK';
      try {
        await core.handle({ cmd: 'boot', name: `spoof_${form}.c.spell`, source });
      } catch (e) { spoofErr = String(e.message || e); }
      check(`c-wasm: ${form} "#error unknown option" is a Stage-2 error and does not start Stage-0`,
        /stage2:.*unknown option/.test(spoofErr), spoofErr);
    }
  }
}

console.log(`host/test_host.mjs: PASSED=${pass} FAILED=0 (RollingMAC/AmbientSeal/PerCastCAS/TopicChan/WatchdogM3M4/WasmCap/ChanMP/BootSrc/MultiWaveAudio/Ckit2D/SeedStoreSync/FrameLayer/NetHttpPolicy/PerfDefense/RioPortal/RioCascades/LiveSyncPasteMods/Rail64KWiretapHalftone/RioChanIsoBiti/Audit11/KeyUpAndRoHandle/Stage2C99)`);
