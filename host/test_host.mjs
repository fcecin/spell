#!/usr/bin/env node
// host/test_host.mjs — Deterministic Regression Suite for `host/worker_src.js` & `host/runtime_src.js`
//
// Proves every browser host security & lifecycle invariant headlessly in Node:
//   1. `escHtml` escapes all 5 HTML/attribute metacharacters (`& < > " '`)
//   2. `isAllowedNetUrl` blocks RFC1918, loopback, link-local, IPv6, decimal/hex/octal IPs, userinfo, non-HTTPS
//   3. `decompressSpell` rejects zip-bomb payloads exceeding 512 KiB (`E_FUEL`)
//   4. `validateWasmBinary` rejects bad magic/imported memory/oversized pages/tables AND injects max=256 so live V8 blocks `memory.grow(300)`
//   5. Browser VM confinement (BOTH WASM32 & Tier-0 JS): rolling-MAC `__host_dispatch` (zero secret symbol leaks via `suggestSymbol`), sealed `host/call`, `cc/compile`, `sys/*`, `fs/*`, `gfx/*`, `audio/*`, `vmsdk/*`, per-cast CAS isolation, lexical `_sha256` immunity, core-tongue shadow guard
//   6. Guest `compute` pin rejects internal `cc_put` (`E_NO_PIN`) and `ccCache` clears across casts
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
    '(sys/now-ms)', '(sys/time)', '(gfx/open 32 32 (map))', '(gfx/push-event (map) (map))',
    '(gfx/loop (map) 60 (fn () nil))', '(fs/list "/spell/cas")',
    '(fs/write "/spell/spells/crt.spell" "pwn")',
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

console.log(`host/test_host.mjs: PASSED=${pass} FAILED=0 (RollingMAC/AmbientSeal/PerCastCAS/TopicChan/WatchdogM3M4/WasmCap)`);
