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
  ];
  for (const [u, m, o] of blockedNetCases) {
    check(`resolveNetRequestUrl blocks ${m} ${u}`, H.resolveNetRequestUrl(u, m, o) === null);
  }
  check('resolveNetRequestUrl still allows external allowlisted HTTPS GET',
    H.resolveNetRequestUrl('https://raw.githubusercontent.com/fcecin/spell/main/README.md', 'GET', cesBase)?.sameOrigin === false);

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

console.log(`host/test_host.mjs: PASSED=${pass} FAILED=0 (RollingMAC/AmbientSeal/PerCastCAS/TopicChan/WatchdogM3M4/WasmCap/ChanMP/BootSrc/MultiWaveAudio/Ckit2D/SeedStoreSync/FrameLayer/NetHttpPolicy/PerfDefense)`);
