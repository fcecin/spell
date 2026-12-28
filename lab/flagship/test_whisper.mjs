#!/usr/bin/env node
// ============================================================================
// lab/flagship/test_whisper.mjs — Verification Harness for "Whisper in the Wind"
//
// Proves:
//   1. Source strictly < 24 KiB and compiles cleanly via real Shimu C99->WASM32
//   2. Boot, `frame_w() == 0` dynamic viewport, 60-tick draw with zero crashes
//   3. `init()` pulls `sea?latest=1&limit=16` & `peers`; JSON ingestion spawns
//      both `/c/<sha256>` and `/k/<pub>/archive-*` drifting paper slips
//   4. Typing + Enter broadcasts `W|<handle>|<text>` over `chan`; typing/pasting
//      `/c/...` or `/k/...` or `Ctrl+S` broadcasts `S|<handle>|<ref>|<title>`
//   5. Clicking ANY drifting paper spell slip calls `sys_boot(ref)`
//   6. Theme `[T]` (dusk/paper) & Mute `[M]` (wind-chime on/off) controls work
//   7. Renders real dusk + paper PNG screenshots for visual inspection
// ============================================================================

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const HERE = import.meta.dirname;
const REPO_ROOT = path.resolve(HERE, '../..');

function resolveShimuBin() {
  if (process.env.SHIMU_BIN) return process.env.SHIMU_BIN;
  for (const rel of ['.deps/shimu/shimu', '../shimu/shimu']) {
    const p = path.resolve(REPO_ROOT, rel);
    if (fs.existsSync(p)) return p;
  }
  return 'shimu';
}

const SHIMU_BIN = resolveShimuBin();
const SPELLS_DIR = path.resolve(REPO_ROOT, 'ext/spell/spells');
const BOOT_SHIMU = path.resolve(REPO_ROOT, 'ext/spell/boot.shimu');
const SPELL_PATH = path.resolve(HERE, 'whisper.c.spell');

const SHOT_DUSK = path.join(os.tmpdir(), 'whisper_dusk_1280.png');
const SHOT_PAPER = path.join(os.tmpdir(), 'whisper_paper_1280.png');

let passed = 0;
let failures = 0;
function assert(cond, msg) {
  if (!cond) {
    console.error('FAIL:', msg);
    failures++;
  } else {
    passed++;
    console.log('PASS:', msg);
  }
}

// ---- Minimal Pure-Node RGBA32 PNG Encoder ----
const CRC_TBL = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TBL[n] = c >>> 0;
}
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TBL[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const tbuf = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([tbuf, data])), 0);
  return Buffer.concat([len, tbuf, data, crc]);
}
function writePngRgba(filePath, w, h, rgbaBytes) {
  const raw = Buffer.alloc(h * (1 + w * 4));
  for (let y = 0; y < h; y++) {
    const rowOff = y * (1 + w * 4);
    raw[rowOff] = 0;
    rgbaBytes.copy(raw, rowOff + 1, y * w * 4, (y + 1) * w * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const idat = zlib.deflateSync(raw, { level: 6 });
  fs.writeFileSync(filePath, Buffer.concat([sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', idat), pngChunk('IEND', Buffer.alloc(0))]));
}

// ---- Compile whisper.c.spell via REAL Shimu boot.shimu + c-kit + c-wasm + cc/compile ----
function compileSpellToWasm(spellPath) {
  const srcBytes = fs.statSync(spellPath).size;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'whisper-cc-'));
  const wasmOutPath = path.join(tmpDir, 'whisper.wasm');
  const driverPath = path.join(tmpDir, 'compile.shimu');

  const driver = `
(load ${JSON.stringify(BOOT_SHIMU)})
(def src (fs/read ${JSON.stringify(spellPath)}))
(def wasm-out nil)
(def pins (map
  "surface" (fn (cmd av) (cond ((= cmd "viewport") (list 1280 684)) (else nil)))
  "compute" (fn (cmd av)
    (cond
      ((= cmd "compile-c")
       (let ((bs (cc/compile (to-str (nth av 0)) (map "target" "wasm32" "preamble" false "c99" true "long64" true))))
         (set! wasm-out bs)
         bs))
      ((= cmd "has-exec?") false)
      (else nil)))
  "clock" (fn (cmd av) 0)))
(def res (boot/run src "whisper.c.spell" pins ${JSON.stringify(SPELLS_DIR)}))
(when (nil? wasm-out) (error "compile-c did not emit wasm"))
(fs/write-bytes ${JSON.stringify(wasmOutPath)} wasm-out)
(print (str "COMPILED_OK lineage=" ((get res "lineage")) " wasm_bytes=" (len wasm-out)))
`;
  fs.writeFileSync(driverPath, driver, 'utf8');
  const t0 = performance.now();
  const stdout = execFileSync(SHIMU_BIN, [driverPath], { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  const compileMs = performance.now() - t0;
  const wasmBytes = fs.readFileSync(wasmOutPath);
  fs.rmSync(tmpDir, { recursive: true, force: true });
  return { srcBytes, wasmBytes, compileMs, stdout: stdout.trim() };
}

function makeInstance(wasmMod, vw = 1280, vh = 684, handle = 'indigo-4a9c') {
  const inst = new WebAssembly.Instance(wasmMod, {
    wasi_snapshot_preview1: {
      fd_write() { return 0; },
      fd_read() { return 0; },
      fd_close() { return 0; },
      fd_seek() { return 29; },
      proc_exit() {},
    },
  });
  const ex = inst.exports;
  const mem = () => new Uint8Array(ex.memory.buffer);
  const readCstr = (ptr, maxLen = 512) => {
    if (!ptr) return '';
    const b = mem();
    let end = ptr;
    while (end < b.length && end - ptr < maxLen && b[end] !== 0) end++;
    return Buffer.from(b.subarray(ptr, end)).toString('utf8');
  };
  const setStore = (entries) => {
    const chunks = [];
    for (const [k, v] of Object.entries(entries)) {
      chunks.push(Buffer.from(String(k), 'utf8'), Buffer.from([0]), Buffer.from(String(v), 'utf8'), Buffer.from([0]));
    }
    const packed = Buffer.concat(chunks);
    mem().set(packed, ex.st_buf_ptr());
    ex.st_set_len(packed.length);
  };
  const drainNetOut = () => {
    const n = ex.net_out_count();
    const out = [];
    for (let i = 0; i < n; i++) {
      out.push({
        rid: ex.net_out_rid(i),
        post: ex.net_out_is_post(i) !== 0,
        url: readCstr(ex.net_out_url_ptr(i), 512),
      });
    }
    return out;
  };
  const pushNetIn = (rid, status, body) => {
    if (ex.net_in_free() <= 0) return false;
    const enc = Buffer.from(String(body), 'utf8');
    const n = Math.min(32767, enc.length);
    mem().set(enc.subarray(0, n), ex.net_in_ptr());
    ex.net_in_push(rid, status, n);
    return true;
  };
  const pushChanIn = (msg) => {
    if (ex.ch_in_free() <= 0) return false;
    const enc = Buffer.from(String(msg), 'utf8');
    const n = Math.min(511, enc.length);
    mem().set(enc.subarray(0, n), ex.ch_in_ptr());
    ex.ch_in_push(n);
    return true;
  };
  const drainChanOut = () => {
    const n = ex.ch_out_count();
    const out = [];
    for (let i = 0; i < n; i++) out.push(readCstr(ex.ch_out_ptr(i), 512));
    return out;
  };
  const typeText = (str, pressEnter = true) => {
    for (let i = 0; i < str.length; i++) ex.on_char(str.charCodeAt(i));
    if (pressEnter) ex.on_char(13);
  };
  const moveAt = (x, y) => { ex.ckit_mouse(2, 0, x, y); };
  const clickAt = (x, y) => {
    ex.ckit_mouse(2, 0, x, y);
    ex.ckit_mouse(1, 0, x, y);
  };
  const releaseAt = (x, y) => { ex.ckit_mouse(3, 0, x, y); };
  const capturePng = (outPath, w, h, tickNum) => {
    ex.ckit_set_dim(w, h);
    ex.render(tickNum);
    ex.ckit_end_frame();
    const fbPtr = ex.get_fb();
    const rgba = Buffer.from(mem().subarray(fbPtr, fbPtr + w * h * 4));
    writePngRgba(outPath, w, h, rgba);
  };

  ex.ckit_seed(424242);
  ex.ch_set_avail(1);
  ex.net_set_avail(1);
  ex.ckit_set_dim(vw, vh);
  setStore({ __id_handle: handle });
  ex.init();

  return { ex, mem, readCstr, drainNetOut, pushNetIn, pushChanIn, drainChanOut, typeText, moveAt, clickAt, releaseAt, capturePng };
}

console.log('=== Whisper in the Wind Verification Suite ===');
const { srcBytes, wasmBytes, compileMs, stdout } = compileSpellToWasm(SPELL_PATH);
console.log(stdout);
console.log(`Source: ${srcBytes} B (${(srcBytes / 1024).toFixed(2)} KiB) | WASM: ${wasmBytes.length} B (${(wasmBytes.length / 1024).toFixed(2)} KiB) | cc: ${compileMs.toFixed(1)} ms`);

assert(srcBytes < 24 * 1024, `source strictly < 24 KiB (${srcBytes} B)`);
assert(wasmBytes.length > 2048 && wasmBytes[0] === 0 && wasmBytes[1] === 0x61 && wasmBytes[2] === 0x73 && wasmBytes[3] === 0x6d, 'valid WASM32 binary emitted');

// Check zero float/switch/2D array patterns in code (excluding comments)
const rawSrc = fs.readFileSync(SPELL_PATH, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
assert(!/\b(float|double|switch)\b/.test(rawSrc), 'zero float/double/switch in C99 source');
assert(!/\]\s*\[/.test(rawSrc), 'zero 2D arrays in C99 source');

const wasmMod = new WebAssembly.Module(wasmBytes);
const app = makeInstance(wasmMod, 1280, 684, 'indigo-4a9c');
assert(app.ex.frame_w() === 0, 'frame_w() == 0 (dynamic native viewport)');

// 1. Live Decentralized Breeze on Boot: verify init() calls net_get("sea?latest=1&limit=16") & net_get("peers")
const bootReqs = app.drainNetOut();
const seaReq = bootReqs.find((r) => !r.post && r.url === 'sea?latest=1&limit=16');
const peersReq = bootReqs.find((r) => !r.post && r.url === 'peers');
assert(Boolean(seaReq && peersReq), `init() requests sea?latest=1&limit=16 and peers (got ${JSON.stringify(bootReqs)})`);

const SHA_1 = '1'.repeat(64);
const SHA_2 = '2'.repeat(64);
const PUB_ARCH = 'a'.repeat(64);
const ARCH_REF = `/k/${PUB_ARCH}/archive-spells`;

app.pushNetIn(seaReq.rid, 200, JSON.stringify({
  ok: true,
  entries: [
    { sha256: SHA_1, name: 'atlas-sea.c.spell', title: 'Atlas Sea II' },
    { sha256: SHA_2, name: 'loomweave.c.spell', title: 'Loom Weave' },
  ],
}));
app.pushNetIn(peersReq.rid, 200, JSON.stringify({
  ok: true,
  peers: [
    { kind: 'service', ref: 'https://rock2.pubcom.org/service/spell', label: 'Rock 2', by: 'ochre' },
    { kind: 'archive', ref: ARCH_REF, label: 'Field Spells', by: 'cinnabar' },
  ],
}));

// 2. 60-tick boot + render pass (zero crashes, verify catalog & slips populated!)
const t0 = performance.now();
for (let i = 0; i < 60; i++) {
  app.ex.tick();
  app.ex.render(i);
  app.ex.ckit_end_frame();
}
const msPerFrame = (performance.now() - t0) / 60;
console.log(`60-tick draw benchmark @ 1280x684: ${msPerFrame.toFixed(2)} ms/f`);
assert(msPerFrame < 8.0, `60 FPS draw cleanly under budget (${msPerFrame.toFixed(2)} ms/f)`);
assert(app.ex.stat_catalog() === 3, `ingested 2 /sea spells + 1 /peers Lichen archive into catalog (got ${app.ex.stat_catalog()})`);
assert(app.ex.stat_slips() >= 2, `initial decentralized breeze spawned drifting paper slips (slips=${app.ex.stat_slips()})`);

// 3. Typing at bottom wind-line + [ENTER] sends W|<handle>|<text> over chan
app.ex.snd_drain_count();
app.typeText('evening breeze across three rocks', true);
const outW = app.drainChanOut();
assert(outW.length === 1 && outW[0] === 'W|indigo-4a9c|evening breeze across three rocks',
  `typing + Enter broadcasts W|<handle>|<text> (got ${JSON.stringify(outW)})`);
assert(app.ex.stat_whispers() >= 1, `local whisper spawned on canvas (whispers=${app.ex.stat_whispers()})`);
assert(app.ex.snd_drain_count() >= 1, 'pentatonic wind-chime emitted on whisper arrival');

// 4. Typing a /k/<pub>/<label> ref + title sends S|<handle>|<ref>|<title> over chan
app.typeText(`${ARCH_REF} Field Spells`, true);
const outS1 = app.drainChanOut();
assert(outS1.length === 1 && outS1[0] === `S|indigo-4a9c|${ARCH_REF}|Field Spells`,
  `typing /k/... ref broadcasts S|<handle>|<ref>|<title> (got ${JSON.stringify(outS1)})`);

// 5. Pressing Ctrl+S tosses a discovered catalog spell over chan
app.ex.on_key_mod(8, 2);
const outS2 = app.drainChanOut();
assert(outS2.length === 1 && outS2[0].startsWith('S|indigo-4a9c|/'),
  `Ctrl+S tosses discovered spell slip (got ${JSON.stringify(outS2)})`);

// 6. Inbound chan whisper + spell slip parsing (plus mute check)
app.ex.on_key_mod(109, 2); // Ctrl+M -> mute
assert(app.ex.stat_muted() === 1, 'Ctrl+M toggles mute on');
app.ex.snd_drain_count();

const SHA_REMOTE = '3'.repeat(64);
app.pushChanIn('W|saffron-9012|lanterns glowing on the pier');
app.pushChanIn(`S|ochre-7721|/c/${SHA_REMOTE}|Alquimia Beaker`);
app.ex.tick();
assert(app.ex.snd_drain_count() === 0, 'muted wind emits zero sound chimes on arrival');
app.ex.on_key_mod(109, 2); // unmute

// Advance 45 ticks so fade-in is full, then capture dusk screenshot & test click-to-sys_boot!
for (let i = 0; i < 45; i++) { app.ex.tick(); app.ex.render(60 + i); app.ex.ckit_end_frame(); }

// Find our remote spell slip (/c/3333...) and hover + capture dusk PNG, then click to trigger sys_boot!
let slipIdx = -1;
for (let i = 0; i < 16; i++) {
  if (app.ex.stat_item_kind(i) === 2 && app.readCstr(app.ex.stat_item_ref_ptr(i), 160) === `/c/${SHA_REMOTE}`) {
    slipIdx = i;
    break;
  }
}
assert(slipIdx >= 0, `inbound S|... spawned drifting spell slip /c/${SHA_REMOTE.slice(0, 12)}... (idx=${slipIdx})`);

const sx = app.ex.stat_item_x(slipIdx) + 32;
const sy = app.ex.stat_item_y(slipIdx) + 20;
app.moveAt(sx, sy);
app.capturePng(SHOT_DUSK, 1280, 684, 106);

// Click the hovered drifting paper slip -> must call sys_boot("/c/3333...")!
app.clickAt(sx, sy);
app.ex.render(107);
app.ex.ckit_end_frame();
app.releaseAt(sx, sy);
const bootPend = app.ex.sys_boot_pending();
const bootRef = app.readCstr(app.ex.sys_boot_ptr(), 256);
assert(bootPend === 1 && bootRef === `/c/${SHA_REMOTE}` && app.ex.stat_boot_count() === 1,
  `clicking drifting spell slip calls sys_boot("${bootRef}")`);

// 7. Toggle [T] cotton-rag daylight theme & capture paper PNG
app.ex.on_key_mod(116, 2); // Ctrl+T
assert(app.ex.stat_theme() === 1, 'Ctrl+T switches to cotton-rag daylight theme');
app.moveAt(100, 100);
app.capturePng(SHOT_PAPER, 1280, 684, 108);

console.log(`Screenshots written:\n  - ${SHOT_DUSK}\n  - ${SHOT_PAPER}`);
console.log(`lab/flagship/test_whisper.mjs: PASSED=${passed} FAILED=${failures}`);
process.exit(failures ? 1 : 0);
