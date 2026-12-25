#!/usr/bin/env node
// lab/flagship/test_ashcrown.mjs — End-to-End Verification for `#! machine05` + Unmodified Ashcrown
//
// Proves:
//   1. `ashcrown.lua` matches `MANIFEST.sha256` byte-for-byte (146,908 B, zero edits)
//   2. Wrapped `#! machine05\n` + `ashcrown.lua` fits under CES 192 KiB inline cap
//   3. `tools/machine05/machine05.wasm` is < 400 KiB, zero forbidden imports, passes `validateWasmBinary`,
//      and its base64 CAS hash matches `ext/spell/spells/machine05.spell`
//   4. Full interactive boot inside REAL `host/worker_src.js` (WASM32 `shimu.wasm` core):
//      - Standalone title -> Enter -> Oakhaven overworld -> movement + sword + 180+ frames
//      - Dynamic multi-color 320x180 NES-palette pixels, 2A03 PSG audio tones, ms/frame benchmark
//      - Persistent SRAM save (`fs.write` + `machine.json.encode` -> `store_put`) & reboot reload (`CONTINUE`)
//      - Composable `#! amber-crt` (P3 phosphor ramp) & `#! wiretap` wrappers
//      - Embedded inside a `#! rio` portal (with `store` pin omitted -> graceful RAM-only fallback)
//      - Strict Lua 5.4.7 sandbox (`os`/`io`/`package`/`debug`/`coroutine`/`load`/`loadfile`/`dofile`/`string.dump` blocked)
//        and uncatchable instruction-count fuel hook (`E_FUEL` on top-level, nested `pcall`, and `on_update` loops)
//   5. Renders `/tmp/ashcrown_title.png` & `/tmp/ashcrown_overworld.png` for visual inspection

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { loadSpellPayload, locateShimuAssets } from '../../host/build_lib.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const ASHCROWN_DIR = process.env.ASHCROWN_DIR || path.join(os.homedir(), 'ashcrown');
const ASHCROWN_LUA_PATH = path.join(ASHCROWN_DIR, 'game', 'ashcrown.lua');
const ASHCROWN_MANIFEST_PATH = path.join(ASHCROWN_DIR, 'MANIFEST.sha256');
const M05_WASM_PATH = path.join(REPO_ROOT, 'tools', 'machine05', 'machine05.wasm');
const M05_SPELL_PATH = path.join(REPO_ROOT, 'ext', 'spell', 'spells', 'machine05.spell');

const SHOT_TITLE = path.join(os.tmpdir(), 'ashcrown_title.png');
const SHOT_OVERWORLD = path.join(os.tmpdir(), 'ashcrown_overworld.png');

let passed = 0;
function check(label, cond, detail = '') {
  assert.ok(cond, `FAIL: ${label}${detail ? ' -> ' + detail : ''}`);
  console.log(`PASS: ${label}${detail ? ' (' + detail + ')' : ''}`);
  passed++;
}

function sha256Buf(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// ---- Pure-Node Minimal PNG Encoder (RGBA32, crisp nearest-neighbor upscale) ----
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
function writePngRgba(filePath, w, h, rgbaBytes, scale = 1) {
  const ow = w * scale;
  const oh = h * scale;
  const raw = Buffer.alloc(oh * (1 + ow * 4));
  for (let y = 0; y < oh; y++) {
    const sy = (y / scale) | 0;
    const rowOff = y * (1 + ow * 4);
    raw[rowOff] = 0;
    for (let x = 0; x < ow; x++) {
      const sx = (x / scale) | 0;
      const si = (sy * w + sx) * 4;
      const di = rowOff + 1 + x * 4;
      raw[di] = rgbaBytes[si];
      raw[di + 1] = rgbaBytes[si + 1];
      raw[di + 2] = rgbaBytes[si + 2];
      raw[di + 3] = rgbaBytes[si + 3];
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(ow, 0);
  ihdr.writeUInt32BE(oh, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const idat = zlib.deflateSync(raw, { level: 6 });
  fs.writeFileSync(filePath, Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]));
}

function frameStats(rgba, w, h, rx0 = 0, ry0 = 0, rx1 = w, ry1 = h) {
  const colors = new Set();
  const hHash = crypto.createHash('sha256');
  let maxB = 0;
  let warmBright = 0;
  let brightCount = 0;
  for (let y = ry0; y < ry1; y++) {
    const row = y * w;
    for (let x = rx0; x < rx1; x++) {
      const i = (row + x) * 4;
      const r = rgba[i], g = rgba[i + 1], b = rgba[i + 2];
      colors.add((r << 16) | (g << 8) | b);
      if (b > maxB) maxB = b;
      if (r + g + b > 180) {
        brightCount++;
        if (r >= g && g > b) warmBright++;
      }
    }
  }
  hHash.update(rgba);
  return {
    sha256: hHash.digest('hex'),
    uniqueColors: colors.size,
    maxB,
    warmBrightRatio: brightCount > 0 ? warmBright / brightCount : 0,
  };
}

// =========================================================================
// 1. Verify Unmodified `ashcrown.lua` SHA-256 & CES Inline Size Cap
// =========================================================================
console.log('=== Ashcrown on SPELL #! machine05 End-to-End Verification ===');

const manifestTxt = fs.readFileSync(ASHCROWN_MANIFEST_PATH, 'utf8');
const manifestLine = manifestTxt.split('\n').find((l) => l.trim().endsWith('game/ashcrown.lua'));
check('MANIFEST.sha256 lists game/ashcrown.lua', Boolean(manifestLine), manifestLine?.trim() || '');
const expectedAshSha = manifestLine.trim().split(/\s+/)[0];

const ashRawBuf = fs.readFileSync(ASHCROWN_LUA_PATH);
const actualAshSha = sha256Buf(ashRawBuf);
check('ashcrown.lua is 100% byte-for-byte unmodified vs MANIFEST.sha256',
  actualAshSha === expectedAshSha && ashRawBuf.length === 146908,
  `sha256=${actualAshSha} bytes=${ashRawBuf.length}`);

const ashLuaSrc = ashRawBuf.toString('utf8');
const ashSpellSrc = '#! machine05\n' + ashLuaSrc;
const ashSpellBytes = Buffer.byteLength(ashSpellSrc, 'utf8');
check('wrapped #! machine05 + ashcrown.lua fits comfortably under 192 KiB CES inline cap',
  ashSpellBytes < 196608, `${ashSpellBytes} B (${(ashSpellBytes / 1024).toFixed(1)} KiB)`);

// =========================================================================
// 2. Verify `machine05.wasm` Bounds, Imports, Validator & CAS Pin Match
// =========================================================================
const m05WasmBuf = fs.readFileSync(M05_WASM_PATH);
const m05WasmSha = sha256Buf(m05WasmBuf);
const m05B64Str = m05WasmBuf.toString('base64');
const m05B64Sha = sha256Buf(Buffer.from(m05B64Str, 'utf8'));
const m05SpellSrc = fs.readFileSync(M05_SPELL_PATH, 'utf8');

check('machine05.wasm is compact (< 400 KiB)',
  m05WasmBuf.length > 65536 && m05WasmBuf.length < 409600,
  `${m05WasmBuf.length} B (${(m05WasmBuf.length / 1024).toFixed(1)} KiB), sha256=${m05WasmSha}`);

const m05Mod = new WebAssembly.Module(m05WasmBuf);
const m05Imports = WebAssembly.Module.imports(m05Mod);
check('machine05.wasm has zero forbidden imports',
  m05Imports.length === 0, `imports=${m05Imports.length}`);

check('ext/spell/spells/machine05.spell pins exact /c/<sha256> of machine05.wasm base64 blob',
  m05SpellSrc.includes('\n/c/' + m05B64Sha + '\n'), `/c/${m05B64Sha}`);

// =========================================================================
// 3. Boot REAL `host/worker_src.js` (WASM32 `shimu.wasm` Core)
// =========================================================================
const assets = locateShimuAssets(REPO_ROOT);
check('shimu.wasm Tier-1 asset located for live Worker core', assets.hasWasm);
const payload = loadSpellPayload(REPO_ROOT);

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
  Int32Array,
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
};
sandbox.globalThis = sandbox;
sandbox.self = sandbox;
sandbox.window = sandbox;
const vmCtx = vm.createContext(sandbox);
vm.runInContext(assets.engineJs, vmCtx);
vm.runInContext(assets.wasmHostJs, vmCtx);
vm.runInContext(fs.readFileSync(path.join(REPO_ROOT, 'host', 'sha256.js'), 'utf8'), vmCtx);
vm.runInContext(fs.readFileSync(path.join(REPO_ROOT, 'host', 'worker_src.js'), 'utf8'), vmCtx);

const WU = sandbox.__SPELL_WORKER_UTILS__;
const validatedM05 = WU.validateWasmBinary(new Uint8Array(m05WasmBuf));
check('machine05.wasm passes host/worker_src.js validateWasmBinary with zero changes needed',
  validatedM05.length === m05WasmBuf.length);

const asyncEvents = [];
const core = sandbox.__SPELL_CREATE_CORE__((ev) => asyncEvents.push(ev));
const initRes = await core.handle({
  cmd: 'init',
  payload,
  wasmDeflateB64: assets.wasmDeflateB64,
  forceJs: false,
  allowLayerOverride: false,
});
check('REAL host/worker_src.js core booted live shimu.wasm',
  initRes.runtime === 'wasm32', `runtime=${initRes.runtime}, bootMs=${initRes.bootMs}`);

const baseCasMap = { [m05B64Sha]: m05B64Str };

// =========================================================================
// 4A. Standalone Full Boot, Gameplay Inputs, Audio, Benchmark, SRAM, PNGs
// =========================================================================
const tBoot0 = performance.now();
const bootRes = await core.handle({
  cmd: 'boot',
  name: 'ashcrown.lua.spell',
  source: ashSpellSrc,
  cas: baseCasMap,
  store: {},
});
const bootMs = performance.now() - tBoot0;
check('Ashcrown boots cleanly via #! machine05 inside WASM32 Worker core',
  bootRes.meta &&
  Array.isArray(bootRes.meta.lineage) &&
  bootRes.meta.lineage[0] === 'machine05.spell' &&
  bootRes.meta.fps === 60 &&
  bootRes.meta.tick === true &&
  bootRes.frames.length === 1 &&
  bootRes.frames[0].w === 320 &&
  bootRes.frames[0].h === 180,
  `bootMs=${bootMs.toFixed(1)} lineage=${JSON.stringify(bootRes.meta?.lineage)}`);

let lastFrame = bootRes.frames[0];
let totalBeeps = bootRes.beeps.length;
const waveSet = new Set(bootRes.beeps.map((b) => b[2]));

// Step 15 frames on title screen so title animation & OST play
for (let i = 0; i < 15; i++) {
  const r = await core.handle({ cmd: 'step', doTick: true });
  if (r.frames.length > 0) lastFrame = r.frames[0];
  totalBeeps += r.beeps.length;
  for (const b of r.beeps) waveSet.add(b[2]);
}

const titleRgba = Buffer.from(lastFrame.buf);
const titleStats = frameStats(titleRgba, 320, 180);
writePngRgba(SHOT_TITLE, 320, 180, titleRgba, 2);
check('Title screen renders multi-color 320x180 NES-palette frame & saved PNG',
  titleStats.uniqueColors >= 12 && fs.existsSync(SHOT_TITLE),
  `colors=${titleStats.uniqueColors} png=${SHOT_TITLE}`);

// Press Enter to start quest (title -> Oakhaven overworld)
const enterDown = await core.handle({ cmd: 'key', key: 'enter', action: 'down', text: '', mods: 0 });
const enterUp = await core.handle({ cmd: 'key', key: 'enter', action: 'up', text: '', mods: 0 });
totalBeeps += enterDown.beeps.length + enterUp.beeps.length;
for (const b of [...enterDown.beeps, ...enterUp.beeps]) waveSet.add(b[2]);

let overworldEarlyHash = '';
let overworldMidHash = '';
let savedStoreJson = '';

// Drive 180+ interactive gameplay frames: move right, down, swing sword, move up, open menu, save SRAM
const tBench0 = performance.now();
const BENCH_FRAMES = 180;
for (let f = 0; f < BENCH_FRAMES; f++) {
  if (f === 5)  await core.handle({ cmd: 'key', key: 'right', action: 'down', text: '', mods: 0 });
  if (f === 45) {
    await core.handle({ cmd: 'key', key: 'right', action: 'up', text: '', mods: 0 });
    await core.handle({ cmd: 'key', key: 'down', action: 'down', text: '', mods: 0 });
  }
  if (f === 75) {
    await core.handle({ cmd: 'key', key: 'down', action: 'up', text: '', mods: 0 });
    await core.handle({ cmd: 'key', key: 'z', action: 'down', text: 'z', mods: 0 });
  }
  if (f === 78) {
    await core.handle({ cmd: 'key', key: 'z', action: 'up', text: '', mods: 0 });
    await core.handle({ cmd: 'key', key: 'up', action: 'down', text: '', mods: 0 });
  }
  if (f === 110) {
    await core.handle({ cmd: 'key', key: 'up', action: 'up', text: '', mods: 0 });
  }
  const r = await core.handle({ cmd: 'step', doTick: true });
  if (r.frames.length > 0) lastFrame = r.frames[0];
  totalBeeps += r.beeps.length;
  for (const b of r.beeps) waveSet.add(b[2]);
  if (f === 4)  overworldEarlyHash = frameStats(Buffer.from(lastFrame.buf), 320, 180).sha256;
  if (f === 55) overworldMidHash = frameStats(Buffer.from(lastFrame.buf), 320, 180).sha256;
  if (f === 115) {
    const owRgba = Buffer.from(lastFrame.buf);
    writePngRgba(SHOT_OVERWORLD, 320, 180, owRgba, 2);
  }
}
const benchTotalMs = performance.now() - tBench0;
const msPerFrame = benchTotalMs / BENCH_FRAMES;

const owRgbaFinal = Buffer.from(lastFrame.buf);
const owStats = frameStats(owRgbaFinal, 320, 180);
check('Overworld frame renders rich multi-color NES tiles & HUD and differs from title screen',
  owStats.uniqueColors >= 25 && owStats.sha256 !== titleStats.sha256 && fs.existsSync(SHOT_OVERWORLD),
  `colors=${owStats.uniqueColors} png=${SHOT_OVERWORLD}`);
check('Hero movement & sword inputs dynamically change overworld pixel frames',
  overworldEarlyHash !== '' && overworldMidHash !== '' && overworldEarlyHash !== overworldMidHash && overworldMidHash !== owStats.sha256);
check('2A03 chiptune OST & SFX emitted multi-waveform audio events',
  totalBeeps >= 20 && waveSet.size >= 2,
  `totalBeeps=${totalBeeps} waves=${JSON.stringify([...waveSet].sort())}`);
check('Full Worker core frame benchmark easily hits 60 FPS (< 8 ms/frame)',
  msPerFrame < 8.0, `${msPerFrame.toFixed(3)} ms/frame across ${BENCH_FRAMES} frames`);

// Trigger SRAM save inside Inventory subscreen (`i` -> `s`)
await core.handle({ cmd: 'key', key: 'i', action: 'down', text: 'i', mods: 0 });
await core.handle({ cmd: 'key', key: 'i', action: 'up', text: '', mods: 0 });
await core.handle({ cmd: 'step', doTick: true });
const saveKeyRes = await core.handle({ cmd: 'key', key: 's', action: 'down', text: 's', mods: 0 });
await core.handle({ cmd: 'key', key: 's', action: 'up', text: '', mods: 0 });
const saveStepRes = await core.handle({ cmd: 'step', doTick: true });
for (const op of [...(saveKeyRes.ops || []), ...(saveStepRes.ops || [])]) {
  if (op.kind === 'store_put' && op.key === 'm05:ashcrown_save.json') savedStoreJson = op.val;
}
let parsedSave = null;
try { parsedSave = JSON.parse(savedStoreJson); } catch (_) {}
check('SRAM save persists valid JSON to SPELL store pin (m05:ashcrown_save.json)',
  Boolean(parsedSave && parsedSave.hp === 6 && parsedSave.gold === 15 && parsedSave.visited_ow && parsedSave.visited_ow['2,2'] === true),
  `bytes=${savedStoreJson.length}`);

// Reboot fresh VM with persisted SRAM store -> verify title detects save (`CONTINUE`) & loads cleanly
const reloadBoot = await core.handle({
  cmd: 'boot',
  name: 'ashcrown.lua.spell',
  source: ashSpellSrc,
  cas: baseCasMap,
  store: { 'm05:ashcrown_save.json': savedStoreJson },
});
const reloadTitleStats = frameStats(Buffer.from(reloadBoot.frames[0].buf), 320, 180);
// On fresh boot without save, title has NEW QUEST / CONTROLS; with save, title shows CONTINUE / NEW QUEST -> pixel diff!
check('SRAM reload boot detects persisted save file on title screen (CONTINUE menu)',
  reloadTitleStats.uniqueColors >= 12 && reloadTitleStats.sha256 !== titleStats.sha256);
await core.handle({ cmd: 'key', key: 'enter', action: 'down', text: '', mods: 0 });
await core.handle({ cmd: 'key', key: 'enter', action: 'up', text: '', mods: 0 });
const contStep = await core.handle({ cmd: 'step', doTick: true });
const contStats = frameStats(Buffer.from(contStep.frames[0].buf), 320, 180);
check('Pressing Enter on CONTINUE enters Oakhaven cleanly from persisted SRAM',
  contStats.uniqueColors >= 25 && contStats.sha256 !== reloadTitleStats.sha256);

// =========================================================================
// 4B. Composable Wrappers (`#! amber-crt` & `#! wiretap`)
// =========================================================================
const amberBoot = await core.handle({
  cmd: 'boot',
  name: 'amber-ashcrown.lua.spell',
  source: '#! amber-crt\n' + ashSpellSrc,
  cas: baseCasMap,
  store: {},
});
const amberStep = await core.handle({ cmd: 'step', doTick: true });
const amberStats = frameStats(Buffer.from(amberStep.frames[0].buf), 320, 180);
check('#! amber-crt wraps #! machine05 cleanly with P3 amber phosphor ramp',
  amberBoot.meta.lineage[0] === 'amber-crt.spell' &&
  amberBoot.meta.lineage[1] === 'machine05.spell' &&
  amberStats.uniqueColors >= 8 &&
  amberStats.maxB <= 72 &&
  amberStats.warmBrightRatio >= 0.99,
  `lineage=${JSON.stringify(amberBoot.meta.lineage)} maxB=${amberStats.maxB}`);

const wiretapBoot = await core.handle({
  cmd: 'boot',
  name: 'wiretap-ashcrown.lua.spell',
  source: '#! wiretap\n' + ashSpellSrc,
  cas: baseCasMap,
  store: {},
});
const wiretapStep = await core.handle({ cmd: 'step', doTick: true });
const hasWtDraw = (wiretapStep.ops || []).some((op) => op.kind === 'surface_draw' && op.sid === 's0' && op.cmds.length >= 4);
check('#! wiretap wraps #! machine05 cleanly and overlays live FPS strip',
  wiretapBoot.meta.lineage[0] === 'wiretap.spell' &&
  wiretapBoot.meta.lineage[1] === 'machine05.spell' &&
  wiretapStep.frames.length === 1 &&
  hasWtDraw,
  `lineage=${JSON.stringify(wiretapBoot.meta.lineage)}`);

// =========================================================================
// 4C. Embedded Inside a `#! rio` Portal (Without `store` Pin -> Graceful RAM-Only)
// =========================================================================
const ashSpellSha = sha256Buf(Buffer.from(ashSpellSrc, 'utf8'));
const rioHostSrc = `#! rio
#! c-wasm
int frame_w(void) { return 640; }
int frame_h(void) { return 400; }
int init(void) {
  win_spawn(1, "/c/${ashSpellSha}", 480, 270, WIN_CAP_COMPUTE | WIN_CAP_CAS | WIN_CAP_CLOCK);
  win_place(1, 80, 50, 480, 270, 1);
  win_focus(1);
  return 0;
}
int on_key(int code) {
  win_key(1, code, 1, 0);
  return 0;
}
int render(int t) {
  int bg = (-16777216) | 20 | (18 << 8) | (16 << 16);
  int p1 = win_portal(1);
  int y = 0;
  while (y < 400) {
    int x = 0;
    int row = y * 640;
    while (x < 640) {
      if (x >= 80 && x < 560 && y >= 50 && y < 320) fb[row + x] = p1;
      else fb[row + x] = bg;
      x = x + 1;
    }
    y = y + 1;
  }
  return win_stat(1);
}
`;
const rioBoot = await core.handle({
  cmd: 'boot',
  name: 'rio-ashcrown.c.spell',
  source: rioHostSrc,
  cas: { ...baseCasMap, [ashSpellSha]: ashSpellSrc },
  store: {},
});
let rioFrame = rioBoot.frames[0];
for (let i = 0; i < 6; i++) {
  const r = await core.handle({ cmd: 'step', doTick: true });
  if (r.frames.length > 0) rioFrame = r.frames[0];
}
const rioTitlePortal = frameStats(Buffer.from(rioFrame.buf), 640, 400, 84, 70, 556, 316);
// Send Enter through rio focus into Ashcrown portal -> enters Oakhaven!
await core.handle({ cmd: 'key', key: 'enter', action: 'down', text: '', mods: 0 });
await core.handle({ cmd: 'key', key: 'enter', action: 'up', text: '', mods: 0 });
for (let i = 0; i < 8; i++) {
  const r = await core.handle({ cmd: 'step', doTick: true });
  if (r.frames.length > 0) rioFrame = r.frames[0];
}
// Also test pressing 'i' then 's' inside store-less rio portal (RAM-only SRAM, zero crash!)
await core.handle({ cmd: 'key', key: 'i', action: 'down', text: 'i', mods: 0 });
await core.handle({ cmd: 'key', key: 'i', action: 'up', text: '', mods: 0 });
await core.handle({ cmd: 'step', doTick: true });
await core.handle({ cmd: 'key', key: 's', action: 'down', text: 's', mods: 0 });
await core.handle({ cmd: 'key', key: 's', action: 'up', text: '', mods: 0 });
await core.handle({ cmd: 'step', doTick: true });
await core.handle({ cmd: 'key', key: 'i', action: 'down', text: 'i', mods: 0 });
await core.handle({ cmd: 'key', key: 'i', action: 'up', text: '', mods: 0 });
const rioAfterStep = await core.handle({ cmd: 'step', doTick: true });
if (rioAfterStep.frames.length > 0) rioFrame = rioAfterStep.frames[0];
const rioOwPortal = frameStats(Buffer.from(rioFrame.buf), 640, 400, 84, 70, 556, 316);

check('#! rio portal runs unmodified Ashcrown live with store pin omitted (RAM-only SRAM)',
  rioTitlePortal.uniqueColors >= 12 &&
  rioOwPortal.uniqueColors >= 45 &&
  rioOwPortal.uniqueColors !== rioTitlePortal.uniqueColors &&
  rioTitlePortal.sha256 !== rioOwPortal.sha256,
  `titleColors=${rioTitlePortal.uniqueColors} owColors=${rioOwPortal.uniqueColors}`);

// =========================================================================
// 4D. Strict Lua Sandbox & Uncatchable Fuel-Hook Proof Inside Real Worker Core
// =========================================================================
const sbBoot = await core.handle({
  cmd: 'boot',
  name: 'sandbox-check.lua.spell',
  source: `#! machine05
for _, g in ipairs({"os", "io", "package", "debug", "coroutine", "load", "loadfile", "dofile"}) do
  assert(_G[g] == nil, "forbidden global leaked: " .. g)
end
assert(string.dump == nil, "string.dump leaked")
function on_draw() vram.clear("#224466") end
`,
  cas: baseCasMap,
});
check('Lua 5.4.7 sandbox blocks os/io/package/debug/coroutine/load/loadfile/dofile/string.dump',
  sbBoot.frames.length === 1);

async function expectErr(label, fn, substr) {
  let msg = 'OK';
  const t0 = performance.now();
  try { await fn(); } catch (e) { msg = String(e.message || e); }
  const dt = performance.now() - t0;
  check(label, msg.includes(substr) && dt < 2000, `${msg} (${dt.toFixed(1)} ms)`);
}

await expectErr('Top-level infinite Lua loop trips E_FUEL cleanly without wedging reactor',
  () => core.handle({ cmd: 'boot', name: 'inf1.lua.spell', source: '#! machine05\nwhile true do end\n', cas: baseCasMap }),
  'E_FUEL');

await expectErr('Nested pcall infinite Lua loop trips E_FUEL cleanly (uncatchable)',
  () => core.handle({ cmd: 'boot', name: 'inf2.lua.spell', source: '#! machine05\nwhile true do pcall(function() while true do end end) end\n', cas: baseCasMap }),
  'E_FUEL');

await core.handle({
  cmd: 'boot',
  name: 'inf3.lua.spell',
  source: '#! machine05\nfunction on_update(dt) if dt > 0 then while true do end end end\nfunction on_draw() vram.clear("#000") end\n',
  cas: baseCasMap,
});
await expectErr('Infinite Lua loop inside on_update(dt) trips E_FUEL cleanly',
  () => core.handle({ cmd: 'step', doTick: true }),
  'E_FUEL');

// =========================================================================
// 4E. Audit-12 Regression Suite (OOB Blit/Clip, __gc Bypass, Circle/Text/ReDoS, Sprite MT)
// =========================================================================
async function expectErrTimed(label, fn, substr, maxMs) {
  let msg = 'OK';
  const t0 = performance.now();
  try { await fn(); } catch (e) { msg = String(e.message || e); }
  const dt = performance.now() - t0;
  check(label, msg.includes(substr) && dt < maxMs, `${msg} (${dt.toFixed(1)} ms, limit ${maxMs} ms)`);
}

// 4E.1 Direct WASM32 linear-memory guard proof for HIGH #7 (0 OOB corruption before/after g_fb)
{
  const inst = new WebAssembly.Instance(m05Mod, {});
  const ex = inst.exports;
  if (typeof ex._initialize === 'function') ex._initialize();
  const mem = new Uint8Array(ex.memory.buffer);
  const fbPtr = ex.m05_fb_ptr();
  const preLen = Math.min(256, fbPtr);
  const preBefore = Buffer.from(mem.subarray(fbPtr - preLen, fbPtr));

  const luaSrc = `
    local sp = vram.image(32, 32)
    sp:clear("#ff2244")
    vram.clear("#112233")
    vram.blit(sp, 2147483632, 0, 1)
    vram.blit(sp, -2147483648, 0, 1)
    vram.blit(sp, 0, 2147483632, 1)
    vram.blit(sp, 0, -2147483648, 1)
    vram.blit(sp, 2147483632, 0, 4)
    vram.blit(sp, -2147483648, 0, 4)
    vram.blit_ex(sp, 1e30, -1e30, 1, 1, 0)
    vram.blit_ex(sp, 0/0, 0/0, 1, 1, 0/0)
    vram.clip(2147483640, 0, 100, 100)
    vram.blit(sp, 0, 0, 1)
    vram.clip(-2147483648, -2147483648, 2147483647, 2147483647)
    vram.blit(sp, 0, 0, 1)
    vram.unclip()
    sp:rect(2147483640, 0, 100, 100, "#00ff00")
    sp:rect(-2147483640, 0, -20, 10, "#00ff00")
    vram.rect(2147483640, 0, 100, 100, "#00ff00")
    vram.line(-2147483648, -2147483648, 2147483647, 2147483647, "#00ff00")
    local gr = vram.grab(2147483647, 2147483647, 16, 16)
    assert(gr:width() == 16 and gr:height() == 16)
    local r, g, b, a = vram.get(0, 0)
    assert(r == 0x11 and g == 0x22 and b == 0x33 and a == 255, "fb corrupted at (0,0)")
    local r2, g2, b2, a2 = vram.get(319, 179)
    assert(r2 == 0x11 and g2 == 0x22 and b2 == 0x33 and a2 == 255, "fb corrupted at (319,179)")
  `;
  const srcBytes = Buffer.from(luaSrc, 'utf8');
  const srcPtr = ex.m05_src_ptr();
  mem.set(srcBytes, srcPtr);
  const rc = ex.m05_load(srcBytes.length);
  const preAfter = Buffer.from(new Uint8Array(ex.memory.buffer).subarray(fbPtr - preLen, fbPtr));
  check('HIGH #7: vram.blit/clip/rect/line/grab int32-overflow exploits cause 0 crash & 0 OOB linear-memory corruption',
    rc === 0 && preBefore.equals(preAfter),
    `rc=${rc} preFbGuardBytes=${preLen} intact=${preBefore.equals(preAfter)}`);

  // Direct timing check for HIGH #9 circles (pure WASM call < 10 ms)
  const circleSrc = `
    function on_draw()
      vram.circle(0, 0, 2147483647, "#fff")
      vram.circle_line(0, 0, 2147483647, "#fff")
    end
  `;
  const cBytes = Buffer.from(circleSrc, 'utf8');
  new Uint8Array(ex.memory.buffer).set(cBytes, ex.m05_src_ptr());
  const crc = ex.m05_load(cBytes.length);
  const tc0 = performance.now();
  const sRc = ex.m05_step(16);
  const tcMs = performance.now() - tc0;
  check('HIGH #9: vram.circle & vram.circle_line(0, 0, 2147483647) clamp safely and finish in < 10 ms',
    crc === 0 && sRc === 0 && tcMs < 10.0,
    `rc=${sRc} dt=${tcMs.toFixed(3)} ms`);

  // Direct timing check for HIGH #9 draw_text 1 MiB @ scale=12 (< 20 ms)
  const textSrc = `
    local big = string.rep("A", 1048576)
    function on_draw()
      vram.text(big, 0, 0, "#fff", 12)
      vram.text(big, 0, 0, "#fff", 12, "right")
      vram.text(big, 0, 0, "#fff", 12, "center")
    end
  `;
  const tBytes = Buffer.from(textSrc, 'utf8');
  new Uint8Array(ex.memory.buffer).set(tBytes, ex.m05_src_ptr());
  const trc = ex.m05_load(tBytes.length);
  const tt0 = performance.now();
  const tsRc = ex.m05_step(16);
  const ttMs = performance.now() - tt0;
  check('HIGH #9: vram.text with 1 MiB string @ scale=12 caps cleanly and finishes in < 20 ms',
    trc === 0 && tsRc === 0 && ttMs < 20.0,
    `rc=${tsRc} dt=${ttMs.toFixed(3)} ms`);

  // Direct WASM timing check for HIGH #9 ReDoS / plain-find / %b() (< 20 ms each, zero WASM-compile overhead)
  for (const [label, snippet] of [
    ['find backtracking', 'string.rep("a", 35):find("a*a*a*a*a*a*a*a*b")'],
    ['match backtracking', 'string.rep("a", 35):match("a*a*a*a*a*a*a*a*b")'],
    ['gsub backtracking', 'string.rep("a", 35):gsub("a*a*a*a*a*a*a*a*b", "x")'],
    ['gmatch backtracking', 'for _ in string.rep("a", 35):gmatch("a*a*a*a*a*a*a*a*b") do end'],
    ['plain find quadratic', 'string.rep("a", 200000):find(string.rep("a", 100000) .. "b", 1, true)'],
    ['%b() quadratic', 'string.rep("(", 50000):find("%b()")'],
  ]) {
    const pBytes = Buffer.from(snippet, 'utf8');
    new Uint8Array(ex.memory.buffer).set(pBytes, ex.m05_src_ptr());
    const tp0 = performance.now();
    const prc = ex.m05_load(pBytes.length);
    const tpMs = performance.now() - tp0;
    const errLen = ex.m05_err_len();
    const errPtr = ex.m05_err_ptr();
    const errMsg = Buffer.from(new Uint8Array(ex.memory.buffer).subarray(errPtr, errPtr + errLen)).toString('utf8');
    check(`HIGH #9 (direct WASM): ${label} trips E_FUEL in < 20 ms`,
      prc < 0 && errMsg.includes('E_FUEL') && tpMs < 20.0,
      `${errMsg} (${tpMs.toFixed(3)} ms)`);
  }
}

// 4E.2 HIGH #7 inside full Worker core (verifying pixel-identical #112233 framebuffer)
const oobWorkerBoot = await core.handle({
  cmd: 'boot',
  name: 'oob-blit-check.lua.spell',
  source: `#! machine05
local sp = vram.image(32, 32)
sp:clear("#ff2244")
function on_draw()
  vram.clear("#112233")
  vram.blit(sp, 2147483632, 0, 1)
  vram.blit(sp, -2147483648, 0, 1)
  vram.clip(2147483640, 2147483640, 100, 100)
  vram.blit(sp, 0, 0, 1)
  vram.unclip()
end
`,
  cas: baseCasMap,
});
const oobBuf = Buffer.from(oobWorkerBoot.frames[0].buf);
const oobStats = frameStats(oobBuf, 320, 180);
check('HIGH #7: Worker core frame remains pristine 1-color #112233 after overflow blits & clip',
  oobStats.uniqueColors === 1 &&
  oobBuf[0] === 0x11 &&
  oobBuf[1] === 0x22 &&
  oobBuf[2] === 0x33);

// 4E.3 HIGH #8: __gc finalizers rejected at setmetatable (E_SANDBOX) AND inert at GC/lua_close layer
await expectErrTimed('HIGH #8: setmetatable({}, { __gc = ... }) rejected with E_SANDBOX',
  () => core.handle({
    cmd: 'boot',
    name: 'gc-reject.lua.spell',
    source: '#! machine05\nlocal x = setmetatable({}, { __gc = function() while true do end end })\n',
    cas: baseCasMap,
  }),
  'E_SANDBOX', 500);

const gcDefenseBoot = await core.handle({
  cmd: 'boot',
  name: 'gc-defense.lua.spell',
  source: `#! machine05
local ok, err = pcall(setmetatable, {}, { __gc = function() while true do end end })
assert(not ok and tostring(err):find("E_SANDBOX", 1, true), "expected E_SANDBOX")
local ok2, err2 = pcall(setmetatable, {}, { __gc = false })
assert(not ok2 and tostring(err2):find("E_SANDBOX", 1, true), "expected E_SANDBOX on __gc=false")
local mt = { __index = { val = 77 } }
local t = setmetatable({}, mt)
assert(t.val == 77, "legitimate metatable broken")
mt.__gc = function() while true do end end
t = nil
collectgarbage("collect")
function on_draw() vram.clear("#123456") end
`,
  cas: baseCasMap,
});
check('HIGH #8: Post-attach mt.__gc + collectgarbage + legitimate metatables stay safe and fast',
  gcDefenseBoot.frames.length === 1);

// 4E.4 HIGH #9 inside full Worker core: on_update step timing (< 50 ms) + pcall uncatchable + table.move
await core.handle({
  cmd: 'boot',
  name: 'redos-step.lua.spell',
  source: `#! machine05
function on_update(dt)
  if dt > 0 then
    pcall(function() string.rep("a", 35):find("a*a*a*a*a*a*a*a*b") end)
  end
end
function on_draw() vram.clear("#000") end
`,
  cas: baseCasMap,
});
await expectErrTimed('HIGH #9 (Worker step): ReDoS inside pcall trips uncatchable E_FUEL in < 50 ms',
  () => core.handle({ cmd: 'step', doTick: true }),
  'E_FUEL', 50);

await expectErrTimed('HIGH #9 (Worker): table.move({}, 1, 2147483647, 1) trips E_FUEL cleanly (< 250 ms)',
  () => core.handle({
    cmd: 'boot',
    name: 'tmove-dos.lua.spell',
    source: '#! machine05\ntable.move({}, 1, 2147483647, 1)\n',
    cas: baseCasMap,
  }),
  'E_FUEL', 250);

// 4E.5 LOW #10: M05_SPRITE_MT protected (__metatable = false), alloc cap enforced, empty string.rep O(1)
const tEmpty0 = performance.now();
const mtProtectBoot = await core.handle({
  cmd: 'boot',
  name: 'sprite-mt-check.lua.spell',
  source: `#! machine05
local sp = vram.image(4, 4)
assert(getmetatable(sp) == false, "M05_SPRITE_MT must be protected with __metatable=false")
local ok = pcall(setmetatable, sp, {})
assert(not ok, "setmetatable on sprite must fail")
assert(string.rep("", 2147483647) == "", "empty string.rep must return empty immediately")
local okMem = pcall(string.rep, "a", 12 * 1024 * 1024)
assert(not okMem, "m05_lua_alloc must reject allocations above 10 MiB cap")
function on_draw() vram.clear("#223344") end
`,
  cas: baseCasMap,
});
const tEmptyMs = performance.now() - tEmpty0;
check('LOW #10 + empty str_rep: getmetatable(vram.image(4, 4)) == false, 10 MiB alloc cap & O(1) empty rep',
  mtProtectBoot.frames.length === 1 && tEmptyMs < 250,
  `${tEmptyMs.toFixed(1)} ms`);

// Verify zero host username/path leaks inside compiled machine05.wasm binary
const wasmAscii = m05WasmBuf.toString('latin1');
check('machine05.wasm contains zero leaked host path/username strings',
  !/(?:\/home\/|\/Users\/|C:\\\\Users\\\\)/i.test(wasmAscii));

console.log(`\nALL ASHCROWN E2E CHECKS PASSED: ${passed}/${passed}`);
console.log(`  ashcrown.lua sha256 : ${actualAshSha} (UNMODIFIED)`);
console.log(`  machine05.wasm      : ${m05WasmBuf.length} B (${(m05WasmBuf.length / 1024).toFixed(1)} KiB), sha256=${m05WasmSha}`);
console.log(`  CAS b64 ref         : /c/${m05B64Sha}`);
console.log(`  Worker frame avg    : ${msPerFrame.toFixed(3)} ms/frame (${BENCH_FRAMES} frames)`);
console.log(`  Rendered PNGs       : ${SHOT_TITLE}, ${SHOT_OVERWORLD}`);
