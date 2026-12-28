#!/usr/bin/env node
// test_outgun.mjs — Compile, Bit-Exact 600-Tick FNV-1a Determinism Proof,
// Held-Key / on_key_up Physics Proof, Bot Combat/Ricochet/CTF Proof,
// 2-Peer Live P2P `chan` Sync + Opposite-Team Auto-Join + Flood Cap Proof,
// Frame-Time Benchmarks (1280x684 & 580x380) & High-Res PNG Render Harness.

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
const SPELL_PATH = path.resolve(HERE, 'outgun-ctf.c.spell');

const SHOT_1280 = path.join(os.tmpdir(), 'outgun_1280.png');
const SHOT_PORTAL = path.join(os.tmpdir(), 'outgun_portal.png');

let failures = 0;
function assert(cond, msg) {
  if (!cond) {
    console.error('FAIL:', msg);
    failures++;
  } else {
    console.log('PASS:', msg);
  }
}

// ---- Pure-Node Minimal PNG Encoder (RGBA32) ----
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
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const idat = zlib.deflateSync(raw, { level: 6 });
  const png = Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
  fs.writeFileSync(filePath, png);
}

// ---- Compile via REAL shimu + boot.shimu + c-kit + c-wasm + cc/compile (wasm32) ----
function compileSpellToWasm(spellPath) {
  const srcText = fs.readFileSync(spellPath, 'utf8');
  const srcBytes = Buffer.byteLength(srcText, 'utf8');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'outgun-cc-'));
  const wasmOutPath = path.join(tmpDir, 'outgun.wasm');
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
(def res (boot/run src "outgun-ctf.c.spell" pins ${JSON.stringify(SPELLS_DIR)}))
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
  return { srcText, srcBytes, wasmBytes, compileMs, stdout: stdout.trim() };
}

// ---- Headless WASM Instance Harness ----
function makePeer(wasmMod, seed, storeMap = {}, vw = 1280, vh = 684) {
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

  const kv = { ...storeMap };
  const syncStore = () => {
    const chunks = [];
    for (const [k, v] of Object.entries(kv)) {
      chunks.push(Buffer.from(k, 'utf8'), Buffer.from([0]), Buffer.from(String(v), 'utf8'), Buffer.from([0]));
    }
    const packed = Buffer.concat(chunks);
    const ptr = ex.st_buf_ptr();
    mem().set(packed.subarray(0, Math.min(65536, packed.length)), ptr);
    ex.st_set_len(Math.min(65536, packed.length));
  };

  const writeChanIn = (msg) => {
    if (ex.ch_in_free() <= 0) return false;
    const enc = Buffer.from(String(msg), 'utf8');
    const n = Math.min(511, enc.length);
    mem().set(enc.subarray(0, n), ex.ch_in_ptr());
    ex.ch_in_push(n);
    return true;
  };
  const drainChanOut = () => {
    const cnt = ex.ch_out_count();
    const out = [];
    for (let i = 0; i < cnt; i++) out.push(readCstr(ex.ch_out_ptr(i), 512));
    return out;
  };
  const drainBeeps = () => {
    const cnt = ex.snd_drain_count();
    const out = [];
    for (let i = 0; i < cnt; i++) {
      out.push([ex.snd_drain_hz(i), ex.snd_drain_ms(i), ex.snd_drain_wave(i), ex.snd_drain_vol(i)]);
    }
    return out;
  };

  let tickSeq = 0;
  const step = (n = 1, doRender = false) => {
    for (let i = 0; i < n; i++) {
      tickSeq++;
      ex.tick();
      if (doRender) {
        ex.render(tickSeq);
        ex.ckit_end_frame();
      }
    }
  };
  const capturePng = (outPath, w, h) => {
    ex.ckit_set_dim(w, h);
    if (ex.on_resize) ex.on_resize(w, h);
    ex.render(tickSeq + 1);
    ex.ckit_end_frame();
    const fbPtr = ex.get_fb();
    const rgba = Buffer.from(mem().subarray(fbPtr, fbPtr + w * h * 4));
    writePngRgba(outPath, w, h, rgba);
  };

  ex.ckit_seed(seed);
  ex.ch_set_avail(1);
  ex.ckit_set_dim(vw, vh);
  syncStore();
  ex.init();

  return { ex, mem, readCstr, writeChanIn, drainChanOut, drainBeeps, step, capturePng };
}

function hex8(v) {
  return ((v >>> 0).toString(16)).padStart(8, '0');
}

// =========================================================================
// 1. Compile & Static Stage-0 C99 / Memory / Size Invariants
// =========================================================================
console.log('=== OUTGUN/SPELL Headless Verification Harness ===');
const { srcText, srcBytes, wasmBytes, compileMs, stdout } = compileSpellToWasm(SPELL_PATH);
console.log(stdout);
console.log(`Source: ${srcBytes} B (${(srcBytes / 1024).toFixed(2)} KiB) | WASM: ${wasmBytes.length} B (${(wasmBytes.length / 1024).toFixed(2)} KiB) | cc: ${compileMs.toFixed(1)} ms`);

const codeOnly = srcText.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
assert(srcBytes < 48 * 1024, `source size < 48 KiB (${(srcBytes / 1024).toFixed(2)} KiB)`);
assert(!/\b(float|double|switch)\b/.test(codeOnly), 'pure integer Stage-0 C99 (zero float/double/switch)');
assert(wasmBytes.length > 4096 && wasmBytes[0] === 0 && wasmBytes[1] === 0x61 && wasmBytes[2] === 0x73 && wasmBytes[3] === 0x6d, 'valid WASM32 binary');

const wasmMod = new WebAssembly.Module(wasmBytes);
const probe = makePeer(wasmMod, 1001, { __id_handle: 'malachite-d90c' });
const memPages = probe.ex.memory.buffer.byteLength / 65536;
console.log(`WASM linear memory: ${memPages} pages (${(memPages * 64 / 1024).toFixed(2)} MiB)`);
assert(memPages <= 100, `WASM linear memory <= 100 pages (got ${memPages})`);
assert(probe.ex.frame_w() === 0, 'frame_w() == 0 (dynamic native viewport)');
assert(probe.readCstr(probe.ex.stat_my_handle_ptr(), 32) === 'malachite-d90c', 'reads unified __id_handle cleanly');

// =========================================================================
// 2. Bit-Exact 600-Tick FNV-1a Determinism Proof
// =========================================================================
console.log('\n=== Bit-Exact 600-Tick Determinism Proof ===');
function runScripted600(seed) {
  const p = makePeer(wasmMod, seed, {}, 1280, 684);
  const hashes = {};
  for (let t = 1; t <= 600; t++) {
    if (t === 5) p.ex.on_key(13);                      // Hold D (Right)
    if (t === 20) p.ex.on_key(11);                     // Hold W (Up-Right diagonal)
    if (t === 35) p.ex.on_mouse(2, 760, 300);          // Aim right-mid
    if (t === 40) p.ex.on_mouse(1, 760, 300);          // Mouse fire down
    if (t === 75) p.ex.on_key_up(11);                  // Release W
    if (t === 85) p.ex.on_mouse(3, 760, 300);          // Mouse fire up
    if (t === 95) p.ex.on_key(23);                     // Shift Dash
    if (t === 100) p.ex.on_key_up(23);                 // Release Shift
    if (t === 120) p.ex.on_key_up(13);                 // Release D
    if (t === 145) { p.ex.on_key(8); p.ex.on_key(5); } // Hold S + Space fire
    if (t === 210) { p.ex.on_key_up(8); p.ex.on_key_up(5); }
    if (t === 260) { p.ex.on_key(12); p.ex.on_mouse(2, 420, 460); }
    if (t === 320) p.ex.on_key_up(12);
    if (t === 350) { p.ex.on_key(4); p.ex.on_mouse(1, 900, 340); }
    if (t === 440) { p.ex.on_key_up(4); p.ex.on_mouse(3, 900, 340); }
    if (t === 490) p.ex.on_key(116);                   // Press T (switch team)
    if (t === 510) { p.ex.on_key(3); p.ex.on_key(5); } // Move Left + Fire
    if (t === 570) { p.ex.on_key_up(3); p.ex.on_key_up(5); }
    p.step(1, false);
    if (t === 100 || t === 300 || t === 600) hashes[t] = hex8(p.ex.stat_replay_hash());
  }
  return { hashes, finalX: p.ex.stat_my_x(), finalY: p.ex.stat_my_y(), team: p.ex.stat_my_team() };
}

const runA = runScripted600(77777);
const runB = runScripted600(77777);
console.log(`Run A hashes: t100=${runA.hashes[100]} t300=${runA.hashes[300]} t600=${runA.hashes[600]}`);
console.log(`Run B hashes: t100=${runB.hashes[100]} t300=${runB.hashes[300]} t600=${runB.hashes[600]}`);
assert(runA.hashes[100] === runB.hashes[100] && runA.hashes[300] === runB.hashes[300] && runA.hashes[600] === runB.hashes[600],
  `Bit-exact 600-tick FNV-1a determinism across independent WASM instances (H=${runA.hashes[600]})`);
assert(runA.hashes[100] !== runA.hashes[600] && runA.hashes[600] !== '00000000',
  'FNV-1a replay hash evolves dynamically with live state');
assert(runA.finalX === runB.finalX && runA.finalY === runB.finalY && runA.team === 1,
  `Identical final position & team switch (x=${runA.finalX}, y=${runA.finalY}, team=${runA.team})`);

// =========================================================================
// 3. Held-Key Movement & Clean `on_key_up` Stop Proof
// =========================================================================
console.log('\n=== Held-Key Movement & on_key_up Stop Proof ===');
const mv = makePeer(wasmMod, 2026);
const x0 = mv.ex.stat_my_x();
mv.ex.on_key(13); // Hold D (Right)
mv.step(16);
const xHeld = mv.ex.stat_my_x();
const vxHeld = mv.ex.stat_my_vx();
assert(mv.ex.stat_key_mask() === 8 && xHeld > x0 + 20 * 256 && vxHeld > 400,
  `Holding D accelerates right cleanly (dx=${((xHeld - x0) / 256).toFixed(1)}px, vx=${vxHeld})`);
mv.ex.on_key_up(13); // Release D
assert(mv.ex.stat_key_mask() === 0, 'on_key_up(13) clears held key_mask immediately');
mv.step(20);
const vxStopped = mv.ex.stat_my_vx();
const xAfterStop = mv.ex.stat_my_x();
mv.step(15);
const xLater = mv.ex.stat_my_x();
assert(vxStopped === 0 && xAfterStop === xLater,
  `Player comes to a complete stop after on_key_up (vx=${vxStopped}, drift=${xLater - xAfterStop})`);

// =========================================================================
// 4. Projectiles, Wall Ricochets, Damage & Smart 3v3 Bot CTF Proof
// =========================================================================
console.log('\n=== Combat, Wall Ricochet & Bot CTF Action Proof ===');
const sim = makePeer(wasmMod, 424242);
sim.ex.on_mouse(2, 600, 120); // Aim at upper wall to force ricochets too
sim.ex.on_key(5);             // Fire bursts
sim.step(90);
sim.ex.on_key_up(5);
const simBeeps = sim.drainBeeps();
sim.step(900);
console.log(`990-tick arena stats: bounces=${sim.ex.stat_bounces()} hits=${sim.ex.stat_hits()} kills=${sim.ex.stat_kills()} pickups=${sim.ex.stat_flag_pickups()} captures=${sim.ex.stat_flag_captures()} score=${sim.ex.stat_score(0)}-${sim.ex.stat_score(1)}`);
assert(simBeeps.length > 0, `WebAudio PSG gunfire/ricochet SFX queued (${simBeeps.length} notes)`);
assert(sim.ex.stat_bounces() > 0, `Projectiles ricochet off arena walls (bounces=${sim.ex.stat_bounces()})`);
assert(sim.ex.stat_hits() > 0, `Projectiles deal live combat damage (hits=${sim.ex.stat_hits()})`);
assert(sim.ex.stat_kills() > 0, `Live combat eliminations occur (kills=${sim.ex.stat_kills()})`);
assert(sim.ex.stat_flag_pickups() > 0, `3v3 bots actively contest & pick up flags (pickups=${sim.ex.stat_flag_pickups()})`);

// =========================================================================
// 5. Real 2-Peer P2P `chan` Sync (`S|`/`F|`/`E|`), Auto Opposite Team & Flood Bounds
// =========================================================================
console.log('\n=== 2-Peer Live P2P Sync & Bounded Flood Hardening ===');
const peerA = makePeer(wasmMod, 1001, {
  __id_pub: '1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777000088889999',
  __id_handle: 'cobalt-1111',
});
const peerB = makePeer(wasmMod, 2002, {
  __id_pub: '9999bbbb2222bbbb3333cccc4444dddd5555eeee6666ffff7777000088889999',
  __id_handle: 'malachite-d90c',
});

let sawS = false, sawF = false, sawE = false;
function relayPeers(a, b) {
  const outA = a.drainChanOut();
  const outB = b.drainChanOut();
  for (const m of outA) {
    if (m.startsWith('S|')) sawS = true;
    if (m.startsWith('F|')) sawF = true;
    if (m.startsWith('E|')) sawE = true;
    b.writeChanIn(m);
  }
  for (const m of outB) {
    if (m.startsWith('S|')) sawS = true;
    if (m.startsWith('F|')) sawF = true;
    if (m.startsWith('E|')) sawE = true;
    a.writeChanIn(m);
  }
}

// Run 25 ticks exchanging S| and F| packets (peerA fires)
peerA.ex.on_key(5);
for (let t = 0; t < 25; t++) {
  peerA.step(1);
  peerB.step(1);
  relayPeers(peerA, peerB);
}
peerA.ex.on_key_up(5);

assert(sawS && sawF, `Live P2P emits valid S| state and F| fire packets (S=${sawS}, F=${sawF})`);
assert(peerA.ex.stat_my_team() === 0 && peerB.ex.stat_my_team() === 1,
  `Peer B automatically joined opposite team (Tab A team=${peerA.ex.stat_my_team()}, Tab B team=${peerB.ex.stat_my_team()})`);
assert(peerA.ex.stat_remote_count() === 1 && peerB.ex.stat_remote_count() === 1,
  `Both peers track 1 live remote human slot (A=${peerA.ex.stat_remote_count()}, B=${peerB.ex.stat_remote_count()})`);

// Verify explicit E| flag-take event syncs cleanly from Peer B (Vermilion) to Peer A (Cobalt)
const idB = peerB.readCstr(peerB.ex.stat_my_id_ptr(), 16);
const pickupsBeforeE = peerA.ex.stat_flag_pickups();
peerA.writeChanIn(`E|${idB}|1|0`); // Peer B (team 1) takes Cobalt flag (team 0)
peerA.step(1);
assert(peerA.ex.stat_flag_pickups() === pickupsBeforeE + 1 && peerA.ex.stat_flag_state(0) === 1,
  'E| flag-pickup event validated & synced cleanly across peers');

// Late-joiner with LOWER id than established host MUST STILL auto-switch to opposite team!
const hostLate = makePeer(wasmMod, 3001, {
  __id_pub: 'ffff0000111122223333444455556666777788889999aaaabbbbccccddddeeee',
  __id_handle: 'host-ffff',
});
hostLate.step(40); // established on Cobalt (team 0)
hostLate.drainChanOut();
const joinLate = makePeer(wasmMod, 3002, {
  __id_pub: '0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff',
  __id_handle: 'join-0000',
});
for (let t = 0; t < 25; t++) {
  hostLate.step(1);
  joinLate.step(1);
  relayPeers(hostLate, joinLate);
}
assert(hostLate.ex.stat_my_team() === 0 && joinLate.ex.stat_my_team() === 1,
  `Late joiner with lower ID auto-switches to opposite team (host=${hostLate.ex.stat_my_team()}, joiner=${joinLate.ex.stat_my_team()})`);

// Bounded remote flood test: 10 fake peers + 40 rapid F| bolts cannot exhaust player or bolt pools!
const flood = makePeer(wasmMod, 5050, { __id_handle: 'defender-01' });
for (let p = 0; p < 10; p++) {
  flood.writeChanIn(`S|bad0000${p}|bot${p}|${p & 1}|150000|75000|0|100|0`);
}
flood.step(1);
for (let k = 0; k < 24; k++) {
  flood.writeChanIn(`F|bad00001|150000|75000|3200|0`);
}
flood.step(1);
assert(flood.ex.stat_remote_count() <= 5 && flood.ex.stat_bolt_count() <= 6,
  `Bounded remote slots & fire rate-limit resist flood (remotes=${flood.ex.stat_remote_count()}/5, bolts=${flood.ex.stat_bolt_count()})`);

// =========================================================================
// 6. Frame-Time Benchmarks (1280x684 < 3.0 ms/f & 580x380 < 1.5 ms/f)
// =========================================================================
console.log('\n=== Frame-Time Benchmarks ===');
function benchRender(peer, w, h, frames = 60) {
  peer.ex.ckit_set_dim(w, h);
  if (peer.ex.on_resize) peer.ex.on_resize(w, h);
  for (let i = 0; i < 20; i++) { peer.ex.tick(); peer.ex.render(i); peer.ex.ckit_end_frame(); }
  const t0 = performance.now();
  for (let i = 0; i < frames; i++) {
    peer.ex.tick();
    peer.ex.render(i + 20);
    peer.ex.ckit_end_frame();
  }
  return (performance.now() - t0) / frames;
}
const ms1280 = benchRender(sim, 1280, 684, 60);
const ms580 = benchRender(sim, 580, 380, 60);
console.log(`Render benchmark: 1280x684 = ${ms1280.toFixed(2)} ms/f | 580x380 = ${ms580.toFixed(2)} ms/f`);
assert(ms1280 < 3.0, `1280x684 frame time < 3.0 ms/f (got ${ms1280.toFixed(2)} ms/f)`);
assert(ms580 < 1.5, `580x380 frame time < 1.5 ms/f (got ${ms580.toFixed(2)} ms/f)`);

// =========================================================================
// 7. Render High-Res Visual Verification PNGs (/tmp/outgun_1280.png & /tmp/outgun_portal.png)
// =========================================================================
console.log('\n=== Rendering High-Res Verification PNGs ===');
const shot = makePeer(wasmMod, 9001, {
  __id_pub: '4e5e9a1bc2d3e4f5061728394a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7',
  __id_handle: 'malachite-d90c',
}, 1280, 684);
// Add a live P2P opponent on Vermilion + advance until active midfield firefight with flag carry & killfeed!
shot.writeChanIn('S|7b2c91e0|cinnabar-7b2c|1|215000|82000|138|85|0');
shot.ex.on_key(13); // Move right toward midfield
shot.ex.on_mouse(2, 740, 340);
for (let t = 0; t < 280; t++) {
  if (t === 85) { shot.ex.on_key_up(13); shot.ex.on_key(5); } // Fire burst in midfield!
  if (t === 115) shot.ex.on_key(11);
  if (t === 140) shot.ex.on_key_up(11);
  if (t === 210) shot.ex.on_key(13);
  if (t === 245) shot.ex.on_key_up(13);
  if (t % 3 === 0) shot.writeChanIn(`S|7b2c91e0|cinnabar-7b2c|1|${215000 - Math.min(t, 180) * 260}|${82000 + ((t & 31) - 16) * 240}|132|80|${t >= 150 ? 1 : 0}`);
  if (t === 150) shot.writeChanIn('E|7b2c91e0|1|0'); // Show live flag pickup + pulsing Cadmium Saffron carrier halo!
  if (t === 264) shot.writeChanIn('F|7b2c91e0|170000|82000|-3000|-300');
  shot.step(1, true);
  if (t >= 180 && (shot.ex.stat_flag_state(0) === 1 || shot.ex.stat_flag_state(1) === 1) && shot.ex.stat_bolt_count() >= 2) break;
}
shot.capturePng(SHOT_1280, 1280, 684);
shot.capturePng(SHOT_PORTAL, 580, 380);
console.log(`Screenshots written:\n  - ${SHOT_1280}\n  - ${SHOT_PORTAL}`);

console.log(`\nSUMMARY: failures=${failures}`);
process.exit(failures ? 1 : 0);
