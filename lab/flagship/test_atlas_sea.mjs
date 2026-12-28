#!/usr/bin/env node
// test_atlas_sea.mjs — Atlas Sea II Verification Harness:
// 10,000-Tick Headless Trophic-Band Regression, Frame-Time Benchmarks,
// P2P Rift Wire Roundtrip (M|...), Slow-Mail AI Oracle Roundtrip (chan O|... & store oracle_msg),
// Generous Hitbox Proof (>= 14 px), and High-Res PNG Screenshots.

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
const SPELL_PATH = path.resolve(HERE, 'atlas-sea.c.spell');

const SHOT_1280 = path.join(os.tmpdir(), 'atlas_sea2_1280.png');
const SHOT_PORTAL = path.join(os.tmpdir(), 'atlas_sea2_portal.png');

const E = {
  SUN: 1, STORM: 2, VILLAGE: 3, HERO: 4, DRAGON: 5,
  LICH: 6, DEER: 7, BARD: 8, RIFT: 9, FADE: 10,
};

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
  ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const idat = zlib.deflateSync(raw, { level: 6 });
  const png = Buffer.concat([sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', idat), pngChunk('IEND', Buffer.alloc(0))]);
  fs.writeFileSync(filePath, png);
}

// ---- Compile atlas-sea.c.spell via REAL shimu boot.shimu + c-kit + c-wasm + cc/compile ----
function compileSpellToWasm(spellPath) {
  const srcBytes = fs.statSync(spellPath).size;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'atlas-sea2-cc-'));
  const wasmOutPath = path.join(tmpDir, 'atlas-sea.wasm');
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
(def res (boot/run src "atlas-sea.c.spell" pins ${JSON.stringify(SPELLS_DIR)}))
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

// ---- WASM Instance Helper ----
function makePeer(wasmMod, seed, vw = 1280, vh = 684) {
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
  const writeChanIn = (msg) => {
    if (ex.ch_in_free() <= 0) return false;
    const enc = Buffer.from(String(msg), 'utf8');
    const n = Math.min(511, enc.length);
    const ptr = ex.ch_in_ptr();
    mem().set(enc.subarray(0, n), ptr);
    ex.ch_in_push(n);
    return true;
  };
  const drainChanOut = () => {
    const cnt = ex.ch_out_count();
    const out = [];
    for (let i = 0; i < cnt; i++) out.push(readCstr(ex.ch_out_ptr(i), 512));
    return out;
  };
  const setStore = (entries) => {
    const chunks = [];
    for (const [k, v] of Object.entries(entries)) {
      chunks.push(Buffer.from(String(k), 'utf8'), Buffer.from([0]), Buffer.from(String(v), 'utf8'), Buffer.from([0]));
    }
    const packed = Buffer.concat(chunks);
    const ptr = ex.st_buf_ptr();
    mem().set(packed, ptr);
    ex.st_set_len(packed.length);
  };
  const moveAt = (sx, sy, w = vw, h = vh) => {
    const mx = (w <= 640 && h <= 400) ? Math.round((sx * 640) / w) : sx;
    const my = (w <= 640 && h <= 400) ? Math.round((sy * 400) / h) : sy;
    ex.ckit_mouse(2, 0, mx, my);
  };
  const clickAt = (sx, sy, btn = 0, w = vw, h = vh) => {
    const mx = (w <= 640 && h <= 400) ? Math.round((sx * 640) / w) : sx;
    const my = (w <= 640 && h <= 400) ? Math.round((sy * 400) / h) : sy;
    ex.ckit_mouse(2, 0, mx, my);
    ex.ckit_mouse(1, btn, mx, my);
  };
  const releaseAt = (sx, sy, btn = 0, w = vw, h = vh) => {
    const mx = (w <= 640 && h <= 400) ? Math.round((sx * 640) / w) : sx;
    const my = (w <= 640 && h <= 400) ? Math.round((sy * 400) / h) : sy;
    ex.ckit_mouse(3, btn, mx, my);
  };
  const snapshotStats = () => {
    const land = ex.stat_land_tiles();
    const ash = ex.stat_scorched_tiles();
    const paths = ex.stat_path_tiles();
    return {
      total: ex.stat_total(),
      sun: ex.stat_count(E.SUN),
      storm: ex.stat_count(E.STORM),
      village: ex.stat_count(E.VILLAGE),
      hero: ex.stat_count(E.HERO),
      dragon: ex.stat_count(E.DRAGON),
      lich: ex.stat_count(E.LICH),
      deer: ex.stat_count(E.DEER),
      bard: ex.stat_count(E.BARD),
      rift: ex.stat_count(E.RIFT),
      fade: ex.stat_count(E.FADE),
      land,
      ash,
      ashPct: land > 0 ? +((ash * 100) / land).toFixed(2) : 0,
      paths,
      pathPct: land > 0 ? +((paths * 100) / land).toFixed(2) : 0,
      fire: ex.stat_fire_tiles(),
    };
  };
  const capturePng = (outPath, w, h, tickNum) => {
    ex.ckit_set_dim(w, h);
    if (ex.on_resize) ex.on_resize(w, h);
    ex.render(tickNum);
    ex.ckit_end_frame();
    const fbPtr = ex.get_fb();
    const rgba = Buffer.from(mem().subarray(fbPtr, fbPtr + w * h * 4));
    writePngRgba(outPath, w, h, rgba);
  };

  ex.ckit_seed(seed);
  ex.ch_set_avail(1);
  ex.ckit_set_dim(vw, vh);
  ex.init();
  return { inst, ex, mem, readCstr, writeChanIn, drainChanOut, setStore, moveAt, clickAt, releaseAt, snapshotStats, capturePng };
}

function tileDist(peer, id) {
  const tx = peer.ex.stat_ent_tx(id);
  const ty = peer.ex.stat_ent_ty(id);
  const ox = peer.ex.stat_ent_ox(id);
  const oy = peer.ex.stat_ent_oy(id);
  return Math.hypot(ox - tx, oy - ty);
}

// =========================================================================
// Main Test Suite
// =========================================================================

console.log('=== ATLAS SEA II Verification Harness ===');
const { srcBytes, wasmBytes, compileMs, stdout } = compileSpellToWasm(SPELL_PATH);
console.log(stdout);
console.log(`Source size: ${srcBytes} B (${(srcBytes / 1024).toFixed(2)} KiB) | WASM size: ${wasmBytes.length} B (${(wasmBytes.length / 1024).toFixed(2)} KiB) | cc time: ${compileMs.toFixed(1)} ms`);

assert(srcBytes <= 62 * 1024, `source size <= 62 KiB (${(srcBytes / 1024).toFixed(2)} KiB)`);
assert(wasmBytes.length > 4096 && wasmBytes[0] === 0 && wasmBytes[1] === 0x61 && wasmBytes[2] === 0x73 && wasmBytes[3] === 0x6d, 'valid \\x00asm WASM32 binary emitted');

const wasmMod = new WebAssembly.Module(wasmBytes);
const p = makePeer(wasmMod, 424242, 1280, 684);
const memBytes = p.ex.memory.buffer.byteLength;
const memPages = memBytes / 65536;
console.log(`WASM linear memory: ${(memBytes / (1024 * 1024)).toFixed(2)} MiB (${memPages} pages)`);
assert(memPages <= 110, `WASM linear memory <= 110 pages (${memPages} pages)`);
assert(p.ex.frame_w() === 0, 'frame_w() == 0 (dynamic native viewport)');

// ---- 1. 10,000-Tick Trophic-Band Regression ----
const checkpoints = new Set([1000, 3000, 6000, 10000]);
const simT0 = performance.now();
for (let tk = 1; tk <= 10000; tk++) {
  p.ex.tick();
  if ((tk & 63) === 0) p.drainChanOut();
  if (checkpoints.has(tk)) {
    const st = p.snapshotStats();
    console.log(
      `[tick ${String(tk).padStart(5)}] total=${st.total} V=${st.village} H=${st.hero} D=${st.deer} Dr=${st.dragon} L=${st.lich} B=${st.bard} St=${st.storm} R=${st.rift} F=${st.fade} ash=${st.ash}/${st.land} (${st.ashPct}%) paths=${st.paths} (${st.pathPct}%) fire=${st.fire}`
    );
    assert(st.village >= 2, `tick ${tk}: ZERO Village extinction (V=${st.village})`);
    assert(st.hero >= 2, `tick ${tk}: ZERO Hero extinction (H=${st.hero})`);
    assert(st.deer >= 4, `tick ${tk}: ZERO Deer extinction (D=${st.deer})`);
    assert(st.total >= 18 && st.total <= 90, `tick ${tk}: total entities bounded in [18..90] (got ${st.total})`);
    assert(st.ashPct < 15.0, `tick ${tk}: ZERO grey-ash soup (scorched ${st.ashPct}% < 15%)`);
    assert(st.paths > 10 && st.pathPct < 35.0, `tick ${tk}: living worn footpaths bounded (paths=${st.paths}, ${st.pathPct}%)`);
  }
}
const simMs = performance.now() - simT0;
console.log(`10,000 ticks simulated in ${simMs.toFixed(1)} ms (${(simMs / 10000).toFixed(4)} ms/tick)`);

// ---- 2. Frame-Time Benchmarks (1280x684 < 3.0 ms/f & 580x380 < 1.5 ms/f) ----
function benchRender(peer, w, h, frames = 120) {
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
const ms1280 = benchRender(p, 1280, 684, 120);
const ms580 = benchRender(p, 580, 380, 120);
console.log(`Render benchmark: 1280x684 = ${ms1280.toFixed(2)} ms/f | 580x380 = ${ms580.toFixed(2)} ms/f`);
assert(ms1280 < 3.0, `1280x684 frame time < 3.0 ms/f (got ${ms1280.toFixed(2)} ms/f)`);
assert(ms580 < 1.5, `580x380 frame time < 1.5 ms/f (got ${ms580.toFixed(2)} ms/f)`);

// ---- 3. P2P Rift Migration Wire Roundtrip Proof (M|...) ----
console.log('\n=== P2P Rift Migration Roundtrip Proof ===');
const peerA = makePeer(wasmMod, 111111, 1280, 684);
const peerB = makePeer(wasmMod, 999999, 1280, 684);
const idA = peerA.readCstr(peerA.ex.stat_peer_ptr(), 8);
const idB = peerB.readCstr(peerB.ex.stat_peer_ptr(), 8);
console.log(`Peer A = @${idA}, Peer B = @${idB}`);
assert(idA.length === 4 && idB.length === 4 && idA !== idB, `distinct 4-hex peer IDs (@${idA} vs @${idB})`);

for (let i = 0; i < 280; i++) peerA.ex.tick();
const heroIdA = peerA.ex.stat_find_kind(E.HERO);
assert(heroIdA >= 0, `Peer A has live Hero (id=${heroIdA})`);
const hsx = peerA.ex.stat_ent_sx(heroIdA);
const hsy = peerA.ex.stat_ent_sy(heroIdA);
peerA.ex.on_key(51); // [3] RIFT
peerA.clickAt(Math.min(1260, hsx + 14), hsy, 0, 1280, 684);
peerA.ex.render(281);
peerA.ex.ckit_end_frame();
peerA.releaseAt(Math.min(1260, hsx + 14), hsy, 0, 1280, 684);

let wireMsg = '';
for (let step = 0; step < 300 && !wireMsg; step++) {
  peerA.ex.tick();
  for (const m of peerA.drainChanOut()) {
    if (m.startsWith('M|')) { wireMsg = m; break; }
  }
}
console.log(`Captured outbound wire message from Peer A: ${wireMsg || '(NONE)'}`);
const wireRe = /^M\|([0-9a-f]{4})\|(HERO|DRAGON|BARD)\|([^|]+)\|(\d+)\|(\d+)\|([^|]+)$/;
const wm = wireMsg.match(wireRe);
assert(Boolean(wm), 'outbound P2P wire format valid: M|<peer>|<type>|<name>|<hp>|<renown>|<deed>');

if (wm) {
  const [, fromPeer, , mName, mHp, mRen, mDeed] = wm;
  assert(fromPeer === idA, `wire peer matches Peer A (@${fromPeer})`);
  assert(peerB.writeChanIn(wireMsg), 'pushed wire payload into Peer B chan_in');
  peerB.ex.tick();
  assert(peerB.ex.stat_migrated_in() >= 1, `Peer B received & spawned migrant (migrated_in=${peerB.ex.stat_migrated_in()})`);
  let foundMigrant = -1;
  for (let i = 0; i < 96; i++) {
    if (peerB.readCstr(peerB.ex.stat_ent_peer_ptr(i), 8) === idA && peerB.readCstr(peerB.ex.stat_ent_name_ptr(i), 16) === mName) {
      foundMigrant = i; break;
    }
  }
  assert(foundMigrant >= 0, `Peer B spawned exact named migrant '${mName}' with remote origin @${idA} (hp=${mHp}, ren=${mRen}, deed=${mDeed})`);
}

// ---- 4. Slow-Mail AI Oracle Roundtrip Proof (chan O|... AND store oracle_msg) ----
console.log('\n=== Slow-Mail AI Oracle Roundtrip Proof (chan + store) ===');

// 4A. `chan` transport: O|<hero_or_all>|<prophecy>
const oraChan = makePeer(wasmMod, 314159, 1280, 684);
for (let i = 0; i < 60; i++) oraChan.ex.tick();
const chHero = oraChan.ex.stat_find_kind(E.HERO);
const chHeroName = oraChan.readCstr(oraChan.ex.stat_ent_name_ptr(chHero), 16);
const chProphecy = 'Seek the dark monoliths';
assert(oraChan.writeChanIn(`O|${chHeroName}|${chProphecy}`), `pushed chan Oracle packet O|${chHeroName}|${chProphecy}`);
oraChan.ex.tick();
const chOracleTxt = oraChan.readCstr(oraChan.ex.stat_ent_oracle_ptr(chHero), 96);
const chGoalTxt = oraChan.readCstr(oraChan.ex.stat_ent_goal_ptr(chHero), 96);
assert(oraChan.ex.stat_oracle_count() === 1, `chan Oracle incremented count (${oraChan.ex.stat_oracle_count()})`);
assert(oraChan.ex.stat_ent_oracle_timer(chHero) > 1000, `chan Oracle armed timer (${oraChan.ex.stat_ent_oracle_timer(chHero)})`);
assert(chOracleTxt === chProphecy, `chan Oracle stored exact prophecy '${chOracleTxt}'`);
assert(oraChan.ex.stat_ent_goal(chHero) === 21 && chGoalTxt.startsWith('pilgrimage:'), `chan Oracle coupled GOAL='${chGoalTxt}'`);

const chDist0 = tileDist(oraChan, chHero);
for (let i = 0; i < 90; i++) oraChan.ex.tick();
const chDist1 = tileDist(oraChan, chHero);
const chWake = oraChan.ex.stat_wake_tiles();
console.log(`chan Oracle pilgrimage: ${chHeroName} dist ${chDist0.toFixed(1)} -> ${chDist1.toFixed(1)} tiles | golden wake tiles=${chWake}`);
assert(chDist1 < chDist0 - 2 || chDist1 <= 3.5, `chan Oracle visibly steered ${chHeroName} toward target (${chDist0.toFixed(1)} -> ${chDist1.toFixed(1)})`);
assert(chWake >= 5, `chan Oracle deposited golden saffron wake (${chWake} tiles)`);

// 4B. `store` transport: store_get("oracle_msg") polled once every 60 ticks + deduplicated
const oraStore = makePeer(wasmMod, 271828, 1280, 684);
for (let i = 0; i < 30; i++) oraStore.ex.tick();
let stHero = -1;
for (let i = 0; i < 96; i++) {
  if (oraStore.readCstr(oraStore.ex.stat_ent_name_ptr(i), 16) === 'Kael') { stHero = i; break; }
}
if (stHero < 0) stHero = oraStore.ex.stat_find_kind(E.HERO);
const stHeroName = oraStore.readCstr(oraStore.ex.stat_ent_name_ptr(stHero), 16);
const stProphecy = 'Seek the eastern peak';
oraStore.setStore({ oracle_msg: `${stHeroName}|${stProphecy}` });
let pollTicks = 0;
while (pollTicks < 65 && oraStore.ex.stat_oracle_count() === 0) {
  oraStore.ex.tick();
  pollTicks++;
}
const stOracleTxt = oraStore.readCstr(oraStore.ex.stat_ent_oracle_ptr(stHero), 96);
const stGoalTxt = oraStore.readCstr(oraStore.ex.stat_ent_goal_ptr(stHero), 96);
const stOx = oraStore.ex.stat_ent_ox(stHero);
const stDist0 = tileDist(oraStore, stHero);
assert(oraStore.ex.stat_oracle_count() === 1 && pollTicks > 0 && pollTicks <= 60, `store Oracle polled at 60-tick cadence (delivered after ${pollTicks} ticks, count=${oraStore.ex.stat_oracle_count()})`);
assert(stOracleTxt === stProphecy, `store Oracle stored exact prophecy '${stOracleTxt}'`);
assert(stGoalTxt.includes('pilgrimage:') && stGoalTxt.includes('eastern'), `store Oracle set eastern peak pilgrimage GOAL='${stGoalTxt}' (ox=${stOx})`);
assert(stOx > 80, `eastern peak target is on eastern archipelago (ox=${stOx} > 80)`);

for (let i = 0; i < 125; i++) oraStore.ex.tick();
const stDist1 = tileDist(oraStore, stHero);
const stWake = oraStore.ex.stat_wake_tiles();
console.log(`store Oracle pilgrimage: ${stHeroName} dist ${stDist0.toFixed(1)} -> ${stDist1.toFixed(1)} tiles | wake=${stWake} | count=${oraStore.ex.stat_oracle_count()}`);
assert(oraStore.ex.stat_oracle_count() === 1, `store Oracle deduplicated unchanged oracle_msg across 125 ticks (count=${oraStore.ex.stat_oracle_count()})`);
assert(stDist1 < stDist0 - 3, `store Oracle strictly steered ${stHeroName} closer to eastern peak (${stDist0.toFixed(1)} -> ${stDist1.toFixed(1)})`);
assert(stWake >= 8, `store Oracle deposited golden saffron wake (${stWake} tiles)`);

oraStore.setStore({ oracle_msg: 'all|Gather at the P2P rift' });
for (let i = 0; i < 62; i++) oraStore.ex.tick();
let oracleBearers = 0;
for (let i = 0; i < 96; i++) {
  if (oraStore.readCstr(oraStore.ex.stat_ent_oracle_ptr(i), 96) === 'Gather at the P2P rift') oracleBearers++;
}
assert(oraStore.ex.stat_oracle_count() === 2 && oracleBearers >= 4, `updated store oracle_msg ('all|...') reached ${oracleBearers} souls (count=${oraStore.ex.stat_oracle_count()})`);

// ---- 5. Generous Mind X-Ray Hover + Click Hitboxes (>= 14 px) & High-Res Screenshots ----
console.log('\n=== Rendering High-Res Verification Screenshots & Hitbox Proof ===');
const shotPeer = makePeer(wasmMod, 777333, 1280, 684);
for (let i = 0; i < 340; i++) shotPeer.ex.tick();
shotPeer.ex.on_key(49); // [1] SCENT
shotPeer.clickAt(430, 320, 0, 1280, 684);
shotPeer.ex.render(341); shotPeer.ex.ckit_end_frame();
shotPeer.releaseAt(430, 320, 0, 1280, 684);
shotPeer.ex.on_key(50); // [2] TEMPEST
shotPeer.clickAt(860, 260, 0, 1280, 684);
shotPeer.ex.render(342); shotPeer.ex.ckit_end_frame();
shotPeer.releaseAt(860, 260, 0, 1280, 684);
shotPeer.ex.on_key(17); // Esc back to Inspect

shotPeer.writeChanIn('M|7f3a|HERO|Lyra|92|4|slayer-of-Cinder');
for (let i = 0; i < 4; i++) shotPeer.ex.tick();
shotPeer.writeChanIn('O|Lyra|Seek the eastern peak and guard the ridge');
for (let i = 0; i < 72; i++) shotPeer.ex.tick();

let pickId = -1;
for (let i = 0; i < 96; i++) {
  if (shotPeer.readCstr(shotPeer.ex.stat_ent_peer_ptr(i), 8) === '7f3a') { pickId = i; break; }
}
if (pickId < 0) pickId = shotPeer.ex.stat_find_kind(E.HERO);
const psx = shotPeer.ex.stat_ent_sx(pickId);
const psy = shotPeer.ex.stat_ent_sy(pickId);
shotPeer.moveAt(psx + 14, psy, 1280, 684);
shotPeer.ex.render(418);
shotPeer.ex.ckit_end_frame();
assert(shotPeer.ex.stat_hover() === pickId, `1280x684 generous >= 14 px hover preview hit soul id=${pickId} from +14px offset`);

shotPeer.clickAt(psx + 14, psy, 0, 1280, 684);
shotPeer.capturePng(SHOT_1280, 1280, 684, 419);
assert(shotPeer.ex.stat_selected() === pickId, `1280x684 generous >= 14 px click locked Mind X-Ray onto Oracle-guided Lyra id=${pickId} at (${psx},${psy})`);
assert(shotPeer.ex.stat_wake_tiles() >= 6, `1280x684 screenshot has live golden saffron wake (${shotPeer.ex.stat_wake_tiles()} tiles)`);

const portalPeer = makePeer(wasmMod, 777333, 580, 380);
for (let i = 0; i < 470; i++) portalPeer.ex.tick();
const dragId = portalPeer.ex.stat_find_kind(E.DRAGON);
const dragName = portalPeer.readCstr(portalPeer.ex.stat_ent_name_ptr(dragId), 16);
portalPeer.writeChanIn(`O|${dragName}|Guard the eastern snow peak`);
for (let i = 0; i < 50; i++) portalPeer.ex.tick();
const dsx = portalPeer.ex.stat_ent_sx(dragId);
const dsy = portalPeer.ex.stat_ent_sy(dragId);
portalPeer.clickAt(Math.min(570, dsx + 14), dsy, 0, 580, 380);
portalPeer.capturePng(SHOT_PORTAL, 580, 380, 521);
assert(portalPeer.ex.stat_selected() === dragId, `580x380 portal generous >= 14 px click locked Mind X-Ray onto Dragon ${dragName} id=${dragId} at (${dsx},${dsy})`);

console.log(`\nScreenshots written:\n  - ${SHOT_1280}\n  - ${SHOT_PORTAL}`);
console.log(`\nSUMMARY: failures=${failures}`);
process.exit(failures ? 1 : 0);
