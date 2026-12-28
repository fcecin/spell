#!/usr/bin/env node
// Deterministic build, physics, P2P, performance & render harness for:
//   - lab/flagship/alquimia-beaker.c.spell
//   - lab/flagship/allefant-forest.c.spell

import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import zlib from "node:zlib";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");
const ALQUIMIA_PATH = path.join(ROOT, "lab", "flagship", "alquimia-beaker.c.spell");
const ALLEFANT_PATH = path.join(ROOT, "lab", "flagship", "allefant-forest.c.spell");

function findShimu() {
  const cands = [
    process.env.SHIMU_BIN,
    path.join(ROOT, ".deps", "shimu", "shimu"),
    path.resolve(ROOT, "..", "shimu", "shimu"),
  ].filter(Boolean);
  for (const c of cands) {
    if (fs.existsSync(c)) return c;
  }
  try {
    return execFileSync("which", ["shimu"], { encoding: "utf8" }).trim();
  } catch {
    throw new Error("shimu binary not found (set SHIMU_BIN or install shimu on PATH)");
  }
}

const SHIMU = findShimu();

function compileSpellToWasm(spellPath) {
  const src = fs.readFileSync(spellPath, "utf8");
  const bytes = Buffer.byteLength(src, "utf8");
  assert.ok(bytes < 49152, `${path.basename(spellPath)} size ${bytes} B exceeds 48 KiB limit`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "spell-rolodex-"));
  const outWasm = path.join(tmpDir, `${path.basename(spellPath)}.wasm`);
  const scriptPath = path.join(tmpDir, "compile.shimu");

  const shimuProg = `
(def ROOT ${JSON.stringify(ROOT)})
(def SPELLS (path/join ROOT "ext/spell/spells"))
(load (path/join ROOT "ext/spell/vmsdk.shimu"))
(load (path/join ROOT "ext/spell/machine.shimu"))
(load (path/join ROOT "ext/spell/boot.shimu"))
(load (path/join ROOT "ext/spell/cloud.shimu"))
(def HW (vmsdk/new (map "backend" "headless" "audio" false)))
(def HW_REF (map "get" (fn () HW) "set" (fn (nh) (set! HW nh) nh)))
(def COMP_PIN (fn (cmd args)
  (cond ((and (= cmd "compile-c") (> (len args) 0))
         (cc/compile (to-str (nth args 0)) (map "target" "wasm32" "preamble" false "c99" true "long64" true)))
        ((= cmd "has-exec?") false)
        (else (error (str "compute pin: " cmd))))))
(def CLOCK_PIN (fn (cmd _args)
  (cond ((= cmd "mono-ms") (sys/mono-ms))
        (else 0))))
(def PINS (map "crt" (vmsdk/pin HW_REF) "compute" COMP_PIN "clock" CLOCK_PIN))
(let ((m (boot/run (fs/read ${JSON.stringify(spellPath)}) ${JSON.stringify(path.basename(spellPath))} PINS SPELLS))
      (bs ((get m "reg") "wasm_bytes")))
  (fs/write-bytes ${JSON.stringify(outWasm)} bs)
  (println (str "OK " (len bs))))
`;
  fs.writeFileSync(scriptPath, shimuProg, "utf8");
  try {
    const out = execFileSync(SHIMU, [scriptPath], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30000,
    });
    assert.ok(out.includes("OK "), `Unexpected shimu output: ${out}`);
    const wasmBytes = fs.readFileSync(outWasm);
    assert.equal(wasmBytes[0], 0x00);
    assert.equal(wasmBytes[1], 0x61);
    assert.equal(wasmBytes[2], 0x73);
    assert.equal(wasmBytes[3], 0x6d);
    return { src, srcBytes: bytes, wasmBytes, mod: new WebAssembly.Module(wasmBytes) };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function createPeer(mod, w, h, seed) {
  const inst = new WebAssembly.Instance(mod, {
    wasi_snapshot_preview1: {
      proc_exit: () => {},
      fd_write: () => 0,
      fd_read: () => 0,
      fd_close: () => 0,
      fd_seek: () => 0,
    },
  });
  const e = inst.exports;
  const pages = e.memory.buffer.byteLength / 65536;
  assert.ok(pages <= 100, `WASM linear memory ${pages} pages exceeds 100-page cap`);
  assert.equal(e.frame_w(), 0, "frame_w() must return 0 for dynamic native viewport");

  e.ckit_set_dim(w, h);
  e.ckit_seed(seed);
  e.ch_set_avail(1);
  e.init();
  e.render(0);

  let ticks = 0;
  let storePuts = 0;
  const store = new Map();

  function readCStr(ptr, maxLen = 512) {
    if (!ptr) return "";
    const mem = new Uint8Array(e.memory.buffer);
    let end = ptr;
    while (end < mem.length && end - ptr < maxLen && mem[end] !== 0) end++;
    return Buffer.from(mem.subarray(ptr, end)).toString("utf8");
  }

  function drainStore() {
    const n = e.st_q_count();
    for (let i = 0; i < n; i++) {
      const op = e.st_q_op(i);
      const k = readCStr(e.st_q_key_ptr(i), 128);
      if (op === 2) store.delete(k);
      else {
        storePuts++;
        store.set(k, readCStr(e.st_q_val_ptr(i), 4096));
      }
    }
  }

  function drainChan() {
    const msgs = [];
    const n = e.ch_out_count();
    for (let i = 0; i < n; i++) {
      msgs.push(readCStr(e.ch_out_ptr(i), 512));
    }
    return msgs;
  }

  function pushChan(msg) {
    if (e.ch_in_free() <= 0) return false;
    const bs = Buffer.from(msg, "utf8");
    const len = Math.min(511, bs.length);
    const dst = e.ch_in_ptr();
    new Uint8Array(e.memory.buffer, dst, len).set(bs.subarray(0, len));
    e.ch_in_push(len);
    return true;
  }

  function step(n = 1, doRender = false) {
    for (let i = 0; i < n; i++) {
      ticks++;
      e.tick();
      if (doRender) e.render(ticks);
      e.ckit_end_frame();
      drainStore();
    }
  }

  function click(x, y) {
    e.ckit_mouse(1, 0, x, y);
    step(1, true);
    e.ckit_mouse(3, 0, x, y);
    step(1, true);
  }

  function move(x, y, down = false) {
    e.ckit_mouse(2, down ? 1 : 0, x, y);
    step(1, false);
  }

  function resize(nw, nh) {
    e.ckit_set_dim(nw, nh);
    if (e.on_resize) e.on_resize(nw, nh);
    e.render(ticks);
  }

  function writePng(outPath, rw, rh) {
    e.render(ticks);
    const ptr = e.get_fb();
    const rgba = new Uint8Array(e.memory.buffer, ptr, rw * rh * 4);
    const raw = Buffer.alloc((rw * 4 + 1) * rh);
    for (let y = 0; y < rh; y++) {
      const dstOff = y * (rw * 4 + 1);
      raw[dstOff] = 0;
      raw.set(rgba.subarray(y * rw * 4, (y + 1) * rw * 4), dstOff + 1);
    }
    const png = encodePng(rw, rh, raw);
    fs.writeFileSync(outPath, png);
  }

  return { e, pages, store, readCStr, drainStore, drainChan, pushChan, step, click, move, resize, writePng, getTicks: () => ticks, getStorePuts: () => storePuts };
}

// Pure-Node RGBA PNG encoder (zero external deps)
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const tbuf = Buffer.from(type, "ascii");
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([tbuf, data])), 0);
  return Buffer.concat([len, tbuf, data, crc]);
}

function encodePng(w, h, rawScanlines) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const idat = zlib.deflateSync(rawScanlines, { level: 6 });
  return Buffer.concat([sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", idat), pngChunk("IEND", Buffer.alloc(0))]);
}

function benchWorld(mod, w, h, seed, setupFn) {
  const p = createPeer(mod, w, h, seed);
  if (setupFn) setupFn(p);
  // Warm up V8 TurboFan JIT
  for (let i = 0; i < 30; i++) {
    p.e.tick();
    p.e.render(i + 1);
  }
  const N = 60;
  const t0 = performance.now();
  for (let i = 0; i < N; i++) {
    p.e.tick();
    p.e.render(i + 31);
  }
  const dt = performance.now() - t0;
  return dt / N;
}

function relayChan(from, to) {
  const msgs = from.drainChan();
  for (const m of msgs) to.pushChan(m);
  return msgs;
}

// ============================================================================
// 1. COMPILE BOTH WORLDS
// ============================================================================
console.log("=== Compiling Rolodex Worlds via real Shimu + boot.shimu + cc/compile ===");
const alq = compileSpellToWasm(ALQUIMIA_PATH);
console.log(`Alquimia compiled: src=${alq.srcBytes} B (<48KiB), wasm=${alq.wasmBytes.length} B`);

const alf = compileSpellToWasm(ALLEFANT_PATH);
console.log(`Allefant compiled: src=${alf.srcBytes} B (<48KiB), wasm=${alf.wasmBytes.length} B`);
assert.ok(!alf.src.includes("draw_text"), "Allefant MUST contain ZERO draw_text calls anywhere in source!");
assert.ok(!alf.src.includes("draw_char"), "Allefant MUST contain ZERO draw_char calls!");
assert.ok(!alf.src.includes("draw_int"), "Allefant MUST contain ZERO draw_int calls!");

// ============================================================================
// 2. ALQUIMIA DETERMINISTIC TESTS + P2P SOUL EXCHANGE + RENDERS
// ============================================================================
console.log("\n=== Testing Alquimia: Core Beaker ===");
const alqA = createPeer(alq.mod, 1280, 684, 10111);
const alqB = createPeer(alq.mod, 1280, 684, 20222);
console.log(`Alquimia linear memory: ${alqA.pages} pages (<= 100)`);

// Pour Soot (0) + River-Dew (1) + Ember (2) by clicking real shelf vial hitboxes
alqA.click(alqA.e.stat_vial_x(0), alqA.e.stat_vial_y(0));
alqA.step(12, true);
alqA.click(alqA.e.stat_vial_x(1), alqA.e.stat_vial_y(1));
alqA.step(12, true);
alqA.click(alqA.e.stat_vial_x(2), alqA.e.stat_vial_y(2));
alqA.step(12, true);

// Toggle flame ([F] = 102) -> triggers Crimson Quarantine Contact-Point Override!
alqA.e.on_key(102);
assert.equal(alqA.e.stat_flame_on(), 1, "Flame should be ON after pressing F");
const nameA = alqA.readCStr(alqA.e.stat_current_name_ptr(), 64);
const soulA = alqA.readCStr(alqA.e.stat_current_soul_ptr(), 220);
console.log(`Alquimia Peer A reaction: "${nameA}"`);
console.log(`Alquimia ALQ1 wire soul (${Buffer.byteLength(soulA, "utf8")} B): ${soulA}`);
assert.equal(nameA, "Crimson Quarantine", "Soot + River-Dew + Ember + Flame must yield Crimson Quarantine");
assert.ok(alqA.e.stat_discovery_count() >= 1, "Discovery count must increment");
assert.ok(soulA.startsWith("ALQ1|"), "Wire soul must start with ALQ1|");
assert.ok(Buffer.byteLength(soulA, "utf8") <= 200, "ALQ1 wire soul must be <= 200 bytes");
assert.equal(soulA.split("|").length, 10, "ALQ1 wire soul must have 10 pipe-delimited fields");
assert.ok(alqA.e.stat_hitstop() > 0, "First discovery must trigger 3-frame hit-stop");

// Step past hit-stop, stir inside Crucible, distill into Alembic Receiver
alqA.step(18, true);
const cx = alqA.e.stat_crucible_x();
const cy = alqA.e.stat_crucible_y();
alqA.e.ckit_mouse(1, 0, cx - 24, cy + 12);
alqA.step(1, false);
alqA.move(cx + 28, cy - 8, true);
alqA.move(cx - 12, cy - 20, true);
alqA.e.ckit_mouse(3, 0, cx - 12, cy - 20);
alqA.step(8, true);

// Distill ([D] = 13)
alqA.e.on_key(13);
alqA.step(16, true);
assert.equal(alqA.e.stat_distilled(), 1, "Distillation flag must be set after [D]");
alqA.drainStore();
assert.ok((alqA.store.get("alq_shelf") || "").includes("Crimson Quarantine"), "store must persist alq_shelf discovery");

// Share ALQ1 soul over chan ([B] = 98) -> Peer B receives glowing visitor vial onto shelf!
alqA.e.on_key(98);
const alqMsgs = relayChan(alqA, alqB);
assert.ok(alqMsgs.length >= 1 && alqMsgs[0].startsWith("ALQ1|"), "Peer A must emit ALQ1|... over chan on [B]");
assert.ok(Buffer.byteLength(alqMsgs[0], "utf8") <= 200, "Emitted ALQ1 packet must be <= 200 bytes");

alqB.step(6, true);
assert.equal(alqB.e.stat_visitor_count(), 1, "Peer B must receive visitor vial onto its shelf");
// Peer B clicks the received visitor vial (slot 6) & pours it into its Crucible!
alqB.click(alqB.e.stat_vial_x(6), alqB.e.stat_vial_y(6));
alqB.step(12, true);
assert.ok(alqB.e.stat_liquid_level() > 0, "Peer B must be able to pour received visitor vial into Crucible");

// Also verify a second override (Glass-Toad Elixir: Verdigris + Salt-Glass + Distill) on Peer B after rinse!
alqB.e.on_key(10); // Rinse [C]
alqB.step(4, true);
alqB.click(alqB.e.stat_vial_x(3), alqB.e.stat_vial_y(3)); // Verdigris
alqB.step(8, true);
alqB.click(alqB.e.stat_vial_x(4), alqB.e.stat_vial_y(4)); // Salt-Glass
alqB.step(8, true);
alqB.e.on_key(13); // Distill [D]
alqB.step(14, true);
const nameB = alqB.readCStr(alqB.e.stat_current_name_ptr(), 64);
console.log(`Alquimia Peer B reaction: "${nameB}"`);
assert.equal(nameB, "Glass-Toad Elixir", "Verdigris + Salt-Glass + Distill must yield Glass-Toad Elixir");

// Send Peer B's Glass-Toad Elixir back to Peer A so Peer A's 1280 hero render shows a glowing visitor vial too!
alqB.e.on_key(98);
relayChan(alqB, alqA);
alqA.step(8, true);

// Render Alquimia PNGs (1280x684 hero + 568x564 Rio portal)
alqA.writePng("/tmp/alquimia_1280.png", 1280, 684);
alqB.resize(568, 564);
alqB.step(10, true);
alqB.writePng("/tmp/alquimia_portal.png", 568, 564);
console.log("Rendered /tmp/alquimia_1280.png and /tmp/alquimia_portal.png");

// ============================================================================
// 3. ALLEFANT DETERMINISTIC TESTS + OFFSCREEN ALIFE + SILENT GIFT TENDING
// ============================================================================
console.log("\n=== Testing Allefant: The Wordless Forest ===");
const alfA = createPeer(alf.mod, 1280, 684, 30333);
const alfB = createPeer(alf.mod, 1280, 684, 40444);
console.log(`Allefant linear memory: ${alfA.pages} pages (<= 100)`);

// 3a. Prove genuine unwitnessed offscreen alife over 600 ticks
const nCr = alfA.e.stat_creature_count();
assert.equal(nCr, 28, "Allefant must have 28 autonomous woodland creatures");
const camX0 = alfA.e.stat_cam_x();
const camY0 = alfA.e.stat_cam_y();
const tilePx = alfA.e.stat_tile_px();
const halfViewX = Math.ceil((1280 / 2 / tilePx) * 256);
const halfViewY = Math.ceil((684 / 2 / tilePx) * 256);

function torDelta(a, b, mod) {
  let d = b - a;
  if (d > mod / 2) d -= mod;
  if (d < -mod / 2) d += mod;
  return d;
}

const offscreen = [];
for (let i = 0; i < nCr; i++) {
  const x0 = alfA.e.stat_creature_x(i);
  const y0 = alfA.e.stat_creature_y(i);
  const dx = Math.abs(torDelta(camX0, x0, 160 * 256));
  const dy = Math.abs(torDelta(camY0, y0, 120 * 256));
  if (dx > halfViewX + 512 || dy > halfViewY + 512) {
    offscreen.push({ i, x0, y0 });
  }
}
assert.ok(offscreen.length >= 12, `Expected >= 12 offscreen creatures outside viewport, got ${offscreen.length}`);

// Tick 600 frames without moving camera
alfA.step(600, false);
let movedOffscreen = 0;
for (const c of offscreen) {
  const x1 = alfA.e.stat_creature_x(c.i);
  const y1 = alfA.e.stat_creature_y(c.i);
  const moved = Math.hypot(torDelta(c.x0, x1, 160 * 256), torDelta(c.y0, y1, 120 * 256));
  if (moved > 256) movedOffscreen++;
}
console.log(`Allefant offscreen alife: ${movedOffscreen}/${offscreen.length} unwitnessed creatures moved >1 tile over 600 ticks`);
assert.ok(movedOffscreen >= 10, `Expected >= 10 offscreen creatures to move unwitnessed, got ${movedOffscreen}`);

// 3b. Peer A plants two trees -> Peer B receives presence & trees -> both weather -> Peer B tends tree 0 -> tree 0 blooms 100% while tree 1 stays visibly weathered!
alfA.move(580, 340, false);
alfA.click(580, 340);
alfA.step(4, true);
assert.equal(alfA.e.stat_tree_count(), 1, "Peer A must plant 1 tree on open moss");
assert.ok((alfA.store.get("alf_trees") || "").length > 0, "Peer A must persist alf_trees to store");

// Plant a second clearing tree so the hero render contrasts a silver-weathered tree alongside the blooming tended tree
alfA.click(495, 385);
alfA.step(4, true);
assert.equal(alfA.e.stat_tree_count(), 2, "Peer A must plant 2nd clearing tree");

// Relay P|... and W|... from Peer A to Peer B
const pMsgs = relayChan(alfA, alfB);
assert.ok(pMsgs.some((m) => m.startsWith("P|")), "Peer A must emit P|... planting packet");
assert.ok(pMsgs.some((m) => m.startsWith("W|")), "Peer A must emit W|... wordless presence packet");

// Also send Peer B presence to Peer A so Peer A spots a god-spirit!
alfB.move(740, 310, false);
alfB.step(16, true);
relayChan(alfB, alfA);
alfA.step(4, true);

assert.equal(alfB.e.stat_tree_count(), 2, "Peer B must receive Peer A's planted trees");
assert.ok(alfB.e.stat_visitor_count() >= 1, "Peer B must see Peer A's silent god-spirit");
assert.ok(alfA.e.stat_visitor_count() >= 1, "Peer A must see Peer B's silent god-spirit");

// Advance both peers 480 ticks so both trees grow into full canopy and quietly weather into pale silver-grey wood
alfA.step(480, false);
alfB.step(480, false);
const hpBeforeA = alfA.e.stat_tree_health(0);
const hpBeforeB = alfB.e.stat_tree_health(0);
console.log(`Allefant weathered tree health after 480 ticks: Peer A=${hpBeforeA}%, Peer B=${hpBeforeB}%`);
assert.ok(hpBeforeA < 60 && hpBeforeB < 60, `Tree should weather below 60% (got A=${hpBeforeA}, B=${hpBeforeB})`);

// Plant a fresh tender sapling too so all 3 growth/weather states appear in the clearing
alfA.click(430, 325);
alfA.step(4, true);
relayChan(alfA, alfB);
alfB.step(4, true);

// Peer B silently clicks near Peer A's weathered tree (slot 0) to tend it!
const tsx = alfB.e.stat_tree_screen_x(0);
const tsy = alfB.e.stat_tree_screen_y(0);
alfB.click(tsx, tsy);
alfB.step(4, true);
const tMsgs = relayChan(alfB, alfA);
console.log(`Allefant silent gift tending packet: ${tMsgs.filter((m) => m.startsWith("T|")).join(", ")}`);
assert.ok(tMsgs.some((m) => m.startsWith("T|")), "Peer B must broadcast silent T|... gift packet");
assert.equal(alfB.e.stat_tree_health(0), 100, "Peer B's view of tended tree must restore to 100%");
assert.ok(alfB.e.stat_tended_count() >= 1, "Peer B tended_count must increment");

// Peer A receives silent T|... gift and watches its weathered tree bloom back to 100% emerald!
alfA.step(6, true);
const hpAfterA = alfA.e.stat_tree_health(0);
console.log(`Allefant Peer A tree health after silent gift from Peer B: ${hpAfterA}%`);
assert.equal(hpAfterA, 100, "Peer A's weathered tree must silently restore to 100% health!");
assert.ok(alfA.e.stat_tended_count() >= 1, "Peer A tended_count must reflect received tending");

// Keep Peer B's god-spirit visible near the tended tree for the hero render
alfB.move(680, 320, false);
alfB.step(16, true);
relayChan(alfB, alfA);
alfA.step(10, true);

// Render Allefant PNGs (1280x684 hero + 568x564 Rio portal)
alfA.writePng("/tmp/allefant_1280.png", 1280, 684);
alfA.resize(568, 564);
alfA.step(4, true);
alfA.writePng("/tmp/allefant_portal.png", 568, 564);
console.log("Rendered /tmp/allefant_1280.png and /tmp/allefant_portal.png");

// 3c. AUD11-18: Allefant Per-Remote-Peer Tree Cap (<= 12), Reserved Local Slots (>= 24/96) & Debounced store_put Flush
console.log("\n=== AUD11-18 Allefant Slot-Exhaustion & Debounced Store Flush ===");
const alfGuard = createPeer(alf.mod, 1280, 684, 50555);
alfGuard.step(2, false);
const puts0 = alfGuard.getStorePuts();

// Single remote peer floods 16 P| trees -> strictly capped at 12, and ZERO immediate store_put writes!
for (let i = 0; i < 16; i++) {
  alfGuard.pushChan(`P|rpeer1|${1000 + i}|${10 + i}|10|${i & 3}`);
}
alfGuard.step(1, false);
// Also send remote T| tending burst -> STILL zero immediate store_put writes!
for (let i = 0; i < 6; i++) {
  alfGuard.pushChan(`T|rpeer1|${1000 + i}`);
}
alfGuard.step(10, false);
assert.equal(alfGuard.e.stat_tree_count(), 12, `Single remote peer capped at 12 trees (got ${alfGuard.e.stat_tree_count()})`);
assert.equal(alfGuard.getStorePuts(), puts0, `Remote P|/T| burst did NOT trigger immediate store_put (puts=${alfGuard.getStorePuts() - puts0})`);

// Step remaining ticks to reach 180-tick flush window -> MUST coalesce into exactly 1 store_put!
alfGuard.step(170, false);
assert.equal(alfGuard.getStorePuts(), puts0 + 1, `Debounced remote tree flush fired exactly once at 180 ticks (puts=${alfGuard.getStorePuts() - puts0})`);
assert.ok((alfGuard.store.get("alf_trees") || "").includes("rpeer1"), "Flushed alf_trees contains remote peer trees");

// Continuous remote T| spam over next 170 ticks must NOT flush early!
for (let k = 0; k < 17; k++) {
  alfGuard.pushChan(`T|rpeer1|${1000 + (k % 12)}`);
  alfGuard.step(10, false);
}
assert.equal(alfGuard.getStorePuts(), puts0 + 1, "Continuous remote T| traffic stays throttled within 180-tick window");
// 10 more ticks crosses 180 ticks -> flushes once!
alfGuard.step(10, false);
assert.equal(alfGuard.getStorePuts(), puts0 + 2, "Second 180-tick flush boundary writes once");

// Flood 6 more distinct remote peers (7 peers * 12 = 84 attempted remote trees) -> MUST cap at 72 (MT - 24)!
for (let p = 2; p <= 8; p++) {
  for (let i = 0; i < 12; i++) {
    alfGuard.pushChan(`P|rpeer${p}|${p * 1000 + i}|${10 + i}|${10 + p}|${i & 3}`);
  }
  alfGuard.step(1, false);
}
assert.equal(alfGuard.e.stat_tree_count(), 72, `Multi-peer remote tree flood strictly capped at 72/96 (got ${alfGuard.e.stat_tree_count()})`);

// Local user plants 24 local trees into reserved slots -> ALL 24 MUST SUCCEED and flush immediately!
const putsBeforeLocal = alfGuard.getStorePuts();
let localPlanted = 0;
for (let ty = 55; ty <= 66 && localPlanted < 24; ty++) {
  for (let tx = 72; tx <= 88 && localPlanted < 24; tx++) {
    if (alfGuard.e.plant_at_tile(tx, ty) === 1) {
      localPlanted++;
      alfGuard.drainStore();
    }
  }
}
assert.equal(localPlanted, 24, `Local user planted all 24 reserved trees cleanly (planted=${localPlanted})`);
assert.equal(alfGuard.e.stat_tree_count(), 96, `Total forest capacity reached 96/96 with 24 reserved local trees (got ${alfGuard.e.stat_tree_count()})`);
assert.equal(alfGuard.getStorePuts(), putsBeforeLocal + 24, "Local plant_at_tile continues flushing store_put immediately");
console.log("PASS: Allefant per-peer cap (<=12), 24/96 local slot reservation, and 180-tick debounced remote store flush verified!");

// ============================================================================
// 4. PERFORMANCE BENCHMARKS (< 3.0 ms/f @ 1280x684 AND < 1.5 ms/f @ 580x380)
// ============================================================================
console.log("\n=== Running 60-Frame Performance Benchmarks ===");
const alqSetup = (p) => {
  p.e.on_key(49); // Soot
  p.e.on_key(50); // Dew
  p.e.on_key(51); // Ember
  p.e.on_key(102); // Flame
  p.e.on_key(13); // Distill
};
const alq1280 = benchWorld(alq.mod, 1280, 684, 555, alqSetup);
const alq580 = benchWorld(alq.mod, 580, 380, 555, alqSetup);
const alf1280 = benchWorld(alf.mod, 1280, 684, 777, null);
const alf580 = benchWorld(alf.mod, 580, 380, 777, null);

console.log(`Alquimia: 1280x684 = ${alq1280.toFixed(3)} ms/f (< 3.0) | 580x380 = ${alq580.toFixed(3)} ms/f (< 1.5)`);
console.log(`Allefant: 1280x684 = ${alf1280.toFixed(3)} ms/f (< 3.0) | 580x380 = ${alf580.toFixed(3)} ms/f (< 1.5)`);

assert.ok(alq1280 < 3.0, `Alquimia 1280x684 too slow: ${alq1280.toFixed(3)} ms/f`);
assert.ok(alq580 < 1.5, `Alquimia 580x380 too slow: ${alq580.toFixed(3)} ms/f`);
assert.ok(alf1280 < 3.0, `Allefant 1280x684 too slow: ${alf1280.toFixed(3)} ms/f`);
assert.ok(alf580 < 1.5, `Allefant 580x380 too slow: ${alf580.toFixed(3)} ms/f`);

console.log("\nALL ROLODEX WORLD TESTS & BENCHMARKS PASSED!");
