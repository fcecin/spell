#!/usr/bin/env node
// test_loomweave.mjs — Compile, Multi-Peer Human + [AI] Citizen Protocol Verification,
// Headcount / Rendered Avatar Parity Proof, Single-Writer Enforcement Proof,
// Live /sea JSON Parse, WIN_EV_BOOT Proof, Frame-Time Benchmark & High-Res PNG Render Harness.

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
const SPELL_PATH = path.resolve(HERE, 'loomweave.c.spell');

const SHOT_1280 = path.join(os.tmpdir(), 'loomweave_1280.png');
const SHOT_PORTAL = path.join(os.tmpdir(), 'loomweave_portal.png');

const SEA_FIXTURE = {
  count: 5,
  entries: [
    {
      sha256: '4a9f0c12d83e7b54a1029384756fb0e1c2d3e4f5061728394a5b6c7d8e9f0a1b',
      name: 'atlas-sea.c.spell',
      title: 'Atlas Sea Archipelago',
      bytes: 49210,
      stack: ['c-kit', 'c-wasm'],
    },
    {
      sha256: '9c3e71b40f82a6d51234567890abcdef1234567890abcdef1234567890ab4f20',
      name: 'chladni-loom.c.spell',
      title: 'Chladni Polyrhythm Loom',
      bytes: 18420,
      stack: ['c-kit', 'c-wasm'],
    },
    {
      sha256: 'e71b04a89d2c6f33aabbccddeeff00112233445566778899aabbccddeeff7711',
      name: 'coral-studio.coral.spell',
      title: 'Coral Pixel Studio',
      bytes: 4820,
      stack: ['coral-room'],
    },
    {
      sha256: '2f8a65d1c09b3e47f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a59902',
      name: 'life_hd.lua.spell',
      title: 'Conway Life HD',
      bytes: 9320,
      stack: ['lua-wasm'],
    },
    {
      sha256: '6b41c9e2058a7f130102030405060708090a0b0c0d0e0f101112131415161718',
      name: 'heist.tracker.spell',
      title: 'Heist 4-Ch Tracker',
      bytes: 6140,
      stack: ['tracker'],
    },
  ],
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
  const srcBytes = fs.statSync(spellPath).size;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'loomweave-cc-'));
  const wasmOutPath = path.join(tmpDir, 'loomweave.wasm');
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
(def res (boot/run src "loomweave.c.spell" pins ${JSON.stringify(SPELLS_DIR)}))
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

// ---- Headless WASM Peer Harness ----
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
  const setStoreKey = (k, v) => {
    kv[k] = v;
    syncStore();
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

  const drainNetOut = () => {
    const cnt = ex.net_out_count();
    const out = [];
    for (let i = 0; i < cnt; i++) {
      out.push({
        rid: ex.net_out_rid(i),
        isPost: ex.net_out_is_post(i) !== 0,
        url: readCstr(ex.net_out_url_ptr(i), 512),
      });
    }
    return out;
  };
  const pushNetIn = (rid, status, bodyStr) => {
    if (ex.net_in_free() <= 0) return false;
    const enc = Buffer.from(String(bodyStr), 'utf8');
    const n = Math.min(32767, enc.length);
    mem().set(enc.subarray(0, n), ex.net_in_ptr());
    ex.net_in_push(rid, status, n);
    return true;
  };

  let tickSeq = 0;
  const step = (n = 1) => {
    for (let i = 0; i < n; i++) {
      tickSeq++;
      ex.tick();
      ex.render(tickSeq);
      ex.ckit_end_frame();
    }
  };
  const clickAt = (sx, sy, btn = 0, w = vw, h = vh) => {
    const mx = (w <= 640 && h <= 400) ? Math.round((sx * 640) / w) : sx;
    const my = (w <= 640 && h <= 400) ? Math.round((sy * 400) / h) : sy;
    ex.ckit_mouse(2, 0, mx, my);
    ex.ckit_mouse(1, btn, mx, my);
    tickSeq++;
    ex.tick();
    ex.render(tickSeq);
    ex.ckit_end_frame();
    ex.ckit_mouse(3, btn, mx, my);
    tickSeq++;
    ex.tick();
    ex.render(tickSeq);
    ex.ckit_end_frame();
  };
  const typeText = (str) => {
    for (let i = 0; i < str.length; i++) ex.on_char(str.charCodeAt(i));
  };
  const capturePng = (outPath, w, h) => {
    ex.ckit_set_dim(w, h);
    if (ex.on_resize) ex.on_resize(w, h);
    tickSeq++;
    ex.render(tickSeq);
    ex.ckit_end_frame();
    const fbPtr = ex.get_fb();
    const rgba = Buffer.from(mem().subarray(fbPtr, fbPtr + w * h * 4));
    writePngRgba(outPath, w, h, rgba);
  };

  ex.ckit_seed(seed);
  ex.ch_set_avail(1);
  ex.net_set_avail(1);
  ex.ckit_set_dim(vw, vh);
  syncStore();
  ex.init();

  return {
    ex, mem, readCstr, setStoreKey, writeChanIn, drainChanOut,
    drainNetOut, pushNetIn, step, clickAt, typeText, capturePng,
  };
}

// =========================================================================
// Run Verification Suite
// =========================================================================
console.log('=== LOOMWEAVE Headless Verification Harness ===');
const { srcBytes, wasmBytes, compileMs, stdout } = compileSpellToWasm(SPELL_PATH);
console.log(stdout);
console.log(`Source: ${srcBytes} B (${(srcBytes / 1024).toFixed(2)} KiB) | WASM: ${wasmBytes.length} B (${(wasmBytes.length / 1024).toFixed(2)} KiB) | cc: ${compileMs.toFixed(1)} ms`);

assert(srcBytes < 45 * 1024, `source size < 45 KiB (${(srcBytes / 1024).toFixed(2)} KiB)`);
assert(wasmBytes.length > 4096 && wasmBytes[0] === 0 && wasmBytes[1] === 0x61 && wasmBytes[2] === 0x73 && wasmBytes[3] === 0x6d, 'valid WASM32 binary');

const wasmMod = new WebAssembly.Module(wasmBytes);

// ---- 1. Sovereign Identity + Live /sea JSON Parse & Spell Card Stamping ----
const peerA = makePeer(wasmMod, 104729, {
  __id_pub: '4e5e9a1bc2d3e4f5061728394a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7',
  __id_handle: 'marina-studio',
});
const peerB = makePeer(wasmMod, 991231, {}); // no __id_pub / __id_handle -> pigment-hex fallback!

const memBytes = peerA.ex.memory.buffer.byteLength;
console.log(`WASM linear memory: ${(memBytes / (1024 * 1024)).toFixed(2)} MiB`);
assert(memBytes <= 16 * 1024 * 1024, 'WASM linear memory <= 16 MiB');
assert(peerA.ex.frame_w() === 0, 'frame_w() == 0 (dynamic native viewport)');

const idA = peerA.readCstr(peerA.ex.lw_my_id_ptr(), 16);
const hdlA = peerA.readCstr(peerA.ex.lw_my_handle_ptr(), 32);
const idB = peerB.readCstr(peerB.ex.lw_my_id_ptr(), 16);
const hdlB = peerB.readCstr(peerB.ex.lw_my_handle_ptr(), 32);
console.log(`Peer A: id=${idA} handle=${hdlA} | Peer B: id=${idB} handle=${hdlB}`);
assert(idA === '4e5e9a1b' && hdlA === 'marina-studio', 'Peer A reads persistent __id_pub & __id_handle from store');
assert(/^[a-z]+-[0-9a-f]{4}$/.test(hdlB), `Peer B pigment-hex fallback valid (${hdlB})`);

// Initial headcount sanity: self only (starter plaza001 cards must NOT inflate peer count)
peerA.step(1);
peerB.step(1);
assert(peerA.ex.lw_peer_count() === 1 && peerA.ex.lw_rendered_avatars() === 1,
  `Initial headcount matches exact rendered avatars (peers=${peerA.ex.lw_peer_count()}, rendered=${peerA.ex.lw_rendered_avatars()})`);

// Verify net_get("sea?latest=1&limit=16") emitted on boot
const netReqsA = peerA.drainNetOut();
const netReqsB = peerB.drainNetOut();
assert(netReqsA.length === 1 && netReqsA[0].url === 'sea?latest=1&limit=16' && !netReqsA[0].isPost,
  `init() requests net_get("sea?latest=1&limit=16") (got ${netReqsA[0]?.url})`);

const seaJson = JSON.stringify(SEA_FIXTURE);
peerA.pushNetIn(netReqsA[0].rid, 200, seaJson);
peerB.pushNetIn(netReqsB[0].rid, 200, seaJson);
peerA.step(2);
peerB.step(2);
assert(peerA.ex.lw_sea_count() === SEA_FIXTURE.entries.length, `Peer A parsed all ${SEA_FIXTURE.entries.length} live /sea entries (got ${peerA.ex.lw_sea_count()})`);
assert(peerB.ex.lw_sea_count() === SEA_FIXTURE.entries.length, `Peer B parsed all ${SEA_FIXTURE.entries.length} live /sea entries`);

// Clear initial presence packets
const initOutA = peerA.drainChanOut();
const initOutB = peerB.drainChanOut();
assert(initOutA.some((m) => m.startsWith(`P|${idA}|${hdlA}|H|`)), `Peer A emitted presence wire packet (${initOutA[0]})`);

// Open Stamp Sea picker ('s') and stamp 3rd Sea entry ('3' -> Coral Pixel Studio)!
peerA.ex.on_char('s'.charCodeAt(0));
peerA.step(1);
peerA.ex.on_char('3'.charCodeAt(0));
peerA.step(1);
const seaStampMsgs = peerA.drainChanOut();
const stampedSpellMsg = seaStampMsgs.find((m) => m.startsWith('C|'));
console.log(`Stamped Spell wire packet: ${stampedSpellMsg}`);
assert(Boolean(stampedSpellMsg && stampedSpellMsg.includes(SEA_FIXTURE.entries[2].sha256) && stampedSpellMsg.includes('Coral Pixel Studio')),
  'Stamping from live Sea emits exact C| wire packet with 64-hex sha256 & title');

// ---- 2. Two-Peer Human (H) + [AI] Citizen Sync, Ink Threads & Single-Writer Rejection ----
// Peer A presses 'n', types a !wish Living Prose Note, presses Enter!
peerA.ex.on_char('2'.charCodeAt(0)); // Cadmium Saffron ink
peerA.ex.on_char('n'.charCodeAt(0));
peerA.typeText('!wish: compose a live 4-voice polyrhythm synth for this plaza');
peerA.ex.on_char(13); // Enter
peerA.step(1);

const noteMsgsA = peerA.drainChanOut();
const wishMsg = noteMsgsA.find((m) => m.startsWith('N|'));
console.log(`Stamped Note wire packet: ${wishMsg}`);
assert(Boolean(wishMsg && wishMsg.startsWith(`N|${idA}|${hdlA}|H|`)), 'Peer A emits exact N| wire packet for Living Prose !wish card');

const wishParts = wishMsg.split('|');
const wishCid = wishParts[4];

// Deliver Peer A's presence, Spell Card, and !wish Note to Peer B
for (const m of [...initOutA, ...seaStampMsgs, ...noteMsgsA]) peerB.writeChanIn(m);
peerB.step(3);
assert(peerB.ex.lw_peer_count() === 2 && peerB.ex.lw_rendered_avatars() === 2,
  `Peer B sees exact Peer A + self presence (peers=${peerB.ex.lw_peer_count()}, rendered=${peerB.ex.lw_rendered_avatars()})`);
assert(peerB.ex.lw_card_count() >= 5, `Peer B synced starter + stamped Spell + !wish Note (cards=${peerB.ex.lw_card_count()})`);

// Inject transparent [AI] citizen via MCP store_get("loom_ai_cmd") on Peer A!
const aiId = 'a100c4fe';
const aiHandle = 'weaver-07';
const aiSpellSha = SEA_FIXTURE.entries[1].sha256;
const aiBundle = [
  `P|${aiId}|${aiHandle}|AI|260|76`,
  `C|${aiId}|${aiHandle}|AI|ai-loom1|264|-18|3|${aiSpellSha}|Chladni Polyrhythm Loom`,
  `T|${aiId}|${wishCid}|ai-loom1|3`,
].join('\n');
peerA.setStoreKey('loom_ai_cmd', aiBundle);
// Advance 32 ticks so 30-tick MCP store poll fires once
peerA.step(32);
const aiRelayed = peerA.drainChanOut();
console.log(`MCP loom_ai_cmd relayed ${aiRelayed.length} packets:`, aiRelayed);
assert(aiRelayed.some((m) => m.startsWith(`P|${aiId}|${aiHandle}|AI|`)), 'loom_ai_cmd spawned & relayed [AI] presence');
assert(aiRelayed.some((m) => m.startsWith(`C|${aiId}|${aiHandle}|AI|ai-loom1|`)), 'loom_ai_cmd stamped & relayed [AI] Spell Card');
assert(aiRelayed.some((m) => m === `T|${aiId}|${wishCid}|ai-loom1|3`), 'loom_ai_cmd wove & relayed Ink Thread from human !wish -> [AI] Spell Card');

// Deduplication check: another 35 ticks with same loom_ai_cmd should NOT re-emit ai-loom1
peerA.step(35);
const dupCheck = peerA.drainChanOut().filter((m) => m.includes('ai-loom1'));
assert(dupCheck.length === 0, 'loom_ai_cmd cleanly deduplicated across subsequent 30-tick polls');

// Deliver relayed [AI] packets to Peer B
for (const m of aiRelayed) peerB.writeChanIn(m);
peerB.step(3);
assert(peerB.ex.lw_peer_count() === 3 && peerB.ex.lw_rendered_avatars() === 3,
  `Peer B sees exact Human + [AI] citizens matching rendered avatars (peers=${peerB.ex.lw_peer_count()}, rendered=${peerB.ex.lw_rendered_avatars()})`);
assert(peerB.ex.lw_thread_count() >= 2, `Peer B synced lineage Ink Thread (threads=${peerB.ex.lw_thread_count()})`);

// Verify [AI] card slot has role == 1 on Peer B
let aiCardSlotB = -1;
let wishCardSlotB = -1;
for (let i = 0; i < 48; i++) {
  const cid = peerB.readCstr(peerB.ex.lw_find_cid(i), 20);
  if (cid === 'ai-loom1') aiCardSlotB = i;
  if (cid === wishCid) wishCardSlotB = i;
}
assert(aiCardSlotB >= 0 && peerB.ex.lw_card_role(aiCardSlotB) === 1, `Peer B stores [AI] card with role=AI (slot=${aiCardSlotB})`);
assert(wishCardSlotB >= 0 && peerB.ex.lw_card_owner_ptr(wishCardSlotB) && peerB.readCstr(peerB.ex.lw_card_owner_ptr(wishCardSlotB), 16) === idA,
  `Peer B stores human !wish card owned by ${idA}`);

// ---- 3. SINGLE-WRITER MECHANICAL REJECTION + GHOST-PEER REGRESSION PROOF ----
const origWishText = peerB.readCstr(peerB.ex.lw_card_text_ptr(wishCardSlotB), 160);
const origAiSha = peerB.readCstr(peerB.ex.lw_card_sha_ptr(aiCardSlotB), 68);
const rejBefore = peerB.ex.lw_rejected_writes();
const peersBeforeAttacks = peerB.ex.lw_peer_count();

// Forged Attack 1: Vandal 'deadbeef' tries to overwrite Peer A's !wish Note (off-screen coords 999,999!)
peerB.writeChanIn(`N|deadbeef|vandal|H|${wishCid}|999|999|3|VANDALIZED CONTENT`);
// Forged Attack 2: Vandal tries to hijack [AI] citizen's Spell Card sha256!
peerB.writeChanIn(`C|deadbeef|vandal|H|ai-loom1|0|0|0|ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff|HIJACKED`);
// Forged Attack 3: Remote wire packet spoofs Peer B's OWN identity (`my_id`)!
peerB.writeChanIn(`N|${idB}|spoof|H|spoof-self|0|0|0|SPOOFED SELF`);
// Forged Attack 4: Remote wire packet spoofs starter plaza (`plaza001`)!
peerB.writeChanIn(`N|plaza001|spoof|H|seed-wish|0|0|0|HIJACKED SEED`);
// Forged Attack 5: Vandal tries to overwrite [AI] citizen's Ink Thread!
peerB.writeChanIn(`T|deadbeef|${wishCid}|ai-loom1|0`);
// Forged Attack 6: Malformed non-64-hex SHA on C| packet (must drop!)
const cardsBeforeBadSha = peerB.ex.lw_card_count();
peerB.writeChanIn('C|deadbeef|vandal|H|bad-sha|10|10|0|#! evil_shebang_payload|Evil');
// Ghost-peer attacks: P| packets spoofing plaza001 and Peer B's own id!
peerB.writeChanIn('P|plaza001|plaza|H|0|0');
peerB.writeChanIn(`P|${idB}|spoof-self|H|10|10`);
peerB.step(2);

const rejAfter = peerB.ex.lw_rejected_writes();
const afterWishText = peerB.readCstr(peerB.ex.lw_card_text_ptr(wishCardSlotB), 160);
const afterAiSha = peerB.readCstr(peerB.ex.lw_card_sha_ptr(aiCardSlotB), 68);
assert(rejAfter === rejBefore + 5, `SINGLE-WRITER LAW: strictly rejected 5 forged mutations (cross-owner/self/plaza001/thread, rejected=${rejAfter})`);
assert(peerB.ex.lw_card_count() === cardsBeforeBadSha, 'Malformed non-64-hex C| spell card dropped cleanly');
assert(afterWishText === origWishText, `Peer A's Living Note untouched after forged write ("${afterWishText}")`);
assert(afterAiSha === origAiSha, '[AI] citizen\'s Spell Card sha256 untouched after forged hijack');
assert(peerB.ex.lw_peer_count() === peersBeforeAttacks && peerB.ex.lw_peer_count() === peerB.ex.lw_rendered_avatars(),
  `HEADCOUNT LAW: rejected vandals, plaza001 & self-spoofs add ZERO ghost peers (peers=${peerB.ex.lw_peer_count()}, rendered=${peerB.ex.lw_rendered_avatars()})`);

// Legitimate Owner Update: Peer A moves/updates its own !wish card -> MUST SUCCEED
peerB.writeChanIn(`N|${idA}|${hdlA}|H|${wishCid}|-260|-124|1|!wish: updated by rightful owner`);
peerB.step(2);
assert(peerB.readCstr(peerB.ex.lw_card_text_ptr(wishCardSlotB), 160) === '!wish: updated by rightful owner',
  'SINGLE-WRITER LAW: rightful owner mutation accepted cleanly');

// ---- 4. Recursive Fractal Sibling Launch (`WIN_EV_BOOT`) via [OPEN] Click ----
peerB.ex.on_char('h'.charCodeAt(0));
peerB.step(1);
assert(peerB.ex.lw_peer_count() === peerB.ex.lw_rendered_avatars(),
  `Recentered Peer B lw_peer_count() === lw_rendered_avatars() (${peerB.ex.lw_peer_count()} === ${peerB.ex.lw_rendered_avatars()})`);
const openX = peerB.ex.lw_card_open_sx(aiCardSlotB);
const openY = peerB.ex.lw_card_open_sy(aiCardSlotB);
console.log(`Clicking [OPEN] on ai-loom1 at screen (${openX}, ${openY})`);
peerB.clickAt(openX, openY, 0, 1280, 684);
const bootPending = peerB.ex.sys_boot_pending();
const bootRef = peerB.readCstr(peerB.ex.sys_boot_ptr(), 256);
console.log(`WIN_EV_BOOT emitted: pending=${bootPending} ref=${bootRef}`);
assert(bootPending === 1 && bootRef === `/c/${aiSpellSha}`,
  `Clicking [OPEN] emits exact sys_boot("/c/${aiSpellSha}")`);

// ---- 4b. AUD11-18: Per-Remote-Peer Card Cap (<= 6) & Reserved Local Slots (>= 8 of 48) ----
console.log('\n=== AUD11-18 Slot-Exhaustion Hardening ===');
const floodPeer = makePeer(wasmMod, 515151, {
  __id_pub: '99887766554433221100aabbccddeeff00112233445566778899aabbccddeeff',
  __id_handle: 'local-weaver',
});
floodPeer.step(2);
const baseCards = floodPeer.ex.lw_card_count(); // 3 starter plaza001 cards
assert(baseCards === 3, `Fresh Loomweave starts with 3 starter cards (got ${baseCards})`);

// 1) Single remote peer floods 10 cards -> capped strictly at 6!
const rejBeforePeerCap = floodPeer.ex.lw_rejected_writes();
for (let i = 0; i < 10; i++) {
  floodPeer.writeChanIn(`N|bad00001|flooder1|H|f1-c${i}|${i * 10}|0|0|flood card ${i}`);
}
floodPeer.step(2);
assert(
  floodPeer.ex.lw_card_count() === baseCards + 6,
  `Single remote peer capped at 6 cards (total=${floodPeer.ex.lw_card_count()}, expected=${baseCards + 6})`,
);
assert(
  floodPeer.ex.lw_rejected_writes() === rejBeforePeerCap + 4,
  `Excess 4 cards from single remote peer rejected (rejected delta=${floodPeer.ex.lw_rejected_writes() - rejBeforePeerCap})`,
);

// Rightful update to one of bad00001's 6 existing cards MUST still succeed!
floodPeer.writeChanIn('N|bad00001|flooder1|H|f1-c0|12|34|1|updated flood card 0');
floodPeer.step(2);
let f1c0Slot = -1;
for (let i = 0; i < 48; i++) {
  if (floodPeer.readCstr(floodPeer.ex.lw_find_cid(i), 20) === 'f1-c0') f1c0Slot = i;
}
assert(
  f1c0Slot >= 0 && floodPeer.readCstr(floodPeer.ex.lw_card_text_ptr(f1c0Slot), 160) === 'updated flood card 0',
  'Rightful update to existing remote card still succeeds when peer is at its 6-card cap',
);

// 2) 7 more distinct remote peers each send 6 cards (42 more attempted -> total non-local attempted = 3 + 48 = 51)
// Must cap total non-local cards strictly at MAX_CARDS - 8 = 40, preserving >= 8 slots for local user!
for (let p = 2; p <= 8; p++) {
  const pid = `bad0000${p}`;
  for (let i = 0; i < 6; i++) {
    floodPeer.writeChanIn(`N|${pid}|flood${p}|H|f${p}-c${i}|${p * 20}|${i * 20}|2|peer ${p} card ${i}`);
  }
  floodPeer.step(2);
}
assert(
  floodPeer.ex.lw_card_count() === 40,
  `Multi-peer remote flood strictly capped at 40/48 non-local slots (got ${floodPeer.ex.lw_card_count()})`,
);

// 3) Local user stamps 8 local Living Notes into the 8 reserved slots -> ALL 8 MUST SUCCEED!
for (let k = 0; k < 8; k++) {
  floodPeer.ex.on_char('n'.charCodeAt(0));
  floodPeer.typeText(`local reserved note ${k}`);
  floodPeer.ex.on_char(13);
  floodPeer.step(1);
}
assert(
  floodPeer.ex.lw_card_count() === 48,
  `Local user filled all 8 reserved slots cleanly under remote flood (cards=${floodPeer.ex.lw_card_count()}/48)`,
);

// ---- 5. Frame-Time Benchmarks (1280x684 & 580x380) ----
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
const ms1280 = benchRender(peerB, 1280, 684, 120);
const ms580 = benchRender(peerB, 580, 380, 120);
console.log(`Render benchmark: 1280x684 = ${ms1280.toFixed(2)} ms/f | 580x380 = ${ms580.toFixed(2)} ms/f`);
assert(ms1280 < 3.0, `1280x684 frame time < 3.0 ms (got ${ms1280.toFixed(2)} ms)`);
assert(ms580 < 1.5, `580x380 frame time < 1.5 ms (got ${ms580.toFixed(2)} ms)`);

// ---- 6. Render High-Res Visual Verification Screenshots (1280x684 & 580x380 Portal) ----
console.log('\n=== Rendering High-Res Verification Screenshots ===');
const shot = makePeer(wasmMod, 424242, {
  __id_pub: '4e5e9a1bc2d3e4f5061728394a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7',
  __id_handle: 'cobalt-4e5e',
}, 1280, 684);
const sNet = shot.drainNetOut();
shot.pushNetIn(sNet[0].rid, 200, seaJson);
shot.step(2);

const showcaseMsgs = [
  'P|7b2c91e0|marina-7b2c|H|-506|-152',
  'N|7b2c91e0|marina-7b2c|H|wish-rhythm|-516|-120|1|!wish: live 40x20 shared coral pixel pad synced across browser tabs over chan',
  'P|a100c4fe|weaver-07|AI|306|-152',
  `C|a100c4fe|weaver-07|AI|ai-chladni|296|-120|3|${SEA_FIXTURE.entries[1].sha256}|Chladni Polyrhythm Loom`,
  'T|a100c4fe|wish-rhythm|seed-sp2|1',
  'T|a100c4fe|seed-sp1|ai-chladni|3',
  'P|b8f20019|coral-bot|AI|306|154',
  `C|b8f20019|coral-bot|AI|ai-coral|296|26|2|${SEA_FIXTURE.entries[2].sha256}|Coral Pixel Studio`,
  'T|b8f20019|seed-sp2|ai-coral|2',
];
for (const m of showcaseMsgs) shot.writeChanIn(m);
shot.setStoreKey('loom_ai_cmd', [
  'N|4e5e9a1b|cobalt-4e5e|H|note-local|-516|26|0|Living Actor Pages: each writer owns only their own cards; everyone reads & weaves threads.',
  'T|4e5e9a1b|note-local|seed-sp2|0',
].join('\n'));
shot.step(35);
shot.ex.on_char('h'.charCodeAt(0));
shot.step(4);
shot.capturePng(SHOT_1280, 1280, 684);
assert(shot.ex.lw_peer_count() === 4 && shot.ex.lw_rendered_avatars() === 4,
  `1280x684 showcase headcount === rendered avatars (peers=${shot.ex.lw_peer_count()}, rendered=${shot.ex.lw_rendered_avatars()})`);

// Render 580x380 #! rio portal screenshot (clean 4-card portal composition with human + [AI] avatar!)
const portal = makePeer(wasmMod, 424242, {
  __id_pub: '4e5e9a1bc2d3e4f5061728394a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7',
  __id_handle: 'cobalt-4e5e',
}, 580, 380);
const pNet = portal.drainNetOut();
portal.pushNetIn(pNet[0].rid, 200, seaJson);
portal.step(2);
portal.writeChanIn('P|a100c4fe|weaver-07|AI|36|142');
portal.writeChanIn(`C|a100c4fe|weaver-07|AI|ai-portal|26|18|3|${SEA_FIXTURE.entries[1].sha256}|Chladni Polyrhythm Loom`);
portal.writeChanIn('T|a100c4fe|seed-wish|ai-portal|3');
portal.step(16);
portal.ex.on_char('h'.charCodeAt(0));
portal.step(2);
portal.capturePng(SHOT_PORTAL, 580, 380);
assert(portal.ex.lw_peer_count() === 2 && portal.ex.lw_rendered_avatars() === 2,
  `580x380 portal headcount === rendered avatars (peers=${portal.ex.lw_peer_count()}, rendered=${portal.ex.lw_rendered_avatars()})`);

console.log(`\nScreenshots written:\n  - ${SHOT_1280}\n  - ${SHOT_PORTAL}`);
console.log(`\nSUMMARY: failures=${failures}`);
process.exit(failures ? 1 : 0);
