#!/usr/bin/env node
// ============================================================================
// native/test_native.mjs — Pure-C99 SPELL Runtime Verification & Fuzz Suite
//
// Verifies:
//   1. Clean build of native/spell-native (< 250 KiB stripped!) & ASan/UBSan build
//   2. 22+ hostile malformed/adversarial WASM fuzz & security tests under ASan+UBSan
//   3. Real flagship worlds (Alquimia, Atlas Sea II, Mandelbrot HD) in pure C99
//      (ZERO Chrome, ZERO Node/V8 at runtime) + atomic 0600 store.json persistence
//   4. Live RFC 6455 WebSocket round-trip (chan_join, outbound ALQ1|, inbound ALQ1|, PING/PONG)
//   5. Native HTTP /blob/<sha256> SHA-256 tamper rejection (E_INTEGRITY)
//   6. Security regressions, which include the include check, the Stage-0 fallback,
//      an untrusted current directory and the compile cache
// ============================================================================

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import zlib from 'node:zlib';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);
const BIN = path.join(__dirname, 'spell-native');
const BIN_ASAN = path.join(__dirname, 'spell-native-asan');

let PASS = 0;
let FAIL = 0;

function check(label, cond, detail = '') {
  if (cond) {
    PASS++;
    console.log(`  PASS: ${label}${detail ? ' — ' + detail : ''}`);
  } else {
    FAIL++;
    console.error(`  FAIL: ${label}${detail ? ' — ' + detail : ''}`);
  }
}

function findShimu() {
  const cands = [
    process.env.SHIMU_BIN,
    path.join(ROOT, '.deps', 'shimu', 'shimu'),
    path.join(ROOT, '..', 'shimu', 'shimu'),
  ].filter(Boolean);
  for (const p of cands) {
    if (fs.existsSync(p)) return p;
  }
  for (const d of String(process.env.PATH || '').split(path.delimiter)) {
    const p = path.join(d, 'shimu');
    if (d && fs.existsSync(p)) return p;
  }
  throw new Error('shimu binary not found');
}

function compileSpellToWasm(shimuBin, spellPath, outWasmPath) {
  const expr = `
    (let ((ed (env/get "TEST_EXT" ""))
          (sd (env/get "TEST_SPELLS" ""))
          (inp (env/get "TEST_IN" ""))
          (out (env/get "TEST_OUT" "")))
      (load (path/join ed "vmsdk.shimu"))
      (load (path/join ed "machine.shimu"))
      (load (path/join ed "boot.shimu"))
      (load (path/join ed "cloud.shimu"))
      (let ((comp (fn (cmd args)
                    (cond ((= cmd "compile-c") (cc/compile (to-str (nth args 0)) (map "target" "wasm32" "preamble" false "c99" true "long64" true)))
                          ((= cmd "has-exec?") false)
                          (else nil))))
            (crt (fn (cmd args) nil))
            (clk (fn (cmd args) (sys/mono-ms))))
        (let ((m (boot/run (fs/read inp) (path/basename inp) (map "crt" crt "compute" comp "clock" clk) sd)))
          (fs/write-bytes out ((get m "reg") "wasm_bytes")))))
  `;
  execFileSync(shimuBin, ['-e', expr], {
    env: Object.assign({}, process.env, {
      TEST_EXT: path.join(ROOT, 'ext', 'spell'),
      TEST_SPELLS: path.join(ROOT, 'ext', 'spell', 'spells'),
      TEST_IN: spellPath,
      TEST_OUT: outWasmPath,
    }),
    stdio: 'pipe',
    timeout: 30000,
  });
}

// ---- Minimal WASM Binary Encoder for Hostile Fuzz Suite ----
function uleb(v) {
  const out = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}
function sleb32(v) {
  const out = [];
  let n = v | 0;
  while (true) {
    const b = n & 0x7f;
    n >>= 7;
    const done = (n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0);
    out.push(done ? b : (b | 0x80));
    if (done) break;
  }
  return out;
}
function sleb64(v) {
  const out = [];
  let n = BigInt(v);
  while (true) {
    const b = Number(n & 0x7fn);
    n >>= 7n;
    const done = (n === 0n && (b & 0x40) === 0) || (n === -1n && (b & 0x40) !== 0);
    out.push(done ? b : (b | 0x80));
    if (done) break;
  }
  return out;
}
function strBytes(s) {
  const b = Buffer.from(s, 'utf8');
  return [...uleb(b.length), ...b];
}
function section(id, payload) {
  return [id, ...uleb(payload.length), ...payload];
}
function wasmModule(sections) {
  return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...sections.flat()]);
}
function funcBody(locals, instrs) {
  const body = [...uleb(locals.length), ...locals.flat(), ...instrs, 0x0b];
  return [...uleb(body.length), ...body];
}
function buildSimpleTestWasm(instrs, { memPages = 1, retType = [0x7f], extraTypes = [], extraFuncs = [], table = null, elems = null, startFunc = null, exports = null, locals = [] } = {}) {
  const types = [[0x60, 0x00, ...uleb(retType.length), ...retType], ...extraTypes];
  const funcTypeIdxs = [0, ...extraFuncs.map((f) => f.typeIdx)];
  const bodies = [funcBody(locals, instrs), ...extraFuncs.map((f) => funcBody(f.locals || [], f.instrs))];
  const secs = [
    section(1, [...uleb(types.length), ...types.flat()]),
    section(3, [...uleb(funcTypeIdxs.length), ...funcTypeIdxs.flatMap((x) => uleb(x))]),
  ];
  if (table) secs.push(section(4, [0x01, 0x70, 0x00, ...uleb(table.min)]));
  if (memPages !== null) secs.push(section(5, [0x01, 0x00, ...uleb(memPages)]));
  const expList = exports || [['test', 0]];
  secs.push(section(7, [...uleb(expList.length), ...expList.flatMap(([nm, idx]) => [...strBytes(nm), 0x00, ...uleb(idx)])]));
  if (startFunc !== null) secs.push(section(8, [...uleb(startFunc)]));
  if (elems) {
    secs.push(section(9, [0x01, 0x00, 0x41, ...sleb32(elems.offset), 0x0b, ...uleb(elems.funcs.length), ...elems.funcs.flatMap((x) => uleb(x))]));
  }
  secs.push(section(10, [...uleb(bodies.length), ...bodies.flat()]));
  return wasmModule(secs);
}

// ---- PNG Inspector ----
function inspectPng(filePath) {
  const b = fs.readFileSync(filePath);
  if (b.length < 33) return { ok: false, reason: 'too small' };
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  if (!b.subarray(0, 8).equals(sig)) return { ok: false, reason: 'bad PNG signature' };
  const w = b.readUInt32BE(16);
  const h = b.readUInt32BE(20);
  const idatParts = [];
  let off = 8;
  while (off + 12 <= b.length) {
    const clen = b.readUInt32BE(off);
    const ctype = b.subarray(off + 4, off + 8).toString('ascii');
    if (ctype === 'IDAT') idatParts.push(b.subarray(off + 8, off + 8 + clen));
    off += 12 + clen;
  }
  const raw = zlib.inflateSync(Buffer.concat(idatParts));
  const rowLen = w * 3 + 1;
  const colors = new Set();
  for (let y = 0; y < h; y += 4) {
    const base = y * rowLen + 1;
    for (let x = 0; x < w; x += 4) {
      const p = base + x * 3;
      colors.add((raw[p] << 16) | (raw[p + 1] << 8) | raw[p + 2]);
      if (colors.size > 512) break;
    }
    if (colors.size > 512) break;
  }
  return { ok: true, bytes: b.length, w, h, colors: colors.size };
}

// ---- RFC 6455 Server Frame Helpers ----
function wsMakeServerFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.from([0x80 | (opcode & 0x0f), len]);
  } else {
    hdr = Buffer.from([0x80 | (opcode & 0x0f), 126, (len >> 8) & 0xff, len & 0xff]);
  }
  return Buffer.concat([hdr, payloadBuf]);
}

function createLocalWsServer() {
  const events = { joins: [], chans: [], pongs: 0, connected: 0 };
  const srv = http.createServer((req, res) => {
    res.writeHead(404);
    res.end('not found');
  });
  srv.on('upgrade', (req, socket) => {
    const key = req.headers['sec-websocket-key'];
    const accept = crypto.createHash('sha1').update(String(key) + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    events.connected++;
    // Immediately send a welcome + a RFC 6455 PING to verify client PONG handling
    socket.write(wsMakeServerFrame(0x01, Buffer.from(JSON.stringify({ type: 'welcome', connected_tabs: 1 }))));
    socket.write(wsMakeServerFrame(0x09, Buffer.from('ping42')));

    let rx = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      while (rx.length >= 2) {
        const opcode = rx[0] & 0x0f;
        const masked = (rx[1] & 0x80) !== 0;
        let plen = rx[1] & 0x7f;
        let off = 2;
        if (plen === 126) {
          if (rx.length < 4) break;
          plen = rx.readUInt16BE(2);
          off = 4;
        } else if (plen === 127) {
          if (rx.length < 10) break;
          plen = Number(rx.readBigUInt64BE(2));
          off = 10;
        }
        if (masked) {
          if (rx.length < off + 4) break;
        }
        const total = off + (masked ? 4 : 0) + plen;
        if (rx.length < total) break;
        const payload = Buffer.alloc(plen);
        if (masked) {
          const mask = rx.subarray(off, off + 4);
          const data = rx.subarray(off + 4, total);
          for (let i = 0; i < plen; i++) payload[i] = data[i] ^ mask[i & 3];
        } else {
          rx.subarray(off, total).copy(payload);
        }
        rx = rx.subarray(total);

        if (opcode === 0x0a) {
          if (payload.toString('utf8') === 'ping42') events.pongs++;
        } else if (opcode === 0x08) {
          try { socket.end(); } catch (_) {}
        } else if (opcode === 0x01) {
          let msg;
          try { msg = JSON.parse(payload.toString('utf8')); } catch (_) { continue; }
          if (msg.type === 'chan_join' && typeof msg.topic === 'string') {
            events.joins.push(msg.topic);
            // Send an inbound peer ALQ1 vial back to spell-native on the same topic!
            const peerVial = JSON.stringify({
              type: 'chan',
              topic: msg.topic,
              msg: 'ALQ1|peer99|1|38c8ff|42|64|330|495|0042|Peer-Azure-Dew',
            });
            socket.write(wsMakeServerFrame(0x01, Buffer.from(peerVial)));
          } else if (msg.type === 'chan' && typeof msg.msg === 'string') {
            events.chans.push({ topic: msg.topic, msg: msg.msg });
          }
        }
      }
    });
  });
  return new Promise((resolve) => {
    srv.listen(0, '127.0.0.1', () => {
      resolve({ srv, port: srv.address().port, events });
    });
  });
}

function runAsanFuzz(wasmBuf, extraArgs = []) {
  const tmp = path.join(os.tmpdir(), `spell_fuzz_${process.pid}_${Math.random().toString(16).slice(2)}.wasm`);
  fs.writeFileSync(tmp, wasmBuf);
  try {
    const r = spawnSync(BIN_ASAN, [tmp, '--offline', '--headless', ...extraArgs], {
      encoding: 'utf8',
      timeout: 8000,
      env: Object.assign({}, process.env, {
        ASAN_OPTIONS: 'detect_leaks=1:abort_on_error=0',
        UBSAN_OPTIONS: 'print_stacktrace=1:halt_on_error=1',
      }),
    });
    const combined = `${r.stdout || ''}\n${r.stderr || ''}`;
    const hasSanitizerErr = /AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|runtime error:/i.test(combined);
    return { status: r.status, signal: r.signal, stdout: r.stdout || '', stderr: r.stderr || '', hasSanitizerErr };
  } finally {
    try { fs.unlinkSync(tmp); } catch (_) {}
  }
}

async function main() {
  console.log('=== 1. Build native/spell-native (< 250 KiB stripped) & ASan/UBSan ===');
  execFileSync('make', ['-C', __dirname, 'all', 'asan'], { stdio: 'inherit' });
  const binSize = fs.statSync(BIN).size;
  check(`stripped spell-native < 250 KiB`, binSize > 0 && binSize < 256000, `${binSize} bytes (${(binSize / 1024).toFixed(1)} KiB)`);
  check(`spell-native-asan built`, fs.existsSync(BIN_ASAN));

  console.log('\n=== 2. Hostile Malformed-WASM Fuzz & Security Suite (ASan + UBSan) ===');
  const fuzzTrapCases = [
    ['empty file (0 bytes)', Buffer.alloc(0), []],
    ['truncated header (6 bytes)', Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00]), []],
    ['bad magic bytes', Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x01, 0x00, 0x00, 0x00]), []],
    ['bad WASM version 2', Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x02, 0x00, 0x00, 0x00]), []],
    ['corrupt overlong LEB128', Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80]), []],
    ['truncated section past EOF', Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x7f, 0x01]), []],
    ['duplicate section ID', wasmModule([section(1, [0x00]), section(1, [0x00])]), []],
    ['initial memory 300 pages (>16 MiB cap)', buildSimpleTestWasm([0x41, 0x00], { memPages: 300 }), []],
    ['OOB i32.load at 65536 (1-page mem)', buildSimpleTestWasm([0x41, ...sleb32(65536), 0x28, 0x02, 0x00]), []],
    ['OOB i32.store boundary straddle at 65534', buildSimpleTestWasm([0x41, ...sleb32(65534), 0x41, 0x2a, 0x36, 0x02, 0x00, 0x41, 0x00]), []],
    ['u32 EA wrap-around 0xFFFFFFF0 + offset 0x20', buildSimpleTestWasm([0x41, ...sleb32(-16), 0x28, 0x02, ...uleb(0x20)]), []],
    ['i32.div_s(INT32_MIN, -1) no SIGFPE', buildSimpleTestWasm([0x41, ...sleb32(-2147483648), 0x41, ...sleb32(-1), 0x6d]), []],
    ['i64.div_s(INT64_MIN, -1) no SIGFPE', buildSimpleTestWasm([0x42, ...sleb64(-9223372036854775808n), 0x42, ...sleb64(-1n), 0x7f, 0xa7]), []],
    ['i32.div_s(1, 0) divide by zero', buildSimpleTestWasm([0x41, 0x01, 0x41, 0x00, 0x6d]), []],
    ['i32.rem_u(1, 0) remainder by zero', buildSimpleTestWasm([0x41, 0x01, 0x41, 0x00, 0x70]), []],
    ['memory.grow(500) capped at 16 MiB -> returns -1 & traps OOB write', buildSimpleTestWasm([
      0x41, ...sleb32(500), 0x40, 0x00, /* grow(500) -> -1 */
      0x41, ...sleb32(-1), 0x46,        /* eq -1 */
      0x04, 0x40, 0x00, 0x0b,           /* if -1 then unreachable (proves cap rejected grow!) */
      0x41, 0x00
    ]), []],
    ['infinite loop trapped by fuel', buildSimpleTestWasm([0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00]), ['--fuel', '50000']],
    ['call_indirect OOB index 999', buildSimpleTestWasm([0x41, ...sleb32(999), 0x11, 0x00, 0x00], { table: { min: 2 } }), []],
    ['call_indirect uninitialized slot 1', buildSimpleTestWasm([0x41, 0x01, 0x11, 0x00, 0x00], { table: { min: 2 } }), []],
    ['call_indirect type signature mismatch', buildSimpleTestWasm([0x41, 0x05, 0x41, 0x00, 0x11, 0x01, 0x00], {
      extraTypes: [[0x60, 0x01, 0x7f, 0x01, 0x7f]],
      extraFuncs: [{ typeIdx: 0, instrs: [0x41, 0x07] }],
      table: { min: 2 },
      elems: { offset: 0, funcs: [1] },
    }), []],
    ['call stack overflow via unbounded recursion', buildSimpleTestWasm([0x10, 0x00]), ['--fuel', '500000']],
    ['stack underflow rejected at validate', buildSimpleTestWasm([0x6a]), []],
  ];

  let fuzzCount = 0;
  for (const [label, buf, args] of fuzzTrapCases) {
    const r = runAsanFuzz(buf, args);
    fuzzCount++;
    check(`ASan/UBSan trap: ${label}`,
      r.status !== 0 && r.signal === null && !r.hasSanitizerErr,
      `exit=${r.status} ${r.stderr.trim().split('\n')[0] || ''}`);
  }

  // Zero-UB edge-case semantics that MUST succeed cleanly (1 << 99 == 8, INT32_MIN % -1 == 0)
  {
    const rShift = runAsanFuzz(buildSimpleTestWasm([0x41, 0x01, 0x41, ...sleb32(99), 0x74]));
    fuzzCount++;
    check('ASan/UBSan zero-UB: i32.shl(1, 99) == 8',
      rShift.status === 0 && rShift.signal === null && !rShift.hasSanitizerErr && rShift.stdout.includes('ret=8'),
      rShift.stdout.trim());

    const rRem = runAsanFuzz(buildSimpleTestWasm([0x41, ...sleb32(-2147483648), 0x41, ...sleb32(-1), 0x6f]));
    fuzzCount++;
    check('ASan/UBSan zero-UB: i32.rem_s(INT32_MIN, -1) == 0',
      rRem.status === 0 && rRem.signal === null && !rRem.hasSanitizerErr && rRem.stdout.includes('ret=0'),
      rRem.stdout.trim());
  }

  // Deterministic bit-flip / truncation fuzzing over a real module
  const baseValid = buildSimpleTestWasm([0x41, 0x0a, 0x41, 0x14, 0x6a]);
  for (let i = 0; i < 8; i++) {
    const mut = Buffer.from(baseValid);
    const pos = (i * 7 + 8) % mut.length;
    mut[pos] ^= (0x5a + i * 17) & 0xff;
    const r = runAsanFuzz(mut, ['--fuel', '10000']);
    fuzzCount++;
    check(`ASan/UBSan bit-flip mutation #${i + 1}`,
      r.signal === null && !r.hasSanitizerErr,
      `exit=${r.status}`);
  }
  console.log(`  Total ASan/UBSan fuzz cases executed: ${fuzzCount}`);

  console.log('\n=== 3. Real Flagship Worlds in Pure C99 (ZERO Chrome, ZERO Node/V8 at runtime) ===');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spell_native_test_'));
  try {
    const shimuBin = findShimu();
    const alqWasm = path.join(tmpDir, 'alquimia.wasm');
    const atlWasm = path.join(tmpDir, 'atlas.wasm');
    const manWasm = path.join(tmpDir, 'mandelbrot.wasm');
    compileSpellToWasm(shimuBin, path.join(ROOT, 'lab', 'flagship', 'alquimia-beaker.c.spell'), alqWasm);
    compileSpellToWasm(shimuBin, path.join(ROOT, 'lab', 'flagship', 'atlas-sea.c.spell'), atlWasm);
    compileSpellToWasm(shimuBin, path.join(ROOT, 'ext', 'spell', 'spells', 'mandelbrot_hd.c.spell'), manWasm);

    const storePath = path.join(tmpDir, 'store.json');
    const alqPng = '/tmp/native_c_alquimia.png';
    const atlPng = '/tmp/native_c_atlas.png';
    const manPng = '/tmp/native_c_mandelbrot.png';

    const rAlq = spawnSync(BIN, [alqWasm, '--offline', '--headless', '--size', '1280x684', '--frames', '90', '--keys', '123fdb', '--store', storePath, '--snap', alqPng], {
      encoding: 'utf8',
      timeout: 30000,
    });
    const pngAlq = fs.existsSync(alqPng) ? inspectPng(alqPng) : { ok: false };
    check('Alquimia 1280x684 90f in pure C99',
      rAlq.status === 0 && pngAlq.ok && pngAlq.w === 1280 && pngAlq.h === 684 && pngAlq.colors >= 40,
      `${rAlq.stdout.trim()} | png=${pngAlq.bytes}B colors>=${pngAlq.colors}`);

    // Verify 0600 atomic store.json persistence & Crimson Quarantine discovery saved
    const stStat = fs.statSync(storePath);
    const stJson = JSON.parse(fs.readFileSync(storePath, 'utf8'));
    const alqSha = crypto.createHash('sha256').update(fs.readFileSync(alqWasm)).digest('hex');
    const shelfKey = `app:${alqSha}:alq_shelf`;
    check('store.json mode is 0600 with read-only __id_pub & app:<sha256>:alq_shelf',
      (stStat.mode & 0o777) === 0o600 &&
      /^[0-9a-f]{64}$/.test(String(stJson.__id_pub || '')) &&
      String(stJson[shelfKey] || '').includes('ALQ1|') &&
      String(stJson[shelfKey] || '').includes('Crimson Quarantine'),
      `mode=0${(stStat.mode & 0o777).toString(8)} shelf_len=${String(stJson[shelfKey] || '').length}`);

    const rAtl = spawnSync(BIN, [atlWasm, '--offline', '--headless', '--size', '1280x684', '--frames', '90', '--store', storePath, '--snap', atlPng], {
      encoding: 'utf8',
      timeout: 60000,
    });
    const pngAtl = fs.existsSync(atlPng) ? inspectPng(atlPng) : { ok: false };
    check('Atlas Sea II 1280x684 90f in pure C99',
      rAtl.status === 0 && pngAtl.ok && pngAtl.w === 1280 && pngAtl.h === 684 && pngAtl.colors >= 40,
      `${rAtl.stdout.trim()} | png=${pngAtl.bytes}B colors>=${pngAtl.colors}`);

    const rMan = spawnSync(BIN, [manWasm, '--offline', '--headless', '--frames', '20', '--store', storePath, '--snap', manPng], {
      encoding: 'utf8',
      timeout: 30000,
    });
    const pngMan = fs.existsSync(manPng) ? inspectPng(manPng) : { ok: false };
    check('Mandelbrot HD 320x200 20f in pure C99',
      rMan.status === 0 && pngMan.ok && pngMan.w === 320 && pngMan.h === 200 && pngMan.colors >= 16,
      `${rMan.stdout.trim()} | png=${pngMan.bytes}B colors>=${pngMan.colors}`);

    // Run both flagship worlds under ASan + UBSan + LeakSanitizer (5 frames)
    for (const [nm, wf] of [['Alquimia', alqWasm], ['Atlas Sea II', atlWasm]]) {
      const ra = spawnSync(BIN_ASAN, [wf, '--offline', '--headless', '--size', '640x400', '--frames', '5', '--keys', '123fdb', '--store', path.join(tmpDir, `asan_${nm.replace(/\s+/g, '')}.json`)], {
        encoding: 'utf8',
        timeout: 30000,
        env: Object.assign({}, process.env, {
          ASAN_OPTIONS: 'detect_leaks=1:abort_on_error=0',
          UBSAN_OPTIONS: 'print_stacktrace=1:halt_on_error=1',
        }),
      });
      const sanErr = /AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|runtime error:/i.test(`${ra.stdout}\n${ra.stderr}`);
      check(`${nm} clean under ASan+UBSan+LSan`, ra.status === 0 && !sanErr, ra.stdout.trim());
    }

    console.log('\n=== 4. Live RFC 6455 WebSocket P2P Round-Trip Test ===');
    const wsSrv = await createLocalWsServer();
    try {
      const wsUrl = `ws://127.0.0.1:${wsSrv.port}/ws?m=native01`;
      const wsStore = path.join(tmpDir, 'ws_store.json');
      const rWs = await new Promise((resolve) => {
        const child = spawn(BIN, [alqWasm, '--ws', wsUrl, '--headless', '--size', '640x400', '--frames', '90', '--keys', '123fdb', '--store', wsStore], {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let out = '', err = '';
        child.stdout.on('data', (d) => { out += d.toString('utf8'); });
        child.stderr.on('data', (d) => { err += d.toString('utf8'); });
        child.on('close', (code) => resolve({ status: code, stdout: out, stderr: err }));
      });
      const expectedTopic = `app:${alqSha}`;
      const gotJoin = wsSrv.events.joins.includes(expectedTopic);
      const gotAlq1 = wsSrv.events.chans.some((c) => c.topic === expectedTopic && c.msg.startsWith('ALQ1|') && c.msg.includes('Crimson Quarantine'));
      const gotRx = /chan_rx=([1-9]\d*)/.test(rWs.stdout);
      check('RFC 6455 WS sends chan_join on app:<sha256>', gotJoin, `topics=${JSON.stringify(wsSrv.events.joins)}`);
      check('RFC 6455 WS sends real ALQ1| Crimson Quarantine packet', gotAlq1, `chans=${wsSrv.events.chans.length}`);
      check('RFC 6455 WS receives inbound peer ALQ1| packet', gotRx && rWs.status === 0, rWs.stdout.trim());
      check('RFC 6455 WS answers server PING with masked PONG', wsSrv.events.pongs >= 1, `pongs=${wsSrv.events.pongs}`);
    } finally {
      wsSrv.srv.close();
    }

    console.log('\n=== 5. Native HTTP /blob/<sha256> Fetch & SHA-256 Integrity Check ===');
    const badSha = 'a'.repeat(64);
    const okWasm = buildSimpleTestWasm([0x41, 0x2a]); // returns 42
    const okSha = crypto.createHash('sha256').update(okWasm).digest('hex');
    const httpSrv = http.createServer((req, res) => {
      if (req.url === `/blob/${badSha}`) {
        res.writeHead(200, { 'Content-Type': 'text/plain', Connection: 'close' });
        res.end('#! c-wasm\n/* tampered payload */\nint render(int t){return 0;}\n');
      } else if (req.url === `/blob/${okSha}`) {
        res.writeHead(200, { 'Content-Type': 'application/wasm', 'Content-Length': String(okWasm.length), Connection: 'close' });
        res.end(okWasm);
      } else {
        res.writeHead(404, { Connection: 'close' });
        res.end('nope');
      }
    });
    await new Promise((r) => httpSrv.listen(0, '127.0.0.1', r));
    try {
      const port = httpSrv.address().port;
      const fakeHome = path.join(tmpDir, 'fakehome');
      fs.mkdirSync(fakeHome, { recursive: true });
      const runAsync = (args) => new Promise((resolve) => {
        const ch = spawn(BIN, args, {
          stdio: ['ignore', 'pipe', 'pipe'],
          env: Object.assign({}, process.env, { HOME: fakeHome }),
        });
        let out = '', err = '';
        ch.stdout.on('data', (d) => { out += d.toString('utf8'); });
        ch.stderr.on('data', (d) => { err += d.toString('utf8'); });
        ch.on('close', (code) => resolve({ status: code, stdout: out, stderr: err }));
      });

      const rTamper = await runAsync([`/c/${badSha}`, '--remote', `http://127.0.0.1:${port}`, '--headless', '--frames', '1']);
      check('tampered /blob/<sha256> rejected with E_INTEGRITY',
        rTamper.status !== 0 && rTamper.stderr.includes('E_INTEGRITY'),
        rTamper.stderr.trim());

      const rValid = await runAsync([`/c/${okSha}`, '--remote', `http://127.0.0.1:${port}`, '--headless', '--frames', '1']);
      check('valid /blob/<sha256> fetched, SHA-256 verified, and executed in pure C',
        rValid.status === 0 && rValid.stdout.includes('ret=42'),
        rValid.stdout.trim());
    } finally {
      httpSrv.close();
    }

    console.log('\n=== 6. Audit-12 Security Regression Suite (ASan + UBSan) ===');
    const asanEnv = (extra = {}) => Object.assign({}, process.env, {
      ASAN_OPTIONS: 'detect_leaks=1:abort_on_error=0',
      UBSAN_OPTIONS: 'print_stacktrace=1:halt_on_error=1',
    }, extra);
    const hasSanErr = (r) => /AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|runtime error:/i.test(`${r.stdout || ''}\n${r.stderr || ''}`);

    // 6.1 [CRITICAL #1] Malicious .spell tongues, floor tapes, nested #!, and #include rejected fail-closed with ZERO file created
    {
      const safeHome = path.join(tmpDir, 'audit12_home');
      fs.mkdirSync(safeHome, { recursive: true });
      const pwnPath = path.join(tmpDir, 'pwn_must_not_exist');
      const maliciousSpells = [
        ['#! wasm-jit RCE attempt', `#! wasm-jit\n(fs/write "${pwnPath}" "x")\n`, 'E_UNSUPPORTED_TONGUE'],
        ['floor tape (sys/exec ...)', `(sys/exec "touch ${pwnPath}")\n`, 'E_UNSUPPORTED_TONGUE'],
        ['floor tape (fs/write ...)', `(fs/write "${pwnPath}" "x")\n`, 'E_UNSUPPORTED_TONGUE'],
        ['nested #! header in c-wasm', `#! c-wasm\n#! wasm-jit\nint render(int t){return 0;}\n`, 'E_UNSUPPORTED_TONGUE'],
        ['#include "/etc/passwd" in c-wasm', `#! c-wasm\n#include "/etc/passwd"\nint render(int t){return 0;}\n`, 'E_FORBIDDEN_INCLUDE'],
        ['indented #  include in c-kit', `#! c-kit\n  #  include "/etc/passwd"\nint render(int t){return 0;}\n`, 'E_FORBIDDEN_INCLUDE'],
        // The include check must see each directive that a C compiler sees
        ...[
          ['an empty comment before #', '/**/#include <stdio.h>'],
          ['an empty comment after #', '#/**/include <stdio.h>'],
          ['a form feed before #', '\f#include <stdio.h>'],
          ['a vertical tab after #', '#\vinclude <stdio.h>'],
          ['the end of a 2-line comment before #', '/* a\n b */ #include <stdio.h>'],
          ['a 2-line comment after #', '#/*\n*/include <stdio.h>'],
          ['an LF splice in the name', '#inc\\\nlude <stdio.h>'],
          ['a CRLF splice in the name', '#inc\\\r\nlude <stdio.h>'],
          ['splices in the comment marks before #', '/\\\n*\\\n*\\\n/#include <stdio.h>'],
          ['a bare CR before #', 'int a;\r#include <stdio.h>'],
          ['a bare CR that ends a // comment', '// a\r#include <stdio.h>'],
          ['a macro as the header name', '#define H <stdio.h>\n#include H'],
          ['a quoted header name', '#include "stdint.h"'],
          ['the _next suffix', '#include_next <stdint.h>'],
          ['code after an allowed header', '#include <stdint.h> int a;'],
          ['a block comment that has no end', '/* a\n#include <stdio.h>'],
        ].map(([how, head]) => [`#include with ${how}`, `#! c-wasm\n${head}\nint render(int t){return 0;}\n`, 'E_FORBIDDEN_INCLUDE']),
      ];
      for (let i = 0; i < maliciousSpells.length; i++) {
        const [label, src, expectCode] = maliciousSpells[i];
        const sp = path.join(tmpDir, `mal_${i}.spell`);
        fs.writeFileSync(sp, src);
        const r = spawnSync(BIN_ASAN, [sp, '--offline', '--headless', '--frames', '1', '--store', path.join(tmpDir, `mal_st_${i}.json`)], {
          encoding: 'utf8',
          timeout: 8000,
          env: asanEnv({ HOME: safeHome }),
        });
        check(`Audit-12 #1 reject: ${label}`,
          r.status !== 0 && r.signal === null && !hasSanErr(r) &&
          r.stderr.includes(expectCode) && !fs.existsSync(pwnPath),
          `exit=${r.status} ${r.stderr.trim().split('\n')[0] || ''}`);
      }

      // Direct legitimate #! c-wasm and #! c-kit compile via airgapped zero-cap shimu
      const rDirectKit = spawnSync(BIN_ASAN, [path.join(ROOT, 'lab', 'flagship', 'alquimia-beaker.c.spell'), '--offline', '--headless', '--size', '640x400', '--frames', '2', '--store', path.join(tmpDir, 'direct_kit_store.json')], {
        encoding: 'utf8',
        timeout: 30000,
        env: asanEnv({ HOME: safeHome }),
      });
      check('Audit-12 #1 airgapped direct #! c-kit compile runs cleanly under ASan',
        rDirectKit.status === 0 && !hasSanErr(rDirectKit),
        rDirectKit.stdout.trim());

      const rDirectWasm = spawnSync(BIN_ASAN, [path.join(ROOT, 'ext', 'spell', 'spells', 'mandelbrot_hd.c.spell'), '--offline', '--headless', '--frames', '2', '--store', path.join(tmpDir, 'direct_wasm_store.json')], {
        encoding: 'utf8',
        timeout: 30000,
        env: asanEnv({ HOME: safeHome }),
      });
      check('Audit-12 #1 airgapped direct #! c-wasm compile runs cleanly under ASan',
        rDirectWasm.status === 0 && !hasSanErr(rDirectWasm),
        rDirectWasm.stdout.trim());

      // Full-C99 #! c-wasm showcase (allowed in-memory <stdint.h>/<math.h>/<string.h>/<stdarg.h> + structs/unions/bitfields/va_copy)
      const fullC99Path = path.join(tmpDir, 'full_c99_native.c.spell');
      const fullC99Store = path.join(tmpDir, 'full_c99_native_store.json');
      fs.writeFileSync(fullC99Path, [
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
        '  store_put("c99_native_probe", out);',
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
      ].join('\n'));
      const rFullC99 = spawnSync(BIN_ASAN, [fullC99Path, '--offline', '--headless', '--frames', '2', '--store', fullC99Store], {
        encoding: 'utf8',
        timeout: 30000,
        env: asanEnv({ HOME: safeHome }),
      });
      const c99St = fs.existsSync(fullC99Store) ? JSON.parse(fs.readFileSync(fullC99Store, 'utf8')) : {};
      const c99Val = Object.entries(c99St).find(([k]) => k.endsWith(':c99_native_probe'))?.[1] || '';
      check('Stage-2 full-C99 #! c-wasm compiles & runs in pure-C99 spell-native wasm_vm.c under ASan/UBSan',
        rFullC99.status === 0 && !hasSanErr(rFullC99) && c99Val === '5:16:10:4:60:7',
        `probe=${c99Val} ${rFullC99.stdout.trim()}`);

      const badSysInc = path.join(tmpDir, 'bad_sys_inc.c.spell');
      fs.writeFileSync(badSysInc, '#! c-wasm\n#include <stdio.h>\nint render(int t){return t;}\n');
      const rBadSys = spawnSync(BIN_ASAN, [badSysInc, '--offline', '--headless', '--frames', '1', '--store', path.join(tmpDir, 'bad_sys.json')], {
        encoding: 'utf8',
        timeout: 8000,
        env: asanEnv({ HOME: safeHome }),
      });
      check('Audit-12 #1 reject: non-allowlisted #include <stdio.h> rejected with E_FORBIDDEN_INCLUDE',
        rBadSys.status !== 0 && !hasSanErr(rBadSys) && rBadSys.stderr.includes('E_FORBIDDEN_INCLUDE'),
        `exit=${rBadSys.status} ${rBadSys.stderr.trim().split('\n')[0] || ''}`);
    }

    // ---- Shared helpers for the compiler trust tests (6.1b to 6.1e) ----
    const sha256Hex = (data) => crypto.createHash('sha256').update(data).digest('hex');
    const SPELLS_DIR = path.join(ROOT, 'ext', 'spell', 'spells');
    const TINY_FRAME = 'int frame_w(void) { return 64; }\nint frame_h(void) { return 64; }\nint render(int t) { return t; }\n';
    const trustHome = path.join(tmpDir, 'trust_home');
    fs.mkdirSync(trustHome, { recursive: true });

    // Run one spell from its source. `val` reads the store under the SHA-256 of the spell bytes.
    const runSpell = (name, src, { env = {}, cwd = tmpDir, target = '' } = {}) => {
      const file = path.join(tmpDir, `${name}.c.spell`);
      const store = path.join(tmpDir, `${name}_store.json`);
      fs.writeFileSync(file, src);
      fs.rmSync(store, { force: true });
      const r = spawnSync(BIN_ASAN, [target || file, '--offline', '--headless', '--frames', '2', '--store', store], {
        encoding: 'utf8',
        timeout: 30000,
        cwd,
        env: asanEnv({ HOME: trustHome, ...env }),
      });
      const kv = fs.existsSync(store) ? JSON.parse(fs.readFileSync(store, 'utf8')) : {};
      return Object.assign(r, {
        clean: r.signal === null && !hasSanErr(r),
        line: `exit=${r.status} ${String(r.stderr || r.stdout || '').trim().split('\n')[0]}`,
        val: (key) => kv[`app:${sha256Hex(src)}:${key}`],
      });
    };

    // A `shimu` wrapper that logs the first argument of each call.
    // `WRAP_BUILD_ID` replaces its build id. `WRAP_PRELUDE` runs before the compile expression.
    const wrapShimu = path.join(tmpDir, 'wrap_bin', 'shimu');
    const wrapLog = path.join(tmpDir, 'wrap_calls.log');
    fs.mkdirSync(path.dirname(wrapShimu), { recursive: true });
    fs.writeFileSync(wrapShimu, [
      '#!/bin/sh',
      `real='${path.resolve(shimuBin)}'`,
      `printf '%s\\n' "$1" >> '${wrapLog}'`,
      'if [ "$1" = --build-id ] && [ -n "${WRAP_BUILD_ID:-}" ]; then',
      '  printf \'%s\\n\' "$WRAP_BUILD_ID"',
      '  exit 0',
      'fi',
      'if [ "$1" = --allow ] && [ -n "${WRAP_PRELUDE:-}" ]; then',
      '  exec "$real" "$1" "$2" "$3" "$4" "$5" "(do $WRAP_PRELUDE $6)"',
      'fi',
      'exec "$real" "$@"',
      '',
    ].join('\n'), { mode: 0o755 });

    // 6.1b The checked guest C is the compiled guest C
    {
      const rCr = runSpell('cr_split_include', `#! c-wasm\n#inc\rlude <stdio.h>\n${TINY_FRAME}`);
      check('a bare CR in a directive is a newline and cannot hide #include <stdio.h>',
        rCr.status !== 0 && rCr.clean && rCr.stderr.includes('stage2:'), rCr.line);

      const rOdd = runSpell('odd_c', [
        '#! c-wasm',
        '/* a */ # /* b */ include /* c */ <stdint.h> // d',
        '#inc\\',
        'lude <string.h>',
        '/* "not a string',
        '#include <stdio.h> */',
        '#define ADD(a, b) \\',
        '  ((a) + (b))',
        'int frame_w(void) { return 64; }',
        'int frame_h(void) { return 64; }',
        'int init(void) {',
        '  const char *url = "http://x/*y*/";',
        '  char quote = \'"\'; // it\'s a quote',
        '  const char *txt = "one\\',
        '#include <stdio.h>";',
        '  int32_t ok = ADD(2, 3) == 5 && strlen(url) == 13 && quote == 34 && txt[3] == \'#\';',
        '  store_put("odd_c", ok ? "yes" : "no");',
        '  return 0;',
        '}',
        'int render(int t) { return t; }',
        '',
      ].join('\r\n'));
      check('allowed headers, comments, splices, strings and CRLF still compile and run',
        rOdd.status === 0 && rOdd.clean && rOdd.val('odd_c') === 'yes', `odd_c=${rOdd.val('odd_c')} ${rOdd.line}`);
    }

    // 6.1c Guest text in a Stage-2 error never selects the Stage-0 compiler.
    // Only Stage-2 defines `__SHIMU_STAGE2__`, so Stage-0 accepts the guarded forms.
    for (const [form, text, head] of [
      ['plain', 'unknown option', '#error unknown option\n'],
      ['guarded', 'unknown option', '#ifdef __SHIMU_STAGE2__\n#error unknown option\n#endif\n'],
      ['guarded', 'requires native C99', '#ifdef __SHIMU_STAGE2__\n#error requires native C99\n#endif\n'],
    ]) {
      const r = runSpell('stage0_spoof', `#! c-wasm\n${head}${TINY_FRAME}`);
      check(`${form} "#error ${text}" is a Stage-2 error and does not start Stage-0`,
        r.status !== 0 && r.clean && new RegExp(`stage2:.*${text}`).test(r.stderr), r.line);
    }

    // 6.1d An untrusted current directory never supplies the tongue files or the compiler
    {
      const evilRoot = path.join(tmpDir, 'evil_cwd');
      const evilShimu = path.join(evilRoot, '.deps', 'shimu', 'shimu');
      const evilMark = path.join(tmpDir, 'evil_shimu_ran');
      const evilSpells = path.join(evilRoot, 'ext', 'spell', 'spells');
      fs.mkdirSync(evilSpells, { recursive: true });
      fs.mkdirSync(path.dirname(evilShimu), { recursive: true });
      fs.mkdirSync(path.join(evilRoot, 'sub'));
      // The tongue files are true copies. A search of the current directory then gets as far as the fake compiler.
      for (const f of ['c-wasm.spell', 'c-kit.spell']) fs.copyFileSync(path.join(SPELLS_DIR, f), path.join(evilSpells, f));
      fs.writeFileSync(evilShimu, `#!/bin/sh\n: > '${evilMark}'\nexit 1\n`, { mode: 0o755 });
      for (const [where, cwd] of [['./ext/spell', evilRoot], ['../ext/spell', path.join(evilRoot, 'sub')]]) {
        const r = runSpell('cwd_probe', `#! c-wasm\n${TINY_FRAME}`, {
          cwd,
          env: {
            HOME: fs.mkdtempSync(path.join(tmpDir, 'cwd_home_')),
            PATH: `${path.dirname(wrapShimu)}${path.delimiter}${process.env.PATH || ''}`,
            SPELL_ROOT: undefined,
            SHIMU_BIN: undefined,
          },
        });
        check(`fake ${where} + .deps/shimu/shimu in an untrusted current directory never runs`,
          !fs.existsSync(evilMark) && r.status === 0 && r.clean, r.line);
      }
    }

    // 6.1e The cache name covers the full C source and the compiler. The store name covers only the spell.
    {
      const src = `#! c-wasm\nint init(void) { store_put("cache_probe", "ok"); return 0; }\n${TINY_FRAME}`;
      const sha = sha256Hex(src);
      const cacheHome = fs.mkdtempSync(path.join(tmpDir, 'cache_home_'));
      const dataDir = path.join(cacheHome, '.local', 'share', 'spell');
      const cacheDir = path.join(dataDir, 'wasm_cache');
      // One run gives the calls to `shimu` and the cache files after it. `ok` includes the store identity.
      const step = (env = {}, target = '') => {
        fs.rmSync(wrapLog, { force: true });
        const r = runSpell('cache_probe', src, { target, env: { HOME: cacheHome, SHIMU_BIN: wrapShimu, ...env } });
        const calls = fs.existsSync(wrapLog) ? fs.readFileSync(wrapLog, 'utf8').trim().split('\n') : [];
        return {
          ok: r.status === 0 && r.clean && r.val('cache_probe') === 'ok',
          compiled: calls.includes('--allow'),
          idCalls: calls.filter((c) => c === '--build-id').length,
          files: fs.existsSync(cacheDir) ? fs.readdirSync(cacheDir) : [],
          stderr: String(r.stderr || ''),
          line: r.line,
        };
      };

      const cold = step();
      check('compile cache: first run compiles and saves one module that is not named after the spell',
        cold.ok && cold.compiled && cold.idCalls === 1 && cold.files.length === 1 &&
        /^[0-9a-f]{64}\.s2c99\.wasm$/.test(cold.files[0]) && !cold.files[0].startsWith(sha),
        `${JSON.stringify(cold.files)} ${cold.line}`);

      const warm = step();
      check('compile cache: second run uses the saved module',
        warm.ok && !warm.compiled && warm.idCalls === 1 && warm.files.length === 1, warm.line);

      fs.mkdirSync(path.join(dataDir, 'cas'), { recursive: true, mode: 0o700 });
      fs.writeFileSync(path.join(dataDir, 'cas', sha), src, { mode: 0o600 });
      const byHash = step({}, `/c/${sha}`);
      check('compile cache: /c/<sha256> of the same spell uses the same module and the same store identity',
        byHash.ok && !byHash.compiled && byHash.files.length === 1, byHash.line);

      const otherBuild = step({ WRAP_BUILD_ID: 'other-1' });
      check('compile cache: a different shimu build id compiles again',
        otherBuild.ok && otherBuild.compiled && otherBuild.files.length === 2, otherBuild.line);

      const noBuild = step({ WRAP_BUILD_ID: '@@SHIMU_BUILD_ID@@' });
      check('compile cache: a bad shimu build id turns the cache off',
        noBuild.ok && noBuild.compiled && noBuild.files.length === 2, noBuild.line);

      // This compiler rejects the `c99` option, as an old `shimu` does.
      const oldCompiler = step({
        WRAP_BUILD_ID: 'old-1',
        WRAP_PRELUDE: '(let ((cc cc/compile)) (set! cc/compile (fn (src o) (if (has? o "c99")' +
          ' (error "cc/compile: unknown option: c99") (cc src (assoc o "c99" true "long64" true))))))',
      });
      check('compile cache: fallback output runs but never enters the s2c99 cache',
        oldCompiler.ok && oldCompiler.compiled && oldCompiler.files.length === 2, oldCompiler.line);

      // Two changed copies of the c-wasm tongue. One has an extra function, and one stops before `se_mask`.
      const tongue = fs.readFileSync(path.join(SPELLS_DIR, 'c-wasm.spell'), 'utf8');
      const maskLine = '"int se_mask(void) {';
      const rootWith = (name, text) => {
        const dir = path.join(tmpDir, name, 'ext', 'spell', 'spells');
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'c-wasm.spell'), text);
        return path.join(tmpDir, name);
      };
      check('c-wasm.spell still ends its preamble with se_mask', tongue.split(maskLine).length === 2);

      const newTongue = step({ SPELL_ROOT: rootWith('new_tongue', tongue.replace(maskLine, `"int _cw_new(void) { return 1; }\\n"\n${maskLine}`)) });
      check('compile cache: a changed c-wasm preamble compiles again',
        newTongue.ok && newTongue.compiled && newTongue.files.length === 3, newTongue.line);

      const cutTongue = step({ SPELL_ROOT: rootWith('cut_tongue', tongue.replace(maskLine, `body\n${maskLine}`)) });
      check('a c-wasm preamble without se_mask is rejected before a compile',
        !cutTongue.ok && !cutTongue.compiled && cutTongue.files.length === 3 &&
        cutTongue.stderr.includes('failed to extract trusted c-wasm preamble'), cutTongue.line);
    }

    // 6.2 [HIGH #11] memory.fill 16 MiB loop traps WASM_TRAP_FUEL in < 100 ms under ASan
    {
      const memFillLoop = buildSimpleTestWasm([
        0x03, 0x40,                             // loop
          0x41, 0x00,                           // i32.const 0 (dst)
          0x41, ...sleb32(0x55),                // i32.const 0x55 (val)
          0x41, ...sleb32(16 * 1024 * 1024),    // i32.const 16 MiB (len)
          0xFC, 0x0B, 0x00,                     // memory.fill 0
          0x0C, 0x00,                           // br 0
        0x0B,                                   // end
        0x41, 0x00,
      ], { memPages: 256 });
      const t0 = Date.now();
      const rFill = runAsanFuzz(memFillLoop, ['--fuel', '500000']);
      const dt = Date.now() - t0;
      check('Audit-12 #11 memory.fill 16 MiB loop traps TRAP_FUEL in < 100 ms (ASan)',
        rFill.status === 2 && rFill.signal === null && !rFill.hasSanitizerErr &&
        rFill.stderr.includes('TRAP_FUEL') && dt < 100,
        `${dt} ms | ${rFill.stderr.trim().split('\n')[0]}`);

      const memCopyLoop = buildSimpleTestWasm([
        0x03, 0x40,                             // loop
          0x41, 0x00,                           // i32.const 0 (dst)
          0x41, ...sleb32(8 * 1024 * 1024),     // i32.const 8 MiB (src)
          0x41, ...sleb32(8 * 1024 * 1024),     // i32.const 8 MiB (len)
          0xFC, 0x0A, 0x00, 0x00,               // memory.copy 0 0
          0x0C, 0x00,                           // br 0
        0x0B,
        0x41, 0x00,
      ], { memPages: 256 });
      const t1 = Date.now();
      const rCopy = runAsanFuzz(memCopyLoop, ['--fuel', '200000']);
      const dt1 = Date.now() - t1;
      check('Audit-12 #11 memory.copy 8 MiB loop traps TRAP_FUEL in < 100 ms (ASan)',
        rCopy.status === 2 && rCopy.signal === null && !rCopy.hasSanitizerErr &&
        rCopy.stderr.includes('TRAP_FUEL') && dt1 < 100,
        `${dt1} ms | ${rCopy.stderr.trim().split('\n')[0]}`);
    }

    // 6.3 [HIGH #11] block; end 2,000-op straight-line & loop trap TRAP_FUEL accurately
    {
      const blockPairs = [];
      for (let i = 0; i < 1000; i++) blockPairs.push(0x02, 0x40, 0x0B); // 2,000 decoded ops
      const straightBlockWasm = buildSimpleTestWasm([...blockPairs, 0x41, 0x00]);
      const rStraight = runAsanFuzz(straightBlockWasm, ['--fuel', '2']);
      check('Audit-12 #11 straight-line 2,000-op block;end traps TRAP_FUEL with --fuel 2',
        rStraight.status === 2 && rStraight.signal === null && !rStraight.hasSanitizerErr &&
        rStraight.stderr.includes('TRAP_FUEL'),
        rStraight.stderr.trim().split('\n')[0]);

      const loopBlockWasm = buildSimpleTestWasm([0x03, 0x40, ...blockPairs, 0x0C, 0x00, 0x0B, 0x41, 0x00]);
      const rLoopBlock = runAsanFuzz(loopBlockWasm, ['--fuel', '10']);
      check('Audit-12 #11 2,000-op block;end loop traps TRAP_FUEL accurately',
        rLoopBlock.status === 2 && rLoopBlock.signal === null && !rLoopBlock.hasSanitizerErr &&
        rLoopBlock.stderr.includes('TRAP_FUEL'),
        rLoopBlock.stderr.trim().split('\n')[0]);

      const untakenIfOps = [];
      for (let i = 0; i < 600; i++) untakenIfOps.push(0x41, 0x00, 0x04, 0x40, 0x01, 0x0B); // 2,400+ ops
      const untakenIfWasm = buildSimpleTestWasm([...untakenIfOps, 0x41, 0x00]);
      const rUntakenIf = runAsanFuzz(untakenIfWasm, ['--fuel', '2']);
      check('Audit-12 #11 untaken-if fuel-tick dodge traps TRAP_FUEL accurately',
        rUntakenIf.status === 2 && rUntakenIf.signal === null && !rUntakenIf.hasSanitizerErr &&
        rUntakenIf.stderr.includes('TRAP_FUEL'),
        rUntakenIf.stderr.trim().split('\n')[0]);
    }

    // 6.4 [MEDIUM #12] start_func honors caller --fuel 100
    {
      // func 0 (start): ()->() counted loop of 500 iterations; func 1 (test): ()->i32 returning 7
      const startLoopWasm = buildSimpleTestWasm(
        [
          0x03, 0x40,               // loop
            0x20, 0x00,             // local.get 0
            0x41, 0x01,             // i32.const 1
            0x6A,                   // i32.add
            0x22, 0x00,             // local.tee 0
            0x41, ...sleb32(500),   // i32.const 500
            0x49,                   // i32.lt_u
            0x0D, 0x00,             // br_if 0
          0x0B,                     // end
        ],
        {
          retType: [],
          locals: [[0x01, 0x7f]],
          extraTypes: [[0x60, 0x00, 0x01, 0x7f]],
          extraFuncs: [{ typeIdx: 1, instrs: [0x41, 0x07] }],
          exports: [['test', 1]],
          startFunc: 0,
        }
      );
      const rStartLow = runAsanFuzz(startLoopWasm, ['--fuel', '100']);
      check('Audit-12 #12 start_func traps TRAP_FUEL under --fuel 100',
        rStartLow.status === 2 && rStartLow.signal === null && !rStartLow.hasSanitizerErr &&
        rStartLow.stderr.includes('TRAP_FUEL'),
        rStartLow.stderr.trim().split('\n')[0]);

      const rStartOk = runAsanFuzz(startLoopWasm, ['--fuel', '1000']);
      check('Audit-12 #12 start_func succeeds under --fuel 1000',
        rStartOk.status === 0 && rStartOk.signal === null && !rStartOk.hasSanitizerErr &&
        rStartOk.stdout.includes('ret=7'),
        rStartOk.stdout.trim());
    }

    // 6.5 [MEDIUM #4] frame_w() = 65536 rejected fail-closed (no 16-bit X11 wrap)
    {
      // Exports get_fb->0, fb_bytes->4194304, frame_w->65536, frame_h->1, render(i32)->0
      // 8 pages = 524288 bytes > 65536*1*4 = 262144 bytes, so ONLY the dimension cap rejects it!
      const hugeWasm = buildSimpleTestWasm(
        [0x41, 0x00], // func 0: get_fb() -> 0
        {
          memPages: 8,
          extraTypes: [[0x60, 0x01, 0x7f, 0x01, 0x7f]], // type 1: (i32)->i32
          extraFuncs: [
            { typeIdx: 0, instrs: [0x41, ...sleb32(4194304)] }, // func 1: fb_bytes()
            { typeIdx: 0, instrs: [0x41, ...sleb32(65536)] },   // func 2: frame_w() = 65536
            { typeIdx: 0, instrs: [0x41, 0x01] },               // func 3: frame_h() = 1
            { typeIdx: 1, instrs: [0x41, 0x00] },               // func 4: render(i32) -> 0
          ],
          exports: [
            ['get_fb', 0],
            ['fb_bytes', 1],
            ['frame_w', 2],
            ['frame_h', 3],
            ['render', 4],
          ],
        }
      );
      const rHuge = runAsanFuzz(hugeWasm, ['--frames', '1', '--store', path.join(tmpDir, 'huge_st.json')]);
      check('Audit-12 #4 frame_w() = 65536 rejected fail-closed (E_FRAME_DIM)',
        rHuge.status === 2 && rHuge.signal === null && !rHuge.hasSanitizerErr &&
        rHuge.stderr.includes('E_FRAME_DIM'),
        rHuge.stderr.trim().split('\n')[0]);
    }

    // 6.6 [MEDIUM #3] Unsafe data/cache dir rejected & unset HOME uses private /tmp/spell-XXXXXX
    {
      const badHome = path.join(tmpDir, 'badhome');
      const badSpellDir = path.join(badHome, '.local', 'share', 'spell');
      fs.mkdirSync(badSpellDir, { recursive: true });
      fs.chmodSync(badSpellDir, 0o777);
      const rBadDir = spawnSync(BIN_ASAN, [path.join(ROOT, 'ext', 'spell', 'spells', 'mandelbrot_hd.c.spell'), '--offline', '--headless', '--frames', '1'], {
        encoding: 'utf8',
        timeout: 8000,
        env: asanEnv({ HOME: badHome }),
      });
      check('Audit-12 #3 world-writable data/cache dir rejected with E_UNSAFE_DIR',
        rBadDir.status !== 0 && !hasSanErr(rBadDir) && rBadDir.stderr.includes('E_UNSAFE_DIR'),
        rBadDir.stderr.trim().split('\n')[0]);

      const symHome = path.join(tmpDir, 'symhome');
      const symSpellDir = path.join(symHome, '.local', 'share', 'spell');
      const symTarget = path.join(tmpDir, 'sym_target');
      fs.mkdirSync(symSpellDir, { recursive: true, mode: 0o700 });
      fs.mkdirSync(symTarget, { recursive: true, mode: 0o700 });
      fs.symlinkSync(symTarget, path.join(symSpellDir, 'wasm_cache'));
      const rSymDir = spawnSync(BIN_ASAN, [path.join(ROOT, 'ext', 'spell', 'spells', 'mandelbrot_hd.c.spell'), '--offline', '--headless', '--frames', '1'], {
        encoding: 'utf8',
        timeout: 8000,
        env: asanEnv({ HOME: symHome }),
      });
      check('Audit-12 #3 symlinked wasm_cache dir rejected with E_UNSAFE_DIR',
        rSymDir.status !== 0 && !hasSanErr(rSymDir) && rSymDir.stderr.includes('E_UNSAFE_DIR'),
        rSymDir.stderr.trim().split('\n')[0]);

      const noHomeEnv = asanEnv();
      delete noHomeEnv.HOME;
      const beforeTmpLocal = fs.existsSync('/tmp/.local/share/spell');
      const rNoHome = spawnSync(BIN_ASAN, [manWasm, '--offline', '--headless', '--frames', '1'], {
        encoding: 'utf8',
        timeout: 15000,
        env: noHomeEnv,
      });
      const afterTmpLocal = fs.existsSync('/tmp/.local/share/spell');
      check('Audit-12 #3 unset HOME uses private mkdtemp dir (never /tmp/.local/share/spell)',
        rNoHome.status === 0 && !hasSanErr(rNoHome) && (beforeTmpLocal || !afterTmpLocal),
        rNoHome.stdout.trim());
    }

    // 6.7 [LOW #6] store.json nested object/number values preserve surrounding string keys & reject ctrl-byte keys
    {
      const nestedStorePath = path.join(tmpDir, 'nested_store.json');
      const fixedId = '0123456789abcdef'.repeat(4);
      fs.writeFileSync(nestedStorePath, JSON.stringify({
        __id_pub: fixedId,
        [`app:${alqSha}:before_key`]: 'keep_before',
        nested_obj: { a: 1, b: 'comma,brace}inside', deep: [1, 2, { z: true }] },
        num_val: 12345,
        null_val: null,
        [`app:${alqSha}:after_key`]: 'keep_after',
      }, null, 2), { mode: 0o600 });

      const rNested = spawnSync(BIN_ASAN, [alqWasm, '--offline', '--headless', '--size', '640x400', '--frames', '45', '--keys', '123fdb', '--store', nestedStorePath], {
        encoding: 'utf8',
        timeout: 30000,
        env: asanEnv(),
      });
      const outJson = JSON.parse(fs.readFileSync(nestedStorePath, 'utf8'));
      check('Audit-12 #6 store.json with nested object/number preserves surrounding string keys intact',
        rNested.status === 0 && !hasSanErr(rNested) &&
        outJson.__id_pub === fixedId &&
        outJson[`app:${alqSha}:before_key`] === 'keep_before' &&
        outJson[`app:${alqSha}:after_key`] === 'keep_after' &&
        String(outJson[`app:${alqSha}:alq_shelf`] || '').includes('Crimson Quarantine'),
        `before=${outJson[`app:${alqSha}:before_key`]} after=${outJson[`app:${alqSha}:after_key`]}`);

      // Verify store_app_put rejects keys containing control bytes (< 0x20 || 0x7F)
      const ctrlSpell = path.join(tmpDir, 'ctrl_store.spell');
      const ctrlStorePath = path.join(tmpDir, 'ctrl_store.json');
      const ctrlHome = path.join(tmpDir, 'ctrl_home');
      fs.mkdirSync(ctrlHome, { recursive: true });
      fs.writeFileSync(ctrlSpell, [
        '#! c-wasm',
        'int frame_w(void) { return 64; }',
        'int frame_h(void) { return 64; }',
        'int init(void) {',
        '  char bad1[8]; bad1[0]=98; bad1[1]=1; bad1[2]=107; bad1[3]=0;',
        '  char bad2[8]; bad2[0]=100; bad2[1]=127; bad2[2]=107; bad2[3]=0;',
        '  store_put("good_key", "ok_val");',
        '  store_put(bad1, "nope1");',
        '  store_put(bad2, "nope2");',
        '  return 0;',
        '}',
        'int render(int t) { return t; }',
      ].join('\n'));
      const rCtrl = spawnSync(BIN_ASAN, [ctrlSpell, '--offline', '--headless', '--frames', '2', '--store', ctrlStorePath], {
        encoding: 'utf8',
        timeout: 20000,
        env: asanEnv({ HOME: ctrlHome }),
      });
      const ctrlJson = fs.existsSync(ctrlStorePath) ? JSON.parse(fs.readFileSync(ctrlStorePath, 'utf8')) : {};
      const ctrlKeys = Object.keys(ctrlJson);
      check('Audit-12 #6 store_app_put rejects keys with control bytes (< 0x20 || 0x7F)',
        rCtrl.status === 0 && !hasSanErr(rCtrl) &&
        ctrlKeys.some((k) => k.endsWith(':good_key') && ctrlJson[k] === 'ok_val') &&
        !ctrlKeys.some((k) => k.endsWith(':bk') || k.endsWith(':dk') || k.includes('\x01') || k.includes('\x7f')),
        `keys=${JSON.stringify(ctrlKeys)}`);
    }

    // 6.8 [MEDIUM #5] HTTP framing smuggling rejection & WS PING flood cap
    {
      // Raw TCP server returning ambiguous Transfer-Encoding: chunked + Content-Length
      const smuggleSha = 'b'.repeat(64);
      let reqMode = 'dual';
      const rawTcp = net.createServer((sock) => {
        sock.once('data', () => {
          if (reqMode === 'dual') {
            sock.end(
              'HTTP/1.1 200 OK\r\n' +
              'Transfer-Encoding: chunked\r\n' +
              'Content-Length: 5\r\n' +
              'Connection: close\r\n\r\n' +
              '5\r\nhello\r\n0\r\n\r\n'
            );
          } else {
            sock.end(
              'HTTP/1.1 200 OK\r\n' +
              'Content-Length: 10abc\r\n' +
              'Connection: close\r\n\r\n' +
              '0123456789'
            );
          }
        });
      });
      await new Promise((r) => rawTcp.listen(0, '127.0.0.1', r));
      try {
        const sPort = rawTcp.address().port;
        const fHome = path.join(tmpDir, 'http_frame_home');
        fs.mkdirSync(fHome, { recursive: true });
        const runHttpCheck = (args) => new Promise((resolve) => {
          const ch = spawn(BIN_ASAN, args, {
            stdio: ['ignore', 'pipe', 'pipe'],
            env: asanEnv({ HOME: fHome }),
          });
          let out = '', err = '';
          ch.stdout.on('data', (d) => { out += d.toString('utf8'); });
          ch.stderr.on('data', (d) => { err += d.toString('utf8'); });
          ch.on('close', (code) => resolve({ status: code, stdout: out, stderr: err }));
        });
        reqMode = 'dual';
        const rDual = await runHttpCheck([`/c/${smuggleSha}`, '--remote', `http://127.0.0.1:${sPort}`, '--headless', '--frames', '1']);
        check('Audit-12 #5 dual Transfer-Encoding + Content-Length rejected fail-closed',
          rDual.status !== 0 && !hasSanErr(rDual) && rDual.stderr.includes('ambiguous HTTP framing'),
          rDual.stderr.trim());

        reqMode = 'badcl';
        const rBadCl = await runHttpCheck([`/c/${smuggleSha}`, '--remote', `http://127.0.0.1:${sPort}`, '--headless', '--frames', '1']);
        check('Audit-12 #5 malformed Content-Length (10abc) rejected fail-closed',
          rBadCl.status !== 0 && !hasSanErr(rBadCl) && rBadCl.stderr.includes('malformed Content-Length'),
          rBadCl.stderr.trim());

        const rBadUrl = await runHttpCheck([`/c/${smuggleSha}`, '--remote', `http://127.0.0.1:${sPort}/a b#frag`, '--headless', '--frames', '1']);
        check('Audit-12 #5 URL containing space or # fragment rejected fail-closed',
          rBadUrl.status !== 0 && !hasSanErr(rBadUrl),
          rBadUrl.stderr.trim());
      } finally {
        rawTcp.close();
      }

      // [HIGH #2] IP-literal TLS verification fails closed on untrusted self-signed cert
      {
        const keyPath = path.join(tmpDir, 'tls_key.pem');
        const certPath = path.join(tmpDir, 'tls_cert.pem');
        execFileSync('openssl', [
          'req', '-x509', '-newkey', 'rsa:2048', '-keyout', keyPath, '-out', certPath,
          '-days', '1', '-nodes', '-subj', '/CN=127.0.0.1',
        ], { stdio: 'pipe' });
        const tlsSrv = tls.createServer({
          key: fs.readFileSync(keyPath),
          cert: fs.readFileSync(certPath),
        }, (sock) => {
          sock.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok');
        });
        await new Promise((r) => tlsSrv.listen(0, '127.0.0.1', r));
        try {
          const tPort = tlsSrv.address().port;
          const tlsHome = path.join(tmpDir, 'tls_home');
          fs.mkdirSync(tlsHome, { recursive: true });
          const rTls = await new Promise((resolve) => {
            const ch = spawn(BIN_ASAN, [`/c/${'c'.repeat(64)}`, '--remote', `https://127.0.0.1:${tPort}`, '--headless', '--frames', '1'], {
              stdio: ['ignore', 'pipe', 'pipe'],
              env: asanEnv({ HOME: tlsHome }),
            });
            let out = '', err = '';
            ch.stdout.on('data', (d) => { out += d.toString('utf8'); });
            ch.stderr.on('data', (d) => { err += d.toString('utf8'); });
            ch.on('close', (code) => resolve({ status: code, stdout: out, stderr: err }));
          });
          check('Audit-12 #2 HTTPS IP-literal untrusted cert fails closed during TLS verify',
            rTls.status !== 0 && !hasSanErr(rTls) && rTls.stderr.includes('TLS handshake failed'),
            rTls.stderr.trim());
        } finally {
          tlsSrv.close();
        }
      }

      // WS illegal fragmented PING (fin=0) closes connection cleanly per RFC 6455 §5.5
      {
        const badCtrlSrv = http.createServer((req, res) => { res.writeHead(404); res.end(); });
        badCtrlSrv.on('upgrade', (req, socket) => {
          const key = req.headers['sec-websocket-key'];
          const accept = crypto.createHash('sha1').update(String(key) + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
          socket.write(
            'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
            `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
          );
          // fin=0, opcode=0x09 (PING), len=2 ("hi") -> MUST fail RFC 6455 control frame check
          socket.write(Buffer.from([0x09, 0x02, 0x68, 0x69]));
        });
        await new Promise((r) => badCtrlSrv.listen(0, '127.0.0.1', r));
        try {
          const bPort = badCtrlSrv.address().port;
          const rBadCtrl = await new Promise((resolve) => {
            const ch = spawn(BIN_ASAN, [alqWasm, '--ws', `ws://127.0.0.1:${bPort}/ws`, '--headless', '--size', '640x400', '--frames', '3', '--store', path.join(tmpDir, 'badctrl_st.json')], {
              stdio: ['ignore', 'pipe', 'pipe'],
              env: asanEnv(),
            });
            let out = '', err = '';
            ch.stdout.on('data', (d) => { out += d.toString('utf8'); });
            ch.stderr.on('data', (d) => { err += d.toString('utf8'); });
            ch.on('close', (code) => resolve({ status: code, stdout: out, stderr: err }));
          });
          check('Audit-12 #5 fragmented WS PING (fin=0) closes socket cleanly (ws=off)',
            rBadCtrl.status === 0 && !hasSanErr(rBadCtrl) && rBadCtrl.stdout.includes('ws=off'),
            rBadCtrl.stdout.trim());
        } finally {
          badCtrlSrv.close();
        }
      }

      // WS PING flood: 200 back-to-back PING frames + 1 ALQ1 text message
      let floodPongs = 0;
      const floodSrv = http.createServer((req, res) => { res.writeHead(404); res.end(); });
      floodSrv.on('upgrade', (req, socket) => {
        const key = req.headers['sec-websocket-key'];
        const accept = crypto.createHash('sha1').update(String(key) + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
        socket.write(
          'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
        );
        const pings = [];
        for (let i = 0; i < 200; i++) pings.push(wsMakeServerFrame(0x09, Buffer.from(`p${i}`)));
        pings.push(wsMakeServerFrame(0x01, Buffer.from(JSON.stringify({
          type: 'chan',
          topic: `app:${alqSha}`,
          msg: 'ALQ1|flood1|1|38c8ff|42|64|330|495|0042|Flood-OK',
        }))));
        socket.write(Buffer.concat(pings));
        let rx = Buffer.alloc(0);
        socket.on('data', (chunk) => {
          rx = Buffer.concat([rx, chunk]);
          while (rx.length >= 2) {
            const opcode = rx[0] & 0x0f;
            const masked = (rx[1] & 0x80) !== 0;
            let plen = rx[1] & 0x7f;
            let off = 2;
            if (plen === 126) { if (rx.length < 4) break; plen = rx.readUInt16BE(2); off = 4; }
            const total = off + (masked ? 4 : 0) + plen;
            if (rx.length < total) break;
            rx = rx.subarray(total);
            if (opcode === 0x0a) floodPongs++;
          }
        });
      });
      await new Promise((r) => floodSrv.listen(0, '127.0.0.1', r));
      try {
        const fPort = floodSrv.address().port;
        const t0 = Date.now();
        const rFlood = await new Promise((resolve) => {
          const ch = spawn(BIN_ASAN, [alqWasm, '--ws', `ws://127.0.0.1:${fPort}/ws`, '--headless', '--size', '640x400', '--frames', '5', '--store', path.join(tmpDir, 'flood_st.json')], {
            stdio: ['ignore', 'pipe', 'pipe'],
            env: asanEnv(),
          });
          let out = '', err = '';
          ch.stdout.on('data', (d) => { out += d.toString('utf8'); });
          ch.stderr.on('data', (d) => { err += d.toString('utf8'); });
          ch.on('close', (code) => resolve({ status: code, stdout: out, stderr: err }));
        });
        const elapsed = Date.now() - t0;
        check('Audit-12 #5 WS 200-PING flood capped (pongs <= 8) without stalling & delivers ALQ1',
          rFlood.status === 0 && !hasSanErr(rFlood) &&
          /chan_rx=([1-9]\d*)/.test(rFlood.stdout) && floodPongs >= 1 && floodPongs <= 8 && elapsed < 5000,
          `pongs=${floodPongs} elapsed=${elapsed}ms ${rFlood.stdout.trim()}`);
      } finally {
        floodSrv.close();
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(`\nnative/test_native.mjs: PASSED=${PASS} FAILED=${FAIL}`);
  if (FAIL > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
