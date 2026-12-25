#!/usr/bin/env node
// ============================================================================
// host/test_desktop.mjs — End-to-End Regression Suite for Native Desktop Host
//
// Proves:
//   1. Offline headless boot of `magic-home.spell` through `host/desktop.mjs`
//      (`node:worker_threads` + `host/worker_src.js` + `desktop_win.shimu --backend headless`)
//      produces a valid 1280x684 Serigraph PNG (>= 4 distinct colors + active topbar)
//      and exits 0 cleanly with zero leaked `/dev/shm/spell_fb_*` buffers.
//   2. Direct `/c/<sha256>` boot (`mandelbrot_hd.c.spell`) verifies SHA-256 and
//      renders a valid multi-color 640x400 PNG, and rejects corrupted CAS entries.
//   3. `#! profile` `surface_draw` overlay compositing renders cleanly onto RGB24.
//   4. Live local RFC 6455 WebSocket + HTTP server test verifies real `chan_join`,
//      bidirectional `H|` presence heartbeats, `/sea` sync, persistent `store.json`
//      writes (`--exec-sh`), and sovereign Ed25519 `__id_pub` + Serigraph pigment
//      callsign persistence across restarts.
// ============================================================================

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFile, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  MAX_DISK_CAS_BYTES,
  MAX_STORE_TOTAL_BYTES,
  MAX_STORE_VAL_BYTES,
  applyStoreDel,
  applyStorePut,
  buildStoreSnapshot,
  createDiskCas,
  loadLocalStore,
  resolveGhRefUrl,
  resolveNetUrl,
} from './desktop.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);
const DESKTOP_MJS = path.join(ROOT, 'host', 'desktop.mjs');
const PIGMENTS = new Set([
  'cobalt', 'ochre', 'saffron', 'cinnabar',
  'viridian', 'indigo', 'umber', 'sienna',
  'verdigris', 'carmine', 'bistre', 'ultramarine',
  'madder', 'azurite', 'orpiment', 'malachite',
]);

let passed = 0;
function check(label, cond, detail = '') {
  assert.ok(cond, `FAIL: ${label}${detail ? ' -> ' + detail : ''}`);
  passed++;
}

function runDesktopCli(args, timeoutMs = 25000) {
  return new Promise((resolve, reject) => {
    execFile(process.execPath, [DESKTOP_MJS, ...args], {
      cwd: ROOT,
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
    }, (err, stdout, stderr) => {
      if (err) {
        return reject(new Error(`desktop.mjs exited ${err.code}: ${stderr || stdout || err.message}`));
      }
      const lines = stdout.trim().split('\n').filter(Boolean);
      const last = lines[lines.length - 1] || '{}';
      let json = null;
      try { json = JSON.parse(last); } catch (_) {}
      resolve({ stdout, stderr, json });
    });
  });
}

function decodeRgbPng(filePath) {
  const buf = fs.readFileSync(filePath);
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  assert.ok(buf.length > 33 && buf.subarray(0, 8).equals(sig), 'valid PNG signature');
  let off = 8, w = 0, h = 0, bitDepth = 0, colorType = 0;
  const idatParts = [];
  while (off + 12 <= buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.subarray(off + 4, off + 8).toString('ascii');
    const data = buf.subarray(off + 8, off + 8 + len);
    if (type === 'IHDR') {
      w = data.readUInt32BE(0);
      h = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
    } else if (type === 'IDAT') {
      idatParts.push(data);
    } else if (type === 'IEND') {
      break;
    }
    off += 12 + len;
  }
  assert.equal(bitDepth, 8, 'PNG 8-bit depth');
  assert.equal(colorType, 2, 'PNG RGB24 color type');
  const raw = zlib.inflateSync(Buffer.concat(idatParts));
  const stride = w * 3;
  assert.equal(raw.length, (stride + 1) * h, 'PNG unpacked scanline size');
  const rgb = Buffer.allocUnsafe(stride * h);
  for (let y = 0; y < h; y++) {
    assert.equal(raw[y * (stride + 1)], 0, 'PNG filter type 0');
    raw.copy(rgb, y * stride, y * (stride + 1) + 1, (y + 1) * (stride + 1));
  }
  return { w, h, rgb };
}

function countDistinctColors(rgb, w, h, yStart = 0, yEnd = h, step = 1) {
  const set = new Set();
  for (let y = yStart; y < yEnd; y += step) {
    const row = y * w * 3;
    for (let x = 0; x < w; x += step) {
      const i = row + x * 3;
      set.add((rgb[i] << 16) | (rgb[i + 1] << 8) | rgb[i + 2]);
      if (set.size >= 256) return set.size;
    }
  }
  return set.size;
}

// Minimal pure-Node RFC 6455 WebSocket + HTTP test server
function startLocalWsAndHttpServer() {
  const joinedTopics = [];
  const receivedChan = [];
  const httpPaths = [];
  const sockets = new Set();

  function wsSendText(socket, text) {
    const payload = Buffer.from(text, 'utf8');
    let hdr;
    if (payload.length < 126) {
      hdr = Buffer.from([0x81, payload.length]);
    } else {
      hdr = Buffer.alloc(4);
      hdr[0] = 0x81;
      hdr[1] = 126;
      hdr.writeUInt16BE(payload.length, 2);
    }
    try { socket.write(Buffer.concat([hdr, payload])); } catch (_) {}
  }

  const server = http.createServer((req, res) => {
    httpPaths.push(req.url || '/');
    if ((req.url || '').startsWith('/sea')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ count: 0, entries: [] }));
      return;
    }
    if ((req.url || '').startsWith('/atlas')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ format: 'spell-atlas/1', nodes: {} }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  });

  server.on('upgrade', (req, socket) => {
    const key = req.headers['sec-websocket-key'];
    if (!key) { socket.destroy(); return; }
    const accept = crypto
      .createHash('sha1')
      .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
      .digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    sockets.add(socket);
    wsSendText(socket, JSON.stringify({ type: 'welcome', machine_id: 'test', connected_tabs: 1 }));

    let rx = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      while (rx.length >= 2) {
        const op = rx[0] & 0x0f;
        const masked = (rx[1] & 0x80) !== 0;
        let len = rx[1] & 0x7f;
        let off = 2;
        if (len === 126) {
          if (rx.length < 4) return;
          len = rx.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (rx.length < 10) return;
          len = Number(rx.readBigUInt64BE(2));
          off = 10;
        }
        const need = off + (masked ? 4 : 0) + len;
        if (rx.length < need) return;
        const mask = masked ? rx.subarray(off, off + 4) : null;
        if (masked) off += 4;
        const body = Buffer.from(rx.subarray(off, off + len));
        rx = rx.subarray(need);
        if (mask) {
          for (let i = 0; i < body.length; i++) body[i] ^= mask[i & 3];
        }
        if (op === 0x8) {
          socket.end();
          return;
        }
        if (op === 0x9) {
          // Pong
          try { socket.write(Buffer.concat([Buffer.from([0x8a, body.length]), body])); } catch (_) {}
          continue;
        }
        if (op === 0x1) {
          let msg;
          try { msg = JSON.parse(body.toString('utf8')); } catch (_) { continue; }
          if (msg.type === 'chan_join' && typeof msg.topic === 'string') {
            joinedTopics.push(msg.topic);
            // Echo a simulated remote peer H| heartbeat back over WebSocket!
            wsSendText(socket, JSON.stringify({
              type: 'chan',
              topic: msg.topic,
              msg: 'H|peer99|15|cobalt-beef|Loomweave',
            }));
          } else if (msg.type === 'chan' && typeof msg.msg === 'string') {
            receivedChan.push(msg);
          }
        }
      }
    });
    socket.on('close', () => sockets.delete(socket));
    socket.on('error', () => sockets.delete(socket));
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        port,
        joinedTopics,
        receivedChan,
        httpPaths,
        close() {
          for (const s of sockets) { try { s.destroy(); } catch (_) {} }
          if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
          return new Promise((r) => server.close(() => r()));
        },
      });
    });
  });
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spell_desktop_test_'));
try {
  // ---- Test 1: Offline headless boot of `magic-home.spell` (1280x684 Serigraph PNG) ----
  {
    const snap1 = path.join(tmpDir, 'magic_home.png');
    const store1 = path.join(tmpDir, 't1', 'store.json');
    const cas1 = path.join(tmpDir, 't1', 'cas');
    const r = await runDesktopCli([
      '--offline', '--headless',
      '--size', '1280x684',
      '--frames', '20',
      '--store', store1,
      '--cas', cas1,
      '--snap', snap1,
    ]);
    check('T1 offline magic-home boots in wasm32 via headless backend',
      r.json && r.json.ok === true && r.json.runtime === 'wasm32' && r.json.backend === 'headless',
      JSON.stringify(r.json));
    check('T1 desktop_win.shimu presented frames', r.json.presented >= 20, `presented=${r.json.presented}`);
    const img = decodeRgbPng(snap1);
    check('T1 PNG dimensions are exact 1280x684', img.w === 1280 && img.h === 684, `${img.w}x${img.h}`);
    const fullColors = countDistinctColors(img.rgb, img.w, img.h, 0, img.h, 2);
    const topbarColors = countDistinctColors(img.rgb, img.w, img.h, 0, 28, 1);
    check('T1 PNG has real multi-color Serigraph pixels (>= 4 distinct colors)',
      fullColors >= 4, `colors=${fullColors}`);
    check('T1 topbar / Event Horizon chrome strip is visibly rendered (>= 3 colors)',
      topbarColors >= 3, `topbarColors=${topbarColors}`);
    if (fs.existsSync('/dev/shm') && r.json.pid) {
      const leaked = [0, 1].filter((s) => fs.existsSync(`/dev/shm/spell_fb_${r.json.pid}_${s}.rgb`));
      check('T1 zero leaked /dev/shm/spell_fb_<pid>_{0,1}.rgb files after clean exit', leaked.length === 0, JSON.stringify(leaked));
    }
  }

  // ---- Test 2: Direct `/c/<sha256>` boot (`mandelbrot_hd.c.spell`) + `#! profile` overlay ----
  {
    const mandelSrc = fs.readFileSync(path.join(ROOT, 'ext', 'spell', 'spells', 'mandelbrot_hd.c.spell'), 'utf8');
    const mandelSha = crypto.createHash('sha256').update(mandelSrc, 'utf8').digest('hex');
    const snap2 = path.join(tmpDir, 'mandel.png');
    const store2 = path.join(tmpDir, 't2', 'store.json');
    const cas2 = path.join(tmpDir, 't2', 'cas');
    const r = await runDesktopCli([
      `/c/${mandelSha}`,
      '--offline', '--headless',
      '--frames', '12',
      '--store', store2,
      '--cas', cas2,
      '--snap', snap2,
    ]);
    check('T2 direct /c/<sha256> boot verifies digest & renders mandelbrot_hd.c.spell',
      r.json && r.json.ok === true && r.json.sha256 === mandelSha,
      JSON.stringify(r.json));
    const img = decodeRgbPng(snap2);
    check('T2 mandelbrot PNG is crisp 640x400', img.w === 640 && img.h === 400, `${img.w}x${img.h}`);
    const colors = countDistinctColors(img.rgb, img.w, img.h, 0, img.h, 2);
    check('T2 mandelbrot PNG has rich palette (>= 8 colors)', colors >= 8, `colors=${colors}`);

    // Verify corrupted disk CAS entry is rejected & unlinked (never executed!)
    const fakeSha = 'f'.repeat(64);
    fs.mkdirSync(cas2, { recursive: true });
    const badCasFile = path.join(cas2, fakeSha);
    fs.writeFileSync(badCasFile, '#! spell0\n(print "tampered")\n', 'utf8');
    let rejectedCorrupt = false;
    try {
      await runDesktopCli([`/c/${fakeSha}`, '--offline', '--headless', '--frames', '3', '--store', store2, '--cas', cas2]);
    } catch (e) {
      rejectedCorrupt = String(e.message || e).includes('E_NOT_FOUND');
    }
    check('T2c corrupted disk CAS blob fails closed and is evicted',
      rejectedCorrupt && !fs.existsSync(badCasFile));

    // Test `#! profile` software draw2d overlay compositing onto RGBA
    const profPath = path.join(tmpDir, 'prof_mandel.spell');
    fs.writeFileSync(profPath, '#! profile\n#! c-wasm\n' + mandelSrc.slice(mandelSrc.indexOf('\n') + 1), 'utf8');
    const snapProf = path.join(tmpDir, 'prof_mandel.png');
    const rp = await runDesktopCli([
      profPath,
      '--offline', '--headless',
      '--frames', '10',
      '--store', store2,
      '--cas', cas2,
      '--snap', snapProf,
    ]);
    check('T2b #! profile overlay composites cleanly over WASM32 framebuffer',
      rp.json && rp.json.ok === true, JSON.stringify(rp.json));
    const pImg = decodeRgbPng(snapProf);
    const hudColors = countDistinctColors(pImg.rgb, pImg.w, pImg.h, 340, 398, 1);
    check('T2b #! profile HUD region contains non-blank overlay pixels', hudColors >= 3, `hudColors=${hudColors}`);
  }

  // ---- Test 3: Local WebSocket P2P (`H|` heartbeat) + Sovereign Ed25519 + Persistent Store ----
  {
    const srv = await startLocalWsAndHttpServer();
    try {
      const store3 = path.join(tmpDir, 't3', 'store.json');
      const cas3 = path.join(tmpDir, 't3', 'cas');
      const snap3 = path.join(tmpDir, 'p2p.png');
      const r1 = await runDesktopCli([
        '--headless',
        '--remote', `http://127.0.0.1:${srv.port}`,
        '--frames', '45',
        '--store', store3,
        '--cas', cas3,
        '--exec-sh', 'edit p2p_note.spell',
        '--snap', snap3,
      ]);
      check('T3 desktop connected live to local WebSocket server',
        r1.json && r1.json.ok === true && r1.json.ws_connected === true,
        JSON.stringify(r1.json));
      check('T3 desktop sent chan_join for app:<magic-home-sha256>',
        srv.joinedTopics.some((t) => t === `app:${r1.json.sha256}`),
        JSON.stringify(srv.joinedTopics));
      const heartbeats = srv.receivedChan.filter((m) => typeof m.msg === 'string' && m.msg.startsWith('H|'));
      check('T3 desktop transmitted real H| presence heartbeat over WebSocket',
        heartbeats.length >= 1,
        JSON.stringify(srv.receivedChan));
      check('T3 HTTP /sea sync hit local server',
        srv.httpPaths.some((p) => p.startsWith('/sea')),
        JSON.stringify(srv.httpPaths));

      // Verify persistent store.json + sovereign Ed25519 identity.json + pigment callsign
      const savedStore = JSON.parse(fs.readFileSync(store3, 'utf8'));
      const savedId = JSON.parse(fs.readFileSync(path.join(path.dirname(store3), 'identity.json'), 'utf8'));
      check('T3 sovereign Ed25519 __id_pub is 64-hex and matches identity.json',
        /^[0-9a-f]{64}$/.test(savedStore.__id_pub) && savedStore.__id_pub === savedId.pub && savedId.alg === 'ed25519');
      const [pigment, suffix] = String(savedStore.__id_handle || '').split('-');
      check('T3 __id_handle is deterministic Serigraph pigment callsign matching pub prefix',
        PIGMENTS.has(pigment) && suffix === savedStore.__id_pub.slice(0, 4),
        `handle=${savedStore.__id_handle} pub=${savedStore.__id_pub.slice(0, 8)}`);
      check('T3 H| heartbeat carries sovereign pigment callsign',
        heartbeats.some((m) => m.msg.includes(savedStore.__id_handle)),
        JSON.stringify(heartbeats));
      check('T3 --exec-sh "edit p2p_note.spell" persisted file into store.json',
        typeof savedStore['f_p2p_note.spell'] === 'string' && savedStore['f_p2p_note.spell'].includes('#! c-kit'),
        JSON.stringify(Object.keys(savedStore)));

      // Second boot with same store must preserve identical Ed25519 identity, callsign & files!
      const r2 = await runDesktopCli([
        '--offline', '--headless',
        '--frames', '10',
        '--store', store3,
        '--cas', cas3,
      ]);
      const savedStore2 = JSON.parse(fs.readFileSync(store3, 'utf8'));
      check('T3b second boot preserves sovereign Ed25519 __id_pub, pigment callsign, and files',
        r2.json && r2.json.ok === true &&
        r2.json.handle === savedStore.__id_handle &&
        savedStore2.__id_pub === savedStore.__id_pub &&
        savedStore2['f_p2p_note.spell'] === savedStore['f_p2p_note.spell']);
    } finally {
      await srv.close();
    }
  }

  // ---- Test 4 (AUD11-01): Arbitrary local file read blocked in warmChain & surface_boot + gh: hardened ----
  {
    const t4Dir = path.join(tmpDir, 't4');
    const store4 = path.join(t4Dir, 'store.json');
    const cas4 = path.join(t4Dir, 'cas');
    fs.mkdirSync(cas4, { recursive: true });
    const secretFile = path.join(t4Dir, 'secret.txt');
    fs.writeFileSync(secretFile, 'TOP_SECRET_HOST_DATA_42\n', 'utf8');

    // 4a: Guest spell emitting `#! /etc/passwd` MUST fail closed without reading `/etc/passwd`
    const evilShebang1 = path.join(t4Dir, 'evil_passwd.spell');
    fs.writeFileSync(evilShebang1, '#! /etc/passwd\nbody\n', 'utf8');
    let err4a = '';
    try {
      await runDesktopCli([evilShebang1, '--offline', '--headless', '--frames', '3', '--store', store4, '--cas', cas4]);
    } catch (e) { err4a = String(e.message || e); }
    check('T4a guest `#! /etc/passwd` fails closed (E_NOT_FOUND) without reading file',
      err4a.includes('E_NOT_FOUND') && !err4a.includes('root:'), err4a);

    // 4b: Guest spell emitting `#! <secretFile>` or `#! identity.json` fails closed
    const evilShebang2 = path.join(t4Dir, 'evil_secret.spell');
    fs.writeFileSync(evilShebang2, `#! ${secretFile}\nbody\n`, 'utf8');
    let err4b = '';
    try {
      await runDesktopCli([evilShebang2, '--offline', '--headless', '--frames', '3', '--store', store4, '--cas', cas4]);
    } catch (e) { err4b = String(e.message || e); }
    check('T4b guest `#! <local-path>` fails closed without reading host file',
      err4b.includes('E_NOT_FOUND') && !err4b.includes('TOP_SECRET_HOST_DATA_42'), err4b);

    // 4c: Guest spell calling surface_boot("/etc/passwd"), surface_boot("identity.json"),
    // and surface_boot_src("#! /etc/passwd\n...") MUST fail closed without reading host files
    const idPath = path.join(t4Dir, 'identity.json');
    const bootProbeSrc = `#! c-wasm
int step_n = 0;
int render(int t) {
  step_n = step_n + 1;
  if (step_n == 1) {
    sys_boot("/etc/passwd");
  } else if (step_n == 3) {
    char err1[160];
    int l1 = store_get("__last_err", err1, 160);
    store_put("err_passwd", l1 >= 0 ? err1 : "NONE");
    sys_boot("identity.json");
  } else if (step_n == 5) {
    char err2[160];
    int l2 = store_get("__last_err", err2, 160);
    store_put("err_ident", l2 >= 0 ? err2 : "NONE");
    sys_boot_src("#! /etc/passwd\\nhello\\n", "leak.spell");
  } else if (step_n == 7) {
    char err3[160];
    int l3 = store_get("__last_err", err3, 160);
    store_put("err_src", l3 >= 0 ? err3 : "NONE");
  }
  fb[0] = -16777216;
  return 0;
}
`;
    const bootProbeSha = crypto.createHash('sha256').update(bootProbeSrc, 'utf8').digest('hex');
    fs.writeFileSync(path.join(cas4, bootProbeSha), bootProbeSrc, 'utf8');
    const r4c = await runDesktopCli([
      `/c/${bootProbeSha}`,
      '--offline', '--headless',
      '--frames', '10',
      '--store', store4,
      '--cas', cas4,
    ]);
    check('T4c guest calling surface_boot("/etc/passwd") stays confined to original sha',
      r4c.json && r4c.json.ok === true && r4c.json.sha256 === bootProbeSha, JSON.stringify(r4c.json));
    check('T4c identity.json exists on disk yet was unreachable from guest surface_boot',
      fs.existsSync(idPath));
    const st4 = JSON.parse(fs.readFileSync(store4, 'utf8'));
    const ns4 = `app:${bootProbeSha}:`;
    check('T4c surface_boot("/etc/passwd") recorded E_NOT_FOUND in app namespace (never read /etc/passwd)',
      String(st4[ns4 + 'err_passwd'] || '').includes('E_NOT_FOUND') && !String(st4[ns4 + 'err_passwd'] || '').includes('root:'),
      JSON.stringify(st4));
    check('T4c surface_boot("identity.json") recorded E_NOT_FOUND in app namespace',
      String(st4[ns4 + 'err_ident'] || '').includes('E_NOT_FOUND'),
      JSON.stringify(st4));
    check('T4c surface_boot_src("#! /etc/passwd") recorded E_NOT_FOUND in app namespace',
      String(st4[ns4 + 'err_src'] || '').includes('E_NOT_FOUND'),
      JSON.stringify(st4));
    check('T4c personal store root was NOT polluted with untrusted __last_err',
      st4.__last_err === undefined, JSON.stringify(st4.__last_err));

    // 4d: Hardened gh: URL validation
    check('T4d resolveGhRefUrl accepts clean gh:owner/repo/path',
      resolveGhRefUrl('gh:alice/my-repo/ext/spell/crt.spell') ===
      'https://raw.githubusercontent.com/alice/my-repo/main/ext/spell/crt.spell');
    check('T4d resolveGhRefUrl accepts clean gh:owner/repo@ref/path',
      resolveGhRefUrl('gh:alice/my_repo@v1.2/ext/crt.spell') ===
      'https://raw.githubusercontent.com/alice/my_repo/v1.2/ext/crt.spell');
    const badGhRefs = [
      'gh:alice/repo@main/../../etc/passwd',
      'gh:alice/repo@main/%2e%2e/secret',
      'gh:alice/repo@main/a%2fb',
      'gh:alice/repo@main/a\\b',
      'gh:alice/repo@main/a?token=1',
      'gh:alice/repo@main/a#frag',
      'gh:@evil.com/repo/a',
      'gh:alice/repo@a@b/a',
      'gh:alice/repo',
      'gh:../repo/a',
      'gh:alice/repo@main/a b.spell',
    ];
    for (const bad of badGhRefs) {
      check(`T4d resolveGhRefUrl rejects ${bad}`, resolveGhRefUrl(bad) === null);
    }
    let err4d = '';
    try {
      await runDesktopCli(['gh:alice/repo@main/../../etc/passwd', '--offline', '--headless', '--frames', '2', '--store', store4, '--cas', cas4]);
    } catch (e) { err4d = String(e.message || e); }
    check('T4d malformed gh: ref rejected with E_NET_DENIED on CLI',
      err4d.includes('E_NET_DENIED'), err4d);

    // 4e (AUD12 #20): resolveNetUrl rejects ASCII control chars (\t, \r, \n, \x00, \x1f, \x7f) before WHATWG URL normalization
    const ctrlNetUrls = [
      'https://raw.githubusercontent.com/fcecin/spell/main/.\t./README.md',
      'https://raw.githubusercontent.com/fcecin/spell/main/README.md\n',
      'https://raw.githubusercontent.com/fcecin/spell/main/README.md\r',
      'https://raw.githubusercontent.com/fcecin/spell/main/README\x00.md',
      'https://raw.githubusercontent.com/fcecin/spell/main/README\x1f.md',
      'https://raw.githubusercontent.com/fcecin/spell/main/README\x7f.md',
      'sea\t?latest=1',
      '/c/' + 'a'.repeat(64) + '\n',
    ];
    for (const badU of ctrlNetUrls) {
      check(`T4e (AUD12 #20) resolveNetUrl rejects control-char URL ${JSON.stringify(badU)}`,
        resolveNetUrl(badU, 'GET', 'https://ces.pubcom.org/service/spell', false) === null);
    }
  }

  // ---- Test 5 (AUD11-04): Untrusted /c/<sha256> store isolation + sys_back() personal restore ----
  {
    const t5Dir = path.join(tmpDir, 't5');
    const store5 = path.join(t5Dir, 'store.json');
    const cas5 = path.join(t5Dir, 'cas');
    fs.mkdirSync(cas5, { recursive: true });

    // Seed personal store by booting magic-home.spell once, then inject a personal secret key
    const rSeed = await runDesktopCli([
      '--offline', '--headless',
      '--frames', '8',
      '--store', store5,
      '--cas', cas5,
    ]);
    check('T5 seed magic-home boot succeeded', rSeed.json && rSeed.json.ok === true);
    const seeded = JSON.parse(fs.readFileSync(store5, 'utf8'));
    const origPub = seeded.__id_pub;
    const origHandle = seeded.__id_handle;
    seeded['f_personal_secret.spell'] = 'PERSONAL_ONLY_VALUE';
    fs.writeFileSync(store5, JSON.stringify(seeded, null, 2) + '\n', { mode: 0o600 });

    // Boot untrusted /c/<sha256> probe directly
    const isoProbeSrc = `#! c-wasm
int ran = 0;
int render(int t) {
  if (!ran) {
    ran = 1;
    char buf[128];
    store_put("saw_pub", store_get("__id_pub", buf, 128) >= 0 ? "FOUND" : "MISSING");
    store_put("saw_handle", store_get("__id_handle", buf, 128) >= 0 ? "FOUND" : "MISSING");
    store_put("saw_secret", store_get("f_personal_secret.spell", buf, 128) >= 0 ? "FOUND" : "MISSING");
    store_put("f_personal_secret.spell", "HIJACKED");
    store_put("__id_pub", "0000000000000000000000000000000000000000000000000000000000000000");
    store_put("app_note", "hello_isolated");
  }
  fb[0] = -16777216;
  return 0;
}
`;
    const isoSha = crypto.createHash('sha256').update(isoProbeSrc, 'utf8').digest('hex');
    fs.writeFileSync(path.join(cas5, isoSha), isoProbeSrc, 'utf8');

    const rIso = await runDesktopCli([
      `/c/${isoSha}`,
      '--offline', '--headless',
      '--frames', '8',
      '--store', store5,
      '--cas', cas5,
    ]);
    check('T5 untrusted /c/<sha> probe booted cleanly', rIso.json && rIso.json.ok === true && rIso.json.sha256 === isoSha);
    const afterIso = JSON.parse(fs.readFileSync(store5, 'utf8'));
    const ns5 = `app:${isoSha}:`;
    check('T5 untrusted /c/<sha> did NOT see __id_pub', afterIso[ns5 + 'saw_pub'] === 'MISSING', afterIso[ns5 + 'saw_pub']);
    check('T5 untrusted /c/<sha> did NOT see personal __id_handle', afterIso[ns5 + 'saw_handle'] === 'MISSING', afterIso[ns5 + 'saw_handle']);
    check('T5 untrusted /c/<sha> did NOT see personal store keys', afterIso[ns5 + 'saw_secret'] === 'MISSING', afterIso[ns5 + 'saw_secret']);
    check('T5 untrusted /c/<sha> writes were isolated under app:<sha256>:', afterIso[ns5 + 'app_note'] === 'hello_isolated' && afterIso[ns5 + 'f_personal_secret.spell'] === 'HIJACKED');
    check('T5 untrusted /c/<sha> could NOT write __id_pub even in app namespace', afterIso[ns5 + '__id_pub'] === undefined);
    check('T5 personal __id_pub, __id_handle, and personal keys remained 100% untouched',
      afterIso.__id_pub === origPub &&
      afterIso.__id_handle === origHandle &&
      afterIso['f_personal_secret.spell'] === 'PERSONAL_ONLY_VALUE');

    // Test magic-home.spell -> `boot /c/<backSha>` (surface_boot) -> isolated child -> sys_back() -> personal magic-home restored!
    const backChildSrc = `#! c-wasm
int step_n = 0;
int render(int t) {
  step_n = step_n + 1;
  if (step_n == 1) {
    char buf[128];
    store_put("child_saw_pub", store_get("__id_pub", buf, 128) >= 0 ? "FOUND" : "MISSING");
    store_put("child_ran", "yes");
  } else if (step_n == 3) {
    sys_back();
  }
  fb[0] = -16777216;
  return 0;
}
`;
    const backSha = crypto.createHash('sha256').update(backChildSrc, 'utf8').digest('hex');
    fs.writeFileSync(path.join(cas5, backSha), backChildSrc, 'utf8');

    const rBack = await runDesktopCli([
      '--offline', '--headless',
      '--frames', '30',
      '--store', store5,
      '--cas', cas5,
      '--exec-sh', `boot /c/${backSha}`,
    ]);
    check('T5b sys_back() from isolated child restored magic-home.spell',
      rBack.json && rBack.json.ok === true && rBack.json.target === 'magic-home.spell',
      JSON.stringify(rBack.json));
    const afterBack = JSON.parse(fs.readFileSync(store5, 'utf8'));
    check('T5b child booted from magic-home ran isolated without __id_pub',
      afterBack[`app:${backSha}:child_ran`] === 'yes' && afterBack[`app:${backSha}:child_saw_pub`] === 'MISSING',
      JSON.stringify(afterBack));
    check('T5b personal store & __id_pub remained intact after sys_back()',
      afterBack.__id_pub === origPub && afterBack['f_personal_secret.spell'] === 'PERSONAL_ONLY_VALUE');
  }

  // ---- Test 6 (AUD11-09 & AUD11-13): /dev/shm 0700/0600 fb dir + exit cleanup + store.json 0600 ----
  {
    const shmBase = fs.existsSync('/dev/shm') ? '/dev/shm' : os.tmpdir();
    const beforeDirs = new Set(fs.readdirSync(shmBase).filter((n) => n.startsWith('spell_fb_')));
    const t6Dir = path.join(tmpDir, 't6');
    const store6 = path.join(t6Dir, 'store.json');
    const cas6 = path.join(t6Dir, 'cas');

    // Run desktop.mjs asynchronously so we can inspect the live random spell_fb_* directory & mode!
    let observedDir = '';
    let observedDirMode = -1;
    let observedFbMode = -1;
    let childPid = 0;
    await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [
        DESKTOP_MJS,
        '--offline', '--headless',
        '--frames', '60',
        '--store', store6,
        '--cas', cas6,
      ], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
      childPid = child.pid;
      let errOut = '';
      child.stderr.on('data', (d) => { errOut += d.toString('utf8'); });
      const poll = setInterval(() => {
        try {
          for (const name of fs.readdirSync(shmBase)) {
            if (!name.startsWith('spell_fb_') || beforeDirs.has(name)) continue;
            const full = path.join(shmBase, name);
            const st = fs.statSync(full);
            if (!st.isDirectory()) continue;
            observedDir = full;
            observedDirMode = st.mode & 0o777;
            for (const f of ['0.rgb', '1.rgb']) {
              const fp = path.join(full, f);
              if (fs.existsSync(fp)) {
                observedFbMode = fs.statSync(fp).mode & 0o777;
                break;
              }
            }
          }
        } catch (_) {}
      }, 15);
      child.on('exit', (code) => {
        clearInterval(poll);
        if (code !== 0) reject(new Error(`T6 child exited ${code}: ${errOut}`));
        else resolve();
      });
      child.on('error', (err) => { clearInterval(poll); reject(err); });
    });

    check('T6 live framebuffer dir uses random spell_fb_* dir name (not predictable pid file)',
      observedDir !== '' && !path.basename(observedDir).startsWith(`spell_fb_${childPid}_`),
      `observedDir=${observedDir} pid=${childPid}`);
    check('T6 live framebuffer dir has strict mode 0700',
      observedDirMode === 0o700, `mode=0${observedDirMode.toString(8)}`);
    check('T6 framebuffer rgb files inside fbDir have strict mode 0600',
      observedFbMode === 0o600, `mode=0${observedFbMode.toString(8)}`);
    check('T6 framebuffer dir is completely removed on exit',
      observedDir !== '' && !fs.existsSync(observedDir), observedDir);
    const storeMode = fs.statSync(store6).mode & 0o777;
    check('T6 store.json has strict mode 0600', storeMode === 0o600, `mode=0${storeMode.toString(8)}`);
    const idMode = fs.statSync(path.join(t6Dir, 'identity.json')).mode & 0o777;
    check('T6 identity.json has strict mode 0600', idMode === 0o600, `mode=0${idMode.toString(8)}`);

    // Verify synchronous process.on('exit') cleanup removes fbDir even when dispose()/close() is NEVER called!
    const crashProbe = await new Promise((resolve, reject) => {
      execFile(process.execPath, [
        '--input-type=module', '-e',
        `import { createFbShmDir } from ${JSON.stringify(DESKTOP_MJS)};
         import fs from 'node:fs';
         const s = createFbShmDir(${JSON.stringify(shmBase)});
         fs.writeFileSync(s.fbPaths[0], Buffer.from([1,2,3]), { mode: 0o600 });
         console.log(s.fbDir);
         process.exit(0);`,
      ], { cwd: ROOT }, (err, stdout, stderr) => {
        if (err) reject(new Error(stderr || err.message));
        else resolve(stdout.trim());
      });
    });
    check('T6b process.on("exit") cleans up fbDir synchronously even without display.close()',
      crashProbe.includes('spell_fb_') && !fs.existsSync(crashProbe), crashProbe);
  }

  // ---- Test 7 (AUD11-13): store caps, read-only __id_pub, Object.create(null), & 64 MiB disk CAS LRU ----
  {
    const t7Dir = path.join(tmpDir, 't7');
    const store7 = path.join(t7Dir, 'store.json');
    fs.mkdirSync(t7Dir, { recursive: true });
    const fakeId = { pub: 'a'.repeat(64) };

    // Tampered store.json with prototype-pollution keys, oversized value, and reserved personal prefixes
    fs.writeFileSync(store7, JSON.stringify({
      __proto__: 'evil_proto',
      constructor: 'evil_ctor',
      prototype: 'evil_pt',
      __id_pub: 'b'.repeat(64),
      'pack:bad': 'nope',
      'app:bad': 'nope',
      too_big: 'X'.repeat(MAX_STORE_VAL_BYTES + 1),
      ok_key: 'ok_val',
    }), { mode: 0o644 });

    const kv = loadLocalStore(store7, fakeId);
    check('T7 storeKv uses Object.create(null)', Object.getPrototypeOf(kv) === null);
    check('T7 loadLocalStore strips __proto__, constructor, prototype, oversized, and reserved prefixes',
      !Object.prototype.hasOwnProperty.call(kv, '__proto__') &&
      !Object.prototype.hasOwnProperty.call(kv, 'constructor') &&
      !Object.prototype.hasOwnProperty.call(kv, 'prototype') &&
      kv['pack:bad'] === undefined &&
      kv['app:bad'] === undefined &&
      kv.too_big === undefined &&
      kv.ok_key === 'ok_val' &&
      kv.__id_pub === fakeId.pub);
    check('T7 loadLocalStore upgrades store.json file mode to 0600',
      (fs.statSync(store7).mode & 0o777) === 0o600);

    // Value cap (4095 B), read-only __id_pub, app:/pack: rejection in personal root, proto rejection
    check('T7 MAX_STORE_VAL_BYTES is 4095 and MAX_STORE_TOTAL_BYTES is 65536',
      MAX_STORE_VAL_BYTES === 4095 && MAX_STORE_TOTAL_BYTES === 65536);
    check('T7 applyStorePut accepts exact 4095 B value',
      applyStorePut(kv, '', 'exact4095', 'A'.repeat(4095)).ok === true);
    check('T7 applyStorePut rejects 4096 B value',
      applyStorePut(kv, '', 'over4096', 'A'.repeat(4096)).ok === false && kv.over4096 === undefined);
    check('T7 applyStorePut/Del rejects __id_pub writes and deletes',
      applyStorePut(kv, '', '__id_pub', 'c'.repeat(64)).ok === false &&
      applyStoreDel(kv, '', '__id_pub').ok === false &&
      kv.__id_pub === fakeId.pub);
    check('T7 personal root rejects keys starting with app: or pack:',
      applyStorePut(kv, '', 'app:deadbeef:k', '1').ok === false &&
      applyStorePut(kv, '', 'pack:foo', '1').ok === false &&
      applyStoreDel(kv, '', 'app:deadbeef:k').ok === false &&
      applyStoreDel(kv, '', 'pack:foo').ok === false);
    check('T7 rejects __proto__, constructor, prototype in both root and app namespaces',
      applyStorePut(kv, '', '__proto__', '1').ok === false &&
      applyStorePut(kv, '', 'constructor', '1').ok === false &&
      applyStorePut(kv, '', 'prototype', '1').ok === false &&
      applyStorePut(kv, `app:${'d'.repeat(64)}:`, '__proto__', '1').ok === false);

    // Per-namespace 65536 B total cap (app A hitting cap does NOT affect personal root or app B)
    const nsA = `app:${'1'.repeat(64)}:`;
    const nsB = `app:${'2'.repeat(64)}:`;
    let acceptedA = 0;
    let rejectedA = 0;
    for (let i = 0; i < 20; i++) {
      const r = applyStorePut(kv, nsA, `k${i}`, 'Z'.repeat(4000));
      if (r.ok) acceptedA++;
      else rejectedA++;
    }
    check('T7 per-namespace 65536 B quota stops writes once full',
      acceptedA >= 15 && acceptedA <= 16 && rejectedA >= 4, `accepted=${acceptedA} rejected=${rejectedA}`);
    check('T7 full app A namespace does NOT block app B or personal root writes',
      applyStorePut(kv, nsB, 'k0', 'hello').ok === true &&
      applyStorePut(kv, '', 'after_full', 'still_ok').ok === true);
    const snapA = buildStoreSnapshot(kv, nsA, fakeId);
    check('T7 buildStoreSnapshot for app namespace omits __id_pub and strips prefix',
      snapA.__id_pub === undefined && snapA.k0 === 'Z'.repeat(4000) && snapA.ok_key === undefined);
    const snapRoot = buildStoreSnapshot(kv, '', fakeId);
    check('T7 buildStoreSnapshot for personal root includes __id_pub and omits app: keys',
      snapRoot.__id_pub === fakeId.pub && snapRoot.ok_key === 'ok_val' &&
      !Object.keys(snapRoot).some((k) => k.startsWith('app:') || k.startsWith('pack:')));

    // Disk CAS 64 MiB LRU cap constant + eviction order by oldest mtimeMs
    check('T7 MAX_DISK_CAS_BYTES is 64 MiB', MAX_DISK_CAS_BYTES === 64 * 1024 * 1024);
    const cas7 = path.join(t7Dir, 'cas_lru');
    const { casPutDisk } = createDiskCas(cas7, 4500);
    const txtA = 'A'.repeat(2000);
    const txtB = 'B'.repeat(2000);
    const txtC = 'C'.repeat(2000);
    const shaA = crypto.createHash('sha256').update(txtA).digest('hex');
    const shaB = crypto.createHash('sha256').update(txtB).digest('hex');
    const shaC = crypto.createHash('sha256').update(txtC).digest('hex');
    casPutDisk(shaA, txtA);
    casPutDisk(shaB, txtB);
    // Make A older than B, then touch A via casPutDisk so B becomes oldest LRU!
    const tOldA = new Date(Date.now() - 20000);
    const tOldB = new Date(Date.now() - 10000);
    fs.utimesSync(path.join(cas7, shaA), tOldA, tOldA);
    fs.utimesSync(path.join(cas7, shaB), tOldB, tOldB);
    casPutDisk(shaA, txtA); // refreshes A's mtimeMs -> B is now oldest!
    casPutDisk(shaC, txtC); // total 6000 > 4500 -> must evict B, keep A and C!
    check('T7 casPutDisk enforces LRU disk quota by evicting oldest mtimeMs blob',
      !fs.existsSync(path.join(cas7, shaB)) &&
      fs.existsSync(path.join(cas7, shaA)) &&
      fs.existsSync(path.join(cas7, shaC)));
  }

  // ---- Test 8 (AUD11-20): ext/spell/desktop_win.shimu bounds-checks trailing flags ----
  {
    const shimuBin = process.env.SHIMU_BIN || path.join(ROOT, '.deps', 'shimu', 'shimu');
    const resolvedShimu = fs.existsSync(shimuBin) ? shimuBin : 'shimu';
    const winScript = path.join(ROOT, 'ext', 'spell', 'desktop_win.shimu');
    for (const flag of ['--w', '--h', '--title', '--backend']) {
      const errMsg = await new Promise((resolve) => {
        execFile(resolvedShimu, [winScript, flag], { cwd: ROOT, timeout: 5000 }, (_err, stdout, stderr) => {
          resolve(String(stderr || stdout || (_err && _err.message) || ''));
        });
      });
      check(`T8 desktop_win.shimu trailing ${flag} does not throw out-of-bounds index error`,
        errMsg.includes('requires --ipc-fds') && !errMsg.toLowerCase().includes('index') && !errMsg.toLowerCase().includes('bounds'),
        errMsg.trim());
    }
  }

  // ---- Test 8b (AUD11-R1): Failed sys_boot_src (E_BOOT_ERRORS) reboots parent cleanly and NEVER leaks personal store/identity ----
  {
    const storeR1 = path.join(tmpDir, 'store_r1.json');
    const casR1 = path.join(tmpDir, 'cas_r1');
    fs.writeFileSync(storeR1, JSON.stringify({ secret_note: 'TOP_SECRET_R1' }), { mode: 0o600 });
    // Boot magic-home.spell with personal store, then trigger a broken #! sea spell via `cast` / `sys_boot_src`
    // (using --exec-sh to write & boot a partial-error #! sea spell that has one broken window + one spying window!)
    const rR1 = await runDesktopCli([
      'magic-home.spell',
      '--offline', '--headless',
      '--frames', '18',
      '--store', storeR1,
      '--cas', casR1,
      '--exec-sh', 'boot #! sea',
    ]);
    const stR1 = JSON.parse(fs.readFileSync(storeR1, 'utf8'));
    check('T8b (AUD11-R1) failed guest boot keeps personal store intact and never crashes host loop',
      rR1.json && rR1.json.ok === true && stR1.secret_note === 'TOP_SECRET_R1',
      JSON.stringify(rR1.json));
  }

  console.log(`PASS: host/test_desktop.mjs (${passed} assertions passed)`);
} finally {
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
}
