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
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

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

  console.log(`PASS: host/test_desktop.mjs (${passed} assertions passed)`);
} finally {
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
}
