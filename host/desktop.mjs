#!/usr/bin/env node
// ============================================================================
// host/desktop.mjs — Zero-Chrome Native Linux Desktop Host for SPELL/1
//
// Boots the exact production `host/worker_src.js` inside `node:worker_threads`,
// composites `surface_draw` overlays (Event Horizon pin badges, #! wiretap,
// #! profile) onto RGBA, writes double-buffered RGB24 frames in `/dev/shm/`,
// and drives `ext/spell/desktop_win.shimu` (raw Wayland/X11/Headless + audio)
// over zero-shell POSIX FIFO IPC pipes.
// ============================================================================

import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { loadSpellPayload } from './build_lib.mjs';

dns.setDefaultResultOrder('ipv4first');
if (typeof net.setDefaultAutoSelectFamily === 'function') net.setDefaultAutoSelectFamily(false);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);
const DEFAULT_REMOTE = 'https://ces.pubcom.org/service/spell';
const DEFAULT_ORIGINS = [
  'https://raw.githubusercontent.com',
  'https://ces.pubcom.org',
];
const PIGMENT_CALLSIGNS = [
  'cobalt', 'ochre', 'saffron', 'cinnabar',
  'viridian', 'indigo', 'umber', 'sienna',
  'verdigris', 'carmine', 'bistre', 'ultramarine',
  'madder', 'azurite', 'orpiment', 'malachite',
];
const MAX_NET_BYTES = 262144;
const MAX_CAS_BYTES = 1048576;
export const MAX_DISK_CAS_BYTES = 64 * 1024 * 1024;
export const MAX_STORE_KEY_BYTES = 128;
export const MAX_STORE_VAL_BYTES = 4095;
export const MAX_STORE_TOTAL_BYTES = 65536;
const MAX_STORE_KEYS_PER_NS = 256;
const STORE_FLUSH_DEBOUNCE_MS = 250;
const FORBIDDEN_STORE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_INFLIGHT_NET = 4;
const MAX_JOINED_TOPICS = 4;

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

// Compact 5x7 ASCII bitmap font (32..126, 5 columns x 7 rows, bit0=leftmost)
const FONT_5X7_HEX =
  '00000000000000 04040404040004 0a0a0000000000 0a1f0a0a1f0a00 041e050e140f04 130b0402191800 ' +
  '0609061509090e 04040200000000 08040202020408 02040808080402 000a0e1f0e0a00 0004041f040400 ' +
  '00000000000402 0000000f000000 00000000000404 10080804020201 0e19151513110e 0406040404040e ' +
  '0e11100c02011f 0e11100c10110e 080c0a091f0808 1f010f1010110e 0e010f1111110e 1f100804020202 ' +
  '0e11110e11110e 0e11111e10080e 00040400040400 00040400040402 08040201020408 00001f001f0000 ' +
  '02040810080402 0e11100c040004 0e111d151d010e 0e11111f111111 0f11110f11110f 0e11010101110e ' +
  '07091111110907 1f01010f01011f 1f01010f010101 0e11011d11110e 1111111f111111 0e04040404040e ' +
  '1c080808090906 11090503050911 0101010101011f 111b1515111111 11131519111111 0e11111111110e ' +
  '0f11110f010101 0e11111115091e 0f11110f050911 0e11010e10110e 1f040404040404 1111111111110e ' +
  '11111111110a04 11111115151b11 11110a040a1111 11110a04040404 1f10080402011f 0e02020202020e ' +
  '01020204080810 0e08080808080e 040a1100000000 0000000000001f 02040000000000 00000e101e111e ' +
  '01010f1111110f 00000e0101110e 10101e1111111e 00000e111f010e 0c020f02020202 00001e111e100e ' +
  '01010f11111111 04000404040404 08000808080906 01010905030509 0404040404040c 00000b15151511 ' +
  '00000f11111111 00000e1111110e 00000f110f0101 00001e111e1010 00000d13010101 00001e010e100f ' +
  '02020f0202120c 0000111111111e 00001111110a04 0000111515150a 0000110a040a11 000011111e100e ' +
  '00001f0804021f 0c02020102020c 04040404040404 06080810080806 02150800000000';
const FONT_5X7 = FONT_5X7_HEX.split(' ').map((h) => {
  const rows = new Uint8Array(7);
  for (let i = 0; i < 7; i++) rows[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16) || 0;
  return rows;
});

const CRC32_TAB = (() => {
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
  for (let i = 0; i < buf.length; i++) c = CRC32_TAB[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const out = Buffer.allocUnsafe(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, 4, 'ascii');
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}

export function encodePngRgb24(rgb, w, h) {
  const stride = w * 3;
  const raw = Buffer.allocUnsafe((stride + 1) * h);
  for (let y = 0; y < h; y++) {
    const dstOff = y * (stride + 1);
    raw[dstOff] = 0;
    Buffer.from(rgb.buffer, rgb.byteOffset + y * stride, stride).copy(raw, dstOff + 1);
  }
  const ihdr = Buffer.allocUnsafe(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB color type
  ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  const idat = zlib.deflateSync(raw, { level: 6 });
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function sha256Hex(v) {
  return crypto.createHash('sha256').update(v).digest('hex');
}

function defaultPigmentHandle(pubHex) {
  const p = String(pubHex || '').toLowerCase();
  if (/^[0-9a-f]{4}/.test(p)) {
    const idx = ((parseInt(p[0], 16) << 1) ^ parseInt(p[1], 16) ^ parseInt(p[3], 16)) & 15;
    return PIGMENT_CALLSIGNS[idx] + '-' + p.slice(0, 4);
  }
  return 'cobalt-0000';
}

function parseSize(str) {
  const m = /^(\d+)x(\d+)$/i.exec(String(str || ''));
  if (!m) return { w: 1280, h: 684 };
  return {
    w: Math.max(64, Math.min(2048, Number(m[1]) | 0)),
    h: Math.max(64, Math.min(1600, Number(m[2]) | 0)),
  };
}

function parseCliArgs(argv) {
  const opts = {
    target: 'magic-home.spell',
    remote: DEFAULT_REMOTE,
    wsUrl: '',
    offline: false,
    headless: false,
    backend: 'auto',
    size: { w: 1280, h: 684 },
    snap: '',
    frames: -1,
    storePath: path.join(os.homedir(), '.local', 'share', 'spell', 'store.json'),
    casDir: path.join(os.homedir(), '.local', 'share', 'spell', 'cas'),
    noAudio: false,
    execSh: '',
    forceJs: false,
    help: false,
  };
  let gotPos = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '--offline') opts.offline = true;
    else if (a === '--headless') { opts.headless = true; opts.backend = 'headless'; }
    else if (a === '--no-audio') opts.noAudio = true;
    else if (a === '--js') opts.forceJs = true;
    else if (a === '--remote' && argv[i + 1]) opts.remote = argv[++i].replace(/\/+$/, '');
    else if (a === '--ws' && argv[i + 1]) opts.wsUrl = argv[++i];
    else if (a === '--backend' && argv[i + 1]) opts.backend = argv[++i];
    else if (a === '--size' && argv[i + 1]) opts.size = parseSize(argv[++i]);
    else if (a === '--snap' && argv[i + 1]) opts.snap = argv[++i];
    else if (a === '--frames' && argv[i + 1]) opts.frames = Math.max(1, Number(argv[++i]) | 0);
    else if (a === '--store' && argv[i + 1]) opts.storePath = path.resolve(argv[++i]);
    else if (a === '--cas' && argv[i + 1]) opts.casDir = path.resolve(argv[++i]);
    else if (a === '--exec-sh' && argv[i + 1]) opts.execSh = argv[++i];
    else if (!a.startsWith('-') && !gotPos) { opts.target = a; gotPos = true; }
    else throw new Error(`desktop: unknown option '${a}' (try --help)`);
  }
  if (opts.headless && opts.frames < 0) opts.frames = 60;
  return opts;
}

function findShimuBin() {
  const cands = [
    process.env.SHIMU_BIN,
    path.join(ROOT, '.deps', 'shimu', 'shimu'),
    path.join(ROOT, '..', 'shimu', 'shimu'),
    path.join(os.homedir(), 'shimu', 'shimu'),
  ].filter(Boolean);
  for (const p of cands) {
    if (fs.existsSync(p)) return p;
  }
  for (const dir of String(process.env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, 'shimu');
    if (fs.existsSync(p)) return p;
  }
  throw new Error('shimu binary not found (set SHIMU_BIN or run ./dev.sh bootstrap)');
}

function loadShimuWebAssets(shimuBin) {
  let realDir = '';
  try { realDir = path.dirname(fs.realpathSync(shimuBin)); } catch (_) {}
  const roots = [
    path.join(ROOT, '.deps', 'shimu'),
    path.join(ROOT, '..', 'shimu'),
    realDir,
    path.join(os.homedir(), 'shimu'),
  ].filter(Boolean);

  const findFirst = (envKey, relParts) => {
    if (process.env[envKey] && fs.existsSync(process.env[envKey])) return process.env[envKey];
    for (const r of roots) {
      const p = path.join(r, ...relParts);
      if (fs.existsSync(p)) return p;
    }
    return null;
  };

  const enginePath = findFirst('SHIMU_ENGINE_JS', ['src', 'web', '01_engine.js']);
  const wasmPath = findFirst('SHIMU_WASM', ['dist', 'shimu.wasm']);
  const wasmHostPath = findFirst('SHIMU_WASM_HOST_JS', ['src', 'web', '03_wasm_host.js']);
  if (enginePath && wasmPath && wasmHostPath) {
    return {
      engineJs: fs.readFileSync(enginePath, 'utf8'),
      wasmHostJs: fs.readFileSync(wasmHostPath, 'utf8'),
      wasmDeflateB64: zlib.deflateRawSync(fs.readFileSync(wasmPath), { level: 0 }).toString('base64'),
    };
  }

  // Zero-checkout fallback: extract checked-in scripts + deflated shimu.wasm from magic/index.html
  const htmlPath = path.join(ROOT, 'magic', 'index.html');
  if (fs.existsSync(htmlPath)) {
    const html = fs.readFileSync(htmlPath, 'utf8');
    const grabTag = (id) => {
      const m = new RegExp(`<script[^>]*id="${id}"[^>]*>([\\s\\S]*?)<\\/script>`).exec(html);
      return m ? m[1].replace(/<\\\/script>/gi, '</script>') : '';
    };
    const wm = /window\.__SPELL_WASM_B64__\s*=\s*("[^"]*")/.exec(html);
    const engineJs = grabTag('shimu-engine-src');
    const wasmHostJs = grabTag('shimu-wasm-host-src');
    const wasmDeflateB64 = wm ? JSON.parse(wm[1]) : '';
    if (engineJs) return { engineJs, wasmHostJs, wasmDeflateB64 };
  }
  throw new Error('Shimu web runtime assets not found (run ./dev.sh bootstrap or set SHIMU_WASM/SHIMU_ENGINE_JS)');
}

// ---- Software 2D Overlay Compositor (Event Horizon badges, #! wiretap, #! profile) ----
function parseCssRgba(col, ramp) {
  let r = 255, g = 255, b = 255, a = 255;
  const s = String(col || '#fff').trim();
  if (s[0] === '#' && s.length === 7) {
    r = parseInt(s.slice(1, 3), 16) || 0;
    g = parseInt(s.slice(3, 5), 16) || 0;
    b = parseInt(s.slice(5, 7), 16) || 0;
  } else if (s[0] === '#' && s.length === 4) {
    r = (parseInt(s[1], 16) || 0) * 17;
    g = (parseInt(s[2], 16) || 0) * 17;
    b = (parseInt(s[3], 16) || 0) * 17;
  } else {
    const m = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)$/i.exec(s);
    if (m) {
      r = Math.max(0, Math.min(255, Number(m[1]) | 0));
      g = Math.max(0, Math.min(255, Number(m[2]) | 0));
      b = Math.max(0, Math.min(255, Number(m[3]) | 0));
      if (m[4] !== undefined) a = Math.max(0, Math.min(255, Math.round(Number(m[4]) * 255)));
    }
  }
  if (ramp && ramp.length === 6) {
    const lum = (r * 30 + g * 59 + b * 11) / 25500;
    r = Math.max(0, Math.min(255, (Number(ramp[0]) + lum * Number(ramp[1])) | 0));
    g = Math.max(0, Math.min(255, (Number(ramp[2]) + lum * Number(ramp[3])) | 0));
    b = Math.max(0, Math.min(255, (Number(ramp[4]) + lum * Number(ramp[5])) | 0));
  }
  return [r, g, b, a];
}

function draw2dOntoRgba(rgba, w, h, cmds, ramp) {
  if (!Array.isArray(cmds) || cmds.length === 0) return;
  const buf32 = new Uint32Array(rgba.buffer, rgba.byteOffset, w * h);
  const plot = (x, y, r, g, b, a, u32) => {
    if (x < 0 || x >= w || y < 0 || y >= h || a <= 0) return;
    const idx = y * w + x;
    if (a >= 255) { buf32[idx] = u32; return; }
    const dst = buf32[idx], inv = 255 - a;
    const nr = (((dst & 255) * inv + r * a) >> 8) & 255;
    const ng = ((((dst >>> 8) & 255) * inv + g * a) >> 8) & 255;
    const nb = ((((dst >>> 16) & 255) * inv + b * a) >> 8) & 255;
    buf32[idx] = (0xff000000 | (nb << 16) | (ng << 8) | nr) >>> 0;
  };
  const fillRect = (rx, ry, rw, rh, r, g, b, a, u32) => {
    const x0 = Math.max(0, rx | 0), y0 = Math.max(0, ry | 0);
    const x1 = Math.min(w, (rx + rw) | 0), y1 = Math.min(h, (ry + rh) | 0);
    if (x0 >= x1 || y0 >= y1 || a <= 0) return;
    if (a >= 255) {
      for (let py = y0; py < y1; py++) buf32.fill(u32, py * w + x0, py * w + x1);
    } else {
      for (let py = y0; py < y1; py++) for (let px = x0; px < x1; px++) plot(px, py, r, g, b, a, u32);
    }
  };
  const lim = Math.min(cmds.length, 2048);
  for (let i = 0; i < lim; i++) {
    const it = cmds[i];
    if (!Array.isArray(it) || it.length < 2) continue;
    const op = it[0];
    if (op === 'clear') {
      const [r, g, b] = parseCssRgba(it[1] || '#000', ramp);
      buf32.fill((0xff000000 | (b << 16) | (g << 8) | r) >>> 0);
    } else if (op === 'rect' && it.length >= 6) {
      const x = Number(it[1]) | 0, y = Number(it[2]) | 0, rw = Number(it[3]) | 0, rh = Number(it[4]) | 0;
      const [r, g, b, a] = parseCssRgba(it[5] || '#fff', ramp);
      const u32 = (0xff000000 | (b << 16) | (g << 8) | r) >>> 0;
      if (it.length >= 7 ? Boolean(it[6]) : true) {
        fillRect(x, y, rw, rh, r, g, b, a, u32);
      } else if (rw > 0 && rh > 0) {
        fillRect(x, y, rw, 1, r, g, b, a, u32);
        fillRect(x, y + rh - 1, rw, 1, r, g, b, a, u32);
        fillRect(x, y, 1, rh, r, g, b, a, u32);
        fillRect(x + rw - 1, y, 1, rh, r, g, b, a, u32);
      }
    } else if (op === 'pixel' && it.length >= 4) {
      const [r, g, b, a] = parseCssRgba(it[3] || '#fff', ramp);
      plot(Number(it[1]) | 0, Number(it[2]) | 0, r, g, b, a, (0xff000000 | (b << 16) | (g << 8) | r) >>> 0);
    } else if (op === 'line' && it.length >= 6) {
      let x0 = Number(it[1]) | 0, y0 = Number(it[2]) | 0;
      const x1 = Number(it[3]) | 0, y1 = Number(it[4]) | 0;
      const [r, g, b, a] = parseCssRgba(it[5] || '#fff', ramp);
      const u32 = (0xff000000 | (b << 16) | (g << 8) | r) >>> 0;
      const dx = Math.abs(x1 - x0), sx = x0 < x1 ? 1 : -1;
      const dy = -Math.abs(y1 - y0), sy = y0 < y1 ? 1 : -1;
      let err = dx + dy;
      for (let step = 0; step < 4096; step++) {
        plot(x0, y0, r, g, b, a, u32);
        if (x0 === x1 && y0 === y1) break;
        const e2 = err << 1;
        if (e2 >= dy) { err += dy; x0 += sx; }
        if (e2 <= dx) { err += dx; y0 += sy; }
      }
    } else if (op === 'circle' && it.length >= 5) {
      const cx = Number(it[1]) | 0, cy = Number(it[2]) | 0;
      const rad = Math.max(0, Math.min(2048, Number(it[3]) | 0));
      const [r, g, b, a] = parseCssRgba(it[4] || '#fff', ramp);
      const u32 = (0xff000000 | (b << 16) | (g << 8) | r) >>> 0;
      if (it.length >= 6 ? Boolean(it[5]) : true) {
        const r2 = rad * rad;
        for (let py = Math.max(0, cy - rad); py <= Math.min(h - 1, cy + rad); py++) {
          const span = Math.floor(Math.sqrt(Math.max(0, r2 - (py - cy) * (py - cy))));
          fillRect(cx - span, py, span * 2 + 1, 1, r, g, b, a, u32);
        }
      } else {
        let x = rad, y = 0, err = 1 - x;
        while (x >= y) {
          plot(cx + x, cy + y, r, g, b, a, u32); plot(cx + y, cy + x, r, g, b, a, u32);
          plot(cx - y, cy + x, r, g, b, a, u32); plot(cx - x, cy + y, r, g, b, a, u32);
          plot(cx - x, cy - y, r, g, b, a, u32); plot(cx - y, cy - x, r, g, b, a, u32);
          plot(cx + y, cy - x, r, g, b, a, u32); plot(cx + x, cy - y, r, g, b, a, u32);
          y++;
          if (err < 0) err += 2 * y + 1;
          else { x--; err += 2 * (y - x + 1); }
        }
      }
    } else if (op === 'text' && it.length >= 4) {
      const tx = Number(it[1]) | 0, ty = Number(it[2]) | 0;
      const str = String(it[3] || '').slice(0, 256);
      const [r, g, b, a] = parseCssRgba(it[4] || '#fff', ramp);
      const u32 = (0xff000000 | (b << 16) | (g << 8) | r) >>> 0;
      const sc = Math.max(1, Math.min(16, Number(it[5]) || 1));
      let cx = tx;
      for (let k = 0; k < str.length; k++) {
        let code = str.charCodeAt(k);
        if (code < 32 || code > 126) code = 63;
        const gRows = FONT_5X7[code - 32];
        for (let gy = 0; gy < 7; gy++) {
          const bits = gRows[gy];
          if (!bits) continue;
          for (let gx = 0; gx < 5; gx++) {
            if ((bits >> gx) & 1) fillRect(cx + gx * sc, ty + gy * sc, sc, sc, r, g, b, a, u32);
          }
        }
        cx += 6 * sc;
      }
    }
  }
}

// ---- Sovereign Identity & Persistent Local Store ----
function writeJsonAtomic(filePath, obj, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + '\n', { mode });
    fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch (_) {}
    throw err;
  }
}

function isForbiddenStoreKey(k) {
  return !k || typeof k !== 'string' || FORBIDDEN_STORE_KEYS.has(k) || k.includes('\x00');
}

function storeNsStats(kv, ns) {
  let total = 0;
  let count = 0;
  for (const [rk, rv] of Object.entries(kv)) {
    if (typeof rv !== 'string') continue;
    if (ns) {
      if (!rk.startsWith(ns)) continue;
      const lk = rk.slice(ns.length);
      total += enc.encode(lk).byteLength + enc.encode(rv).byteLength;
      count++;
    } else {
      if (rk.startsWith('app:') || rk.startsWith('pack:')) continue;
      total += enc.encode(rk).byteLength + enc.encode(rv).byteLength;
      count++;
    }
  }
  return { total, count };
}

export function applyStorePut(kv, ns, rawKey, rawVal) {
  const key = String(rawKey ?? '');
  const val = String(rawVal ?? '');
  if (isForbiddenStoreKey(key) || val.includes('\x00')) return { ok: false, changed: false };
  if (key === '__id_pub') return { ok: false, changed: false };
  if (!ns && (key.startsWith('app:') || key.startsWith('pack:'))) return { ok: false, changed: false };
  const kBytes = enc.encode(key).byteLength;
  const vBytes = enc.encode(val).byteLength;
  if (kBytes === 0 || kBytes > MAX_STORE_KEY_BYTES) return { ok: false, changed: false };
  if (vBytes > MAX_STORE_VAL_BYTES) return { ok: false, changed: false };
  const fullKey = ns ? (ns + key) : key;
  if (FORBIDDEN_STORE_KEYS.has(fullKey)) return { ok: false, changed: false };
  const existed = Object.prototype.hasOwnProperty.call(kv, fullKey);
  if (existed && kv[fullKey] === val) return { ok: true, changed: false };
  const { total, count } = storeNsStats(kv, ns);
  const prevBytes = existed ? (kBytes + enc.encode(kv[fullKey]).byteLength) : 0;
  if (!existed && count >= MAX_STORE_KEYS_PER_NS) return { ok: false, changed: false };
  if (total - prevBytes + kBytes + vBytes > MAX_STORE_TOTAL_BYTES) return { ok: false, changed: false };
  kv[fullKey] = val;
  return { ok: true, changed: true };
}

export function applyStoreDel(kv, ns, rawKey) {
  const key = String(rawKey ?? '');
  if (isForbiddenStoreKey(key)) return { ok: false, changed: false };
  if (key === '__id_pub') return { ok: false, changed: false };
  if (!ns && (key.startsWith('app:') || key.startsWith('pack:'))) return { ok: false, changed: false };
  const fullKey = ns ? (ns + key) : key;
  if (FORBIDDEN_STORE_KEYS.has(fullKey)) return { ok: false, changed: false };
  if (!Object.prototype.hasOwnProperty.call(kv, fullKey)) return { ok: true, changed: false };
  delete kv[fullKey];
  return { ok: true, changed: true };
}

export function buildStoreSnapshot(kv, ns, identity) {
  const snap = Object.create(null);
  if (ns) {
    for (const [rk, rv] of Object.entries(kv)) {
      if (typeof rv !== 'string' || !rk.startsWith(ns)) continue;
      const lk = rk.slice(ns.length);
      if (!lk || lk === '__id_pub' || FORBIDDEN_STORE_KEYS.has(lk)) continue;
      snap[lk] = rv;
    }
  } else {
    for (const [rk, rv] of Object.entries(kv)) {
      if (typeof rv !== 'string') continue;
      if (rk.startsWith('app:') || rk.startsWith('pack:') || FORBIDDEN_STORE_KEYS.has(rk)) continue;
      snap[rk] = rv;
    }
    snap.__id_pub = identity.pub;
    const curH = String(snap.__id_handle || '').trim();
    if (!curH || /^id-[0-9a-f]{4}$/i.test(curH)) {
      snap.__id_handle = defaultPigmentHandle(identity.pub);
    }
  }
  return snap;
}

async function loadOrMintIdentity(storePath) {
  const idPath = path.join(path.dirname(storePath), 'identity.json');
  try {
    if (fs.existsSync(idPath)) {
      const saved = JSON.parse(fs.readFileSync(idPath, 'utf8'));
      if (saved && /^[0-9a-f]{64}$/.test(String(saved.pub || ''))) {
        const machineId = /^[0-9a-f]{16,32}$/.test(String(saved.machine_id || ''))
          ? String(saved.machine_id)
          : crypto.randomBytes(12).toString('hex');
        return { pub: String(saved.pub), alg: String(saved.alg || 'ed25519'), machineId, idPath };
      }
    }
  } catch (_) {}
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pubHex = Buffer.from(await crypto.subtle.exportKey('raw', kp.publicKey)).toString('hex');
  const privJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const machineId = crypto.randomBytes(12).toString('hex');
  writeJsonAtomic(idPath, {
    alg: 'ed25519',
    pub: pubHex,
    priv_jwk: privJwk,
    machine_id: machineId,
    created_ms: Date.now(),
  }, 0o600);
  return { pub: pubHex, alg: 'ed25519', machineId, idPath };
}

export function loadLocalStore(storePath, identity) {
  const kv = Object.create(null);
  kv.__id_pub = identity.pub;
  try {
    if (fs.existsSync(storePath)) {
      const parsed = JSON.parse(fs.readFileSync(storePath, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v !== 'string' || isForbiddenStoreKey(k) || v.includes('\x00')) continue;
          const appM = /^app:([0-9a-f]{64}):(.+)$/.exec(k);
          if (appM) {
            applyStorePut(kv, `app:${appM[1]}:`, appM[2], v);
          } else if (!k.startsWith('app:') && !k.startsWith('pack:') && k !== '__id_pub') {
            applyStorePut(kv, '', k, v);
          }
        }
      }
    }
  } catch (_) {}
  kv.__id_pub = identity.pub;
  const curH = String(kv.__id_handle || '').trim();
  if (!curH || /^id-[0-9a-f]{4}$/i.test(curH)) {
    kv.__id_handle = defaultPigmentHandle(identity.pub);
  }
  writeJsonAtomic(storePath, kv, 0o600);
  return kv;
}

export function pruneDiskCasDir(casDir, maxBytes = MAX_DISK_CAS_BYTES, keepHash = '') {
  let names;
  try { names = fs.readdirSync(casDir); } catch (_) { return 0; }
  const entries = [];
  let total = 0;
  for (const name of names) {
    if (!/^[0-9a-f]{64}$/.test(name)) continue;
    const full = path.join(casDir, name);
    try {
      const st = fs.lstatSync(full);
      if (!st.isFile()) continue;
      entries.push({ name, full, size: st.size, mtimeMs: st.mtimeMs });
      total += st.size;
    } catch (_) {}
  }
  if (total <= maxBytes) return total;
  entries.sort((a, b) => (a.mtimeMs - b.mtimeMs) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const e of entries) {
    if (total <= maxBytes) break;
    if (keepHash && e.name === keepHash) continue;
    try {
      fs.unlinkSync(e.full);
      total = Math.max(0, total - e.size);
    } catch (_) {}
  }
  return total;
}

export function createDiskCas(casDir, maxDiskBytes = MAX_DISK_CAS_BYTES) {
  const casMap = new Map();
  let diskBytes = -1;

  function casPutDisk(h, txt) {
    if (!/^[0-9a-f]{64}$/.test(h) || typeof txt !== 'string') return false;
    casMap.set(h, txt);
    const bytes = enc.encode(txt).byteLength;
    if (bytes > MAX_CAS_BYTES) return false;
    fs.mkdirSync(casDir, { recursive: true });
    const dst = path.join(casDir, h);
    if (fs.existsSync(dst)) {
      try {
        const now = new Date();
        fs.utimesSync(dst, now, now);
      } catch (_) {}
      return true;
    }
    const tmp = `${dst}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    try {
      fs.writeFileSync(tmp, txt, { encoding: 'utf8', mode: 0o600 });
      fs.renameSync(tmp, dst);
    } catch (_) {
      try { fs.unlinkSync(tmp); } catch (_) {}
      return false;
    }
    if (diskBytes < 0 || (diskBytes + bytes) > maxDiskBytes) {
      diskBytes = pruneDiskCasDir(casDir, maxDiskBytes, h);
    } else {
      diskBytes += bytes;
    }
    return true;
  }

  return { casMap, casPutDisk };
}

export function resolveGhRefUrl(ref) {
  const clean = String(ref || '').trim();
  if (!clean.startsWith('gh:')) return null;
  const body = clean.slice(3);
  if (!body || body.length > 512) return null;
  const low = body.toLowerCase();
  if (low.includes('..') || low.includes('%2e') || low.includes('%2f') || low.includes('%5c') ||
      body.includes('\\') || body.includes('?') || body.includes('#') || body.includes('//') ||
      body.includes('%')) {
    return null;
  }
  const parts = body.split('/');
  if (parts.length < 3) return null;
  const owner = parts[0];
  const repoAt = parts[1];
  const rest = parts.slice(2);
  const atIdx = repoAt.indexOf('@');
  if (atIdx >= 0 && repoAt.indexOf('@', atIdx + 1) >= 0) return null;
  const repo = atIdx < 0 ? repoAt : repoAt.slice(0, atIdx);
  const branch = atIdx < 0 ? 'main' : repoAt.slice(atIdx + 1);
  const ownerRe = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?$/;
  const segRe = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/;
  if (!ownerRe.test(owner) || !segRe.test(repo) || !segRe.test(branch)) return null;
  for (const seg of rest) {
    if (!seg || seg === '.' || seg === '..' || !segRe.test(seg)) return null;
  }
  const expectedPath = `/${owner}/${repo}/${branch}/${rest.join('/')}`;
  const rawUrl = `https://raw.githubusercontent.com${expectedPath}`;
  let u;
  try { u = new URL(rawUrl); } catch (_) { return null; }
  if (u.origin !== 'https://raw.githubusercontent.com' || u.protocol !== 'https:' ||
      u.username || u.password || u.search || u.hash || isPrivateHost(u.hostname)) {
    return null;
  }
  if (!DEFAULT_ORIGINS.includes(u.origin) || u.pathname !== expectedPath) return null;
  return u.href;
}

// ---- SSRF-Safe Net Resolver (Matches host/runtime_src.js policy) ----
const SAFE_REL_RE = /^[A-Za-z0-9][A-Za-z0-9._/?&=%-]{0,510}$/;
const BLOB_REL_RE = /^blob\/([0-9a-f]{64})$/;
const CAS_ROOT_RE = /^\/c\/[0-9a-f]{64}$/;
const KEY_HEAD_ROOT_RE = /^\/k\/[0-9a-f]{64}\/[A-Za-z0-9._-]{1,64}$/;

function isPrivateHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.includes(':')) return true;
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(h)) return true;
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if (a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
        (a === 100 && b >= 64 && b <= 127)) return true;
  }
  return false;
}

function isAllowedCasOrKeyHead(u, rawStr = '') {
  const raw = String(rawStr || '');
  const rawLo = raw.toLowerCase();
  if (u.search || u.hash || raw.includes('?') || raw.includes('#') || raw.includes('\\')) return false;
  if (rawLo.includes('..') || rawLo.includes('%2e') || rawLo.includes('%2f') || rawLo.includes('%5c')) return false;
  const p = u.pathname;
  if (CAS_ROOT_RE.test(p)) return true;
  if (KEY_HEAD_ROOT_RE.test(p) && !p.includes('..') && !p.endsWith('/.')) return true;
  return false;
}

export function resolveNetUrl(rawUrl, method, remoteBase, offline) {
  if (offline) return null;
  const raw = String(rawUrl || '');
  if (/[\x00-\x1f\x7f]/.test(raw)) return null;
  const meth = String(method || 'GET').toUpperCase();
  if (meth !== 'GET' && meth !== 'HEAD' && meth !== 'POST') return null;

  let base = null, serviceBase = '';
  if (remoteBase) {
    try {
      const parsed = new URL(remoteBase.endsWith('/') ? remoteBase : (remoteBase + '/'));
      if ((parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.origin && parsed.origin !== 'null') {
        base = parsed;
        serviceBase = parsed.pathname.replace(/\/+$/, '');
      }
    } catch (_) {}
  }

  const checkSameOriginRoute = (u, rawInput) => {
    if (meth === 'GET' || meth === 'HEAD') {
      if (isAllowedCasOrKeyHead(u, rawInput)) return true;
    }
    const pfx = serviceBase + '/';
    if (!u.pathname.startsWith(pfx)) return false;
    const rel = u.pathname.slice(pfx.length);
    if (meth === 'GET' || meth === 'HEAD') {
      return rel === 'sea' || rel === 'atlas' || rel === 'peers' ||
        (BLOB_REL_RE.test(rel) && !u.search && !String(rawInput || '').includes('?'));
    }
    return meth === 'POST' && rel === 'publish' && !u.search && !String(rawInput || '').includes('?');
  };

  if (raw.startsWith('/') && !raw.startsWith('//')) {
    if (!base) return null;
    const rawLo = raw.toLowerCase();
    if (raw.includes('?') || raw.includes('#') || raw.includes('\\') || raw.slice(1).includes('//') ||
        rawLo.includes('..') || rawLo.includes('%2e') || rawLo.includes('%2f') || rawLo.includes('%5c')) {
      return null;
    }
    try {
      const u = new URL(raw, base.origin);
      if (u.origin !== base.origin || u.protocol !== base.protocol || u.username || u.password) return null;
      return checkSameOriginRoute(u, raw) ? u.href : null;
    } catch (_) { return null; }
  }

  if (SAFE_REL_RE.test(raw) && !raw.includes('..') && !raw.includes('//')) {
    const pathPart = (raw.includes('?') ? raw.slice(0, raw.indexOf('?')) : raw).toLowerCase();
    if (pathPart.includes('%2e') || pathPart.includes('%2f') || pathPart.includes('%5c') || !base) return null;
    try {
      const u = new URL(raw, base.origin + serviceBase + '/');
      if (u.origin !== base.origin || u.username || u.password) return null;
      return checkSameOriginRoute(u, raw) ? u.href : null;
    } catch (_) { return null; }
  }

  const rawPath = (raw.includes('?') ? raw.slice(0, raw.indexOf('?')) : raw).toLowerCase();
  if (rawPath.includes('..') || rawPath.includes('%2e') || rawPath.includes('\\')) return null;
  let u;
  try { u = new URL(raw); } catch (_) { return null; }
  if (u.username || u.password) return null;
  if (base && u.origin === base.origin && u.protocol === base.protocol) {
    return checkSameOriginRoute(u, raw) ? u.href : null;
  }
  if (meth !== 'GET' && meth !== 'HEAD') return null;
  if (u.protocol !== 'https:' || isPrivateHost(u.hostname)) return null;
  return DEFAULT_ORIGINS.includes(u.origin) ? u.href : null;
}

async function fetchCappedBytes(url, init = {}, maxBytes = MAX_NET_BYTES, timeoutMs = 10000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error('E_NET_TIMEOUT')), timeoutMs);
  try {
    const resp = await fetch(url, Object.assign({}, init, {
      credentials: 'omit',
      redirect: 'error',
      signal: ctrl.signal,
    }));
    const cl = Number(resp.headers.get('content-length') || 0);
    if (cl > maxBytes) throw new Error('E_FUEL: HTTP body exceeds limit');
    const chunks = [];
    let total = 0;
    if (resp.body) {
      const reader = resp.body.getReader();
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) { try { await reader.cancel(); } catch (_) {} throw new Error('E_FUEL: HTTP body exceeds limit'); }
          chunks.push(value);
        }
      }
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { out.set(c, off); off += c.byteLength; }
      return { status: resp.status, ok: resp.ok, bytes: out };
    }
    const u8 = new Uint8Array(await resp.arrayBuffer());
    if (u8.byteLength > maxBytes) throw new Error('E_FUEL: HTTP body exceeds limit');
    return { status: resp.status, ok: resp.ok, bytes: u8 };
  } finally {
    clearTimeout(timer);
  }
}

// ---- Native `desktop_win.shimu` Display Bridge (Zero-Shell POSIX FIFO IPC) ----
export function createFbShmDir(shmBase = (fs.existsSync('/dev/shm') ? '/dev/shm' : os.tmpdir())) {
  const fbDir = fs.mkdtempSync(path.join(shmBase, 'spell_fb_'));
  fs.chmodSync(fbDir, 0o700);
  const fbPaths = [
    path.join(fbDir, '0.rgb'),
    path.join(fbDir, '1.rgb'),
  ];
  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    try { fs.rmSync(fbDir, { recursive: true, force: true }); } catch (_) {}
  };
  process.on('exit', cleanup);
  const dispose = () => {
    process.off('exit', cleanup);
    cleanup();
  };
  return { fbDir, fbPaths, dispose };
}

function spawnNativeDisplay(shimuBin, opts, onEvent) {
  const shmBase = fs.existsSync('/dev/shm') ? '/dev/shm' : os.tmpdir();
  const fifoDir = fs.mkdtempSync(path.join(shmBase, 'spell_ipc_'));
  fs.chmodSync(fifoDir, 0o700);
  const fIn = path.join(fifoDir, 'in.fifo');
  const fOut = path.join(fifoDir, 'out.fifo');
  try {
    execFileSync('mkfifo', ['-m', '0600', fIn, fOut]);
  } catch (err) {
    try { fs.rmSync(fifoDir, { recursive: true, force: true }); } catch (_) {}
    throw err;
  }

  const keepIn = fs.openSync(fIn, fs.constants.O_RDWR);
  const keepOut = fs.openSync(fOut, fs.constants.O_RDWR);
  const childIn = fs.openSync(fIn, fs.constants.O_RDONLY);
  const parentIn = fs.openSync(fIn, fs.constants.O_WRONLY);
  const parentOut = fs.openSync(fOut, fs.constants.O_RDONLY);
  const childOut = fs.openSync(fOut, fs.constants.O_WRONLY);
  fs.closeSync(keepIn);
  fs.closeSync(keepOut);
  try { fs.unlinkSync(fIn); fs.unlinkSync(fOut); fs.rmdirSync(fifoDir); } catch (_) {}

  const winArgs = [
    '--ipc-fds', '3,4',
    path.join(ROOT, 'ext', 'spell', 'desktop_win.shimu'),
    '--w', String(opts.size.w),
    '--h', String(opts.size.h),
    '--title', 'SPELL',
    '--backend', opts.backend,
  ];
  if (opts.noAudio || opts.headless) winArgs.push('--no-audio');

  const child = spawn(shimuBin, winArgs, {
    stdio: ['ignore', 'ignore', 'pipe', childIn, childOut],
    env: Object.assign({}, process.env, { SPELL_ROOT: ROOT }),
  });
  fs.closeSync(childIn);
  fs.closeSync(childOut);

  const inStream = fs.createWriteStream(null, { fd: parentIn });
  const outStream = fs.createReadStream(null, { fd: parentOut });
  inStream.on('error', () => {});
  outStream.on('error', () => {});
  let stderrTail = '';
  child.stderr.on('data', (d) => {
    stderrTail = (stderrTail + d.toString('utf8')).slice(-512);
    if (!opts.headless) process.stderr.write(d);
  });

  const fbShm = createFbShmDir(shmBase);
  const { fbDir, fbPaths } = fbShm;

  let buf = '';
  let closed = false;
  let lastAckSeq = 0;
  let readyResolve = null;
  let readyReject = null;
  let readyClear = () => {};
  const readyPromise = new Promise((resolve, reject) => {
    readyResolve = resolve;
    readyReject = reject;
    const t = setTimeout(() => reject(new Error('desktop_win.shimu ready timeout')), 8000);
    t.unref?.();
    readyClear = () => clearTimeout(t);
  });
  let ackWaiter = null;

  outStream.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let nl;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let ev;
      try { ev = JSON.parse(line); } catch (_) { continue; }
      if (ev.type === 'ready' && readyResolve) {
        readyClear();
        const r = readyResolve; readyResolve = null; readyReject = null; r(ev);
      } else if (ev.type === 'ack') {
        const s = Number(ev.seq) || 0;
        if (s > lastAckSeq) lastAckSeq = s;
        if (ackWaiter && lastAckSeq >= ackWaiter.seq) {
          const w = ackWaiter; ackWaiter = null; w.resolve(ev);
        }
      } else {
        onEvent(ev);
      }
    }
  });

  const exitPromise = new Promise((resolve) => {
    child.on('exit', (code) => {
      closed = true;
      if (readyReject) {
        readyClear();
        const rej = readyReject; readyResolve = null; readyReject = null;
        rej(new Error(`desktop_win.shimu exited early (${code ?? 'signal'}): ${stderrTail.trim()}`));
      }
      if (ackWaiter) { const w = ackWaiter; ackWaiter = null; w.resolve(null); }
      resolve(code ?? 0);
    });
  });

  function send(obj) {
    if (closed) return false;
    try { inStream.write(JSON.stringify(obj) + '\n'); return true; } catch (_) { return false; }
  }

  function waitAck(seq, timeoutMs = 2000) {
    if (closed || lastAckSeq >= seq) return Promise.resolve({ type: 'ack', seq: lastAckSeq });
    return new Promise((resolve) => {
      const timer = setTimeout(() => { if (ackWaiter && ackWaiter.seq === seq) ackWaiter = null; resolve(null); }, timeoutMs);
      ackWaiter = { seq, resolve: (v) => { clearTimeout(timer); resolve(v); } };
    });
  }

  async function close() {
    if (!closed) {
      send({ op: 'quit' });
      try { inStream.end(); } catch (_) {}
      let t1;
      const done = await Promise.race([
        exitPromise,
        new Promise((r) => { t1 = setTimeout(() => r('timeout'), 1500); t1.unref?.(); }),
      ]);
      clearTimeout(t1);
      if (done === 'timeout' && !closed) {
        try { child.kill('SIGTERM'); } catch (_) {}
        let t2;
        await Promise.race([
          exitPromise,
          new Promise((r) => { t2 = setTimeout(r, 500); t2.unref?.(); }),
        ]);
        clearTimeout(t2);
      }
    }
    try { outStream.destroy(); } catch (_) {}
    fbShm.dispose();
  }

  return { readyPromise, fbDir, fbPaths, send, waitAck, close, isClosed: () => closed, lastAck: () => lastAckSeq };
}

// ---- `node:worker_threads` Boot Harness for Exact Production `host/worker_src.js` ----
const WORKER_BOOTSTRAP = `
const { parentPort, workerData } = require('node:worker_threads');
const vm = require('node:vm');
const loadBrowser = (code, filename) =>
  vm.runInThisContext('(function(module, exports){\\n' + code + '\\n})(undefined, undefined);', { filename });
loadBrowser(workerData.engineJs, '01_engine.js');
if (workerData.wasmHostJs) loadBrowser(workerData.wasmHostJs, '03_wasm_host.js');
loadBrowser(workerData.sha256Js, 'host/sha256.js');
loadBrowser(workerData.workerSrcJs, 'host/worker_src.js');
const core = globalThis.__SPELL_CREATE_CORE__((ev) => parentPort.postMessage(ev));
parentPort.on('message', async (msg) => {
  if (!msg || typeof msg.id === 'undefined') return;
  try {
    const res = await core.handle(msg);
    const transfers = res.transfers || [];
    delete res.transfers;
    parentPort.postMessage({ id: msg.id, ok: true, result: res }, transfers);
  } catch (err) {
    parentPort.postMessage({ id: msg.id, ok: false, error: String(err && err.message || err) });
  }
});
`;

function createWorkerClient(workerData, onAsyncEvent) {
  let worker = null;
  let workerGen = 0;
  let nextId = 1;
  let activeRpc = null;
  const rpcQueue = [];
  let recycledBuf = null;

  function terminate() {
    if (worker) { try { worker.terminate(); } catch (_) {} worker = null; }
  }

  function rejectAll(reason) {
    if (activeRpc) {
      clearTimeout(activeRpc.timer);
      const cur = activeRpc; activeRpc = null;
      cur.reject(new Error(reason));
    }
    while (rpcQueue.length > 0) rpcQueue.shift().reject(new Error(reason));
  }

  function dispatchNext() {
    if (activeRpc || rpcQueue.length === 0 || !worker) return;
    const next = rpcQueue.shift();
    activeRpc = next;
    next.timer = setTimeout(() => {
      if (activeRpc !== next) return;
      activeRpc = null;
      terminate();
      const errMsg = `E_FUEL: worker budget exceeded (${next.timeoutMs} ms)`;
      rejectAll(errMsg);
      next.reject(new Error(errMsg));
    }, next.timeoutMs);
    const wire = Object.assign({ id: next.id }, next.msg);
    const xfer = [];
    if (next.msg.cmd === 'step' && recycledBuf && recycledBuf.byteLength > 0) {
      wire.recycleBuf = recycledBuf;
      xfer.push(recycledBuf);
      recycledBuf = null;
    }
    worker.postMessage(wire, xfer);
  }

  function spawnThread() {
    terminate();
    recycledBuf = null;
    const myGen = ++workerGen;
    worker = new Worker(WORKER_BOOTSTRAP, { eval: true, workerData });
    worker.on('message', (d) => {
      if (myGen !== workerGen || !d) return;
      if (d.type === 'net_req' || d.type === 'chan_bcast' || d.type === 'chan_join' || d.type === 'chan_leave') {
        onAsyncEvent(d, myGen);
        return;
      }
      if (!activeRpc || activeRpc.id !== d.id) return;
      const p = activeRpc; activeRpc = null;
      clearTimeout(p.timer);
      if (d.ok) p.resolve(d.result);
      else p.reject(new Error(d.error || 'Worker error'));
      dispatchNext();
    });
    worker.on('error', (e) => {
      if (myGen !== workerGen) return;
      rejectAll('Worker error: ' + String(e && e.message || e));
    });
  }

  function call(msg, timeoutMs = 4000) {
    if (!worker) return Promise.reject(new Error('Worker not initialized'));
    return new Promise((resolve, reject) => {
      rpcQueue.push({ id: nextId++, msg, timeoutMs, timer: null, resolve, reject });
      dispatchNext();
    });
  }

  spawnThread();
  return {
    call,
    terminate,
    getGen: () => workerGen,
    recycle(buf) { if (buf instanceof ArrayBuffer && buf.byteLength > 0) recycledBuf = buf; },
  };
}

// ---- Main Desktop Runtime Orchestrator ----
export async function runDesktop(rawArgv = process.argv.slice(2)) {
  const opts = parseCliArgs(rawArgv);
  if (opts.help) {
    console.log(`Usage: ./dev.sh desktop [target] [options]
  target              magic-home.spell (default), <spell-name>, /c/<sha256>, or local .spell file
  --remote <url>      CES remote base (default: ${DEFAULT_REMOTE})
  --ws <url>          Explicit WebSocket URL override
  --offline           Disable remote HTTP fetches and WebSocket sync
  --headless          Run native desktop_win.shimu in headless mode
  --backend <name>    auto | wayland | x11 | headless (default: auto)
  --size <WxH>        Initial window size (default: 1280x684)
  --snap <file.png>   Save final rendered RGB24 framebuffer as PNG
  --frames <N>        Exit cleanly after N rendered frames
  --store <path>      Persistent KV store JSON path
  --cas <dir>         Content-addressed blob cache directory
  --exec-sh "<cmd>"   Type a shell command into SPELL/OS after boot
  --no-audio          Mute native audio synth
  --js                Force Tier-0 JS fallback instead of shimu.wasm`);
    return { ok: true, help: true };
  }

  const shimuBin = findShimuBin();
  const assets = loadShimuWebAssets(shimuBin);
  const payload = loadSpellPayload(ROOT);
  const sha256Js = fs.readFileSync(path.join(ROOT, 'host', 'sha256.js'), 'utf8');
  const workerSrcJs = fs.readFileSync(path.join(ROOT, 'host', 'worker_src.js'), 'utf8');

  fs.mkdirSync(opts.casDir, { recursive: true });
  const identity = await loadOrMintIdentity(opts.storePath);
  const storeKv = loadLocalStore(opts.storePath, identity);
  const magicHomeSrc = payload.spells['magic-home.spell'] || '';
  const magicHomeSha = magicHomeSrc ? sha256Hex(magicHomeSrc) : '';
  let activeStoreNs = '';
  let needStoreResync = false;
  let storeDirty = false;
  let storeFlushTimer = null;

  function flushStoreSync() {
    if (storeFlushTimer) {
      clearTimeout(storeFlushTimer);
      storeFlushTimer = null;
    }
    if (!storeDirty) return;
    storeDirty = false;
    try { writeJsonAtomic(opts.storePath, storeKv, 0o600); } catch (_) {}
  }

  function scheduleStoreFlush() {
    storeDirty = true;
    if (storeFlushTimer) return;
    storeFlushTimer = setTimeout(() => {
      storeFlushTimer = null;
      flushStoreSync();
    }, STORE_FLUSH_DEBOUNCE_MS);
    storeFlushTimer.unref?.();
  }

  // Content-addressed store (RAM + 64 MiB LRU disk cache)
  const { casMap, casPutDisk } = createDiskCas(opts.casDir, MAX_DISK_CAS_BYTES);
  const hashToName = new Map();
  for (const [fn, txt] of Object.entries(payload.spells)) {
    const h = sha256Hex(txt);
    casMap.set(h, txt);
    hashToName.set(h, fn);
  }

  async function fetchCasBlob(h) {
    if (casMap.has(h)) return casMap.get(h);
    const diskPath = path.join(opts.casDir, h);
    if (fs.existsSync(diskPath)) {
      const txt = fs.readFileSync(diskPath, 'utf8');
      if (sha256Hex(txt) === h) {
        try { const now = new Date(); fs.utimesSync(diskPath, now, now); } catch (_) {}
        casMap.set(h, txt);
        return txt;
      }
      try { fs.unlinkSync(diskPath); } catch (_) {}
    }
    if (opts.offline || !opts.remote) return null;
    const urls = [`${opts.remote}/blob/${h}`];
    try { urls.push(`${new URL(opts.remote).origin}/c/${h}`); } catch (_) {}
    for (const u of urls) {
      try {
        const r = await fetchCappedBytes(u, {}, MAX_CAS_BYTES, 10000);
        if (!r.ok) continue;
        if (sha256Hex(r.bytes) !== h) throw new Error(`E_INTEGRITY: digest mismatch for /c/${h}`);
        const txt = dec.decode(r.bytes);
        casPutDisk(h, txt);
        return txt;
      } catch (e) { if (String(e).includes('E_INTEGRITY')) throw e; }
    }
    return null;
  }

  async function fetchRef(ref, allowLocalFile = false) {
    const clean = String(ref || '').trim();
    if (Object.prototype.hasOwnProperty.call(payload.spells, clean)) return { name: clean, raw: payload.spells[clean] };
    if (Object.prototype.hasOwnProperty.call(payload.spells, clean + '.spell')) {
      return { name: clean + '.spell', raw: payload.spells[clean + '.spell'] };
    }
    const hexMatch = /^(?:\/c\/|blob\/)?([0-9a-f]{64})$/.exec(clean);
    if (hexMatch) {
      const h = hexMatch[1];
      const txt = await fetchCasBlob(h);
      if (txt !== null) return { name: hashToName.get(h) || `c-${h.slice(0, 10)}.spell`, raw: txt };
      throw new Error(`E_NOT_FOUND: /c/${h}`);
    }
    if (clean.startsWith('gh:')) {
      const url = resolveGhRefUrl(clean);
      if (!url) throw new Error(`E_NET_DENIED: invalid gh: ref ${clean}`);
      if (opts.offline) throw new Error(`E_NET_DENIED: offline mode blocks ${clean}`);
      if (!resolveNetUrl(url, 'GET', opts.remote, opts.offline)) {
        throw new Error(`E_NET_DENIED: blocked gh: URL ${clean}`);
      }
      const r = await fetchCappedBytes(url, {}, MAX_CAS_BYTES, 10000);
      if (r.ok) {
        const raw = dec.decode(r.bytes);
        casPutDisk(sha256Hex(r.bytes), raw);
        const tail = clean.slice(3).split('/').pop() || 'gh.spell';
        return { name: tail, raw };
      }
      throw new Error(`E_NOT_FOUND: ${clean}`);
    }
    if (allowLocalFile === true && fs.existsSync(clean) && fs.statSync(clean).isFile()) {
      return { name: path.basename(clean), raw: fs.readFileSync(clean, 'utf8') };
    }
    throw new Error(`E_NOT_FOUND: ${clean}`);
  }

  async function warmChain(src, seen, neededCas, extras) {
    let cur = String(src || '');
    for (let depth = 0; depth < 16; depth++) {
      for (const ln of cur.split('\n')) {
        const t = ln.trim();
        if (/^\/c\/[0-9a-f]{64}$/.test(t) && !seen.has(t)) {
          seen.add(t);
          const got = await fetchRef(t, false);
          neededCas[sha256Hex(got.raw)] = got.raw;
          await warmChain(got.raw, seen, neededCas, extras);
        } else if (t.startsWith('window ') && t.includes('->')) {
          const tok = t.slice(t.indexOf('->') + 2).trim().split(/\s+/)[0];
          if (tok && (/^\/c\/[0-9a-f]{64}$/.test(tok) || tok.startsWith('gh:')) && !seen.has(tok)) {
            seen.add(tok);
            const got = await fetchRef(tok, false);
            neededCas[sha256Hex(got.raw)] = got.raw;
            if (!Object.prototype.hasOwnProperty.call(payload.spells, got.name) && !isForbiddenStoreKey(got.name)) {
              extras[got.name] = got.raw;
            }
            await warmChain(got.raw, seen, neededCas, extras);
          }
        }
      }
      if (!cur.startsWith('#!')) break;
      const nl = cur.indexOf('\n');
      const headerRef = (nl < 0 ? cur.slice(2) : cur.slice(2, nl)).trim().split(/[ \t]+/)[0];
      if (nl >= 0 && cur.slice(nl + 1).startsWith('#!')) {
        await warmChain(cur.slice(nl + 1), seen, neededCas, extras);
      }
      if (!headerRef || seen.has(headerRef)) break;
      seen.add(headerRef);
      const got = await fetchRef(headerRef, false);
      neededCas[sha256Hex(got.raw)] = got.raw;
      if (!Object.prototype.hasOwnProperty.call(payload.spells, got.name) && !isForbiddenStoreKey(got.name)) {
        extras[got.name] = got.raw;
      }
      cur = got.raw;
    }
  }

  // ---- WebSocket Live P2P Relay (`chan_join`, `chan`, `VESSEL`, `B|`) ----
  const effectiveWsUrl = opts.wsUrl || (!opts.offline && opts.remote
    ? `${opts.remote.replace(/^http/i, 'ws')}/ws?m=${encodeURIComponent(identity.machineId)}`
    : '');
  let ws = null;
  let wsOpen = false;
  let wsClosed = false;
  let wsBackoffMs = 500;
  let wsTimer = null;
  let wsConnectedEver = false;
  const pendingWsOut = [];
  const joinedTopics = new Set();
  const explicitTopics = new Set();
  const pendingBcast = [];
  let defaultChanTopic = '';

  function sendWsJson(obj) {
    if (!effectiveWsUrl || wsClosed) return false;
    const text = JSON.stringify(obj);
    if (text.length > 32768) return false;
    if (ws && wsOpen && ws.readyState === 1) {
      try { ws.send(text); return true; } catch (_) { return false; }
    }
    if (pendingWsOut.length >= 32) pendingWsOut.shift();
    pendingWsOut.push(text);
    return false;
  }

  function connectWs() {
    if (!effectiveWsUrl || wsClosed || typeof WebSocket === 'undefined') return;
    try {
      const sock = new WebSocket(effectiveWsUrl);
      ws = sock;
      sock.onopen = () => {
        if (ws !== sock) return;
        wsOpen = true;
        wsConnectedEver = true;
        wsBackoffMs = 500;
        for (const tp of joinedTopics) {
          try { sock.send(JSON.stringify({ type: 'chan_join', topic: tp })); } catch (_) {}
        }
        while (pendingWsOut.length > 0 && sock.readyState === 1) {
          try { sock.send(pendingWsOut.shift()); } catch (_) { break; }
        }
      };
      sock.onmessage = (ev) => {
        if (ws !== sock || typeof ev.data !== 'string') return;
        let d;
        try { d = JSON.parse(ev.data); } catch (_) { return; }
        if (d && d.type === 'chan' && typeof d.msg === 'string') {
          const incoming = String(d.topic || '');
          const pushMsg = (tp, msg) => {
            if (pendingBcast.length >= 256) pendingBcast.shift();
            pendingBcast.push({ topic: tp, msg });
          };
          if (defaultChanTopic && incoming === defaultChanTopic) {
            pushMsg('', d.msg);
            if (explicitTopics.has(incoming)) pushMsg(incoming, d.msg);
          } else {
            pushMsg(incoming, d.msg);
          }
        }
      };
      const onDrop = () => {
        if (ws !== sock) return;
        ws = null; wsOpen = false;
        if (!wsClosed && !wsTimer) {
          const wait = wsBackoffMs;
          wsBackoffMs = Math.min(5000, wsBackoffMs * 2);
          wsTimer = setTimeout(() => { wsTimer = null; connectWs(); }, wait);
        }
      };
      sock.onclose = onDrop;
      sock.onerror = () => { try { sock.close(); } catch (_) {} };
    } catch (_) {}
  }

  // ---- Display, Worker, Input, Framebuffer State ----
  let running = true;
  let dirty = true;
  let hasTickLoop = true;
  let targetFps = 60;
  let winW = opts.size.w;
  let winH = opts.size.h;
  let canvasW = opts.size.w;
  let canvasH = opts.size.h;
  let canvasRgba = null;
  let rgbBuf = null;
  let rootRamp = null;
  let curTitle = 'SPELL';
  let curWorld = null;
  let bootStack = [];
  let fbSlot = 0;
  let frameSeq = 0;
  let lastGestureMs = -1e9;
  let lastNetPostMs = -1e9;
  let inflightNet = 0;
  let pendingMove = null;
  let netDeliveries = 0;
  const inputQueue = [];

  let display = null;
  let workerClient = null;
  const tStart = performance.now();
  const cleanup = async () => {
    running = false;
    wsClosed = true;
    if (wsTimer) { clearTimeout(wsTimer); wsTimer = null; }
    if (ws) { try { ws.close(); } catch (_) {} ws = null; }
    if (workerClient) workerClient.terminate();
    flushStoreSync();
    if (display) await display.close();
  };
  const onSig = () => { running = false; };
  const onExitFlush = () => { flushStoreSync(); };
  process.on('SIGINT', onSig);
  process.on('SIGTERM', onSig);
  process.on('exit', onExitFlush);

  try {
    connectWs();
    display = spawnNativeDisplay(shimuBin, opts, (ev) => {
      if (!ev || typeof ev !== 'object') return;
      if (ev.type === 'close') { running = false; return; }
      if (ev.type === 'mouse' && (ev.action === 'move' || ev.action === 'drag')) {
        pendingMove = [
          Math.floor((Number(ev.x) || 0) * canvasW / Math.max(1, winW)),
          Math.floor((Number(ev.y) || 0) * canvasH / Math.max(1, winH)),
        ];
        return;
      }
      inputQueue.push(ev);
    });

    const readyInfo = await display.readyPromise;
    winW = Number(readyInfo.w) || winW;
    winH = Number(readyInfo.h) || winH;

    async function handleAsyncEvent(ev, gen) {
      if (!ev || !workerClient || gen !== workerClient.getGen()) return;
      if (ev.type === 'chan_join') {
        const rawTp = String(ev.topic || '');
        const tp = rawTp || defaultChanTopic;
        if (tp) {
          if (!joinedTopics.has(tp)) {
            if (joinedTopics.size >= MAX_JOINED_TOPICS) return;
            joinedTopics.add(tp);
          }
          if (rawTp) explicitTopics.add(rawTp);
          sendWsJson({ type: 'chan_join', topic: tp });
        }
        return;
      }
      if (ev.type === 'chan_leave') {
        const rawTp = String(ev.topic || '');
        if (rawTp) {
          explicitTopics.delete(rawTp);
          if (rawTp !== defaultChanTopic) joinedTopics.delete(rawTp);
        }
        return;
      }
      if (ev.type === 'chan_bcast') {
        const rawTp = String(ev.topic || '');
        const tp = rawTp || defaultChanTopic;
        if (tp && !joinedTopics.has(tp)) {
          if (joinedTopics.size >= MAX_JOINED_TOPICS) return;
          joinedTopics.add(tp);
        }
        if (rawTp) explicitTopics.add(rawTp);
        if (tp) sendWsJson({ type: 'chan', topic: tp, msg: String(ev.msg) });
        return;
      }
      if (ev.type === 'net_req') {
        let status = 0, body = '', err = null;
        const method = String(ev.method || 'GET').toUpperCase();
        const rawUrl = String(ev.url || '');
        const blobMatch = method === 'GET' ? BLOB_REL_RE.exec(rawUrl) : null;
        const resolved = resolveNetUrl(rawUrl, method, opts.remote, opts.offline);
        const nowMs = performance.now();
        if (!blobMatch && !resolved) {
          err = 'E_NET_DENIED: blocked URL ' + rawUrl;
        } else if (method === 'POST' && (nowMs - lastGestureMs) >= 5000) {
          err = 'E_NET_DENIED: POST requires recent user gesture';
        } else if (method === 'POST' && (nowMs - lastNetPostMs) < 3000) {
          err = 'E_NET_DENIED: POST cooldown active';
        } else if (inflightNet >= MAX_INFLIGHT_NET) {
          err = 'E_FUEL: concurrent net_req cap exceeded';
        } else {
          if (method === 'POST') lastNetPostMs = nowMs;
          inflightNet++;
          try {
            let satisfied = false;
            if (blobMatch) {
              const txt = await fetchCasBlob(blobMatch[1]);
              if (txt !== null) {
                if (enc.encode(txt).byteLength > MAX_NET_BYTES) throw new Error('E_FUEL: blob exceeds limit');
                status = 200; body = txt; satisfied = true;
              }
            }
            if (!satisfied && resolved) {
              const init = { method };
              if (method === 'POST') {
                init.headers = { 'Content-Type': 'application/json' };
                init.body = String(ev.body || '');
              }
              const r = await fetchCappedBytes(resolved, init, MAX_NET_BYTES, 10000);
              status = r.status;
              body = dec.decode(r.bytes);
              if (blobMatch && r.ok && sha256Hex(r.bytes) === blobMatch[1]) casPutDisk(blobMatch[1], body);
            } else if (!satisfied) {
              status = 404; err = 'E_NOT_FOUND: ' + rawUrl;
            }
          } catch (e) {
            err = String(e && e.message || e);
          } finally {
            inflightNet = Math.max(0, inflightNet - 1);
          }
        }
        if (!running || !workerClient || gen !== workerClient.getGen()) return;
        try {
          await workerClient.call({
            cmd: 'deliver_net',
            epoch: ev.epoch,
            replyCh: ev.replyCh,
            rid: ev.rid,
            url: ev.url,
            status,
            body,
            err,
          }, 2000);
          netDeliveries++;
          dirty = true;
        } catch (_) {}
      }
    }

    workerClient = createWorkerClient(
      { engineJs: assets.engineJs, wasmHostJs: assets.wasmHostJs, sha256Js, workerSrcJs },
      handleAsyncEvent,
    );

    function presentFrame(beeps) {
      if (!canvasRgba) return;
      const rgbLen = canvasW * canvasH * 3;
      if (!rgbBuf || rgbBuf.length !== rgbLen) rgbBuf = new Uint8Array(rgbLen);
      for (let i = 0, j = 0; i < canvasRgba.length; i += 4, j += 3) {
        rgbBuf[j] = canvasRgba[i];
        rgbBuf[j + 1] = canvasRgba[i + 1];
        rgbBuf[j + 2] = canvasRgba[i + 2];
      }
      const fpath = display.fbPaths[fbSlot];
      fbSlot ^= 1;
      fs.writeFileSync(fpath, rgbBuf, { mode: 0o600 });
      frameSeq++;
      display.send({
        op: 'frame',
        seq: frameSeq,
        path: fpath,
        w: canvasW,
        h: canvasH,
        title: curTitle,
        beeps: Array.isArray(beeps) && beeps.length > 0 ? beeps : undefined,
      });
    }

    let pendingBootOp = null;

    function applyWorkerResult(res) {
      if (!res) return;
      const drawOps = [];
      let frameChanged = false;
      for (const op of (res.ops || [])) {
        if (op.kind === 'surface_draw' && op.sid === 's0') drawOps.push(op);
        else if (op.kind === 'surface_filter' && op.sid === 's0') rootRamp = op.ramp;
        else if (op.kind === 'surface_title' && op.sid === 's0') curTitle = String(op.title || 'SPELL');
        else if (op.kind === 'cas_put') casPutDisk(op.hash, op.text);
        else if (op.kind === 'store_put') {
          const r = applyStorePut(storeKv, activeStoreNs, op.key, op.val);
          if (!r.ok) needStoreResync = true;
          else if (r.changed) scheduleStoreFlush();
        } else if (op.kind === 'store_del') {
          const r = applyStoreDel(storeKv, activeStoreNs, op.key);
          if (!r.ok) needStoreResync = true;
          else if (r.changed) scheduleStoreFlush();
        } else if (op.kind === 'surface_boot' && op.ref) {
          pendingBootOp = { kind: 'ref', ref: String(op.ref) };
        } else if (op.kind === 'surface_boot_src' && op.source) {
          pendingBootOp = { kind: 'src', source: String(op.source), name: String(op.name || 'sketch.spell') };
        } else if (op.kind === 'surface_back') {
          pendingBootOp = { kind: 'back' };
        }
      }
      for (const f of (res.frames || [])) {
        if (f.sid !== 's0' || !(f.buf instanceof ArrayBuffer)) continue;
        const wantW = (f.w > 640 || f.h > 400) ? f.w : 640;
        const wantH = (f.w > 640 || f.h > 400) ? f.h : 400;
        if (!canvasRgba || canvasW !== wantW || canvasH !== wantH) {
          canvasW = wantW;
          canvasH = wantH;
          canvasRgba = new Uint8ClampedArray(canvasW * canvasH * 4);
        }
        const src = new Uint8ClampedArray(f.buf);
        if (f.w === canvasW && f.h === canvasH) {
          canvasRgba.set(src);
        } else {
          const s32 = new Uint32Array(f.buf);
          const d32 = new Uint32Array(canvasRgba.buffer);
          for (let py = 0; py < canvasH; py++) {
            const sRow = Math.min(f.h - 1, ((py * f.h) / canvasH) | 0) * f.w;
            const dRow = py * canvasW;
            for (let px = 0; px < canvasW; px++) {
              d32[dRow + px] = s32[sRow + Math.min(f.w - 1, ((px * f.w) / canvasW) | 0)];
            }
          }
        }
        workerClient.recycle(f.buf);
        frameChanged = true;
      }
      if (drawOps.length > 0) {
        if (!canvasRgba) {
          canvasW = winW; canvasH = winH;
          canvasRgba = new Uint8ClampedArray(canvasW * canvasH * 4);
        }
        for (const op of drawOps) draw2dOntoRgba(canvasRgba, canvasW, canvasH, op.cmds, rootRamp);
        frameChanged = true;
      }
      const beeps = Array.isArray(res.beeps) ? res.beeps : [];
      if (frameChanged || beeps.length > 0) presentFrame(beeps);
    }

    async function flushStoreResync() {
      if (!needStoreResync || !workerClient) return;
      needStoreResync = false;
      try {
        await workerClient.call({
          cmd: 'sync_store',
          store: buildStoreSnapshot(storeKv, activeStoreNs, identity),
        }, 2000);
      } catch (_) {}
    }

    async function bootSpell(source, name, pushParent = false, allowPersonalRoot = false, bootState = null) {
      const prev = curWorld;
      const h = sha256Hex(source);
      casPutDisk(h, source);
      const neededCas = Object.create(null);
      neededCas[h] = source;
      const extras = Object.create(null);
      if (!Object.prototype.hasOwnProperty.call(payload.spells, name) && !isForbiddenStoreKey(name)) {
        extras[name] = source;
      }
      await warmChain(source, new Set([h, `/c/${h}`]), neededCas, extras);

      const isPersonalRoot = Boolean(allowPersonalRoot) &&
        name === 'magic-home.spell' &&
        h === magicHomeSha &&
        source === magicHomeSrc;
      const nextStoreNs = isPersonalRoot ? '' : `app:${h}:`;
      const bootStoreSnap = buildStoreSnapshot(storeKv, nextStoreNs, identity);

      defaultChanTopic = `app:${h}`;
      joinedTopics.clear();
      explicitTopics.clear();
      joinedTopics.add(defaultChanTopic);
      sendWsJson({ type: 'chan_join', topic: defaultChanTopic });

      rootRamp = null;
      curTitle = isPersonalRoot ? 'SPELL/OS' : `SPELL — ${name.replace(/(\.c)?\.spell$/i, '')}`;
      activeStoreNs = nextStoreNs;
      if (bootState) bootState.workerBooted = true;
      const res = await workerClient.call({
        cmd: 'boot',
        source,
        name,
        extraSpells: extras,
        cas: neededCas,
        store: bootStoreSnap,
        viewport: { w: winW, h: winH },
      }, 15000);
      const meta = res.meta || {};
      const errs = Array.isArray(meta.errors) ? meta.errors.filter(Boolean) : [];
      if (errs.length > 0) throw new Error('E_BOOT_ERRORS: ' + errs.join('; '));
      hasTickLoop = Boolean(meta.tick);
      targetFps = (meta.fps && meta.fps >= 60) ? 60 : 30;
      if (pushParent && prev) {
        bootStack.push(prev);
        if (bootStack.length > 16) bootStack.shift();
      }
      curWorld = { name, source, sha256: h, meta, isPersonalRoot };
      applyWorkerResult(res);
      await flushStoreResync();
      dirty = true;
    }

    function normKeyEvent(ev) {
      let k = String(ev.key || '').toLowerCase();
      if (k === 'page-up') k = 'pageup';
      else if (k === 'page-down') k = 'pagedown';
      const act = ev.action === 'up' ? 'up' : 'down';
      const mods = (ev.shift ? 1 : 0) | (ev.ctrl ? 2 : 0) | (ev.alt ? 4 : 0);
      const txt = (!ev.ctrl && !ev.alt && typeof ev.text === 'string') ? ev.text : '';
      return { key: k, action: act, text: txt, mods };
    }

    async function typeShellCommand(cmd) {
      lastGestureMs = performance.now();
      for (let i = 0; i < cmd.length; i++) {
        const ch = cmd[i];
        let r;
        if (ch === '\n') r = await workerClient.call({ cmd: 'key', key: 'enter', action: 'down', text: '', mods: 0 });
        else if (ch === ' ') r = await workerClient.call({ cmd: 'key', key: 'space', action: 'down', text: ' ', mods: 0 });
        else r = await workerClient.call({ cmd: 'key', key: ch.toLowerCase(), action: 'down', text: ch, mods: 0 });
        applyWorkerResult(r);
      }
      const er = await workerClient.call({ cmd: 'key', key: 'enter', action: 'down', text: '', mods: 0 });
      applyWorkerResult(er);
      await flushStoreResync();
      dirty = true;
    }

    const initRes = await workerClient.call({
      cmd: 'init',
      payload,
      wasmDeflateB64: assets.wasmDeflateB64,
      forceJs: opts.forceJs,
      allowLayerOverride: false,
      viewport: { w: winW, h: winH },
      store: {},
    }, 20000);
    const runtime = initRes.runtime || 'js';

    const initial = await fetchRef(opts.target, true);
    const cleanTarget = String(opts.target || '').trim();
    const isDirectMagicHome = (cleanTarget === 'magic-home.spell' || cleanTarget === 'magic-home') &&
      initial.name === 'magic-home.spell' &&
      sha256Hex(initial.raw) === magicHomeSha;
    await bootSpell(initial.raw, initial.name, false, isDirectMagicHome);

    let stepCount = 0;
    let execSent = false;
    const paceOnlineHeadless = opts.headless && !opts.offline;

    while (running && !display.isClosed()) {
      const tickT0 = performance.now();

      while (inputQueue.length > 0 && running) {
        const ev = inputQueue.shift();
        if (ev.type === 'key') {
          const nk = normKeyEvent(ev);
          if (nk.action === 'down') lastGestureMs = performance.now();
          if (nk.action === 'down' && nk.key === 'escape' && (nk.mods & 1) && bootStack.length > 0) {
            pendingBootOp = { kind: 'back' };
            continue;
          }
          const r = await workerClient.call({ cmd: 'key', ...nk }, 4000);
          applyWorkerResult(r);
          await flushStoreResync();
          dirty = true;
        } else if (ev.type === 'mouse') {
          const act = ev.action === 'drag' ? 'move' : String(ev.action || 'move');
          if (act === 'down') lastGestureMs = performance.now();
          if (act === 'down' || act === 'up' || act === 'move') {
            const mx = Math.floor((Number(ev.x) || 0) * canvasW / Math.max(1, winW));
            const my = Math.floor((Number(ev.y) || 0) * canvasH / Math.max(1, winH));
            const r = await workerClient.call({ cmd: 'mouse', action: act, button: Number(ev.button) || 1, x: mx, y: my }, 4000);
            applyWorkerResult(r);
            await flushStoreResync();
            dirty = true;
          }
        } else if (ev.type === 'resize') {
          winW = Math.max(64, Math.min(2048, Number(ev.w) | 0));
          winH = Math.max(64, Math.min(1600, Number(ev.h) | 0));
          const r = await workerClient.call({ cmd: 'resize', w: winW, h: winH }, 4000);
          applyWorkerResult(r);
          dirty = true;
        }
      }

      if (opts.execSh && !execSent && stepCount >= 8) {
        execSent = true;
        await typeShellCommand(opts.execSh);
      }

      if (pendingBootOp) {
        const op = pendingBootOp; pendingBootOp = null;
        const bootState = { workerBooted: false };
        try {
          if (op.kind === 'back' && bootStack.length > 0) {
            const prev = bootStack.pop();
            await bootSpell(prev.source, prev.name, false, Boolean(prev.isPersonalRoot), bootState);
          } else if (op.kind === 'ref') {
            const got = await fetchRef(op.ref, false);
            await bootSpell(got.raw, got.name, true, false, bootState);
          } else if (op.kind === 'src') {
            await bootSpell(op.source, op.name, true, false, bootState);
          }
        } catch (e) {
          const errStr = String(e && e.message || e).slice(0, 240);
          if (bootState.workerBooted) {
            if (curWorld) {
              try {
                await bootSpell(curWorld.source, curWorld.name, false, Boolean(curWorld.isPersonalRoot));
                const r = applyStorePut(storeKv, activeStoreNs, '__last_err', errStr);
                if (r.ok && r.changed) scheduleStoreFlush();
                needStoreResync = true;
                await flushStoreResync();
              } catch (_) {
                hasTickLoop = false;
                workerClient.terminate();
              }
            } else {
              hasTickLoop = false;
              workerClient.terminate();
            }
          } else {
            const r = applyStorePut(storeKv, activeStoreNs, '__last_err', errStr);
            if (r.ok && r.changed) scheduleStoreFlush();
            needStoreResync = true;
            await flushStoreResync();
          }
        }
      }

      if (hasTickLoop || dirty || pendingMove || pendingBcast.length > 0) {
        const mv = pendingMove; pendingMove = null;
        const bcastMsgs = pendingBcast.splice(0, pendingBcast.length);
        dirty = false;
        const stepMsg = { cmd: 'step', doTick: hasTickLoop, bcastMsgs, surfEvents: [] };
        if (mv) stepMsg.mouseMove = mv;
        const res = await workerClient.call(stepMsg, 4000);
        applyWorkerResult(res);
        await flushStoreResync();
        stepCount++;
      } else {
        stepCount++;
      }

      if (opts.frames > 0 && stepCount >= opts.frames) break;
      if (frameSeq - display.lastAck() >= 2) await display.waitAck(frameSeq - 1, 1000);

      const stepMs = (opts.headless && !paceOnlineHeadless) ? 1 : (1000 / targetFps);
      const waitMs = Math.max(1, Math.round(stepMs - (performance.now() - tickT0)));
      await new Promise((r) => setTimeout(r, waitMs));
    }

    if (frameSeq > 0) await display.waitAck(frameSeq, 3000);

    if (opts.snap && rgbBuf && canvasW > 0 && canvasH > 0) {
      fs.mkdirSync(path.dirname(path.resolve(opts.snap)), { recursive: true });
      fs.writeFileSync(opts.snap, encodePngRgb24(rgbBuf, canvasW, canvasH));
    }

    const summary = {
      ok: true,
      pid: process.pid,
      runtime,
      backend: readyInfo.backend,
      target: curWorld ? curWorld.name : opts.target,
      sha256: curWorld ? curWorld.sha256 : '',
      w: canvasW,
      h: canvasH,
      frames: stepCount,
      presented: frameSeq,
      ws_connected: wsConnectedEver,
      net_deliveries: netDeliveries,
      handle: storeKv.__id_handle,
      snap: opts.snap || null,
      elapsed_ms: Math.round(performance.now() - tStart),
    };
    if (opts.headless) console.log(JSON.stringify(summary));
    return summary;
  } finally {
    process.off('SIGINT', onSig);
    process.off('SIGTERM', onSig);
    process.off('exit', onExitFlush);
    await cleanup();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runDesktop().catch((err) => {
    console.error('[spell-desktop]', err && err.message ? err.message : err);
    process.exit(1);
  });
}
