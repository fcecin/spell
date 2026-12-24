#!/usr/bin/env node
// magic/serve.mjs — Hardened Local HTTP + SSE Glass Host for `magic`
//
// Security & Closed-Loop Invariants:
//   - Strict loopback `Host` header check (blocks DNS rebinding -> 403)
//   - Strict exact `Origin` check on all mutating POST routes (/cast, /ack, /reset -> 403)
//   - No wildcard `Access-Control-Allow-Origin: *` on local `/c/` blobs
//   - Hard 1 MiB body limit returning HTTP 413 (zero silent truncation)
//   - Full SPELL/1 Line-0 header validation on `/cast`
//   - Unique atomic tmp files + content-hash broadcast (fixes dropped `published_url`)
//   - Bounded CAS disk quota (64 MiB) + `statSync`-gated polling + SSE backpressure drop
//   - Closed-loop `POST /ack` / `GET /ack` + anti-replay on failed seq + `POST /reset`

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HTML_PATH = path.join(__dirname, 'index.html');
const PORT = Number(process.env.MAGIC_PORT || 4319);
const HOST = process.env.MAGIC_HOST || '127.0.0.1';
const STATE_DIR = process.env.MAGIC_STATE_DIR || path.join(os.homedir(), '.shimu', 'magic');
const CAS_DIR = path.join(STATE_DIR, 'cas');
const STATE_FILE = path.join(STATE_DIR, 'current.json');
const ACK_FILE = path.join(STATE_DIR, 'ack.json');

const MAX_BODY_BYTES = 1024 * 1024;           // 1 MiB HTTP POST body limit
const MAX_CAS_DIR_BYTES = 64 * 1024 * 1024;   // 64 MiB total CAS disk cap
const MAX_SSE_BACKLOG = 512 * 1024;           // Drop wedged SSE clients > 512 KiB backlog
const BOOT_H_MAX = 4096;

fs.mkdirSync(CAS_DIR, { recursive: true });

let tmpSeq = 0;
function atomicWriteJson(targetPath, obj) {
  const tmp = `${targetPath}.tmp.${process.pid}.${Date.now()}.${++tmpSeq}`;
  fs.writeFileSync(tmp, JSON.stringify(obj), 'utf8');
  fs.renameSync(tmp, targetPath);
}

function readJsonFile(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function readStateRaw() {
  try {
    return fs.readFileSync(STATE_FILE, 'utf8');
  } catch {
    return '';
  }
}

// Track approximate CAS disk usage cleanly
let casDiskBytes = 0;
try {
  for (const f of fs.readdirSync(CAS_DIR)) {
    try { casDiskBytes += fs.statSync(path.join(CAS_DIR, f)).size; } catch {}
  }
} catch {}

function evictCasIfNeeded(incomingBytes) {
  if (casDiskBytes + incomingBytes <= MAX_CAS_DIR_BYTES) return;
  try {
    const entries = fs.readdirSync(CAS_DIR)
      .filter((f) => /^[0-9a-f]{64}$/.test(f))
      .map((f) => {
        const fp = path.join(CAS_DIR, f);
        try {
          const st = fs.statSync(fp);
          return { fp, size: st.size, mtimeMs: st.mtimeMs };
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort((a, b) => a.mtimeMs - b.mtimeMs);
    for (const ent of entries) {
      if (casDiskBytes + incomingBytes <= MAX_CAS_DIR_BYTES) break;
      try {
        fs.unlinkSync(ent.fp);
        casDiskBytes = Math.max(0, casDiskBytes - ent.size);
      } catch {}
    }
  } catch {}
}

function writeCasBlob(src) {
  const buf = Buffer.from(String(src), 'utf8');
  const h = crypto.createHash('sha256').update(buf).digest('hex');
  const fp = path.join(CAS_DIR, h);
  if (!fs.existsSync(fp)) {
    evictCasIfNeeded(buf.length);
    if (casDiskBytes + buf.length > MAX_CAS_DIR_BYTES) {
      const err = new Error('E_FUEL: local CAS disk quota (64 MiB) exceeded');
      err.httpStatus = 507;
      throw err;
    }
    const tmp = `${fp}.tmp.${process.pid}.${++tmpSeq}`;
    fs.writeFileSync(tmp, buf);
    fs.renameSync(tmp, fp);
    casDiskBytes += buf.length;
  }
  return '/c/' + h;
}

// Normative SPELL/1 Line-0 Header Validation (matches `boot.shimu`!)
function validateSpellLine0(src) {
  if (typeof src !== 'string' || src.length === 0) {
    throw new Error('E_BAD_HEADER: empty source');
  }
  const bytes = Buffer.from(src, 'utf8');
  if (bytes.length < 2 || bytes[0] !== 0x23 || bytes[1] !== 0x21) return; // floor-tape
  let nl = bytes.indexOf(0x0a);
  const lineEnd = nl < 0 ? bytes.length : nl;
  if (lineEnd > BOOT_H_MAX) {
    throw new Error(`E_BAD_HEADER: header line exceeds H_max (${BOOT_H_MAX})`);
  }
  const effectiveEnd = (lineEnd > 0 && bytes[lineEnd - 1] === 0x0d) ? lineEnd - 1 : lineEnd;
  for (let i = 2; i < effectiveEnd; i++) {
    const b = bytes[i];
    if (b === 0x00 || b === 0x0d || b === 0x7f || (b < 0x20 && b !== 0x09)) {
      throw new Error(`E_BAD_HEADER: forbidden control byte 0x${b.toString(16)} in line 0`);
    }
    if (b === 0xc2 && i + 1 < effectiveEnd && bytes[i + 1] >= 0x80 && bytes[i + 1] <= 0x9f) {
      throw new Error('E_BAD_HEADER: forbidden C1 control character in line 0');
    }
  }
  const line0 = bytes.subarray(2, effectiveEnd).toString('utf8');
  const trimmed = line0.replace(/^[ \t]+|[ \t]+$/g, '');
  if (!trimmed) throw new Error('E_BAD_HEADER: empty #! reference');
  const ref = trimmed.split(/[ \t]+/)[0];
  if (ref.startsWith('/c/') && !/^\/c\/[0-9a-f]{64}$/.test(ref)) {
    throw new Error(`E_BAD_HEADER: malformed /c/ digest '${ref}'`);
  }
}

const clients = new Set();
let lastStateHash = '';
let lastStatSig = '';
const deliveredAtBySeq = new Map(); // seq -> first SSE delivery timestamp (detects hung unacked tabs!)

function sseSend(res, eventName, obj) {
  if (res.writableEnded || res.destroyed || res.writableLength > MAX_SSE_BACKLOG) {
    clients.delete(res);
    try { res.end(); } catch {}
    return;
  }
  try {
    res.write(`event: ${eventName}\ndata: ${JSON.stringify(obj)}\n\n`);
  } catch {
    clients.delete(res);
  }
}

function broadcastEvent(eventName, obj) {
  for (const res of Array.from(clients)) sseSend(res, eventName, obj);
}

function broadcastStateIfChanged(force) {
  try {
    const st = fs.statSync(STATE_FILE);
    const sig = `${st.mtimeMs}:${st.size}`;
    if (!force && sig === lastStatSig) return;
    lastStatSig = sig;
  } catch {
    return;
  }
  const raw = readStateRaw();
  if (!raw) return;
  const h = crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
  if (!force && h === lastStateHash) return;
  try {
    const parsed = JSON.parse(raw);
    lastStateHash = h;
    broadcastEvent('cast', parsed);
  } catch {
    // Ignore mid-write partial reads
  }
}

// Light 250ms stat-gated fallback for out-of-band file writes (zero file reads when unchanged!)
const pollTimer = setInterval(() => broadcastStateIfChanged(false), 250);
pollTimer.unref?.();

function isAllowedHostHeader(hostHdr, actualPort) {
  const h = String(hostHdr || '').trim().toLowerCase();
  if (!h) return false;
  return h === `127.0.0.1:${actualPort}` || h === `localhost:${actualPort}` || h === `[::1]:${actualPort}`;
}

function isAllowedOrigin(originHdr, actualPort) {
  const o = String(originHdr || '').trim().toLowerCase();
  if (!o) return true; // Non-browser curl/MCP HTTP clients omit Origin
  return o === `http://127.0.0.1:${actualPort}` || o === `http://localhost:${actualPort}` || o === `http://[::1]:${actualPort}`;
}

function readJsonBody(req, res, onJson) {
  const ct = String(req.headers['content-type'] || '');
  if (!ct.toLowerCase().includes('application/json')) {
    res.writeHead(415, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, err: 'E_UNSUPPORTED_MEDIA: require Content-Type: application/json' }));
    return;
  }
  const cl = Number(req.headers['content-length'] || 0);
  if (cl > MAX_BODY_BYTES) {
    res.writeHead(413, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, err: 'E_PAYLOAD_TOO_LARGE: body exceeds 1 MiB limit' }));
    req.resume();
    return;
  }
  const chunks = [];
  let total = 0;
  let aborted = false;
  req.on('data', (c) => {
    if (aborted) return;
    total += c.length;
    if (total > MAX_BODY_BYTES) {
      aborted = true;
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, err: 'E_PAYLOAD_TOO_LARGE: body exceeds 1 MiB limit' }));
      req.resume();
      return;
    }
    chunks.push(c);
  });
  req.on('end', () => {
    if (aborted) return;
    try {
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      onJson(parsed);
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, err: 'E_BAD_JSON: ' + String(e && e.message || e) }));
    }
  });
}

let actualPort = PORT;

const server = http.createServer((req, res) => {
  // 1. Hard DNS-rebinding defense on EVERY route!
  if (!isAllowedHostHeader(req.headers.host, actualPort)) {
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, err: 'E_FORBIDDEN: invalid Host header' }));
    return;
  }

  let u;
  try {
    u = new URL(req.url || '/', `http://${HOST}:${actualPort}`);
  } catch {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, err: 'E_BAD_URL: malformed request target' }));
    return;
  }

  if (u.pathname === '/' || u.pathname === '/index.html') {
    if (!fs.existsSync(HTML_PATH)) {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end('magic/index.html missing — run: node magic/build.mjs');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(fs.readFileSync(HTML_PATH));
    return;
  }

  if (u.pathname === '/agent.json') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({
      name: 'magic',
      spec: 'SPELL/1 (1.0-rc.1)',
      glass_url: `http://${HOST}:${actualPort}/`,
      mcp_command: 'shimu --mcp magic/mcp.shimu',
      http_cast: `POST http://${HOST}:${actualPort}/cast`,
      http_ack: `GET/POST http://${HOST}:${actualPort}/ack`,
      http_reset: `POST http://${HOST}:${actualPort}/reset`,
      events_sse: `http://${HOST}:${actualPort}/events`,
      state_url: `http://${HOST}:${actualPort}/state`,
      cas_prefix: `http://${HOST}:${actualPort}/c/`,
      ai_manual: 'AI.md',
      tools: ['cast', 'list_tongues', 'peek', 'seal', 'publish_ces', 'open_room', 'reset'],
      glass_clients: clients.size,
      honest_scope: 'Client-side 60 FPS worlds, public /c/<sha256> CES commons, and same-browser cross-tab / Local Cloud channels. Not a custodial SaaS database.',
    }, null, 2) + '\n');
    return;
  }

  if (u.pathname === '/cast' && req.method === 'POST') {
    if (!isAllowedOrigin(req.headers.origin, actualPort)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, err: 'E_FORBIDDEN: cross-origin /cast denied' }));
      return;
    }
    readJsonBody(req, res, (body) => {
      try {
        const src = String(body.source || '');
        validateSpellLine0(src);
        const extraRaw = (body.extra_spells && typeof body.extra_spells === 'object') ? body.extra_spells : {};
        const extraKeys = Object.keys(extraRaw);
        if (extraKeys.length > 16) throw new Error('E_FUEL: too many extra_spells (max 16)');
        const extraSealed = {};
        for (const ek of extraKeys) {
          const ev = typeof extraRaw[ek] === 'string' ? extraRaw[ek] : String(extraRaw[ek] && extraRaw[ek].source || '');
          validateSpellLine0(ev);
          extraSealed[ek] = { source: ev, true_name: writeCasBlob(ev) };
        }
        const tref = writeCasBlob(src);
        const prev = readJsonFile(STATE_FILE);
        const prevSeq = (prev && typeof prev.seq === 'number') ? prev.seq : 0;
        const lines = src.split('\n');
        const stack = [];
        for (let i = 0; i < lines.length && i < 8; i++) {
          const ln = lines[i].trim();
          if (!ln.startsWith('#!')) break;
          const rest = ln.slice(2).trim();
          if (rest) stack.push(rest.split(/[ \t]+/)[0]);
        }
        const next = {
          seq: prevSeq + 1,
          updated_ms: Date.now(),
          name: String(body.name || 'dream.spell'),
          title: String(body.title || body.name || 'dream'),
          caption: String(body.caption || ''),
          source: src,
          true_name: tref,
          bytes: Buffer.byteLength(src, 'utf8'),
          stack,
          extra_spells: extraSealed,
          published_url: String(body.published_url || ''),
        };
        atomicWriteJson(STATE_FILE, next);
        lastStateHash = crypto.createHash('sha256').update(JSON.stringify(next), 'utf8').digest('hex');
        try {
          const st = fs.statSync(STATE_FILE);
          lastStatSig = `${st.mtimeMs}:${st.size}`;
        } catch {}
        if (clients.size > 0) deliveredAtBySeq.set(next.seq, Date.now());
        broadcastEvent('cast', next);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          ok: true,
          seq: next.seq,
          true_name: next.true_name,
          bytes: next.bytes,
          stack: next.stack,
          glass_clients: clients.size,
          glass_url: `http://${HOST}:${actualPort}/`,
        }));
      } catch (e) {
        const status = (e && e.httpStatus) || 400;
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, err: String(e && e.message || e) }));
      }
    });
    return;
  }

  if (u.pathname === '/ack' && req.method === 'POST') {
    if (!isAllowedOrigin(req.headers.origin, actualPort)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, err: 'E_FORBIDDEN: cross-origin /ack denied' }));
      return;
    }
    readJsonBody(req, res, (body) => {
      const ack = {
        seq: Number(body.seq) || 0,
        ok: Boolean(body.ok),
        err: body.err ? String(body.err) : '',
        bloom_ms: Number(body.bloom_ms) || 0,
        tick_ms: Number(body.tick_ms) || 0,
        fps: String(body.fps || ''),
        lineage: Array.isArray(body.lineage) ? body.lineage.map(String) : [],
        pins: Array.isArray(body.pins) ? body.pins.map(String) : [],
        wasm_bytes: Number(body.wasm_bytes) || 0,
        runtime: String(body.runtime || ''),
        isolated_worker: Boolean(body.isolated_worker),
        ts_ms: Date.now(),
      };
      atomicWriteJson(ACK_FILE, ack);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, seq: ack.seq }));
    });
    return;
  }

  if (u.pathname === '/ack' && req.method === 'GET') {
    const ack = readJsonFile(ACK_FILE);
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(ack || { empty: true }));
    return;
  }

  if (u.pathname === '/reset' && req.method === 'POST') {
    if (!isAllowedOrigin(req.headers.origin, actualPort)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, err: 'E_FORBIDDEN: cross-origin /reset denied' }));
      return;
    }
    try { fs.unlinkSync(STATE_FILE); } catch {}
    try { fs.unlinkSync(ACK_FILE); } catch {}
    lastStateHash = '';
    lastStatSig = '';
    deliveredAtBySeq.clear();
    broadcastEvent('reset', { ts_ms: Date.now() });
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, reset: true }));
    return;
  }

  if (u.pathname === '/state') {
    const raw = readStateRaw();
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(raw || '{"empty":true}');
    return;
  }

  if (u.pathname === '/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
    });
    res.write(': magic glass connected\n\n');
    const cur = readJsonFile(STATE_FILE);
    const ack = readJsonFile(ACK_FILE);
    const skipReplay = u.searchParams.get('safe') === '1';
    if (!skipReplay && cur && cur.source) {
      const firstDeliv = deliveredAtBySeq.get(cur.seq) || 0;
      const hungUnacked = firstDeliv > 0 && (!ack || ack.seq !== cur.seq) && (Date.now() - firstDeliv) > 6000;
      // Anti-replay: never blindly replay a cast whose last ack failed OR hung unacked > 6s!
      if ((ack && ack.seq === cur.seq && ack.ok === false) || hungUnacked) {
        sseSend(res, 'last_failed', {
          seq: cur.seq,
          name: cur.name,
          err: (ack && ack.err) ? ack.err : 'previous cast hung without /ack',
        });
      } else {
        if (!firstDeliv) deliveredAtBySeq.set(cur.seq, Date.now());
        sseSend(res, 'cast', cur);
      }
    }
    clients.add(res);
    req.on('close', () => clients.delete(res));
    return;
  }

  if (/^\/c\/[0-9a-f]{64}$/.test(u.pathname)) {
    const h = u.pathname.slice(3);
    const fp = path.join(CAS_DIR, h);
    if (fs.existsSync(fp)) {
      res.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Cache-Control': 'public, max-age=31536000, immutable',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(fs.readFileSync(fp));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('E_NOT_FOUND');
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not found');
});

server.on('error', (err) => {
  if (err && err.code === 'EADDRINUSE') {
    console.error(`magic glass: port ${PORT} on ${HOST} is already in use (set MAGIC_PORT=<port> or stop the existing server).`);
    process.exit(1);
  }
  console.error('magic glass server error:', err && err.message || err);
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  const addr = server.address();
  actualPort = (addr && typeof addr === 'object') ? addr.port : PORT;
  console.log(`magic glass -> http://${HOST}:${actualPort}/  (state: ${STATE_DIR})`);
});
