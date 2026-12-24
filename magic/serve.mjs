#!/usr/bin/env node
// magic/serve.mjs — Zero-dependency local HTTP + SSE Glass Host for `magic`
//
// Serves `magic/index.html` (Steve Jobs' iPhone Glass) and streams instant
// `event: cast` pushes whenever `shimu --mcp magic/mcp.shimu` updates
// `$MAGIC_STATE_DIR/current.json` (plus serves local `/c/<sha256>` blobs!).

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

fs.mkdirSync(CAS_DIR, { recursive: true });

const clients = new Set();
let lastSeq = -1;
let lastRaw = '';

function readStateRaw() {
  try {
    return fs.readFileSync(STATE_FILE, 'utf8');
  } catch {
    return '';
  }
}

function broadcastIfChanged() {
  const raw = readStateRaw();
  if (!raw || raw === lastRaw) return;
  try {
    const parsed = JSON.parse(raw);
    if (typeof parsed.seq === 'number' && parsed.seq === lastSeq) return;
    lastSeq = typeof parsed.seq === 'number' ? parsed.seq : (lastSeq + 1);
    lastRaw = raw;
    const msg = `event: cast\ndata: ${JSON.stringify(parsed)}\n\n`;
    for (const res of clients) {
      try { res.write(msg); } catch { clients.delete(res); }
    }
  } catch {
    // Ignore mid-write partial reads
  }
}

// Watch state dir + light 200ms poll fallback for rename atomicity across filesystems
try {
  fs.watch(STATE_DIR, () => setTimeout(broadcastIfChanged, 15));
} catch {}
const pollTimer = setInterval(broadcastIfChanged, 200);
pollTimer.unref?.();

const server = http.createServer((req, res) => {
  const u = new URL(req.url || '/', `http://${HOST}:${PORT}`);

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
      spec: 'SPELL/1 (1.0-rc1)',
      glass_url: `http://${HOST}:${PORT}/`,
      mcp_command: 'shimu --mcp magic/mcp.shimu',
      http_cast: `POST http://${HOST}:${PORT}/cast`,
      events_sse: `http://${HOST}:${PORT}/events`,
      state_url: `http://${HOST}:${PORT}/state`,
      cas_prefix: `http://${HOST}:${PORT}/c/`,
      ai_manual: 'AI.md',
      tools: ['cast', 'list_tongues', 'peek', 'seal', 'publish_ces', 'open_room'],
      honest_scope: 'Client-side 60 FPS worlds, public /c/<sha256> CES commons, and P2P Lichen rooms. Not a custodial SaaS database.',
    }, null, 2) + '\n');
    return;
  }

  if (u.pathname === '/cast' && req.method === 'POST') {
    // Strict loopback + JSON CSRF guard: reject cross-origin browser requests!
    const origin = req.headers.origin || '';
    if (origin && !/^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, err: 'E_FORBIDDEN: cross-origin /cast denied' }));
      return;
    }
    const ct = String(req.headers['content-type'] || '');
    if (!ct.toLowerCase().includes('application/json')) {
      res.writeHead(415, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, err: 'E_UNSUPPORTED_MEDIA: require Content-Type: application/json' }));
      return;
    }
    const chunks = [];
    let total = 0;
    req.on('data', (c) => { total += c.length; if (total <= 1024 * 1024) chunks.push(c); });
    req.on('end', () => {
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const src = String(body.source || '');
        if (!src) throw new Error('E_BAD_HEADER: empty source');
        if (src.startsWith('#!')) {
          const nl = src.indexOf('\n');
          const ref = (nl < 0 ? src.slice(2) : src.slice(2, nl)).replace(/\r$/, '').trim();
          if (!ref) throw new Error('E_BAD_HEADER: empty #! reference');
        }
        const h = crypto.createHash('sha256').update(src, 'utf8').digest('hex');
        fs.writeFileSync(path.join(CAS_DIR, h), src, 'utf8');
        let prevSeq = 0;
        try { prevSeq = JSON.parse(readStateRaw()).seq || 0; } catch {}
        const next = {
          seq: prevSeq + 1,
          updated_ms: Date.now(),
          name: String(body.name || 'dream.spell'),
          title: String(body.title || body.name || 'dream'),
          caption: String(body.caption || ''),
          source: src,
          true_name: '/c/' + h,
          bytes: Buffer.byteLength(src, 'utf8'),
          extra_spells: body.extra_spells || {},
          published_url: String(body.published_url || ''),
        };
        const tmp = `${STATE_FILE}.tmp.${Date.now()}`;
        fs.writeFileSync(tmp, JSON.stringify(next), 'utf8');
        fs.renameSync(tmp, STATE_FILE);
        broadcastIfChanged();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, seq: next.seq, true_name: next.true_name, glass_url: `http://${HOST}:${PORT}/` }));
      } catch (e) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, err: String(e && e.message || e) }));
      }
    });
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
    const raw = readStateRaw();
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        res.write(`event: cast\ndata: ${JSON.stringify(parsed)}\n\n`);
      } catch {}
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
        'Content-Type': 'text/plain; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
        'Cache-Control': 'public, max-age=31536000, immutable',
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

server.listen(PORT, HOST, () => {
  console.log(`magic glass -> http://${HOST}:${PORT}/  (state: ${STATE_DIR})`);
});
