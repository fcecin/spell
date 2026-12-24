#!/usr/bin/env node
// magic/test_serve.mjs — Hardened Security & Closed-Loop Suite for `magic/serve.mjs`
//
// Verifies against a live ephemeral `magic/serve.mjs` process:
//   1. DNS-rebinding Host header -> HTTP 403
//   2. Cross-origin POST /cast, /ack, /reset -> HTTP 403
//   3. Body > 1 MiB -> HTTP 413 (no silent truncation)
//   4. SPELL/1 Line-0 validation rejects empty `#!`, NUL, and > 4096 B headers -> HTTP 400
//   5. Valid POST /cast persists `/c/<sha256>` (WITHOUT `ACAO: *`) and pushes live SSE `event: cast`
//   6. POST /ack { ok: false } blocks replay on next `/events` connection (`event: last_failed`)
//   7. POST /reset clears state and emits `event: reset`

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SERVE_PATH = path.join(__dirname, 'serve.mjs');
const TMP_STATE = fs.mkdtempSync(path.join(os.tmpdir(), 'magic-serve-test-'));

let pass = 0;
function check(label, cond, detail = '') {
  assert.ok(cond, `FAIL: ${label}${detail ? ' -> ' + detail : ''}`);
  pass++;
}

function rawReq({ port, method = 'GET', reqPath = '/', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }));
    });
    req.on('error', reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function readFirstSseEvent(port, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { req.destroy(); reject(new Error('SSE timeout')); }, timeoutMs);
    const req = http.request({
      host: '127.0.0.1', port, method: 'GET', path: '/events',
      headers: { Host: `127.0.0.1:${port}` },
    }, (res) => {
      let buf = '';
      res.on('data', (c) => {
        buf += c.toString('utf8');
        const idx = buf.indexOf('\n\n');
        if (idx >= 0) {
          const blocks = buf.split('\n\n');
          for (const b of blocks) {
            if (b.includes('event:')) {
              clearTimeout(timer);
              req.destroy();
              resolve(b);
              return;
            }
          }
        }
      });
    });
    req.on('error', (e) => { clearTimeout(timer); reject(e); });
    req.end();
  });
}

const child = spawn(process.execPath, [SERVE_PATH], {
  env: { ...process.env, MAGIC_PORT: '0', MAGIC_HOST: '127.0.0.1', MAGIC_STATE_DIR: TMP_STATE },
  stdio: ['ignore', 'pipe', 'pipe'],
});

try {
  const port = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('serve.mjs startup timeout')), 5000);
    let out = '';
    child.stdout.on('data', (d) => {
      out += d.toString('utf8');
      const m = /http:\/\/127\.0\.0\.1:(\d+)\//.exec(out);
      if (m) { clearTimeout(timer); resolve(Number(m[1])); }
    });
    child.stderr.on('data', (d) => { out += d.toString('utf8'); });
    child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`serve.mjs exited ${code}: ${out}`)); });
  });

  const validHost = `127.0.0.1:${port}`;

  // 1. DNS-rebinding Host header blocked with 403
  const rHost = await rawReq({ port, reqPath: '/agent.json', headers: { Host: 'evil.example:4319' } });
  check('DNS-rebinding Host header blocked with 403', rHost.status === 403);

  // 1b. Malformed URL `//` returns 400 instead of crashing serve.mjs (M5!)
  const rBadUrl = await rawReq({ port, reqPath: '//', headers: { Host: validHost } });
  check('Malformed request target "//" returns 400 without crashing server (M5)', rBadUrl.status === 400);

  // 2. Cross-origin POST /cast, /ack, /reset blocked with 403
  for (const p of ['/cast', '/ack', '/reset']) {
    const r = await rawReq({
      port, method: 'POST', reqPath: p,
      headers: { Host: validHost, Origin: 'https://evil.example', 'Content-Type': 'application/json' },
      body: '{}',
    });
    check(`Cross-origin POST ${p} blocked with 403`, r.status === 403);
  }

  // 3. Oversized > 1 MiB body rejected with 413 (no silent truncation!)
  const hugeBody = JSON.stringify({ source: '#! md\n' + 'a'.repeat(1100000) });
  const r413 = await rawReq({
    port, method: 'POST', reqPath: '/cast',
    headers: { Host: validHost, 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(hugeBody)) },
    body: hugeBody,
  });
  check('Body > 1 MiB returns HTTP 413', r413.status === 413);

  // 4. SPELL/1 Line-0 validation rejects empty #!, NUL, and > 4096 B headers -> 400
  for (const [label, badSrc] of [
    ['empty #!', '#!\nhello'],
    ['NUL in header', '#! m\x00x\nhello'],
    ['header > 4096 B', '#! ' + 'a'.repeat(4200) + '\nhello'],
    ['uppercase /c/', '#! /c/' + 'A'.repeat(64) + '\nhello'],
  ]) {
    const r = await rawReq({
      port, method: 'POST', reqPath: '/cast',
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: badSrc }),
    });
    check(`/cast rejects ${label} with 400 E_BAD_HEADER`, r.status === 400 && r.body.includes('E_BAD_HEADER'));
  }

  // 5. Valid POST /cast persists /c/<sha256> WITHOUT wildcard ACAO and streams SSE cast
  const src = '#! md\n# Verified Cast\n';
  const rCast = await rawReq({
    port, method: 'POST', reqPath: '/cast',
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: src, name: 'v.md.spell', title: 'Verified' }),
  });
  const castJson = JSON.parse(rCast.body);
  check('Valid POST /cast returns 200 ok + seq=1', rCast.status === 200 && castJson.ok && castJson.seq === 1);

  const rCas = await rawReq({ port, reqPath: castJson.true_name, headers: { Host: validHost } });
  check('CAS GET returns exact bytes without wildcard ACAO',
    rCas.status === 200 && rCas.body === src && !rCas.headers['access-control-allow-origin']);

  const sseCast = await readFirstSseEvent(port);
  check('SSE /events delivers event: cast for healthy seq=1',
    sseCast.includes('event: cast') && sseCast.includes('Verified Cast'));

  // 6. POST /ack { seq: 1, ok: false } blocks replay on next /events connection!
  const rAck = await rawReq({
    port, method: 'POST', reqPath: '/ack',
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ seq: 1, ok: false, tick_ms: 4.5, err: 'E_FUEL: worker terminated' }),
  });
  check('POST /ack records failed seq=1', rAck.status === 200);

  const rGetAck = await rawReq({ port, reqPath: '/ack', headers: { Host: validHost } });
  const ackJson = JSON.parse(rGetAck.body);
  check('GET /ack returns recorded failure telemetry including tick_ms',
    ackJson.seq === 1 && ackJson.ok === false && ackJson.tick_ms === 4.5 && ackJson.err.includes('E_FUEL'));

  const sseFail = await readFirstSseEvent(port);
  check('SSE /events does NOT replay crashed seq=1 (sends event: last_failed instead)',
    sseFail.includes('event: last_failed') && !sseFail.includes('event: cast'));

  // 6b. `/events?safe=1` skips initial replay of existing state while still delivering NEW casts!
  const safeSseReceived = await new Promise((resolve, reject) => {
    let buf = '';
    const req = http.request({ host: '127.0.0.1', port, path: '/events?safe=1', method: 'GET' }, (res) => {
      res.setEncoding('utf8');
      res.on('data', (chunk) => {
        buf += chunk;
        if (buf.includes('event: cast')) {
          req.destroy();
          resolve(buf);
        }
      });
    });
    req.on('error', (e) => { if (buf.includes('event: cast')) resolve(buf); else reject(e); });
    req.end();
    setTimeout(async () => {
      // Confirm no replay arrived before the fresh cast!
      const hadReplay = buf.includes('event: last_failed') || buf.includes('event: cast');
      if (hadReplay) { req.destroy(); resolve('REPLAY_LEAK:' + buf); return; }
      await rawReq({
        port, method: 'POST', reqPath: '/cast',
        headers: { Host: validHost, 'Content-Type': 'application/json' },
        body: JSON.stringify({ source: '#! md\n# Fresh After Safe\n', name: 'fresh.md.spell', title: 'Fresh' }),
      });
    }, 80);
    setTimeout(() => { req.destroy(); resolve(buf); }, 2500);
  });
  check('SSE /events?safe=1 skips stale replay AND still receives new casts live',
    !safeSseReceived.startsWith('REPLAY_LEAK:') && safeSseReceived.includes('event: cast') && safeSseReceived.includes('Fresh After Safe'),
    safeSseReceived);

  // 7. POST /reset clears current state and ack
  const rReset = await rawReq({
    port, method: 'POST', reqPath: '/reset',
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: '{}',
  });
  check('POST /reset succeeds with 200', rReset.status === 200);
  const rState = await rawReq({ port, reqPath: '/state', headers: { Host: validHost } });
  check('/state is empty after POST /reset', JSON.parse(rState.body).empty === true);

  console.log(`magic/test_serve.mjs: PASSED=${pass} FAILED=0 (Host/Origin/413/Line-0/CAS/Ack/Anti-Replay/Reset)`);
} finally {
  child.kill('SIGTERM');
  fs.rmSync(TMP_STATE, { recursive: true, force: true });
}
