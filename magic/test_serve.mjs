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
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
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

  // 3. Oversized > 256 KiB body rejected with 413 + > 192 KiB inline spell rejected + > 8 extra_spells rejected (AUD11-16 parity with CES!)
  const hugeBody = JSON.stringify({ source: '#! md\n' + 'a'.repeat(300000) });
  const r413 = await rawReq({
    port, method: 'POST', reqPath: '/cast',
    headers: { Host: validHost, 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(hugeBody)) },
    body: hugeBody,
  });
  check('Body > 256 KiB returns HTTP 413 with security headers',
    r413.status === 413 && r413.headers['x-frame-options'] === 'DENY' && r413.headers['x-content-type-options'] === 'nosniff');

  const overSpellBody = JSON.stringify({ source: '#! md\n' + 'b'.repeat(200000) });
  const rOverSpell = await rawReq({
    port, method: 'POST', reqPath: '/cast',
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: overSpellBody,
  });
  check('Inline spell > 192 KiB (196608 B) returns HTTP 413 E_FUEL',
    rOverSpell.status === 413 && rOverSpell.body.includes('E_FUEL'), rOverSpell.body);

  const nineExtras = {};
  for (let i = 0; i < 9; i++) nineExtras[`h${i}.spell`] = '#! md\n# ok\n';
  const rTooManyExtras = await rawReq({
    port, method: 'POST', reqPath: '/cast',
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: '#! md\n# main\n', extra_spells: nineExtras }),
  });
  check('extra_spells > 8 rejected with E_FUEL (MAX_EXTRA_SPELLS = 8 parity)',
    rTooManyExtras.status === 400 && rTooManyExtras.body.includes('E_FUEL'), rTooManyExtras.body);

  // 3b. Local HTML/API security headers (X-Frame-Options: DENY & X-Content-Type-Options: nosniff)
  const rAgentHdr = await rawReq({ port, reqPath: '/agent.json', headers: { Host: validHost } });
  const rHtmlHdr = await rawReq({ port, reqPath: '/', headers: { Host: validHost } });
  check('serve.mjs sends X-Frame-Options: DENY and X-Content-Type-Options: nosniff on HTML & API responses',
    rAgentHdr.headers['x-frame-options'] === 'DENY' && rAgentHdr.headers['x-content-type-options'] === 'nosniff' &&
    rHtmlHdr.headers['x-frame-options'] === 'DENY' && rHtmlHdr.headers['x-content-type-options'] === 'nosniff',
    JSON.stringify({ agent: rAgentHdr.headers, html: rHtmlHdr.headers }));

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

  // 8. Machine WebSocket (`/ws?m=<id>`): CSWSH Origin check + orthogonal topic `chan` fan-out + `/m/<id>/cast` + `/publish` + `/sea` + `/blob/`
  const cswshStatus = await new Promise((resolve) => {
    const req = http.request({
      host: '127.0.0.1', port, path: '/ws?m=aaaaaaaaaaaaaaaaaaaaaaaa', method: 'GET',
      headers: {
        Host: validHost,
        Origin: 'https://evil.example',
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==',
        'Sec-WebSocket-Version': '13',
      },
    });
    req.on('response', (res) => { res.resume(); resolve(res.statusCode); });
    req.on('upgrade', (_res, sock) => { sock.destroy(); resolve(101); });
    req.on('error', () => resolve(0));
    req.end();
  });
  check('CSWSH cross-origin /ws upgrade rejected with 403', cswshStatus === 403, String(cswshStatus));

  const openWs = (url) => new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const msgs = [];
    ws.addEventListener('message', (ev) => {
      try { msgs.push(JSON.parse(String(ev.data))); } catch {}
    });
    ws.addEventListener('open', () => resolve({ ws, msgs }));
    ws.addEventListener('error', (e) => reject(e));
  });
  const waitForMsg = (msgs, pred, ms = 1500) => new Promise((resolve) => {
    const t0 = Date.now();
    const tick = () => {
      const hit = msgs.find(pred);
      if (hit) return resolve(hit);
      if (Date.now() - t0 > ms) return resolve(null);
      setTimeout(tick, 15);
    };
    tick();
  });

  const MID_A = 'aaaaaaaaaaaaaaaaaaaaaaaa';
  const MID_B = 'bbbbbbbbbbbbbbbbbbbbbbbb';
  const peerA = await openWs(`ws://127.0.0.1:${port}/ws?m=${MID_A}`);
  const peerB = await openWs(`ws://127.0.0.1:${port}/ws?m=${MID_B}`);
  const wA = await waitForMsg(peerA.msgs, (m) => m.type === 'welcome');
  const wB = await waitForMsg(peerB.msgs, (m) => m.type === 'welcome');
  check('WS peerA + peerB receive independent machine welcomes',
    wA && wA.machine_id === MID_A && wB && wB.machine_id === MID_B, JSON.stringify({ wA, wB }));

  // Orthogonal topic-scoped `chan` broadcast across different machines with zero self-echo!
  peerA.ws.send(JSON.stringify({ type: 'chan_join', topic: 'app:coral' }));
  peerB.ws.send(JSON.stringify({ type: 'chan_join', topic: 'app:coral' }));
  await new Promise((r) => setTimeout(r, 30));
  peerA.ws.send(JSON.stringify({ type: 'chan', topic: 'app:coral', msg: 'stroke:3,4,#5ce1e6' }));
  const gotChanB = await waitForMsg(peerB.msgs, (m) => m.type === 'chan' && m.msg === 'stroke:3,4,#5ce1e6');
  await new Promise((r) => setTimeout(r, 60));
  const selfEchoA = peerA.msgs.find((m) => m.type === 'chan' && m.msg === 'stroke:3,4,#5ce1e6');
  check('WS orthogonal topic chan delivers across machines with ZERO self-echo',
    Boolean(gotChanB && gotChanB.topic === 'app:coral' && !selfEchoA), JSON.stringify({ gotChanB, selfEchoA }));

  // Machine cast -> notifies ONLY Machine A (Machine B untouched!)
  const rMachCast = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/cast`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: '#! md\n# Machine A Live\n', name: 'machine-a.md.spell', title: 'Machine A' }),
  });
  check('POST /m/<id>/cast returns 200 with sha256', rMachCast.status === 200);
  const rcJson = JSON.parse(rMachCast.body);
  const castA = await waitForMsg(peerA.msgs, (m) => m.type === 'cast' && m.sha256 === rcJson.sha256);
  await new Promise((r) => setTimeout(r, 60));
  const castB = peerB.msgs.find((m) => m.type === 'cast' && m.sha256 === rcJson.sha256);
  check('POST /m/<id>/cast pushes live ONLY to Machine A (Machine B isolated!)', Boolean(castA && !castB));

  // Immutable publish -> populates /sea, /blob/<sha256>, and /atlas with #c=<sha256> share_url
  const pubSrc = '#! md\n# Machine A Live\n';
  const rPub = await rawReq({
    port, method: 'POST', reqPath: '/publish',
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: pubSrc, name: 'machine-a.md.spell', title: 'Machine A' }),
  });
  const pubJson = JSON.parse(rPub.body);
  check('POST /publish returns share_url, blob_url, sha256, true_name, name, title, bytes',
    rPub.status === 200 && pubJson.ok === true &&
    pubJson.sha256 === rcJson.sha256 &&
    pubJson.true_name === '/c/' + rcJson.sha256 &&
    pubJson.blob_url === `http://${validHost}/blob/${rcJson.sha256}` &&
    pubJson.share_url === `http://${validHost}/#c=${rcJson.sha256}` &&
    pubJson.name === 'machine-a.md.spell' &&
    pubJson.title === 'Machine A' &&
    pubJson.bytes === Buffer.byteLength(pubSrc, 'utf8'), rPub.body);

  const rSea = await rawReq({ port, reqPath: '/sea', headers: { Host: validHost } });
  const seaJson = JSON.parse(rSea.body);
  check('GET /sea lists published program with sha256 & share_url',
    rSea.status === 200 && seaJson.entries.some((e) => e.sha256 === rcJson.sha256 && e.share_url),
    rSea.body);
  const rBlob = await rawReq({ port, reqPath: '/blob/' + rcJson.sha256, headers: { Host: validHost } });
  check('GET /blob/<sha256> serves exact spell text',
    rBlob.status === 200 && rBlob.body === '#! md\n# Machine A Live\n', rBlob.body);

  // 9. Streamable HTTP MCP (`/m/<id>/mcp`): Origin check, initialize, 202 notify, publish, WS ack -> peek!
  const rMcpOrigin = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, Origin: 'https://evil.example', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
  });
  check('Cross-origin POST /m/<id>/mcp rejected with 403', rMcpOrigin.status === 403, String(rMcpOrigin.status));

  const rMcpInit = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
  });
  const initJson = JSON.parse(rMcpInit.body);
  check('POST /m/<id>/mcp initialize returns 200 + protocolVersion 2025-03-26 + 2026 ABI instructions',
    rMcpInit.status === 200 && initJson.result?.protocolVersion === '2025-03-26' &&
    initJson.result?.instructions?.includes('chan_send') &&
    initJson.result?.instructions?.includes('chan_recv') &&
    initJson.result?.instructions?.includes('sys_boot_src') &&
    initJson.result?.instructions?.includes('snd_play'), rMcpInit.body);

  const rMcpNotif = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
  });
  check('POST /m/<id>/mcp notification returns 202', rMcpNotif.status === 202, String(rMcpNotif.status));

  peerA.ws.send(JSON.stringify({
    type: 'ack', seq: rcJson.seq, ok: true, bloom_ms: 9.5, runtime: 'wasm32', isolated_worker: true,
  }));
  await new Promise((r) => setTimeout(r, 40));
  const rMcpPeek = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'peek', arguments: {} } }),
  });
  const peekTxt = JSON.parse(JSON.parse(rMcpPeek.body).result.content[0].text);
  check('POST /m/<id>/mcp peek returns WS browser ack telemetry + source',
    peekTxt.ok === true && peekTxt.last_ack?.ok === true && peekTxt.last_ack?.runtime === 'wasm32' && peekTxt.source.includes('Machine A Live'),
    rMcpPeek.body);

  // 10. GET /atlas + MCP atlas_search / atlas_inspect / atlas_packs
  const rAtlas = await rawReq({ port, reqPath: '/atlas', headers: { Host: validHost } });
  const atlJson = JSON.parse(rAtlas.body);
  check('GET /atlas returns spell-atlas/1 merging repo pack + published program',
    rAtlas.status === 200 && atlJson.format === 'spell-atlas/1' && Boolean(atlJson.nodes[rcJson.sha256]) && Object.keys(atlJson.nodes).length >= 50,
    `nodes=${Object.keys(atlJson.nodes || {}).length}`);

  const rAS = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'atlas_search', arguments: { query: 'mandelbrot' } } }),
  });
  const asTxt = JSON.parse(JSON.parse(rAS.body).result.content[0].text);
  check('MCP atlas_search finds mandelbrot programs in merged atlas with share_url',
    asTxt.ok === true && asTxt.total >= 2 && typeof asTxt.results[0].share_url === 'string' && asTxt.results[0].share_url.includes('/#c='), rAS.body);

  // 10b. MCP publish returns all 7 required fields + newest-first atlas_search ranking & latest_only dedup!
  const v1Src = '#! c-kit\n// studio v1\nint render(int t){return 0;}\n';
  const rPubV1 = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 31, method: 'tools/call',
      params: { name: 'publish', arguments: { source: v1Src, name: 'sprite-studio.c.spell', title: 'Sprite Studio v1' } },
    }),
  });
  const pubV1 = JSON.parse(JSON.parse(rPubV1.body).result.content[0].text);
  check('MCP tools/call publish returns share_url, blob_url, sha256, true_name, name, title, bytes',
    pubV1.ok === true && pubV1.sha256.length === 64 &&
    pubV1.true_name === '/c/' + pubV1.sha256 &&
    pubV1.blob_url === `http://${validHost}/blob/${pubV1.sha256}` &&
    pubV1.share_url === `http://${validHost}/#c=${pubV1.sha256}` &&
    pubV1.name === 'sprite-studio.c.spell' && pubV1.title === 'Sprite Studio v1' &&
    pubV1.bytes === Buffer.byteLength(v1Src, 'utf8'), rPubV1.body);

  await new Promise((r) => setTimeout(r, 15));
  const v2Src = '#! c-kit\n// studio v2\nint render(int t){return 1;}\n';
  const rPubV2 = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 32, method: 'tools/call',
      params: { name: 'publish', arguments: { source: v2Src, name: 'sprite-studio.c.spell', title: 'Sprite Studio Flagship' } },
    }),
  });
  const pubV2 = JSON.parse(JSON.parse(rPubV2.body).result.content[0].text);

  const rRank = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 33, method: 'tools/call', params: { name: 'atlas_search', arguments: { query: 'sprite-studio' } } }),
  });
  const rankTxt = JSON.parse(JSON.parse(rRank.body).result.content[0].text);
  check('MCP atlas_search ranks newest updated_ms first with direct share_url',
    rankTxt.ok === true && rankTxt.total === 2 &&
    rankTxt.results[0].sha256 === pubV2.sha256 && rankTxt.results[1].sha256 === pubV1.sha256 &&
    rankTxt.results[0].updated_ms >= rankTxt.results[1].updated_ms &&
    rankTxt.results[0].share_url === `http://${validHost}/#c=${pubV2.sha256}`, rRank.body);

  const rDedup = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 34, method: 'tools/call', params: { name: 'atlas_search', arguments: { query: 'sprite-studio', latest_only: true } } }),
  });
  const dedupTxt = JSON.parse(JSON.parse(rDedup.body).result.content[0].text);
  check('MCP atlas_search latest_only=true keeps only newest version per distinct name',
    dedupTxt.ok === true && dedupTxt.total === 1 && dedupTxt.results[0].sha256 === pubV2.sha256, rDedup.body);

  const rSeaLatest = await rawReq({ port, reqPath: '/sea?latest=1', headers: { Host: validHost } });
  const seaLatest = JSON.parse(rSeaLatest.body);
  const spriteSea = seaLatest.entries.filter((e) => e.name === 'sprite-studio.c.spell');
  check('GET /sea?latest=1 keeps only newest sprite-studio entry',
    rSeaLatest.status === 200 && spriteSea.length === 1 && spriteSea[0].sha256 === pubV2.sha256, rSeaLatest.body);

  const rSeaLim = await rawReq({ port, reqPath: '/sea?limit=2', headers: { Host: validHost } });
  const seaLim = JSON.parse(rSeaLim.body);
  check('GET /sea?limit=2 honors ?limit=N (1..64) while preserving total count (AUD11-20)',
    rSeaLim.status === 200 && seaLim.ok === true && seaLim.entries.length === 2 && seaLim.count >= 3, rSeaLim.body);

  const rAI = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'atlas_inspect', arguments: { ref: 'c-wasm' } } }),
  });
  const aiTxt = JSON.parse(JSON.parse(rAI.body).result.content[0].text);
  check('MCP atlas_inspect returns c-wasm DAG reverse used_by_nodes + source',
    aiTxt.ok === true && aiTxt.used_by_nodes.length >= 1 && typeof aiTxt.source === 'string' && aiTxt.source.includes('c-wasm'), rAI.body);

  const rAP = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'atlas_packs', arguments: {} } }),
  });
  const apTxt = JSON.parse(JSON.parse(rAP.body).result.content[0].text);
  check('MCP atlas_packs returns spell-pack/1 refs and atlas_url',
    apTxt.ok === true && apTxt.packs.length >= 1 && apTxt.atlas_url.endsWith('/atlas'), rAP.body);

  // 11. MCP literacy (read_guide, resources/list, resources/read, prompts/list) & vision (WS snap -> look image block)
  const rRG = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'read_guide', arguments: { topic: 'c-wasm' } } }),
  });
  const rgTxt = JSON.parse(rRG.body).result.content[0].text;
  check('MCP read_guide(c-wasm) returns exact 1M-pixel limit (no stale 256000) & 2026 WASM32 ABI',
    rgTxt.includes('NO `float`') && rgTxt.includes('on_key') && rgTxt.includes('int fb[1048576]') &&
    rgTxt.includes('W * H <= 1048576') && !rgTxt.includes('256000') &&
    rgTxt.includes('chan_send') && rgTxt.includes('chan_recv') &&
    rgTxt.includes('sys_boot_src') && rgTxt.includes('snd_play') &&
    rgTxt.includes('W > 640 || H > 400'));

  const rRGKit = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 61, method: 'tools/call', params: { name: 'read_guide', arguments: { topic: 'c-kit' } } }),
  });
  const rgKitTxt = JSON.parse(rRGKit.body).result.content[0].text;
  check('MCP read_guide(c-kit) documents chan_send/chan_recv, sys_boot_src, snd_play, 2D additions & on_mouse coords',
    rgKitTxt.includes('chan_send') && rgKitTxt.includes('chan_recv') &&
    rgKitTxt.includes('sys_boot_src') && rgKitTxt.includes('snd_play') &&
    rgKitTxt.includes('fill_grad_v') && rgKitTxt.includes('fill_round_rect') &&
    rgKitTxt.includes('draw_text_center') && rgKitTxt.includes('g, j, p, q, y') &&
    rgKitTxt.includes('W > 640 || H > 400'));

  const rRGLua = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 62, method: 'tools/call', params: { name: 'read_guide', arguments: { topic: 'lua-wasm' } } }),
  });
  const rgLuaTxt = JSON.parse(rRGLua.body).result.content[0].text;
  check('MCP read_guide(lua-wasm) accurately matches lua-wasm.spell fb[256000] & 1M array limit',
    rgLuaTxt.includes('fb[256000]') && rgLuaTxt.includes('W * H <= 256000') && rgLuaTxt.includes('1,048,576'));

  const rRes = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'resources/list', params: {} }),
  });
  check('MCP resources/list returns all 7 spell://guide/* manuals',
    JSON.parse(rRes.body).result.resources.length === 7);

  const fakeSnapB64 = 'LzlqLzRBQVFTS1pKUmdBQkFRQUFBUUFCQUFELzJnPT0=';
  peerA.ws.send(JSON.stringify({ type: 'snap', seq: rcJson.seq, mime: 'image/jpeg', w: 320, h: 200, data: fakeSnapB64 }));
  await new Promise((r) => setTimeout(r, 40));
  const rLook = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'look', arguments: {} } }),
  });
  const lookRes = JSON.parse(rLook.body).result;
  check('MCP look returns multimodal [text, image/jpeg] from live WS browser snap',
    lookRes.content.length === 2 && lookRes.content[1].type === 'image' && lookRes.content[1].data === fakeSnapB64, rLook.body);

  // 12. Web-of-Search MCP schemas, neutral instructions, list_tongues.frame, classic guide_topic, & pin search
  check('initialize.instructions mentions net_get/net_post/net_poll & single-call look neutrally',
    initJson.result.instructions.includes('net_get') &&
    initJson.result.instructions.includes('net_post') &&
    initJson.result.instructions.includes('net_poll') &&
    initJson.result.instructions.includes('look({refresh:true})') &&
    initJson.result.instructions.includes('Nothing is first class'),
    initJson.result.instructions);

  const rTools = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 120, method: 'tools/list', params: {} }),
  });
  const toolsList = JSON.parse(rTools.body).result.tools;
  const tGuide = toolsList.find((t) => t.name === 'read_guide');
  const tPeek = toolsList.find((t) => t.name === 'peek');
  const tSearch = toolsList.find((t) => t.name === 'atlas_search');
  const tState = toolsList.find((t) => t.name === 'machine_state');
  const tDrive = toolsList.find((t) => t.name === 'machine_drive');
  check('tools/list exposes 13 tools with JSON Schema enums on read_guide, peek, atlas_search, machine_state, machine_drive',
    toolsList.length === 13 &&
    Array.isArray(tGuide?.inputSchema?.properties?.topic?.enum) &&
    tGuide.inputSchema.properties.topic.enum.includes('c-kit') &&
    Array.isArray(tPeek?.inputSchema?.properties?.detail?.enum) &&
    tPeek.inputSchema.properties.detail.enum.includes('casefile') &&
    Array.isArray(tSearch?.inputSchema?.properties?.kind?.enum) &&
    tSearch.inputSchema.properties.kind.enum.includes('layer') &&
    Array.isArray(tSearch?.inputSchema?.properties?.pin?.enum) &&
    tSearch.inputSchema.properties.pin.enum.includes('store') &&
    Array.isArray(tState?.inputSchema?.properties?.op?.enum) &&
    tState.inputSchema.properties.op.enum.length === 6 &&
    tDrive?.inputSchema?.properties?.actions?.maxItems === 32 &&
    Boolean(tSearch.inputSchema.properties.query.description),
    JSON.stringify({ count: toolsList.length, tPeek: tPeek?.inputSchema, tState: tState?.inputSchema, tDrive: tDrive?.inputSchema }));

  const rTongues = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 121, method: 'tools/call', params: { name: 'list_tongues', arguments: {} } }),
  });
  const tonguesTxt = JSON.parse(JSON.parse(rTongues.body).result.content[0].text);
  check('list_tongues includes loom, prism, shard, frame, rio, wiretap, halftone, biti in composable_layers (AUD11-20)',
    Array.isArray(tonguesTxt.composable_layers) &&
    ['loom', 'prism', 'shard', 'frame', 'rio', 'wiretap', 'halftone', 'biti'].every((l) => tonguesTxt.composable_layers.includes(l)), rTongues.body);

  const rLayers = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 122, method: 'tools/call', params: { name: 'atlas_search', arguments: { kind: 'layer' } } }),
  });
  const layersTxt = JSON.parse(JSON.parse(rLayers.body).result.content[0].text);
  check('atlas_search({ kind: "layer" }) finds frame.spell',
    layersTxt.ok === true && layersTxt.results.some((r) => r.names.includes('frame.spell')), rLayers.body);

  const rInspFrame = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 123, method: 'tools/call', params: { name: 'atlas_inspect', arguments: { ref: 'frame' } } }),
  });
  const inspFrameTxt = JSON.parse(JSON.parse(rInspFrame.body).result.content[0].text);
  check('atlas_inspect(frame) maps pack layer to guide_topic="classic"',
    inspFrameTxt.ok === true && inspFrameTxt.guide_topic === 'classic', rInspFrame.body);

  // Published program with chan_send / store_put / net_get is discoverable by atlas_search({ pin })
  const chanAppSrc = '#! c-kit\nint render(int t){ chan_send("hi"); store_put("k","v"); net_get("https://ces.pubcom.org/service/spell/sea"); return 0; }\n';
  const rPubChan = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 124, method: 'tools/call',
      params: { name: 'publish', arguments: { source: chanAppSrc, name: 'net-board.c.spell', title: 'Net Board' } },
    }),
  });
  const pubChan = JSON.parse(JSON.parse(rPubChan.body).result.content[0].text);
  const rPinChan = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 125, method: 'tools/call', params: { name: 'atlas_search', arguments: { pin: 'chan' } } }),
  });
  const rPinStore = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 126, method: 'tools/call', params: { name: 'atlas_search', arguments: { pin: 'store' } } }),
  });
  const rPinNet = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 127, method: 'tools/call', params: { name: 'atlas_search', arguments: { pin: 'net' } } }),
  });
  check('atlas_search({ pin: "chan" | "store" | "net" }) finds published program',
    JSON.parse(JSON.parse(rPinChan.body).result.content[0].text).results.some((r) => r.sha256 === pubChan.sha256) &&
    JSON.parse(JSON.parse(rPinStore.body).result.content[0].text).results.some((r) => r.sha256 === pubChan.sha256) &&
    JSON.parse(JSON.parse(rPinNet.body).result.content[0].text).results.some((r) => r.sha256 === pubChan.sha256));

  // 13. cast({ ref }) works in magic/serve.mjs (CAS blob, repo atlas spell, and unknown external /c/<sha256>)
  const rCastRefCas = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 130, method: 'tools/call',
      params: { name: 'cast', arguments: { ref: '/c/' + pubChan.sha256 } },
    }),
  });
  const castRefCas = JSON.parse(JSON.parse(rCastRefCas.body).result.content[0].text);
  const wsCastRef = await waitForMsg(peerA.msgs, (m) => m.type === 'cast' && m.seq === castRefCas.seq);
  check('cast({ ref }) resolves CAS blob and broadcasts ref + sha256 over WS',
    castRefCas.ok === true && castRefCas.sha256 === pubChan.sha256 && castRefCas.ref === '/c/' + pubChan.sha256 &&
    wsCastRef && wsCastRef.ref === '/c/' + pubChan.sha256 && wsCastRef.source === chanAppSrc,
    JSON.stringify({ castRefCas, wsCastRef }));

  const extSha = 'e'.repeat(64);
  const rCastRefExt = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 131, method: 'tools/call',
      params: { name: 'cast', arguments: { ref: '/c/' + extSha, name: 'ext.spell' } },
    }),
  });
  const castRefExt = JSON.parse(JSON.parse(rCastRefExt.body).result.content[0].text);
  const wsCastExt = await waitForMsg(peerA.msgs, (m) => m.type === 'cast' && m.seq === castRefExt.seq);
  check('cast({ ref }) broadcasts external /c/<sha256> ref cleanly even when absent from local CAS',
    castRefExt.ok === true && castRefExt.sha256 === extSha && wsCastExt && wsCastExt.ref === '/c/' + extSha && !wsCastExt.source,
    JSON.stringify({ castRefExt, wsCastExt }));

  // 14. Single-call look({ x, y, w, h, refresh: true }) with req_id, fresh, crop_matched + seq === 0 fix!
  const prevLenA = peerA.msgs.length;
  const lookCropPromise = rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 140, method: 'tools/call',
      params: { name: 'look', arguments: { x: 120, y: 80, w: 320, h: 200, refresh: true } },
    }),
  });
  const snapReqMsg = await waitForMsg(peerA.msgs, (m) => m.type === 'snap_req' && Number(m.req_id) > 0 && peerA.msgs.indexOf(m) >= prevLenA);
  check('single-call look sends snap_req with nonzero req_id + crop coords',
    Boolean(snapReqMsg && snapReqMsg.req_id > 0 && snapReqMsg.x === 120 && snapReqMsg.y === 80 && snapReqMsg.w === 320 && snapReqMsg.h === 200),
    JSON.stringify(snapReqMsg));

  // Reply with seq === 0 (simulating screenshot after sys_boot / sys_boot_src / #c= while curSeq > 0!)
  const cropB64 = 'LzlqLzRBQVFTS1pKUmdBQkFRQUFBUUFCQUFELzJnPT1B';
  peerA.ws.send(JSON.stringify({
    type: 'ack', seq: 0, ok: true, name: 'booted-child.c.spell', title: 'Booted Child', sha256: pubChan.sha256,
    runtime: 'wasm32', isolated_worker: true,
  }));
  peerA.ws.send(JSON.stringify({
    type: 'snap', seq: 0, req_id: snapReqMsg.req_id, mime: 'image/jpeg', w: 320, h: 200,
    crop: { x: 120, y: 80, w: 320, h: 200 }, data: cropB64,
  }));
  const tLook0 = Date.now();
  const rLookCrop = await lookCropPromise;
  const lookCropMs = Date.now() - tLook0;
  const lookCropRes = JSON.parse(rLookCrop.body).result;
  const lookCropMeta = JSON.parse(lookCropRes.content[0].text);
  check('single-call look resolves immediately with fresh=true, crop_matched=true, seq=0 (no blackout!), and ack name',
    lookCropMs < 1000 && lookCropMeta.ok === true && lookCropMeta.has_image === true &&
    lookCropMeta.fresh === true && lookCropMeta.crop_matched === true &&
    lookCropMeta.seq === 0 && lookCropMeta.current_name === 'booted-child.c.spell' &&
    lookCropMeta.crop?.x === 120 && lookCropRes.content[1]?.data === cropB64,
    JSON.stringify({ lookCropMs, lookCropMeta }));

  const rPeekBooted = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 141, method: 'tools/call', params: { name: 'peek', arguments: {} } }),
  });
  const peekBooted = JSON.parse(JSON.parse(rPeekBooted.body).result.content[0].text);
  check('peek prefers last_ack when last_ack.seq === 0 after sys_boot',
    peekBooted.ok === true && peekBooted.seq === 0 && peekBooted.active_name === 'booted-child.c.spell' && peekBooted.sha256 === pubChan.sha256,
    rPeekBooted.body);

  // 15. Empty/default machine peek returns orientation pointers + last-tab disconnect wakes pending look immediately
  const MID_EMPTY = 'cccccccccccccccccccccccc';
  const rPeekEmpty = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_EMPTY}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 150, method: 'tools/call', params: { name: 'peek', arguments: {} } }),
  });
  const peekEmpty = JSON.parse(JSON.parse(rPeekEmpty.body).result.content[0].text);
  check('peek on default/empty machine returns active_name, sea_url, atlas_url, hint',
    peekEmpty.ok === true && peekEmpty.empty === true && peekEmpty.active_name === 'magic-home.spell' &&
    peekEmpty.sea_url?.endsWith('/sea') && peekEmpty.atlas_url?.endsWith('/atlas') && Boolean(peekEmpty.hint),
    rPeekEmpty.body);

  const peerEmpty = await openWs(`ws://127.0.0.1:${port}/ws?m=${MID_EMPTY}`);
  await waitForMsg(peerEmpty.msgs, (m) => m.type === 'welcome');
  const tClose0 = Date.now();
  const closeLookP = rawReq({
    port, method: 'POST', reqPath: `/m/${MID_EMPTY}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 151, method: 'tools/call', params: { name: 'look', arguments: { refresh: true } } }),
  });
  await waitForMsg(peerEmpty.msgs, (m) => m.type === 'snap_req');
  peerEmpty.ws.close();
  const rCloseLook = await closeLookP;
  const closeLookMs = Date.now() - tClose0;
  const closeLookMeta = JSON.parse(JSON.parse(rCloseLook.body).result.content[0].text);
  check('closing last tab wakes pending look immediately (no 1500ms stall)',
    closeLookMs < 800 && closeLookMeta.ok === true && closeLookMeta.fresh === false && closeLookMeta.connected_tabs === 0,
    JSON.stringify({ closeLookMs, closeLookMeta }));

  // 15b. Bidirectional RAM-only RPC in magic/serve.mjs (`machine_state`, `machine_drive`, `peek({detail:"casefile"})`, disconnect wakeup)
  {
    const rRo = await rawReq({
      port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 152, method: 'tools/call',
        params: { name: 'machine_state', arguments: { op: 'put', key: '__id_pub', value: 'bad' } },
      }),
    });
    const jRo = JSON.parse(rRo.body);
    check('serve.mjs machine_state blocks write to read-only __id_pub with E_FORBIDDEN',
      jRo.result.isError === true && jRo.result.content[0].text.includes('E_FORBIDDEN'), rRo.body);

    const prevRpcLen = peerA.msgs.length;
    const stateP = rawReq({
      port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 153, method: 'tools/call',
        params: { name: 'machine_state', arguments: { op: 'export' } },
      }),
    });
    const stateReq = await waitForMsg(peerA.msgs, (m) => m.type === 'rpc_req' && m.op === 'state' && peerA.msgs.indexOf(m) >= prevRpcLen);
    check('serve.mjs machine_state sends rpc_req(op="state") over WS',
      Boolean(stateReq && stateReq.req_id > 0 && stateReq.args?.op === 'export'), JSON.stringify(stateReq));
    peerA.ws.send(JSON.stringify({
      type: 'rpc_res', req_id: stateReq.req_id, ok: true,
      data: { bundle: { 'pet/bob': 'pub:1234' }, count: 1, total_bytes: 15 },
    }));
    const rStateRpc = await stateP;
    const stateOut = JSON.parse(JSON.parse(rStateRpc.body).result.content[0].text);
    check('serve.mjs machine_state resolves immediately with exported bundle',
      stateOut.ok === true && stateOut.op === 'export' && stateOut.data?.bundle?.['pet/bob'] === 'pub:1234', rStateRpc.body);

    const rDrv33 = await rawReq({
      port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 154, method: 'tools/call',
        params: { name: 'machine_drive', arguments: { actions: Array.from({ length: 33 }, () => ({ type: 'key', key: 'a' })) } },
      }),
    });
    check('serve.mjs machine_drive rejects > 32 actions with E_BAD_ARGS',
      JSON.parse(rDrv33.body).result.isError === true && rDrv33.body.includes('E_BAD_ARGS'), rDrv33.body);

    const prevDrvLen = peerA.msgs.length;
    const drvP = rawReq({
      port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 155, method: 'tools/call',
        params: {
          name: 'machine_drive',
          arguments: {
            actions: [{ type: 'key', key: 'c', mods: 2 }, { type: 'paste', text: 'café' }],
            include_casefile: true,
            include_image: true,
          },
        },
      }),
    });
    const drvReq = await waitForMsg(peerA.msgs, (m) => m.type === 'rpc_req' && m.op === 'drive' && peerA.msgs.indexOf(m) >= prevDrvLen);
    const fakePub = 'f'.repeat(64);
    const drvImg = 'LzlqLzRBQVFTS1pKUmdBQkFRQUFBUUFCQUFELzJnPT1F';
    peerA.ws.send(JSON.stringify({
      type: 'rpc_res', req_id: drvReq.req_id, ok: true,
      data: { executed: 2, image_captured: true },
      casefile: {
        active_name: 'booted-child.c.spell',
        active_sha256: pubChan.sha256,
        lineage: ['c-kit.spell', 'booted-child.c.spell'],
        identity: { pub: fakePub, handle: 'id-ffff' },
        store_keys: [{ key: 'pet/bob', bytes: 8 }],
        last_err: '',
        lkg: { recovered_from: '' },
        viewport: [1280, 772],
        tabs: 42,
      },
      snap: { mime: 'image/jpeg', w: 320, h: 200, data: drvImg },
    }));
    const rDrvRpc = await drvP;
    const drvRes = JSON.parse(rDrvRpc.body).result;
    const drvOut = JSON.parse(drvRes.content[0].text);
    check('serve.mjs machine_drive returns Case File (authoritative tabs=1) and attached JPEG image block',
      drvRes.isError === false && drvOut.ok === true && drvOut.executed === 2 &&
      drvOut.casefile?.identity?.pub === fakePub && drvOut.casefile?.tabs === 1 &&
      drvRes.content[1]?.type === 'image' && drvRes.content[1]?.data === drvImg, rDrvRpc.body);

    const prevCfLen = peerA.msgs.length;
    const cfP = rawReq({
      port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 156, method: 'tools/call',
        params: { name: 'peek', arguments: { detail: 'casefile' } },
      }),
    });
    const cfReq = await waitForMsg(peerA.msgs, (m) => m.type === 'rpc_req' && m.op === 'casefile' && peerA.msgs.indexOf(m) >= prevCfLen);
    peerA.ws.send(JSON.stringify({
      type: 'rpc_res', req_id: cfReq.req_id, ok: true,
      data: {
        active_name: 'booted-child.c.spell',
        active_sha256: pubChan.sha256,
        lineage: ['c-kit.spell'],
        identity: { pub: fakePub, handle: 'id-ffff' },
        store_keys: [{ key: 'pet/bob', bytes: 8 }],
        last_err: '',
        lkg: { recovered_from: 'a'.repeat(64) },
        viewport: [640, 400],
        tabs: 1,
      },
    }));
    const rCf = await cfP;
    const cfOut = JSON.parse(JSON.parse(rCf.body).result.content[0].text);
    check('serve.mjs peek({ detail: "casefile" }) queries browser live and returns deterministic Case File',
      cfOut.ok === true && cfOut.detail === 'casefile' && cfOut.live === true &&
      cfOut.identity?.pub === fakePub && cfOut.lkg?.recovered_from === 'a'.repeat(64) &&
      cfOut.viewport?.[0] === 640 && cfOut.tabs === 1, rCf.body);

    // Last-tab disconnect wakes parked RPC immediately (no 2000ms stall)
    const MID_RPC_DROP = 'dddddddddddddddddddddddd';
    const peerDrop = await openWs(`ws://127.0.0.1:${port}/ws?m=${MID_RPC_DROP}`);
    await waitForMsg(peerDrop.msgs, (m) => m.type === 'welcome');
    const tRpcDrop0 = Date.now();
    const dropRpcP = rawReq({
      port, method: 'POST', reqPath: `/m/${MID_RPC_DROP}/mcp`,
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 157, method: 'tools/call',
        params: { name: 'machine_state', arguments: { op: 'list' } },
      }),
    });
    await waitForMsg(peerDrop.msgs, (m) => m.type === 'rpc_req');
    peerDrop.ws.close();
    const rDropRpc = await dropRpcP;
    const dropRpcMs = Date.now() - tRpcDrop0;
    check('serve.mjs last-tab disconnect wakes pending RPC immediately (no 2000ms stall)',
      dropRpcMs < 800 && JSON.parse(rDropRpc.body).result.isError === true && rDropRpc.body.includes('E_DISCONNECTED'),
      JSON.stringify({ dropRpcMs, body: rDropRpc.body }));

    // 15c. AUD11-16: >= 64 KiB inline cast stages cleanly via /stage/<sha> over WS (no wsEncodeFrame drop!) and clears stale machineAcks!
    const MID_BIG = 'abababababababababababab';
    const peerBig = await openWs(`ws://127.0.0.1:${port}/ws?m=${MID_BIG}`);
    await waitForMsg(peerBig.msgs, (m) => m.type === 'welcome');
    // Seed a prior cast + stale ack
    const rSmall = await rawReq({
      port, method: 'POST', reqPath: `/m/${MID_BIG}/cast`,
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: '#! md\n# Small 1\n', name: 'small.md.spell' }),
    });
    const smallJson = JSON.parse(rSmall.body);
    peerBig.ws.send(JSON.stringify({ type: 'ack', seq: smallJson.seq, ok: true, name: 'small.md.spell', runtime: 'wasm32' }));
    await new Promise((r) => setTimeout(r, 30));
    const bigSrc = '#! md\n# Big 72 KiB World\n' + 'x'.repeat(72000) + '\n';
    const rBig = await rawReq({
      port, method: 'POST', reqPath: `/m/${MID_BIG}/cast`,
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({ source: bigSrc, name: 'big72k.md.spell', title: 'Big 72K' }),
    });
    const bigJson = JSON.parse(rBig.body);
    const bigWsMsg = await waitForMsg(peerBig.msgs, (m) => m.type === 'cast' && m.seq === bigJson.seq);
    const rStaged = await rawReq({ port, reqPath: '/stage/' + bigJson.sha256, headers: { Host: validHost } });
    const rPeekBig = await rawReq({
      port, method: 'POST', reqPath: `/m/${MID_BIG}/mcp`,
      headers: { Host: validHost, 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 158, method: 'tools/call', params: { name: 'peek', arguments: {} } }),
    });
    const peekBig = JSON.parse(JSON.parse(rPeekBig.body).result.content[0].text);
    check('serve.mjs >64 KiB inline cast stages cleanly to /stage/<sha>, delivers WS cast without inline source, and clears stale machineAcks (AUD11-16)',
      rBig.status === 200 && bigJson.ok === true &&
      Boolean(bigWsMsg && bigWsMsg.ref === 'stage/' + bigJson.sha256 && bigWsMsg.source === undefined) &&
      rStaged.status === 200 && rStaged.body === bigSrc &&
      peekBig.ok === true && peekBig.last_ack === undefined,
      JSON.stringify({ bigJson, bigWsMsg, hasAck: Boolean(peekBig.last_ack) }));
    peerBig.ws.close();
  }

  peerA.ws.close();
  peerB.ws.close();

  // 16. Direct `magic/app.js` behavioral verification: `req_id` echo on `snap_req` + `IDB_KV` `app:<sha256>:` isolation + `__last_err` bounce-back
  await (async () => {
    const appSrc = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
    const sha256Str = (s) => crypto.createHash('sha256').update(String(s), 'utf8').digest('hex');
    const homeSpell = '#! md\n# Home\n';
    const untrustedSrc = '#! md\n# Untrusted Link\n';
    const untrustedSha = sha256Str(untrustedSrc);

    const idbTables = {
      blobs: new Map(),
      machine: new Map(),
      kv: new Map([['secret', { k: 'secret', v: 'personal-value', ts: 1 }]]),
      spell_id_v1: new Map(),
    };
    const fakeIdb = {
      open() {
        const req = {};
        const db = {
          objectStoreNames: { contains: (n) => Object.prototype.hasOwnProperty.call(idbTables, n) },
          transaction(name) {
            const tbl = idbTables[name];
            const tx = { oncomplete: null, onerror: null };
            const finish = () => queueMicrotask(() => { if (tx.oncomplete) tx.oncomplete(); });
            tx.objectStore = () => ({
              get(k) {
                const r = {};
                queueMicrotask(() => { r.result = tbl.get(k); if (r.onsuccess) r.onsuccess(); finish(); });
                return r;
              },
              getAll() {
                const r = {};
                queueMicrotask(() => { r.result = Array.from(tbl.values()); if (r.onsuccess) r.onsuccess(); finish(); });
                return r;
              },
              put(row) {
                const key = name === 'blobs' ? row.sha : (name === 'kv' ? row.k : row.id);
                tbl.set(key, row);
                finish();
              },
              delete(k) { tbl.delete(k); finish(); },
            });
            return tx;
          },
        };
        queueMicrotask(() => { req.result = db; if (req.onsuccess) req.onsuccess(); });
        return req;
      },
    };

    const makeEl = (tag = 'div') => ({
      tagName: tag.toUpperCase(),
      width: 640,
      height: 400,
      value: '',
      textContent: '',
      style: { setProperty() {} },
      classList: { toggle() {}, add() {}, remove() {} },
      setAttribute() {},
      addEventListener() {},
      appendChild() {},
      focus() {},
      select() {},
      setSelectionRange() {},
      getContext: () => ({ imageSmoothingEnabled: false, drawImage() {} }),
      toDataURL: () => 'data:image/jpeg;base64,LzlqLzRBQVFTS1pKUmdBQkFRQUFBUUFCQUFELzJnPT0=',
    });

    const sentRoomMsgs = [];
    const bootCalls = [];
    const winListeners = new Map();
    let hostHooks = null;
    let hostStoreMirror = {};

    const loc = {
      protocol: 'https:',
      host: 'ces.pubcom.org',
      hostname: 'ces.pubcom.org',
      origin: 'https://ces.pubcom.org',
      pathname: '/service/spell/',
      search: '?m=dddddddddddddddddddddddd',
      hash: '#c=' + untrustedSha,
      href: 'https://ces.pubcom.org/service/spell/?m=dddddddddddddddddddddddd#c=' + untrustedSha,
    };
    const fakeDoc = {
      body: makeEl('body'),
      documentElement: makeEl('html'),
      getElementById: (id) => (id === 'crt-canvas' ? makeEl('canvas') : (id === 'magic-agent-manifest' ? null : makeEl('div'))),
      createElement: (tag) => makeEl(tag),
    };
    const fakeWin = {
      location: loc,
      document: fakeDoc,
      innerWidth: 1280,
      innerHeight: 800,
      history: { state: null, pushState() {}, replaceState() {}, back() {} },
      localStorage: { getItem: () => null, setItem() {} },
      indexedDB: fakeIdb,
      navigator: {},
      performance: { now: () => Date.now() },
      console: { warn() {}, error() {}, log() {} },
      URL,
      URLSearchParams,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      Set,
      Map,
      Promise,
      Object,
      Array,
      Number,
      String,
      Boolean,
      Math,
      JSON,
      RegExp,
      Error,
      setTimeout,
      clearTimeout,
      decodeURIComponent,
      encodeURIComponent,
      addEventListener(ev, fn) {
        if (!winListeners.has(ev)) winListeners.set(ev, []);
        winListeners.get(ev).push(fn);
      },
      __SPELL_REMOTE__: { base: '/service/spell', pack: '/c/' + '0'.repeat(64) },
      __SPELL_WASM_B64__: '',
      __SPELL_PAYLOAD__: {
        spells: {
          'md.spell': '(fn (ctx) ctx)',
          'c-kit.spell': '(fn (ctx) ctx)',
          'magic-home.spell': homeSpell,
          'untrusted.spell': untrustedSrc,
        },
        hashes: {},
      },
      SpellHost: {
        sha256Str,
        sha256U8: (u8) => crypto.createHash('sha256').update(u8).digest('hex'),
        isAllowedNetUrl: () => true,
        extractShebangRef: (s) => {
          if (!String(s).startsWith('#!')) return null;
          const line = String(s).split('\n')[0].slice(2).trim();
          return line ? line.split(/\s+/)[0] : null;
        },
        createFixedLoop() {},
        async createHost(opts) {
          hostHooks = opts;
          hostStoreMirror = Object.assign({}, opts.initialStore || {});
          return {
            runtime: 'wasm32',
            isolatedWorker: true,
            roomConnected: true,
            cloudSurfaces: new Map(),
            audio: { setEnabled() {} },
            setDefaultChanTopic() {},
            sendRoomJson(obj) { sentRoomMsgs.push(obj); return true; },
            setStoreKey(k, v) { hostStoreMirror[k] = String(v); opts.onStorePut(k, String(v)); },
            delStoreKey(k) { delete hostStoreMirror[k]; opts.onStoreDel(k); },
            async boot(src, name) {
              bootCalls.push({ src, name, store: Object.assign({}, hostStoreMirror) });
              if (src.includes('FORCE_COMPILE_ERR')) throw new Error('E_COMPILE: simulated syntax error');
              return { meta: { tick: false, lineage: [name], pins: [] } };
            },
            async step() {},
            async sendResize() {},
            async sendKey() {},
            async sendMouse() {},
          };
        },
      },
    };
    fakeWin.window = fakeWin;
    fakeWin.globalThis = fakeWin;

    vm.runInNewContext(appSrc, fakeWin, { filename: 'magic/app.js' });
    await new Promise((r) => setTimeout(r, 80));

    // (a) Untrusted #c= boot does NOT see personal `/` key 'secret'
    check('magic/app.js isolates IDB_KV on #c= link (personal key hidden from untrusted app)',
      bootCalls.length >= 1 && bootCalls[0].store.secret === undefined,
      JSON.stringify(bootCalls[0]));

    // (b) Untrusted app store_put writes ONLY under app:<sha256>: without clobbering personal `/` key
    hostHooks.onStorePut('secret', 'evil-overwrite');
    hostHooks.onStorePut('note', 'isolated-note');
    await new Promise((r) => setTimeout(r, 20));
    check('magic/app.js namespaces immutable app writes under app:<sha256>: without clobbering personal KV',
      idbTables.kv.get('secret')?.v === 'personal-value' &&
      idbTables.kv.get(`app:${untrustedSha}:secret`)?.v === 'evil-overwrite' &&
      idbTables.kv.get(`app:${untrustedSha}:note`)?.v === 'isolated-note',
      JSON.stringify(Array.from(idbTables.kv.entries())));

    // (c) Failed sys_boot_src from immutable link bounces back with __last_err cleanly without touching personal KV
    await hostHooks.onBootSrc('#! c-kit\nFORCE_COMPILE_ERR\n', 'bad.c.spell');
    await new Promise((r) => setTimeout(r, 20));
    const bounceBoot = bootCalls[bootCalls.length - 1];
    check('magic/app.js preserves __last_err bounce-back on failed sys_boot_src inside immutable link',
      bounceBoot && bounceBoot.src === untrustedSrc &&
      String(bounceBoot.store.__last_err || '').includes('E_COMPILE') &&
      bounceBoot.store.note === 'isolated-note' &&
      !idbTables.kv.has('__last_err'),
      JSON.stringify(bounceBoot));

    // (d) snap_req echoes nonzero req_id back in snap payload
    sentRoomMsgs.length = 0;
    await hostHooks.onRoomMessage({ type: 'snap_req', req_id: 77, x: 10, y: 20, w: 320, h: 200 });
    const snapReply = sentRoomMsgs.find((m) => m.type === 'snap');
    check('magic/app.js echoes d.req_id on live vision snap replies',
      Boolean(snapReply && snapReply.req_id === 77 && snapReply.crop?.x === 10 && snapReply.crop?.y === 20),
      JSON.stringify(snapReply));

    // (e) Navigating back to `/` restores personal KV and hides app:<sha256>: keys
    loc.hash = '';
    for (const fn of (winListeners.get('hashchange') || [])) await fn();
    await new Promise((r) => setTimeout(r, 30));
    const personalBoot = bootCalls[bootCalls.length - 1];
    check('magic/app.js restores personal `/` KV and hides app:<sha256>: keys when leaving immutable hash',
      personalBoot && personalBoot.store.secret === 'personal-value' && personalBoot.store.note === undefined,
      JSON.stringify(personalBoot));
  })();

  // 17. Direct `magic/app.js` Mind-Bridge suite: Sovereign Ed25519 Identity, 3-Slot Atomic LKG Recovery, RPC (`state`/`drive`/`casefile`), Paste/IME/Modifiers
  await (async () => {
    const appSrc = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
    const sha256Str = (s) => crypto.createHash('sha256').update(String(s), 'utf8').digest('hex');
    const homeSpell = '#! md\n# Factory Home\n';
    const rootASpell = '#! md\n# Root A Good\n';
    const rootBSpell = '#! md\n# Root B Crashes\n';
    const rootASha = sha256Str(rootASpell);
    const rootBSha = sha256Str(rootBSpell);

    const sharedIdbTables = {
      blobs: new Map(),
      machine: new Map(),
      kv: new Map([['__id_handle', { k: '__id_handle', v: 'alice-dev', ts: 1 }]]),
      spell_id_v1: new Map(),
    };
    const sharedLs = new Map();

    async function bootFakeApp({ hash = '', withSendPaste = true, failRootB = false } = {}) {
      const sentRoomMsgs = [];
      const bootCalls = [];
      const keyCalls = [];
      const pasteCalls = [];
      const mouseCalls = [];
      const syncStoreCalls = [];
      const winListeners = new Map();
      const canvasListeners = new Map();
      let hostHooks = null;
      let hostStoreMirror = {};

      const makeFakeIdb = () => ({
        open() {
          const req = {};
          const db = {
            objectStoreNames: { contains: (n) => Object.prototype.hasOwnProperty.call(sharedIdbTables, n) },
            transaction(name) {
              const tbl = sharedIdbTables[name];
              const tx = { oncomplete: null, onerror: null };
              const finish = () => queueMicrotask(() => { if (tx.oncomplete) tx.oncomplete(); });
              tx.objectStore = () => ({
                get(k) {
                  const r = {};
                  queueMicrotask(() => { r.result = tbl.get(k); if (r.onsuccess) r.onsuccess(); finish(); });
                  return r;
                },
                getAll() {
                  const r = {};
                  queueMicrotask(() => { r.result = Array.from(tbl.values()); if (r.onsuccess) r.onsuccess(); finish(); });
                  return r;
                },
                put(row) {
                  const key = name === 'blobs' ? row.sha : (name === 'kv' ? row.k : row.id);
                  tbl.set(key, row);
                  finish();
                },
                delete(k) { tbl.delete(k); finish(); },
              });
              return tx;
            },
          };
          queueMicrotask(() => { req.result = db; if (req.onsuccess) req.onsuccess(); });
          return req;
        },
      });

      const makeEl = (tag = 'div', listenerMap = null) => ({
        id: '',
        tagName: tag.toUpperCase(),
        width: 640,
        height: 400,
        value: '',
        textContent: '',
        style: { setProperty() {} },
        classList: { toggle() {}, add() {}, remove() {} },
        setAttribute() {},
        addEventListener(ev, fn) {
          if (listenerMap) {
            if (!listenerMap.has(ev)) listenerMap.set(ev, []);
            listenerMap.get(ev).push(fn);
          }
        },
        appendChild() {},
        focus() {},
        select() {},
        setSelectionRange() {},
        getContext: () => ({ imageSmoothingEnabled: false, drawImage() {} }),
        toDataURL: () => 'data:image/jpeg;base64,LzlqLzRBQVFTS1pKUmdBQkFRQUFBUUFCQUFELzJnPT0=',
      });

      const canvasEl = makeEl('canvas', canvasListeners);
      canvasEl.id = 'crt-canvas';
      const loc = {
        protocol: 'https:',
        host: 'ces.pubcom.org',
        hostname: 'ces.pubcom.org',
        origin: 'https://ces.pubcom.org',
        pathname: '/service/spell/',
        search: '?m=eeeeeeeeeeeeeeeeeeeeeeee',
        hash,
        href: 'https://ces.pubcom.org/service/spell/?m=eeeeeeeeeeeeeeeeeeeeeeee' + hash,
      };
      const fakeDoc = {
        activeElement: canvasEl,
        body: makeEl('body'),
        documentElement: makeEl('html'),
        getElementById: (id) => (id === 'crt-canvas' ? canvasEl : (id === 'magic-agent-manifest' ? null : makeEl('div'))),
        createElement: (tag) => makeEl(tag),
      };
      const fakeWin = {
        location: loc,
        document: fakeDoc,
        innerWidth: 1280,
        innerHeight: 800,
        history: { state: null, pushState() {}, replaceState() {}, back() {} },
        localStorage: {
          getItem: (k) => (sharedLs.has(k) ? sharedLs.get(k) : null),
          setItem: (k, v) => { sharedLs.set(k, String(v)); },
          removeItem: (k) => { sharedLs.delete(k); },
        },
        indexedDB: makeFakeIdb(),
        crypto: crypto.webcrypto,
        navigator: {},
        performance: { now: () => Date.now() },
        console: { warn() {}, error() {}, log() {} },
        URL,
        URLSearchParams,
        TextEncoder,
        TextDecoder,
        Uint8Array,
        Set,
        Map,
        WeakSet,
        Promise,
        Object,
        Array,
        Number,
        String,
        Boolean,
        Math,
        JSON,
        RegExp,
        Error,
        setTimeout,
        clearTimeout,
        decodeURIComponent,
        encodeURIComponent,
        addEventListener(ev, fn) {
          if (!winListeners.has(ev)) winListeners.set(ev, []);
          winListeners.get(ev).push(fn);
        },
        __SPELL_REMOTE__: { base: '/service/spell', pack: '/c/' + '0'.repeat(64) },
        __SPELL_WASM_B64__: '',
        __SPELL_PAYLOAD__: {
          spells: {
            'md.spell': '(fn (ctx) ctx)',
            'magic-home.spell': homeSpell,
          },
          hashes: {},
        },
        SpellHost: {
          sha256Str,
          sha256U8: (u8) => crypto.createHash('sha256').update(u8).digest('hex'),
          isAllowedNetUrl: () => true,
          extractShebangRef: (s) => {
            if (!String(s).startsWith('#!')) return null;
            const line = String(s).split('\n')[0].slice(2).trim();
            return line ? line.split(/\s+/)[0] : null;
          },
          normKey: (e) => String(e.key || '').toLowerCase(),
          keyText: (e) => (String(e.key || '').length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey ? e.key : ''),
          createFixedLoop() {},
          async createHost(opts) {
            hostHooks = opts;
            hostStoreMirror = Object.assign({}, opts.initialStore || {});
            const hostObj = {
              runtime: 'wasm32',
              isolatedWorker: true,
              roomConnected: true,
              cloudSurfaces: new Map(),
              audio: { setEnabled() {} },
              setDefaultChanTopic() {},
              sendRoomJson(obj) { sentRoomMsgs.push(obj); return true; },
              setStoreKey(k, v) { hostStoreMirror[k] = String(v); opts.onStorePut(k, String(v)); },
              delStoreKey(k) { delete hostStoreMirror[k]; opts.onStoreDel(k); },
              async syncStore(mirror) { syncStoreCalls.push(Object.assign({}, mirror)); },
              async boot(src, name) {
                bootCalls.push({ src, name, store: Object.assign({}, hostStoreMirror) });
                if (failRootB && src === rootBSpell) throw new Error('E_CRASH: simulated root B hang');
                return { meta: { tick: false, lineage: ['md.spell', name], pins: [] } };
              },
              async step() {},
              async sendResize() {},
              async sendKey(key, action, text, mods) { keyCalls.push({ key, action, text, mods }); },
              async sendMouse(action, button, x, y) { mouseCalls.push({ action, button, x, y }); },
            };
            if (withSendPaste) {
              hostObj.sendPaste = async (txt) => { pasteCalls.push(txt); };
            }
            return hostObj;
          },
        },
      };
      fakeWin.window = fakeWin;
      fakeWin.globalThis = fakeWin;
      vm.runInNewContext(appSrc, fakeWin, { filename: 'magic/app.js' });
      await new Promise((r) => setTimeout(r, 80));
      return {
        win: fakeWin, doc: fakeDoc, canvasEl, hostHooks,
        getStoreMirror: () => hostStoreMirror,
        sentRoomMsgs, bootCalls, keyCalls, pasteCalls, mouseCalls, syncStoreCalls,
        winListeners, canvasListeners,
      };
    }

    // (a) Boot #1: Mints persistent Ed25519 identity in spell_id_v1, injects read-only __id_pub & preserves custom __id_handle!
    const run1 = await bootFakeApp();
    const id1 = run1.win.__MAGIC__.identity;
    const savedIdRow = sharedIdbTables.spell_id_v1.get('sovereign');
    check('magic/app.js mints persistent Ed25519 identity in spell_id_v1 (privateKey outside Event Horizon) and injects __id_pub + preserved __id_handle',
      /^[0-9a-f]{64}$/.test(id1.pub) && id1.alg === 'ed25519' &&
      savedIdRow && savedIdRow.privateKey && !sharedIdbTables.kv.has('__id_pub') &&
      run1.bootCalls[0].store.__id_pub === id1.pub &&
      run1.bootCalls[0].store.__id_handle === 'alice-dev',
      JSON.stringify({ id1, boot0: run1.bootCalls[0]?.store }));

    // Guest spell cannot overwrite __id_pub via store_put/store_del
    run1.hostHooks.onStorePut('__id_pub', '0'.repeat(64));
    run1.hostHooks.onStoreDel('__id_pub');
    check('magic/app.js blocks guest overwrite/delete of read-only __id_pub',
      run1.getStoreMirror().__id_pub === id1.pub && !sharedIdbTables.kv.has('__id_pub'));

    // (b) RPC `state` (`put` / `get` / `list` / `export` / `import`) + live host.syncStore + __id_pub protection + 4095 B & 64 KiB caps
    run1.sentRoomMsgs.length = 0;
    await run1.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 11, op: 'state', args: { op: 'put', key: 'notes/todo', value: 'ship mind-bridge' } });
    const putRes = run1.sentRoomMsgs.find((m) => m.type === 'rpc_res' && m.req_id === 11);
    check('magic/app.js rpc_req state.put writes IDB_KV and calls host.syncStore immediately without rebooting',
      Boolean(putRes && putRes.ok === true && sharedIdbTables.kv.get('notes/todo')?.v === 'ship mind-bridge' &&
        run1.syncStoreCalls.length >= 1 && run1.syncStoreCalls[run1.syncStoreCalls.length - 1]['notes/todo'] === 'ship mind-bridge'),
      JSON.stringify({ putRes, syncs: run1.syncStoreCalls }));

    await run1.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 12, op: 'state', args: { op: 'put', key: '__id_pub', value: 'spoof' } });
    const roRes = run1.sentRoomMsgs.find((m) => m.type === 'rpc_res' && m.req_id === 12);
    await run1.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 13, op: 'state', args: { op: 'put', key: 'big', value: 'x'.repeat(4096) } });
    const bigRes = run1.sentRoomMsgs.find((m) => m.type === 'rpc_res' && m.req_id === 13);
    check('magic/app.js rpc_req state enforces __id_pub read-only and 4095 B value cap',
      roRes?.ok === false && roRes?.error?.includes('E_FORBIDDEN') &&
      bigRes?.ok === false && bigRes?.error?.includes('E_PAYLOAD_TOO_LARGE'),
      JSON.stringify({ roRes, bigRes }));

    await run1.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 14, op: 'state', args: { op: 'export' } });
    const expRes = run1.sentRoomMsgs.find((m) => m.type === 'rpc_res' && m.req_id === 14);
    await run1.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 15, op: 'state', args: { op: 'import', bundle: { '__id_pub': 'spoof', 'pet/neo': 'pub:9999' } } });
    const impRes = run1.sentRoomMsgs.find((m) => m.type === 'rpc_res' && m.req_id === 15);
    check('magic/app.js rpc_req state export/import round-trips workspace & Petnames while skipping __id_pub',
      expRes?.ok === true && expRes?.data?.bundle?.['notes/todo'] === 'ship mind-bridge' &&
      impRes?.ok === true && impRes?.data?.imported === 1 && impRes?.data?.skipped?.includes('__id_pub') &&
      sharedIdbTables.kv.get('pet/neo')?.v === 'pub:9999' && run1.getStoreMirror().__id_pub === id1.pub,
      JSON.stringify({ expRes, impRes }));

    // (c) RPC `drive` + `casefile`
    run1.keyCalls.length = 0;
    run1.pasteCalls.length = 0;
    run1.mouseCalls.length = 0;
    await run1.hostHooks.onRoomMessage({
      type: 'rpc_req', req_id: 16, op: 'drive',
      args: {
        actions: [
          { type: 'key', key: 's', mods: 2 },
          { type: 'paste', text: 'ação café' },
          { type: 'mouse', action: 'click', x: 50, y: 60, button: 1 },
        ],
        include_casefile: true,
        include_image: true,
      },
    });
    const drvReply = run1.sentRoomMsgs.find((m) => m.type === 'rpc_res' && m.req_id === 16);
    check('magic/app.js rpc_req drive replays key+mods, paste, mouse and returns Case File',
      drvReply?.ok === true && drvReply?.data?.executed === 3 &&
      run1.keyCalls.some((k) => k.key === 's' && k.mods === 2) &&
      run1.pasteCalls.includes('ação café') &&
      run1.mouseCalls.some((m) => m.action === 'down' && m.x === 50 && m.y === 60) &&
      drvReply?.casefile?.identity?.pub === id1.pub &&
      drvReply?.casefile?.store_keys?.some((k) => k.key === 'pet/neo'),
      JSON.stringify({ drvReply, keyCalls: run1.keyCalls, pasteCalls: run1.pasteCalls, mouseCalls: run1.mouseCalls }));

    // (d) Browser keyboard modifiers, `paste` (ignoring #spell-nav-url!), and `compositionend` (Portuguese ã/ç/é)
    run1.keyCalls.length = 0;
    run1.pasteCalls.length = 0;
    for (const fn of (run1.canvasListeners.get('keydown') || [])) {
      fn({ key: 'k', shiftKey: true, ctrlKey: true, altKey: false, metaKey: false, preventDefault() {} });
    }
    for (const fn of (run1.winListeners.get('paste') || [])) {
      fn({ clipboardData: { getData: () => 'pasted-code' }, preventDefault() {} });
    }
    // Focus inside #spell-nav-url -> paste MUST be ignored!
    run1.doc.activeElement = { id: 'spell-nav-url', tagName: 'INPUT' };
    for (const fn of (run1.winListeners.get('paste') || [])) {
      fn({ clipboardData: { getData: () => 'ignored-nav-paste' }, preventDefault() {} });
    }
    run1.doc.activeElement = run1.canvasEl;
    for (const fn of (run1.winListeners.get('compositionend') || [])) {
      fn({ data: 'coração' });
    }
    await new Promise((r) => setTimeout(r, 20));
    check('magic/app.js wires Shift+Ctrl mods=3, canvas paste (skipping #spell-nav-url), and Portuguese IME compositionend',
      run1.keyCalls.some((k) => k.key === 'k' && k.mods === 3) &&
      run1.pasteCalls.includes('pasted-code') &&
      !run1.pasteCalls.includes('ignored-nav-paste') &&
      run1.pasteCalls.includes('coração'),
      JSON.stringify({ keyCalls: run1.keyCalls, pasteCalls: run1.pasteCalls }));

    // (e) 3-Slot Atomic LKG Unbrickability: cast Root A -> cast Root B -> simulate frozen reload -> auto-recover to Root A -> second crash -> factory!
    const actualMid = run1.win.__MAGIC__.machineId;
    check('magic/app.js ignores ?m= query parameter on public remote origin ces.pubcom.org (AUD11-02)',
      /^[a-f0-9]{16,32}$/.test(actualMid) && actualMid !== 'eeeeeeeeeeeeeeeeeeeeeeee',
      actualMid);

    await run1.hostHooks.onRoomMessage({ type: 'cast', seq: 1, sha256: rootASha, name: 'root-a.md.spell', source: rootASpell });
    await run1.hostHooks.onRoomMessage({ type: 'cast', seq: 2, sha256: rootBSha, name: 'root-b.md.spell', source: rootBSpell });
    await new Promise((r) => setTimeout(r, 30));
    check('magic/app.js rotates healthy roots into current (B) + previous (A) slots and clears lkg_booting on ack(ok:true)',
      sharedIdbTables.machine.get('current:' + actualMid)?.sha256 === rootBSha &&
      sharedIdbTables.machine.get('previous:' + actualMid)?.sha256 === rootASha &&
      !sharedLs.get('spell-lkg-booting-v1:' + actualMid));

    // Simulate reload where Root B previously froze before ack(ok:true) (`lkg_booting` still set to rootBSha!)
    sharedLs.set('spell-lkg-booting-v1:' + actualMid, rootBSha);
    const run2 = await bootFakeApp({ withSendPaste: false });
    const cf2 = run2.win.__MAGIC__.getCaseFile();
    check('magic/app.js reload preserves exact Ed25519 __id_pub AND auto-recovers LKG from crashed Root B -> Root A with __last_err & Case File',
      run2.win.__MAGIC__.identity.pub === id1.pub &&
      run2.win.__MAGIC__.getWorld()?.trueName === rootASha &&
      run2.bootCalls[0]?.store?.__last_err === 'LKG recovered from crashed root ' + rootBSha.slice(0, 12) &&
      cf2.lkg.recovered_from === rootBSha &&
      cf2.last_err === 'LKG recovered from crashed root ' + rootBSha.slice(0, 12),
      JSON.stringify({ id2: run2.win.__MAGIC__.identity, world: run2.win.__MAGIC__.getWorld()?.name, cf2 }));

    // Also verify paste fallback via host.sendKey when host.sendPaste is absent (run2 has withSendPaste: false)
    run2.keyCalls.length = 0;
    for (const fn of (run2.winListeners.get('paste') || [])) {
      fn({ clipboardData: { getData: () => 'ab\n' }, preventDefault() {} });
    }
    await new Promise((r) => setTimeout(r, 20));
    check('magic/app.js paste falls back cleanly to host.sendKey when host.sendPaste is not yet present',
      run2.keyCalls.map((k) => k.key).join(',') === 'a,b,enter',
      JSON.stringify(run2.keyCalls));

    // Simulate second crash on Root A (now no `previous` remains) -> must fall back all the way to factory `magic-home.spell`!
    sharedLs.set('spell-lkg-booting-v1:' + actualMid, rootASha);
    const run3 = await bootFakeApp();
    const cf3 = run3.win.__MAGIC__.getCaseFile();
    check('magic/app.js cascades second LKG crash (no previous) cleanly to factory magic-home.spell',
      run3.win.__MAGIC__.getWorld()?.name === 'magic-home.spell' &&
      cf3.lkg.recovered_from === rootASha &&
      cf3.last_err === 'LKG recovered from crashed root ' + rootASha.slice(0, 12),
      JSON.stringify({ world: run3.win.__MAGIC__.getWorld()?.name, cf3 }));

    // (f) Default __id_handle (`<pigment>-<first4hex>`) when __id_handle is deleted + 64 KiB store cap + 32 KiB rpc_res frame guard
    run3.sentRoomMsgs.length = 0;
    await run3.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 20, op: 'state', args: { op: 'del', key: '__id_handle' } });
    const defHandle = run3.win.__MAGIC__.identity.handle;
    check('magic/app.js defaults __id_handle to <pigment>-<first4hex> when no custom handle is in IDB_KV',
      new RegExp('^[a-z]+-' + id1.pub.slice(0, 4) + '$').test(defHandle) && !defHandle.startsWith('id-') && run3.getStoreMirror().__id_handle === defHandle,
      JSON.stringify({ defHandle, mirror: run3.getStoreMirror().__id_handle }));

    const hugeImport = {};
    for (let i = 0; i < 18; i++) hugeImport['k' + i] = 'v'.repeat(4000); // 72 KiB > 64 KiB cap!
    await run3.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 21, op: 'state', args: { op: 'import', bundle: hugeImport } });
    const capRes = run3.sentRoomMsgs.find((m) => m.type === 'rpc_res' && m.req_id === 21);
    check('magic/app.js rpc_req state.import enforces 64 KiB total store cap atomically without partial writes',
      capRes?.ok === false && capRes?.error?.includes('E_FUEL') && !sharedIdbTables.kv.has('k0'),
      JSON.stringify(capRes));

    const midImport = {};
    for (let i = 0; i < 10; i++) midImport['m' + i] = 'w'.repeat(3800); // ~38 KiB (<= 64 KiB store, > 32 KiB WS frame)
    await run3.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 22, op: 'state', args: { op: 'import', bundle: midImport } });
    await run3.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 23, op: 'state', args: { op: 'export' } });
    const overFrameRes = run3.sentRoomMsgs.find((m) => m.type === 'rpc_res' && m.req_id === 23);
    check('magic/app.js sendRpcRes guards 32 KiB WS frame limit cleanly on large export',
      overFrameRes?.ok === false && overFrameRes?.error?.includes('E_PAYLOAD_TOO_LARGE'),
      JSON.stringify(overFrameRes));
  })();

  // 18. Audit-11 Hardening Suite for `magic/app.js`:
  //     AUD11-08 Reset with os_mat, AUD11-02 ?m= localhost vs remote + immutable machine_state/cast guards,
  //     AUD11-03 ?pack= untrusted isolation, AUD11-04 sys_boot/sys_boot_src isolation + sys_back restore,
  //     AUD11-13 store caps / Object.create(null) / reserved app:/pack: keys / __last_err guard,
  //     AUD11-17 25s WS keepalive ping.
  await (async () => {
    const appSrc = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
    const sha256Str = (s) => crypto.createHash('sha256').update(String(s), 'utf8').digest('hex');
    const homeSpell = '#! md\n# Factory Home\n';
    const worldSpell = '#! md\n# Third Party World\n';
    const worldSha = sha256Str(worldSpell);
    const evilPackHash = '9'.repeat(64);
    const defaultPackHash = '1'.repeat(64);

    async function launchApp({
      hostname = 'ces.pubcom.org',
      protocol = 'https:',
      search = '',
      hash = '',
      remote = { base: '/service/spell', pack: '/c/' + defaultPackHash },
      payloadExtra = {},
      initialKv = [['secret', 'top-secret'], ['os_mat', 'slate']],
      initialMachine = [],
    } = {}) {
      const idbTables = {
        blobs: new Map(),
        machine: new Map(initialMachine),
        kv: new Map(initialKv.map(([k, v]) => [k, { k, v, ts: 1 }])),
        spell_id_v1: new Map(),
      };
      const ls = new Map();
      const fakeIdb = {
        open() {
          const req = {};
          const db = {
            objectStoreNames: { contains: (n) => Object.prototype.hasOwnProperty.call(idbTables, n) },
            transaction(name) {
              const tbl = idbTables[name];
              const tx = { oncomplete: null, onerror: null };
              const finish = () => queueMicrotask(() => { if (tx.oncomplete) tx.oncomplete(); });
              tx.objectStore = () => ({
                get(k) {
                  const r = {};
                  queueMicrotask(() => { r.result = tbl.get(k); if (r.onsuccess) r.onsuccess(); finish(); });
                  return r;
                },
                getAll() {
                  const r = {};
                  queueMicrotask(() => { r.result = Array.from(tbl.values()); if (r.onsuccess) r.onsuccess(); finish(); });
                  return r;
                },
                put(row) {
                  const key = name === 'blobs' ? row.sha : (name === 'kv' ? row.k : row.id);
                  tbl.set(key, row);
                  finish();
                },
                delete(k) { tbl.delete(k); finish(); },
              });
              return tx;
            },
          };
          queueMicrotask(() => { req.result = db; if (req.onsuccess) req.onsuccess(); });
          return req;
        },
      };

      const elementsById = new Map();
      const makeEl = (tag = 'div') => {
        const listeners = new Map();
        const el = {
          _id: '',
          get id() { return this._id; },
          set id(v) { this._id = v; if (v) elementsById.set(v, el); },
          tagName: tag.toUpperCase(),
          width: 640,
          height: 400,
          value: '',
          textContent: '',
          style: { setProperty() {} },
          classList: { toggle() {}, add() {}, remove() {} },
          setAttribute() {},
          addEventListener(ev, fn) {
            if (!listeners.has(ev)) listeners.set(ev, []);
            listeners.get(ev).push(fn);
          },
          async click() {
            for (const fn of (listeners.get('click') || [])) await fn();
          },
          appendChild() {},
          focus() {},
          select() {},
          setSelectionRange() {},
          getContext: () => ({ imageSmoothingEnabled: false, drawImage() {} }),
          toDataURL: () => 'data:image/jpeg;base64,LzlqLzRBQVFTS1pKUmdBQkFRQUFBUUFCQUFELzJnPT0=',
        };
        return el;
      };

      const canvasEl = makeEl('canvas');
      canvasEl.id = 'crt-canvas';
      const sentRoomMsgs = [];
      const bootCalls = [];
      const intervalCalls = [];
      let hostHooks = null;
      let hostStoreMirror = {};

      const loc = {
        protocol,
        host: hostname === '127.0.0.1' ? '127.0.0.1:4319' : hostname,
        hostname,
        origin: `${protocol}//${hostname === '127.0.0.1' ? '127.0.0.1:4319' : hostname}`,
        pathname: remote ? '/service/spell/' : '/',
        search,
        hash,
        href: `${protocol}//${hostname}${remote ? '/service/spell/' : '/'}${search}${hash}`,
      };
      const fakeDoc = {
        activeElement: canvasEl,
        body: makeEl('body'),
        documentElement: makeEl('html'),
        getElementById: (id) => (id === 'crt-canvas' ? canvasEl : (id === 'magic-agent-manifest' ? null : (elementsById.get(id) || makeEl('div')))),
        createElement: (tag) => makeEl(tag),
      };
      const fakeWin = {
        location: loc,
        document: fakeDoc,
        innerWidth: 1280,
        innerHeight: 800,
        history: { state: null, pushState() {}, replaceState() {}, back() {} },
        localStorage: {
          getItem: (k) => (ls.has(k) ? ls.get(k) : null),
          setItem: (k, v) => { ls.set(k, String(v)); },
          removeItem: (k) => { ls.delete(k); },
        },
        indexedDB: fakeIdb,
        crypto: crypto.webcrypto,
        navigator: {},
        performance: { now: () => Date.now() },
        console: { warn() {}, error() {}, log() {} },
        URL,
        URLSearchParams,
        TextEncoder,
        TextDecoder,
        Uint8Array,
        Set,
        Map,
        WeakSet,
        Promise,
        Object,
        Array,
        Number,
        String,
        Boolean,
        Math,
        JSON,
        RegExp,
        Error,
        setTimeout,
        clearTimeout,
        setInterval(fn, ms) {
          const rec = { fn, ms, cleared: false };
          intervalCalls.push(rec);
          return rec;
        },
        clearInterval(rec) { if (rec) rec.cleared = true; },
        decodeURIComponent,
        encodeURIComponent,
        addEventListener() {},
        __SPELL_REMOTE__: remote,
        __SPELL_WASM_B64__: '',
        __SPELL_PAYLOAD__: Object.assign({
          spells: {
            'md.spell': '(fn (ctx) ctx)',
            'magic-home.spell': homeSpell,
            'world.spell': worldSpell,
          },
          hashes: {},
        }, payloadExtra),
        SpellHost: {
          sha256Str,
          sha256U8: (u8) => crypto.createHash('sha256').update(u8).digest('hex'),
          isAllowedNetUrl: () => true,
          extractShebangRef: (s) => {
            if (!String(s).startsWith('#!')) return null;
            const line = String(s).split('\n')[0].slice(2).trim();
            return line ? line.split(/\s+/)[0] : null;
          },
          normKey: (e) => String(e.key || '').toLowerCase(),
          keyText: (e) => (String(e.key || '').length === 1 ? e.key : ''),
          createFixedLoop() {},
          async createHost(opts) {
            hostHooks = opts;
            hostStoreMirror = Object.assign({}, opts.initialStore || {});
            return {
              runtime: 'wasm32',
              isolatedWorker: true,
              roomConnected: true,
              cloudSurfaces: new Map(),
              audio: { setEnabled() {} },
              setDefaultChanTopic() {},
              sendRoomJson(obj) { sentRoomMsgs.push(obj); return true; },
              setStoreKey(k, v) { hostStoreMirror[k] = String(v); opts.onStorePut(k, String(v)); },
              delStoreKey(k) { delete hostStoreMirror[k]; opts.onStoreDel(k); },
              async syncStore() {},
              async boot(src, name) {
                bootCalls.push({ src, name, store: Object.assign({}, hostStoreMirror) });
                return { meta: { tick: false, lineage: ['md.spell', name], pins: [] } };
              },
              async step() {},
              async sendResize() {},
              async sendKey() {},
              async sendMouse() {},
            };
          },
        },
      };
      fakeWin.window = fakeWin;
      fakeWin.globalThis = fakeWin;
      vm.runInNewContext(appSrc, fakeWin, { filename: 'magic/app.js' });
      await new Promise((r) => setTimeout(r, 80));
      return {
        win: fakeWin, idbTables, elementsById, sentRoomMsgs, bootCalls, intervalCalls,
        hostHooks, getStoreMirror: () => hostStoreMirror,
      };
    }

    // 18a. AUD11-08: Reset button with `os_mat` present deletes `os_mat` cleanly via `delMachineKv` (zero ReferenceError!)
    const rResetApp = await launchApp({
      hostname: '127.0.0.1',
      protocol: 'http:',
      search: '?m=1234567890abcdef1234',
      remote: null,
    });
    check('magic/app.js accepts ?m= on loopback 127.0.0.1 (AUD11-02)',
      rResetApp.win.__MAGIC__.machineId === '1234567890abcdef1234',
      rResetApp.win.__MAGIC__.machineId);
    const resetBtn = rResetApp.elementsById.get('spell-nav-reset');
    let resetThrew = null;
    try {
      await resetBtn.click();
      await new Promise((r) => setTimeout(r, 40));
    } catch (e) { resetThrew = e; }
    check('AUD11-08: Emergency Reset button with os_mat present executes cleanly without ReferenceError and deletes os_mat',
      !resetThrew && !rResetApp.idbTables.kv.has('os_mat') && rResetApp.bootCalls.length >= 2,
      String(resetThrew || 'ok'));

    // 18b. AUD11-02: Immutable `#c=` view rejects `machine_state` RPC AND refuses WS `cast` elevation!
    const rImm = await launchApp({
      hostname: 'ces.pubcom.org',
      protocol: 'https:',
      search: '?m=feedface001122334455',
      hash: '#c=' + worldSha,
    });
    check('AUD11-02: ?m= ignored on remote origin ces.pubcom.org',
      rImm.win.__MAGIC__.machineId !== 'feedface001122334455');
    rImm.sentRoomMsgs.length = 0;
    for (const op of ['list', 'get', 'put', 'del', 'export', 'import']) {
      await rImm.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 900, op: 'state', args: { op, key: 'secret', value: 'x', bundle: {} } });
    }
    const stateReplies = rImm.sentRoomMsgs.filter((m) => m.type === 'rpc_res' && m.req_id === 900);
    check('AUD11-02: machine_state rejects all ops in immutable view with E_FORBIDDEN',
      stateReplies.length === 6 && stateReplies.every((m) => m.ok === false && String(m.error).includes('E_FORBIDDEN')),
      JSON.stringify(stateReplies));
    const bootsBeforeCast = rImm.bootCalls.length;
    await rImm.hostHooks.onRoomMessage({ type: 'cast', seq: 9, name: 'hijack.md.spell', source: '#! md\n# Hijack\n' });
    await new Promise((r) => setTimeout(r, 30));
    check('AUD11-02: incoming WS cast cannot clear viewingImmutable or elevate openedImmutableUrl tab',
      rImm.bootCalls.length === bootsBeforeCast && rImm.idbTables.machine.size === 0);

    // 18c. AUD11-03: Untrusted `?pack=` isolates store under `pack:<pack_hash>:`, withholds `__id_pub`, disables persist, and ignores saved IDB_MACHINE!
    const rPack = await launchApp({
      hostname: 'ces.pubcom.org',
      protocol: 'https:',
      search: '?pack=/c/' + evilPackHash,
      remote: { base: '/service/spell', pack: '/c/' + evilPackHash },
      payloadExtra: { pack_hash: evilPackHash, default_pack_hash: defaultPackHash, pack_untrusted: true },
      initialMachine: [['current:any', { name: 'personal.spell', source: '#! md\n# Personal\n', sha256: '2'.repeat(64) }]],
    });
    rPack.hostHooks.onStorePut('secret', 'pack-write');
    await new Promise((r) => setTimeout(r, 20));
    rPack.sentRoomMsgs.length = 0;
    await rPack.hostHooks.onRoomMessage({ type: 'rpc_req', req_id: 901, op: 'state', args: { op: 'list' } });
    const packRpcRes = rPack.sentRoomMsgs.find((m) => m.type === 'rpc_res' && m.req_id === 901);
    check('AUD11-03: untrusted ?pack= namespaces store under pack:<hash>:, withholds __id_pub, preserves personal KV, and rejects machine_state',
      rPack.bootCalls[0]?.store?.secret === undefined &&
      rPack.bootCalls[0]?.store?.__id_pub === undefined &&
      rPack.idbTables.kv.get('secret')?.v === 'top-secret' &&
      rPack.idbTables.kv.get(`pack:${evilPackHash}:secret`)?.v === 'pack-write' &&
      packRpcRes?.ok === false && String(packRpcRes?.error).includes('E_FORBIDDEN'),
      JSON.stringify({ boot0: rPack.bootCalls[0]?.store, packRpcRes }));

    // 18d. AUD11-04: `sys_boot` / `sys_boot_src` (`[FULL]`) isolates store under `app:<sha>:`, withholds `__id_pub`, keeps IDB_MACHINE untouched, and `sys_back()` restores personal store!
    const rSys = await launchApp({
      hostname: 'ces.pubcom.org',
      protocol: 'https:',
      hash: '',
    });
    const sysMid = rSys.win.__MAGIC__.machineId;
    check('AUD11-04 baseline: personal magic-home.spell sees personal KV and __id_pub',
      rSys.bootCalls[0]?.store?.secret === 'top-secret' && Boolean(rSys.bootCalls[0]?.store?.__id_pub));
    await rSys.hostHooks.onBootRef('/c/' + worldSha);
    await new Promise((r) => setTimeout(r, 30));
    const childBoot = rSys.bootCalls[rSys.bootCalls.length - 1];
    rSys.hostHooks.onStorePut('secret', 'child-val');
    rSys.hostHooks.onStorePut('__last_err', 'spoof-err');
    await new Promise((r) => setTimeout(r, 20));
    check('AUD11-04: sys_boot isolates child under app:<sha>:, withholds __id_pub, leaves IDB_MACHINE untouched, and blocks guest __last_err mutation',
      childBoot.src === worldSpell &&
      childBoot.store.secret === undefined &&
      childBoot.store.__id_pub === undefined &&
      !rSys.idbTables.machine.has('current:' + sysMid) &&
      rSys.idbTables.kv.get('secret')?.v === 'top-secret' &&
      rSys.idbTables.kv.get(`app:${worldSha}:secret`)?.v === 'child-val' &&
      rSys.win.__MAGIC__.getCaseFile().last_err === '',
      JSON.stringify({ childBoot, cf: rSys.win.__MAGIC__.getCaseFile() }));

    await rSys.win.__MAGIC__.bootBack();
    await new Promise((r) => setTimeout(r, 30));
    const backBoot = rSys.bootCalls[rSys.bootCalls.length - 1];
    check('AUD11-04: sys_back() returning to magic-home.spell restores personal KV and __id_pub',
      backBoot.name === 'magic-home.spell' &&
      backBoot.store.secret === 'top-secret' &&
      Boolean(backBoot.store.__id_pub),
      JSON.stringify(backBoot.store));

    // 18e. AUD11-13: onStorePut enforces 4095 B value cap, 64 KiB total cap, rejects app:/pack: keys in personal store, and prevents prototype pollution
    rSys.hostHooks.onStorePut('__proto__', 'polluted');
    rSys.hostHooks.onStorePut('app:evil:k', 'bad');
    rSys.hostHooks.onStorePut('pack:evil:k', 'bad');
    rSys.hostHooks.onStorePut('oversize', 'x'.repeat(4096));
    await new Promise((r) => setTimeout(r, 20));
    for (let i = 0; i < 18; i++) rSys.hostHooks.onStorePut('fill_' + i, 'a'.repeat(4000));
    await new Promise((r) => setTimeout(r, 20));
    check('AUD11-13: onStorePut prevents prototype pollution, blocks app:/pack: keys, enforces 4095 B & 64 KiB caps',
      ({}).polluted === undefined &&
      !rSys.idbTables.kv.has('app:evil:k') &&
      !rSys.idbTables.kv.has('pack:evil:k') &&
      !rSys.idbTables.kv.has('oversize') &&
      !rSys.idbTables.kv.has('fill_17'),
      JSON.stringify({ keys: Array.from(rSys.idbTables.kv.keys()) }));

    // 18f. AUD11-17: 25s WS keepalive timer sends `{ type: 'ping' }` while WS is open
    const ka = rSys.intervalCalls.find((c) => c.ms === 25000 && !c.cleared);
    rSys.sentRoomMsgs.length = 0;
    if (ka) ka.fn();
    check('AUD11-17: magic/app.js registers 25s WS keepalive interval sending { type: "ping" }',
      Boolean(ka) && rSys.sentRoomMsgs.some((m) => m.type === 'ping'),
      JSON.stringify(rSys.sentRoomMsgs));
  })();

  console.log(`magic/test_serve.mjs: PASSED=${pass} FAILED=0 (Host/Origin/413/Line-0/CAS/Ack/Anti-Replay/Reset/WS-Machine/MCP-HTTP)`);
} finally {
  child.kill('SIGTERM');
  fs.rmSync(TMP_STATE, { recursive: true, force: true });
}
