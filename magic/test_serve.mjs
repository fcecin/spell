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
  const tSearch = toolsList.find((t) => t.name === 'atlas_search');
  check('tools/list defines JSON Schema enums on read_guide.topic, atlas_search.kind, atlas_search.pin',
    Array.isArray(tGuide?.inputSchema?.properties?.topic?.enum) &&
    tGuide.inputSchema.properties.topic.enum.includes('c-kit') &&
    Array.isArray(tSearch?.inputSchema?.properties?.kind?.enum) &&
    tSearch.inputSchema.properties.kind.enum.includes('layer') &&
    Array.isArray(tSearch?.inputSchema?.properties?.pin?.enum) &&
    tSearch.inputSchema.properties.pin.enum.includes('store') &&
    Boolean(tSearch.inputSchema.properties.query.description),
    JSON.stringify({ tGuide: tGuide?.inputSchema, tSearch: tSearch?.inputSchema }));

  const rTongues = await rawReq({
    port, method: 'POST', reqPath: `/m/${MID_A}/mcp`,
    headers: { Host: validHost, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 121, method: 'tools/call', params: { name: 'list_tongues', arguments: {} } }),
  });
  const tonguesTxt = JSON.parse(JSON.parse(rTongues.body).result.content[0].text);
  check('list_tongues includes "frame" in composable_layers',
    Array.isArray(tonguesTxt.composable_layers) && tonguesTxt.composable_layers.includes('frame'), rTongues.body);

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
    };
    const fakeIdb = {
      open() {
        const req = {};
        const db = {
          objectStoreNames: { contains: () => true },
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
                const key = name === 'blobs' ? row.sha : (name === 'machine' ? row.id : row.k);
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

  console.log(`magic/test_serve.mjs: PASSED=${pass} FAILED=0 (Host/Origin/413/Line-0/CAS/Ack/Anti-Replay/Reset/WS-Machine/MCP-HTTP)`);
} finally {
  child.kill('SIGTERM');
  fs.rmSync(TMP_STATE, { recursive: true, force: true });
}
