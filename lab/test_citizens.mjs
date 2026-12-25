#!/usr/bin/env node
// lab/test_citizens.mjs — Deterministic In-Process Verification Suite for `lab/citizens.mjs`
//
// Zero external network required: spins up a local HTTP + RFC 6455 WebSocket mock CES server
// faithful to `ces/spell_service.lua` (`/sea`, `/atlas`, `/blob/<sha>`, `/publish`, `/ws?m=...`)
// and proves end-to-end:
//   1. Human `!wish: compose a 4-voice polyrhythm synth` -> [AI] Loomwright synthesizes bespoke
//      Stage-0 C99 `#! c-kit`, compiles to valid `\0asm` WASM32 via real `shimu`, runs in V8,
//      publishes via `POST /publish`, and emits `C|` Spell Card + crimson `T|` thread.
//   2. Strict anti-bot-loop: `[AI]`-authored wishes, own citizen IDs, `ai-*`, and `plaza001`
//      are 100% ignored (0 compiles, 0 publishes, 0 broadcasts); C99 injection chars sanitized.
//   3. All 5 keyword archetypes (`synth`, `particle`, `life`, `fractal`, `loom`) synthesize,
//      compile via real `shimu` to valid WASM32, and execute `init`/`tick`/`render` cleanly.
//   4. Atlas Sea `M|d614|HERO|Tarn|100|3|slayer-of-Cinder` -> [AI] Oracle-Cartographer emits
//      grounded `O|Tarn|...` referencing real landmarks & deed/renown, enforces per-hero cooldown
//      on duplicate bursts, ignores `O|` echoes, and serves distinct heroes independently.
//   5. `[AI] Reef-Grafter --graft-once` CLI composes, verifies via real `shimu`, and publishes
//      a valid Gen-2 `#! halftone\n#! /c/<sha>\n` remix that adds a real `/atlas` `used_by` edge.
//   6. Deterministic Ed25519 citizen identities and `/publish` cooldown enforcement.

import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { promisify } from 'node:util';

import {
  CITIZEN_IDS,
  compileSpellWithShimu,
  createLoomwright,
  createOracleCartographer,
  createPublishClient,
  deriveCitizenIdentity,
  fetchBounded,
  fetchSea,
  runReefGraftOnce,
  synthesizeWishSpell,
  validateGraftWithShimu,
} from './citizens.mjs';

const execFileAsync = promisify(execFile);

const HERE = import.meta.dirname;
const CITIZENS_MJS = path.resolve(HERE, 'citizens.mjs');
const LOOMWEAVE_SRC = fs.readFileSync(path.resolve(HERE, 'flagship/loomweave.c.spell'), 'utf8');
const ATLAS_SEA_SRC = fs.readFileSync(path.resolve(HERE, 'flagship/atlas-sea.c.spell'), 'utf8');

let passed = 0;
let failures = 0;
function assert(cond, msg) {
  if (!cond) {
    console.error('FAIL:', msg);
    failures++;
  } else {
    console.log('PASS:', msg);
    passed++;
  }
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitFor(predicate, timeoutMs = 15_000, stepMs = 40) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const val = predicate();
    if (val) return val;
    await sleep(stepMs);
  }
  throw new Error(`Timeout after ${timeoutMs}ms`);
}

// ---- Minimal Zero-Dependency RFC 6455 WebSocket Server Framing ----
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function wsAcceptKey(secKey) {
  return crypto.createHash('sha1').update(secKey + WS_GUID).digest('base64');
}

function encodeWsText(str) {
  const payload = Buffer.from(String(str), 'utf8');
  const len = payload.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.from([0x81, len]);
  } else if (len < 65536) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x81;
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = 0x81;
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([hdr, payload]);
}

function createWsFrameReader(onText, onClose) {
  let buf = Buffer.alloc(0);
  return (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const b0 = buf[0];
      const b1 = buf[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        len = Number(buf.readBigUInt64BE(2));
        off = 10;
      }
      const total = off + (masked ? 4 : 0) + len;
      if (buf.length < total) return;
      let payload = buf.subarray(off + (masked ? 4 : 0), total);
      if (masked) {
        const mask = buf.subarray(off, off + 4);
        const out = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i & 3];
        payload = out;
      }
      buf = buf.subarray(total);
      if (opcode === 0x8) {
        onClose();
        return;
      }
      if (opcode === 0x1) onText(payload.toString('utf8'));
    }
  };
}

// ---- Faithful In-Process Mock CES Server (`ces/spell_service.lua` Contract) ----
function extractStack(src) {
  const stack = [];
  const lines = String(src || '').split('\n');
  for (let i = 0; i < Math.min(8, lines.length); i++) {
    const ln = lines[i].trim();
    if (!ln.startsWith('#!')) break;
    const tok = ln.slice(2).trim().split(/\s+/)[0];
    if (tok) stack.push(tok);
  }
  return stack;
}

async function startMockCesServer() {
  const blobs = new Map();
  const sea = [];
  const publishes = [];
  const topics = new Map(); // topic -> Set<client>
  const clients = new Set();
  let nextClientId = 1;

  function addEntry({ source, name, title, caption = '' }) {
    const sha = sha256Hex(source);
    blobs.set(sha, source);
    const stack = extractStack(source);
    const entry = {
      sha256: sha,
      true_name: `/c/${sha}`,
      ref: `blob/${sha}`,
      name,
      title: title || name,
      caption,
      bytes: Buffer.byteLength(source, 'utf8'),
      stack,
      updated_ms: Date.now() + sea.length,
    };
    const idx = sea.findIndex((e) => e.sha256 === sha);
    if (idx >= 0) sea.splice(idx, 1);
    sea.unshift(entry);
    return entry;
  }

  function buildAtlas() {
    const nodes = {};
    const nameToSha = {};
    for (const e of sea) {
      nodes[e.sha256] = {
        sha256: e.sha256,
        names: [e.name],
        kind: 'program',
        bytes: e.bytes,
        stack: [...e.stack],
        parents: [],
        used_by: [],
        summary: e.title,
      };
      nameToSha[e.name] = e.sha256;
    }
    for (const nd of Object.values(nodes)) {
      for (const ref of nd.stack) {
        const clean = ref.startsWith('/c/') ? ref.slice(3) : (nameToSha[ref] || ref);
        if (clean !== nd.sha256 && !nd.parents.includes(clean)) {
          nd.parents.push(clean);
          if (nodes[clean] && !nodes[clean].used_by.includes(nd.sha256)) {
            nodes[clean].used_by.push(nd.sha256);
          }
        }
      }
    }
    return { format: 'spell-atlas/1', nodes };
  }

  function joinTopic(client, topic) {
    if (!topics.has(topic)) topics.set(topic, new Set());
    topics.get(topic).add(client);
    client.topics.add(topic);
  }

  function leaveAll(client) {
    for (const tp of client.topics) {
      const set = topics.get(tp);
      if (set) {
        set.delete(client);
        if (set.size === 0) topics.delete(tp);
      }
    }
    client.topics.clear();
  }

  function broadcast(topic, wireMsg, exceptClientId = null) {
    const set = topics.get(topic);
    if (!set) return;
    const frame = encodeWsText(JSON.stringify({ type: 'chan', topic, msg: wireMsg }));
    for (const c of set) {
      if (c.id !== exceptClientId && !c.socket.destroyed) {
        c.socket.write(frame);
      }
    }
  }

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const origin = `http://127.0.0.1:${server.address().port}`;
    const sendJson = (code, obj) => {
      const body = JSON.stringify(obj);
      res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(body);
    };

    if (req.method === 'GET' && u.pathname === '/sea') {
      return sendJson(200, { ok: true, count: sea.length, entries: sea });
    }
    if (req.method === 'GET' && u.pathname === '/atlas') {
      return sendJson(200, buildAtlas());
    }
    if (req.method === 'GET' && u.pathname.startsWith('/blob/')) {
      const sha = u.pathname.slice(6);
      if (!blobs.has(sha)) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        return res.end('E_NOT_FOUND');
      }
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end(blobs.get(sha));
    }
    if (req.method === 'POST' && u.pathname === '/publish') {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
      catch { return sendJson(400, { ok: false, err: 'E_BAD_JSON' }); }
      if (!body || typeof body.source !== 'string' || !body.source.startsWith('#!')) {
        return sendJson(400, { ok: false, err: 'E_BAD_HEADER' });
      }
      const entry = addEntry({
        source: body.source,
        name: String(body.name || 'program.spell').slice(0, 64),
        title: String(body.title || body.name || 'program.spell').slice(0, 96),
        caption: String(body.caption || '').slice(0, 200),
      });
      publishes.push({ ...entry, source: body.source, ts: Date.now() });
      return sendJson(200, {
        ok: true,
        ...entry,
        blob_url: `${origin}/blob/${entry.sha256}`,
        share_url: `${origin}/#c=${entry.sha256}`,
      });
    }
    res.writeHead(404);
    res.end('Not found');
  });

  server.on('upgrade', (req, socket) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const mid = u.searchParams.get('m') || '';
    const secKey = req.headers['sec-websocket-key'];
    if (!secKey || !/^[0-9a-f]{16,32}$/.test(mid)) {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\n'
      + 'Upgrade: websocket\r\n'
      + 'Connection: Upgrade\r\n'
      + `Sec-WebSocket-Accept: ${wsAcceptKey(secKey)}\r\n\r\n`,
    );
    const client = { id: nextClientId++, mid, socket, topics: new Set() };
    clients.add(client);
    socket.write(encodeWsText(JSON.stringify({ type: 'welcome', machine_id: mid, connected_tabs: 1 })));

    const cleanup = () => {
      leaveAll(client);
      clients.delete(client);
      if (!socket.destroyed) socket.destroy();
    };
    const feed = createWsFrameReader((txt) => {
      let m;
      try { m = JSON.parse(txt); } catch { return; }
      if (m.type === 'chan_join' && typeof m.topic === 'string') {
        joinTopic(client, m.topic);
      } else if (m.type === 'chan' && typeof m.topic === 'string' && typeof m.msg === 'string') {
        joinTopic(client, m.topic);
        broadcast(m.topic, m.msg, client.id);
      }
    }, cleanup);
    socket.on('data', feed);
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const wsUrl = (mid) => `ws://127.0.0.1:${port}/ws?m=${mid}`;

  return {
    baseUrl,
    wsUrl,
    blobs,
    sea,
    publishes,
    addEntry,
    buildAtlas,
    async close() {
      for (const c of Array.from(clients)) {
        try { c.socket.destroy(); } catch {}
      }
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

async function openTestWs(wsUrl, topic) {
  const ws = new WebSocket(wsUrl);
  const inbox = [];
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', () => {
      ws.send(JSON.stringify({ type: 'chan_join', topic }));
      resolve();
    });
    ws.addEventListener('error', reject);
  });
  ws.addEventListener('message', (ev) => {
    try {
      const m = JSON.parse(String(ev.data));
      if (m.type === 'chan' && m.topic === topic && typeof m.msg === 'string') {
        inbox.push(m.msg);
      }
    } catch {}
  });
  return {
    ws,
    inbox,
    sendChan(wireMsg) {
      ws.send(JSON.stringify({ type: 'chan', topic, msg: wireMsg }));
    },
    close() {
      try { ws.close(); } catch {}
    },
  };
}

function smokeRunWasm(wasmBytes) {
  const mod = new WebAssembly.Module(wasmBytes);
  const inst = new WebAssembly.Instance(mod, {
    wasi_snapshot_preview1: {
      fd_write() { return 0; },
      fd_read() { return 0; },
      fd_close() { return 0; },
      fd_seek() { return 29; },
      proc_exit() {},
    },
  });
  const ex = inst.exports;
  ex.ckit_seed(42);
  ex.ckit_set_dim(640, 400);
  if (ex.init) ex.init();
  for (let t = 1; t <= 4; t++) {
    if (ex.tick) ex.tick();
    ex.render(t);
    if (ex.ckit_end_frame) ex.ckit_end_frame();
  }
  return { frameW: ex.frame_w ? ex.frame_w() : -1, fbPtr: ex.get_fb() };
}

// =========================================================================
// Main Deterministic Verification Suite
// =========================================================================
console.log('=== [AI] CITIZEN SWARM Deterministic Verification Suite ===');

// ---- 0. Deterministic Ed25519 Citizen Identities + Non-Predictable Random machineId ----
const lwA = deriveCitizenIdentity('loomwright', 'weaver-lw');
const lwB = deriveCitizenIdentity('loomwright', 'weaver-lw');
const lwExplicit = deriveCitizenIdentity('loomwright', 'weaver-lw', { machineId: 'abcdef0123456789abcdef01' });
assert(lwA.pubHex === lwB.pubHex && /^[0-9a-f]{64}$/.test(lwA.pubHex), `Deterministic 64-hex Ed25519 pubkey (${lwA.pubHex.slice(0, 16)}...)`);
assert(lwA.shortId === lwB.shortId && /^[0-9a-f]{8}$/.test(lwA.shortId), `Deterministic 8-hex shortId (${lwA.shortId})`);
assert(
  /^[0-9a-f]{24}$/.test(lwA.machineId)
  && /^[0-9a-f]{24}$/.test(lwB.machineId)
  && lwA.machineId !== lwB.machineId,
  `Fresh non-predictable 24-hex machineIds distinct across runs (${lwA.machineId} != ${lwB.machineId})`,
);
assert(lwExplicit.machineId === 'abcdef0123456789abcdef01', 'Explicit machineId option override honored');
assert(
  new Set([CITIZEN_IDS.loomwright.shortId, CITIZEN_IDS.oracle.shortId, CITIZEN_IDS.grafter.shortId]).size === 3,
  'All 3 citizens have distinct deterministic Ed25519-derived short IDs',
);

const mock = await startMockCesServer();

try {
  // Seed mock CES with real flagship worlds + a fast-compiling #! c-kit target for Reef-Grafter
  const loomEntry = mock.addEntry({
    source: LOOMWEAVE_SRC,
    name: 'loomweave.c.spell',
    title: 'Loomweave Spatial Plaza',
  });
  const atlasEntry = mock.addEntry({
    source: ATLAS_SEA_SRC,
    name: 'atlas-sea.c.spell',
    title: 'Atlas Sea II',
  });
  const sampleSynth = synthesizeWishSpell('chladni harmonic resonance plate');
  const graftTargetEntry = mock.addEntry({
    source: sampleSynth.source,
    name: 'chladni-plate.c.spell',
    title: 'Chladni Resonance Plate',
  });

  // ---- 1. Human `!wish` -> [AI] Loomwright Synthesis, Real `shimu` Compile, Publish, `C|` + `T|` ----
  console.log('\n--- Test 1: Human !wish -> Loomwright Synthesis + WASM32 Compile + /publish + C|/T| ---');
  const loomTopic = `app:${loomEntry.sha256}`;
  const humanPeer = await openTestWs(mock.wsUrl('111111112222222233333333'), loomTopic);

  let forgedEvent = null;
  const lwPublisher = createPublishClient(mock.baseUrl, { cooldownMs: 50 });
  const loomwright = createLoomwright({
    baseUrl: mock.baseUrl,
    loomSha: loomEntry.sha256,
    publisher: lwPublisher,
    presenceMs: 60_000,
    oidCooldownMs: 0,
    log: () => {},
    onForged: (ev) => { forgedEvent = ev; },
  });
  await loomwright.ready();

  // Verify initial presence carries explicit AI role
  await waitFor(() => humanPeer.inbox.some((m) => m.startsWith(`P|${CITIZEN_IDS.loomwright.shortId}|weaver-lw|AI|`)), 5000);
  assert(
    humanPeer.inbox.some((m) => m.startsWith(`P|${CITIZEN_IDS.loomwright.shortId}|weaver-lw|AI|`)),
    `Loomwright broadcasts explicit role=AI presence (P|${CITIZEN_IDS.loomwright.shortId}|weaver-lw|AI|...)`,
  );

  // Send human !wish card
  humanPeer.sendChan('N|4e5e9a1b|marina-studio|H|wish-001|-200|-100|1|!wish: compose a 4-voice polyrhythm synth');
  await waitFor(() => forgedEvent !== null, 15_000);

  assert(forgedEvent.archetype === 'synth', `Wish classified as synth archetype (got ${forgedEvent.archetype})`);
  assert(forgedEvent.source.startsWith('#! c-kit\n') && forgedEvent.source.includes('/* keys:'), 'Synthesized spell starts with #! c-kit and keys hint');
  assert(forgedEvent.source.length >= 2000 && forgedEvent.source.length <= 6500, `Synthesized spell is clean 2-6 KiB C99 (${forgedEvent.source.length} B)`);
  assert(!/\b(float|double|switch)\b/.test(forgedEvent.source), 'Synthesized Stage-0 C99 contains zero float/double/switch');
  assert(
    forgedEvent.wasmBytes[0] === 0x00 && forgedEvent.wasmBytes[1] === 0x61 && forgedEvent.wasmBytes[2] === 0x73 && forgedEvent.wasmBytes[3] === 0x6d,
    `Real shimu compiled valid \\0asm WASM32 (${forgedEvent.wasmBytes.length} B)`,
  );

  const smoke = smokeRunWasm(forgedEvent.wasmBytes);
  assert(smoke.frameW === 0 && smoke.fbPtr >= 0, `Synthesized WASM32 instantiated & stepped cleanly in V8 (frame_w=${smoke.frameW})`);
  assert(/^[0-9a-f]{64}$/.test(forgedEvent.sha256) && mock.blobs.has(forgedEvent.sha256), `Published authentic /c/${forgedEvent.sha256.slice(0, 12)} via POST /publish`);

  // Verify exact C| and T| wire packets received by human peer!
  await waitFor(() => humanPeer.inbox.some((m) => m.startsWith('T|')), 5000);
  const cMsg = humanPeer.inbox.find((m) => m.startsWith(`C|${CITIZEN_IDS.loomwright.shortId}|weaver-lw|AI|`));
  const tMsg = humanPeer.inbox.find((m) => m.startsWith(`T|${CITIZEN_IDS.loomwright.shortId}|wish-001|`));
  assert(Boolean(cMsg), `Human peer received exact C| Spell Card packet (${cMsg})`);
  const cParts = cMsg.split('|');
  assert(
    cParts[3] === 'AI' && cParts[5] === '48' && cParts[6] === '-100' && cParts[7] === '3' && cParts[8] === forgedEvent.sha256,
    `C| packet has role=AI, wx+248=48, wy=-100, crimson ink=3, and exact 64-hex sha256`,
  );
  assert(
    tMsg === `T|${CITIZEN_IDS.loomwright.shortId}|wish-001|${cParts[4]}|3`,
    `Human peer received exact crimson T| thread linking wish-001 -> ${cParts[4]} (${tMsg})`,
  );

  // Duplicate wish_cid must be ignored cleanly
  const pubBeforeDup = mock.publishes.length;
  humanPeer.sendChan('N|4e5e9a1b|marina-studio|H|wish-001|-200|-100|1|!wish: compose a 4-voice polyrhythm synth');
  await sleep(180);
  assert(mock.publishes.length === pubBeforeDup && loomwright.stats.ignoredDup >= 1,
    `Duplicate wish_cid strictly deduplicated (publishes unchanged=${mock.publishes.length})`);

  // ---- 2. Strict Anti-Bot-Loop Law ----
  console.log('\n--- Test 2: Strict Anti-Bot-Loop Law (role=AI / own ID / ai-* / plaza001) ---');
  const compBeforeAi = loomwright.stats.compiled;
  const pubBeforeAi = mock.publishes.length;
  const bcastBeforeAi = loomwright.stats.broadcasts;

  humanPeer.sendChan('N|a1b2c3d4|other-bot|AI|ai-wish-1|10|20|3|!wish: infinite bot loop synth');
  humanPeer.sendChan(`N|${CITIZEN_IDS.loomwright.shortId}|weaver-lw|H|self-spoof|10|20|3|!wish: spoofed self id`);
  humanPeer.sendChan('N|ai-9999|helper-bot|H|ai-pfx-1|10|20|3|!wish: ai prefix id');
  humanPeer.sendChan('N|plaza001|plaza|H|seed-wish|-252|-116|1|!wish: starter plaza seed');
  humanPeer.sendChan(`C|a1b2c3d4|other-bot|AI|ai-c1|0|0|3|${forgedEvent.sha256}|Other AI Card`);
  await sleep(250);

  assert(
    loomwright.stats.compiled === compBeforeAi
    && mock.publishes.length === pubBeforeAi
    && loomwright.stats.broadcasts === bcastBeforeAi
    && loomwright.stats.ignoredAi >= 5,
    `ANTI-LOOP LAW: 0 compiles, 0 publishes, 0 broadcasts on AI/own/ai-*/plaza001 packets (ignoredAi=${loomwright.stats.ignoredAi})`,
  );

  // Hostile C99 prompt-injection sanitization proof
  forgedEvent = null;
  humanPeer.sendChan('N|4e5e9a1b|marina-studio|H|wish-inj|0|0|1|!wish: "; /* */ \\n fractal orbit `drop` | bad');
  await waitFor(() => forgedEvent !== null, 15_000);
  assert(forgedEvent.archetype === 'fractal' && smokeRunWasm(forgedEvent.wasmBytes).frameW === 0,
    'Hostile C99 prompt-injection wish sanitized, compiled to valid WASM32, and stepped cleanly');

  loomwright.stop();
  humanPeer.close();

  // ---- 3. All 5 Keyword Archetypes Compile & Execute Cleanly via Real `shimu` ----
  console.log('\n--- Test 3: All 5 Bespoke #! c-kit Archetypes Compile & Execute via Real shimu ---');
  const archetypeWishes = [
    ['synth', 'polyrhythm drum sequencer synth'],
    ['particle', 'ember vortex aurora particle fluid'],
    ['life', 'cellular automata coral garden life'],
    ['fractal', 'chladni harmonic resonant nodal mandala'],
    ['loom', 'serigraph tapestry compass loom paint'],
  ];
  for (const [expectedKind, wishTxt] of archetypeWishes) {
    const s = synthesizeWishSpell(wishTxt);
    assert(s.archetype === expectedKind, `Keyword classifier mapped "${wishTxt}" -> ${s.archetype}`);
    const cc = await compileSpellWithShimu(s.source, s.name);
    const run = smokeRunWasm(cc.wasmBytes);
    assert(run.frameW === 0 && cc.wasmBytes.length > 2048,
      `Archetype ${expectedKind} compiled (${cc.wasmBytes.length} B wasm, ${cc.compileMs.toFixed(0)} ms) & executed cleanly`);
  }

  // ---- 4. Atlas Sea II `M|` -> [AI] Oracle-Cartographer `O|` + Per-Hero Cooldown ----
  console.log('\n--- Test 4: Atlas Sea M| -> [AI] Oracle-Cartographer O| & Cooldown ---');
  const atlasTopic = `app:${atlasEntry.sha256}`;
  const atlasPeer = await openTestWs(mock.wsUrl('444444445555555566666666'), atlasTopic);

  const oracle = createOracleCartographer({
    baseUrl: mock.baseUrl,
    atlasSha: atlasEntry.sha256,
    cooldownMs: 10_000,
    globalCooldownMs: 0,
    replyDelayMs: 15,
    log: () => {},
  });
  await oracle.ready();

  atlasPeer.sendChan('M|d614|HERO|Tarn|100|3|slayer-of-Cinder');
  await waitFor(() => atlasPeer.inbox.some((m) => m.startsWith('O|Tarn|')), 5000);
  const tarnEdict = atlasPeer.inbox.find((m) => m.startsWith('O|Tarn|'));
  console.log(`Oracle edict for Tarn: ${tarnEdict}`);
  const hasLandmark = /(eastern snow peak|dark monoliths|Saltmere hearth|coastal rift)/i.test(tarnEdict);
  const hasDeedOrRenown = /slayer of Cinder/i.test(tarnEdict) && /\b3\b/.test(tarnEdict);
  assert(hasLandmark && hasDeedOrRenown && tarnEdict.length <= 102,
    'Oracle emitted grounded landmark O|Tarn|... edict referencing real deed & renown');

  // Burst 3 duplicates for Tarn -> must be strictly suppressed by 10s per-hero cooldown!
  atlasPeer.sendChan('M|d614|HERO|Tarn|100|3|slayer-of-Cinder');
  atlasPeer.sendChan('M|d614|HERO|Tarn|88|4|slayer-of-Cinder');
  atlasPeer.sendChan('M|9999|HERO|tarn|95|3|riftborn');
  // Echoed O| packet must also be ignored
  atlasPeer.sendChan('O|Tarn|Loop test prophecy');
  await sleep(160);
  const tarnCount = atlasPeer.inbox.filter((m) => m.startsWith('O|Tarn|') || m.startsWith('O|tarn|')).length;
  assert(tarnCount === 1 && oracle.stats.ignoredCooldown === 3,
    `Oracle enforced 10s per-hero cooldown on duplicate Tarn bursts (edicts=${tarnCount}, suppressed=${oracle.stats.ignoredCooldown})`);

  // Distinct hero Lark MUST still receive an edict immediately!
  atlasPeer.sendChan('M|7f3a|BARD|Lark|72|1|riftborn');
  await waitFor(() => atlasPeer.inbox.some((m) => m.startsWith('O|Lark|')), 5000);
  const larkEdict = atlasPeer.inbox.find((m) => m.startsWith('O|Lark|'));
  assert(
    Boolean(larkEdict && /(eastern snow peak|dark monoliths|Saltmere hearth|coastal rift)/i.test(larkEdict)),
    `Oracle served distinct hero Lark independently (${larkEdict})`,
  );

  oracle.stop();
  atlasPeer.close();

  // ---- 5. [AI] Reef-Grafter `--graft-once` CLI -> Gen-2 `#! halftone\n#! /c/<sha>\n` + `/atlas` `used_by` ----
  console.log('\n--- Test 5: [AI] Reef-Grafter --graft-once CLI & Gen-2 /atlas DAG Edge ---');
  const { stdout: graftOut } = await execFileAsync(process.execPath, [
    CITIZENS_MJS,
    '--base', mock.baseUrl,
    '--graft-once',
    '--graft-target', graftTargetEntry.sha256,
  ], { encoding: 'utf8', timeout: 25_000 });

  const jsonLine = graftOut.trim().split('\n').reverse().find((ln) => ln.trim().startsWith('{'));
  const graftRes = JSON.parse(jsonLine || '{}');
  const graftSource = mock.blobs.get(graftRes.sha256) || '';
  const expectedGraftSrc = `#! halftone\n#! /c/${graftTargetEntry.sha256}\n`;
  assert(
    graftRes.ok === true && graftRes.layer === 'halftone' && graftRes.verifiedWasm === true,
    `Reef-Grafter --graft-once succeeded & verified stacked WASM32 via real shimu (${graftRes.sha256?.slice(0, 12)})`,
  );
  assert(graftSource === expectedGraftSrc, `Published exact Gen-2 stacked source: ${JSON.stringify(graftSource)}`);

  const atlasAfter = mock.buildAtlas();
  const targetNode = atlasAfter.nodes[graftTargetEntry.sha256];
  assert(
    Boolean(targetNode && targetNode.used_by.includes(graftRes.sha256)),
    `Live /atlas gained genuine Gen-2 used_by DAG edge (/c/${graftTargetEntry.sha256.slice(0, 8)} <- /c/${graftRes.sha256.slice(0, 8)})`,
  );

  // Auto-selection + anti-graft-loop proof: running Reef-Grafter with wiretap NEVER picks its own halftone graft!
  const wiretapGraft = await runReefGraftOnce({
    baseUrl: mock.baseUrl,
    layer: 'wiretap',
    publisher: createPublishClient(mock.baseUrl, { cooldownMs: 10 }),
    log: () => {},
  });
  assert(
    wiretapGraft.ok && wiretapGraft.targetSha !== graftRes.sha256 && wiretapGraft.source === `#! wiretap\n#! /c/${wiretapGraft.targetSha}\n`,
    `Reef-Grafter auto-selected non-graft c-kit world and skipped its own halftone graft (target=${wiretapGraft.targetSha.slice(0, 8)})`,
  );

  // ---- 6. Publish Cooldown Rate-Limiter Enforcement ----
  console.log('\n--- Test 6: Publish Cooldown Rate-Limiter Proof ---');
  const pacedPub = createPublishClient(mock.baseUrl, { cooldownMs: 180 });
  const t0 = Date.now();
  await pacedPub.publish({ source: `#! halftone\n#! /c/${loomEntry.sha256}\n`, name: 'cd-a.spell', title: 'CD A' });
  await pacedPub.publish({ source: `#! wiretap\n#! /c/${atlasEntry.sha256}\n`, name: 'cd-b.spell', title: 'CD B' });
  const elapsed = Date.now() - t0;
  assert(elapsed >= 165, `Publish rate-limiter strictly enforced cooldown gap (${elapsed} ms >= 165 ms)`);

  // ---- 7. AUD11-15: Per-Session Random machineId, Loomwright Abuse Budgets, Oracle Global Cooldown ----
  console.log('\n--- Test 7: AUD11-15 Abuse Budgets & Per-Session Random machineId ---');
  const budgetPeer = await openTestWs(mock.wsUrl('777777778888888899999999'), loomTopic);
  const forgedBudget = [];
  const lwBudget1 = createLoomwright({
    baseUrl: mock.baseUrl,
    loomSha: loomEntry.sha256,
    publisher: createPublishClient(mock.baseUrl, { cooldownMs: 10 }),
    presenceMs: 60_000,
    oidCooldownMs: 4000,
    maxPublishesPerHour: 2,
    log: () => {},
    onForged: (ev) => forgedBudget.push(ev),
  });
  const lwBudget2 = createLoomwright({
    baseUrl: mock.baseUrl,
    loomSha: loomEntry.sha256,
    publisher: createPublishClient(mock.baseUrl, { cooldownMs: 10 }),
    presenceMs: 60_000,
    log: () => {},
  });
  await lwBudget1.ready();
  await lwBudget2.ready();
  assert(
    /^[0-9a-f]{24}$/.test(lwBudget1.machineId)
    && /^[0-9a-f]{24}$/.test(lwBudget2.machineId)
    && lwBudget1.machineId !== lwBudget2.machineId,
    `Distinct random 24-hex per-session machineIds across Loomwright runs (${lwBudget1.machineId} != ${lwBudget2.machineId})`,
  );
  lwBudget2.stop();

  // Same oid sends two distinct wish_cids rapidly -> 2nd MUST be dropped by per-oid cooldown!
  budgetPeer.sendChan('N|10aa20bb|alice|H|b-wish-1|0|0|1|!wish: ember particle vortex');
  budgetPeer.sendChan('N|10aa20bb|alice|H|b-wish-2|20|0|1|!wish: serigraph loom');
  await waitFor(() => forgedBudget.length >= 1, 15_000);
  await sleep(180);
  assert(
    forgedBudget.length === 1 && lwBudget1.stats.ignoredOidCooldown === 1,
    `Loomwright enforced per-oid wish cooldown (forged=${forgedBudget.length}, ignoredOidCooldown=${lwBudget1.stats.ignoredOidCooldown})`,
  );

  // Distinct oids hit global hourly publish cap (maxPublishesPerHour=2): 2nd succeeds, 3rd dropped!
  budgetPeer.sendChan('N|30cc40dd|bob|H|b-wish-3|40|0|1|!wish: chladni nodal harmonic');
  await waitFor(() => forgedBudget.length >= 2, 15_000);
  budgetPeer.sendChan('N|50ee60ff|carol|H|b-wish-4|60|0|1|!wish: cellular coral garden');
  await sleep(220);
  assert(
    forgedBudget.length === 2 && lwBudget1.stats.published === 2 && lwBudget1.stats.ignoredBudget >= 1,
    `Loomwright enforced global hourly publish cap (published=${lwBudget1.stats.published}, ignoredBudget=${lwBudget1.stats.ignoredBudget})`,
  );
  lwBudget1.stop();
  budgetPeer.close();

  // Oracle global edict cooldown against rotating unique fake hero names
  const oracleFloodPeer = await openTestWs(mock.wsUrl('aaaaaaaabbbbbbbbcccccccc'), atlasTopic);
  const oracleGlobal = createOracleCartographer({
    baseUrl: mock.baseUrl,
    atlasSha: atlasEntry.sha256,
    cooldownMs: 10_000,
    globalCooldownMs: 250,
    replyDelayMs: 10,
    log: () => {},
  });
  await oracleGlobal.ready();
  oracleFloodPeer.sendChan('M|1111|HERO|RotHeroA|90|2|riftborn');
  oracleFloodPeer.sendChan('M|2222|HERO|RotHeroB|90|2|riftborn');
  oracleFloodPeer.sendChan('M|3333|HERO|RotHeroC|90|2|riftborn');
  await waitFor(() => oracleFloodPeer.inbox.some((m) => m.startsWith('O|RotHeroA|')), 5000);
  await sleep(80);
  assert(
    oracleGlobal.stats.edictsSent === 1 && oracleGlobal.stats.ignoredGlobalCooldown === 2,
    `Oracle global cooldown suppressed rotating fake heroes (edicts=${oracleGlobal.stats.edictsSent}, suppressed=${oracleGlobal.stats.ignoredGlobalCooldown})`,
  );
  // After globalCooldownMs elapses, next unique hero succeeds!
  await sleep(220);
  oracleFloodPeer.sendChan('M|4444|HERO|RotHeroD|90|2|riftborn');
  await waitFor(() => oracleFloodPeer.inbox.some((m) => m.startsWith('O|RotHeroD|')), 5000);
  assert(oracleGlobal.stats.edictsSent === 2, 'Oracle resumes serving after globalCooldownMs elapses');
  oracleGlobal.stop();
  oracleFloodPeer.close();

  // ---- 8. AUD11-15: Tightened Reef-Grafter `c-kit-evil` Regex Rejection & Pure C Source Guard ----
  console.log('\n--- Test 8: AUD11-15 Reef-Grafter Tightened Regex Rejection ---');
  const evilSrc = '#! c-kit-evil\n(print "pwned")\n';
  const evilSha = sha256Hex(evilSrc);
  const evilEntry = mock.addEntry({ source: evilSrc, name: 'evil.c.spell', title: 'Evil Header' });
  let evilRejected = false;
  try {
    await validateGraftWithShimu({
      graftSource: `#! halftone\n#! /c/${evilSha}\n`,
      targetSource: evilSrc,
      layer: 'halftone',
      targetSha: evilSha,
    });
  } catch (err) {
    evilRejected = /E_UNSUPPORTED_TARGET/.test(String(err?.message || err));
  }
  assert(evilRejected, 'validateGraftWithShimu strictly rejected #! c-kit-evil header');

  let evilWasmRejected = false;
  try {
    const evilWasmSrc = '#! c-wasm-evil\nint render(int t){return 0;}\n';
    await validateGraftWithShimu({
      graftSource: `#! halftone\n#! /c/${sha256Hex(evilWasmSrc)}\n`,
      targetSource: evilWasmSrc,
      layer: 'halftone',
      targetSha: sha256Hex(evilWasmSrc),
    });
  } catch (err) {
    evilWasmRejected = /E_UNSUPPORTED_TARGET/.test(String(err?.message || err));
  }
  assert(evilWasmRejected, 'validateGraftWithShimu strictly rejected #! c-wasm-evil header');

  let graftOnceEvilRejected = false;
  try {
    await runReefGraftOnce({
      baseUrl: mock.baseUrl,
      layer: 'halftone',
      targetSha: evilEntry.sha256,
      publisher: createPublishClient(mock.baseUrl, { cooldownMs: 10 }),
      log: () => {},
    });
  } catch (err) {
    graftOnceEvilRejected = /E_UNSUPPORTED_TARGET/.test(String(err?.message || err));
  }
  assert(graftOnceEvilRejected, 'runReefGraftOnce refused to graft #! c-kit-evil target');

  // ---- 9. AUD11-15: Timeout & Streaming Byte-Cap Bounded fetch() + Non-Deadlocking Publish Chain ----
  console.log('\n--- Test 9: AUD11-15 Timeout & Byte-Cap Bounded fetch() ---');
  let publishAttempts = 0;
  const openStallResponses = new Set();
  const hostileServer = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/sea') {
      // Stall indefinitely without ending response
      openStallResponses.add(res);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.write('{"entries":[');
      return;
    }
    if (u.pathname === '/oversized') {
      // Stream > maxBytes without Content-Length (chunked transfer)
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      const chunk = 'A'.repeat(4096);
      for (let i = 0; i < 40; i++) res.write(chunk);
      res.end();
      return;
    }
    if (req.method === 'POST' && u.pathname === '/publish') {
      publishAttempts++;
      if (publishAttempts === 1) {
        // First publish stalls indefinitely -> must time out without deadlocking chain!
        openStallResponses.add(res);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return;
      }
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const sha = sha256Hex(body.source);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, sha256: sha }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => hostileServer.listen(0, '127.0.0.1', resolve));
  const hostileBase = `http://127.0.0.1:${hostileServer.address().port}`;
  try {
    let seaTimedOut = false;
    const tStart = Date.now();
    try {
      await fetchSea(hostileBase, { fetchTimeoutMs: 120 });
    } catch (err) {
      seaTimedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError' || /timeout|aborted/i.test(String(err?.message || err));
    }
    const stallDt = Date.now() - tStart;
    assert(seaTimedOut && stallDt < 2000, `fetchSea aborted stalled stream via timeout (${stallDt} ms)`);

    let oversizeRejected = false;
    try {
      await fetchBounded(`${hostileBase}/oversized`, {}, { fetchTimeoutMs: 5000, maxBytes: 16 * 1024 });
    } catch (err) {
      oversizeRejected = /E_RESPONSE_TOO_LARGE/.test(String(err?.message || err));
    }
    assert(oversizeRejected, 'fetchBounded enforced streaming hard byte cap (E_RESPONSE_TOO_LARGE)');

    const resilientPub = createPublishClient(hostileBase, { cooldownMs: 10, fetchTimeoutMs: 120 });
    let firstTimedOut = false;
    try {
      await resilientPub.publish({ source: '#! c-kit\nint render(int t){return 0;}\n', name: 'stall1.c.spell', title: 'Stall 1' });
    } catch (err) {
      firstTimedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError' || /timeout|aborted/i.test(String(err?.message || err));
    }
    assert(firstTimedOut, 'Stalled POST /publish aborted cleanly via fetchTimeoutMs');

    const okSrc = '#! c-kit\nint render(int t){return 1;}\n';
    const secondRes = await resilientPub.publish({ source: okSrc, name: 'ok2.c.spell', title: 'OK 2' });
    assert(secondRes.ok && secondRes.sha256 === sha256Hex(okSrc),
      'Serialized publish chain recovered cleanly after timed-out /publish without deadlocking');
  } finally {
    for (const r of openStallResponses) {
      try { r.destroy(); } catch {}
    }
    await new Promise((resolve) => hostileServer.close(resolve));
  }
} finally {
  await mock.close();
}

console.log(`\nSUMMARY: passed=${passed} failures=${failures}`);
process.exit(failures ? 1 : 0);
