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
import {
  atlasFromSea,
  buildRepoAtlas,
  inspectNode,
  mergeAtlases,
  resolveAtlasRef,
  sha256Text,
} from '../host/atlas.mjs';
import {
  SPELL_GUIDE_RESOURCES,
  getGuideText,
} from '../host/guide.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);
const HTML_PATH = path.join(__dirname, 'index.html');
let cachedRepoAtlas = null;
function getRepoAtlasBundle() {
  if (!cachedRepoAtlas) {
    cachedRepoAtlas = buildRepoAtlas(ROOT);
    cachedRepoAtlas.sourceBySha = new Map();
    for (const txt of Object.values(cachedRepoAtlas.allSpells)) {
      cachedRepoAtlas.sourceBySha.set(sha256Text(txt), txt);
    }
  }
  return cachedRepoAtlas;
}
function buildLiveLocalAtlasBundle(baseUrl) {
  const b = getRepoAtlasBundle();
  const atlas = mergeAtlases(b.atlas, atlasFromSea({ entries: seaRing }, baseUrl));
  const seaRank = new Map();
  for (let i = 0; i < seaRing.length; i++) {
    const e = seaRing[i];
    const nd = atlas.nodes[e.sha256];
    if (!nd) continue;
    const ts = Number(e.updated_ms) || 0;
    if (!seaRank.has(e.sha256)) seaRank.set(e.sha256, i + 1);
    if (ts > (Number(nd.updated_ms) || 0)) nd.updated_ms = ts;
    if (e.title && (!nd.summary || nd.summary.includes('(room:'))) {
      nd.summary = e.caption ? `${e.title} — ${e.caption}` : String(e.title);
    }
  }
  return { atlas, seaRank };
}
function buildLiveLocalAtlas(baseUrl) {
  return buildLiveLocalAtlasBundle(baseUrl).atlas;
}
function listLocalSeaEntries(limit = null, latestOnly = false) {
  const ordered = seaRing
    .map((e, idx) => ({ e, idx, ts: Number(e.updated_ms) || 0 }))
    .sort((a, b) => (b.ts !== a.ts ? b.ts - a.ts : a.idx - b.idx));
  const seen = latestOnly ? new Set() : null;
  const out = [];
  let dedupTotal = 0;
  for (const { e } of ordered) {
    if (seen) {
      const nk = String(e.name || e.sha256 || '').toLowerCase();
      if (nk) {
        if (seen.has(nk)) continue;
        seen.add(nk);
      }
    }
    dedupTotal += 1;
    if (limit === null || out.length < limit) out.push(e);
  }
  return { count: latestOnly ? dedupTotal : seaRing.length, entries: out };
}
function searchLocalAtlas(atlas, args = {}, baseUrl = '', seaRank = null) {
  const nodes = (atlas && atlas.nodes) || {};
  const q = String(args.query || '').trim().toLowerCase();
  const qTokens = q ? q.split(/\s+/).filter(Boolean).slice(0, 16) : [];
  const kFilter = String(args.kind || '').trim().toLowerCase();
  const pFilter = String(args.parent || '').trim().toLowerCase();
  const pBare = pFilter.replace(/\.spell$/, '');
  const pinFilter = String(args.pin || '').trim().toLowerCase();
  const latestOnly = args.latest_only === true;
  const cap = Math.min(100, Math.max(1, Math.floor(Number(args.limit) || 30)));
  const shareBase = String(baseUrl || '').replace(/\/+$/, '');

  let parentSha = '';
  if (pFilter) {
    const pNode = resolveAtlasRef(atlas, pFilter);
    if (pNode) parentSha = pNode.sha256;
  }

  let superseded = null;
  if (latestOnly) {
    const bestByKey = new Map();
    for (const [sha, nd] of Object.entries(nodes)) {
      const nm1 = (nd.names && nd.names[0]) || '';
      if (!nm1) continue;
      const key = `${String(nd.kind || 'program').toLowerCase()}:${nm1.toLowerCase()}`;
      const ts = Number(nd.updated_ms) || 0;
      const sr = (seaRank && seaRank.get(sha)) || 999999;
      const prev = bestByKey.get(key);
      if (!prev || ts > prev.ts || (ts === prev.ts && sr < prev.sr) || (ts === prev.ts && sr === prev.sr && sha < prev.sha)) {
        bestByKey.set(key, { sha, ts, sr });
      }
    }
    superseded = new Set();
    for (const [sha, nd] of Object.entries(nodes)) {
      const nm1 = (nd.names && nd.names[0]) || '';
      if (!nm1) continue;
      const key = `${String(nd.kind || 'program').toLowerCase()}:${nm1.toLowerCase()}`;
      const best = bestByKey.get(key);
      if (best && best.sha !== sha) superseded.add(sha);
    }
  }

  const scored = [];
  for (const [sha, nd] of Object.entries(nodes)) {
    if (superseded && superseded.has(sha)) continue;
    if (kFilter && String(nd.kind || '').toLowerCase() !== kFilter) continue;
    if (pinFilter && !(nd.pins || []).some((x) => String(x).toLowerCase() === pinFilter)) continue;
    if (pFilter) {
      const hitParent = (parentSha && (nd.parents || []).includes(parentSha)) ||
        (nd.parents || []).some((x) => String(x).toLowerCase() === pFilter) ||
        (nd.stack || []).some((x) => {
          const sv = String(x).toLowerCase();
          return sv === pFilter || `${sv}.spell` === pFilter || sv === pBare;
        });
      if (!hitParent) continue;
    }

    let score = 10;
    if (qTokens.length > 0) {
      const hay = [
        sha,
        ...(nd.names || []),
        nd.kind || '',
        nd.summary || '',
        ...(nd.stack || []),
        ...(nd.pins || []),
      ].join(' ').toLowerCase();
      if (!qTokens.every((t) => hay.includes(t))) continue;
      if (sha.startsWith(q) || (nd.names || []).some((n) => n.toLowerCase() === q || n.toLowerCase() === `${q}.spell`)) {
        score = 100;
      } else if ((nd.names || []).some((n) => n.toLowerCase().includes(q))) {
        score = 60;
      } else {
        score = 20;
      }
    }
    scored.push({
      score,
      updated_ms: Number(nd.updated_ms) || 0,
      sea_rank: (seaRank && seaRank.get(sha)) || 999999,
      name_key: (nd.names && nd.names[0]) || sha,
      sha256: sha,
      nd,
    });
  }

  scored.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    if (b.updated_ms !== a.updated_ms) return b.updated_ms - a.updated_ms;
    if (a.sea_rank !== b.sea_rank) return a.sea_rank - b.sea_rank;
    if (a.name_key !== b.name_key) return a.name_key.localeCompare(b.name_key);
    return a.sha256.localeCompare(b.sha256);
  });

  return {
    total: scored.length,
    results: scored.slice(0, cap).map(({ nd, updated_ms }) => ({
      sha256: nd.sha256,
      true_name: '/c/' + nd.sha256,
      share_url: `${shareBase}/#c=${nd.sha256}`,
      updated_ms,
      names: nd.names,
      kind: nd.kind,
      bytes: nd.bytes,
      stack: nd.stack,
      pins: nd.pins,
      used_by_count: (nd.used_by || []).length,
      summary: nd.summary,
      sources: nd.sources,
    })),
  };
}
const PORT = Number(process.env.MAGIC_PORT || 4319);
const HOST = process.env.MAGIC_HOST || '127.0.0.1';
const STATE_DIR = process.env.MAGIC_STATE_DIR || path.join(os.homedir(), '.shimu', 'magic');
const CAS_DIR = path.join(STATE_DIR, 'cas');
const STATE_FILE = path.join(STATE_DIR, 'current.json');
const ACK_FILE = path.join(STATE_DIR, 'ack.json');

const MAX_BODY_BYTES = 1024 * 1024;           // 1 MiB HTTP POST body limit
const MAX_CAS_DIR_BYTES = 64 * 1024 * 1024;   // 64 MiB total CAS disk cap
const MAX_SSE_BACKLOG = 512 * 1024;           // Drop wedged SSE clients > 512 KiB backlog
const MAX_WS_CLIENTS = 64;
const MAX_WS_FRAME = 32768;
const MAX_SNAP_B64 = 26000;
const MAX_LIVE_SNAPS = 8;
const MAX_SEA_RING = 64;
const BOOT_H_MAX = 4096;
const MACHINE_RE = /^[a-f0-9]{16,32}$/;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const wsMachines = new Map();  // machineId -> Set<wsRec>
const wsTopics = new Map();    // topic -> Set<wsRec>
const machineCasts = new Map(); // machineId -> last cast object
const machineAcks = new Map();  // machineId -> last browser ack object
const machineSnaps = new Map(); // machineId -> { seq, mime, w, h, crop, data, ts_ms } (bounded LRU <= 8)
const seaRing = [];            // newest-first bounded ring of published programs (<= MAX_SEA_RING)
const MCP_PROTOCOL_VERSION = '2025-03-26';
let totalWsClients = 0;

function storeMachineSnap(mid, snap) {
  machineSnaps.delete(mid);
  machineSnaps.set(mid, snap);
  while (machineSnaps.size > MAX_LIVE_SNAPS) {
    const oldest = machineSnaps.keys().next().value;
    machineSnaps.delete(oldest);
  }
}

function sanitizeAck(body) {
  return {
    seq: Number(body.seq) || 0,
    ok: Boolean(body.ok),
    err: body.err ? String(body.err).slice(0, 512) : '',
    bloom_ms: Number(body.bloom_ms) || 0,
    tick_ms: Number(body.tick_ms) || 0,
    fps: String(body.fps || '').slice(0, 96),
    lineage: Array.isArray(body.lineage) ? body.lineage.slice(0, 16).map((s) => String(s).slice(0, 64)) : [],
    pins: Array.isArray(body.pins) ? body.pins.slice(0, 16).map((s) => String(s).slice(0, 32)) : [],
    wasm_bytes: Number(body.wasm_bytes) || 0,
    runtime: String(body.runtime || '').slice(0, 32),
    isolated_worker: Boolean(body.isolated_worker),
    ts_ms: Date.now(),
  };
}

const MCP_PROMPTS = [
  {
    name: 'create-world',
    description: 'Create and visually verify a live SPELL/1 world on the connected browser CRT.',
    arguments: [{ name: 'idea', description: 'What interactive visual, game, synth, or board to build', required: true }],
  },
];

const MCP_TOOLS = [
  {
    name: 'read_guide',
    description: 'Read exact SPELL/1 tongue ABIs and verified runnable examples. Start with topic="c-kit" for production apps/tools/OSes/IDEs/games (up to 1M px / dynamic viewport, 95-glyph font, 2D/gradient/round-rect, buttons/sliders, keyboard typing, store_*, sys_boot/sys_boot_src, chan_send/chan_recv multiplayer, multi-wave WebAudio snd_play). Topics: c-kit, overview, c-wasm, lua-wasm, coral-room, tracker, classic, all.',
    inputSchema: { type: 'object', properties: { topic: { type: 'string' } } },
  },
  {
    name: 'cast',
    description: 'Validate a SPELL/1 program (#! <tongue>) and broadcast it live over WebSocket to the connected browser machine.',
    inputSchema: {
      type: 'object',
      properties: {
        source: { type: 'string', description: 'Full plain-text .spell source starting with #! <tongue>' },
        ref: { type: 'string', description: 'Optional /c/<sha256> ref to boot' },
        name: { type: 'string', description: 'Short filename, e.g. wave.c.spell' },
        title: { type: 'string', description: 'Short label for this file' },
        caption: { type: 'string', description: 'Optional 1-line note' },
        extra_spells: { type: 'object', description: 'Optional helper tongue filename -> source map' },
      },
    },
  },
  {
    name: 'publish',
    description: 'Seal a SPELL/1 program (or current machine program if source omitted) into local immutable CAS & Atlas, returning a shareable #c=<sha256> URL.',
    inputSchema: {
      type: 'object',
      properties: {
        source: { type: 'string' },
        name: { type: 'string' },
        title: { type: 'string' },
        caption: { type: 'string' },
      },
    },
  },
  {
    name: 'look',
    description: 'COMPUTER VISION: View the live rendered JPEG screenshot + WASM32 telemetry captured directly from the connected browser machine. Pass optional x,y,w,h with refresh=true for crisp 1:1 native-pixel zoom crops.',
    inputSchema: {
      type: 'object',
      properties: {
        refresh: { type: 'boolean' },
        x: { type: 'number' },
        y: { type: 'number' },
        w: { type: 'number' },
        h: { type: 'number' },
      },
    },
  },
  {
    name: 'peek',
    description: 'Inspect the machine current program, connected tab count, real browser WASM32 Worker ack telemetry, and full source.',
    inputSchema: { type: 'object', properties: { include_image: { type: 'boolean' } } },
  },
  {
    name: 'sea',
    description: 'List recent spells published into the bounded Sea ring (newest first, with share_url).',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'number' },
        latest_only: { type: 'boolean', description: 'If true, keep only the newest published entry per distinct filename' },
      },
    },
  },
  {
    name: 'fetch_blob',
    description: 'Read raw .spell source by 64-hex SHA-256.',
    inputSchema: { type: 'object', properties: { sha256: { type: 'string' } }, required: ['sha256'] },
  },
  {
    name: 'list_tongues',
    description: 'List built-in SPELL/1 tongues, 60 FPS WASM32 AOT compilers, multiplayer coral-room, and mounted pack info.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'atlas_search',
    description: 'Search the content-indexed spell-atlas/1 World Map (repo + live published programs) by query, kind, parent tongue, or OCap pin. Results rank by relevance then newest updated_ms descending and include direct share_url.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string' },
        kind: { type: 'string' },
        parent: { type: 'string' },
        pin: { type: 'string' },
        latest_only: { type: 'boolean', description: 'If true, keep only the newest published version for each distinct name' },
        limit: { type: 'number' },
      },
    },
  },
  {
    name: 'atlas_inspect',
    description: 'Inspect a node in spell-atlas/1 by name or /c/<sha256>: returns metadata, #! parents, reverse used_by backlinks, closure, and source.',
    inputSchema: { type: 'object', properties: { ref: { type: 'string' } }, required: ['ref'] },
  },
  {
    name: 'atlas_packs',
    description: 'List content-addressed spell-pack/1 bundles, /atlas endpoint, and mirrors.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function sendMcpJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Mcp-Protocol-Version': MCP_PROTOCOL_VERSION,
  });
  res.end(body);
}

function handleMcpHttp(req, res, machineId, port) {
  const baseUrl = `http://${HOST}:${port}`;
  readJsonBody(req, res, (rpc) => {
    if (!rpc || typeof rpc !== 'object' || typeof rpc.method !== 'string') {
      sendMcpJson(res, 200, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }
    const id = rpc.id;
    const m = rpc.method;
    const params = (rpc.params && typeof rpc.params === 'object') ? rpc.params : {};
    if (id === undefined || id === null) {
      res.writeHead(202, { 'Cache-Control': 'no-store', 'Mcp-Protocol-Version': MCP_PROTOCOL_VERSION });
      res.end();
      return;
    }
    const toolRes = (payload, isError = false, imageSnap = null) => {
      const content = [{ type: 'text', text: typeof payload === 'string' ? payload : JSON.stringify(payload) }];
      if (imageSnap && imageSnap.data) {
        content.push({ type: 'image', data: imageSnap.data, mimeType: imageSnap.mime || 'image/jpeg' });
      }
      sendMcpJson(res, 200, { jsonrpc: '2.0', id, result: { content, isError } });
    };
    if (m === 'initialize') {
      sendMcpJson(res, 200, {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {
            tools: { listChanged: false },
            resources: { listChanged: false },
            prompts: { listChanged: false },
          },
          serverInfo: { name: 'spell', version: '0.4.0' },
          instructions: `Personal SPELL/1 WASM32 machine '${machineId}' at ${baseUrl}/. Supports up to 1,048,576 px (or dynamic viewport frame_w()==0), persistent store_get/store_put, self-bootstrapping sys_boot/sys_boot_src, zero-room multiplayer chan_send/chan_recv (app:<sha256>), and multi-wave WebAudio snd_play. Call read_guide({topic:'c-kit'}) before your first cast, search the World Map via atlas_search({latest_only:true}), verify with peek and look, and call publish to mint a shareable #c=<sha256> link.`,
        },
      });
      return;
    }
    if (m === 'ping') { sendMcpJson(res, 200, { jsonrpc: '2.0', id, result: {} }); return; }
    if (m === 'tools/list') { sendMcpJson(res, 200, { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } }); return; }
    if (m === 'resources/list') {
      sendMcpJson(res, 200, {
        jsonrpc: '2.0',
        id,
        result: { resources: SPELL_GUIDE_RESOURCES.map(({ key: _k, ...r }) => r) },
      });
      return;
    }
    if (m === 'resources/read') {
      const uri = String(params.uri || '').trim();
      const rec = SPELL_GUIDE_RESOURCES.find((r) => r.uri === uri);
      const txt = rec ? getGuideText(rec.key) : null;
      if (!txt) {
        sendMcpJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32002, message: 'Resource not found: ' + uri } });
        return;
      }
      sendMcpJson(res, 200, { jsonrpc: '2.0', id, result: { contents: [{ uri, mimeType: 'text/markdown', text: txt }] } });
      return;
    }
    if (m === 'prompts/list') { sendMcpJson(res, 200, { jsonrpc: '2.0', id, result: { prompts: MCP_PROMPTS } }); return; }
    if (m === 'prompts/get') {
      const pname = String(params.name || '');
      if (pname !== 'create-world') {
        sendMcpJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32602, message: 'Unknown prompt: ' + pname } });
        return;
      }
      const idea = String((params.arguments && params.arguments.idea) || 'an interactive 60 FPS desktop tool').slice(0, 512);
      sendMcpJson(res, 200, {
        jsonrpc: '2.0',
        id,
        result: {
          description: 'Build, visually verify, and publish a live SPELL/1 program.',
          messages: [{ role: 'user', content: { type: 'text', text: `Build this live on SPELL/1: ${idea}. Call read_guide({topic:'c-kit'}) first, cast it, check peek, call look to inspect the rendered screenshot, and call publish to mint a #c=<sha256> share link.` } }],
        },
      });
      return;
    }
    if (m === 'tools/call') {
      const tname = String(params.name || '');
      const args = (params.arguments && typeof params.arguments === 'object') ? params.arguments : {};
      if (tname === 'read_guide') {
        const txt = getGuideText(args.topic || 'overview');
        if (!txt) { toolRes({ ok: false, err: `Unknown topic '${args.topic}'. Valid: overview, c-kit, c-wasm, lua-wasm, coral-room, tracker, classic, all` }, true); return; }
        toolRes(txt, false);
        return;
      }
      if (tname === 'look') {
        const tabs = totalMachineTabs(machineId) + (machineId === 'local' ? clients.size : 0);
        const cw = Math.floor(Number(args.w) || 0);
        const ch = Math.floor(Number(args.h) || 0);
        const hasCrop = cw > 0 && ch > 0;
        const reqMsg = { type: 'snap_req', ts_ms: Date.now() };
        if (hasCrop) {
          reqMsg.x = Math.max(0, Math.min(2032, Math.floor(Number(args.x) || 0)));
          reqMsg.y = Math.max(0, Math.min(1584, Math.floor(Number(args.y) || 0)));
          reqMsg.w = Math.max(16, Math.min(2048, cw));
          reqMsg.h = Math.max(16, Math.min(1600, ch));
        }
        let refreshSent = false;
        if ((args.refresh === true || hasCrop) && totalMachineTabs(machineId) > 0) {
          broadcastMachineWs(machineId, reqMsg);
          refreshSent = true;
        }
        const ack = machineAcks.get(machineId) || (machineId === 'local' ? readJsonFile(ACK_FILE) : null);
        const snap = machineSnaps.get(machineId);
        if (!snap && totalMachineTabs(machineId) > 0 && !refreshSent) {
          broadcastMachineWs(machineId, reqMsg);
          refreshSent = true;
        }
        if (!snap) {
          toolRes({ ok: true, has_image: false, machine_id: machineId, connected_tabs: tabs, refresh_requested: refreshSent, last_ack: ack || undefined }, false);
          return;
        }
        toolRes({
          ok: true, has_image: true, machine_id: machineId, connected_tabs: tabs, seq: snap.seq, w: snap.w, h: snap.h, mime: snap.mime,
          crop: snap.crop || undefined,
          age_ms: Math.max(0, Date.now() - snap.ts_ms), refresh_requested: refreshSent, last_ack: ack || undefined,
        }, false, snap);
        return;
      }
      if (tname === 'cast') {
        try {
          const out = commitCast(args, port, machineId);
          toolRes(out, false);
        } catch (e) {
          toolRes({ ok: false, err: String(e && e.message || e) }, true);
        }
        return;
      }
      if (tname === 'publish') {
        try {
          const pubArgs = Object.assign({}, args);
          if (!pubArgs.source) {
            const st = machineId === 'local' ? readJsonFile(STATE_FILE) : machineCasts.get(machineId);
            if (!st || !st.source) throw new Error('E_NOT_FOUND: pass source or cast a program first');
            pubArgs.source = st.source;
            if (!pubArgs.name) pubArgs.name = st.name;
            if (!pubArgs.title) pubArgs.title = st.title;
            if (!pubArgs.caption) pubArgs.caption = st.caption;
          }
          toolRes(commitPublish(pubArgs, port), false);
        } catch (e) {
          toolRes({ ok: false, err: String(e && e.message || e) }, true);
        }
        return;
      }
      if (tname === 'peek') {
        const st = machineId === 'local' ? readJsonFile(STATE_FILE) : machineCasts.get(machineId);
        const ack = machineAcks.get(machineId) || (machineId === 'local' ? readJsonFile(ACK_FILE) : null);
        const snap = args.include_image === true ? machineSnaps.get(machineId) : null;
        const tabs = totalMachineTabs(machineId) + (machineId === 'local' ? clients.size : 0);
        if (!st || !st.source) {
          toolRes({ ok: true, empty: true, machine_id: machineId, connected_tabs: tabs, has_image: machineSnaps.has(machineId), last_ack: ack || undefined }, false, snap);
        } else {
          toolRes(Object.assign({}, st, { ok: true, empty: false, machine_id: machineId, connected_tabs: tabs, has_image: machineSnaps.has(machineId), last_ack: ack || undefined }), false, snap);
        }
        return;
      }
      if (tname === 'sea') {
        const lim = Math.min(MAX_SEA_RING, Math.max(1, Math.floor(Number(args.limit) || 20)));
        const listed = listLocalSeaEntries(lim, args.latest_only === true);
        toolRes({ ok: true, count: listed.count, entries: listed.entries }, false);
        return;
      }
      if (tname === 'fetch_blob') {
        const sha = String(args.sha256 || '').replace(/^(\/c\/|blob\/|stage\/)/, '');
        if (!/^[0-9a-f]{64}$/.test(sha)) { toolRes({ ok: false, err: 'E_BAD_HEADER' }, true); return; }
        const fp = path.join(CAS_DIR, sha);
        let src = fs.existsSync(fp) ? fs.readFileSync(fp, 'utf8') : getRepoAtlasBundle().sourceBySha.get(sha);
        if (src === undefined) { toolRes({ ok: false, err: 'E_NOT_FOUND' }, true); return; }
        toolRes({ ok: true, sha256: sha, true_name: '/c/' + sha, share_url: `${baseUrl}/#c=${sha}`, bytes: Buffer.byteLength(src, 'utf8'), source: src }, false);
        return;
      }
      if (tname === 'list_tongues') {
        const b = getRepoAtlasBundle();
        toolRes({
          ok: true,
          spec: 'SPELL/1 (1.0-rc.1)',
          machine_id: machineId,
          mcp_url: machineId === 'local' ? `${baseUrl}/mcp` : `${baseUrl}/m/${machineId}/mcp`,
          atlas_url: `${baseUrl}/atlas`,
          pack_ref: b.magicPack.ref,
          fast_aot_tongues: ['c-kit', 'c-wasm', 'lua-wasm', 'bf-wasm'],
          multiplayer_tongues: ['coral-room', 'sea'],
          composable_layers: ['amber-crt', 'profile', 'wasm-jit', 'interp', 'alias', 'sea'],
          pins: ['surface', 'compute', 'chan', 'cas', 'store', 'net', 'clock', 'proc'],
        }, false);
        return;
      }
      if (tname === 'atlas_search') {
        const { atlas, seaRank } = buildLiveLocalAtlasBundle(baseUrl);
        toolRes(Object.assign({ ok: true }, searchLocalAtlas(atlas, args, baseUrl, seaRank)), false);
        return;
      }
      if (tname === 'atlas_inspect') {
        const atlas = buildLiveLocalAtlas(baseUrl);
        const res = inspectNode(atlas, args.ref);
        if (!res.ok) { toolRes(res, true); return; }
        const sha = res.node.sha256;
        const b = getRepoAtlasBundle();
        let src = b.sourceBySha.get(sha);
        if (src === undefined) {
          const fp = path.join(CAS_DIR, sha);
          if (fs.existsSync(fp)) src = fs.readFileSync(fp, 'utf8');
        }
        if (src !== undefined) res.source = src;
        toolRes(res, false);
        return;
      }
      if (tname === 'atlas_packs') {
        const b = getRepoAtlasBundle();
        toolRes({
          ok: true,
          format: 'spell-atlas/1',
          atlas_url: `${baseUrl}/atlas`,
          packs: b.atlas.packs,
          live_sea_entries: seaRing.length,
          mirrors: b.atlas.mirrors,
        }, false);
        return;
      }
      sendMcpJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32601, message: 'Unknown tool: ' + tname } });
      return;
    }
    sendMcpJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found: ' + m } });
  });
}

function wsEncodeFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  let hdr;
  if (len < 126) {
    hdr = Buffer.allocUnsafe(2);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = len;
  } else if (len < 65536) {
    hdr = Buffer.allocUnsafe(4);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    return null;
  }
  return Buffer.concat([hdr, payloadBuf]);
}

function wsSendJson(rec, obj) {
  if (!rec || rec.closed || rec.socket.destroyed) return;
  if (rec.socket.writableLength > MAX_SSE_BACKLOG) return;
  const buf = Buffer.from(JSON.stringify(obj), 'utf8');
  const frame = wsEncodeFrame(0x1, buf);
  if (frame) {
    try { rec.socket.write(frame); } catch { rec.close(); }
  }
}

function broadcastMachineWs(machineId, obj, exceptRec = null) {
  const set = wsMachines.get(machineId);
  if (!set) return 0;
  let sent = 0;
  for (const rec of Array.from(set)) {
    if (rec !== exceptRec) { wsSendJson(rec, obj); sent += 1; }
  }
  return sent;
}

function broadcastAllMachinesWs(obj) {
  let sent = 0;
  for (const set of wsMachines.values()) {
    for (const rec of Array.from(set)) { wsSendJson(rec, obj); sent += 1; }
  }
  return sent;
}

function joinWsTopic(rec, topic) {
  const tp = String(topic || '').slice(0, 96);
  if (!tp) return;
  if (!rec.topics) rec.topics = new Set();
  if (rec.topics.has(tp)) return;
  let set = wsTopics.get(tp);
  if (!set) { set = new Set(); wsTopics.set(tp, set); }
  set.add(rec);
  rec.topics.add(tp);
}

function leaveAllWsTopics(rec) {
  if (!rec.topics) return;
  for (const tp of rec.topics) {
    const set = wsTopics.get(tp);
    if (set) { set.delete(rec); if (set.size === 0) wsTopics.delete(tp); }
  }
  rec.topics.clear();
}

function broadcastTopicWs(topic, obj, exceptRec = null) {
  const set = wsTopics.get(topic);
  if (!set) return;
  for (const rec of Array.from(set)) {
    if (rec !== exceptRec) wsSendJson(rec, obj);
  }
}

function totalMachineTabs(machineId) {
  const set = wsMachines.get(machineId);
  return set ? set.size : 0;
}

function recordSeaEntry(next, baseUrl) {
  const sha = String(next.true_name || '').replace(/^\/c\//, '');
  for (let i = seaRing.length - 1; i >= 0; i--) {
    if (seaRing[i].sha256 === sha) seaRing.splice(i, 1);
  }
  seaRing.unshift({
    sha256: sha,
    true_name: next.true_name,
    ref: 'blob/' + sha,
    blob_url: `${baseUrl}/blob/${sha}`,
    share_url: `${baseUrl}/#c=${sha}`,
    name: next.name,
    title: next.title,
    caption: next.caption || '',
    bytes: next.bytes,
    stack: next.stack,
    updated_ms: next.updated_ms,
  });
  if (seaRing.length > MAX_SEA_RING) seaRing.length = MAX_SEA_RING;
}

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

function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

function readJsonBody(req, res, onJson) {
  const ct = String(req.headers['content-type'] || '');
  if (!ct.toLowerCase().includes('application/json')) {
    sendJson(res, 415, { ok: false, err: 'E_UNSUPPORTED_MEDIA: require Content-Type: application/json' });
    return;
  }
  const cl = Number(req.headers['content-length'] || 0);
  if (cl > MAX_BODY_BYTES) {
    sendJson(res, 413, { ok: false, err: 'E_PAYLOAD_TOO_LARGE: body exceeds 1 MiB limit' });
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
      sendJson(res, 413, { ok: false, err: 'E_PAYLOAD_TOO_LARGE: body exceeds 1 MiB limit' });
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
      sendJson(res, 400, { ok: false, err: 'E_BAD_JSON: ' + String(e && e.message || e) });
    }
  });
}

function commitPublish(body, actualPort) {
  const src = String(body.source || '');
  validateSpellLine0(src);
  const tref = writeCasBlob(src);
  const sha = tref.slice(3);
  const lines = src.split('\n');
  const stack = [];
  for (let i = 0; i < lines.length && i < 8; i++) {
    const ln = lines[i].trim();
    if (!ln.startsWith('#!')) break;
    const rest = ln.slice(2).trim();
    if (rest) stack.push(rest.split(/[ \t]+/)[0]);
  }
  const baseUrl = `http://${HOST}:${actualPort}`;
  const rec = {
    updated_ms: Date.now(),
    name: String(body.name || 'program.spell'),
    title: String(body.title || body.name || 'program'),
    caption: String(body.caption || ''),
    sha256: sha,
    true_name: tref,
    ref: 'blob/' + sha,
    blob_url: `${baseUrl}/blob/${sha}`,
    share_url: `${baseUrl}/#c=${sha}`,
    bytes: Buffer.byteLength(src, 'utf8'),
    stack,
  };
  recordSeaEntry(rec, baseUrl);
  return Object.assign({ ok: true }, rec);
}

function commitCast(body, actualPort, machineId = 'local') {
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
  const sha = tref.slice(3);
  const prev = machineId === 'local' ? readJsonFile(STATE_FILE) : machineCasts.get(machineId);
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
    machine_id: machineId,
    seq: prevSeq + 1,
    updated_ms: Date.now(),
    name: String(body.name || 'program.spell'),
    title: String(body.title || body.name || 'program'),
    caption: String(body.caption || ''),
    source: src,
    sha256: sha,
    true_name: tref,
    ref: 'blob/' + sha,
    bytes: Buffer.byteLength(src, 'utf8'),
    stack,
    extra_spells: extraSealed,
    published_url: String(body.published_url || ''),
  };
  machineCasts.set(machineId, next);
  machineSnaps.delete(machineId);
  const wsPayload = {
    type: 'cast',
    machine_id: machineId,
    seq: next.seq,
    sha256: sha,
    true_name: tref,
    ref: 'blob/' + sha,
    name: next.name,
    title: next.title,
    caption: next.caption,
    source: src,
    extra_spells: extraSealed,
    published_url: next.published_url,
  };
  let notified = 0;
  if (machineId === 'local') {
    atomicWriteJson(STATE_FILE, next);
    lastStateHash = crypto.createHash('sha256').update(JSON.stringify(next), 'utf8').digest('hex');
    try {
      const st = fs.statSync(STATE_FILE);
      lastStatSig = `${st.mtimeMs}:${st.size}`;
    } catch {}
    if (clients.size > 0 || totalWsClients > 0) deliveredAtBySeq.set(next.seq, Date.now());
    broadcastEvent('cast', next);
    notified = clients.size + broadcastAllMachinesWs(wsPayload);
  } else {
    notified = broadcastMachineWs(machineId, wsPayload);
  }
  return {
    ok: true,
    machine_id: machineId,
    seq: next.seq,
    sha256: sha,
    true_name: next.true_name,
    ref: 'blob/' + sha,
    bytes: next.bytes,
    stack: next.stack,
    notified_tabs: notified,
    glass_clients: notified,
    glass_url: `http://${HOST}:${actualPort}/`,
  };
}

let actualPort = PORT;

const server = http.createServer((req, res) => {
  // 1. Hard DNS-rebinding defense on EVERY route!
  if (!isAllowedHostHeader(req.headers.host, actualPort)) {
    sendJson(res, 403, { ok: false, err: 'E_FORBIDDEN: invalid Host header' });
    return;
  }

  let u;
  try {
    u = new URL(req.url || '/', `http://${HOST}:${actualPort}`);
  } catch {
    sendJson(res, 400, { ok: false, err: 'E_BAD_URL: malformed request target' });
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
      mcp_url: `http://${HOST}:${actualPort}/mcp`,
      machine_mcp_template: `http://${HOST}:${actualPort}/m/<machine-id>/mcp`,
      mcp_transport: 'streamable-http',
      http_cast: `POST http://${HOST}:${actualPort}/cast`,
      publish_url: `POST http://${HOST}:${actualPort}/publish`,
      machine_ws: `ws://${HOST}:${actualPort}/ws?m=<machine-id>`,
      sea_url: `http://${HOST}:${actualPort}/sea`,
      atlas_url: `http://${HOST}:${actualPort}/atlas`,
      http_ack: `GET/POST http://${HOST}:${actualPort}/ack`,
      http_reset: `POST http://${HOST}:${actualPort}/reset`,
      events_sse: `http://${HOST}:${actualPort}/events`,
      state_url: `http://${HOST}:${actualPort}/state`,
      cas_prefix: `http://${HOST}:${actualPort}/c/`,
      blob_prefix: `http://${HOST}:${actualPort}/blob/`,
      ai_manual: 'AI.md',
      tools: ['read_guide', 'cast', 'publish', 'look', 'peek', 'sea', 'fetch_blob', 'list_tongues', 'atlas_search', 'atlas_inspect', 'atlas_packs'],
      glass_clients: clients.size + totalWsClients,
      honest_scope: 'Local phantom-localhost WASM32 machine, ephemeral private MCP cable (/m/<id>/mcp), immutable #c=<sha256> publishing, and orthogonal multiplayer chan.',
    }, null, 2) + '\n');
    return;
  }

  const machCastMatch = u.pathname.match(/^\/m\/([a-f0-9]{16,32})\/cast$/);
  const machMcpMatch = u.pathname.match(/^\/m\/([a-f0-9]{16,32})\/mcp$/);

  if (req.method === 'POST' && (u.pathname === '/cast' || u.pathname === '/publish' || u.pathname === '/ack' || u.pathname === '/reset' || u.pathname === '/mcp' || machCastMatch || machMcpMatch)) {
    if (!isAllowedOrigin(req.headers.origin, actualPort)) {
      sendJson(res, 403, { ok: false, err: `E_FORBIDDEN: cross-origin ${u.pathname} denied` });
      return;
    }
  }

  if (u.pathname === '/mcp' || machMcpMatch) {
    if (req.method === 'OPTIONS' || req.method === 'DELETE') {
      res.writeHead(204, { 'Allow': 'POST, OPTIONS, DELETE', 'Mcp-Protocol-Version': MCP_PROTOCOL_VERSION });
      res.end();
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'text/plain', 'Allow': 'POST, OPTIONS, DELETE' });
      res.end('Method Not Allowed: POST JSON-RPC 2.0 to MCP endpoint');
      return;
    }
    handleMcpHttp(req, res, machMcpMatch ? machMcpMatch[1] : 'local', actualPort);
    return;
  }

  if ((u.pathname === '/cast' || machCastMatch) && req.method === 'POST') {
    const targetMid = machCastMatch ? machCastMatch[1] : 'local';
    readJsonBody(req, res, (body) => {
      try {
        sendJson(res, 200, commitCast(body, actualPort, targetMid));
      } catch (e) {
        const status = (e && e.httpStatus) || 400;
        sendJson(res, status, { ok: false, err: String(e && e.message || e) });
      }
    });
    return;
  }

  if (u.pathname === '/publish' && req.method === 'POST') {
    readJsonBody(req, res, (body) => {
      try {
        sendJson(res, 200, commitPublish(body, actualPort));
      } catch (e) {
        const status = (e && e.httpStatus) || 400;
        sendJson(res, status, { ok: false, err: String(e && e.message || e) });
      }
    });
    return;
  }

  if (u.pathname === '/sea' && req.method === 'GET') {
    const latestParam = u.searchParams.get('latest') || u.searchParams.get('latest_only') || u.searchParams.get('dedup') || '';
    const latestOnly = latestParam === '1' || latestParam === 'true';
    const listed = listLocalSeaEntries(null, latestOnly);
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ ok: true, count: listed.count, entries: listed.entries }));
    return;
  }

  if (u.pathname === '/atlas' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(buildLiveLocalAtlas(`http://${HOST}:${actualPort}`)));
    return;
  }

  if (u.pathname === '/ack' && req.method === 'POST') {
    readJsonBody(req, res, (body) => {
      const ack = sanitizeAck(body);
      atomicWriteJson(ACK_FILE, ack);
      machineAcks.set('local', ack);
      sendJson(res, 200, { ok: true, seq: ack.seq });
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
    try { fs.unlinkSync(STATE_FILE); } catch {}
    try { fs.unlinkSync(ACK_FILE); } catch {}
    machineCasts.delete('local');
    lastStateHash = '';
    lastStatSig = '';
    deliveredAtBySeq.clear();
    broadcastEvent('reset', { ts_ms: Date.now() });
    broadcastAllMachinesWs({ type: 'reset', ts_ms: Date.now() });
    sendJson(res, 200, { ok: true, reset: true });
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

  if (/^\/(c|blob|stage)\/[0-9a-f]{64}$/.test(u.pathname)) {
    const h = u.pathname.slice(u.pathname.lastIndexOf('/') + 1);
    const fp = path.join(CAS_DIR, h);
    if (fs.existsSync(fp)) {
      res.writeHead(200, {
        'Content-Type': u.pathname.startsWith('/c/') ? 'application/octet-stream' : 'text/plain; charset=utf-8',
        'Cache-Control': u.pathname.startsWith('/stage/') ? 'no-store' : 'public, max-age=31536000, immutable',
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

// Pure-Node RFC 6455 WebSocket upgrade for `/ws?m=<machine-id>` (exact parity with `ces/spell_service.lua`)
server.on('upgrade', (req, socket) => {
  const reject = (status, msg) => {
    try { socket.write(`HTTP/1.1 ${status} ${msg}\r\nConnection: close\r\n\r\n`); } catch {}
    socket.destroy();
  };
  if (!isAllowedHostHeader(req.headers.host, actualPort)) return reject(403, 'Forbidden');
  if (!isAllowedOrigin(req.headers.origin, actualPort)) return reject(403, 'Forbidden');
  if (totalWsClients >= MAX_WS_CLIENTS) return reject(503, 'Service Unavailable');

  let u;
  try { u = new URL(req.url || '/', `http://${HOST}:${actualPort}`); } catch { return reject(400, 'Bad Request'); }
  if (u.pathname !== '/ws') return reject(404, 'Not Found');
  const mid = u.searchParams.get('m') || '';
  if (!MACHINE_RE.test(mid)) return reject(400, 'Bad Machine ID');
  const wsKey = String(req.headers['sec-websocket-key'] || '').trim();
  if (!wsKey || wsKey.length > 64) return reject(400, 'Bad WebSocket Key');

  const accept = crypto.createHash('sha1').update(wsKey + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );

  let set = wsMachines.get(mid);
  if (!set) { set = new Set(); wsMachines.set(mid, set); }
  const rec = {
    machineId: mid,
    topics: new Set(),
    socket,
    closed: false,
    close() {
      if (this.closed) return;
      this.closed = true;
      leaveAllWsTopics(this);
      totalWsClients = Math.max(0, totalWsClients - 1);
      set.delete(this);
      if (set.size === 0) wsMachines.delete(mid);
      try { socket.destroy(); } catch {}
    },
  };
  set.add(rec);
  totalWsClients += 1;

  wsSendJson(rec, { type: 'welcome', machine_id: mid, connected_tabs: set.size });

  let rxBuf = Buffer.alloc(0);
  socket.on('data', (chunk) => {
    if (rec.closed) return;
    rxBuf = Buffer.concat([rxBuf, chunk]);
    if (rxBuf.length > MAX_WS_FRAME + 64) { rec.close(); return; }
    while (rxBuf.length >= 2) {
      const b0 = rxBuf[0];
      const b1 = rxBuf[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (rxBuf.length < 4) return;
        len = rxBuf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        rec.close();
        return;
      }
      if (len > MAX_WS_FRAME) { rec.close(); return; }
      const need = off + (masked ? 4 : 0) + len;
      if (rxBuf.length < need) return;
      let payload;
      if (masked) {
        const mask = rxBuf.subarray(off, off + 4);
        payload = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) payload[i] = rxBuf[off + 4 + i] ^ mask[i & 3];
      } else {
        payload = rxBuf.subarray(off, off + len);
      }
      rxBuf = rxBuf.subarray(need);

      if (opcode === 0x8) { rec.close(); return; }
      if (opcode === 0x9) {
        const pong = wsEncodeFrame(0xA, payload);
        if (pong) try { socket.write(pong); } catch { rec.close(); }
        continue;
      }
      if (opcode === 0x1) {
        let msg;
        try { msg = JSON.parse(payload.toString('utf8')); } catch { continue; }
        if (msg && msg.type === 'chan_join' && typeof msg.topic === 'string') {
          joinWsTopic(rec, msg.topic);
        } else if (msg && msg.type === 'chan' && typeof msg.msg === 'string') {
          const tp = String(msg.topic || '').slice(0, 96);
          if (tp) {
            joinWsTopic(rec, tp);
            broadcastTopicWs(tp, {
              type: 'chan',
              topic: tp,
              msg: msg.msg.slice(0, MAX_WS_FRAME - 128),
            }, rec);
          }
        } else if (msg && msg.type === 'ack') {
          const cur = machineCasts.get(mid);
          const ack = sanitizeAck(msg);
          if (!cur || ack.seq === 0 || ack.seq === Number(cur.seq)) {
            machineAcks.set(mid, ack);
          }
        } else if (msg && msg.type === 'snap') {
          const mime = String(msg.mime || '');
          const data = String(msg.data || '');
          if ((mime === 'image/jpeg' || mime === 'image/png' || mime === 'image/webp') &&
              data.length >= 16 && data.length <= MAX_SNAP_B64 && /^[A-Za-z0-9+/=]+$/.test(data)) {
            const cur = machineCasts.get(mid);
            const curSeq = (cur && Number(cur.seq)) || 0;
            const seq = Math.max(0, Math.floor(Number(msg.seq) || 0));
            if (seq === curSeq || curSeq === 0) {
              const scrop = (msg.crop && typeof msg.crop === 'object' && Number(msg.crop.w) > 0 && Number(msg.crop.h) > 0)
                ? {
                  x: Math.max(0, Math.min(2048, Math.floor(Number(msg.crop.x) || 0))),
                  y: Math.max(0, Math.min(1600, Math.floor(Number(msg.crop.y) || 0))),
                  w: Math.max(16, Math.min(2048, Math.floor(Number(msg.crop.w)))),
                  h: Math.max(16, Math.min(1600, Math.floor(Number(msg.crop.h)))),
                }
                : null;
              storeMachineSnap(mid, {
                seq, mime,
                w: Math.max(16, Math.min(640, Math.floor(Number(msg.w) || 320))),
                h: Math.max(16, Math.min(400, Math.floor(Number(msg.h) || 200))),
                crop: scrop,
                data,
                ts_ms: Date.now(),
              });
            }
          }
        }
      }
    }
  });
  socket.on('close', () => rec.close());
  socket.on('error', () => rec.close());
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
