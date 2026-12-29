#!/usr/bin/env node
// magic/serve.mjs — Hardened Local HTTP + SSE Glass Host for `magic`
//
// Security & Closed-Loop Invariants:
//   - Strict loopback `Host` header check (blocks DNS rebinding -> 403)
//   - Strict exact `Origin` check on all mutating POST routes (/cast, /ack, /reset -> 403)
//   - No wildcard `Access-Control-Allow-Origin: *` on local `/c/` blobs
//   - Hard 256 KiB HTTP body limit returning HTTP 413 (192 KiB inline spell cap, zero silent truncation)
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
  parseSpellMeta,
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

const MAX_BODY_BYTES = 262144;                // 256 KiB HTTP POST body limit (matches CES)
const MAX_SPELL_BYTES = 196608;               // 192 KiB inline spell source limit (matches CES & AI.md)
const MAX_EXTRA_SPELLS = 8;                   // Max helper spells per cast (matches CES)
const MAX_CAS_DIR_BYTES = 64 * 1024 * 1024;   // 64 MiB total CAS disk cap
const MAX_SSE_BACKLOG = 512 * 1024;           // Drop wedged SSE clients > 512 KiB backlog
const MAX_WS_CLIENTS = 64;
const MAX_WS_FRAME = 32768;
const MAX_MACHINE_CACHE = 128;                // Bounded LRU cap for machineCasts / machineAcks
const MAX_TOPICS = 64;                        // Bounded topic cap for wsTopics (matches CES)
const MAX_TOPICS_PER_WS = 4;                  // Per-socket topic LRU cap (matches CES)
const MAX_PEERS_PER_TOPIC = 32;               // Per-topic peer cap (matches CES)
const MAX_DELIVERED_SEQS = 512;               // Bounded LRU cap for deliveredAtBySeq
const MAX_SNAP_B64 = 26000;
const MAX_LIVE_SNAPS = 8;
const MAX_SNAP_WAITERS = 16;
const SNAP_WAIT_MS = 1500;
const MAX_RPC_WAITERS = 16;
const RPC_WAIT_MS = 2000;
const MAX_DRIVE_ACTIONS = 32;
const MAX_SEA_RING = 64;
const BOOT_H_MAX = 4096;
const MACHINE_RE = /^[a-f0-9]{16,32}$/;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function lruSet(map, key, val, maxSize) {
  map.delete(key);
  map.set(key, val);
  while (map.size > maxSize) {
    const oldest = map.keys().next().value;
    map.delete(oldest);
  }
}

const wsMachines = new Map();  // machineId -> Set<wsRec>
const wsTopics = new Map();    // topic -> Set<wsRec>
const machineCasts = new Map(); // machineId -> last cast object
const machineAcks = new Map();  // machineId -> last browser ack object
const machineSnaps = new Map(); // machineId -> { seq, req_id, mime, w, h, crop, data, ts_ms } (bounded LRU <= 8)
const snapWaiters = new Map();  // reqId -> { machineId, reqId, crop, resolve, timer }
const rpcWaiters = new Map();   // reqId -> { machineId, reqId, op, resolve, timer }
const seaRing = [];            // newest-first bounded ring of published programs (<= MAX_SEA_RING)
const MCP_PROTOCOL_VERSION = '2025-03-26';
let totalWsClients = 0;
let nextSnapReqId = 0;
let nextRpcReqId = 0;

function waitForMachineSnap(machineId, reqId, reqCrop) {
  if (snapWaiters.size >= MAX_SNAP_WAITERS) return Promise.resolve(null);
  return new Promise((resolve) => {
    const entry = {
      machineId,
      reqId,
      crop: reqCrop,
      resolve(val) {
        clearTimeout(entry.timer);
        snapWaiters.delete(reqId);
        resolve(val);
      },
      timer: null,
    };
    entry.timer = setTimeout(() => entry.resolve(null), SNAP_WAIT_MS);
    entry.timer.unref?.();
    snapWaiters.set(reqId, entry);
  });
}

function wakeSnapWaiters(machineId, snap, reqId) {
  if (reqId > 0 && snapWaiters.has(reqId)) {
    const entry = snapWaiters.get(reqId);
    if (entry.machineId === machineId) {
      entry.resolve(snap);
      return;
    }
  }
  for (const entry of Array.from(snapWaiters.values())) {
    if (entry.machineId !== machineId) continue;
    if ((!entry.crop && !snap.crop) || (reqId === 0 && !entry.crop)) {
      entry.resolve(snap);
    }
  }
}

function closeMachineSnapWaiters(machineId) {
  for (const entry of Array.from(snapWaiters.values())) {
    if (entry.machineId === machineId) entry.resolve(null);
  }
}

function waitForMachineRpc(machineId, reqId, op) {
  if (rpcWaiters.size >= MAX_RPC_WAITERS) return Promise.resolve(null);
  return new Promise((resolve) => {
    const entry = {
      machineId,
      reqId,
      op,
      resolve(val) {
        clearTimeout(entry.timer);
        rpcWaiters.delete(reqId);
        resolve(val);
      },
      timer: null,
    };
    entry.timer = setTimeout(() => entry.resolve(null), RPC_WAIT_MS);
    entry.timer.unref?.();
    rpcWaiters.set(reqId, entry);
  });
}

function wakeRpcWaiter(machineId, reqId, resObj) {
  if (reqId > 0 && rpcWaiters.has(reqId)) {
    const entry = rpcWaiters.get(reqId);
    if (entry.machineId === machineId) {
      entry.resolve(resObj);
      return true;
    }
  }
  return false;
}

function closeMachineRpcWaiters(machineId) {
  for (const entry of Array.from(rpcWaiters.values())) {
    if (entry.machineId === machineId) entry.resolve(null);
  }
}

function pickMachineWsPeer(machineId) {
  if (machineId !== 'local') {
    const set = wsMachines.get(machineId);
    if (!set || set.size === 0) return null;
    let best = null;
    for (const rec of set) {
      if (!rec.closed && !rec.socket.destroyed && (!best || (rec.lastMs || 0) >= (best.lastMs || 0))) {
        best = rec;
      }
    }
    return best;
  }
  let best = null;
  for (const set of wsMachines.values()) {
    for (const rec of set) {
      if (!rec.closed && !rec.socket.destroyed && (!best || (rec.lastMs || 0) >= (best.lastMs || 0))) {
        best = rec;
      }
    }
  }
  return best;
}

async function callMachineRpc(machineId, op, args) {
  const peer = pickMachineWsPeer(machineId);
  if (!peer) {
    return { ok: false, err: `E_NO_TAB: no live browser tab connected for machine ${machineId}` };
  }
  const targetMid = peer.machineId;
  const reqId = ++nextRpcReqId;
  const wireObj = { type: 'rpc_req', req_id: reqId, op, args: args || {} };
  const wireStr = JSON.stringify(wireObj);
  if (Buffer.byteLength(wireStr, 'utf8') > MAX_WS_FRAME) {
    return { ok: false, err: 'E_PAYLOAD_TOO_LARGE: rpc_req exceeds 32 KiB WS frame cap' };
  }
  if (rpcWaiters.size >= MAX_RPC_WAITERS) {
    return { ok: false, err: 'E_BUSY: max concurrent RPC waiters reached' };
  }
  const waitP = waitForMachineRpc(targetMid, reqId, op);
  peer.lastMs = Date.now();
  wsSendJson(peer, wireObj);
  const res = await waitP;
  if (!res || typeof res !== 'object') {
    const tabsNow = totalMachineTabs(targetMid);
    return {
      ok: false,
      err: tabsNow === 0
        ? 'E_DISCONNECTED: browser tab disconnected before RPC reply'
        : `E_TIMEOUT: browser tab did not reply within ${RPC_WAIT_MS} ms`,
    };
  }
  return { ok: true, res, targetMid };
}

function sanitizeCaseFile(raw, tabs, fallbackName, fallbackSha, fallbackAck) {
  const cf = (raw && typeof raw === 'object') ? raw : {};
  const idIn = (cf.identity && typeof cf.identity === 'object') ? cf.identity : {};
  const lkgIn = (cf.lkg && typeof cf.lkg === 'object') ? cf.lkg : {};
  const storeKeys = Array.isArray(cf.store_keys)
    ? cf.store_keys.slice(0, 256)
      .filter((x) => x && typeof x.key === 'string')
      .map((x) => ({ key: x.key.slice(0, 128), bytes: Math.max(0, Math.floor(Number(x.bytes) || 0)) }))
    : [];
  let viewport = [0, 0];
  if (Array.isArray(cf.viewport) && cf.viewport.length >= 2 && Number(cf.viewport[0]) >= 0 && Number(cf.viewport[1]) >= 0) {
    viewport = [Math.floor(Number(cf.viewport[0]) || 0), Math.floor(Number(cf.viewport[1]) || 0)];
  } else if (fallbackAck && Number(fallbackAck.canvas_w) > 0 && Number(fallbackAck.canvas_h) > 0) {
    viewport = [Math.floor(Number(fallbackAck.canvas_w)), Math.floor(Number(fallbackAck.canvas_h))];
  }
  const lineage = Array.isArray(cf.lineage)
    ? cf.lineage.slice(0, 16).map((s) => String(s).slice(0, 64))
    : (fallbackAck && Array.isArray(fallbackAck.lineage) ? fallbackAck.lineage.slice(0, 16).map((s) => String(s).slice(0, 64)) : []);
  const sha = typeof cf.active_sha256 === 'string' && /^[0-9a-f]{64}$/.test(cf.active_sha256)
    ? cf.active_sha256
    : (typeof fallbackSha === 'string' && /^[0-9a-f]{64}$/.test(fallbackSha) ? fallbackSha : '');
  return {
    active_name: (typeof cf.active_name === 'string' && cf.active_name) ? cf.active_name.slice(0, 64) : (fallbackName || 'magic-home.spell'),
    active_sha256: sha,
    lineage,
    identity: {
      pub: (typeof idIn.pub === 'string' && /^[0-9a-f]{64}$/.test(idIn.pub)) ? idIn.pub : '',
      handle: typeof idIn.handle === 'string' ? idIn.handle.slice(0, 64) : '',
    },
    store_keys: storeKeys,
    last_err: typeof cf.last_err === 'string'
      ? cf.last_err.slice(0, 512)
      : (fallbackAck && typeof fallbackAck.err === 'string' ? fallbackAck.err.slice(0, 512) : ''),
    lkg: {
      recovered_from: typeof lkgIn.recovered_from === 'string' ? lkgIn.recovered_from.slice(0, 64) : '',
    },
    viewport,
    tabs: Math.max(0, Math.floor(Number(tabs) || 0)),
  };
}

function sanitizeRpcSnap(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const mime = String(raw.mime || '');
  const data = String(raw.data || '');
  if ((mime !== 'image/jpeg' && mime !== 'image/png' && mime !== 'image/webp') ||
      data.length < 16 || data.length > MAX_SNAP_B64 || !/^[A-Za-z0-9+/=]+$/.test(data)) {
    return null;
  }
  return {
    seq: Math.max(0, Math.floor(Number(raw.seq) || 0)),
    req_id: 0,
    mime,
    w: Math.max(16, Math.min(640, Math.floor(Number(raw.w) || 320))),
    h: Math.max(16, Math.min(400, Math.floor(Number(raw.h) || 200))),
    crop: null,
    data,
    ts_ms: Date.now(),
  };
}

const CLASSIC_GUIDE_MAP = {
  loom: 'classic',
  prism: 'classic',
  shard: 'classic',
  frame: 'classic',
  'amber-crt': 'classic',
  profile: 'classic',
  'wasm-jit': 'classic',
  sea: 'classic',
  basic: 'classic',
  logo: 'classic',
  md: 'classic',
  'csv-sheet': 'classic',
};

function guideTopicForName(nm) {
  const bare = String(nm || '').replace(/\.spell$/, '');
  if (getGuideText(bare)) return bare;
  return CLASSIC_GUIDE_MAP[bare] || null;
}

function storeMachineSnap(mid, snap) {
  machineSnaps.delete(mid);
  machineSnaps.set(mid, snap);
  while (machineSnaps.size > MAX_LIVE_SNAPS) {
    const oldest = machineSnaps.keys().next().value;
    machineSnaps.delete(oldest);
  }
}

function sanitizeAck(body) {
  const out = {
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
  if (typeof body.name === 'string' && body.name) out.name = body.name.slice(0, 64);
  if (typeof body.title === 'string' && body.title) out.title = body.title.slice(0, 96);
  if (typeof body.sha256 === 'string' && /^[0-9a-f]{64}$/.test(body.sha256)) out.sha256 = body.sha256;
  if (Number(body.canvas_w) > 0) out.canvas_w = Math.floor(Number(body.canvas_w));
  if (Number(body.canvas_h) > 0) out.canvas_h = Math.floor(Number(body.canvas_h));
  return out;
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
    description: 'Read exact SPELL/1 tongue ABIs, compiler rules, and runnable examples BEFORE your first cast. Start with topic="c-kit" for 60 FPS WASM32 programs (up to 1,048,576 px or dynamic viewport frame_w()==0, store_*, sys_boot/sys_boot_src, chan_send/chan_recv, net_get/net_post/net_poll, multi-wave snd_play).',
    inputSchema: {
      type: 'object',
      properties: {
        topic: {
          type: 'string',
          enum: ['overview', 'c-kit', 'c-wasm', 'lua-wasm', 'coral-room', 'tracker', 'classic', 'all'],
          description: 'Guide topic to read (start with "c-kit" for 60 FPS WASM32 programs).',
        },
      },
    },
  },
  {
    name: 'cast',
    description: 'Validate inline SPELL/1 source (#! <tongue>) OR boot an immutable /c/<sha256> via ref live over WebSocket onto the connected browser machine.',
    inputSchema: {
      type: 'object',
      properties: {
        source: { type: 'string', description: 'Full plain-text .spell source starting with #! <tongue> (omit if using ref).' },
        ref: { type: 'string', description: 'Optional immutable /c/<64-hex-sha256> reference to boot onto the machine.' },
        name: { type: 'string', description: 'Short filename, e.g. wave.c.spell.' },
        title: { type: 'string', description: 'Short human-readable label for this program.' },
        caption: { type: 'string', description: 'Optional 1-line note.' },
        extra_spells: { type: 'object', description: 'Optional map of helper filename -> source text.' },
      },
    },
  },
  {
    name: 'publish',
    description: 'Seal a SPELL/1 program (or this machine\'s currently cast program if source is omitted) into immutable CAS & World Map Atlas, returning a shareable #c=<sha256> URL.',
    inputSchema: {
      type: 'object',
      properties: {
        source: { type: 'string', description: 'Optional .spell source to publish (defaults to the machine\'s currently cast program).' },
        name: { type: 'string', description: 'Short filename, e.g. sketch.c.spell.' },
        title: { type: 'string', description: 'Human-readable title.' },
        caption: { type: 'string', description: 'Short description for the World Map Atlas.' },
      },
    },
  },
  {
    name: 'look',
    description: 'COMPUTER VISION: View the live rendered JPEG screenshot + WASM32 telemetry captured directly from the connected browser machine. Pass refresh=true (or optional x, y, w, h with refresh=true) to capture and return a fresh frame or crisp 1:1 native-pixel zoom crop in a single call.',
    inputSchema: {
      type: 'object',
      properties: {
        refresh: { type: 'boolean', description: 'If true, requests and waits for a fresh screenshot from the connected browser tab in this same call.' },
        x: { type: 'number', description: 'Optional 1:1 native-pixel crop left edge (0..2032).' },
        y: { type: 'number', description: 'Optional 1:1 native-pixel crop top edge (0..1584).' },
        w: { type: 'number', description: 'Optional crop width (16..2048; <=320 gives exact 1:1 pixels).' },
        h: { type: 'number', description: 'Optional crop height (16..1600; <=200 gives exact 1:1 pixels).' },
      },
    },
  },
  {
    name: 'peek',
    description: 'Inspect the machine\'s active program, connected tab count, real browser WASM32 Worker ack telemetry, and full source (or web-of-search orientation pointers when empty). Pass detail="casefile" to fetch one compact deterministic Case File snapshot live from the browser.',
    inputSchema: {
      type: 'object',
      properties: {
        detail: {
          type: 'string',
          enum: ['default', 'casefile'],
          description: 'Use "casefile" to fetch a deterministic live Case File (active_name, active_sha256, lineage, identity, store_keys, last_err, lkg, viewport, tabs).',
        },
        include_image: { type: 'boolean', description: 'If true and a live browser snapshot exists, attach it as an MCP image block.' },
      },
    },
  },
  {
    name: 'sea',
    description: 'List recent spells published into the bounded Sea ring (newest first, with share_url).',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'number', description: 'Maximum entries to return (1..64, default 20).' },
        latest_only: { type: 'boolean', description: 'If true, keep only the newest published entry per distinct filename.' },
      },
    },
  },
  {
    name: 'fetch_blob',
    description: 'Read raw .spell source by 64-hex SHA-256.',
    inputSchema: {
      type: 'object',
      properties: {
        sha256: { type: 'string', description: '64-hex lowercase SHA-256 (or /c/<sha256>).' },
      },
      required: ['sha256'],
    },
  },
  {
    name: 'list_tongues',
    description: 'List built-in SPELL/1 tongues, 60 FPS WASM32 AOT compilers, composable layers (including frame), OCap pins, and mounted pack info.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'atlas_search',
    description: 'Search the content-indexed spell-atlas/1 World Map (mounted pack + published programs) by query, kind, parent tongue, or OCap pin. Results rank by relevance then newest updated_ms descending and include direct share_url.',
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Space-separated search tokens (name, hash prefix, summary, or tongue).' },
        kind: {
          type: 'string',
          enum: ['tongue', 'layer', 'shard', 'program', 'catalog'],
          description: 'Optional node kind filter.',
        },
        parent: { type: 'string', description: 'Optional parent tongue name or sha256 (e.g. c-kit, c-wasm, coral-room).' },
        pin: {
          type: 'string',
          enum: ['surface', 'crt', 'compute', 'chan', 'cas', 'store', 'net', 'clock', 'proc'],
          description: 'Optional OCap pin filter.',
        },
        latest_only: { type: 'boolean', description: 'If true, keep only the newest published version for each distinct name.' },
        limit: { type: 'number', description: 'Max results to return (1..100, default 30).' },
      },
    },
  },
  {
    name: 'atlas_inspect',
    description: 'Inspect a node in spell-atlas/1 by name or /c/<sha256>: returns metadata, #! parents, reverse used_by backlinks, closure, and source.',
    inputSchema: {
      type: 'object',
      properties: {
        ref: { type: 'string', description: 'Logical name (e.g. c-kit, frame), 64-hex sha256, /c/<sha256>, or >=8-char hex prefix.' },
      },
      required: ['ref'],
    },
  },
  {
    name: 'atlas_packs',
    description: 'List content-addressed spell-pack/1 bundles, /atlas endpoint, and mirrors.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'machine_state',
    description: 'Read, write, snapshot (export), or hydrate (import) the connected browser machine\'s persistent IndexedDB key-value store (workspace files, Petnames, settings) over RAM-only WebSocket RPC (0 server KV rent). __id_pub is read-only.',
    inputSchema: {
      type: 'object',
      properties: {
        op: {
          type: 'string',
          enum: ['list', 'get', 'put', 'del', 'export', 'import'],
          description: 'Store operation: list keys with byte sizes, get/put/del a key, export full KV bundle, or import a bundle onto this terminal.',
        },
        key: { type: 'string', description: 'Key name for get, put, or del (1..128 chars; __id_pub is read-only).' },
        value: { type: 'string', description: 'String value for put (<= 4095 bytes).' },
        bundle: { type: 'object', description: 'Map of key -> string value for import (total store <= 64 KiB, single value <= 4095 B).' },
      },
      required: ['op'],
    },
  },
  {
    name: 'machine_drive',
    description: 'Drive the live running browser OS/program with bounded keyboard, text, paste, and mouse actions (1..32 actions per call) without rebooting it, returning the resulting Case File and optional fresh JPEG screenshot.',
    inputSchema: {
      type: 'object',
      properties: {
        actions: {
          type: 'array',
          maxItems: 32,
          description: 'Ordered list of 1..32 live input actions (key, text, paste, or mouse).',
          items: {
            type: 'object',
            properties: {
              type: { type: 'string', enum: ['key', 'text', 'paste', 'mouse'] },
              key: { type: 'string', description: 'Key name for type="key" (e.g. "enter", "escape", "up", "a").' },
              text: { type: 'string', description: 'Text payload for type="text" or "paste", or optional character text for "key".' },
              action: { type: 'string', enum: ['down', 'up', 'press', 'move', 'click'], description: 'Sub-action for key (down|up|press) or mouse (down|up|move|click).' },
              x: { type: 'number', description: 'Canvas X coordinate for mouse.' },
              y: { type: 'number', description: 'Canvas Y coordinate for mouse.' },
              button: { type: 'number', description: 'Mouse button (1=left, 2=middle, 3=right; default 1).' },
              mods: { type: 'number', description: 'Modifier bitmask (1=Shift, 2=Ctrl, 4=Alt, 8=Meta).' },
            },
            required: ['type'],
          },
        },
        include_casefile: { type: 'boolean', description: 'Include deterministic Case File snapshot in reply (default true).' },
        include_image: { type: 'boolean', description: 'If true, capture and attach a fresh JPEG screenshot after executing actions.' },
      },
      required: ['actions'],
    },
  },
];

function sendMcpJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Mcp-Protocol-Version': MCP_PROTOCOL_VERSION,
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

function handleMcpHttp(req, res, machineId, port) {
  const baseUrl = `http://${HOST}:${port}`;
  readJsonBody(req, res, async (rpc) => {
    try {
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
          instructions: `Personal SPELL/1 WASM32 machine '${machineId}' (${baseUrl}/). Nothing is first class: every program, tongue, and composable layer is an equal immutable /c/<sha256> node in the web of search. Browse the World Map via atlas_search({latest_only:true}), sea({latest_only:true}), or atlas_inspect({ref}), and call read_guide({topic:'c-kit'}) before writing code. Runtime primitives: up to 1,048,576 px (or dynamic viewport frame_w()==0), persistent browser store_get/store_put/store_del (plus sovereign __id_pub/__id_handle), self-bootstrapping sys_boot('/c/<sha256>') & sys_boot_src(src, name), zero-room multiplayer chan_send/chan_recv (app:<sha256>), async HTTPS net_get/net_post/net_poll, keyboard on_char, and multi-wave WebAudio snd_play(hz, ms, wave, vol). Cast via cast({source}) or cast({ref:'/c/<sha256>'}), verify telemetry with peek or peek({detail:'casefile'}), read/write/export/import browser IndexedDB state via machine_state, drive live input without reboot via machine_drive, inspect the live canvas in a single call via look({refresh:true}) (or look({x,y,w,h,refresh:true}) for 1:1 native-pixel crops), and call publish to mint an immutable #c=<sha256> share link.`,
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
        const initialWsTabs = totalMachineTabs(machineId);
        const cw = Math.floor(Number(args.w) || 0);
        const ch = Math.floor(Number(args.h) || 0);
        const hasCrop = cw > 0 && ch > 0;
        const reqCrop = hasCrop
          ? {
            x: Math.max(0, Math.min(2032, Math.floor(Number(args.x) || 0))),
            y: Math.max(0, Math.min(1584, Math.floor(Number(args.y) || 0))),
            w: Math.max(16, Math.min(2048, cw)),
            h: Math.max(16, Math.min(1600, ch)),
          }
          : null;
        const existingSnap = machineSnaps.get(machineId) || null;
        const wantFresh = args.refresh === true || hasCrop || !existingSnap;
        let refreshSent = false;
        let fresh = false;
        let reqId = 0;
        let snap = existingSnap;

        if (wantFresh && initialWsTabs > 0) {
          reqId = ++nextSnapReqId;
          const reqMsg = Object.assign({ type: 'snap_req', req_id: reqId, ts_ms: Date.now() }, reqCrop || {});
          const waitP = waitForMachineSnap(machineId, reqId, reqCrop);
          broadcastMachineWs(machineId, reqMsg);
          refreshSent = true;
          const gotSnap = await waitP;
          if (gotSnap) {
            snap = gotSnap;
            fresh = true;
          } else {
            snap = machineSnaps.get(machineId) || null;
            fresh = Boolean(snap && snap.req_id === reqId);
          }
        }

        const tabs = totalMachineTabs(machineId) + (machineId === 'local' ? clients.size : 0);
        const st = machineId === 'local' ? readJsonFile(STATE_FILE) : machineCasts.get(machineId);
        const ack = machineAcks.get(machineId) || (machineId === 'local' ? readJsonFile(ACK_FILE) : null);
        const currentName = (ack && ack.seq === 0 && ack.name)
          || (st && st.name)
          || (ack && ack.name)
          || 'magic-home.spell';

        let cropMatched = false;
        if (snap) {
          if (hasCrop) {
            if (snap.crop) {
              cropMatched = (fresh && snap.req_id === reqId)
                || (snap.crop.x === reqCrop.x && snap.crop.y === reqCrop.y && snap.crop.w === reqCrop.w && snap.crop.h === reqCrop.h);
            }
          } else {
            cropMatched = !snap.crop;
          }
        }

        if (!snap) {
          toolRes({
            ok: true,
            has_image: false,
            fresh: false,
            crop_matched: false,
            machine_id: machineId,
            connected_tabs: tabs,
            refresh_requested: refreshSent,
            current_name: currentName,
            last_ack: ack || undefined,
          }, false);
          return;
        }
        toolRes({
          ok: true,
          has_image: true,
          fresh,
          crop_matched: cropMatched,
          machine_id: machineId,
          connected_tabs: tabs,
          seq: snap.seq,
          w: snap.w,
          h: snap.h,
          mime: snap.mime,
          crop: snap.crop || undefined,
          age_ms: Math.max(0, Date.now() - snap.ts_ms),
          refresh_requested: refreshSent,
          current_name: currentName,
          last_ack: ack || undefined,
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
        if (args.detail === 'casefile') {
          const fbName = (ack && ack.seq === 0 && ack.name) || (st && st.name) || (ack && ack.name) || 'magic-home.spell';
          const fbSha = (ack && ack.seq === 0 && ack.sha256) || (st && st.sha256) || (ack && ack.sha256) || '';
          let live = false;
          let rpcError = null;
          let rawCf = null;
          let tabCount = tabs;
          if (pickMachineWsPeer(machineId)) {
            const rpc = await callMachineRpc(machineId, 'casefile', {});
            if (rpc.ok && rpc.res.ok) {
              rawCf = (rpc.res.data && typeof rpc.res.data === 'object') ? rpc.res.data : rpc.res.casefile;
              live = true;
              tabCount = totalMachineTabs(rpc.targetMid);
            } else {
              rpcError = (rpc.res && rpc.res.error) || rpc.err || 'E_RPC_FAILED';
              tabCount = totalMachineTabs(machineId) + (machineId === 'local' ? clients.size : 0);
            }
          }
          const cf = sanitizeCaseFile(rawCf, tabCount, fbName, fbSha, ack);
          const resp = Object.assign({ ok: true, machine_id: machineId, detail: 'casefile', live }, cf);
          if (rpcError) resp.rpc_error = String(rpcError).slice(0, 256);
          toolRes(resp, false, snap);
          return;
        }
        const isDefault = (!st || !st.sha256) && (!ack || !ack.name || ack.name === 'magic-home.spell');
        if (isDefault) {
          toolRes({
            ok: true,
            empty: true,
            machine_id: machineId,
            active_name: 'magic-home.spell',
            connected_tabs: tabs,
            has_image: machineSnaps.has(machineId),
            sea_url: `${baseUrl}/sea`,
            atlas_url: `${baseUrl}/atlas`,
            hint: "Machine is on its default cartridge. Call atlas_search({latest_only:true}) or sea({latest_only:true}) to browse published programs, read_guide({topic:'c-kit'}) before casting, or cast({source|ref}) to boot a program live.",
            last_ack: ack || undefined,
          }, false, snap);
          return;
        }
        const preferAck = Boolean(ack && ack.seq === 0 && (ack.name || ack.sha256));
        const out = preferAck ? {} : Object.assign({}, st || {});
        if (preferAck) {
          if (ack.name) out.name = ack.name;
          if (ack.title) out.title = ack.title;
          if (ack.sha256) {
            out.sha256 = ack.sha256;
            out.true_name = '/c/' + ack.sha256;
          }
          out.seq = 0;
        }
        out.ok = true;
        out.empty = false;
        out.machine_id = machineId;
        out.active_name = out.name || (ack && ack.name) || 'magic-home.spell';
        out.connected_tabs = tabs;
        out.has_image = machineSnaps.has(machineId);
        if (ack) out.last_ack = ack;
        if (!out.source && out.sha256 && /^[0-9a-f]{64}$/.test(out.sha256)) {
          const fp = path.join(CAS_DIR, out.sha256);
          const raw = fs.existsSync(fp) ? fs.readFileSync(fp, 'utf8') : getRepoAtlasBundle().sourceBySha.get(out.sha256);
          if (typeof raw === 'string') out.source = raw;
        }
        toolRes(out, false, snap);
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
        const node = getRepoAtlasBundle().atlas.nodes[sha];
        const nm1 = (node && Array.isArray(node.names) && node.names[0]) || '';
        const gtopic = guideTopicForName(nm1);
        const resp = { ok: true, sha256: sha, true_name: '/c/' + sha, share_url: `${baseUrl}/#c=${sha}`, bytes: Buffer.byteLength(src, 'utf8'), source: src };
        if (gtopic) resp.guide_topic = gtopic;
        toolRes(resp, false);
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
          composable_layers: ['loom', 'prism', 'shard', 'frame', 'rio', 'wiretap', 'halftone', 'biti', 'amber-crt', 'profile', 'wasm-jit', 'interp', 'alias', 'sea'],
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
        const nm1 = (res.node && Array.isArray(res.node.names) && res.node.names[0]) || '';
        const gtopic = guideTopicForName(nm1);
        if (gtopic) res.guide_topic = gtopic;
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
      if (tname === 'machine_state') {
        const op = String(args.op || '').trim().toLowerCase();
        if (!['list', 'get', 'put', 'del', 'export', 'import'].includes(op)) {
          toolRes({ ok: false, err: 'E_BAD_ARGS: op must be list|get|put|del|export|import' }, true);
          return;
        }
        const rpcArgs = { op };
        if (op === 'get' || op === 'put' || op === 'del') {
          if (typeof args.key !== 'string' || args.key.length === 0 || Buffer.byteLength(args.key, 'utf8') > 128) {
            toolRes({ ok: false, err: 'E_BAD_ARGS: key must be a 1..128 byte string' }, true);
            return;
          }
          if ((op === 'put' || op === 'del') && args.key === '__id_pub') {
            toolRes({ ok: false, err: 'E_FORBIDDEN: __id_pub is read-only' }, true);
            return;
          }
          rpcArgs.key = args.key;
        }
        if (op === 'put') {
          if (typeof args.value !== 'string') {
            toolRes({ ok: false, err: 'E_BAD_ARGS: value must be a string' }, true);
            return;
          }
          if (Buffer.byteLength(args.value, 'utf8') > 4095) {
            toolRes({ ok: false, err: 'E_PAYLOAD_TOO_LARGE: value exceeds 4095 byte limit' }, true);
            return;
          }
          rpcArgs.value = args.value;
        } else if (op === 'import') {
          if (!args.bundle || typeof args.bundle !== 'object' || Array.isArray(args.bundle)) {
            toolRes({ ok: false, err: 'E_BAD_ARGS: bundle must be a JSON object of key -> string' }, true);
            return;
          }
          const cleanBundle = {};
          let bBytes = 0;
          for (const [bk, bv] of Object.entries(args.bundle)) {
            if (typeof bk !== 'string' || bk.length === 0 || Buffer.byteLength(bk, 'utf8') > 128 || typeof bv !== 'string') {
              toolRes({ ok: false, err: 'E_BAD_ARGS: bundle entries must map 1..128 B string keys to string values' }, true);
              return;
            }
            const vb = Buffer.byteLength(bv, 'utf8');
            if (vb > 4095) {
              toolRes({ ok: false, err: `E_PAYLOAD_TOO_LARGE: bundle value for '${bk}' exceeds 4095 B` }, true);
              return;
            }
            bBytes += Buffer.byteLength(bk, 'utf8') + vb;
            if (bBytes > 65536) {
              toolRes({ ok: false, err: 'E_FUEL: import bundle exceeds 64 KiB store cap' }, true);
              return;
            }
            cleanBundle[bk] = bv;
          }
          rpcArgs.bundle = cleanBundle;
        }
        const rpc = await callMachineRpc(machineId, 'state', rpcArgs);
        if (!rpc.ok) {
          toolRes({ ok: false, machine_id: machineId, err: rpc.err }, true);
          return;
        }
        if (rpc.res.ok !== true) {
          toolRes({ ok: false, machine_id: machineId, err: String(rpc.res.error || 'E_RPC_FAILED') }, true);
          return;
        }
        toolRes({ ok: true, machine_id: machineId, op, data: rpc.res.data }, false);
        return;
      }
      if (tname === 'machine_drive') {
        const acts = args.actions;
        if (!Array.isArray(acts) || acts.length < 1 || acts.length > MAX_DRIVE_ACTIONS) {
          toolRes({ ok: false, err: `E_BAD_ARGS: actions must be an array of 1..${MAX_DRIVE_ACTIONS} actions` }, true);
          return;
        }
        const cleanActs = [];
        for (const a of acts) {
          if (!a || typeof a !== 'object') {
            toolRes({ ok: false, err: 'E_BAD_ARGS: each action must be an object' }, true);
            return;
          }
          const atype = String(a.type || '');
          if (atype === 'key') {
            const kact = ['down', 'up', 'press'].includes(String(a.action || 'press')) ? String(a.action || 'press') : 'press';
            const rec = {
              type: 'key',
              key: String(a.key || '').slice(0, 32),
              action: kact,
              mods: (Math.floor(Number(a.mods) || 0)) & 15,
            };
            if (typeof a.text === 'string') rec.text = a.text.slice(0, 16);
            cleanActs.push(rec);
          } else if (atype === 'text') {
            cleanActs.push({ type: 'text', text: String(a.text || '').slice(0, 512) });
          } else if (atype === 'paste') {
            cleanActs.push({ type: 'paste', text: String(a.text || '').slice(0, 4096) });
          } else if (atype === 'mouse') {
            const mact = ['down', 'up', 'move', 'click'].includes(String(a.action || 'click')) ? String(a.action || 'click') : 'click';
            cleanActs.push({
              type: 'mouse',
              action: mact,
              x: Math.max(0, Math.min(4096, Math.floor(Number(a.x) || 0))),
              y: Math.max(0, Math.min(4096, Math.floor(Number(a.y) || 0))),
              button: Math.max(1, Math.min(3, Math.floor(Number(a.button) || 1))),
              mods: (Math.floor(Number(a.mods) || 0)) & 15,
            });
          } else {
            toolRes({ ok: false, err: 'E_BAD_ARGS: action.type must be key|text|paste|mouse' }, true);
            return;
          }
        }
        const incCf = args.include_casefile !== false;
        const incImg = args.include_image === true;
        const rpc = await callMachineRpc(machineId, 'drive', {
          actions: cleanActs,
          include_casefile: incCf,
          include_image: incImg,
        });
        if (!rpc.ok) {
          toolRes({ ok: false, machine_id: machineId, err: rpc.err }, true);
          return;
        }
        if (rpc.res.ok !== true) {
          toolRes({ ok: false, machine_id: machineId, err: String(rpc.res.error || 'E_RPC_FAILED') }, true);
          return;
        }
        const tabsNow = totalMachineTabs(rpc.targetMid);
        const st = machineId === 'local' ? readJsonFile(STATE_FILE) : machineCasts.get(machineId);
        const ack = machineAcks.get(rpc.targetMid) || machineAcks.get(machineId) || (machineId === 'local' ? readJsonFile(ACK_FILE) : null);
        const out = {
          ok: true,
          machine_id: machineId,
          executed: (rpc.res.data && Number(rpc.res.data.executed)) || cleanActs.length,
        };
        if (incCf) {
          const rawCf = (rpc.res.casefile && typeof rpc.res.casefile === 'object')
            ? rpc.res.casefile
            : ((rpc.res.data && rpc.res.data.casefile && typeof rpc.res.data.casefile === 'object') ? rpc.res.data.casefile : null);
          out.casefile = sanitizeCaseFile(rawCf, tabsNow, (st && st.name) || 'magic-home.spell', (st && st.sha256) || '', ack);
        }
        let imgSnap = null;
        if (incImg) {
          const inlineSnap = sanitizeRpcSnap(rpc.res.snap);
          if (inlineSnap) {
            storeMachineSnap(rpc.targetMid, inlineSnap);
            imgSnap = inlineSnap;
          } else if (!rpc.res.data || rpc.res.data.image_captured !== false) {
            imgSnap = machineSnaps.get(rpc.targetMid) || machineSnaps.get(machineId) || null;
          }
          out.has_image = Boolean(imgSnap);
        }
        toolRes(out, false, imgSnap);
        return;
      }
      sendMcpJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32601, message: 'Unknown tool: ' + tname } });
      return;
    }
    sendMcpJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found: ' + m } });
    } catch (e) {
      if (!res.headersSent) {
        sendMcpJson(res, 200, { jsonrpc: '2.0', id: (rpc && rpc.id) ?? null, error: { code: -32603, message: String(e && e.message || e) } });
      }
    }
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

function leaveWsTopic(rec, tp) {
  if (!rec.topics || !rec.topics.has(tp)) return;
  rec.topics.delete(tp);
  const set = wsTopics.get(tp);
  if (set) {
    set.delete(rec);
    if (set.size === 0) wsTopics.delete(tp);
  }
}

function joinWsTopic(rec, topic) {
  const tp = String(topic || '').slice(0, 96);
  if (!tp) return false;
  if (!rec.topics) rec.topics = new Set();
  if (rec.topics.has(tp)) {
    rec.topics.delete(tp);
    rec.topics.add(tp);
    return true;
  }
  while (rec.topics.size >= MAX_TOPICS_PER_WS) {
    const oldest = rec.topics.values().next().value;
    leaveWsTopic(rec, oldest);
  }
  let set = wsTopics.get(tp);
  if (!set) {
    if (wsTopics.size >= MAX_TOPICS) return false;
    set = new Set();
    wsTopics.set(tp, set);
  }
  if (set.size >= MAX_PEERS_PER_TOPIC) return false;
  set.add(rec);
  rec.topics.add(tp);
  return true;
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
    pins: Array.isArray(next.pins) ? next.pins : [],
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

// Normative SPELL/1 Line-0 Header Validation (matches `boot.shimu` & CES!)
function validateSpellLine0(src) {
  if (typeof src !== 'string' || src.length === 0) {
    throw new Error('E_BAD_HEADER: empty source');
  }
  const bytes = Buffer.from(src, 'utf8');
  if (bytes.length > MAX_SPELL_BYTES) {
    const err = new Error('E_FUEL: spell source exceeds 192 KiB inline cap (seal to /c/<sha256> and pass ref for unlimited size)');
    err.httpStatus = 413;
    throw err;
  }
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
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
  });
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
    sendJson(res, 413, { ok: false, err: 'E_PAYLOAD_TOO_LARGE: body exceeds 256 KiB limit' });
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
      sendJson(res, 413, { ok: false, err: 'E_PAYLOAD_TOO_LARGE: body exceeds 256 KiB limit' });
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
  const name = String(body.name || 'program.spell');
  const meta = parseSpellMeta(src, { name });
  const baseUrl = `http://${HOST}:${actualPort}`;
  const rec = {
    updated_ms: Date.now(),
    name,
    title: String(body.title || name || 'program'),
    caption: String(body.caption || ''),
    sha256: sha,
    true_name: tref,
    ref: 'blob/' + sha,
    blob_url: `${baseUrl}/blob/${sha}`,
    share_url: `${baseUrl}/#c=${sha}`,
    bytes: Buffer.byteLength(src, 'utf8'),
    stack: meta.stack,
    pins: meta.pins,
  };
  recordSeaEntry(rec, baseUrl);
  return Object.assign({ ok: true }, rec);
}

function commitCast(body, actualPort, machineId = 'local') {
  const rawRef = (typeof body.ref === 'string' && (!body.source || String(body.source).length === 0))
    ? body.ref.trim()
    : '';
  if (rawRef) {
    const sha = rawRef.replace(/^(\/c\/|blob\/|stage\/)/, '');
    if (!/^[0-9a-f]{64}$/.test(sha)) {
      throw new Error('E_BAD_HEADER: ref must be /c/<64-hex-sha256>');
    }
    const fp = path.join(CAS_DIR, sha);
    const bundle = getRepoAtlasBundle();
    const resolvedSrc = fs.existsSync(fp) ? fs.readFileSync(fp, 'utf8') : bundle.sourceBySha.get(sha);
    const atlasNode = bundle.atlas.nodes[sha];
    const prev = machineId === 'local' ? readJsonFile(STATE_FILE) : machineCasts.get(machineId);
    const prevSeq = (prev && typeof prev.seq === 'number') ? prev.seq : 0;
    const defaultName = (atlasNode && atlasNode.names && atlasNode.names[0]) || `c-${sha.slice(0, 10)}.spell`;
    const name = String(body.name || defaultName).slice(0, 64);
    const title = String(body.title || name).slice(0, 96);
    const caption = String(body.caption || '').slice(0, 200);
    const stack = resolvedSrc ? parseSpellMeta(resolvedSrc, { name }).stack : [];
    const next = {
      machine_id: machineId,
      seq: prevSeq + 1,
      updated_ms: Date.now(),
      name,
      title,
      caption,
      source: resolvedSrc,
      sha256: sha,
      true_name: '/c/' + sha,
      ref: '/c/' + sha,
      bytes: resolvedSrc ? Buffer.byteLength(resolvedSrc, 'utf8') : 0,
      stack,
      extra_spells: {},
      published_url: String(body.published_url || ''),
    };
    lruSet(machineCasts, machineId, next, MAX_MACHINE_CACHE);
    machineAcks.delete(machineId);
    machineSnaps.delete(machineId);
    const wsPayload = {
      type: 'cast',
      machine_id: machineId,
      seq: next.seq,
      sha256: sha,
      true_name: '/c/' + sha,
      ref: '/c/' + sha,
      name: next.name,
      title: next.title,
      caption: next.caption,
      published_url: next.published_url,
    };
    if (resolvedSrc && Buffer.byteLength(resolvedSrc, 'utf8') <= 12288) {
      wsPayload.source = resolvedSrc;
    }
    let notified = 0;
    if (machineId === 'local') {
      atomicWriteJson(STATE_FILE, next);
      lastStateHash = crypto.createHash('sha256').update(JSON.stringify(next), 'utf8').digest('hex');
      try {
        const st = fs.statSync(STATE_FILE);
        lastStatSig = `${st.mtimeMs}:${st.size}`;
      } catch {}
      if (clients.size > 0 || totalWsClients > 0) lruSet(deliveredAtBySeq, next.seq, Date.now(), MAX_DELIVERED_SEQS);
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
      true_name: '/c/' + sha,
      ref: '/c/' + sha,
      bytes: next.bytes,
      stack: next.stack,
      notified_tabs: notified,
      glass_clients: notified,
      glass_url: `http://${HOST}:${actualPort}/`,
    };
  }

  const src = String(body.source || '');
  validateSpellLine0(src);
  const extraRaw = (body.extra_spells && typeof body.extra_spells === 'object') ? body.extra_spells : {};
  const extraKeys = Object.keys(extraRaw);
  if (extraKeys.length > MAX_EXTRA_SPELLS) throw new Error(`E_FUEL: too many extra_spells (max ${MAX_EXTRA_SPELLS})`);
  const extraSealed = {};
  const extraWsSealed = {};
  for (const ek of extraKeys) {
    const ev = typeof extraRaw[ek] === 'string' ? extraRaw[ek] : String(extraRaw[ek] && extraRaw[ek].source || '');
    validateSpellLine0(ev);
    const etref = writeCasBlob(ev);
    const esha = etref.slice(3);
    extraSealed[ek] = { source: ev, true_name: etref };
    extraWsSealed[ek] = { sha256: esha, true_name: etref, ref: 'stage/' + esha };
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
  const srcBytes = Buffer.byteLength(src, 'utf8');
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
    ref: srcBytes > 12288 ? ('stage/' + sha) : ('blob/' + sha),
    bytes: srcBytes,
    stack,
    extra_spells: extraSealed,
    published_url: String(body.published_url || ''),
  };
  lruSet(machineCasts, machineId, next, MAX_MACHINE_CACHE);
  machineAcks.delete(machineId);
  machineSnaps.delete(machineId);
  const wsPayload = {
    type: 'cast',
    machine_id: machineId,
    seq: next.seq,
    sha256: sha,
    true_name: tref,
    ref: srcBytes > 12288 ? ('stage/' + sha) : ('blob/' + sha),
    name: next.name,
    title: next.title,
    caption: next.caption,
    extra_spells: extraWsSealed,
    published_url: next.published_url,
  };
  if (srcBytes <= 12288) {
    wsPayload.source = src;
    if (Buffer.byteLength(JSON.stringify(wsPayload), 'utf8') > MAX_WS_FRAME) {
      delete wsPayload.source;
      wsPayload.ref = 'stage/' + sha;
    }
  }
  let notified = 0;
  if (machineId === 'local') {
    atomicWriteJson(STATE_FILE, next);
    lastStateHash = crypto.createHash('sha256').update(JSON.stringify(next), 'utf8').digest('hex');
    try {
      const st = fs.statSync(STATE_FILE);
      lastStatSig = `${st.mtimeMs}:${st.size}`;
    } catch {}
    if (clients.size > 0 || totalWsClients > 0) lruSet(deliveredAtBySeq, next.seq, Date.now(), MAX_DELIVERED_SEQS);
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
    ref: next.ref,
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
      res.writeHead(500, { 'Content-Type': 'text/plain', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff' });
      res.end('magic/index.html missing — run: node magic/build.mjs');
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(fs.readFileSync(HTML_PATH));
    return;
  }

  if (u.pathname === '/agent.json') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
    });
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
      tools: ['read_guide', 'cast', 'publish', 'look', 'peek', 'sea', 'fetch_blob', 'list_tongues', 'atlas_search', 'atlas_inspect', 'atlas_packs', 'machine_state', 'machine_drive'],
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
      res.writeHead(204, {
        'Allow': 'POST, OPTIONS, DELETE',
        'Mcp-Protocol-Version': MCP_PROTOCOL_VERSION,
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end();
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405, {
        'Content-Type': 'text/plain',
        'Allow': 'POST, OPTIONS, DELETE',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
      });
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
    const rawLimit = u.searchParams.get('limit');
    let lim = null;
    if (rawLimit !== null && rawLimit !== '') {
      const n = Number(rawLimit);
      if (Number.isFinite(n)) lim = Math.min(MAX_SEA_RING, Math.max(1, Math.floor(n)));
    }
    const listed = listLocalSeaEntries(lim, latestOnly);
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(JSON.stringify({ ok: true, count: listed.count, entries: listed.entries }));
    return;
  }

  if (u.pathname === '/atlas' && req.method === 'GET') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(JSON.stringify(buildLiveLocalAtlas(`http://${HOST}:${actualPort}`)));
    return;
  }

  if (u.pathname === '/ack' && req.method === 'POST') {
    readJsonBody(req, res, (body) => {
      const ack = sanitizeAck(body);
      atomicWriteJson(ACK_FILE, ack);
      lruSet(machineAcks, 'local', ack, MAX_MACHINE_CACHE);
      sendJson(res, 200, { ok: true, seq: ack.seq });
    });
    return;
  }

  if (u.pathname === '/ack' && req.method === 'GET') {
    const ack = readJsonFile(ACK_FILE);
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(JSON.stringify(ack || { empty: true }));
    return;
  }

  if (u.pathname === '/reset' && req.method === 'POST') {
    try { fs.unlinkSync(STATE_FILE); } catch {}
    try { fs.unlinkSync(ACK_FILE); } catch {}
    machineCasts.delete('local');
    machineAcks.delete('local');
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
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(raw || '{"empty":true}');
    return;
  }

  if (u.pathname === '/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      'Connection': 'keep-alive',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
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
        if (!firstDeliv) lruSet(deliveredAtBySeq, cur.seq, Date.now(), MAX_DELIVERED_SEQS);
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
    let data = fs.existsSync(fp) ? fs.readFileSync(fp) : null;
    if (data === null) {
      const repoSrc = getRepoAtlasBundle().sourceBySha.get(h);
      if (repoSrc !== undefined) data = Buffer.from(repoSrc, 'utf8');
    }
    if (data !== null) {
      res.writeHead(200, {
        'Content-Type': u.pathname.startsWith('/c/') ? 'application/octet-stream' : 'text/plain; charset=utf-8',
        'Cache-Control': u.pathname.startsWith('/stage/') ? 'no-store' : 'public, max-age=31536000, immutable',
        'X-Frame-Options': 'DENY',
        'X-Content-Type-Options': 'nosniff',
      });
      res.end(data);
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff' });
    res.end('E_NOT_FOUND');
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain', 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff' });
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
    lastMs: Date.now(),
    socket,
    closed: false,
    close() {
      if (this.closed) return;
      this.closed = true;
      leaveAllWsTopics(this);
      totalWsClients = Math.max(0, totalWsClients - 1);
      set.delete(this);
      if (set.size === 0) {
        wsMachines.delete(mid);
        closeMachineSnapWaiters(mid);
        closeMachineRpcWaiters(mid);
      }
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
        rec.lastMs = Date.now();
        let msg;
        try { msg = JSON.parse(payload.toString('utf8')); } catch { continue; }
        if (msg && msg.type === 'ping') {
          continue;
        } else if (msg && msg.type === 'chan_join' && typeof msg.topic === 'string') {
          joinWsTopic(rec, msg.topic);
        } else if (msg && msg.type === 'chan' && typeof msg.msg === 'string') {
          const tp = String(msg.topic || '').slice(0, 96);
          if (tp && joinWsTopic(rec, tp)) {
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
            lruSet(machineAcks, mid, ack, MAX_MACHINE_CACHE);
          }
        } else if (msg && msg.type === 'snap') {
          const mime = String(msg.mime || '');
          const data = String(msg.data || '');
          if ((mime === 'image/jpeg' || mime === 'image/png' || mime === 'image/webp') &&
              data.length >= 16 && data.length <= MAX_SNAP_B64 && /^[A-Za-z0-9+/=]+$/.test(data)) {
            const cur = machineCasts.get(mid);
            const curSeq = (cur && Number(cur.seq)) || 0;
            const seq = Math.max(0, Math.floor(Number(msg.seq) || 0));
            if (seq === 0 || seq === curSeq || curSeq === 0) {
              const reqId = Math.max(0, Math.floor(Number(msg.req_id) || 0));
              const scrop = (msg.crop && typeof msg.crop === 'object' && Number(msg.crop.w) > 0 && Number(msg.crop.h) > 0)
                ? {
                  x: Math.max(0, Math.min(2048, Math.floor(Number(msg.crop.x) || 0))),
                  y: Math.max(0, Math.min(1600, Math.floor(Number(msg.crop.y) || 0))),
                  w: Math.max(16, Math.min(2048, Math.floor(Number(msg.crop.w)))),
                  h: Math.max(16, Math.min(1600, Math.floor(Number(msg.crop.h)))),
                }
                : null;
              const snapObj = {
                seq, req_id: reqId, mime,
                w: Math.max(16, Math.min(640, Math.floor(Number(msg.w) || 320))),
                h: Math.max(16, Math.min(400, Math.floor(Number(msg.h) || 200))),
                crop: scrop,
                data,
                ts_ms: Date.now(),
              };
              storeMachineSnap(mid, snapObj);
              wakeSnapWaiters(mid, snapObj, reqId);
            }
          }
        } else if (msg && msg.type === 'rpc_res') {
          const reqId = Math.max(0, Math.floor(Number(msg.req_id) || 0));
          if (reqId > 0 && rpcWaiters.has(reqId)) {
            wakeRpcWaiter(mid, reqId, {
              req_id: reqId,
              ok: msg.ok === true,
              data: msg.data,
              casefile: (msg.casefile && typeof msg.casefile === 'object') ? msg.casefile : null,
              snap: (msg.snap && typeof msg.snap === 'object') ? msg.snap : null,
              error: typeof msg.error === 'string' ? msg.error.slice(0, 512) : undefined,
            });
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
