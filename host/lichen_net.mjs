#!/usr/bin/env node
// ============================================================================
// host/lichen_net.mjs — Decentralized CES + Lichen Distributed Plane for SPELL/1
//
// Zero external dependencies. Bridges SPELL/1 onto real CES + Lichen metal
// (`shimu -x ces` and `shimu -x lichen`) via safe `execFile` (zero shell):
//   - `discover`: peer-graph walk (`ces server find`), Lichen identity/trust/archives,
//     federated `/peers` + `/atlas` gossip -> unified `spell-discovery/1` index
//     deduplicated by `sha256` with multi-source provenance.
//   - `archive`: publish, ls, verify, get, fund signed `/k/<pub>/archive-<name>`
//     spell catalogs and configure `lichen commons donate`.
//   - `wind`: mint opaque `lichen:r1:...` rooms (zero server addresses) and run
//     a bidirectional echo-free bridge between a `lichen room` and a CES WS
//     `chan` topic (`wind`).
// ============================================================================

import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

dns.setDefaultResultOrder('ipv4first');
if (typeof net.setDefaultAutoSelectFamily === 'function') net.setDefaultAutoSelectFamily(false);

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);

export const DEFAULT_SERVICE_URL = 'https://ces.pubcom.org/service/spell';
export const DEFAULT_WS_BASE = 'wss://ces.pubcom.org/service/spell/ws';
export const DEFAULT_WIND_TOPIC = 'wind';
export const DEFAULT_POLL_MS = 2500;
export const MAX_SEEN_RING = 512;
export const MAX_DISCOVER_SERVICES = 8;
export const MAX_DISCOVER_ARCHIVES = 16;
export const MAX_FETCH_BYTES = 1024 * 1024;
export const MAX_HEAD_PAYLOAD_B64 = 8192;
export const MAX_WIND_MSG_BYTES = 2048;
export const MAX_WIND_POLL_EVENTS = 64;
export const DEFAULT_WIND_MAX_POSTS_PER_MIN = 6;

const HEX64_RE = /^[0-9a-f]{64}$/;
const ARCHIVE_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,22}$/i;
const ARCHIVE_HEAD_RE = /^\/k\/([0-9a-f]{64})\/archive-([a-z0-9][a-z0-9_-]{0,22})$/i;
const WIND_INVITE_RE = /^lichen:r1:[A-Za-z0-9_-]{16,246}$/;
const HEAD_LABEL_RE = /^[a-z0-9._-]{1,32}$/;
const STRICT_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const NON_NEG_INT_RE = /^[0-9]{1,12}$/;
const CTRL_CHAR_RE = /[\x00-\x1f\x7f]/;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function sha256Hex(v) {
  return crypto.createHash('sha256').update(v).digest('hex');
}

export function findShimuBin(env = process.env) {
  const cands = [
    env.SHIMU_BIN,
    path.join(ROOT, '.deps', 'shimu', 'shimu'),
    path.join(ROOT, '..', 'shimu', 'shimu'),
  ].filter(Boolean);
  for (const p of cands) {
    try {
      if (fs.existsSync(p)) return p;
    } catch (_) {}
  }
  for (const dir of String(env.PATH || '').split(path.delimiter)) {
    if (!dir) continue;
    const p = path.join(dir, 'shimu');
    try {
      if (fs.existsSync(p)) return p;
    } catch (_) {}
  }
  return 'shimu';
}

function isPrivateIpv4Octets(a, b, c, d) {
  if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) return true;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function parseIpv4Strict(addr) {
  const parts = String(addr || '').split('.');
  if (parts.length !== 4) return null;
  const oct = [];
  for (const p of parts) {
    if (!/^\d+$/.test(p) || (p.length > 1 && p.startsWith('0'))) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    oct.push(n);
  }
  return oct;
}

function parseIpv6Groups(rawAddr) {
  const s = String(rawAddr || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!s || s.includes('%')) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;

  const parseSide = (side, allowV4Tail) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        if (!allowV4Tail || i !== tokens.length - 1) return null;
        const oct = parseIpv4Strict(tok);
        if (!oct) return null;
        out.push(((oct[0] << 8) | oct[1]) & 0xffff);
        out.push(((oct[2] << 8) | oct[3]) & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseSide(halves[0], halves.length === 1);
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parseSide(halves[1], true);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

export function isPrivateOrBlockedIp(ip) {
  const addr = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!addr || addr.includes('%')) return true;
  const fam = net.isIP(addr);
  if (fam === 4) {
    const oct = parseIpv4Strict(addr);
    if (!oct) return true;
    return isPrivateIpv4Octets(oct[0], oct[1], oct[2], oct[3]);
  }
  if (fam === 6) {
    const g = parseIpv6Groups(addr);
    if (!g) return true;
    // Unspecified :: and loopback ::1
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      if (g[6] === 0 && (g[7] === 0 || g[7] === 1)) return true;
      // Deprecated IPv4-compatible ::/96
      return isPrivateIpv4Octets(g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff);
    }
    // IPv4-mapped ::ffff:0:0/96
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
      return isPrivateIpv4Octets(g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff);
    }
    // IPv4-translated ::ffff:0:0:0/96
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
      return isPrivateIpv4Octets(g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff);
    }
    // NAT64 well-known prefix 64:ff9b::/96 & local-use 64:ff9b:1::/48
    if (g[0] === 0x0064 && g[1] === 0xff9b) {
      if (g[2] === 0x0001) return true;
      if (g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
        return isPrivateIpv4Octets(g[6] >> 8, g[6] & 0xff, g[7] >> 8, g[7] & 0xff);
      }
    }
    // 6to4 2002::/16 (check embedded IPv4)
    if (g[0] === 0x2002) {
      if (isPrivateIpv4Octets(g[1] >> 8, g[1] & 0xff, g[2] >> 8, g[2] & 0xff)) return true;
    }
    // Teredo 2001:0000::/32, Documentation 2001:db8::/32, Discard-only 100::/64
    if (g[0] === 0x2001 && (g[1] === 0x0000 || g[1] === 0x0db8)) return true;
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
    // ULA fc00::/7, Link-local fe80::/10, Site-local fec0::/10, Multicast ff00::/8
    if ((g[0] & 0xfe00) === 0xfc00) return true;
    if ((g[0] & 0xffc0) === 0xfe80) return true;
    if ((g[0] & 0xffc0) === 0xfec0) return true;
    if ((g[0] & 0xff00) === 0xff00) return true;
    return false;
  }
  return true;
}

export function isPrivateOrBlockedHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') ||
      h.endsWith('.internal') || h.endsWith('.home.arpa') || h.includes(':')) {
    return true;
  }
  if (!h.includes('.')) return true;
  if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(h)) return true;
  const parts = h.split('.');
  if (parts.every((p) => /^(0x[0-9a-f]+|\d+)$/i.test(p))) {
    const oct = parseIpv4Strict(h);
    if (!oct) return true;
    return isPrivateIpv4Octets(oct[0], oct[1], oct[2], oct[3]);
  }
  return false;
}

export function normalizeServiceUrl(rawUrl, allowLocal = false) {
  const rawInput = String(rawUrl || '');
  if (CTRL_CHAR_RE.test(rawInput)) return null;
  const raw = rawInput.trim();
  if (!raw || raw.length > 256) return null;
  const lo = raw.toLowerCase();
  if (lo.includes('..') || lo.includes('%2e') || lo.includes('%2f') || lo.includes('%5c') || raw.includes('\\')) {
    return null;
  }
  let u;
  try { u = new URL(raw); } catch (_) { return null; }
  if (u.username || u.password || u.search || u.hash) return null;
  if (allowLocal && (u.protocol === 'http:' || u.protocol === 'https:')) {
    return u.origin + u.pathname.replace(/\/+$/, '');
  }
  if (u.protocol !== 'https:' || isPrivateOrBlockedHost(u.hostname)) return null;
  return u.origin + u.pathname.replace(/\/+$/, '');
}

export async function resolveAndAssertPublicUrl(rawUrl, opts = {}) {
  const allowLocal = Boolean(opts.allowLocal);
  const norm = normalizeServiceUrl(rawUrl, allowLocal);
  if (!norm) {
    return { ok: false, url: null, addresses: [], err: 'E_SSRF: invalid or private service URL' };
  }
  if (allowLocal) {
    return { ok: true, url: norm, addresses: [] };
  }
  const host = new URL(norm).hostname.replace(/^\[|\]$/g, '');
  const literalFam = net.isIP(host);
  if (literalFam) {
    if (isPrivateOrBlockedIp(host)) {
      return { ok: false, url: null, addresses: [], err: `E_SSRF: blocked IP address ${host}` };
    }
    return { ok: true, url: norm, addresses: [{ address: host, family: literalFam }] };
  }
  const lookup = opts.lookup || ((h) => dns.promises.lookup(h, { all: true }));
  let resolved;
  try {
    resolved = await lookup(host, { all: true });
  } catch (e) {
    return { ok: false, url: null, addresses: [], err: `E_SSRF: DNS lookup failed for ${host}: ${String(e && e.message || e)}` };
  }
  const list = Array.isArray(resolved) ? resolved : (resolved ? [resolved] : []);
  if (list.length === 0) {
    return { ok: false, url: null, addresses: [], err: `E_SSRF: DNS returned no addresses for ${host}` };
  }
  const addrs = [];
  for (const rec of list) {
    const addr = typeof rec === 'string' ? rec : String(rec && rec.address || '');
    if (!addr || isPrivateOrBlockedIp(addr)) {
      return { ok: false, url: null, addresses: [], err: `E_SSRF: DNS for ${host} resolved to private/blocked IP '${addr}'` };
    }
    addrs.push({ address: addr, family: typeof rec === 'object' && rec ? (rec.family || net.isIP(addr)) : net.isIP(addr) });
  }
  return { ok: true, url: norm, addresses: addrs };
}

export async function assertPublicHttpsUrl(rawUrl, opts = {}) {
  const res = await resolveAndAssertPublicUrl(rawUrl, opts);
  if (!res.ok) throw new Error(res.err);
  return res.url;
}

// ---- Strict CLI Argument Validators (Prevent Subprocess `--flag` Injection) ----

export function validatePubArg(raw, ctx = 'arg') {
  if (typeof raw !== 'string') throw new Error(`${ctx}: invalid pubkey argument`);
  if (raw === 'me') return 'me';
  if (/^[0-9a-f]{64}$/i.test(raw)) return raw.toLowerCase();
  throw new Error(`${ctx}: invalid pubkey '${raw}' (expected 'me' or 64-hex)`);
}

export function validateArchiveName(raw, ctx = 'arg') {
  if (typeof raw !== 'string' || !ARCHIVE_NAME_RE.test(raw)) {
    throw new Error(`${ctx}: invalid archive name '${String(raw)}' (1..23 [a-z0-9_-], no leading '-')`);
  }
  return raw;
}

export function validateEntryPath(raw, ctx = 'arg') {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 128) {
    throw new Error(`${ctx}: invalid entry path '${String(raw)}' (1..128 bytes)`);
  }
  if (CTRL_CHAR_RE.test(raw) || /^\s|\s$/.test(raw)) {
    throw new Error(`${ctx}: entry path contains control chars or edge whitespace`);
  }
  if (raw.startsWith('-') || raw.startsWith('/') || raw.includes('\\') || raw.includes('..')) {
    throw new Error(`${ctx}: unsafe entry path '${raw}'`);
  }
  const segs = raw.split('/');
  for (const seg of segs) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error(`${ctx}: invalid path segment in entry path '${raw}'`);
    }
  }
  return raw;
}

export function validateFilePath(raw, ctx = 'arg') {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 1024) {
    throw new Error(`${ctx}: invalid file path`);
  }
  if (CTRL_CHAR_RE.test(raw) || raw.startsWith('-') || raw.trimStart().startsWith('-')) {
    throw new Error(`${ctx}: file path must not start with '-' or contain control chars`);
  }
  const base = path.basename(raw);
  const posixBase = path.posix.basename(raw);
  if (!base || base.startsWith('-') || posixBase.startsWith('-')) {
    throw new Error(`${ctx}: file basename must not start with '-' ('${raw}')`);
  }
  return raw;
}

export function validateNonNegInt(raw, label, min, max, ctx = 'arg') {
  const s = (typeof raw === 'number' && Number.isSafeInteger(raw)) ? String(raw) : raw;
  if (typeof s !== 'string' || !NON_NEG_INT_RE.test(s)) {
    throw new Error(`${ctx}: invalid ${label} '${String(raw)}' (expected non-negative integer)`);
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`${ctx}: ${label} out of bounds (${min}..${max})`);
  }
  return String(n);
}

export function parseArchiveHeadRef(ref) {
  const m = ARCHIVE_HEAD_RE.exec(String(ref || '').trim());
  if (!m) return null;
  return { pubkey: m[1].toLowerCase(), archive: m[2].toLowerCase(), head: `/k/${m[1].toLowerCase()}/archive-${m[2].toLowerCase()}` };
}

// Decode & cryptographically verify CES signed head wire format at GET /k/<pub>/archive-<name>:
//   {"v":1,"pubkey":...,"label":...,"seq":...,"payload_b64":...,"sha256":...,"sig":"00<128-hex>"}
//   signed over "CESH1|<pubkey>|<label>|<seq>|<sha256>"
export function decodeSignedLichenHead(headObj) {
  if (!headObj || typeof headObj !== 'object') return { ok: false, err: 'not an object' };
  const pubkey = typeof headObj.pubkey === 'string' ? headObj.pubkey.toLowerCase() : '';
  const label = typeof headObj.label === 'string' ? headObj.label : '';
  const seq = headObj.seq;
  const sha = typeof headObj.sha256 === 'string' ? headObj.sha256.toLowerCase() : '';
  const sig = typeof headObj.sig === 'string' ? headObj.sig.toLowerCase() : '';
  const b64 = typeof headObj.payload_b64 === 'string' ? headObj.payload_b64 : '';
  if (headObj.v !== 1 || !HEX64_RE.test(pubkey) ||
      !HEAD_LABEL_RE.test(label) || label === '.' || label.includes('..') ||
      typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 0) {
    return { ok: false, err: 'malformed head metadata' };
  }
  if (!HEX64_RE.test(sha) || !/^00[0-9a-f]{128}$/.test(sig) ||
      !b64 || b64.length > MAX_HEAD_PAYLOAD_B64 || !STRICT_B64_RE.test(b64)) {
    return { ok: false, err: 'malformed head sha256/sig/payload_b64' };
  }
  const rawBytes = Buffer.from(b64, 'base64');
  const computed = sha256Hex(rawBytes);
  if (computed !== sha) {
    return { ok: false, err: `E_INTEGRITY: head sha256 mismatch (expected ${sha}, got ${computed})` };
  }
  const signInput = `CESH1|${pubkey}|${label}|${seq}|${sha}`;
  let sigOk = false;
  try {
    const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubkey, 'hex')]);
    const keyObj = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
    sigOk = crypto.verify(null, Buffer.from(signInput, 'utf8'), keyObj, Buffer.from(sig.slice(2), 'hex'));
  } catch (_) {
    sigOk = false;
  }
  if (!sigOk) {
    return { ok: false, err: 'E_BAD_SIG: Ed25519 signature verification failed' };
  }
  const payload = tryParseJson(rawBytes.toString('utf8'));
  return {
    ok: true,
    pubkey,
    label,
    seq,
    sha256: sha,
    sig,
    sign_input: signInput,
    payload,
    catalog_hash: (payload && payload.format === 'lichen-archive/v1' && HEX64_RE.test(String(payload.catalog_hash || '').toLowerCase()))
      ? String(payload.catalog_hash).toLowerCase()
      : '',
  };
}

export function tryParseJson(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return null;
  try { return JSON.parse(text); } catch (_) {}
  const idxObj = text.indexOf('{');
  const idxArr = text.indexOf('[');
  const starts = [idxObj, idxArr].filter((i) => i >= 0).sort((a, b) => a - b);
  for (const s of starts) {
    try { return JSON.parse(text.slice(s)); } catch (_) {}
  }
  return null;
}

export function defaultShimuRunner(shimuBin = findShimuBin()) {
  return function runShimu(args, opts = {}) {
    const timeoutMs = opts.timeoutMs ?? 20000;
    const maxBuffer = opts.maxBuffer ?? (8 * 1024 * 1024);
    const encoding = opts.binary ? 'buffer' : 'utf8';
    return new Promise((resolve) => {
      const child = execFile(
        shimuBin,
        args,
        {
          timeout: timeoutMs,
          maxBuffer,
          encoding,
          windowsHide: true,
          env: opts.env || process.env,
        },
        (err, stdout, stderr) => {
          const outStr = opts.binary ? stdout : String(stdout ?? '');
          const errStr = Buffer.isBuffer(stderr) ? stderr.toString('utf8') : String(stderr ?? '');
          if (err) {
            const code = typeof err.code === 'number' ? err.code : 1;
            resolve({ ok: false, code, stdout: outStr, stderr: errStr || err.message, err });
          } else {
            resolve({ ok: true, code: 0, stdout: outStr, stderr: errStr });
          }
        },
      );
      if (opts.input !== undefined && opts.input !== null && child.stdin) {
        try {
          child.stdin.write(opts.input);
          child.stdin.end();
        } catch (_) {}
      }
    });
  };
}

async function readResponseTextCapped(resp, maxBytes = MAX_FETCH_BYTES) {
  if (!resp) return '';
  if (resp.headers && typeof resp.headers.get === 'function') {
    const rawCl = resp.headers.get('content-length');
    if (rawCl !== null && rawCl !== undefined && rawCl !== '') {
      const cl = Number(rawCl);
      if (Number.isFinite(cl) && cl > maxBytes) {
        if (resp.body && typeof resp.body.cancel === 'function') {
          try { await resp.body.cancel(); } catch (_) {}
        }
        throw new Error('E_FUEL: response exceeds cap');
      }
    }
  }
  if (resp.body && typeof resp.body.getReader === 'function') {
    const reader = resp.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value) continue;
        const buf = (value instanceof Uint8Array) ? value : Buffer.from(String(value), 'utf8');
        total += buf.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch (_) {}
          throw new Error('E_FUEL: response exceeds cap');
        }
        chunks.push(buf);
      }
    } finally {
      try { reader.releaseLock(); } catch (_) {}
    }
    return Buffer.concat(chunks, total).toString('utf8');
  }
  const text = await resp.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new Error('E_FUEL: response exceeds cap');
  }
  return text;
}

async function fetchJsonSafe(url, fetchImpl, timeoutMs = 4500) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error('E_NET_TIMEOUT')), timeoutMs);
  try {
    const resp = await fetchImpl(url, {
      method: 'GET',
      credentials: 'omit',
      redirect: 'error',
      signal: ctrl.signal,
      headers: { Accept: 'application/json' },
    });
    if (!resp || !resp.ok) {
      if (resp && resp.body && typeof resp.body.cancel === 'function') {
        try { await resp.body.cancel(); } catch (_) {}
      }
      return { ok: false, status: resp ? resp.status : 0, data: null };
    }
    const text = await readResponseTextCapped(resp, MAX_FETCH_BYTES);
    const data = tryParseJson(text);
    return { ok: data !== null, status: resp.status, data };
  } catch (e) {
    return { ok: false, status: 0, data: null, err: String(e && e.message || e) };
  } finally {
    clearTimeout(timer);
  }
}

async function postJsonSafe(url, bodyObj, fetchImpl, timeoutMs = 6000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(new Error('E_NET_TIMEOUT')), timeoutMs);
  try {
    const resp = await fetchImpl(url, {
      method: 'POST',
      credentials: 'omit',
      redirect: 'error',
      signal: ctrl.signal,
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(bodyObj),
    });
    const text = resp ? await readResponseTextCapped(resp, MAX_FETCH_BYTES) : '';
    const data = tryParseJson(text);
    return { ok: Boolean(resp && resp.ok), status: resp ? resp.status : 0, data, raw: text };
  } catch (e) {
    return { ok: false, status: 0, data: null, err: String(e && e.message || e) };
  } finally {
    clearTimeout(timer);
  }
}

// ---- Unified Decentralized Discovery (`spell-discovery/1`) ----

function mergeSpellEntry(spellMap, rec) {
  const sha = String(rec.sha256 || '').toLowerCase().replace(/^\/c\//, '');
  if (!HEX64_RE.test(sha)) return;
  let cur = spellMap.get(sha);
  if (!cur) {
    cur = {
      sha256: sha,
      ref: `/c/${sha}`,
      name: '',
      names: [],
      title: '',
      bytes: 0,
      stack: [],
      pins: [],
      updated_ms: 0,
      share_urls: [],
      sources: [],
    };
    spellMap.set(sha, cur);
  }
  const addUniq = (arr, v) => {
    const s = String(v || '').trim();
    if (s && !arr.includes(s)) arr.push(s);
  };
  if (rec.name) {
    addUniq(cur.names, rec.name);
    if (!cur.name) cur.name = String(rec.name).trim();
  }
  if (Array.isArray(rec.names)) {
    for (const nm of rec.names) {
      addUniq(cur.names, nm);
      if (!cur.name && nm) cur.name = String(nm).trim();
    }
  }
  if (rec.title && (!cur.title || String(rec.title).length > cur.title.length)) {
    cur.title = String(rec.title).trim();
  }
  if (Number(rec.bytes) > cur.bytes) cur.bytes = Number(rec.bytes);
  if (Number(rec.updated_ms) > cur.updated_ms) cur.updated_ms = Number(rec.updated_ms);
  if (Array.isArray(rec.stack)) {
    for (const st of rec.stack) addUniq(cur.stack, st);
  }
  if (Array.isArray(rec.pins)) {
    for (const p of rec.pins) addUniq(cur.pins, p);
  }
  if (rec.share_url) addUniq(cur.share_urls, rec.share_url);
  if (rec.source && typeof rec.source === 'object') {
    const key = JSON.stringify(rec.source);
    if (!cur._srcKeys) cur._srcKeys = new Set();
    if (!cur._srcKeys.has(key)) {
      cur._srcKeys.add(key);
      cur.sources.push(rec.source);
    }
  }
}

export async function runDiscover(opts = {}) {
  const runner = opts.runner || defaultShimuRunner(opts.shimuBin || findShimuBin());
  const fetchImpl = opts.fetchImpl || (typeof fetch === 'function' ? fetch : null);
  const now = opts.now || (() => Date.now());
  const walks = Math.max(1, Math.min(8, Number(opts.walks ?? 2) | 0));
  const steps = Math.max(1, Math.min(8, Number(opts.steps ?? 3) | 0));
  const noHttp = Boolean(opts.noHttp || process.env.SPELL_OFFLINE === '1');
  const timeoutMs = Math.max(500, Math.min(30000, Number(opts.timeoutMs ?? 6000) | 0));
  const allowLocalServices = Boolean(opts.allowLocalServices);
  const lookup = opts.lookup || ((h) => dns.promises.lookup(h, { all: true }));

  const warnings = [];
  const rockMap = new Map();
  const peerMap = new Map();
  const archiveQueue = [];
  const archiveSeen = new Set();
  const archives = [];
  const spellMap = new Map();

  const addRock = (ep, meta = {}) => {
    const endpoint = String(ep || '').trim();
    if (!endpoint) return;
    const prev = rockMap.get(endpoint) || { endpoint, sources: [] };
    if (meta.server_key) prev.server_key = String(meta.server_key);
    if (typeof meta.rtt_ms === 'number') prev.rtt_ms = meta.rtt_ms;
    if (typeof meta.min_difficulty === 'number') prev.min_difficulty = meta.min_difficulty;
    if (typeof meta.mutual_degree === 'number') prev.mutual_degree = meta.mutual_degree;
    if (typeof meta.hits === 'number') prev.hits = meta.hits;
    if (typeof meta.already_added === 'boolean') prev.already_added = meta.already_added;
    if (meta.source && !prev.sources.includes(meta.source)) prev.sources.push(meta.source);
    rockMap.set(endpoint, prev);
  };

  const addPeer = (entry, via = '') => {
    if (!entry || typeof entry !== 'object') return;
    const kind = String(entry.kind || '').toLowerCase();
    const ref = String(entry.ref || '').trim();
    if (!ref || (kind !== 'service' && kind !== 'archive' && kind !== 'wind')) return;
    const key = `${kind}|${ref}`;
    const prev = peerMap.get(key) || {
      kind,
      ref,
      label: String(entry.label || ''),
      by: String(entry.by || ''),
      ts: Number(entry.ts) || 0,
      discovered_via: [],
    };
    if (!prev.label && entry.label) prev.label = String(entry.label);
    if (!prev.by && entry.by) prev.by = String(entry.by);
    if ((Number(entry.ts) || 0) > prev.ts) prev.ts = Number(entry.ts);
    if (via && !prev.discovered_via.includes(via)) prev.discovered_via.push(via);
    peerMap.set(key, prev);
  };

  const enqueueArchive = (pub, name, via) => {
    const p = String(pub || '').toLowerCase().trim();
    const n = String(name || '').toLowerCase().trim();
    if (!(p === 'me' || HEX64_RE.test(p)) || !ARCHIVE_NAME_RE.test(n)) return;
    const k = `${p}/${n}`;
    if (archiveSeen.has(k) || archiveQueue.length >= MAX_DISCOVER_ARCHIVES) return;
    archiveSeen.add(k);
    archiveQueue.push({ pub: p, name: n, via });
  };

  // 1. Run read-only CES peer-graph walk + Lichen identity, status & trust list in parallel
  const [cesFindRes, lichenStatusRes, lichenIdRes, lichenTrustRes] = await Promise.all([
    runner(['-x', 'ces', 'server', 'find', '--walks', String(walks), '--steps', String(steps), '--json'], { timeoutMs: Math.max(timeoutMs, 15000) }),
    runner(['-x', 'lichen', 'status', '--json'], { timeoutMs }),
    runner(['-x', 'lichen', 'id', '--json'], { timeoutMs }),
    runner(['-x', 'lichen', 'trust', 'list'], { timeoutMs }),
  ]);

  const cesFind = cesFindRes.ok ? tryParseJson(cesFindRes.stdout) : null;
  if (cesFind && typeof cesFind === 'object') {
    for (const ep of (Array.isArray(cesFind.start_servers) ? cesFind.start_servers : [])) {
      addRock(ep, { already_added: true, source: 'ces-start' });
    }
    for (const c of (Array.isArray(cesFind.candidates) ? cesFind.candidates : [])) {
      if (c && c.endpoint) {
        addRock(c.endpoint, {
          server_key: c.server_key,
          rtt_ms: c.rtt_ms,
          min_difficulty: c.min_difficulty,
          mutual_degree: c.mutual_degree,
          hits: c.hits,
          already_added: Boolean(c.already_added),
          source: 'ces-find',
        });
      }
    }
  } else {
    warnings.push(`ces server find unavailable: ${(cesFindRes.stderr || 'non-JSON output').trim().slice(0, 120)}`);
  }

  const lichenStatus = lichenStatusRes.ok ? tryParseJson(lichenStatusRes.stdout) : null;
  if (!lichenStatus) {
    warnings.push(`lichen status unavailable: ${(lichenStatusRes.stderr || 'non-JSON output').trim().slice(0, 120)}`);
  }
  const lichenId = lichenIdRes.ok ? tryParseJson(lichenIdRes.stdout) : null;
  if (!lichenId) {
    warnings.push(`lichen id unavailable: ${(lichenIdRes.stderr || 'non-JSON output').trim().slice(0, 120)}`);
  }

  const peerInfo = {
    pubkey: String(lichenId?.pubkey || lichenStatus?.peer_id || ''),
    short_id: String(lichenId?.short_id || lichenStatus?.short_id || ''),
    handle: String(lichenId?.handle || ''),
    rocks_ready: Number(lichenStatus?.rocks_ready || 0),
    commons_tithe_pct: Number(lichenStatus?.commons_tithe_pct || 0),
    commons_rehost: Boolean(lichenStatus?.commons_rehost),
  };

  const trustedPubs = new Set();
  const lichenTrust = lichenTrustRes.ok ? tryParseJson(lichenTrustRes.stdout) : null;
  if (lichenTrust && typeof lichenTrust === 'object' && !Array.isArray(lichenTrust)) {
    for (const rec of Object.values(lichenTrust)) {
      if (!rec || typeof rec !== 'object') continue;
      const pk = String(rec.pubkey || '').toLowerCase();
      if (HEX64_RE.test(pk)) trustedPubs.add(pk);
      if (rec.endpoint) addRock(rec.endpoint, { source: 'lichen-trust' });
      if (Array.isArray(rec.servers)) {
        for (const s of rec.servers) addRock(s, { source: 'lichen-trust' });
      }
    }
  } else if (!lichenTrustRes.ok) {
    warnings.push(`lichen trust list unavailable: ${(lichenTrustRes.stderr || 'non-JSON output').trim().slice(0, 120)}`);
  }

  // 2. Query seed & peer-discovered spell services (`/peers` + `/atlas` + `/sea` fallback)
  const seedServices = Array.isArray(opts.services) && opts.services.length > 0
    ? opts.services
    : [DEFAULT_SERVICE_URL];
  const serviceQueue = [];
  const serviceVisited = new Set();
  for (const s of seedServices) {
    const norm = normalizeServiceUrl(s, allowLocalServices);
    if (norm && !serviceVisited.has(norm)) {
      serviceVisited.add(norm);
      serviceQueue.push(norm);
    }
  }

  if (!noHttp && fetchImpl) {
    let idx = 0;
    while (idx < serviceQueue.length && idx < MAX_DISCOVER_SERVICES) {
      const base = serviceQueue[idx++];
      const checked = await resolveAndAssertPublicUrl(base, { allowLocal: allowLocalServices, lookup });
      if (!checked.ok) {
        warnings.push(`service ${base} blocked (${checked.err})`);
        continue;
      }
      addPeer({ kind: 'service', ref: base, label: new URL(base).host }, 'seed');

      const [peersResp, atlasResp] = await Promise.all([
        fetchJsonSafe(`${base}/peers`, fetchImpl, timeoutMs),
        fetchJsonSafe(`${base}/atlas`, fetchImpl, timeoutMs),
      ]);

      if (peersResp.ok && peersResp.data && Array.isArray(peersResp.data.rock_peers)) {
        for (const rp of peersResp.data.rock_peers) {
          if (rp && rp.address) {
            addRock(rp.address, {
              server_key: rp.pubkey || '',
              source: `service-rock-peers:${new URL(base).host}`,
            });
          }
        }
      }

      if (peersResp.ok && peersResp.data && Array.isArray(peersResp.data.peers)) {
        for (const p of peersResp.data.peers) {
          addPeer(p, base);
          if (p.kind === 'service') {
            const nextSvc = normalizeServiceUrl(p.ref, allowLocalServices);
            if (nextSvc && !serviceVisited.has(nextSvc) && serviceQueue.length < MAX_DISCOVER_SERVICES) {
              serviceVisited.add(nextSvc);
              serviceQueue.push(nextSvc);
            }
          } else if (p.kind === 'archive') {
            const parsedArch = parseArchiveHeadRef(p.ref);
            if (parsedArch) enqueueArchive(parsedArch.pubkey, parsedArch.archive, base);
          }
        }
      }

      if (atlasResp.ok && atlasResp.data && atlasResp.data.nodes && typeof atlasResp.data.nodes === 'object') {
        for (const [sha, nd] of Object.entries(atlasResp.data.nodes)) {
          if (!nd || typeof nd !== 'object') continue;
          mergeSpellEntry(spellMap, {
            sha256: nd.sha256 || sha,
            name: Array.isArray(nd.names) ? nd.names[0] : (nd.name || ''),
            names: nd.names,
            title: nd.title || '',
            bytes: nd.bytes || 0,
            stack: nd.stack,
            pins: nd.pins,
            updated_ms: nd.updated_ms || 0,
            share_url: nd.share_url || `${base}/#c=${sha}`,
            source: { kind: 'ces-service', base, via: 'atlas' },
          });
        }
      } else {
        // Fallback to `/sea?latest=1` if `/atlas` is unavailable on an older rock
        const seaResp = await fetchJsonSafe(`${base}/sea?latest=1`, fetchImpl, timeoutMs);
        if (seaResp.ok && seaResp.data && Array.isArray(seaResp.data.entries)) {
          for (const e of seaResp.data.entries) {
            mergeSpellEntry(spellMap, {
              sha256: e.sha256,
              name: e.name,
              title: e.title,
              bytes: e.bytes,
              stack: e.stack,
              pins: e.pins,
              updated_ms: e.updated_ms,
              share_url: e.share_url || `${base}/#c=${e.sha256}`,
              source: { kind: 'ces-service', base, via: 'sea' },
            });
          }
        } else if (!atlasResp.ok) {
          warnings.push(`service ${base} unreachable (atlas=${atlasResp.status}, sea=${seaResp.status})`);
        }
      }
    }
  }

  // 3. Enqueue explicit `--archives` and optionally probe trusted/self `spell` archives
  if (Array.isArray(opts.archives)) {
    for (const spec of opts.archives) {
      const s = String(spec || '').trim();
      const headParsed = parseArchiveHeadRef(s);
      if (headParsed) {
        enqueueArchive(headParsed.pubkey, headParsed.archive, 'cli');
        continue;
      }
      const sep = s.indexOf(':');
      if (sep > 0) {
        enqueueArchive(s.slice(0, sep), s.slice(sep + 1), 'cli');
      }
    }
  }
  if (opts.probeTrustedArchives !== false) {
    if (HEX64_RE.test(peerInfo.pubkey)) enqueueArchive(peerInfo.pubkey, 'spell', 'self');
    for (const pk of trustedPubs) enqueueArchive(pk, 'spell', 'trust');
  }

  // 4. Inspect & verify discovered Lichen spell archives (`lichen archive ls` + `verify`)
  for (const item of archiveQueue) {
    const safeItemPub = validatePubArg(item.pub, 'discover archive ls');
    const safeItemName = validateArchiveName(item.name, 'discover archive ls');
    const lsRes = await runner(['-x', 'lichen', 'archive', 'ls', safeItemPub, safeItemName, '--json'], { timeoutMs });
    const lsData = lsRes.ok ? tryParseJson(lsRes.stdout) : null;
    if (!lsData || !lsData.ok || !Array.isArray(lsData.entries)) {
      continue;
    }
    const rawLsPub = lsData.pubkey !== undefined && lsData.pubkey !== null ? String(lsData.pubkey).toLowerCase() : '';
    const rawLsArch = lsData.archive !== undefined && lsData.archive !== null ? String(lsData.archive).toLowerCase() : '';
    if ((rawLsPub && !HEX64_RE.test(rawLsPub)) || (rawLsArch && !ARCHIVE_NAME_RE.test(rawLsArch))) {
      warnings.push(`archive ls returned invalid pubkey/archive metadata for ${safeItemPub}/${safeItemName}`);
      continue;
    }
    const pubHex = rawLsPub || safeItemPub;
    const archName = rawLsArch || safeItemName;
    const head = `/k/${pubHex}/archive-${archName}`;

    let verified = null;
    let totalBytes = 0;
    if (opts.verifyArchives !== false) {
      const verPub = validatePubArg(pubHex, 'discover archive verify');
      const verArch = validateArchiveName(archName, 'discover archive verify');
      const verRes = await runner(['-x', 'lichen', 'archive', 'verify', verPub, verArch, '--json'], { timeoutMs: Math.max(timeoutMs, 15000) });
      const verData = verRes.ok ? tryParseJson(verRes.stdout) : null;
      if (verData && typeof verData.ok === 'boolean') {
        verified = verData.ok;
        totalBytes = Number(verData.total_bytes || 0);
      }
    }

    const entries = [];
    for (const e of lsData.entries) {
      if (!e || typeof e !== 'object') continue;
      const ePath = String(e.path || '');
      const eHash = String(e.hash || '').toLowerCase();
      const eSize = Number(e.size || 0);
      totalBytes = totalBytes || 0;
      entries.push({
        path: ePath,
        hash: eHash,
        size: eSize,
        token: String(e.token || ''),
        kind: String(e.kind || 'f1'),
      });
      if (HEX64_RE.test(eHash)) {
        mergeSpellEntry(spellMap, {
          sha256: eHash,
          name: path.posix.basename(ePath),
          bytes: eSize,
          updated_ms: (Number(e.ts) || 0) * 1000,
          source: {
            kind: 'lichen-archive',
            head,
            pubkey: pubHex,
            archive: archName,
            path: ePath,
            token: String(e.token || ''),
            verified: verified === true,
          },
        });
      }
    }
    if (!totalBytes) {
      totalBytes = entries.reduce((acc, e) => acc + (e.size || 0), 0);
    }

    archives.push({
      pubkey: pubHex,
      archive: archName,
      head,
      catalog_hash: String(lsData.catalog_hash || ''),
      seq: Number(lsData.seq || 0),
      count: entries.length,
      verified,
      total_bytes: totalBytes,
      discovered_via: item.via,
      entries,
    });
    addPeer({ kind: 'archive', ref: head, label: archName, by: pubHex.slice(0, 12) }, item.via);
  }

  const rocks = Array.from(rockMap.values()).sort((a, b) => (a.rtt_ms ?? 999999) - (b.rtt_ms ?? 999999));
  const peers = Array.from(peerMap.values());
  const spells = Array.from(spellMap.values())
    .map((s) => {
      const { _srcKeys, ...clean } = s;
      return clean;
    })
    .sort((a, b) => (b.sources.length - a.sources.length) || (b.updated_ms - a.updated_ms) || (a.sha256 < b.sha256 ? -1 : 1));

  return {
    format: 'spell-discovery/1',
    generated_ms: now(),
    peer: peerInfo,
    rocks,
    peers,
    archives,
    spells,
    counts: {
      rocks: rocks.length,
      peers: peers.length,
      archives: archives.length,
      spells: spells.length,
    },
    warnings,
  };
}

// ---- Lichen Signed Spell Archives & Collective Commons ----

export async function runArchive(subcmd, args, opts = {}) {
  const runner = opts.runner || defaultShimuRunner(opts.shimuBin || findShimuBin());
  const fetchImpl = opts.fetchImpl || (typeof fetch === 'function' ? fetch : null);
  const sub = String(subcmd || '').toLowerCase();

  if (sub === 'publish') {
    const pos = [];
    let announceUrl = '';
    let allowRaw = false;
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === '--json') continue;
      if (a === '--raw') { allowRaw = true; continue; }
      if (a === '--announce') {
        if (i + 1 >= args.length) throw new Error('archive publish: --announce requires a service URL');
        announceUrl = args[++i];
        continue;
      }
      if (a.startsWith('-')) throw new Error(`archive publish: unknown option '${a}'`);
      pos.push(a);
    }
    if (pos.length < 2 || pos.length > 3) {
      throw new Error('usage: archive publish <archive-name> <file.spell> [entry-path] [--announce <service-url>] [--json]');
    }
    const [rawArchName, rawFilePath, customEntry] = pos;
    const archName = validateArchiveName(rawArchName, 'archive publish');
    const filePath = validateFilePath(rawFilePath, 'archive publish');
    const entryPath = validateEntryPath(
      customEntry !== undefined ? customEntry : path.basename(filePath),
      'archive publish',
    );
    let checkedSvc = null;
    if (announceUrl && fetchImpl) {
      const chk = await resolveAndAssertPublicUrl(announceUrl, {
        allowLocal: Boolean(opts.allowLocalServices),
        lookup: opts.lookup,
      });
      if (!chk.ok) throw new Error(`archive publish: invalid --announce service URL '${announceUrl}' (${chk.err})`);
      checkedSvc = chk.url;
    }
    if (!fs.existsSync(filePath)) {
      throw new Error(`archive publish: file not found '${filePath}'`);
    }
    const content = fs.readFileSync(filePath, 'utf8');
    if (!allowRaw && !content.startsWith('#!')) {
      throw new Error(`archive publish: '${filePath}' does not start with a SPELL/1 '#!' header (pass --raw to override)`);
    }
    const res = await runner(['-x', 'lichen', 'archive', 'put', archName, entryPath, filePath, '--json'], { timeoutMs: 30000 });
    if (!res.ok) {
      throw new Error(`lichen archive put failed: ${(res.stderr || res.stdout || 'exit ' + res.code).trim()}`);
    }
    const data = tryParseJson(res.stdout);
    if (!data || !data.ok) {
      throw new Error(`lichen archive put returned invalid JSON: ${res.stdout.slice(0, 200)}`);
    }
    const pub = String(data.pubkey || '').toLowerCase();
    const normName = String(data.archive || archName).toLowerCase();
    const head = HEX64_RE.test(pub) ? `/k/${pub}/archive-${normName}` : '';
    const ref = HEX64_RE.test(String(data.hash || '')) ? `/c/${data.hash}` : '';
    const out = Object.assign({}, data, { head, ref });

    if (checkedSvc && head && fetchImpl) {
      const ann = await postJsonSafe(`${checkedSvc}/peers`, {
        kind: 'archive',
        ref: head,
        label: normName,
        by: pub.slice(0, 12),
      }, fetchImpl);
      out.announced = { ok: ann.ok, status: ann.status, service: checkedSvc };
    }
    return out;
  }

  if (sub === 'ls' || sub === 'verify') {
    const pos = [];
    for (const a of args) {
      if (a === '--json') continue;
      if (a.startsWith('-')) throw new Error(`archive ${sub}: unknown option '${a}'`);
      pos.push(a);
    }
    if (pos.length !== 2) throw new Error(`usage: archive ${sub} <pub|me> <name> [--json]`);
    const pub = validatePubArg(pos[0], `archive ${sub}`);
    const name = validateArchiveName(pos[1], `archive ${sub}`);
    const res = await runner(['-x', 'lichen', 'archive', sub, pub, name, '--json'], { timeoutMs: 25000 });
    if (!res.ok) {
      const parsed = tryParseJson(res.stdout);
      if (parsed) return parsed;
      throw new Error(`lichen archive ${sub} failed: ${(res.stderr || res.stdout || 'exit ' + res.code).trim()}`);
    }
    return tryParseJson(res.stdout) || { ok: true, raw: res.stdout };
  }

  if (sub === 'get') {
    const pos = [];
    let outFile = '';
    let maxBytes = '';
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (a === '--json') continue;
      if (a === '-o' || a === '--out') {
        if (i + 1 >= args.length) throw new Error(`archive get: ${a} requires a file path`);
        outFile = args[++i];
        continue;
      }
      if (a === '--max-bytes') {
        if (i + 1 >= args.length) throw new Error('archive get: --max-bytes requires an integer');
        maxBytes = args[++i];
        continue;
      }
      if (a.startsWith('-')) throw new Error(`archive get: unknown option '${a}'`);
      pos.push(a);
    }
    if (pos.length !== 3) throw new Error('usage: archive get <pub|me> <name> <path> [-o out] [--json]');
    const pub = validatePubArg(pos[0], 'archive get');
    const name = validateArchiveName(pos[1], 'archive get');
    const entryPath = validateEntryPath(pos[2], 'archive get');
    const cmdArgs = ['-x', 'lichen', 'archive', 'get', pub, name, entryPath];
    if (outFile) {
      cmdArgs.push('-o', validateFilePath(outFile, 'archive get'));
    }
    if (maxBytes) {
      cmdArgs.push('--max-bytes', validateNonNegInt(maxBytes, 'maxBytes', 1, 256 * 1024 * 1024, 'archive get'));
    }
    if (opts.asJson || outFile) cmdArgs.push('--json');
    const res = await runner(cmdArgs, { timeoutMs: 30000, binary: !outFile && !opts.asJson });
    if (!res.ok) {
      throw new Error(`lichen archive get failed: ${(res.stderr || 'exit ' + res.code).trim()}`);
    }
    if (!outFile && !opts.asJson) {
      return { ok: true, rawBytes: res.stdout };
    }
    return tryParseJson(res.stdout) || { ok: true, out: outFile, raw: String(res.stdout) };
  }

  if (sub === 'fund') {
    const pos = [];
    for (const a of args) {
      if (a === '--json') continue;
      if (a.startsWith('-')) throw new Error(`archive fund: unknown option '${a}'`);
      pos.push(a);
    }
    if (pos.length !== 3) throw new Error('usage: archive fund <pub|me> <name> <amt> [--json]');
    const pub = validatePubArg(pos[0], 'archive fund');
    const name = validateArchiveName(pos[1], 'archive fund');
    const amt = validateNonNegInt(pos[2], 'amt', 1, 999999999999, 'archive fund');
    const res = await runner(['-x', 'lichen', 'archive', 'fund', pub, name, amt, '--json'], { timeoutMs: 30000 });
    if (!res.ok) {
      const parsed = tryParseJson(res.stdout);
      if (parsed) return parsed;
      throw new Error(`lichen archive fund failed: ${(res.stderr || res.stdout || 'exit ' + res.code).trim()}`);
    }
    return tryParseJson(res.stdout) || { ok: true, raw: res.stdout };
  }

  if (sub === 'tithe') {
    const pos = [];
    const extra = [];
    for (const a of args) {
      if (a === '--json') continue;
      if (a === '--rehost' || a === '--no-rehost') extra.push(a);
      else if (a.startsWith('-')) throw new Error(`archive tithe: unknown option '${a}'`);
      else pos.push(a);
    }
    if (pos.length !== 1) throw new Error('usage: archive tithe <pct> [--rehost|--no-rehost] [--json]');
    const pct = validateNonNegInt(pos[0], 'pct', 0, 100, 'archive tithe');
    const res = await runner(['-x', 'lichen', 'commons', 'donate', pct, ...extra, '--json'], { timeoutMs: 15000 });
    if (!res.ok) {
      throw new Error(`lichen commons donate failed: ${(res.stderr || res.stdout || 'exit ' + res.code).trim()}`);
    }
    return tryParseJson(res.stdout) || { ok: true, raw: res.stdout };
  }

  throw new Error(`archive: unknown subcommand '${sub}' (expected publish|ls|verify|get|fund|tithe)`);
}

// ---- Opaque `lichen room` <-> CES WebSocket `chan` Wind Bridge ----

export function createSeenRing(capacity = MAX_SEEN_RING) {
  const cap = Math.max(8, Number(capacity) | 0);
  const set = new Set();
  const queue = [];
  return {
    has(key) { return set.has(key); },
    add(key) {
      if (set.has(key)) return false;
      set.add(key);
      queue.push(key);
      while (queue.length > cap) {
        const old = queue.shift();
        set.delete(old);
      }
      return true;
    },
    size() { return set.size; },
  };
}

export async function runWindNew(opts = {}) {
  const runner = opts.runner || defaultShimuRunner(opts.shimuBin || findShimuBin());
  const res = await runner(['-x', 'lichen', 'room', 'new', '--json'], { timeoutMs: 20000 });
  if (!res.ok) {
    throw new Error(`lichen room new failed: ${(res.stderr || res.stdout || 'exit ' + res.code).trim()}`);
  }
  const data = tryParseJson(res.stdout);
  if (!data || !data.ok || !WIND_INVITE_RE.test(String(data.invite || ''))) {
    throw new Error(`lichen room new returned invalid invite: ${res.stdout.slice(0, 200)}`);
  }
  return {
    ok: true,
    protocol: 'room',
    invite: data.invite,
    code: data.code || '',
  };
}

export function buildWindWsUrl(rawWsUrl) {
  const base = String(rawWsUrl || DEFAULT_WS_BASE).trim();
  let u;
  try { u = new URL(base); } catch (_) { throw new Error(`wind bridge: invalid --ws URL '${base}'`); }
  if (u.protocol !== 'wss:' && u.protocol !== 'ws:') {
    throw new Error(`wind bridge: --ws must use wss:// or ws://`);
  }
  if (!u.searchParams.get('m')) {
    u.searchParams.set('m', crypto.randomBytes(12).toString('hex'));
  }
  return u.href;
}

export function createWindBridge(opts = {}) {
  const invite = String(opts.invite || '').trim();
  if (!WIND_INVITE_RE.test(invite)) {
    throw new Error(`wind bridge: invalid opaque lichen:r1:... invite`);
  }
  const topic = String(opts.topic || DEFAULT_WIND_TOPIC).trim() || DEFAULT_WIND_TOPIC;
  const wsUrl = buildWindWsUrl(opts.wsUrl || DEFAULT_WS_BASE);
  const pollMs = Math.max(500, Math.min(60000, Number(opts.pollMs ?? DEFAULT_POLL_MS) | 0));
  const maxPostsPerMin = Math.max(1, Math.min(600, Number(opts.maxPostsPerMin ?? DEFAULT_WIND_MAX_POSTS_PER_MIN) || DEFAULT_WIND_MAX_POSTS_PER_MIN));
  const postBurst = Math.max(1, Math.min(600, Number(opts.postBurst ?? maxPostsPerMin) || maxPostsPerMin));
  const now = opts.now || (() => Date.now());
  const runner = opts.runner || defaultShimuRunner(opts.shimuBin || findShimuBin());
  const wsFactory = opts.wsFactory || ((url) => new WebSocket(url));
  const onLog = opts.onLog || (() => {});

  const isValidSeq = (v) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

  const seen = createSeenRing(opts.seenCap || MAX_SEEN_RING);
  const postQueue = [];
  let sinceSeq = isValidSeq(opts.sinceSeq) ? opts.sinceSeq : 0;
  let postTokens = postBurst;
  let postLastMs = now();
  let ws = null;
  let wsOpen = false;
  let stopped = false;
  let pollTimer = null;
  let pingTimer = null;
  let reconnTimer = null;
  let reconnMs = 500;
  let polling = false;
  let posting = false;

  const stats = {
    lichenToWs: 0,
    wsToLichen: 0,
    dedupDropped: 0,
    rateLimited: 0,
    pollCount: 0,
    errors: 0,
  };

  function consumePostToken() {
    const t = now();
    const elapsedMs = Math.max(0, t - postLastMs);
    postLastMs = t;
    postTokens = Math.min(postBurst, postTokens + (elapsedMs * maxPostsPerMin) / 60000);
    if (postTokens < 1) return false;
    postTokens -= 1;
    return true;
  }

  function msgFingerprint(msg) {
    return sha256Hex(String(msg));
  }

  function sendWs(obj) {
    if (!ws || !wsOpen || ws.readyState !== 1) return false;
    try {
      ws.send(JSON.stringify(obj));
      return true;
    } catch (_) {
      return false;
    }
  }

  async function drainPostQueue() {
    if (posting || stopped) return;
    posting = true;
    try {
      while (postQueue.length > 0 && !stopped) {
        const msg = postQueue.shift();
        const res = await runner(['-x', 'lichen', 'room', invite, 'post', '-', '--json'], {
          input: msg,
          timeoutMs: 15000,
        });
        if (res.ok) {
          const parsed = tryParseJson(res.stdout);
          if (parsed && isValidSeq(parsed.seq) && parsed.seq > sinceSeq) {
            // Do not skip intermediate events from other peers; dedup ring catches our own echo.
          }
          stats.wsToLichen++;
          onLog({ dir: 'ws->lichen', topic, bytes: Buffer.byteLength(msg, 'utf8') });
        } else {
          stats.errors++;
          onLog({ dir: 'error', op: 'room-post', err: (res.stderr || 'post failed').trim().slice(0, 160) });
        }
      }
    } finally {
      posting = false;
    }
  }

  function handleWsPayload(rawData) {
    if (typeof rawData !== 'string') return false;
    const frame = tryParseJson(rawData);
    if (!frame || frame.type !== 'chan' || typeof frame.msg !== 'string') return false;
    if (String(frame.topic || '') !== topic) return false;
    const msg = frame.msg;
    if (!msg || Buffer.byteLength(msg, 'utf8') > MAX_WIND_MSG_BYTES) return false;
    const fp = msgFingerprint(msg);
    if (seen.has(fp)) {
      stats.dedupDropped++;
      return false;
    }
    if (!consumePostToken()) {
      stats.rateLimited++;
      onLog({ dir: 'drop', reason: 'rate_limit', topic });
      return false;
    }
    seen.add(fp);
    if (postQueue.length >= 32) postQueue.shift();
    postQueue.push(msg);
    drainPostQueue().catch((e) => {
      stats.errors++;
      onLog({ dir: 'error', op: 'room-post', err: String(e && e.message || e).slice(0, 160) });
    });
    return true;
  }

  async function pollLichenOnce() {
    if (polling || stopped) return { ok: true, forwarded: 0 };
    polling = true;
    stats.pollCount++;
    let forwarded = 0;
    try {
      const res = await runner(['-x', 'lichen', 'room', invite, 'sync', String(sinceSeq), '--json'], {
        timeoutMs: 15000,
      });
      if (!res.ok) {
        stats.errors++;
        onLog({ dir: 'error', op: 'room-sync', err: (res.stderr || 'sync failed').trim().slice(0, 160) });
        return { ok: false, forwarded: 0 };
      }
      const data = tryParseJson(res.stdout);
      if (!data || !data.ok) {
        stats.errors++;
        return { ok: false, forwarded: 0 };
      }
      const events = Array.isArray(data.events) ? data.events : [];
      const limit = Math.min(events.length, MAX_WIND_POLL_EVENTS);
      const truncated = events.length > MAX_WIND_POLL_EVENTS;
      for (let i = 0; i < limit; i++) {
        const ev = events[i];
        if (!ev || typeof ev !== 'object') continue;
        if (!isValidSeq(ev.seq)) continue;
        const seq = ev.seq;
        if (seq > sinceSeq) sinceSeq = seq;
        if (ev.decrypt_failed || typeof ev.text !== 'string') continue;
        const msg = ev.text;
        if (!msg || Buffer.byteLength(msg, 'utf8') > MAX_WIND_MSG_BYTES) continue;
        const fp = msgFingerprint(msg);
        if (seen.has(fp)) {
          stats.dedupDropped++;
          continue;
        }
        seen.add(fp);
        if (sendWs({ type: 'chan', topic, msg })) {
          forwarded++;
          stats.lichenToWs++;
          onLog({ dir: 'lichen->ws', topic, seq, bytes: Buffer.byteLength(msg, 'utf8') });
        }
      }
      if (!truncated) {
        if (isValidSeq(data.next_seq) && data.next_seq > sinceSeq) {
          sinceSeq = data.next_seq;
        } else if (data.next_seq === undefined && isValidSeq(data.seq) && data.seq > sinceSeq) {
          sinceSeq = data.seq;
        }
      }
      return { ok: true, forwarded, sinceSeq };
    } finally {
      polling = false;
    }
  }

  function connectWs() {
    if (stopped) return;
    try {
      const sock = wsFactory(wsUrl);
      ws = sock;
      sock.onopen = () => {
        if (ws !== sock || stopped) return;
        wsOpen = true;
        reconnMs = 500;
        sendWs({ type: 'chan_join', topic });
        onLog({ dir: 'ws', event: 'open', topic, wsUrl });
        pollLichenOnce().catch((e) => {
          stats.errors++;
          onLog({ dir: 'error', op: 'room-sync', err: String(e && e.message || e).slice(0, 160) });
        });
      };
      sock.onmessage = (ev) => {
        if (ws !== sock || stopped) return;
        handleWsPayload(typeof ev === 'string' ? ev : ev?.data);
      };
      const onDrop = () => {
        if (ws !== sock) return;
        ws = null;
        wsOpen = false;
        onLog({ dir: 'ws', event: 'close', topic });
        if (!stopped && !reconnTimer) {
          const wait = reconnMs;
          reconnMs = Math.min(10000, reconnMs * 2);
          reconnTimer = setTimeout(() => { reconnTimer = null; connectWs(); }, wait);
        }
      };
      sock.onclose = onDrop;
      sock.onerror = () => { try { sock.close(); } catch (_) {} };
    } catch (e) {
      stats.errors++;
      onLog({ dir: 'error', op: 'ws-connect', err: String(e && e.message || e) });
    }
  }

  function start() {
    stopped = false;
    connectWs();
    if (!pollTimer) {
      pollTimer = setInterval(() => {
        pollLichenOnce().catch((e) => {
          stats.errors++;
          onLog({ dir: 'error', op: 'room-sync', err: String(e && e.message || e).slice(0, 160) });
        });
      }, pollMs);
    }
    if (!pingTimer) {
      pingTimer = setInterval(() => { sendWs({ type: 'ping' }); }, 25000);
    }
  }

  function stop() {
    stopped = true;
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    if (reconnTimer) { clearTimeout(reconnTimer); reconnTimer = null; }
    if (ws) { try { ws.close(); } catch (_) {} ws = null; wsOpen = false; }
  }

  return {
    start,
    stop,
    pollLichenOnce,
    handleWsPayload,
    drainPostQueue,
    get sinceSeq() { return sinceSeq; },
    get topic() { return topic; },
    get wsUrl() { return wsUrl; },
    get stats() { return Object.assign({}, stats, { seen: seen.size(), queued: postQueue.length }); },
  };
}

// ---- Human-Readable CLI Formatters & Main Entrypoint ----

function printUsage() {
  console.log(`host/lichen_net.mjs — Decentralized CES + Lichen Plane for SPELL/1

Usage:
  discover [--walks 2] [--steps 3] [--services <u1,u2>] [--archives <pub:name,...>]
           [--no-http] [--json] [--out <file>]

  archive publish <archive-name> <file.spell> [entry-path] [--announce <service-url>] [--json]
  archive ls      <pub|me> <name> [--json]
  archive verify  <pub|me> <name> [--json]
  archive get     <pub|me> <name> <path> [-o out] [--json]
  archive fund    <pub|me> <name> <amt> [--json]
  archive tithe   <pct> [--rehost|--no-rehost] [--json]

  wind new [--json]
  wind bridge <lichen:r1:...> [--ws wss://ces.pubcom.org/service/spell/ws]
              [--topic wind] [--poll-ms 2500] [--once] [--json]`);
}

function formatDiscoverText(idx) {
  const lines = [];
  const p = idx.peer || {};
  lines.push(`spell-discovery/1  peer=${p.short_id || 'offline'}${p.handle ? ' (@' + p.handle + ')' : ''}  rocks=${idx.counts.rocks}  peers=${idx.counts.peers}  archives=${idx.counts.archives}  spells=${idx.counts.spells}`);
  if (idx.rocks.length > 0) {
    lines.push('Rocks:');
    for (const r of idx.rocks.slice(0, 12)) {
      lines.push(`  ${r.endpoint}${r.rtt_ms !== undefined ? '  ' + r.rtt_ms + 'ms' : ''}${r.server_key ? '  key=' + r.server_key.slice(0, 12) : ''}`);
    }
  }
  if (idx.archives.length > 0) {
    lines.push('Lichen Archives:');
    for (const a of idx.archives.slice(0, 12)) {
      lines.push(`  ${a.head}  entries=${a.count}  verified=${a.verified === true ? 'ok' : (a.verified === false ? 'broken' : '?')}`);
    }
  }
  const winds = idx.peers.filter((x) => x.kind === 'wind');
  if (winds.length > 0) {
    lines.push('Wind Rooms:');
    for (const w of winds.slice(0, 8)) {
      lines.push(`  ${w.ref}${w.label ? '  (' + w.label + ')' : ''}`);
    }
  }
  if (idx.spells.length > 0) {
    lines.push('Spells (top 15):');
    for (const s of idx.spells.slice(0, 15)) {
      const nm = s.name || s.sha256.slice(0, 12);
      lines.push(`  /c/${s.sha256.slice(0, 12)}  ${nm}  sources=${s.sources.length}${s.title ? '  ' + s.title : ''}`);
    }
  }
  if (idx.warnings.length > 0) {
    lines.push(`Warnings (${idx.warnings.length}): ${idx.warnings.join('; ')}`);
  }
  return lines.join('\n');
}

export async function main(argv = process.argv.slice(2)) {
  const cmd = argv[0];
  const rest = argv.slice(1);
  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    printUsage();
    return 0;
  }

  if (cmd === 'discover') {
    const opts = { walks: 2, steps: 3 };
    let asJson = false;
    let outPath = '';
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === '-h' || a === '--help') { printUsage(); return 0; }
      else if (a === '--json') asJson = true;
      else if (a === '--no-http') opts.noHttp = true;
      else if (a === '--walks' && rest[i + 1]) opts.walks = Number(rest[++i]);
      else if (a === '--steps' && rest[i + 1]) opts.steps = Number(rest[++i]);
      else if (a === '--out' && rest[i + 1]) outPath = rest[++i];
      else if (a === '--services' && rest[i + 1]) opts.services = rest[++i].split(',').map((s) => s.trim()).filter(Boolean);
      else if (a === '--archives' && rest[i + 1]) opts.archives = rest[++i].split(',').map((s) => s.trim()).filter(Boolean);
      else if (a === '--timeout-ms' && rest[i + 1]) opts.timeoutMs = Number(rest[++i]);
      else throw new Error(`discover: unknown option '${a}'`);
    }
    const idx = await runDiscover(opts);
    if (outPath) {
      const abs = path.resolve(outPath);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      const tmp = `${abs}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
      fs.writeFileSync(tmp, JSON.stringify(idx, null, 2) + '\n', 'utf8');
      fs.renameSync(tmp, abs);
    }
    if (asJson) console.log(JSON.stringify(idx, null, 2));
    else console.log(formatDiscoverText(idx));
    return 0;
  }

  if (cmd === 'archive') {
    const sub = rest[0];
    if (!sub || sub === '-h' || sub === '--help') { printUsage(); return 0; }
    const asJson = rest.includes('--json');
    const res = await runArchive(sub, rest.slice(1), { asJson });
    if (res && Buffer.isBuffer(res.rawBytes)) {
      process.stdout.write(res.rawBytes);
    } else if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(JSON.stringify(res, null, 2));
    }
    return (res && res.ok === false) ? 1 : 0;
  }

  if (cmd === 'wind') {
    const sub = rest[0];
    if (!sub || sub === '-h' || sub === '--help') { printUsage(); return 0; }
    if (sub === 'new') {
      const asJson = rest.includes('--json');
      const res = await runWindNew();
      if (asJson) console.log(JSON.stringify(res, null, 2));
      else console.log(res.invite);
      return 0;
    }
    if (sub === 'bridge') {
      let invite = '';
      let wsUrl = DEFAULT_WS_BASE;
      let topic = DEFAULT_WIND_TOPIC;
      let pollMs = DEFAULT_POLL_MS;
      let once = false;
      let asJson = false;
      for (let i = 1; i < rest.length; i++) {
        const a = rest[i];
        if (a === '--json') asJson = true;
        else if (a === '--once') once = true;
        else if (a === '--ws' && rest[i + 1]) wsUrl = rest[++i];
        else if (a === '--topic' && rest[i + 1]) topic = rest[++i];
        else if (a === '--poll-ms' && rest[i + 1]) pollMs = Number(rest[++i]);
        else if (!a.startsWith('-') && !invite) invite = a;
        else throw new Error(`wind bridge: unknown option '${a}'`);
      }
      if (!invite) throw new Error('usage: wind bridge <lichen:r1:...> [--ws <url>] [--topic wind] [--poll-ms 2500]');
      const bridge = createWindBridge({
        invite,
        wsUrl,
        topic,
        pollMs,
        onLog(ev) {
          if (asJson) console.log(JSON.stringify(ev));
          else console.error(`[wind] ${ev.dir}${ev.event ? ':' + ev.event : ''}${ev.topic ? ' topic=' + ev.topic : ''}${ev.err ? ' err=' + ev.err : ''}`);
        },
      });
      if (once) {
        const r = await bridge.pollLichenOnce();
        if (asJson) console.log(JSON.stringify({ ok: r.ok, sinceSeq: bridge.sinceSeq, stats: bridge.stats }));
        return r.ok ? 0 : 1;
      }
      bridge.start();
      await new Promise((resolve) => {
        const done = () => { bridge.stop(); resolve(); };
        process.once('SIGINT', done);
        process.once('SIGTERM', done);
      });
      return 0;
    }
    throw new Error(`wind: unknown subcommand '${sub}' (expected new|bridge)`);
  }

  throw new Error(`lichen_net: unknown command '${cmd}' (try --help)`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then((code) => {
    if (code) process.exit(code);
  }).catch((err) => {
    console.error('[lichen_net]', err && err.message ? err.message : err);
    process.exit(1);
  });
}
