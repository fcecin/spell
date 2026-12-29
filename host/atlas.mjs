#!/usr/bin/env node
// ============================================================================
// host/atlas.mjs — Content-Indexed `spell-atlas/1` & `spell-pack/1` Engine
//
// Pure Node ES module + CLI (`./dev.sh atlas ...`).
// Implements ADR-001 & ADR-002:
//   - Deterministic `spell-pack/1` gzipped content-addressed bundles (`/c/<sha256>`)
//   - Content-indexed `spell-atlas/1` World Map DAG (keyed strictly by 64-hex
//     `sha256`, with forward `#!` / `#! sea` `parents`, reverse `used_by`
//     backlinks, requested OCap `pins`, byte sizes, and sourcing locations)
//   - Associative multi-atlas merging (local repo + GitHub Pages + CES `/sea`)
//   - Compact ~3.5 KiB pack index export for micro-tier `ces/spell_service.lua`
// ============================================================================

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

export const ATLAS_FORMAT = 'spell-atlas/1';
export const PACK_FORMAT = 'spell-pack/1';

// Canonical 43-file tongue & runtime pack mounted by `magic` and `ces/spell_service.lua`
export const MAGIC_PACK_ALLOWLIST = new Set([
  'alias.spell',
  'amber-crt.spell',
  'arcade.spell',
  'basic.spell',
  'bf.spell',
  'bf-wasm.spell',
  'biti.spell',
  'cloud-monitor.spell',
  'coral-room.spell',
  'crt-rt.spell',
  'crt.spell',
  'csv-sheet.spell',
  'c-kit.spell',
  'c-wasm.spell',
  'forms.spell',
  'forth.spell',
  'frame.spell',
  'halftone.spell',
  'interp.spell',
  'logo.spell',
  'loom.spell',
  'lua-wasm.spell',
  'machine05.spell',
  'magic-home.spell',
  'magic-room.spell',
  'md.spell',
  'mini-lua-aot.spell',
  'mini-lua.spell',
  'multi-board.spell',
  'prism.spell',
  'profile.spell',
  'rio.spell',
  'scheme-aot.spell',
  'scheme.spell',
  'scheme-spell0.spell',
  'sea.spell',
  'shard.spell',
  'spell0.spell',
  'tiny-c.spell',
  'tracker.spell',
  'wasm-jit.spell',
  'wiretap.spell',
  'xray.spell',
]);

const KNOWN_PINS = ['surface', 'crt', 'compute', 'chan', 'cas', 'store', 'net', 'clock', 'proc'];
const LAYER_NAMES = new Set([
  'alias.spell',
  'amber-crt.spell',
  'biti.spell',
  'frame.spell',
  'halftone.spell',
  'interp.spell',
  'loom.spell',
  'prism.spell',
  'profile.spell',
  'rio.spell',
  'sea.spell',
  'shard.spell',
  'wasm-jit.spell',
  'wiretap.spell',
]);
const TONGUE_NAMES = new Set([
  'arcade.spell',
  'basic.spell',
  'bf.spell',
  'bf-wasm.spell',
  'cloud-monitor.spell',
  'coral-room.spell',
  'crt-rt.spell',
  'crt.spell',
  'csv-sheet.spell',
  'c-kit.spell',
  'c-wasm.spell',
  'forms.spell',
  'forth.spell',
  'logo.spell',
  'lua-wasm.spell',
  'machine05.spell',
  'magic-room.spell',
  'md.spell',
  'mini-lua-aot.spell',
  'mini-lua.spell',
  'scheme-aot.spell',
  'scheme.spell',
  'scheme-spell0.spell',
  'spell0.spell',
  'tiny-c.spell',
  'tracker.spell',
  'xray.spell',
]);

export function sha256Bytes(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function sha256Text(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

export function isHex64(s) {
  return typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
}

function uniqSorted(arr) {
  return Array.from(new Set(arr.filter(Boolean))).sort();
}

function normName(n) {
  const s = String(n || '').trim();
  return s.endsWith('.spell') ? s : (s ? s + '.spell' : '');
}

// Backslash-aware tokenizer matching `prism.spell` `split-world-tokens` (O(N), ReDoS-free).
function splitWorldTokens(s) {
  const toks = [];
  let cur = '';
  let inq = false;
  let hadQ = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inq && ch === '\\' && i + 1 < s.length) {
      cur += s[i + 1];
      i++;
    } else if (ch === '"') {
      inq = !inq;
      hadQ = true;
    } else if (!inq && (ch === ' ' || ch === '\t')) {
      if (cur.length > 0 || hadQ) {
        toks.push(cur);
        cur = '';
        hadQ = false;
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0 || hadQ) toks.push(cur);
  return toks;
}

// Parse `#!` header stack, `#! sea` child refs, `#! loom`/`#! prism` refs, requested OCap pins, kind, and 1-line summary.
export function parseSpellMeta(source, opts = {}) {
  const src = String(source || '');
  const bytes = Buffer.byteLength(src, 'utf8');
  const sha256 = sha256Text(src);
  const name = opts.name ? String(opts.name) : '';
  const lines = src.split('\n');

  // 1. Consecutive `#!` header stack (SPELL/1 §3)
  const stack = [];
  const stackParams = [];
  let bodyStart = 0;
  for (let i = 0; i < lines.length && i < 16; i++) {
    const ln = lines[i].trim();
    if (!ln.startsWith('#!')) break;
    const rest = ln.slice(2).trim();
    if (rest) {
      const m = rest.match(/^(\S+)(?:\s+(.*))?$/);
      if (m) {
        stack.push(m[1]);
        stackParams.push((m[2] || '').trim());
      }
    }
    bodyStart = i + 1;
  }

  // 2. `#! sea` declarative window/alias child targets (ADR-002 DAG edges)
  const seaRefs = [];
  const hasSea = stack.some((r) => r === 'sea' || r === 'sea.spell');
  if (hasSea) {
    for (let i = bodyStart; i < lines.length; i++) {
      const t = lines[i].trim();
      if (!t || t.startsWith(';')) continue;
      if (t.startsWith('window ')) {
        const arr = t.indexOf('->');
        if (arr >= 0) {
          const tok = t.slice(arr + 2).trim().split(/\s+/)[0];
          if (tok) seaRefs.push(tok);
        }
      } else if (t.startsWith('alias ')) {
        const eq = t.indexOf('=');
        if (eq >= 0) {
          const tok = t.slice(eq + 1).trim().split(/\s+/)[0];
          if (tok) seaRefs.push(tok);
        }
      }
    }
  }

  // 2b. `#! loom`, `#! prism`, and `#! alias` multi-parent DAG edges (seams, tongues, wraps, bases)
  const loomRefs = [];
  const deniedPins = new Set();
  const localAliases = new Set();
  let explicitLoomRef = false;
  const head0 = stack[0] || '';
  const isLoom = head0 === 'loom' || head0 === 'loom.spell';
  const isPrism = head0 === 'prism' || head0 === 'prism.spell';
  const isAlias = head0 === 'alias' || head0 === 'alias.spell';
  if ((isLoom || isPrism) && stackParams[0]) {
    loomRefs.push(stackParams[0].split(/\s+/)[0]);
  }
  if (isLoom || isPrism || isAlias) {
    for (let i = bodyStart; i < lines.length; i++) {
      const t = lines[i].trim();
      if (t === '---') break;
      if (!t || t.startsWith(';') || t.startsWith('//') || t.startsWith('#')) continue;
      if (isLoom) {
        let m;
        if ((m = t.match(/^alias\s+(\S+)\s*=\s*(\S+)/))) {
          localAliases.add(m[1]);
          loomRefs.push(m[2]);
        } else if ((m = t.match(/^deny\s+(\S+)/))) {
          deniedPins.add(m[1]);
        } else if ((m = t.match(/^(?:tongue|wrap)\s*=\s*(\S+)/))) {
          if (!localAliases.has(m[1])) loomRefs.push(m[1]);
        } else if ((m = t.match(/^wrap\s+(\S+)/))) {
          if (m[1] !== '=' && !localAliases.has(m[1])) loomRefs.push(m[1]);
        } else if ((m = t.match(/^use\s+\S+\s*=\s*(\S+)/))) {
          if (!localAliases.has(m[1])) loomRefs.push(m[1]);
        }
      } else if (isPrism) {
        let m;
        if ((m = t.match(/^base\s*=\s*(\S+)/))) {
          loomRefs.push(m[1]);
        } else if ((m = t.match(/^loom\s*=\s*(\S+)/))) {
          explicitLoomRef = true;
          loomRefs.push(m[1]);
        } else if (t.startsWith('world ')) {
          const toks = splitWorldTokens(t.slice(6).trim());
          const worldAliases = new Set();
          for (let ti = 1; ti < toks.length; ti++) {
            const tk = toks[ti];
            const eq = tk.indexOf('=');
            if (eq <= 0) continue;
            const k = tk.slice(0, eq);
            const v = tk.slice(eq + 1).trim();
            if (k.startsWith('alias:') && v) {
              worldAliases.add(k.slice(6));
              loomRefs.push(v.split(/\s+/)[0]);
            }
          }
          for (let ti = 1; ti < toks.length; ti++) {
            const tk = toks[ti];
            const eq = tk.indexOf('=');
            if (eq <= 0) continue;
            const k = tk.slice(0, eq);
            const v = tk.slice(eq + 1).trim();
            if (!v || k === 'deny' || k === 'drop' || k.startsWith('set:') || k.startsWith('alias:')) continue;
            const firstTok = (k === 'tongue' || k === 'wrap') ? v.split(/\s+/)[0] : v;
            if (firstTok && !worldAliases.has(firstTok)) loomRefs.push(firstTok);
          }
        }
      } else if (isAlias) {
        const eq = t.indexOf('=');
        if (eq > 0) {
          const tok = t.slice(eq + 1).trim().split(/\s+/)[0];
          if (tok) loomRefs.push(tok);
        }
      }
    }
  }
  if (isPrism && !explicitLoomRef) loomRefs.push('loom');

  // 3. Requested OCap pins (O(N) line-bounded scan — zero ReDoS, skips comment lines)
  const pinSet = new Set();
  const nonCommentLines = [];
  for (let i = bodyStart; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith(';') || trimmed.startsWith('//')) continue;
    nonCommentLines.push(trimmed);
  }
  const codeText = nonCommentLines.join('\n');
  const pinWordRes = new Map(KNOWN_PINS.map((p) => [p, new RegExp(`\\b${p}\\b`)]));
  for (const p of KNOWN_PINS) {
    if (new RegExp(`(?:get\\s+pins\\s+"${p}"|\\bpin\\s+"${p}"|\\bmount\\s+${p}\\b)`).test(codeText)) {
      pinSet.add(p);
    }
  }
  for (const ln of nonCommentLines) {
    const wi = ln.indexOf('with ');
    if (wi >= 0 && (wi === 0 || /\s/.test(ln[wi - 1]))) {
      const tail = ln.slice(wi + 5);
      for (const p of KNOWN_PINS) {
        if (pinWordRes.get(p).test(tail)) pinSet.add(p);
      }
    }
  }
  const allHeads = [...stack, ...loomRefs].map((r) => String(r || '').replace(/\.spell$/, ''));
  if (allHeads.includes('c-kit') || allHeads.includes('c-wasm') || allHeads.includes('lua-wasm') || allHeads.includes('bf-wasm') || allHeads.includes('machine05')) {
    pinSet.add('compute');
    pinSet.add('surface');
  }
  if (allHeads.includes('machine05')) {
    pinSet.add('cas');
  }
  if (allHeads.includes('rio') || /\bwin_(?:spawn|portal|place)\b/.test(codeText)) {
    pinSet.add('proc');
    pinSet.add('surface');
    pinSet.add('compute');
  }
  if (allHeads.includes('coral-room')) {
    pinSet.add('surface');
    pinSet.add('chan');
  }
  if (/\b(?:chan_send|chan_recv)\b/.test(codeText)) pinSet.add('chan');
  if (/\b(?:store_get|store_put|store_del)\b/.test(codeText)) pinSet.add('store');
  if (/\b(?:net_get|net_post|net_poll)\b/.test(codeText)) pinSet.add('net');
  if (/\b(?:sys_boot|sys_boot_src)\b/.test(codeText)) pinSet.add('cas');
  for (const dp of deniedPins) pinSet.delete(dp);
  const pins = Array.from(pinSet).sort();

  // 4. Kind classification
  let kind = 'program';
  if (name === 'catalog.spell' || src.includes('\n@shelf ')) {
    kind = 'catalog';
  } else if (LAYER_NAMES.has(name)) {
    kind = 'layer';
  } else if (head0 === 'shard' || head0 === 'shard.spell') {
    kind = 'shard';
  } else if (TONGUE_NAMES.has(name) || stack.length === 0) {
    kind = 'tongue';
  }

  // 5. Terse 1-line summary (first informative comment line after `#!` headers, stripping separator bars)
  let summary = '';
  for (let i = bodyStart; i < Math.min(lines.length, bodyStart + 10); i++) {
    const raw = lines[i].trim();
    if (!raw) continue;
    const isComment = raw.startsWith(';') || raw.startsWith('//') || raw.startsWith('# ');
    if (!isComment) {
      if (raw.startsWith('#') && !raw.startsWith('#!')) {
        // Markdown heading
        summary = raw.replace(/^#+\s*/, '').trim();
        break;
      }
      continue;
    }
    let clean = raw.replace(/^(?:;+|\/\/+|#+)\s*/, '').trim();
    if (!clean || /^[=\-*_~]{4,}$/.test(clean)) continue;
    // Strip leading filename prefix like `spells/coral-room.spell — `
    clean = clean.replace(/^(?:spells\/)?[a-zA-Z0-9_.-]+\.spell\s*(?:—|--|-|:)\s*/, '').trim();
    if (clean.length > 0) {
      summary = clean.slice(0, 120);
      break;
    }
  }
  if (!summary) {
    summary = stack.length > 0 ? `#! ${stack.join(' -> ')}` : (name || 'SPELL/1 floor module');
  }

  return {
    sha256,
    bytes,
    kind,
    stack,
    sea_refs: uniqSorted(seaRefs),
    loom_refs: uniqSorted(loomRefs),
    pins,
    summary,
  };
}

// Build a deterministic, content-addressed `spell-pack/1` bundle (gzipped JSON).
export function buildPack(filesMap) {
  const keys = Object.keys(filesMap || {}).sort();
  const files = {};
  const hashes = {};
  for (const k of keys) {
    const txt = String(filesMap[k]);
    files[k] = txt;
    hashes[k] = sha256Text(txt);
  }
  const obj = {
    format: PACK_FORMAT,
    files,
    hashes,
  };
  const json = JSON.stringify(obj);
  // mtime: 0 ensures byte-identical gzip output for identical filesMap!
  const gzBuf = zlib.gzipSync(Buffer.from(json, 'utf8'), { level: 9, mtime: 0 });
  const sha256 = sha256Bytes(gzBuf);
  return {
    format: PACK_FORMAT,
    sha256,
    ref: '/c/' + sha256,
    bytes: gzBuf.length,
    raw_bytes: Buffer.byteLength(json, 'utf8'),
    count: keys.length,
    hashes,
    json,
    gzBuf,
    obj,
  };
}

// Parse plain or gzipped `spell-pack/1` bytes with optional SHA-256 verification.
export function unpackPackBytes(buf, expectedSha = '') {
  const u8 = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  const actualSha = sha256Bytes(u8);
  if (expectedSha && actualSha !== expectedSha) {
    throw new Error(`E_INTEGRITY: pack sha256 mismatch (expected ${expectedSha}, got ${actualSha})`);
  }
  const raw = (u8.length >= 2 && u8[0] === 0x1f && u8[1] === 0x8b)
    ? zlib.gunzipSync(u8)
    : u8;
  const obj = JSON.parse(raw.toString('utf8'));
  if (!obj || obj.format !== PACK_FORMAT || !obj.files || typeof obj.files !== 'object') {
    throw new Error(`E_BAD_PACK: expected ${PACK_FORMAT}`);
  }
  for (const [fn, txt] of Object.entries(obj.files)) {
    if (typeof txt !== 'string') throw new Error(`E_BAD_PACK: non-string entry '${fn}'`);
    if (obj.hashes && obj.hashes[fn]) {
      const fh = sha256Text(txt);
      if (fh !== obj.hashes[fn]) {
        throw new Error(`E_INTEGRITY: file '${fn}' hash mismatch inside pack`);
      }
    }
  }
  return { sha256: actualSha, ref: '/c/' + actualSha, bytes: u8.length, obj };
}

const KIND_PRECEDENCE = { tongue: 0, layer: 1, shard: 2, catalog: 3, program: 4 };

function nodeSourceRank(nd) {
  const srcs = Array.isArray(nd && nd.sources) ? nd.sources : [];
  if (srcs.some((s) => s.startsWith('pack:') || s.startsWith('gh:') || s.startsWith('gh-pages:'))) return 0;
  if (srcs.some((s) => s.startsWith('blob:'))) return 2;
  return 1;
}

function canonicalNodeOrder(nodes) {
  return Object.keys(nodes).sort((ha, hb) => {
    const a = nodes[ha];
    const b = nodes[hb];
    const ka = KIND_PRECEDENCE[a && a.kind] ?? 9;
    const kb = KIND_PRECEDENCE[b && b.kind] ?? 9;
    if (ka !== kb) return ka - kb;
    const sa = nodeSourceRank(a);
    const sb = nodeSourceRank(b);
    if (sa !== sb) return sa - sb;
    return ha.localeCompare(hb);
  });
}

function recomputeGraphLinks(nodes) {
  // Build canonical name -> sha256 lookup prioritizing pack tongues/layers over transient live room casts
  const nameToSha = new Map();
  for (const sha of canonicalNodeOrder(nodes)) {
    const nd = nodes[sha];
    for (const nm of (nd.names || [])) {
      if (!nameToSha.has(nm)) nameToSha.set(nm, sha);
      const bare = nm.endsWith('.spell') ? nm.slice(0, -6) : nm;
      if (bare && !nameToSha.has(bare)) nameToSha.set(bare, sha);
    }
  }

  // Resolve forward `parents` and clear reverse `used_by`
  const usedByMap = new Map();
  for (const sha of Object.keys(nodes)) usedByMap.set(sha, new Set());

  for (const sha of Object.keys(nodes).sort()) {
    const nd = nodes[sha];
    const rawRefs = [...(nd.stack || []), ...(nd.sea_refs || []), ...(nd.loom_refs || [])];
    const resolvedParents = [];
    const seenP = new Set();
    for (const ref of rawRefs) {
      let target = String(ref || '').trim();
      if (!target) continue;
      if (target.startsWith('/c/') && isHex64(target.slice(3))) {
        target = target.slice(3);
      } else if (!isHex64(target)) {
        const hit = nameToSha.get(target) || nameToSha.get(normName(target));
        if (hit) target = hit;
      }
      if (target !== sha && !seenP.has(target)) {
        seenP.add(target);
        resolvedParents.push(target);
        if (usedByMap.has(target)) usedByMap.get(target).add(sha);
      }
    }
    nd.parents = resolvedParents;
  }

  for (const sha of Object.keys(nodes).sort()) {
    nodes[sha].used_by = Array.from(usedByMap.get(sha)).sort();
  }

  // Propagate direct target pins into thin `#! prism` / `#! loom` wrappers whose own body has no code
  for (const sha of Object.keys(nodes).sort()) {
    const nd = nodes[sha];
    const h0 = (nd.stack && nd.stack[0]) || '';
    const isMetaWrap = h0 === 'prism' || h0 === 'prism.spell' || h0 === 'loom' || h0 === 'loom.spell';
    if (isMetaWrap && (!nd.pins || nd.pins.length === 0)) {
      const inherited = new Set();
      for (const p of (nd.parents || [])) {
        const pn = nodes[p];
        if (pn && pn.kind === 'program' && Array.isArray(pn.pins)) {
          for (const pin of pn.pins) inherited.add(pin);
        }
      }
      if (inherited.size > 0) nd.pins = Array.from(inherited).sort();
    }
  }
}

// Build a canonical `spell-atlas/1` JSON document from a `{ filename: source }` map.
export function buildAtlas({
  spells = {},
  packs = [],
  mirrors = [],
  sourcesByName = {},
  defaultSources = [],
  generatedAt = new Date().toISOString(),
} = {}) {
  const nodes = {};

  for (const fn of Object.keys(spells).sort()) {
    const src = String(spells[fn]);
    const meta = parseSpellMeta(src, { name: fn });
    const h = meta.sha256;
    const srcs = [
      ...defaultSources.map((s) => s.replace('{sha}', h).replace('{name}', fn)),
      ...(Array.isArray(sourcesByName[fn]) ? sourcesByName[fn] : []),
    ];
    if (!nodes[h]) {
      nodes[h] = {
        sha256: h,
        names: [fn],
        kind: meta.kind,
        bytes: meta.bytes,
        stack: meta.stack,
        sea_refs: meta.sea_refs,
        loom_refs: meta.loom_refs,
        parents: [],
        used_by: [],
        pins: meta.pins,
        summary: meta.summary,
        sources: uniqSorted(srcs),
      };
    } else {
      nodes[h].names = uniqSorted([...nodes[h].names, fn]);
      nodes[h].sources = uniqSorted([...nodes[h].sources, ...srcs]);
      if (meta.kind !== 'program' && nodes[h].kind === 'program') nodes[h].kind = meta.kind;
    }
  }

  recomputeGraphLinks(nodes);

  // Order keys deterministically
  const sortedNodes = {};
  for (const h of Object.keys(nodes).sort()) sortedNodes[h] = nodes[h];

  return {
    format: ATLAS_FORMAT,
    generated_at: generatedAt,
    packs: packs.map((p) => ({
      ref: p.ref || ('/c/' + p.sha256),
      sha256: p.sha256,
      name: p.name || 'default',
      bytes: Number(p.bytes) || 0,
      count: Number(p.count) || 0,
      sources: uniqSorted(p.sources || []),
    })),
    mirrors: mirrors.map((m) => ({
      kind: String(m.kind || 'http'),
      base: String(m.base || '').replace(/\/+$/, ''),
    })),
    nodes: sortedNodes,
  };
}

// Convert a live CES/local `/sea` JSON response into a mergeable `spell-atlas/1` fragment.
export function atlasFromSea(seaJson, sourceBase = '') {
  const base = String(sourceBase || '').replace(/\/+$/, '');
  const entries = Array.isArray(seaJson && seaJson.entries) ? seaJson.entries : [];
  const nodes = {};
  for (const e of entries) {
    const h = String(e.sha256 || '').replace(/^\/c\//, '');
    if (!isHex64(h)) continue;
    const nm = String(e.name || e.title || ('c-' + h.slice(0, 10) + '.spell'));
    const stack = Array.isArray(e.stack) ? e.stack.map(String) : [];
    const srcTag = base ? `blob:${base}/blob/${h}` : `blob:/blob/${h}`;
    const pinList = Array.isArray(e.pins) ? uniqSorted(e.pins.map(String)) : [];
    if (!nodes[h]) {
      nodes[h] = {
        sha256: h,
        names: [nm],
        kind: 'program',
        bytes: Number(e.bytes) || 0,
        stack,
        sea_refs: [],
        loom_refs: [],
        parents: [],
        used_by: [],
        pins: pinList,
        summary: e.title ? `${e.title} (room:${e.room || 'commons'})` : `#! ${stack.join(' -> ')}`,
        sources: [srcTag],
        room: e.room || 'commons',
        updated_ms: Number(e.updated_ms) || 0,
      };
    } else {
      nodes[h].names = uniqSorted([...nodes[h].names, nm]);
      nodes[h].pins = uniqSorted([...nodes[h].pins, ...pinList]);
      nodes[h].sources = uniqSorted([...nodes[h].sources, srcTag]);
    }
  }
  recomputeGraphLinks(nodes);
  return {
    format: ATLAS_FORMAT,
    generated_at: new Date().toISOString(),
    packs: [],
    mirrors: base ? [{ kind: 'ces-service', base }] : [],
    nodes,
  };
}

// Associative, commutative merge of N `spell-atlas/1` documents (keyed strictly by `sha256`).
export function mergeAtlases(...atlases) {
  const nodes = {};
  const packMap = new Map();
  const mirrorMap = new Map();

  for (const a of atlases) {
    if (!a || typeof a !== 'object') continue;
    for (const p of (a.packs || [])) {
      if (!isHex64(p.sha256)) continue;
      const cur = packMap.get(p.sha256);
      if (!cur) {
        packMap.set(p.sha256, {
          ref: '/c/' + p.sha256,
          sha256: p.sha256,
          name: p.name || 'pack',
          bytes: Number(p.bytes) || 0,
          count: Number(p.count) || 0,
          sources: uniqSorted(p.sources || []),
        });
      } else {
        cur.sources = uniqSorted([...cur.sources, ...(p.sources || [])]);
        if (!cur.bytes && p.bytes) cur.bytes = Number(p.bytes);
        if (!cur.count && p.count) cur.count = Number(p.count);
      }
    }
    for (const m of (a.mirrors || [])) {
      if (!m || !m.base) continue;
      const base = String(m.base).replace(/\/+$/, '');
      const key = `${m.kind || 'http'}|${base}`;
      if (!mirrorMap.has(key)) mirrorMap.set(key, { kind: String(m.kind || 'http'), base });
    }
    for (const [h, nd] of Object.entries(a.nodes || {})) {
      if (!isHex64(h) || !nd) continue;
      if (!nodes[h]) {
        nodes[h] = {
          sha256: h,
          names: uniqSorted(nd.names || []),
          kind: nd.kind || 'program',
          bytes: Number(nd.bytes) || 0,
          stack: Array.isArray(nd.stack) ? [...nd.stack] : [],
          sea_refs: Array.isArray(nd.sea_refs) ? [...nd.sea_refs] : [],
          loom_refs: Array.isArray(nd.loom_refs) ? [...nd.loom_refs] : [],
          parents: [],
          used_by: [],
          pins: uniqSorted(nd.pins || []),
          summary: String(nd.summary || ''),
          sources: uniqSorted(nd.sources || []),
        };
      } else {
        const cur = nodes[h];
        cur.names = uniqSorted([...cur.names, ...(nd.names || [])]);
        cur.pins = uniqSorted([...cur.pins, ...(nd.pins || [])]);
        cur.sources = uniqSorted([...cur.sources, ...(nd.sources || [])]);
        if ((!cur.stack || cur.stack.length === 0) && Array.isArray(nd.stack) && nd.stack.length > 0) {
          cur.stack = [...nd.stack];
        }
        cur.sea_refs = uniqSorted([...(cur.sea_refs || []), ...(nd.sea_refs || [])]);
        cur.loom_refs = uniqSorted([...(cur.loom_refs || []), ...(nd.loom_refs || [])]);
        if (!cur.bytes && nd.bytes) cur.bytes = Number(nd.bytes);
        if (cur.kind === 'program' && nd.kind && nd.kind !== 'program') cur.kind = nd.kind;
        if ((!cur.summary || cur.summary.startsWith('#!')) && nd.summary && !nd.summary.startsWith('#!')) {
          cur.summary = String(nd.summary);
        }
      }
    }
  }

  recomputeGraphLinks(nodes);
  const sortedNodes = {};
  for (const h of Object.keys(nodes).sort()) sortedNodes[h] = nodes[h];

  return {
    format: ATLAS_FORMAT,
    generated_at: new Date().toISOString(),
    packs: Array.from(packMap.values()).sort((a, b) => a.sha256.localeCompare(b.sha256)),
    mirrors: Array.from(mirrorMap.values()).sort((a, b) => a.base.localeCompare(b.base)),
    nodes: sortedNodes,
  };
}

// Resolve a 64-hex sha256, `/c/<sha256>`, hex prefix (>= 8 chars), or logical filename.
export function resolveAtlasRef(atlas, ref) {
  const nodes = (atlas && atlas.nodes) || {};
  const raw = String(ref || '').trim();
  if (!raw) return null;
  const cleanHex = raw.replace(/^\/c\//, '').replace(/^blob\//, '');
  if (isHex64(cleanHex) && nodes[cleanHex]) return nodes[cleanHex];
  if (/^[0-9a-f]{8,63}$/.test(cleanHex)) {
    const matches = Object.keys(nodes).filter((h) => h.startsWith(cleanHex));
    if (matches.length === 1) return nodes[matches[0]];
  }
  const withExt = normName(raw);
  for (const h of canonicalNodeOrder(nodes)) {
    const nd = nodes[h];
    if ((nd.names || []).some((n) => n === raw || n === withExt || n.replace(/\.spell$/, '') === raw)) {
      return nd;
    }
  }
  return null;
}

export function searchAtlas(atlas, { query = '', kind = '', parent = '', pin = '', limit = 30 } = {}) {
  const nodes = (atlas && atlas.nodes) || {};
  const q = String(query || '').trim().toLowerCase();
  const qTokens = q ? q.split(/\s+/).filter(Boolean) : [];
  const kFilter = String(kind || '').trim().toLowerCase();
  const pFilter = String(parent || '').trim().toLowerCase();
  const pinFilter = String(pin || '').trim().toLowerCase();
  const cap = Math.min(200, Math.max(1, Math.floor(Number(limit) || 30)));

  let parentSha = '';
  if (pFilter) {
    const pNode = resolveAtlasRef(atlas, pFilter);
    if (pNode) parentSha = pNode.sha256;
  }

  const scored = [];
  for (const nd of Object.values(nodes)) {
    if (kFilter && String(nd.kind || '').toLowerCase() !== kFilter) continue;
    if (pinFilter && !(nd.pins || []).some((x) => String(x).toLowerCase() === pinFilter)) continue;
    if (pFilter) {
      const hitParent = (parentSha && (nd.parents || []).includes(parentSha)) ||
        (nd.parents || []).some((x) => String(x).toLowerCase() === pFilter) ||
        (nd.stack || []).some((x) => String(x).toLowerCase() === pFilter || String(x).toLowerCase() === pFilter.replace(/\.spell$/, ''));
      if (!hitParent) continue;
    }

    let score = 10;
    if (qTokens.length > 0) {
      const hay = [
        nd.sha256,
        ...(nd.names || []),
        nd.kind || '',
        nd.summary || '',
        ...(nd.stack || []),
        ...(nd.pins || []),
        ...(nd.sources || []),
      ].join(' ').toLowerCase();

      if (!qTokens.every((t) => hay.includes(t))) continue;

      if (nd.sha256.startsWith(q) || (nd.names || []).some((n) => n.toLowerCase() === q || n.toLowerCase() === q + '.spell')) {
        score = 100;
      } else if ((nd.names || []).some((n) => n.toLowerCase().includes(q))) {
        score = 60;
      } else if ((nd.stack || []).some((s) => s.toLowerCase().includes(q))) {
        score = 40;
      } else {
        score = 20;
      }
    }
    scored.push({ score, nd });
  }

  const kindRank = { tongue: 0, layer: 1, shard: 2, program: 3, catalog: 4 };
  scored.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    const ka = kindRank[a.nd.kind] ?? 9;
    const kb = kindRank[b.nd.kind] ?? 9;
    if (ka !== kb) return ka - kb;
    return (a.nd.names[0] || a.nd.sha256).localeCompare(b.nd.names[0] || b.nd.sha256);
  });

  return {
    total: scored.length,
    results: scored.slice(0, cap).map(({ nd }) => ({
      sha256: nd.sha256,
      true_name: '/c/' + nd.sha256,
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

export function computeClosure(atlas, ref) {
  const root = resolveAtlasRef(atlas, ref);
  if (!root) return { ok: false, err: `E_NOT_FOUND: ${ref}` };
  const visited = new Set([root.sha256]);
  const ordered = [];
  const missing = [];
  const queue = [root];
  while (queue.length > 0) {
    const cur = queue.shift();
    ordered.push({
      sha256: cur.sha256,
      true_name: '/c/' + cur.sha256,
      names: cur.names,
      kind: cur.kind,
      bytes: cur.bytes,
    });
    for (const p of (cur.parents || [])) {
      const pNode = atlas.nodes[p] || resolveAtlasRef(atlas, p);
      if (!pNode) {
        if (!missing.includes(p)) missing.push(p);
      } else if (!visited.has(pNode.sha256)) {
        visited.add(pNode.sha256);
        queue.push(pNode);
      }
    }
  }
  return { ok: true, root: root.sha256, count: ordered.length, closure: ordered, missing };
}

export function inspectNode(atlas, ref) {
  const nd = resolveAtlasRef(atlas, ref);
  if (!nd) return { ok: false, err: `E_NOT_FOUND: ${ref}` };
  const summarize = (id) => {
    const t = atlas.nodes[id];
    return t
      ? { sha256: t.sha256, true_name: '/c/' + t.sha256, names: t.names, kind: t.kind, summary: t.summary }
      : { ref: id, unresolved: true };
  };
  const cl = computeClosure(atlas, nd.sha256);
  return {
    ok: true,
    node: { ...nd, true_name: '/c/' + nd.sha256 },
    parent_nodes: (nd.parents || []).map(summarize),
    used_by_nodes: (nd.used_by || []).map(summarize),
    closure: cl.ok ? cl.closure : [],
    missing_parents: cl.ok ? cl.missing : [],
  };
}

// Negative-space counterfactual analysis over a `spell-atlas/1` DAG:
// surfaces what DOESN'T exist yet between the occupied `/c/<sha256>` nodes.
export function computeCounterfactualGaps(atlas) {
  const nodes = (atlas && atlas.nodes) || {};
  const list = Object.values(nodes);
  const nameOf = (nd) => (nd.names && nd.names[0]) || ('/c/' + nd.sha256.slice(0, 12));
  const bareOf = (nd) => nameOf(nd).replace(/\.spell$/, '');

  const tongues = list.filter((n) => n.kind === 'tongue');
  const layers = list.filter((n) => n.kind === 'layer');
  const shards = list.filter((n) => n.kind === 'shard');
  const programs = list.filter((n) => n.kind === 'program');

  const orphanTongues = tongues
    .filter((t) => (t.used_by || []).length === 0)
    .map((t) => ({ name: nameOf(t), sha256: t.sha256, summary: t.summary }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const loomSha = (layers.find((l) => bareOf(l) === 'loom') || {}).sha256 || '';
  const prismSha = (layers.find((l) => bareOf(l) === 'prism') || {}).sha256 || '';
  const monoliths = programs
    .filter((p) => {
      if ((p.bytes || 0) < 2048) return false;
      const st = (p.stack || []).map((s) => String(s).replace(/\.spell$/, ''));
      if (st.includes('loom') || st.includes('prism')) return false;
      const ps = p.parents || [];
      if ((loomSha && ps.includes(loomSha)) || (prismSha && ps.includes(prismSha))) return false;
      return true;
    })
    .map((p) => ({ name: nameOf(p), sha256: p.sha256, bytes: p.bytes, stack: p.stack }))
    .sort((a, b) => b.bytes - a.bytes);

  const singleTonguePrograms = programs
    .filter((p) => (p.stack || []).length === 1 && (p.loom_refs || []).length === 0)
    .map((p) => ({ name: nameOf(p), sha256: p.sha256, tongue: p.stack[0] }))
    .sort((a, b) => a.name.localeCompare(b.name));

  // Uncrossed (layer x active tongue) combinations
  const probeLayers = ['amber-crt', 'halftone', 'wiretap', 'frame', 'profile', 'interp', 'loom', 'prism'];
  const probeTongues = ['c-kit', 'c-wasm', 'lua-wasm', 'md', 'coral-room', 'forth', 'tracker'];
  const existingLayerShas = new Map();
  const existingTongueShas = new Map();
  for (const l of layers) existingLayerShas.set(bareOf(l), l.sha256);
  for (const t of tongues) existingTongueShas.set(bareOf(t), t.sha256);

  const progClosures = new Map();
  for (const p of programs) {
    const cl = computeClosure(atlas, p.sha256);
    const s = new Set([...(p.parents || []), ...(p.stack || []), ...(p.loom_refs || [])]);
    if (cl.ok) {
      for (const nd of cl.closure) {
        s.add(nd.sha256);
        for (const nm of (nd.names || [])) s.add(nm.replace(/\.spell$/, ''));
      }
    }
    progClosures.set(p.sha256, s);
  }

  const unexploredCrossings = [];
  for (const lname of probeLayers) {
    const lsha = existingLayerShas.get(lname);
    if (!lsha) continue;
    for (const tname of probeTongues) {
      const tsha = existingTongueShas.get(tname);
      if (!tsha) continue;
      const hit = programs.some((p) => {
        const ps = progClosures.get(p.sha256);
        return (ps.has(lsha) || ps.has(lname)) && (ps.has(tsha) || ps.has(tname));
      });
      if (!hit) unexploredCrossings.push({ layer: lname, tongue: tname });
    }
  }

  // Meaningful OCap pin intersections with 0 resident programs
  const probePinSets = [
    ['chan', 'compute'],
    ['net', 'store'],
    ['cas', 'chan'],
    ['compute', 'proc'],
    ['chan', 'store', 'net'],
  ];
  const pinVoids = [];
  for (const req of probePinSets) {
    const count = programs.filter((p) => req.every((r) => (p.pins || []).includes(r))).length;
    if (count === 0) pinVoids.push(req);
  }

  return {
    format: 'spell-gaps/1',
    totals: {
      nodes: list.length,
      tongues: tongues.length,
      layers: layers.length,
      shards: shards.length,
      programs: programs.length,
    },
    orphan_tongues: orphanTongues,
    monoliths,
    single_tongue_programs: singleTonguePrograms,
    unexplored_crossings: unexploredCrossings,
    pin_voids: pinVoids,
  };
}

export function verifyAtlas(atlas, casLookup = null) {
  const errors = [];
  if (!atlas || atlas.format !== ATLAS_FORMAT) {
    errors.push(`bad format: expected ${ATLAS_FORMAT}`);
    return { ok: false, errors, node_count: 0 };
  }
  const nodes = atlas.nodes || {};
  for (const [h, nd] of Object.entries(nodes)) {
    if (!isHex64(h)) errors.push(`non-sha256 key: ${h}`);
    if (nd.sha256 !== h) errors.push(`sha256 field mismatch on ${h}`);
    for (const p of (nd.parents || [])) {
      if (nodes[p] && !(nodes[p].used_by || []).includes(h)) {
        errors.push(`missing reverse used_by edge ${p} <- ${h}`);
      }
    }
    for (const u of (nd.used_by || [])) {
      if (!nodes[u] || !(nodes[u].parents || []).includes(h)) {
        errors.push(`dangling reverse used_by edge ${h} <- ${u}`);
      }
    }
    if (typeof casLookup === 'function') {
      const raw = casLookup(h);
      if (typeof raw === 'string') {
        const actual = sha256Text(raw);
        if (actual !== h) errors.push(`E_INTEGRITY on ${h} (actual ${actual})`);
      }
    }
  }
  return { ok: errors.length === 0, errors, node_count: Object.keys(nodes).length };
}

// Export compact (< 8 KiB) pack index array for micro-tier `ces/spell_service.lua`.
export function exportCompactIndex(atlas) {
  const out = [];
  for (const nd of Object.values((atlas && atlas.nodes) || {})) {
    const row = {
      h: nd.sha256,
      n: (nd.names && nd.names[0]) || ('c-' + nd.sha256.slice(0, 10) + '.spell'),
      k: nd.kind || 'program',
      b: Number(nd.bytes) || 0,
      s: String(nd.summary || '').slice(0, 40),
    };
    if (Array.isArray(nd.stack) && nd.stack.length > 0) row.st = nd.stack;
    if (Array.isArray(nd.parents) && nd.parents.length > 0) row.p = nd.parents;
    if (Array.isArray(nd.pins) && nd.pins.length > 0) row.pins = nd.pins;
    out.push(row);
  }
  out.sort((a, b) => a.n.localeCompare(b.n));
  return out;
}

// Load all `.spell` files from `ext/spell/spells/` (optionally filtered).
export function loadSpellsDir(rootDir, { filter = null } = {}) {
  const dir = path.join(rootDir, 'ext', 'spell', 'spells');
  const spells = {};
  for (const f of fs.readdirSync(dir).sort()) {
    if (!f.endsWith('.spell')) continue;
    if (typeof filter === 'function' && !filter(f)) continue;
    spells[f] = fs.readFileSync(path.join(dir, f), 'utf8');
  }
  return spells;
}

// Build the canonical repository Atlas (all repo spells + magic pack metadata).
export function buildRepoAtlas(rootDir, opts = {}) {
  const allSpells = loadSpellsDir(rootDir);
  const magicSpells = {};
  for (const [k, v] of Object.entries(allSpells)) {
    if (MAGIC_PACK_ALLOWLIST.has(k)) magicSpells[k] = v;
  }
  const magicPack = buildPack(magicSpells);
  const fullPack = buildPack(allSpells);

  const sourcesByName = {};
  for (const fn of Object.keys(allSpells)) {
    const s = [`gh:fcecin/spell@main/ext/spell/spells/${fn}`, `pack:/c/${fullPack.sha256}`];
    if (MAGIC_PACK_ALLOWLIST.has(fn)) s.push(`pack:/c/${magicPack.sha256}`);
    sourcesByName[fn] = s;
  }

  const mirrors = opts.mirrors || [
    { kind: 'ces', base: 'https://ces.pubcom.org' },
    { kind: 'gh-pages', base: 'https://fcecin.github.io/spell' },
  ];

  const packs = [
    {
      name: 'magic',
      sha256: magicPack.sha256,
      ref: magicPack.ref,
      bytes: magicPack.bytes,
      count: magicPack.count,
      sources: [`ces:/c/${magicPack.sha256}`, `gh-pages:/c/${magicPack.sha256}`],
    },
    {
      name: 'all',
      sha256: fullPack.sha256,
      ref: fullPack.ref,
      bytes: fullPack.bytes,
      count: fullPack.count,
      sources: [`gh-pages:/c/${fullPack.sha256}`],
    },
  ];

  const atlas = buildAtlas({
    spells: allSpells,
    packs,
    mirrors,
    sourcesByName,
    defaultSources: ['gh-pages:/c/{sha}'],
    generatedAt: opts.generatedAt || new Date().toISOString(),
  });
  return { atlas, magicPack, fullPack, allSpells, magicSpells };
}

// ---- CLI (`./dev.sh atlas <cmd> ...`) ----
async function runCli(argv) {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const ROOT = path.dirname(__dirname);
  const cmd = argv[0] || 'help';
  const args = argv.slice(1);

  const getFlag = (flag, def = '') => {
    const idx = args.indexOf(flag);
    return (idx >= 0 && idx + 1 < args.length) ? args[idx + 1] : def;
  };
  const hasFlag = (flag) => args.includes(flag);

  const loadAtlasFromArg = () => {
    const file = getFlag('--file');
    if (file) return JSON.parse(fs.readFileSync(file, 'utf8'));
    return buildRepoAtlas(ROOT).atlas;
  };

  if (cmd === 'build') {
    const out = getFlag('--out');
    const { atlas, magicPack, fullPack } = buildRepoAtlas(ROOT);
    const txt = JSON.stringify(atlas, null, 2) + '\n';
    if (out) {
      fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
      fs.writeFileSync(out, txt, 'utf8');
      console.log(`Wrote ${ATLAS_FORMAT} -> ${out} (${Object.keys(atlas.nodes).length} nodes, magic pack ${magicPack.ref}, all pack ${fullPack.ref})`);
    } else {
      process.stdout.write(txt);
    }
    return;
  }

  if (cmd === 'search') {
    const atlas = loadAtlasFromArg();
    const query = args.filter((a, i) => !a.startsWith('--') && !(i > 0 && args[i - 1].startsWith('--'))).join(' ');
    const res = searchAtlas(atlas, {
      query,
      kind: getFlag('--kind'),
      parent: getFlag('--parent'),
      pin: getFlag('--pin'),
      limit: Number(getFlag('--limit', '30')),
    });
    if (hasFlag('--json')) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`spell-atlas/1: ${res.total} match(es)`);
      for (const r of res.results) {
        console.log(`  [${r.kind.padEnd(7)}] ${r.names[0].padEnd(28)} /c/${r.sha256.slice(0, 12)}  (${r.used_by_count} refs)  ${r.summary}`);
      }
    }
    return;
  }

  if (cmd === 'inspect') {
    const atlas = loadAtlasFromArg();
    const ref = args.find((a, i) => !a.startsWith('--') && !(i > 0 && args[i - 1].startsWith('--')));
    if (!ref) { console.error('Usage: ./dev.sh atlas inspect <name|sha256>'); process.exit(1); }
    const res = inspectNode(atlas, ref);
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }

  if (cmd === 'closure') {
    const atlas = loadAtlasFromArg();
    const ref = args.find((a, i) => !a.startsWith('--') && !(i > 0 && args[i - 1].startsWith('--')));
    if (!ref) { console.error('Usage: ./dev.sh atlas closure <name|sha256>'); process.exit(1); }
    const res = computeClosure(atlas, ref);
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exit(1);
    return;
  }

  if (cmd === 'gaps') {
    const atlas = loadAtlasFromArg();
    const g = computeCounterfactualGaps(atlas);
    if (hasFlag('--json')) {
      console.log(JSON.stringify(g, null, 2));
    } else {
      console.log(`spell-gaps/1 (negative space across ${g.totals.nodes} nodes: ${g.totals.tongues} tongues, ${g.totals.layers} layers, ${g.totals.shards} shards, ${g.totals.programs} programs)`);
      console.log(`  orphan tongues (${g.orphan_tongues.length}): ${g.orphan_tongues.map((x) => x.name).join(', ') || '(none)'}`);
      console.log(`  monoliths >=2KiB without loom seams (${g.monoliths.length}): ${g.monoliths.slice(0, 6).map((x) => `${x.name}(${x.bytes}B)`).join(', ') || '(none)'}`);
      console.log(`  single-tongue programs (${g.single_tongue_programs.length}): ${g.single_tongue_programs.slice(0, 6).map((x) => `${x.name}[${x.tongue}]`).join(', ') || '(none)'}`);
      console.log(`  unexplored layer x tongue crossings (${g.unexplored_crossings.length}): ${g.unexplored_crossings.slice(0, 8).map((x) => `${x.layer} x ${x.tongue}`).join(', ') || '(none)'}`);
      console.log(`  empty OCap pin intersections (${g.pin_voids.length}): ${g.pin_voids.map((x) => x.join('+')).join(', ') || '(none)'}`);
    }
    return;
  }

  if (cmd === 'verify') {
    const { atlas, allSpells } = buildRepoAtlas(ROOT);
    const target = getFlag('--file') ? JSON.parse(fs.readFileSync(getFlag('--file'), 'utf8')) : atlas;
    const bySha = new Map();
    for (const txt of Object.values(allSpells)) bySha.set(sha256Text(txt), txt);
    const v = verifyAtlas(target, (h) => bySha.get(h));
    console.log(JSON.stringify(v, null, 2));
    if (!v.ok) process.exit(1);
    return;
  }

  if (cmd === 'pack') {
    const onlyMagic = hasFlag('--magic');
    const out = getFlag('--out');
    const spells = loadSpellsDir(ROOT, onlyMagic ? { filter: (f) => MAGIC_PACK_ALLOWLIST.has(f) } : {});
    const p = buildPack(spells);
    if (out) {
      fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
      fs.writeFileSync(out, p.gzBuf);
    }
    console.log(JSON.stringify({ format: p.format, ref: p.ref, sha256: p.sha256, bytes: p.bytes, raw_bytes: p.raw_bytes, count: p.count, out: out || null }, null, 2));
    return;
  }

  if (cmd === 'merge') {
    const files = args.filter((a, i) => !a.startsWith('--') && !(i > 0 && args[i - 1].startsWith('--')));
    const out = getFlag('--out');
    const loaded = files.map((f) => {
      const obj = JSON.parse(fs.readFileSync(f, 'utf8'));
      return (obj && obj.format === ATLAS_FORMAT) ? obj : atlasFromSea(obj, f);
    });
    const merged = mergeAtlases(...loaded);
    const txt = JSON.stringify(merged, null, 2) + '\n';
    if (out) {
      fs.writeFileSync(out, txt, 'utf8');
      console.log(`Merged ${files.length} sources -> ${out} (${Object.keys(merged.nodes).length} nodes)`);
    } else {
      process.stdout.write(txt);
    }
    return;
  }

  console.log(`spell-atlas/1 CLI (./dev.sh atlas <cmd>)
  build   [--out atlas.json]                        Build content-indexed Atlas for ext/spell/spells/
  search  [query] [--kind K] [--parent P] [--pin X] Search nodes by name, hash, summary, parent, or pin
  inspect <name|sha256> [--file atlas.json]         Show node metadata, parents, reverse used_by & closure
  closure <name|sha256> [--file atlas.json]         Compute transitive /c/<sha256> dependency closure
  gaps    [--file atlas.json] [--json]              Inspect negative-space counterfactual gaps in the Atlas
  verify  [--file atlas.json]                       Verify DAG consistency & SHA-256 content integrity
  pack    [--magic] [--out pack.gz]                 Build deterministic spell-pack/1 gzipped bundle
  merge   <a.json> <b.json> ... [--out merged.json] Merge multiple Atlases and/or CES /sea JSON exports`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  runCli(process.argv.slice(2)).catch((e) => {
    console.error('atlas error:', e && e.message || e);
    process.exit(1);
  });
}
