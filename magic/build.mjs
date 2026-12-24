#!/usr/bin/env node
// magic/build.mjs — Builds `magic/index.html` (Zero-Chrome Living Glass)
//
// Powered by the shared 7-Pin SPELL/1 off-main-thread Web Worker host (`host/`):
//   - Hard `worker.terminate()` watchdog against runaway WASM/Shimu loops
//   - Strict CSP, zero XSS, binary-safe `/c/<sha256>` verification
//   - Explicit bundled tongue allowlist (zero Spike-1 showcase demos; includes
//     `multi-board.spell` & `cloud-monitor.spell` so `#! sea` recipes work out of the box)
//   - Closed-loop `POST /ack` reporting real manifestation telemetry to `serve.mjs`
//   - `?safe` escape hatch + `event: last_failed` anti-replay + `event: reset`

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildHostScriptTags,
  escScript,
  loadSpellPayload,
  locateShimuAssets,
} from '../host/build_lib.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);

const allowScratch = process.argv.includes('--allow-scratch');
const assets = locateShimuAssets(ROOT, { allowScratch });

// Explicit bundled tongue & cloud-primitive allowlist (zero demo showcase cartridges!)
const MAGIC_ALLOWLIST = new Set([
  'alias.spell',
  'amber-crt.spell',
  'arcade.spell',
  'basic.spell',
  'bf.spell',
  'bf-wasm.spell',
  'cloud-monitor.spell',
  'coral-room.spell',
  'crt-rt.spell',
  'crt.spell',
  'csv-sheet.spell',
  'c-wasm.spell',
  'forms.spell',
  'forth.spell',
  'interp.spell',
  'logo.spell',
  'lua-wasm.spell',
  'magic-home.spell',
  'magic-room.spell',
  'md.spell',
  'mini-lua-aot.spell',
  'mini-lua.spell',
  'multi-board.spell',
  'profile.spell',
  'scheme-aot.spell',
  'scheme.spell',
  'scheme-spell0.spell',
  'sea.spell',
  'spell0.spell',
  'tiny-c.spell',
  'tracker.spell',
  'wasm-jit.spell',
  'xray.spell',
]);

const payload = loadSpellPayload(ROOT, { filter: (f) => MAGIC_ALLOWLIST.has(f) });
const hostTags = buildHostScriptTags(ROOT, assets);

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval' blob:; worker-src blob:; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https://raw.githubusercontent.com https://fcecin.github.io https://ces.pubcom.org; base-uri 'none'; object-src 'none'; form-action 'none'">
<title>magic</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%2305070b'/%3E%3Ctext x='7' y='23' font-family='system-ui,sans-serif' font-size='19' fill='%237bf1a8'%3E%E2%9C%A6%3C/text%3E%3C/svg%3E">
<style>
  :root {
    --bg: #05070b;
    --line: rgba(255, 255, 255, 0.09);
    --text: #eef3fb;
    --muted: #7f8da6;
    --cyan: #67e8f9;
    --ok: #7bf1a8;
    --gold: #fde047;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", system-ui, sans-serif;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    width: 100%;
    height: 100%;
    background: #050504;
    color: var(--text);
    font-family: var(--sans);
    overflow: hidden;
    user-select: none;
  }

  .stage {
    position: relative;
    width: 100vw;
    height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 0;
  }

  .glass-shell {
    position: relative;
    width: min(100vw, calc(100vh * 1.6));
    height: min(100vh, calc(100vw / 1.6));
    background: #050504;
    border: 0;
    border-radius: 0;
    box-shadow: none;
    overflow: hidden;
    transition: filter 0.3s ease;
  }
  .glass-shell.bloom {
    filter: brightness(1.12);
  }
  .glass-shell.veil-dim { filter: brightness(0.42) saturate(0.85); }
  .glass-shell.hidden-for-cloud { display: none; }

  #crt-canvas {
    display: block;
    width: 100%;
    height: 100%;
    image-rendering: pixelated;
    outline: none;
    cursor: default;
  }

  .cloud-stage {
    display: none;
    width: min(940px, calc(100vw - 40px));
    max-height: calc(100vh - 32px);
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
    transition: filter 0.3s ease;
  }
  .cloud-stage.active { display: grid; }
  .cloud-stage.veil-dim { filter: brightness(0.45) saturate(0.85); }
  .cloud-tile {
    background: #070a11;
    border: 1px solid rgba(255, 255, 255, 0.11);
    border-radius: 14px;
    overflow: hidden;
    box-shadow: 0 20px 55px rgba(0, 0, 0, 0.65);
    display: flex;
    flex-direction: column;
  }
  .cloud-tile.span2 { grid-column: 1 / -1; max-width: 560px; width: 100%; justify-self: center; }
  .cloud-tile-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 11px;
    background: rgba(14, 19, 30, 0.94);
    border-bottom: 1px solid rgba(255, 255, 255, 0.07);
    font: 500 11px var(--mono);
    color: rgba(238, 243, 251, 0.88);
  }
  .cloud-tile-bar .tile-pins {
    margin-left: auto;
    padding: 2px 7px;
    border-radius: 999px;
    background: rgba(123, 241, 168, 0.1);
    border: 1px solid rgba(123, 241, 168, 0.3);
    color: var(--ok);
    font-size: 10px;
  }
  .cloud-tile canvas {
    display: block;
    width: 100%;
    height: auto;
    aspect-ratio: 640 / 400;
    image-rendering: pixelated;
    outline: none;
    cursor: crosshair;
  }

  .dock {
    position: fixed;
    right: 0;
    bottom: 0;
    z-index: 20;
    display: flex;
    align-items: center;
    gap: 2px;
    padding: 14px 16px 12px 24px;
    opacity: 0;
    transition: opacity 0.2s ease;
  }
  .dock:hover, .dock:focus-within, .dock.lit { opacity: 1; }
  .dock-btn {
    border: 1px solid rgba(223, 210, 181, 0.14);
    background: rgba(8, 8, 7, 0.86);
    color: rgba(223, 210, 181, 0.85);
    font: 500 11px/1 var(--mono);
    padding: 5px 9px;
    border-radius: 3px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    transition: background 0.15s, color 0.15s, border-color 0.15s;
  }
  .dock-btn:hover { background: rgba(28, 24, 18, 0.94); border-color: rgba(223, 210, 181, 0.35); color: #fff; }
  .dock-btn.on { background: rgba(216, 164, 92, 0.2); border-color: rgba(216, 164, 92, 0.5); color: #f6e7c8; }
  .dock-toast { font: 11px var(--mono); color: #e0b878; padding: 0 8px; display: none; }
  .dock-toast.show { display: inline; }

  .veil-backdrop {
    position: fixed;
    inset: 0;
    z-index: 30;
    display: none;
    align-items: center;
    justify-content: center;
    padding: 24px;
    background: rgba(4, 6, 10, 0.56);
    backdrop-filter: blur(14px);
  }
  .veil-backdrop.open { display: flex; }

  .veil-card {
    width: min(860px, 100%);
    max-height: min(82vh, 720px);
    background: rgba(12, 16, 25, 0.92);
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 20px;
    box-shadow: 0 32px 100px rgba(0, 0, 0, 0.8);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    user-select: text;
  }
  .veil-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    padding: 16px 20px 12px;
    border-bottom: 1px solid var(--line);
  }
  .veil-title { font-size: 17px; font-weight: 500; color: #fff; letter-spacing: 0.01em; }
  .veil-caption { width: 100%; font-size: 12.5px; color: var(--muted); margin-top: -4px; }
  .veil-badge {
    font: 11px var(--mono);
    padding: 3px 9px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(255, 255, 255, 0.1);
    color: var(--cyan);
  }
  .veil-badge.ok { color: var(--ok); border-color: rgba(123, 241, 168, 0.3); background: rgba(123, 241, 168, 0.08); }
  .veil-badge.hash { color: var(--gold); border-color: rgba(253, 224, 71, 0.25); background: rgba(253, 224, 71, 0.06); cursor: pointer; }
  .veil-spacer { flex: 1; }
  .veil-close {
    border: 1px solid rgba(255, 255, 255, 0.12);
    background: rgba(255, 255, 255, 0.05);
    color: var(--text);
    border-radius: 999px;
    padding: 5px 12px;
    font: 500 12px var(--sans);
    cursor: pointer;
  }
  .veil-close:hover { background: rgba(255, 255, 255, 0.14); }

  .veil-spine {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
    padding: 12px 20px;
    background: rgba(8, 11, 18, 0.65);
    border-bottom: 1px solid var(--line);
    font: 11.5px var(--mono);
  }
  .spine-node {
    padding: 4px 10px;
    border-radius: 999px;
    background: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(255, 255, 255, 0.1);
    color: #c7d5ea;
    cursor: pointer;
    transition: border-color 0.15s, background 0.15s, color 0.15s;
  }
  .spine-node:hover { border-color: var(--cyan); color: #fff; }
  .spine-node.active { background: rgba(103, 232, 249, 0.16); border-color: var(--cyan); color: #fff; }
  .spine-node.floor { background: rgba(123, 241, 168, 0.1); border-color: rgba(123, 241, 168, 0.28); color: var(--ok); cursor: default; }
  .spine-sep { color: rgba(255, 255, 255, 0.24); }

  .veil-parchment {
    flex: 1;
    margin: 0;
    padding: 16px 20px;
    overflow: auto;
    font: 12.5px/1.6 var(--mono);
    color: #dbe5f5;
    background: rgba(5, 7, 11, 0.72);
    white-space: pre;
    tab-size: 2;
  }
  .t-sh  { color: var(--cyan); font-weight: 700; }
  .t-com { color: #64748b; font-style: italic; }
  .t-str { color: #f6c478; }
  .t-num { color: #c4b5fd; }

  .veil-foot {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    padding: 10px 20px;
    border-top: 1px solid var(--line);
    font: 11px var(--mono);
    color: var(--muted);
  }

  .err-pill {
    position: fixed;
    left: 50%;
    bottom: 20px;
    transform: translateX(-50%);
    z-index: 25;
    display: none;
    max-width: min(680px, calc(100vw - 40px));
    padding: 8px 14px;
    border-radius: 10px;
    background: rgba(48, 16, 22, 0.94);
    border: 1px solid rgba(244, 63, 94, 0.55);
    color: #ffd0d8;
    font: 11.5px var(--mono);
    white-space: pre-wrap;
    cursor: pointer;
  }
</style>
</head>
<body>
<div class="stage">
  <div class="glass-shell" id="glass-shell">
    <canvas id="crt-canvas" width="640" height="400" tabindex="0" aria-label="Magic Glass" style="touch-action:none"></canvas>
  </div>
  <div class="cloud-stage" id="cloud-stage"></div>
</div>

<div class="dock" id="dock">
  <span class="dock-toast" id="dock-toast"></span>
  <button class="dock-btn" id="btn-veil" title="Inspect source (Alt+V)">source</button>
  <button class="dock-btn" id="btn-share" title="Copy shareable URL">link</button>
  <button class="dock-btn" id="btn-sound" title="Toggle audio">audio</button>
</div>

<div class="veil-backdrop" id="veil-backdrop">
  <div class="veil-card" id="veil-card">
    <div class="veil-head">
      <div class="veil-title" id="veil-title">magic</div>
      <span class="veil-badge ok" id="veil-perf">—</span>
      <span class="veil-badge hash" id="veil-hash" title="Click to copy #! /c/<sha256>">sha256: …</span>
      <div class="veil-spacer"></div>
      <button class="veil-close" id="btn-veil-close">Close</button>
      <div class="veil-caption" id="veil-caption"></div>
    </div>
    <div class="veil-spine" id="veil-spine"></div>
    <pre class="veil-parchment" id="veil-parchment"></pre>
    <div class="veil-foot" id="veil-foot"></div>
  </div>
</div>

<div class="err-pill" id="err-pill" title="Click to dismiss"></div>

<script type="application/json" id="magic-agent-manifest">{
  "name": "magic",
  "spec": "SPELL/1 (1.0-rc.1)",
  "pins": ["surface", "compute", "chan", "cas", "net", "clock", "proc"],
  "for_ai_agents": "Read AI.md (skip docs/philosophy/). Connect via native MCP or local HTTP cast to project 60 FPS .spell worlds live onto this Glass.",
  "repo": "https://github.com/fcecin/spell",
  "ai_manual": "https://raw.githubusercontent.com/fcecin/spell/main/AI.md",
  "mcp_command": "shimu --mcp magic/mcp.shimu",
  "local_glass_url": "http://127.0.0.1:4319/",
  "local_agent_discovery": "http://127.0.0.1:4319/agent.json",
  "local_http_cast": "POST http://127.0.0.1:4319/cast (Content-Type: application/json -> {source, name, title, caption})",
  "tools": ["cast", "list_tongues", "peek", "seal", "publish_ces", "open_room", "reset"],
  "fast_aot_tongues": ["c-wasm", "lua-wasm", "bf-wasm"],
  "self_optimizing_tongues": ["tiny-c", "mini-lua", "scheme", "bf"],
  "honest_scope": "Zero-custody client-side 60 FPS worlds, public /c/<sha256> CES commons, and same-browser cross-tab / Local Cloud channels. Not a custodial SaaS database."
}</script>

${hostTags}
<script>
(async function () {
  'use strict';
  const H = window.SpellHost;
  const PAYLOAD = ${escScript(payload)};
  const WASM_DEFLATE_B64 = ${JSON.stringify(assets.wasmDeflateB64)};

  const glassShell = document.getElementById('glass-shell');
  const cloudStage = document.getElementById('cloud-stage');
  const canvas = document.getElementById('crt-canvas');
  const dock = document.getElementById('dock');
  const dockToast = document.getElementById('dock-toast');
  const btnVeil = document.getElementById('btn-veil');
  const btnShare = document.getElementById('btn-share');
  const btnSound = document.getElementById('btn-sound');
  const veilBackdrop = document.getElementById('veil-backdrop');
  const veilTitle = document.getElementById('veil-title');
  const veilCaption = document.getElementById('veil-caption');
  const veilPerf = document.getElementById('veil-perf');
  const veilHash = document.getElementById('veil-hash');
  const veilSpine = document.getElementById('veil-spine');
  const veilParchment = document.getElementById('veil-parchment');
  const veilFoot = document.getElementById('veil-foot');
  const errPill = document.getElementById('err-pill');
  errPill.addEventListener('click', () => showErr(''));

  const params = new URLSearchParams(location.search);
  const safeMode = params.has('safe');
  const forceJs = params.get('rt') === 'js';
  const isLocalHost = (location.hostname === '127.0.0.1' || location.hostname === 'localhost') && location.protocol.startsWith('http');

  const coreSpells = Object.freeze(Object.assign({}, PAYLOAD.spells));
  let castOverlay = Object.create(null);
  const casMap = new Map();
  const hashToName = new Map();
  for (const [fn, txt] of Object.entries(coreSpells)) {
    const h = PAYLOAD.hashes[fn] || H.sha256Str(txt);
    casMap.set(h, txt);
    hashToName.set(h, fn);
  }

  let dirty = true;
  let paused = false;
  let hasTickLoop = false;
  let pendingMove = null;
  let curWorld = null;
  let lastWasmMeta = null;
  let veilOpen = false;
  let veilSelected = null;
  let lastFpsText = '—';
  let sseConnected = false;

  const host = await H.createHost({
    payload: PAYLOAD,
    wasmDeflateB64: WASM_DEFLATE_B64,
    forceJs,
    allowLayerOverride: false,
    canvas,
    crtFrameEl: glassShell,
    cloudStageEl: cloudStage,
    channelTopic: 'spell-magic-chan-v1',
    onCasPut(hash, txt) { casMap.set(hash, txt); },
    onWasmMeta(meta) { lastWasmMeta = meta; },
    onDirty() { dirty = true; },
  });

  function getSpellText(name) {
    if (Object.prototype.hasOwnProperty.call(coreSpells, name)) return coreSpells[name];
    if (Object.prototype.hasOwnProperty.call(castOverlay, name)) return castOverlay[name];
    return undefined;
  }

  function showErr(msg) {
    if (!msg) { errPill.style.display = 'none'; errPill.textContent = ''; return; }
    errPill.style.display = 'block';
    errPill.textContent = msg;
  }

  // ---- Binary-Safe CAS / Sea Prefetch ----
  const CAS_GATEWAYS = [
    ...(location.protocol.startsWith('http') ? [location.origin + '/'] : []),
    'https://fcecin.github.io/spell/',
    'https://ces.pubcom.org/',
  ];
  const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

  function isCoreSpellName(k) {
    const norm = k.endsWith('.spell') ? k : (k + '.spell');
    return Object.prototype.hasOwnProperty.call(coreSpells, k) ||
           Object.prototype.hasOwnProperty.call(coreSpells, norm);
  }

  async function fetchRef(ref, overlayMap) {
    const ov = overlayMap || castOverlay;
    const clean = String(ref || '').trim();
    if (Object.prototype.hasOwnProperty.call(coreSpells, clean)) return { name: clean, raw: coreSpells[clean] };
    if (Object.prototype.hasOwnProperty.call(ov, clean)) return { name: clean, raw: ov[clean] };
    if (Object.prototype.hasOwnProperty.call(coreSpells, clean + '.spell')) return { name: clean + '.spell', raw: coreSpells[clean + '.spell'] };
    if (Object.prototype.hasOwnProperty.call(ov, clean + '.spell')) return { name: clean + '.spell', raw: ov[clean + '.spell'] };
    if (/^\\/c\\/[0-9a-f]{64}$/.test(clean)) {
      const h = clean.slice(3);
      if (casMap.has(h)) return { name: hashToName.get(h) || ('c-' + h.slice(0,10) + '.spell'), raw: casMap.get(h) };
      for (const gw of CAS_GATEWAYS) {
        try {
          const url = gw.replace(/\\/$/, '') + '/c/' + h;
          const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
          if (!r.ok) continue;
          const actual = H.sha256U8(r.bytes);
          if (actual !== h) throw new Error('E_INTEGRITY: digest mismatch for ' + clean);
          const raw = dec.decode(r.bytes);
          const nm = 'c-' + h.slice(0, 10) + '.spell';
          casMap.set(h, raw);
          if (!hashToName.has(h)) hashToName.set(h, nm);
          if (!isCoreSpellName(nm)) ov[nm] = raw;
          return { name: nm, raw };
        } catch (e) { if (String(e).includes('E_INTEGRITY')) throw e; }
      }
    }
    if (clean.startsWith('gh:')) {
      const url = H.ghRefToUrl(clean);
      if (!url || !H.isAllowedNetUrl(url)) throw new Error('E_NET_DENIED: invalid gh: ref ' + clean);
      const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
      if (!r.ok) throw new Error('E_NOT_FOUND: ' + clean);
      const raw = dec.decode(r.bytes);
      const h = H.sha256U8(r.bytes);
      const nm = clean.split('/').pop() || ('gh-' + h.slice(0,8) + '.spell');
      casMap.set(h, raw);
      if (!isCoreSpellName(nm)) ov[nm] = raw;
      ov[clean] = raw;
      return { name: nm, raw };
    }
    throw new Error('E_NOT_FOUND: ' + clean);
  }

  async function warmChain(src, seen, neededCas, overlayMap) {
    const s = seen || new Set();
    let cur = src;
    for (let i = 0; i < 16; i++) {
      // Also prefetch #! sea window ... "title" -> /c/<64-hex>|gh:... child targets!
      for (const ln of String(cur).split('\\n')) {
        const t = ln.trim();
        if (!t.startsWith('window ')) continue;
        const q1 = t.indexOf('"');
        const q2 = q1 >= 0 ? t.indexOf('"', q1 + 1) : -1;
        const after = q2 >= 0 ? t.slice(q2 + 1) : t;
        const arr = after.indexOf('->');
        if (arr < 0) continue;
        const tok = after.slice(arr + 2).trim().split(/\\s+/)[0];
        if (tok && (/^\\/c\\/[0-9a-f]{64}$/.test(tok) || tok.startsWith('gh:')) && !s.has(tok)) {
          s.add(tok);
          const gotW = await fetchRef(tok, overlayMap);
          if (neededCas) neededCas[H.sha256Str(gotW.raw)] = gotW.raw;
          await warmChain(gotW.raw, s, neededCas, overlayMap);
        }
      }
      const r = H.extractShebangRef(cur);
      if (!r || s.has(r)) break;
      s.add(r);
      const nl = cur.indexOf('\\n');
      if (nl >= 0 && cur.slice(nl + 1).startsWith('#!')) await warmChain(cur.slice(nl + 1), s, neededCas, overlayMap);
      const got = await fetchRef(r, overlayMap);
      if (neededCas) neededCas[H.sha256Str(got.raw)] = got.raw;
      cur = got.raw;
    }
  }

  async function postAck(ackObj) {
    if (!isLocalHost || !ackObj.seq) return;
    try {
      await fetch('/ack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ackObj),
      });
    } catch (_) {}
  }

  let castGen = 0;

  async function manifestSpell(opts) {
    const myGen = ++castGen;
    showErr('');
    const wasRunning = Boolean(curWorld) && !paused;
    let bootStarted = false;
    paused = true;
    lastWasmMeta = null;
    const myOverlay = Object.create(null);
    const seq = Number(opts.seq) || 0;
    const t0 = performance.now();
    try {
      const src = String(opts.source || '');
      const name = String(opts.name || 'dream.spell');
      const title = String(opts.title || name.replace(/\\.spell$/, ''));
      const caption = String(opts.caption || '');
      const extras = opts.extra_spells || {};
      const neededCas = Object.create(null);
      for (const [ek, ev] of Object.entries(extras)) {
        const esrc = typeof ev === 'string' ? ev : String(ev && ev.source || '');
        if (esrc && !isCoreSpellName(ek)) {
          myOverlay[ek] = esrc;
          const eh = H.sha256Str(esrc);
          casMap.set(eh, esrc);
          neededCas[eh] = esrc;
        }
      }
      if (!isCoreSpellName(name)) myOverlay[name] = src;
      const h = H.sha256Str(src);
      casMap.set(h, src);
      neededCas[h] = src;
      await warmChain(src, null, neededCas, myOverlay);
      if (myGen !== castGen) return false;
      castOverlay = myOverlay;

      // Pass ONLY THIS cast's resolved CAS closure (never prior casts from earlier sessions!)
      bootStarted = true;
      const res = await host.boot(src, name, myOverlay, neededCas);
      if (myGen !== castGen) return false;
      const meta = res.meta || {};
      const bootErrors = Array.isArray(meta.errors) ? meta.errors.filter(Boolean) : [];
      if (bootErrors.length > 0) {
        throw new Error('E_BOOT_ERRORS: ' + bootErrors.join('; '));
      }
      hasTickLoop = Boolean(meta.tick);
      let tickMs = 0;
      // Verify first tick succeeds BEFORE acknowledging ok:true to MCP (catches tick hangs!)
      if (hasTickLoop) {
        const tt0 = performance.now();
        await host.step(true);
        tickMs = Math.round((performance.now() - tt0) * 10) / 10;
        if (myGen !== castGen) return false;
      }
      const bloomMs = Math.round((performance.now() - t0) * 10) / 10;
      curWorld = { seq, name, title, caption, source: src, trueName: h, publishedUrl: opts.published_url || '', meta };
      paused = false;
      lastFpsText = hasTickLoop
        ? ('measured ' + tickMs.toFixed(1) + ' ms/tick · bloom ' + bloomMs.toFixed(1) + ' ms')
        : ((meta.clocks || 'event-driven') + ' · bloom ' + bloomMs.toFixed(1) + ' ms');
      if (opts.pulse !== false) {
        glassShell.classList.add('bloom');
        setTimeout(() => glassShell.classList.remove('bloom'), 380);
      }
      if (veilOpen) renderVeil();
      canvas.focus();
      await postAck({
        seq,
        ok: true,
        err: '',
        bloom_ms: bloomMs,
        tick_ms: tickMs,
        fps: lastFpsText,
        lineage: meta.lineage || [],
        pins: meta.pins || [],
        wasm_bytes: lastWasmMeta ? lastWasmMeta.bytes : 0,
        runtime: host.runtime,
        isolated_worker: host.isolatedWorker,
      });
      return true;
    } catch (e) {
      if (myGen !== castGen) return false;
      // If pre-boot fetch/validation failed, keep the previous living world running!
      if (!bootStarted && wasRunning) paused = false;
      const emsg = String(e && e.message || e);
      showErr(emsg);
      await postAck({
        seq,
        ok: false,
        err: emsg,
        bloom_ms: Math.round((performance.now() - t0) * 10) / 10,
        runtime: host.runtime,
        isolated_worker: host.isolatedWorker,
      });
      return false;
    }
  }

  // ---- Safe Read-Only Veil (Tokenizes BEFORE Escaping — Zero Apostrophe Corruption M8!) ----
  function colorizeReadOnly(src) {
    return String(src).split('\\n').map((ln, idx) => {
      if (idx < 4 && ln.startsWith('#!')) return '<span class="t-sh">' + H.escHtml(ln) + '</span>';
      if (ln.trim().startsWith(';') || ln.trim().startsWith('//')) return '<span class="t-com">' + H.escHtml(ln) + '</span>';
      let out = '';
      const re = /"(?:\\\\.|[^"\\\\])*"|-?\\b\\d+\\b|[^"\\d-]+|./g;
      let m;
      while ((m = re.exec(ln)) !== null) {
        const tok = m[0];
        if (tok[0] === '"') out += '<span class="t-str">' + H.escHtml(tok) + '</span>';
        else if (/^-?\\d+$/.test(tok)) out += '<span class="t-num">' + H.escHtml(tok) + '</span>';
        else out += H.escHtml(tok);
      }
      return out;
    }).join('\\n');
  }

  function buildLayerStack(topName) {
    const chain = [];
    const seen = new Set();
    let cur = topName;
    while (cur && !seen.has(cur) && getSpellText(cur) !== undefined) {
      seen.add(cur);
      chain.unshift(cur);
      const src = getSpellText(cur);
      const nl = src.indexOf('\\n');
      if (nl >= 0) {
        const r2 = H.extractShebangRef(src.slice(nl + 1));
        const t2 = r2 ? (getSpellText(r2) !== undefined ? r2 : (getSpellText(r2 + '.spell') !== undefined ? r2 + '.spell' : null)) : null;
        if (t2 && !seen.has(t2)) { seen.add(t2); chain.unshift(t2); }
      }
      const r = H.extractShebangRef(src);
      cur = r ? (getSpellText(r) !== undefined ? r : (getSpellText(r + '.spell') !== undefined ? r + '.spell' : (r.startsWith('/c/') ? hashToName.get(r.slice(3)) : null))) : null;
    }
    return chain;
  }

  function renderVeil() {
    if (!curWorld) return;
    veilTitle.textContent = curWorld.title;
    veilCaption.textContent = curWorld.caption || '';
    veilHash.textContent = 'sha256: ' + curWorld.trueName.slice(0, 12) + '…';
    veilPerf.textContent = lastWasmMeta
      ? (lastFpsText + ' · ' + (lastWasmMeta.bytes / 1024).toFixed(1) + ' KiB .wasm')
      : lastFpsText;

    const stack = buildLayerStack(curWorld.name);
    if (!veilSelected || !stack.includes(veilSelected)) veilSelected = curWorld.name;

    veilSpine.textContent = '';
    const fl = document.createElement('span');
    fl.className = 'spine-node floor';
    fl.textContent = '[' + host.runtime + (host.isolatedWorker ? ' worker' : ' floor') + ']';
    veilSpine.appendChild(fl);
    for (const f of stack) {
      const sep = document.createElement('span');
      sep.className = 'spine-sep';
      sep.textContent = '›';
      veilSpine.appendChild(sep);
      const node = document.createElement('span');
      node.className = 'spine-node' + (f === veilSelected ? ' active' : '');
      node.dataset.layer = f;
      node.textContent = f;
      node.addEventListener('click', () => { veilSelected = f; renderVeil(); });
      veilSpine.appendChild(node);
    }

    const viewSrc = getSpellText(veilSelected) || curWorld.source;
    veilParchment.innerHTML = colorizeReadOnly(viewSrc);
    const pins = (curWorld.meta && curWorld.meta.pins) ? curWorld.meta.pins.join(', ') : 'sealed';
    veilFoot.textContent = 'Viewing ' + veilSelected + ' (' + viewSrc.length + ' B) · Pins: [' + pins + '] · Esc to close';
  }

  function setVeil(open) {
    if (open && !curWorld) return;
    veilOpen = open;
    veilBackdrop.classList.toggle('open', open);
    glassShell.classList.toggle('veil-dim', open);
    cloudStage.classList.toggle('veil-dim', open);
    btnVeil.classList.toggle('on', open);
    dock.classList.toggle('lit', open);
    if (open) { veilSelected = curWorld.name; renderVeil(); }
    else canvas.focus();
  }

  function flashToast(msg) {
    dockToast.textContent = msg;
    dockToast.classList.add('show');
    dock.classList.add('lit');
    setTimeout(() => { dockToast.classList.remove('show'); if (!veilOpen) dock.classList.remove('lit'); }, 1800);
  }

  btnVeil.addEventListener('click', () => setVeil(!veilOpen));
  document.getElementById('btn-veil-close').addEventListener('click', () => setVeil(false));
  veilBackdrop.addEventListener('click', (e) => { if (e.target === veilBackdrop) setVeil(false); });
  veilHash.addEventListener('click', () => {
    if (!curWorld) return;
    navigator.clipboard?.writeText('#! /c/' + curWorld.trueName).catch(() => {});
    flashToast('Copied #! /c/' + curWorld.trueName.slice(0, 8) + '…');
  });
  btnShare.addEventListener('click', async () => {
    if (!curWorld) return;
    let url = curWorld.publishedUrl;
    if (!url) {
      const tok = await H.compressSpell(curWorld.source);
      const base = isLocalHost
        ? 'https://fcecin.github.io/spell/magic/'
        : (location.origin + location.pathname);
      url = base + '#play=' + tok;
      if (!isLocalHost) history.replaceState(null, '', '#play=' + tok);
      navigator.clipboard?.writeText(url).catch(() => {});
      const hasExtras = Object.keys(castOverlay).some((k) => k !== curWorld.name);
      flashToast((hasExtras ? 'Link copied (root only, ' : 'Link copied (') + ('#play=' + tok).length + ' B)');
    } else {
      navigator.clipboard?.writeText(url).catch(() => {});
      flashToast('Public CES link copied');
    }
  });
  btnSound.addEventListener('click', () => {
    const on = host.audio.setEnabled(!host.audio.isEnabled());
    btnSound.textContent = on ? 'audio' : 'muted';
    flashToast(on ? 'Audio on' : 'Muted');
  });

  function bootHomeSpell() {
    if (coreSpells['magic-home.spell']) {
      return manifestSpell({
        name: 'magic-home.spell',
        title: 'magic',
        caption: '',
        source: coreSpells['magic-home.spell'],
        pulse: false,
      });
    }
    return Promise.resolve(false);
  }

  function handleRuntimeError(e) {
    paused = true;
    const emsg = String(e && e.message || e);
    showErr(emsg);
    if (curWorld && curWorld.seq) {
      postAck({ seq: curWorld.seq, ok: false, err: emsg, runtime: host.runtime, isolated_worker: host.isolatedWorker });
    }
  }

  // ---- Input Routing (Gated on !paused and Wired to handleRuntimeError — M2 & M4!) ----
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && veilOpen) { e.preventDefault(); setVeil(false); }
    else if (e.altKey && (e.key === 'v' || e.key === 'V')) { e.preventDefault(); setVeil(!veilOpen); }
  });
  function sendKey(act, e) {
    if (paused || veilOpen || !curWorld) return;
    const k = H.normKey(e);
    if (['space','left','right','up','down','tab','backspace','home'].includes(k)) e.preventDefault();
    const txt = (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) ? e.key : '';
    host.sendKey(k, act, txt).then(() => { dirty = true; }).catch(handleRuntimeError);
  }
  canvas.addEventListener('keydown', (e) => sendKey('down', e));
  canvas.addEventListener('keyup', (e) => sendKey('up', e));
  function canvasPos(e) {
    const r = canvas.getBoundingClientRect();
    return [Math.floor((e.clientX - r.left) * canvas.width / r.width), Math.floor((e.clientY - r.top) * canvas.height / r.height)];
  }
  canvas.addEventListener('pointerdown', (e) => {
    if (paused || veilOpen || !curWorld) return;
    canvas.focus();
    const [x, y] = canvasPos(e);
    host.sendMouse('down', e.button===0?1:(e.button===1?2:3), x, y).then(() => { dirty = true; }).catch(handleRuntimeError);
  });
  canvas.addEventListener('pointerup', (e) => {
    if (paused || veilOpen || !curWorld) return;
    const [x, y] = canvasPos(e);
    host.sendMouse('up', e.button===0?1:(e.button===1?2:3), x, y).then(() => { dirty = true; }).catch(handleRuntimeError);
  });
  canvas.addEventListener('pointermove', (e) => { if (!paused && !veilOpen && curWorld) pendingMove = canvasPos(e); });

  // ---- Boot from URL Hash OR Silent Phosphor Horizon (?safe skips SSE replay!) ----
  let lastCastKey = '';
  let bootedInitial = false;
  let initialErr = '';
  const hash = location.hash || '';
  if (!safeMode && hash.startsWith('#play=')) {
    try {
      const decSrc = await H.decompressSpell(hash.slice(6));
      bootedInitial = await manifestSpell({ name: 'shared.spell', title: 'Shared Spell', source: decSrc });
    } catch (e) { initialErr = String(e && e.message || e); }
  } else if (!safeMode && hash.startsWith('#c=')) {
    try {
      const got = await fetchRef('/c/' + decodeURIComponent(hash.slice(3)).replace(/^\\/c\\//, ''));
      bootedInitial = await manifestSpell({ name: got.name, title: got.name, source: got.raw });
    } catch (e) { initialErr = String(e && e.message || e); }
  } else if (!safeMode && hash.startsWith('#gh=')) {
    try {
      const got = await fetchRef('gh:' + decodeURIComponent(hash.slice(4)));
      bootedInitial = await manifestSpell({ name: got.name, title: got.name, source: got.raw });
    } catch (e) { initialErr = String(e && e.message || e); }
  }
  if (!bootedInitial) {
    await bootHomeSpell();
    if (initialErr) showErr(initialErr);
  }

  // Keep /events connected even in ?safe mode (?safe=1 skips ONLY initial replay
  // of stale current.json so subsequent fresh casts still manifest live!)
  if (isLocalHost && typeof EventSource !== 'undefined') {
    const es = new EventSource(safeMode ? '/events?safe=1' : '/events');
    es.onopen = () => { sseConnected = true; };
    es.addEventListener('cast', async (ev) => {
      try {
        const data = JSON.parse(ev.data);
        const key = String(data.seq) + ':' + String(data.true_name || '') + ':' + String(data.published_url || '');
        if (data && data.source && key !== lastCastKey) {
          lastCastKey = key;
          await manifestSpell(data);
        }
      } catch (_) {}
    });
    es.addEventListener('last_failed', (ev) => {
      try {
        const d = JSON.parse(ev.data);
        showErr('Skipped crashing cast #' + d.seq + ' (' + d.name + '): ' + d.err + ' — click to dismiss');
      } catch (_) {}
    });
    es.addEventListener('reset', async () => {
      lastCastKey = '';
      await bootHomeSpell();
    });
    es.onerror = () => { sseConnected = false; };
  }

  // ---- Fixed-Timestep 60 Hz Loop (Watchdog-Protected!) ----
  H.createFixedLoop({
    fps: 60,
    isActive: () => !paused && Boolean(curWorld),
    hasTickLoop: () => hasTickLoop,
    getStepMs: () => (curWorld && curWorld.meta && curWorld.meta.fps >= 60) ? (1000 / 60) : (1000 / 30),
    isDirty: () => dirty || Boolean(pendingMove),
    async onStep(doTick) {
      if (pendingMove) {
        const [mx, my] = pendingMove; pendingMove = null;
        await host.sendMouse('move', 0, mx, my);
      }
      dirty = false;
      await host.step(doTick);
    },
    onFps(fps, avgMs) {
      lastFpsText = fps + ' FPS · ' + avgMs.toFixed(1) + ' ms';
      if (veilOpen) veilPerf.textContent = lastWasmMeta
        ? (lastFpsText + ' · ' + (lastWasmMeta.bytes / 1024).toFixed(1) + ' KiB .wasm')
        : lastFpsText;
    },
    onIdleStep(dt) {
      if (curWorld) lastFpsText = (curWorld.meta.clocks || 'live') + ' · ' + dt.toFixed(1) + ' ms';
    },
    onError: handleRuntimeError,
  });

  window.__MAGIC__ = {
    get runtime() { return host.runtime; },
    get isolatedWorker() { return host.isolatedWorker; },
    manifestSpell,
    bootHomeSpell,
    setVeil,
    getWorld: () => curWorld,
    isSseConnected: () => sseConnected,
    cloudSurfaces: host.cloudSurfaces,
    ready: true,
  };
})();
</script>
</body>
</html>
`;

const outPath = path.join(__dirname, 'index.html');
fs.writeFileSync(outPath, html, 'utf8');
const kib = (Buffer.byteLength(html, 'utf8') / 1024).toFixed(1);
console.log(`Built ${outPath} (${kib} KiB raw, ${Object.keys(payload.spells).length} embedded DNA spells, wasm32=${assets.hasWasm ? 'on' : 'off'})`);
