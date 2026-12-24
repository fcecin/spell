#!/usr/bin/env node
// web/build.mjs — Generates zero-server `web/index.html` ("spell — Sea Browser & Layer-IDE")
// AND optional GitHub Pages static Sea mirror (`--pages <dir>`).
//
// Powered by the shared 7-Pin SPELL/1 off-main-thread Web Worker host (`host/`):
//   - Hard `worker.terminate()` watchdog against runaway WASM/Shimu loops
//   - Strict CSP, zero XSS (`escHtml` escaping all 5 chars + sanitized VFS names)
//   - Zero BYOK Conjure drawer or `localStorage` API keys (MCP is the sole AI path)
//   - Binary-safe `/c/<sha256>` verification, debounced typing hash (zero CAS leak),
//     zero per-frame `renderVfsTree()` storm, fixed-timestep 60 Hz accumulator

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildHostScriptTags,
  escScript,
  loadSpellPayload,
  locateShimuAssets,
  sha256Hex,
} from '../host/build_lib.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);

let pagesDir = null;
let allowScratch = false;
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--pages' && argv[i + 1]) {
    pagesDir = path.resolve(argv[i + 1]);
    i++;
  } else if (argv[i] === '--allow-scratch') {
    allowScratch = true;
  }
}

const assets = locateShimuAssets(ROOT, { allowScratch });
const payload = loadSpellPayload(ROOT);
const spells = payload.spells;
const hostTags = buildHostScriptTags(ROOT, assets);

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval' blob:; worker-src blob:; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https:; base-uri 'none'; object-src 'none'; form-action 'none'">
<title>spell — Sea Browser &amp; Layer-IDE (SPELL/1 · 640×400)</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%230e1118'/%3E%3Ctext x='4' y='23' font-family='monospace' font-weight='bold' font-size='18' fill='%23e05a2b'%3E%23!%3C/text%3E%3C/svg%3E">
<style>
  :root {
    --bg: #0e1118;
    --panel: #141822;
    --border: #272f42;
    --text: #e6ecf5;
    --muted: #8492a8;
    --accent: #e05a2b;
    --cyan: #5ce1e6;
    --ok: #7bf1a8;
    --gold: #ffe066;
    --pink: #ff6b9d;
    --purple: #b794f4;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font: 13px/1.45 system-ui, -apple-system, sans-serif;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
    padding: 7px 12px;
    background: #121620;
    border-bottom: 1px solid var(--border);
  }
  .brand { font: 700 14.5px/1 var(--mono); color: #fff; letter-spacing: 0.04em; margin-right: 4px; }
  .brand span { color: var(--accent); }
  .pill {
    font: 11px var(--mono);
    padding: 4px 8px;
    border-radius: 6px;
    background: #1d2333;
    color: var(--cyan);
    border: 1px solid var(--border);
  }
  .pill.wasm { color: var(--ok); border-color: #2c5a41; background: #12251c; }
  .pill.hash { color: var(--gold); border-color: #4a4024; background: #1c1910; cursor: pointer; }
  .pill.hash:hover { border-color: var(--gold); color: #fff; }
  button {
    font: 600 11.5px/1 system-ui, sans-serif;
    padding: 6px 10px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: #202737;
    color: var(--text);
    cursor: pointer;
  }
  button:hover { border-color: #4f5e7d; background: #293247; }
  button.primary { background: var(--accent); border-color: #f07b51; color: #fff; }
  button.primary:hover { background: #ec6636; }
  button.active { border-color: var(--cyan); color: #fff; background: #1c3342; }
  button.graph-btn { border-color: #6b46c1; color: #e9d8fd; background: #23193b; }
  button.graph-btn:hover { background: #312352; border-color: var(--purple); }
  button.tiny { padding: 3px 7px; font: 600 11px var(--mono); }
  .spacer { flex: 1; }

  .sea-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    padding: 6px 12px;
    background: #10141e;
    border-bottom: 1px solid var(--border);
    font: 11.5px var(--mono);
  }
  .drv-chip {
    padding: 2px 7px;
    border-radius: 4px;
    border: 1px solid #2b4a42;
    background: #122220;
    color: var(--ok);
    cursor: pointer;
    user-select: none;
    font: 600 10.5px var(--mono);
  }
  .drv-chip.off { border-color: #2b3242; background: #161a24; color: #5b667d; text-decoration: line-through; }
  .sea-input {
    flex: 1;
    min-width: 240px;
    background: #0a0d14;
    color: #e6eefc;
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 4px 8px;
    font: 11.5px var(--mono);
    outline: none;
  }
  .sea-input:focus { border-color: var(--cyan); }
  body.veil-dropped .sea-bar { display: none !important; }

  main {
    flex: 1;
    display: grid;
    grid-template-columns: minmax(420px, 1fr) 666px;
    gap: 12px;
    padding: 12px;
    align-items: start;
    max-width: 1640px;
    width: 100%;
    margin: 0 auto;
  }
  body.veil-dropped main { grid-template-columns: 1fr; justify-items: center; }
  body.veil-dropped .ide-shell { display: none; }

  .ide-shell {
    display: grid;
    grid-template-columns: 218px 1fr;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    min-width: 0;
  }
  .vfs-sidebar {
    background: #11151e;
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    max-height: 670px;
    overflow-y: auto;
  }
  .vfs-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 9px;
    border-bottom: 1px solid var(--border);
    font: 700 10.5px var(--mono);
    color: var(--muted);
    letter-spacing: 0.06em;
  }
  .vfs-group {
    padding: 8px 9px 4px;
    font: 700 10px var(--mono);
    color: #677691;
    letter-spacing: 0.07em;
    text-transform: uppercase;
  }
  .vfs-item {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 9px;
    cursor: pointer;
    font: 11.5px/1.25 var(--mono);
    color: #c7d2e4;
    border-left: 2px solid transparent;
    user-select: none;
  }
  .vfs-item:hover { background: #192030; color: #fff; }
  .vfs-item.viewing { background: #1d283c; color: #fff; border-left-color: var(--cyan); }
  .vfs-item .dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; background: transparent; }
  .vfs-item.running .dot { background: var(--ok); box-shadow: 0 0 6px var(--ok); }
  .vfs-item .tag { margin-left: auto; font-size: 9.5px; color: var(--muted); white-space: nowrap; flex-shrink: 0; }
  .vfs-item .fname { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .ide-main { display: flex; flex-direction: column; min-width: 0; }
  .tower-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 5px;
    padding: 6px 10px;
    background: #151a26;
    border-bottom: 1px solid var(--border);
    font: 11.5px var(--mono);
  }
  .tower-node {
    padding: 2px 7px;
    border-radius: 4px;
    background: #1e2536;
    color: #b7c5dc;
    cursor: pointer;
    border: 1px solid transparent;
  }
  .tower-node:hover { border-color: var(--cyan); color: #fff; }
  .tower-node.ribosome { background: #14261e; color: var(--ok); cursor: default; }
  .tower-node.current { background: #203749; color: #fff; border-color: var(--cyan); }
  .tower-sep { color: #54617a; }

  .shebang-bar {
    display: none;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    padding: 5px 10px;
    background: #131c29;
    border-bottom: 1px solid var(--border);
    font: 11.5px var(--mono);
    color: #a9c5e0;
  }
  .shebang-bar.visible { display: flex; }
  .shebang-link { color: var(--cyan); text-decoration: underline; cursor: pointer; font-weight: 700; }
  .shebang-link:hover { color: #fff; }

  .peek-drawer {
    display: none;
    background: #0a0e16;
    border-bottom: 1px solid var(--cyan);
    max-height: 185px;
    overflow: auto;
    padding: 8px 10px;
    font: 11.5px/1.4 var(--mono);
    color: #c5d4ea;
    white-space: pre;
  }
  .peek-drawer.open { display: block; }
  .peek-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 5px;
    padding-bottom: 4px;
    border-bottom: 1px solid #202a3d;
    font-family: var(--mono);
    color: var(--gold);
  }

  .code-wrap {
    position: relative;
    display: grid;
    grid-template-columns: 38px 1fr;
    height: 395px;
    background: #0a0d14;
    overflow: hidden;
  }
  .code-wrap.hidden { display: none; }
  .graph-wrap {
    display: none;
    flex-direction: column;
    height: 395px;
    background: radial-gradient(circle at 25% 50%, #111b2e 0%, #090c14 75%);
    overflow: auto;
    position: relative;
  }
  .graph-wrap.open { display: flex; }
  .graph-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    padding: 6px 10px;
    background: rgba(16, 20, 30, 0.92);
    border-bottom: 1px solid var(--border);
    font: 11px var(--mono);
    color: var(--gold);
  }
  #sea-graph-svg { width: 100%; min-height: 358px; display: block; user-select: none; }
  .g-node { cursor: pointer; }
  .g-node rect { transition: stroke 0.12s, fill 0.12s; }
  .g-node:hover rect { stroke: #ffffff !important; stroke-width: 2; }
  .gutter {
    background: #0e121b;
    border-right: 1px solid #1e2433;
    color: #55627a;
    font: 12.5px/1.55 var(--mono);
    padding: 10px 6px 10px 0;
    text-align: right;
    white-space: pre;
    overflow: hidden;
    user-select: none;
  }
  .editor-stack { position: relative; overflow: hidden; height: 100%; }
  pre#code-mirror, textarea#tape {
    position: absolute;
    inset: 0;
    margin: 0;
    padding: 10px 12px;
    border: 0;
    font: 12.5px/1.55 var(--mono);
    tab-size: 2;
    white-space: pre;
    overflow: auto;
    letter-spacing: 0;
    word-spacing: 0;
  }
  pre#code-mirror { pointer-events: none; color: #e6eefc; z-index: 1; }
  textarea#tape { background: transparent; color: transparent; caret-color: #ffffff; resize: none; outline: none; z-index: 2; }
  textarea#tape::selection { background: rgba(92, 225, 230, 0.28); }
  .tok-shebang { color: var(--cyan); text-decoration: underline; font-weight: 700; }
  .tok-com     { color: #677691; font-style: italic; }
  .tok-str     { color: #f6c478; }
  .tok-kw      { color: var(--pink); }
  .tok-reader  { color: var(--ok); text-decoration: underline dotted rgba(123,241,168,0.65); }
  .tok-op      { color: #8ec5ff; text-decoration: underline dotted rgba(142,197,255,0.55); }
  .tok-num     { color: #c79bff; }

  .ed-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 7px;
    align-items: center;
    padding: 8px 10px;
    background: #141925;
    border-top: 1px solid var(--border);
  }
  .prov-strip {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
    align-items: center;
    padding: 7px 10px;
    background: #10141d;
    border-top: 1px solid var(--border);
    font: 11px var(--mono);
    color: var(--muted);
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 6px;
    border-radius: 4px;
    background: #1a2132;
    border: 1px solid #2b354b;
    color: #cfe0f7;
    cursor: pointer;
    font: 11px var(--mono);
  }
  .chip:hover { border-color: var(--cyan); color: #fff; }
  .chip.reader { border-color: #2b5941; color: var(--ok); }
  .chip.op     { border-color: #2a466b; color: #8ec5ff; }
  .chip.meta   { cursor: default; color: var(--gold); border-color: #4a4024; }
  #err-box {
    display: none;
    background: #2b1318;
    border-top: 1px solid #d94c64;
    color: #ffd0d8;
    padding: 8px 10px;
    font: 12px var(--mono);
    white-space: pre-wrap;
  }

  .crt-col { display: flex; flex-direction: column; align-items: center; gap: 8px; }
  .crt-frame {
    background: #06080d;
    padding: 10px;
    border-radius: 14px;
    border: 2px solid #2b3347;
    box-shadow: 0 18px 48px rgba(0, 0, 0, 0.58), inset 0 0 0 1px rgba(255,255,255,0.04);
  }
  #crt-canvas {
    display: block;
    width: 640px;
    max-width: calc(100vw - 44px);
    height: auto;
    aspect-ratio: 640 / 400;
    image-rendering: pixelated;
    border-radius: 4px;
    cursor: default;
    outline: none;
  }
  #crt-canvas:focus { box-shadow: 0 0 0 2px var(--cyan); }
  .crt-hint { font: 11.5px var(--mono); color: var(--muted); text-align: center; max-width: 640px; }
  .cloud-stage {
    display: none;
    width: 660px;
    max-width: calc(100vw - 24px);
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }
  .cloud-stage.active { display: grid; }
  .crt-frame.hidden-for-cloud { display: none; }
  .cloud-tile {
    background: #0a0e17;
    border: 1px solid #304160;
    border-radius: 10px;
    overflow: hidden;
    box-shadow: 0 10px 26px rgba(0, 0, 0, 0.5);
    display: flex;
    flex-direction: column;
  }
  .cloud-tile.span2 { grid-column: 1 / -1; }
  .cloud-tile-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    background: #131b2b;
    border-bottom: 1px solid #263450;
    font: 600 10.5px var(--mono);
    color: #e6eefc;
    user-select: none;
  }
  .cloud-tile-bar .tile-title { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .cloud-tile-bar .tile-pins {
    margin-left: auto;
    padding: 1px 5px;
    border-radius: 4px;
    background: #11261f;
    border: 1px solid #2c5a41;
    color: var(--ok);
    font-size: 9.5px;
    white-space: nowrap;
  }
  .cloud-tile canvas {
    display: block;
    width: 100%;
    height: auto;
    aspect-ratio: 640 / 400;
    image-rendering: pixelated;
    cursor: crosshair;
    outline: none;
  }
  .cloud-tile canvas:focus { box-shadow: inset 0 0 0 2px var(--cyan); }
  @media (max-width: 1180px) {
    main { grid-template-columns: 1fr; justify-items: center; }
    .ide-shell { width: 100%; max-width: 820px; order: 2; }
    .crt-col { order: 1; }
  }
  @media (max-width: 640px) {
    .ide-shell { grid-template-columns: 1fr; }
    .vfs-sidebar { max-height: 150px; border-right: 0; border-bottom: 1px solid var(--border); }
  }
</style>
</head>
<body>
<header>
  <div class="brand"><span>spell</span> // SEA &amp; LAYER-IDE</div>
  <span id="rt-pill" class="pill" title="Click to switch Shimu WASM32 vs Tier-0 JS" style="cursor:pointer">Booting…</span>
  <span id="url-bytes" class="pill">URL: 0 B</span>
  <span id="fps-pill" class="pill">…</span>
  <span id="wasm-pill" class="pill wasm" style="display:none;cursor:pointer" title="Live compiled .wasm artifact in client RAM (click to copy SHA-256)"></span>
  <div class="spacer"></div>
  <button id="btn-copy-play" class="primary" title="Copy direct full-CRT playable URL (#play=...)">Play URL</button>
  <button id="btn-copy-work" title="Copy split workbench URL (#s=...)">IDE URL</button>
  <button id="btn-veil">Full CRT</button>
  <button id="btn-sound">SFX: ON</button>
</header>

<div class="sea-bar" id="sea-bar">
  <span style="color:var(--muted);font-weight:700">SEA DRIVERS:</span>
  <span class="drv-chip" data-drv="vfs" title="Local in-memory Spell VFS">vfs</span>
  <span class="drv-chip" data-drv="cas" title="Content-addressed /c/<sha256> with cryptographic E_INTEGRITY check">cas:/c/</span>
  <span class="drv-chip" data-drv="gh" title="Live raw.githubusercontent.com CORS fetch">gh:</span>
  <span class="drv-chip" data-drv="web" title="Live HTTPS web origin fetch">web:</span>
  <input id="sea-input" class="sea-input" placeholder="gh:fcecin/spell@main/ext/spell/spells/budget.csv.spell  or  /c/<sha256>  or  https://..." />
  <button id="btn-sea-boot" class="tiny">Fetch &amp; Boot</button>
  <button id="btn-sea-gh-demo" class="tiny" title="Fetch &amp; boot budget.csv.spell live from GitHub">Live gh:</button>
  <span id="true-name-pill" class="pill hash" title="Click to copy #! /c/<sha256> True Name of open file">sha256: …</span>
</div>

<main>
  <section class="ide-shell">
    <aside class="vfs-sidebar">
      <div class="vfs-head">
        <span>SPELL VFS</span>
        <button id="btn-new-spell" class="tiny" title="Create a new .spell file in VFS">+ New</button>
      </div>
      <div id="vfs-tree"></div>
    </aside>

    <div class="ide-main">
      <div class="tower-bar" id="tower-bar"></div>
      <div class="shebang-bar" id="shebang-bar"></div>
      <div class="peek-drawer" id="peek-drawer"></div>

      <div class="code-wrap" id="code-wrap">
        <div class="gutter" id="gutter">1</div>
        <div class="editor-stack">
          <pre id="code-mirror" aria-hidden="true"></pre>
          <textarea id="tape" spellcheck="false" autocomplete="off" autocorrect="off" autocapitalize="off" aria-label="UTF-8 Spell Tape"></textarea>
        </div>
      </div>

      <div class="graph-wrap" id="graph-wrap">
        <div class="graph-meta" id="graph-meta">Click any node in the Sea Constellation to boot or inspect it live.</div>
        <svg id="sea-graph-svg" xmlns="http://www.w3.org/2000/svg"></svg>
      </div>

      <div class="ed-bar">
        <button id="btn-cast" class="primary">Cast / Reboot (Ctrl+Enter)</button>
        <button id="btn-graph-toggle" class="graph-btn" title="Visualize the live spiderweb of #! languages &amp; True Names">✦ Sea Graph</button>
        <button id="btn-xray-cur">80×25 X-Ray</button>
        <span id="inj-bar" style="display:inline-flex;gap:5px;flex-wrap:wrap"></span>
        <button id="btn-nav-back" class="tiny" title="Navigate Back">←</button>
        <button id="btn-nav-fwd" class="tiny" title="Navigate Forward">→</button>
        <span id="cast-status" style="color:var(--ok);font:11.5px var(--mono)"></span>
      </div>

      <div class="prov-strip" id="prov-strip"></div>
      <div id="err-box"></div>
    </div>
  </section>

  <section class="crt-col">
    <div class="crt-frame" id="crt-frame">
      <canvas id="crt-canvas" width="640" height="400" tabindex="0"></canvas>
    </div>
    <div class="cloud-stage" id="cloud-stage"></div>
    <div class="crt-hint">
      Pure 640×400 glass + 7-Pin Local Cloud multi-surface stage inside an off-main-thread Web Worker. Click <code>cloud-demo.spell</code> for a 3-window <code>#! sea</code> cloud with host-computed pin badges.
    </div>
  </section>
</main>

${hostTags}
<script>
(async function () {
  'use strict';
  const H = window.SpellHost;
  const PAYLOAD = ${escScript(payload)};
  const WASM_DEFLATE_B64 = ${JSON.stringify(assets.wasmDeflateB64)};
  const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

  const canvas = document.getElementById('crt-canvas');
  const crtFrameEl = document.getElementById('crt-frame');
  const cloudStageEl = document.getElementById('cloud-stage');
  const tapeEl = document.getElementById('tape');
  const mirrorEl = document.getElementById('code-mirror');
  const gutterEl = document.getElementById('gutter');
  const vfsTreeEl = document.getElementById('vfs-tree');
  const towerBarEl = document.getElementById('tower-bar');
  const shebangBarEl = document.getElementById('shebang-bar');
  const peekDrawerEl = document.getElementById('peek-drawer');
  const provStripEl = document.getElementById('prov-strip');
  const errBox = document.getElementById('err-box');
  const rtPill = document.getElementById('rt-pill');
  const urlBytesEl = document.getElementById('url-bytes');
  const fpsPill = document.getElementById('fps-pill');
  const wasmPill = document.getElementById('wasm-pill');
  const castStatus = document.getElementById('cast-status');
  const veilBtn = document.getElementById('btn-veil');
  const soundBtn = document.getElementById('btn-sound');
  const xrayBtn = document.getElementById('btn-xray-cur');
  const seaInput = document.getElementById('sea-input');
  const trueNamePill = document.getElementById('true-name-pill');
  const codeWrapEl = document.getElementById('code-wrap');
  const graphWrapEl = document.getElementById('graph-wrap');
  const graphMetaEl = document.getElementById('graph-meta');
  const seaGraphSvg = document.getElementById('sea-graph-svg');
  const graphBtn = document.getElementById('btn-graph-toggle');

  const params = new URLSearchParams(location.search);
  const forceJs = params.get('rt') === 'js';

  const spellFiles = Object.assign({}, PAYLOAD.spells);
  const casMap = new Map();
  const hashToName = new Map();
  for (const [fname, content] of Object.entries(spellFiles)) {
    const h = (PAYLOAD.hashes && PAYLOAD.hashes[fname]) || H.sha256Str(content);
    casMap.set(h, content);
    hashToName.set(h, fname);
  }

  let catalogState = { shelves: [], worldSet: new Set(), tools: [], toolSet: new Set(), toolPrio: {} };
  let graphOpen = false;
  let viewingFile = null;
  let runningCart = 'tiny_1kb.spell';
  let navHist = [];
  let navIdx = -1;
  let peekOpen = false;
  let paused = false;
  let hasTickLoop = true;
  let dirty = true;
  let pendingMove = null;
  let liveMeta = { clocks: '', lineage: [], pins: ['surface'], readers: [], ops: [] };
  let curTrueName = '';
  let lastWasmMeta = null;

  function sanitizeVfsName(raw) {
    const base = String(raw || '').trim().replace(/[<>:"'/\\\\\\x00-\\x1f]/g, '_').replace(/\\.\\./g, '_');
    const clean = base || 'custom.spell';
    return clean.endsWith('.spell') ? clean : (clean + '.spell');
  }

  function updateWasmPill(meta) {
    lastWasmMeta = meta;
    if (!meta) { wasmPill.style.display = 'none'; return; }
    wasmPill.style.display = 'inline-block';
    const tag = meta.cached ? ('RAM hit #' + meta.hits) : (meta.compile_ms.toFixed(1) + ' ms AOT');
    wasmPill.textContent = '⚡ AOT: ' + meta.bytes.toLocaleString() + ' B (' + tag + ' · ' + (meta.cache_size || 1) + ' cached)';
    wasmPill.title = 'Content-Addressed AOT Cache — sha256: ' + meta.sha256;
  }

  wasmPill.addEventListener('click', () => {
    if (!lastWasmMeta) return;
    navigator.clipboard?.writeText(lastWasmMeta.sha256).catch(() => {});
    const orig = wasmPill.textContent;
    wasmPill.textContent = 'sha256 copied (' + lastWasmMeta.sha256.slice(0, 12) + '…)';
    setTimeout(() => { wasmPill.textContent = orig; }, 1600);
  });

  let vfsTreeScheduled = false;
  function scheduleVfsTreeRender() {
    if (vfsTreeScheduled) return;
    vfsTreeScheduled = true;
    requestAnimationFrame(() => { vfsTreeScheduled = false; renderVfsTree(); });
  }

  const host = await H.createHost({
    payload: PAYLOAD,
    wasmDeflateB64: WASM_DEFLATE_B64,
    forceJs,
    allowLayerOverride: true,
    canvas,
    crtFrameEl,
    cloudStageEl,
    channelTopic: 'spell-web-chan-v1',
    onCasPut(hash, txt) {
      casMap.set(hash, txt);
      const snapName = 'snap-' + hash.slice(0, 8) + '.spell';
      if (spellFiles[snapName] === undefined) {
        spellFiles[snapName] = txt;
        hashToName.set(hash, snapName);
        scheduleVfsTreeRender();
      }
    },
    onWasmMeta(meta) { updateWasmPill(meta); },
    onDirty() { dirty = true; },
  });

  if (host.runtime === 'wasm32') {
    rtPill.textContent = 'Shimu WASM32' + (host.isolatedWorker ? ' Worker' : '') + ' (' + host.bootMs + ' ms)';
    rtPill.classList.add('wasm');
  } else {
    rtPill.textContent = 'Shimu JS' + (host.isolatedWorker ? ' Worker' : ' (Tier-0)');
  }
  rtPill.addEventListener('click', () => {
    const next = host.runtime === 'wasm32' ? '?rt=js' : '';
    location.href = location.pathname + next + location.hash;
  });

  // ---- Pure DNA-Driven Sea Catalog ----
  function parseCatalog() {
    const src = spellFiles['catalog.spell'] || '';
    const shelves = [], worldSet = new Set(), tools = [], toolSet = new Set(), toolPrio = {};
    let curShelf = null;
    for (const rawLn of src.split('\\n')) {
      const ln = rawLn.trim();
      if (!ln || ln.startsWith(';')) continue;
      if (ln.startsWith('@shelf ')) {
        curShelf = { title: ln.slice(7).trim(), items: [] };
        shelves.push(curShelf);
      } else if (ln.startsWith('@tool ')) {
        const parts = ln.slice(6).split('|').map((s) => s.trim());
        const file = parts[0], prio = Number(parts[1] || 2), desc = parts[2] || file;
        const tag = file.replace(/\\.spell$/, '');
        tools.push({ file, tag, prio, desc });
        toolSet.add(file);
        toolPrio[tag] = prio;
      } else {
        const fname = ln.split('|')[0].trim();
        if (fname && spellFiles[fname] !== undefined) {
          if (!curShelf) { curShelf = { title: 'Worlds', items: [] }; shelves.push(curShelf); }
          curShelf.items.push(fname);
          worldSet.add(fname);
        }
      }
    }
    catalogState = { shelves, worldSet, tools, toolSet, toolPrio };
    return catalogState;
  }

  function isWorldFile(fname) {
    if (!fname || fname === 'catalog.spell' || catalogState.toolSet.has(fname)) return false;
    if (catalogState.worldSet.has(fname)) return true;
    return fname.startsWith('snap-') || /^c-[0-9a-f]{10}\\.spell$/.test(fname) || fname === 'url.spell';
  }
  function isLayerFile(fname) { return !isWorldFile(fname); }

  function indexCas(txt, preferredName) {
    const h = H.sha256Str(txt);
    casMap.set(h, txt);
    if (preferredName && !hashToName.has(h)) hashToName.set(h, preferredName);
    return h;
  }

  // ---- Mounted Sea Drivers (Binary-Safe /c/ + SSRF-Blocked web:) ----
  const enabledDrivers = { vfs: true, cas: true, gh: true, web: true };
  const CAS_GATEWAYS = [
    ...(location.protocol.startsWith('http') ? [location.origin + location.pathname.replace(/[^/]*$/, '')] : []),
    'https://fcecin.github.io/spell/',
    'https://ces.pubcom.org/',
  ];
  for (const el of document.querySelectorAll('.drv-chip')) {
    el.addEventListener('click', () => {
      const k = el.dataset.drv;
      enabledDrivers[k] = !enabledDrivers[k];
      el.classList.toggle('off', !enabledDrivers[k]);
    });
  }

  async function fetchOneSeaRef(ref) {
    const clean = String(ref || '').trim();
    if (!clean) throw new Error('E_BAD_HEADER: empty Sea reference');

    if (enabledDrivers.vfs) {
      if (spellFiles[clean] !== undefined) return { name: clean, raw: spellFiles[clean], source: 'vfs' };
      if (spellFiles[clean + '.spell'] !== undefined) return { name: clean + '.spell', raw: spellFiles[clean + '.spell'], source: 'vfs' };
    }

    if (/^\\/c\\/[0-9a-f]{64}$/.test(clean)) {
      const expected = clean.slice(3);
      if (casMap.has(expected)) {
        return { name: hashToName.get(expected) || ('c-' + expected.slice(0, 10) + '.spell'), raw: casMap.get(expected), source: 'cas-local' };
      }
      if (!enabledDrivers.cas) throw new Error('E_NOT_FOUND: cas:/c/ driver is disabled for ' + clean);
      for (const gw of CAS_GATEWAYS) {
        try {
          const url = gw.replace(/\\/$/, '') + '/c/' + expected;
          const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
          if (!r.ok) continue;
          const actual = H.sha256U8(r.bytes);
          if (actual !== expected) throw new Error('E_INTEGRITY: ' + clean + ' digest mismatch from ' + gw);
          const raw = dec.decode(r.bytes);
          const nm = 'c-' + expected.slice(0, 10) + '.spell';
          spellFiles[nm] = raw;
          indexCas(raw, nm);
          return { name: nm, raw, source: 'cas:' + gw };
        } catch (err) {
          if (String(err && err.message || err).includes('E_INTEGRITY')) throw err;
        }
      }
      throw new Error('E_NOT_FOUND: ' + clean + ' not found in mounted /c/ gateways');
    }

    if (clean.startsWith('gh:')) {
      if (!enabledDrivers.gh) throw new Error('E_NOT_FOUND: gh: driver is disabled for ' + clean);
      const url = H.ghRefToUrl(clean);
      if (!url || !H.isAllowedNetUrl(url)) throw new Error('E_NET_DENIED: invalid gh: ref ' + clean);
      const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
      if (!r.ok) throw new Error('E_NOT_FOUND: GitHub HTTP ' + r.status + ' for ' + clean);
      const raw = dec.decode(r.bytes);
      const base = sanitizeVfsName(clean.split('/').pop() || 'remote.spell');
      const h = H.sha256U8(r.bytes);
      const fname = (spellFiles[base] !== undefined && spellFiles[base] !== raw)
        ? ('remote-' + h.slice(0, 8) + '-' + base) : base;
      spellFiles[fname] = raw;
      indexCas(raw, fname);
      return { name: fname, raw, source: 'gh', aliasKey: clean };
    }

    if (clean.startsWith('web:') || clean.startsWith('https://')) {
      if (!enabledDrivers.web) throw new Error('E_NOT_FOUND: web: driver is disabled for ' + clean);
      const url = clean.startsWith('web:') ? clean.slice(4) : clean;
      if (!H.isAllowedNetUrl(url, { allowAnyHttps: true })) {
        throw new Error('E_NET_DENIED: blocked private or non-HTTPS URL ' + url);
      }
      const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
      if (!r.ok) throw new Error('E_NOT_FOUND: Web HTTP ' + r.status + ' for ' + url);
      const raw = dec.decode(r.bytes);
      const base = sanitizeVfsName(url.split('/').pop().split('?')[0] || 'web.spell');
      const h = H.sha256U8(r.bytes);
      const fname = (spellFiles[base] !== undefined && spellFiles[base] !== raw)
        ? ('remote-' + h.slice(0, 8) + '-' + base) : base;
      spellFiles[fname] = raw;
      indexCas(raw, fname);
      return { name: fname, raw, source: 'web', aliasKey: clean };
    }

    throw new Error('E_NOT_FOUND: no mounted Sea driver resolved "' + clean + '"');
  }

  async function preResolveSea(src, seenRefs, extraMap) {
    const seen = seenRefs || new Set();
    const extras = extraMap || Object.create(null);
    let cur = src;
    for (let hop = 0; hop < 16; hop++) {
      const ref = H.extractShebangRef(cur);
      if (!ref || seen.has(ref)) break;
      seen.add(ref);
      if (ref === 'alias' || ref === 'alias.spell') {
        const lines = cur.split('\\n');
        for (let i = 1; i < lines.length; i++) {
          const t = lines[i].trim();
          if (t === '---') { await preResolveSea(lines.slice(i + 1).join('\\n'), seen, extras); break; }
          const eq = t.indexOf('=');
          if (eq > 0 && !t.startsWith(';')) {
            const tgt = t.slice(eq + 1).trim();
            if (tgt && !seen.has(tgt)) {
              try {
                const fetched = await fetchOneSeaRef(tgt);
                if (fetched.aliasKey) extras[fetched.aliasKey] = fetched.raw;
                await preResolveSea(fetched.raw, seen, extras);
              } catch (_) {}
            }
          }
        }
      }
      const nl = cur.indexOf('\\n');
      if (nl >= 0 && cur.slice(nl + 1).startsWith('#!')) await preResolveSea(cur.slice(nl + 1), seen, extras);
      const res = await fetchOneSeaRef(ref);
      if (res.aliasKey) extras[res.aliasKey] = res.raw;
      cur = res.raw;
    }
    return extras;
  }

  function resolveRefName(ref) {
    const clean = String(ref || '').trim();
    if (!clean) return null;
    if (/^\\/c\\/[0-9a-f]{64}$/.test(clean)) return hashToName.get(clean.slice(3)) || null;
    if (spellFiles[clean] !== undefined) return clean;
    if (spellFiles[clean + '.spell'] !== undefined) return clean + '.spell';
    const base = clean.split('/').pop();
    if (base && spellFiles[base] !== undefined) return base;
    return null;
  }

  function computeStaticTower(fname) {
    const chain = [], seen = new Set();
    let cur = fname;
    while (cur && !seen.has(cur) && spellFiles[cur] !== undefined) {
      seen.add(cur);
      chain.unshift(cur);
      const src = spellFiles[cur];
      const ref = H.extractShebangRef(src);
      const nl = src.indexOf('\\n');
      if (nl >= 0) {
        const ref2 = H.extractShebangRef(src.slice(nl + 1));
        const tgt2 = ref2 ? resolveRefName(ref2) : null;
        if (tgt2 && !seen.has(tgt2)) { seen.add(tgt2); chain.unshift(tgt2); }
      }
      cur = ref ? resolveRefName(ref) : null;
    }
    return chain;
  }

  // ---- Safe Syntax Mirror ----
  const KW_SET = new Set(['reg','local','set','if','else','while','return','opcode','reader','on','use','def','def-imm','end','begin','then','repeat','defn','let','fn','map','list','cond']);
  function highlightLine(line, lineNo, readerNames, opNames) {
    if ((lineNo === 0 || lineNo === 1) && line.startsWith('#!')) {
      return '<span class="tok-shebang">' + H.escHtml(line) + '</span>';
    }
    let codePart = line, comPart = '', inStr = false, esc = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inStr) { if (esc) esc = false; else if (ch === '\\\\') esc = true; else if (ch === '"') inStr = false; }
      else if (ch === '"') inStr = true;
      else if (ch === ';') { codePart = line.slice(0, i); comPart = line.slice(i); break; }
    }
    let out = '';
    const re = /"(?:\\\\.|[^"\\\\])*"|[A-Za-z_@#][A-Za-z0-9_.*?!-]*|-?\\b\\d+\\b|\\s+|./g;
    let m;
    while ((m = re.exec(codePart)) !== null) {
      const t = m[0], e = H.escHtml(t);
      if (t[0] === '"') out += '<span class="tok-str">' + e + '</span>';
      else if (/^-?\\d+$/.test(t)) out += '<span class="tok-num">' + e + '</span>';
      else if (readerNames.some((r) => t === r || (r.endsWith('.') && t.startsWith(r)))) out += '<span class="tok-reader">' + e + '</span>';
      else if (opNames.has(t)) out += '<span class="tok-op">' + e + '</span>';
      else if (KW_SET.has(t)) out += '<span class="tok-kw">' + e + '</span>';
      else out += e;
    }
    if (comPart) out += '<span class="tok-com">' + H.escHtml(comPart) + '</span>';
    return out;
  }

  function renderMirrorAndGutter() {
    const lines = tapeEl.value.split('\\n');
    const readerNames = (liveMeta.readers || []).map((r) => r[0]).filter((r) => r && r.length > 0);
    const opNames = new Set((liveMeta.ops || []).map((o) => o[0]));
    let htmlLines = '', gutLines = '';
    for (let i = 0; i < lines.length; i++) {
      htmlLines += highlightLine(lines[i], i, readerNames, opNames) + '\\n';
      gutLines += (i + 1) + '\\n';
    }
    mirrorEl.innerHTML = htmlLines;
    gutterEl.textContent = gutLines;
  }

  function syncScroll() {
    mirrorEl.scrollTop = tapeEl.scrollTop;
    mirrorEl.scrollLeft = tapeEl.scrollLeft;
    gutterEl.scrollTop = tapeEl.scrollTop;
  }
  tapeEl.addEventListener('scroll', syncScroll);

  // Read-only SHA-256 preview (NEVER leaks intermediate keystrokes into casMap!)
  function previewTrueNameBadge(src) {
    try {
      curTrueName = H.sha256Str(src);
      trueNamePill.textContent = 'sha256: ' + curTrueName.slice(0, 12) + '..';
    } catch (_) {}
  }

  trueNamePill.addEventListener('click', async () => {
    if (!curTrueName) return;
    try { await navigator.clipboard.writeText('#! /c/' + curTrueName); } catch (_) {}
    const orig = trueNamePill.textContent;
    trueNamePill.textContent = 'Copied #! /c/' + curTrueName.slice(0, 8) + '..';
    setTimeout(() => { trueNamePill.textContent = orig; }, 1400);
  });

  // ---- Safe DOM Builders (Zero Attribute XSS!) ----
  function renderToolButtons() {
    const bar = document.getElementById('inj-bar');
    if (!bar) return;
    bar.textContent = '';
    for (const t of catalogState.tools) {
      const btn = document.createElement('button');
      btn.className = 'tiny inj-btn';
      btn.dataset.inj = t.tag;
      btn.title = t.desc;
      btn.textContent = '+ #! ' + t.tag;
      btn.addEventListener('click', () => toggleCascadeTool(t.tag));
      bar.appendChild(btn);
    }
    syncInjBtns();
  }

  function renderVfsTree() {
    parseCatalog();
    const allNames = Object.keys(spellFiles);
    const listed = new Set();
    vfsTreeEl.textContent = '';

    function appendGroup(title, okColor) {
      const g = document.createElement('div');
      g.className = 'vfs-group';
      if (okColor) g.style.color = 'var(--ok)';
      g.textContent = title;
      vfsTreeEl.appendChild(g);
    }
    function appendItem(f) {
      const sh = H.extractShebangRef(spellFiles[f]);
      const row = document.createElement('div');
      row.className = ['vfs-item', f === viewingFile ? 'viewing' : '', f === runningCart ? 'running' : ''].filter(Boolean).join(' ');
      row.dataset.file = f;
      const dot = document.createElement('span'); dot.className = 'dot';
      const fn = document.createElement('span'); fn.className = 'fname'; fn.textContent = f;
      const tag = document.createElement('span'); tag.className = 'tag';
      tag.textContent = f === 'catalog.spell' ? 'atlas' : (sh ? ('#!' + (sh.length > 10 ? sh.slice(0, 9) + '…' : sh)) : 'floor');
      row.appendChild(dot); row.appendChild(fn); row.appendChild(tag);
      row.addEventListener('click', () => openFile(f, true, isWorldFile(f)));
      vfsTreeEl.appendChild(row);
    }

    for (let si = 0; si < catalogState.shelves.length; si++) {
      const sh = catalogState.shelves[si];
      appendGroup(sh.title, si === 0);
      for (const f of sh.items) { listed.add(f); appendItem(f); }
    }
    const extraWorlds = allNames.filter((f) => !listed.has(f) && isWorldFile(f)).sort();
    if (extraWorlds.length > 0) {
      appendGroup('Live Sea / Sealed', false);
      for (const f of extraWorlds) { listed.add(f); appendItem(f); }
    }
    const layers = allNames.filter((f) => !listed.has(f)).sort((a, b) => {
      if (a === 'catalog.spell') return -1;
      if (b === 'catalog.spell') return 1;
      const ta = catalogState.toolSet.has(a) ? 0 : 1;
      const tb = catalogState.toolSet.has(b) ? 0 : 1;
      return ta !== tb ? ta - tb : a.localeCompare(b);
    });
    appendGroup('Languages & DNA', false);
    for (const f of layers) appendItem(f);

    renderToolButtons();
    if (graphOpen) renderSeaGraph();
  }

  function directParents(fname) {
    const src = spellFiles[fname];
    if (!src) return [];
    const out = [];
    const lines = src.split('\\n');
    for (let i = 0; i < lines.length && i < 8; i++) {
      const ln = lines[i].trim();
      if (!ln.startsWith('#!')) break;
      const r = ln.slice(2).trim();
      const t = r ? resolveRefName(r) : null;
      if (t && t !== fname && !out.includes(t)) out.push(t);
    }
    return out;
  }

  function renderSeaGraph() {
    const names = Object.keys(spellFiles);
    const depthMap = new Map();
    function getDepth(f, vis) {
      if (depthMap.has(f)) return depthMap.get(f);
      if (vis.has(f)) return 1;
      vis.add(f);
      const ps = directParents(f);
      const d = ps.length === 0 ? 1 : (1 + Math.max(...ps.map((p) => getDepth(p, vis))));
      depthMap.set(f, d);
      return d;
    }
    for (const f of names) getDepth(f, new Set());

    const activeSpine = new Set([runningCart]);
    const queue = [runningCart];
    while (queue.length > 0) {
      const cur = queue.shift();
      for (const p of directParents(cur)) {
        if (!activeSpine.has(p)) { activeSpine.add(p); queue.push(p); }
      }
    }
    let spineBytes = 0;
    for (const f of activeSpine) spineBytes += (spellFiles[f] || '').length;
    const maxD = Math.max(1, ...Array.from(depthMap.values()));

    graphMetaEl.innerHTML =
      '<span>STANDING ON: <b>' + H.escHtml(runningCart) + '</b></span>' +
      '<span>·</span><span>' + activeSpine.size + ' layers (' + spineBytes.toLocaleString() + ' B leveraged from ' + names.length + '-node Sea)</span>' +
      '<span class="spacer"></span><span style="color:var(--cyan)">Click world to boot · click language to inspect</span>';

    const cols = Array.from({ length: maxD + 1 }, () => []);
    cols[0].push('__FLOOR__');
    for (const f of names) cols[depthMap.get(f)].push(f);
    for (let c = 1; c < cols.length; c++) {
      cols[c].sort((a, b) => (activeSpine.has(a) ? 0 : 1) - (activeSpine.has(b) ? 0 : 1) || a.localeCompare(b));
    }

    const colW = 148, nodeW = 122, nodeH = 22, rowGap = 27, padX = 14, padY = 24;
    const maxRows = Math.max(...cols.map((c) => c.length));
    const svgW = Math.max(620, padX * 2 + cols.length * colW);
    const svgH = Math.max(358, padY * 2 + maxRows * rowGap);
    const pos = new Map();
    for (let c = 0; c < cols.length; c++) {
      const list = cols[c];
      const startY = Math.max(padY, Math.floor((svgH - list.length * rowGap) / 2));
      for (let r = 0; r < list.length; r++) pos.set(list[r], { x: padX + c * colW, y: startY + r * rowGap });
    }

    let dimEdgesSvg = '', hotEdgesSvg = '', nodesSvg = '';
    for (const f of names) {
      const to = pos.get(f);
      const ps = directParents(f);
      for (const p of (ps.length > 0 ? ps : ['__FLOOR__'])) {
        const fr = pos.get(p);
        if (!fr || !to) continue;
        const hot = activeSpine.has(f) && (p === '__FLOOR__' || activeSpine.has(p));
        const x1 = fr.x + nodeW, y1 = fr.y + nodeH / 2, x2 = to.x, y2 = to.y + nodeH / 2, mx = (x1 + x2) / 2;
        const pathSvg = '<path d="M' + x1 + ' ' + y1 + ' C' + mx + ' ' + y1 + ' ' + mx + ' ' + y2 + ' ' + x2 + ' ' + y2 + '" fill="none" stroke="' +
          (hot ? '#ffe066' : '#25324a') + '" stroke-width="' + (hot ? '2.4' : '1') + '" opacity="' + (hot ? '0.96' : '0.55') + '"/>';
        if (hot) hotEdgesSvg += pathSvg; else dimEdgesSvg += pathSvg;
      }
    }
    for (const [id, pt] of pos.entries()) {
      const isFloor = id === '__FLOOR__', hot = isFloor || activeSpine.has(id), isRun = id === runningCart, isView = id === viewingFile && !isRun, isMach = isLayerFile(id);
      const fill = isFloor ? '#12291f' : (isRun ? '#2f2010' : (hot ? '#182b3f' : (isMach ? '#131926' : '#111520')));
      const stroke = isFloor ? '#7bf1a8' : (isRun ? '#e05a2b' : (isView ? '#a78bfa' : (hot ? '#5ce1e6' : '#2c374f')));
      const label = isFloor ? ('[' + host.runtime + ']') : id.replace(/\\.spell$/, '');
      const shortLbl = label.length > 16 ? label.slice(0, 15) + '…' : label;
      const titleTxt = isFloor ? 'Translucent Floor substrate' : (id + ' (' + (spellFiles[id] || '').length + ' B)');
      nodesSvg += '<g class="g-node" data-gnode="' + H.escHtml(id) + '"><title>' + H.escHtml(titleTxt) + '</title>' +
        '<rect x="' + pt.x + '" y="' + pt.y + '" width="' + nodeW + '" height="' + nodeH + '" rx="5" fill="' + fill + '" stroke="' + stroke + '" stroke-width="' + (hot || isView ? '1.8' : '1') + '"' + (isView ? ' stroke-dasharray="3,2"' : '') + '/>' +
        '<text x="' + (pt.x + 8) + '" y="' + (pt.y + 15) + '" fill="' + (hot || isView ? '#ffffff' : '#8fa0ba') + '" font-family="ui-monospace,monospace" font-size="10.5">' + H.escHtml(shortLbl) + '</text></g>';
    }
    seaGraphSvg.setAttribute('viewBox', '0 0 ' + svgW + ' ' + svgH);
    seaGraphSvg.setAttribute('width', String(svgW));
    seaGraphSvg.setAttribute('height', String(svgH));
    seaGraphSvg.innerHTML = dimEdgesSvg + hotEdgesSvg + nodesSvg;
    for (const g of seaGraphSvg.querySelectorAll('[data-gnode]')) {
      g.addEventListener('click', () => {
        const id = g.getAttribute('data-gnode');
        if (!id || id === '__FLOOR__') return;
        const isMach = isLayerFile(id);
        openFile(id, true, !isMach);
        if (isMach && graphOpen) {
          graphOpen = false;
          graphWrapEl.classList.remove('open'); codeWrapEl.classList.remove('hidden');
          graphBtn.classList.remove('active'); graphBtn.textContent = '✦ Sea Graph';
        }
      });
    }
  }

  graphBtn.addEventListener('click', () => {
    graphOpen = !graphOpen;
    graphWrapEl.classList.toggle('open', graphOpen);
    codeWrapEl.classList.toggle('hidden', graphOpen);
    graphBtn.classList.toggle('active', graphOpen);
    graphBtn.textContent = graphOpen ? '✦ Code View' : '✦ Sea Graph';
    if (graphOpen) renderSeaGraph();
  });

  function renderTowerAndShebang() {
    const tower = computeStaticTower(viewingFile);
    towerBarEl.textContent = '';
    const rib = document.createElement('span');
    rib.className = 'tower-node ribosome';
    rib.textContent = '[' + host.runtime + (host.isolatedWorker ? ' worker' : '') + ']';
    towerBarEl.appendChild(rib);
    for (const f of tower) {
      const sep = document.createElement('span'); sep.className = 'tower-sep'; sep.textContent = '›';
      const nd = document.createElement('span');
      nd.className = 'tower-node' + (f === viewingFile ? ' current' : '');
      nd.textContent = f;
      nd.addEventListener('click', () => openFile(f, true, false));
      towerBarEl.appendChild(sep); towerBarEl.appendChild(nd);
    }
    if (viewingFile !== runningCart) {
      const sp = document.createElement('span'); sp.className = 'spacer';
      const br = document.createElement('button'); br.className = 'tiny'; br.textContent = 'Running: ' + runningCart + ' ↩';
      br.addEventListener('click', () => openFile(runningCart, true, false));
      towerBarEl.appendChild(sp); towerBarEl.appendChild(br);
    }

    const ref = H.extractShebangRef(tapeEl.value);
    const target = ref ? resolveRefName(ref) : null;
    if (ref && target) {
      shebangBarEl.classList.add('visible');
      shebangBarEl.textContent = '';
      const lbl = document.createElement('span'); lbl.textContent = '↳ Line 1 delegates to';
      const lnk = document.createElement('span'); lnk.className = 'shebang-link'; lnk.textContent = '#! ' + ref + ' → ' + target + ' ↗';
      lnk.addEventListener('click', () => openFile(target, true, false));
      const pk = document.createElement('button'); pk.className = 'tiny'; pk.textContent = peekOpen ? '▾ Hide Peek' : '▸ Peek Inline';
      pk.addEventListener('click', () => { peekOpen = !peekOpen; renderTowerAndShebang(); });
      shebangBarEl.appendChild(lbl); shebangBarEl.appendChild(lnk); shebangBarEl.appendChild(pk);

      if (peekOpen) {
        const psrc = spellFiles[target] || '';
        const pref = H.extractShebangRef(psrc);
        const ptgt = pref ? resolveRefName(pref) : null;
        peekDrawerEl.classList.add('open');
        peekDrawerEl.textContent = '';
        const hd = document.createElement('div'); hd.className = 'peek-head';
        const hs = document.createElement('span'); hs.textContent = 'PEEK: ' + target + ' (' + psrc.split('\\n').length + ' lines)';
        const be = document.createElement('button'); be.className = 'tiny'; be.textContent = 'Open & Edit ' + target + ' ↗';
        be.addEventListener('click', () => openFile(target, true, false));
        hd.appendChild(hs); hd.appendChild(be);
        if (ptgt) {
          const bp = document.createElement('button'); bp.className = 'tiny'; bp.textContent = 'Jump parent #! ' + pref + ' → ' + ptgt;
          bp.addEventListener('click', () => openFile(ptgt, true, false));
          hd.appendChild(bp);
        }
        peekDrawerEl.appendChild(hd);
        peekDrawerEl.appendChild(document.createTextNode(psrc));
      } else {
        peekDrawerEl.classList.remove('open');
      }
    } else {
      shebangBarEl.classList.remove('visible');
      peekDrawerEl.classList.remove('open');
      peekOpen = false;
    }
  }

  function renderProvenanceStrip() {
    provStripEl.textContent = '';
    const pins = (liveMeta.pins || []).join(', ') || 'none';
    const c1 = document.createElement('span'); c1.className = 'chip meta'; c1.textContent = liveMeta.clocks || 'event-driven';
    const c2 = document.createElement('span'); c2.className = 'chip meta'; c2.textContent = 'pins: [' + pins + ']';
    provStripEl.appendChild(c1); provStripEl.appendChild(c2);

    for (const [rd, orig] of (liveMeta.readers || [])) {
      const ch = document.createElement('span');
      ch.className = 'chip reader';
      ch.title = 'Click to jump to reader in ' + orig;
      ch.textContent = 'reader ' + rd + ' ← ' + String(orig).replace('.spell', '');
      ch.addEventListener('click', () => jumpToSymbol(orig, rd));
      provStripEl.appendChild(ch);
    }
    for (const [op, orig] of (liveMeta.ops || []).slice(0, 7)) {
      if (orig && spellFiles[orig] !== undefined) {
        const ch = document.createElement('span');
        ch.className = 'chip op';
        ch.title = 'Click to jump to ' + op + ' in ' + orig;
        ch.textContent = op + ' ← ' + String(orig).replace('.spell', '');
        ch.addEventListener('click', () => jumpToSymbol(orig, op));
        provStripEl.appendChild(ch);
      }
    }
  }

  function jumpToSymbol(targetFile, sym) {
    const resolved = resolveRefName(targetFile);
    if (!resolved) return;
    openFile(resolved, true, false);
    const lines = (spellFiles[resolved] || '').split('\\n');
    let hitLine = -1;
    for (let i = 0; i < lines.length; i++) {
      const ln = lines[i];
      if (ln.trim().startsWith(';')) continue;
      if (ln.includes('reader ' + sym) || ln.includes('opcode ' + sym) || ln.includes('def ' + sym) || ln.includes('(defn ' + sym)) {
        hitLine = i; break;
      }
    }
    if (hitLine < 0) {
      for (let i = 0; i < lines.length; i++) { if (lines[i].includes(sym)) { hitLine = i; break; } }
    }
    if (hitLine < 0) hitLine = 0;
    let pos = 0;
    for (let i = 0; i < hitLine; i++) pos += lines[i].length + 1;
    tapeEl.focus();
    tapeEl.setSelectionRange(pos, pos + (lines[hitLine] || '').length);
    tapeEl.scrollTop = Math.max(0, hitLine * 19 - 80);
    syncScroll();
    castStatus.textContent = 'Jumped to ' + sym + ' in ' + resolved + ':' + (hitLine + 1);
  }

  tapeEl.addEventListener('click', (e) => {
    if (!e.ctrlKey && !e.metaKey) return;
    const pos = tapeEl.selectionStart || 0, src = tapeEl.value;
    const lineStart = src.lastIndexOf('\\n', pos - 1) + 1;
    const lineEnd = src.indexOf('\\n', pos);
    const line = src.slice(lineStart, lineEnd < 0 ? src.length : lineEnd);
    if (line.startsWith('#!')) {
      const tgt = resolveRefName(line.slice(2).trim().split(/[ \\t]+/)[0]);
      if (tgt) { openFile(tgt, true, false); return; }
    }
    let a = pos, b = pos;
    const isTok = (c) => c && /[A-Za-z0-9_.*?!@-]/.test(c);
    while (a > 0 && isTok(src[a - 1])) a--;
    while (b < src.length && isTok(src[b])) b++;
    const tok = src.slice(a, b);
    if (!tok) return;
    for (const [rd, orig] of (liveMeta.readers || [])) {
      if (tok === rd || (rd.endsWith('.') && tok.startsWith(rd))) { jumpToSymbol(orig, rd); return; }
    }
    for (const [op, orig] of (liveMeta.ops || [])) {
      if (tok === op && orig) { jumpToSymbol(orig, op); return; }
    }
    if (line.trim().startsWith('use ')) {
      const tgt = resolveRefName(line.trim().slice(4).trim());
      if (tgt) openFile(tgt, true, false);
    }
  });

  function syncInjBtns() {
    const lines = (tapeEl.value || '').split('\\n');
    const active = new Set();
    for (let i = 0; i < lines.length && i < 8; i++) {
      const ln = lines[i].trim();
      if (!ln.startsWith('#!')) break;
      active.add(ln.slice(2).trim().replace(/\\.spell$/, ''));
    }
    for (const btn of document.querySelectorAll('.inj-btn')) {
      const tag = btn.dataset.inj, on = active.has(tag);
      btn.classList.toggle('active', on);
      btn.textContent = (on ? '✓ #! ' : '+ #! ') + tag;
    }
  }

  async function toggleCascadeTool(tag) {
    if (!viewingFile || isLayerFile(viewingFile)) return;
    const lines = (tapeEl.value || '').split('\\n');
    let headEnd = 0, foundIdx = -1;
    while (headEnd < lines.length && lines[headEnd].trim().startsWith('#!')) {
      if (lines[headEnd].trim().slice(2).trim().replace(/\\.spell$/, '') === tag) foundIdx = headEnd;
      headEnd++;
    }
    if (foundIdx >= 0) lines.splice(foundIdx, 1);
    else {
      const wantPrio = catalogState.toolPrio[tag] ?? 2;
      let insAt = 0;
      while (insAt < headEnd) {
        const curPrio = catalogState.toolPrio[lines[insAt].trim().slice(2).trim().replace(/\\.spell$/, '')] ?? 99;
        if (curPrio > wantPrio) break;
        insAt++;
      }
      lines.splice(insAt, 0, '#! ' + tag);
    }
    const nextSrc = lines.join('\\n');
    tapeEl.value = nextSrc;
    saveToVfs(viewingFile, nextSrc);
    await bootCartridge(viewingFile);
    syncInjBtns();
  }

  function syncXrayBtn(on) {
    xrayBtn.classList.toggle('active', Boolean(on));
    xrayBtn.textContent = on ? 'Exit X-Ray' : '80×25 X-Ray';
  }

  function showErr(msg) {
    if (!msg) { errBox.style.display = 'none'; errBox.textContent = ''; return; }
    errBox.style.display = 'block';
    errBox.textContent = msg;
  }

  async function updateUrlBadge(src, pushHash) {
    const tok = await H.compressSpell(src);
    const prefix = document.body.classList.contains('veil-dropped') ? '#play=' : '#s=';
    const hashStr = prefix + tok;
    urlBytesEl.textContent = 'URL: ' + hashStr.length + ' B' + (hashStr.length <= 1024 ? ' (< 1 KB!)' : '');
    if (pushHash) history.replaceState(null, '', hashStr);
    return tok;
  }

  function saveToVfs(fname, src) {
    spellFiles[fname] = src;
    indexCas(src, fname);
  }

  let bootGen = 0;

  async function bootCartridge(fname) {
    const myGen = ++bootGen;
    showErr('');
    paused = true;
    updateWasmPill(null);
    const t0 = performance.now();
    try {
      const src = spellFiles[fname];
      if (src === undefined) throw new Error('E_NOT_FOUND: missing VFS file ' + fname);
      const extras = await preResolveSea(src);
      if (myGen !== bootGen) return false;
      const allVfs = Object.assign({}, spellFiles, extras);
      const casObj = Object.fromEntries(casMap.entries());
      const res = await host.boot(src, fname, allVfs, casObj);
      if (myGen !== bootGen) return false;
      const info = res.meta || {};
      runningCart = fname;
      hasTickLoop = Boolean(info.tick);
      liveMeta = info;
      paused = false;
      syncXrayBtn(false);
      const dt = performance.now() - t0;
      if (!hasTickLoop) fpsPill.textContent = (liveMeta.clocks || 'Event-driven') + ' (' + dt.toFixed(1) + ' ms)';
      renderVfsTree();
      renderTowerAndShebang();
      renderProvenanceStrip();
      renderMirrorAndGutter();
      syncInjBtns();
      previewTrueNameBadge(tapeEl.value);
      castStatus.textContent = 'Booted ' + fname + ' (' + src.length + ' B)';
      return true;
    } catch (e) {
      if (myGen !== bootGen) return false;
      showErr(String(e && e.message || e));
      castStatus.textContent = '';
      renderVfsTree();
      renderTowerAndShebang();
      renderMirrorAndGutter();
      return false;
    }
  }

  async function openFile(fname, pushHistory, alsoBoot) {
    if (spellFiles[fname] === undefined) return;
    if (viewingFile && viewingFile !== fname && spellFiles[viewingFile] !== undefined) {
      saveToVfs(viewingFile, tapeEl.value);
    }
    viewingFile = fname;
    peekOpen = false;
    if (navHist.length === 0 || (pushHistory && navHist[navIdx] !== fname)) {
      navHist = navHist.slice(0, navIdx + 1);
      navHist.push(fname);
      navIdx = navHist.length - 1;
    }
    tapeEl.value = spellFiles[fname];
    tapeEl.scrollTop = 0;
    syncScroll();
    previewTrueNameBadge(tapeEl.value);
    updateUrlBadge(tapeEl.value, false);
    if (alsoBoot) {
      await bootCartridge(fname);
    } else {
      renderVfsTree();
      renderTowerAndShebang();
      renderMirrorAndGutter();
      if (isLayerFile(fname)) {
        castStatus.textContent = fname === 'catalog.spell'
          ? 'Editing Sea Atlas catalog.spell (Ctrl+Enter reloads shelves live)'
          : 'Editing layer ' + fname + ' (Ctrl+Enter saves & reboots ' + runningCart + ')';
      }
    }
  }

  async function bootFromSeaRef(ref) {
    showErr('');
    castStatus.textContent = 'Resolving ' + ref + ' across Sea...';
    try {
      const fetched = await fetchOneSeaRef(ref);
      await preResolveSea(fetched.raw);
      await openFile(fetched.name, true, true);
      castStatus.textContent = 'Booted ' + fetched.name + ' from [' + fetched.source + ']';
      return true;
    } catch (e) {
      showErr(String(e && e.message || e));
      castStatus.textContent = '';
      return false;
    }
  }

  document.getElementById('btn-sea-boot').addEventListener('click', () => { const r = seaInput.value.trim(); if (r) bootFromSeaRef(r); });
  seaInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { const r = seaInput.value.trim(); if (r) bootFromSeaRef(r); } });
  document.getElementById('btn-sea-gh-demo').addEventListener('click', () => {
    const ref = 'gh:fcecin/spell@main/ext/spell/spells/budget.csv.spell';
    seaInput.value = ref;
    bootFromSeaRef(ref);
  });

  document.getElementById('btn-cast').addEventListener('click', async () => {
    saveToVfs(viewingFile, tapeEl.value);
    if (viewingFile === 'catalog.spell') {
      renderVfsTree();
      castStatus.textContent = 'Reloaded Sea Atlas (catalog.spell) live!';
      return;
    }
    const target = isLayerFile(viewingFile) ? runningCart : viewingFile;
    if (await bootCartridge(target)) {
      await updateUrlBadge(spellFiles[runningCart], true);
      if (isLayerFile(viewingFile)) castStatus.textContent = 'Saved ' + viewingFile + ' & rebooted ' + runningCart + ' live!';
      canvas.focus();
    }
  });

  document.getElementById('btn-new-spell').addEventListener('click', () => {
    const raw = prompt('New .spell filename (e.g. my-world.spell, my-sheet.csv.spell):', 'custom.spell');
    if (!raw) return;
    const nm = sanitizeVfsName(raw);
    if (spellFiles[nm] === undefined) {
      const tmpl = nm.includes('.csv.')
        ? '#! csv-sheet\\nItem,Qty,Price,Total\\nWidget,4,250,=B1*C1\\nTotal,,,=SUM(D1:D1)\\n'
        : nm.includes('.md.')
          ? '#! md\\n# New Living Note\\n\\nWrite calm prose here.\\n'
          : '#! crt\\n; New custom spell\\nhw.mode "video" 320 200\\non draw () {\\n  hw.clear "#0b1020"\\n  hw.text 24 90 "HELLO FROM ' + nm.toUpperCase() + '" "#5ce1e6" 1 "8x8"\\n}\\n';
      saveToVfs(nm, tmpl);
    }
    openFile(nm, true, true);
  });

  document.getElementById('btn-nav-back').addEventListener('click', () => { if (navIdx > 0) { navIdx--; openFile(navHist[navIdx], false, false); } });
  document.getElementById('btn-nav-fwd').addEventListener('click', () => { if (navIdx < navHist.length - 1) { navIdx++; openFile(navHist[navIdx], false, false); } });

  xrayBtn.addEventListener('click', async () => {
    try {
      const res = await host.toggleXray();
      hasTickLoop = Boolean(res.tick);
      syncXrayBtn(res.on);
      if (!hasTickLoop) fpsPill.textContent = 'Event-driven (0% idle)';
      canvas.focus();
    } catch (e) { showErr(String(e && e.message || e)); }
  });

  tapeEl.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); document.getElementById('btn-cast').click(); }
    else if (e.key === 'Tab') {
      e.preventDefault();
      const s = tapeEl.selectionStart, end = tapeEl.selectionEnd;
      tapeEl.value = tapeEl.value.slice(0, s) + '  ' + tapeEl.value.slice(end);
      tapeEl.selectionStart = tapeEl.selectionEnd = s + 2;
      renderMirrorAndGutter();
    }
  });

  let inputDebounce = null;
  tapeEl.addEventListener('input', () => {
    spellFiles[viewingFile] = tapeEl.value;
    renderMirrorAndGutter();
    renderTowerAndShebang();
    if (inputDebounce) clearTimeout(inputDebounce);
    inputDebounce = setTimeout(() => {
      previewTrueNameBadge(tapeEl.value);
      updateUrlBadge(tapeEl.value, false);
    }, 300);
  });

  async function copyShareUrl(modePrefix, btn) {
    const tok = await H.compressSpell(spellFiles[runningCart] || tapeEl.value);
    const full = location.origin + location.pathname + '#' + modePrefix + '=' + tok;
    history.replaceState(null, '', '#' + modePrefix + '=' + tok);
    urlBytesEl.textContent = 'URL: ' + ('#' + modePrefix + '=' + tok).length + ' B';
    try { await navigator.clipboard.writeText(full); } catch (_) {}
    const orig = btn.textContent;
    btn.textContent = 'Copied! (' + tok.length + ' B)';
    setTimeout(() => { btn.textContent = orig; }, 1600);
  }
  document.getElementById('btn-copy-play').addEventListener('click', (e) => copyShareUrl('play', e.target));
  document.getElementById('btn-copy-work').addEventListener('click', (e) => copyShareUrl('s', e.target));

  function syncVeilBtn() { veilBtn.textContent = document.body.classList.contains('veil-dropped') ? 'Show IDE' : 'Full CRT'; }
  veilBtn.addEventListener('click', () => { document.body.classList.toggle('veil-dropped'); syncVeilBtn(); });
  soundBtn.addEventListener('click', () => {
    const on = host.audio.setEnabled(!host.audio.isEnabled());
    soundBtn.textContent = 'SFX: ' + (on ? 'ON' : 'OFF');
  });

  function sendKey(act, e) {
    if (paused) return;
    const k = H.normKey(e);
    if (['space','left','right','up','down','tab','backspace','home'].includes(k)) e.preventDefault();
    const txt = (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) ? e.key : '';
    host.sendKey(k, act, txt).then(() => { dirty = true; }).catch((err) => showErr(String(err && err.message || err)));
  }
  canvas.addEventListener('keydown', (e) => sendKey('down', e));
  canvas.addEventListener('keyup', (e) => sendKey('up', e));
  function canvasPos(e) {
    const r = canvas.getBoundingClientRect();
    return [Math.floor((e.clientX - r.left) * canvas.width / r.width), Math.floor((e.clientY - r.top) * canvas.height / r.height)];
  }
  canvas.addEventListener('mousedown', (e) => {
    if (paused) return;
    canvas.focus();
    const [x, y] = canvasPos(e);
    host.sendMouse('down', e.button===0?1:(e.button===1?2:3), x, y).then(() => { dirty = true; }).catch((err) => showErr(String(err && err.message || err)));
  });
  canvas.addEventListener('mouseup', (e) => {
    if (paused) return;
    const [x, y] = canvasPos(e);
    host.sendMouse('up', e.button===0?1:(e.button===1?2:3), x, y).then(() => { dirty = true; }).catch((err) => showErr(String(err && err.message || err)));
  });
  canvas.addEventListener('mousemove', (e) => { if (!paused) pendingMove = canvasPos(e); });

  let bootedFromUrl = false;
  let urlBootErr = '';
  const h = location.hash || '';
  if (h.startsWith('#gh=')) {
    const ref = 'gh:' + decodeURIComponent(h.slice(4));
    seaInput.value = ref;
    bootedFromUrl = await bootFromSeaRef(ref);
  } else if (h.startsWith('#c=')) {
    const ref = '/c/' + decodeURIComponent(h.slice(3)).replace(/^\\/c\\//, '');
    seaInput.value = ref;
    bootedFromUrl = await bootFromSeaRef(ref);
  } else if (h.startsWith('#web=')) {
    const ref = 'web:' + decodeURIComponent(h.slice(5));
    seaInput.value = ref;
    bootedFromUrl = await bootFromSeaRef(ref);
  } else if (h.startsWith('#play=') || h.startsWith('#s=')) {
    const isPlay = h.startsWith('#play=');
    try {
      const decoded = await H.decompressSpell(h.slice(isPlay ? 6 : 3));
      saveToVfs('url.spell', decoded);
      if (isPlay) { document.body.classList.add('veil-dropped'); syncVeilBtn(); }
      await openFile('url.spell', true, true);
      await updateUrlBadge(decoded, false);
      bootedFromUrl = true;
    } catch (e) { urlBootErr = 'Failed to decode URL spell: ' + String(e && e.message || e); }
  }
  if (!bootedFromUrl) {
    await openFile('tiny_1kb.spell', false, true);
    await updateUrlBadge(spellFiles['tiny_1kb.spell'], false);
    if (urlBootErr) showErr(urlBootErr);
  }

  H.createFixedLoop({
    fps: 60,
    isActive: () => !paused,
    hasTickLoop: () => hasTickLoop,
    getStepMs: () => (liveMeta && liveMeta.fps >= 60) ? (1000 / 60) : (1000 / 30),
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
      fpsPill.textContent = fps + ' FPS (' + avgMs.toFixed(1) + ' ms/f)';
    },
    onIdleStep(dt) {
      fpsPill.textContent = (liveMeta.clocks || 'Event-driven') + ' (' + dt.toFixed(1) + ' ms/f)';
    },
    onError(e) {
      paused = true;
      showErr(String(e && e.message || e));
    },
  });

  window.__SPELL_WEB__ = {
    get runtime() { return host.runtime; },
    get isolatedWorker() { return host.isolatedWorker; },
    openFile,
    bootCartridge,
    bootFromSeaRef,
    saveToVfs,
    spellFiles,
    casMap,
    cloudSurfaces: host.cloudSurfaces,
    getLastWasmMeta: () => lastWasmMeta,
    vmSha256: H.sha256Str,
    injectRoomMsg: (msg) => host.injectRoomMsg(msg),
    getViewing: () => viewingFile,
    getRunning: () => runningCart,
    compress: H.compressSpell,
    decompress: H.decompressSpell,
    bootedFromUrl,
    ready: true,
  };
})();
</script>
</body>
</html>
`;

fs.mkdirSync(path.join(ROOT, 'web'), { recursive: true });
const outPath = path.join(ROOT, 'web', 'index.html');
fs.writeFileSync(outPath, html, 'utf8');
const kib = (Buffer.byteLength(html, 'utf8') / 1024).toFixed(1);
console.log(`Built ${outPath} (${kib} KiB raw, ${Object.keys(spells).length} VFS spells, wasm32=${assets.hasWasm ? (assets.wasmDeflateB64.length / 1024).toFixed(1) + ' KiB b64' : 'off'})`);

// Optional static GitHub Pages + `/c/<sha256>` Sea Mirror export
if (pagesDir) {
  fs.mkdirSync(path.join(pagesDir, 'spells'), { recursive: true });
  fs.mkdirSync(path.join(pagesDir, 'c'), { recursive: true });
  fs.writeFileSync(path.join(pagesDir, '.nojekyll'), '', 'utf8');
  fs.writeFileSync(path.join(pagesDir, 'index.html'), html, 'utf8');

  const manifest = {
    spec: 'SPELL/1',
    generated_at: new Date().toISOString(),
    spells: {},
    cas_chains: {},
  };

  for (const [fname, content] of Object.entries(spells)) {
    const h = sha256Hex(content);
    fs.writeFileSync(path.join(pagesDir, 'spells', fname), content, 'utf8');
    fs.writeFileSync(path.join(pagesDir, 'c', h), content, 'utf8');
    manifest.spells[fname] = {
      true_name: '/c/' + h,
      bytes: Buffer.byteLength(content, 'utf8'),
      url: 'spells/' + fname,
    };
  }

  function emitChain(key, raw) {
    const h = sha256Hex(raw);
    fs.writeFileSync(path.join(pagesDir, 'c', h), raw, 'utf8');
    manifest.cas_chains[key] = '/c/' + h;
    return h;
  }

  const bodyOf = (k) => spells[k].slice(spells[k].indexOf('\n') + 1);
  const hCsv = sha256Hex(spells['csv-sheet.spell']);
  const hAmber = sha256Hex(spells['amber-crt.spell']);
  const hSpell0 = sha256Hex(spells['spell0.spell']);
  const hCrtCas = emitChain('crt_cas', `#! /c/${hSpell0}\n` + bodyOf('crt.spell'));
  const hScmCas = emitChain('scheme_cas', `#! /c/${hCrtCas}\n` + bodyOf('scheme-spell0.spell'));

  emitChain('budget_cas', `#! /c/${hCsv}\n` + bodyOf('budget.csv.spell'));
  emitChain('amber_budget_cas', `#! /c/${hAmber}\n#! /c/${hCsv}\n` + bodyOf('budget.csv.spell'));
  emitChain('fractal_scm_cas', `#! /c/${hScmCas}\n` + bodyOf('fractal.scm.spell'));
  emitChain('mandelbrot_c_cas', `#! /c/${sha256Hex(spells['tiny-c.spell'])}\n` + bodyOf('mandelbrot.c.spell'));
  emitChain('mandelbrot_hd_cas', `#! /c/${sha256Hex(spells['c-wasm.spell'])}\n` + bodyOf('mandelbrot_hd.c.spell'));
  emitChain('life_hd_cas', `#! /c/${sha256Hex(spells['lua-wasm.spell'])}\n` + bodyOf('life_hd.lua.spell'));
  emitChain('sierpinski_jit_cas', `#! /c/${sha256Hex(spells['bf-wasm.spell'])}\n` + bodyOf('sierpinski_jit.bf.spell'));
  emitChain(
    'jit_fractal_cas',
    `#! /c/${sha256Hex(spells['profile.spell'])}\n#! /c/${sha256Hex(spells['wasm-jit.spell'])}\n#! /c/${sha256Hex(spells['scheme.spell'])}\n` + bodyOf('fractal.scm.spell')
  );
  emitChain(
    'amber_jit_mandel_cas',
    `#! /c/${sha256Hex(spells['profile.spell'])}\n#! /c/${hAmber}\n#! /c/${sha256Hex(spells['wasm-jit.spell'])}\n#! /c/${sha256Hex(spells['tiny-c.spell'])}\n` + bodyOf('mandelbrot.c.spell')
  );

  fs.writeFileSync(path.join(pagesDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  console.log(`Exported GitHub Pages Sea mirror -> ${pagesDir} (${Object.keys(spells).length + 11} /c/ True Names)`);
}
