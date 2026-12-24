#!/usr/bin/env node
// web/build.mjs — Generates the zero-server `web/index.html` ("spell — Sea Browser
// & Layer-IDE") AND optional GitHub Pages static Sea mirror (`--pages <dir>`).
//
// Features:
//   - SPELL/1 Level-1 `boot.shimu` running 5 paradigms (`#! csv-sheet`,
//     `#! coral-room`, `#! md`, `#! forth`, `#! arcade`/`#! forms`/`#! crt`/`#! spell0`)
//     plus curried OCap wrappers (`#! amber-crt`, `#! alias`) on ONE 6-line law
//   - Live Mounted Sea Resolvers: `[vfs]` -> `[cas /c/<sha256>]` (SHA-256 verified,
//     fail-closed E_INTEGRITY) -> `[gh:owner/repo@ref/path]` -> `[web:https://...]`
//   - Dual-tier Shimu browser engine: Tier-1 `shimu.wasm` (C99 wasm32, zero-copy
//     <canvas>, 31 ms boot) with automatic Tier-0 `01_engine.js` fallback
//   - Live `pin "room"` (BroadcastChannel cross-tab multiplayer) + `pin "cas"`
//     wired via universal `host/call`
//   - Optional zero-server BYOK / local Ollama `Conjure` AI drawer
//   - Pure 640x400 raw glass + shareable `#play=`, `#s=`, `#gh=`, `#c=`, `#web=` URLs

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);
const EXT_DIR = path.join(ROOT, 'ext', 'spell');
const SPELLS_DIR = path.join(EXT_DIR, 'spells');

const sha256Hex = (str) => crypto.createHash('sha256').update(str, 'utf8').digest('hex');

// Parse CLI flags (`--pages <dir>`)
let pagesDir = null;
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  if (argv[i] === '--pages' && argv[i + 1]) {
    pagesDir = path.resolve(argv[i + 1]);
    i++;
  }
}

// Locate Tier-0 JS engine (`01_engine.js`)
const engineCands = [
  process.env.SHIMU_ENGINE_JS,
  path.join(ROOT, '.deps', 'shimu', 'src', 'web', '01_engine.js'),
  path.join(ROOT, '..', 'shimu', 'src', 'web', '01_engine.js'),
  path.join(ROOT, 'lab', 'scratch_01_engine_v2.js'),
].filter(Boolean);
const enginePath = engineCands.find((p) => fs.existsSync(p));
if (!enginePath) {
  console.error('web/build.mjs: could not find Shimu 01_engine.js');
  process.exit(1);
}

// Locate Tier-1 Wasm engine (`shimu.wasm` + `03_wasm_host.js`)
const wasmCands = [
  process.env.SHIMU_WASM,
  path.join(ROOT, '.deps', 'shimu', 'dist', 'shimu.wasm'),
  path.join(ROOT, '..', 'shimu', 'dist', 'shimu.wasm'),
].filter(Boolean);
const wasmHostCands = [
  process.env.SHIMU_WASM_HOST_JS,
  path.join(ROOT, '.deps', 'shimu', 'src', 'web', '03_wasm_host.js'),
  path.join(ROOT, '..', 'shimu', 'src', 'web', '03_wasm_host.js'),
].filter(Boolean);

const wasmPath = wasmCands.find((p) => fs.existsSync(p));
const wasmHostPath = wasmHostCands.find((p) => fs.existsSync(p));
const hasWasm = Boolean(wasmPath && wasmHostPath);

const engineJs = fs.readFileSync(enginePath, 'utf8');
const wasmHostJs = hasWasm ? fs.readFileSync(wasmHostPath, 'utf8') : '';
const wasmDeflateB64 = hasWasm
  ? zlib.deflateRawSync(fs.readFileSync(wasmPath), { level: 9 }).toString('base64')
  : '';

const vmsdkShimu = fs.readFileSync(path.join(EXT_DIR, 'vmsdk.shimu'), 'utf8');
const machineShimu = fs.readFileSync(path.join(EXT_DIR, 'machine.shimu'), 'utf8');
const bootShimu = fs.readFileSync(path.join(EXT_DIR, 'boot.shimu'), 'utf8');
const cloudShimu = fs.readFileSync(path.join(EXT_DIR, 'cloud.shimu'), 'utf8');

const spells = {};
for (const f of fs.readdirSync(SPELLS_DIR).sort()) {
  if (f.endsWith('.spell')) {
    spells[f] = fs.readFileSync(path.join(SPELLS_DIR, f), 'utf8');
  }
}

// Build True Name index (name -> sha256)
const spellHashes = {};
for (const [fname, content] of Object.entries(spells)) {
  spellHashes[fname] = sha256Hex(content);
}

const escScript = (s) => JSON.stringify(s).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');

const payload = {
  vmsdk: vmsdkShimu,
  machine: machineShimu,
  boot: bootShimu,
  cloud: cloudShimu,
  spells,
  hashes: spellHashes,
};

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>spell — Sea Browser &amp; Layer-IDE (SPELL/1 · 640×400)</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%230e1118'/%3E%3Ctext x='4' y='23' font-family='monospace' font-weight='bold' font-size='18' fill='%23e05a2b'%3E%23!%3C/text%3E%3C/svg%3E">
<style>
  :root {
    --bg: #0e1118;
    --panel: #141822;
    --panel2: #181d2a;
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
  button.conjure { border-color: #6b46c1; color: #e9d8fd; background: #23193b; }
  button.conjure:hover { background: #312352; border-color: var(--purple); }
  button.tiny { padding: 3px 7px; font: 600 11px var(--mono); }
  .spacer { flex: 1; }

  /* ---- Sea Resolver Omnibar ---- */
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
  .drv-chip.off {
    border-color: #2b3242;
    background: #161a24;
    color: #5b667d;
    text-decoration: line-through;
  }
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
  body.veil-dropped .sea-bar, body.veil-dropped .conjure-bar { display: none !important; }

  /* ---- Collapsible Conjure AI Drawer (0% server CPU, BYOK / Ollama) ---- */
  .conjure-bar {
    display: none;
    flex-wrap: wrap;
    align-items: center;
    gap: 7px;
    padding: 8px 12px;
    background: #161326;
    border-bottom: 1px solid #4c3575;
    font: 11.5px var(--mono);
  }
  .conjure-bar.open { display: flex; }
  .conjure-bar select, .conjure-bar input {
    background: #0d0b18;
    color: #efe9ff;
    border: 1px solid #3c2c5e;
    border-radius: 5px;
    padding: 4px 7px;
    font: 11.5px var(--mono);
    outline: none;
  }
  .conjure-bar input.prompt { flex: 1; min-width: 260px; }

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

  /* ---- Left Side: VS Code-y Layer-IDE ---- */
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

  .ide-main {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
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
  .shebang-link {
    color: var(--cyan);
    text-decoration: underline;
    cursor: pointer;
    font-weight: 700;
  }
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

  /* Synchronized line-numbered code editor with live link/syntax mirror */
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
  #sea-graph-svg {
    width: 100%;
    min-height: 358px;
    display: block;
    user-select: none;
  }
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
  .editor-stack {
    position: relative;
    overflow: hidden;
    height: 100%;
  }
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
  pre#code-mirror {
    pointer-events: none;
    color: #e6eefc;
    z-index: 1;
  }
  textarea#tape {
    background: transparent;
    color: transparent;
    caret-color: #ffffff;
    resize: none;
    outline: none;
    z-index: 2;
  }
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

  /* ---- Right Side: Pure 640x400 Raw Glass ---- */
  .crt-col {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
  }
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
    height: 400px;
    max-width: calc(100vw - 44px);
    height: auto;
    aspect-ratio: 640 / 400;
    image-rendering: pixelated;
    border-radius: 4px;
    cursor: default;
    outline: none;
  }
  #crt-canvas:focus { box-shadow: 0 0 0 2px var(--cyan); }
  .crt-hint {
    font: 11.5px var(--mono);
    color: var(--muted);
    text-align: center;
    max-width: 640px;
  }
  /* ---- Multi-Surface Local Cloud Stage (Event Horizon Trusted Chrome!) ---- */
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
  <button id="btn-conjure-toggle" class="conjure" title="Open zero-server BYOK / Ollama AI cartridge generator">✦ Conjure</button>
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

<div class="conjure-bar" id="conjure-bar">
  <span style="color:var(--purple);font-weight:700">✦ CONJURE (0% server CPU):</span>
  <select id="cj-provider" title="AI endpoint">
    <option value="ollama">Ollama (localhost:11434)</option>
    <option value="openai">OpenAI-compatible</option>
    <option value="gemini">Gemini API</option>
  </select>
  <input id="cj-model" style="width:150px" value="qwen2.5-coder:7b" placeholder="model" />
  <input id="cj-key" type="password" style="width:140px" placeholder="API key (local only)" />
  <input id="cj-prompt" class="prompt" placeholder="Describe a new .spell world using the open tongue (e.g. breakout game in #! arcade)..." />
  <button id="btn-cj-go" class="conjure">Conjure → CRT</button>
  <span id="cj-status" style="color:var(--gold)"></span>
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
        <div class="graph-meta" id="graph-meta">Click any node in the Sea Constellation to touch &amp; boot it live!</div>
        <svg id="sea-graph-svg" xmlns="http://www.w3.org/2000/svg"></svg>
      </div>

      <div class="ed-bar">
        <button id="btn-cast" class="primary">Cast / Reboot (Ctrl+Enter)</button>
        <button id="btn-graph-toggle" class="conjure" title="Visualize the live spiderweb of #! languages & True Names you are standing on">✦ Sea Graph</button>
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
      Pure 640×400 raw glass + 6-Pin Local Cloud multi-surface stage. Click <code>cloud-demo.spell</code> for a 3-window <code>#! sea</code> cloud with untamperable host pin badges!
    </div>
  </section>
</main>

<script id="shimu-engine-src">${engineJs.replace(/<\/script>/gi, '<\\/script>')}</script>
${hasWasm ? `<script id="shimu-wasm-host-src">${wasmHostJs.replace(/<\/script>/gi, '<\\/script>')}</script>` : ''}
<script>
(async function () {
  'use strict';
  const PAYLOAD = ${escScript(payload)};
  const WASM_DEFLATE_B64 = ${JSON.stringify(wasmDeflateB64)};

  // ---- Pure DNA-Driven Sea Catalog (Parsed from catalog.spell — Zero Hardcoding!) ----
  let catalogState = { shelves: [], worldSet: new Set(), tools: [], toolSet: new Set(), toolPrio: {} };
  function parseCatalog() {
    const src = spellFiles['catalog.spell'] || '';
    const shelves = [];
    const worldSet = new Set();
    const tools = [];
    const toolSet = new Set();
    const toolPrio = {};
    let curShelf = null;
    for (const rawLn of src.split('\\n')) {
      const ln = rawLn.trim();
      if (!ln || ln.startsWith(';')) continue;
      if (ln.startsWith('@shelf ')) {
        curShelf = { title: ln.slice(7).trim(), items: [] };
        shelves.push(curShelf);
      } else if (ln.startsWith('@tool ')) {
        const parts = ln.slice(6).split('|').map((s) => s.trim());
        const file = parts[0];
        const prio = Number(parts[1] || 2);
        const desc = parts[2] || file;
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

  const canvas = document.getElementById('crt-canvas');
  const crtFrameEl = document.getElementById('crt-frame');
  const cloudStageEl = document.getElementById('cloud-stage');
  const ctx = canvas.getContext('2d');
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
  let graphOpen = false;

  // ---- Deflate-Raw + Base64URL Codec ----
  function u8ToB64Url(u8) {
    let bin = '';
    for (let i = 0; i < u8.length; i += 8192) bin += String.fromCharCode(...u8.subarray(i, i + 8192));
    return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  }
  function b64ToU8(s) {
    let b = s.replace(/-/g, '+').replace(/_/g, '/');
    while (b.length % 4) b += '=';
    const bin = atob(b);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  async function inflateRawBytes(u8) {
    const ds = new DecompressionStream('deflate-raw');
    const w = ds.writable.getWriter();
    w.write(u8); w.close();
    return new Uint8Array(await new Response(ds.readable).arrayBuffer());
  }
  async function compressSpell(text) {
    const raw = new TextEncoder().encode(text);
    if (typeof CompressionStream !== 'undefined') {
      try {
        const cs = new CompressionStream('deflate-raw');
        const w = cs.writable.getWriter();
        w.write(raw); w.close();
        const buf = new Uint8Array(await new Response(cs.readable).arrayBuffer());
        return 'z.' + u8ToB64Url(buf);
      } catch (_) {}
    }
    return 'u.' + u8ToB64Url(raw);
  }
  async function decompressSpell(tok) {
    if (tok.startsWith('u.')) return new TextDecoder().decode(b64ToU8(tok.slice(2)));
    const payloadStr = tok.startsWith('z.') ? tok.slice(2) : tok;
    return new TextDecoder().decode(await inflateRawBytes(b64ToU8(payloadStr)));
  }

  // ---- Lightweight WebAudio Square-Wave Synth ----
  let audioCtx = null;
  let soundOn = true;
  function playBeep(freq, ms) {
    if (!soundOn) return;
    try {
      if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      if (audioCtx.state === 'suspended') audioCtx.resume();
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = 'square';
      osc.frequency.value = Math.max(60, Math.min(4000, Number(freq) || 440));
      gain.gain.value = 0.05;
      osc.connect(gain); gain.connect(audioCtx.destination);
      const now = audioCtx.currentTime;
      osc.start(now);
      osc.stop(now + Math.max(0.01, Math.min(0.25, (Number(ms) || 25) / 1000)));
    } catch (_) {}
  }

  // ---- Live Spell VFS + CAS Store + BroadcastChannel Room Port ----
  const spellFiles = Object.assign({}, PAYLOAD.spells);
  const casMap = new Map();       // sha256 -> raw text
  const hashToName = new Map();   // sha256 -> friendly VFS name
  const vfs = new Map();
  vfs.set('/spell/machine.shimu', PAYLOAD.machine);
  for (const [fname, content] of Object.entries(spellFiles)) {
    vfs.set('/spell/spells/' + fname, content);
    const h = PAYLOAD.hashes && PAYLOAD.hashes[fname];
    if (h) {
      casMap.set(h, content);
      hashToName.set(h, fname);
      vfs.set('/spell/cas/' + h, content);
    }
  }

  // Live Cross-Tab Room Port (BroadcastChannel — 0% server CPU!)
  const roomInbox = [];
  let roomChannel = null;
  try {
    if (typeof BroadcastChannel !== 'undefined') {
      roomChannel = new BroadcastChannel('spell-coral-room-v1');
      roomChannel.onmessage = (ev) => {
        if (typeof ev.data === 'string') {
          roomInbox.push(ev.data);
          dirty = true;
        }
      };
    }
  } catch (_) {}

  let activeRuntime = 'js';
  let runJson = null;
  let vfsSetFn = null;
  let hiddenCanvasWrap = null;
  let srcCanvas = null;

  // Pure JS FIPS 180-4 SHA-256 (works on file:// & https://, safe inside synchronous host/call ports!)
  const _SHA_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);
  function jsSha256U8(bytes) {
    const bitLen = bytes.length * 8;
    const padLen = ((bytes.length + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padLen - 4, bitLen >>> 0, false);
    let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    const w = new Uint32Array(64);
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((w[i-15]>>>7)|(w[i-15]<<25)) ^ ((w[i-15]>>>18)|(w[i-15]<<14)) ^ (w[i-15]>>>3);
        const s1 = ((w[i-2]>>>17)|(w[i-2]<<15)) ^ ((w[i-2]>>>19)|(w[i-2]<<13)) ^ (w[i-2]>>>10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
      }
      let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + _SHA_K[i] + w[i]) >>> 0;
        const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
      }
      h0=(h0+a)>>>0; h1=(h1+b)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;
      h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;
    }
    return [h0,h1,h2,h3,h4,h5,h6,h7].map((x) => x.toString(16).padStart(8, '0')).join('');
  }
  function jsSha256(txt) { return jsSha256U8(new TextEncoder().encode(String(txt))); }
  function vmSha256(txt) { return jsSha256(txt); }

  // ---- Translucent WASM-1 Execution Floor + Bounded Content-Addressed RAM AOT Cache ----
  const WASM_MOD_CACHE_MAX = 64;
  const wasmModCache = new Map(); // sha256(wasmBytes) -> { mod, bytes, compileMs, hits } (LRU bounded)
  const wasmInstances = new Map(); // id -> { inst, bytes, sha256, compileMs, cached }
  let wasmNextId = 1;
  let casVfsDirty = false;
  let wasmBlittedThisFrame = false;
  let lastBlitWasWasm = false;
  let lastWasmMeta = null;
  let wasmOffCanvas = null;
  let wasmOffCtx = null;
  let wasmRampBuf = null;

  function decodeWasmBytes(src) {
    if (typeof src === 'string') {
      const bin = atob(src);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return u8;
    }
    if (Array.isArray(src)) return new Uint8Array(src);
    throw new Error('E_BAD_WASM: expected base64 string or byte list');
  }

  function updateWasmPill(meta) {
    lastWasmMeta = meta;
    if (!meta) {
      wasmPill.style.display = 'none';
      return;
    }
    wasmPill.style.display = 'inline-block';
    const nCached = wasmModCache.size;
    const tag = meta.cached ? ('RAM hit #' + meta.hits) : (meta.compile_ms.toFixed(1) + ' ms AOT');
    wasmPill.textContent = '⚡ AOT: ' + meta.bytes.toLocaleString() + ' B (' + tag + ' · ' + nCached + ' cached)';
    wasmPill.title = 'Content-Addressed AOT Cache (' + nCached + ' .wasm binaries in RAM) — sha256: ' + meta.sha256;
  }

  wasmPill.addEventListener('click', () => {
    if (!lastWasmMeta) return;
    navigator.clipboard?.writeText(lastWasmMeta.sha256).catch(() => {});
    let totalB = 0;
    for (const e of wasmModCache.values()) totalB += e.bytes.length;
    const orig = wasmPill.textContent;
    wasmPill.textContent = 'AOT RAM: ' + wasmModCache.size + ' bins (' + (totalB / 1024).toFixed(1) + ' KiB) · sha copied';
    setTimeout(() => { wasmPill.textContent = orig; }, 1600);
  });

  function indexCas(txt, preferredName) {
    const h = jsSha256(txt);
    casMap.set(h, txt);
    if (vfsSetFn) vfsSetFn('/spell/cas/' + h, txt);
    if (preferredName && !hashToName.has(h)) hashToName.set(h, preferredName);
    return h;
  }

  // ---- Multi-Surface Local Cloud Stage + Async Net Bridge (6-Pin ABI) ----
  const cloudSurfaces = new Map(); // sid -> { el, canvas, ctx, titleEl, w, h, ramp, events }
  function applyCssRamp(col, ramp) {
    if (!ramp || ramp.length !== 6 || typeof col !== 'string') return col;
    const [r0, r1, g0, g1, b0, b1] = ramp.map(Number);
    const mapRgb = (r, g, b) => {
      const lum = (r * 30 + g * 59 + b * 11) / 25500;
      return [
        Math.max(0, Math.min(255, (r0 + lum * r1) | 0)),
        Math.max(0, Math.min(255, (g0 + lum * g1) | 0)),
        Math.max(0, Math.min(255, (b0 + lum * b1) | 0)),
      ];
    };
    if (col[0] === '#' && col.length === 7) {
      const [ar, ag, ab] = mapRgb(parseInt(col.slice(1, 3), 16), parseInt(col.slice(3, 5), 16), parseInt(col.slice(5, 7), 16));
      return 'rgb(' + ar + ',' + ag + ',' + ab + ')';
    }
    if (col[0] === '#' && col.length === 4) {
      const [ar, ag, ab] = mapRgb(parseInt(col[1], 16) * 17, parseInt(col[2], 16) * 17, parseInt(col[3], 16) * 17);
      return 'rgb(' + ar + ',' + ag + ',' + ab + ')';
    }
    return col;
  }
  function syncCloudStageLayout() {
    const tiles = Array.from(cloudSurfaces.values());
    const active = tiles.length > 0;
    cloudStageEl.classList.toggle('active', active);
    crtFrameEl.classList.toggle('hidden-for-cloud', active);
    for (let i = 0; i < tiles.length; i++) {
      // If odd count >= 3, span the final monitor tile cleanly across both columns!
      tiles[i].el.classList.toggle('span2', tiles.length >= 3 && tiles.length % 2 === 1 && i === tiles.length - 1);
    }
  }
  function drawSurfaceCmds(s, cmds) {
    const c = s.ctx;
    const ramp = s.ramp;
    c.save();
    c.textBaseline = 'top';
    for (const it of cmds) {
      if (!Array.isArray(it) || it.length < 2) continue;
      const op = it[0];
      if (op === 'clear') {
        c.fillStyle = applyCssRamp(String(it[1] || '#000000'), ramp);
        c.fillRect(0, 0, s.w, s.h);
      } else if (op === 'rect' && it.length >= 6) {
        const x = Number(it[1]) || 0, y = Number(it[2]) || 0, w = Number(it[3]) || 0, h = Number(it[4]) || 0;
        const col = applyCssRamp(String(it[5] || '#ffffff'), ramp);
        const fill = it.length >= 7 ? Boolean(it[6]) : true;
        if (fill) { c.fillStyle = col; c.fillRect(x, y, w, h); }
        else { c.strokeStyle = col; c.lineWidth = 1; c.strokeRect(x + 0.5, y + 0.5, Math.max(0, w - 1), Math.max(0, h - 1)); }
      } else if (op === 'line' && it.length >= 6) {
        c.strokeStyle = applyCssRamp(String(it[5] || '#ffffff'), ramp);
        c.lineWidth = 1;
        c.beginPath(); c.moveTo(Number(it[1]) + 0.5, Number(it[2]) + 0.5); c.lineTo(Number(it[3]) + 0.5, Number(it[4]) + 0.5); c.stroke();
      } else if (op === 'circle' && it.length >= 5) {
        const col = applyCssRamp(String(it[4] || '#ffffff'), ramp);
        const fill = it.length >= 6 ? Boolean(it[5]) : true;
        c.beginPath(); c.arc(Number(it[1]) || 0, Number(it[2]) || 0, Math.max(0, Number(it[3]) || 0), 0, Math.PI * 2);
        if (fill) { c.fillStyle = col; c.fill(); } else { c.strokeStyle = col; c.stroke(); }
      } else if (op === 'pixel' && it.length >= 4) {
        c.fillStyle = applyCssRamp(String(it[3] || '#ffffff'), ramp);
        c.fillRect(Number(it[1]) | 0, Number(it[2]) | 0, 1, 1);
      } else if (op === 'text' && it.length >= 5) {
        const x = Number(it[1]) || 0, y = Number(it[2]) || 0;
        const txt = String(it[3] || '');
        const col = applyCssRamp(String(it[4] || '#ffffff'), ramp);
        const sc = Math.max(1, Number(it[5]) || 1);
        const fnt = String(it[6] || '8x8');
        const px = (fnt === '5x7' ? 10 : (fnt === '8x16' ? 14 : 11)) * sc;
        c.font = 'bold ' + px + 'px ui-monospace, SFMono-Regular, Menlo, monospace';
        c.fillStyle = col;
        c.fillText(txt, x, y);
      }
    }
    c.restore();
  }

  const hostPorts = {
    surface(cmd, arg) {
      const args = Array.isArray(arg) ? arg : [];
      if (cmd === 'open' && args.length >= 4) {
        const sid = String(args[0]);
        const w = Number(args[1]) || 640;
        const h = Number(args[2]) || 400;
        const title = String(args[3] || sid);
        const badge = String(args[4] || '[surface]');
        const tile = document.createElement('div');
        tile.className = 'cloud-tile';
        tile.dataset.sid = sid;
        const bar = document.createElement('div');
        bar.className = 'cloud-tile-bar';
        const tSpan = document.createElement('span');
        tSpan.className = 'tile-title';
        tSpan.textContent = title;
        const pSpan = document.createElement('span');
        pSpan.className = 'tile-pins';
        pSpan.title = 'Untamperable Host Event Horizon Pin Badge';
        pSpan.textContent = badge;
        bar.appendChild(tSpan);
        bar.appendChild(pSpan);
        const cv = document.createElement('canvas');
        cv.width = w;
        cv.height = h;
        cv.tabIndex = 0;
        tile.appendChild(bar);
        tile.appendChild(cv);
        cloudStageEl.appendChild(tile);
        const rec = { el: tile, canvas: cv, ctx: cv.getContext('2d'), titleEl: tSpan, w, h, ramp: null, events: [] };
        cv.addEventListener('mousedown', (e) => {
          cv.focus();
          const r = cv.getBoundingClientRect();
          const x = Math.floor((e.clientX - r.left) * cv.width / r.width);
          const y = Math.floor((e.clientY - r.top) * cv.height / r.height);
          const btn = e.button === 0 ? 1 : e.button === 1 ? 2 : 3;
          rec.events.push({ type: 'mouse', action: 'down', button: btn, x, y });
          dirty = true;
        });
        cv.addEventListener('keydown', (e) => {
          const k = normKey(e);
          if (['space','left','right','up','down','tab','backspace'].includes(k)) e.preventDefault();
          const txt = (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) ? e.key : '';
          rec.events.push({ type: 'key', key: k, action: 'down', text: txt });
          dirty = true;
        });
        cloudSurfaces.set(sid, rec);
        syncCloudStageLayout();
        return true;
      }
      if (cmd === 'title' && args.length >= 2) {
        const s = cloudSurfaces.get(String(args[0]));
        if (s) s.titleEl.textContent = String(args[1]);
        return true;
      }
      if (cmd === 'filter' && args.length >= 2) {
        const s = cloudSurfaces.get(String(args[0]));
        if (s) s.ramp = Array.isArray(args[1]) ? args[1] : null;
        return true;
      }
      if (cmd === 'draw' && args.length >= 2) {
        const s = cloudSurfaces.get(String(args[0]));
        if (s && Array.isArray(args[1])) drawSurfaceCmds(s, args[1]);
        return true;
      }
      if (cmd === 'blit' && args.length >= 5) {
        const s = cloudSurfaces.get(String(args[0]));
        const rec = wasmInstances.get(String(args[1]));
        if (s && rec && rec.inst.exports.memory) {
          const ptr = Number(args[2]) | 0, w = Number(args[3]) | 0, h = Number(args[4]) | 0;
          const byteLen = w * h * 4;
          const pixels = new Uint8ClampedArray(rec.inst.exports.memory.buffer, ptr, byteLen);
          s.ctx.putImageData(new ImageData(pixels, w, h), 0, 0);
        }
        return true;
      }
      if (cmd === 'present') return true;
      if (cmd === 'poll' && args.length >= 1) {
        const s = cloudSurfaces.get(String(args[0]));
        return s ? s.events.splice(0, s.events.length) : [];
      }
      if (cmd === 'close' && args.length >= 1) {
        const sid = String(args[0]);
        const s = cloudSurfaces.get(sid);
        if (s) {
          s.el.remove();
          cloudSurfaces.delete(sid);
          syncCloudStageLayout();
        }
        return true;
      }
      return null;
    },
    net(cmd, arg) {
      const args = Array.isArray(arg) ? arg : [];
      if (cmd === 'req' && args.length >= 6) {
        const [rid, method, url, hdrs, body, replyCh] = args;
        (async () => {
          let status = 0, text = '', err = null;
          try {
            const init = { method: String(method || 'GET') };
            if (init.method !== 'GET' && init.method !== 'HEAD' && body) init.body = String(body);
            const resp = await fetch(String(url), init);
            status = resp.status;
            text = await resp.text();
          } catch (e) {
            err = String(e && e.message || e);
          }
          try {
            runJson(\`(web/deliver-net! \${JSON.stringify(String(replyCh))} \${JSON.stringify(String(rid))} \${JSON.stringify(String(url))} \${status} \${JSON.stringify(text)} \${err === null ? 'nil' : JSON.stringify(err)})\`);
            dirty = true;
          } catch (_) {}
        })();
        return true;
      }
      return null;
    },
    room(cmd, arg) {
      const args = Array.isArray(arg) ? arg : [];
      if (cmd === 'send' && args.length > 0) {
        if (roomChannel) {
          try { roomChannel.postMessage(String(args[0])); } catch (_) {}
        }
        return true;
      }
      if (cmd === 'poll') {
        const out = roomInbox.splice(0, roomInbox.length);
        return out;
      }
      return null;
    },
    cas(cmd, arg) {
      const args = Array.isArray(arg) ? arg : [];
      if (cmd === 'put' && args.length > 0) {
        const txt = String(args[0]);
        const h = indexCas(txt, null);
        const snapName = 'snap-' + h.slice(0, 8) + '.spell';
        spellFiles[snapName] = txt;
        vfsSetFn('/spell/spells/' + snapName, txt);
        hashToName.set(h, snapName);
        casVfsDirty = true;
        return '/c/' + h;
      }
      if (cmd === 'get' && args.length > 0) {
        const rawRef = String(args[0]).trim();
        const h = rawRef.startsWith('/c/') ? rawRef.slice(3) : rawRef;
        return casMap.has(h) ? casMap.get(h) : null;
      }
      return null;
    },
    wasm(cmd, arg) {
      const args = Array.isArray(arg) ? arg : [];
      if (cmd === 'compile' && args.length > 0) {
        const u8 = decodeWasmBytes(args[0]);
        if (u8.length < 8 || u8[0] !== 0 || u8[1] !== 97 || u8[2] !== 115 || u8[3] !== 109) {
          throw new Error('E_BAD_WASM: missing \\x00asm magic bytes');
        }
        const sha = jsSha256U8(u8);
        let entry = wasmModCache.get(sha);
        let cached = true;
        let compileMs = 0;
        if (!entry) {
          cached = false;
          const t0 = performance.now();
          const mod = new WebAssembly.Module(u8);
          compileMs = performance.now() - t0;
          entry = { mod, bytes: u8, compileMs, hits: 0 };
          if (wasmModCache.size >= WASM_MOD_CACHE_MAX) {
            const oldestKey = wasmModCache.keys().next().value;
            wasmModCache.delete(oldestKey);
          }
          wasmModCache.set(sha, entry);
        } else {
          entry.hits = (entry.hits || 0) + 1;
          // Refresh LRU position
          wasmModCache.delete(sha);
          wasmModCache.set(sha, entry);
        }
        const inst = new WebAssembly.Instance(entry.mod, {
          wasi_snapshot_preview1: {
            fd_write() { return 0; },
            fd_read() { return 0; },
            proc_exit() {},
          },
        });
        if (wasmInstances.size >= 32) {
          const oldest = wasmInstances.keys().next().value;
          wasmInstances.delete(oldest);
        }
        const id = 'w' + (wasmNextId++);
        wasmInstances.set(id, { inst, bytes: u8, sha256: sha, compileMs, cached });
        const meta = {
          id,
          bytes: u8.length,
          sha256: sha,
          compile_ms: Math.round(compileMs * 100) / 100,
          cached,
          hits: entry.hits,
          exports: Object.keys(inst.exports),
        };
        updateWasmPill(meta);
        return meta;
      }
      if (cmd === 'drop' && args.length >= 1) {
        return wasmInstances.delete(String(args[0]));
      }
      if (cmd === 'call' && args.length >= 2) {
        const rec = wasmInstances.get(String(args[0]));
        if (!rec) throw new Error('E_WASM_HANDLE: unknown instance ' + args[0]);
        const fn = rec.inst.exports[String(args[1])];
        if (typeof fn !== 'function') throw new Error('E_WASM_EXPORT: missing fn ' + args[1]);
        const callArgs = args.slice(2).map((v) => (Number(v) | 0));
        const res = fn(...callArgs);
        return typeof res === 'bigint' ? Number(res) : (Number(res) || 0);
      }
      if (cmd === 'blit' && args.length >= 4) {
        const rec = wasmInstances.get(String(args[0]));
        if (!rec || !rec.inst.exports.memory) throw new Error('E_WASM_MEM: missing memory');
        const ptr = Number(args[1]) | 0;
        const w = Number(args[2]) | 0;
        const h = Number(args[3]) | 0;
        const ramp = (Array.isArray(args[4]) && args[4].length === 6) ? args[4] : null;
        const byteLen = w * h * 4;
        const memBuf = rec.inst.exports.memory.buffer;
        if (ptr < 0 || ptr + byteLen > memBuf.byteLength) {
          throw new Error('E_WASM_OOB: blit range exceeds linear memory');
        }
        let pixels = new Uint8ClampedArray(memBuf, ptr, byteLen);
        if (ramp) {
          // Generic 6-parameter luminance ramp [r0, r1, g0, g1, b0, b1] (domain-free!)
          const [r0, r1, g0, g1, b0, b1] = ramp.map(Number);
          if (!wasmRampBuf || wasmRampBuf.length !== byteLen) wasmRampBuf = new Uint8ClampedArray(byteLen);
          for (let i = 0; i < byteLen; i += 4) {
            const lum = (pixels[i] * 30 + pixels[i + 1] * 59 + pixels[i + 2] * 11) / 25500;
            wasmRampBuf[i] = Math.min(255, (r0 + lum * r1) | 0);
            wasmRampBuf[i + 1] = Math.min(255, (g0 + lum * g1) | 0);
            wasmRampBuf[i + 2] = Math.min(255, (b0 + lum * b1) | 0);
            wasmRampBuf[i + 3] = 255;
          }
          pixels = wasmRampBuf;
        }
        if (w === 640 && h === 400) {
          ctx.putImageData(new ImageData(pixels, 640, 400), 0, 0);
        } else {
          if (!wasmOffCanvas || wasmOffCanvas.width !== w || wasmOffCanvas.height !== h) {
            wasmOffCanvas = document.createElement('canvas');
            wasmOffCanvas.width = w;
            wasmOffCanvas.height = h;
            wasmOffCtx = wasmOffCanvas.getContext('2d');
          }
          wasmOffCtx.putImageData(new ImageData(pixels, w, h), 0, 0);
          ctx.imageSmoothingEnabled = false;
          ctx.drawImage(wasmOffCanvas, 0, 0, 640, 400);
        }
        wasmBlittedThisFrame = true;
        lastBlitWasWasm = true;
        return true;
      }
      if (cmd === 'draw2d' && args.length >= 1) {
        // Generic domain-free 2D vector overlay (rect, text) — zero HUD/profiler assumptions in Ribosome!
        const cmds = Array.isArray(args[0]) ? args[0] : [];
        if (cmds.length > 0) {
          ctx.save();
          ctx.textBaseline = 'top';
          for (const it of cmds) {
            if (!Array.isArray(it) || it.length < 2) continue;
            const op = it[0];
            if (op === 'rect' && it.length >= 6) {
              const x = Number(it[1]) || 0, y = Number(it[2]) || 0, w = Number(it[3]) || 0, h = Number(it[4]) || 0;
              const col = String(it[5] || '#ffffff');
              const fill = it.length >= 7 ? Boolean(it[6]) : true;
              if (fill) { ctx.fillStyle = col; ctx.fillRect(x, y, w, h); }
              else { ctx.strokeStyle = col; ctx.lineWidth = 1; ctx.strokeRect(x + 0.5, y + 0.5, w - 1, h - 1); }
            } else if (op === 'text' && it.length >= 4) {
              const x = Number(it[1]) || 0, y = Number(it[2]) || 0;
              const txt = String(it[3] || '');
              const col = String(it[4] || '#ffffff');
              const px = Number(it[5]) || 12;
              ctx.font = 'bold ' + px + 'px ui-monospace, SFMono-Regular, Menlo, monospace';
              ctx.fillStyle = col;
              ctx.fillText(txt, x, y);
            }
          }
          ctx.restore();
        }
        return true;
      }
      if (cmd === 'read' && args.length >= 3) {
        const rec = wasmInstances.get(String(args[0]));
        if (!rec || !rec.inst.exports.memory) return '';
        const ptr = Number(args[1]) | 0;
        const maxLen = Math.max(0, Number(args[2]) | 0);
        const mode = String(args[3] || 'bytes');
        const mem = new Uint8Array(rec.inst.exports.memory.buffer);
        if (ptr < 0 || ptr >= mem.length) return mode === 'bytes' ? [] : '';
        if (mode === 'cstr') {
          let end = ptr;
          const lim = Math.min(mem.length, ptr + (maxLen || 256));
          while (end < lim && mem[end] !== 0) end++;
          return new TextDecoder('utf-8', { fatal: false }).decode(mem.subarray(ptr, end));
        }
        const safeLen = Math.min(maxLen, mem.length - ptr);
        const slice = mem.subarray(ptr, ptr + safeLen);
        if (mode === 'utf8') return new TextDecoder('utf-8', { fatal: false }).decode(slice);
        return Array.from(slice);
      }
      if (cmd === 'write-i32' && args.length >= 3) {
        const rec = wasmInstances.get(String(args[0]));
        if (!rec || !rec.inst.exports.memory) return false;
        const ptr = Number(args[1]) | 0;
        const val = Number(args[2]) | 0;
        new DataView(rec.inst.exports.memory.buffer).setInt32(ptr, val, true);
        return true;
      }
      if (cmd === 'blitted?') {
        const was = wasmBlittedThisFrame;
        wasmBlittedThisFrame = false;
        return was;
      }
      return null;
    },
  };

  // ---- Dual-Tier Shimu Boot (Tier-1 WASM32 + Tier-0 JS Fallback) ----
  const params = new URLSearchParams(location.search);
  const forceJs = params.get('rt') === 'js';

  if (!forceJs && WASM_DEFLATE_B64 && typeof WebAssembly !== 'undefined' && typeof DecompressionStream !== 'undefined' && window.ShimuWasm) {
    try {
      const tW0 = performance.now();
      const wasmBytes = await inflateRawBytes(b64ToU8(WASM_DEFLATE_B64));
      const wvm = await window.ShimuWasm.createVM({
        wasmBytes,
        vfs,
        allow: ['core', 'fs-read', 'gui', 'audio', 'crypto-hash'],
        ports: hostPorts,
        canvas,
        maxMemoryMB: 64,
      });
      activeRuntime = 'wasm32';
      runJson = (code) => wvm.run(code);
      vfsSetFn = (p, txt) => wvm.vfsSet(p, txt);
      rtPill.textContent = 'Shimu WASM32 (' + Math.round(performance.now() - tW0) + ' ms boot)';
      rtPill.classList.add('wasm');
    } catch (e) {
      console.warn('Shimu WASM32 unavailable, falling back to Tier-0 JS:', e);
    }
  }

  if (activeRuntime !== 'wasm32') {
    hiddenCanvasWrap = document.createElement('div');
    hiddenCanvasWrap.style.display = 'none';
    document.body.appendChild(hiddenCanvasWrap);
    const jvm = window.Shimu.createVM({
      vfs,
      allow: ['core', 'fs-read', 'gui', 'audio', 'crypto-hash'],
      ports: hostPorts,
      canvasContainer: hiddenCanvasWrap,
    });
    jvm.run(\`
      (when (not (try (fn? fs/file?) (catch _ false))) (defn fs/file? (p) (fs/exists? p)))
      (def _orig_str_join str/join)
      (defn str/join (a b) (if (list? a) (_orig_str_join b a) (_orig_str_join a b)))
    \`);
    runJson = (code) => JSON.parse(window.Shimu.valToJson(jvm.run(code)));
    vfsSetFn = (p, txt) => { vfs.set(p, txt); };
    rtPill.textContent = 'Shimu JS (Tier-0)';
  }

  rtPill.addEventListener('click', () => {
    const next = activeRuntime === 'wasm32' ? '?rt=js' : '';
    location.href = location.pathname + next + location.hash;
  });

  // Boot vmsdk.shimu + SPELL/1 Level-1 boot.shimu + 6-Pin Local Cloud kernel (machine.shimu lazy-loads in spell0.spell!)
  runJson(PAYLOAD.vmsdk);
  runJson(PAYLOAD.boot);
  runJson(PAYLOAD.cloud);

  runJson(\`
    (def _WEB_BEEPS (list))
    (defn vmsdk/beep! (hw freq-hz dur-ms)
      (set! _WEB_BEEPS (push _WEB_BEEPS (list (to-int freq-hz) (to-int dur-ms))))
      (assoc hw "beeps" (+ (get hw "beeps" 0) 1)))
    (defn web/drain-beeps! ()
      (let ((out _WEB_BEEPS)) (set! _WEB_BEEPS (list)) out))

    (def HW (vmsdk/new (map "backend" "browser" "audio" false)))
    (def HW_REF (map "get" (fn () HW) "set" (fn (nh) (set! HW nh) nh)))
    (def CRT_PIN   (vmsdk/pin HW_REF))
    (def ROOM_PIN  (fn (cmd args) (host/call "room" cmd args)))
    (def CAS_PIN   (fn (cmd args) (host/call "cas"  cmd args)))
    (def WASM_PIN  (fn (cmd args) (host/call "wasm" cmd args)))
    (def CLOCK_PIN (fn (cmd _args)
                     (cond ((= cmd "mono-ms") (sys/mono-ms))
                           (else (error (str "clock pin: unknown command '" cmd "'"))))))
    (def CUR_M nil)
    (def CUR_MODE nil)
    (def XRAY_M nil)
    (def XRAY_ON false)

    (defn web/resolve (ref)
      (let ((clean (str/trim (to-str ref))))
        (let ((cas-h (boot/cas-hex clean)))
          (cond
            ((not (nil? cas-h))
             (if (fs/exists? (str "/spell/cas/" cas-h))
               (list (str "/c/" (str/slice cas-h 0 12)) (fs/read (str "/spell/cas/" cas-h)))
               (error (str "E_NOT_FOUND: '" clean "' not in Sea CAS"))))
            ((or (= (str/len clean) 0) (str/starts-with? clean "/") (str/contains? clean ".."))
             (error (str "E_NOT_FOUND: unconfined ref '" clean "'")))
            ((fs/exists? (str "/spell/spells/" clean))
             (list clean (fs/read (str "/spell/spells/" clean))))
            ((fs/exists? (str "/spell/spells/" clean ".spell"))
             (list (str clean ".spell") (fs/read (str "/spell/spells/" clean ".spell"))))
            (else (error (str "E_NOT_FOUND: '" clean "' not resolved in Sea VFS")))))))

    ; 6-Pin Local Cloud Kernel mounted in browser (surface, proc, chan, net, cas, clock)
    (def CLOUD_CAS_OBJ  (cloud/new-cas))
    (def CLOUD_CHAN_OBJ (cloud/new-chan))
    (def CLOUD_CHAN_PIN (get CLOUD_CHAN_OBJ "pin"))
    (def CLOUD_NET_OBJ  (cloud/new-net CLOUD_CHAN_PIN (map "async_host" true)))
    (def CLOUD_SURF_MGR (cloud/new-surface-manager (map "backend" "browser-host" "max_surfaces" 8)))
    (def CLOUD_RESOLVE  ((get CLOUD_CAS_OBJ "resolver") web/resolve))
    (def CLOUD_PROC_MGR (cloud/new-proc-manager (map "resolve" CLOUD_RESOLVE "cas" CLOUD_CAS_OBJ "clock" CLOCK_PIN)))
    (def CLOUD_ROOT_SURF ((get CLOUD_SURF_MGR "open!") (map "w" 640 "h" 400 "title" "Root" "root" true) true))
    (def CLOUD_PROC_PIN  ((get CLOUD_PROC_MGR "make-pin") (map "net" true "proc" true "cas" true "surface" true "chan" true) false))
    (def CLOUD_CAS_PIN
      (fn (cmd av)
        (cond
          ((and (= cmd "put") (> (len av) 0))
           (let ((ref ((get CLOUD_CAS_OBJ "put!") (nth av 0))))
             (try (host/call "cas" "put" (list (nth av 0))) (catch _ nil))
             ref))
          (else ((get CLOUD_CAS_OBJ "pin") cmd av)))))

    (defn web/deliver-net! (reply-ch rid url status body err)
      (CLOUD_CHAN_PIN "send" (list reply-ch (map "id" rid "url" url "status" status "body" body "err" err))))

    (def PINS
      (let ((base (map "crt" CRT_PIN "room" ROOM_PIN "cas" CLOUD_CAS_PIN "wasm" WASM_PIN "clock" CLOCK_PIN
                       "surface" CLOUD_ROOT_SURF "proc" CLOUD_PROC_PIN "chan" CLOUD_CHAN_PIN
                       "net" (get CLOUD_NET_OBJ "pin"))))
        (if (defined? cc/compile)
          (assoc base "cc" (fn (cmd args)
                             (cond ((and (= cmd "compile-wasm") (> (len args) 0))
                                    (cc/compile (to-str (nth args 0)) (map "target" "wasm32" "preamble" false)))
                                   (else (error (str "cc pin: unknown command '" cmd "'"))))))
          base)))

    (defn capture-mode ()
      (if (= (get HW "mode") "text")
        (list "text" (get HW "tcols") (get HW "trows"))
        (list "video" (get HW "vw") (get HW "vh"))))

    (defn apply-mode! (md)
      (when (not (nil? md))
        (set! HW (vmsdk/set-mode! HW (nth md 0) (nth md 1) (nth md 2)))))

    (defn web/boot-spell! (src name)
      (when (and (map? CUR_M) (fn? (get CUR_M "dispose!" nil)))
        (try ((get CUR_M "dispose!")) (catch _ nil)))
      ((get CLOUD_PROC_MGR "kill-all!"))
      (let ((m (boot/run src name PINS "/spell/spells" (map "resolve" CLOUD_RESOLVE))))
        (set! CUR_M m)
        (set! CUR_MODE (capture-mode))
        (set! XRAY_ON false)
        (map "tick"    ((get m "has-hook?") "tick")
             "fps"     (get m "fps" 30)
             "clocks"  (get m "clocks" "event-driven")
             "lineage" ((get m "lineage"))
             "pins"    ((get m "pins"))
             "readers" ((get m "readers"))
             "ops"     ((get m "user_ops")))))

    (defn web/toggle-xray! ()
      (if XRAY_ON
        (do
          (set! XRAY_ON false)
          (apply-mode! CUR_MODE)
          (list false ((get CUR_M "has-hook?") "tick")))
        (do
          (when (nil? XRAY_M)
            (set! XRAY_M (boot/load "xray" PINS "/spell/spells" (map "resolve" web/resolve))))
          (set! HW (vmsdk/set-mode! HW "text" 80 25))
          ((get XRAY_M "set-inspect!") CUR_M)
          (set! XRAY_ON true)
          (list true false))))

    (defn active-machine () (if XRAY_ON XRAY_M CUR_M))

    (defn web/send-key! (k act txt)
      (let ((m (active-machine)))
        (when (not (nil? m))
          ((get m "hook!") "key" (list k act txt)))))

    (defn web/send-mouse! (act btn wx wy)
      (let ((m (active-machine)))
        (when (not (nil? m))
          (let ((tev (vmsdk/translate-event HW (map "type" "mouse" "action" act "button" btn "x" wx "y" wy))))
            ((get m "hook!") "mouse" (list act btn (get tev "vx" 0) (get tev "vy" 0)))))))

    (defn web/step-frame! (do-tick)
      (set! HW (assoc HW "ticks" (+ (get HW "ticks" 0) 1)))
      (let ((m (active-machine)))
        (when (not (nil? m))
          (when do-tick ((get m "hook!") "tick" (list)))
          ((get m "hook!") "draw" (list))
          (when (not (host/call "wasm" "blitted?" (list)))
            (set! HW (vmsdk/present! HW)))))
      (web/drain-beeps!))
  \`);

  // ---- Mounted Sea Drivers (User-Toggleable!) ----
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

  function ghRefToUrl(ref) {
    if (!ref.startsWith('gh:')) return null;
    const parts = ref.slice(3).split('/');
    if (parts.length < 3) return null;
    const owner = parts[0];
    const repoAt = parts[1];
    const rest = parts.slice(2).join('/');
    const at = repoAt.indexOf('@');
    const repo = at < 0 ? repoAt : repoAt.slice(0, at);
    const branch = at < 0 ? 'main' : repoAt.slice(at + 1);
    return 'https://raw.githubusercontent.com/' + owner + '/' + repo + '/' + branch + '/' + rest;
  }

  async function fetchOneSeaRef(ref) {
    const clean = String(ref || '').trim();
    if (!clean) throw new Error('E_BAD_HEADER: empty Sea reference');

    // 1. Local VFS
    if (enabledDrivers.vfs) {
      if (spellFiles[clean] !== undefined) return { name: clean, raw: spellFiles[clean], source: 'vfs' };
      if (spellFiles[clean + '.spell'] !== undefined) return { name: clean + '.spell', raw: spellFiles[clean + '.spell'], source: 'vfs' };
    }

    // 2. Content-Addressed /c/<64-hex> with strict cryptographic SHA-256 verification (E_INTEGRITY!)
    if (/^\\/c\\/[0-9a-f]{64}$/.test(clean)) {
      const expected = clean.slice(3);
      if (casMap.has(expected)) {
        const raw = casMap.get(expected);
        const nm = hashToName.get(expected) || ('c-' + expected.slice(0, 10) + '.spell');
        return { name: nm, raw, source: 'cas-local' };
      }
      if (!enabledDrivers.cas) throw new Error('E_NOT_FOUND: cas:/c/ driver is disabled for ' + clean);
      for (const gw of CAS_GATEWAYS) {
        try {
          const url = gw.replace(/\\/$/, '') + '/c/' + expected;
          const resp = await fetch(url);
          if (!resp.ok) continue;
          const raw = await resp.text();
          const actual = vmSha256(raw);
          if (actual !== expected) {
            throw new Error('E_INTEGRITY: ' + clean + ' digest mismatch from ' + gw + ' (got ' + actual + ')');
          }
          const nm = 'c-' + expected.slice(0, 10) + '.spell';
          spellFiles[nm] = raw;
          vfsSetFn('/spell/spells/' + nm, raw);
          indexCas(raw, nm);
          return { name: nm, raw, source: 'cas:' + gw };
        } catch (err) {
          if (String(err && err.message || err).includes('E_INTEGRITY')) throw err;
        }
      }
      throw new Error('E_NOT_FOUND: ' + clean + ' not found in mounted /c/ gateways');
    }

    // 3. GitHub gh:<owner>/<repo>[@<ref>]/<path>
    if (clean.startsWith('gh:')) {
      if (!enabledDrivers.gh) throw new Error('E_NOT_FOUND: gh: driver is disabled for ' + clean);
      const url = ghRefToUrl(clean);
      if (!url) throw new Error('E_NOT_FOUND: invalid gh: ref ' + clean);
      const resp = await fetch(url);
      if (!resp.ok) throw new Error('E_NOT_FOUND: GitHub HTTP ' + resp.status + ' for ' + clean);
      const raw = await resp.text();
      const base = clean.split('/').pop() || 'remote.spell';
      const fname = base.endsWith('.spell') ? base : (base + '.spell');
      // Store under both exact ref and basename so #! gh:... resolves seamlessly
      spellFiles[fname] = raw;
      vfsSetFn('/spell/spells/' + clean, raw);
      vfsSetFn('/spell/spells/' + fname, raw);
      indexCas(raw, fname);
      return { name: fname, raw, source: 'gh' };
    }

    // 4. Direct web:https://... or https://...
    if (clean.startsWith('web:') || clean.startsWith('https://')) {
      if (!enabledDrivers.web) throw new Error('E_NOT_FOUND: web: driver is disabled for ' + clean);
      const url = clean.startsWith('web:') ? clean.slice(4) : clean;
      const resp = await fetch(url);
      if (!resp.ok) throw new Error('E_NOT_FOUND: Web HTTP ' + resp.status + ' for ' + url);
      const raw = await resp.text();
      const base = url.split('/').pop().split('?')[0] || 'web.spell';
      const fname = base.endsWith('.spell') ? base : (base + '.spell');
      spellFiles[fname] = raw;
      vfsSetFn('/spell/spells/' + clean, raw);
      vfsSetFn('/spell/spells/' + fname, raw);
      indexCas(raw, fname);
      return { name: fname, raw, source: 'web' };
    }

    throw new Error('E_NOT_FOUND: no mounted Sea driver resolved "' + clean + '"');
  }

  function extractShebangRef(src) {
    if (!src || !src.startsWith('#!')) return null;
    const nl = src.indexOf('\\n');
    const line = (nl < 0 ? src.slice(2) : src.slice(2, nl)).replace(/\\r$/, '').trim();
    if (!line) return null;
    return line.split(/[ \\t]+/)[0];
  }

  async function preResolveSea(src, seenRefs) {
    const seen = seenRefs || new Set();
    let cur = src;
    for (let hop = 0; hop < 16; hop++) {
      const ref = extractShebangRef(cur);
      if (!ref || seen.has(ref)) break;
      seen.add(ref);
      // Also pre-resolve targets inside #! alias headers!
      if (ref === 'alias' || ref === 'alias.spell') {
        const lines = cur.split('\\n');
        for (let i = 1; i < lines.length; i++) {
          const t = lines[i].trim();
          if (t === '---') {
            await preResolveSea(lines.slice(i + 1).join('\\n'), seen);
            break;
          }
          const eq = t.indexOf('=');
          if (eq > 0 && !t.startsWith(';')) {
            const tgt = t.slice(eq + 1).trim();
            if (tgt && !seen.has(tgt)) {
              try {
                const fetched = await fetchOneSeaRef(tgt);
                await preResolveSea(fetched.raw, seen);
              } catch (_) {}
            }
          }
        }
      }
      // If curried wrapper (e.g. #! amber-crt followed by #! csv-sheet), pre-resolve line 2 too!
      const nl = cur.indexOf('\\n');
      if (nl >= 0) {
        const rest = cur.slice(nl + 1);
        if (rest.startsWith('#!')) {
          await preResolveSea(rest, seen);
        }
      }
      const res = await fetchOneSeaRef(ref);
      cur = res.raw;
    }
  }

  // ---- IDE State ----
  let viewingFile = null;
  let runningCart = 'tiny_1kb.spell';
  let navHist = [];
  let navIdx = -1;
  let peekOpen = false;
  let paused = false;
  let hasTickLoop = true;
  let dirty = true;
  let pendingMove = null;
  let liveMeta = { clocks: '', lineage: [], pins: ['crt'], readers: [], ops: [] };
  let curTrueName = '';

  function resolveRefName(ref) {
    const clean = String(ref || '').trim();
    if (!clean) return null;
    if (/^\\/c\\/[0-9a-f]{64}$/.test(clean)) {
      const h = clean.slice(3);
      return hashToName.get(h) || null;
    }
    if (spellFiles[clean] !== undefined) return clean;
    if (spellFiles[clean + '.spell'] !== undefined) return clean + '.spell';
    const base = clean.split('/').pop();
    if (base && spellFiles[base] !== undefined) return base;
    return null;
  }

  function computeStaticTower(fname) {
    const chain = [];
    const seen = new Set();
    let cur = fname;
    while (cur && !seen.has(cur) && spellFiles[cur] !== undefined) {
      seen.add(cur);
      chain.unshift(cur);
      const src = spellFiles[cur];
      const ref = extractShebangRef(src);
      // If line 2 is ALSO #! (curried attenuator like amber-crt -> csv-sheet), include line-2 parent too
      const nl = src.indexOf('\\n');
      if (nl >= 0) {
        const ref2 = extractShebangRef(src.slice(nl + 1));
        const tgt2 = ref2 ? resolveRefName(ref2) : null;
        if (tgt2 && !seen.has(tgt2)) {
          seen.add(tgt2);
          chain.unshift(tgt2);
        }
      }
      cur = ref ? resolveRefName(ref) : null;
    }
    return chain;
  }

  function escapeHtml(s) {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  // ---- Live Machine-Driven Syntax & Provenance Mirror ----
  const KW_SET = new Set(['reg','local','set','if','else','while','return','opcode','reader','on','use','def','def-imm','end','begin','then','repeat','defn','let','fn','map','list','cond']);
  function highlightLine(line, lineNo, readerNames, opNames) {
    if (lineNo === 0 && line.startsWith('#!')) {
      return '<span class="tok-shebang">' + escapeHtml(line) + '</span>';
    }
    if (lineNo === 1 && line.startsWith('#!')) {
      return '<span class="tok-shebang">' + escapeHtml(line) + '</span>';
    }
    let codePart = line, comPart = '';
    let inStr = false, esc = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\\\') esc = true;
        else if (ch === '"') inStr = false;
      } else if (ch === '"') {
        inStr = true;
      } else if (ch === ';') {
        codePart = line.slice(0, i);
        comPart = line.slice(i);
        break;
      }
    }
    let out = '';
    const re = /"(?:\\\\.|[^"\\\\])*"|[A-Za-z_@#][A-Za-z0-9_.*?!-]*|-?\\b\\d+\\b|\\s+|./g;
    let m;
    while ((m = re.exec(codePart)) !== null) {
      const t = m[0];
      const e = escapeHtml(t);
      if (t[0] === '"') out += '<span class="tok-str">' + e + '</span>';
      else if (/^-?\\d+$/.test(t)) out += '<span class="tok-num">' + e + '</span>';
      else if (readerNames.some((r) => t === r || (r.endsWith('.') && t.startsWith(r))))
        out += '<span class="tok-reader">' + e + '</span>';
      else if (opNames.has(t))
        out += '<span class="tok-op">' + e + '</span>';
      else if (KW_SET.has(t))
        out += '<span class="tok-kw">' + e + '</span>';
      else out += e;
    }
    if (comPart) out += '<span class="tok-com">' + escapeHtml(comPart) + '</span>';
    return out;
  }

  function renderMirrorAndGutter() {
    const src = tapeEl.value;
    const lines = src.split('\\n');
    const readerNames = (liveMeta.readers || []).map((r) => r[0]).filter((r) => r && r.length > 0);
    const opNames = new Set((liveMeta.ops || []).map((o) => o[0]));
    let htmlLines = '';
    let gutLines = '';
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

  function updateTrueNameBadge(src, fname) {
    try {
      curTrueName = indexCas(src, fname);
      trueNamePill.textContent = 'sha256: ' + curTrueName.slice(0, 12) + '..';
    } catch (_) {}
  }

  trueNamePill.addEventListener('click', async () => {
    if (!curTrueName) return;
    const snippet = '#! /c/' + curTrueName;
    try { await navigator.clipboard.writeText(snippet); } catch (_) {}
    const orig = trueNamePill.textContent;
    trueNamePill.textContent = 'Copied #! /c/' + curTrueName.slice(0, 8) + '..';
    setTimeout(() => { trueNamePill.textContent = orig; }, 1400);
  });

  // ---- Pure DNA-Driven Sea Explorer (catalog.spell) + Sea Constellation Graph ----
  function renderToolButtons() {
    const bar = document.getElementById('inj-bar');
    if (!bar) return;
    bar.innerHTML = catalogState.tools.map((t) =>
      '<button class="tiny inj-btn" data-inj="' + escapeHtml(t.tag) + '" title="' + escapeHtml(t.desc) + '">+ #! ' + escapeHtml(t.tag) + '</button>'
    ).join('');
    for (const btn of bar.querySelectorAll('.inj-btn')) {
      btn.addEventListener('click', () => toggleCascadeTool(btn.dataset.inj));
    }
    syncInjBtns();
  }

  function renderVfsTree() {
    parseCatalog();
    const allNames = Object.keys(spellFiles);
    const listed = new Set();
    function itemHtml(f) {
      const sh = extractShebangRef(spellFiles[f]);
      const cls = ['vfs-item', f === viewingFile ? 'viewing' : '', f === runningCart ? 'running' : ''].filter(Boolean).join(' ');
      const tag = f === 'catalog.spell' ? 'atlas' : (sh ? ('#!' + (sh.length > 10 ? sh.slice(0, 9) + '…' : sh)) : 'floor');
      return '<div class="' + cls + '" data-file="' + escapeHtml(f) + '"><span class="dot"></span><span class="fname">' + escapeHtml(f) + '</span><span class="tag">' + escapeHtml(tag) + '</span></div>';
    }
    let html = '';
    for (let si = 0; si < catalogState.shelves.length; si++) {
      const sh = catalogState.shelves[si];
      const sty = si === 0 ? ' style="color:var(--ok)"' : '';
      html += '<div class="vfs-group"' + sty + '>' + escapeHtml(sh.title) + '</div>';
      for (const f of sh.items) { listed.add(f); html += itemHtml(f); }
    }
    const extraWorlds = allNames.filter((f) => !listed.has(f) && isWorldFile(f)).sort();
    if (extraWorlds.length > 0) {
      html += '<div class="vfs-group">Live Sea / Sealed</div>' + extraWorlds.map((f) => { listed.add(f); return itemHtml(f); }).join('');
    }
    const layers = allNames.filter((f) => !listed.has(f)).sort((a, b) => {
      if (a === 'catalog.spell') return -1;
      if (b === 'catalog.spell') return 1;
      const ta = catalogState.toolSet.has(a) ? 0 : 1;
      const tb = catalogState.toolSet.has(b) ? 0 : 1;
      return ta !== tb ? ta - tb : a.localeCompare(b);
    });
    html += '<div class="vfs-group">Languages &amp; DNA</div>' + layers.map(itemHtml).join('');
    vfsTreeEl.innerHTML = html;

    for (const el of vfsTreeEl.querySelectorAll('.vfs-item')) {
      el.addEventListener('click', () => openFile(el.dataset.file, true, isWorldFile(el.dataset.file)));
    }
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

    // Compute active glowing ancestor set strictly from runningCart + total leveraged bytes!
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
      '<span>STANDING ON: <b>' + escapeHtml(runningCart) + '</b></span>' +
      '<span>·</span><span>' + activeSpine.size + ' layers (' + spineBytes.toLocaleString() + ' B leveraged from ' + names.length + '-node Sea)</span>' +
      '<span class="spacer"></span><span style="color:var(--cyan)">Click world to boot · click language to inspect</span>';

    // Group nodes by depth column (0 = [wasm32] Floor)
    const cols = Array.from({ length: maxD + 1 }, () => []);
    cols[0].push('__FLOOR__');
    for (const f of names) cols[depthMap.get(f)].push(f);
    for (let c = 1; c < cols.length; c++) {
      cols[c].sort((a, b) => {
        const sa = activeSpine.has(a) ? 0 : 1;
        const sb = activeSpine.has(b) ? 0 : 1;
        return sa !== sb ? sa - sb : a.localeCompare(b);
      });
    }

    const colW = 148, nodeW = 122, nodeH = 22, rowGap = 27, padX = 14, padY = 24;
    const maxRows = Math.max(...cols.map((c) => c.length));
    const svgW = Math.max(620, padX * 2 + cols.length * colW);
    const svgH = Math.max(358, padY * 2 + maxRows * rowGap);
    const pos = new Map();
    for (let c = 0; c < cols.length; c++) {
      const list = cols[c];
      const totalH = list.length * rowGap;
      const startY = Math.max(padY, Math.floor((svgH - totalH) / 2));
      for (let r = 0; r < list.length; r++) {
        pos.set(list[r], { x: padX + c * colW, y: startY + r * rowGap });
      }
    }

    let dimEdgesSvg = '';
    let hotEdgesSvg = '';
    for (const f of names) {
      const to = pos.get(f);
      const ps = directParents(f);
      const sources = ps.length > 0 ? ps : ['__FLOOR__'];
      for (const p of sources) {
        const fr = pos.get(p);
        if (!fr || !to) continue;
        const hot = activeSpine.has(f) && (p === '__FLOOR__' || activeSpine.has(p));
        const x1 = fr.x + nodeW, y1 = fr.y + nodeH / 2;
        const x2 = to.x, y2 = to.y + nodeH / 2;
        const mx = (x1 + x2) / 2;
        const path = '<path d="M' + x1 + ' ' + y1 + ' C' + mx + ' ' + y1 + ' ' + mx + ' ' + y2 + ' ' + x2 + ' ' + y2 + '" fill="none" stroke="' +
          (hot ? '#ffe066' : '#25324a') + '" stroke-width="' + (hot ? '2.4' : '1') + '" opacity="' + (hot ? '0.96' : '0.55') + '"/>';
        if (hot) hotEdgesSvg += path; else dimEdgesSvg += path;
      }
    }

    let nodesSvg = '';
    for (const [id, pt] of pos.entries()) {
      const isFloor = id === '__FLOOR__';
      const hot = isFloor || activeSpine.has(id);
      const isRun = id === runningCart;
      const isView = id === viewingFile && !isRun;
      const isMach = isLayerFile(id);
      const fill = isFloor ? '#12291f' : (isRun ? '#2f2010' : (hot ? '#182b3f' : (isMach ? '#131926' : '#111520')));
      const stroke = isFloor ? '#7bf1a8' : (isRun ? '#e05a2b' : (isView ? '#a78bfa' : (hot ? '#5ce1e6' : '#2c374f')));
      const label = isFloor ? ('[' + activeRuntime + ' floor]') : id.replace(/\\.spell$/, '');
      const shortLbl = label.length > 16 ? label.slice(0, 15) + '…' : label;
      const titleTxt = isFloor ? 'Translucent Floor substrate' : (id + ' (' + (spellFiles[id] || '').length + ' B)');
      nodesSvg += '<g class="g-node" data-gnode="' + escapeHtml(id) + '"><title>' + escapeHtml(titleTxt) + '</title>' +
        '<rect x="' + pt.x + '" y="' + pt.y + '" width="' + nodeW + '" height="' + nodeH + '" rx="5" fill="' + fill + '" stroke="' + stroke + '" stroke-width="' + (hot || isView ? '1.8' : '1') + '"' + (isView ? ' stroke-dasharray="3,2"' : '') + '/>' +
        '<text x="' + (pt.x + 8) + '" y="' + (pt.y + 15) + '" fill="' + (hot || isView ? '#ffffff' : '#8fa0ba') + '" font-family="ui-monospace,monospace" font-size="10.5">' + escapeHtml(shortLbl) + '</text></g>';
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
          graphWrapEl.classList.remove('open');
          codeWrapEl.classList.remove('hidden');
          graphBtn.classList.remove('active');
          graphBtn.textContent = '✦ Sea Graph';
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
    let html = '<span class="tower-node ribosome" title="Compiled C99 Shimu Translucent Floor">[' + activeRuntime + ']</span>';
    for (const f of tower) {
      html += '<span class="tower-sep">›</span><span class="tower-node ' + (f === viewingFile ? 'current' : '') + '" data-jump="' + escapeHtml(f) + '">' + escapeHtml(f) + '</span>';
    }
    if (viewingFile !== runningCart) {
      html += '<span class="spacer"></span><button class="tiny" id="btn-back-running">Running: ' + escapeHtml(runningCart) + ' ↩</button>';
    }
    towerBarEl.innerHTML = html;
    for (const el of towerBarEl.querySelectorAll('[data-jump]')) {
      el.addEventListener('click', () => openFile(el.dataset.jump, true, false));
    }
    const br = document.getElementById('btn-back-running');
    if (br) br.addEventListener('click', () => openFile(runningCart, true, false));

    const ref = extractShebangRef(tapeEl.value);
    const target = ref ? resolveRefName(ref) : null;
    if (ref && target) {
      shebangBarEl.classList.add('visible');
      shebangBarEl.innerHTML =
        '<span>↳ Line 1 delegates to</span>' +
        '<span class="shebang-link" id="sb-open">#! ' + escapeHtml(ref) + ' → ' + escapeHtml(target) + ' ↗</span>' +
        '<button class="tiny" id="sb-peek">' + (peekOpen ? '▾ Hide Peek' : '▸ Peek Inline') + '</button>';
      document.getElementById('sb-open').addEventListener('click', () => openFile(target, true, false));
      document.getElementById('sb-peek').addEventListener('click', () => { peekOpen = !peekOpen; renderTowerAndShebang(); });
      if (peekOpen) {
        const psrc = spellFiles[target] || '';
        const pref = extractShebangRef(psrc);
        const ptgt = pref ? resolveRefName(pref) : null;
        peekDrawerEl.classList.add('open');
        peekDrawerEl.innerHTML =
          '<div class="peek-head"><span>PEEK: ' + escapeHtml(target) + ' (' + psrc.split('\\n').length + ' lines)</span>' +
          '<button class="tiny" id="pk-edit">Open &amp; Edit ' + escapeHtml(target) + ' ↗</button>' +
          (ptgt ? '<button class="tiny" id="pk-parent">Jump parent #! ' + escapeHtml(pref) + ' → ' + escapeHtml(ptgt) + '</button>' : '') +
          '</div>' + escapeHtml(psrc);
        document.getElementById('pk-edit').addEventListener('click', () => openFile(target, true, false));
        const pp = document.getElementById('pk-parent');
        if (pp) pp.addEventListener('click', () => openFile(ptgt, true, false));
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
    const pins = (liveMeta.pins || []).join(', ') || 'none';
    let html = '<span class="chip meta">' + escapeHtml(liveMeta.clocks || 'event-driven') + '</span>' +
               '<span class="chip meta">pins: [' + escapeHtml(pins) + ']</span>';
    for (const [rd, orig] of (liveMeta.readers || [])) {
      html += '<span class="chip reader" data-def-file="' + escapeHtml(orig) + '" data-def-sym="' + escapeHtml(rd) + '" title="Click to jump to reader in ' + escapeHtml(orig) + '">reader ' + escapeHtml(rd) + ' ← ' + escapeHtml(orig.replace('.spell','')) + '</span>';
    }
    const ops = (liveMeta.ops || []).slice(0, 7);
    for (const [op, orig] of ops) {
      if (orig && spellFiles[orig] !== undefined) {
        html += '<span class="chip op" data-def-file="' + escapeHtml(orig) + '" data-def-sym="' + escapeHtml(op) + '" title="Click to jump to ' + escapeHtml(op) + ' in ' + escapeHtml(orig) + '">' + escapeHtml(op) + ' ← ' + escapeHtml(orig.replace('.spell','')) + '</span>';
      }
    }
    provStripEl.innerHTML = html;
    for (const el of provStripEl.querySelectorAll('[data-def-file]')) {
      el.addEventListener('click', () => jumpToSymbol(el.dataset.defFile, el.dataset.defSym));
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
      if (ln.includes('reader ' + sym) || ln.includes('opcode ' + sym) || ln.includes('def ' + sym) || ln.includes('def-imm ' + sym) || ln.includes('(defn ' + sym)) {
        hitLine = i;
        break;
      }
    }
    if (hitLine < 0) {
      const quoted = '"' + sym + '"';
      for (let i = 0; i < lines.length; i++) {
        if (lines[i].includes(quoted) || lines[i].includes(sym)) { hitLine = i; break; }
      }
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

  // Ctrl+Click (or Cmd+Click) anywhere inside editor jumps straight to #! / reader / opcode origin!
  tapeEl.addEventListener('click', (e) => {
    if (!e.ctrlKey && !e.metaKey) return;
    const pos = tapeEl.selectionStart || 0;
    const src = tapeEl.value;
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
      if (tok === rd || (rd.endsWith('.') && tok.startsWith(rd))) {
        jumpToSymbol(orig, rd);
        return;
      }
    }
    for (const [op, orig] of (liveMeta.ops || [])) {
      if (tok === op && orig) {
        jumpToSymbol(orig, op);
        return;
      }
    }
    // Check use <name>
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
      const tag = btn.dataset.inj;
      const on = active.has(tag);
      btn.classList.toggle('active', on);
      btn.textContent = (on ? '✓ #! ' : '+ #! ') + tag;
    }
  }

  async function toggleCascadeTool(tag) {
    if (!viewingFile || isLayerFile(viewingFile)) return;
    const lines = (tapeEl.value || '').split('\\n');
    let headEnd = 0;
    let foundIdx = -1;
    while (headEnd < lines.length && lines[headEnd].trim().startsWith('#!')) {
      if (lines[headEnd].trim().slice(2).trim().replace(/\\.spell$/, '') === tag) {
        foundIdx = headEnd;
      }
      headEnd++;
    }
    if (foundIdx >= 0) {
      lines.splice(foundIdx, 1);
    } else {
      const wantPrio = catalogState.toolPrio[tag] ?? 2;
      let insAt = 0;
      while (insAt < headEnd) {
        const curTag = lines[insAt].trim().slice(2).trim().replace(/\\.spell$/, '');
        const curPrio = catalogState.toolPrio[curTag] ?? 99;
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

  function stepOnce(doTick) {
    lastBlitWasWasm = false;
    const t0 = performance.now();
    const beeps = runJson('(web/step-frame! ' + (doTick ? 'true' : 'false') + ')') || [];
    const dt = performance.now() - t0;
    for (const b of beeps) playBeep(b[0], b[1]);
    if (activeRuntime === 'js' && !lastBlitWasWasm) {
      if (!srcCanvas && hiddenCanvasWrap) srcCanvas = hiddenCanvasWrap.querySelector('canvas');
      if (srcCanvas) ctx.drawImage(srcCanvas, 0, 0);
    }
    if (casVfsDirty) { casVfsDirty = false; renderVfsTree(); }
    dirty = false;
    return dt;
  }

  async function updateUrlBadge(src, pushHash) {
    const tok = await compressSpell(src);
    const prefix = document.body.classList.contains('veil-dropped') ? '#play=' : '#s=';
    const hashStr = prefix + tok;
    urlBytesEl.textContent = 'URL: ' + hashStr.length + ' B' + (hashStr.length <= 1024 ? ' (< 1 KB!)' : '');
    if (pushHash) history.replaceState(null, '', hashStr);
    return tok;
  }

  function saveToVfs(fname, src) {
    spellFiles[fname] = src;
    vfsSetFn('/spell/spells/' + fname, src);
    try { indexCas(src, fname); } catch (_) {}
  }

  async function bootCartridge(fname) {
    showErr('');
    paused = false;
    updateWasmPill(null);
    try {
      const src = spellFiles[fname];
      if (src === undefined) throw new Error('E_NOT_FOUND: missing VFS file ' + fname);
      await preResolveSea(src);
      const info = runJson(\`(web/boot-spell! \${JSON.stringify(src)} \${JSON.stringify(fname)})\`);
      runningCart = fname;
      hasTickLoop = Boolean(info && info.tick);
      liveMeta = info || liveMeta;
      syncXrayBtn(false);
      const dt = stepOnce(false);
      if (!hasTickLoop) fpsPill.textContent = (liveMeta.clocks || 'Event-driven') + ' (' + dt.toFixed(1) + ' ms/f)';
      renderVfsTree();
      renderTowerAndShebang();
      renderProvenanceStrip();
      renderMirrorAndGutter();
      syncInjBtns();
      updateTrueNameBadge(tapeEl.value, viewingFile);
      castStatus.textContent = 'Booted ' + fname + ' (' + src.length + ' B)';
      return true;
    } catch (e) {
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
    updateTrueNameBadge(tapeEl.value, fname);
    updateUrlBadge(tapeEl.value, false);
    if (alsoBoot) {
      await bootCartridge(fname);
    } else {
      renderVfsTree();
      renderTowerAndShebang();
      renderMirrorAndGutter();
      if (isLayerFile(fname)) {
        castStatus.textContent = fname === 'catalog.spell'
          ? 'Editing Sea Atlas catalog.spell (Ctrl+Enter reloads shelves & tools live!)'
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

  // ---- Sea Omnibar Controls ----
  document.getElementById('btn-sea-boot').addEventListener('click', () => {
    const r = seaInput.value.trim();
    if (r) bootFromSeaRef(r);
  });
  seaInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      const r = seaInput.value.trim();
      if (r) bootFromSeaRef(r);
    }
  });
  document.getElementById('btn-sea-gh-demo').addEventListener('click', () => {
    const ref = 'gh:fcecin/spell@main/ext/spell/spells/budget.csv.spell';
    seaInput.value = ref;
    bootFromSeaRef(ref);
  });

  // ---- Conjure AI Drawer (0% server CPU — Ollama / OpenAI / Gemini) ----
  const conjureBar = document.getElementById('conjure-bar');
  const cjProvider = document.getElementById('cj-provider');
  const cjModel = document.getElementById('cj-model');
  const cjKey = document.getElementById('cj-key');
  const cjPrompt = document.getElementById('cj-prompt');
  const cjStatus = document.getElementById('cj-status');

  try {
    cjKey.value = localStorage.getItem('spell_cj_key') || '';
    cjKey.addEventListener('input', () => localStorage.setItem('spell_cj_key', cjKey.value));
  } catch (_) {}

  cjProvider.addEventListener('change', () => {
    if (cjProvider.value === 'ollama') cjModel.value = 'qwen2.5-coder:7b';
    else if (cjProvider.value === 'openai') cjModel.value = 'gpt-4o-mini';
    else if (cjProvider.value === 'gemini') cjModel.value = 'gemini-2.5-flash';
  });

  document.getElementById('btn-conjure-toggle').addEventListener('click', () => {
    conjureBar.classList.toggle('open');
    if (conjureBar.classList.contains('open')) cjPrompt.focus();
  });

  document.getElementById('btn-cj-go').addEventListener('click', async () => {
    const promptTxt = cjPrompt.value.trim();
    if (!promptTxt) return;
    const tongueRef = extractShebangRef(tapeEl.value) || 'arcade';
    const tongueFile = resolveRefName(tongueRef) || 'arcade.spell';
    const tongueSrc = spellFiles[tongueFile] || '';
    const sysMsg = 'You write concise, playable .spell cartridges for SPELL/1. Output ONLY raw .spell text starting with #! ' + tongueRef + ' (no markdown code fences, no explanation). Reference tongue (' + tongueFile + '):\\n\\n' + tongueSrc;
    cjStatus.textContent = 'Conjuring...';
    showErr('');
    try {
      let outText = '';
      const prov = cjProvider.value;
      const model = cjModel.value.trim();
      const key = cjKey.value.trim();
      if (prov === 'gemini') {
        if (!key) throw new Error('Enter a Gemini API key (stored locally in browser only)');
        const resp = await fetch('https://generativelanguage.googleapis.com/v1beta/models/' + encodeURIComponent(model) + ':generateContent?key=' + encodeURIComponent(key), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ contents: [{ parts: [{ text: sysMsg + '\\n\\nUser request: ' + promptTxt }] }] }),
        });
        const j = await resp.json();
        if (!resp.ok) throw new Error(j.error ? j.error.message : ('HTTP ' + resp.status));
        outText = j.candidates[0].content.parts[0].text;
      } else {
        const endpoint = prov === 'ollama' ? 'http://localhost:11434/v1/chat/completions' : 'https://api.openai.com/v1/chat/completions';
        const headers = { 'Content-Type': 'application/json' };
        if (key) headers['Authorization'] = 'Bearer ' + key;
        const resp = await fetch(endpoint, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            model,
            messages: [{ role: 'system', content: sysMsg }, { role: 'user', content: promptTxt }],
            temperature: 0.4,
          }),
        });
        const j = await resp.json();
        if (!resp.ok) throw new Error(j.error ? j.error.message : ('HTTP ' + resp.status));
        outText = j.choices[0].message.content;
      }
      // Strip accidental markdown fences if model emitted them
      outText = outText.trim().replace(/^\\x60\\x60\\x60[^\\n]*\\n/, '').replace(/\\n\\x60\\x60\\x60$/, '').trim() + '\\n';
      const fname = 'conjured.spell';
      saveToVfs(fname, outText);
      await openFile(fname, true, true);
      cjStatus.textContent = 'Conjured ' + outText.length + ' B!';
    } catch (e) {
      cjStatus.textContent = '';
      showErr('Conjure: ' + String(e && e.message || e));
    }
  });

  // ---- IDE Controls ----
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
      if (isLayerFile(viewingFile)) {
        castStatus.textContent = 'Saved ' + viewingFile + ' & rebooted ' + runningCart + ' live!';
      }
      canvas.focus();
    }
  });

  document.getElementById('btn-new-spell').addEventListener('click', () => {
    let nm = prompt('New .spell filename (e.g. my-world.spell, my-sheet.csv.spell, my-note.md.spell):', 'custom.spell');
    if (!nm) return;
    nm = nm.trim();
    if (!nm.endsWith('.spell')) nm += '.spell';
    if (spellFiles[nm] === undefined) {
      const tmpl = nm.includes('.csv.')
        ? '#! csv-sheet\\nItem,Qty,Price,Total\\nWidget,4,250,=B1*C1\\nTotal,,,=SUM(D1:D1)\\n'
        : nm.includes('.md.')
          ? '#! md\\n# New Living Note\\n\\nWrite calm prose here -- click #! md to edit the paper machine.\\n'
          : '#! crt\\n; New custom spell!\\nhw.mode "video" 320 200\\non draw () {\\n  hw.clear "#0b1020"\\n  hw.text 24 90 "HELLO FROM ' + nm.toUpperCase() + '" "#5ce1e6" 1 "8x8"\\n}\\n';
      saveToVfs(nm, tmpl);
    }
    openFile(nm, true, true);
  });

  document.getElementById('btn-nav-back').addEventListener('click', () => {
    if (navIdx > 0) { navIdx--; openFile(navHist[navIdx], false, false); }
  });
  document.getElementById('btn-nav-fwd').addEventListener('click', () => {
    if (navIdx < navHist.length - 1) { navIdx++; openFile(navHist[navIdx], false, false); }
  });

  xrayBtn.addEventListener('click', () => {
    const res = runJson('(web/toggle-xray!)');
    const on = Boolean(res[0]);
    hasTickLoop = Boolean(res[1]);
    syncXrayBtn(on);
    const dt = stepOnce(false);
    if (!hasTickLoop) fpsPill.textContent = 'Event-driven (' + dt.toFixed(1) + ' ms/f, 0% idle)';
    canvas.focus();
  });

  tapeEl.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      document.getElementById('btn-cast').click();
    } else if (e.key === 'Tab') {
      e.preventDefault();
      const s = tapeEl.selectionStart, end = tapeEl.selectionEnd;
      tapeEl.value = tapeEl.value.slice(0, s) + '  ' + tapeEl.value.slice(end);
      tapeEl.selectionStart = tapeEl.selectionEnd = s + 2;
      renderMirrorAndGutter();
    }
  });
  tapeEl.addEventListener('input', () => {
    spellFiles[viewingFile] = tapeEl.value;
    renderMirrorAndGutter();
    renderTowerAndShebang();
    updateTrueNameBadge(tapeEl.value, viewingFile);
    updateUrlBadge(tapeEl.value, false);
  });

  async function copyShareUrl(modePrefix, btn) {
    const tok = await compressSpell(spellFiles[runningCart] || tapeEl.value);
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

  function syncVeilBtn() {
    veilBtn.textContent = document.body.classList.contains('veil-dropped') ? 'Show IDE' : 'Full CRT';
  }
  veilBtn.addEventListener('click', () => {
    document.body.classList.toggle('veil-dropped');
    syncVeilBtn();
  });
  soundBtn.addEventListener('click', () => {
    soundOn = !soundOn;
    soundBtn.textContent = 'SFX: ' + (soundOn ? 'ON' : 'OFF');
  });

  // ---- Normalized Keyboard & Coalesced Mouse Input ----
  function normKey(e) {
    const m = {
      ' ': 'space', 'Enter': 'enter', 'Escape': 'escape', 'Backspace': 'backspace',
      'Tab': 'tab', 'ArrowLeft': 'left', 'ArrowRight': 'right', 'ArrowUp': 'up', 'ArrowDown': 'down',
      'Home': 'home', 'F1': 'f1', 'F2': 'f2', 'F3': 'f3', 'F4': 'f4', 'F12': 'f12'
    };
    return m[e.key] || (e.key.length === 1 ? e.key.toLowerCase() : e.key.toLowerCase());
  }
  function sendKey(act, e) {
    const k = normKey(e);
    if (['space','left','right','up','down','tab','backspace','home'].includes(k)) e.preventDefault();
    const txt = (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) ? e.key : '';
    try {
      runJson(\`(web/send-key! \${JSON.stringify(k)} \${JSON.stringify(act)} \${JSON.stringify(txt)})\`);
      dirty = true;
    } catch (err) { showErr(String(err && err.message || err)); }
  }
  canvas.addEventListener('keydown', (e) => sendKey('down', e));
  canvas.addEventListener('keyup', (e) => sendKey('up', e));

  function canvasPos(e) {
    const r = canvas.getBoundingClientRect();
    return [
      Math.floor((e.clientX - r.left) * canvas.width / r.width),
      Math.floor((e.clientY - r.top) * canvas.height / r.height),
    ];
  }
  canvas.addEventListener('mousedown', (e) => {
    canvas.focus();
    const [x, y] = canvasPos(e);
    const btn = e.button === 0 ? 1 : e.button === 1 ? 2 : 3;
    try {
      runJson(\`(web/send-mouse! "down" \${btn} \${x} \${y})\`);
      dirty = true;
    } catch (err) { showErr(String(err && err.message || err)); }
  });
  canvas.addEventListener('mousemove', (e) => { pendingMove = canvasPos(e); });

  // ---- Boot from URL Hash ('#gh=', '#c=', '#web=', '#play=', '#s=') OR Default ----
  let bootedFromUrl = false;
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
    const tok = h.slice(isPlay ? 6 : 3);
    try {
      const decoded = await decompressSpell(tok);
      saveToVfs('url.spell', decoded);
      if (isPlay) { document.body.classList.add('veil-dropped'); syncVeilBtn(); }
      await openFile('url.spell', true, true);
      await updateUrlBadge(decoded, false);
      bootedFromUrl = true;
    } catch (e) {
      showErr('Failed to decode URL spell: ' + String(e && e.message || e));
    }
  }
  if (!bootedFromUrl) {
    await openFile('tiny_1kb.spell', false, true);
    await updateUrlBadge(spellFiles['tiny_1kb.spell'], false);
  }

  // ---- Smart Frame Loop ----
  let lastTick = 0, frames = 0, fpsClock = performance.now(), dtAccum = 0;
  function loop(now) {
    if (!paused) {
      if (pendingMove) {
        const [mx, my] = pendingMove;
        pendingMove = null;
        try {
          runJson(\`(web/send-mouse! "move" 0 \${mx} \${my})\`);
          dirty = true;
        } catch (_) {}
      }
      if (hasTickLoop) {
        const minStep = (liveMeta && liveMeta.fps >= 60) ? 0 : 32;
        if (now - lastTick >= minStep) {
          lastTick = now;
          try {
            const dt = stepOnce(true);
            dtAccum += dt;
            frames++;
            if (now - fpsClock >= 1000) {
              const avg = (dtAccum / Math.max(1, frames)).toFixed(1);
              fpsPill.textContent = frames + ' FPS (' + avg + ' ms/f)';
              frames = 0; dtAccum = 0; fpsClock = now;
            }
          } catch (e) {
            paused = true;
            showErr(String(e && e.message || e));
          }
        }
      } else if (dirty) {
        try {
          const dt = stepOnce(false);
          fpsPill.textContent = (liveMeta.clocks || 'Event-driven') + ' (' + dt.toFixed(1) + ' ms/f)';
        } catch (e) {
          paused = true;
          showErr(String(e && e.message || e));
        }
      }
    }
    requestAnimationFrame(loop);
  }
  requestAnimationFrame(loop);

  window.__SPELL_WEB__ = {
    runtime: activeRuntime,
    openFile,
    bootCartridge,
    bootFromSeaRef,
    saveToVfs,
    spellFiles,
    casMap,
    wasmModCache,
    cloudSurfaces,
    getLastWasmMeta: () => lastWasmMeta,
    vmSha256,
    injectRoomMsg: (msg) => { roomInbox.push(String(msg)); dirty = true; },
    getViewing: () => viewingFile,
    getRunning: () => runningCart,
    compress: compressSpell,
    decompress: decompressSpell,
    evalVm: (code) => JSON.stringify(runJson(code)),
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
console.log(`Built ${outPath} (${kib} KiB raw, ${Object.keys(spells).length} VFS spells, wasm32=${hasWasm ? (wasmDeflateB64.length / 1024).toFixed(1) + ' KiB b64' : 'off'})`);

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

  // Also emit pure `#include <hash>` zero-alias CAS-pinned chains (`budget.csv` + `amber-budget.csv`)!
  const hCsv = sha256Hex(spells['csv-sheet.spell']);
  const hAmber = sha256Hex(spells['amber-crt.spell']);
  const budgetBody = spells['budget.csv.spell'].slice(spells['budget.csv.spell'].indexOf('\n') + 1);
  const budgetCas = `#! /c/${hCsv}\n${budgetBody}`;
  const hBudgetCas = sha256Hex(budgetCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hBudgetCas), budgetCas, 'utf8');

  const amberBudgetCas = `#! /c/${hAmber}\n#! /c/${hCsv}\n${budgetBody}`;
  const hAmberBudgetCas = sha256Hex(amberBudgetCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hAmberBudgetCas), amberBudgetCas, 'utf8');

  // Also emit pure zero-alias `/c/` chains for Bootstrapped Scheme, Tiny-C Mandelbrot, Mini-Lua Life, and Logo!
  const hSpell0 = sha256Hex(spells['spell0.spell']);
  const crtCas = `#! /c/${hSpell0}\n` + spells['crt.spell'].slice(spells['crt.spell'].indexOf('\n') + 1);
  const hCrtCas = sha256Hex(crtCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hCrtCas), crtCas, 'utf8');
  const scmCas = `#! /c/${hCrtCas}\n` + spells['scheme-spell0.spell'].slice(spells['scheme-spell0.spell'].indexOf('\n') + 1);
  const hScmCas = sha256Hex(scmCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hScmCas), scmCas, 'utf8');
  const fractalCas = `#! /c/${hScmCas}\n` + spells['fractal.scm.spell'].slice(spells['fractal.scm.spell'].indexOf('\n') + 1);
  const hFractalCas = sha256Hex(fractalCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hFractalCas), fractalCas, 'utf8');

  const hTinyC = sha256Hex(spells['tiny-c.spell']);
  const mandelCas = `#! /c/${hTinyC}\n` + spells['mandelbrot.c.spell'].slice(spells['mandelbrot.c.spell'].indexOf('\n') + 1);
  const hMandelCas = sha256Hex(mandelCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hMandelCas), mandelCas, 'utf8');

  const hCWasm = sha256Hex(spells['c-wasm.spell']);
  const mandelHdCas = `#! /c/${hCWasm}\n` + spells['mandelbrot_hd.c.spell'].slice(spells['mandelbrot_hd.c.spell'].indexOf('\n') + 1);
  const hMandelHdCas = sha256Hex(mandelHdCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hMandelHdCas), mandelHdCas, 'utf8');

  const hLuaWasm = sha256Hex(spells['lua-wasm.spell']);
  const lifeHdCas = `#! /c/${hLuaWasm}\n` + spells['life_hd.lua.spell'].slice(spells['life_hd.lua.spell'].indexOf('\n') + 1);
  const hLifeHdCas = sha256Hex(lifeHdCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hLifeHdCas), lifeHdCas, 'utf8');

  const hBfWasm = sha256Hex(spells['bf-wasm.spell']);
  const bfJitCas = `#! /c/${hBfWasm}\n` + spells['sierpinski_jit.bf.spell'].slice(spells['sierpinski_jit.bf.spell'].indexOf('\n') + 1);
  const hBfJitCas = sha256Hex(bfJitCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hBfJitCas), bfJitCas, 'utf8');

  const hWasmJit = sha256Hex(spells['wasm-jit.spell']);
  const hProfile = sha256Hex(spells['profile.spell']);
  const hScheme = sha256Hex(spells['scheme.spell']);
  const jitFractalCas = `#! /c/${hProfile}\n#! /c/${hWasmJit}\n#! /c/${hScheme}\n` + spells['fractal.scm.spell'].slice(spells['fractal.scm.spell'].indexOf('\n') + 1);
  const hJitFractalCas = sha256Hex(jitFractalCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hJitFractalCas), jitFractalCas, 'utf8');

  const amberJitMandelCas = `#! /c/${hProfile}\n#! /c/${hAmber}\n#! /c/${hWasmJit}\n#! /c/${hTinyC}\n` + spells['mandelbrot.c.spell'].slice(spells['mandelbrot.c.spell'].indexOf('\n') + 1);
  const hAmberJitMandelCas = sha256Hex(amberJitMandelCas);
  fs.writeFileSync(path.join(pagesDir, 'c', hAmberJitMandelCas), amberJitMandelCas, 'utf8');

  manifest.cas_chains['budget_cas'] = '/c/' + hBudgetCas;
  manifest.cas_chains['amber_budget_cas'] = '/c/' + hAmberBudgetCas;
  manifest.cas_chains['fractal_scm_cas'] = '/c/' + hFractalCas;
  manifest.cas_chains['mandelbrot_c_cas'] = '/c/' + hMandelCas;
  manifest.cas_chains['mandelbrot_hd_cas'] = '/c/' + hMandelHdCas;
  manifest.cas_chains['life_hd_cas'] = '/c/' + hLifeHdCas;
  manifest.cas_chains['sierpinski_jit_cas'] = '/c/' + hBfJitCas;
  manifest.cas_chains['jit_fractal_cas'] = '/c/' + hJitFractalCas;
  manifest.cas_chains['amber_jit_mandel_cas'] = '/c/' + hAmberJitMandelCas;

  fs.writeFileSync(path.join(pagesDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  console.log(`Exported GitHub Pages Sea mirror -> ${pagesDir} (${Object.keys(spells).length + 11} /c/ True Names)`);
}
