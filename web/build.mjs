#!/usr/bin/env node
// web/build.mjs — Generates the self-contained zero-server `web/index.html`
// ("spell — Layer-IDE & Self-Rewriting Machine") directly from ext/spell/.
//
// Features:
//   - 8-line Ouroboros `boot.shimu` running all 4 paradigms (`#! csv-sheet`,
//     `#! md`, `#! arcade`/`#! forms`/`#! crt`/`#! spell0`, `#! forth`) on ONE law
//   - Dual-tier Shimu browser engine: Tier-1 `shimu.wasm` (C99 wasm32, zero-copy
//     <canvas>, 31 ms boot) with automatic Tier-0 `01_engine.js` fallback
//   - VS Code-y Layer-IDE: Spell VFS explorer (`+ New Spell`), vertical `#!`
//     tower breadcrumb, inline `#!` peek drawer, live machine-driven token
//     highlighting & Ctrl+Click go-to-definition across layers, Back/Forward nav
//   - Pure 640x400 raw glass (zero etched chrome) + shareable `#play=`/`#s=` URLs

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);
const EXT_DIR = path.join(ROOT, 'ext', 'spell');
const SPELLS_DIR = path.join(EXT_DIR, 'spells');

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

const spells = {};
for (const f of fs.readdirSync(SPELLS_DIR).sort()) {
  if (f.endsWith('.spell')) {
    spells[f] = fs.readFileSync(path.join(SPELLS_DIR, f), 'utf8');
  }
}

// Viral ~500-byte starter cartridge demonstrating `#! arcade` + custom sprite in < 1 KB URL
spells['tiny_1kb.spell'] = `#! arcade
; Fits in < 750 bytes compressed in a URL! Click '#! arcade' above to walk the stack!

sprite hero #5ce1e6
...##...
..####..
.######.
##.##.##
########
.#....#.
end

sprite star #ffe066
..#..
.###.
#####
.###.
..#..
end

reg px 148
reg py 150
reg vx 0
reg sx 120
reg sy 30
reg caught 0

on key (k act txt) {
  if (= act "down") {
    if (or (= k "left") (= k "a"))  { set vx -5 }
    if (or (= k "right") (= k "d")) { set vx 5 }
  } else if (= act "up") {
    if (or (= k "left") (= k "a") (= k "right") (= k "d")) { set vx 0 }
  }
}

on tick () {
  set px (clamp (+ px vx) 6 296)
  set sy (+ sy 3)
  if (hit_box px py 16 12 sx sy 10 10) {
    set caught (+ caught 1)
    set sx (+ 16 (rand 280))
    set sy 18
    sfx_win
  }
  if (> sy 196) {
    set sx (+ 16 (rand 280))
    set sy 18
    sfx_boom
  }
}

on draw () {
  hw.clear "#0b0e1a"
  hw.text 8 6 (str "TINY 1KB URL SPELL   STARS: " caught) "#f7f3e3" 1 "8x8"
  draw_sprite "star" sx sy 2
  draw_sprite "hero" px py 2
  hw.text 28 184 "LEFT/RIGHT TO CATCH - CTRL+CLICK ANY SYMBOL!" "#7bf1a8" 1 "5x7"
}
`;

const escScript = (s) => JSON.stringify(s).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');

const payload = {
  vmsdk: vmsdkShimu,
  machine: machineShimu,
  boot: bootShimu,
  spells,
};

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>spell — Layer-IDE &amp; Self-Rewriting Machine (640×400)</title>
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
  button.tiny { padding: 3px 7px; font: 600 11px var(--mono); }
  .spacer { flex: 1; }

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
    grid-template-columns: 212px 1fr;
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
    font: 12px/1.25 var(--mono);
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
    height: 410px;
    background: #0a0d14;
    overflow: hidden;
  }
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
  <div class="brand"><span>spell</span> // LAYER-IDE &amp; MACHINE</div>
  <span id="rt-pill" class="pill" title="Click to switch Shimu WASM32 vs Tier-0 JS" style="cursor:pointer">Booting…</span>
  <span id="url-bytes" class="pill">URL: 0 B</span>
  <span id="fps-pill" class="pill">…</span>
  <div class="spacer"></div>
  <button id="btn-copy-play" class="primary" title="Copy direct full-CRT playable URL (#play=...)">Copy Playable URL</button>
  <button id="btn-copy-work" title="Copy split workbench URL (#s=...)">Copy Workbench URL</button>
  <button id="btn-veil">Drop Veil (Full CRT)</button>
  <button id="btn-sound">Sound: ON</button>
</header>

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

      <div class="code-wrap">
        <div class="gutter" id="gutter">1</div>
        <div class="editor-stack">
          <pre id="code-mirror" aria-hidden="true"></pre>
          <textarea id="tape" spellcheck="false" autocomplete="off" autocorrect="off" autocapitalize="off" aria-label="UTF-8 Spell Tape"></textarea>
        </div>
      </div>

      <div class="ed-bar">
        <button id="btn-cast" class="primary">Cast / Reboot (Ctrl+Enter)</button>
        <button id="btn-xray-cur">Inspect in 80×25 X-Ray</button>
        <button id="btn-nav-back" class="tiny" title="Navigate Back">←</button>
        <button id="btn-nav-fwd" class="tiny" title="Navigate Forward">→</button>
        <span id="cast-status" style="color:var(--ok);font:11.5px var(--mono)"></span>
      </div>

      <div class="prov-strip" id="prov-strip"></div>
      <div id="err-box"></div>
    </div>
  </section>

  <section class="crt-col">
    <div class="crt-frame">
      <canvas id="crt-canvas" width="640" height="400" tabindex="0"></canvas>
    </div>
    <div class="crt-hint">
      Pure 640×400 raw glass — zero etched bars, zero HTML/DOM inside the machine. Ctrl+Click any <code>#!</code>, macro, or opcode in the editor to jump into the layer that invented it.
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

  const MACHINE_FILES = new Set([
    'spell0.spell', 'crt.spell', 'arcade.spell', 'forms.spell',
    'csv-sheet.spell', 'md.spell', 'forth.spell', 'xray.spell'
  ]);
  const CARTRIDGE_ORDER = [
    'tiny_1kb.spell', 'budget.csv.spell', 'manifesto.md.spell',
    'stars.forth.spell', 'invaders.spell', 'sheet.spell', 'mode40.spell'
  ];
  const MACHINE_ORDER = [
    'arcade.spell', 'forms.spell', 'crt.spell', 'spell0.spell',
    'csv-sheet.spell', 'md.spell', 'forth.spell', 'xray.spell'
  ];

  const canvas = document.getElementById('crt-canvas');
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
  const castStatus = document.getElementById('cast-status');
  const veilBtn = document.getElementById('btn-veil');
  const soundBtn = document.getElementById('btn-sound');
  const xrayBtn = document.getElementById('btn-xray-cur');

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

  // ---- Live Spell VFS + Dual-Tier Shimu Boot ----
  const spellFiles = Object.assign({}, PAYLOAD.spells);
  const vfs = new Map();
  for (const [fname, content] of Object.entries(spellFiles)) {
    vfs.set('/spell/spells/' + fname, content);
  }

  const params = new URLSearchParams(location.search);
  const forceJs = params.get('rt') === 'js';
  let activeRuntime = 'js';
  let runJson = null;
  let vfsSetFn = null;
  let hiddenCanvasWrap = null;
  let srcCanvas = null;

  if (!forceJs && WASM_DEFLATE_B64 && typeof WebAssembly !== 'undefined' && typeof DecompressionStream !== 'undefined' && window.ShimuWasm) {
    try {
      const tW0 = performance.now();
      const wasmBytes = await inflateRawBytes(b64ToU8(WASM_DEFLATE_B64));
      const wvm = await window.ShimuWasm.createVM({
        wasmBytes,
        vfs,
        allow: ['core', 'fs-read', 'gui', 'audio'],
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
      allow: ['core', 'fs-read', 'gui', 'audio'],
      canvasContainer: hiddenCanvasWrap,
    });
    jvm.run(\`
      (when (not (try (fn? fs/file?) (catch _ false))) (defn fs/file? (p) (fs/exists? p)))
      (def _orig_str_join str/join)
      (defn str/join (a b) (if (list? a) (_orig_str_join b a) (_orig_str_join a b)))
    \`);
    runJson = (code) => JSON.parse(window.Shimu.valToJson(jvm.run(code)));
    vfsSetFn = (p, txt) => { vfs.set(p, txt); };
    srcCanvas = hiddenCanvasWrap.querySelector('canvas');
    rtPill.textContent = 'Shimu JS (Tier-0)';
  }

  rtPill.addEventListener('click', () => {
    const next = activeRuntime === 'wasm32' ? '?rt=js' : '';
    location.href = location.pathname + next + location.hash;
  });

  // Boot unmodified vmsdk.shimu + machine.shimu + 8-line boot.shimu on Shimu!
  runJson(PAYLOAD.vmsdk);
  runJson(PAYLOAD.machine);
  runJson(PAYLOAD.boot);

  runJson(\`
    (def _WEB_BEEPS (list))
    (defn vmsdk/beep! (hw freq-hz dur-ms)
      (set! _WEB_BEEPS (push _WEB_BEEPS (list (to-int freq-hz) (to-int dur-ms))))
      (assoc hw "beeps" (+ (get hw "beeps" 0) 1)))
    (defn web/drain-beeps! ()
      (let ((out _WEB_BEEPS)) (set! _WEB_BEEPS (list)) out))

    (def HW (vmsdk/new (map "backend" "browser" "audio" false)))
    (def HW_REF (map "get" (fn () HW) "set" (fn (nh) (set! HW nh) nh)))
    (def CRT_PIN (vmsdk/pin HW_REF))
    (def PINS (map "crt" CRT_PIN))
    (def CUR_M nil)
    (def CUR_MODE nil)
    (def XRAY_M nil)
    (def XRAY_ON false)

    (defn capture-mode ()
      (if (= (get HW "mode") "text")
        (list "text" (get HW "tcols") (get HW "trows"))
        (list "video" (get HW "vw") (get HW "vh"))))

    (defn apply-mode! (md)
      (when (not (nil? md))
        (set! HW (vmsdk/set-mode! HW (nth md 0) (nth md 1) (nth md 2)))))

    (defn web/boot-spell! (src name)
      (let ((m (boot/run src name PINS "/spell/spells")))
        (set! CUR_M m)
        (set! CUR_MODE (capture-mode))
        (set! XRAY_ON false)
        (map "tick"    ((get m "has-hook?") "tick")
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
            (set! XRAY_M (boot/load "xray" PINS "/spell/spells")))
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
          (set! HW (vmsdk/present! HW))))
      (web/drain-beeps!))
  \`);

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

  function resolveRefName(ref) {
    const clean = String(ref || '').trim();
    if (!clean) return null;
    if (spellFiles[clean] !== undefined) return clean;
    if (spellFiles[clean + '.spell'] !== undefined) return clean + '.spell';
    return null;
  }

  function extractShebang(src) {
    if (!src || !src.startsWith('#!')) return null;
    const nl = src.indexOf('\\n');
    const ref = (nl < 0 ? src.slice(2) : src.slice(2, nl)).trim();
    return ref || null;
  }

  function computeStaticTower(fname) {
    const chain = [];
    const seen = new Set();
    let cur = fname;
    while (cur && !seen.has(cur) && spellFiles[cur] !== undefined) {
      seen.add(cur);
      chain.unshift(cur);
      const ref = extractShebang(spellFiles[cur]);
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
    // Split comment outside quotes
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
    // Tokenize codePart preserving exact character widths for pixel-perfect caret alignment!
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

  // ---- VFS Explorer + Tower Breadcrumb + Inline #! Peek + Provenance Strip ----
  function renderVfsTree() {
    const allNames = Object.keys(spellFiles);
    const carts = [
      ...CARTRIDGE_ORDER.filter((f) => spellFiles[f] !== undefined),
      ...allNames.filter((f) => !MACHINE_FILES.has(f) && !CARTRIDGE_ORDER.includes(f)).sort()
    ];
    const machs = [
      ...MACHINE_ORDER.filter((f) => spellFiles[f] !== undefined),
      ...allNames.filter((f) => MACHINE_FILES.has(f) && !MACHINE_ORDER.includes(f)).sort()
    ];

    function itemHtml(f) {
      const sh = extractShebang(spellFiles[f]);
      const cls = ['vfs-item', f === viewingFile ? 'viewing' : '', f === runningCart ? 'running' : ''].filter(Boolean).join(' ');
      const tag = sh ? ('#!' + sh) : 'root';
      return '<div class="' + cls + '" data-file="' + escapeHtml(f) + '"><span class="dot"></span><span class="fname">' + escapeHtml(f) + '</span><span class="tag">' + escapeHtml(tag) + '</span></div>';
    }
    vfsTreeEl.innerHTML =
      '<div class="vfs-group">Cartridges (Worlds)</div>' + carts.map(itemHtml).join('') +
      '<div class="vfs-group">Machines &amp; Tongues</div>' + machs.map(itemHtml).join('');

    for (const el of vfsTreeEl.querySelectorAll('.vfs-item')) {
      el.addEventListener('click', () => openFile(el.dataset.file, true, !MACHINE_FILES.has(el.dataset.file)));
    }
  }

  function renderTowerAndShebang() {
    const tower = computeStaticTower(viewingFile);
    let html = '<span class="tower-node ribosome" title="Compiled C99 Shimu substrate">[' + activeRuntime + ']</span>';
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

    // Inline #! Hyperlink + Peek bar
    const ref = extractShebang(tapeEl.value);
    const target = ref ? resolveRefName(ref) : null;
    if (ref && target) {
      shebangBarEl.classList.add('visible');
      shebangBarEl.innerHTML =
        '<span>↳ Line 1 hands bytes to</span>' +
        '<span class="shebang-link" id="sb-open">#! ' + escapeHtml(ref) + ' → ' + escapeHtml(target) + ' ↗</span>' +
        '<button class="tiny" id="sb-peek">' + (peekOpen ? '▾ Hide Peek' : '▸ Peek Inline') + '</button>';
      document.getElementById('sb-open').addEventListener('click', () => openFile(target, true, false));
      document.getElementById('sb-peek').addEventListener('click', () => { peekOpen = !peekOpen; renderTowerAndShebang(); });
      if (peekOpen) {
        const psrc = spellFiles[target] || '';
        const pref = extractShebang(psrc);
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
      const tr = ln.trim();
      if (tr.startsWith(';')) continue;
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

  // Ctrl+Click (or Cmd+Click) anywhere inside the editor jumps straight to #! / reader / opcode origin!
  tapeEl.addEventListener('click', (e) => {
    if (!e.ctrlKey && !e.metaKey) return;
    const pos = tapeEl.selectionStart || 0;
    const src = tapeEl.value;
    const lineStart = src.lastIndexOf('\\n', pos - 1) + 1;
    const lineEnd = src.indexOf('\\n', pos);
    const line = src.slice(lineStart, lineEnd < 0 ? src.length : lineEnd);
    if (lineStart === 0 && line.startsWith('#!')) {
      const tgt = resolveRefName(line.slice(2).trim());
      if (tgt) { openFile(tgt, true, false); return; }
    }
    // Extract token under caret
    let a = pos, b = pos;
    const isTok = (c) => c && /[A-Za-z0-9_.*?!@-]/.test(c);
    while (a > 0 && isTok(src[a - 1])) a--;
    while (b < src.length && isTok(src[b])) b++;
    const tok = src.slice(a, b);
    if (!tok) return;
    // Check live readers (including prefix match like hw.clear -> hw.)
    for (const [rd, orig] of (liveMeta.readers || [])) {
      if (tok === rd || (rd.endsWith('.') && tok.startsWith(rd))) {
        jumpToSymbol(orig, rd);
        return;
      }
    }
    // Check live opcodes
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

  function syncXrayBtn(on) {
    xrayBtn.classList.toggle('active', Boolean(on));
    xrayBtn.textContent = on ? 'Return to Running Machine' : 'Inspect in 80×25 X-Ray';
  }

  function showErr(msg) {
    if (!msg) { errBox.style.display = 'none'; errBox.textContent = ''; return; }
    errBox.style.display = 'block';
    errBox.textContent = msg;
  }

  function stepOnce(doTick) {
    const t0 = performance.now();
    const beeps = runJson('(web/step-frame! ' + (doTick ? 'true' : 'false') + ')') || [];
    const dt = performance.now() - t0;
    for (const b of beeps) playBeep(b[0], b[1]);
    if (activeRuntime === 'js') {
      if (!srcCanvas && hiddenCanvasWrap) srcCanvas = hiddenCanvasWrap.querySelector('canvas');
      if (srcCanvas) ctx.drawImage(srcCanvas, 0, 0);
    }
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
  }

  function bootCartridge(fname) {
    showErr('');
    paused = false;
    try {
      const src = spellFiles[fname];
      if (src === undefined) throw new Error('Missing VFS file: ' + fname);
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

  function openFile(fname, pushHistory, alsoBoot) {
    if (spellFiles[fname] === undefined) return;
    // Persist unsaved edits in current buffer before switching away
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
    updateUrlBadge(tapeEl.value, false);
    if (alsoBoot) {
      bootCartridge(fname);
    } else {
      renderVfsTree();
      renderTowerAndShebang();
      renderMirrorAndGutter();
      if (MACHINE_FILES.has(fname)) {
        castStatus.textContent = 'Editing layer ' + fname + ' (Ctrl+Enter saves & reboots ' + runningCart + ')';
      }
    }
  }

  // ---- IDE Controls ----
  document.getElementById('btn-cast').addEventListener('click', async () => {
    saveToVfs(viewingFile, tapeEl.value);
    const target = MACHINE_FILES.has(viewingFile) ? runningCart : viewingFile;
    if (bootCartridge(target)) {
      await updateUrlBadge(spellFiles[runningCart], true);
      if (MACHINE_FILES.has(viewingFile)) {
        castStatus.textContent = 'Saved ' + viewingFile + ' & rebooted ' + runningCart + ' live!';
      }
      canvas.focus();
    }
  });

  document.getElementById('btn-new-spell').addEventListener('click', () => {
    let nm = prompt('New .spell filename (e.g. my-world.spell or my-sheet.csv.spell):', 'custom.spell');
    if (!nm) return;
    nm = nm.trim();
    if (!nm.endsWith('.spell')) nm += '.spell';
    if (spellFiles[nm] === undefined) {
      const tmpl = nm.includes('.csv.')
        ? '#! csv-sheet\\nItem,Qty,Price,Total\\nWidget,4,250,=B1*C1\\nTotal,,,=SUM(D1:D1)\\n'
        : nm.includes('.md.')
          ? '#! md\\n# New Living Note\\n\\nWrite calm prose here — click #! md to edit the paper machine.\\n'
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
    veilBtn.textContent = document.body.classList.contains('veil-dropped') ? 'Lift Veil (Show Layer-IDE)' : 'Drop Veil (Full CRT)';
  }
  veilBtn.addEventListener('click', () => {
    document.body.classList.toggle('veil-dropped');
    syncVeilBtn();
  });
  soundBtn.addEventListener('click', () => {
    soundOn = !soundOn;
    soundBtn.textContent = 'Sound: ' + (soundOn ? 'ON' : 'OFF');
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

  // ---- Boot from URL Hash ('#s=...' or '#play=...') OR Default Starter ----
  let bootedFromUrl = false;
  const h = location.hash || '';
  if (h.startsWith('#play=') || h.startsWith('#s=')) {
    const isPlay = h.startsWith('#play=');
    const tok = h.slice(isPlay ? 6 : 3);
    try {
      const decoded = await decompressSpell(tok);
      saveToVfs('url.spell', decoded);
      if (isPlay) { document.body.classList.add('veil-dropped'); syncVeilBtn(); }
      openFile('url.spell', true, true);
      await updateUrlBadge(decoded, false);
      bootedFromUrl = true;
    } catch (e) {
      showErr('Failed to decode URL spell: ' + String(e && e.message || e));
    }
  }
  if (!bootedFromUrl) {
    openFile('tiny_1kb.spell', false, true);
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
        if (now - lastTick >= 32) {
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
    saveToVfs,
    spellFiles,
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
