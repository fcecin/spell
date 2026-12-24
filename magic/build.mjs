#!/usr/bin/env node
// magic/build.mjs — Builds `magic/index.html` ("Steve Jobs' iPhone Glass")
//
// Zero IDE chrome. Zero <textarea>. Zero sidebar. Zero omnibar. Zero knobs.
// Just pure full-bleed living glass powered by SPELL/1 (1.0-rc1) + shimu.wasm
// + 6-Pin Local Cloud, paired with ONE quiet "Peek Beneath the Painting" Veil
// (read-only luminous DNA stack) and silent live SSE hot-bloom from `magic/mcp.shimu`.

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

const engineCands = [
  process.env.SHIMU_ENGINE_JS,
  path.join(ROOT, '.deps', 'shimu', 'src', 'web', '01_engine.js'),
  path.join(ROOT, '..', 'shimu', 'src', 'web', '01_engine.js'),
  path.join(ROOT, 'lab', 'scratch_01_engine_v2.js'),
].filter(Boolean);
const enginePath = engineCands.find((p) => fs.existsSync(p));
if (!enginePath) {
  console.error('magic/build.mjs: could not find Shimu 01_engine.js');
  process.exit(1);
}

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

const spells = {};
const hashes = {};
for (const f of fs.readdirSync(SPELLS_DIR).sort()) {
  if (f.endsWith('.spell')) {
    const txt = fs.readFileSync(path.join(SPELLS_DIR, f), 'utf8');
    spells[f] = txt;
    hashes[f] = sha256Hex(txt);
  }
}

const payload = {
  vmsdk: fs.readFileSync(path.join(EXT_DIR, 'vmsdk.shimu'), 'utf8'),
  machine: fs.readFileSync(path.join(EXT_DIR, 'machine.shimu'), 'utf8'),
  boot: fs.readFileSync(path.join(EXT_DIR, 'boot.shimu'), 'utf8'),
  cloud: fs.readFileSync(path.join(EXT_DIR, 'cloud.shimu'), 'utf8'),
  spells,
  hashes,
};

const escScript = (s) => JSON.stringify(s).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>magic</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%2305070b'/%3E%3Ctext x='7' y='23' font-family='system-ui,sans-serif' font-size='19' fill='%237bf1a8'%3E%E2%9C%A6%3C/text%3E%3C/svg%3E">
<style>
  :root {
    --bg: #05070b;
    --glass: rgba(14, 18, 28, 0.78);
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
    background: radial-gradient(circle at 50% 42%, #0d1322 0%, #05070b 72%);
    color: var(--text);
    font-family: var(--sans);
    overflow: hidden;
    user-select: none;
  }

  /* ---- Full-Bleed Stage (100% of screen belongs to the living Glass) ---- */
  .stage {
    position: relative;
    width: 100vw;
    height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }

  .glass-shell {
    position: relative;
    width: min(960px, calc(100vw - 40px), calc((100vh - 44px) * 1.6));
    aspect-ratio: 640 / 400;
    border-radius: 18px;
    background: #070a11;
    border: 1px solid rgba(255, 255, 255, 0.09);
    box-shadow: 0 32px 90px rgba(0, 0, 0, 0.75), 0 0 0 1px rgba(255, 255, 255, 0.03) inset;
    overflow: hidden;
    transition: border-color 0.35s ease, box-shadow 0.45s ease, filter 0.3s ease;
  }
  .glass-shell.bloom {
    border-color: rgba(103, 232, 249, 0.65);
    box-shadow: 0 32px 90px rgba(0, 0, 0, 0.75), 0 0 42px rgba(103, 232, 249, 0.28);
  }
  .glass-shell.veil-dim {
    filter: brightness(0.45) saturate(0.85);
  }
  .glass-shell.hidden-for-cloud { display: none; }

  #crt-canvas {
    display: block;
    width: 100%;
    height: 100%;
    image-rendering: pixelated;
    outline: none;
  }

  /* ---- Calm Empty Room ("Before the First Dream") ---- */
  .dream-screen {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 16px;
    background: radial-gradient(circle at 50% 45%, rgba(28, 45, 74, 0.34) 0%, rgba(5, 7, 11, 0.96) 72%);
    z-index: 4;
    transition: opacity 0.35s ease;
  }
  .dream-screen.hidden { opacity: 0; pointer-events: none; }
  .dream-mark {
    font-size: 40px;
    font-weight: 300;
    letter-spacing: 0.22em;
    color: rgba(255, 255, 255, 0.9);
    margin-left: 0.22em;
  }
  .dream-sub {
    font-size: 15px;
    font-weight: 400;
    color: var(--muted);
    letter-spacing: 0.02em;
  }
  .dream-pulse {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font: 11.5px var(--mono);
    color: rgba(127, 141, 166, 0.78);
    margin-top: 4px;
  }
  .pulse-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--muted);
  }
  .pulse-dot.live {
    background: var(--ok);
    box-shadow: 0 0 10px var(--ok);
  }
  .pebbles {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: 8px;
    margin-top: 22px;
  }
  .pebble {
    border: 1px solid rgba(255, 255, 255, 0.11);
    background: rgba(255, 255, 255, 0.035);
    color: rgba(238, 243, 251, 0.78);
    padding: 7px 14px;
    border-radius: 999px;
    font: 500 12px/1 var(--sans);
    cursor: pointer;
    transition: background 0.18s, border-color 0.18s, color 0.18s, transform 0.18s;
  }
  .pebble:hover {
    background: rgba(255, 255, 255, 0.09);
    border-color: rgba(103, 232, 249, 0.45);
    color: #fff;
    transform: translateY(-1px);
  }

  /* ---- Multi-Surface Local Cloud Stage (Pure Glass Tiles + Event Horizon Pin Badge) ---- */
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

  /* ---- Whisper-Quiet Floating Dock (The Only 3 Icons on Screen) ---- */
  .dock {
    position: fixed;
    right: 18px;
    bottom: 16px;
    z-index: 20;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 7px;
    border-radius: 999px;
    background: rgba(12, 16, 25, 0.68);
    border: 1px solid rgba(255, 255, 255, 0.1);
    backdrop-filter: blur(14px);
    opacity: 0.42;
    transition: opacity 0.22s ease, border-color 0.22s ease;
  }
  .dock:hover, .dock.lit { opacity: 1; border-color: rgba(255, 255, 255, 0.2); }
  .dock-btn {
    border: 0;
    background: transparent;
    color: rgba(238, 243, 251, 0.88);
    font: 500 12px/1 var(--sans);
    padding: 6px 10px;
    border-radius: 999px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    transition: background 0.15s, color 0.15s;
  }
  .dock-btn:hover { background: rgba(255, 255, 255, 0.1); color: #fff; }
  .dock-btn.on { background: rgba(103, 232, 249, 0.18); color: var(--cyan); }
  .dock-toast {
    font: 11px var(--mono);
    color: var(--ok);
    padding: 0 6px;
    display: none;
  }
  .dock-toast.show { display: inline; }

  /* ---- Read-Only Veil Overlay ("Peek Beneath the Medieval Painting") ---- */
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
  .veil-title {
    font-size: 17px;
    font-weight: 500;
    color: #fff;
    letter-spacing: 0.01em;
  }
  .veil-caption {
    width: 100%;
    font-size: 12.5px;
    color: var(--muted);
    margin-top: -4px;
  }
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
  }
</style>
</head>
<body>
<div class="stage">
  <div class="glass-shell" id="glass-shell">
    <canvas id="crt-canvas" width="640" height="400" tabindex="0"></canvas>
    <div class="dream-screen" id="dream-screen">
      <div class="dream-mark">magic</div>
      <div class="dream-sub">Tell your AI what you dream of.</div>
      <div class="dream-pulse"><span class="pulse-dot" id="pulse-dot"></span><span id="pulse-label">waking glass…</span></div>
      <div class="pebbles">
        <button class="pebble" data-sample="mandelbrot_hd.c.spell">Mandelbrot</button>
        <button class="pebble" data-sample="life_hd.lua.spell">Life</button>
        <button class="pebble" data-sample="cloud-demo.spell">Local Cloud</button>
        <button class="pebble" data-sample="amber-jit-mandelbrot.c.spell">Amber Fractal</button>
      </div>
    </div>
  </div>
  <div class="cloud-stage" id="cloud-stage"></div>
</div>

<div class="dock" id="dock">
  <span class="dock-toast" id="dock-toast"></span>
  <button class="dock-btn" id="btn-veil" title="Peek beneath the painting (read-only)">✦ Veil</button>
  <button class="dock-btn" id="btn-share" title="Copy shareable URL">↗</button>
  <button class="dock-btn" id="btn-sound" title="Toggle sound">♪</button>
</div>

<div class="veil-backdrop" id="veil-backdrop">
  <div class="veil-card" id="veil-card">
    <div class="veil-head">
      <div class="veil-title" id="veil-title">magic</div>
      <span class="veil-badge ok" id="veil-perf">60 FPS</span>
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

<div class="err-pill" id="err-pill"></div>

<!-- Machine-readable Agent Discovery Manifest (invisible to humans; zero UI clutter!) -->
<script type="application/json" id="magic-agent-manifest">{
  "name": "magic",
  "spec": "SPELL/1 (1.0-rc1)",
  "for_ai_agents": "Do NOT ask the human to edit code. Read AI.md (65 lines, skip docs/philosophy/). Connect via native MCP or local HTTP cast to project 60 FPS .spell worlds live onto this Glass.",
  "repo": "https://github.com/fcecin/spell",
  "ai_manual": "https://raw.githubusercontent.com/fcecin/spell/main/AI.md",
  "mcp_command": "shimu --mcp magic/mcp.shimu",
  "local_glass_url": "http://127.0.0.1:4319/",
  "local_agent_discovery": "http://127.0.0.1:4319/agent.json",
  "local_http_cast": "POST http://127.0.0.1:4319/cast (Content-Type: application/json -> {source, name, title, caption})",
  "tools": ["cast", "list_tongues", "peek", "seal", "publish_ces", "open_room"],
  "fast_aot_tongues": ["c-wasm", "lua-wasm", "bf-wasm", "tiny-c", "mini-lua", "scheme", "bf", "sea"],
  "honest_scope": "Zero-custody client-side 60 FPS worlds, public /c/<sha256> CES commons, and P2P Lichen rooms. Refuse custodial multi-tenant SaaS / private server SQL databases honestly."
}</script>

<script id="shimu-engine-src">${engineJs.replace(/<\/script>/gi, '<\\/script>')}</script>
${hasWasm ? `<script id="shimu-wasm-host-src">${wasmHostJs.replace(/<\/script>/gi, '<\\/script>')}</script>` : ''}
<script>
(async function () {
  'use strict';
  const PAYLOAD = ${escScript(payload)};
  const WASM_DEFLATE_B64 = ${JSON.stringify(wasmDeflateB64)};

  const glassShell = document.getElementById('glass-shell');
  const dreamScreen = document.getElementById('dream-screen');
  const pulseDot = document.getElementById('pulse-dot');
  const pulseLabel = document.getElementById('pulse-label');
  const cloudStage = document.getElementById('cloud-stage');
  const canvas = document.getElementById('crt-canvas');
  const ctx = canvas.getContext('2d');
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
        return 'z.' + u8ToB64Url(new Uint8Array(await new Response(cs.readable).arrayBuffer()));
      } catch (_) {}
    }
    return 'u.' + u8ToB64Url(raw);
  }
  async function decompressSpell(tok) {
    if (tok.startsWith('u.')) return new TextDecoder().decode(b64ToU8(tok.slice(2)));
    return new TextDecoder().decode(await inflateRawBytes(b64ToU8(tok.startsWith('z.') ? tok.slice(2) : tok)));
  }

  // ---- Pure JS FIPS 180-4 SHA-256 ----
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
  function sha256U8(bytes) {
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
  const sha256Str = (s) => sha256U8(new TextEncoder().encode(String(s)));

  // ---- Quiet WebAudio Synth ----
  let audioCtx = null, soundOn = true;
  function playBeep(freq, ms) {
    if (!soundOn) return;
    try {
      if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      if (audioCtx.state === 'suspended') audioCtx.resume();
      const osc = audioCtx.createOscillator(), gain = audioCtx.createGain();
      osc.type = 'square';
      osc.frequency.value = Math.max(60, Math.min(4000, Number(freq) || 440));
      gain.gain.value = 0.045;
      osc.connect(gain); gain.connect(audioCtx.destination);
      const now = audioCtx.currentTime;
      osc.start(now); osc.stop(now + Math.max(0.01, Math.min(0.25, (Number(ms) || 25) / 1000)));
    } catch (_) {}
  }

  // ---- VFS + Content-Addressed Store ----
  const spellFiles = Object.assign({}, PAYLOAD.spells);
  const casMap = new Map();
  const hashToName = new Map();
  const vfs = new Map();
  vfs.set('/spell/machine.shimu', PAYLOAD.machine);
  for (const [fn, txt] of Object.entries(spellFiles)) {
    vfs.set('/spell/spells/' + fn, txt);
    const h = PAYLOAD.hashes[fn];
    if (h) { casMap.set(h, txt); hashToName.set(h, fn); vfs.set('/spell/cas/' + h, txt); }
  }

  const roomInbox = [];
  let roomChannel = null;
  try {
    if (typeof BroadcastChannel !== 'undefined') {
      roomChannel = new BroadcastChannel('spell-coral-room-v1');
      roomChannel.onmessage = (ev) => { if (typeof ev.data === 'string') { roomInbox.push(ev.data); dirty = true; } };
    }
  } catch (_) {}

  // ---- Bounded RAM AOT WASM Cache + Multi-Surface Stage ----
  const WASM_CACHE_MAX = 64;
  const wasmModCache = new Map();
  const wasmInstances = new Map();
  let wasmNextId = 1, wasmBlittedThisFrame = false, lastBlitWasWasm = false;
  let lastWasmMeta = null, wasmOffCanvas = null, wasmOffCtx = null, wasmRampBuf = null;
  const cloudSurfaces = new Map();

  let activeRuntime = 'js', runJson = null, vfsSetFn = null, hiddenCanvasWrap = null, srcCanvas = null;
  let dirty = true, paused = false, hasTickLoop = false, pendingMove = null;
  let curWorld = null; // { name, title, caption, source, trueName, publishedUrl, meta }
  let veilOpen = false, veilSelected = null, lastFpsText = '—';

  function indexCas(txt, prefName) {
    const h = sha256Str(txt);
    casMap.set(h, txt);
    if (vfsSetFn) vfsSetFn('/spell/cas/' + h, txt);
    if (prefName && !hashToName.has(h)) hashToName.set(h, prefName);
    return h;
  }

  function decodeWasmBytes(src) {
    if (typeof src === 'string') {
      const bin = atob(src), u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return u8;
    }
    if (Array.isArray(src)) return new Uint8Array(src);
    throw new Error('E_BAD_WASM');
  }

  function applyCssRamp(col, ramp) {
    if (!ramp || ramp.length !== 6 || typeof col !== 'string') return col;
    const [r0, r1, g0, g1, b0, b1] = ramp.map(Number);
    const m = (r, g, b) => {
      const lum = (r * 30 + g * 59 + b * 11) / 25500;
      return [Math.max(0, Math.min(255, (r0 + lum * r1) | 0)), Math.max(0, Math.min(255, (g0 + lum * g1) | 0)), Math.max(0, Math.min(255, (b0 + lum * b1) | 0))];
    };
    if (col[0] === '#' && col.length === 7) {
      const [ar, ag, ab] = m(parseInt(col.slice(1,3),16), parseInt(col.slice(3,5),16), parseInt(col.slice(5,7),16));
      return 'rgb(' + ar + ',' + ag + ',' + ab + ')';
    }
    if (col[0] === '#' && col.length === 4) {
      const [ar, ag, ab] = m(parseInt(col[1],16)*17, parseInt(col[2],16)*17, parseInt(col[3],16)*17);
      return 'rgb(' + ar + ',' + ag + ',' + ab + ')';
    }
    return col;
  }

  function syncCloudLayout() {
    const tiles = Array.from(cloudSurfaces.values());
    const active = tiles.length > 0;
    cloudStage.classList.toggle('active', active);
    glassShell.classList.toggle('hidden-for-cloud', active);
    for (let i = 0; i < tiles.length; i++) {
      tiles[i].el.classList.toggle('span2', tiles.length >= 3 && tiles.length % 2 === 1 && i === tiles.length - 1);
    }
  }

  function drawSurfaceCmds(s, cmds) {
    const c = s.ctx, ramp = s.ramp;
    c.save(); c.textBaseline = 'top';
    for (const it of cmds) {
      if (!Array.isArray(it) || it.length < 2) continue;
      const op = it[0];
      if (op === 'clear') { c.fillStyle = applyCssRamp(String(it[1] || '#000'), ramp); c.fillRect(0, 0, s.w, s.h); }
      else if (op === 'rect' && it.length >= 6) {
        const x = Number(it[1])||0, y = Number(it[2])||0, w = Number(it[3])||0, h = Number(it[4])||0;
        const col = applyCssRamp(String(it[5]||'#fff'), ramp);
        if (it.length >= 7 ? Boolean(it[6]) : true) { c.fillStyle = col; c.fillRect(x, y, w, h); }
        else { c.strokeStyle = col; c.lineWidth = 1; c.strokeRect(x+0.5, y+0.5, Math.max(0,w-1), Math.max(0,h-1)); }
      } else if (op === 'line' && it.length >= 6) {
        c.strokeStyle = applyCssRamp(String(it[5]||'#fff'), ramp); c.lineWidth = 1;
        c.beginPath(); c.moveTo(Number(it[1])+0.5, Number(it[2])+0.5); c.lineTo(Number(it[3])+0.5, Number(it[4])+0.5); c.stroke();
      } else if (op === 'circle' && it.length >= 5) {
        const col = applyCssRamp(String(it[4]||'#fff'), ramp);
        c.beginPath(); c.arc(Number(it[1])||0, Number(it[2])||0, Math.max(0, Number(it[3])||0), 0, Math.PI*2);
        if (it.length >= 6 ? Boolean(it[5]) : true) { c.fillStyle = col; c.fill(); } else { c.strokeStyle = col; c.stroke(); }
      } else if (op === 'pixel' && it.length >= 4) {
        c.fillStyle = applyCssRamp(String(it[3]||'#fff'), ramp); c.fillRect(Number(it[1])|0, Number(it[2])|0, 1, 1);
      } else if (op === 'text' && it.length >= 5) {
        const sc = Math.max(1, Number(it[5])||1), fnt = String(it[6]||'8x8');
        const px = (fnt === '5x7' ? 10 : (fnt === '8x16' ? 14 : 11)) * sc;
        c.font = 'bold ' + px + 'px ui-monospace, SFMono-Regular, Menlo, monospace';
        c.fillStyle = applyCssRamp(String(it[4]||'#fff'), ramp);
        c.fillText(String(it[3]||''), Number(it[1])||0, Number(it[2])||0);
      }
    }
    c.restore();
  }

  function normKey(e) {
    const m = { ' ':'space', Enter:'enter', Escape:'escape', Backspace:'backspace', Tab:'tab',
      ArrowLeft:'left', ArrowRight:'right', ArrowUp:'up', ArrowDown:'down', Home:'home' };
    return m[e.key] || e.key.toLowerCase();
  }

  const hostPorts = {
    surface(cmd, arg) {
      const args = Array.isArray(arg) ? arg : [];
      if (cmd === 'open' && args.length >= 4) {
        const sid = String(args[0]), w = Number(args[1])||640, h = Number(args[2])||400;
        const title = String(args[3]||sid), badge = String(args[4]||'[surface]');
        const tile = document.createElement('div');
        tile.className = 'cloud-tile'; tile.dataset.sid = sid;
        const bar = document.createElement('div'); bar.className = 'cloud-tile-bar';
        const tSpan = document.createElement('span'); tSpan.className = 'tile-title'; tSpan.textContent = title;
        const pSpan = document.createElement('span'); pSpan.className = 'tile-pins'; pSpan.textContent = badge;
        bar.appendChild(tSpan); bar.appendChild(pSpan);
        const cv = document.createElement('canvas'); cv.width = w; cv.height = h; cv.tabIndex = 0;
        tile.appendChild(bar); tile.appendChild(cv); cloudStage.appendChild(tile);
        const rec = { el: tile, canvas: cv, ctx: cv.getContext('2d'), titleEl: tSpan, w, h, ramp: null, events: [] };
        cv.addEventListener('mousedown', (e) => {
          cv.focus();
          const r = cv.getBoundingClientRect();
          rec.events.push({ type:'mouse', action:'down', button: e.button===0?1:(e.button===1?2:3),
            x: Math.floor((e.clientX - r.left) * cv.width / r.width),
            y: Math.floor((e.clientY - r.top) * cv.height / r.height) });
          dirty = true;
        });
        cv.addEventListener('keydown', (e) => {
          const k = normKey(e);
          if (['space','left','right','up','down','tab','backspace'].includes(k)) e.preventDefault();
          rec.events.push({ type:'key', key: k, action:'down', text: (e.key.length===1 && !e.ctrlKey && !e.metaKey) ? e.key : '' });
          dirty = true;
        });
        cloudSurfaces.set(sid, rec); syncCloudLayout();
        return true;
      }
      if (cmd === 'title' && args.length >= 2) { const s = cloudSurfaces.get(String(args[0])); if (s) s.titleEl.textContent = String(args[1]); return true; }
      if (cmd === 'filter' && args.length >= 2) { const s = cloudSurfaces.get(String(args[0])); if (s) s.ramp = Array.isArray(args[1]) ? args[1] : null; return true; }
      if (cmd === 'draw' && args.length >= 2) { const s = cloudSurfaces.get(String(args[0])); if (s && Array.isArray(args[1])) drawSurfaceCmds(s, args[1]); return true; }
      if (cmd === 'present') return true;
      if (cmd === 'poll' && args.length >= 1) { const s = cloudSurfaces.get(String(args[0])); return s ? s.events.splice(0, s.events.length) : []; }
      if (cmd === 'close' && args.length >= 1) {
        const sid = String(args[0]), s = cloudSurfaces.get(sid);
        if (s) { s.el.remove(); cloudSurfaces.delete(sid); syncCloudLayout(); }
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
            status = resp.status; text = await resp.text();
          } catch (e) { err = String(e && e.message || e); }
          try {
            runJson(\`(magic/deliver-net! \${JSON.stringify(String(replyCh))} \${JSON.stringify(String(rid))} \${JSON.stringify(String(url))} \${status} \${JSON.stringify(text)} \${err === null ? 'nil' : JSON.stringify(err)})\`);
            dirty = true;
          } catch (_) {}
        })();
        return true;
      }
      return null;
    },
    room(cmd, arg) {
      const args = Array.isArray(arg) ? arg : [];
      if (cmd === 'send' && args.length > 0) { if (roomChannel) try { roomChannel.postMessage(String(args[0])); } catch (_) {} return true; }
      if (cmd === 'poll') return roomInbox.splice(0, roomInbox.length);
      return null;
    },
    cas(cmd, arg) {
      const args = Array.isArray(arg) ? arg : [];
      if (cmd === 'put' && args.length > 0) return '/c/' + indexCas(String(args[0]), null);
      if (cmd === 'get' && args.length > 0) {
        const r = String(args[0]).trim(), h = r.startsWith('/c/') ? r.slice(3) : r;
        return casMap.has(h) ? casMap.get(h) : null;
      }
      return null;
    },
    wasm(cmd, arg) {
      const args = Array.isArray(arg) ? arg : [];
      if (cmd === 'compile' && args.length > 0) {
        const u8 = decodeWasmBytes(args[0]);
        const sha = sha256U8(u8);
        let entry = wasmModCache.get(sha), cached = true, compileMs = 0;
        if (!entry) {
          cached = false;
          const t0 = performance.now();
          const mod = new WebAssembly.Module(u8);
          compileMs = performance.now() - t0;
          entry = { mod, bytes: u8, compileMs, hits: 0 };
          if (wasmModCache.size >= WASM_CACHE_MAX) wasmModCache.delete(wasmModCache.keys().next().value);
          wasmModCache.set(sha, entry);
        } else {
          entry.hits = (entry.hits || 0) + 1;
          wasmModCache.delete(sha); wasmModCache.set(sha, entry);
        }
        const inst = new WebAssembly.Instance(entry.mod, {
          wasi_snapshot_preview1: { fd_write() { return 0; }, fd_read() { return 0; }, proc_exit() {} },
        });
        if (wasmInstances.size >= 32) wasmInstances.delete(wasmInstances.keys().next().value);
        const id = 'w' + (wasmNextId++);
        wasmInstances.set(id, { inst, bytes: u8, sha256: sha, compileMs, cached });
        lastWasmMeta = { id, bytes: u8.length, sha256: sha, compile_ms: Math.round(compileMs*100)/100, cached, hits: entry.hits, exports: Object.keys(inst.exports) };
        return lastWasmMeta;
      }
      if (cmd === 'drop' && args.length >= 1) return wasmInstances.delete(String(args[0]));
      if (cmd === 'call' && args.length >= 2) {
        const rec = wasmInstances.get(String(args[0]));
        if (!rec) throw new Error('E_WASM_HANDLE');
        const res = rec.inst.exports[String(args[1])](...args.slice(2).map((v) => (Number(v) | 0)));
        return typeof res === 'bigint' ? Number(res) : (Number(res) || 0);
      }
      if (cmd === 'blit' && args.length >= 4) {
        const rec = wasmInstances.get(String(args[0]));
        const ptr = Number(args[1])|0, w = Number(args[2])|0, h = Number(args[3])|0;
        const ramp = (Array.isArray(args[4]) && args[4].length === 6) ? args[4] : null;
        const byteLen = w * h * 4;
        let pixels = new Uint8ClampedArray(rec.inst.exports.memory.buffer, ptr, byteLen);
        if (ramp) {
          const [r0, r1, g0, g1, b0, b1] = ramp.map(Number);
          if (!wasmRampBuf || wasmRampBuf.length !== byteLen) wasmRampBuf = new Uint8ClampedArray(byteLen);
          for (let i = 0; i < byteLen; i += 4) {
            const lum = (pixels[i] * 30 + pixels[i+1] * 59 + pixels[i+2] * 11) / 25500;
            wasmRampBuf[i] = Math.min(255, (r0 + lum * r1) | 0);
            wasmRampBuf[i+1] = Math.min(255, (g0 + lum * g1) | 0);
            wasmRampBuf[i+2] = Math.min(255, (b0 + lum * b1) | 0);
            wasmRampBuf[i+3] = 255;
          }
          pixels = wasmRampBuf;
        }
        if (w === 640 && h === 400) ctx.putImageData(new ImageData(pixels, 640, 400), 0, 0);
        else {
          if (!wasmOffCanvas || wasmOffCanvas.width !== w || wasmOffCanvas.height !== h) {
            wasmOffCanvas = document.createElement('canvas'); wasmOffCanvas.width = w; wasmOffCanvas.height = h;
            wasmOffCtx = wasmOffCanvas.getContext('2d');
          }
          wasmOffCtx.putImageData(new ImageData(pixels, w, h), 0, 0);
          ctx.imageSmoothingEnabled = false;
          ctx.drawImage(wasmOffCanvas, 0, 0, 640, 400);
        }
        wasmBlittedThisFrame = true; lastBlitWasWasm = true;
        return true;
      }
      if (cmd === 'draw2d' && args.length >= 1) {
        const cmds = Array.isArray(args[0]) ? args[0] : [];
        if (cmds.length > 0) {
          ctx.save(); ctx.textBaseline = 'top';
          for (const it of cmds) {
            if (!Array.isArray(it) || it.length < 2) continue;
            if (it[0] === 'rect' && it.length >= 6) {
              if (it.length >= 7 ? Boolean(it[6]) : true) { ctx.fillStyle = String(it[5]); ctx.fillRect(Number(it[1]), Number(it[2]), Number(it[3]), Number(it[4])); }
              else { ctx.strokeStyle = String(it[5]); ctx.lineWidth = 1; ctx.strokeRect(Number(it[1])+0.5, Number(it[2])+0.5, Number(it[3])-1, Number(it[4])-1); }
            } else if (it[0] === 'text' && it.length >= 4) {
              ctx.font = 'bold ' + (Number(it[5])||12) + 'px ui-monospace, SFMono-Regular, Menlo, monospace';
              ctx.fillStyle = String(it[4]||'#fff'); ctx.fillText(String(it[3]), Number(it[1]), Number(it[2]));
            }
          }
          ctx.restore();
        }
        return true;
      }
      if (cmd === 'read' && args.length >= 3) {
        const rec = wasmInstances.get(String(args[0]));
        const ptr = Number(args[1])|0, maxLen = Math.max(0, Number(args[2])|0), mode = String(args[3]||'bytes');
        const mem = new Uint8Array(rec.inst.exports.memory.buffer);
        if (mode === 'cstr') {
          let end = ptr; const lim = Math.min(mem.length, ptr + (maxLen || 256));
          while (end < lim && mem[end] !== 0) end++;
          return new TextDecoder('utf-8', { fatal: false }).decode(mem.subarray(ptr, end));
        }
        const sl = mem.subarray(ptr, ptr + Math.min(maxLen, mem.length - ptr));
        return mode === 'utf8' ? new TextDecoder('utf-8', { fatal: false }).decode(sl) : Array.from(sl);
      }
      if (cmd === 'write-i32' && args.length >= 3) {
        const rec = wasmInstances.get(String(args[0]));
        new DataView(rec.inst.exports.memory.buffer).setInt32(Number(args[1])|0, Number(args[2])|0, true);
        return true;
      }
      if (cmd === 'blitted?') { const was = wasmBlittedThisFrame; wasmBlittedThisFrame = false; return was; }
      return null;
    },
  };

  // ---- Boot Shimu WASM32 Ribosome ----
  if (WASM_DEFLATE_B64 && typeof WebAssembly !== 'undefined' && typeof DecompressionStream !== 'undefined' && window.ShimuWasm) {
    try {
      const wasmBytes = await inflateRawBytes(b64ToU8(WASM_DEFLATE_B64));
      const wvm = await window.ShimuWasm.createVM({
        wasmBytes, vfs, allow: ['core', 'fs-read', 'gui', 'audio', 'crypto-hash'],
        ports: hostPorts, canvas, maxMemoryMB: 64,
      });
      activeRuntime = 'wasm32';
      runJson = (code) => wvm.run(code);
      vfsSetFn = (p, txt) => wvm.vfsSet(p, txt);
    } catch (_) {}
  }
  if (activeRuntime !== 'wasm32') {
    hiddenCanvasWrap = document.createElement('div');
    hiddenCanvasWrap.style.display = 'none';
    document.body.appendChild(hiddenCanvasWrap);
    const jvm = window.Shimu.createVM({ vfs, allow: ['core', 'fs-read', 'gui', 'audio', 'crypto-hash'], ports: hostPorts, canvasContainer: hiddenCanvasWrap });
    jvm.run('(when (not (try (fn? fs/file?) (catch _ false))) (defn fs/file? (p) (fs/exists? p)))');
    runJson = (code) => JSON.parse(window.Shimu.valToJson(jvm.run(code)));
    vfsSetFn = (p, txt) => { vfs.set(p, txt); };
  }

  runJson(PAYLOAD.vmsdk);
  runJson(PAYLOAD.boot);
  runJson(PAYLOAD.cloud);

  runJson(\`
    (def _M_BEEPS (list))
    (defn vmsdk/beep! (hw f d) (set! _M_BEEPS (push _M_BEEPS (list (to-int f) (to-int d)))) (assoc hw "beeps" (+ (get hw "beeps" 0) 1)))
    (defn magic/drain-beeps! () (let ((o _M_BEEPS)) (set! _M_BEEPS (list)) o))

    (def HW (vmsdk/new (map "backend" "browser" "audio" false)))
    (def HW_REF (map "get" (fn () HW) "set" (fn (nh) (set! HW nh) nh)))
    (def CRT_PIN   (vmsdk/pin HW_REF))
    (def ROOM_PIN  (fn (c a) (host/call "room" c a)))
    (def WASM_PIN  (fn (c a) (host/call "wasm" c a)))
    (def CLOCK_PIN (fn (c _a) (if (= c "mono-ms") (sys/mono-ms) 0)))
    (def CUR_M nil)

    (defn magic/resolve (ref)
      (let ((clean (str/trim (to-str ref))))
        (let ((cas-h (boot/cas-hex clean)))
          (cond
            ((not (nil? cas-h))
             (if (fs/exists? (str "/spell/cas/" cas-h))
               (list (str "/c/" (str/slice cas-h 0 12)) (fs/read (str "/spell/cas/" cas-h)))
               (error (str "E_NOT_FOUND: " clean))))
            ((or (= (str/len clean) 0) (str/starts-with? clean "/") (str/contains? clean ".."))
             (error (str "E_NOT_FOUND: unconfined ref " clean)))
            ((fs/exists? (str "/spell/spells/" clean)) (list clean (fs/read (str "/spell/spells/" clean))))
            ((fs/exists? (str "/spell/spells/" clean ".spell")) (list (str clean ".spell") (fs/read (str "/spell/spells/" clean ".spell"))))
            (else (error (str "E_NOT_FOUND: " clean)))))))

    (def CLOUD_CAS_OBJ  (cloud/new-cas))
    (def CLOUD_CHAN_OBJ (cloud/new-chan))
    (def CLOUD_CHAN_PIN (get CLOUD_CHAN_OBJ "pin"))
    (def CLOUD_NET_OBJ  (cloud/new-net CLOUD_CHAN_PIN (map "async_host" true)))
    (def CLOUD_SURF_MGR (cloud/new-surface-manager (map "backend" "browser-host" "max_surfaces" 8)))
    (def CLOUD_RESOLVE  ((get CLOUD_CAS_OBJ "resolver") magic/resolve))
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

    (defn magic/deliver-net! (reply-ch rid url status body err)
      (CLOUD_CHAN_PIN "send" (list reply-ch (map "id" rid "url" url "status" status "body" body "err" err))))

    (def PINS
      (let ((base (map "crt" CRT_PIN "room" ROOM_PIN "cas" CLOUD_CAS_PIN "wasm" WASM_PIN "clock" CLOCK_PIN
                       "surface" CLOUD_ROOT_SURF "proc" CLOUD_PROC_PIN "chan" CLOUD_CHAN_PIN
                       "net" (get CLOUD_NET_OBJ "pin"))))
        (if (defined? cc/compile)
          (assoc base "cc" (fn (c a) (if (= c "compile-wasm") (cc/compile (to-str (nth a 0)) (map "target" "wasm32" "preamble" false)) nil)))
          base)))

    (defn magic/boot! (src name)
      (when (and (map? CUR_M) (fn? (get CUR_M "dispose!" nil)))
        (try ((get CUR_M "dispose!")) (catch _ nil)))
      ((get CLOUD_PROC_MGR "kill-all!"))
      (let ((m (boot/run src name PINS "/spell/spells" (map "resolve" CLOUD_RESOLVE))))
        (set! CUR_M m)
        (map "tick"    ((get m "has-hook?") "tick")
             "fps"     (get m "fps" 30)
             "clocks"  (get m "clocks" "event-driven")
             "lineage" ((get m "lineage"))
             "pins"    ((get m "pins")))))

    (defn magic/key! (k act txt) (when (not (nil? CUR_M)) ((get CUR_M "hook!") "key" (list k act txt))))
    (defn magic/mouse! (act btn wx wy)
      (when (not (nil? CUR_M))
        (let ((tev (vmsdk/translate-event HW (map "type" "mouse" "action" act "button" btn "x" wx "y" wy))))
          ((get CUR_M "hook!") "mouse" (list act btn (get tev "vx" 0) (get tev "vy" 0))))))
    (defn magic/step! (do-tick)
      (set! HW (assoc HW "ticks" (+ (get HW "ticks" 0) 1)))
      (when (not (nil? CUR_M))
        (when do-tick ((get CUR_M "hook!") "tick" (list)))
        ((get CUR_M "hook!") "draw" (list))
        (when (not (host/call "wasm" "blitted?" (list)))
          (set! HW (vmsdk/present! HW))))
      (magic/drain-beeps!))
  \`);

  // ---- CAS / Sea Prefetch for Shared #c= / #gh= URLs ----
  const CAS_GATEWAYS = [
    ...(location.protocol.startsWith('http') ? [location.origin + '/'] : []),
    'https://fcecin.github.io/spell/',
    'https://ces.pubcom.org/',
  ];
  function extractShebang(src) {
    if (!src || !src.startsWith('#!')) return null;
    const nl = src.indexOf('\\n');
    const line = (nl < 0 ? src.slice(2) : src.slice(2, nl)).replace(/\\r$/, '').trim();
    return line ? line.split(/[ \\t]+/)[0] : null;
  }
  async function fetchRef(ref) {
    const clean = String(ref || '').trim();
    if (spellFiles[clean] !== undefined) return { name: clean, raw: spellFiles[clean] };
    if (spellFiles[clean + '.spell'] !== undefined) return { name: clean + '.spell', raw: spellFiles[clean + '.spell'] };
    if (/^\\/c\\/[0-9a-f]{64}$/.test(clean)) {
      const h = clean.slice(3);
      if (casMap.has(h)) return { name: hashToName.get(h) || ('c-' + h.slice(0,10) + '.spell'), raw: casMap.get(h) };
      for (const gw of CAS_GATEWAYS) {
        try {
          const r = await fetch(gw.replace(/\\/$/, '') + '/c/' + h);
          if (!r.ok) continue;
          const raw = await r.text();
          if (sha256Str(raw) !== h) throw new Error('E_INTEGRITY: digest mismatch');
          const nm = 'c-' + h.slice(0, 10) + '.spell';
          spellFiles[nm] = raw; vfsSetFn('/spell/spells/' + nm, raw); indexCas(raw, nm);
          return { name: nm, raw };
        } catch (e) { if (String(e).includes('E_INTEGRITY')) throw e; }
      }
    }
    if (clean.startsWith('gh:')) {
      const ps = clean.slice(3).split('/');
      const [repo, br] = ps[1].includes('@') ? ps[1].split('@') : [ps[1], 'main'];
      const url = 'https://raw.githubusercontent.com/' + ps[0] + '/' + repo + '/' + br + '/' + ps.slice(2).join('/');
      const r = await fetch(url);
      if (!r.ok) throw new Error('E_NOT_FOUND: ' + clean);
      const raw = await r.text(), nm = ps[ps.length - 1];
      spellFiles[nm] = raw; vfsSetFn('/spell/spells/' + clean, raw); vfsSetFn('/spell/spells/' + nm, raw); indexCas(raw, nm);
      return { name: nm, raw };
    }
    throw new Error('E_NOT_FOUND: ' + clean);
  }
  async function warmChain(src, seen) {
    const s = seen || new Set();
    let cur = src;
    for (let i = 0; i < 16; i++) {
      const r = extractShebang(cur);
      if (!r || s.has(r)) break;
      s.add(r);
      const nl = cur.indexOf('\\n');
      if (nl >= 0 && cur.slice(nl + 1).startsWith('#!')) await warmChain(cur.slice(nl + 1), s);
      const got = await fetchRef(r);
      cur = got.raw;
    }
  }

  // ---- Manifest a World Live onto the Glass ----
  function showErr(msg) {
    if (!msg) { errPill.style.display = 'none'; errPill.textContent = ''; return; }
    errPill.style.display = 'block'; errPill.textContent = msg;
  }

  function stepOnce(doTick) {
    lastBlitWasWasm = false;
    const t0 = performance.now();
    const beeps = runJson('(magic/step! ' + (doTick ? 'true' : 'false') + ')') || [];
    const dt = performance.now() - t0;
    for (const b of beeps) playBeep(b[0], b[1]);
    if (activeRuntime === 'js' && !lastBlitWasWasm) {
      if (!srcCanvas && hiddenCanvasWrap) srcCanvas = hiddenCanvasWrap.querySelector('canvas');
      if (srcCanvas) ctx.drawImage(srcCanvas, 0, 0);
    }
    dirty = false;
    return dt;
  }

  async function manifestSpell(opts) {
    showErr('');
    paused = false;
    lastWasmMeta = null;
    try {
      const src = String(opts.source || '');
      const name = String(opts.name || 'dream.spell');
      const title = String(opts.title || name.replace(/\\.spell$/, ''));
      const caption = String(opts.caption || '');
      const extras = opts.extra_spells || {};
      for (const [ek, ev] of Object.entries(extras)) {
        const esrc = typeof ev === 'string' ? ev : String(ev && ev.source || '');
        if (esrc) { spellFiles[ek] = esrc; vfsSetFn('/spell/spells/' + ek, esrc); indexCas(esrc, ek); }
      }
      spellFiles[name] = src;
      vfsSetFn('/spell/spells/' + name, src);
      const h = indexCas(src, name);
      await warmChain(src);
      const meta = runJson(\`(magic/boot! \${JSON.stringify(src)} \${JSON.stringify(name)})\`);
      curWorld = { name, title, caption, source: src, trueName: h, publishedUrl: opts.published_url || '', meta };
      hasTickLoop = Boolean(meta && meta.tick);
      dreamScreen.classList.add('hidden');
      const dt = stepOnce(false);
      lastFpsText = (meta.clocks || 'live') + ' · ' + dt.toFixed(1) + ' ms';
      // Soft bloom pulse on glass arrival!
      glassShell.classList.add('bloom');
      setTimeout(() => glassShell.classList.remove('bloom'), 380);
      if (veilOpen) renderVeil();
      canvas.focus();
      return true;
    } catch (e) {
      showErr(String(e && e.message || e));
      return false;
    }
  }

  // ---- Read-Only Illuminated Veil ("Collecting With Your Eyes") ----
  const escHtml = (s) => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  function colorizeReadOnly(src) {
    return String(src).split('\\n').map((ln, idx) => {
      if (idx < 4 && ln.startsWith('#!')) return '<span class="t-sh">' + escHtml(ln) + '</span>';
      if (ln.trim().startsWith(';') || ln.trim().startsWith('//')) return '<span class="t-com">' + escHtml(ln) + '</span>';
      return escHtml(ln).replace(/"([^"\\\\]|\\\\.)*"/g, '<span class="t-str">$&</span>')
                        .replace(/\\b-?\\d+\\b/g, '<span class="t-num">$&</span>');
    }).join('\\n');
  }

  function buildLayerStack(topName) {
    const chain = [];
    const seen = new Set();
    let cur = topName;
    while (cur && !seen.has(cur) && spellFiles[cur] !== undefined) {
      seen.add(cur);
      chain.unshift(cur);
      const src = spellFiles[cur];
      const nl = src.indexOf('\\n');
      if (nl >= 0) {
        const r2 = extractShebang(src.slice(nl + 1));
        const t2 = r2 ? (spellFiles[r2] ? r2 : (spellFiles[r2 + '.spell'] ? r2 + '.spell' : null)) : null;
        if (t2 && !seen.has(t2)) { seen.add(t2); chain.unshift(t2); }
      }
      const r = extractShebang(src);
      cur = r ? (spellFiles[r] ? r : (spellFiles[r + '.spell'] ? r + '.spell' : (r.startsWith('/c/') ? hashToName.get(r.slice(3)) : null))) : null;
    }
    return chain;
  }

  function renderVeil() {
    if (!curWorld) return;
    veilTitle.textContent = curWorld.title;
    veilCaption.textContent = curWorld.caption || 'Read-only illuminated view — collecting with your eyes.';
    veilHash.textContent = 'sha256: ' + curWorld.trueName.slice(0, 12) + '…';
    veilPerf.textContent = lastWasmMeta
      ? (lastFpsText + ' · ' + (lastWasmMeta.bytes / 1024).toFixed(1) + ' KiB .wasm')
      : lastFpsText;

    const stack = buildLayerStack(curWorld.name);
    if (!veilSelected || !stack.includes(veilSelected)) veilSelected = curWorld.name;

    let spineHtml = '<span class="spine-node floor">[' + activeRuntime + ' floor]</span>';
    for (const f of stack) {
      spineHtml += '<span class="spine-sep">›</span><span class="spine-node ' + (f === veilSelected ? 'active' : '') + '" data-layer="' + escHtml(f) + '">' + escHtml(f) + '</span>';
    }
    veilSpine.innerHTML = spineHtml;
    for (const el of veilSpine.querySelectorAll('[data-layer]')) {
      el.addEventListener('click', () => { veilSelected = el.dataset.layer; renderVeil(); });
    }

    const viewSrc = spellFiles[veilSelected] || curWorld.source;
    veilParchment.innerHTML = colorizeReadOnly(viewSrc);
    const pins = (curWorld.meta && curWorld.meta.pins) ? curWorld.meta.pins.join(', ') : 'sealed';
    veilFoot.textContent = 'Viewing ' + veilSelected + ' (' + viewSrc.length + ' B) · Event Horizon Pins: [' + pins + '] · Press Esc to return to Glass';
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
      const tok = await compressSpell(curWorld.source);
      url = location.origin + location.pathname + '#play=' + tok;
      history.replaceState(null, '', '#play=' + tok);
      navigator.clipboard?.writeText(url).catch(() => {});
      flashToast('Link copied (' + ('#play=' + tok).length + ' B)');
    } else {
      navigator.clipboard?.writeText(url).catch(() => {});
      flashToast('Public CES link copied');
    }
  });
  btnSound.addEventListener('click', () => {
    soundOn = !soundOn;
    btnSound.textContent = soundOn ? '♪' : '✕';
    flashToast(soundOn ? 'Sound on' : 'Muted');
  });

  // 4 quiet sample pebbles on the empty Dream Screen
  for (const btn of document.querySelectorAll('.pebble')) {
    btn.addEventListener('click', () => {
      const fn = btn.dataset.sample;
      if (spellFiles[fn]) manifestSpell({ name: fn, title: btn.textContent, source: spellFiles[fn] });
    });
  }

  // ---- Input Routing ----
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && veilOpen) { e.preventDefault(); setVeil(false); }
  });
  function sendKey(act, e) {
    if (veilOpen || !curWorld) return;
    const k = normKey(e);
    if (['space','left','right','up','down','tab','backspace','home'].includes(k)) e.preventDefault();
    const txt = (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) ? e.key : '';
    try { runJson(\`(magic/key! \${JSON.stringify(k)} \${JSON.stringify(act)} \${JSON.stringify(txt)})\`); dirty = true; } catch (_) {}
  }
  canvas.addEventListener('keydown', (e) => sendKey('down', e));
  canvas.addEventListener('keyup', (e) => sendKey('up', e));
  function canvasPos(e) {
    const r = canvas.getBoundingClientRect();
    return [Math.floor((e.clientX - r.left) * canvas.width / r.width), Math.floor((e.clientY - r.top) * canvas.height / r.height)];
  }
  canvas.addEventListener('mousedown', (e) => {
    if (veilOpen || !curWorld) return;
    canvas.focus();
    const [x, y] = canvasPos(e);
    try { runJson(\`(magic/mouse! "down" \${e.button===0?1:(e.button===1?2:3)} \${x} \${y})\`); dirty = true; } catch (_) {}
  });
  canvas.addEventListener('mousemove', (e) => { if (!veilOpen && curWorld) pendingMove = canvasPos(e); });

  // ---- Live SSE Hot-Bloom from Local magic/mcp.shimu + URL Hash Boot ----
  let lastCastSeq = -1;
  let sseConnected = false;
  const h = location.hash || '';
  if (h.startsWith('#play=')) {
    try {
      const dec = await decompressSpell(h.slice(6));
      await manifestSpell({ name: 'shared.spell', title: 'Shared Spell', source: dec });
    } catch (e) { showErr(String(e)); }
  } else if (h.startsWith('#c=')) {
    try {
      const got = await fetchRef('/c/' + decodeURIComponent(h.slice(3)).replace(/^\\/c\\//, ''));
      await manifestSpell({ name: got.name, title: got.name, source: got.raw });
    } catch (e) { showErr(String(e)); }
  } else if (h.startsWith('#gh=')) {
    try {
      const got = await fetchRef('gh:' + decodeURIComponent(h.slice(4)));
      await manifestSpell({ name: got.name, title: got.name, source: got.raw });
    } catch (e) { showErr(String(e)); }
  }

  const isLocalHost = location.hostname === '127.0.0.1' || location.hostname === 'localhost';
  if (isLocalHost && location.protocol.startsWith('http') && typeof EventSource !== 'undefined') {
    const es = new EventSource('/events');
    es.onopen = () => {
      sseConnected = true;
      pulseDot.classList.add('live');
      pulseLabel.textContent = 'listening for MCP · ' + activeRuntime;
    };
    es.addEventListener('cast', async (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data && data.source && data.seq !== lastCastSeq) {
          lastCastSeq = data.seq;
          await manifestSpell(data);
        }
      } catch (_) {}
    });
    es.onerror = () => {
      pulseDot.classList.remove('live');
      pulseLabel.textContent = 'standalone glass · ' + activeRuntime;
    };
  } else {
    pulseDot.classList.add('live');
    pulseLabel.textContent = 'pure client-side glass · ' + activeRuntime;
  }

  // ---- Clean 60 Hz Loop ----
  let lastTick = 0, frames = 0, fpsClock = performance.now(), dtAccum = 0;
  function loop(now) {
    if (!paused && curWorld) {
      if (pendingMove) {
        const [mx, my] = pendingMove; pendingMove = null;
        try { runJson(\`(magic/mouse! "move" 0 \${mx} \${my})\`); dirty = true; } catch (_) {}
      }
      if (hasTickLoop) {
        const minStep = (curWorld.meta && curWorld.meta.fps >= 60) ? 0 : 32;
        if (now - lastTick >= minStep) {
          lastTick = now;
          try {
            const dt = stepOnce(true);
            dtAccum += dt; frames++;
            if (now - fpsClock >= 1000) {
              lastFpsText = frames + ' FPS · ' + (dtAccum / Math.max(1, frames)).toFixed(1) + ' ms';
              if (veilOpen) veilPerf.textContent = lastWasmMeta
                ? (lastFpsText + ' · ' + (lastWasmMeta.bytes / 1024).toFixed(1) + ' KiB .wasm')
                : lastFpsText;
              frames = 0; dtAccum = 0; fpsClock = now;
            }
          } catch (e) { paused = true; showErr(String(e && e.message || e)); }
        }
      } else if (dirty) {
        try {
          const dt = stepOnce(false);
          lastFpsText = (curWorld.meta.clocks || 'live') + ' · ' + dt.toFixed(1) + ' ms';
        } catch (e) { paused = true; showErr(String(e && e.message || e)); }
      }
    }
    requestAnimationFrame(loop);
  }
  requestAnimationFrame(loop);

  window.__MAGIC__ = {
    runtime: activeRuntime,
    manifestSpell,
    setVeil,
    getWorld: () => curWorld,
    isSseConnected: () => sseConnected,
    cloudSurfaces,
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
console.log(`Built ${outPath} (${kib} KiB raw, ${Object.keys(spells).length} embedded DNA spells, wasm32=${hasWasm ? 'on' : 'off'})`);
