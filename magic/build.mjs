#!/usr/bin/env node
// ============================================================================
// magic/build.mjs — Thin Single-File Builder for `magic/index.html`
//
// Invariants:
//   - Role: inlines `magic/app.css`, `magic/app.js`, shared `host/` scripts, and
//     explicitly allowlisted tongues (zero bundled demo showcase cartridges).
//   - Security: escapes embedded JSON via `escScript` and inline JS via `escInlineJs`.
//   - Error contract: fails closed if Shimu engine assets are missing unless
//     `--allow-scratch` / `SPELL_ALLOW_SCRATCH=1` is passed.
// ============================================================================

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildHostScriptTags,
  escInlineJs,
  escScript,
  loadSpellPayload,
  locateShimuAssets,
} from '../host/build_lib.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);

const allowScratch = process.argv.includes('--allow-scratch');
const assets = locateShimuAssets(ROOT, { allowScratch });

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
const appCss = fs.readFileSync(path.join(__dirname, 'app.css'), 'utf8');
const appJs = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval' blob:; worker-src blob:; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws://127.0.0.1:* ws://localhost:* wss: https://raw.githubusercontent.com https://fcecin.github.io https://ces.pubcom.org; base-uri 'none'; object-src 'none'; form-action 'none'">
<title>magic</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%2305070b'/%3E%3Ctext x='7' y='23' font-family='system-ui,sans-serif' font-size='19' fill='%237bf1a8'%3E%E2%9C%A6%3C/text%3E%3C/svg%3E">
<style>
${appCss}</style>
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
  <button class="dock-btn" id="btn-mcp" title="Copy room MCP URL">mcp</button>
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
window.__SPELL_PAYLOAD__ = ${escScript(payload)};
window.__SPELL_WASM_B64__ = ${JSON.stringify(assets.wasmDeflateB64)};
</script>
<script>
${escInlineJs(appJs)}</script>
</body>
</html>
`;

const outPath = path.join(__dirname, 'index.html');
fs.writeFileSync(outPath, html, 'utf8');
const kib = (Buffer.byteLength(html, 'utf8') / 1024).toFixed(1);
console.log(`Built ${outPath} (${kib} KiB raw, ${Object.keys(payload.spells).length} embedded DNA spells, wasm32=${assets.hasWasm ? 'on' : 'off'})`);
