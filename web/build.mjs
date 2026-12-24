#!/usr/bin/env node
// ============================================================================
// web/build.mjs — Thin Single-File Builder for `web/index.html` & `--pages`
//
// Invariants:
//   - Role: inlines `web/app.css`, `web/app.js`, and shared `host/` scripts into
//     a zero-server standalone `web/index.html` (plus optional static Sea mirror).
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
  sha256Hex,
} from '../host/build_lib.mjs';
import {
  buildAtlas,
  buildRepoAtlas,
  mergeAtlases,
} from '../host/atlas.mjs';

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
const appCss = fs.readFileSync(path.join(__dirname, 'app.css'), 'utf8');
const appJs = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval' blob:; worker-src blob:; style-src 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https:; base-uri 'none'; object-src 'none'; form-action 'none'">
<title>spell — Sea Browser &amp; Layer-IDE (SPELL/1 · 640×400)</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%230e1118'/%3E%3Ctext x='4' y='23' font-family='monospace' font-weight='bold' font-size='18' fill='%23e05a2b'%3E%23!%3C/text%3E%3C/svg%3E">
<style>
${appCss}</style>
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
window.__SPELL_PAYLOAD__ = ${escScript(payload)};
window.__SPELL_WASM_B64__ = ${JSON.stringify(assets.wasmDeflateB64)};
</script>
<script>
${escInlineJs(appJs)}</script>
</body>
</html>
`;

const outPath = path.join(ROOT, 'web', 'index.html');
fs.writeFileSync(outPath, html, 'utf8');
const kib = (Buffer.byteLength(html, 'utf8') / 1024).toFixed(1);
console.log(`Built ${outPath} (${kib} KiB raw, ${Object.keys(spells).length} VFS spells, wasm32=${assets.hasWasm ? (assets.wasmDeflateB64.length / 1024).toFixed(1) + ' KiB b64' : 'off'})`);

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
    const h = payload.hashes[fname];
    fs.writeFileSync(path.join(pagesDir, 'spells', fname), content, 'utf8');
    fs.writeFileSync(path.join(pagesDir, 'c', h), content, 'utf8');
    manifest.spells[fname] = {
      true_name: '/c/' + h,
      bytes: Buffer.byteLength(content, 'utf8'),
      url: 'spells/' + fname,
    };
  }

  const chainSpells = {};
  function emitChain(key, raw) {
    const h = sha256Hex(raw);
    fs.writeFileSync(path.join(pagesDir, 'c', h), raw, 'utf8');
    manifest.cas_chains[key] = '/c/' + h;
    chainSpells[key + '.spell'] = raw;
    return h;
  }

  const bodyOf = (k) => spells[k].slice(spells[k].indexOf('\n') + 1);
  const hashOf = (k) => {
    const h = payload.hashes[k];
    if (!h) throw new Error('missing spell in payload.hashes: ' + k);
    return h;
  };
  const hCsv = hashOf('csv-sheet.spell');
  const hAmber = hashOf('amber-crt.spell');
  const hSpell0 = hashOf('spell0.spell');
  const hCrtCas = emitChain('crt_cas', `#! /c/${hSpell0}\n` + bodyOf('crt.spell'));
  const hScmCas = emitChain('scheme_cas', `#! /c/${hCrtCas}\n` + bodyOf('scheme-spell0.spell'));

  emitChain('budget_cas', `#! /c/${hCsv}\n` + bodyOf('budget.csv.spell'));
  emitChain('amber_budget_cas', `#! /c/${hAmber}\n#! /c/${hCsv}\n` + bodyOf('budget.csv.spell'));
  emitChain('fractal_scm_cas', `#! /c/${hScmCas}\n` + bodyOf('fractal.scm.spell'));
  emitChain('mandelbrot_c_cas', `#! /c/${hashOf('tiny-c.spell')}\n` + bodyOf('mandelbrot.c.spell'));
  emitChain('mandelbrot_hd_cas', `#! /c/${hashOf('c-wasm.spell')}\n` + bodyOf('mandelbrot_hd.c.spell'));
  emitChain('life_hd_cas', `#! /c/${hashOf('lua-wasm.spell')}\n` + bodyOf('life_hd.lua.spell'));
  emitChain('sierpinski_jit_cas', `#! /c/${hashOf('bf-wasm.spell')}\n` + bodyOf('sierpinski_jit.bf.spell'));
  emitChain(
    'jit_fractal_cas',
    `#! /c/${hashOf('profile.spell')}\n#! /c/${hashOf('wasm-jit.spell')}\n#! /c/${hashOf('scheme.spell')}\n` + bodyOf('fractal.scm.spell')
  );
  emitChain(
    'amber_jit_mandel_cas',
    `#! /c/${hashOf('profile.spell')}\n#! /c/${hAmber}\n#! /c/${hashOf('wasm-jit.spell')}\n#! /c/${hashOf('tiny-c.spell')}\n` + bodyOf('mandelbrot.c.spell')
  );

  // Export deterministic `spell-pack/1` bundles + unified `spell-atlas/1` World Map mirror on GitHub Pages!
  const { atlas: repoAtlas, magicPack, fullPack } = buildRepoAtlas(ROOT);
  fs.writeFileSync(path.join(pagesDir, 'c', magicPack.sha256), magicPack.gzBuf);
  fs.writeFileSync(path.join(pagesDir, 'c', fullPack.sha256), fullPack.gzBuf);
  const chainAtlas = buildAtlas({
    spells: chainSpells,
    defaultSources: ['gh-pages:/c/{sha}'],
  });
  const pagesAtlas = mergeAtlases(repoAtlas, chainAtlas);
  manifest.packs = {
    magic: magicPack.ref,
    all: fullPack.ref,
  };
  manifest.atlas = 'atlas.json';

  fs.writeFileSync(path.join(pagesDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  fs.writeFileSync(path.join(pagesDir, 'atlas.json'), JSON.stringify(pagesAtlas, null, 2) + '\n', 'utf8');
  console.log(`Exported GitHub Pages Sea + Atlas mirror -> ${pagesDir} (${Object.keys(pagesAtlas.nodes).length} atlas nodes, magic pack ${magicPack.ref}, full pack ${fullPack.ref})`);
}
