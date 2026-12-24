#!/usr/bin/env node
// web/build.mjs — Generates the self-contained zero-server `web/index.html`
// ("The URL Is the Machine") directly from ext/spell/ (single source of truth!).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);
const EXT_DIR = path.join(ROOT, 'ext', 'spell');
const SPELLS_DIR = path.join(EXT_DIR, 'spells');

// Locate Shimu's browser engine (`01_engine.js`)
const engineCands = [
  process.env.SHIMU_ENGINE_JS,
  path.join(ROOT, '.deps', 'shimu', 'src', 'web', '01_engine.js'),
  path.join(ROOT, '..', 'shimu', 'src', 'web', '01_engine.js'),
  path.join(ROOT, 'lab', 'scratch_01_engine_v2.js'),
].filter(Boolean);

const enginePath = engineCands.find((p) => fs.existsSync(p));
if (!enginePath) {
  console.error('web/build.mjs: could not find Shimu 01_engine.js (run ./dev.sh bootstrap or set SHIMU_ENGINE_JS)');
  process.exit(1);
}

const engineJs = fs.readFileSync(enginePath, 'utf8');
const vmsdkShimu = fs.readFileSync(path.join(EXT_DIR, 'vmsdk.shimu'), 'utf8');
const machineShimu = fs.readFileSync(path.join(EXT_DIR, 'machine.shimu'), 'utf8');

const spells = {};
for (const f of fs.readdirSync(SPELLS_DIR).sort()) {
  if (f.endsWith('.spell')) {
    spells[f] = fs.readFileSync(path.join(SPELLS_DIR, f), 'utf8');
  }
}

// Add a tiny ~500-byte viral starter spell demonstrating `#! arcade` + custom sprite in < 1 KB URL!
spells['tiny_1kb.spell'] = `#! arcade
; Fits in < 350 bytes compressed in a URL! Edit pixels & hit Ctrl+Enter!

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
  hw.text 54 184 "LEFT/RIGHT TO CATCH — EDIT TAPE & COPY URL!" "#7bf1a8" 1 "5x7"
}
`;

const escScript = (s) => JSON.stringify(s).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');

const payload = {
  vmsdk: vmsdkShimu,
  machine: machineShimu,
  spells,
};

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>spell — The URL Is the Machine (640×420 Self-Rewriting CRT)</title>
<style>
  :root {
    --bg: #10131a;
    --panel: #171b24;
    --border: #2a3142;
    --text: #e6ecf5;
    --muted: #8b97ad;
    --accent: #e05a2b;
    --accent2: #5ce1e6;
    --ok: #7bf1a8;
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
    gap: 8px;
    padding: 8px 14px;
    background: #141720;
    border-bottom: 1px solid var(--border);
  }
  .brand {
    font: 700 15px/1 ui-monospace, monospace;
    color: #fff;
    letter-spacing: 0.04em;
    margin-right: 4px;
  }
  .brand span { color: var(--accent); }
  .pill {
    font: 11.5px ui-monospace, monospace;
    padding: 4px 8px;
    border-radius: 6px;
    background: #202636;
    color: var(--accent2);
    border: 1px solid var(--border);
  }
  button {
    font: 600 12px/1 system-ui, sans-serif;
    padding: 6px 11px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: #222838;
    color: var(--text);
    cursor: pointer;
  }
  button:hover { border-color: #4f5d7a; background: #2a3247; }
  button.primary { background: var(--accent); border-color: #f07b51; color: #fff; }
  button.primary:hover { background: #ec6636; }
  button.active { border-color: var(--accent2); color: #fff; background: #1e3342; }
  .spacer { flex: 1; }
  main {
    flex: 1;
    display: grid;
    grid-template-columns: minmax(320px, 1fr) auto;
    gap: 14px;
    padding: 14px;
    align-items: start;
    max-width: 1440px;
    width: 100%;
    margin: 0 auto;
  }
  body.veil-dropped main {
    grid-template-columns: 1fr;
    justify-items: center;
  }
  body.veil-dropped .editor-col { display: none; }
  .editor-col {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }
  .tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  textarea#tape {
    width: 100%;
    height: 460px;
    resize: vertical;
    background: #0b0e15;
    color: #eaf0fa;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
    font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace;
    tab-size: 2;
    outline: none;
  }
  textarea#tape:focus { border-color: var(--accent2); }
  .ed-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  #err-box {
    display: none;
    background: #2b1318;
    border: 1px solid #d94c64;
    color: #ffd0d8;
    padding: 8px 10px;
    border-radius: 6px;
    font: 12px ui-monospace, monospace;
    white-space: pre-wrap;
  }
  .crt-col {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
  }
  .crt-frame {
    background: #07090f;
    padding: 10px;
    border-radius: 14px;
    border: 2px solid #2c3448;
    box-shadow: 0 18px 48px rgba(0, 0, 0, 0.55), inset 0 0 0 1px rgba(255,255,255,0.04);
  }
  #crt-canvas {
    display: block;
    width: 640px;
    height: 420px;
    max-width: calc(100vw - 44px);
    height: auto;
    aspect-ratio: 640 / 420;
    image-rendering: pixelated;
    border-radius: 4px;
    cursor: default;
    outline: none;
  }
  #crt-canvas:focus { box-shadow: 0 0 0 2px var(--accent2); }
  .crt-hint {
    font: 12px ui-monospace, monospace;
    color: var(--muted);
    text-align: center;
    max-width: 640px;
  }
  .crt-hint kbd {
    background: #202636;
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 1px 5px;
    color: var(--text);
    font-size: 11px;
  }
  @media (max-width: 1040px) {
    main { grid-template-columns: 1fr; justify-items: center; }
    .editor-col { width: 100%; max-width: 660px; order: 2; }
    .crt-col { order: 1; }
  }
</style>
</head>
<body>
<header>
  <div class="brand"><span>spell</span> // THE URL IS THE MACHINE</div>
  <span id="url-bytes" class="pill">URL: 0 B</span>
  <span id="fps-pill" class="pill">Booting…</span>
  <div class="spacer"></div>
  <button id="btn-copy-play" class="primary" title="Copy a direct full-CRT playable URL (#play=...)">Copy Playable URL</button>
  <button id="btn-copy-work" title="Copy a split workbench URL (#s=...)">Copy Workbench URL</button>
  <button id="btn-veil">Drop Veil (Full CRT)</button>
  <button id="btn-sound">Sound: ON</button>
</header>

<main>
  <section class="editor-col">
    <div class="tabs" id="preset-tabs">
      <button data-spell="tiny_1kb.spell" class="active">1 KB URL Game</button>
      <button data-spell="invaders.spell">F1: Invaders</button>
      <button data-spell="sheet.spell">F2: Forms Sheet</button>
      <button data-spell="xray.spell">F3: VGA X-Ray</button>
      <button data-spell="mode40.spell">F4: 40x25 @ Macro</button>
      <button data-spell="arcade.spell">Tongue: arcade</button>
      <button data-spell="forms.spell">Tongue: forms</button>
      <button data-spell="crt.spell">Driver: crt</button>
    </div>
    <textarea id="tape" spellcheck="false" aria-label="UTF-8 Spell Tape"></textarea>
    <div class="ed-bar">
      <button id="btn-cast" class="primary">Cast into Machine (Ctrl+Enter)</button>
      <button id="btn-xray-cur">Inspect This Machine in 80×25 X-Ray</button>
      <span id="cast-status" style="color:var(--ok);font:12px ui-monospace,monospace"></span>
    </div>
    <div id="err-box"></div>
  </section>

  <section class="crt-col">
    <div class="crt-frame">
      <canvas id="crt-canvas" width="640" height="420" tabindex="0"></canvas>
    </div>
    <div class="crt-hint">
      Click the CRT to focus keyboard · <kbd>F1</kbd> Invaders · <kbd>F2</kbd> Forms Sheet · <kbd>F3</kbd> 80×25 VGA X-Ray · <kbd>F4</kbd> 40×25 · Click top Bezel tabs too! · Zero server, zero HTML/DOM inside the CRT.
    </div>
  </section>
</main>

<script id="shimu-engine-src">${engineJs.replace(/<\/script>/gi, '<\\/script>')}</script>
<script>
(async function () {
  'use strict';
  const PAYLOAD = ${escScript(payload)};
  const canvas = document.getElementById('crt-canvas');
  const ctx = canvas.getContext('2d');
  const tapeEl = document.getElementById('tape');
  const errBox = document.getElementById('err-box');
  const urlBytesEl = document.getElementById('url-bytes');
  const fpsPill = document.getElementById('fps-pill');
  const castStatus = document.getElementById('cast-status');
  const veilBtn = document.getElementById('btn-veil');
  const soundBtn = document.getElementById('btn-sound');

  // ---- Deflate-Raw + Base64URL Codec for 1 KB Viral URLs ----
  function u8ToB64Url(u8) {
    let bin = '';
    for (let i = 0; i < u8.length; i += 8192) bin += String.fromCharCode(...u8.subarray(i, i + 8192));
    return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  }
  function b64UrlToU8(s) {
    let b = s.replace(/-/g, '+').replace(/_/g, '/');
    while (b.length % 4) b += '=';
    const bin = atob(b);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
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
    if (tok.startsWith('u.')) return new TextDecoder().decode(b64UrlToU8(tok.slice(2)));
    const payloadStr = tok.startsWith('z.') ? tok.slice(2) : tok;
    const buf = b64UrlToU8(payloadStr);
    const ds = new DecompressionStream('deflate-raw');
    const w = ds.writable.getWriter();
    w.write(buf); w.close();
    const out = new Uint8Array(await new Response(ds.readable).arrayBuffer());
    return new TextDecoder().decode(out);
  }

  // ---- Lightweight WebAudio Square-Wave Synth (hardware beep!) ----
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

  // ---- Boot Real Shimu Browser Engine (01_engine.js) + Unmodified vmsdk.shimu + machine.shimu ----
  const vfs = new Map();
  for (const [fname, content] of Object.entries(PAYLOAD.spells)) {
    vfs.set('/spell/spells/' + fname, content);
  }
  const hiddenCanvasWrap = document.createElement('div');
  hiddenCanvasWrap.style.display = 'none';
  document.body.appendChild(hiddenCanvasWrap);

  const vm = window.Shimu.createVM({
    vfs,
    allow: ['core', 'fs-read', 'gui', 'audio'],
    canvasContainer: hiddenCanvasWrap,
  });

  // 2-line parity shim + WebAudio beep bridge (zero edits to vmsdk.shimu or machine.shimu!)
  vm.run(\`
    (when (not (try (fn? fs/file?) (catch _ false))) (defn fs/file? (p) (fs/exists? p)))
    (def _orig_str_join str/join)
    (defn str/join (a b) (if (list? a) (_orig_str_join b a) (_orig_str_join a b)))
  \`);
  vm.run(PAYLOAD.vmsdk);
  vm.run(PAYLOAD.machine);

  // Override vmsdk/beep! to emit crisp WebAudio square waves on browser host
  let lastBeepCount = 0;
  vm.run(\`
    (def _WEB_BEEPS (list))
    (defn vmsdk/beep! (hw freq-hz dur-ms)
      (set! _WEB_BEEPS (push _WEB_BEEPS (list (to-int freq-hz) (to-int dur-ms))))
      (assoc hw "beeps" (+ (get hw "beeps" 0) 1)))
    (defn web/drain-beeps! ()
      (let ((out _WEB_BEEPS)) (set! _WEB_BEEPS (list)) out))

    (def HW (vmsdk/new (map "backend" "browser" "audio" false)))
    (def HW_REF (map "get" (fn () HW) "set" (fn (nh) (set! HW nh) nh)))
    (def CRT_PIN (vmsdk/pin HW_REF))
    (def CRT_OPTS (map "pins" (map "crt" CRT_PIN)))
    (def SLOTS (map))
    (def SLOT_MODES (map))
    (def ACTIVE_ID 1)
    (def LAST_APP_ID 1)

    (defn remember-mode! (id)
      (if (= (get HW "mode") "text")
        (set! SLOT_MODES (assoc SLOT_MODES (to-str id) (list "text" (get HW "tcols") (get HW "trows"))))
        (set! SLOT_MODES (assoc SLOT_MODES (to-str id) (list "video" (get HW "vw") (get HW "vh"))))))

    (defn restore-mode! (id)
      (let ((md (get SLOT_MODES (to-str id) nil)))
        (when (not (nil? md))
          (set! HW (vmsdk/set-mode! HW (nth md 0) (nth md 1) (nth md 2))))))

    (defn boot-slot-file! (id name)
      (let ((m (spell-machine/new "/spell/spells" CRT_OPTS)))
        ((get m "load!") name)
        (set! SLOTS (assoc SLOTS (to-str id) m))
        (remember-mode! id)
        m))

    (defn boot-custom-str! (src name)
      (let ((m (spell-machine/new "/spell/spells" CRT_OPTS)))
        ((get m "eval!") src name)
        (set! SLOTS (assoc SLOTS "5" m))
        (remember-mode! 5)
        (set! LAST_APP_ID 5)
        (set! ACTIVE_ID 5)
        (let ((md (if (= (get HW "mode") "text")
                    (str "TXT " (get HW "tcols") "x" (get HW "trows"))
                    (str "VID " (get HW "vw") "x" (get HW "vh")))))
          (set! HW (assoc HW "active_tab" 1 "bezel_info" (str md " | " name))))
        true))

    (defn switch-slot! (id)
      (let ((k (to-str id)))
        (when (has? SLOTS k)
          (when (!= ACTIVE_ID 3) (set! LAST_APP_ID ACTIVE_ID))
          (set! ACTIVE_ID id)
          (restore-mode! id)
          (when (= id 3)
            (let ((xm (get SLOTS "3"))
                  (tm (get SLOTS (to-str LAST_APP_ID))))
              ((get xm "set-inspect!") tm)))
          (let ((m (get SLOTS k)))
            (let ((md (if (= (get HW "mode") "text")
                        (str "TXT " (get HW "tcols") "x" (get HW "trows"))
                        (str "VID " (get HW "vw") "x" (get HW "vh")))))
              (set! HW (assoc HW "active_tab" id "bezel_info" (str md " | " ((get m "root_name"))))))))))

    (defn web/send-key! (k act txt)
      (cond
        ((and (= act "down") (= k "f1")) (switch-slot! 1))
        ((and (= act "down") (= k "f2")) (switch-slot! 2))
        ((and (= act "down") (= k "f3")) (switch-slot! 3))
        ((and (= act "down") (= k "f4")) (switch-slot! 4))
        (else
         (let ((m (get SLOTS (to-str ACTIVE_ID))))
           ((get m "hook!") "key" (list k act txt))))))

    (defn web/send-mouse! (act btn wx wy)
      (let ((bhit (if (and (= act "down") (= btn 1)) (vmsdk/bezel-hit wx wy) nil)))
        (cond
          ((= bhit "tab1") (switch-slot! 1))
          ((= bhit "tab2") (switch-slot! 2))
          ((= bhit "tab3") (switch-slot! 3))
          ((= bhit "tab4") (switch-slot! 4))
          ((not (nil? bhit)) nil)
          (else
           (let ((tev (vmsdk/translate-event HW (map "type" "mouse" "action" act "button" btn "x" wx "y" wy))))
             (when (get tev "in_crt" false)
               (let ((m (get SLOTS (to-str ACTIVE_ID))))
                 ((get m "hook!") "mouse" (list act btn (get tev "vx" 0) (get tev "vy" 0))))))))))

    (defn web/step-frame! ()
      (set! HW (assoc HW "ticks" (+ (get HW "ticks" 0) 1)))
      (let ((m (get SLOTS (to-str ACTIVE_ID))))
        ((get m "hook!") "tick" (list))
        ((get m "hook!") "draw" (list))
        (set! HW (vmsdk/present! HW)))
      (web/drain-beeps!))

    (boot-slot-file! 4 "mode40")
    (boot-slot-file! 3 "xray")
    (boot-slot-file! 2 "sheet")
    (boot-slot-file! 1 "invaders")
    (switch-slot! 1)
  \`);

  // Find the internal canvas created by 01_engine.js and blit it onto our visible CRT canvas every frame
  const srcCanvas = hiddenCanvasWrap.querySelector('canvas');

  let currentName = 'tiny_1kb.spell';
  let paused = false;

  function showErr(msg) {
    if (!msg) { errBox.style.display = 'none'; errBox.textContent = ''; return; }
    errBox.style.display = 'block';
    errBox.textContent = msg;
  }

  async function updateUrlBadge(src, pushHash) {
    const tok = await compressSpell(src);
    const prefix = document.body.classList.contains('veil-dropped') ? '#play=' : '#s=';
    const hashStr = prefix + tok;
    urlBytesEl.textContent = 'URL: ' + hashStr.length + ' B' + (hashStr.length <= 1024 ? ' (< 1 KB!)' : '');
    if (pushHash) history.replaceState(null, '', hashStr);
    return tok;
  }

  function castString(src, label) {
    showErr('');
    try {
      // Save tongue / driver edits cleanly into VFS if user edited crt.spell / arcade.spell / forms.spell!
      if (label === 'crt.spell' || label === 'arcade.spell' || label === 'forms.spell') {
        vfs.set('/spell/spells/' + label, src);
        castStatus.textContent = 'Updated ' + label + ' in VFS — now cast a spell using #! ' + label.replace('.spell','');
        return true;
      }
      const litSrc = JSON.stringify(src);
      const litNm = JSON.stringify(label || 'url.spell');
      vm.run(\`(boot-custom-str! \${litSrc} \${litNm})\`);
      // Render immediately
      const beeps = JSON.parse(window.Shimu.valToJson(vm.run('(web/step-frame!)')));
      for (const b of beeps) playBeep(b[0], b[1]);
      if (srcCanvas) ctx.drawImage(srcCanvas, 0, 0);
      castStatus.textContent = 'Cast OK (' + src.length + ' chars UTF-8)';
      return true;
    } catch (e) {
      showErr(String(e && e.message || e));
      castStatus.textContent = '';
      return false;
    }
  }

  // ---- Preset Buttons ----
  const presetBtns = Array.from(document.querySelectorAll('#preset-tabs button'));
  function setActivePresetBtn(name) {
    for (const b of presetBtns) b.classList.toggle('active', b.dataset.spell === name);
  }
  for (const b of presetBtns) {
    b.addEventListener('click', async () => {
      const name = b.dataset.spell;
      currentName = name;
      setActivePresetBtn(name);
      tapeEl.value = PAYLOAD.spells[name] || '';
      await updateUrlBadge(tapeEl.value, false);
      if (name === 'invaders.spell') vm.run('(switch-slot! 1)');
      else if (name === 'sheet.spell') vm.run('(switch-slot! 2)');
      else if (name === 'xray.spell') vm.run('(switch-slot! 3)');
      else if (name === 'mode40.spell') vm.run('(switch-slot! 4)');
      else if (name === 'tiny_1kb.spell') castString(tapeEl.value, name);
      else castStatus.textContent = 'Editing tongue ' + name + ' (Ctrl+Enter saves to VFS)';
    });
  }

  document.getElementById('btn-cast').addEventListener('click', async () => {
    if (castString(tapeEl.value, currentName)) {
      await updateUrlBadge(tapeEl.value, true);
      canvas.focus();
    }
  });
  document.getElementById('btn-xray-cur').addEventListener('click', () => {
    vm.run('(switch-slot! 3)');
    canvas.focus();
  });
  tapeEl.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      document.getElementById('btn-cast').click();
    }
  });
  tapeEl.addEventListener('input', () => { updateUrlBadge(tapeEl.value, false); });

  async function copyShareUrl(modePrefix, btn) {
    const tok = await compressSpell(tapeEl.value);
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
    veilBtn.textContent = document.body.classList.contains('veil-dropped') ? 'Lift Veil (Show/Edit Spell)' : 'Drop Veil (Full CRT)';
  }
  veilBtn.addEventListener('click', () => {
    document.body.classList.toggle('veil-dropped');
    syncVeilBtn();
  });
  soundBtn.addEventListener('click', () => {
    soundOn = !soundOn;
    soundBtn.textContent = 'Sound: ' + (soundOn ? 'ON' : 'OFF');
  });

  // ---- Normalized Keyboard & Mouse Input into CRT ----
  function normKey(e) {
    const m = {
      ' ': 'space', 'Enter': 'enter', 'Escape': 'escape', 'Backspace': 'backspace',
      'Tab': 'tab', 'ArrowLeft': 'left', 'ArrowRight': 'right', 'ArrowUp': 'up', 'ArrowDown': 'down',
      'F1': 'f1', 'F2': 'f2', 'F3': 'f3', 'F4': 'f4', 'F12': 'f12'
    };
    return m[e.key] || (e.key.length === 1 ? e.key.toLowerCase() : e.key.toLowerCase());
  }
  function sendKey(act, e) {
    const k = normKey(e);
    if (['space','left','right','up','down','tab','f1','f2','f3','f4','backspace'].includes(k)) e.preventDefault();
    const txt = (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) ? e.key : '';
    try {
      vm.run(\`(web/send-key! \${JSON.stringify(k)} \${JSON.stringify(act)} \${JSON.stringify(txt)})\`);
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
    try { vm.run(\`(web/send-mouse! "down" \${btn} \${x} \${y})\`); } catch (err) { showErr(String(err && err.message || err)); }
  });
  canvas.addEventListener('mousemove', (e) => {
    const [x, y] = canvasPos(e);
    try { vm.run(\`(web/send-mouse! "move" 0 \${x} \${y})\`); } catch (_) {}
  });

  // ---- Boot from URL Hash ('#s=...' or '#play=...') OR Default Starter! ----
  let bootedFromUrl = false;
  const h = location.hash || '';
  if (h.startsWith('#play=') || h.startsWith('#s=')) {
    const isPlay = h.startsWith('#play=');
    const tok = h.slice(isPlay ? 6 : 3);
    try {
      const decoded = await decompressSpell(tok);
      tapeEl.value = decoded;
      currentName = 'url.spell';
      setActivePresetBtn('');
      if (isPlay) { document.body.classList.add('veil-dropped'); syncVeilBtn(); }
      castString(decoded, 'url.spell');
      await updateUrlBadge(decoded, false);
      bootedFromUrl = true;
    } catch (e) {
      showErr('Failed to decode URL spell: ' + String(e && e.message || e));
    }
  }
  if (!bootedFromUrl) {
    tapeEl.value = PAYLOAD.spells['tiny_1kb.spell'];
    currentName = 'tiny_1kb.spell';
    castString(tapeEl.value, 'tiny_1kb.spell');
    await updateUrlBadge(tapeEl.value, false);
  }

  // ---- Main 30 FPS Frame Loop ----
  let lastTick = 0, frames = 0, fpsClock = performance.now();
  function loop(now) {
    if (!paused && now - lastTick >= 32) {
      lastTick = now;
      try {
        const t0 = performance.now();
        const beeps = JSON.parse(window.Shimu.valToJson(vm.run('(web/step-frame!)')));
        const dt = Math.round(performance.now() - t0);
        for (const b of beeps) playBeep(b[0], b[1]);
        if (srcCanvas) ctx.drawImage(srcCanvas, 0, 0);
        frames++;
        if (now - fpsClock >= 1000) {
          fpsPill.textContent = frames + ' FPS (' + dt + ' ms/f)';
          frames = 0; fpsClock = now;
        }
      } catch (e) {
        paused = true;
        showErr(String(e && e.message || e));
      }
    }
    requestAnimationFrame(loop);
  }
  requestAnimationFrame(loop);

  // Test & introspection hook
  window.__SPELL_WEB__ = {
    cast: (src, nm) => castString(src, nm || 'api.spell'),
    compress: compressSpell,
    decompress: decompressSpell,
    evalVm: (code) => window.Shimu.valToJson(vm.run(code)),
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
console.log(`Built ${outPath} (${kib} KiB raw, single static HTML file from ${path.basename(enginePath)})`);
