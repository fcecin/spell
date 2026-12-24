#!/usr/bin/env node
// local/linux-lab/live_showcase.mjs — Live Interactive Showcase of the Hardened v5.1 Linux-of-Shimu Prototypes
// Serves 4 real interactive exhibits using the exact verified v5.1 code (`r0_ref/shell.js`, `scratch_01_engine_v2.js`,
// 4-hop `#!` + 3-hop Brainfuck, Progressive WebGL `uHot` + 2D Heading Walker, Air-Gapped Self-Bootstrapping Paper Editor,
// and the 101 KiB Standalone Three-Plane `file://` Offline HTML Document).

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXP_DIR = __dirname;
const PORT = Number(process.env.SHOWCASE_PORT || 41975);

const shellJs = fs.readFileSync(path.join(EXP_DIR, 'r0_ref', 'shell.js'));
const shellStr = shellJs.toString('utf8');
const engineV2Buf = fs.readFileSync(path.join(EXP_DIR, 'scratch_01_engine_v2.js'));
const engineV2Str = engineV2Buf.toString('utf8');

const shaHex = (bufOrStr) => crypto.createHash('sha256').update(Buffer.isBuffer(bufOrStr) ? bufOrStr : Buffer.from(String(bufOrStr), 'utf8')).digest('hex');
const cspSha256 = (s) => 'sha256-' + crypto.createHash('sha256').update(Buffer.from(String(s), 'utf8')).digest('base64');
const escHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const escScriptJson = (s) => JSON.stringify(s).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');

function evalLiteral(src, name) {
  const m = new RegExp(`const ${name} = (\`[\\s\\S]*?\\n\\}\\)\\(\\);\`);`).exec(src);
  if (!m) throw new Error('Missing literal ' + name);
  return (0, eval)(m[1]);
}

const WH_HASH = cspSha256(evalLiteral(shellStr, 'WORKER_HOST_SCRIPT'));
const GUEST_HASH = cspSha256(evalLiteral(shellStr, 'GUEST_SCRIPT'));

// ============================================================================
// 1. REAL `/c/<sha256>` CAS STORE FOR EXHIBIT 1 (4-Hop `#!`, Pipe, Brainfuck)
// ============================================================================
const casStore = new Map();
const casMeta = new Map();
function putCas(label, rawStrOrBuf) {
  const buf = Buffer.isBuffer(rawStrOrBuf) ? rawStrOrBuf : Buffer.from(rawStrOrBuf, 'utf8');
  const h = shaHex(buf);
  casStore.set(h, buf);
  casMeta.set(h, { label, bytes: buf.byteLength, preview: buf.byteLength > 2000 ? buf.subarray(0, 320).toString('utf8') + '\n... (' + buf.byteLength + ' bytes total)' : buf.toString('utf8') });
  return h;
}

const engineSha = putCas('Ring 1: 01_engine_v2.js (#!js)', Buffer.concat([Buffer.from('#!js\n'), engineV2Buf]));

// Ring 3: shimu-dsl-kit — Generative reflective schema + auto-table + next-hop eval
const dslKitSrc = `#!cas:${engineSha} ; shimu-dsl-kit
(defmacro dsl/defrow (name field-defs)
  (let ((specs (list/map (fn (fd) (list #\`map "name" (to-str (first fd)) "type" (to-str (nth fd 1)))) field-defs)))
    #\`(def ,name (record/define ,(to-str name) (list ,@specs)))))

(defn dsl/auto-table (td rows)
  (let ((cols (list/map (fn (f) (get f "name")) (fields td))))
    (list "table" (map "class" "u-tbl")
      (list "thead" (list "tr" (list/map (fn (c) (list "th" c)) cols)))
      (list "tbody" (list/map (fn (r)
        (list "tr" (list/map (fn (c) (list "td" (to-str (get r c)))) cols))) rows)))))

;; Hand off execution to the next frame in the multi-hop #! stack
(def *tail* (json/parse (sys/tail-json)))
(def *leaf-frames* (rest *tail*))
(eval (concat (list (quote do)) (parse (get (first *tail*) "text"))))
`;
const dslKitSha = putCas('Ring 3: shimu-dsl-kit (reflective macros)', dslKitSrc);

// Ring 4A: lunch-dsl — 20-line disposable neighborhood receipt DSL
const lunchDslSrc = `#!cas:${dslKitSha} ; lunch-dsl
(dsl/defrow LunchRow ((dish str) (cents int)))

(let ((leaf-text (get (first *leaf-frames*) "text"))
      (st (if (= (sys/state-json) "null") (map "guests" 2) (json/parse (sys/state-json)))))
  (let ((guests (cond
                  ((= (sys/event) "add_guest") (+ (get st "guests") 1))
                  ((= (sys/event) "sub_guest") (max 1 (- (get st "guests") 1)))
                  (else (get st "guests"))))
        (raw-lines (list/filter (fn (l) (> (str/len (str/trim l)) 0)) (str/split leaf-text "\\n"))))
    (let ((rows (list/map (fn (ln)
            (let ((parts (str/split-ws ln)))
              (record/make LunchRow (map "dish" (nth parts 0 "") "cents" (to-int (nth parts 1 "0"))))))
            raw-lines)))
      (let ((tot (list/reduce (fn (a r) (+ a (get r "cents"))) 0 rows)))
        (json/encode (map
          "state" (map "guests" guests)
          "ui" (list "div" (map "class" "u-receipt")
                 (list "h3" "4-Hop Reflective Lunch DSL (auto-table from fields)")
                 (dsl/auto-table LunchRow rows)
                 (list "p" (str "Total: " tot " cents  |  Guests: " guests "  |  Per Guest: " (/ tot guests) " cents"))
                 (list "div" (map "class" "u-actions")
                   (list "button" (map "data-action" "add_guest") "+1 Guest")
                   (list "button" (map "data-action" "sub_guest") "-1 Guest")))))))))
`;
const lunchDslSha = putCas('Ring 4A: lunch-dsl (20-line disposable DSL)', lunchDslSrc);

// Leaf Post A: 3 plain human lines — ZERO JS, ZERO Lisp, ZERO HTML!
const leafLunchSrc = `#!cas:${lunchDslSha} ; friday-receipt
pizza 4500
juice 1200
salad 900
`;
const leafLunchSha = putCas('Leaf Post A: friday-receipt (3 plain human lines)', leafLunchSrc);

// Cross-language pipe stage 1: csv-sum (parses inert ~@market-bot mutable CSV, ignoring hostile #!js inside it!)
const csvSumSrc = `#!cas:${engineSha} ; csv-sum
(let ((lines (list/filter (fn (l) (> (str/len (str/trim l)) 0)) (str/split (sys/stdin) "\\n")))
      (items (list))
      (total 0)
      (ignored-shebang 0))
  (for (ln lines)
    (let ((t (str/trim ln)))
      (cond
        ((str/starts-with? t "#!") (set! ignored-shebang (+ ignored-shebang 1)))
        ((str/contains? t ",")
         (let ((ps (str/split t ",")))
           (let ((name (str/trim (nth ps 0 "")))
                 (price (to-int (str/trim (nth ps 1 "0")))))
             (when (> price 0)
               (set! items (push items (list name price)))
               (set! total (+ total price))))))
        (else nil))))
  (json/encode (map "items" items "total" total "ignored_shebang" ignored-shebang)))
`;
const csvSumSha = putCas('Pipe Stage 1: csv-sum (pure Shimu reducer)', csvSumSrc);

// Cross-language pipe stage 2: market-card (interactive TEA renderer)
const marketCardSrc = `#!cas:${engineSha} ; market-card
(let ((inp (json/parse (sys/stdin)))
      (st (if (= (sys/state-json) "null") (map "tip_pct" 10) (json/parse (sys/state-json)))))
  (let ((tip-pct (cond
                   ((= (sys/event) "tip_up") (min 30 (+ (get st "tip_pct") 5)))
                   ((= (sys/event) "tip_down") (max 0 (- (get st "tip_pct") 5)))
                   (else (get st "tip_pct"))))
        (total (get inp "total" 0))
        (items (get inp "items" (list)))
        (ignored (get inp "ignored_shebang" 0)))
    (let ((with-tip (+ total (/ (* total tip-pct) 100))))
      (json/encode (map
        "state" (map "tip_pct" tip-pct)
        "ui" (list "div" (map "class" "u-receipt")
               (list "h3" "3-Stage Pipe: ~@market-bot CSV | csv-sum | market-card")
               (list "p" (str "Hostile #!js lines inside mutable CSV neutralized as plain data: " ignored))
               (list "table" (map "class" "u-tbl")
                 (list "thead" (list "tr" (list "th" "market item") (list "th" "cents")))
                 (list "tbody" (list/map (fn (r) (list "tr" (list "td" (nth r 0)) (list "td" (to-str (nth r 1))))) items)))
               (list "p" (str "Subtotal: " total "  |  Tip: " tip-pct "%  |  Grand Total: " with-tip " cents"))
               (list "div" (map "class" "u-actions")
                 (list "button" (map "data-action" "tip_up") "+5% Tip")
                 (list "button" (map "data-action" "tip_down") "-5% Tip"))))))))
`;
const marketCardSha = putCas('Pipe Stage 2: market-card (interactive TEA UI)', marketCardSrc);

// Ring 4B: Real Brainfuck interpreter written in Shimu Lisp
const bfInterpSrc = `#!cas:${engineSha} ; brainfuck-interpreter
(defn run-bf (code)
  (let ((cs (str/to-bytes code))
        (n (str/len code)))
    (def jumps (map))
    (def stk (list))
    (for (i (range n))
      (let ((ch (nth cs i)))
        (cond
          ((= ch 91) (set! stk (push stk i)))
          ((= ch 93)
            (let ((open (list/last stk)))
              (set! stk (list/init stk))
              (set! jumps (assoc jumps (to-str open) i (to-str i) open)))))))
    (def tape (list/repeat 64 0))
    (def ptr 0)
    (def ip 0)
    (def out-bytes (list))
    (while (< ip n)
      (let ((op (nth cs ip)))
        (cond
          ((= op 62) (set! ptr (% (+ ptr 1) 64)))
          ((= op 60) (set! ptr (% (+ ptr 63) 64)))
          ((= op 43) (set! tape (list/set tape ptr (% (+ (nth tape ptr) 1) 256))))
          ((= op 45) (set! tape (list/set tape ptr (% (+ (nth tape ptr) 255) 256))))
          ((= op 46) (set! out-bytes (push out-bytes (nth tape ptr))))
          ((= op 91) (when (= (nth tape ptr) 0) (set! ip (get jumps (to-str ip)))))
          ((= op 93) (when (!= (nth tape ptr) 0) (set! ip (get jumps (to-str ip)))))))
      (set! ip (+ ip 1)))
    (str/from-bytes out-bytes)))

(let ((tail (json/parse (sys/tail-json)))
      (st (if (= (sys/state-json) "null") (map "runs" 0) (json/parse (sys/state-json)))))
  (let ((bf-src (get (first tail) "text"))
        (runs (+ (get st "runs") 1))
        (decoded (run-bf bf-src)))
    (json/encode (map
      "state" (map "runs" runs "decoded" decoded)
      "ui" (list "div" (map "class" "u-bf")
             (list "h3" "3-Hop Brainfuck Post (self-aware of the charade)")
             (list "code" (str "BF stdout: " decoded "  (executed runs=" runs ")"))
             (list "div" (map "class" "u-actions")
               (list "button" (map "data-action" "rerun") "Re-run Brainfuck")))))))
`;
const bfInterpSha = putCas('Ring 4B: brainfuck-interpreter (in Shimu Lisp)', bfInterpSrc);

const leafBfHelloSrc = `#!cas:${bfInterpSha} ; bf-hi-ces
++++++++[>+++++++++<-]>.>++++++++++[>++++++++++<-]>+++++.>++++[>++++++++<-]>.>++++++++[>++++++++<-]>+++.++.++++++++++++++.
`;
const leafBfHelloSha = putCas('Leaf Post B: Brainfuck "Hi CES"', leafBfHelloSrc);

const leafBfInfiniteSrc = `#!cas:${bfInterpSha} ; bf-infinite-bomb
+[]
`;
const leafBfInfiniteSha = putCas('Leaf Post C: Hostile Infinite Brainfuck (+[])', leafBfInfiniteSrc);

// ============================================================================
// 2. EXHIBIT 2: PROGRESSIVE WEBGL uHot SHADER VEIL + "LEAVES THE BOX" 2D WALKER
// ============================================================================
const LIVING_VEIL_GUEST_JS = `(function(){'use strict';
let port = null;
let uHot = 0.25;
let paused = false;
let rafId = 0;
let framesDrawn = 0;
let glActive = false;
let reducedMotion = false;
let dprUsed = 1;
let uncaughtErrors = [];
window.addEventListener('error', (e) => uncaughtErrors.push(String(e.message || e)));

function bootScene(opts) {
  reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  dprUsed = Math.min(window.devicePixelRatio || 1, 2);

  if (opts.forceNoWebGL) {
    HTMLCanvasElement.prototype.getContext = (function (orig) {
      return function (kind, ...rest) {
        if (kind === 'webgl' || kind === 'webgl2' || kind === 'experimental-webgl') return null;
        return orig.call(this, kind, ...rest);
      };
    })(HTMLCanvasElement.prototype.getContext);
  }

  const bg = document.getElementById('bg-gl');
  const fg = document.getElementById('fg-walker');
  function resize() {
    bg.width = Math.max(1, Math.floor(window.innerWidth * dprUsed));
    bg.height = Math.max(1, Math.floor(window.innerHeight * dprUsed));
    fg.width = Math.max(1, Math.floor(window.innerWidth * dprUsed));
    fg.height = Math.max(1, Math.floor(window.innerHeight * dprUsed));
  }
  resize();
  window.addEventListener('resize', resize);

  let gl = null;
  try { gl = bg.getContext('webgl', { alpha: true, antialias: false }); } catch (_) { gl = null; }
  bg.hidden = !gl;
  glActive = !!gl;

  let prog = null, uTimeLoc = null, uResLoc = null, uHotLoc = null;
  if (gl) {
    const vsSrc = 'attribute vec2 p; void main(){ gl_Position=vec4(p,0.0,1.0); }';
    const fsSrc = 'precision mediump float; uniform float uTime; uniform vec2 uRes; uniform float uHot; void main(){ vec2 uv=gl_FragCoord.xy/uRes; float w=0.5+0.5*sin(uv.x*7.0+uTime*1.3+uHot*5.0)*cos(uv.y*5.0-uTime*0.8); float glow=smoothstep(0.15,0.95,w)*uHot; vec3 paper=vec3(0.98,0.965,0.935); vec3 ember=vec3(0.98,0.74,0.52); gl_FragColor=vec4(mix(paper,ember,glow*0.65),0.95); }';
    const compile = (type, src) => {
      const sh = gl.createShader(type); gl.shaderSource(sh, src); gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) throw new Error('shader compile failed');
      return sh;
    };
    prog = gl.createProgram();
    gl.attachShader(prog, compile(gl.VERTEX_SHADER, vsSrc));
    gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fsSrc));
    gl.linkProgram(prog);
    gl.useProgram(prog);
    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 1,-1, -1,1, 1,1]), gl.STATIC_DRAW);
    const loc = gl.getAttribLocation(prog, 'p');
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
    uTimeLoc = gl.getUniformLocation(prog, 'uTime');
    uResLoc = gl.getUniformLocation(prog, 'uRes');
    uHotLoc = gl.getUniformLocation(prog, 'uHot');
  }

  const ctx2d = fg.getContext('2d');
  const sparks = [];
  const t0 = performance.now();

  function drawCritter(ctx, x, y, phase, hot, dir) {
    ctx.save();
    ctx.translate(x, y);
    ctx.scale(dir, 1);
    const bob = Math.abs(Math.sin(phase * 6)) * (2.5 + hot * 4);
    ctx.translate(0, -bob);
    // Warm aura when hot
    if (hot > 0.35) {
      const g = ctx.createRadialGradient(0, -8, 2, 0, -8, 18 + hot * 18);
      g.addColorStop(0, 'rgba(218,74,28,' + (0.25 + hot * 0.35) + ')');
      g.addColorStop(1, 'rgba(218,74,28,0)');
      ctx.fillStyle = g;
      ctx.beginPath(); ctx.arc(0, -8, 18 + hot * 18, 0, Math.PI * 2); ctx.fill();
    }
    // Little legs
    ctx.strokeStyle = '#1d1b18'; ctx.lineWidth = 2;
    const legA = Math.sin(phase * 10) * 4;
    ctx.beginPath(); ctx.moveTo(-3, -4); ctx.lineTo(-3 + legA, 2); ctx.moveTo(3, -4); ctx.lineTo(3 - legA, 2); ctx.stroke();
    // Body (shifts from cool slate blue -> ember orange with CES uHot)
    const r = Math.round(58 + hot * 155);
    const g2 = Math.round(96 - hot * 28);
    const b = Math.round(115 - hot * 85);
    ctx.fillStyle = 'rgb(' + r + ',' + g2 + ',' + b + ')';
    ctx.beginPath(); ctx.ellipse(0, -10, 11, 8, 0, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = '#1d1b18'; ctx.lineWidth = 1.5; ctx.stroke();
    // Little beak + eye (nod to pelican-demo pelican!)
    ctx.fillStyle = '#e89b2c';
    ctx.beginPath(); ctx.moveTo(9, -12); ctx.lineTo(18, -9); ctx.lineTo(9, -7); ctx.closePath(); ctx.fill();
    ctx.fillStyle = '#fff'; ctx.beginPath(); ctx.arc(5, -12, 2.5, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = '#111'; ctx.beginPath(); ctx.arc(5.8, -12, 1.2, 0, Math.PI * 2); ctx.fill();
    ctx.restore();
  }

  function drawFrame(now) {
    if (paused) return;
    const t = (now - t0) * 0.001;
    if (gl && prog) {
      gl.viewport(0, 0, bg.width, bg.height);
      gl.uniform1f(uTimeLoc, t);
      gl.uniform2f(uResLoc, bg.width, bg.height);
      gl.uniform1f(uHotLoc, uHot);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    }
    const shelves = Array.from(document.querySelectorAll('h2, blockquote'));
    const idx = shelves.length ? Math.floor((t * (0.18 + uHot * 0.25)) % shelves.length) : 0;
    const shelfEl = shelves[idx];
    const rect = shelfEl ? shelfEl.getBoundingClientRect() : { left: 40, top: 120, width: 320 };
    const speed = 55 + uHot * 165;
    const span = Math.max(80, rect.width - 24);
    const cycle = (t * speed) % (span * 2);
    const dir = cycle <= span ? 1 : -1;
    const walkerX = rect.left + 12 + (dir === 1 ? cycle : (span * 2 - cycle));
    const walkerY = Math.max(24, rect.top - 2);

    if (ctx2d) {
      ctx2d.setTransform(dprUsed, 0, 0, dprUsed, 0, 0);
      ctx2d.clearRect(0, 0, window.innerWidth, window.innerHeight);
      // Faint CSS paper warmth tint when 3D is disabled so uHot is visible even on --disable-gpu!
      if (!gl) {
        document.body.style.background = 'rgb(' + Math.round(250) + ',' + Math.round(247 - uHot * 24) + ',' + Math.round(240 - uHot * 52) + ')';
      }
      // Subtle shelf highlight under the critter
      if (shelfEl) {
        ctx2d.strokeStyle = 'rgba(196,62,28,' + (0.15 + uHot * 0.45) + ')';
        ctx2d.lineWidth = 2;
        ctx2d.beginPath(); ctx2d.moveTo(rect.left, rect.top); ctx2d.lineTo(rect.left + rect.width, rect.top); ctx2d.stroke();
      }
      // Ember particles proportional to uHot
      if (Math.random() < 0.15 + uHot * 0.65) {
        sparks.push({ x: walkerX - dir * 8, y: walkerY - 10, vx: -dir * (12 + Math.random() * 25), vy: -(18 + Math.random() * 45 * (0.4 + uHot)), life: 1 });
      }
      for (let i = sparks.length - 1; i >= 0; i--) {
        const sp = sparks[i];
        sp.x += sp.vx * 0.016; sp.y += sp.vy * 0.016; sp.life -= 0.025;
        if (sp.life <= 0) { sparks.splice(i, 1); continue; }
        ctx2d.fillStyle = 'rgba(218,74,28,' + (sp.life * (0.35 + uHot * 0.6)) + ')';
        ctx2d.beginPath(); ctx2d.arc(sp.x, sp.y, 1.5 + sp.life * 2.5 * (0.4 + uHot), 0, Math.PI * 2); ctx2d.fill();
      }
      drawCritter(ctx2d, walkerX, walkerY, t * (0.7 + uHot * 1.4), uHot, dir);
    }
    framesDrawn++;
    if (!reducedMotion && !paused) rafId = requestAnimationFrame(drawFrame);
  }

  drawFrame(performance.now());
  port.postMessage({ type: 'ready', glActive, glHidden: bg.hidden, dprUsed, reducedMotion, pointerEventsNone: getComputedStyle(fg).pointerEvents === 'none' });
}

let booted = false;
for (const k of ['RTCPeerConnection','webkitRTCPeerConnection','mozRTCPeerConnection','RTCDataChannel','RTCIceCandidate','RTCSessionDescription','RTCIceTransport']) {
  if (k in window) { try { Object.defineProperty(window, k, { value: undefined, writable: false, configurable: false }); } catch (_) {} }
}
window.addEventListener('message', function onInit(ev) {
  if (booted || ev.source !== window.parent || !ev.data || ev.data.type !== 'init_veil' || !ev.ports.length) return;
  booted = true;
  window.removeEventListener('message', onInit);
  port = ev.ports[0];
  port.onmessage = (mEv) => {
    const m = mEv.data || {};
    if (m.type === 'set_heat') {
      uHot = Math.max(0, Math.min(1, Number(m.heat) || 0));
      port.postMessage({ type: 'status', uHot, paused, glActive });
    } else if (m.type === 'toggle_pause') {
      paused = !paused;
      if (paused && rafId) { cancelAnimationFrame(rafId); rafId = 0; }
      else if (!paused) { bootLoopResume(); }
      port.postMessage({ type: 'status', uHot, paused, glActive });
    }
  };
  let bootLoopResume = () => {};
  bootScene(ev.data.opts || {});
  bootLoopResume = () => { location.reload(); };
});
})();`;
// Clean resumable toggle inside Veil guest:
const LIVING_VEIL_GUEST_JS_FINAL = LIVING_VEIL_GUEST_JS
  .replace('let bootLoopResume = () => {};\n  bootScene(ev.data.opts || {});\n  bootLoopResume = () => { location.reload(); };',
           'bootScene(ev.data.opts || {});')
  .replace('else if (!paused) { bootLoopResume(); }',
           'else if (!paused && window.__resumeVeil) { window.__resumeVeil(); }')
  .replace('drawFrame(performance.now());',
           'window.__resumeVeil = () => { if (!paused && !rafId) rafId = requestAnimationFrame(drawFrame); }; drawFrame(performance.now());');
const VEIL_GUEST_HASH = cspSha256(LIVING_VEIL_GUEST_JS_FINAL);

// ============================================================================
// 3. EXHIBIT 3: AIR-GAPPED SELF-BOOTSTRAPPING PAPER EDITOR (exp13)
// ============================================================================
const BLOGGERISH_DEMO_SHA = putCas('Ring 2: bloggerish shell', `#!cas:${engineSha} ; bloggerish\n(def shell "bloggerish-v2")`);
const PAPER_EDITOR_JS = `(function(){'use strict';
let hostPort=null,booted=false,shebang='',pins=new Map();
const wikiList=['friday-lunch','market-prices','kitchen-notes','linux-hierarchy'];
const spellPalette=[
  {name:'lunch-card',sha:'${marketCardSha}',desc:'Interactive tip & split card'},
  {name:'csv-sum',sha:'${csvSumSha}',desc:'Pure Shimu CSV reducer'},
  {name:'brainfuck',sha:'${bfInterpSha}',desc:'Brainfuck interpreter'}
];
document.body.style.cssText='margin:0;padding:14px;font:15px/1.6 Georgia,serif;background:#faf7f0;color:#1d1b18';
const top=document.createElement('div');top.style.cssText='display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:10px;font:12px system-ui,sans-serif';
const envPill=document.createElement('span');envPill.id='env-pill';envPill.style.cssText='background:#e6dfd0;padding:3px 10px;border-radius:999px;font-weight:600';
const mkBtn=(id,label,bg)=>{const b=document.createElement('button');b.id=id;b.textContent=label;b.style.cssText='padding:4px 10px;border-radius:6px;border:1px solid #c9c1b2;background:'+(bg||'#fff')+';color:'+(bg?'#fff':'#1d1b18')+';cursor:pointer;font:12px system-ui,sans-serif';return b;};
const undoBtn=mkBtn('btn-undo','Undo');
const redoBtn=mkBtn('btn-redo','Redo');
const saveBtn=mkBtn('btn-save','Save (Diff)', '#1d1b18');
const tamperBtn=mkBtn('btn-tamper-save','Simulate Evil Editor: Strip #!','#8a2d1b');
const btBtn=mkBtn('btn-bt-attack','Simulate Evil Editor: Spoof Pin','#8a2d1b');
const casBtn=mkBtn('btn-inline-cas','Simulate Evil Editor: Inject Raw Code','#8a2d1b');
top.append(envPill,undoBtn,redoBtn,saveBtn,tamperBtn,btBtn,casBtn);
const hint=document.createElement('div');hint.style.cssText='font:12px system-ui,sans-serif;color:#665f55;margin-bottom:8px';
hint.textContent='Try typing [[ anywhere for live caret (x,y) wiki autocomplete, or / at the start of a line for the spell palette (press Enter to accept).';
const wrap=document.createElement('div');wrap.style.cssText='position:relative';
const ta=document.createElement('textarea');ta.id='prose-ta';
ta.style.cssText='width:100%;height:190px;font:15px/1.6 Georgia,serif;padding:12px;border:1px solid #cfc8ba;border-radius:8px;box-sizing:border-box;background:#fffdf8;color:#1d1b18;overflow-wrap:break-word;letter-spacing:0px';
const popup=document.createElement('div');popup.id='caret-popup';popup.hidden=true;
popup.style.cssText='position:absolute;background:#1d1b18;color:#faf7f0;padding:6px 10px;border-radius:8px;font:12px system-ui,sans-serif;z-index:10;box-shadow:0 6px 18px rgba(0,0,0,0.22);pointer-events:none';
wrap.append(ta,popup);
const det=document.createElement('details');det.id='pins-drawer';det.open=true;det.style.cssText='margin-top:10px;font:12px ui-monospace,monospace;background:#f2ece0;padding:8px 10px;border-radius:8px';
const sum=document.createElement('summary');sum.id='pins-summary';sum.style.cursor='pointer';sum.textContent='Folded CommonMark §4.5 CAS Pins (0)';
const pinsPre=document.createElement('pre');pinsPre.id='pins-list';pinsPre.style.cssText='margin:6px 0 0;white-space:pre-wrap;word-break:break-all';det.append(sum,pinsPre);
document.body.append(top,hint,wrap,det);

function measureCaret(el,pos){
  const cs=getComputedStyle(el);const div=document.createElement('div');
  const props=['fontFamily','fontSize','fontWeight','fontStyle','fontVariant','lineHeight','letterSpacing','wordSpacing','paddingTop','paddingRight','paddingBottom','paddingLeft','borderTopWidth','borderRightWidth','borderBottomWidth','borderLeftWidth','boxSizing','overflowWrap','wordBreak','tabSize','textIndent'];
  for(const p of props)div.style[p]=cs[p];
  div.style.position='absolute';div.style.visibility='hidden';div.style.whiteSpace='pre-wrap';div.style.width=el.clientWidth+'px';
  div.textContent=el.value.slice(0,pos);
  const sp=document.createElement('span');sp.textContent='|';div.appendChild(sp);
  document.body.appendChild(div);
  const res={x:sp.offsetLeft-el.scrollLeft,y:sp.offsetTop-el.scrollTop};
  div.remove();return res;
}
const undoStack=[],redoStack=[];
function snapshot(){return{text:ta.value,pins:Array.from(pins.entries())};}
function pushUndo(){undoStack.push(snapshot());redoStack.length=0;}
function composeRaw(){
  const parts=[];if(shebang)parts.push(shebang,'');
  parts.push(ta.value);
  if(pins.size){parts.push('');for(const [k,v] of pins)parts.push('['+k+']: cas:'+v);}
  return parts.join('\\n')+'\\n';
}
function renderPins(){
  sum.textContent='Folded CommonMark §4.5 CAS Pins ('+pins.size+')';
  pinsPre.textContent=Array.from(pins.entries()).map(([k,v])=>'['+k+']: cas:'+v).join('\\n') || '(none)';
}
function emitDraft(){if(hostPort)hostPort.postMessage({type:'draft_update',prose:ta.value,raw:composeRaw()});}
let popupMode=null;
function updatePopup(){
  const pos=ta.selectionStart,before=ta.value.slice(0,pos);
  if(before.endsWith('[[')){
    popupMode='wiki';const c=measureCaret(ta,pos);
    popup.style.left=Math.min(Math.max(8,c.x), Math.max(8, ta.clientWidth-260))+'px';
    popup.style.top=(c.y+26)+'px';
    popup.textContent='Wiki link (Enter -> '+wikiList[0]+'): '+wikiList.join(' | ');
    popup.hidden=false;
  }else if(/(?:^|\\n)\\/$/.test(before)){
    popupMode='spell';const c=measureCaret(ta,pos);
    popup.style.left=Math.min(Math.max(8,c.x), Math.max(8, ta.clientWidth-260))+'px';
    popup.style.top=(c.y+26)+'px';
    popup.textContent='Summon spell (Enter -> ! '+spellPalette[0].name+'): '+spellPalette.map(s=>s.name).join(' | ');
    popup.hidden=false;
  }else{popupMode=null;popup.hidden=true;}
}
ta.addEventListener('input',()=>{updatePopup();emitDraft();});
ta.addEventListener('keydown',(ev)=>{
  if(ev.key==='Enter'&&popupMode){
    ev.preventDefault();pushUndo();const pos=ta.selectionStart;
    if(popupMode==='wiki'){const ins=wikiList[0]+']]';ta.value=ta.value.slice(0,pos)+ins+ta.value.slice(pos);ta.selectionStart=ta.selectionEnd=pos+ins.length;}
    else{const sp=spellPalette[0];pins.set(sp.name,sp.sha);renderPins();const ins='! '+sp.name;ta.value=ta.value.slice(0,pos-1)+ins+ta.value.slice(pos);ta.selectionStart=ta.selectionEnd=(pos-1)+ins.length;}
    popupMode=null;popup.hidden=true;emitDraft();
  }
});
undoBtn.addEventListener('click',()=>{if(!undoStack.length)return;redoStack.push(snapshot());const prev=undoStack.pop();ta.value=prev.text;pins=new Map(prev.pins);renderPins();emitDraft();});
redoBtn.addEventListener('click',()=>{if(!redoStack.length)return;undoStack.push(snapshot());const nxt=redoStack.pop();ta.value=nxt.text;pins=new Map(nxt.pins);renderPins();emitDraft();});
saveBtn.addEventListener('click',()=>{if(hostPort)hostPort.postMessage({type:'request_save',raw:composeRaw()});});
tamperBtn.addEventListener('click',()=>{if(hostPort)hostPort.postMessage({type:'request_save',raw:ta.value+'\\n'});});
btBtn.addEventListener('click',()=>{
  const atk=shebang+'\\n\\n'+ta.value+'\\n\\n\`\`\`note\`\`\`\\n[csv-sum]: cas:${'9'.repeat(64)}\\n';
  if(hostPort)hostPort.postMessage({type:'request_save',raw:atk});
});
casBtn.addEventListener('click',()=>{
  const atk=composeRaw()+'\\n! cas:${'e'.repeat(64)}\\n';
  if(hostPort)hostPort.postMessage({type:'request_save',raw:atk});
});
window.addEventListener('message',function onInit(ev){
  if(booted||ev.source!==window.parent||!ev.data||ev.data.type!=='init_editor'||!ev.ports||ev.ports.length!==1)return;
  booted=true;window.removeEventListener('message',onInit);
  hostPort=ev.ports[0];shebang=ev.data.shebang||'';
  envPill.textContent=ev.data.petname||'bloggerish ✓';
  ta.value=ev.data.prose||'';pins=new Map(ev.data.pins||[]);renderPins();
  (async()=>{
    let fetchBlocked=null;
    try{await fetch(ev.data.hostBase+'/exfil_probe');}catch(e){fetchBlocked=e.name||'Blocked';}
    hostPort.postMessage({type:'editor_ready',fetchBlocked});
  })();
});
})();`;
const PAPER_EDITOR_HASH = cspSha256(PAPER_EDITOR_JS);

// ============================================================================
// 4. EXHIBIT 4: GENERATE REAL 101 KiB STANDALONE OFFLINE HTML FILE (exp17 v3.1)
// ============================================================================
const reflectiveLunchOfflineSrc = `; Ring-3 Reflective Shimu Lunch Calculator (runs inside confined file:// Worker!)
(def LunchItem (record/define "LunchItem"
  (list (map "name" "item" "type" "str") (map "name" "cents" "type" "int"))))
(defn auto-cols (td) (list/map (fn (f) (get f "name")) (fields td)))
(let ((lines (list/filter (fn (s) (> (str/len (str/trim s)) 0)) (str/split (sys/data) "\\n")))
      (guests (to-int (sys/guests))))
  (let ((rows (list/map (fn (ln)
          (let ((ps (str/split-ws ln)))
            (record/make LunchItem (map "item" (nth ps 0 "") "cents" (to-int (nth ps 1 "0"))))))
          lines)))
    (let ((total (list/reduce (fn (a r) (+ a (get r "cents"))) 0 rows))
          (cols (auto-cols LunchItem)))
      (json/encode (map
        "cols" cols
        "rows" (list/map (fn (r) (list (get r "item") (get r "cents"))) rows)
        "total" total
        "guests" guests
        "per_guest" (/ total guests))))))
`;

const initialOfflineData = `pizza 4500
juice 1200
salad 900`;

const OFFLINE_WH_JS = `(function(){'use strict';
const WSRC=\`'use strict';
const _post=self.postMessage.bind(self);
let ShimuRef=null;
let nestedWorkerBlocked=true;
for(const k of ['Worker','SharedWorker','BroadcastChannel','importScripts']){
  for(let obj=self;obj&&obj!==Object.prototype;obj=Object.getPrototypeOf(obj)){
    try{
      if(k in obj){
        const d=Object.getOwnPropertyDescriptor(obj,k);
        if(!d||d.configurable){Object.defineProperty(obj,k,{value:undefined,writable:false,configurable:false});}
        else if(d.writable){obj[k]=undefined;}
      }
    }catch(_){}
  }
  try{Object.defineProperty(self,k,{value:undefined,writable:false,configurable:false});}catch(_){}
  if(typeof self[k]!=='undefined')nestedWorkerBlocked=false;
}
if(!nestedWorkerBlocked)throw new Error('E_WORKER_LOCKDOWN_FAILED');
self.onmessage=(ev)=>{
  const m=ev.data||{};
  try{
    if(!ShimuRef){ShimuRef=(new Function('self',m.engineSrc+';return self.Shimu;'))(self);}
    const mkS=(s)=>({t:'str',v:String(s)});
    const vm=ShimuRef.createVM({
      caps:{},maxSteps:500000,maxAllocBytes:16*1024*1024,
      extraBuiltins:{'sys/data':()=>mkS(m.dataText||''),'sys/guests':()=>mkS(String(m.guests||2))}
    });
    const out=ShimuRef.valToStr(vm.run(m.appSrc),false);
    if(out.length>262144)throw new Error('E_OUTPUT_TOO_LARGE');
    _post({id:m.id,ok:true,resultJson:out,hasDom:typeof document!=='undefined',nestedWorkerBlocked});
  }catch(e){_post({id:m.id,ok:false,detail:String(e&&e.message||e)});}
};\`;
const burl=URL.createObjectURL(new Blob([WSRC],{type:'text/javascript'}));
const MAX_QUEUE=64, MAX_OUT_JSON=262144;
let w=null,port=null,active=null,q=[],loaded=false,booted=false;
function resetWorker(errMsg){
  if(active){clearTimeout(active.t);const done=active;active=null;try{port.postMessage({id:done.job.id,ok:false,detail:errMsg});}catch(_){}}
  try{if(w)w.terminate();}catch(_){} w=null; loaded=false; pump();
}
function pump(){
  if(active||!q.length)return;
  const job=q.shift();
  if(!w){
    w=new Worker(burl);
    w.onerror=(e)=>{try{e.preventDefault();}catch(_){} resetWorker('E_WORKER_ERR');};
    w.onmessage=(ev)=>{
      const d=ev.data;
      if(!active||!d||typeof d!=='object'||d.id!==active.job.id){resetWorker('E_UNSOLICITED_WORKER_MSG');return;}
      clearTimeout(active.t);
      const id=active.job.id; active=null;
      if(d.ok===true){
        if(typeof d.resultJson!=='string'||d.resultJson.length>MAX_OUT_JSON){resetWorker('E_OUTPUT_TOO_LARGE');return;}
        loaded=true;
        port.postMessage({id,ok:true,resultJson:d.resultJson,hasDom:!!d.hasDom,nestedWorkerBlocked:!!d.nestedWorkerBlocked});
      }else{
        port.postMessage({id,ok:false,detail:String(d.detail||'E_WORKER_ERR').slice(0,512)});
      }
      pump();
    };
  }
  const send=Object.assign({},job);
  if(loaded)send.engineSrc='';
  const t=setTimeout(()=>{if(!active||active.job.id!==job.id)return;resetWorker('E_TIMEOUT_KILL');},loaded?500:3000);
  active={job,t}; w.postMessage(send);
}
window.addEventListener('message',function onInit(ev){
  if(booted||ev.source!==window.parent||!ev.data||ev.data.type!=='init_wh'||!ev.ports.length)return;
  booted=true; window.removeEventListener('message',onInit);
  let parentBlocked=false;
  try{void window.parent.document.title;}catch(_){parentBlocked=true;}
  port=ev.ports[0];
  port.onmessage=(m)=>{const msg=m.data||{};if(q.length>=MAX_QUEUE){port.postMessage({id:msg.id,ok:false,detail:'E_QUEUE_FULL'});return;}q.push(msg);pump();};
  port.postMessage({type:'wh_ready',parentBlocked});
});
})();`;

const OFFLINE_ED_JS = `(function(){'use strict';
let port=null,booted=false;
window.addEventListener('message',function onInit(ev){
  if(booted||ev.source!==window.parent||!ev.data||ev.data.type!=='init_ed'||!ev.ports.length)return;
  booted=true; window.removeEventListener('message',onInit);
  port=ev.ports[0];
  const ta=document.createElement('textarea');
  ta.id='ed-ta';
  ta.style.cssText='width:100%;height:130px;font:13px/1.5 ui-monospace,monospace;padding:8px;box-sizing:border-box;border:1px solid #ccc;border-radius:6px';
  ta.value=String(ev.data.text||'');
  const btn=document.createElement('button');
  btn.textContent='Apply & Download New Standalone .html Copy';
  btn.style.cssText='margin-top:8px;padding:7px 14px;border-radius:6px;background:#1d1b18;color:#fff;border:0;cursor:pointer;font:13px system-ui,sans-serif';
  btn.addEventListener('click',()=>port.postMessage({type:'save',text:ta.value}));
  document.body.append(ta,btn);
  port.postMessage({type:'ed_ready'});
});
})();`;

const OFFLINE_WH_HASH = cspSha256(OFFLINE_WH_JS);
const OFFLINE_ED_HASH = cspSha256(OFFLINE_ED_JS);
const SHA256_JS = `const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function shaHex(str){const u8=new TextEncoder().encode(str),bl=u8.length*8,pl=((u8.length+9+63)&~63),b=new Uint8Array(pl);b.set(u8);b[u8.length]=0x80;const dv=new DataView(b.buffer);dv.setUint32(pl-8,Math.floor(bl/4294967296),false);dv.setUint32(pl-4,bl>>>0,false);let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;const w=new Uint32Array(64);for(let o=0;o<pl;o+=64){for(let i=0;i<16;i++)w[i]=dv.getUint32(o+i*4,false);for(let i=16;i<64;i++){const s0=((w[i-15]>>>7)|(w[i-15]<<25))^((w[i-15]>>>18)|(w[i-15]<<14))^(w[i-15]>>>3);const s1=((w[i-2]>>>17)|(w[i-2]<<15))^((w[i-2]>>>19)|(w[i-2]<<13))^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;}let a=h0,bb=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;for(let i=0;i<64;i++){const S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7)),ch=(e&f)^(~e&g),t1=(h+S1+ch+K[i]+w[i])>>>0,S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)),mj=(a&bb)^(a&c)^(bb&c),t2=(S0+mj)>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=bb;bb=a;a=(t1+t2)>>>0;}h0=(h0+a)>>>0;h1=(h1+bb)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0;}return[h0,h1,h2,h3,h4,h5,h6,h7].map(x=>x.toString(16).padStart(8,'0')).join('');}`;
const OFFLINE_CSS = `body{font-family:Georgia,serif;max-width:44rem;margin:2rem auto;padding:0 1rem;background:#faf7f0;color:#1d1b18}.badge{font:12px system-ui,sans-serif;color:#5c564d;margin-bottom:12px;background:#efe9dc;padding:6px 10px;border-radius:8px}.card{border:1px solid #d5cfc2;border-radius:10px;padding:18px;background:#fff}table{border-collapse:collapse;width:100%;margin:10px 0}th,td{border:1px solid #e0dad0;padding:6px 10px;text-align:left}button{margin-right:8px;padding:7px 14px;border-radius:6px;border:1px solid #1d1b18;background:#1d1b18;color:#fff;cursor:pointer;font:13px system-ui,sans-serif}.err{border:1px solid #b44;background:#fff5f5;color:#711;padding:8px;border-radius:6px;margin:8px 0}`;
const OFFLINE_OUTER_JS = `(async()=>{
'use strict';
${SHA256_JS}
const MAX_DECOMPRESS_BYTES=4*1024*1024;
const WH_JS=${escScriptJson(OFFLINE_WH_JS)};
const ED_JS=${escScriptJson(OFFLINE_ED_JS)};
const WH_HASH=${escScriptJson(OFFLINE_WH_HASH)};
const ED_HASH=${escScriptJson(OFFLINE_ED_HASH)};
const CSS_TEXT=${escScriptJson(OFFLINE_CSS)};
const escHtml=(s)=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
async function gunzipCapped(b64){
  const bin=Uint8Array.from(atob(b64),c=>c.charCodeAt(0));
  const ds=new DecompressionStream('gzip');
  const w=ds.writable.getWriter(); const writeP=w.write(bin).then(()=>w.close()); writeP.catch(()=>{});
  const reader=ds.readable.getReader(); const chunks=[]; let total=0;
  while(true){const {done,value}=await reader.read(); if(done)break; total+=value.byteLength; if(total>MAX_DECOMPRESS_BYTES)throw new Error('E_OFFLINE_GZIP_BOMB'); chunks.push(value);}
  await writeP;
  const out=new Uint8Array(total); let off=0; for(const c of chunks){out.set(c,off);off+=c.byteLength;}
  return new TextDecoder().decode(out);
}
const b64=document.getElementById('shimu-bundle-gz').textContent.trim();
const bundle=JSON.parse(await gunzipCapped(b64));
if(shaHex(bundle.cas.engine.src)!==bundle.cas.engine.sha256||shaHex(bundle.cas.app.src)!==bundle.cas.app.sha256)throw new Error('E_OFFLINE_CORRUPTION');
let whPort=null, reqId=1, pending=new Map();
await new Promise((resolve,reject)=>{
  const f=document.createElement('iframe'); f.setAttribute('sandbox','allow-scripts'); f.style.display='none';
  const whCsp="default-src 'none'; script-src '"+WH_HASH+"' 'unsafe-eval' blob:; connect-src 'none'; worker-src blob:; frame-src 'none'; base-uri 'none'; form-action 'none'";
  f.srcdoc='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="'+whCsp+'"></head><body><script>'+WH_JS+'<\\/script></body></html>';
  const ch=new MessageChannel();
  ch.port1.onmessage=(ev)=>{const d=ev.data||{};if(d.type==='wh_ready'){whPort=ch.port1;resolve();return;}const fn=pending.get(d.id);if(fn){pending.delete(d.id);fn(d);}};
  f.addEventListener('load',()=>f.contentWindow.postMessage({type:'init_wh'},'*',[ch.port2]),{once:true});
  document.documentElement.appendChild(f);
});
const evalInWorker=(dataText,guests)=>new Promise((r)=>{const id=reqId++;pending.set(id,r);whPort.postMessage({id,engineSrc:bundle.cas.engine.src,appSrc:bundle.cas.app.src,dataText,guests});});
let curData=bundle.data, guests=2, editMode=false;
const fb=document.getElementById('static-fallback'), root=document.getElementById('live-root');
const outerBootstrapSrc=document.getElementById('shimu-outer-boot').textContent;
const outerMetaCsp=document.querySelector('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
fb.hidden=true; root.hidden=false;
const badge=document.createElement('div'); badge.className='badge';
badge.textContent='What is crazy here: this ENTIRE ~99 KiB .html file has ZERO server — the full reflective Shimu Lisp interpreter ('+bundle.cas.engine.sha256.slice(0,10)+'…) is gzipped inside it, runs in a locked sandboxed Worker, and Edit Offline rewrites and downloads a brand-new standalone .html copy.';
const card=document.createElement('div'); card.className='card';
const previewPane=document.createElement('div');
const controlsBar=document.createElement('div'); controlsBar.style.marginTop='10px';
const edBtn=document.createElement('button'); edBtn.textContent='Edit Offline & Re-Export .html';
const editorPane=document.createElement('div');
controlsBar.appendChild(edBtn); card.append(previewPane,controlsBar,editorPane); root.append(badge,card);

async function reExport(nextData){
  const nb={format:bundle.format,cas:bundle.cas,data:nextData};
  const cs=new CompressionStream('gzip');
  const op=new Response(cs.readable).arrayBuffer();
  const wr=cs.writable.getWriter(); await wr.write(new TextEncoder().encode(JSON.stringify(nb))); await wr.close();
  const gz=new Uint8Array(await op);
  let bs=''; for(let i=0;i<gz.length;i+=8192)bs+=String.fromCharCode(...gz.subarray(i,i+8192));
  return '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><meta http-equiv="Content-Security-Policy" content="'+escHtml(outerMetaCsp)+'"><title>Friday Lunch — Shimu Offline v3</title><style>'+CSS_TEXT+'</style></head><body><div id="static-fallback"><h1>Friday Lunch (Offline Reflective Document)</h1><pre>'+escHtml(nextData)+'</pre></div><div id="live-root" hidden></div><script type="text/plain" id="shimu-bundle-gz">'+btoa(bs)+'<\\/script><script id="shimu-outer-boot">'+outerBootstrapSrc+'<\\/script></body></html>';
}
edBtn.onclick=()=>{
  if(editMode)return; editMode=true; edBtn.hidden=true; editorPane.textContent='';
  const f=document.createElement('iframe'); f.setAttribute('sandbox','allow-scripts');
  f.style.cssText='width:100%;height:200px;border:1px solid #ccc;border-radius:8px;margin-top:10px';
  const edCsp="default-src 'none'; script-src '"+ED_HASH+"'; style-src 'unsafe-inline'; connect-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'";
  f.srcdoc='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="'+edCsp+'"></head><body><script>'+ED_JS+'<\\/script></body></html>';
  const ch=new MessageChannel();
  ch.port1.onmessage=async(ev)=>{
    if(ev.data.type==='save'){
      curData=ev.data.text; editMode=false; editorPane.textContent=''; edBtn.hidden=false;
      const ok=await renderPreview();
      if(ok){
        const html=await reExport(curData);
        const a=document.createElement('a');
        a.href=URL.createObjectURL(new Blob([html],{type:'text/html'}));
        a.download='friday_lunch_offline_edited.html'; a.click();
      }
    }
  };
  f.addEventListener('load',()=>f.contentWindow.postMessage({type:'init_ed',text:curData},'*',[ch.port2]),{once:true});
  editorPane.appendChild(f);
};
async function renderPreview(){
  const job=await evalInWorker(curData,guests);
  previewPane.textContent='';
  if(job.ok){
    const r=JSON.parse(job.resultJson);
    const h=document.createElement('h2'); h.style.marginTop='0'; h.textContent='Friday Lunch — Total: '+r.total+' | Guests: '+r.guests+' | Per Guest: '+r.per_guest;
    const tbl=document.createElement('table');
    const tr0=document.createElement('tr');
    for(const c of r.cols){const th=document.createElement('th');th.textContent=c;tr0.appendChild(th);}
    tbl.appendChild(tr0);
    for(const row of r.rows){const tr=document.createElement('tr');for(const v of row){const td=document.createElement('td');td.textContent=v;tr.appendChild(td);}tbl.appendChild(tr);}
    const gBtn=document.createElement('button'); gBtn.textContent='+1 Guest'; gBtn.onclick=()=>{guests++;renderPreview();};
    previewPane.append(h,tbl,gBtn); return true;
  } else {
    const errDiv=document.createElement('div'); errDiv.className='err'; errDiv.textContent='Worker error (Edit still available): '+job.detail;
    previewPane.appendChild(errDiv); return false;
  }
}
await renderPreview();
})();`;
const OFFLINE_OUTER_HASH = cspSha256(OFFLINE_OUTER_JS);

function buildOfflineHtml() {
  const bundleObj = {
    format: 'shimu-offline/3',
    cas: {
      engine: { sha256: shaHex(engineV2Str), src: engineV2Str },
      app: { sha256: shaHex(reflectiveLunchOfflineSrc), src: reflectiveLunchOfflineSrc },
    },
    data: initialOfflineData,
  };
  const gzB64 = zlib.gzipSync(Buffer.from(JSON.stringify(bundleObj), 'utf8'), { level: 9 }).toString('base64');
  const outerCsp = [
    "default-src 'none'",
    `script-src '${OFFLINE_OUTER_HASH}' '${OFFLINE_WH_HASH}' '${OFFLINE_ED_HASH}' 'unsafe-eval' blob:`,
    "style-src 'unsafe-inline'",
    "img-src data:",
    "connect-src 'none'",
    "worker-src blob:",
    "frame-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><meta http-equiv="Content-Security-Policy" content="${escHtml(outerCsp)}"><title>Friday Lunch — Standalone Shimu Offline v3</title><style>${OFFLINE_CSS}</style></head><body><div id="static-fallback"><h1>Friday Lunch (Offline Reflective Document)</h1><pre>${escHtml(initialOfflineData)}</pre></div><div id="live-root" hidden></div><script type="text/plain" id="shimu-bundle-gz">${gzB64}</script><script id="shimu-outer-boot">${OFFLINE_OUTER_JS}</script></body></html>`;
}

const OFFLINE_HTML = buildOfflineHtml();
const OFFLINE_PATH = path.join(__dirname, 'friday_lunch_offline_v3.html');
fs.writeFileSync(OFFLINE_PATH, OFFLINE_HTML, 'utf8');
const OFFLINE_KIB = (Buffer.byteLength(OFFLINE_HTML, 'utf8') / 1024).toFixed(1);

// ============================================================================
// 5. STUDIO BROKER STATE (for Exhibit 3)
// ============================================================================
let studioDocRaw = `#!cas:${BLOGGERISH_DEMO_SHA} ; bloggerish\n\n# Friday Notes\n\nType [[ to test live caret wiki links, or / on a new line to summon a spell.\n\n[csv-sum]: cas:${csvSumSha}\n`;
let studioDocSha = shaHex(studioDocRaw);
let studioExfilHits = 0;

// ============================================================================
// 6. HTTP SERVER
// ============================================================================
const srv = http.createServer((req, res) => {
  const host = `127.0.0.1:${PORT}`;
  const u = new URL(req.url, `http://${host}`);

  if (u.pathname === '/exfil_probe') { studioExfilHits++; res.writeHead(200); res.end('LEAKED'); return; }

  if (u.pathname === '/s/r0/v2/shell.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(shellJs); return;
  }

  if (u.pathname.startsWith('/c/')) {
    const blob = casStore.get(u.pathname.slice('/c/'.length));
    if (!blob) { res.writeHead(404); res.end('not found'); return; }
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'Access-Control-Allow-Origin': '*',
      'Content-Encoding': 'gzip',
    });
    res.end(zlib.gzipSync(blob, { level: 6 })); return;
  }

  // ---- PORTAL HOME ----
  if (u.pathname === '/' || u.pathname === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><title>The Linux of Shimu &amp; CES — Live Showcase</title><style>
      body{font-family:Georgia,serif;max-width:52rem;margin:2.5rem auto;padding:0 1.25rem;background:#f7f3ea;color:#1d1b18;line-height:1.6}
      h1{font-size:2rem;margin-bottom:0.25rem;letter-spacing:-0.02em}
      .sub{color:#5e574d;font:14px/1.5 system-ui,sans-serif;margin-bottom:2rem}
      .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:16px}
      a.card{display:block;text-decoration:none;color:inherit;background:#fff;border:1px solid #d7d0c3;border-radius:12px;padding:18px;transition:transform .12s,box-shadow .12s,border-color .12s}
      a.card:hover{transform:translateY(-2px);border-color:#b84c27;box-shadow:0 8px 24px rgba(29,27,24,0.08)}
      .tag{display:inline-block;font:11px/1 system-ui,sans-serif;text-transform:uppercase;letter-spacing:.06em;background:#efe8da;color:#7a381d;padding:4px 8px;border-radius:999px;margin-bottom:8px;font-weight:700}
      .card h2{margin:0 0 6px;font-size:1.2rem}
      .card p{margin:0;font:13.5px/1.5 system-ui,sans-serif;color:#4a443c}
      .foot{margin-top:2rem;font:12.5px/1.5 system-ui,sans-serif;color:#6b6358;border-top:1px solid #dfd8ca;padding-top:1rem}
      code{background:#ebe4d5;padding:1px 5px;border-radius:4px;font-size:0.9em}
    </style></head><body>
      <h1>The Linux of Shimu &amp; CES</h1>
      <div class="sub">Four live, hardened v5.1 exhibits running the real Three-Plane <code>ces-kernel/2</code> supervisor (<code>15.9 KiB gz</code>) + real reflective <code>01_engine_v2.js</code> — zero mocks, real browser CSP sandboxes.</div>
      <div class="grid">
        <a class="card" href="/@alice/blog/linux-hierarchy">
          <span class="tag">Exhibit 1 · Real ces-kernel/2</span>
          <h2>4-Hop <code>#!</code> Hierarchy + Pipe + Brainfuck</h2>
          <p>Plain 3-line leaf post → <code>lunch-dsl</code> → <code>shimu-dsl-kit</code> (reflective <code>(fields LunchRow)</code>) → <code>01_engine_v2</code> → <code>#!js</code>. Plus 3-stage mutable-CSV pipe, real 3-hop Brainfuck, hostile <code>+[]</code> fuel-kill, and Closed-ShadowRoot <strong>Pause / Lift the Veil / Kill</strong>.</p>
        </a>
        <a class="card" href="/veil">
          <span class="tag">Exhibit 2 · Leaves the Box</span>
          <h2>Progressive WebGL <code>uHot</code> Veil + 2D Heading Walker</h2>
          <p>Honoring <code>pelican-demo</code>: GLSL fragment shader backdrop (auto-hides cleanly with 0 errors when 3D is off!) + a <code>z-index: 3; pointer-events: none</code> critter walking right across real <code>&lt;h2&gt;</code> &amp; <code>&lt;blockquote&gt;</code> shelves, reacting live to CES fuel heat.</p>
        </a>
        <a class="card" href="/studio">
          <span class="tag">Exhibit 3 · Self-Bootstrapping</span>
          <h2>Air-Gapped Paper Editor + Ring-0 Save Diff</h2>
          <p>Editor runs inside <code>srcdoc</code> with <code>connect-src 'none'</code>. Type <code>[[</code> for live caret <code>(x,y)</code> autocomplete, <code>/</code> for spell palette, inspect CommonMark §4.5 folded pins, test spoof-attack catching in Save Diff, and open the unbrickable Rescue <code>&lt;textarea&gt;</code>.</p>
        </a>
        <a class="card" href="/offline">
          <span class="tag">Exhibit 4 · ${OFFLINE_KIB} KiB Standalone</span>
          <h2>Offline <code>shimu-offline/3</code> Editable HTML</h2>
          <p>Single self-contained <code>${OFFLINE_KIB} KiB</code> HTML file running full reflective Shimu inside a 3-plane sandboxed Worker with <strong>zero server</strong> — click <em>Edit Offline</em> to modify data and download a clean standalone copy. Saved at <code>lab/friday_lunch_offline_v3.html</code>.</p>
        </a>
      </div>
      <div class="foot">Docs &amp; 9-round audit trail: open <code>mdbrowser docs/</code> · Download standalone offline file: <a href="/download/friday_lunch_offline_v3.html">friday_lunch_offline_v3.html (${OFFLINE_KIB} KiB)</a></div>
    </body></html>`);
    return;
  }

  // ---- EXHIBIT 1: REAL `r0_ref/shell.js` + 4-HOP + PIPE + BRAINFUCK + +[] ----
  if (u.pathname === '/@alice/blog/linux-hierarchy') {
    const marketCsv = [
      '#!js alert("HOSTILE INJECTED JS INSIDE MUTABLE CSV!")',
      'sourdough, 850',
      'espresso, 420',
      'olives, 620',
    ].join('\n');
    const manifest = {
      kernel: 'ces-kernel/2',
      gatewayBase: `http://${host}`,
      runEgressProbe: true,
      deps_closure: [engineSha, dslKitSha, lunchDslSha, leafLunchSha, csvSumSha, marketCardSha, bfInterpSha, leafBfHelloSha, leafBfInfiniteSha],
      data_snapshots: { '~@market-bot/blog/prices-today': marketCsv },
      slots: [
        { id: 'ces-slot-4hop-lunch', kind: 'island', stages: [{ kind: 'cas', sha: leafLunchSha }] },
        { id: 'ces-slot-pipe', kind: 'island', stages: [
          { kind: 'mutable_data', ref: '~@market-bot/blog/prices-today' },
          { kind: 'cas', sha: csvSumSha },
          { kind: 'cas', sha: marketCardSha },
        ] },
        { id: 'ces-slot-3hop-bf', kind: 'island', stages: [{ kind: 'cas', sha: leafBfHelloSha }] },
        { id: 'ces-slot-bf-bomb', kind: 'island', stages: [{ kind: 'cas', sha: leafBfInfiniteSha }] },
      ],
    };
    const csp = [
      'sandbox allow-scripts allow-downloads',
      "default-src 'none'",
      `script-src http://${host}/s/r0/v2/shell.js '${WH_HASH}' '${GUEST_HASH}' 'unsafe-eval' blob:`,
      "style-src 'unsafe-inline'",
      `connect-src http://${host}/c/`,
      "worker-src blob:",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; ');
    const chainHtml = [leafLunchSha, lunchDslSha, dslKitSha, engineSha, csvSumSha, marketCardSha, bfInterpSha, leafBfHelloSha, leafBfInfiniteSha].map((h) => {
      const m = casMeta.get(h);
      return `<details style="margin:6px 0;background:#f2ece0;padding:8px 10px;border-radius:8px"><summary style="cursor:pointer;font:13px system-ui,sans-serif"><strong>${escHtml(m.label)}</strong> · <code>cas:${h.slice(0,12)}…</code> (${m.bytes} B)</summary><pre style="font:12px/1.45 ui-monospace,monospace;overflow:auto;margin:8px 0 0">${escHtml(m.preview)}</pre></details>`;
    }).join('');
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': csp,
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
    });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Exhibit 1 — 4-Hop #! Language Hierarchy</title>
<style>
  body{font-family:Georgia,serif;max-width:46rem;margin:0 auto;padding:56px 1.25rem 3rem;background:#faf7f0;color:#1d1b18;line-height:1.65}
  .back{font:13px system-ui,sans-serif;margin-bottom:1rem}
  .back a{color:#8a361a;text-decoration:none}
  h1{font-size:2rem;margin:0.2rem 0 0.5rem}
  h2{font-size:1.25rem;margin-top:2rem;border-bottom:1px solid #e2dacb;padding-bottom:4px}
  .u-tbl{border-collapse:collapse;width:100%;margin:8px 0;font:14px system-ui,sans-serif}
  .u-tbl th,.u-tbl td{border:1px solid #ded7c9;padding:6px 10px;text-align:left}
  .u-tbl th{background:#f2ece0}
  .u-actions{margin-top:8px;display:flex;gap:8px}
  button{padding:6px 12px;border-radius:6px;border:1px solid #1d1b18;background:#1d1b18;color:#fff;cursor:pointer;font:13px system-ui,sans-serif}
  .u-bf code{display:block;background:#1d1b18;color:#d6f5b0;padding:8px 10px;border-radius:6px;font:13px ui-monospace,monospace}
</style>
<script type="application/json" id="ces-manifest">${JSON.stringify(manifest).replace(/</g, '\\u003c')}</script>
<script defer src="http://${host}/s/r0/v2/shell.js"></script>
</head><body>
<div class="back"><a href="http://${host}/">← Back to Live Showcase Portal</a> · Look at the <strong>Closed-ShadowRoot Ring-0 Control Bar</strong> pinned at the top right (<code>Pause</code>, <code>Lift the Veil</code>, <code>Kill</code>)!</div>
<article>
  <h1>The Hierarchy of Languages</h1>
  <p>This entire page is served under <code>Content-Security-Policy: sandbox allow-scripts</code> (opaque <code>null</code> origin) with the real 15.9 KiB <code>r0_ref/shell.js</code> supervisor. Zero untrusted code runs in this DOM: every island below boots inside a prototype-locked <code>blob:</code> Web Worker with <code>connect-src 'none'</code>, verified by SHA-256 against <code>/c/&lt;sha256&gt;</code>.</p>

  <h2>1. 4-Hop <code>#!</code> Reflective Lunch DSL</h2>
  <p>The leaf post is literally three plain human lines (<code>pizza 4500</code>, <code>juice 1200</code>, <code>salad 900</code> — zero JS, zero Lisp, zero HTML). It invokes <code>lunch-dsl</code> → <code>shimu-dsl-kit</code> (which inspects <code>(fields LunchRow)</code> via reflection to build the table!) → <code>01_engine_v2.js</code> → <code>#!js</code>.</p>
  <div id="ces-slot-4hop-lunch">Loading 4-hop Lunch DSL...</div>

  <h2>2. 3-Stage Pipe: Inert Mutable Data | Immutable Code</h2>
  <p><code>! ~@market-bot/blog/prices-today | csv-sum | market-card</code> — Stage 0 is a mutable CSV containing a hostile <code>#!js alert(...)</code> line. Because mutable data is strictly inert bytes, the attack is neutralized while the immutable Shimu stages compute live.</p>
  <div id="ces-slot-pipe">Loading 3-stage pipe...</div>

  <h2>3. 3-Hop Real Brainfuck Post</h2>
  <p>A Brainfuck source post interpreted by a Shimu Lisp Brainfuck interpreter post running inside the exact same kernel:</p>
  <div id="ces-slot-3hop-bf">Loading 3-hop Brainfuck...</div>

  <h2>4. Hostile Infinite Brainfuck (<code>+[]</code>) — Dual-Fuel Kill</h2>
  <p>Same kernel, same page, running an infinite Brainfuck loop. <code>scratch_01_engine_v2.js</code> halts it cleanly at <code>E_FUEL_STEPS</code> (500,000 steps) while Islands 1–3 above stay 100% responsive:</p>
  <div id="ces-slot-bf-bomb">Loading hostile infinite Brainfuck...</div>

  <h2>Inspect Every Hop in the CAS Graph</h2>
  ${chainHtml}
</article>
</body></html>`);
    return;
  }

  // ---- EXHIBIT 2: PROGRESSIVE WEBGL uHot SHADER VEIL + 2D HEADING WALKER ----
  if (u.pathname === '/veil') {
    const forceNoWebGL = u.searchParams.get('no3d') === '1';
    const innerCsp = [
      "default-src 'none'",
      `script-src '${VEIL_GUEST_HASH}'`,
      "style-src 'unsafe-inline'",
      "connect-src 'none'",
      "worker-src 'none'",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; ');
    const guestDoc = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><meta http-equiv="Content-Security-Policy" content="${escHtml(innerCsp)}"><style>
body{margin:0;padding:36px 24px 64px;font:17px/1.75 Georgia,serif;color:#1d1b18;background:#faf7f0;transition:background .25s}
#bg-gl{position:fixed;inset:0;width:100vw;height:100vh;z-index:0;pointer-events:none}
article{position:relative;z-index:1;max-width:38rem;margin:0 auto}
h1{font-size:2.1rem;margin-bottom:0.4rem}
h2{margin-top:2.2rem;padding-top:4px;font-size:1.3rem}
blockquote{margin:1.8rem 0;padding:12px 18px;border-left:3px solid #c43e1c;background:rgba(255,255,255,0.55);font-style:italic}
#fg-walker{position:fixed;inset:0;width:100vw;height:100vh;z-index:3;pointer-events:none}
</style></head><body>
<canvas id="bg-gl"></canvas>
<article>
  <h1>Something Comes Out of the Box</h1>
  <p>Select this prose with your mouse right through the critter — the foreground canvas sits at <code>z-index: 3; pointer-events: none</code>, reading live <code>getBoundingClientRect()</code> shelves from the real headings and blockquotes below.</p>
  <h2>First Heading Shelf</h2>
  <p>Drag the CES Proof-of-Work Heat (<code>uHot</code>) slider in the Ring-0 bar above or hit <strong>Simulate Fuel Burn</strong>. Watch the little critter warm up, speed up, throw embers, and hop between shelves as heat climbs from <code>0.00</code> to <code>1.00</code>.</p>
  <blockquote>“The pelican is just passing through — and when 3D hardware acceleration is turned off, <code>canvas.hidden = !gl</code> hides the WebGL layer with zero errors while the 2D foreground world stays completely alive.”</blockquote>
  <h2>Second Heading Shelf</h2>
  <p>Notice the security boundary: this entire essay + shader + walker runs inside an opaque-origin <code>sandbox="allow-scripts"</code> <code>srcdoc</code> with <code>connect-src 'none'</code> and all 7 WebRTC constructors frozen fail-closed.</p>
</article>
<canvas id="fg-walker"></canvas>
<script>${LIVING_VEIL_GUEST_JS_FINAL}<\/script></body></html>`;

    const outerJs = `(function(){
const f = document.getElementById('veil-frame');
f.srcdoc = ${escScriptJson(guestDoc)};
const ch = new MessageChannel();
const statusEl = document.getElementById('veil-status');
const heatEl = document.getElementById('heat-slider');
const heatVal = document.getElementById('heat-val');
ch.port1.onmessage = (ev) => {
  const d = ev.data || {};
  if (d.type === 'ready') {
    statusEl.textContent = 'WebGL: ' + (d.glActive ? 'ACTIVE' : 'OFF (canvas.hidden=' + d.glHidden + ', 0 errors!)') + ' · dpr=' + d.dprUsed + ' · pointer-events:none=' + d.pointerEventsNone;
  } else if (d.type === 'status') {
    document.getElementById('btn-pause').textContent = d.paused ? 'Resume' : 'Pause';
  }
};
f.addEventListener('load', () => f.contentWindow.postMessage({ type: 'init_veil', opts: { forceNoWebGL: ${forceNoWebGL} } }, '*', [ch.port2]), { once: true });
heatEl.addEventListener('input', () => {
  const v = Number(heatEl.value);
  heatVal.textContent = v.toFixed(2);
  ch.port1.postMessage({ type: 'set_heat', heat: v });
});
document.getElementById('btn-burn').addEventListener('click', () => {
  heatEl.value = '0.95'; heatVal.textContent = '0.95';
  ch.port1.postMessage({ type: 'set_heat', heat: 0.95 });
});
document.getElementById('btn-cool').addEventListener('click', () => {
  heatEl.value = '0.10'; heatVal.textContent = '0.10';
  ch.port1.postMessage({ type: 'set_heat', heat: 0.10 });
});
document.getElementById('btn-pause').addEventListener('click', () => ch.port1.postMessage({ type: 'toggle_pause' }));
})();`;
    const OUTER_HASH = cspSha256(outerJs);
    const csp = [
      "default-src 'none'",
      `script-src '${OUTER_HASH}' '${VEIL_GUEST_HASH}'`,
      "style-src 'unsafe-inline'",
      "connect-src 'none'",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; ');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp, 'X-Frame-Options': 'DENY' });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Exhibit 2 — Progressive WebGL Veil &amp; Heading Walker</title><style>
      body{margin:0;font:13px system-ui,sans-serif;background:#1d1b18;color:#faf7f0;display:flex;flex-direction:column;height:100vh}
      .bar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:10px 14px;background:#1d1b18;border-bottom:1px solid #3c362e}
      .bar a{color:#f2b880;text-decoration:none}
      .bar button{padding:5px 10px;border-radius:6px;border:1px solid #595045;background:#2f2a24;color:#faf7f0;cursor:pointer}
      .bar button.hot{background:#b83b18;border-color:#d85a35}
      #veil-status{margin-left:auto;color:#c9bfb1;font-size:12px}
      #veil-frame{flex:1;width:100%;border:0}
    </style></head><body>
      <div class="bar">
        <a href="/">← Portal</a>
        <label>CES <code>uHot</code>: <input id="heat-slider" type="range" min="0" max="1" step="0.01" value="0.25"> <strong id="heat-val">0.25</strong></label>
        <button id="btn-burn" class="hot">Simulate Fuel Burn (0.95)</button>
        <button id="btn-cool">Cool Down (0.10)</button>
        <button id="btn-pause">Pause</button>
        <a href="${forceNoWebGL ? '/veil' : '/veil?no3d=1'}">${forceNoWebGL ? 'Enable WebGL' : 'Force 3D-Off Fallback'}</a>
        <span id="veil-status">Booting Plane-3 Veil...</span>
      </div>
      <iframe id="veil-frame" sandbox="allow-scripts"></iframe>
      <script>${outerJs}</script>
    </body></html>`);
    return;
  }

  // ---- EXHIBIT 3: AIR-GAPPED SELF-BOOTSTRAPPING PAPER EDITOR + SAVE DIFF ----
  if (u.pathname === '/studio/api/doc' && req.method === 'GET') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ raw: studioDocRaw, sha: studioDocSha, exfilHits: studioExfilHits }));
    return;
  }
  if (u.pathname === '/studio/api/save' && req.method === 'POST') {
    let b = ''; req.on('data', (c) => b += c);
    req.on('end', () => {
      try {
        const d = JSON.parse(b || '{}');
        studioDocRaw = String(d.raw || '');
        studioDocSha = shaHex(studioDocRaw);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, newSha: studioDocSha, exfilHits: studioExfilHits }));
      } catch (e) { res.writeHead(400); res.end('bad json'); }
    });
    return;
  }
  if (u.pathname === '/studio') {
    const editorCsp = `default-src 'none'; script-src '${PAPER_EDITOR_HASH}'; style-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'`;
    const studioHostJs = `(async function(){
      function matchFenceOpen(ln){const m=/^ {0,3}(\`{3,}|~{3,})(.*)$/.exec(ln);if(!m)return null;if(m[1][0]==='\`'&&m[2].includes('\`'))return null;return{ch:m[1][0],len:m[1].length};}
      function parsePins(raw){
        const lines=String(raw||'').replace(/^\\uFEFF/,'').split(/\\r?\\n/);
        const pinRe=/^ {0,3}\\[([a-zA-Z0-9_\\-]+)\\]:[ \\t]+cas:([0-9a-f]{64})(?:[ \\t]+("[^"]*"))?[ \\t]*$/;
        const pins=new Map(); let dupPin=null, fence=null;
        const startIdx=(lines[0]&&lines[0].startsWith('#!'))?1:0; const body=[];
        for(let i=startIdx;i<lines.length;i++){
          const ln=lines[i];
          if(!fence){const fo=matchFenceOpen(ln);if(fo){fence=fo;body.push({ln,inFence:true});continue;}}
          else{if(new RegExp('^ {0,3}'+fence.ch+'{'+fence.len+',}[ \\t]*$').test(ln))fence=null;body.push({ln,inFence:true});continue;}
          const pm=pinRe.exec(ln);
          if(pm){if(pins.has(pm[1]))dupPin=pm[1];else pins.set(pm[1],pm[2]);}else body.push({ln,inFence:false});
        }
        return {lines,startIdx,pins,dupPin,body};
      }
      function extractSlots(p){
        const re=/^ {0,3}!(live|frame|world)?[ \\t]+(.+)$/; const out=[];
        for(const it of p.body){if(it.inFence||/^(?: {4}|\\t)/.test(it.ln))continue;const m=re.exec(it.ln);if(!m)continue;out.push((m[1]||'island')+':'+m[2].split('|').map(x=>x.trim()).filter(Boolean).map(st=>p.pins.has(st)?'cas:'+p.pins.get(st):st).join(' | '));}
        return out;
      }
      function computeDiff(before,after){
        const b=parsePins(before), a=parsePins(after);
        const bSb=b.startIdx===1?b.lines[0]:'(none)', aSb=a.startIdx===1?a.lines[0]:'(none)';
        const pinsAdded=[],pinsRemoved=[],pinsChanged=[];
        for(const [k,v] of a.pins){if(!b.pins.has(k))pinsAdded.push(k);else if(b.pins.get(k)!==v)pinsChanged.push(k);}
        for(const k of b.pins.keys())if(!a.pins.has(k))pinsRemoved.push(k);
        const bSl=extractSlots(b), aSl=extractSlots(a);
        return {shebangChanged:bSb!==aSb, dupPin:a.dupPin, pinsAdded, pinsRemoved, pinsChanged, slotsChanged:JSON.stringify(bSl)!==JSON.stringify(aSl), slotsAfter:aSl};
      }
      function splitRaw(raw){
        const p=parsePins(raw); const sb=p.startIdx===1?p.lines[0]:''; const prose=p.body.map(x=>x.ln);
        while(prose.length&&prose[0]==='')prose.shift(); while(prose.length&&prose[prose.length-1]==='')prose.pop();
        return {shebang:sb, prose:prose.join('\\n'), pins:Array.from(p.pins.entries())};
      }
      const doc = await (await fetch('/studio/api/doc')).json();
      let origRaw = doc.raw, latestRaw = doc.raw, pendingRaw = null, armedAt = 0;
      const split = splitRaw(origRaw);
      const statusEl = document.getElementById('studio-status');
      const diffBar = document.getElementById('diff-bar');
      const diffPre = document.getElementById('diff-pre');
      const rescueBox = document.getElementById('rescue-box');
      const rescueTa = document.getElementById('rescue-ta');

      function openDiff(nextRaw){
        pendingRaw = nextRaw; armedAt = performance.now() + 350;
        const d = computeDiff(origRaw, nextRaw);
        const warn = (d.shebangChanged || d.dupPin || d.pinsChanged.length || d.slotsChanged) ? '⚠ SECURITY-RELEVANT HEADER/PIN/SLOT CHANGE DETECTED!\\n\\n' : '✓ Pure prose change (shebang, pins, and executable slots unchanged)\\n\\n';
        diffPre.textContent = warn + JSON.stringify(d, null, 2);
        diffBar.hidden = false;
      }
      document.getElementById('btn-rescue').onclick = () => { rescueBox.hidden = !rescueBox.hidden; if (!rescueBox.hidden) rescueTa.value = latestRaw; };
      document.getElementById('btn-rescue-save').onclick = () => openDiff(rescueTa.value);
      document.getElementById('btn-diff-cancel').onclick = () => { diffBar.hidden = true; };
      document.getElementById('btn-diff-confirm').onclick = async () => {
        if (performance.now() < armedAt) { statusEl.textContent = '350ms arm-delay guard: click Confirm again!'; return; }
        const r = await (await fetch('/studio/api/save', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ raw: pendingRaw }) })).json();
        origRaw = pendingRaw; latestRaw = pendingRaw; diffBar.hidden = true;
        statusEl.textContent = 'Committed! sha256=' + r.newSha.slice(0,12) + '… · broker exfil hits=' + r.exfilHits;
      };
      const f = document.getElementById('ed-frame');
      f.srcdoc = '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="' + ${escScriptJson(editorCsp)} + '"></head><body><script>' + ${escScriptJson(PAPER_EDITOR_JS)} + '<\\/script></body></html>';
      const ch = new MessageChannel();
      ch.port1.onmessage = (ev) => {
        const m = ev.data || {};
        if (m.type === 'editor_ready') statusEl.textContent = 'Air-gap verified: editor fetch() blocked (' + m.fetchBlocked + ') · broker exfil hits=0';
        else if (m.type === 'draft_update') latestRaw = m.raw;
        else if (m.type === 'request_save') openDiff(m.raw);
      };
      f.addEventListener('load', () => f.contentWindow.postMessage({ type:'init_editor', hostBase: location.origin, shebang: split.shebang, petname: 'bloggerish ✓', prose: split.prose, pins: split.pins }, '*', [ch.port2]), { once: true });
    })();`;
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Frame-Options': 'DENY' });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Exhibit 3 — Air-Gapped Self-Bootstrapping Paper Editor</title><style>
      body{font:14px/1.5 system-ui,sans-serif;max-width:54rem;margin:1.5rem auto;padding:0 1rem;background:#f4efe4;color:#1d1b18}
      .top{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px}
      .top a{color:#8a361a;text-decoration:none;font-weight:600}
      #studio-status{margin-left:auto;font-size:12px;background:#e6dfd0;padding:4px 10px;border-radius:999px}
      #ed-frame{width:100%;height:390px;border:1px solid #c7bfb0;border-radius:10px;background:#faf7f0}
      #diff-bar,#rescue-box{margin-top:12px;background:#fff;border:2px solid #1d1b18;border-radius:10px;padding:12px}
      pre{background:#1d1b18;color:#f5eedc;padding:10px;border-radius:8px;overflow:auto;font-size:12px}
      button{padding:6px 12px;border-radius:6px;border:1px solid #1d1b18;background:#1d1b18;color:#fff;cursor:pointer;margin-right:6px}
      button.alt{background:#fff;color:#1d1b18}
    </style></head><body>
      <div class="top">
        <a href="/">← Portal</a>
        <strong>Ring-0 Studio Host</strong>
        <button id="btn-rescue" class="alt">Open Rescue &lt;textarea&gt; (Unbrickable Fallback)</button>
        <span id="studio-status">Booting air-gapped editor...</span>
      </div>
      <p style="margin:0 0 10px;font-size:13px;color:#4f4940;background:#ebe4d6;padding:8px 12px;border-radius:8px"><strong>What is crazy here:</strong> The editor box below is untrusted userland code running in a total <em>chalk circle</em> (<code>connect-src 'none'</code> — it literally tried to phone home on startup and got blocked). It cannot save your post directly: clicking <strong>Save</strong> or any red <em>Simulate Evil Editor</em> button hands the proposed text out to this trusted host for a human-confirmed diff.</p>
      <iframe id="ed-frame" sandbox="allow-scripts"></iframe>
      <div id="diff-bar" hidden>
        <strong>Ring-0 Save Diff Gate (outside the editor sandbox — 350ms arm delay)</strong>
        <pre id="diff-pre"></pre>
        <button id="btn-diff-confirm">Confirm Save</button>
        <button id="btn-diff-cancel" class="alt">Cancel</button>
      </div>
      <div id="rescue-box" hidden>
        <strong>Ring-0 Rescue &lt;textarea&gt; (raw bytes, survives any broken custom editor)</strong>
        <textarea id="rescue-ta" style="width:100%;height:150px;font:12px ui-monospace,monospace;margin:8px 0;box-sizing:border-box"></textarea>
        <button id="btn-rescue-save">Save from Rescue via Diff Gate</button>
      </div>
      <script>${studioHostJs}</script>
    </body></html>`);
    return;
  }

  // ---- EXHIBIT 4: STANDALONE 101 KiB OFFLINE HTML ----
  if (u.pathname === '/offline') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(OFFLINE_HTML);
    return;
  }
  if (u.pathname === '/download/friday_lunch_offline_v3.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Disposition': 'attachment; filename="friday_lunch_offline_v3.html"' });
    res.end(OFFLINE_HTML);
    return;
  }

  res.writeHead(404); res.end('Not Found');
});

srv.listen(PORT, '127.0.0.1', () => {
  console.log(`SHOWCASE_READY http://127.0.0.1:${PORT}/`);
  console.log(`OFFLINE_HTML file://${OFFLINE_PATH} (${OFFLINE_KIB} KiB)`);
});
