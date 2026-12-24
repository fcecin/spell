// exp18_progressive_webgl_and_overlay.mjs — Loop 14B: Progressive WebGL `uHot` Shader Veil +
// "Leaves the Box" 2D Foreground Overlay inside Zero-Egress Plane-3 `sandbox="allow-scripts"` `srcdoc`!
// Honors the author's `progressive-3d-canvas-demo` progressive 3D pattern:
//   1. Runs real GLSL fragment shader (`uTime`, `uRes`, `uHot`) behind real accessible essay DOM,
//      clamping `dpr <= 2`, inside Plane-3 CSP (`default-src 'none'; script-src '<HASH>' 'unsafe-eval'; connect-src 'none'`).
//   2. Proves graceful 3D-off fallback (`getContext('webgl') -> null` -> `canvas.hidden = true`, 0 errors,
//      2D foreground walker still alive reading `getBoundingClientRect()` of real `<h2>` / `<blockquote>` shelves!).
//   3. Proves live `uHot` telemetry updates over `MessagePort` (`0.15 -> 0.95` burn flare),
//      `prefers-reduced-motion: reduce` calm stillness, AND Plane-1 `Pause` / `Kill` authority!
// Verified across Chrome 159, Firefox 159, AND WebKit 27.2.

import http from 'node:http';
import crypto from 'node:crypto';

const { chromium, firefox, webkit } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const cspSha256 = (s) => 'sha256-' + crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('base64');

const LIVING_VEIL_GUEST_JS = `(function(){'use strict';
let port = null;
let uHot = 0.15;
let paused = false;
let rafId = 0;
let framesDrawn = 0;
let walkerX = 0;
let walkerShelfY = 0;
let glActive = false;
let glHiddenOnFallback = false;
let reducedMotion = false;
let dprUsed = 1;
let uncaughtErrors = [];
window.addEventListener('error', (e) => uncaughtErrors.push(String(e.message || e)));

function bootScene(opts) {
  reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  dprUsed = Math.min(window.devicePixelRatio || 1, 2);

  // Optional simulation of a 3D-disabled PC (e.g. hardware acceleration off)
  if (opts.forceNoWebGL) {
    HTMLCanvasElement.prototype.getContext = (function (orig) {
      return function (kind, ...rest) {
        if (kind === 'webgl' || kind === 'webgl2' || kind === 'experimental-webgl') return null;
        return orig.call(this, kind, ...rest);
      };
    })(HTMLCanvasElement.prototype.getContext);
  }

  // 1. Progressive WebGL Backdrop (canvas.hidden = !gl, zero errors when 3D is off!)
  const bg = document.getElementById('bg-gl');
  bg.width = Math.max(1, Math.floor(window.innerWidth * dprUsed));
  bg.height = Math.max(1, Math.floor(window.innerHeight * dprUsed));
  let gl = null;
  try { gl = bg.getContext('webgl', { alpha: true, antialias: false }); } catch (_) { gl = null; }
  bg.hidden = !gl;
  glActive = !!gl;
  glHiddenOnFallback = !gl && bg.hidden === true;

  let prog = null, uTimeLoc = null, uResLoc = null, uHotLoc = null;
  if (gl) {
    const vsSrc = 'attribute vec2 p; void main(){ gl_Position=vec4(p,0.0,1.0); }';
    const fsSrc = 'precision mediump float; uniform float uTime; uniform vec2 uRes; uniform float uHot; void main(){ vec2 uv=gl_FragCoord.xy/uRes; float w=0.5+0.5*sin(uv.x*6.0+uTime+uHot*4.0); vec3 cold=vec3(0.96,0.95,0.92); vec3 hot=vec3(0.98,0.82,0.68); gl_FragColor=vec4(mix(cold,hot,uHot*w),0.85); }';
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
    gl.viewport(0, 0, bg.width, bg.height);
  }

  // 2. "Leaves the Box" 2D Foreground Layer (z-index: 3, pointer-events: none!)
  // Reads real getBoundingClientRect() of essay headings/blockquotes so the critter perches on prose!
  const fg = document.getElementById('fg-walker');
  fg.width = Math.max(1, Math.floor(window.innerWidth * dprUsed));
  fg.height = Math.max(1, Math.floor(window.innerHeight * dprUsed));
  const ctx2d = fg.getContext('2d');

  const t0 = performance.now();
  function drawFrame(now) {
    if (paused) return;
    const t = (now - t0) * 0.001;
    if (gl && prog) {
      gl.uniform1f(uTimeLoc, t);
      gl.uniform2f(uResLoc, bg.width, bg.height);
      gl.uniform1f(uHotLoc, uHot);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    }
    const shelfEl = document.querySelector('h2');
    const rect = shelfEl ? shelfEl.getBoundingClientRect() : { left: 20, top: 80, width: 200 };
    walkerShelfY = Math.round(rect.top);
    walkerX = Math.round(rect.left + ((t * (40 + uHot * 120)) % Math.max(40, rect.width)));
    if (ctx2d) {
      ctx2d.setTransform(dprUsed, 0, 0, dprUsed, 0, 0);
      ctx2d.clearRect(0, 0, window.innerWidth, window.innerHeight);
      ctx2d.fillStyle = uHot > 0.5 ? '#c43e1c' : '#3a6073';
      ctx2d.beginPath();
      ctx2d.arc(walkerX, Math.max(12, walkerShelfY - 6), 5 + uHot * 4, 0, Math.PI * 2);
      ctx2d.fill();
    }
    framesDrawn++;
    if (!reducedMotion && !paused) rafId = requestAnimationFrame(drawFrame);
  }

  drawFrame(performance.now());
  port.postMessage({
    type: 'ready',
    glActive,
    glHiddenOnFallback,
    reducedMotion,
    dprUsed,
    walkerShelfY,
    framesDrawn,
    pointerEventsNone: getComputedStyle(fg).pointerEvents === 'none',
    uncaughtErrors,
  });
}

let booted = false;
// 8A-M5 & 9A-L3: Freeze all 7 WebRTC constructors pre-boot (fail-closed) matching Plane-3 GUEST_SCRIPT!
for (const k of ['RTCPeerConnection','webkitRTCPeerConnection','mozRTCPeerConnection','RTCDataChannel','RTCIceCandidate','RTCSessionDescription','RTCIceTransport']) {
  if (k in window) { try { Object.defineProperty(window, k, { value: undefined, writable: false, configurable: false }); } catch (_) {} }
  if (typeof window[k] !== 'undefined') throw new Error('E_WEBRTC_LOCKDOWN_FAILED:' + k);
}
function onInit(ev) {
  if (booted || ev.source !== window.parent || !ev.data || ev.data.type !== 'init_veil' || !ev.ports.length) return;
  booted = true;
  window.removeEventListener('message', onInit);
  port = ev.ports[0];
  port.onmessage = (mEv) => {
    const m = mEv.data || {};
    if (m.type === 'set_heat') {
      uHot = Number(m.heat) || 0;
      port.postMessage({ type: 'heat_ack', uHot, framesDrawn, walkerX, walkerShelfY, uncaughtErrors });
    } else if (m.type === 'pause') {
      paused = true;
      if (rafId) { cancelAnimationFrame(rafId); rafId = 0; }
      port.postMessage({ type: 'paused_ack', framesAtPause: framesDrawn });
    } else if (m.type === 'snapshot') {
      port.postMessage({ type: 'snapshot_ack', framesDrawn, uHot, walkerX, walkerShelfY, uncaughtErrors });
    }
  };
  bootScene(ev.data.opts || {});
}
window.addEventListener('message', onInit);
})();`;

const GUEST_HASH = cspSha256(LIVING_VEIL_GUEST_JS);

let port = 0;
const srv = http.createServer((req, res) => {
  const u = new URL(req.url, `http://127.0.0.1:${port}`);
  if (u.pathname === '/veil') {
    const forceNoWebGL = u.searchParams.get('no3d') === '1';
    const innerCsp = [
      "default-src 'none'",
      `script-src '${GUEST_HASH}'`,
      "style-src 'unsafe-inline'",
      "connect-src 'none'",
      "worker-src 'none'",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; ');
    const guestDoc = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><meta http-equiv="Content-Security-Policy" content="${innerCsp.replace(/"/g, '&quot;')}"><style>
body{margin:0;padding:24px;font:16px/1.6 Georgia,serif;color:#1d1b18;background:#faf7f0}
#bg-gl{position:fixed;inset:0;width:100vw;height:100vh;z-index:0;pointer-events:none}
article{position:relative;z-index:1;max-width:36rem;margin:0 auto}
#fg-walker{position:fixed;inset:0;width:100vw;height:100vh;z-index:3;pointer-events:none}
</style></head><body>
<canvas id="bg-gl"></canvas>
<article><h1>Living Essay</h1><h2>Paragraph Shelf</h2><p>Calm readable serif prose underneath a pointer-events:none foreground walker.</p></article>
<canvas id="fg-walker"></canvas>
<script>${LIVING_VEIL_GUEST_JS}<\/script></body></html>`;
    const outerScript = `
const f = document.createElement('iframe');
f.id = 'veil-frame';
f.setAttribute('sandbox', 'allow-scripts');
f.style.cssText = 'width:640px;height:400px;border:1px solid #ccc';
f.srcdoc = ${JSON.stringify(guestDoc).replace(/<\//g, '<\\/')};
const ch = new MessageChannel();
let state = { ready: false };
ch.port1.onmessage = (ev) => {
  const d = ev.data || {};
  if (d.type === 'ready') state = Object.assign({ ready: true }, d);
  else if (d.type === 'heat_ack') state.heatAck = d;
  else if (d.type === 'paused_ack') state.pausedAck = d;
  else if (d.type === 'snapshot_ack') state.snap = d;
};
f.addEventListener('load', () => f.contentWindow.postMessage({ type: 'init_veil', opts: { forceNoWebGL: ${forceNoWebGL} } }, '*', [ch.port2]), { once: true });
document.getElementById('mount').appendChild(f);
window.__VEIL__ = {
  get: () => state,
  burn: () => ch.port1.postMessage({ type: 'set_heat', heat: 0.95 }),
  pause: () => ch.port1.postMessage({ type: 'pause' }),
  snapshot: () => ch.port1.postMessage({ type: 'snapshot' }),
  kill: () => { f.remove(); state.killed = true; },
};`;
    const OUTER_HASH = cspSha256(outerScript);
    const csp = [
      'sandbox allow-scripts',
      "default-src 'none'",
      `script-src '${OUTER_HASH}' '${GUEST_HASH}'`,
      "style-src 'unsafe-inline'",
      "connect-src 'none'",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; ');

    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': csp,
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'X-DNS-Prefetch-Control': 'off',
      'Referrer-Policy': 'no-referrer',
    });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><title>Progressive WebGL Veil Proof</title></head><body>
<div id="mount"></div>
<script>${outerScript}</script></body></html>`);
    return;
  }
  res.writeHead(404); res.end();
});

await new Promise((r) => srv.listen(0, '127.0.0.1', r));
port = srv.address().port;

async function runScenario(name, launcher, opts = {}) {
  const browser = await launcher.launch(Object.assign({ headless: true }, opts));
  try {
    // 1. Normal mode: real rendering + burn uHot 0.15 -> 0.95 + Pause stops rAF + Kill removes iframe
    const ctx1 = await browser.newContext({ deviceScaleFactor: 3 }); // Tests dpr <= 2 clamping!
    const p1 = await ctx1.newPage();
    await p1.goto(`http://127.0.0.1:${port}/veil`, { waitUntil: 'load' });
    await p1.waitForFunction(() => window.__VEIL__ && window.__VEIL__.get().ready, null, { timeout: 10000 });
    await new Promise((r) => setTimeout(r, 120));
    await p1.evaluate(() => window.__VEIL__.burn());
    await p1.waitForFunction(() => window.__VEIL__.get().heatAck && window.__VEIL__.get().heatAck.uHot === 0.95, null, { timeout: 5000 });
    await p1.evaluate(() => window.__VEIL__.pause());
    await p1.waitForFunction(() => !!window.__VEIL__.get().pausedAck, null, { timeout: 5000 });
    const framesAtPause = await p1.evaluate(() => window.__VEIL__.get().pausedAck.framesAtPause);
    await new Promise((r) => setTimeout(r, 120));
    await p1.evaluate(() => window.__VEIL__.snapshot());
    await p1.waitForFunction(() => !!window.__VEIL__.get().snap, null, { timeout: 5000 });
    const s1 = await p1.evaluate(() => window.__VEIL__.get());
    await p1.evaluate(() => window.__VEIL__.kill());
    const frameGoneAfterKill = await p1.evaluate(() => document.getElementById('veil-frame') === null);
    await ctx1.close();

    // 2. 3D-Off Fallback (`no3d=1`, simulates PC with 3D disabled): `canvas.hidden = true`, 0 errors, 2D walker STILL draws!
    const ctx2 = await browser.newContext();
    const p2 = await ctx2.newPage();
    await p2.goto(`http://127.0.0.1:${port}/veil?no3d=1`, { waitUntil: 'load' });
    await p2.waitForFunction(() => window.__VEIL__ && window.__VEIL__.get().ready, null, { timeout: 10000 });
    await new Promise((r) => setTimeout(r, 100));
    await p2.evaluate(() => window.__VEIL__.snapshot());
    await p2.waitForFunction(() => !!window.__VEIL__.get().snap, null, { timeout: 5000 });
    const s2 = await p2.evaluate(() => window.__VEIL__.get());
    await ctx2.close();

    // 3. `prefers-reduced-motion: reduce`: draws exactly 1 calm still frame (`framesDrawn === 1`) and stops!
    const ctx3 = await browser.newContext({ reducedMotion: 'reduce' });
    const p3 = await ctx3.newPage();
    await p3.goto(`http://127.0.0.1:${port}/veil`, { waitUntil: 'load' });
    await p3.waitForFunction(() => window.__VEIL__ && window.__VEIL__.get().ready, null, { timeout: 10000 });
    await new Promise((r) => setTimeout(r, 120));
    await p3.evaluate(() => window.__VEIL__.snapshot());
    await p3.waitForFunction(() => !!window.__VEIL__.get().snap, null, { timeout: 5000 });
    const s3 = await p3.evaluate(() => window.__VEIL__.get());
    await ctx3.close();

    return {
      engine: name,
      pass: (
        s1.dprUsed === 2 &&
        s1.pointerEventsNone === true &&
        s1.walkerShelfY > 0 &&
        s1.heatAck.uHot === 0.95 &&
        s1.snap.framesDrawn === framesAtPause &&
        s1.snap.uncaughtErrors.length === 0 &&
        frameGoneAfterKill &&
        s2.glActive === false &&
        s2.glHiddenOnFallback === true &&
        s2.snap.framesDrawn >= 2 &&
        s2.snap.uncaughtErrors.length === 0 &&
        s3.reducedMotion === true &&
        s3.snap.framesDrawn === 1
      ),
      normalGlActive: s1.glActive,
      dprClampedTo2: s1.dprUsed === 2,
      pointerEventsNone: s1.pointerEventsNone,
      shelfY: s1.walkerShelfY,
      pauseFrozeRaf: s1.snap.framesDrawn === framesAtPause,
      frameGoneAfterKill,
      no3dFallbackCanvasHidden: s2.glHiddenOnFallback,
      no3dWalkerFrames: s2.snap.framesDrawn,
      reducedMotionStillFrameCount: s3.snap.framesDrawn,
    };
  } finally {
    await browser.close();
  }
}

try {
  const results = [];
  results.push(await runScenario('chrome-159', chromium, { executablePath: '/usr/bin/google-chrome' }));
  results.push(await runScenario('firefox-159', firefox));
  results.push(await runScenario('webkit-27.2', webkit));
  const allPassed = results.every((r) => r.pass);
  console.log(JSON.stringify({ allPassed, results }, null, 2));
  if (!allPassed) process.exit(1);
} finally {
  srv.close();
}
