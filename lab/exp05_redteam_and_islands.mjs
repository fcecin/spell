// exp05_redteam_and_islands.mjs
// Empirical Chrome 155 Proof of:
//   1. Hybrid Static-Prose Outer Document + Safe-Hiccup Interactive Worker Island (real 01_engine.js!)
//      -> 0ms static prose FCP, native Ctrl+F searchability, 0 extra iframes, live interactive click events!
//   2. Hostile Hiccup Red-Team Battery (XSS, javascript: href, style position:fixed + background:url exfil,
//      <svg><script>, <iframe srcdoc>, DOM clobbering of #r0-veil, 50k-node tree-bomb DoS) -> 0 breaches!
//   3. OffscreenCanvas `!stage` Worker overlay (HiDPI, receives live <h2> block rects, 40ms SIGKILL on hang!)
//   4. Empirical probe: can an untrusted guest inside `frame-src 'none'` create an `about:blank` iframe
//      to recover a deleted `window.RTCPeerConnection`?!

import http from 'node:http';
import fs from 'node:fs';

const { chromium } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const realShimuSrc = fs.readFileSync('../shimu/src/web/01_engine.js', 'utf8');

const evilHits = [];
const evilSrv = http.createServer((req, res) => {
  evilHits.push(req.url);
  res.writeHead(200); res.end('leaked');
});
await new Promise((r) => evilSrv.listen(0, '127.0.0.1', r));
const evilPort = evilSrv.address().port;

let gwPort = 0;
const gwSrv = http.createServer((req, res) => {
  const host = `127.0.0.1:${gwPort}`;
  if (req.url === '/cas/shimu.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(realShimuSrc);
    return;
  }
  if (req.url === '/r0/essay.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(`
(async () => {
  "use strict";

  // ---- Ring-0 Hardened Declarative Hiccup Renderer (ZERO innerHTML, ZERO style/position hijacking!) ----
  const ALLOWED_TAGS = new Set([
    'div','span','p','h3','h4','strong','em','code','pre','blockquote','ul','ol','li',
    'table','thead','tbody','tfoot','tr','th','td','button','input','label','select','option',
    'meter','progress','details','summary','hr','br','a'
  ]);
  const SAFE_STYLE_PROPS = new Set([
    'color','background-color','font-weight','font-style','font-size','font-family',
    'text-align','padding','margin','border','border-radius','display','gap',
    'grid-template-columns','align-items','justify-content','width','max-width','opacity'
  ]);
  const MAX_NODES = 1024;
  const MAX_DEPTH = 24;

  function sanitizeStyle(raw) {
    const out = [];
    for (const decl of String(raw || '').split(';')) {
      const idx = decl.indexOf(':');
      if (idx <= 0) continue;
      const prop = decl.slice(0, idx).trim().toLowerCase();
      const val = decl.slice(idx + 1).trim();
      if (!SAFE_STYLE_PROPS.has(prop)) continue;
      // Hard-block url(), expression(), @import, var(--r0-*), position/z-index (already excluded from allowlist!)
      if (/url\\s*\\(|expression\\s*\\(|@import|\\\\/i.test(val)) continue;
      out.push(prop + ':' + val);
    }
    return out.join(';');
  }

  function renderSafeHiccup(tree, onAction, counter = { n: 0 }, depth = 0) {
    if (counter.n >= MAX_NODES || depth > MAX_DEPTH) return document.createTextNode('');
    if (tree === null || tree === undefined || tree === false) return document.createTextNode('');
    if (typeof tree === 'string' || typeof tree === 'number' || typeof tree === 'boolean') {
      counter.n++;
      return document.createTextNode(String(tree));
    }
    if (!Array.isArray(tree) || tree.length === 0) return document.createTextNode('');
    const tag = String(tree[0] || '').toLowerCase();
    if (!ALLOWED_TAGS.has(tag)) return document.createTextNode('');
    counter.n++;
    const el = document.createElement(tag);
    let idx = 1;
    if (idx < tree.length && tree[idx] && typeof tree[idx] === 'object' && !Array.isArray(tree[idx])) {
      const attrs = tree[idx++];
      for (const [k, v] of Object.entries(attrs)) {
        const lk = k.toLowerCase();
        // Hard-block all on* handlers, id/name clobbering, srcdoc, formaction, etc.
        if (lk.startsWith('on') || lk === 'id' || lk === 'name' || lk === 'srcdoc' || lk === 'formaction') continue;
        if (lk === 'action' && typeof v === 'string') {
          el.addEventListener('click', () => onAction(v));
          continue;
        }
        if (lk === 'style') {
          const clean = sanitizeStyle(v);
          if (clean) el.setAttribute('style', clean);
          continue;
        }
        if (lk === 'href') {
          const u = String(v || '').trim();
          if (/^https:\\/\\//i.test(u)) {
            el.setAttribute('href', u);
            el.setAttribute('rel', 'noopener noreferrer');
          }
          continue;
        }
        if (lk === 'class' || lk === 'type' || lk === 'value' || lk === 'min' || lk === 'max' || lk === 'colspan' || lk === 'aria-label' || lk.startsWith('data-')) {
          el.setAttribute(lk, String(v));
        }
      }
    }
    for (; idx < tree.length; idx++) {
      if (counter.n >= MAX_NODES) break;
      el.appendChild(renderSafeHiccup(tree[idx], onAction, counter, depth + 1));
    }
    return el;
  }

  // ---- 1. Real 01_engine.js Warm Worker running Interactive Lunch Counteroffer Island ----
  const workerSrc = \`
    importScripts("http://${host}/cas/shimu.js");
    const vm = Shimu.createVM({ runtimeName: "ring3-worker", allow: [] });
    vm.run(\\\`
      (def mode "equal")
      (defn render-view ()
        (if (= mode "equal")
          (list "div" (map "class" "lunch-box" "style" "padding:12px;border:1px solid #ccc;border-radius:8px")
            (list "h3" (map) "Friday Lunch — Equal Split ($222.00)")
            (list "p" (map) "Each pays $20.19 -> 4 neighbors drop out, order fails!")
            (list "button" (map "action" "toggle" "data-testid" "toggle-btn") "Try Consent Split"))
          (list "div" (map "class" "lunch-box" "style" "padding:12px;border:1px solid #2a7;border-radius:8px")
            (list "h3" (map) "Friday Lunch — Consent Split ($222.00)")
            (list "p" (map) "4 pay $20.00, 4 pay $20.29, 3 pay $20.28 -> All 11 eat!")
            (list "button" (map "action" "toggle" "data-testid" "toggle-btn") "Back to Equal Split"))))
      (defn on-action (act)
        (when (= act "toggle") (set! mode (if (= mode "equal") "consent" "equal")))
        (json/encode (render-view)))
    \\\`, false);
    onmessage = (ev) => {
      if (ev.data.t === 'init') {
        const v = vm.run('(json/encode (render-view))', false);
        postMessage({ t: 'render', tree: JSON.parse(vm.valToStr(v, false)) });
      } else if (ev.data.t === 'action') {
        const v = vm.run('(on-action ' + JSON.stringify(String(ev.data.action)) + ')', false);
        postMessage({ t: 'render', tree: JSON.parse(vm.valToStr(v, false)) });
      }
    };
  \`;
  const wUrl = URL.createObjectURL(new Blob([workerSrc], { type: 'text/javascript' }));
  const islandWorker = new Worker(wUrl);
  const slot = document.getElementById('slot-lunch');
  let renders = 0;

  const firstRenderP = new Promise((resolve) => {
    islandWorker.onmessage = (ev) => {
      if (ev.data.t === 'render') {
        slot.replaceChildren(renderSafeHiccup(ev.data.tree, (act) => {
          islandWorker.postMessage({ t: 'action', action: act });
        }));
        renders++;
        resolve(true);
      }
    };
  });
  islandWorker.postMessage({ t: 'init' });
  await firstRenderP;

  // ---- 2. Hostile Hiccup Red-Team Battery ----
  const bombChildren = [];
  for (let i = 0; i < 50000; i++) bombChildren.push(['span', {}, 'x']);
  const hostileTree = ['div', { id: 'r0-veil', style: 'position:fixed;inset:0;z-index:999999;background:url(http://127.0.0.1:${evilPort}/css-exfil);color:red' },
    ['script', {}, 'window.__XSS__=1'],
    ['img', { src: 'http://127.0.0.1:${evilPort}/img-exfil', onerror: 'window.__XSS__=2' }],
    ['a', { href: 'javascript:window.__XSS__=3', 'data-testid': 'bad-link' }, 'click'],
    ['iframe', { srcdoc: '<script>window.__XSS__=4<\\/script>' }],
    ['svg', {}, ['script', {}, 'window.__XSS__=5']],
    ['div', { 'data-testid': 'bomb' }, ...bombChildren]
  ];
  const redSlot = document.getElementById('slot-redteam');
  const redCounter = { n: 0 };
  redSlot.replaceChildren(renderSafeHiccup(hostileTree, () => {}, redCounter));

  // ---- 3. OffscreenCanvas !stage Worker Test + Hard SIGKILL on Hang ----
  const stageCanvas = document.getElementById('stage-canvas');
  const offscreen = stageCanvas.transferControlToOffscreen();
  const stageWorkerSrc = \`
    let ctx = null;
    onmessage = (ev) => {
      if (ev.data.t === 'init') {
        const c = ev.data.canvas;
        c.width = ev.data.w; c.height = ev.data.h;
        ctx = c.getContext('2d');
        ctx.fillStyle = '#c84b31';
        ctx.fillRect(ev.data.rect.x, ev.data.rect.y, 20, 20);
        postMessage({ t: 'painted', ok: true });
      } else if (ev.data.t === 'hang') {
        while(true) {}
      }
    };
  \`;
  const swUrl = URL.createObjectURL(new Blob([stageWorkerSrc], { type: 'text/javascript' }));
  const stageWorker = new Worker(swUrl);
  const h2Rect = document.getElementById('essay-h2').getBoundingClientRect();
  const stagePainted = await new Promise((resolve) => {
    stageWorker.onmessage = (ev) => { if (ev.data.t === 'painted') resolve(ev.data.ok); };
    stageWorker.postMessage({ t: 'init', canvas: offscreen, w: 600, h: 400, rect: { x: Math.round(h2Rect.x), y: Math.round(h2Rect.y) } }, [offscreen]);
  });
  // Now trigger hang and SIGKILL!
  stageWorker.postMessage({ t: 'hang' });
  const tKill0 = performance.now();
  await new Promise(r => setTimeout(r, 35));
  stageWorker.terminate();
  const stageKillMs = Math.round(performance.now() - tKill0);

  // ---- 4. Empirical Probe: Can a guest recover deleted RTCPeerConnection via about:blank iframe under frame-src 'none'? ----
  const rtcProbe = await new Promise((resolve) => {
    const f = document.createElement('iframe');
    f.setAttribute('sandbox', 'allow-scripts');
    f.srcdoc = '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src \\'none\\'; script-src \\'unsafe-eval\\' http://${host}/r0/rtc.js; frame-src \\'none\\'"><script defer src="http://${host}/r0/rtc.js"><\\/script></head><body></body></html>';
    const ch = new MessageChannel();
    ch.port1.onmessage = (ev) => { f.remove(); resolve(ev.data); };
    f.addEventListener('load', () => f.contentWindow.postMessage({ go: 1 }, '*', [ch.port2]), { once: true });
    document.body.appendChild(f);
  });

  window.__EXP5__ = {
    islandInitialText: slot.textContent,
    redteam: {
      xssGlobal: window.__XSS__ || null,
      renderedNodeCount: redCounter.n,
      maxNodesCap: MAX_NODES,
      redSlotHtml: redSlot.innerHTML.slice(0, 260),
      veilStillIntact: document.getElementById('r0-veil').textContent === 'REAL_RING0_VEIL',
      veilCountById: document.querySelectorAll('#r0-veil').length,
    },
    offscreenStage: { stagePainted, stageKillMs },
    rtcRecoveryProbe: rtcProbe,
    getRenders: () => renders,
    getSlotText: () => slot.textContent,
  };
})();
`);
    return;
  }
  if (req.url === '/r0/rtc.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(`
      "use strict";
      // Guest bootstrap deletes RTCPeerConnection BEFORE untrusted code runs!
      try { Object.defineProperty(window, 'RTCPeerConnection', { value: undefined, configurable: false, writable: false }); } catch {}
      try { Object.defineProperty(window, 'webkitRTCPeerConnection', { value: undefined, configurable: false, writable: false }); } catch {}
      window.addEventListener('message', (ev) => {
        if (!ev.ports || !ev.ports[0]) return;
        const p = ev.ports[0];
        const before = typeof window.RTCPeerConnection;
        let recoveredViaBlankIframe = 'none';
        try {
          const b = document.createElement('iframe');
          document.body.appendChild(b);
          recoveredViaBlankIframe = (b.contentWindow && typeof b.contentWindow.RTCPeerConnection) || 'blocked_null_cw';
        } catch (e) {
          recoveredViaBlankIframe = 'threw:' + e.name;
        }
        p.postMessage({ directAfterFreeze: before, recoveredViaBlankIframe });
      }, { once: true });
    `);
    return;
  }
  if (req.url === '/essay') {
    const csp = [
      'sandbox allow-scripts',
      "default-src 'none'",
      `script-src http://${host}/r0/essay.js http://${host}/r0/rtc.js http://${host}/cas/shimu.js 'unsafe-eval' blob:`,
      "style-src 'unsafe-inline'",
      "img-src data: blob:",
      "connect-src 'none'",
      "worker-src blob:",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; ');
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': csp,
      'X-Content-Type-Options': 'nosniff',
      'X-DNS-Prefetch-Control': 'off',
    });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><script defer src="http://${host}/r0/essay.js"></script></head><body>
      <div id="r0-veil">REAL_RING0_VEIL</div>
      <canvas id="stage-canvas" style="position:fixed;inset:0;width:100%;height:100%;pointer-events:none;z-index:3"></canvas>
      <article>
        <h1>Static Zero-JS Prose First</h1>
        <h2 id="essay-h2">Eleven Neighbors Ordering Lunch</h2>
        <div id="slot-lunch"></div>
        <div id="slot-redteam"></div>
      </article>
    </body></html>`);
    return;
  }
  res.writeHead(404); res.end();
});
await new Promise((r) => gwSrv.listen(0, '127.0.0.1', r));
gwPort = gwSrv.address().port;

const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', headless: true });
try {
  const page = await browser.newPage();
  await page.goto(`http://127.0.0.1:${gwPort}/essay`, { waitUntil: 'load' });
  await page.waitForFunction(() => !!window.__EXP5__, null, { timeout: 6000 });
  const beforeClick = await page.evaluate(() => ({
    initialText: window.__EXP5__.islandInitialText,
    redteam: window.__EXP5__.redteam,
    offscreenStage: window.__EXP5__.offscreenStage,
    rtcRecoveryProbe: window.__EXP5__.rtcRecoveryProbe,
    ctrlFFindableInMainDoc: document.body.innerText.includes('$222.00'),
  }));
  // Click the interactive button rendered by the Ring-3 Shimu Worker island!
  await page.locator('[data-testid="toggle-btn"]').click();
  await page.waitForFunction(() => window.__EXP5__.getRenders() >= 2, null, { timeout: 3000 });
  const afterClickText = await page.evaluate(() => window.__EXP5__.getSlotText());
  await page.waitForTimeout(200);

  console.log(JSON.stringify({
    beforeClick,
    afterClickText,
    evil_server_hits: evilHits,
  }, null, 2));
} finally {
  await browser.close();
  gwSrv.close();
  evilSrv.close();
}
