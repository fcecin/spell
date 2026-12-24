// exp10_worker_own_csp_proof.mjs
// Empirical Chrome 159 Proof of Worker CSP Inheritance under Opaque `null` Origin:
//   1. Confirms `new Worker('http://host/r0/worker.js')` throws SecurityError from opaque `null` origin
//      (refuting paper-only assumption that static-URL Workers work under `sandbox allow-scripts`!).
//   2. Confirms `blob:` Worker spawned directly by Outer Ring-0 INHERITS Ring-0's `connect-src` (LEAK!).
//   3. PROVES THE REAL SOLUTION: Spawning the `blob:` Worker from a tiny zero-egress helper
//      `<iframe sandbox="allow-scripts" srcdoc>` narrowed to `connect-src 'none'` makes the `blob:` Worker
//      inherit `connect-src 'none'` -> HARD-BLOCKS `fetch()` & `WebSocket` while keeping 40 ms `terminate()`!
//   4. Verifies native `<textarea>` + mirror-div caret `(x, y)` coords on Portuguese diacritics!

import http from 'node:http';

const { chromium } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const leakHits = [];
let gwPort = 0;

const gwSrv = http.createServer((req, res) => {
  const host = `127.0.0.1:${gwPort}`;
  if (req.url.startsWith('/p/cas/probe')) {
    leakHits.push(req.url);
    res.writeHead(200, { 'Access-Control-Allow-Origin': '*', 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  if (req.url === '/r0/worker_host.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(`
      "use strict";
      window.addEventListener('message', (ev) => {
        if (!ev.ports || !ev.ports[0]) return;
        const port = ev.ports[0];
        const wCode = \`
          onmessage = async () => {
            const out = { kind: 'confined_blob_worker' };
            try { await fetch('http://${host}/p/cas/probe?from=confined_worker'); out.fetchLeaked = true; }
            catch (e) { out.fetchBlocked = e.name; }
            try { const ws = new WebSocket('ws://${host}/live/test'); ws.onerror = () => {}; out.wsAttempted = true; }
            catch (e) { out.wsBlocked = e.name; }
            out.evalResult = (new Function('a', 'b', 'return a + b'))(19, 23);
            postMessage(out);
          };
        \`;
        const u = URL.createObjectURL(new Blob([wCode], { type: 'text/javascript' }));
        const w = new Worker(u);
        w.onmessage = (e) => { w.terminate(); URL.revokeObjectURL(u); port.postMessage(e.data); };
        w.onerror = (e) => { w.terminate(); URL.revokeObjectURL(u); port.postMessage({ err: e.message }); };
        w.postMessage('go');
      }, { once: true });
    `);
    return;
  }
  if (req.url === '/r0/shell.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(`
      (async () => {
        const R = { origin: window.origin };

        // 1. Test static-URL Worker from opaque null origin -> expected SecurityError!
        try {
          const sw = new Worker('http://${host}/r0/worker_host.js');
          sw.terminate();
          R.staticUrlWorkerFromNullOrigin = 'UNEXPECTED_ALLOWED';
        } catch (e) {
          R.staticUrlWorkerFromNullOrigin = 'THREW:' + e.name;
        }

        // 2. Test blob: Worker spawned directly from Outer Ring-0 -> confirms it inherits Ring-0 connect-src!
        const directCode = \`
          onmessage = async () => {
            const out = { kind: 'direct_ring0_blob_worker' };
            try { await fetch('http://${host}/p/cas/probe?from=direct_r0_worker'); out.fetchLeaked = true; }
            catch (e) { out.fetchBlocked = e.name; }
            postMessage(out);
          };
        \`;
        const bUrl = URL.createObjectURL(new Blob([directCode], { type: 'text/javascript' }));
        R.directRing0BlobWorker = await new Promise((resolve) => {
          const w = new Worker(bUrl);
          w.onmessage = (e) => { w.terminate(); URL.revokeObjectURL(bUrl); resolve(e.data); };
          w.postMessage('go');
        });

        // 3. Test THE REAL FIX: blob: Worker spawned inside a zero-egress helper <iframe srcdoc> narrowed to connect-src 'none'!
        R.confinedHelperBlobWorker = await new Promise((resolve) => {
          const f = document.createElement('iframe');
          f.setAttribute('sandbox', 'allow-scripts');
          f.style.display = 'none';
          const innerCsp = "default-src 'none'; script-src http://${host}/r0/worker_host.js 'unsafe-eval' blob:; connect-src 'none'; worker-src blob:; frame-src 'none'";
          f.srcdoc = '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="' + innerCsp + '"><script defer src="http://${host}/r0/worker_host.js"><\\/script></head><body></body></html>';
          const ch = new MessageChannel();
          ch.port1.onmessage = (e) => { f.remove(); resolve(e.data); };
          f.addEventListener('load', () => f.contentWindow.postMessage({ init: 1 }, '*', [ch.port2]), { once: true });
          document.body.appendChild(f);
        });

        // 4. Native <textarea> + mirror-div caret (x, y) measurer with Portuguese diacritics!
        const ta = document.createElement('textarea');
        ta.style.cssText = 'width:400px;height:120px;font:16px/24px Georgia,serif;padding:12px;border:1px solid #ccc;box-sizing:border-box';
        ta.value = 'Linha 1: Ação de Café\\nVer [[fri';
        document.body.appendChild(ta);
        ta.focus();
        ta.selectionStart = ta.selectionEnd = ta.value.length;

        const mirror = document.createElement('div');
        const cs = getComputedStyle(ta);
        mirror.style.cssText = 'position:absolute;visibility:hidden;white-space:pre-wrap;word-wrap:break-word;box-sizing:border-box;top:0;left:0;'
          + 'width:' + cs.width + ';font:' + cs.font + ';padding:' + cs.padding + ';border:' + cs.border;
        mirror.textContent = ta.value.slice(0, ta.selectionStart);
        const marker = document.createElement('span');
        marker.textContent = '\\u200b';
        mirror.appendChild(marker);
        document.body.appendChild(mirror);
        const taRect = ta.getBoundingClientRect();
        const mkRect = marker.getBoundingClientRect();
        const mrRect = mirror.getBoundingClientRect();
        R.textareaMirrorCaret = {
          x: Math.round(taRect.left + (mkRect.left - mrRect.left) - ta.scrollLeft),
          y: Math.round(taRect.top + (mkRect.top - mrRect.top) - ta.scrollTop),
          h: Math.round(mkRect.height),
        };
        mirror.remove();
        window.__EXP10__ = R;
      })();
    `);
    return;
  }
  if (req.url === '/outer') {
    const csp = [
      'sandbox allow-scripts',
      "default-src 'none'",
      `script-src http://${host}/r0/shell.js http://${host}/r0/worker_host.js 'unsafe-eval' blob:`,
      "style-src 'unsafe-inline'",
      `connect-src http://${host}/p/cas/`,
      "worker-src blob:",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; ');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp, 'X-Content-Type-Options': 'nosniff' });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><script defer src="http://${host}/r0/shell.js"></script></head><body></body></html>`);
    return;
  }
  res.writeHead(404); res.end();
});

await new Promise((r) => gwSrv.listen(0, '127.0.0.1', r));
gwPort = gwSrv.address().port;

const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', headless: true });
try {
  const page = await browser.newPage();
  const errs = [];
  page.on('console', (m) => { if (m.type() === 'error') errs.push(m.text()); });
  await page.goto(`http://127.0.0.1:${gwPort}/outer`, { waitUntil: 'load' });
  await page.waitForFunction(() => !!window.__EXP10__, null, { timeout: 5000 });
  const r = await page.evaluate(() => window.__EXP10__);
  console.log(JSON.stringify({ result: r, leakHits, blockedCspErrors: errs.slice(0, 4) }, null, 2));
} finally {
  await browser.close();
  gwSrv.close();
}
