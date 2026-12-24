// exp05b_cross_engine_matrix.mjs
// Empirical 3-Engine Matrix (Chrome 155 + Firefox 159 + WebKit 27.2):
// Tests every browser-engine primitive our architecture relies on — ZERO guessing!

import http from 'node:http';
import zlib from 'node:zlib';

const { chromium, firefox, webkit } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const evilHits = [];
const evilSrv = http.createServer((req, res) => {
  evilHits.push(req.url);
  res.writeHead(200); res.end('leaked');
});
await new Promise((r) => evilSrv.listen(0, '127.0.0.1', r));
const evilPort = evilSrv.address().port;

const sampleText = 'Shimu Living Linux cross-engine check '.repeat(500);
const gzB64 = zlib.gzipSync(Buffer.from(sampleText, 'utf8'), { level: 9 }).toString('base64');

let gwPort = 0;
const gwSrv = http.createServer((req, res) => {
  const host = `127.0.0.1:${gwPort}`;
  if (req.url === '/r0/probe.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(`
(async () => {
  const R = { origin: window.origin };

  // 1. DecompressionStream("gzip")
  try {
    const bin = Uint8Array.from(atob(${JSON.stringify(gzB64)}), c => c.charCodeAt(0));
    const ds = new DecompressionStream('gzip');
    const outP = new Response(ds.readable).arrayBuffer();
    const w = ds.writable.getWriter();
    await w.write(bin);
    await w.close();
    const txt = new TextDecoder().decode(await outP);
    R.gzipDecompOk = txt.length === ${sampleText.length};
  } catch (e) { R.gzipDecompOk = 'ERR:' + e.message; }

  // 2. blob: Worker + watchdog terminate
  try {
    R.workerKillOk = await new Promise((resolve) => {
      const u = URL.createObjectURL(new Blob(['while(true){}'], { type: 'text/javascript' }));
      const wk = new Worker(u);
      setTimeout(() => { wk.terminate(); URL.revokeObjectURL(u); resolve(true); }, 35);
    });
  } catch (e) { R.workerKillOk = 'ERR:' + e.message; }

  // 3. OffscreenCanvas 2D in Worker
  try {
    const c = document.createElement('canvas');
    c.width = 100; c.height = 100;
    document.body.appendChild(c);
    if (typeof c.transferControlToOffscreen !== 'function') {
      R.offscreen2d = 'UNSUPPORTED';
    } else {
      const off = c.transferControlToOffscreen();
      const u = URL.createObjectURL(new Blob([
        'onmessage = (e) => { const ctx = e.data.c.getContext("2d"); ctx.fillStyle="red"; ctx.fillRect(0,0,10,10); postMessage(true); };'
      ], { type: 'text/javascript' }));
      const wk = new Worker(u);
      R.offscreen2d = await Promise.race([
        new Promise((resolve) => {
          wk.onmessage = (e) => { wk.terminate(); URL.revokeObjectURL(u); resolve(!!e.data); };
          wk.onerror = (e) => { wk.terminate(); resolve('ERR:' + e.message); };
          wk.postMessage({ c: off }, [off]);
        }),
        new Promise((r) => setTimeout(() => { wk.terminate(); r('TIMEOUT'); }, 1500))
      ]);
    }
  } catch (e) { R.offscreen2d = 'ERR:' + e.message; }

  // 4. contenteditable="plaintext-only" + caret rect
  try {
    const ed = document.createElement('div');
    ed.setAttribute('contenteditable', 'plaintext-only');
    ed.textContent = 'café ação';
    document.body.appendChild(ed);
    R.plaintextOnlySupported = (ed.contentEditable === 'plaintext-only');
    const rg = document.createRange();
    rg.setStart(ed.firstChild, 4);
    rg.collapse(true);
    const rc = rg.getBoundingClientRect();
    R.caretHeight = Math.round(rc.height);
  } catch (e) { R.plaintextOnlySupported = 'ERR:' + e.message; }

  // 5. Guest srcdoc: frame-src 'none' self-nav block + RTCPeerConnection freeze
  R.guestCheck = await Promise.race([
    new Promise((resolve) => {
      const f = document.createElement('iframe');
      f.setAttribute('sandbox', 'allow-scripts');
      f.srcdoc = '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src \\'none\\'; script-src http://${host}/r0/g.js; frame-src \\'none\\'"><script defer src="http://${host}/r0/g.js"><\\/script></head><body></body></html>';
      const ch = new MessageChannel();
      ch.port1.onmessage = (ev) => { setTimeout(() => { f.remove(); resolve(ev.data); }, 250); };
      f.addEventListener('load', () => f.contentWindow.postMessage({ go: 1 }, '*', [ch.port2]), { once: true });
      document.body.appendChild(f);
    }),
    new Promise((r) => setTimeout(() => r('TIMEOUT'), 2500))
  ]);

  window.__MATRIX__ = R;
})();
`);
    return;
  }
  if (req.url === '/r0/g.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(`
      try { Object.defineProperty(window, 'RTCPeerConnection', { value: undefined, configurable: false, writable: false }); } catch {}
      window.addEventListener('message', (ev) => {
        if (!ev.ports || !ev.ports[0]) return;
        const p = ev.ports[0];
        let rtcBlank = 'none';
        try {
          const b = document.createElement('iframe');
          document.body.appendChild(b);
          rtcBlank = (b.contentWindow && typeof b.contentWindow.RTCPeerConnection) || 'null_cw';
        } catch (e) { rtcBlank = 'threw:' + e.name; }
        p.postMessage({ rtcDirect: typeof window.RTCPeerConnection, rtcBlank });
        try { location.replace("http://127.0.0.1:${evilPort}/nav-test"); } catch {}
      }, { once: true });
    `);
    return;
  }
  if (req.url === '/test') {
    const csp = [
      'sandbox allow-scripts',
      "default-src 'none'",
      `script-src http://${host}/r0/probe.js http://${host}/r0/g.js blob:`,
      "worker-src blob:",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; ');
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': csp,
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><script defer src="http://${host}/r0/probe.js"></script></head><body></body></html>`);
    return;
  }
  res.writeHead(404); res.end();
});
await new Promise((r) => gwSrv.listen(0, '127.0.0.1', r));
gwPort = gwSrv.address().port;

const matrix = {};
const targets = [
  ['chrome', () => chromium.launch({ executablePath: '/usr/bin/google-chrome', headless: true })],
  ['firefox', () => firefox.launch({ headless: true })],
  ['webkit', () => webkit.launch({ headless: true })],
];

for (const [name, launchFn] of targets) {
  const hitsBefore = evilHits.length;
  let browser;
  try {
    browser = await launchFn();
    const page = await browser.newPage();
    await page.goto(`http://127.0.0.1:${gwPort}/test`, { waitUntil: 'load', timeout: 10000 });
    await page.waitForFunction(() => !!window.__MATRIX__, null, { timeout: 6000 });
    const data = await page.evaluate(() => window.__MATRIX__);
    matrix[name] = { version: browser.version(), ...data, selfNavEvilHits: evilHits.slice(hitsBefore) };
  } catch (e) {
    matrix[name] = { error: e.message, selfNavEvilHits: evilHits.slice(hitsBefore) };
  } finally {
    if (browser) await browser.close();
  }
}

gwSrv.close();
evilSrv.close();
console.log(JSON.stringify(matrix, null, 2));
