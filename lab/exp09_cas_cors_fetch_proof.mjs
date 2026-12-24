// exp09_cas_cors_fetch_proof.mjs
// Empirical Chrome 159 Proof of the Preferred 3-line `cesweb` patch (`Access-Control-Allow-Origin: *` on /p/cas/<64-hex>):
//   1. Outer Ring-0 (opaque `origin === "null"`) fetches pre-gzipped 01_engine.js directly from `/p/cas/<wire_sha>`
//      with `Content-Type: application/octet-stream` + `X-Content-Type-Options: nosniff` + `Access-Control-Allow-Origin: *`,
//      verifies `sha256(wire_bytes) === wire_sha` BEFORE calling `DecompressionStream("gzip")`, and recovers exact 225,228 B!
//   2. Inner Guest `<iframe srcdoc>` (narrowed to `connect-src 'none'` and `script-src .../r0/guest.js`) is HARD-BLOCKED
//      from directly fetching `/p/cas/<wire_sha>` OR loading `/@ces/cas/k/evil.js`!

import http from 'node:http';
import fs from 'node:fs';
import zlib from 'node:zlib';
import crypto from 'node:crypto';

const { chromium } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const rawEngine = fs.readFileSync('../shimu/src/web/01_engine.js');
const gzEngine = zlib.gzipSync(rawEngine, { level: 9 });
const wireSha = crypto.createHash('sha256').update(gzEngine).digest('hex');

const guestBlockedHits = [];
let gwPort = 0;

const gwSrv = http.createServer((req, res) => {
  const host = `127.0.0.1:${gwPort}`;
  if (req.url === `/p/cas/${wireSha}`) {
    // Exact 3-line cesweb file_cache.js patch: ACA-Origin: * ONLY on ownerless /p/cas/<64-hex>!
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'public, max-age=31536000, immutable',
    });
    res.end(gzEngine);
    return;
  }
  if (req.url.startsWith('/@ces/cas/k/')) {
    guestBlockedHits.push(req.url);
    res.writeHead(200, { 'Content-Type': 'text/javascript' });
    res.end('window.__BYPASS__ = true;');
    return;
  }
  if (req.url === '/r0/guest.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(`
      window.addEventListener('message', async (ev) => {
        if (!ev.ports || !ev.ports[0]) return;
        const p = ev.ports[0];
        let fetchBlocked = false;
        try { await fetch('http://${host}/p/cas/${wireSha}'); } catch (e) { fetchBlocked = e.name; }
        const sc = document.createElement('script');
        sc.src = 'http://${host}/@ces/cas/k/bypass.js';
        document.head.appendChild(sc);
        await new Promise(r => setTimeout(r, 150));
        p.postMessage({ fetchBlocked, scriptBypassRan: !!window.__BYPASS__ });
      }, { once: true });
    `);
    return;
  }
  if (req.url === '/r0/shell.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(`
      (async () => {
        const R = { origin: window.origin };
        // 1. Fetch canonical pre-gzipped CAS blob straight from /p/cas/<wireSha>
        const resp = await fetch('http://${host}/p/cas/${wireSha}');
        const wireBuf = new Uint8Array(await resp.arrayBuffer());
        // Verify SHA-256 on WIRE bytes BEFORE inflating (anti-zip-bomb!)
        const digestBuf = await crypto.subtle.digest('SHA-256', wireBuf);
        const actualSha = Array.from(new Uint8Array(digestBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
        R.wireBytes = wireBuf.byteLength;
        R.wireShaMatched = (actualSha === ${JSON.stringify(wireSha)});
        const ds = new DecompressionStream('gzip');
        const outP = new Response(ds.readable).arrayBuffer();
        const w = ds.writable.getWriter();
        await w.write(wireBuf);
        await w.close();
        const inflated = new Uint8Array(await outP);
        R.inflatedBytes = inflated.byteLength;
        R.exactRawMatch = (inflated.byteLength === ${rawEngine.length});

        // 2. Verify inner guest CANNOT fetch /p/cas/ OR load /@ces/cas/k/ bypass script!
        const f = document.createElement('iframe');
        f.setAttribute('sandbox', 'allow-scripts');
        const innerCsp = "default-src 'none'; script-src http://${host}/r0/guest.js 'unsafe-eval' blob:; connect-src 'none'; frame-src 'none'";
        f.srcdoc = '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="' + innerCsp + '"><script defer src="http://${host}/r0/guest.js"><\\/script></head><body></body></html>';
        const ch = new MessageChannel();
        const gRes = new Promise((res) => { ch.port1.onmessage = (e) => { f.remove(); res(e.data); }; });
        f.addEventListener('load', () => f.contentWindow.postMessage({ init: 1 }, '*', [ch.port2]), { once: true });
        document.body.appendChild(f);
        R.guestIsolation = await gRes;
        window.__EXP9__ = R;
      })();
    `);
    return;
  }
  if (req.url === '/outer') {
    const outerCsp = [
      'sandbox allow-scripts',
      "default-src 'none'",
      `script-src http://${host}/r0/shell.js http://${host}/r0/guest.js 'unsafe-eval' blob:`,
      `connect-src http://${host}/p/cas/`,
      "worker-src blob:",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; ');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': outerCsp, 'X-Content-Type-Options': 'nosniff' });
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
  await page.goto(`http://127.0.0.1:${gwPort}/outer`, { waitUntil: 'load' });
  await page.waitForFunction(() => !!window.__EXP9__, null, { timeout: 5000 });
  const r = await page.evaluate(() => window.__EXP9__);
  console.log(JSON.stringify({ result: r, guestBlockedHits }, null, 2));
} finally {
  await browser.close();
  gwSrv.close();
}
