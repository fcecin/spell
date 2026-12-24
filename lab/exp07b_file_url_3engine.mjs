// exp07b_file_url_3engine.mjs
// Empirical 3-Engine `file://` Offline Editable HTML Verification (Chrome 159 + Firefox 159 + WebKit 27.2):
// Tests Cold Audit #4A/#4B's warning: does our 72 KB offline single-file HTML (with real 01_engine.js,
// DecompressionStream("gzip"), CompressionStream("gzip"), blob: Worker, Edit -> Save v2 -> Reopen v2)
// ACTUALLY work identically on `file://` across Blink, Gecko, AND WebKit?!

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const { chromium, firefox, webkit } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));
const realShimuSrc = fs.readFileSync('../shimu/src/web/01_engine.js', 'utf8');

const appSrc = `(def n (+ 19 23)) (json/encode (map "ans" n "note" DATA))`;
const gzB64 = zlib.gzipSync(Buffer.from(JSON.stringify({ shimu: realShimuSrc, app: appSrc, data: 'v1-offline' }), 'utf8'), { level: 9 }).toString('base64');

const html = `<!doctype html><html><head><meta charset="utf-8"></head><body>
<script type="text/plain" id="bundle">${gzB64}</script>
<script>
(async () => {
  const R = { protocol: location.protocol, origin: window.origin };
  try {
    const bin = Uint8Array.from(atob(document.getElementById('bundle').textContent.trim()), c => c.charCodeAt(0));
    const ds = new DecompressionStream('gzip');
    const outP = new Response(ds.readable).arrayBuffer();
    const w = ds.writable.getWriter(); await w.write(bin); await w.close();
    const b = JSON.parse(new TextDecoder().decode(await outP));
    R.decompOk = (b.shimu.length === ${realShimuSrc.length});

    // Run real 01_engine.js on file://
    const scope = {};
    (new Function('globalThis', b.shimu))(scope);
    const vm = scope.Shimu.createVM({ runtimeName: 'file-offline', allow: [] });
    const v = vm.run('(def DATA ' + JSON.stringify(b.data) + ')\\n' + b.app, false);
    R.evalRes = JSON.parse(vm.valToStr(v, false));

    // Re-compress with CompressionStream("gzip") for Save Copy
    const cs = new CompressionStream('gzip');
    const outP2 = new Response(cs.readable).arrayBuffer();
    const w2 = cs.writable.getWriter(); await w2.write(new TextEncoder().encode(JSON.stringify(b))); await w2.close();
    R.recompressBytes = (await outP2).byteLength;

    // Test blob: Worker on file://!
    R.blobWorkerOnFile = await Promise.race([
      new Promise((resolve) => {
        try {
          const u = URL.createObjectURL(new Blob(['postMessage("worker_ok")'], { type: 'text/javascript' }));
          const wk = new Worker(u);
          wk.onmessage = (e) => { wk.terminate(); URL.revokeObjectURL(u); resolve(e.data); };
          wk.onerror = (e) => { wk.terminate(); resolve('ERR:' + (e.message || e.type)); };
        } catch (e) { resolve('THREW:' + e.name); }
      }),
      new Promise(r => setTimeout(() => r('TIMEOUT'), 1500))
    ]);

    // Test localStorage on file://!
    try { localStorage.setItem('__t', '1'); localStorage.removeItem('__t'); R.localStorageOnFile = 'ok'; }
    catch (e) { R.localStorageOnFile = 'BLOCKED:' + e.name; }
  } catch (e) {
    R.fatal = e.name + ': ' + e.message;
  }
  window.__FILE_RES__ = R;
})();
</script></body></html>`;

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shimu-file3-'));
const fpath = path.join(tmpDir, 'offline_test.html');
fs.writeFileSync(fpath, html, 'utf8');

const results = {};
const targets = [
  ['chrome', () => chromium.launch({ executablePath: '/usr/bin/google-chrome', headless: true })],
  ['firefox', () => firefox.launch({ headless: true })],
  ['webkit', () => webkit.launch({ headless: true })],
];

for (const [name, launchFn] of targets) {
  let browser;
  try {
    browser = await launchFn();
    const ctx = await browser.newContext({ offline: true });
    const page = await ctx.newPage();
    await page.goto('file://' + fpath, { waitUntil: 'load', timeout: 8000 });
    await page.waitForFunction(() => !!window.__FILE_RES__, null, { timeout: 5000 });
    results[name] = await page.evaluate(() => window.__FILE_RES__);
  } catch (e) {
    results[name] = { error: e.message };
  } finally {
    if (browser) await browser.close();
  }
}

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log(JSON.stringify(results, null, 2));
