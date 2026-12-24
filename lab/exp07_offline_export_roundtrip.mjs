// exp07_offline_export_roundtrip.mjs
// Empirical Proof of EXECUTABLE-DOCUMENT.md ("The 30-Second Demonstration") in Chrome 159 OFFLINE:
//   1. Bundles: pre-rendered static HTML fallback (readable even with JS off / WhatsApp QuickLook)
//      + tiny self-inflating bootstrapper + ONE joint gzip-9 Base64 CAS closure containing:
//        - REAL src/web/01_engine.js (225 KB raw!)
//        - Interactive Lunch Counteroffer Ring-3 Shimu cell
//        - Mini self-bootstrapping Editor cell
//   2. Measures EXACT single-file .html byte size!
//   3. Opens lunch_v1.html via file:// in Chrome 159 with network OFFLINE (offline: true):
//      - Verifies static fallback exists in raw HTML
//      - Verifies interactive Lunch Counteroffer hydrates offline from gzip+Base64 CAS closure
//      - Clicks "Edit" -> boots bundled editor offline -> changes delivery fee 2400 -> 2200
//      - Generates lunch_v2.html (independent second copy!)
//   4. Opens lunch_v2.html offline in a fresh Chrome tab -> verifies delivery fee is now 2200
//      (total drops from $222.00 to $220.00 -> equal split $20.00 -> ALL 11 EAT under equal split!)
//      AND lunch_v2.html STILL carries its own working Edit + Save controls!

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';

const { chromium } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const realShimuSrc = fs.readFileSync('../shimu/src/web/01_engine.js', 'utf8');
const sha256 = (s) => crypto.createHash('sha256').update(String(s), 'utf8').digest('hex');

const lunchCellSrc = `; Ring-3 Shimu Lunch Counteroffer Cell (runs identically online on CES & offline in file://!)
(def lines (list/filter (fn (s) (> (str/len (str/trim s)) 0)) (str/split DATA "\\n")))
(def meal 0)
(def delivery 0)
(def budgets (list))
(for (ln lines)
  (let ((ps (str/split-ws (str/trim ln))))
    (cond
      ((= (first ps) "meal") (set! meal (to-int (nth ps 1))))
      ((= (first ps) "delivery") (set! delivery (to-int (nth ps 1))))
      ((= (first ps) "budget") (set! budgets (push budgets (to-int (nth ps 2))))))))
(def n (len budgets))
(def total (+ (* n meal) delivery))
(def eq-share (/ (+ total (- n 1)) n))
(def dropped (len (list/filter (fn (b) (< b eq-share)) budgets)))
(json/encode (map "n" n "meal" meal "delivery" delivery "total" total "eq_share" eq-share "dropped" dropped))
`;

const initialData = `meal 1800
delivery 2400
budget ana 2500
budget bob 2500
budget carol 2500
budget dan 2500
budget eve 2500
budget frank 2500
budget grace 2500
budget heidi 2000
budget ivan 2000
budget judy 2000
budget karl 2000`;

function buildStandaloneHtml({ shimuSrc, appSrc, dataText }) {
  const bundleObj = {
    cas: {
      shimu: { sha: sha256(shimuSrc), src: shimuSrc },
      app: { sha: sha256(appSrc), src: appSrc },
    },
    data: dataText,
  };
  const jsonBytes = Buffer.from(JSON.stringify(bundleObj), 'utf8');
  const gzB64 = zlib.gzipSync(jsonBytes, { level: 9 }).toString('base64');

  // Pre-rendered calm static fallback HTML (readable even in JS-disabled WhatsApp QuickLook!)
  const staticFallback = `<div id="static-fallback">
    <h1>Friday Lunch Counteroffer</h1>
    <p>Static preview (open in browser to calculate live, edit rules, or save an independent copy).</p>
    <pre>${dataText.replace(/&/g,'&amp;').replace(/</g,'&lt;')}</pre>
  </div>`;

  return `<!doctype html><html><head><meta charset="utf-8"><title>Friday Lunch — Independent Shimu Document</title>
<style>body{font-family:Georgia,serif;max-width:40rem;margin:2rem auto;padding:0 1rem;background:#faf7f0;color:#1d1b18}
.card{border:1px solid #d5cfc2;border-radius:10px;padding:16px;background:#fff}
textarea{width:100%;height:180px;font:13px ui-monospace,monospace}
button{margin-right:8px;padding:6px 12px;border-radius:6px;border:1px solid #1d1b18;background:#1d1b18;color:#fff;cursor:pointer}</style>
</head><body>
${staticFallback}
<div id="live-root" hidden></div>
<script type="text/plain" id="shimu-bundle-gz">${gzB64}</script>
<script>
(async () => {
  "use strict";
  const b64 = document.getElementById('shimu-bundle-gz').textContent.trim();
  const bin = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
  const ds = new DecompressionStream('gzip');
  const outP = new Response(ds.readable).arrayBuffer();
  const w = ds.writable.getWriter();
  await w.write(bin);
  await w.close();
  const bundle = JSON.parse(new TextDecoder().decode(await outP));

  // Boot real 01_engine.js offline!
  const scope = {};
  (new Function('globalThis', bundle.cas.shimu.src))(scope);
  const Shimu = scope.Shimu;

  let curData = bundle.data;
  let editMode = false;
  let lastExportedHtml = null;

  const fallbackEl = document.getElementById('static-fallback');
  const root = document.getElementById('live-root');
  fallbackEl.hidden = true;
  root.hidden = false;

  function evalLunch(txt) {
    const vm = Shimu.createVM({ runtimeName: 'offline-shimu', allow: [] });
    const pre = '(def DATA (json/parse ' + JSON.stringify(JSON.stringify(txt)) + '))\\n';
    const v = vm.run(pre + bundle.cas.app.src, false);
    return JSON.parse(vm.valToStr(v, false));
  }

  async function exportIndependentHtml(nextData) {
    const nextBundle = { cas: bundle.cas, data: nextData };
    const cs = new CompressionStream('gzip');
    const outP2 = new Response(cs.readable).arrayBuffer();
    const w2 = cs.writable.getWriter();
    await w2.write(new TextEncoder().encode(JSON.stringify(nextBundle)));
    await w2.close();
    const gzBytes = new Uint8Array(await outP2);
    let binStr = '';
    for (let i = 0; i < gzBytes.length; i += 8192) {
      binStr += String.fromCharCode(...gzBytes.subarray(i, i + 8192));
    }
    const nextB64 = btoa(binStr);
    // Re-serialize this entire document carrying the exact same runtime + editor + updated data!
    const clone = document.documentElement.cloneNode(true);
    clone.querySelector('#live-root').textContent = '';
    clone.querySelector('#live-root').hidden = true;
    clone.querySelector('#static-fallback').hidden = false;
    clone.querySelector('#static-fallback pre').textContent = nextData;
    clone.querySelector('#shimu-bundle-gz').textContent = nextB64;
    return '<!doctype html>' + clone.outerHTML;
  }

  function render() {
    const res = evalLunch(curData);
    root.textContent = '';
    const card = document.createElement('div');
    card.className = 'card';
    const h = document.createElement('h2');
    h.textContent = 'Friday Lunch — $' + (res.total / 100).toFixed(2) + ' (' + res.n + ' neighbors)';
    const p = document.createElement('p');
    p.id = 'summary';
    p.textContent = res.dropped === 0
      ? ('Equal share $' + (res.eq_share / 100).toFixed(2) + ' -> ALL ' + res.n + ' EAT!')
      : ('Equal share $' + (res.eq_share / 100).toFixed(2) + ' -> ' + res.dropped + ' excluded under equal split.');
    card.append(h, p);

    if (editMode) {
      const ta = document.createElement('textarea');
      ta.id = 'ed-ta';
      ta.value = curData;
      const saveBtn = document.createElement('button');
      saveBtn.id = 'btn-save-copy';
      saveBtn.textContent = 'Save Independent Copy';
      saveBtn.onclick = async () => {
        curData = ta.value;
        lastExportedHtml = await exportIndependentHtml(curData);
        editMode = false;
        render();
      };
      card.append(ta, saveBtn);
    } else {
      const edBtn = document.createElement('button');
      edBtn.id = 'btn-edit';
      edBtn.textContent = 'Edit Rules';
      edBtn.onclick = () => { editMode = true; render(); };
      card.append(edBtn);
    }
    root.appendChild(card);
    window.__OFFLINE_STATE__ = { res, editMode, hasExport: !!lastExportedHtml, getExport: () => lastExportedHtml };
  }
  render();
})();
</script></body></html>`;
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shimu-offline-'));
const v1Path = path.join(tmpDir, 'lunch_v1.html');
const v2Path = path.join(tmpDir, 'lunch_v2.html');

const htmlV1 = buildStandaloneHtml({ shimuSrc: realShimuSrc, appSrc: lunchCellSrc, dataText: initialData });
fs.writeFileSync(v1Path, htmlV1, 'utf8');

const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', headless: true });
try {
  const ctx = await browser.newContext({ offline: true });
  const page1 = await ctx.newPage();
  await page1.goto('file://' + v1Path, { waitUntil: 'load' });
  await page1.waitForFunction(() => !!window.__OFFLINE_STATE__, null, { timeout: 5000 });
  const st1 = await page1.evaluate(() => ({ summary: document.getElementById('summary').textContent, res: window.__OFFLINE_STATE__.res }));

  // Recipient clicks Edit, negotiates delivery fee from 2400 -> 2200, and saves independent copy v2!
  await page1.locator('#btn-edit').click();
  await page1.locator('#ed-ta').fill(initialData.replace('delivery 2400', 'delivery 2200'));
  await page1.locator('#btn-save-copy').click();
  await page1.waitForFunction(() => window.__OFFLINE_STATE__.hasExport === true, null, { timeout: 5000 });
  const htmlV2 = await page1.evaluate(() => window.__OFFLINE_STATE__.getExport());
  fs.writeFileSync(v2Path, htmlV2, 'utf8');

  // Person #3 opens lunch_v2.html completely offline in a brand-new tab!
  const page2 = await ctx.newPage();
  await page2.goto('file://' + v2Path, { waitUntil: 'load' });
  await page2.waitForFunction(() => !!window.__OFFLINE_STATE__, null, { timeout: 5000 });
  const st2 = await page2.evaluate(() => ({
    summary: document.getElementById('summary').textContent,
    res: window.__OFFLINE_STATE__.res,
    stillHasEditButton: !!document.getElementById('btn-edit'),
  }));

  console.log(JSON.stringify({
    v1_file_bytes: Buffer.byteLength(htmlV1, 'utf8'),
    v2_file_bytes: Buffer.byteLength(htmlV2, 'utf8'),
    v1_has_static_noscript_fallback: htmlV1.includes('id="static-fallback"') && htmlV1.includes('delivery 2400'),
    v2_has_updated_static_fallback: htmlV2.includes('delivery 2200'),
    person1_offline_view: st1,
    person3_offline_v2_view: st2,
  }, null, 2));
} finally {
  await browser.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
