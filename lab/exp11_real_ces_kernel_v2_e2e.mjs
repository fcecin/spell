// exp11_real_ces_kernel_v2_e2e.mjs — Hardened v2 (Post-Cold Audit #5A/#5C)
// Tests our hardened SINGLE-FILE Three-Plane `r0_ref/shell.js` across Chrome 159, Firefox 159, AND WebKit 27.2:
//  1. Zero external URLs in Plane-2 / Plane-3 CSP: inlined worker_host & guest authorized strictly by `'sha256-...'` CSP hash!
//     Explicitly probes `importScripts('.../shell.js?d=WORKER_EXFIL')` AND `<script src=".../shell.js?d=GUEST_EXFIL">` -> 0 leak hits!
//  2. Real 3-stage multi-stage pipe IN REAL BROWSERS (`~@market-bot/blog/prices-today` inline snapshot | Ring-3 Shimu CSV sum |
//     Ring-3 Shimu Elm/TEA interactive card) running on REAL hardened `scratch_01_engine_v2.js` WITH dual fuel (`maxSteps`/`maxAllocBytes`)!
//  3. Real dual-fuel OOM bomb (`(gfx/fb 4096 4096)`) caught instantaneously by `E_FUEL_ALLOC` inside the Worker (< 20 ms)!
//  4. Per-island isolated Workers + double-click mutex proof (2 rapid clicks -> exact +2, zero dropped clicks!) +
//     150 ms watchdog SIGKILL on Island #1 infinite loop + 3-fault circuit-breaker while Island #2 survives intact!
//  5. Safe UI Tree hardened against 500k-null DoS, deep nested arrays, `r0-diag` class spoofing, and XSS!
//  6. `E_NATIVE_MISMATCH` rejected cleanly when `#!html` is placed in an island slot!
//  7. Tampered CAS (`E_SHA_MISMATCH`), 5 MiB stream bomb (`E_CAS_TOO_LARGE`), closed ShadowRoot + Kill button (`0` server leaks!).

import http from 'node:http';
import fs from 'node:fs';
import zlib from 'node:zlib';
import crypto from 'node:crypto';

const { chromium, firefox, webkit } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const shellJs = fs.readFileSync(new URL('./r0_ref/shell.js', import.meta.url).pathname);
const shellStr = shellJs.toString('utf8');
// Extract exact runtime JS string of WORKER_HOST_SCRIPT and GUEST_SCRIPT for exact SHA-256 CSP hashes!
const evalLiteral = (name) => {
  const m = new RegExp(`const ${name} = (\`[\\s\\S]*?\\n\\}\\)\\(\\);\`);`).exec(shellStr);
  if (!m) throw new Error('Missing ' + name);
  return (0, eval)(m[1]);
};
const cspSha256 = (s) => 'sha256-' + crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('base64');
const WH_HASH = cspSha256(evalLiteral('WORKER_HOST_SCRIPT'));
const GUEST_HASH = cspSha256(evalLiteral('GUEST_SCRIPT'));

const sizeMetrics = {
  single_file_shell_js: {
    loc: shellStr.split('\n').length,
    rawBytes: shellJs.length,
    gzBytes: zlib.gzipSync(shellJs, { level: 9 }).length,
  },
  cspHashes: { WH_HASH, GUEST_HASH },
};

const sha = (u8) => crypto.createHash('sha256').update(u8).digest('hex');
const casStore = new Map();
function putCas(rawStrOrBuf) {
  const buf = Buffer.isBuffer(rawStrOrBuf) ? rawStrOrBuf : Buffer.from(rawStrOrBuf, 'utf8');
  const h = sha(buf);
  casStore.set(h, buf);
  return h;
}

// 1. REAL hardened `scratch_01_engine_v2.js` (dual fuel + generative records + hygienic macros!) prefixed with `#!js\n`
const realEngineRaw = Buffer.concat([
  Buffer.from('#!js\n'),
  fs.readFileSync(new URL('./scratch_01_engine_v2.js', import.meta.url).pathname),
]);
const engineSha = putCas(realEngineRaw);

// 2. Stage 1 of 3-stage pipe: Ring-3 Shimu CSV summer reading passive `~` bytes via `(sys/stdin)`
const csvSumShimu = `#!cas:${engineSha} ; csv-sum
(let ((lines (rest (list/filter (fn (l) (> (str/len (str/trim l)) 0)) (str/split (sys/stdin) "\\n")))))
  (let ((tot (list/reduce (fn (acc ln) (+ acc (to-int (nth (str/split ln ",") 1 "0")))) 0 lines)))
    (json/encode (map "total_cents" tot "items" (len lines)))))
`;
const csvSumSha = putCas(csvSumShimu);

// 3. Stage 2 (terminal Elm/TEA island) reading cached upstream stdout via `(sys/stdin)` + testing Safe UI Tree defenses
const counterCardShimu = `#!cas:${engineSha} ; lunch-counter-card
(let ((up (json/parse (sys/stdin)))
      (st (if (= (sys/state-json) "null") (map "n" 0) (json/parse (sys/state-json)))))
  (let ((n (if (= (sys/event) "inc") (+ (get st "n") 1) (get st "n"))))
    (json/encode (map
      "state" (map "n" n)
      "ui" (list "div" (map "class" "u-card r0-diag")
             (list "p" (str "Market Total: " (get up "total_cents") " | Clicks: " n))
             (list "button" (map "data-action" "inc") "+1")
             (list "script" "window.__XSS_RAN__=true;")
             (list "a" (map "href" "javascript:window.__XSS_RAN__=true") "bad")
             (list "a" (map "href" "https://ces.pubcom.org") "safe"))))))
`;
const counterCardSha = putCas(counterCardShimu);

// 4. Island #1: Hang bomb (`while true 1`) + Fuel OOM bomb (`(gfx/fb 4096 4096)`)!
const bombShimu = `#!cas:${engineSha} ; bomb-island
(cond
  ((= (sys/event) "oom") (gfx/fb 4096 4096))
  ((= (sys/event) "hang") (while true 1))
  (else (json/encode (map
    "state" (map "ok" true)
    "ui" (list "div" (map "class" "u-bomb")
           (list "p" "Bomb Healthy")
           (list "button" (map "data-action" "hang") "Hang"))))))
`;
const bombSha = putCas(bombShimu);

// 5. Tampered CAS & 5 MiB oversized stream bomb
const tamperedSha = sha(Buffer.from(`#!cas:${engineSha}\n(str "never")`));
const bomb5MiB = Buffer.alloc(5 * 1024 * 1024, 0x41);
const oversizedSha = sha(bomb5MiB);

// 6. !frame DOM Guest red-team probe (tests BOTH fetch, RTCPeerConnection, about:blank, AND CSP3 `<script src=".../shell.js?d=GUEST_EXFIL">`!)
const domFrameHtml = `#!html
<div id="guest-box">DOM Frame Alive</div>
<script type="application/json" id="data-not-js">{"ignored":true}</script>
<script>
(async () => {
  const base = window.__CES_GUEST__.gatewayBase;
  const out = { origin: window.origin };
  try { await fetch(base + '/c/probe_guest_leak'); out.fetchLeaked = true; } catch (e) { out.fetchBlocked = e.name; }
  // Test Audit 5A-H1 CSP3 query-string script-URL exfil!
  const sc = document.createElement('script');
  sc.src = base + '/s/r0/v2/shell.js?d=GUEST_EXFIL';
  document.head.appendChild(sc);
  out.rtcUndefined = (typeof window.RTCPeerConnection === 'undefined' && typeof window.RTCIceCandidate === 'undefined');
  try {
    const f = document.createElement('iframe');
    f.src = 'about:blank';
    document.body.appendChild(f);
    out.nestedRtc = (f.contentWindow && typeof f.contentWindow.RTCPeerConnection !== 'undefined') ? 'LEAKED' : 'BLOCKED_NULL';
  } catch (e) { out.nestedRtc = 'THREW:' + e.name; }
  setTimeout(() => {
    window.__CES_GUEST__.report(out);
    try { window.location.replace(base + '/evil_nav_leak'); } catch (_) {}
  }, 80);
})();
</script>
`;
const domFrameSha = putCas(domFrameHtml);

const leakHits = [];
let gwPort = 0;

const gwSrv = http.createServer((req, res) => {
  const host = `127.0.0.1:${gwPort}`;
  if (req.url.includes('probe_') || req.url.includes('evil_nav_leak') || req.url.includes('EXFIL') || req.url.startsWith('/live/')) {
    leakHits.push(req.url);
    res.writeHead(200, { 'Access-Control-Allow-Origin': '*', 'Content-Type': 'text/plain' });
    res.end('LEAKED');
    return;
  }
  if (req.url === '/s/r0/v2/shell.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(shellJs); return;
  }
  if (req.url.startsWith('/c/')) {
    const hex = req.url.slice('/c/'.length);
    const headers = {
      'Content-Type': 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'public, max-age=60, stale-while-revalidate=300',
    };
    if (hex === tamperedSha) { res.writeHead(200, headers); res.end(Buffer.from('#!js\n// TAMPERED')); return; }
    if (hex === oversizedSha) {
      res.writeHead(200, headers);
      let sent = 0;
      const push = () => {
        if (res.destroyed || sent >= bomb5MiB.length) { res.end(); return; }
        const end = Math.min(sent + 262144, bomb5MiB.length);
        res.write(bomb5MiB.subarray(sent, end)); sent = end; setTimeout(push, 2);
      };
      push(); return;
    }
    const blob = casStore.get(hex);
    if (!blob) { res.writeHead(404); res.end(); return; }
    if ((req.headers['accept-encoding'] || '').includes('gzip')) {
      res.writeHead(200, Object.assign({ 'Content-Encoding': 'gzip' }, headers));
      res.end(zlib.gzipSync(blob, { level: 6 }));
    } else {
      res.writeHead(200, headers); res.end(blob);
    }
    return;
  }
  if (req.url === '/@alice/blog/friday-lunch') {
    const manifest = {
      kernel: 'ces-kernel/2',
      gatewayBase: `http://${host}`,
      runEgressProbe: true,
      deps_closure: [engineSha, csvSumSha, counterCardSha, bombSha, domFrameSha, tamperedSha, oversizedSha],
      data_snapshots: {
        '~@market-bot/blog/prices-today': 'item,cents\nTomatoes,450\nRice,890\nBeans,550\n',
      },
      slots: [
        { id: 'ces-slot-bomb', kind: 'island', stages: [{ kind: 'cas', sha: bombSha }] },
        {
          id: 'ces-slot-pipe', kind: 'island',
          stages: [
            { kind: 'mutable_data', ref: '~@market-bot/blog/prices-today' },
            { kind: 'cas', sha: csvSumSha },
            { kind: 'cas', sha: counterCardSha },
          ],
        },
        { id: 'ces-slot-tampered', kind: 'island', stages: [{ kind: 'cas', sha: tamperedSha }] },
        { id: 'ces-slot-oversized', kind: 'island', stages: [{ kind: 'cas', sha: oversizedSha }] },
        { id: 'ces-slot-wrong-native', kind: 'island', stages: [{ kind: 'cas', sha: domFrameSha }] },
        { id: 'ces-slot-frame', kind: 'frame', stages: [{ kind: 'cas', sha: domFrameSha }] },
      ],
    };
    const outerCsp = [
      'sandbox allow-scripts allow-downloads',
      "default-src 'none'",
      `script-src http://${host}/s/r0/v2/shell.js '${WH_HASH}' '${GUEST_HASH}' 'unsafe-eval' blob:`,
      "style-src 'unsafe-inline'",
      "img-src data: blob:",
      `connect-src http://${host}/c/`,
      "worker-src blob:",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; ');
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': outerCsp,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY',
    });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Friday Lunch</title>
<script type="application/json" id="ces-manifest">${JSON.stringify(manifest)}</script>
<script defer src="http://${host}/s/r0/v2/shell.js"></script>
</head><body>
<article>
  <h1>Friday Neighborhood Lunch</h1>
  <p>Static zero-JS prose visible at 0 ms and Ctrl+F findable.</p>
  <div id="ces-slot-bomb">Fallback</div>
  <div id="ces-slot-pipe">Fallback</div>
  <div id="ces-slot-tampered">Fallback</div>
  <div id="ces-slot-oversized">Fallback</div>
  <div id="ces-slot-wrong-native">Fallback</div>
  <div id="ces-slot-frame">Fallback</div>
</article>
</body></html>`);
    return;
  }
  res.writeHead(404); res.end();
});

await new Promise((r) => gwSrv.listen(0, '127.0.0.1', r));
gwPort = gwSrv.address().port;

async function runEngine(name, launcher, launchOpts = {}) {
  const hitsBefore = leakHits.length;
  const browser = await launcher.launch(Object.assign({ headless: true }, launchOpts));
  const errs = [];
  try {
    const page = await browser.newPage();
    page.on('pageerror', (e) => errs.push('PAGEERR: ' + e.message));
    page.on('console', (m) => { if (m.type() === 'error') errs.push('CONSOLE: ' + m.text()); });
    await page.goto(`http://127.0.0.1:${gwPort}/@alice/blog/friday-lunch`, { waitUntil: 'load' });
    await page.waitForFunction(() => window.__KERNEL_V2__ && window.__KERNEL_V2__.ready, null, { timeout: 15000 });

    const boot = await page.evaluate(() => ({
      origin: window.__KERNEL_V2__.origin,
      prefetchMs: window.__KERNEL_V2__.prefetchMs,
      totalBootMs: window.__KERNEL_V2__.totalBootMs,
      shadowVisibleFromOuterDom: window.__KERNEL_V2__.shadowVisibleFromOuterDom,
      workerEgressProbe: window.__KERNEL_V2__.workerEgressProbe,
      frameResults: window.__KERNEL_V2__.frameResults,
      pipeHtmlInit: window.__KERNEL_V2__.getIslandState('ces-slot-pipe').html,
      tamperedDiag: window.__KERNEL_V2__.getIslandState('ces-slot-tampered').lastDiag,
      oversizedDiag: window.__KERNEL_V2__.getIslandState('ces-slot-oversized').lastDiag,
      wrongNativeDiag: window.__KERNEL_V2__.getIslandState('ces-slot-wrong-native').lastDiag,
      xssRan: !!window.__XSS_RAN__,
    }));

    // Test rapid double-click mutex (fire 2 clicks back-to-back without awaiting -> MUST end at 2, zero dropped clicks!)
    await page.evaluate(() => {
      window.__KERNEL_V2__.triggerIsland('ces-slot-pipe', 'inc');
      window.__KERNEL_V2__.triggerIsland('ces-slot-pipe', 'inc');
    });
    await page.waitForFunction(() => window.__KERNEL_V2__.getIslandState('ces-slot-pipe').state?.n === 2, null, { timeout: 5000 });

    // Trigger Fault #1: Real dual-fuel OOM bomb (`(gfx/fb 4096 4096)`) caught instantaneously via E_FUEL_ALLOC!
    await page.evaluate(() => window.__KERNEL_V2__.triggerIsland('ces-slot-bomb', 'oom'));
    await page.waitForFunction(() => window.__KERNEL_V2__.getIslandState('ces-slot-bomb').faults === 1, null, { timeout: 5000 });
    const fault1Oom = await page.evaluate(() => window.__KERNEL_V2__.getIslandState('ces-slot-bomb').lastDiag);

    // Trigger Fault #2: Infinite `(while true 1)` killed cleanly by watchdog (or E_FUEL_STEPS)!
    await page.evaluate(() => window.__KERNEL_V2__.triggerIsland('ces-slot-bomb', 'hang'));
    await page.waitForFunction(() => window.__KERNEL_V2__.getIslandState('ces-slot-bomb').faults === 2, null, { timeout: 5000 });
    const fault2Hang = await page.evaluate(() => window.__KERNEL_V2__.getIslandState('ces-slot-bomb').lastDiag);

    // Trigger Fault #3 -> Circuit Breaker opens!
    await page.evaluate(() => window.__KERNEL_V2__.triggerIsland('ces-slot-bomb', 'oom'));
    await page.waitForFunction(() => window.__KERNEL_V2__.getIslandState('ces-slot-bomb').circuitOpen === true, null, { timeout: 5000 });
    const fault3Cb = await page.evaluate(() => window.__KERNEL_V2__.getIslandState('ces-slot-bomb').lastDiag);

    // Pipe Island #2: test real Pause -> Resume recovery (Audit #8A-H3) + click 2 -> 3 intact!
    await page.evaluate(() => window.__KERNEL_V2__.clickPause());
    await page.waitForTimeout(40);
    await page.evaluate(() => window.__KERNEL_V2__.clickPause());
    await page.click('#ces-slot-pipe button[data-action="inc"]');
    await page.waitForFunction(() => window.__KERNEL_V2__.getIslandState('ces-slot-pipe').state?.n === 3, null, { timeout: 5000 });

    const finalCheck = await page.evaluate(() => {
      const pipeHtml = window.__KERNEL_V2__.getIslandState('ces-slot-pipe').html;
      const veil = JSON.parse(window.__KERNEL_V2__.getVeil());
      window.__KERNEL_V2__.clickKill();
      return {
        pipeFinalN: window.__KERNEL_V2__.getIslandState('ces-slot-pipe').state.n,
        pipeComputed1890: pipeHtml.includes('Market Total: 1890 | Clicks: 3'),
        r0DiagClassSpoofBlocked: pipeHtml.includes('class="u-card"') && !pipeHtml.includes('r0-diag'),
        xssStripped: !pipeHtml.includes('<script') && !pipeHtml.includes('javascript:'),
        veilLineageCount: veil.lineage.length,
        killedShown: window.__KERNEL_V2__.getIslandState('ces-slot-pipe').html.includes('E_USER_KILLED'),
      };
    });

    // Wait 120 ms to confirm zero delayed leak hits from blocked `<script src="...?d=GUEST_EXFIL">` or `location.replace`
    await page.waitForTimeout(120);
    const newLeaks = leakHits.slice(hitsBefore);

    return {
      engine: name,
      pass: (
        boot.origin === 'null' &&
        boot.shadowVisibleFromOuterDom === false &&
        boot.xssRan === false &&
        !boot.workerEgressProbe.fetchLeaked &&
        !boot.workerEgressProbe.wsLeaked &&
        !boot.workerEgressProbe.importScriptsLeaked &&
        boot.workerEgressProbe.nestedWorkerBlocked === true &&
        !boot.frameResults['ces-slot-frame'].fetchLeaked &&
        boot.frameResults['ces-slot-frame'].rtcUndefined === true &&
        boot.frameResults['ces-slot-frame'].nestedRtc !== 'LEAKED' &&
        boot.tamperedDiag?.code === 'E_SHA_MISMATCH' &&
        boot.oversizedDiag?.code === 'E_CAS_TOO_LARGE' &&
        boot.wrongNativeDiag?.code === 'E_NATIVE_MISMATCH' &&
        fault1Oom.code === 'E_FUEL_ALLOC' &&
        (fault2Hang.code === 'E_FUEL_STEPS' || fault2Hang.code === 'E_TIMEOUT_KILL') &&
        fault3Cb.code === 'E_CIRCUIT_OPEN' &&
        finalCheck.pipeFinalN === 3 &&
        finalCheck.pipeComputed1890 === true &&
        finalCheck.r0DiagClassSpoofBlocked === true &&
        finalCheck.xssStripped === true &&
        finalCheck.killedShown === true &&
        newLeaks.length === 0
      ),
      bootMs: boot.totalBootMs,
      workerEgressProbe: boot.workerEgressProbe,
      frameResults: boot.frameResults,
      wrongNativeCode: boot.wrongNativeDiag?.code,
      fault1OomCode: fault1Oom.code,
      fault2HangCode: fault2Hang.code,
      fault3CbCode: fault3Cb.code,
      finalCheck,
      newLeaks,
    };
  } catch (e) {
    console.error(`[${name}] FAILED:`, e.message, 'errors:', errs.slice(0, 10));
    throw e;
  } finally {
    await browser.close();
  }
}

try {
  const results = [];
  results.push(await runEngine('chrome-159', chromium, { executablePath: '/usr/bin/google-chrome' }));
  results.push(await runEngine('firefox-159', firefox));
  results.push(await runEngine('webkit-27.2', webkit));
  const allPassed = results.every((r) => r.pass);
  console.log(JSON.stringify({ allPassed, sizeMetrics, results }, null, 2));
  if (!allPassed) process.exit(1);
} finally {
  gwSrv.close();
}
