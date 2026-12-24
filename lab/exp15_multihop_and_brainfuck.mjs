// exp15_multihop_and_brainfuck.mjs — Loop 13: True Linux Multi-Hop `#!` Language Hierarchy in Real Browsers!
// Proves BOTH a 4-hop `#!` stack AND a real Brainfuck interpreter post running inside hardened `r0_ref/shell.js`
// across Chrome 159, Firefox 159, AND WebKit 27.2:
//   * Slot 1 (4-Hop `#!` Chain):
//       Leaf Receipt (`#!cas:lunch-dsl`) -> `lunch-dsl` (`#!cas:shimu-dsl-kit`) -> `shimu-dsl-kit` (`#!cas:01_engine_v2`) -> `01_engine_v2` (`#!js`)
//       Leaf post is 3 plain human lines (`pizza 4500`, `juice 1200`, `salad 900`) — ZERO JS/Lisp/HTML!
//       Uses generative `T_RECORD` (`LunchRow`) + `(fields LunchRow)` auto-table + interactive `+1 Guest` button (`6600 / 2 = 3300` -> `/ 3 = 2200`)!
//   * Slot 2 (3-Hop Brainfuck Post — Self-Aware of the Charade):
//       Leaf Brainfuck (`#!cas:bf-interp`) -> `bf-interp` (`#!cas:01_engine_v2`) -> `01_engine_v2` (`#!js`)
//       Executes REAL Brainfuck (`++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.`) printing `Hello` + interactive click badge!
//   * Slot 3 (Hostile Infinite Brainfuck `+[]`):
//       Caught cleanly by `scratch_01_engine_v2.js` dual fuel (`E_FUEL_STEPS`), zero hang, zero impact on Slots 1 & 2!

import http from 'node:http';
import fs from 'node:fs';
import zlib from 'node:zlib';
import crypto from 'node:crypto';

const { chromium, firefox, webkit } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const shellJs = fs.readFileSync(new URL('./r0_ref/shell.js', import.meta.url).pathname);
const shellStr = shellJs.toString('utf8');
const evalLiteral = (name) => {
  const m = new RegExp(`const ${name} = (\`[\\s\\S]*?\\n\\}\\)\\(\\);\`);`).exec(shellStr);
  if (!m) throw new Error('Missing ' + name);
  return (0, eval)(m[1]);
};
const cspSha256 = (s) => 'sha256-' + crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('base64');
const WH_HASH = cspSha256(evalLiteral('WORKER_HOST_SCRIPT'));
const GUEST_HASH = cspSha256(evalLiteral('GUEST_SCRIPT'));

const sha = (u8) => crypto.createHash('sha256').update(u8).digest('hex');
const casStore = new Map();
function putCas(rawStrOrBuf) {
  const buf = Buffer.isBuffer(rawStrOrBuf) ? rawStrOrBuf : Buffer.from(rawStrOrBuf, 'utf8');
  const h = sha(buf);
  casStore.set(h, buf);
  return h;
}

// Ring 1: Canonical hardened `scratch_01_engine_v2.js` (`#!js`)
const engineSha = putCas(Buffer.concat([
  Buffer.from('#!js\n'),
  fs.readFileSync(new URL('./scratch_01_engine_v2.js', import.meta.url).pathname),
]));

// Ring 3: `shimu-dsl-kit` (`#!cas:<engineSha>`) — Provides generative schema & table reflection + evaluates next `#!` frame in `(sys/tail-json)`!
const dslKitSha = putCas(`#!cas:${engineSha} ; shimu-dsl-kit
(defmacro dsl/defrow (name field-defs)
  (let ((specs (list/map (fn (fd) (list #\`map "name" (to-str (first fd)) "type" (to-str (nth fd 1)))) field-defs)))
    #\`(def ,name (record/define ,(to-str name) (list ,@specs)))))

(defn dsl/auto-table (td rows)
  (let ((cols (list/map (fn (f) (get f "name")) (fields td))))
    (list "table" (map "class" "u-tbl")
      (list "thead" (list "tr" (list/map (fn (c) (list "th" c)) cols)))
      (list "tbody" (list/map (fn (r)
        (list "tr" (list/map (fn (c) (list "td" (to-str (get r c)))) cols))) rows)))))

;; Dispatch next frame in the multi-hop #! stack in one shared lexical scope!
(def *tail* (json/parse (sys/tail-json)))
(def *leaf-frames* (rest *tail*))
(eval (concat (list (quote do)) (parse (get (first *tail*) "text"))))
`);

// Ring 4A: `lunch-dsl` (`#!cas:<dslKitSha>`) — 20-line disposable neighborhood lunch receipt DSL!
const lunchDslSha = putCas(`#!cas:${dslKitSha} ; lunch-dsl
(dsl/defrow LunchRow ((dish str) (cents int)))

(let ((leaf-text (get (first *leaf-frames*) "text"))
      (st (if (= (sys/state-json) "null") (map "guests" 2) (json/parse (sys/state-json)))))
  (let ((guests (if (= (sys/event) "add_guest") (+ (get st "guests") 1) (get st "guests")))
        (raw-lines (list/filter (fn (l) (> (str/len (str/trim l)) 0)) (str/split leaf-text "\\n"))))
    (let ((rows (list/map (fn (ln)
            (let ((parts (str/split-ws ln)))
              (record/make LunchRow (map "dish" (nth parts 0 "") "cents" (to-int (nth parts 1 "0"))))))
            raw-lines)))
      (let ((tot (list/reduce (fn (a r) (+ a (get r "cents"))) 0 rows)))
        (json/encode (map
          "state" (map "guests" guests)
          "ui" (list "div" (map "class" "u-receipt")
                 (list "h3" "4-Hop Lunch DSL Receipt")
                 (dsl/auto-table LunchRow rows)
                 (list "p" (str "Total: " tot " | Guests: " guests " | Per Guest: " (/ tot guests)))
                 (list "button" (map "data-action" "add_guest") "+1 Guest"))))))))
`);

// Leaf Post A (ZERO Lisp, ZERO JS, ZERO HTML — pure human lines!)
const leafLunchSha = putCas(`#!cas:${lunchDslSha} ; friday-receipt
pizza 4500
juice 1200
salad 900
`);

// Ring 4B: `bf-interp` (`#!cas:<engineSha>`) — Real Brainfuck interpreter written in Shimu Lisp!
const bfInterpSha = putCas(`#!cas:${engineSha} ; brainfuck-interpreter
(defn run-bf (code)
  (let ((cs (str/to-bytes code))
        (n (str/len code)))
    ;; Precompute bracket jump map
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
             (list "h3" "3-Hop Brainfuck Post")
             (list "code" (str "BF stdout: " decoded " (runs=" runs ")"))
             (list "button" (map "data-action" "rerun") "Re-run BF"))))))
`);

// Leaf Post B: Real Brainfuck printing "Hi CES" (72='H', 105='i', 32=' ', 67='C', 69='E', 83='S')
const leafBfHelloSha = putCas(`#!cas:${bfInterpSha} ; bf-hi-ces
++++++++[>+++++++++<-]>.>++++++++++[>++++++++++<-]>+++++.>++++[>++++++++<-]>.>++++++++[>++++++++<-]>+++.++.++++++++++++++.
`);

// Leaf Post C: True infinite Brainfuck loop `+[]` (cell 0 = 1 forever!) -> halted cleanly by `E_FUEL_STEPS`!
const leafBfInfiniteSha = putCas(`#!cas:${bfInterpSha} ; bf-infinite-bomb
+[]
`);

let gwPort = 0;
const gwSrv = http.createServer((req, res) => {
  const host = `127.0.0.1:${gwPort}`;
  if (req.url === '/s/r0/v2/shell.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(shellJs); return;
  }
  if (req.url.startsWith('/c/')) {
    const blob = casStore.get(req.url.slice('/c/'.length));
    if (!blob) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'Access-Control-Allow-Origin': '*',
      'Content-Encoding': 'gzip',
    });
    res.end(zlib.gzipSync(blob, { level: 6 })); return;
  }
  if (req.url === '/@alice/blog/linux-hierarchy') {
    const manifest = {
      kernel: 'ces-kernel/2',
      gatewayBase: `http://${host}`,
      deps_closure: [engineSha, dslKitSha, lunchDslSha, leafLunchSha, bfInterpSha, leafBfHelloSha, leafBfInfiniteSha],
      slots: [
        { id: 'ces-slot-4hop-lunch', kind: 'island', stages: [{ kind: 'cas', sha: leafLunchSha }] },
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
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp, 'X-Content-Type-Options': 'nosniff' });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Linux Language Hierarchy</title>
<script type="application/json" id="ces-manifest">${JSON.stringify(manifest)}</script>
<script defer src="http://${host}/s/r0/v2/shell.js"></script>
</head><body>
<article>
  <h1>The Hierarchy of Languages</h1>
  <div id="ces-slot-4hop-lunch">Loading 4-hop Lunch DSL...</div>
  <div id="ces-slot-3hop-bf">Loading 3-hop Brainfuck...</div>
  <div id="ces-slot-bf-bomb">Loading Brainfuck Bomb...</div>
</article>
</body></html>`);
    return;
  }
  res.writeHead(404); res.end();
});

await new Promise((r) => gwSrv.listen(0, '127.0.0.1', r));
gwPort = gwSrv.address().port;

async function runEngine(name, launcher, opts = {}) {
  const browser = await launcher.launch(Object.assign({ headless: true }, opts));
  try {
    const page = await browser.newPage();
    await page.goto(`http://127.0.0.1:${gwPort}/@alice/blog/linux-hierarchy`, { waitUntil: 'load' });
    await page.waitForFunction(() => window.__KERNEL_V2__ && window.__KERNEL_V2__.ready, null, { timeout: 15000 });

    const beforeClick = await page.evaluate(() => ({
      lunchHtml: window.__KERNEL_V2__.getIslandState('ces-slot-4hop-lunch').html,
      bfHtml: window.__KERNEL_V2__.getIslandState('ces-slot-3hop-bf').html,
      bfState: window.__KERNEL_V2__.getIslandState('ces-slot-3hop-bf').state,
      bombDiag: window.__KERNEL_V2__.getIslandState('ces-slot-bf-bomb').lastDiag,
    }));

    // Click `+1 Guest` in the 4-hop Lunch DSL (`guests: 2 -> 3`, `Per Guest: 3300 -> 2200`)!
    await page.click('#ces-slot-4hop-lunch button[data-action="add_guest"]');
    await page.waitForFunction(() => window.__KERNEL_V2__.getIslandState('ces-slot-4hop-lunch').state?.guests === 3, null, { timeout: 5000 });
    const afterLunchClick = await page.evaluate(() => window.__KERNEL_V2__.getIslandState('ces-slot-4hop-lunch').html);

    // Click `Re-run BF` in the 3-hop Brainfuck post (`runs: 1 -> 2`)!
    await page.click('#ces-slot-3hop-bf button[data-action="rerun"]');
    await page.waitForFunction(() => window.__KERNEL_V2__.getIslandState('ces-slot-3hop-bf').state?.runs === 2, null, { timeout: 5000 });
    const afterBfClick = await page.evaluate(() => window.__KERNEL_V2__.getIslandState('ces-slot-3hop-bf').html);

    return {
      engine: name,
      pass: (
        beforeClick.lunchHtml.includes('Total: 6600 | Guests: 2 | Per Guest: 3300') &&
        beforeClick.lunchHtml.includes('<th>dish</th><th>cents</th>') &&
        afterLunchClick.includes('Total: 6600 | Guests: 3 | Per Guest: 2200') &&
        beforeClick.bfState?.decoded === 'Hi CES' &&
        beforeClick.bfHtml.includes('BF stdout: Hi CES (runs=1)') &&
        afterBfClick.includes('BF stdout: Hi CES (runs=2)') &&
        (beforeClick.bombDiag?.code === 'E_FUEL_STEPS' || beforeClick.bombDiag?.code === 'E_TIMEOUT_KILL')
      ),
      lunchInitOk: beforeClick.lunchHtml.includes('Total: 6600 | Guests: 2 | Per Guest: 3300') && beforeClick.lunchHtml.includes('<th>dish</th><th>cents</th>'),
      lunchAfterClick: afterLunchClick.includes('Total: 6600 | Guests: 3 | Per Guest: 2200'),
      bfDecoded: beforeClick.bfState?.decoded,
      bfRerunOk: afterBfClick.includes('BF stdout: Hi CES (runs=2)'),
      bfInfiniteBombCode: beforeClick.bombDiag?.code,
      bfInfiniteBombDetail: beforeClick.bombDiag?.detail,
    };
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
  console.log(JSON.stringify({ allPassed, results }, null, 2));
  if (!allPassed) process.exit(1);
} finally {
  gwSrv.close();
}
