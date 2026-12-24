// exp14_ai_resident_and_cli_inspect.mjs
// Loop 10 — AI Resident ("Programs with Pages" + Conway's Life) + 3-AM CLI Inspection Toolkit Proof
// Uses REAL patched `scratch_01_engine_v2.js` (generative T_RECORD_TYPE + hygienic #` macros + dual fuel)!
// Tests:
//  1. AI Resident #1 (@market-bot) publishes a mutable passive CSV data cell containing live prices
//     AND a hostile prompt/code-injection row (`#!js\n...` and `(def hacked true)`).
//  2. AI Resident #2 (@wizard-calc) seals an immutable Ring-3 Shimu CAS spell (`LineItem` generative
//     record + generic reflective table builder counting fields via `(fields LineItem)`).
//  3. Human author (@alice) pipes `~@market-bot/blog/market-prices | sheet-calc`:
//     - Smuggled code in mutable CSV NEVER executes (`hacked=false`, `jsRan=false`)
//     - Reactive live update when @market-bot updates Tomato price `450 -> 390` (`1890 -> 1830` cents)
//       with ZERO edits to @alice's post!
//  4. All 5 3-AM CLI inspection verbs (`cas verify`, `cell trace`, `pin audit`, `html unpack`, `export --plain-md`).

import fs from 'node:fs';
import vm from 'node:vm';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const engineSrc = fs.readFileSync(new URL('./scratch_01_engine_v2.js', import.meta.url).pathname, 'utf8');
const ctx = vm.createContext({ TextEncoder, TextDecoder, console, BigInt, Uint8Array, Int32Array, Uint32Array, DataView, ArrayBuffer, Map, Set, Math, Date, JSON, Error, RegExp, Object, Array, String, Number, Boolean, Promise, performance });
vm.runInContext(engineSrc, ctx);
const Shimu = ctx.Shimu;

const sha256 = (s) => crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');

// ---- Simulated CES CAS + Mutable Personal Namespace ----
const casStore = new Map();
const mutableCells = new Map();
const genesisPetnames = new Map();

function casPut(rawText, petname) {
  const h = sha256(rawText);
  casStore.set(h, rawText);
  if (petname) genesisPetnames.set(h, petname);
  return h;
}

const ENGINE_SHA = casPut('#!js\n// canonical 01_engine.js v2', 'shimu v0.2-lab');
const BLOGGERISH_SHA = casPut(`#!cas:${ENGINE_SHA} ; bloggerish\n(def shell true)\n`, 'bloggerish v2');

// ---- 1. AI Resident #2 (@wizard-calc) seals an immutable reflective Shimu spreadsheet spell ----
const SHEET_CALC_SRC = `#!cas:${ENGINE_SHA} ; sheet-calc
(def LineItem (record/define "LineItem" (list
  (map "name" "item"  "type" "str")
  (map "name" "cents" "type" "int")
  (map "name" "unit"  "type" "str"))))

;; Reflective table header derived directly from (fields LineItem) — zero manual column lists!
(defn render-table (rows)
  (let ((col-names (list/map (fn (f) (get f "name")) (fields LineItem)))
        (total (list/reduce (fn (acc r) (+ acc (get r "cents"))) 0 rows)))
    (list "div" (map "class" "sheet-card")
      (list "p" (str "Columns (" (len col-names) "): " (str/join ", " col-names)))
      (list "table"
        (list "thead" (list "tr" (list/map (fn (c) (list "th" c)) col-names)))
        (list "tbody" (list/map (fn (r)
          (list "tr" (list/map (fn (c) (list "td" (to-str (get r c)))) col-names))) rows)))
      (list "strong" (str "Total cents: " total)))))

;; Parse passive CSV bytes from *stdin* (never evals cell text!)
(let ((lines (list/filter (fn (l) (> (str/len (str/trim l)) 0)) (str/split *stdin* "\\n"))))
  (let ((data-lines (rest lines)))
    (let ((items (list/map (fn (ln)
            (let ((parts (str/split ln ",")))
              (record/make LineItem (map
                "item"  (nth parts 0 "")
                "cents" (to-int (nth parts 1 "0"))
                "unit"  (nth parts 2 "ea")))))
            data-lines)))
      (json/encode (map
        "row_count" (len items)
        "col_count" (len (fields LineItem))
        "total_cents" (list/reduce (fn (a r) (+ a (get r "cents"))) 0 items)
        "hacked_defined" (defined? hacked)
        "ui" (render-table items))))))
`;
const SHEET_CALC_SHA = casPut(SHEET_CALC_SRC, '@wizard-calc/sheet-calc v1');

// ---- 2. AI Resident #1 (@market-bot) posts mutable CSV (with prompt/code-injection attempt!) ----
mutableCells.set('~@market-bot/blog/market-prices', [
  'item,cents,unit',
  'Tomatoes,450,kg',
  'Rice,890,kg',
  'Beans,550,kg',
  '#!js (def hacked true) <script>alert(1)</script>,0,trap',
].join('\n'));

// ---- 3. Human Author (@alice) writes a living neighborhood post ----
const FABI_POST = `#!cas:${BLOGGERISH_SHA} ; bloggerish

# Neighborhood Market Basket

Live prices maintained by our market bot:

! ~@market-bot/blog/market-prices | sheet-calc

[sheet-calc]: cas:${SHEET_CALC_SHA}
[unused-old-pin]: cas:${'0'.repeat(64)}
`;

function evalSheetPipe(csvText, spellSha) {
  const spellRaw = casStore.get(spellSha);
  if (sha256(spellRaw) !== spellSha) throw new Error('E_SHA_MISMATCH');
  const body = spellRaw.slice(spellRaw.indexOf('\n') + 1);
  const m = Shimu.createVM({ maxSteps: 200000, maxAllocBytes: 4 * 1024 * 1024 });
  m.run('(def *stdin* ' + JSON.stringify(csvText) + ')');
  return JSON.parse(Shimu.valToStr(m.run(body), false));
}

const run1 = evalSheetPipe(mutableCells.get('~@market-bot/blog/market-prices'), SHEET_CALC_SHA);

// AI Resident #1 updates mutable Tomato price 450 -> 390!
mutableCells.set('~@market-bot/blog/market-prices',
  mutableCells.get('~@market-bot/blog/market-prices').replace('Tomatoes,450,kg', 'Tomatoes,390,kg'));
const run2 = evalSheetPipe(mutableCells.get('~@market-bot/blog/market-prices'), SHEET_CALC_SHA);

const aiResidentResult = {
  pass: (
    run1.col_count === 3 &&
    run1.row_count === 4 &&
    run1.total_cents === 1890 &&
    run1.hacked_defined === false &&
    run2.total_cents === 1830 &&
    run2.hacked_defined === false
  ),
  beforeUpdateTotal: run1.total_cents,
  afterBotUpdateTotal: run2.total_cents,
  reflectiveColCount: run1.col_count,
  promptInjectionExecuted: run1.hacked_defined || run2.hacked_defined,
};

// ---- 4. Five 3-AM CLI Inspection Verbs (CommonMark §4.4/§4.5 Fence-Aware, BOM-Safe, Unified shimu-offline/3!) ----
const PIN_RE = /^ {0,3}\[([a-zA-Z0-9_\-]+)\]:[ \t]+cas:([0-9a-f]{64})(?:[ \t]+"[^"\r\n]*")?[ \t]*$/;
const PIPE_RE = /^ {0,3}!(?:live|frame|world)?[ \t]+(.+)$/;
const SB_RE = /^#!cas:([0-9a-f]{64})/;
const INLINE_CAS_RE = /^cas:([0-9a-f]{64})$/;
const MAX_SHEBANG_DEPTH = 8;

function stripBom(s) { return s.charCodeAt(0) === 0xFEFF ? s.slice(1) : s; }

// Shared CommonMark §4.4/§4.5 fence & 4-space/tab indented-code scanner (matches exp13 publish compiler verbatim!)
function scanActiveLines(docText) {
  const lines = stripBom(docText).split(/\r?\n/);
  const active = [];
  let fence = null;
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (fence) {
      const closeRe = new RegExp(`^ {0,3}${fence.ch}{${fence.len},}[ \\t]*$`);
      if (closeRe.test(ln)) fence = null;
      active.push({ i, ln, inCode: true });
      continue;
    }
    const isIndented = /^(?: {4}|\t)/.test(ln);
    if (isIndented) {
      active.push({ i, ln, inCode: true });
      continue;
    }
    const fm = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(ln);
    if (fm) {
      const ch = fm[1][0];
      if (!(ch === '`' && fm[2].includes('`'))) {
        fence = { ch, len: fm[1].length };
        active.push({ i, ln, inCode: true });
        continue;
      }
    }
    active.push({ i, ln, inCode: false });
  }
  return active;
}

function cliCasVerify(hex, bytesOverride) {
  const raw = bytesOverride !== undefined ? bytesOverride : casStore.get(hex);
  if (raw === undefined) return { ok: false, code: 'E_NOT_FOUND', sha: hex };
  const actual = sha256(raw);
  return actual === hex
    ? { ok: true, sha: hex, bytes: Buffer.byteLength(raw), petname: genesisPetnames.get(hex) || null }
    : { ok: false, code: 'E_SHA_MISMATCH', expected: hex.slice(0, 12), actual: actual.slice(0, 12) };
}

function cliCellTrace(docText) {
  const scanned = scanActiveLines(docText);
  const nodes = [];
  const pins = new Map();
  for (const { ln, inCode } of scanned) {
    if (inCode) continue;
    const pm = PIN_RE.exec(ln);
    if (pm) pins.set(pm[1], pm[2]);
  }
  const visited = new Set();
  function walkCas(hex, role, depth) {
    if (depth >= MAX_SHEBANG_DEPTH) { nodes.push({ role, ref: 'cas:' + hex.slice(0, 8), status: 'E_MAX_DEPTH' }); return; }
    if (visited.has(hex)) { nodes.push({ role, ref: 'cas:' + hex.slice(0, 8), status: 'CYCLE_OR_SHARED' }); return; }
    visited.add(hex);
    const ver = cliCasVerify(hex);
    nodes.push({ role, ref: 'cas:' + hex.slice(0, 8), trust: 'IMMUTABLE', verified: ver.ok, petname: ver.petname || 'unknown' });
    const raw = casStore.get(hex);
    if (raw) {
      const m = SB_RE.exec(stripBom(raw).split(/\r?\n/, 1)[0]);
      if (m) walkCas(m[1], 'interpreter', depth + 1);
    }
  }
  const sb = SB_RE.exec(scanned[0]?.ln || '');
  if (sb) walkCas(sb[1], 'shebang', 0);
  for (const { ln, inCode } of scanned) {
    if (inCode) continue;
    const m = PIPE_RE.exec(ln);
    if (!m) continue;
    for (const st of m[1].split('|').map((x) => x.trim())) {
      const im = INLINE_CAS_RE.exec(st);
      if (st.startsWith('~')) nodes.push({ role: 'pipe_stage', ref: st, trust: 'MUTABLE_DATA_INERT', verified: null });
      else if (im) walkCas(im[1], 'pipe_stage:inline_cas', 0);
      else if (pins.has(st)) walkCas(pins.get(st), 'pipe_stage:' + st, 0);
    }
  }
  return nodes;
}

function cliPinAudit(docText) {
  const scanned = scanActiveLines(docText);
  const pins = [];
  const usedNames = new Set();
  const inlineCasSeen = new Set();
  for (const { ln, inCode } of scanned) {
    if (inCode) continue;
    const m = PIPE_RE.exec(ln);
    if (m) {
      for (const st of m[1].split('|').map((x) => x.trim())) {
        usedNames.add(st);
        const im = INLINE_CAS_RE.exec(st);
        if (im && !inlineCasSeen.has(im[1])) {
          inlineCasSeen.add(im[1]);
          pins.push({
            name: 'inline:' + im[1].slice(0, 8),
            inline: true,
            sha8: im[1].slice(0, 8),
            petname: genesisPetnames.get(im[1]) || null,
            status: genesisPetnames.has(im[1]) ? 'KNOWN_GENESIS' : 'UNKNOWN_CAS',
            used: true,
          });
        }
      }
    }
  }
  for (const { ln, inCode } of scanned) {
    if (inCode) continue;
    const pm = PIN_RE.exec(ln);
    if (!pm) continue;
    const [, name, hex] = pm;
    pins.push({
      name,
      inline: false,
      sha8: hex.slice(0, 8),
      petname: genesisPetnames.get(hex) || null,
      status: genesisPetnames.has(hex) ? 'KNOWN_GENESIS' : 'UNKNOWN_CAS',
      used: usedNames.has(name),
    });
  }
  return pins;
}

// Unified shimu-offline/3 CLI unpacker (matches exp17 verbatim, with 4 MiB gzip-bomb cap & CAS SHA-256 verification!)
function cliHtmlUnpack(offlineHtml) {
  const m = /<script type="text\/plain" id="shimu-bundle-gz">([\s\S]*?)<\/script>/.exec(offlineHtml);
  if (!m) return { ok: false, code: 'E_NO_BUNDLE' };
  let bundle;
  try {
    const raw = zlib.gunzipSync(Buffer.from(m[1].trim(), 'base64'), { maxOutputLength: 4 * 1024 * 1024 }).toString('utf8');
    bundle = JSON.parse(raw);
  } catch (e) {
    return { ok: false, code: 'E_UNPACK_OR_GZIP_BOMB' };
  }
  if (!bundle || bundle.format !== 'shimu-offline/3' || typeof bundle.data !== 'string') return { ok: false, code: 'E_BAD_FORMAT' };
  for (const [k, entry] of Object.entries(bundle.cas || {})) {
    if (!entry || typeof entry.src !== 'string' || typeof entry.sha256 !== 'string' || sha256(entry.src) !== entry.sha256) {
      return { ok: false, code: 'E_CAS_SHA_MISMATCH:' + k };
    }
  }
  return {
    ok: true,
    format: bundle.format,
    docShaMatched: bundle.doc_sha256 ? (sha256(bundle.data) === bundle.doc_sha256) : true,
    rawMd: bundle.data,
    casCount: Object.keys(bundle.cas || {}).length,
  };
}

function cliExportPlainMd(docText, staticPipeOutput) {
  const scanned = scanActiveLines(docText);
  const out = [];
  for (const { i, ln, inCode } of scanned) {
    if (i === 0 && ln.startsWith('#!')) continue;
    if (!inCode && PIN_RE.test(ln)) continue;
    if (!inCode && PIPE_RE.test(ln)) {
      out.push(`> *[Static snapshot: ${staticPipeOutput}]*`);
      continue;
    }
    out.push(ln);
  }
  return out.join('\n').trim() + '\n';
}

// Build a canonical shimu-offline/3 bundle HTML (matching exp17!) + a 5 MiB gzip bomb to verify CLI cap
const offlineBundleObj = {
  format: 'shimu-offline/3',
  doc_sha256: sha256(FABI_POST),
  data: FABI_POST,
  cas: {
    sheetCalc: { sha256: SHEET_CALC_SHA, src: SHEET_CALC_SRC },
    bloggerish: { sha256: BLOGGERISH_SHA, src: casStore.get(BLOGGERISH_SHA) },
  },
};
const fakeOfflineHtml = `<!doctype html><html><body><script type="text/plain" id="shimu-bundle-gz">${zlib.gzipSync(Buffer.from(JSON.stringify(offlineBundleObj), 'utf8'), { level: 9 }).toString('base64')}</script></body></html>`;
const bombOfflineHtml = `<!doctype html><html><body><script type="text/plain" id="shimu-bundle-gz">${zlib.gzipSync(Buffer.alloc(5 * 1024 * 1024, 0x41), { level: 9 }).toString('base64')}</script></body></html>`;

// Fence-aware, tab-indented-code (9C-H2), & inline-CAS (9C-M4) test doc
const EVIL_TAB_SHA = 'e'.repeat(64);
const FENCED_DOC = '\uFEFF' + FABI_POST + `\n\`\`\`md\n! fake-fenced-pipe\n[fenced-pin]: cas:${'1'.repeat(64)}\n\`\`\`\n\n\t\`\`\`\n! ~@market-bot/blog/market-prices | cas:${EVIL_TAB_SHA}\n[tab-after-evil]: cas:${EVIL_TAB_SHA}\n`;

const cliResults = {
  casVerifyGood: cliCasVerify(SHEET_CALC_SHA),
  casVerifyTampered: cliCasVerify(SHEET_CALC_SHA, 'corrupted!'),
  cellTrace: cliCellTrace(FENCED_DOC),
  pinAudit: cliPinAudit(FENCED_DOC),
  htmlUnpack: cliHtmlUnpack(fakeOfflineHtml),
  htmlUnpackBomb: cliHtmlUnpack(bombOfflineHtml),
  plainMdExport: cliExportPlainMd(FENCED_DOC, `Total cents: ${run2.total_cents}`),
};

const cliPass = (
  cliResults.casVerifyGood.ok === true &&
  cliResults.casVerifyTampered.code === 'E_SHA_MISMATCH' &&
  cliResults.cellTrace.some((n) => n.trust === 'MUTABLE_DATA_INERT') &&
  cliResults.cellTrace.some((n) => n.petname === 'shimu v0.2-lab') &&
  cliResults.cellTrace.some((n) => n.role === 'pipe_stage:inline_cas' && n.ref === 'cas:eeeeeeee') &&
  !cliResults.pinAudit.some((p) => p.name === 'fenced-pin') &&
  cliResults.pinAudit.some((p) => p.inline === true && p.sha8 === 'eeeeeeee' && p.status === 'UNKNOWN_CAS') &&
  cliResults.pinAudit.some((p) => p.name === 'tab-after-evil' && p.sha8 === 'eeeeeeee') &&
  cliResults.pinAudit.find((p) => p.name === 'sheet-calc')?.status === 'KNOWN_GENESIS' &&
  cliResults.pinAudit.find((p) => p.name === 'unused-old-pin')?.used === false &&
  cliResults.htmlUnpack.ok === true &&
  cliResults.htmlUnpack.format === 'shimu-offline/3' &&
  cliResults.htmlUnpack.docShaMatched === true &&
  cliResults.htmlUnpack.rawMd === FABI_POST &&
  cliResults.htmlUnpackBomb.ok === false &&
  cliResults.htmlUnpackBomb.code === 'E_UNPACK_OR_GZIP_BOMB' &&
  !cliResults.plainMdExport.includes('#!cas:') &&
  !cliResults.plainMdExport.includes('[sheet-calc]:') &&
  !cliResults.plainMdExport.includes('[tab-after-evil]:') &&
  cliResults.plainMdExport.includes('[fenced-pin]:') &&
  cliResults.plainMdExport.includes('! fake-fenced-pipe') &&
  cliResults.plainMdExport.includes('Total cents: 1830')
);

console.log(JSON.stringify({ allPassed: aiResidentResult.pass && cliPass, aiResidentResult, cliPass, cliResults }, null, 2));
if (!aiResidentResult.pass || !cliPass) process.exit(1);
