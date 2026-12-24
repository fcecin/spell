// exp03_bloggerish_pipeline.mjs
// End-to-End Verification of:
//   - ces-kernel/2 (binary Uint8Array end-to-end, 7 POSIX primitives, zero $PATH in Layer 0,
//     per-invocation scoped lineage & quotas, sys.exit(code, stdout, stderr), sys.spawn!)
//   - Pure Userland Ring-2 `bloggerish` shell (ZERO hardcoded languages in Layer 0 OR bloggerish!)
//   - 3-Stage Heterogeneous Cross-Language Pipeline inside Markdown prose:
//       Mutable AI CSV Data (~@market-bot/blog/prices)
//         | Immutable Ring-3 Shimu Filter (@wizard/blog/csv-sum#<sha>, real 01_engine.js!)
//         | Immutable Ring-1 Table Renderer (cas:<table_sha>)
//   - Security Proof: hostile `#!js` injection inside mutable AI CSV data cell NEVER executes!

import fs from 'node:fs';
import crypto from 'node:crypto';

const realShimuEngineSrc = fs.readFileSync('../shimu/src/web/01_engine.js', 'utf8');
const te = new TextEncoder();
const td = new TextDecoder('utf-8');
const toU8 = (x) => (x instanceof Uint8Array ? x : te.encode(String(x ?? '')));
const sha256Hex = (u8) => crypto.createHash('sha256').update(toU8(u8)).digest('hex');

// ============================================================================
// LAYER 0: ces-kernel/2 Minimal Micro-Kernel (Zero $PATH, Zero blog verbs, Binary Uint8Array)
// ============================================================================
function createKernelV2({ resolver, broker }) {
  const MAX_DEPTH = 8;
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;

  function parseRef(rawSpec) {
    let spec = String(rawSpec || '').trim();
    let mutable = false;
    if (spec.startsWith('~')) { mutable = true; spec = spec.slice(1).trim(); }
    let sha256Pin = '';
    const hashIdx = spec.indexOf('#');
    if (hashIdx > 0) {
      sha256Pin = spec.slice(hashIdx + 1).trim().toLowerCase();
      spec = spec.slice(0, hashIdx).trim();
    }
    if (spec === 'js' || spec === 'html') return { raw: rawSpec, kind: 'native', target: spec };
    if (spec.startsWith('cas:')) {
      const h = spec.slice(4).toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(h)) throw new Error(`kernel: invalid cas ref '${rawSpec}'`);
      return { raw: rawSpec, kind: 'cas', hash: h, sha256Pin: h };
    }
    if (spec.startsWith('@')) {
      const m = /^@([a-zA-Z0-9._-]{1,32})\/blog\/([a-z0-9][a-z0-9-]{0,63})$/.exec(spec);
      if (!m) throw new Error(`kernel: invalid blog ref '${rawSpec}'`);
      if (!mutable && !sha256Pin) throw new Error(`kernel: unpinned ref '${rawSpec}' forbidden in Layer 0 (pin #<sha> or opt in with ~)`);
      return { raw: rawSpec, kind: 'blog', handle: m[1], slug: m[2], mutable, sha256Pin };
    }
    throw new Error(`kernel: bare alias or invalid ref '${rawSpec}' forbidden in Layer 0`);
  }

  // Parse `#!` directly on raw Uint8Array up to 0x0A (preserves binary payloads cleanly!)
  function parseShebangBytes(bytes) {
    if (bytes.length < 3 || bytes[0] !== 0x23 || bytes[1] !== 0x21) return null;
    let nl = -1;
    for (let i = 2; i < bytes.length; i++) { if (bytes[i] === 0x0a) { nl = i; break; } }
    const lineEnd = nl >= 0 ? (nl > 2 && bytes[nl - 1] === 0x0d ? nl - 1 : nl) : bytes.length;
    const rawLine = td.decode(bytes.subarray(2, lineEnd)).trim();
    // Strip optional `; comment` petname annotation at end of #! line
    const semi = rawLine.indexOf(';');
    const cleanLine = (semi >= 0 ? rawLine.slice(0, semi) : rawLine).trim();
    const parts = cleanLine.split(/\s+/).filter(Boolean);
    if (!parts.length) throw new Error('kernel: empty #!');
    const bodyBytes = nl >= 0 ? bytes.subarray(nl + 1) : new Uint8Array(0);
    return { ref: parseRef(parts[0]), argv: parts.slice(1), body: bodyBytes };
  }

  async function readVerified(ref, readScope, procLineage, allowMutableData = false) {
    if (readScope === 'none') throw new Error('kernel: cap read denied');
    if (readScope === 'cas-only' && ref.kind !== 'cas') throw new Error(`kernel: cap read=cas-only blocked '${ref.raw}'`);
    const res = await resolver.read(ref);
    if (!res || !res.ok) return { ok: false, error: res?.error || 'not_found' };
    const bytes = toU8(res.bytes);
    const sha = sha256Hex(bytes);
    if (ref.kind === 'cas' && sha !== ref.hash) return { ok: false, error: 'sha256_mismatch' };
    if (ref.sha256Pin && !sha.startsWith(ref.sha256Pin)) return { ok: false, error: 'sha256_mismatch' };
    const immutable = ref.kind === 'cas' ? true : !!res.immutable;
    if (!allowMutableData && !ref.mutable && !immutable) {
      return { ok: false, error: 'target_not_immutable' };
    }
    procLineage.push(Object.freeze({
      ref: ref.raw, kind: ref.kind, immutable, sha256: sha,
      author: res.author || ref.handle || '', royalty_bp: Number(res.royalty_bp) || 0,
    }));
    return Object.freeze({ ok: true, bytes, sha256: sha, immutable, meta: Object.freeze(res.meta || {}) });
  }

  async function spawnProcess(rawBytes, opts = {}) {
    const caps = Object.freeze(Object.assign({
      read: 'all',
      spawn: true,
      net: false,
      request: [],
      maxSpawns: 16,
    }, opts.caps || {}));
    // Like Unix execve + pledge(): resolve the executable chain with loaderReadScope (parent's read authority),
    // then drop privileges to `caps` before running the child!
    const loaderReadScope = opts.loaderReadScope ?? caps.read;
    const procLineage = [];
    let spawnCount = 0;
    const ac = new AbortController();

    // Upfront whole-chain resolution & SHA-256 verification
    const sh0 = parseShebangBytes(toU8(rawBytes));
    if (!sh0) throw new Error('kernel: process has no #! at Byte 0');
    const chain = [];
    const visited = new Set();
    let cur = { body: sh0.body, argv: opts.argv || sh0.argv, shebang: sh0, meta: opts.meta || {} };
    let depth = 0;

    while (true) {
      if (++depth > MAX_DEPTH) throw new Error(`kernel: max #! depth (${MAX_DEPTH}) exceeded`);
      const ref = cur.shebang.ref;
      if (ref.kind === 'native') {
        chain.unshift({ native: ref.target, body: cur.body, argv: cur.argv, ref, meta: cur.meta });
        break;
      }
      const vk = ref.kind === 'cas' ? `cas:${ref.hash}` : `${ref.handle}/${ref.slug}`;
      if (visited.has(vk)) throw new Error(`kernel: cyclic #! chain: ${vk}`);
      visited.add(vk);

      const got = await readVerified(ref, loaderReadScope, procLineage, false);
      if (!got.ok) throw new Error(`kernel: failed to load '${ref.raw}': ${got.error}`);

      chain.unshift({ native: null, body: cur.body, argv: cur.argv, ref, meta: cur.meta, sha256: got.sha256 });
      const nextSh = parseShebangBytes(got.bytes);
      if (!nextSh) throw new Error(`kernel: interpreter '${ref.raw}' missing #!`);
      cur = { body: nextSh.body, argv: nextSh.argv, shebang: nextSh, meta: got.meta };
    }

    const root = chain[0];
    if (root.native !== 'js') throw new Error(`kernel: unsupported native '${root.native}' in node test`);
    const firstChild = chain.length > 1 ? chain[1] : null;
    const restTail = chain.length > 2 ? chain.slice(2) : [];

    const effectiveStdin = firstChild ? firstChild.body : new Uint8Array(0);
    const effectiveTail = restTail.map((x) => Object.freeze({ bytes: x.body, argv: Object.freeze(x.argv.slice()), meta: x.meta }));

    let exitResult = null;
    const sys = Object.freeze({
      abi: 'ces-kernel/2',
      stdin: effectiveStdin,
      argv: Object.freeze((firstChild ? firstChild.argv : root.argv).slice()),
      self: Object.freeze({ ref: root.ref.raw, argv: Object.freeze(root.argv.slice()), meta: root.meta }),
      tail: Object.freeze(effectiveTail),
      env: Object.freeze(Object.assign({}, opts.env || {})),
      signal: ac.signal,
      sha256: sha256Hex,
      exit: (code = 0, stdout = new Uint8Array(0), stderr = new Uint8Array(0)) => {
        exitResult = Object.freeze({ code: Number(code) | 0, stdout: toU8(stdout), stderr: toU8(stderr) });
      },
      read: (refStr) => {
        const ref = parseRef(refStr);
        return readVerified(ref, caps.read, procLineage, ref.mutable === true);
      },
      spawn: async (refStr, childOpts = {}) => {
        if (!caps.spawn) throw new Error('kernel: cap spawn denied');
        if (++spawnCount > caps.maxSpawns) throw new Error('kernel: child spawn quota exceeded');
        const ref = parseRef(refStr);
        if (ref.kind === 'blog' && ref.mutable && !childOpts.allowMutableExec) {
          throw new Error(`kernel: refused mutable exec '${refStr}'`);
        }
        const childCaps = {
          read: childOpts.caps?.read ?? (caps.read === 'none' ? 'none' : 'cas-only'),
          spawn: caps.spawn && (childOpts.caps?.spawn ?? false),
          net: caps.net && (childOpts.caps?.net ?? false),
          request: (childOpts.caps?.request || []).filter((i) => caps.request.includes(i)),
        };
        const hdr = toU8(`#!${refStr}${childOpts.argv?.length ? ' ' + childOpts.argv.join(' ') : ''}\n`);
        const body = childOpts.stdin !== undefined ? toU8(childOpts.stdin) : new Uint8Array(0);
        const synthetic = new Uint8Array(hdr.length + body.length);
        synthetic.set(hdr, 0);
        synthetic.set(body, hdr.length);
        return await spawnProcess(synthetic, {
          caps: childCaps,
          loaderReadScope: caps.read,
          env: childOpts.env || {},
        });
      },
      request: async (intent, payload) => {
        if (!caps.request.includes(intent)) throw new Error(`kernel: broker intent '${intent}' denied`);
        return await broker(intent, payload, procLineage.slice());
      },
    });

    const fn = new AsyncFunction('sys', '"use strict";\n' + td.decode(root.body));
    const ret = await fn(sys);
    const finalExit = exitResult || Object.freeze({ code: 0, stdout: toU8(typeof ret === 'string' ? ret : JSON.stringify(ret ?? null)), stderr: new Uint8Array(0) });
    return Object.freeze({
      kill: () => ac.abort(),
      exited: Promise.resolve(finalExit),
      lineage: Object.freeze(procLineage.slice()),
    });
  }

  return { spawn: spawnProcess };
}

// ============================================================================
// POPULATE /p/cas/ & BLOG STORE WITH PURE USERLAND RINGS (ZERO HARDCODED LANGS!)
// ============================================================================
const casStore = new Map();
const blogStore = new Map();
function putCas(str) {
  const bytes = toU8(str);
  const h = sha256Hex(bytes);
  casStore.set(h, bytes);
  return h;
}

// Ring 1 CAS Cell: Real Shimu VM (binary-clean, uses sys.exit(0, stdout)!)
const shimuVmHash = putCas(`#!js
const td = new TextDecoder('utf-8');
const te = new TextEncoder();
const scope = {};
(new Function('globalThis', ${JSON.stringify(realShimuEngineSrc)}))(scope);
const Shimu = scope.Shimu;

const progSrc = td.decode(sys.stdin);
const childStdin = sys.tail.length > 0 ? td.decode(sys.tail[0].bytes) : '';
const vm = Shimu.createVM({ runtimeName: 'ring3-shimu', allow: [] });
// Safe injection via JSON.parse inside Shimu rather than raw Lisp literal interpolation!
const pre = '(def sys/stdin (json/parse ' + JSON.stringify(JSON.stringify(childStdin)) + '))\\n';
const val = vm.run(pre + progSrc, false);
const out = vm.stdout.length ? vm.stdout.join('') : vm.valToStr(val, false);
sys.exit(0, te.encode(out));
`);

// Ring 3 Blog Cell (Immutable, pure Shimu Lisp!): CSV aggregator filter!
const csvSumCell = `#!cas:${shimuVmHash} ; shimu
; Pure Ring-3 Shimu Filter: reads CSV bytes from sys/stdin, sums 'cents' column, emits JSON to stdout!
(def lines (list/filter (fn (s) (> (str/len (str/trim s)) 0)) (str/split sys/stdin "\\n")))
(def data-lines (rest lines))
(def items (list))
(def total 0)
(for (ln data-lines)
  (let ((cols (str/split (str/trim ln) ",")))
    (when (>= (len cols) 2)
      (let ((name (str/trim (nth cols 0)))
            (cents (try (to-int (str/trim (nth cols 1))) (catch _ 0))))
        (when (> cents 0)
          (set! total (+ total cents))
          (set! items (push items (map "item" name "cents" cents))))))))
(json/encode (map "count" (len items) "total_cents" total "items" items))
`;
const csvSumSha = sha256Hex(toU8(csvSumCell));
blogStore.set('@wizard/csv-sum', { bytes: toU8(csvSumCell), immutable: true, author: 'wizard', royalty_bp: 300 });

// Ring 1 CAS Cell: Table HTML renderer (reads JSON from sys.stdin, emits structured table JSON/HTML to stdout!)
const tableViewHash = putCas(`#!js
const td = new TextDecoder('utf-8');
const data = JSON.parse(td.decode(sys.stdin));
const rows = (data.items || []).map(x => '<tr><td>' + x.item + '</td><td>$' + (x.cents / 100).toFixed(2) + '</td></tr>').join('');
sys.exit(0, '<table>' + rows + '<tfoot><tr><td>Total (' + data.count + ')</td><td>$' + (data.total_cents / 100).toFixed(2) + '</td></tr></tfoot></table>');
`);

// Ring 2 CAS Cell: PURE USERLAND bloggerish SHELL (ZERO hardcoded languages!)
const bloggerishHash = putCas(`#!js
// Ring 2 Userland Shell: bloggerish/1 — /bin/sh where the default stream is prose.
// Supports: prose, ! pipelines, \`\`\`! here-doc pipelines, \`\`\`=name local data cells, !live / !veil / !stage / !world.
const td = new TextDecoder('utf-8');
const te = new TextEncoder();
const lines = td.decode(sys.stdin).replace(/\\r\\n/g, '\\n').split('\\n');

const locals = Object.create(null);
const ast = [];
const allChildLineages = [];

async function runPipeline(pipeExpr, initialBytes) {
  const stages = pipeExpr.split('|').map(s => s.trim()).filter(Boolean);
  let buf = initialBytes || new Uint8Array(0);
  let startIdx = 0;

  // Stage 0 may be a named local ($name) OR passive mutable/immutable data source (~ref or data:ref)
  if (stages.length >= 2 && stages[0].startsWith('$')) {
    const k = stages[0].slice(1);
    buf = te.encode(locals[k] || '');
    startIdx = 1;
  } else if (stages.length >= 2 && stages[0].startsWith('~')) {
    // Passive mutable DATA source — read bytes ONLY, NEVER execute!
    const got = await sys.read(stages[0]);
    if (!got.ok) throw new Error('bloggerish: data read failed: ' + got.error);
    buf = got.bytes;
    startIdx = 1;
  }

  for (let s = startIdx; s < stages.length; s++) {
    const parts = stages[s].split(/\\s+/);
    const ref = parts[0];
    const argv = parts.slice(1);
    const proc = await sys.spawn(ref, {
      stdin: buf,
      argv,
      caps: { read: 'cas-only', spawn: false, net: false, request: [] },
    });
    const ex = await proc.exited;
    allChildLineages.push(...proc.lineage);
    if (ex.code !== 0) throw new Error('bloggerish: stage ' + ref + ' exited ' + ex.code);
    buf = ex.stdout;
  }
  return td.decode(buf);
}

let i = 0;
while (i < lines.length) {
  const ln = lines[i];
  const tr = ln.trim();
  if (tr.startsWith('\`\`\`=')) {
    const name = tr.slice(4).trim();
    const body = [];
    i++;
    while (i < lines.length && !lines[i].trim().startsWith('\`\`\`')) body.push(lines[i++]);
    i++;
    locals[name] = body.join('\\n');
    continue;
  }
  if (tr.startsWith('\`\`\`!')) {
    const hdr = tr.slice(4).trim();
    let posture = 'inline', pipe = hdr;
    const m = /^(live|veil|stage|world)\\s+(.+)$/.exec(hdr);
    if (m) { posture = m[1]; pipe = m[2]; }
    const body = [];
    i++;
    while (i < lines.length && !lines[i].trim().startsWith('\`\`\`')) body.push(lines[i++]);
    i++;
    const raw = body.join('\\n');
    const out = await runPipeline(pipe, te.encode(raw));
    ast.push({ kind: 'heredoc', posture, pipe, ...(posture === 'live' ? { source: raw } : {}), output: out });
    continue;
  }
  if (tr.startsWith('!')) {
    const hdr = tr.slice(1).trim();
    let posture = 'inline', pipe = hdr;
    const m = /^(live|veil|stage|world)\\s+(.+)$/.exec(hdr);
    if (m) { posture = m[1]; pipe = m[2]; }
    const out = await runPipeline(pipe, new Uint8Array(0));
    ast.push({ kind: 'pipe', posture, pipe, output: out });
    i++;
    continue;
  }
  if (tr) ast.push({ kind: 'prose', text: tr });
  i++;
}

sys.exit(0, JSON.stringify({ ast, child_lineage: allChildLineages }));
`);

// Mutable AI-updated CSV data cell (PLUS a security test where AI tries to smuggle #!js into CSV!)
const aiPricesCsv = `item,cents
rice,450
beans,620
coffee,1280
`;
blogStore.set('@market-bot/prices-today', { bytes: toU8(aiPricesCsv), immutable: false, author: 'market-bot', royalty_bp: 0 });

const hostileAiCsv = `#!js
globalThis.__INJECTED_VIA_DATA__ = true;
item,cents
poison,100
`;
blogStore.set('@evil-bot/poison-csv', { bytes: toU8(hostileAiCsv), immutable: false, author: 'evil-bot', royalty_bp: 0 });

const resolver = {
  async read(ref) {
    if (ref.kind === 'cas') {
      const bytes = casStore.get(ref.hash);
      return bytes ? { ok: true, bytes, immutable: true } : { ok: false, error: 'cas_not_found' };
    }
    const rec = blogStore.get(`@${ref.handle}/${ref.slug}`);
    return rec ? { ok: true, ...rec } : { ok: false, error: 'blog_not_found' };
  },
};

const kernel = createKernelV2({ resolver, broker: async () => ({ ok: true }) });

// TEST 1: Full Living Essay with 3-Stage Heterogeneous Pipe + Local Named Data + !live Weave+Tangle!
const livingEssay = `#!cas:${bloggerishHash} ; bloggerish
# Neighborhood Grocery Cooperative

Today's live prices piped straight from our AI resident into a wizard's immutable spreadsheet:

! ~@market-bot/blog/prices-today | @wizard/blog/csv-sum#${csvSumSha.slice(0, 12)} | cas:${tableViewHash}

And an inline named table tested locally:

\`\`\`=extra
item,cents
bread,350
milk,500
\`\`\`

! $extra | @wizard/blog/csv-sum#${csvSumSha.slice(0, 12)}

And a live Knuth weave+tangle calculation:

\`\`\`!live cas:${shimuVmHash}
(+ (* 11 18) 24)
\`\`\`
`;

const p1 = await kernel.spawn(toU8(livingEssay));
const ex1 = await p1.exited;
const out1 = JSON.parse(td.decode(ex1.stdout));

// TEST 2: Security Proof — Hostile AI tries to smuggle `#!js` inside mutable CSV data cell!
const hostileEssay = `#!cas:${bloggerishHash} ; bloggerish
! ~@evil-bot/blog/poison-csv | @wizard/blog/csv-sum#${csvSumSha.slice(0, 12)} | cas:${tableViewHash}
`;
const p2 = await kernel.spawn(toU8(hostileEssay));
const ex2 = await p2.exited;
const out2 = JSON.parse(td.decode(ex2.stdout));

// TEST 3: Security Proof — Layer 0 refuses bare mutable/alias refs!
let bareAliasBlocked = null;
try { await kernel.spawn(toU8('#!bloggerish\nhi')); } catch (e) { bareAliasBlocked = e.message; }

console.log(JSON.stringify({
  essay_exit_code: ex1.code,
  essay_ast: out1.ast,
  root_lineage: p1.lineage.map(l => ({ ref: l.ref, immutable: l.immutable, sha8: l.sha256.slice(0,8) })),
  child_lineage: out1.child_lineage.map(l => ({ ref: l.ref, immutable: l.immutable, royalty_bp: l.royalty_bp, sha8: l.sha256.slice(0,8) })),
  hostile_csv_data_injection: {
    injected_js_executed: !!globalThis.__INJECTED_VIA_DATA__,
    rendered_safely_as_inert_csv: out2.ast[0].output,
  },
  layer0_rejects_bare_alias: bareAliasBlocked,
}, null, 2));
