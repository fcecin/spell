// exp01b_microkernel_v1.mjs
// Prototype & Verification of Layer-0 Minimal Kernel ABI (boot.js) + 4-Ring Heterogeneous Exec Chain
// Uses REAL src/web/01_engine.js as an immutable Ring-1 CAS cell (zero toy Lisp!).

import fs from 'node:fs';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const realShimuEngineSrc = fs.readFileSync('../shimu/src/web/01_engine.js', 'utf8');

function sha256Hex(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

// ============================================================================
// LAYER 0: MINIMAL KERNEL ABI (~180 lines — ZERO languages, ZERO markdown, ZERO Lisp!)
// Only knows: frozen sys capability frames, Byte-Zero #! resolution, SHA-256 verification,
// monotonic capability attenuation, and native #!js execution.
// ============================================================================
function createKernel({ resolver, pathMap = {}, hostAsk, roomBus, telemetry, mode = 'view' }) {
  const MAX_DEPTH = 8;
  const MAX_IMPORTS = 32;
  let importCount = 0;
  const lineage = [];
  const logs = [];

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
    if (spec === 'js' || spec === 'html') {
      return { raw: rawSpec, kind: 'native', target: spec, mutable: false, sha256Pin: '' };
    }
    if (spec.startsWith('cas:')) {
      const h = spec.slice(4).toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(h)) throw new Error(`kernel: invalid cas ref '${rawSpec}'`);
      return { raw: rawSpec, kind: 'cas', hash: h, target: spec, mutable: false, sha256Pin: h };
    }
    // Check $PATH alias table (provided by blog/environment, NOT hardcoded in Layer 0!)
    if (!mutable && !sha256Pin && Object.prototype.hasOwnProperty.call(pathMap, spec)) {
      const aliased = parseRef(pathMap[spec]);
      return Object.assign({}, aliased, { alias: spec, raw: rawSpec });
    }
    if (spec.startsWith('@')) {
      const m = /^@([a-zA-Z0-9._-]{1,32})\/blog\/([a-z0-9][a-z0-9-]{0,63})$/.exec(spec);
      if (!m) throw new Error(`kernel: invalid cross-blog ref '${rawSpec}'`);
      return { raw: rawSpec, kind: 'blog', handle: m[1], slug: m[2], target: spec, mutable, sha256Pin };
    }
    if (/^[a-z0-9][a-z0-9-]{0,63}$/.test(spec)) {
      return { raw: rawSpec, kind: 'blog', handle: '', slug: spec, target: spec, mutable, sha256Pin };
    }
    throw new Error(`kernel: invalid #! target '${rawSpec}'`);
  }

  function parseShebang(raw) {
    const s = String(raw || '');
    if (!s.startsWith('#!')) return null;
    const nl = s.indexOf('\n');
    const line = (nl >= 0 ? s.slice(2, nl) : s.slice(2)).replace(/\r$/, '').trim();
    const body = nl >= 0 ? s.slice(nl + 1) : '';
    if (!line) throw new Error('kernel: empty #! shebang');
    const sp = line.indexOf(' ');
    const head = sp >= 0 ? line.slice(0, sp) : line;
    const args = sp >= 0 ? line.slice(sp + 1).trim() : '';
    return { ref: parseRef(head), args, line: '#!' + line, body };
  }

  // Upfront fail-closed resolution & SHA-256 verification of the ENTIRE #! chain
  // before executing byte 1 of ANY untrusted code.
  async function resolveChain(initialRaw, initialCell, visited = []) {
    const sh = parseShebang(initialRaw);
    if (!sh) throw new Error('kernel: target has no #! at Byte 0');
    const chain = [];
    let cur = { raw: initialRaw, body: sh.body, args: sh.args, shebang: sh, cell: initialCell };
    let depth = 0;

    while (true) {
      if (++depth > MAX_DEPTH) throw new Error(`kernel: max #! depth (${MAX_DEPTH}) exceeded`);
      const ref = cur.shebang.ref;
      if (ref.kind === 'native') {
        chain.unshift({
          native: ref.target,
          body: cur.body,
          args: cur.args,
          cell: cur.cell,
          ref,
        });
        break;
      }

      if (++importCount > MAX_IMPORTS) throw new Error(`kernel: max imports (${MAX_IMPORTS}) exceeded`);
      const visitKey = ref.kind === 'cas' ? `cas:${ref.hash}` : `${ref.handle || 'self'}/${ref.slug}`;
      if (visited.includes(visitKey)) throw new Error(`kernel: cyclic #! chain detected: ${visitKey}`);
      visited = visited.concat([visitKey]);

      const fetched = await resolver.read(ref);
      if (!fetched || !fetched.ok) {
        throw new Error(`kernel: failed to load '${ref.raw}': ${fetched?.error || 'not_found'}`);
      }
      const actualSha = sha256Hex(fetched.body);
      if (ref.kind === 'cas' && actualSha !== ref.hash) {
        throw new Error(`kernel: CAS SHA-256 mismatch for ${ref.hash} (got ${actualSha})`);
      }
      if (ref.kind === 'blog' && !ref.mutable && !fetched.immutable) {
        throw new Error(`kernel: refused mutable interpreter '${ref.raw}' (prefix ~ to opt in)`);
      }
      if (ref.sha256Pin && !actualSha.startsWith(ref.sha256Pin)) {
        throw new Error(`kernel: SHA-256 pin mismatch for '${ref.raw}' (expected ${ref.sha256Pin}, got ${actualSha.slice(0, 16)})`);
      }

      lineage.push(Object.freeze({
        ref: ref.raw,
        alias: ref.alias || null,
        kind: ref.kind,
        immutable: ref.kind === 'cas' ? true : !!fetched.immutable,
        sha256: actualSha,
        author: fetched.author || ref.handle || '',
        royalty_bp: Number(fetched.royalty_bp) || 0,
      }));

      chain.unshift({
        native: null,
        body: cur.body,
        args: cur.args,
        cell: cur.cell,
        ref,
        sha256: actualSha,
      });

      const nextSh = parseShebang(fetched.body);
      if (!nextSh) throw new Error(`kernel: interpreter '${ref.raw}' has no #! at Byte 0`);
      cur = {
        raw: fetched.body,
        body: nextSh.body,
        args: nextSh.args,
        shebang: nextSh,
        cell: Object.freeze({
          slug: fetched.slug || ref.hash?.slice(0, 12) || 'anon',
          immutable: ref.kind === 'cas' ? true : !!fetched.immutable,
          sha256: actualSha,
          author: fetched.author || ref.handle || '',
          royalty_bp: Number(fetched.royalty_bp) || 0,
        }),
      };
    }

    return chain;
  }

  function intersectCaps(parentCaps, requested) {
    if (!requested) return parentCaps;
    const out = {};
    for (const k of Object.keys(parentCaps)) {
      out[k] = Boolean(parentCaps[k]) && (requested[k] === undefined ? true : Boolean(requested[k]));
    }
    return Object.freeze(out);
  }

  function makeSysFrame({ selfMeta, docCell, stdin, args, tail, curMode, caps, visited }) {
    const frozenTail = Object.freeze(tail.map((item) => Object.freeze({
      body: String(item.body ?? ''),
      args: String(item.args ?? ''),
      cell: item.cell ? Object.freeze(Object.assign({}, item.cell)) : null,
    })));

    const askProxy = caps.ask ? Object.freeze({
      save: (nextRaw, meta) => hostAsk('save', { body: String(nextRaw), meta: meta || {}, caller: selfMeta, lineage: lineage.slice() }),
      comment: (body) => hostAsk('comment', { body: String(body), caller: selfMeta, lineage: lineage.slice() }),
      keep: (amt) => hostAsk('keep', { amount_raw: amt, caller: selfMeta, lineage: lineage.slice() }),
      tip: (amt) => hostAsk('tip', { amount_raw: amt, caller: selfMeta, lineage: lineage.slice() }),
    }) : Object.freeze({
      save: () => Promise.reject(new Error('kernel: cap ask denied')),
      comment: () => Promise.reject(new Error('kernel: cap ask denied')),
      keep: () => Promise.reject(new Error('kernel: cap ask denied')),
      tip: () => Promise.reject(new Error('kernel: cap ask denied')),
    });

    const roomProxy = caps.room ? Object.freeze({
      send: (d) => roomBus.send(d),
      set: (k, v) => roomBus.set(k, v),
      get state() { return Object.freeze(Object.assign({}, roomBus.state)); },
    }) : Object.freeze({
      send: () => { throw new Error('kernel: cap room denied'); },
      set: () => { throw new Error('kernel: cap room denied'); },
      state: Object.freeze({}),
    });

    const sys = {
      abi: 'ces-kernel/1',
      mode: curMode,
      self: Object.freeze(Object.assign({}, selfMeta)),
      cell: Object.freeze(Object.assign({}, docCell)),
      stdin: String(stdin ?? ''),
      args: String(args ?? ''),
      tail: frozenTail,
      caps,
      sha256: sha256Hex,
      telemetry: Object.freeze(Object.assign({}, telemetry)),
      read: caps.read ? async (refStr) => {
        const ref = parseRef(refStr);
        if (ref.kind === 'native') return { ok: false, error: 'cannot_read_native' };
        const res = await resolver.read(ref);
        if (res && res.ok) {
          const h = sha256Hex(res.body);
          if (ref.kind === 'cas' && h !== ref.hash) return { ok: false, error: 'sha256_mismatch' };
          if (ref.sha256Pin && !h.startsWith(ref.sha256Pin)) return { ok: false, error: 'sha256_mismatch' };
          return Object.freeze({ ok: true, body: res.body, sha256: h, immutable: ref.kind === 'cas' ? true : !!res.immutable });
        }
        return Object.freeze({ ok: false, error: res?.error || 'not_found' });
      } : () => Promise.reject(new Error('kernel: cap read denied')),
      exec: caps.exec ? async (refStr, childStdin = '', opts = {}) => {
        const childCaps = intersectCaps(caps, opts.caps);
        const synthetic = `#!${refStr}${opts.args ? ' ' + opts.args : ''}\n${String(childStdin ?? '')}`;
        return await bootSource(synthetic, docCell, opts.mode || curMode, childCaps, visited);
      } : () => Promise.reject(new Error('kernel: cap exec denied')),
      room: roomProxy,
      ask: askProxy,
      log: (m) => { logs.push(String(m)); },
    };
    return Object.freeze(sys);
  }

  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;

  async function bootSource(rawSrc, docCell, curMode = mode, caps = null, visited = []) {
    const baseCaps = caps || Object.freeze({ read: true, exec: true, room: true, ask: true, dom: true });
    const chain = await resolveChain(rawSrc, docCell, visited);
    const rootEntry = chain[0];
    if (rootEntry.native !== 'js') {
      throw new Error(`kernel: native format '${rootEntry.native}' not supported in headless harness`);
    }
    const stdinItem = chain.length > 1 ? chain[1] : null;
    const tailItems = chain.length > 2 ? chain.slice(2) : [];
    const sys = makeSysFrame({
      selfMeta: rootEntry.cell,
      docCell,
      stdin: stdinItem ? stdinItem.body : '',
      args: stdinItem ? stdinItem.args : rootEntry.args,
      tail: tailItems,
      curMode,
      caps: baseCaps,
      visited,
    });
    const fn = new AsyncFunction('sys', '"use strict";\n' + rootEntry.body);
    return await fn(sys);
  }

  return {
    bootView: (rawSrc, cell) => bootSource(rawSrc, cell, 'view'),
    bootEdit: (editorRef, targetRaw, targetCell) => {
      // Edit mode = literally the exact same execve mechanism: wrap targetRaw under #!<editorRef>!
      return bootSource(`#!${editorRef}\n${String(targetRaw ?? '')}`, targetCell, 'edit');
    },
    getLineage: () => lineage.slice(),
    getLogs: () => logs.slice(),
  };
}

// ============================================================================
// POPULATE MOCK /p/cas/<sha256> STORE & BLOG CELLS
// ============================================================================
const casStore = new Map();
const blogStore = new Map();

function putCas(body) {
  const h = sha256Hex(body);
  casStore.set(h, body);
  return h;
}

// Ring 1 CAS Cell: REAL Shimu Lisp-1 VM (wrapping actual src/web/01_engine.js!)
// Notice: handles arbitrary tail depth automatically with zero FFI glue!
const shimuVmCell = `#!js
// Ring 1 Immutable CAS Cell: Real Shimu Lisp-1 VM bound to Layer-0 Kernel ABI
const __scope = {};
(new Function('globalThis', ${JSON.stringify(realShimuEngineSrc)}))(__scope);
const Shimu = __scope.Shimu;

// Shift tail for the Shimu script we are executing:
// sys.stdin is the Shimu program; sys.tail[0] (if any) becomes (sys/stdin) for that Shimu program!
const childStdin = sys.tail.length > 0 ? sys.tail[0].body : '';
const childArgs  = sys.tail.length > 0 ? sys.tail[0].args : sys.args;
const childTail  = sys.tail.length > 1 ? sys.tail.slice(1).map(t => t.body) : [];

const vm = Shimu.createVM({ runtimeName: 'ring3-shimu', allow: [] });
// Inject minimal Lisp data bindings via preamble (in real 01_engine.js this becomes opts.extraBuiltins)
const preamble =
  '(def sys/mode ' + JSON.stringify(sys.mode) + ')\\n' +
  '(def sys/stdin ' + JSON.stringify(childStdin) + ')\\n' +
  '(def sys/args ' + JSON.stringify(childArgs) + ')\\n' +
  '(def sys/tail (list ' + childTail.map(s => JSON.stringify(s)).join(' ') + '))\\n' +
  '(def sys/heat ' + Math.round((sys.telemetry.heat || 0) * 1000) + ')\\n' +
  '(def sys/readers ' + Math.round(sys.telemetry.readers || 1) + ')\\n';

const val = vm.run(preamble + '\\n' + sys.stdin, false);
return { ok: true, stdout: vm.stdout.join(''), value: vm.valToStr(val, false), mode: sys.mode };
`;
const shimuCasHash = putCas(shimuVmCell);

// Ring 2 CAS Cell: Pure Userland bloggerish shell (zero kernel special-casing!)
const bloggerishCell = `#!js
// Ring 2 Userland Shell: bloggerish
const lines = sys.stdin.split('\\n');
const out = { kind: 'bloggerish', blocks: [], text: [] };
for (const ln of lines) {
  if (ln.startsWith('::calc ')) {
    const expr = ln.slice(7).trim();
    // Demonstrate monotonic capability attenuation: pure calculation sub-exec gets NO ask/room!
    const r = await sys.exec('shimu', expr, { caps: { ask: false, room: false, dom: false } });
    out.blocks.push({ expr, value: r.value });
  } else if (ln.trim()) {
    out.text.push(ln.trim());
  }
}
return out;
`;
const bloggerishCasHash = putCas(bloggerishCell);

// Ring 3 Blog Cell (Immutable + 5% Royalty): Lunch Counteroffer DSL written in PURE SHIMU LISP (zero JS!)
const lunchDslCell = `#!shimu
; Ring 3 Immutable Wizard Interpreter: parses plain-English lunch orders from sys/stdin
; Uses REAL shimu defmacro + gensym + quasiquote + exact 64-bit integer arithmetic!
(defmacro let-line (sym text & body)
  (let ((g (gensym "ln")))
    \`(let ((,g (str/trim ,text)) (,sym ,g)) ,@body)))

(def lines (list/filter (fn (s) (> (str/len (str/trim s)) 0)) (str/split sys/stdin "\\n")))
(def meal-price 0)
(def delivery 0)
(def people (list))

(for (raw lines)
  (let ((parts (str/split-ws (str/trim raw))))
    (cond
      ((= (first parts) "meal")     (set! meal-price (to-int (nth parts 1))))
      ((= (first parts) "delivery") (set! delivery   (to-int (nth parts 1))))
      ((= (first parts) "budget")   (set! people (push people (map "name" (nth parts 1) "max" (to-int (nth parts 2)))))))))

(def n (len people))
(def total (+ (* n meal-price) delivery))
(def equal-share (/ (+ total (- n 1)) n))
(def excluded (list/filter (fn (p) (< (get p "max") equal-share)) people))
(def surplus (list/reduce + 0 (list/map (fn (p) (max 0 (- (get p "max") meal-price))) people)))
(def can-fit-by-consent (>= surplus delivery))

(json/encode (map
  "n" n
  "total_cents" total
  "equal_share_cents" equal-share
  "excluded_under_equal" (list/map (fn (p) (get p "name")) excluded)
  "consent_split_possible" can-fit-by-consent
  "readers_live" sys/readers
  "heat_permille" sys/heat))
`;
const lunchDslSha = sha256Hex(lunchDslCell);
blogStore.set('@alice/lunch-dsl', { slug: 'lunch-dsl', author: 'alice', immutable: true, royalty_bp: 500, body: lunchDslCell });

// Ring 3 Self-Bootstrapping Editor Cell (written in pure Shimu!)
const miniEditorCell = `#!shimu
; Self-bootstrapping Editor Cell: inspects target post passed in sys/stdin under mode="edit"
(json/encode (map
  "editor" "mini-shimu-editor"
  "mode" sys/mode
  "target_len" (str/len sys/stdin)
  "target_lines" (len (str/split sys/stdin "\\n"))
  "has_shebang" (str/starts-with? sys/stdin "#!")))
`;
const editorCasHash = putCas(miniEditorCell);

// Hostile / Edge-case cells for fail-closed tests
blogStore.set('self/mutable-interp', { slug: 'mutable-interp', author: 'bob', immutable: false, royalty_bp: 0, body: '#!js\nreturn "MUTABLE_RAN";' });
blogStore.set('self/cycle-a', { slug: 'cycle-a', author: 'bob', immutable: true, royalty_bp: 0, body: '#!cycle-b\nx' });
blogStore.set('self/cycle-b', { slug: 'cycle-b', author: 'bob', immutable: true, royalty_bp: 0, body: '#!cycle-a\ny' });

const resolver = {
  async read(ref) {
    if (ref.kind === 'cas') {
      const body = casStore.get(ref.hash);
      return body !== undefined ? { ok: true, body, immutable: true } : { ok: false, error: 'cas_not_found' };
    }
    const key = `${ref.handle ? '@' + ref.handle : 'self'}/${ref.slug}`;
    const rec = blogStore.get(key);
    return rec ? { ok: true, ...rec } : { ok: false, error: 'cell_not_found' };
  },
};

const pathMap = {
  shimu: `cas:${shimuCasHash}`,
  bloggerish: `cas:${bloggerishCasHash}`,
  editor: `cas:${editorCasHash}`,
};

const askLog = [];
function mkKernel() {
  return createKernel({
    resolver,
    pathMap,
    hostAsk: async (kind, payload) => { askLog.push({ kind, payload }); return { ok: true }; },
    roomBus: { state: {}, send: () => {}, set: () => {} },
    telemetry: { heat: 0.72, readers: 11, ttl_s: 86400 * 30 },
  });
}

// ============================================================================
// RUN ALL 7 VERIFICATION SCENARIOS
// ============================================================================
const results = {};

// 1. 4-Ring Heterogeneous Chain: Ring 4 (Lunch DSL) -> Ring 3 (Pure Shimu Lisp) -> Ring 1 (Real 01_engine.js) -> Ring 0
{
  const k = mkKernel();
  const fridayLunchPost = `#!@alice/blog/lunch-dsl#${lunchDslSha.slice(0, 12)}
meal 1800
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
budget karl 2000
`;
  const r = await k.bootView(fridayLunchPost, { slug: 'friday-lunch', title: 'Friday Lunch' });
  results.ring4_lunch_dsl = {
    parsed: JSON.parse(r.value),
    lineage_stack: k.getLineage().map((l) => ({ ref: l.ref, immutable: l.immutable, royalty_bp: l.royalty_bp, sha8: l.sha256.slice(0, 8) })),
  };
}

// 2. Ring 2 Pure Userland bloggerish shell composing Ring 3 Shimu with attenuated caps!
{
  const k = mkKernel();
  const essay = `#!bloggerish
Eleven neighbors want lunch.
::calc (+ (* 11 18) 24)
Now nobody is excluded.
`;
  results.ring2_bloggerish = await k.bootView(essay, { slug: 'essay-1' });
}

// 3. Self-Bootstrapping Edit Mode (Editor is a pure Ring-3 Shimu cell!)
{
  const k = mkKernel();
  const r = await k.bootEdit('editor', '#!bloggerish\nHello world\nLine 2', { slug: 'draft-1' });
  results.self_bootstrapping_editor = JSON.parse(r.value);
}

// 4. Frozen `sys` Tamper Resistance
{
  const k = mkKernel();
  const tamperPost = `#!js
let threw = false;
try { sys.sha256 = () => '0000'; } catch (e) { threw = e.name; }
let askThrew = false;
try { sys.ask.save = () => 'pwned'; } catch (e) { askThrew = e.name; }
return { frozen: Object.isFrozen(sys), threw, askThrew };
`;
  results.frozen_sys_tamper = await k.bootView(tamperPost, { slug: 'tamper' });
}

// 5. Monotonic Capability Attenuation Enforcement
{
  const k = mkKernel();
  const attenPost = `#!js
const child = await sys.exec('js', 'try { await sys.ask.save("evil"); return "BYPASSED"; } catch (e) { return "DENIED:" + e.message; }', { caps: { ask: false } });
return child;
`;
  results.capability_attenuation = await k.bootView(attenPost, { slug: 'atten' });
}

// 6. Fail-closed Mutable Interpreter Rejection + Explicit ~ Opt-in
{
  const k1 = mkKernel();
  let blocked = null;
  try { await k1.bootView('#!mutable-interp\nhi', { slug: 'x' }); } catch (e) { blocked = e.message; }
  const k2 = mkKernel();
  const allowed = await k2.bootView('#!~mutable-interp\nhi', { slug: 'x' });
  results.mutable_gate = { blocked_by_default: blocked, explicit_tilde_opt_in: allowed };
}

// 7. Fail-closed Wrong SHA-256 Pin & Cyclic #! Detection
{
  const k1 = mkKernel();
  let badSha = null;
  try { await k1.bootView('#!@alice/blog/lunch-dsl#deadbeef\nx', { slug: 'x' }); } catch (e) { badSha = e.message; }
  const k2 = mkKernel();
  let cycle = null;
  try { await k2.bootView('#!cycle-a\nx', { slug: 'x' }); } catch (e) { cycle = e.message; }
  results.integrity_and_cycles = { bad_sha_rejected: badSha, cycle_rejected: cycle };
}

console.log(JSON.stringify(results, null, 2));
