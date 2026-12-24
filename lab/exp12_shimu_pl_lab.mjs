// exp12_shimu_pl_lab.mjs — Hardened v3 (Post-Cold Audits #5B AND #6B)
// Closes EVERY Critical, High, Medium, and Low finding from Cold Audits #5B & #6B against real `src/web/01_engine.js`:
//   - 6B-C1: `assoc` (MapVal), `map`, `map/merge`, `list/group-by`, `list/frequencies`, `map/from-entries` charge alloc;
//            `gfx/loop` wraps `tick` in `withFuelHook`!
//   - 6B-H1: `gfx/circle` & `gfx/line` bounded/step-charged (zero 10s hang!), `bytesIndexOf` step-charged,
//            `audio/synth`/`audio/seq` pre-charged + step-charged, `gfx/to-bmp`/`gfx/to-ppm` pre-charged!
//   - 6B-H2: `evalSynQuasiquote` handles header/clause unquotes & splicing (`#\`(let ,bs ,@body)`, `#\`(fn (,@ps) ,@body)`,
//            `#\`(for ,sp ,@body)`, `#\`(cond ,@cs)`, `#\`(try ,e ,@cs)`), `inQuote` flag (`#\`(quote ,x)` & `#\`'(a ,x)`),
//            nested `qd` `unquote-splicing`, recursive `let` (`(let ((f (fn ...))) ...)`), sequential `def` in `do`,
//            AND `for` range fast-path uses `symEnvKey`!
//   - 6B-M1..M5: `SHADOW_SENTINEL` + depth cap in `macroexpandAll`, `assoc-in`/`update-in` on `T_RECORD`,
//            `import` filters `\0gs:` & passes `resolved` `fileName`, 5 missing-arg `ShimuError` guards,
//            `suggestSymbol` skips `\0gs:`, `valToBytesArr`/`escapeBytesToArr` threshold alloc guards, `deepEq` contract normalization!

import fs from 'node:fs';
import zlib from 'node:zlib';
import vm from 'node:vm';

const BASE_PATH = '../shimu/src/web/01_engine.js';
const SCRATCH_PATH = new URL('./scratch_01_engine_v2.js', import.meta.url).pathname;

const baseSrc = fs.readFileSync(BASE_PATH, 'utf8');
const baseLoc = baseSrc.split('\n').length;
const baseGz = zlib.gzipSync(Buffer.from(baseSrc, 'utf8'), { level: 9 }).length;

function replaceOnce(src, target, replacement, label) {
  const idx = src.indexOf(target);
  if (idx < 0) throw new Error('Patch anchor not found: ' + label);
  if (src.indexOf(target, idx + 1) >= 0) throw new Error('Patch anchor not unique: ' + label);
  return src.slice(0, idx) + replacement + src.slice(idx + target.length);
}

let s = baseSrc;

// 1. Scoped synchronous alloc + step hooks (always restored in finally; 0 cross-VM state!)
s = replaceOnce(
  s,
  `  const mkStr = (s) => ({ t: 'str', v: String(s) });
  const mkSym = (s) => ({ t: 'sym', v: String(s) });`,
  `  let _activeAllocHook = null;
  let _activeStepHook = null;
  function _noteAlloc(bytes) {
    if (_activeAllocHook !== null && bytes > 0) _activeAllocHook(bytes);
  }
  function _noteStep(n) {
    if (_activeStepHook !== null && n > 0) _activeStepHook(n);
  }
  const mkStr = (s) => {
    const str = String(s);
    if (_activeAllocHook !== null) _activeAllocHook(str.length * 2 + 16);
    return { t: 'str', v: str };
  };
  const mkSym = (s) => ({ t: 'sym', v: String(s) });
  const mkGensym = (base, id) => ({ t: 'sym', v: String(base), _gsId: id });
  const symEnvKey = (v) => (v._gsId ? ('\\0gs:' + v._gsId) : v.v);
  function normTypeName(c) { return (c && (c.t === 'str' || c.t === 'sym') && !c._gsId) ? c.v : null; }`,
  'central-hooks-mkStr-mkGensym'
);

s = replaceOnce(
  s,
  `  function mkStrFromBytes(u8) {
    const raw = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8);`,
  `  function mkStrFromBytes(u8) {
    const raw = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8);
    _noteAlloc(raw.length + 16);`,
  'central-alloc-mkStrFromBytes'
);

s = replaceOnce(
  s,
  `  const mkList = (arr) => new ListVal(Array.isArray(arr) ? arr.slice() : Array.from(arr));
  const mkListOwn = (arr) => new ListVal(arr);`,
  `  const mkList = (arr) => {
    const a = Array.isArray(arr) ? arr.slice() : Array.from(arr);
    _noteAlloc(a.length * 16 + 24);
    return new ListVal(a);
  };
  const mkListOwn = (arr) => {
    _noteAlloc(arr.length * 16 + 24);
    return new ListVal(arr);
  };`,
  'central-alloc-mkList'
);

s = replaceOnce(
  s,
  `  const mkMap = (entries) => {
    const m = new Map();
    if (entries instanceof Map) {
      for (const [k, v] of entries) m.set(k, v);
    } else if (entries) {
      for (const [k, v] of entries) m.set(strToRawKey(String(k)), v);
    }
    return new MapVal(m);
  };`,
  `  const mkMap = (entries) => {
    const m = new Map();
    if (entries instanceof Map) {
      _noteAlloc(entries.size * 32 + 32);
      for (const [k, v] of entries) m.set(k, v);
    } else if (entries) {
      _noteAlloc((entries.length || 0) * 32 + 32);
      for (const [k, v] of entries) m.set(strToRawKey(String(k)), v);
    }
    return new MapVal(m);
  };`,
  'central-alloc-mkMap'
);

s = replaceOnce(
  s,
  `  function u8ToVal(u8) {
    const arr = new Array(u8.length);
    for (let i = 0; i < u8.length; i++) arr[i] = SMALL_INTS[u8[i] - SMALL_INT_MIN];
    return mkListOwn(arr);
  }`,
  `  function u8ToVal(u8) {
    _noteAlloc(u8.length * 16 + 24);
    const arr = new Array(u8.length);
    for (let i = 0; i < u8.length; i++) arr[i] = SMALL_INTS[u8[i] - SMALL_INT_MIN];
    return new ListVal(arr);
  }`,
  'central-alloc-u8ToVal'
);

// 6B-H1: Charge steps in bytesIndexOf to stop O(|s|*|old|) CPU hangs!
s = replaceOnce(
  s,
  `  function bytesIndexOf(hay, needle, from) {
    if (needle.length === 0) return from;
    for (let i = from; i + needle.length <= hay.length; i++) {
      let ok = true;
      for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) { ok = false; break; }
      if (ok) return i;
    }
    return -1;
  }`,
  `  function bytesIndexOf(hay, needle, from) {
    if (needle.length === 0) return from;
    let ops = 0;
    for (let i = from; i + needle.length <= hay.length; i++) {
      let ok = true;
      for (let j = 0; j < needle.length; j++) {
        if ((++ops & 255) === 0) _noteStep(4);
        if (hay[i + j] !== needle[j]) { ok = false; break; }
      }
      if (ok) return i;
    }
    return -1;
  }`,
  'bytesIndexOf-step-charge'
);

// 6B-LOW: Charge u8.length inside escapeBytesToArr + threshold alloc guard in valToBytesArr / valToJsonBytesArr
s = replaceOnce(
  s,
  `  function escapeBytesToArr(u8, out, isJson) {
    out.push(0x22);`,
  `  function escapeBytesToArr(u8, out, isJson) {
    _noteAlloc(u8.length);
    out.push(0x22);`,
  'escapeBytesToArr-alloc'
);

// 2. deepEq for sym (_gsId), record, record-type, union-type, type-contract (normalizing "int" vs 'int), syn-closure
s = replaceOnce(
  s,
  `      case 'bool': case 'int': case 'sym': return a.v === b.v;`,
  `      case 'bool': case 'int': return a.v === b.v;
      case 'sym': return a.v === b.v && (a._gsId || 0) === (b._gsId || 0);`,
  'deepEq-sym-gsId'
);

s = replaceOnce(
  s,
  `      case 'map':
        if (a.v.size !== b.v.size) return false;
        for (const [k, v] of a.v) if (!b.v.has(k) || !deepEq(v, b.v.get(k))) return false;
        return true;
      default: return a === b;`,
  `      case 'map':
        if (a.v.size !== b.v.size) return false;
        for (const [k, v] of a.v) if (!b.v.has(k) || !deepEq(v, b.v.get(k))) return false;
        return true;
      case 'record':
        if (a.td.id !== b.td.id || a.slots.length !== b.slots.length) return false;
        for (let i = 0; i < a.slots.length; i++) if (!deepEq(a.slots[i], b.slots[i])) return false;
        return true;
      case 'record-type':
      case 'union-type':
        return a.id === b.id;
      case 'type-contract': {
        if (a.kind !== b.kind) return false;
        const eqT = (x, y) => {
          const nx = normTypeName(x), ny = normTypeName(y);
          return (nx !== null && ny !== null) ? nx === ny : deepEq(x, y);
        };
        if (a.kind === 'list-of' || a.kind === 'maybe') return eqT(a.elem, b.elem);
        if (a.kind === 'map-of') return eqT(a.kType, b.kType) && eqT(a.vType, b.vType);
        return a === b;
      }
      case 'syn-closure':
        return a.sym === b.sym && a.env === b.env;
      default: return a === b;`,
  'deepEq-records-types'
);

// 3. valToBytesArr & valToJsonBytesArr threshold guards + record formatting
s = replaceOnce(
  s,
  `  function valToBytesArr(v, repr, out) {
    switch (v.t) {`,
  `  function valToBytesArr(v, repr, out) {
    if (_activeAllocHook !== null) {
      const prev = out._ch || 0;
      if (out.length - prev >= 1024) { _activeAllocHook(out.length - prev); out._ch = out.length; }
    }
    switch (v.t) {`,
  'valToBytesArr-guard'
);

s = replaceOnce(
  s,
  `      case 'builtin':
        pushU8(out, strToBytes('<builtin:' + v.name + '>'));
        return;
      default:
        pushAscii(out, '<val>');
        return;`,
  `      case 'builtin':
        pushU8(out, strToBytes('<builtin:' + v.name + '>'));
        return;
      case 'record-type':
        pushU8(out, strToBytes('<record-type:' + v.name + '#' + v.id + '>'));
        return;
      case 'union-type':
        pushU8(out, strToBytes('<union-type:' + v.name + '#' + v.id + '>'));
        return;
      case 'type-contract':
        pushU8(out, strToBytes('<type:' + v.kind + '>'));
        return;
      case 'syn-closure':
        pushU8(out, strToBytes(v.sym));
        return;
      case 'record': {
        pushU8(out, strToBytes('#<' + v.td.name));
        for (let i = 0; i < v.td.fields.length; i++) {
          out.push(0x20);
          pushU8(out, strToBytes(v.td.fields[i].name + ':'));
          valToBytesArr(v.slots[i], true, out);
        }
        out.push(0x3e);
        return;
      }
      default:
        pushAscii(out, '<val>');
        return;`,
  'valToBytesArr-records'
);

s = replaceOnce(
  s,
  `  function valToJsonBytesArr(v, out) {
    switch (v.t) {`,
  `  function valToJsonBytesArr(v, out) {
    if (_activeAllocHook !== null) {
      const prev = out._ch || 0;
      if (out.length - prev >= 1024) { _activeAllocHook(out.length - prev); out._ch = out.length; }
      else _activeAllocHook(16);
    }
    switch (v.t) {`,
  'valToJsonBytesArr-guard'
);

s = replaceOnce(
  s,
  `      case 'map': {
        out.push(0x7b);
        let first = true;
        for (const [k, val] of v.v) {
          if (!first) out.push(0x2c);
          first = false;
          escapeBytesToArr(rawKeyToBytes(k), out, true);
          out.push(0x3a);
          valToJsonBytesArr(val, out);
        }
        out.push(0x7d);
        return;
      }
      default:`,
  `      case 'map': {
        out.push(0x7b);
        let first = true;
        for (const [k, val] of v.v) {
          if (!first) out.push(0x2c);
          first = false;
          escapeBytesToArr(rawKeyToBytes(k), out, true);
          out.push(0x3a);
          valToJsonBytesArr(val, out);
        }
        out.push(0x7d);
        return;
      }
      case 'record': {
        out.push(0x7b);
        for (let i = 0; i < v.td.fields.length; i++) {
          if (i > 0) out.push(0x2c);
          escapeBytesToArr(strToBytes(v.td.fields[i].name), out, true);
          out.push(0x3a);
          valToJsonBytesArr(v.slots[i], out);
        }
        out.push(0x7d);
        return;
      }
      default:`,
  'valToJsonBytesArr-records'
);

// 4. Reader: line/col spans + multiline-string lineStart + `#``
s = replaceOnce(
  s,
  `  function parseProgram(src) {
    const bytes = src instanceof Uint8Array ? src : strToBytes(String(src));
    let i = 0, line = 1;
    const len = bytes.length;
    if (len >= 2 && bytes[0] === 0x23 && bytes[1] === 0x21) {
      while (i < len && bytes[i] !== 0x0a) i++;
    }`,
  `  function parseProgram(src, fileName) {
    const bytes = src instanceof Uint8Array ? src : strToBytes(String(src));
    let i = 0, line = 1, lineStart = 0;
    const len = bytes.length;
    if (len >= 2 && bytes[0] === 0x23 && bytes[1] === 0x21) {
      while (i < len && bytes[i] !== 0x0a) i++;
    }
    const mkSpan = (ln, col) => ({ file: fileName || '<eval>', line: ln, col });`,
  'parseProgram-header'
);

s = replaceOnce(
  s,
  `        else if (b === 0x0a) { i++; line++; }`,
  `        else if (b === 0x0a) { i++; line++; lineStart = i; }`,
  'skipWs-lineStart'
);

s = replaceOnce(
  s,
  `      const b = bytes[i];
      if (b === 0x28) {
        const startLine = line;
        i++;
        const items = [];
        while (true) {
          skipWs();
          if (i >= len) throw new ShimuError('parse error (line ' + startLine + "): unclosed '('");
          if (bytes[i] === 0x29) { i++; return mkList(items); }
          items.push(parseForm());
        }
      }`,
  `      const b = bytes[i];
      const formLine = line;
      const formCol = (i - lineStart) + 1;
      if (b === 0x23 && i + 1 < len && bytes[i + 1] === 0x60) {
        i += 2;
        const f = parseForm();
        if (!f) throw new ShimuError('parse error (line ' + formLine + "): unexpected EOF after #\`");
        const node = mkList([mkSym('syn-quasiquote'), f]);
        node._span = mkSpan(formLine, formCol);
        return node;
      }
      if (b === 0x28) {
        const startLine = line;
        i++;
        const items = [];
        while (true) {
          skipWs();
          if (i >= len) throw new ShimuError('parse error (line ' + startLine + "): unclosed '('");
          if (bytes[i] === 0x29) { i++; const lv = mkList(items); lv._span = mkSpan(formLine, formCol); return lv; }
          items.push(parseForm());
        }
      }`,
  'parseForm-synqq'
);

s = replaceOnce(s, `          if (ch === 0x0a) line++;`, `          if (ch === 0x0a) { line++; lineStart = i; }`, 'parseForm-ml-str');
s = replaceOnce(s, `      return mkSym(tok);`, `      const symNode = mkSym(tok); symNode._span = mkSpan(formLine, formCol); return symNode;`, 'parseForm-sym');

// 5. createVM fuel init + suggestSymbol skips \0gs:
s = replaceOnce(
  s,
  `    const trace = [];
    let gensymCounter = 0;`,
  `    const trace = [];
    let gensymCounter = 0;
    let nextTypeId = 1;
    const SHADOW_SENTINEL = Object.freeze({ t: 'shadow' });
    const maxSteps = Number.isFinite(opts.maxSteps) ? opts.maxSteps : Infinity;
    const maxAllocBytes = Number.isFinite(opts.maxAllocBytes) ? opts.maxAllocBytes : Infinity;
    const maxEvalDepth = Number.isFinite(opts.maxDepth) ? opts.maxDepth : 1024;
    let stepsUsed = 0;
    let allocBytesUsed = 0;
    const callSiteEnvStack = [];
    function chargeStep(n = 1) {
      stepsUsed += n;
      if (stepsUsed > maxSteps) throw new ShimuError('E_FUEL_STEPS: exceeded maxSteps (' + maxSteps + ')');
    }
    function chargeAlloc(n) {
      if (n <= 0) return;
      allocBytesUsed += n;
      if (allocBytesUsed > maxAllocBytes) {
        throw new ShimuError('E_FUEL_ALLOC: exceeded maxAllocBytes (' + maxAllocBytes + ')');
      }
    }`,
  'createVM-fuel-init'
);

s = replaceOnce(
  s,
  `      while (cur) {
        for (const k of cur.map.keys()) cands.push(k);
        cur = cur.parent;
      }`,
  `      while (cur) {
        for (const k of cur.map.keys()) if (!k.startsWith('\\0gs:')) cands.push(k);
        cur = cur.parent;
      }`,
  'suggestSymbol-skip-gs'
);

// 6. Pre-charges & step charges across str/list/map/pbkdf2/audio/gfx/import (closing ALL 6B-C1 & 6B-H1 & 6B-M4!)
s = replaceOnce(
  s,
  `    defB('str/join', '(str/join sep xs) -> str', (xs) => {
      const sepv = reqT('str/join', xs[0], 'str');
      const list = reqT('str/join', xs[1], 'list').v;`,
  `    defB('str/join', '(str/join sep xs) -> str', (xs) => {
      const sepv = reqT('str/join', xs[0], 'str');
      const list = reqT('str/join', xs[1], 'list').v;
      const sepbLen = valStrBytes(sepv).length;
      let est = list.length > 1 ? sepbLen * (list.length - 1) : 0;
      for (let i = 0; i < list.length; i++) {
        est += list[i].t === 'str' ? valStrBytes(list[i]).length : 16;
        if (est > maxAllocBytes) chargeAlloc(est);
      }
      chargeAlloc(est);`,
  'precharge-str-join'
);

s = replaceOnce(
  s,
  `    defB('str/replace', '(str/replace s old new) -> str', (xs) => {
      const sv = reqT('str/replace', xs[0], 'str'), ov = reqT('str/replace', xs[1], 'str'), nv = reqT('str/replace', xs[2], 'str');`,
  `    defB('str/replace', '(str/replace s old new) -> str', (xs) => {
      const sv = reqT('str/replace', xs[0], 'str'), ov = reqT('str/replace', xs[1], 'str'), nv = reqT('str/replace', xs[2], 'str');
      const sb0 = valStrBytes(sv), ob0 = valStrBytes(ov), nb0 = valStrBytes(nv);
      if (ob0.length > 0 && nb0.length > ob0.length) {
        let count = 0, p0 = 0;
        while ((p0 = bytesIndexOf(sb0, ob0, p0)) >= 0) { count++; p0 += ob0.length; if (sb0.length + count * (nb0.length - ob0.length) > maxAllocBytes) chargeAlloc(maxAllocBytes + 1); }
        chargeAlloc(sb0.length + count * (nb0.length - ob0.length));
      }`,
  'precharge-str-replace'
);

s = replaceOnce(
  s,
  `    defB('str/repeat', '(str/repeat s n) -> str', (xs) => {
      const sv = reqT('str/repeat', xs[0], 'str');
      const n = Math.max(0, Number(reqT('str/repeat', xs[1], 'int').v));
      if (!sv.bytes) return mkStr(sv.v.repeat(n));`,
  `    defB('str/repeat', '(str/repeat s n) -> str', (xs) => {
      const sv = reqT('str/repeat', xs[0], 'str');
      const n = Math.max(0, Number(reqT('str/repeat', xs[1], 'int').v));
      chargeAlloc(valStrBytes(sv).length * n);
      if (!sv.bytes) return mkStr(sv.v.repeat(n));`,
  'precharge-str-repeat'
);

s = replaceOnce(
  s,
  `    defB('range', '(range [start] end [step]) -> list', (xs) => {
      let s = 0n, e = 0n, step = 1n;
      if (xs.length === 1) e = reqT('range', xs[0], 'int').v;
      else { s = reqT('range', xs[0], 'int').v; e = reqT('range', xs[1], 'int').v; if (xs[2]) step = reqT('range', xs[2], 'int').v; }
      if (step === 0n) throw new ShimuError('range: step must not be 0');
      if (step > 0n && e > s && ((e - s + step - 1n) / step) > 1000000n) throw new ShimuError('range: length exceeds limit (1000000)');
      if (step < 0n && s > e && ((s - e - step - 1n) / (-step)) > 1000000n) throw new ShimuError('range: length exceeds limit (1000000)');
      const out = [];`,
  `    defB('range', '(range [start] end [step]) -> list', (xs) => {
      let s = 0n, e = 0n, step = 1n;
      if (xs.length === 1) e = reqT('range', xs[0], 'int').v;
      else { s = reqT('range', xs[0], 'int').v; e = reqT('range', xs[1], 'int').v; if (xs[2]) step = reqT('range', xs[2], 'int').v; }
      if (step === 0n) throw new ShimuError('range: step must not be 0');
      const cnt = (step > 0n && e > s) ? ((e - s + step - 1n) / step) : (step < 0n && s > e) ? ((s - e - step - 1n) / (-step)) : 0n;
      if (cnt > 1000000n) throw new ShimuError('range: length exceeds limit (1000000)');
      chargeAlloc(Number(cnt) * 16);
      const out = [];`,
  'precharge-range'
);

s = replaceOnce(
  s,
  `    defB('list/repeat', '(list/repeat n val) -> list', (xs) => {
      const n = Math.max(0, Number(reqT('list/repeat', xs[0], 'int').v));
      return mkList(Array.from({ length: n }, () => xs[1]));
    });`,
  `    defB('list/repeat', '(list/repeat n val) -> list', (xs) => {
      const n = Math.max(0, Number(reqT('list/repeat', xs[0], 'int').v));
      chargeAlloc(n * 16);
      return mkListOwn(Array.from({ length: n }, () => xs[1]));
    });`,
  'precharge-list-repeat'
);

// 6B-C1: Charge map, assoc (MapVal), map/merge, list/group-by, list/frequencies, map/from-entries!
s = replaceOnce(
  s,
  `    defB('map', '(map k v ...) -> map', (xs) => {
      if (xs.length % 2 !== 0) throw new ShimuError('map: even number of arguments required');
      const m = mkMap();
      for (let i = 0; i < xs.length; i += 2) m.v.set(valToMapKey(xs[i]), xs[i + 1]);
      return m;
    });`,
  `    defB('map', '(map k v ...) -> map', (xs) => {
      if (xs.length % 2 !== 0) throw new ShimuError('map: even number of arguments required');
      chargeAlloc((xs.length >> 1) * 32 + 32);
      const m = mkMap();
      for (let i = 0; i < xs.length; i += 2) m.v.set(valToMapKey(xs[i]), xs[i + 1]);
      return m;
    });`,
  'chargeAlloc-map'
);

s = replaceOnce(
  s,
  `    defB('map/merge', '(map/merge m1 m2 ...) -> map', (xs) => {
      const m = mkMap();
      for (const arg of xs) for (const [k, v] of reqT('map/merge', arg, 'map').v) m.v.set(k, v);
      return m;
    });`,
  `    defB('map/merge', '(map/merge m1 m2 ...) -> map', (xs) => {
      const m = mkMap();
      for (const arg of xs) {
        const am = reqT('map/merge', arg, 'map').v;
        chargeAlloc(am.size * 32);
        for (const [k, v] of am) m.v.set(k, v);
      }
      return m;
    });`,
  'chargeAlloc-map-merge'
);

s = replaceOnce(
  s,
  `    defB('list/group-by', '(list/group-by key-fn xs) -> map', (xs, env) => {
      const m = mkMap();
      for (const el of reqT('list/group-by', xs[1], 'list').v) {
        const k = valToMapKey(callFn(xs[0], [el], env));
        if (!m.v.has(k)) m.v.set(k, mkList([]));
        m.v.get(k).v.push(el);
      }
      return m;
    });
    defB('list/frequencies', '(list/frequencies xs) -> map', (xs) => {
      const m = mkMap();
      for (const el of reqT('list/frequencies', xs[0], 'list').v) {
        const k = valToMapKey(el);
        m.v.set(k, mkInt((m.v.has(k) ? m.v.get(k).v : 0n) + 1n));
      }
      return m;
    });`,
  `    defB('list/group-by', '(list/group-by key-fn xs) -> map', (xs, env) => {
      const m = mkMap();
      for (const el of reqT('list/group-by', xs[1], 'list').v) {
        chargeStep(); chargeAlloc(32);
        const k = valToMapKey(callFn(xs[0], [el], env));
        if (!m.v.has(k)) m.v.set(k, mkList([]));
        m.v.get(k).v.push(el);
      }
      return m;
    });
    defB('list/frequencies', '(list/frequencies xs) -> map', (xs) => {
      const m = mkMap();
      for (const el of reqT('list/frequencies', xs[0], 'list').v) {
        chargeStep(); chargeAlloc(32);
        const k = valToMapKey(el);
        m.v.set(k, mkInt((m.v.has(k) ? m.v.get(k).v : 0n) + 1n));
      }
      return m;
    });`,
  'chargeAlloc-group-freq'
);

s = replaceOnce(
  s,
  `        for (let c = 1; c < iters; c++) {
          u = hmacBytes(sha256Bytes, 64, pass, u);`,
  `        for (let c = 1; c < iters; c++) {
          chargeStep(10);
          u = hmacBytes(sha256Bytes, 64, pass, u);`,
  'chargeStep-pbkdf2'
);

// 6B-M4: import filters \0gs: and passes resolved fileName!
s = replaceOnce(
  s,
  `        const forms = parseProgram(stripNulU8(vfsReadU8(resolved)));`,
  `        const forms = parseProgram(stripNulU8(vfsReadU8(resolved)), resolved);`,
  'import-filename'
);
s = replaceOnce(
  s,
  `      const keys = Array.from(menv.map.keys()).filter((k) => !k.startsWith('_')).sort();`,
  `      const keys = Array.from(menv.map.keys()).filter((k) => !k.startsWith('_') && !k.startsWith('\\0gs:')).sort();`,
  'import-filter-gs'
);

// 6B-H1: audio/synth, audio/seq, gfx/fb, gfxLine, gfx/circle, gfx/to-bmp, gfx/to-ppm, gfx/loop, str/pad!
s = replaceOnce(
  s,
  `      const ns = Math.max(1, Math.min(2646000, Math.floor(sr * dur / 1000)));
      const out = new Array(ns);`,
  `      const ns = Math.max(1, Math.min(2646000, Math.floor(sr * dur / 1000)));
      chargeAlloc(ns * 16);
      chargeStep(Math.ceil(ns / 32));
      const out = new Array(ns);`,
  'precharge-audio-synth'
);

s = replaceOnce(
  s,
  `        if (total + ns > 2646000) throw new ShimuError('audio/seq: output exceeds 2646000 sample limit');
        total += ns;`,
  `        if (total + ns > 2646000) throw new ShimuError('audio/seq: output exceeds 2646000 sample limit');
        chargeAlloc(ns * 16);
        chargeStep(Math.ceil(ns / 32));
        total += ns;`,
  'precharge-audio-seq'
);

s = replaceOnce(
  s,
  `      let err = dx - dy; const half = (th / 2) | 0;
      for (;;) {
        if (th === 1) gfxPut(fb, x0, y0, c); else gfxFillRect(fb, x0 - half, y0 - half, th, th, c);
        if (x0 === x1 && y0 === y1) break;`,
  `      let err = dx - dy; const half = (th / 2) | 0;
      const maxStepsLine = Math.max(dx, dy) + 1;
      chargeStep(Math.ceil(maxStepsLine / 16));
      for (;;) {
        if (th === 1) gfxPut(fb, x0, y0, c); else gfxFillRect(fb, x0 - half, y0 - half, th, th, c);
        if (x0 === x1 && y0 === y1) break;`,
  'chargeStep-gfxLine'
);

s = replaceOnce(
  s,
  `      const id = gfxNextFb++;
      const px = new Uint32Array(w * h); px.fill(c >>> 0);`,
  `      chargeAlloc(w * h * 4);
      const id = gfxNextFb++;
      const px = new Uint32Array(w * h); px.fill(c >>> 0);`,
  'precharge-gfx-fb'
);

s = replaceOnce(
  s,
  `      else if (r > 0) {
        if (fill) {
          const r2 = r * r;
          for (let dy = -r; dy <= r; dy++) {
            let dx = 0; while ((dx + 1) * (dx + 1) + dy * dy <= r2) dx++;
            gfxFillRect(fb, cx - dx, cy + dy, dx * 2 + 1, 1, c);
          }
        } else {
          let x = r, y = 0, d = 1 - r;
          while (x >= y) {`,
  `      else if (r > 0) {
        const dyMin = Math.max(-r, -cy), dyMax = Math.min(r, fb.h - 1 - cy);
        if (fill) {
          const r2 = r * r;
          for (let dy = dyMin; dy <= dyMax; dy++) {
            chargeStep();
            const dx = Math.floor(Math.sqrt(Math.max(0, r2 - dy * dy)));
            gfxFillRect(fb, cx - dx, cy + dy, dx * 2 + 1, 1, c);
          }
        } else {
          chargeStep(Math.ceil(r / 16));
          let x = r, y = 0, d = 1 - r;
          while (x >= y) {
            if ((y & 63) === 0) chargeStep();`,
  'bound-charge-gfx-circle'
);

s = replaceOnce(
  s,
  `      const rb = fb.w * 3, pad = (4 - (rb & 3)) & 3, st = rb + pad, isz = st * fb.h, tot = 54 + isz;
      const b = new Uint8Array(tot);`,
  `      const rb = fb.w * 3, pad = (4 - (rb & 3)) & 3, st = rb + pad, isz = st * fb.h, tot = 54 + isz;
      chargeAlloc(tot * 16 + tot);
      const b = new Uint8Array(tot);`,
  'precharge-gfx-to-bmp'
);

s = replaceOnce(
  s,
  `      const hdr = strToBytes('P6\\n' + fb.w + ' ' + fb.h + '\\n255\\n');
      const out = [];`,
  `      const hdr = strToBytes('P6\\n' + fb.w + ' ' + fb.h + '\\n255\\n');
      chargeAlloc((hdr.length + fb.px.length * 3) * 16);
      const out = [];`,
  'precharge-gfx-to-ppm'
);

// 6B-C1: Wrap browser gfx/loop tick in withFuelHook!
s = replaceOnce(
  s,
  `              const rv = callFn(fn, [mkInt(frame++)], env);`,
  `              const rv = withFuelHook(() => callFn(fn, [mkInt(frame++)], env));`,
  'gfx-loop-withFuelHook'
);

s = replaceOnce(
  s,
  `      if (width <= sb.length) return xs[0];
      const need = width - sb.length;`,
  `      if (width <= sb.length) return xs[0];
      chargeAlloc(width);
      const need = width - sb.length;`,
  'precharge-str-pad'
);

// 7. Strict record helpers + len/empty?/get/has?/assoc(with MapVal alloc!)/dissoc/keys/vals/get-in/assoc-in/update/update-in
s = replaceOnce(
  s,
  `    defB('len', '(len x) -> int', (xs) => {
      const v = xs[0];
      if (v.t === 'list') return mkInt(v.v.length);
      if (v.t === 'map') return mkInt(v.v.size);
      if (v.t === 'str') return mkInt(valStrBytes(v).length);
      throw new ShimuError('len: expected list, map, or str');
    });
    defB('empty?', '(empty? x) -> bool', (xs) => mkBool(reqT('empty?', xs[0].t === 'list' ? mkInt(xs[0].v.length) : xs[0].t === 'map' ? mkInt(xs[0].v.size) : xs[0].t === 'str' ? mkInt(valStrBytes(xs[0]).length) : NIL, 'int').v === 0n));`,
  `    function reqRecordKey(where, v) {
      if (!v || v.t !== 'str') throw new ShimuError(where + ': record field key must be str, got ' + (v ? v.t : 'none'));
      return requireValidUtf8(where, v);
    }
    defB('len', '(len x) -> int', (xs) => {
      const v = xs[0];
      if (v.t === 'list') return mkInt(v.v.length);
      if (v.t === 'map') return mkInt(v.v.size);
      if (v.t === 'record') return mkInt(v.slots.length);
      if (v.t === 'str') return mkInt(valStrBytes(v).length);
      throw new ShimuError('len: expected list, map, record, or str');
    });
    defB('empty?', '(empty? x) -> bool', (xs) => {
      const v = xs[0];
      if (v.t === 'list') return mkBool(v.v.length === 0);
      if (v.t === 'map') return mkBool(v.v.size === 0);
      if (v.t === 'record') return mkBool(v.slots.length === 0);
      if (v.t === 'str') return mkBool(valStrBytes(v).length === 0);
      throw new ShimuError('empty?: expected list, map, record, or str');
    });`,
  'len-empty-record'
);

s = replaceOnce(
  s,
  `    defB('get', '(get m key [default]) -> val', (xs) => {
      const m = reqT('get', xs[0], 'map').v, k = valToMapKey(xs[1]);
      return m.has(k) ? m.get(k) : (xs.length >= 3 ? xs[2] : NIL);
    });
    defB('has?', '(has? m key) -> bool', (xs) => mkBool(reqT('has?', xs[0], 'map').v.has(valToMapKey(xs[1]))));
    defB('assoc', '(assoc m k v ...) -> map', (xs) => {
      if (xs.length < 3 || (xs.length - 1) % 2 !== 0) {
        throw new ShimuError('assoc: expected (assoc map k v ...)');
      }
      const mv = reqT('assoc', xs[0], 'map');`,
  `    defB('get', '(get m key [default]) -> val', (xs) => {
      if (xs[0] && xs[0].t === 'record') {
        const kStr = reqRecordKey('get', xs[1]);
        const idx = xs[0].td.nameToIdx.get(kStr);
        if (idx !== undefined) return xs[0].slots[idx];
        return xs.length >= 3 ? xs[2] : NIL;
      }
      const m = reqT('get', xs[0], 'map').v, k = valToMapKey(xs[1]);
      return m.has(k) ? m.get(k) : (xs.length >= 3 ? xs[2] : NIL);
    });
    defB('has?', '(has? m key) -> bool', (xs) => {
      if (xs[0] && xs[0].t === 'record') return mkBool(xs[0].td.nameToIdx.has(reqRecordKey('has?', xs[1])));
      return mkBool(reqT('has?', xs[0], 'map').v.has(valToMapKey(xs[1])));
    });
    function assocRecord(rec, kStr, val, env) {
      const idx = rec.td.nameToIdx.get(kStr);
      if (idx === undefined) throw new ShimuError('assoc: undeclared field "' + kStr + '" on record ' + rec.td.name);
      const fSpec = rec.td.fields[idx];
      if (!checkTypeContract(fSpec.type, val, env, 0, new Set())) {
        throw new ShimuError('assoc: type mismatch on ' + rec.td.name + '.' + kStr);
      }
      const slots = rec.slots.slice();
      chargeAlloc(slots.length * 16);
      slots[idx] = val;
      return { t: 'record', td: rec.td, slots };
    }
    defB('assoc', '(assoc m k v ...) -> map|record', (xs, env) => {
      if (xs.length < 3 || (xs.length - 1) % 2 !== 0) {
        throw new ShimuError('assoc: expected (assoc map|record k v ...)');
      }
      if (xs[0] && xs[0].t === 'record') {
        let cur = xs[0];
        for (let i = 1; i < xs.length; i += 2) cur = assocRecord(cur, reqRecordKey('assoc', xs[i]), xs[i + 1], env);
        return cur;
      }
      chargeAlloc(((xs.length - 1) >> 1) * 32 + 48);
      const mv = reqT('assoc', xs[0], 'map');`,
  'get-has-assoc-record-and-map-alloc'
);

s = replaceOnce(
  s,
  `    defB('dissoc', '(dissoc m k ...) -> map', (xs) => {
      const m = mkMap(reqT('dissoc', xs[0], 'map').v);
      for (let i = 1; i < xs.length; i++) m.v.delete(valToMapKey(xs[i]));
      return m;
    });
    defB('keys', '(keys m) -> list', (xs) => mkList(Array.from(reqT('keys', xs[0], 'map').v.keys()).map((k) => mkStrFromBytes(rawKeyToBytes(k)))));
    defB('vals', '(vals m) -> list', (xs) => mkList(Array.from(reqT('vals', xs[0], 'map').v.values())));`,
  `    defB('dissoc', '(dissoc m k ...) -> map', (xs) => {
      if (xs[0] && xs[0].t === 'record') throw new ShimuError('dissoc: cannot remove declared field from record ' + xs[0].td.name + '; use record->map');
      const m = mkMap(reqT('dissoc', xs[0], 'map').v);
      for (let i = 1; i < xs.length; i++) m.v.delete(valToMapKey(xs[i]));
      return m;
    });
    defB('keys', '(keys m) -> list', (xs) => {
      if (xs[0] && xs[0].t === 'record') return mkList(xs[0].td.fields.map((f) => mkStr(f.name)));
      return mkList(Array.from(reqT('keys', xs[0], 'map').v.keys()).map((k) => mkStrFromBytes(rawKeyToBytes(k))));
    });
    defB('vals', '(vals m) -> list', (xs) => {
      if (xs[0] && xs[0].t === 'record') return mkList(xs[0].slots.slice());
      return mkList(Array.from(reqT('vals', xs[0], 'map').v.values()));
    });`,
  'dissoc-keys-vals-record'
);

// 6B-M3: get-in, assoc-in, update, update-in ALL preserve T_RECORD invariants!
s = replaceOnce(
  s,
  `        if (cur.t === 'map') {
          const k = valToMapKey(seg);
          if (!cur.v.has(k)) return defv;
          cur = cur.v.get(k);
        } else if (cur.t === 'list') {`,
  `        if (cur.t === 'record') {
          if (seg.t !== 'str') return defv;
          const idx = cur.td.nameToIdx.get(requireValidUtf8('get-in', seg));
          if (idx === undefined) return defv;
          cur = cur.slots[idx];
        } else if (cur.t === 'map') {
          const k = valToMapKey(seg);
          if (!cur.v.has(k)) return defv;
          cur = cur.v.get(k);
        } else if (cur.t === 'list') {`,
  'get-in-record'
);

s = replaceOnce(
  s,
  `    function assocInRec(cur, path, idx, val) {
      const key = path[idx];
      const base = (cur && cur.t === 'map') ? mkMap(cur.v) : mkMap();
      const k = valToMapKey(key);
      if (idx === path.length - 1) {
        base.v.set(k, val);
      } else {
        base.v.set(k, assocInRec(base.v.has(k) ? base.v.get(k) : NIL, path, idx + 1, val));
      }
      return base;
    }
    defB('assoc-in', '(assoc-in m path val) -> map', (xs) => {
      const path = reqT('assoc-in', xs[1], 'list').v;
      if (path.length === 0) return xs[2];
      return assocInRec(xs[0], path, 0, xs[2]);
    });`,
  `    function assocInRec(cur, path, idx, val, env) {
      const key = path[idx];
      if (cur && cur.t === 'record') {
        const kStr = reqRecordKey('assoc-in', key);
        const fi = cur.td.nameToIdx.get(kStr);
        if (fi === undefined) throw new ShimuError('assoc-in: undeclared field "' + kStr + '" on record ' + cur.td.name);
        const nextVal = (idx === path.length - 1) ? val : assocInRec(cur.slots[fi], path, idx + 1, val, env);
        return assocRecord(cur, kStr, nextVal, env);
      }
      const base = (cur && cur.t === 'map') ? mkMap(cur.v) : mkMap();
      const k = valToMapKey(key);
      if (idx === path.length - 1) {
        base.v.set(k, val);
      } else {
        base.v.set(k, assocInRec(base.v.has(k) ? base.v.get(k) : NIL, path, idx + 1, val, env));
      }
      return base;
    }
    defB('assoc-in', '(assoc-in m path val) -> map|record', (xs, env) => {
      const path = reqT('assoc-in', xs[1], 'list').v;
      if (path.length === 0) return xs[2];
      return assocInRec(xs[0], path, 0, xs[2], env);
    });`,
  'assoc-in-record'
);

s = replaceOnce(
  s,
  `      if (xs[0].t === 'list') {
        const idx = gi('update', xs[1]);
        const arr = xs[0].v.slice();
        if (idx < 0 || idx >= arr.length) throw new ShimuError('update: list index out of range');
        arr[idx] = callFn(fn, [arr[idx]], env);
        return mkList(arr);
      }
      const m = xs[0].t === 'nil' ? mkMap() : mkMap(reqT('update', xs[0], 'map').v);`,
  `      if (xs[0].t === 'record') {
        const kStr = reqRecordKey('update', xs[1]);
        const idx = xs[0].td.nameToIdx.get(kStr);
        if (idx === undefined) throw new ShimuError('update: undeclared field "' + kStr + '"');
        return assocRecord(xs[0], kStr, callFn(fn, [xs[0].slots[idx]], env), env);
      }
      if (xs[0].t === 'list') {
        const idx = gi('update', xs[1]);
        const arr = xs[0].v.slice();
        if (idx < 0 || idx >= arr.length) throw new ShimuError('update: list index out of range');
        arr[idx] = callFn(fn, [arr[idx]], env);
        return mkList(arr);
      }
      const m = xs[0].t === 'nil' ? mkMap() : mkMap(reqT('update', xs[0], 'map').v);`,
  'update-record'
);

s = replaceOnce(
  s,
  `      let cur = xs[0];
      for (const seg of path) {
        if (cur && cur.t === 'map') { const k = valToMapKey(seg); cur = cur.v.has(k) ? cur.v.get(k) : NIL; }
        else { cur = NIL; break; }
      }
      const nv = callFn(fn, [cur], env);
      return assocInRec(xs[0], path, 0, nv);`,
  `      let cur = xs[0];
      for (const seg of path) {
        if (cur && cur.t === 'record') {
          const kStr = reqRecordKey('update-in', seg);
          const fi = cur.td.nameToIdx.get(kStr);
          cur = fi !== undefined ? cur.slots[fi] : NIL;
        } else if (cur && cur.t === 'map') { const k = valToMapKey(seg); cur = cur.v.has(k) ? cur.v.get(k) : NIL; }
        else { cur = NIL; break; }
      }
      const nv = callFn(fn, [cur], env);
      return assocInRec(xs[0], path, 0, nv, env);`,
  'update-in-record'
);

// 8. Ring-3 PL Runtime (6B-M5 missing-arg ShimuError guards + strict contract/record validation)
const PL_RUNTIME_ADDON = `
    // ---- Ring-3 Reflective Metaprogramming & Generative Types (Hardened v3) -
    const PRIMITIVE_TYPES = new Set(['any', 'nil', 'bool', 'int', 'str', 'sym', 'list', 'map', 'fn', 'record']);
    const MAX_TYPE_DEPTH = 64;

    function isValidTypeContract(c) {
      if (!c || c.t === 'nil') return true;
      if ((c.t === 'str' || c.t === 'sym') && !c._gsId) return PRIMITIVE_TYPES.has(c.v);
      return c.t === 'record-type' || c.t === 'union-type' || c.t === 'type-contract';
    }

    function checkTypeContract(contract, val, env, depth, activeRefs) {
      chargeStep();
      if (depth > MAX_TYPE_DEPTH) throw new ShimuError('E_TYPE_DEPTH: type contract nesting exceeded ' + MAX_TYPE_DEPTH);
      if (!val) throw new ShimuError('type/check: missing value argument');
      if (!contract || contract.t === 'nil') return true;
      if ((contract.t === 'str' || contract.t === 'sym') && !contract._gsId) {
        const tn = contract.v;
        if (tn === 'any') return true;
        if (tn === 'fn') return val.t === 'fn' || val.t === 'builtin';
        return val.t === tn;
      }
      if (contract.t === 'record-type') return val.t === 'record' && val.td.id === contract.id;
      if (contract.t === 'union-type') {
        if (val.t !== 'record') return false;
        for (const vtd of contract.variants.values()) if (val.td.id === vtd.id) return true;
        return false;
      }
      if (contract.t === 'type-contract') {
        if (contract.kind === 'list-of') {
          if (val.t !== 'list') return false;
          for (const el of val.v) if (!checkTypeContract(contract.elem, el, env, depth + 1, new Set())) return false;
          return true;
        }
        if (contract.kind === 'map-of') {
          if (val.t !== 'map') return false;
          for (const [k, v] of val.v) {
            if (!checkTypeContract(contract.kType, mkStrFromBytes(rawKeyToBytes(k)), env, depth + 1, new Set())) return false;
            if (!checkTypeContract(contract.vType, v, env, depth + 1, new Set())) return false;
          }
          return true;
        }
        if (contract.kind === 'maybe') return val.t === 'nil' || checkTypeContract(contract.elem, val, env, depth + 1, activeRefs);
        if (contract.kind === 'ref') {
          if (activeRefs.has(contract)) throw new ShimuError('E_TYPE_CYCLE: cyclic type/ref detected');
          activeRefs.add(contract);
          try {
            const target = callFn(contract.thunk, [], env);
            if (!isValidTypeContract(target)) throw new ShimuError('type/ref: thunk did not return valid type contract');
            return checkTypeContract(target, val, env, depth + 1, activeRefs);
          } finally { activeRefs.delete(contract); }
        }
      }
      return false;
    }

    const RESERVED_LITERALS = new Set(['nil', 'true', 'false']);
    defB('to-sym', '(to-sym s) -> sym', (xs) => {
      if (xs.length !== 1) throw new ShimuError('to-sym: expected 1 arg');
      const sv = requireValidUtf8('to-sym', reqT('to-sym', xs[0], 'str'));
      if (!sv || /[\\x00-\\x20\\x7f()"';,\`]/.test(sv) || RESERVED_LITERALS.has(sv) || /^-?(?:[0-9]+|0[xX][0-9a-fA-F]+)$/.test(sv)) {
        throw new ShimuError('to-sym: invalid symbol "' + sv + '"');
      }
      return mkSym(sv);
    });
    defB('type/list-of', '(type/list-of T) -> type-contract', (xs) => {
      if (xs.length !== 1 || !isValidTypeContract(xs[0])) throw new ShimuError('type/list-of: invalid element type contract');
      return { t: 'type-contract', kind: 'list-of', elem: xs[0] };
    });
    defB('type/map-of', '(type/map-of K V) -> type-contract', (xs) => {
      if (xs.length !== 2) throw new ShimuError('type/map-of: expected 2 args');
      const kn = normTypeName(xs[0]);
      if (kn !== 'str' && kn !== 'any') throw new ShimuError('type/map-of: Shimu maps are string-keyed; key type must be "str" or "any"');
      if (!isValidTypeContract(xs[1])) throw new ShimuError('type/map-of: invalid value type contract');
      return { t: 'type-contract', kind: 'map-of', kType: xs[0], vType: xs[1] };
    });
    defB('type/maybe', '(type/maybe T) -> type-contract', (xs) => {
      if (xs.length !== 1 || !isValidTypeContract(xs[0])) throw new ShimuError('type/maybe: invalid inner type contract');
      return { t: 'type-contract', kind: 'maybe', elem: xs[0] };
    });
    defB('type/ref', '(type/ref thunk) -> type-contract', (xs) => {
      if (xs.length !== 1 || !xs[0] || (xs[0].t !== 'fn' && xs[0].t !== 'builtin')) throw new ShimuError('type/ref: expected thunk fn');
      return { t: 'type-contract', kind: 'ref', thunk: xs[0] };
    });
    defB('type/check', '(type/check T val) -> bool', (xs, env) => {
      if (xs.length !== 2) throw new ShimuError('type/check: expected 2 args');
      if (!isValidTypeContract(xs[0])) throw new ShimuError('type/check: invalid type contract');
      return mkBool(checkTypeContract(xs[0], xs[1], env, 0, new Set()));
    });

    defB('record/define', '(record/define name fields-spec [meta]) -> record-type', (xs) => {
      if (xs.length < 2 || xs.length > 3) throw new ShimuError('record/define: expected 2..3 args');
      const name = xs[0].t === 'sym' ? xs[0].v : requireValidUtf8('record/define', reqT('record/define', xs[0], 'str'));
      const fList = reqT('record/define', xs[1], 'list').v;
      if (xs.length === 3 && xs[2].t !== 'map' && xs[2].t !== 'nil') throw new ShimuError('record/define: meta must be map or nil');
      const meta = (xs[2] && xs[2].t === 'map') ? xs[2] : mkMap();
      const fields = [];
      const nameToIdx = new Map();
      for (let i = 0; i < fList.length; i++) {
        const fm = reqT('record/define field', fList[i], 'map').v;
        const fname = reqRecordKey('record/define field name', fm.get(strToRawKey('name')));
        if (nameToIdx.has(fname)) throw new ShimuError('record/define: duplicate field "' + fname + '"');
        const ftype = fm.has(strToRawKey('type')) ? fm.get(strToRawKey('type')) : mkStr('any');
        if (!isValidTypeContract(ftype)) throw new ShimuError('record/define: invalid type contract for field "' + fname + '"');
        const rawThunk = fm.get(strToRawKey('default-thunk'));
        let defThunk = null;
        if (rawThunk && rawThunk.t !== 'nil') {
          if (rawThunk.t !== 'fn' && rawThunk.t !== 'builtin') throw new ShimuError('record/define: default-thunk for "' + fname + '" must be fn or nil');
          defThunk = rawThunk;
        }
        const hasDef = (defThunk !== null) || fm.has(strToRawKey('default'));
        const defVal = fm.has(strToRawKey('default')) ? fm.get(strToRawKey('default')) : NIL;
        const rawMeta = fm.get(strToRawKey('meta'));
        if (rawMeta && rawMeta.t !== 'map' && rawMeta.t !== 'nil') throw new ShimuError('record/define: field meta must be map or nil');
        const fmeta = (rawMeta && rawMeta.t === 'map') ? rawMeta : mkMap();
        nameToIdx.set(fname, i);
        fields.push({ name: fname, type: ftype, has_default: hasDef, default_thunk: defThunk, default_val: defVal, meta: fmeta });
      }
      return { t: 'record-type', id: nextTypeId++, name, fields, nameToIdx, meta };
    });

    defB('record/make', '(record/make td values-map) -> record', (xs, env) => {
      if (xs.length !== 2) throw new ShimuError('record/make: expected 2 args');
      const td = reqT('record/make', xs[0], 'record-type');
      const vm = reqT('record/make', xs[1], 'map').v;
      for (const rk of vm.keys()) {
        const kStr = requireValidUtf8('record/make key', mkStrFromBytes(rawKeyToBytes(rk)));
        if (!td.nameToIdx.has(kStr)) throw new ShimuError('record/make: undeclared field "' + kStr + '" for ' + td.name);
      }
      const slots = new Array(td.fields.length);
      chargeAlloc(slots.length * 16 + 24);
      for (let i = 0; i < td.fields.length; i++) {
        const f = td.fields[i];
        const rk = strToRawKey(f.name);
        let val;
        if (vm.has(rk)) val = vm.get(rk);
        else if (f.has_default) val = f.default_thunk ? callFn(f.default_thunk, [], env) : f.default_val;
        else throw new ShimuError('record/make: missing required field "' + f.name + '" for ' + td.name);
        if (!checkTypeContract(f.type, val, env, 0, new Set())) throw new ShimuError('record/make: type mismatch on ' + td.name + '.' + f.name);
        slots[i] = val;
      }
      return { t: 'record', td, slots };
    });

    defB('record?', '(record? x) -> bool', (xs) => mkBool(xs[0] && xs[0].t === 'record'));
    defB('record-type?', '(record-type? x) -> bool', (xs) => mkBool(xs[0] && xs[0].t === 'record-type'));
    defB('record/type', '(record/type r) -> record-type', (xs) => reqT('record/type', xs[0], 'record').td);
    defB('record/is?', '(record/is? r td) -> bool', (xs) => {
      if (!xs[0] || xs[0].t !== 'record' || !xs[1]) return FALSE;
      if (xs[1].t === 'record-type') return mkBool(xs[0].td.id === xs[1].id);
      if (xs[1].t === 'union-type') { for (const vtd of xs[1].variants.values()) if (xs[0].td.id === vtd.id) return TRUE; return FALSE; }
      return FALSE;
    });
    defB('record/name', '(record/name td-or-r) -> str', (xs) => {
      if (xs.length !== 1 || !xs[0]) throw new ShimuError('record/name: expected 1 arg');
      if (xs[0].t === 'record') return mkStr(xs[0].td.name);
      if (xs[0].t === 'record-type' || xs[0].t === 'union-type') return mkStr(xs[0].name);
      throw new ShimuError('record/name: expected record, record-type, or union-type');
    });
    defB('record->map', '(record->map r) -> map', (xs) => {
      const r = reqT('record->map', xs[0], 'record');
      const m = mkMap();
      chargeAlloc(r.td.fields.length * 32);
      for (let i = 0; i < r.td.fields.length; i++) m.v.set(strToRawKey(r.td.fields[i].name), r.slots[i]);
      return m;
    });
    defB('fields', '(fields td-or-r) -> list of field maps', (xs) => {
      if (xs.length !== 1 || !xs[0]) throw new ShimuError('fields: expected 1 arg');
      const td = xs[0].t === 'record' ? xs[0].td : reqT('fields', xs[0], 'record-type');
      return mkList(td.fields.map((f) => mkMap([
        ['name', mkStr(f.name)], ['type', f.type], ['has-default?', mkBool(f.has_default)], ['meta', f.meta],
      ])));
    });

    defB('union/define', '(union/define name variants-map) -> union-type', (xs) => {
      if (xs.length !== 2) throw new ShimuError('union/define: expected 2 args');
      const name = xs[0].t === 'sym' ? xs[0].v : requireValidUtf8('union/define', reqT('union/define', xs[0], 'str'));
      const vm = reqT('union/define', xs[1], 'map').v;
      const variants = new Map();
      for (const [k, v] of vm) {
        const vname = requireValidUtf8('union/define variant', mkStrFromBytes(rawKeyToBytes(k)));
        variants.set(vname, reqT('union/define variant', v, 'record-type'));
      }
      return { t: 'union-type', id: nextTypeId++, name, variants };
    });
    defB('union?', '(union? x) -> bool', (xs) => mkBool(xs[0] && xs[0].t === 'union-type'));
    defB('union/variants', '(union/variants u) -> map', (xs) => {
      const u = reqT('union/variants', xs[0], 'union-type');
      const m = mkMap();
      for (const [k, v] of u.variants) m.v.set(strToRawKey(k), v);
      return m;
    });

    defB('syn-close', '(syn-close sym) -> syn-closure', (xs, env) => ({ t: 'syn-closure', sym: reqT('syn-close', xs[0], 'sym').v, env }));
    defB('syn-closure?', '(syn-closure? x) -> bool', (xs) => mkBool(xs[0] && xs[0].t === 'syn-closure'));
    defB('macro/resolve', '(macro/resolve sym [not-found]) -> val', (xs) => {
      if (callSiteEnvStack.length === 0) throw new ShimuError('macro/resolve: only valid during macro expansion');
      if (!xs[0] || xs[0].t !== 'sym') throw new ShimuError('macro/resolve: expected plain call-site sym, got ' + (xs[0] ? xs[0].t : 'none'));
      const cEnv = callSiteEnvStack[callSiteEnvStack.length - 1];
      const v = envGet(cEnv, symEnvKey(xs[0]));
      return (v !== null && v !== SHADOW_SENTINEL) ? v : (xs.length >= 2 ? xs[1] : NIL);
    });
    defB('ast/span', '(ast/span form) -> map|nil', (xs) => {
      const sp = xs[0] && xs[0]._span;
      if (!sp) return NIL;
      return mkMap([['file', mkStr(sp.file)], ['line', mkInt(sp.line)], ['col', mkInt(sp.col)]]);
    });
    defB('fn/info', '(fn/info f) -> map', (xs) => {
      const f = xs[0];
      if (!f || (f.t !== 'fn' && f.t !== 'macro')) throw new ShimuError('fn/info: expected fn or macro');
      const idx = f.params.indexOf('&');
      const variadic = idx >= 0;
      const doc = (f.body.length > 1 && f.body[0].t === 'str') ? f.body[0] : NIL;
      const sp = f._span ? mkMap([['file', mkStr(f._span.file)], ['line', mkInt(f._span.line)], ['col', mkInt(f._span.col)]]) : NIL;
      return mkMap([
        ['kind', mkStr(f.t)], ['name', mkStr(f.name || 'anon')],
        ['params', mkList(f.params.map((p) => mkSym(p.startsWith('\\0gs:') ? 'gensym' : p)))],
        ['variadic?', mkBool(variadic)], ['doc', doc], ['span', sp], ['body', mkList(f.body)],
      ]);
    });

    if (opts.extraBuiltins && typeof opts.extraBuiltins === 'object') {
      for (const [bName, bDef] of Object.entries(opts.extraBuiltins)) {
        if (typeof bDef === 'function') defB(bName, '(' + bName + ' ...)', bDef);
        else if (bDef && typeof bDef.fn === 'function') defB(bName, bDef.sig || '(' + bName + ' ...)', bDef.fn);
      }
    }
`;

s = replaceOnce(
  s,
  `    const rangeBuiltin = rootEnv.map.get('range');
    // ---- Evaluator ----------------------------------------------------------`,
  PL_RUNTIME_ADDON + `
    const rangeBuiltin = rootEnv.map.get('range');
    // ---- Evaluator ----------------------------------------------------------`,
  'inject-pl-runtime'
);

// 9. Hardened v3 evalSynQuasiquote (closing ALL 6 6B-H2 bugs!), macroexpandAll (6B-M1), evalNode, for-range symEnvKey, try, withFuelHook!
s = replaceOnce(
  s,
  `    let evalDepth = 0;
    function evalNode(node, env) {
      const nt = node.t;
      if (nt !== 'list' && nt !== 'sym') return node;
      if (nt === 'sym') {
        const v = envGet(env, node.v);
        if (v !== null) return v;
        const hints = suggestSymbol(env, node.v);
        throw new ShimuError('unbound symbol: ' + node.v + (hints.length ? ' (did you mean: ' + hints.join(', ') + '?)' : ''));
      }
      if (++evalDepth > 1024) { evalDepth--; throw new ShimuError('recursion limit exceeded'); }
      try {
        if (node.v.length === 0) return node;
        const head = node.v[0];
        const rest = node.v.slice(1);
        if (head.t === 'sym') {
          switch (head.v) {
            case 'quote': return rest[0] || NIL;
            case 'quasiquote': return evalQuasiquote(rest[0] || NIL, env);`,
  `    const SPECIAL_FORMS = new Set([
      'quote', 'quasiquote', 'syn-quasiquote', 'def', 'set!', 'fn', 'defn', 'defmacro',
      'let', 'if', 'when', 'unless', 'cond', 'do', 'and', 'or', 'defined?',
      'break', 'continue', 'return', 'recur', 'while', 'for', 'loop', 'try', '->', '->>',
    ]);

    function symKeyOf(where, v) {
      if (v && v.t === 'sym') return symEnvKey(v);
      if (v && v.t === 'syn-closure') return v.sym;
      throw new ShimuError(where + ': expected sym, got ' + (v ? v.t : 'none'));
    }

    function isUnquoteForm(n) { return n && n.t === 'list' && n.v.length === 2 && n.v[0].t === 'sym' && n.v[0].v === 'unquote'; }
    function isSpliceForm(n) { return n && n.t === 'list' && n.v.length === 2 && n.v[0].t === 'sym' && n.v[0].v === 'unquote-splicing'; }

    function evalSynQuasiquote(node, defEnv, evalEnv, autoSyms, qd, localMap, inQuote) {
      chargeStep();
      if (node.t === 'sym') {
        if (qd > 0 || inQuote) return node;
        if (localMap && localMap.has(node.v)) return localMap.get(node.v);
        if (node.v.endsWith('#') && node.v.length > 1) {
          if (!autoSyms.has(node.v)) autoSyms.set(node.v, mkGensym(node.v.slice(0, -1), ++gensymCounter));
          return autoSyms.get(node.v);
        }
        if (SPECIAL_FORMS.has(node.v)) return node;
        return { t: 'syn-closure', sym: node.v, env: defEnv, _span: node._span };
      }
      if (node.t !== 'list' || node.v.length === 0) return node;
      const h = node.v[0];
      const hName = h.t === 'sym' ? h.v : null;

      // Track qd depth on unquote, unquote-splicing, quasiquote, syn-quasiquote!
      if (isUnquoteForm(node)) {
        if (qd === 0) return evalNode(node.v[1], evalEnv);
        return mkList([h, evalSynQuasiquote(node.v[1], defEnv, evalEnv, autoSyms, qd - 1, localMap, inQuote)]);
      }
      if (isSpliceForm(node) && qd > 0) {
        return mkList([h, evalSynQuasiquote(node.v[1], defEnv, evalEnv, autoSyms, qd - 1, localMap, inQuote)]);
      }
      if (node.v.length === 2 && (hName === 'quasiquote' || hName === 'syn-quasiquote')) {
        return mkList([h, evalSynQuasiquote(node.v[1], defEnv, evalEnv, autoSyms, qd + 1, localMap, inQuote)]);
      }
      // Inside quote at qd === 0: keep plain symbols raw (inQuote=true), STILL allow ,x / ,@xs unquoting!
      if (qd === 0 && hName === 'quote') {
        return mkList([h, ...node.v.slice(1).map((x) => evalSynQuasiquote(x, defEnv, evalEnv, autoSyms, 0, localMap, true))]);
      }

      const expandSeq = (items, lmap, iq) => {
        const out = [];
        for (const el of items) {
          if (qd === 0 && isSpliceForm(el)) {
            const spliced = reqT('unquote-splicing', evalNode(el.v[1], evalEnv), 'list').v;
            out.push(...spliced);
          } else {
            out.push(evalSynQuasiquote(el, defEnv, evalEnv, autoSyms, qd, lmap, iq));
          }
        }
        return out;
      };

      const expandBinder = (bNode, targetMap) => {
        if (isUnquoteForm(bNode)) return evalNode(bNode.v[1], evalEnv);
        if (bNode.t === 'sym') {
          if (bNode.v === '&') return bNode;
          if (bNode.v.endsWith('#') && bNode.v.length > 1) {
            if (!autoSyms.has(bNode.v)) autoSyms.set(bNode.v, mkGensym(bNode.v.slice(0, -1), ++gensymCounter));
            return autoSyms.get(bNode.v);
          }
          const fresh = mkGensym(bNode.v, ++gensymCounter);
          targetMap.set(bNode.v, fresh);
          return fresh;
        }
        return evalSynQuasiquote(bNode, defEnv, evalEnv, autoSyms, 0, localMap, false);
      };

      if (qd === 0 && !inQuote) {
        if ((hName === 'let' || hName === 'loop') && node.v.length >= 2) {
          const bindsNode = node.v[1];
          if (isUnquoteForm(bindsNode)) {
            return mkList([h, evalNode(bindsNode.v[1], evalEnv), ...expandSeq(node.v.slice(2), localMap, false)]);
          }
          if (bindsNode.t === 'list') {
            const curMap = new Map(localMap || []);
            const newBinds = [];
            for (const pair of bindsNode.v) {
              if (isSpliceForm(pair)) {
                const sp = reqT('unquote-splicing', evalNode(pair.v[1], evalEnv), 'list').v;
                newBinds.push(...sp);
              } else if (pair.t === 'list' && pair.v.length >= 2) {
                const isRecFn = (hName === 'let' && pair.v[1].t === 'list' && pair.v[1].v.length > 0 && pair.v[1].v[0].t === 'sym' && pair.v[1].v[0].v === 'fn');
                if (isRecFn) {
                  const bSym = expandBinder(pair.v[0], curMap);
                  const initExp = evalSynQuasiquote(pair.v[1], defEnv, evalEnv, autoSyms, 0, curMap, false);
                  newBinds.push(mkList([bSym, initExp]));
                } else {
                  const initExp = evalSynQuasiquote(pair.v[1], defEnv, evalEnv, autoSyms, 0, curMap, false);
                  const bSym = expandBinder(pair.v[0], curMap);
                  newBinds.push(mkList([bSym, initExp]));
                }
              } else {
                newBinds.push(evalSynQuasiquote(pair, defEnv, evalEnv, autoSyms, 0, curMap, false));
              }
            }
            return mkList([h, mkList(newBinds), ...expandSeq(node.v.slice(2), curMap, false)]);
          }
        }
        if ((hName === 'fn' || hName === 'defn' || hName === 'defmacro') && node.v.length >= 2) {
          const pIdx = hName === 'fn' ? 1 : 2;
          const outPrefix = [h];
          if (pIdx === 2) {
            const nm = node.v[1];
            if (isUnquoteForm(nm)) outPrefix.push(evalNode(nm.v[1], evalEnv));
            else if (nm.t === 'sym' && localMap && localMap.has(nm.v)) outPrefix.push(localMap.get(nm.v));
            else if (nm.t === 'sym' && nm.v.endsWith('#') && nm.v.length > 1) {
              if (!autoSyms.has(nm.v)) autoSyms.set(nm.v, mkGensym(nm.v.slice(0, -1), ++gensymCounter));
              outPrefix.push(autoSyms.get(nm.v));
            } else outPrefix.push(nm);
          }
          const bodyMap = new Map(localMap || []);
          const pNode = node.v[pIdx];
          if (isUnquoteForm(pNode)) {
            outPrefix.push(evalNode(pNode.v[1], evalEnv));
          } else if (pNode && pNode.t === 'list') {
            const pOut = [];
            for (const p of pNode.v) {
              if (isSpliceForm(p)) pOut.push(...reqT('unquote-splicing', evalNode(p.v[1], evalEnv), 'list').v);
              else pOut.push(expandBinder(p, bodyMap));
            }
            outPrefix.push(mkList(pOut));
          } else if (pNode) {
            outPrefix.push(evalSynQuasiquote(pNode, defEnv, evalEnv, autoSyms, 0, localMap, false));
          }
          return mkList([...outPrefix, ...expandSeq(node.v.slice(pIdx + 1), bodyMap, false)]);
        }
        if (hName === 'for' && node.v.length >= 2) {
          const sp = node.v[1];
          if (isUnquoteForm(sp)) {
            return mkList([h, evalNode(sp.v[1], evalEnv), ...expandSeq(node.v.slice(2), localMap, false)]);
          }
          if (sp.t === 'list' && sp.v.length === 2) {
            const seqExp = evalSynQuasiquote(sp.v[1], defEnv, evalEnv, autoSyms, 0, localMap, false);
            const bodyMap = new Map(localMap || []);
            const bSym = expandBinder(sp.v[0], bodyMap);
            return mkList([h, mkList([bSym, seqExp]), ...expandSeq(node.v.slice(2), bodyMap, false)]);
          }
        }
        if (hName === 'cond') {
          const out = [h];
          for (const cl of node.v.slice(1)) {
            if (isSpliceForm(cl)) out.push(...reqT('unquote-splicing', evalNode(cl.v[1], evalEnv), 'list').v);
            else if (cl.t === 'list' && cl.v.length >= 1 && cl.v[0].t === 'sym' && cl.v[0].v === 'else') {
              out.push(mkList([cl.v[0], ...expandSeq(cl.v.slice(1), localMap, false)]));
            } else out.push(evalSynQuasiquote(cl, defEnv, evalEnv, autoSyms, 0, localMap, false));
          }
          return mkList(out);
        }
        if (hName === 'try' && node.v.length >= 2) {
          const out = [h, evalSynQuasiquote(node.v[1], defEnv, evalEnv, autoSyms, 0, localMap, false)];
          for (let k = 2; k < node.v.length; k++) {
            const cl = node.v[k];
            if (isSpliceForm(cl)) out.push(...reqT('unquote-splicing', evalNode(cl.v[1], evalEnv), 'list').v);
            else if (cl.t === 'list' && cl.v.length >= 2 && cl.v[0].t === 'sym' && cl.v[0].v === 'catch') {
              const cMap = new Map(localMap || []);
              const eSym = expandBinder(cl.v[1], cMap);
              out.push(mkList([cl.v[0], eSym, ...expandSeq(cl.v.slice(2), cMap, false)]));
            } else if (cl.t === 'list' && cl.v.length >= 1 && cl.v[0].t === 'sym' && cl.v[0].v === 'finally') {
              out.push(mkList([cl.v[0], ...expandSeq(cl.v.slice(1), localMap, false)]));
            } else out.push(evalSynQuasiquote(cl, defEnv, evalEnv, autoSyms, 0, localMap, false));
          }
          return mkList(out);
        }
        if (hName === 'do') {
          // Pre-scan ONLY defn/defmacro for mutual recursion; rename plain def SEQUENTIALLY on encounter!
          const curMap = new Map(localMap || []);
          for (let k = 1; k < node.v.length; k++) {
            const sub = node.v[k];
            if (sub.t === 'list' && sub.v.length >= 2 && sub.v[0].t === 'sym' &&
                (sub.v[0].v === 'defn' || sub.v[0].v === 'defmacro') &&
                sub.v[1].t === 'sym' && !sub.v[1].v.endsWith('#')) {
              curMap.set(sub.v[1].v, mkGensym(sub.v[1].v, ++gensymCounter));
            }
          }
          const out = [h];
          for (let k = 1; k < node.v.length; k++) {
            const sub = node.v[k];
            if (isSpliceForm(sub)) {
              out.push(...reqT('unquote-splicing', evalNode(sub.v[1], evalEnv), 'list').v);
            } else if (sub.t === 'list' && sub.v.length >= 2 && sub.v[0].t === 'sym' && sub.v[0].v === 'def' &&
                       sub.v[1].t === 'sym' && !sub.v[1].v.endsWith('#')) {
              // Expand RHS under curMap BEFORE binding fresh LHS (fixes (do (def old x) (def x 20)))
              const rhs = expandSeq(sub.v.slice(2), curMap, false);
              const fresh = mkGensym(sub.v[1].v, ++gensymCounter);
              curMap.set(sub.v[1].v, fresh);
              out.push(mkList([sub.v[0], fresh, ...rhs]));
            } else {
              out.push(evalSynQuasiquote(sub, defEnv, evalEnv, autoSyms, 0, curMap, false));
            }
          }
          return mkList(out);
        }
        if (hName === 'def' && node.v.length >= 2) {
          const nm = node.v[1];
          const expNm = isUnquoteForm(nm) ? evalNode(nm.v[1], evalEnv)
            : (nm.t === 'sym' && localMap && localMap.has(nm.v)) ? localMap.get(nm.v)
            : (nm.t === 'sym' && nm.v.endsWith('#') && nm.v.length > 1)
              ? (autoSyms.has(nm.v) ? autoSyms.get(nm.v) : (autoSyms.set(nm.v, mkGensym(nm.v.slice(0, -1), ++gensymCounter)), autoSyms.get(nm.v)))
              : nm;
          return mkList([h, expNm, ...expandSeq(node.v.slice(2), localMap, false)]);
        }
      }

      const lv = mkList(expandSeq(node.v, localMap, inQuote));
      if (node._span) lv._span = node._span;
      return lv;
    }

    function expandMacroOnce(form, env) {
      if (!form || form.t !== 'list' || form.v.length === 0) return { expanded: false, form };
      const head = form.v[0];
      let callee = null;
      if (head.t === 'sym') {
        if (SPECIAL_FORMS.has(head.v)) return { expanded: false, form };
        callee = envGet(env, symEnvKey(head));
      } else if (head.t === 'syn-closure') {
        if (SPECIAL_FORMS.has(head.sym)) return { expanded: false, form };
        callee = envGet(head.env, head.sym);
      }
      if (!callee || callee === SHADOW_SENTINEL || callee.t !== 'macro') return { expanded: false, form };
      callSiteEnvStack.push(env);
      try {
        const res = callFn({ t: 'fn', name: callee.name, params: callee.params, body: callee.body, env: callee.env }, form.v.slice(1), env);
        return { expanded: true, form: res };
      } finally { callSiteEnvStack.pop(); }
    }

    function macroexpandFull(form, env, budget) {
      let cur = form;
      for (let step = 0; step < 200; step++) {
        const r = expandMacroOnce(cur, env);
        if (!r.expanded) return cur;
        if (budget && ++budget.count > 2000) throw new ShimuError('E_MACRO_STEPS: macroexpand-all exceeded 2000 cumulative expansions');
        cur = r.form;
      }
      throw new ShimuError('macroexpand: expansion depth exceeded (limit: 200)');
    }

    function macroexpandAll(form, env, budget, depth) {
      chargeStep();
      if (depth > maxEvalDepth) throw new ShimuError('macroexpand-all: recursion limit exceeded');
      const b = budget || { count: 0 };
      const cur = macroexpandFull(form, env, b);
      if (!cur || cur.t !== 'list' || cur.v.length === 0) return cur;
      const head = cur.v[0];
      const kw = head.t === 'sym' ? head.v : (head.t === 'syn-closure' ? head.sym : null);
      if (kw === 'quote' || kw === 'quasiquote' || kw === 'syn-quasiquote' || kw === 'defmacro') return cur;
      if ((kw === 'let' || kw === 'loop') && cur.v.length >= 2 && cur.v[1].t === 'list') {
        const shadow = makeEnv(env);
        const newBinds = [];
        for (const pair of cur.v[1].v) {
          if (pair.t === 'list' && pair.v.length >= 2 && (pair.v[0].t === 'sym' || pair.v[0].t === 'syn-closure')) {
            newBinds.push(mkList([pair.v[0], macroexpandAll(pair.v[1], shadow, b, depth + 1)]));
            shadow.map.set(symKeyOf('macroexpand-all', pair.v[0]), SHADOW_SENTINEL);
          } else newBinds.push(pair);
        }
        return mkList([cur.v[0], mkList(newBinds), ...cur.v.slice(2).map((x) => macroexpandAll(x, shadow, b, depth + 1))]);
      }
      if (kw === 'for' && cur.v.length >= 2 && cur.v[1].t === 'list' && cur.v[1].v.length === 2) {
        const seqExp = macroexpandAll(cur.v[1].v[1], env, b, depth + 1);
        const shadow = makeEnv(env);
        shadow.map.set(symKeyOf('macroexpand-all', cur.v[1].v[0]), SHADOW_SENTINEL);
        return mkList([cur.v[0], mkList([cur.v[1].v[0], seqExp]), ...cur.v.slice(2).map((x) => macroexpandAll(x, shadow, b, depth + 1))]);
      }
      if (kw === 'try' && cur.v.length >= 2) {
        const out = [cur.v[0], macroexpandAll(cur.v[1], env, b, depth + 1)];
        for (let k = 2; k < cur.v.length; k++) {
          const cl = cur.v[k];
          if (cl.t === 'list' && cl.v.length >= 2 && cl.v[0].t === 'sym' && cl.v[0].v === 'catch') {
            const shadow = makeEnv(env);
            shadow.map.set(symKeyOf('macroexpand-all', cl.v[1]), SHADOW_SENTINEL);
            out.push(mkList([cl.v[0], cl.v[1], ...cl.v.slice(2).map((x) => macroexpandAll(x, shadow, b, depth + 1))]));
          } else if (cl.t === 'list' && cl.v.length >= 1 && cl.v[0].t === 'sym' && cl.v[0].v === 'finally') {
            out.push(mkList([cl.v[0], ...cl.v.slice(1).map((x) => macroexpandAll(x, env, b, depth + 1))]));
          } else out.push(macroexpandAll(cl, env, b, depth + 1));
        }
        return mkList(out);
      }
      if ((kw === 'fn' || kw === 'defn') && cur.v.length >= 2) {
        const pIdx = kw === 'defn' ? 2 : 1;
        const shadow = makeEnv(env);
        if (cur.v[pIdx] && cur.v[pIdx].t === 'list') {
          for (const p of cur.v[pIdx].v) {
            if ((p.t === 'sym' || p.t === 'syn-closure') && p.v !== '&') shadow.map.set(symKeyOf('macroexpand-all', p), SHADOW_SENTINEL);
          }
        }
        return mkList([...cur.v.slice(0, pIdx + 1), ...cur.v.slice(pIdx + 1).map((x) => macroexpandAll(x, shadow, b, depth + 1))]);
      }
      return mkList(cur.v.map((el) => macroexpandAll(el, env, b, depth + 1)));
    }

    defB('macroexpand-1', '(macroexpand-1 form) -> form', (xs, env) => expandMacroOnce(xs[0], env).form);
    defB('macroexpand', '(macroexpand form) -> form', (xs, env) => macroexpandFull(xs[0], env));
    defB('macroexpand-all', '(macroexpand-all form) -> form', (xs, env) => macroexpandAll(xs[0], env, { count: 0 }, 0));

    let evalDepth = 0;
    function evalNode(node, env) {
      chargeStep();
      const nt = node.t;
      if (nt === 'syn-closure') {
        const v = envGet(node.env, node.sym);
        if (v !== null && v !== SHADOW_SENTINEL) return v;
        throw new ShimuError('unbound hygienic symbol: ' + node.sym);
      }
      if (nt !== 'list' && nt !== 'sym') return node;
      if (nt === 'sym') {
        const v = envGet(env, symEnvKey(node));
        if (v !== null && v !== SHADOW_SENTINEL) return v;
        const hints = suggestSymbol(env, node.v);
        throw new ShimuError('unbound symbol: ' + node.v + (hints.length ? ' (did you mean: ' + hints.join(', ') + '?)' : ''));
      }
      if (++evalDepth > maxEvalDepth) { evalDepth--; throw new ShimuError('recursion limit exceeded'); }
      try {
        if (node.v.length === 0) return node;
        const head = node.v[0];
        const rest = node.v.slice(1);
        const headKw = head.t === 'sym'
          ? (SPECIAL_FORMS.has(head.v) ? head.v : null)
          : (head.t === 'syn-closure' && SPECIAL_FORMS.has(head.sym) ? head.sym : null);
        if (headKw !== null) {
          switch (headKw) {
            case 'quote': return rest[0] || NIL;
            case 'quasiquote': return evalQuasiquote(rest[0] || NIL, env);
            case 'syn-quasiquote': return evalSynQuasiquote(rest[0] || NIL, env, env, new Map(), 0, null, false);`,
  'evalNode-hygiene-v3'
);

s = replaceOnce(
  s,
  `            case 'def': {
              const name = reqT('def', rest[0], 'sym').v;
              const val = evalNode(rest[1] || NIL, env);
              env.map.set(name, val);
              return val;
            }
            case 'set!': {
              const name = reqT('set!', rest[0], 'sym').v;
              const val = evalNode(rest[1] || NIL, env);
              if (!envSet(env, name, val)) throw new ShimuError('set!: unbound symbol: ' + name);
              return val;
            }
            case 'fn': {
              const params = reqT('fn', rest[0], 'list').v.map((p) => reqT('fn param', p, 'sym').v);
              return { t: 'fn', name: 'anon', params, body: rest.slice(1), env };
            }
            case 'defn': {
              const name = reqT('defn', rest[0], 'sym').v;
              const params = reqT('defn', rest[1], 'list').v.map((p) => reqT('defn param', p, 'sym').v);
              const fn = { t: 'fn', name, params, body: rest.slice(2), env };
              env.map.set(name, fn);
              return fn;
            }
            case 'defmacro': {
              const name = reqT('defmacro', rest[0], 'sym').v;
              const params = reqT('defmacro', rest[1], 'list').v.map((p) => reqT('defmacro param', p, 'sym').v);
              const m = { t: 'macro', name, params, body: rest.slice(2), env };
              env.map.set(name, m);
              return m;
            }
            case 'let': {
              const binds = reqT('let', rest[0], 'list').v;
              const frame = makeEnv(env);
              for (const pair of binds) {
                const pv = reqT('let binding', pair, 'list').v;
                frame.map.set(reqT('let var', pv[0], 'sym').v, evalNode(pv[1] || NIL, frame));
              }`,
  `            case 'def': {
              const name = symKeyOf('def', rest[0]);
              const val = evalNode(rest[1] || NIL, env);
              env.map.set(name, val);
              return val;
            }
            case 'set!': {
              const val = evalNode(rest[1] || NIL, env);
              if (rest[0] && rest[0].t === 'syn-closure') {
                if (!envSet(rest[0].env, rest[0].sym, val)) throw new ShimuError('set!: unbound hygienic symbol: ' + rest[0].sym);
                return val;
              }
              const name = symKeyOf('set!', rest[0]);
              if (!envSet(env, name, val)) throw new ShimuError('set!: unbound symbol: ' + (rest[0] ? rest[0].v : name));
              return val;
            }
            case 'fn': {
              const params = reqT('fn', rest[0], 'list').v.map((p) => symKeyOf('fn param', p));
              return { t: 'fn', name: 'anon', params, body: rest.slice(1), env, _span: node._span };
            }
            case 'defn': {
              const name = symKeyOf('defn', rest[0]);
              const dispName = rest[0].v || rest[0].sym || name;
              const params = reqT('defn', rest[1], 'list').v.map((p) => symKeyOf('defn param', p));
              const fn = { t: 'fn', name: dispName, params, body: rest.slice(2), env, _span: node._span };
              env.map.set(name, fn);
              return fn;
            }
            case 'defmacro': {
              const name = symKeyOf('defmacro', rest[0]);
              const dispName = rest[0].v || rest[0].sym || name;
              const params = reqT('defmacro', rest[1], 'list').v.map((p) => symKeyOf('defmacro param', p));
              const m = { t: 'macro', name: dispName, params, body: rest.slice(2), env, _span: node._span };
              env.map.set(name, m);
              return m;
            }
            case 'let': {
              const binds = reqT('let', rest[0], 'list').v;
              const frame = makeEnv(env);
              for (const pair of binds) {
                const pv = reqT('let binding', pair, 'list').v;
                frame.map.set(symKeyOf('let var', pv[0]), evalNode(pv[1] || NIL, frame));
              }`,
  'special-forms-symKey'
);

s = replaceOnce(
  s,
  `            case 'defined?': {
              if (rest.length !== 1 || rest[0].t !== 'sym') throw new ShimuError('defined?: expected (defined? sym)');
              return mkBool(envGet(env, rest[0].v) !== null);
            }`,
  `            case 'defined?': {
              if (rest.length !== 1) throw new ShimuError('defined?: expected (defined? sym)');
              if (rest[0].t === 'syn-closure') return mkBool(envGet(rest[0].env, rest[0].sym) !== null);
              if (rest[0].t !== 'sym') throw new ShimuError('defined?: expected (defined? sym)');
              return mkBool(envGet(env, symEnvKey(rest[0])) !== null);
            }`,
  'defined?-syn-closure'
);

s = replaceOnce(s, `            case 'while': {\n              let res = NIL;\n              while (true) {`, `            case 'while': {\n              let res = NIL;\n              while (true) {\n                chargeStep();`, 'while-chargeStep');

// 6B-H2 #6: `for` range fast path MUST use symEnvKey!
s = replaceOnce(
  s,
  `            case 'for': {
              if (rest.length < 1 || rest[0].t !== 'list' || rest[0].v.length !== 2 || rest[0].v[0].t !== 'sym')
                throw new ShimuError('for: expected (for (sym seq) body...)');
              const sym = rest[0].v[0].v;
              const seqExpr = rest[0].v[1];
              // Zero-allocation fast path for (for (sym (range ...)) body...) when range is not shadowed
              if (seqExpr.t === 'list' && (seqExpr.v.length === 2 || seqExpr.v.length === 3) &&
                  seqExpr.v[0].t === 'sym' && envGet(env, seqExpr.v[0].v) === rangeBuiltin) {`,
  `            case 'for': {
              if (rest.length < 1 || rest[0].t !== 'list' || rest[0].v.length !== 2 || (rest[0].v[0].t !== 'sym' && rest[0].v[0].t !== 'syn-closure'))
                throw new ShimuError('for: expected (for (sym seq) body...)');
              const sym = symKeyOf('for', rest[0].v[0]);
              const seqExpr = rest[0].v[1];
              if (seqExpr.t === 'list' && (seqExpr.v.length === 2 || seqExpr.v.length === 3) &&
                  seqExpr.v[0].t === 'sym' && envGet(env, symEnvKey(seqExpr.v[0])) === rangeBuiltin) {`,
  'for-range-symEnvKey'
);

s = replaceOnce(s, `                for (let ri = st; ri < en; ri++) {\n                  const frame = makeEnv(env);`, `                for (let ri = st; ri < en; ri++) {\n                  chargeStep();\n                  const frame = makeEnv(env);`, 'for-range-step');
s = replaceOnce(s, `              for (const el of seq) {\n                const frame = makeEnv(env);`, `              for (const el of seq) {\n                chargeStep();\n                const frame = makeEnv(env);`, 'for-seq-step');
s = replaceOnce(
  s,
  `              for (const pair of binds) {
                const pv = reqT('loop', pair, 'list').v;
                if (pv.length !== 2 || pv[0].t !== 'sym') throw new ShimuError('loop: binding must be (sym expr)');
                names.push(pv[0].v);
                frame.map.set(pv[0].v, evalNode(pv[1], frame));
              }
              while (true) {`,
  `              for (const pair of binds) {
                const pv = reqT('loop', pair, 'list').v;
                if (pv.length !== 2 || (pv[0].t !== 'sym' && pv[0].t !== 'syn-closure')) throw new ShimuError('loop: binding must be (sym expr)');
                const kn = symKeyOf('loop', pv[0]);
                names.push(kn);
                frame.map.set(kn, evalNode(pv[1], frame));
              }
              while (true) {
                chargeStep();`,
  'loop-symKey-step'
);

s = replaceOnce(
  s,
  `              if ((!cform && !fform) || (cform && (cform.v.length < 3 || cform.v[1].t !== 'sym')) || (fform && fform.v.length < 2)) {`,
  `              if ((!cform && !fform) || (cform && (cform.v.length < 3 || (cform.v[1].t !== 'sym' && cform.v[1].t !== 'syn-closure'))) || (fform && fform.v.length < 2)) {`,
  'try-catch-accept-sc'
);
s = replaceOnce(s, `                  cframe.map.set(cform.v[1].v, mkStr(err.message || String(err)));`, `                  cframe.map.set(symKeyOf('catch', cform.v[1]), mkStr(err.message || String(err)));`, 'try-catch-symKey');

s = replaceOnce(
  s,
  `        const callee = evalNode(head, env);
        if (callee.t === 'macro') {
          const expanded = callFn({ t: 'fn', name: callee.name, params: callee.params, body: callee.body, env: callee.env }, rest, env);
          return evalNode(expanded, env);
        }`,
  `        const callee = evalNode(head, env);
        if (callee.t === 'macro') {
          callSiteEnvStack.push(env);
          let expanded;
          try { expanded = callFn({ t: 'fn', name: callee.name, params: callee.params, body: callee.body, env: callee.env }, rest, env); }
          finally { callSiteEnvStack.pop(); }
          return evalNode(expanded, env);
        }`,
  'macro-callSiteEnv'
);

s = replaceOnce(
  s,
  `    function run(code, isMd) {
      const blocks = isMd ? extractMarkdownBlocks(code) : [code];
      let last = NIL;
      for (const blk of blocks) {
        const forms = parseProgram(blk);
        try {
          for (const f of forms) last = evalNode(f, userEnv);
        } catch (err) {
          if (err instanceof CtrlSignal) throw strayCtrlErr(err);
          throw err;
        }
      }
      return last;
    }`,
  `    function evalTopLevel(form, env) {
      const exp = macroexpandFull(form, env);
      if (exp && exp.t === 'list' && exp.v.length > 0) {
        const h = exp.v[0];
        const kw = h.t === 'sym' ? h.v : (h.t === 'syn-closure' ? h.sym : null);
        if (kw === 'do') {
          let last = NIL;
          for (let i = 1; i < exp.v.length; i++) last = evalTopLevel(exp.v[i], env);
          return last;
        }
      }
      return evalNode(exp, env);
    }

    function withFuelHook(fn) {
      const prevA = _activeAllocHook, prevS = _activeStepHook;
      _activeAllocHook = chargeAlloc; _activeStepHook = chargeStep;
      try { return fn(); } finally { _activeAllocHook = prevA; _activeStepHook = prevS; }
    }

    function run(code, isMd) {
      return withFuelHook(() => {
        const blocks = isMd ? extractMarkdownBlocks(code) : [code];
        let last = NIL;
        for (const blk of blocks) {
          const forms = parseProgram(blk, opts.fileName || '<eval>');
          try {
            for (const f of forms) last = evalTopLevel(f, userEnv);
          } catch (err) {
            if (err instanceof CtrlSignal) throw strayCtrlErr(err);
            throw err;
          }
        }
        return last;
      });
    }`,
  'run-withFuelHook-v3'
);

s = replaceOnce(s, `      evalNode: (n) => evalNode(n, userEnv),`, `      evalNode: (n) => withFuelHook(() => evalNode(n, userEnv)),`, 'evalNode-withFuelHook');
s = replaceOnce(s, `      trace,\n      sigs\n    };`, `      trace,\n      sigs,\n      fuelStats: () => ({ stepsUsed, allocBytesUsed }),\n    };`, 'fuelStats');

// ============================================================================
// HARDENED v4 PATCHES (Post-Audit #7B: C1..C4, H1..H3, M1..M4, L1)
// ============================================================================
// 1. CoW ListVal/MapVal cloning fuel + mapSetCharged + valScalarKey(_gsId) + FuelError + deepEq(depth,step,type/ref)
s = replaceOnce(s,
  `  class ListVal {
    constructor(arr) { this.t = 'list'; this._a = arr; this._d = null; }
    get v() {
      if (this._a !== null) return this._a;
      const chain = [];
      let cur = this;
      while (cur._a === null) { chain.push(cur._d); cur = cur._d.next; }
      const clone = cur._a.slice();`,
  `  class ListVal {
    constructor(arr) { this.t = 'list'; this._a = arr; this._d = null; }
    get v() {
      if (this._a !== null) return this._a;
      const chain = [];
      let cur = this;
      while (cur._a === null) { chain.push(cur._d); cur = cur._d.next; }
      _noteAlloc(cur._a.length * 16 + 24);
      _noteStep(Math.max(1, cur._a.length >> 6));
      const clone = cur._a.slice();`,
  'v4-listval-cow-charge'
);
s = replaceOnce(s,
  `  class MapVal {
    constructor(m) { this.t = 'map'; this._m = m; this._d = null; }
    get v() {
      if (this._m !== null) return this._m;
      const chain = [];
      let cur = this;
      while (cur._m === null) { chain.push(cur._d); cur = cur._d.next; }
      const clone = new Map(cur._m);`,
  `  class MapVal {
    constructor(m) { this.t = 'map'; this._m = m; this._d = null; }
    get v() {
      if (this._m !== null) return this._m;
      const chain = [];
      let cur = this;
      while (cur._m === null) { chain.push(cur._d); cur = cur._d.next; }
      _noteAlloc(cur._m.size * 32 + 32);
      _noteStep(Math.max(1, cur._m.size >> 5));
      const clone = new Map(cur._m);`,
  'v4-mapval-cow-charge'
);
s = replaceOnce(s,
  `  function valScalarKey(v) {
    switch (v.t) {
      case 'int':  return 'I:' + v.v;
      case 'str':  return 'S:' + (v.bytes ? bytesToRawKey(v.bytes) : v.v);
      case 'bool': return v.v ? 'B:1' : 'B:0';
      case 'nil':  return 'N';
      case 'sym':  return 'Y:' + v.v;
      default:     return null;
    }
  }`,
  `  function mapSetCharged(m, k, v) { _noteAlloc(32); m.v.set(k, v); }
  function valScalarKey(v) {
    switch (v.t) {
      case 'int':  return 'I:' + v.v;
      case 'str':  return 'S:' + (v.bytes ? bytesToRawKey(v.bytes) : v.v);
      case 'bool': return v.v ? 'B:1' : 'B:0';
      case 'nil':  return 'N';
      case 'sym':  return 'Y:' + (v._gsId ? ('\\0gs:' + v._gsId) : v.v);
      default:     return null;
    }
  }`,
  'v4-valScalarKey-gsId'
);
s = replaceOnce(s,
  `  class ShimuError extends Error {
    constructor(msg, trace) {
      super(msg);
      this.name = 'ShimuError';
      this.trace = trace || [];
    }
  }

  function deepEq(a, b) {
    if (a === b) return true;
    if (!a || !b || a.t !== b.t) return false;
    switch (a.t) {
      case 'nil': return true;
      case 'bool': case 'int': return a.v === b.v;
      case 'sym': return a.v === b.v && (a._gsId || 0) === (b._gsId || 0);
      case 'str': {
        if (!a.bytes && !b.bytes) return a.v === b.v;
        const ba = valStrBytes(a), bb = valStrBytes(b);
        if (ba.length !== bb.length) return false;
        for (let i = 0; i < ba.length; i++) if (ba[i] !== bb[i]) return false;
        return true;
      }
      case 'list':
        if (a.v.length !== b.v.length) return false;
        for (let i = 0; i < a.v.length; i++) if (!deepEq(a.v[i], b.v[i])) return false;
        return true;
      case 'map':
        if (a.v.size !== b.v.size) return false;
        for (const [k, v] of a.v) if (!b.v.has(k) || !deepEq(v, b.v.get(k))) return false;
        return true;
      case 'record':
        if (a.td.id !== b.td.id || a.slots.length !== b.slots.length) return false;
        for (let i = 0; i < a.slots.length; i++) if (!deepEq(a.slots[i], b.slots[i])) return false;
        return true;
      case 'record-type':
      case 'union-type':
        return a.id === b.id;
      case 'type-contract': {
        if (a.kind !== b.kind) return false;
        const eqT = (x, y) => {
          const nx = normTypeName(x), ny = normTypeName(y);
          return (nx !== null && ny !== null) ? nx === ny : deepEq(x, y);
        };
        if (a.kind === 'list-of' || a.kind === 'maybe') return eqT(a.elem, b.elem);
        if (a.kind === 'map-of') return eqT(a.kType, b.kType) && eqT(a.vType, b.vType);
        return a === b;
      }
      case 'syn-closure':
        return a.sym === b.sym && a.env === b.env;
      default: return a === b;
    }
  }`,
  `  class ShimuError extends Error {
    constructor(msg, trace) {
      super(msg);
      this.name = 'ShimuError';
      this.trace = trace || [];
    }
  }
  class FuelError extends ShimuError {
    constructor(msg, trace) { super(msg, trace); this.name = 'FuelError'; }
  }

  function deepEq(a, b, depth = 0) {
    if (depth > 512) throw new ShimuError('deepEq: nesting limit exceeded');
    if (a === b) return true;
    if (!a || !b || a.t !== b.t) return false;
    switch (a.t) {
      case 'nil': return true;
      case 'bool': case 'int': return a.v === b.v;
      case 'sym': return a.v === b.v && (a._gsId || 0) === (b._gsId || 0);
      case 'str': {
        if (!a.bytes && !b.bytes) return a.v === b.v;
        const ba = valStrBytes(a), bb = valStrBytes(b);
        if (ba.length !== bb.length) return false;
        for (let i = 0; i < ba.length; i++) if (ba[i] !== bb[i]) return false;
        return true;
      }
      case 'list':
        _noteStep(1);
        if (a.v.length !== b.v.length) return false;
        for (let i = 0; i < a.v.length; i++) if (!deepEq(a.v[i], b.v[i], depth + 1)) return false;
        return true;
      case 'map':
        _noteStep(1);
        if (a.v.size !== b.v.size) return false;
        for (const [k, v] of a.v) if (!b.v.has(k) || !deepEq(v, b.v.get(k), depth + 1)) return false;
        return true;
      case 'record':
        _noteStep(1);
        if (a.td.id !== b.td.id || a.slots.length !== b.slots.length) return false;
        for (let i = 0; i < a.slots.length; i++) if (!deepEq(a.slots[i], b.slots[i], depth + 1)) return false;
        return true;
      case 'record-type':
      case 'union-type':
        return a.id === b.id;
      case 'type-contract': {
        if (a.kind !== b.kind) return false;
        const eqT = (x, y) => {
          const nx = normTypeName(x), ny = normTypeName(y);
          return (nx !== null && ny !== null) ? nx === ny : deepEq(x, y, depth + 1);
        };
        if (a.kind === 'list-of' || a.kind === 'maybe') return eqT(a.elem, b.elem);
        if (a.kind === 'map-of') return eqT(a.kType, b.kType) && eqT(a.vType, b.vType);
        if (a.kind === 'ref') return a.thunk === b.thunk;
        return a === b;
      }
      case 'syn-closure':
        return a.sym === b.sym && a.env === b.env && (a.stamp || 0) === (b.stamp || 0) && (a._gsId || 0) === (b._gsId || 0);
      default: return a === b;
    }
  }`,
  'v4-fuelerror-and-deepeq'
);

// 2. Serialization & JSON depth caps + jsToVal charging + parseForm depth cap & spans
s = replaceOnce(s, `  function valToBytesArr(v, repr, out) {`, `  function valToBytesArr(v, repr, out, depth = 0) {\n    if (depth > 512) throw new ShimuError('valToBytes: nesting limit exceeded');`, 'v4-vtb-depth');
s = replaceOnce(s, `          valToBytesArr(v.v[i], true, out);`, `          _noteStep(1); valToBytesArr(v.v[i], true, out, depth + 1);`, 'v4-vtb-list');
s = replaceOnce(s, `          valToBytesArr(val, true, out);`, `          _noteStep(1); valToBytesArr(val, true, out, depth + 1);`, 'v4-vtb-map');
s = replaceOnce(s, `          valToBytesArr(v.slots[i], true, out);`, `          _noteStep(1); valToBytesArr(v.slots[i], true, out, depth + 1);`, 'v4-vtb-rec');
s = replaceOnce(s, `  function valToJsonBytesArr(v, out) {`, `  function valToJsonBytesArr(v, out, depth = 0) {\n    if (depth > 512) throw new ShimuError('json/encode: nesting limit exceeded');`, 'v4-vtj-depth');
s = replaceOnce(s, `          valToJsonBytesArr(v.v[i], out);`, `          _noteStep(1); valToJsonBytesArr(v.v[i], out, depth + 1);`, 'v4-vtj-list');
s = replaceOnce(s, `          valToJsonBytesArr(val, out);`, `          _noteStep(1); valToJsonBytesArr(val, out, depth + 1);`, 'v4-vtj-map');
s = replaceOnce(s, `          valToJsonBytesArr(v.slots[i], out);`, `          _noteStep(1); valToJsonBytesArr(v.slots[i], out, depth + 1);`, 'v4-vtj-rec');
s = replaceOnce(s,
  `  function jsToVal(x) {
    if (x === null || x === undefined) return NIL;
    if (typeof x === 'boolean') return mkBool(x);
    if (typeof x === 'bigint') return mkInt(x);
    if (typeof x === 'number') {
      return Number.isInteger(x) && Math.abs(x) <= Number.MAX_SAFE_INTEGER ? mkInt(x) : mkStr(String(x));
    }
    if (typeof x === 'string') return mkStr(x);
    if (Array.isArray(x)) return mkList(x.map(jsToVal));
    if (typeof x === 'object') {
      const m = mkMap();
      for (const k of Object.keys(x)) m.v.set(strToRawKey(k), jsToVal(x[k]));
      return m;
    }
    return mkStr(String(x));
  }`,
  `  function jsToVal(x, depth = 0) {
    if (depth > 512) throw new ShimuError('json/parse: nesting limit exceeded');
    if (x === null || x === undefined) return NIL;
    if (typeof x === 'boolean') return mkBool(x);
    if (typeof x === 'bigint') return mkInt(x);
    if (typeof x === 'number') {
      return Number.isInteger(x) && Math.abs(x) <= Number.MAX_SAFE_INTEGER ? mkInt(x) : mkStr(String(x));
    }
    if (typeof x === 'string') return mkStr(x);
    if (Array.isArray(x)) return mkList(x.map((el) => jsToVal(el, depth + 1)));
    if (typeof x === 'object') {
      const keys = Object.keys(x);
      _noteAlloc(keys.length * 32 + 32);
      const m = mkMap();
      for (const k of keys) m.v.set(strToRawKey(k), jsToVal(x[k], depth + 1));
      return m;
    }
    return mkStr(String(x));
  }`,
  'v4-jsToVal-charge-depth'
);
s = replaceOnce(s,
  `    function parseForm() {
      skipWs();
      if (i >= len) return null;
      const b = bytes[i];
      const formLine = line;
      const formCol = (i - lineStart) + 1;
      if (b === 0x23 && i + 1 < len && bytes[i + 1] === 0x60) {
        i += 2;
        const f = parseForm();
        if (!f) throw new ShimuError('parse error (line ' + formLine + "): unexpected EOF after #\`");
        const node = mkList([mkSym('syn-quasiquote'), f]);
        node._span = mkSpan(formLine, formCol);
        return node;
      }
      if (b === 0x28) {
        const startLine = line;
        i++;
        const items = [];
        while (true) {
          skipWs();
          if (i >= len) throw new ShimuError('parse error (line ' + startLine + "): unclosed '('");
          if (bytes[i] === 0x29) { i++; const lv = mkList(items); lv._span = mkSpan(formLine, formCol); return lv; }
          items.push(parseForm());
        }
      }
      if (b === 0x29) throw new ShimuError('parse error (line ' + line + "): unexpected ')'");
      if (b === 0x27) {
        i++;
        const f = parseForm();
        if (!f) throw new ShimuError('parse error (line ' + line + "): unexpected EOF after quote");
        return mkList([mkSym('quote'), f]);
      }
      if (b === 0x60) {
        i++;
        const f = parseForm();
        if (!f) throw new ShimuError('parse error (line ' + line + "): unexpected EOF after quasiquote");
        return mkList([mkSym('quasiquote'), f]);
      }
      if (b === 0x2c) {
        i++;
        const splice = i < len && bytes[i] === 0x40;
        if (splice) i++;
        const f = parseForm();
        if (!f) throw new ShimuError('parse error (line ' + line + "): unexpected EOF after unquote");
        return mkList([mkSym(splice ? 'unquote-splicing' : 'unquote'), f]);
      }
      if (b === 0x22) {
        const startLine = line;
        i++;
        const rawBytes = [];
        while (i < len) {
          const ch = bytes[i++];
          if (ch === 0x22) return mkStrFromBytes(new Uint8Array(rawBytes));`,
  `    function parseForm(depth = 0) {
      if (depth > 512) throw new ShimuError('parse error (line ' + line + '): nesting limit exceeded');
      skipWs();
      if (i >= len) return null;
      const b = bytes[i];
      const formLine = line;
      const formCol = (i - lineStart) + 1;
      if (b === 0x23 && i + 1 < len && bytes[i + 1] === 0x60) {
        i += 2;
        const f = parseForm(depth + 1);
        if (!f) throw new ShimuError('parse error (line ' + formLine + "): unexpected EOF after #\`");
        const node = mkList([mkSym('syn-quasiquote'), f]);
        node._span = mkSpan(formLine, formCol);
        return node;
      }
      if (b === 0x28) {
        const startLine = line;
        i++;
        const items = [];
        while (true) {
          skipWs();
          if (i >= len) throw new ShimuError('parse error (line ' + startLine + "): unclosed '('");
          if (bytes[i] === 0x29) { i++; const lv = mkList(items); lv._span = mkSpan(formLine, formCol); return lv; }
          items.push(parseForm(depth + 1));
        }
      }
      if (b === 0x29) throw new ShimuError('parse error (line ' + line + "): unexpected ')'");
      if (b === 0x27) {
        i++;
        const f = parseForm(depth + 1);
        if (!f) throw new ShimuError('parse error (line ' + line + "): unexpected EOF after quote");
        const lv = mkList([mkSym('quote'), f]); lv._span = mkSpan(formLine, formCol); return lv;
      }
      if (b === 0x60) {
        i++;
        const f = parseForm(depth + 1);
        if (!f) throw new ShimuError('parse error (line ' + line + "): unexpected EOF after quasiquote");
        const lv = mkList([mkSym('quasiquote'), f]); lv._span = mkSpan(formLine, formCol); return lv;
      }
      if (b === 0x2c) {
        i++;
        const splice = i < len && bytes[i] === 0x40;
        if (splice) i++;
        const f = parseForm(depth + 1);
        if (!f) throw new ShimuError('parse error (line ' + line + "): unexpected EOF after unquote");
        const lv = mkList([mkSym(splice ? 'unquote-splicing' : 'unquote'), f]); lv._span = mkSpan(formLine, formCol); return lv;
      }
      if (b === 0x22) {
        const startLine = line;
        i++;
        const rawBytes = [];
        while (i < len) {
          const ch = bytes[i++];
          if (ch === 0x22) { const sv = mkStrFromBytes(new Uint8Array(rawBytes)); sv._span = mkSpan(formLine, formCol); return sv; }`,
  'v4-parseForm-depth-spans'
);

// 3. Fail-closed NaN-immune chargeStep/chargeAlloc + FuelError + wasm cap gating
s = replaceOnce(s,
  `    let gensymCounter = 0;
    let nextTypeId = 1;
    const SHADOW_SENTINEL = Object.freeze({ t: 'shadow' });
    const maxSteps = Number.isFinite(opts.maxSteps) ? opts.maxSteps : Infinity;
    const maxAllocBytes = Number.isFinite(opts.maxAllocBytes) ? opts.maxAllocBytes : Infinity;
    const maxEvalDepth = Number.isFinite(opts.maxDepth) ? opts.maxDepth : 1024;
    let stepsUsed = 0;
    let allocBytesUsed = 0;
    const callSiteEnvStack = [];
    function chargeStep(n = 1) {
      stepsUsed += n;
      if (stepsUsed > maxSteps) throw new ShimuError('E_FUEL_STEPS: exceeded maxSteps (' + maxSteps + ')');
    }
    function chargeAlloc(n) {
      if (n <= 0) return;
      allocBytesUsed += n;
      if (allocBytesUsed > maxAllocBytes) {
        throw new ShimuError('E_FUEL_ALLOC: exceeded maxAllocBytes (' + maxAllocBytes + ')');
      }
    }

    function capAllowed(cap) {
      if (cap === 'core') return true;
      if (denySet.has(cap)) return false;
      if (cap === 'crypto-hash' || cap === 'base64') return true;
      if (allowSet && !allowSet.has(cap)) return false;
      return true;
    }`,
  `    let gensymCounter = 0;
    let synStampCounter = 0;
    let nextTypeId = 1;
    const SHADOW_SENTINEL = Object.freeze({ t: 'shadow' });
    const maxSteps = Number.isFinite(opts.maxSteps) ? opts.maxSteps : Infinity;
    const maxAllocBytes = Number.isFinite(opts.maxAllocBytes) ? opts.maxAllocBytes : Infinity;
    const maxEvalDepth = Number.isFinite(opts.maxDepth) ? opts.maxDepth : 1024;
    const fuelMetered = Number.isFinite(maxSteps) || Number.isFinite(maxAllocBytes);
    let stepsUsed = 0;
    let allocBytesUsed = 0;
    const callSiteEnvStack = [];
    function chargeStep(n = 1) {
      if (!Number.isFinite(n) || n < 0) throw new FuelError('E_FUEL_STEPS: invalid step charge');
      stepsUsed += n;
      if (!(stepsUsed <= maxSteps)) throw new FuelError('E_FUEL_STEPS: exceeded maxSteps (' + maxSteps + ')');
    }
    function chargeAlloc(n) {
      if (!Number.isFinite(n) || n < 0) throw new FuelError('E_FUEL_ALLOC: invalid alloc charge');
      if (n === 0) return;
      allocBytesUsed += n;
      if (!(allocBytesUsed <= maxAllocBytes)) {
        throw new FuelError('E_FUEL_ALLOC: exceeded maxAllocBytes (' + maxAllocBytes + ')');
      }
    }

    function capAllowed(cap) {
      if (cap === 'core') return true;
      if (denySet.has(cap)) return false;
      if (cap === 'crypto-hash' || cap === 'base64') return true;
      if (cap === 'wasm' && fuelMetered && !opts.allowWasmWithFuel) return false;
      if (allowSet && !allowSet.has(cap)) return false;
      return true;
    }`,
  'v4-fuel-nan-wasm-cap'
);
s = replaceOnce(s, `for (const k of cur.map.keys()) if (!k.startsWith('\\0gs:')) cands.push(k);`, `for (const k of cur.map.keys()) if (!k.startsWith('\\0')) cands.push(k);`, 'v4-suggest-filter');

// 4. Builtin arity guards, pre-alloc checks, CPU hangs, map charging, WASM caps, audio validation, sys/cap?
s = replaceOnce(s, `    defB('not', '(not x) -> bool', (xs) => mkBool(!isTruthy(xs[0])));`, `    const req1 = (fn, xs) => { if (xs.length < 1 || !xs[0]) throw new ShimuError(fn + ': expected at least 1 arg'); return xs[0]; };\n    defB('not', '(not x) -> bool', (xs) => mkBool(!isTruthy(req1('not', xs))));`, 'v4-not-req1');
s = replaceOnce(s,
  `    defB('type-of', '(type-of x) -> str', (xs) => mkStr(xs[0].t));
    defB('nil?', '(nil? x) -> bool', (xs) => mkBool(xs[0].t === 'nil'));
    defB('bool?', '(bool? x) -> bool', (xs) => mkBool(xs[0].t === 'bool'));
    defB('int?', '(int? x) -> bool', (xs) => mkBool(xs[0].t === 'int'));
    defB('str?', '(str? x) -> bool', (xs) => mkBool(xs[0].t === 'str'));
    defB('sym?', '(sym? x) -> bool', (xs) => mkBool(xs[0].t === 'sym'));
    defB('list?', '(list? x) -> bool', (xs) => mkBool(xs[0].t === 'list'));
    defB('map?', '(map? x) -> bool', (xs) => mkBool(xs[0].t === 'map'));
    defB('fn?', '(fn? x) -> bool', (xs) => mkBool(xs[0].t === 'fn' || xs[0].t === 'builtin'));
    defB('fn/arity', '(fn/arity f) -> {min,max,variadic,builtin}', (xs) => {
      const f = xs[0];`,
  `    defB('type-of', '(type-of x) -> str', (xs) => mkStr(req1('type-of', xs).t));
    defB('nil?', '(nil? x) -> bool', (xs) => mkBool(req1('nil?', xs).t === 'nil'));
    defB('bool?', '(bool? x) -> bool', (xs) => mkBool(req1('bool?', xs).t === 'bool'));
    defB('int?', '(int? x) -> bool', (xs) => mkBool(req1('int?', xs).t === 'int'));
    defB('str?', '(str? x) -> bool', (xs) => mkBool(req1('str?', xs).t === 'str'));
    defB('sym?', '(sym? x) -> bool', (xs) => mkBool(req1('sym?', xs).t === 'sym'));
    defB('list?', '(list? x) -> bool', (xs) => mkBool(req1('list?', xs).t === 'list'));
    defB('map?', '(map? x) -> bool', (xs) => mkBool(req1('map?', xs).t === 'map'));
    defB('fn?', '(fn? x) -> bool', (xs) => { const v = req1('fn?', xs); return mkBool(v.t === 'fn' || v.t === 'builtin'); });
    defB('fn/arity', '(fn/arity f) -> {min,max,variadic,builtin}', (xs) => {
      const f = req1('fn/arity', xs);`,
  'v4-predicates-req1'
);
s = replaceOnce(s, `    defB('to-str', '(to-str x) -> str', (xs) => xs[0].t === 'str' ? xs[0] : mkStrFromBytes(valToBytes(xs[0], false)));\n    defB('repr', '(repr x) -> str', (xs) => mkStrFromBytes(valToBytes(xs[0], true)));`, `    defB('to-str', '(to-str x) -> str', (xs) => { const v = req1('to-str', xs); return v.t === 'str' ? v : mkStrFromBytes(valToBytes(v, false)); });\n    defB('repr', '(repr x) -> str', (xs) => mkStrFromBytes(valToBytes(req1('repr', xs), true)));`, 'v4-tostr-repr-req1');
s = replaceOnce(s,
  `    defB('str', '(str x ...) -> str', (xs) => {
      if (xs.every((x) => x.t === 'str' && !x.bytes)) return mkStr(xs.map((x) => x.v).join(''));
      return mkStrFromBytes(concatU8(xs.map((x) => valToBytes(x, false))));
    });`,
  `    defB('str', '(str x ...) -> str', (xs) => {
      if (xs.every((x) => x.t === 'str' && !x.bytes)) {
        let tot = 0; for (const x of xs) tot += x.v.length;
        if (tot > 67108864) throw new ShimuError('str: result exceeds limit');
        chargeAlloc(tot); return mkStr(xs.map((x) => x.v).join(''));
      }
      const parts = xs.map((x) => valToBytes(x, false));
      let tot = 0; for (const p of parts) tot += p.length;
      if (tot > 67108864) throw new ShimuError('str: result exceeds limit');
      chargeAlloc(tot); return mkStrFromBytes(concatU8(parts));
    });`,
  'v4-str-precharge'
);
s = replaceOnce(s,
  `    defB('eval', '(eval form) -> val', (xs, env) => evalNode(xs[0], env));
    defB('apply', '(apply f args) -> val', (xs, env) => callFn(xs[0], reqT('apply', xs[1], 'list').v, env));
    defB('identity', '(identity x) -> x', (xs) => xs[0]);`,
  `    defB('eval', '(eval form) -> val', (xs, env) => evalNode(req1('eval', xs), env));
    defB('apply', '(apply f args) -> val', (xs, env) => callFn(req1('apply', xs), reqT('apply', xs[1], 'list').v, env));
    defB('identity', '(identity x) -> x', (xs) => req1('identity', xs));`,
  'v4-eval-identity-req1'
);
s = replaceOnce(s,
  `    defB('str/repeat', '(str/repeat s n) -> str', (xs) => {
      const sv = reqT('str/repeat', xs[0], 'str');
      const n = Math.max(0, Number(reqT('str/repeat', xs[1], 'int').v));
      chargeAlloc(valStrBytes(sv).length * n);`,
  `    defB('str/repeat', '(str/repeat s n) -> str', (xs) => {
      const sv = reqT('str/repeat', xs[0], 'str');
      const nBi = reqT('str/repeat', xs[1], 'int').v;
      const bl = valStrBytes(sv).length;
      if (nBi > 0n && BigInt(bl) * nBi > 67108864n) throw new ShimuError('str/repeat: result exceeds limit');
      const n = Math.max(0, Number(nBi));
      chargeAlloc(bl * n);`,
  'v4-str-repeat-cap'
);
s = replaceOnce(s, `    defB('len', '(len x) -> int', (xs) => {\n      const v = xs[0];`, `    defB('len', '(len x) -> int', (xs) => {\n      const v = req1('len', xs);`, 'v4-len-req1');
s = replaceOnce(s, `    defB('empty?', '(empty? x) -> bool', (xs) => {\n      const v = xs[0];`, `    defB('empty?', '(empty? x) -> bool', (xs) => {\n      const v = req1('empty?', xs);`, 'v4-empty-req1');
s = replaceOnce(s, `    defB('concat', '(concat xs ...) -> list', (xs) => mkList(xs.flatMap((x) => reqT('concat', x, 'list').v)));`,
  `    defB('concat', '(concat xs ...) -> list', (xs) => {
      let tot = 0; const arrs = xs.map((x) => { const a = reqT('concat', x, 'list').v; tot += a.length; return a; });
      if (tot > 4000000) throw new ShimuError('concat: result exceeds limit');
      chargeAlloc(tot * 16);
      const out = new Array(tot); let off = 0;
      for (const a of arrs) for (let i = 0; i < a.length; i++) out[off++] = a[i];
      return mkListOwn(out);
    });`, 'v4-concat-precharge');
s = replaceOnce(s, `    defB('list/set', '(list/set xs idx val) -> list', (xs) => {`, `    defB('list/set', '(list/set xs idx val) -> list', (xs) => {\n      if (xs.length !== 3) throw new ShimuError('list/set: expected 3 args');`, 'v4-list-set-arity');
s = replaceOnce(s,
  `    defB('list/repeat', '(list/repeat n val) -> list', (xs) => {
      const n = Math.max(0, Number(reqT('list/repeat', xs[0], 'int').v));
      chargeAlloc(n * 16);
      return mkListOwn(Array.from({ length: n }, () => xs[1]));
    });`,
  `    defB('list/repeat', '(list/repeat n val) -> list', (xs) => {
      if (xs.length !== 2) throw new ShimuError('list/repeat: expected 2 args');
      const nBi = reqT('list/repeat', xs[0], 'int').v;
      if (nBi > 4000000n) throw new ShimuError('list/repeat: count exceeds limit');
      const n = Math.max(0, Number(nBi));
      chargeAlloc(n * 16);
      return mkListOwn(Array.from({ length: n }, () => xs[1]));
    });`, 'v4-list-repeat-arity-cap');
s = replaceOnce(s, `    defB('list/flatten', '(list/flatten xs) -> list', (xs) => mkList(reqT('list/flatten', xs[0], 'list').v.flatMap((el) => el.t === 'list' ? el.v : [el])));`,
  `    defB('list/flatten', '(list/flatten xs) -> list', (xs) => {
      const src = reqT('list/flatten', xs[0], 'list').v;
      let tot = 0; for (const el of src) tot += (el.t === 'list' ? el.v.length : 1);
      if (tot > 4000000) throw new ShimuError('list/flatten: result exceeds limit');
      chargeAlloc(tot * 16);
      const out = new Array(tot); let off = 0;
      for (const el of src) { if (el.t === 'list') { for (const sub of el.v) out[off++] = sub; } else out[off++] = el; }
      return mkListOwn(out);
    });`, 'v4-list-flatten-precharge');
s = replaceOnce(s,
  `        } else if (!seenC.some((x) => deepEq(x, el))) {
          seenC.push(el); out.push(el);
        }`,
  `        } else {
          chargeStep(Math.max(1, seenC.length >> 3));
          if (!seenC.some((x) => deepEq(x, el))) { seenC.push(el); out.push(el); }
        }`, 'v4-list-unique-step');
s = replaceOnce(s, `    defB('json/encode', '(json/encode v) -> str', (xs) => mkStrFromBytes(valToJsonBytes(xs[0])));`, `    defB('json/encode', '(json/encode v) -> str', (xs) => mkStrFromBytes(valToJsonBytes(req1('json/encode', xs))));`, 'v4-json-encode-req1');
s = replaceOnce(s,
  `    function emitXmlNode(v) {
      if (v.t === 'str' || v.t === 'int' || v.t === 'bool') {
        return valToStr(v, false).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
      }
      if (v.t !== 'list' || v.v.length === 0) return '';
      const tag = valToStr(v.v[0], false);
      let idx = 1, attrs = '';
      if (v.v.length > 1 && v.v[1].t === 'map') {
        for (const [k, av] of v.v[1].v) {
          attrs += ' ' + bytesToStr(rawKeyToBytes(k)) + '="' + valToStr(av, false).replace(/&/g, '&amp;').replace(/"/g, '&quot;') + '"';
        }
        idx = 2;
      }
      if (idx >= v.v.length) return '<' + tag + attrs + '/>';
      let inner = '';
      for (let i = idx; i < v.v.length; i++) inner += emitXmlNode(v.v[i]);
      return '<' + tag + attrs + '>' + inner + '</' + tag + '>';
    }
    defB('xml/emit', '(xml/emit hiccup) -> xml str', (xs) => mkStr(emitXmlNode(xs[0])));
    defB('dom/render', '(dom/render html-or-hiccup) -> true (renders in browser canvas)', (xs) => {
      const s = xs[0].t === 'str' ? xs[0].v : emitXmlNode(xs[0]);
      htmlOutputs.push(s);
      if (opts.onHtml) opts.onHtml(s);
      return TRUE;
    });`,
  `    function emitXmlNode(v, depth = 0) {
      chargeStep(1);
      if (depth > 512) throw new ShimuError('xml/emit: nesting limit exceeded');
      if (v.t === 'str' || v.t === 'int' || v.t === 'bool') {
        const s = valToStr(v, false).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        chargeAlloc(s.length); return s;
      }
      if (v.t !== 'list' || v.v.length === 0) return '';
      const tag = valToStr(v.v[0], false);
      let idx = 1, attrs = '';
      if (v.v.length > 1 && v.v[1].t === 'map') {
        for (const [k, av] of v.v[1].v) {
          chargeStep(1);
          const part = ' ' + bytesToStr(rawKeyToBytes(k)) + '="' + valToStr(av, false).replace(/&/g, '&amp;').replace(/"/g, '&quot;') + '"';
          chargeAlloc(part.length); attrs += part;
        }
        idx = 2;
      }
      if (idx >= v.v.length) { const out = '<' + tag + attrs + '/>'; chargeAlloc(out.length); return out; }
      let inner = '';
      for (let i = idx; i < v.v.length; i++) inner += emitXmlNode(v.v[i], depth + 1);
      chargeAlloc(tag.length * 2 + 5);
      return '<' + tag + attrs + '>' + inner + '</' + tag + '>';
    }
    defB('xml/emit', '(xml/emit hiccup) -> xml str', (xs) => mkStr(emitXmlNode(req1('xml/emit', xs), 0)));
    defB('dom/render', '(dom/render html-or-hiccup) -> true (renders in browser canvas)', (xs) => {
      const v = req1('dom/render', xs);
      const s = v.t === 'str' ? (chargeAlloc(v.v.length), v.v) : emitXmlNode(v, 0);
      htmlOutputs.push(s);
      if (opts.onHtml) opts.onHtml(s);
      return TRUE;
    });`, 'v4-xml-dom-fuel'
);
s = replaceOnce(s, `        const forms = parseProgram(stripNulU8(vfsReadU8(resolved)), resolved);\n        for (const f of forms) evalNode(f, menv);`, `        const forms = parseProgram(stripNulU8(vfsReadU8(resolved)), resolved);\n        for (const f of forms) evalTopLevel(f, menv);`, 'v4-import-evalTopLevel');
s = replaceOnce(s, `const keys = Array.from(menv.map.keys()).filter((k) => !k.startsWith('_') && !k.startsWith('\\0gs:')).sort();`, `const keys = Array.from(menv.map.keys()).filter((k) => !k.startsWith('_') && !k.startsWith('\\0')).sort();`, 'v4-import-filter-all-internal');

// WASM capability + fuel + error wrapping
s = replaceOnce(s, `    defB('wasi/run-bytes', '(wasi/run-bytes bytes [stdin-str]) -> {code:int,out:str,err:str}', (xs) => {\n      if (typeof WebAssembly === 'undefined')`, `    defB('wasi/run-bytes', '(wasi/run-bytes bytes [stdin-str]) -> {code:int,out:str,err:str}', (xs) => {\n      reqCap('wasm', 'wasi/run-bytes', '');\n      if (typeof WebAssembly === 'undefined')`, 'v4-wasi-cap');
s = replaceOnce(s, `      const mod = new WebAssembly.Module(raw);\n      const inst = new WebAssembly.Instance(mod, imports);\n      mem = inst.exports.memory;\n      try { inst.exports._start(); } catch (e) { if (e !== EXIT_SENTINEL) throw e; }`, `      let inst;\n      try { inst = new WebAssembly.Instance(new WebAssembly.Module(raw), imports); } catch (e) { throw new ShimuError('wasi/run-bytes: ' + (e.message || String(e))); }\n      mem = inst.exports.memory;\n      if (mem && mem.buffer) chargeAlloc(mem.buffer.byteLength);\n      try { inst.exports._start(); } catch (e) { if (e !== EXIT_SENTINEL) throw (e instanceof ShimuError ? e : new ShimuError('wasi/run-bytes: ' + (e.message || String(e)))); }`, 'v4-wasi-wrap');
s = replaceOnce(s, `    defB('wasm/load', '(wasm/load bytes) -> {id,exports}', (xs) => {\n      if (typeof WebAssembly === 'undefined')`, `    defB('wasm/load', '(wasm/load bytes) -> {id,exports}', (xs) => {\n      reqCap('wasm', 'wasm/load', '');\n      if (typeof WebAssembly === 'undefined')`, 'v4-wasm-load-cap');
s = replaceOnce(s, `      const mod = new WebAssembly.Module(raw);\n      const inst = new WebAssembly.Instance(mod, imports);\n      mem = inst.exports.memory || null;`, `      let inst;\n      try { inst = new WebAssembly.Instance(new WebAssembly.Module(raw), imports); } catch (e) { throw new ShimuError('wasm/load: ' + (e.message || String(e))); }\n      mem = inst.exports.memory || null;\n      if (mem && mem.buffer) chargeAlloc(mem.buffer.byteLength);`, 'v4-wasm-load-wrap');
s = replaceOnce(s, `    defB('wasm/call', '(wasm/call inst fn-name args...) -> int|nil', (xs) => {`, `    defB('wasm/call', '(wasm/call inst fn-name args...) -> int|nil', (xs) => {\n      reqCap('wasm', 'wasm/call', '');`, 'v4-wasm-call-cap');
s = replaceOnce(s, `      const off = gi('wasm/mem-read', xs[1]), n = gi('wasm/mem-read', xs[2]);\n      const u8 = new Uint8Array(rec.mem.buffer, off, n);`, `      reqCap('wasm', 'wasm/mem-read', '');\n      const off = gi('wasm/mem-read', xs[1]), n = gi('wasm/mem-read', xs[2]);\n      if (off < 0 || n < 0 || off + n > rec.mem.buffer.byteLength) throw new ShimuError('wasm/mem-read: out of bounds');\n      chargeAlloc(n * 16);\n      const u8 = new Uint8Array(rec.mem.buffer, off, n);`, 'v4-wasm-memread');
s = replaceOnce(s, `      const off = gi('wasm/mem-write', xs[1]);\n      const raw = valToU8('wasm/mem-write', xs[2]);\n      new Uint8Array(rec.mem.buffer, off, raw.length).set(raw);`, `      reqCap('wasm', 'wasm/mem-write', '');\n      const off = gi('wasm/mem-write', xs[1]);\n      const raw = valToU8('wasm/mem-write', xs[2]);\n      if (off < 0 || off + raw.length > rec.mem.buffer.byteLength) throw new ShimuError('wasm/mem-write: out of bounds');\n      new Uint8Array(rec.mem.buffer, off, raw.length).set(raw);`, 'v4-wasm-memwrite');

// Audio, Gfx, String, Map, Set, Math, Glob, Sys
s = replaceOnce(s, `    defB('audio/note->hz', '(audio/note->hz note) -> int-mHz', (xs) => mkInt(audioNoteToMhz(xs[0])));`, `    defB('audio/note->hz', '(audio/note->hz note) -> int-mHz', (xs) => mkInt(audioNoteToMhz(req1('audio/note->hz', xs))));`, 'v4-audio-note-req1');
s = replaceOnce(s,
  `      const wave = m.has('wave') ? m.get('wave').v : 'sine';
      const sr = m.has('sample_rate') ? Number(m.get('sample_rate').v) : 22050;
      const dur = m.has('duration_ms') ? Number(m.get('duration_ms').v) : 250;
      const amp = m.has('amp') ? Number(m.get('amp').v) : 500;
      let freq = 440;
      if (m.has('freq_mhz')) freq = Number(m.get('freq_mhz').v) / 1000;
      else if (m.has('freq_hz')) freq = Number(m.get('freq_hz').v);`,
  `      const wave = m.has('wave') ? reqT('audio/synth wave', m.get('wave'), 'str').v : 'sine';
      const sr = m.has('sample_rate') ? gi('audio/synth sample_rate', m.get('sample_rate')) : 22050;
      const dur = m.has('duration_ms') ? gi('audio/synth duration_ms', m.get('duration_ms')) : 250;
      const amp = m.has('amp') ? gi('audio/synth amp', m.get('amp')) : 500;
      if (sr < 1 || sr > 192000) throw new ShimuError('audio/synth: sample_rate must be 1..192000');
      if (dur < 0) throw new ShimuError('audio/synth: duration_ms must be >= 0');
      let freq = 440;
      if (m.has('freq_mhz')) freq = gi('audio/synth freq_mhz', m.get('freq_mhz')) / 1000;
      else if (m.has('freq_hz')) freq = gi('audio/synth freq_hz', m.get('freq_hz'));`, 'v4-audio-synth-validate');
s = replaceOnce(s,
  `      for (const tr of tracks) { reqT('audio/mix', tr, 'list'); if (tr.v.length > maxN) maxN = tr.v.length; }
      const out = new Array(maxN);
      for (let i = 0; i < maxN; i++) {
        let sum = 0;
        for (const tr of tracks) if (i < tr.v.length) sum += Number(tr.v[i].v);`,
  `      for (const tr of tracks) { reqT('audio/mix', tr, 'list'); if (tr.v.length > maxN) maxN = tr.v.length; }
      chargeAlloc(maxN * 16);
      chargeStep(Math.ceil((maxN * Math.max(1, tracks.length)) / 32));
      const out = new Array(maxN);
      for (let i = 0; i < maxN; i++) {
        let sum = 0;
        for (const tr of tracks) if (i < tr.v.length) sum += gi('audio/mix sample', tr.v[i]);`, 'v4-audio-mix-fuel');
s = replaceOnce(s,
  `      else if (rx > 0 && ry > 0) {
        const rx2 = rx * rx, ry2 = ry * ry, lim = rx2 * ry2;
        let pdx = -1;
        for (let dy = -ry; dy <= ry; dy++) {
          const ty = dy * dy * rx2; let dx = 0;
          while ((dx + 1) * (dx + 1) * ry2 + ty <= lim) dx++;`,
  `      else if (rx > 0 && ry > 0) {
        chargeStep(Math.max(1, Math.min(ry, 1000000)));
        const dyMin = Math.max(-ry, -cy), dyMax = Math.min(ry, fb.h - 1 - cy);
        let pdx = -1;
        for (let dy = dyMin; dy <= dyMax; dy++) {
          chargeStep(1);
          const ratio = dy / ry;
          const dx = Math.floor(rx * Math.sqrt(Math.max(0, 1 - ratio * ratio)));`, 'v4-gfx-ellipse-clip');
s = replaceOnce(s,
  `      const fn = xs[2];
      if (fn.t !== 'fn' && fn.t !== 'builtin') throw new ShimuError('gfx/loop: expected callable step function');`,
  `      if (xs.length < 3 || !xs[2]) throw new ShimuError('gfx/loop: expected 3 args');
      const fn = xs[2];
      if (fn.t !== 'fn' && fn.t !== 'builtin') throw new ShimuError('gfx/loop: expected callable step function');`, 'v4-gfx-loop-arity');
s = replaceOnce(s,
  `      let frame = 0;
      while (win.open) {
        const rv = callFn(fn, [mkInt(frame++)], env);`,
  `      let frame = 0;
      while (win.open) {
        chargeStep(1);
        const rv = callFn(fn, [mkInt(frame++)], env);`, 'v4-gfx-loop-step');
s = replaceOnce(s,
  `    function assocInRec(cur, path, idx, val, env) {`,
  `    function assocInRec(cur, path, idx, val, env) {\n      if (idx > 512) throw new ShimuError('assoc-in: nesting limit exceeded');\n      chargeStep(1);`, 'v4-assocInRec-depth');
s = replaceOnce(s,
  `    defB('assoc-in', '(assoc-in m path val) -> map|record', (xs, env) => {
      const path = reqT('assoc-in', xs[1], 'list').v;
      if (path.length === 0) return xs[2];
      return assocInRec(xs[0], path, 0, xs[2], env);
    });`,
  `    defB('assoc-in', '(assoc-in m path val) -> map|record', (xs, env) => {
      if (xs.length !== 3) throw new ShimuError('assoc-in: expected 3 args');
      const path = reqT('assoc-in', xs[1], 'list').v;
      if (path.length === 0) return xs[2];
      if (path.length > 512) throw new ShimuError('assoc-in: path depth exceeded 512');
      return assocInRec(xs[0], path, 0, xs[2], env);
    });`, 'v4-assoc-in-arity');
s = replaceOnce(s, `      for (const kv of ks) { const k = valToMapKey(kv); if (m.has(k)) out.v.set(k, m.get(k)); }`, `      for (const kv of ks) { const k = valToMapKey(kv); if (m.has(k)) mapSetCharged(out, k, m.get(k)); }`, 'v4-select-keys-charge');
s = replaceOnce(s, `      const n = Math.min(ks.length, vs.length), m = mkMap();\n      for (let i = 0; i < n; i++) m.v.set(valToMapKey(ks[i]), vs[i]);`, `      const n = Math.min(ks.length, vs.length), m = mkMap();\n      chargeAlloc(n * 32);\n      for (let i = 0; i < n; i++) m.v.set(valToMapKey(ks[i]), vs[i]);`, 'v4-zip-map-charge');
s = replaceOnce(s,
  `    defB('list/flatten-deep', '(list/flatten-deep xs) -> list', (xs) => {
      const out = [];
      function rec(arr) { for (const el of arr) { if (el.t === 'list') rec(el.v); else out.push(el); } }
      rec(reqT('list/flatten-deep', xs[0], 'list').v);
      return mkList(out);
    });`,
  `    defB('list/flatten-deep', '(list/flatten-deep xs) -> list', (xs) => {
      const out = [];
      function rec(arr, d) {
        if (d > 512) throw new ShimuError('list/flatten-deep: nesting limit exceeded');
        for (const el of arr) {
          chargeStep(1);
          if (el.t === 'list') rec(el.v, d + 1);
          else { if (out.length >= 4000000) throw new ShimuError('list/flatten-deep: result exceeds limit'); chargeAlloc(16); out.push(el); }
        }
      }
      rec(reqT('list/flatten-deep', xs[0], 'list').v, 0);
      return mkListOwn(out);
    });`, 'v4-flatten-deep-fuel');
s = replaceOnce(s,
  `    defB('list/frequencies-by', '(list/frequencies-by key-fn xs) -> map', (xs, env) => {
      const m = mkMap();
      for (const el of reqT('list/frequencies-by', xs[1], 'list').v) {
        const k = valToMapKey(callFn(xs[0], [el], env));`,
  `    defB('list/frequencies-by', '(list/frequencies-by key-fn xs) -> map', (xs, env) => {
      const m = mkMap();
      for (const el of reqT('list/frequencies-by', xs[1], 'list').v) {
        chargeStep(); chargeAlloc(32);
        const k = valToMapKey(callFn(xs[0], [el], env));`, 'v4-freq-by-charge');
s = replaceOnce(s, `      for (const el of reqT('list/index-by', xs[1], 'list').v) m.v.set(valToMapKey(callFn(xs[0], [el], env)), el);`, `      for (const el of reqT('list/index-by', xs[1], 'list').v) { chargeStep(); mapSetCharged(m, valToMapKey(callFn(xs[0], [el], env)), el); }`, 'v4-index-by-charge');
s = replaceOnce(s,
  `      for (let i = a.length - b.length; i >= 0; i--) {
        let ok = true;
        for (let j = 0; j < b.length; j++) if (a[i + j] !== b[j]) { ok = false; break; }
        if (ok) return mkInt(i);
      }`,
  `      let ops = 0;
      for (let i = a.length - b.length; i >= 0; i--) {
        let ok = true;
        for (let j = 0; j < b.length; j++) { if ((++ops & 255) === 0) chargeStep(1); if (a[i + j] !== b[j]) { ok = false; break; } }
        if (ok) return mkInt(i);
      }`, 'v4-last-index-of-step');
s = replaceOnce(s,
  `      for (let i = a.length - b.length; i >= 0; i--) {
        let ok = true;
        for (let j = 0; j < b.length; j++) if (a[i + j] !== b[j]) { ok = false; break; }
        if (ok) return mkList([mkStrFromBytes(a.subarray(0, i)), mkStrFromBytes(a.subarray(i + b.length))]);
      }`,
  `      let ops = 0;
      for (let i = a.length - b.length; i >= 0; i--) {
        let ok = true;
        for (let j = 0; j < b.length; j++) { if ((++ops & 255) === 0) chargeStep(1); if (a[i + j] !== b[j]) { ok = false; break; } }
        if (ok) return mkList([mkStrFromBytes(a.subarray(0, i)), mkStrFromBytes(a.subarray(i + b.length))]);
      }`, 'v4-rsplit-once-step');
s = replaceOnce(s,
  `    defB('str/indent', '(str/indent s prefix) -> str', (xs) => {
      const s = reqT('str/indent', xs[0], 'str').v, pfx = reqT('str/indent', xs[1], 'str').v;
      if (s.length === 0) return mkStr('');
      return mkStr(s.split('\\n').map((l) => pfx + l).join('\\n'));
    });`,
  `    defB('str/indent', '(str/indent s prefix) -> str', (xs) => {
      const s = reqT('str/indent', xs[0], 'str').v, pfx = reqT('str/indent', xs[1], 'str').v;
      if (s.length === 0) return mkStr('');
      const lines = s.split('\\n');
      const est = s.length + lines.length * pfx.length;
      if (est > 67108864) throw new ShimuError('str/indent: result exceeds limit');
      chargeAlloc(est);
      return mkStr(lines.map((l) => pfx + l).join('\\n'));
    });`, 'v4-str-indent-precharge');
s = replaceOnce(s,
  `    defB('str/template', '(str/template tpl map) -> str', (xs) => {
      const tpl = reqT('str/template', xs[0], 'str').v, m = reqT('str/template', xs[1], 'map').v;
      return mkStr(tpl.replace(/\\{\\{([^{}]+)\\}\\}/g, (all, k) => {
        const rk = strToRawKey(k.trim());
        return m.has(rk) ? valToStr(m.get(rk), false) : all;
      }));
    });`,
  `    defB('str/template', '(str/template tpl map) -> str', (xs) => {
      const tpl = reqT('str/template', xs[0], 'str').v, m = reqT('str/template', xs[1], 'map').v;
      let outLen = 0;
      const out = tpl.replace(/\\{\\{([^{}]+)\\}\\}/g, (all, k) => {
        chargeStep(1);
        const rk = strToRawKey(k.trim());
        const rep = m.has(rk) ? valToStr(m.get(rk), false) : all;
        outLen += rep.length;
        if (outLen > 67108864) throw new ShimuError('str/template: result exceeds limit');
        chargeAlloc(rep.length);
        return rep;
      });
      return mkStr(out);
    });`, 'v4-str-template-precharge');
s = replaceOnce(s,
  `      const m = a.length, n = b.length;
      let prev = new Int32Array(n + 1), cur = new Int32Array(n + 1);`,
  `      const m = a.length, n = b.length;
      chargeAlloc((n + 1) * 8);
      chargeStep(Math.ceil((m * n) / 64));
      let prev = new Int32Array(n + 1), cur = new Int32Array(n + 1);`, 'v4-str-distance-step');
s = replaceOnce(s,
  `    defB('map/compact', '(map/compact m) -> map', (xs) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/compact', xs[0], 'map').v) if (v.t !== 'nil') out.v.set(k, v);
      return out;
    });`,
  `    defB('map/compact', '(map/compact m) -> map', (xs) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/compact', xs[0], 'map').v) if (v.t !== 'nil') mapSetCharged(out, k, v);
      return out;
    });`, 'v4-map-compact');
s = replaceOnce(s,
  `    defB('map/from-entries', '(map/from-entries pairs) -> map', (xs) => {
      const out = mkMap();
      for (const p of reqT('map/from-entries', xs[0], 'list').v) {
        const pv = reqT('map/from-entries', p, 'list').v;
        if (pv.length < 2) throw new ShimuError('map/from-entries: expected (k v) pair');
        out.v.set(valToMapKey(pv[0]), pv[1]);
      }
      return out;
    });
    defB('map/invert', '(map/invert m) -> map', (xs) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/invert', xs[0], 'map').v) out.v.set(valToMapKey(v), mkStrFromBytes(rawKeyToBytes(k)));
      return out;
    });
    defB('map/map-keys', '(map/map-keys f m) -> map', (xs, env) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/map-keys', xs[1], 'map').v) {
        const nk = valToMapKey(callFn(xs[0], [mkStrFromBytes(rawKeyToBytes(k))], env));
        out.v.set(nk, v);
      }
      return out;
    });
    defB('map/map-vals', '(map/map-vals f m) -> map', (xs, env) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/map-vals', xs[1], 'map').v) out.v.set(k, callFn(xs[0], [v], env));
      return out;
    });
    defB('map/rename-keys', '(map/rename-keys m kmap) -> map', (xs) => {
      const m = reqT('map/rename-keys', xs[0], 'map').v, km = reqT('map/rename-keys', xs[1], 'map').v;
      const out = mkMap();
      for (const [k, v] of m) out.v.set(km.has(k) ? valToMapKey(km.get(k)) : k, v);
      return out;
    });`,
  `    defB('map/from-entries', '(map/from-entries pairs) -> map', (xs) => {
      const pairs = reqT('map/from-entries', xs[0], 'list').v;
      chargeAlloc(pairs.length * 32 + 32);
      const out = mkMap();
      for (const p of pairs) {
        chargeStep(1);
        const pv = reqT('map/from-entries', p, 'list').v;
        if (pv.length < 2) throw new ShimuError('map/from-entries: expected (k v) pair');
        out.v.set(valToMapKey(pv[0]), pv[1]);
      }
      return out;
    });
    defB('map/invert', '(map/invert m) -> map', (xs) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/invert', xs[0], 'map').v) mapSetCharged(out, valToMapKey(v), mkStrFromBytes(rawKeyToBytes(k)));
      return out;
    });
    defB('map/map-keys', '(map/map-keys f m) -> map', (xs, env) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/map-keys', xs[1], 'map').v) mapSetCharged(out, valToMapKey(callFn(xs[0], [mkStrFromBytes(rawKeyToBytes(k))], env)), v);
      return out;
    });
    defB('map/map-vals', '(map/map-vals f m) -> map', (xs, env) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/map-vals', xs[1], 'map').v) mapSetCharged(out, k, callFn(xs[0], [v], env));
      return out;
    });
    defB('map/rename-keys', '(map/rename-keys m kmap) -> map', (xs) => {
      const m = reqT('map/rename-keys', xs[0], 'map').v, km = reqT('map/rename-keys', xs[1], 'map').v;
      const out = mkMap();
      for (const [k, v] of m) mapSetCharged(out, km.has(k) ? valToMapKey(km.get(k)) : k, v);
      return out;
    });`, 'v4-map-builders-charge');
s = replaceOnce(s, `      if (sk !== null) return idx.s.has(sk);\n      return idx.c.some((x) => deepEq(x, el));`, `      if (sk !== null) return idx.s.has(sk);\n      chargeStep(Math.max(1, idx.c.length >> 3));\n      return idx.c.some((x) => deepEq(x, el));`, 'v4-setIndexHas-step');
s = replaceOnce(s,
  `      let r = 1n;
      for (let i = 1n; i <= k; i++) r = (r * (n - k + i)) / i;
      return mkInt(r);
    });
    defB('math/perm', '(math/perm n k) -> int', (xs) => {
      const n = reqT('math/perm', xs[0], 'int').v, k = reqT('math/perm', xs[1], 'int').v;
      if (n < 0n || k < 0n) throw new ShimuError('math/perm: negative argument');
      if (k > n) return mkInt(0n);
      let r = 1n;
      for (let i = 0n; i < k; i++) r *= (n - i);
      return mkInt(r);`,
  `      let r = 1n;
      for (let i = 1n; i <= k; i++) { chargeStep(1); r = (r * (n - k + i)) / i; if (r > I64_MAX) throw new ShimuError('math/comb: i64 overflow'); }
      return mkInt(r);
    });
    defB('math/perm', '(math/perm n k) -> int', (xs) => {
      const n = reqT('math/perm', xs[0], 'int').v, k = reqT('math/perm', xs[1], 'int').v;
      if (n < 0n || k < 0n) throw new ShimuError('math/perm: negative argument');
      if (k > n) return mkInt(0n);
      let r = 1n;
      for (let i = 0n; i < k; i++) { chargeStep(1); r *= (n - i); if (r > I64_MAX) throw new ShimuError('math/perm: i64 overflow'); }
      return mkInt(r);`, 'v4-math-comb-perm');
s = replaceOnce(s, `      let pi = 0, ti = 0, starP = -1, starT = 0;\n      while (ti < txt.length) {`, `      let pi = 0, ti = 0, starP = -1, starT = 0, ops = 0;\n      while (ti < txt.length) {\n        if ((++ops & 63) === 0) chargeStep(1);`, 'v4-glob-step');
s = replaceOnce(s, `    defB('json/merge-patch', '(json/merge-patch target patch) -> val', (xs) => jsonMergePatch(xs[0], xs[1]));`, `    defB('json/merge-patch', '(json/merge-patch target patch) -> val', (xs) => { if (xs.length !== 2) throw new ShimuError('json/merge-patch: expected 2 args'); return jsonMergePatch(xs[0], xs[1]); });`, 'v4-json-merge-patch-arity');
s = replaceOnce(s, `    defB('sys/cap?', '(sys/cap? name) -> bool', (xs) => mkBool(hasCap(reqT('sys/cap?', xs[0], 'str').v)));`, `    defB('sys/cap?', '(sys/cap? name) -> bool', (xs) => mkBool(capAllowed(reqT('sys/cap?', xs[0], 'str').v)));`, 'v4-sys-cap');
s = replaceOnce(s, `      for (const [k, v] of u.variants) m.v.set(strToRawKey(k), v);`, `      for (const [k, v] of u.variants) mapSetCharged(m, strToRawKey(k), v);`, 'v4-union-variants-charge');
s = replaceOnce(s, `    defB('syn-close', '(syn-close sym) -> syn-closure', (xs, env) => ({ t: 'syn-closure', sym: reqT('syn-close', xs[0], 'sym').v, env }));`, `    defB('syn-close', '(syn-close sym) -> syn-closure', (xs, env) => { const sym = reqT('syn-close', xs[0], 'sym'); return { t: 'syn-closure', sym: sym.v, _gsId: sym._gsId || 0, stamp: 0, env }; });`, 'v4-syn-close-gsId');
s = replaceOnce(s,
  `        ['params', mkList(f.params.map((p) => mkSym(p.startsWith('\\0gs:') ? 'gensym' : p)))],`,
  `        ['params', mkList((f.paramNames || f.params.map((p) => p.startsWith('\\0') ? p.slice(p.lastIndexOf(':') + 1) : p)).map((p) => mkSym(p)))],`, 'v4-fn-info-paramNames');

  // v5 Audit #8B fixes: CoW delta-chain step charge, valToBytesArr upfront charge, sha/ed25519/parse step charges,
  // FuelError propagation in json/parse + jwt/decode + try/catch/finally, gfx/line safe-int + poly/blit/text/ansi,
  // suggestSymbol <= 48 cap, list/window + map/deep-merge + json/merge-patch + set/* + deepEq, raw JS error guards,
  // layered-mark multi-level hygiene (C3.1-C3.5), and macroexpandAll implicit-do expandBody!
  s = replaceOnce(s,
    `      while (cur._a === null) { chain.push(cur._d); cur = cur._d.next; }
      _noteAlloc(cur._a.length * 16 + 24);
      _noteStep(Math.max(1, cur._a.length >> 6));`,
    `      while (cur._a === null) { chain.push(cur._d); cur = cur._d.next; if ((chain.length & 63) === 0) _noteStep(1); }
      _noteAlloc(cur._a.length * 16 + 24);
      _noteStep(Math.max(1, (cur._a.length + chain.length) >> 5));`, 'v5-listval-chain-step');
  s = replaceOnce(s,
    `      while (cur._m === null) { chain.push(cur._d); cur = cur._d.next; }
      _noteAlloc(cur._m.size * 32 + 32);
      _noteStep(Math.max(1, cur._m.size >> 5));`,
    `      while (cur._m === null) { chain.push(cur._d); cur = cur._d.next; if ((chain.length & 63) === 0) _noteStep(1); }
      _noteAlloc(cur._m.size * 32 + 32);
      _noteStep(Math.max(1, (cur._m.size + chain.length) >> 5));`, 'v5-mapval-chain-step');
  s = replaceOnce(s,
    `      case 'syn-closure':
        return a.sym === b.sym && a.env === b.env && (a.stamp || 0) === (b.stamp || 0) && (a._gsId || 0) === (b._gsId || 0);
      default: return a === b;`,
    `      case 'syn-closure':
        return a.sym === b.sym && a.env === b.env && (a._gsId || 0) === (b._gsId || 0) &&
               ((a.marks ? a.marks.join('.') : '') === (b.marks ? b.marks.join('.') : ''));
      default: _noteStep(1); return a === b;`, 'v5-deepeq-syn-and-step');
  s = replaceOnce(s,
    `      case 'str': {
        const b = valStrBytes(v);
        if (repr) escapeBytesToArr(b, out, false);
        else pushU8(out, b);
        return;
      }
      case 'sym': pushU8(out, strToBytes(v.v)); return;`,
    `      case 'str': {
        const b = valStrBytes(v);
        _noteAlloc(b.length);
        if (repr) escapeBytesToArr(b, out, false);
        else pushU8(out, b);
        out._ch = out.length;
        return;
      }
      case 'sym': { const sb = strToBytes(v.v); _noteAlloc(sb.length); pushU8(out, sb); out._ch = out.length; return; }`, 'v5-vtb-upfront-charge');
  s = replaceOnce(s, `  function sha1Bytes(msg) {\n    const ml = msg.length;`, `  function sha1Bytes(msg) {\n    const ml = msg.length;\n    _noteStep(Math.max(1, ml >> 7));`, 'v5-sha1-step');
  s = replaceOnce(s, `  function sha256Bytes(msg) {\n    const ml = msg.length;`, `  function sha256Bytes(msg) {\n    const ml = msg.length;\n    _noteStep(Math.max(1, ml >> 7));`, 'v5-sha256-step');
  s = replaceOnce(s, `  function sha512Bytes(msg) {\n    const ml = msg.length;`, `  function sha512Bytes(msg) {\n    const ml = msg.length;\n    _noteStep(Math.max(1, ml >> 5));`, 'v5-sha512-step');
  s = replaceOnce(s, `  function edKeypair(seedOpt) {`, `  function edKeypair(seedOpt) {\n    _noteStep(256);`, 'v5-edKeypair-step');
  s = replaceOnce(s, `  function edSign(seed, msg) {`, `  function edSign(seed, msg) {\n    _noteStep(256);`, 'v5-edSign-step');
  s = replaceOnce(s, `  function edVerify(pub, msg, sig) {`, `  function edVerify(pub, msg, sig) {\n    _noteStep(256);`, 'v5-edVerify-step');
  s = replaceOnce(s, `  function parseProgram(src, fileName) {\n    const bytes = src instanceof Uint8Array ? src : strToBytes(String(src));`, `  function parseProgram(src, fileName) {\n    const bytes = src instanceof Uint8Array ? src : strToBytes(String(src));\n    _noteStep(Math.max(1, bytes.length >> 10));`, 'v5-parseProgram-step');
  s = replaceOnce(s,
    `    function suggestSymbol(env, name) {
      const cands = [];
      let cur = env;
      while (cur) {
        for (const k of cur.map.keys()) if (!k.startsWith('\\0')) cands.push(k);
        cur = cur.parent;
      }
      const scored = [];
      const low = name.toLowerCase();
      for (const c of cands) {
        if (c.endsWith('/' + low) || c.includes(low)) scored.push([0, c]);
        else {
          const d = levenshtein(low, c.toLowerCase());
          if (d <= Math.max(2, Math.floor(name.length / 2))) scored.push([d, c]);
        }
      }
      scored.sort((a, b) => a[0] - b[0] || a[1].localeCompare(b[1]));
      return scored.slice(0, 3).map((x) => x[1]);
    }`,
    `    function suggestSymbol(env, name) {
      if (!name || name.length > 48) return [];
      const cands = [];
      let cur = env;
      while (cur && cands.length < 512) {
        for (const k of cur.map.keys()) { if (!k.startsWith('\\0') && k.length <= 48) { cands.push(k); if (cands.length >= 512) break; } }
        cur = cur.parent;
      }
      const scored = [];
      const low = name.toLowerCase();
      for (const c of cands) {
        if (c.endsWith('/' + low) || c.includes(low)) scored.push([0, c]);
        else {
          const d = levenshtein(low, c.toLowerCase());
          if (d <= Math.max(2, Math.floor(name.length / 2))) scored.push([d, c]);
        }
      }
      scored.sort((a, b) => a[0] - b[0] || a[1].localeCompare(b[1]));
      return scored.slice(0, 3).map((x) => x[1]);
    }`, 'v5-suggestSymbol-cap48');
  s = replaceOnce(s,
    `      const parts = xs.map((x) => valToBytes(x, false));
      let tot = 0; for (const p of parts) tot += p.length;
      if (tot > 67108864) throw new ShimuError('str: result exceeds limit');
      chargeAlloc(tot); return mkStrFromBytes(concatU8(parts));`,
    `      const parts = []; let tot = 0;
      for (const x of xs) {
        const p = valToBytes(x, false);
        tot += p.length;
        if (tot > 67108864) throw new ShimuError('str: result exceeds limit');
        chargeAlloc(p.length);
        parts.push(p);
      }
      return mkStrFromBytes(concatU8(parts));`, 'v5-str-incremental-charge');
  s = replaceOnce(s,
    `    defB('assert', '(assert cond [msg]) -> true', (xs) => {
      if (!isTruthy(xs[0])) throw new ShimuError(xs[1] ? valToStr(xs[1], false) : 'assertion failed');
      return TRUE;
    });
    defB('error', '(error msg) -> throws', (xs) => { throw new ShimuError(valToStr(xs[0], false)); });`,
    `    defB('assert', '(assert cond [msg]) -> true', (xs) => {
      if (!isTruthy(req1('assert', xs))) throw new ShimuError(xs[1] ? valToStr(xs[1], false) : 'assertion failed');
      return TRUE;
    });
    defB('error', '(error msg) -> throws', (xs) => { throw new ShimuError(valToStr(req1('error', xs), false)); });`, 'v5-assert-error-req1');
  s = replaceOnce(s,
    `      for (let i = 0; i < list.length; i++) {
        est += list[i].t === 'str' ? valStrBytes(list[i]).length : 16;
        if (est > maxAllocBytes) chargeAlloc(est);
      }
      chargeAlloc(est);
      if (!sepv.bytes && list.every((x) => x.t === 'str' && !x.bytes)) {
        return mkStr(list.map((x) => x.v).join(sepv.v));
      }
      const sepb = valStrBytes(sepv);
      const chunks = [];
      for (let i = 0; i < list.length; i++) {
        if (i > 0) chunks.push(sepb);
        chunks.push(valToBytes(list[i], false));
      }`,
    `      for (let i = 0; i < list.length; i++) {
        const el = list[i];
        est += el.t === 'str' ? valStrBytes(el).length : (el.t === 'sym' ? el.v.length : 16);
        if (est > maxAllocBytes) chargeAlloc(est);
      }
      chargeAlloc(est);
      if (!sepv.bytes && list.every((x) => x.t === 'str' && !x.bytes)) {
        return mkStr(list.map((x) => x.v).join(sepv.v));
      }
      const sepb = valStrBytes(sepv);
      const chunks = []; let tot = 0;
      for (let i = 0; i < list.length; i++) {
        if (i > 0) { chunks.push(sepb); tot += sepb.length; }
        const p = valToBytes(list[i], false);
        tot += p.length;
        if (tot > 67108864) throw new ShimuError('str/join: result exceeds limit');
        chargeAlloc(p.length);
        chunks.push(p);
      }`, 'v5-str-join-incremental-charge');
  s = replaceOnce(s,
    `      try { return jsToVal(JSON.parse(s)); }
      catch (e) { throw new ShimuError('json/parse: ' + e.message); }`,
    `      try { return jsToVal(JSON.parse(s)); }
      catch (e) { if (e instanceof FuelError) throw e; throw new ShimuError('json/parse: ' + e.message); }`, 'v5-json-parse-fuel-rethrow');
  s = replaceOnce(s,
    `      try {
        hStr = tdStrict.decode(b64DecodeBytes(parts[0]));
        validateJsonStrings(hStr);
        hv = jsToVal(JSON.parse(hStr));
      } catch (_) {
        throw new ShimuError('jwt/decode: invalid header JSON');
      }
      if (hv.t !== 'map') throw new ShimuError('jwt/decode: header must be JSON object');
      try {
        pStr = tdStrict.decode(b64DecodeBytes(parts[1]));
        validateJsonStrings(pStr);
        pv = jsToVal(JSON.parse(pStr));
      } catch (_) {
        throw new ShimuError('jwt/decode: invalid payload JSON');
      }`,
    `      try {
        hStr = tdStrict.decode(b64DecodeBytes(parts[0]));
        validateJsonStrings(hStr);
        hv = jsToVal(JSON.parse(hStr));
      } catch (e) {
        if (e instanceof FuelError) throw e;
        throw new ShimuError('jwt/decode: invalid header JSON');
      }
      if (hv.t !== 'map') throw new ShimuError('jwt/decode: header must be JSON object');
      try {
        pStr = tdStrict.decode(b64DecodeBytes(parts[1]));
        validateJsonStrings(pStr);
        pv = jsToVal(JSON.parse(pStr));
      } catch (e) {
        if (e instanceof FuelError) throw e;
        throw new ShimuError('jwt/decode: invalid payload JSON');
      }`, 'v5-jwt-decode-fuel-rethrow');
  s = replaceOnce(s,
    `      while (written < dkLen) {
        sb[salt.length] = (blk >>> 24) & 255;`,
    `      while (written < dkLen) {
        chargeStep(10 + (salt.length >> 7));
        chargeAlloc(salt.length + 64);
        sb[salt.length] = (blk >>> 24) & 255;`, 'v5-pbkdf2-outer-block-charge');
  s = replaceOnce(s,
    `      const rv = fn(...callArgs);
      return rv === undefined ? NIL : mkInt(Math.trunc(rv));`,
    `      let rv;
      try { rv = fn(...callArgs); } catch (e) { if (e instanceof ShimuError) throw e; throw new ShimuError('wasm/call: ' + (e.message || String(e))); }
      if (rv === undefined) return NIL;
      return typeof rv === 'bigint' ? mkInt(rv) : mkInt(Math.trunc(rv));`, 'v5-wasm-call-wrap');
  s = replaceOnce(s,
    `      return Math.round(440000 * Math.pow(2, (midi - 69) / 12));`,
    `      if (!Number.isFinite(midi) || midi < -128 || midi > 256) throw new ShimuError('audio/note->hz: MIDI note out of range (-128..256)');
      return Math.round(440000 * Math.pow(2, (midi - 69) / 12));`, 'v5-audio-note-range');
  s = replaceOnce(s,
    `      if (x0 >= x1 || y0 >= y1) return;
      const cu = c >>> 0;`,
    `      if (x0 >= x1 || y0 >= y1) return;
      const area = (x1 - x0) * (y1 - y0);
      chargeStep(Math.max(1, area >> 8));
      const cu = c >>> 0;`, 'v5-gfxFillRect-step');
  s = replaceOnce(s,
    `    function gfxLine(fb, x0, y0, x1, y1, c, th) {
      th = Math.max(1, th | 0);
      const dx = Math.abs(x1 - x0), dy = Math.abs(y1 - y0);
      const sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1;
      let err = dx - dy; const half = (th / 2) | 0;
      const maxStepsLine = Math.max(dx, dy) + 1;
      chargeStep(Math.ceil(maxStepsLine / 16));`,
    `    function gfxLine(fb, x0, y0, x1, y1, c, th) {
      if (!Number.isSafeInteger(x0) || !Number.isSafeInteger(y0) || !Number.isSafeInteger(x1) || !Number.isSafeInteger(y1) ||
          Math.abs(x0) > 10000000 || Math.abs(y0) > 10000000 || Math.abs(x1) > 10000000 || Math.abs(y1) > 10000000) {
        throw new ShimuError('gfx/line: coordinates out of safe bounds');
      }
      th = Math.max(1, Math.min(512, th | 0));
      const dx = Math.abs(x1 - x0), dy = Math.abs(y1 - y0);
      const sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1;
      let err = dx - dy; const half = (th / 2) | 0;
      const maxStepsLine = Math.max(dx, dy) + 1;
      chargeStep(Math.ceil((maxStepsLine * Math.max(1, th * th >> 6)) / 16));`, 'v5-gfxLine-safe-and-th');
  s = replaceOnce(s,
    `        for (let y = minY; y <= maxY; y++) {
          const nodes = [];`,
    `        for (let y = minY; y <= maxY; y++) {
          chargeStep(Math.max(1, n >> 4));
          const nodes = [];`, 'v5-gfx-poly-step');
  s = replaceOnce(s,
    `      const tabw = (fid === 1 ? 24 : (fid === 2 ? 16 : 32)) * sc;
      for (let i = 0; i < s.length; i++) {
        const ch = s.charCodeAt(i);`,
    `      const tabw = (fid === 1 ? 24 : (fid === 2 ? 16 : 32)) * sc;
      for (let i = 0; i < s.length; i++) {
        chargeStep(Math.max(1, (sc * sc) >> 2));
        const ch = s.charCodeAt(i);`, 'v5-gfx-text-step');
  s = replaceOnce(s,
    `      for (let y = 0; y < sh; y++) {
        for (let x = 0; x < sw; x++) {`,
    `      for (let y = 0; y < sh; y++) {
        chargeStep(Math.max(1, (sw * sc * sc) >> 6));
        for (let x = 0; x < sw; x++) {`, 'v5-gfx-blit-step');
  s = replaceOnce(s,
    `      let tw = mw > 0 ? Math.min(fb.w, mw) : fb.w, th = mh > 0 ? Math.min(fb.h, mh * 2) : fb.h;
      tw = Math.max(1, tw); th = Math.max(1, th);
      let out = '';
      for (let y = 0; y < th; y += 2) {`,
    `      let tw = mw > 0 ? Math.min(fb.w, mw) : fb.w, th = mh > 0 ? Math.min(fb.h, mh * 2) : fb.h;
      tw = Math.max(1, tw); th = Math.max(1, th);
      chargeAlloc(Math.ceil(th / 2) * tw * 16);
      let out = '';
      for (let y = 0; y < th; y += 2) {
        chargeStep(Math.max(1, tw >> 4));`, 'v5-gfx-to-ansi-fuel');
  s = replaceOnce(s,
    `        if (cur && cur.t === 'record') {
          const kStr = reqRecordKey('update-in', seg);
          const fi = cur.td.nameToIdx.get(kStr);
          cur = fi !== undefined ? cur.slots[fi] : NIL;
        }`,
    `        if (cur && cur.t === 'record') {
          const kStr = reqRecordKey('update-in', seg);
          const fi = cur.td.nameToIdx.get(kStr);
          if (fi === undefined) throw new ShimuError('update-in: undeclared field "' + kStr + '"');
          cur = cur.slots[fi];
        }`, 'v5-update-in-fail-fast');
  s = replaceOnce(s,
    `    defB('dbg', '(dbg label val) -> val', (xs) => {
      if (xs.length === 1) { stderr.push('[dbg] ' + valToStr(xs[0], true) + '\\n'); return xs[0]; }
      stderr.push('[dbg ' + valToStr(xs[0], false) + '] ' + valToStr(xs[1], true) + '\\n');
      return xs[1];
    });
    defB('assert-eq', '(assert-eq actual expected [msg]) -> true', (xs) => {
      if (!deepEq(xs[0], xs[1])) {`,
    `    defB('dbg', '(dbg label val) -> val', (xs) => {
      if (xs.length < 1) throw new ShimuError('dbg: expected 1..2 args');
      if (xs.length === 1) { stderr.push('[dbg] ' + valToStr(xs[0], true) + '\\n'); return xs[0]; }
      stderr.push('[dbg ' + valToStr(xs[0], false) + '] ' + valToStr(xs[1], true) + '\\n');
      return xs[1];
    });
    defB('assert-eq', '(assert-eq actual expected [msg]) -> true', (xs) => {
      if (xs.length < 2) throw new ShimuError('assert-eq: expected 2..3 args');
      if (!deepEq(xs[0], xs[1])) {`, 'v5-dbg-asserteq-arity');
  s = replaceOnce(s,
    `      const out = [];
      for (let i = 0; i + n <= a.length; i++) out.push(mkList(a.slice(i, i + n)));`,
    `      const cnt = a.length >= n ? (a.length - n + 1) : 0;
      chargeStep(Math.ceil((cnt * n) / 64));
      chargeAlloc(cnt * (n * 16 + 24));
      const out = [];
      for (let i = 0; i + n <= a.length; i++) { chargeStep(1); out.push(mkList(a.slice(i, i + n))); }`, 'v5-list-window-fuel');
  s = replaceOnce(s,
    `        } else if (!seenC.some((s) => deepEq(s, k))) {
          seenC.push(k); out.push(el);
        }`,
    `        } else {
          chargeStep(Math.max(1, seenC.length >> 3));
          if (!seenC.some((s) => deepEq(s, k))) { seenC.push(k); out.push(el); }
        }`, 'v5-distinct-by-step');
  s = replaceOnce(s,
    `    function deepMergeMaps(a, b) {
      const out = mkMap(a.v);
      for (const [k, v] of b.v) {
        if (v.t === 'map' && out.v.has(k) && out.v.get(k).t === 'map') out.v.set(k, deepMergeMaps(out.v.get(k), v));
        else out.v.set(k, v);
      }
      return out;
    }`,
    `    function deepMergeMaps(a, b, depth = 0) {
      chargeStep(1);
      if (depth > 512) throw new ShimuError('map/deep-merge: nesting limit exceeded');
      const out = mkMap(a.v);
      for (const [k, v] of b.v) {
        chargeStep(1);
        if (v.t === 'map' && out.v.has(k) && out.v.get(k).t === 'map') mapSetCharged(out, k, deepMergeMaps(out.v.get(k), v, depth + 1));
        else mapSetCharged(out, k, v);
      }
      return out;
    }`, 'v5-deepMergeMaps-fuel-depth');
  s = replaceOnce(s,
    `        if (!b.has(k)) removed.push(mkStrFromBytes(rawKeyToBytes(k)));
        else if (!deepEq(v, b.get(k))) changed.v.set(k, mkMap([['old', v], ['new', b.get(k)]]));
      }
      for (const [k, v] of b) if (!a.has(k)) added.v.set(k, v);`,
    `        if (!b.has(k)) removed.push(mkStrFromBytes(rawKeyToBytes(k)));
        else if (!deepEq(v, b.get(k))) mapSetCharged(changed, k, mkMap([['old', v], ['new', b.get(k)]]));
      }
      for (const [k, v] of b) if (!a.has(k)) mapSetCharged(added, k, v);`, 'v5-map-diff-charge');
  s = replaceOnce(s,
    `        if (isTruthy(callFn(xs[0], [kv, v], env))) out.v.set(k, v);`,
    `        if (isTruthy(callFn(xs[0], [kv, v], env))) mapSetCharged(out, k, v);`, 'v5-map-filter-charge');
  s = replaceOnce(s,
    `    defB('set/union', '(set/union a b) -> list', (xs) => {
      const seenS = new Set(), seenC = [], out = [];
      for (const arr of [reqT('set/union', xs[0], 'list').v, reqT('set/union', xs[1], 'list').v]) {
        for (const el of arr) {
          const sk = valScalarKey(el);
          if (sk !== null) { if (!seenS.has(sk)) { seenS.add(sk); out.push(el); } }
          else if (!seenC.some((x) => deepEq(x, el))) { seenC.push(el); out.push(el); }
        }
      }
      return mkListOwn(out);
    });
    defB('set/intersect', '(set/intersect a b) -> list', (xs) => {
      const bIdx = makeSetIndex(reqT('set/intersect', xs[1], 'list').v);
      const seenS = new Set(), seenC = [], out = [];
      for (const el of reqT('set/intersect', xs[0], 'list').v) {
        if (!setIndexHas(bIdx, el)) continue;
        const sk = valScalarKey(el);
        if (sk !== null) { if (!seenS.has(sk)) { seenS.add(sk); out.push(el); } }
        else if (!seenC.some((x) => deepEq(x, el))) { seenC.push(el); out.push(el); }
      }
      return mkListOwn(out);
    });
    defB('set/diff', '(set/diff a b) -> list', (xs) => {
      const bIdx = makeSetIndex(reqT('set/diff', xs[1], 'list').v);
      const seenS = new Set(), seenC = [], out = [];
      for (const el of reqT('set/diff', xs[0], 'list').v) {
        if (setIndexHas(bIdx, el)) continue;
        const sk = valScalarKey(el);
        if (sk !== null) { if (!seenS.has(sk)) { seenS.add(sk); out.push(el); } }
        else if (!seenC.some((x) => deepEq(x, el))) { seenC.push(el); out.push(el); }
      }
      return mkListOwn(out);
    });
    defB('set/sym-diff', '(set/sym-diff a b) -> list', (xs) => {
      const a = reqT('set/sym-diff', xs[0], 'list').v, b = reqT('set/sym-diff', xs[1], 'list').v;
      const aIdx = makeSetIndex(a), bIdx = makeSetIndex(b);
      const seenS = new Set(), seenC = [], out = [];
      for (const el of a) {
        if (setIndexHas(bIdx, el)) continue;
        const sk = valScalarKey(el);
        if (sk !== null) { if (!seenS.has(sk)) { seenS.add(sk); out.push(el); } }
        else if (!seenC.some((x) => deepEq(x, el))) { seenC.push(el); out.push(el); }
      }
      for (const el of b) {
        if (setIndexHas(aIdx, el)) continue;
        const sk = valScalarKey(el);
        if (sk !== null) { if (!seenS.has(sk)) { seenS.add(sk); out.push(el); } }
        else if (!seenC.some((x) => deepEq(x, el))) { seenC.push(el); out.push(el); }
      }
      return mkListOwn(out);
    });`,
    `    const setAddUnique = (seenS, seenC, out, el) => {
      const sk = valScalarKey(el);
      if (sk !== null) { if (!seenS.has(sk)) { seenS.add(sk); out.push(el); } }
      else { chargeStep(Math.max(1, seenC.length >> 3)); if (!seenC.some((x) => deepEq(x, el))) { seenC.push(el); out.push(el); } }
    };
    defB('set/union', '(set/union a b) -> list', (xs) => {
      const seenS = new Set(), seenC = [], out = [];
      for (const arr of [reqT('set/union', xs[0], 'list').v, reqT('set/union', xs[1], 'list').v]) {
        for (const el of arr) setAddUnique(seenS, seenC, out, el);
      }
      return mkListOwn(out);
    });
    defB('set/intersect', '(set/intersect a b) -> list', (xs) => {
      const bIdx = makeSetIndex(reqT('set/intersect', xs[1], 'list').v);
      const seenS = new Set(), seenC = [], out = [];
      for (const el of reqT('set/intersect', xs[0], 'list').v) { if (setIndexHas(bIdx, el)) setAddUnique(seenS, seenC, out, el); }
      return mkListOwn(out);
    });
    defB('set/diff', '(set/diff a b) -> list', (xs) => {
      const bIdx = makeSetIndex(reqT('set/diff', xs[1], 'list').v);
      const seenS = new Set(), seenC = [], out = [];
      for (const el of reqT('set/diff', xs[0], 'list').v) { if (!setIndexHas(bIdx, el)) setAddUnique(seenS, seenC, out, el); }
      return mkListOwn(out);
    });
    defB('set/sym-diff', '(set/sym-diff a b) -> list', (xs) => {
      const a = reqT('set/sym-diff', xs[0], 'list').v, b = reqT('set/sym-diff', xs[1], 'list').v;
      const aIdx = makeSetIndex(a), bIdx = makeSetIndex(b);
      const seenS = new Set(), seenC = [], out = [];
      for (const el of a) { if (!setIndexHas(bIdx, el)) setAddUnique(seenS, seenC, out, el); }
      for (const el of b) { if (!setIndexHas(aIdx, el)) setAddUnique(seenS, seenC, out, el); }
      return mkListOwn(out);
    });`, 'v5-set-ops-step');
  s = replaceOnce(s,
    `    defB('json/valid?', '(json/valid? s) -> bool', (xs) => {
      try {
        const s = requireValidUtf8('json/valid?', reqT('json/valid?', xs[0], 'str'));
        validateJsonStrings(s);
        JSON.parse(s);
        return TRUE;
      } catch (_) { return FALSE; }
    });`,
    `    defB('json/valid?', '(json/valid? s) -> bool', (xs) => {
      const s = requireValidUtf8('json/valid?', reqT('json/valid?', xs[0], 'str'));
      chargeStep(Math.max(1, s.length >> 8));
      chargeAlloc(s.length);
      try { validateJsonStrings(s); JSON.parse(s); return TRUE; }
      catch (e) { if (e instanceof FuelError) throw e; return FALSE; }
    });`, 'v5-json-valid-fuel');
  s = replaceOnce(s,
    `    function jsonMergePatch(target, patch) {
      if (patch.t !== 'map') return patch;
      const out = target.t === 'map' ? mkMap(target.v) : mkMap();
      for (const [k, v] of patch.v) {
        if (v.t === 'nil') out.v.delete(k);
        else out.v.set(k, jsonMergePatch(out.v.has(k) ? out.v.get(k) : mkMap(), v));
      }
      return out;
    }`,
    `    function jsonMergePatch(target, patch, depth = 0) {
      chargeStep(1);
      if (depth > 512) throw new ShimuError('json/merge-patch: nesting limit exceeded');
      if (patch.t !== 'map') return patch;
      const out = target.t === 'map' ? mkMap(target.v) : mkMap();
      for (const [k, v] of patch.v) {
        chargeStep(1);
        if (v.t === 'nil') out.v.delete(k);
        else mapSetCharged(out, k, jsonMergePatch(out.v.has(k) ? out.v.get(k) : mkMap(), v, depth + 1));
      }
      return out;
    }`, 'v5-jsonMergePatch-fuel-depth');
  s = replaceOnce(s,
    `    function evalQuasiquote(node, env) {
      if (node.t !== 'list') return node;`,
    `    function evalQuasiquote(node, env, depth = 0) {
      chargeStep(1);
      if (depth > maxEvalDepth) throw new ShimuError('quasiquote: nesting limit exceeded');
      if (node.t !== 'list') return node;`, 'v5-evalQuasiquote-depth');
  s = replaceOnce(s, `          out.push(evalQuasiquote(el, env));`, `          out.push(evalQuasiquote(el, env, depth + 1));`, 'v5-evalQuasiquote-rec');
  s = replaceOnce(s, `    defB('record?', '(record? x) -> bool', (xs) => mkBool(xs[0] && xs[0].t === 'record'));\n    defB('record-type?', '(record-type? x) -> bool', (xs) => mkBool(xs[0] && xs[0].t === 'record-type'));`, `    defB('record?', '(record? x) -> bool', (xs) => mkBool(req1('record?', xs).t === 'record'));\n    defB('record-type?', '(record-type? x) -> bool', (xs) => mkBool(req1('record-type?', xs).t === 'record-type'));`, 'v5-record-pred-req1');
  s = replaceOnce(s, `    defB('union?', '(union? x) -> bool', (xs) => mkBool(xs[0] && xs[0].t === 'union-type'));`, `    defB('union?', '(union? x) -> bool', (xs) => mkBool(req1('union?', xs).t === 'union-type'));`, 'v5-union-pred-req1');
  s = replaceOnce(s, `    defB('syn-close', '(syn-close sym) -> syn-closure', (xs, env) => { const sym = reqT('syn-close', xs[0], 'sym'); return { t: 'syn-closure', sym: sym.v, _gsId: sym._gsId || 0, stamp: 0, env }; });\n    defB('syn-closure?', '(syn-closure? x) -> bool', (xs) => mkBool(xs[0] && xs[0].t === 'syn-closure'));`, `    defB('syn-close', '(syn-close sym) -> syn-closure', (xs, env) => { const sym = reqT('syn-close', xs[0], 'sym'); return { t: 'syn-closure', sym: sym.v, _gsId: sym._gsId || 0, marks: sym._gsId ? [] : [++synStampCounter], env, prev: null }; });\n    defB('syn-closure?', '(syn-closure? x) -> bool', (xs) => mkBool(req1('syn-closure?', xs).t === 'syn-closure'));`, 'v5-syn-close-marks-req1');
  s = replaceOnce(s, `    defB('macro?', '(macro? x) -> bool', (xs) => mkBool(xs[0] && xs[0].t === 'macro'));`, `    defB('macro?', '(macro? x) -> bool', (xs) => mkBool(req1('macro?', xs).t === 'macro'));`, 'v5-macro-pred-req1');

  // ---- v5.1 Post-Audit #9B Fuel/OOM/Safety Hardening ----
  s = replaceOnce(s,
    `  function valStrBytes(v) {
    return v.bytes ? v.bytes : strToBytes(v.v);
  }

  function bytesToRawKey(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return s;
  }`,
    `  function valStrBytes(v) {
    if (v.bytes) return v.bytes;
    if (v.v.length > 64) _noteStep(Math.max(1, v.v.length >> 7));
    return strToBytes(v.v);
  }

  function bytesToRawKey(u8) {
    if (u8.length > 0) _noteStep(Math.max(1, u8.length >> 7));
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return s;
  }`, 'v51-valStrBytes-bytesToRawKey');
  s = replaceOnce(s,
    `  const mkSym = (s) => ({ t: 'sym', v: String(s) });`,
    `  const mkSym = (s) => { const str = String(s); if (_activeAllocHook !== null) _activeAllocHook(str.length * 2 + 24); return { t: 'sym', v: str }; };`, 'v51-mkSym-alloc');
  s = replaceOnce(s,
    `      case 'str': {
        if (!a.bytes && !b.bytes) return a.v === b.v;
        const ba = valStrBytes(a), bb = valStrBytes(b);
        if (ba.length !== bb.length) return false;
        for (let i = 0; i < ba.length; i++) if (ba[i] !== bb[i]) return false;
        return true;
      }`,
    `      case 'str': {
        if (!a.bytes && !b.bytes) {
          if (a.v.length > 128 && a.v.length === b.v.length) _noteStep(Math.max(1, a.v.length >> 7));
          return a.v === b.v;
        }
        const ba = valStrBytes(a), bb = valStrBytes(b);
        if (ba.length !== bb.length) return false;
        _noteStep(Math.max(1, ba.length >> 7));
        for (let i = 0; i < ba.length; i++) if (ba[i] !== bb[i]) return false;
        return true;
      }`, 'v51-deepEq-str-step');
  s = replaceOnce(s,
    `  function cmpStrBytes(a, b) {
    const ba = valStrBytes(a), bb = valStrBytes(b);
    const n = Math.min(ba.length, bb.length);
    for (let i = 0; i < n; i++) {
      if (ba[i] !== bb[i]) return ba[i] < bb[i] ? -1 : 1;
    }
    return ba.length < bb.length ? -1 : ba.length > bb.length ? 1 : 0;
  }

  function bytesIndexOf(hay, needle, from) {
    if (needle.length === 0) return from;
    let ops = 0;`,
    `  function cmpStrBytes(a, b) {
    const ba = valStrBytes(a), bb = valStrBytes(b);
    const n = Math.min(ba.length, bb.length);
    _noteStep(Math.max(1, n >> 7));
    for (let i = 0; i < n; i++) {
      if (ba[i] !== bb[i]) return ba[i] < bb[i] ? -1 : 1;
    }
    return ba.length < bb.length ? -1 : ba.length > bb.length ? 1 : 0;
  }

  function bytesIndexOf(hay, needle, from) {
    if (needle.length === 0) return from;
    _noteStep(1);
    let ops = 0;`, 'v51-cmpStrBytes-bytesIndexOf');
  s = replaceOnce(s,
    `      if (ob0.length > 0 && nb0.length > ob0.length) {
        let count = 0, p0 = 0;
        while ((p0 = bytesIndexOf(sb0, ob0, p0)) >= 0) { count++; p0 += ob0.length; if (sb0.length + count * (nb0.length - ob0.length) > maxAllocBytes) chargeAlloc(maxAllocBytes + 1); }
        chargeAlloc(sb0.length + count * (nb0.length - ob0.length));
      }`,
    `      if (ob0.length > 0 && nb0.length > ob0.length) {
        let count = 0, p0 = 0;
        while ((p0 = bytesIndexOf(sb0, ob0, p0)) >= 0) {
          count++; p0 += ob0.length;
          const est = sb0.length + count * (nb0.length - ob0.length);
          if (est > 67108864) throw new ShimuError('str/replace: result exceeds 64 MiB limit');
          if (est > maxAllocBytes) chargeAlloc(maxAllocBytes + 1);
        }
        chargeAlloc(sb0.length + count * (nb0.length - ob0.length));
      }`, 'v51-str-replace-64mb');
  s = replaceOnce(s,
    `    defB('list/flat-map', '(list/flat-map f xs) -> list', (xs, env) => mkList(reqT('list/flat-map', xs[1], 'list').v.flatMap((el) => reqT('list/flat-map', callFn(xs[0], [el], env), 'list').v)));`,
    `    defB('list/flat-map', '(list/flat-map f xs) -> list', (xs, env) => {
      const src = reqT('list/flat-map', xs[1], 'list').v;
      const out = [];
      for (let i = 0; i < src.length; i++) {
        chargeStep(1);
        const sub = reqT('list/flat-map', callFn(xs[0], [src[i]], env), 'list').v;
        if (out.length + sub.length > 4000000) throw new ShimuError('list/flat-map: result exceeds limit');
        chargeAlloc(sub.length * 16);
        for (let j = 0; j < sub.length; j++) out.push(sub[j]);
      }
      return mkListOwn(out);
    });`, 'v51-list-flat-map');
  s = replaceOnce(s,
    `    defB('get', '(get m key [default]) -> val', (xs) => {
      if (xs[0] && xs[0].t === 'record') {
        const kStr = reqRecordKey('get', xs[1]);
        const idx = xs[0].td.nameToIdx.get(kStr);
        if (idx !== undefined) return xs[0].slots[idx];
        return xs.length >= 3 ? xs[2] : NIL;
      }
      const m = reqT('get', xs[0], 'map').v, k = valToMapKey(xs[1]);
      return m.has(k) ? m.get(k) : (xs.length >= 3 ? xs[2] : NIL);
    });
    defB('has?', '(has? m key) -> bool', (xs) => {
      if (xs[0] && xs[0].t === 'record') return mkBool(xs[0].td.nameToIdx.has(reqRecordKey('has?', xs[1])));
      return mkBool(reqT('has?', xs[0], 'map').v.has(valToMapKey(xs[1])));
    });`,
    `    defB('get', '(get m key [default]) -> val', (xs) => {
      if (xs.length < 2) throw new ShimuError('get: expected 2..3 args');
      if (xs[0] && xs[0].t === 'record') {
        const kStr = reqRecordKey('get', xs[1]);
        const idx = xs[0].td.nameToIdx.get(kStr);
        if (idx !== undefined) return xs[0].slots[idx];
        return xs.length >= 3 ? xs[2] : NIL;
      }
      const m = reqT('get', xs[0], 'map').v, k = valToMapKey(xs[1]);
      return m.has(k) ? m.get(k) : (xs.length >= 3 ? xs[2] : NIL);
    });
    defB('has?', '(has? m key) -> bool', (xs) => {
      if (xs.length < 2) throw new ShimuError('has?: expected 2 args');
      if (xs[0] && xs[0].t === 'record') return mkBool(xs[0].td.nameToIdx.has(reqRecordKey('has?', xs[1])));
      return mkBool(reqT('has?', xs[0], 'map').v.has(valToMapKey(xs[1])));
    });`, 'v51-get-has-arity');
  s = replaceOnce(s,
    `    defB('hash/crc32', '(hash/crc32 s) -> hex', (xs) => mkStr(crc32Bytes(valStrBytes(reqT('hash/crc32', xs[0], 'str'))).toString(16).padStart(8, '0')));`,
    `    defB('hash/crc32', '(hash/crc32 s) -> hex', (xs) => { const b = valStrBytes(reqT('hash/crc32', xs[0], 'str')); chargeStep(Math.max(1, b.length >> 7)); return mkStr(crc32Bytes(b).toString(16).padStart(8, '0')); });`, 'v51-crc32-step');
  s = replaceOnce(s,
    `      const cx = gi('gfx/circle', xs[1]), cy = gi('gfx/circle', xs[2]), r = gi('gfx/circle', xs[3]);`,
    `      const cx = gi('gfx/circle', xs[1]), cy = gi('gfx/circle', xs[2]), r = gi('gfx/circle', xs[3]);
      if (!Number.isSafeInteger(cx) || !Number.isSafeInteger(cy) || !Number.isSafeInteger(r) || Math.abs(cx) > 1e12 || Math.abs(cy) > 1e12 || Math.abs(r) > 1e12) throw new ShimuError('gfx/circle: coordinate/radius out of bounds');`, 'v51-circle-ulp');
  s = replaceOnce(s,
    `      const rx = gi('gfx/ellipse', xs[3]), ry = gi('gfx/ellipse', xs[4]);`,
    `      const rx = gi('gfx/ellipse', xs[3]), ry = gi('gfx/ellipse', xs[4]);
      if (!Number.isSafeInteger(cx) || !Number.isSafeInteger(cy) || !Number.isSafeInteger(rx) || !Number.isSafeInteger(ry) || Math.abs(cx) > 1e12 || Math.abs(cy) > 1e12 || Math.abs(rx) > 1e12 || Math.abs(ry) > 1e12) throw new ShimuError('gfx/ellipse: coordinate/radius out of bounds');`, 'v51-ellipse-ulp');
  s = replaceOnce(s,
    `      const ns = Math.floor(dataLen / 2);
      if (ns > 2646000) throw new ShimuError('audio/wav-decode: exceeds 2646000 sample limit');
      const samples = new Array(ns);`,
    `      const ns = Math.floor(dataLen / 2);
      if (ns > 2646000) throw new ShimuError('audio/wav-decode: exceeds 2646000 sample limit');
      chargeStep(Math.max(1, ns >> 6)); chargeAlloc(ns * 16);
      const samples = new Array(ns);`, 'v51-wav-decode-fuel');
  s = replaceOnce(s,
    `    defB('str/common-prefix', '(str/common-prefix xs) -> str', (xs) => {
      const arr = reqT('str/common-prefix', xs[0], 'list').v;
      if (arr.length === 0) return mkStr('');
      const bs = arr.map((x) => valStrBytes(reqT('str/common-prefix', x, 'str')));
      let n = bs[0].length;
      for (let i = 1; i < bs.length; i++) {
        let j = 0;
        const lim = Math.min(n, bs[i].length);
        while (j < lim && bs[0][j] === bs[i][j]) j++;
        n = j;
      }
      return mkStrFromBytes(bs[0].subarray(0, n));
    });
    defB('str/common-suffix', '(str/common-suffix xs) -> str', (xs) => {
      const arr = reqT('str/common-suffix', xs[0], 'list').v;
      if (arr.length === 0) return mkStr('');
      const bs = arr.map((x) => valStrBytes(reqT('str/common-suffix', x, 'str')));
      let n = bs[0].length;
      for (let i = 1; i < bs.length; i++) {
        let j = 0;
        const lim = Math.min(n, bs[i].length);
        while (j < lim && bs[0][bs[0].length - 1 - j] === bs[i][bs[i].length - 1 - j]) j++;
        n = j;
      }
      return mkStrFromBytes(bs[0].subarray(bs[0].length - n));
    });`,
    `    defB('str/common-prefix', '(str/common-prefix xs) -> str', (xs) => {
      const arr = reqT('str/common-prefix', xs[0], 'list').v;
      if (arr.length === 0) return mkStr('');
      const b0 = valStrBytes(reqT('str/common-prefix', arr[0], 'str'));
      let n = b0.length;
      for (let i = 1; i < arr.length; i++) {
        const bi = valStrBytes(reqT('str/common-prefix', arr[i], 'str'));
        let j = 0;
        const lim = Math.min(n, bi.length);
        chargeStep(Math.max(1, lim >> 7));
        while (j < lim && b0[j] === bi[j]) j++;
        n = j;
      }
      return mkStrFromBytes(b0.subarray(0, n));
    });
    defB('str/common-suffix', '(str/common-suffix xs) -> str', (xs) => {
      const arr = reqT('str/common-suffix', xs[0], 'list').v;
      if (arr.length === 0) return mkStr('');
      const b0 = valStrBytes(reqT('str/common-suffix', arr[0], 'str'));
      let n = b0.length;
      for (let i = 1; i < arr.length; i++) {
        const bi = valStrBytes(reqT('str/common-suffix', arr[i], 'str'));
        let j = 0;
        const lim = Math.min(n, bi.length);
        chargeStep(Math.max(1, lim >> 7));
        while (j < lim && b0[b0.length - 1 - j] === bi[bi.length - 1 - j]) j++;
        n = j;
      }
      return mkStrFromBytes(b0.subarray(b0.length - n));
    });`, 'v51-common-prefix-suffix');
  s = replaceOnce(s,
    `    defB('utf8/len', '(utf8/len s) -> int', (xs) => mkInt(Array.from(requireValidUtf8('utf8/len', reqT('utf8/len', xs[0], 'str'))).length));
    defB('utf8/chars', '(utf8/chars s) -> list', (xs) => mkList(Array.from(requireValidUtf8('utf8/chars', reqT('utf8/chars', xs[0], 'str'))).map(mkStr)));
    defB('utf8/codepoints', '(utf8/codepoints s) -> list', (xs) => mkList(Array.from(requireValidUtf8('utf8/codepoints', reqT('utf8/codepoints', xs[0], 'str'))).map((c) => mkInt(c.codePointAt(0)))));`,
    `    defB('utf8/len', '(utf8/len s) -> int', (xs) => {
      const st = requireValidUtf8('utf8/len', reqT('utf8/len', xs[0], 'str'));
      chargeStep(Math.max(1, st.length >> 6));
      let cnt = 0; for (let i = 0; i < st.length; i++) { const c = st.charCodeAt(i); if (c >= 0xd800 && c <= 0xdbff && i + 1 < st.length) i++; cnt++; }
      return mkInt(cnt);
    });
    defB('utf8/chars', '(utf8/chars s) -> list', (xs) => { const st = requireValidUtf8('utf8/chars', reqT('utf8/chars', xs[0], 'str')); chargeStep(Math.max(1, st.length >> 6)); chargeAlloc(st.length * 4); return mkList(Array.from(st).map(mkStr)); });
    defB('utf8/codepoints', '(utf8/codepoints s) -> list', (xs) => { const st = requireValidUtf8('utf8/codepoints', reqT('utf8/codepoints', xs[0], 'str')); chargeStep(Math.max(1, st.length >> 6)); chargeAlloc(st.length * 4); return mkList(Array.from(st).map((c) => mkInt(c.codePointAt(0)))); });`, 'v51-utf8-fuel');
  s = replaceOnce(s,
    `    defB('utf8/slice', '(utf8/slice s start [end]) -> str', (xs) => {
      const cs = Array.from(requireValidUtf8('utf8/slice', reqT('utf8/slice', xs[0], 'str')));`,
    `    defB('utf8/slice', '(utf8/slice s start [end]) -> str', (xs) => {
      const st = requireValidUtf8('utf8/slice', reqT('utf8/slice', xs[0], 'str'));
      chargeStep(Math.max(1, st.length >> 6)); chargeAlloc(st.length * 4);
      const cs = Array.from(st);`, 'v51-utf8-slice-fuel');
  s = replaceOnce(s,
    `    function callFn(fn, evalArgs, env) {
      if (fn.t === 'builtin') return fn.fn(evalArgs, env);`,
    `    function callFn(fn, evalArgs, env) {
      if (fn.t === 'builtin') { chargeStep(1); return fn.fn(evalArgs, env); }`, 'v51-callFn-builtin-step');
  s = replaceOnce(s,
    `      const out = [];
      for (const el of node.v) {
        if (el.t === 'list' && el.v.length === 2 && el.v[0].t === 'sym' && el.v[0].v === 'unquote-splicing') {
          const spliced = reqT('unquote-splicing', evalNode(el.v[1], env), 'list').v;
          out.push(...spliced);
        } else {
          out.push(evalQuasiquote(el, env, depth + 1));
        }
      }
      return mkList(out);`,
    `      const out = [];
      for (const el of node.v) {
        if (el.t === 'list' && el.v.length === 2 && el.v[0].t === 'sym' && el.v[0].v === 'unquote-splicing') {
          const spliced = reqT('unquote-splicing', evalNode(el.v[1], env), 'list').v;
          chargeAlloc(spliced.length * 16);
          for (let k = 0; k < spliced.length; k++) out.push(spliced[k]);
        } else {
          chargeAlloc(16);
          out.push(evalQuasiquote(el, env, depth + 1));
        }
      }
      return mkListOwn(out);`, 'v51-qq-splice-loop');

// 5. Crown Jewel v5: Layered-Mark Chain Syntactic Closures (8B-C3) + macroexpandAll implicit-do (8B-M1) + bulletproof try/catch/finally FuelError (8B-C1)!
const synStart = s.indexOf("    function symKeyOf(where, v) {");
const evalEnd = s.indexOf("    const userEnv = makeEnv(rootEnv);");
if (synStart < 0 || evalEnd < 0) throw new Error('Could not locate synKeyOf..userEnv block');
s = s.slice(0, synStart) + `    function synClosureKey(sc) {
      if (sc._gsId) return '\\0gs:' + sc._gsId;
      if (sc.marks && sc.marks.length) return '\\0sc:' + sc.marks.join('.') + ':' + sc.sym;
      return sc.sym;
    }
    function symKeyOf(where, v) {
      if (v && v.t === 'sym') return symEnvKey(v);
      if (v && v.t === 'syn-closure') return synClosureKey(v);
      throw new ShimuError(where + ': expected sym, got ' + (v ? v.t : 'none'));
    }
    function symDisplayName(v) {
      if (v && v.t === 'sym') return v.v;
      if (v && v.t === 'syn-closure') return v.sym;
      return String(v || '');
    }
    function resolveSynClosure(sc, env) {
      if (sc._gsId) {
        const gLocal = envGet(env, '\\0gs:' + sc._gsId);
        if (gLocal === SHADOW_SENTINEL) return null;
        if (gLocal !== null) return gLocal;
      }
      if (sc.marks && sc.marks.length) {
        const local = envGet(env, '\\0sc:' + sc.marks.join('.') + ':' + sc.sym);
        if (local === SHADOW_SENTINEL) return null;
        if (local !== null) return local;
      }
      const defKey = sc.prev ? synClosureKey(sc.prev) : (sc._gsId ? ('\\0gs:' + sc._gsId) : sc.sym);
      const defv = envGet(sc.env, defKey);
      if (defv === SHADOW_SENTINEL) return null;
      if (defv !== null) return defv;
      if (sc.prev) return resolveSynClosure(sc.prev, sc.env);
      return null;
    }
    function setSynClosure(sc, env, val) {
      if (sc._gsId && envSet(env, '\\0gs:' + sc._gsId, val)) return true;
      if (sc.marks && sc.marks.length && envSet(env, '\\0sc:' + sc.marks.join('.') + ':' + sc.sym, val)) return true;
      const defKey = sc.prev ? synClosureKey(sc.prev) : (sc._gsId ? ('\\0gs:' + sc._gsId) : sc.sym);
      if (envSet(sc.env, defKey, val)) return true;
      if (sc.prev) return setSynClosure(sc.prev, sc.env, val);
      return false;
    }

    function isUnquoteForm(n) { return n && n.t === 'list' && n.v.length === 2 && ((n.v[0].t === 'sym' && n.v[0].v === 'unquote') || (n.v[0].t === 'syn-closure' && n.v[0].sym === 'unquote')); }
    function isSpliceForm(n) { return n && n.t === 'list' && n.v.length === 2 && ((n.v[0].t === 'sym' && n.v[0].v === 'unquote-splicing') || (n.v[0].t === 'syn-closure' && n.v[0].sym === 'unquote-splicing')); }

    function evalSynQuasiquote(node, defEnv, evalEnv, stamp, autoSyms, qqStack, quoteDepth, exposedRoots, isRoot, depth) {
      chargeStep();
      if (depth > maxEvalDepth) throw new ShimuError('syn-quasiquote: nesting limit exceeded');
      const qd = qqStack.length;
      const inQuote = quoteDepth >= 0;
      const inPlainQq = qd > 0 && qqStack[qd - 1] === 'qq';
      if (node.t === 'syn-closure') {
        if (inQuote || inPlainQq) return node;
        if (node._gsId) return node;
        // Layered-Mark Chain (8B-C3): re-mark existing syn-closure with fresh inner stamp & defEnv, preserving prev chain!
        return { t: 'syn-closure', sym: node.sym, _gsId: 0, marks: (node.marks || []).concat([stamp]), env: defEnv, prev: node, _span: node._span };
      }
      if (node.t === 'sym') {
        if (node._gsId || inQuote || inPlainQq) return node;
        if (node.v === '&' || SPECIAL_FORMS.has(node.v)) return node;
        if (exposedRoots && exposedRoots.has(node.v)) return node;
        if (node.v.endsWith('#') && node.v.length > 1) {
          if (qd > 0) return node;
          if (!autoSyms.has(node.v)) autoSyms.set(node.v, mkGensym(node.v.slice(0, -1), ++gensymCounter));
          return autoSyms.get(node.v);
        }
        return { t: 'syn-closure', sym: node.v, _gsId: 0, marks: [stamp], env: defEnv, prev: null, _span: node._span };
      }
      if (node.t !== 'list' || node.v.length === 0) return node;
      const h = node.v[0];
      const hName = h.t === 'sym' ? h.v : (h.t === 'syn-closure' ? h.sym : null);
      if (isUnquoteForm(node)) {
        if (qd === 0) return evalNode(node.v[1], evalEnv);
        const nextStack = qqStack.slice(0, -1);
        // 9B-H1: Clear quoteDepth when unquoting back below the qd where quote was entered!
        const nextQuoteDepth = (quoteDepth >= 0 && nextStack.length < quoteDepth) ? -1 : quoteDepth;
        const lv = mkList([h, evalSynQuasiquote(node.v[1], defEnv, evalEnv, stamp, autoSyms, nextStack, nextQuoteDepth, exposedRoots, false, depth + 1)]);
        if (node._span) lv._span = node._span;
        return lv;
      }
      if (isSpliceForm(node) && qd > 0) {
        const nextStack = qqStack.slice(0, -1);
        const nextQuoteDepth = (quoteDepth >= 0 && nextStack.length < quoteDepth) ? -1 : quoteDepth;
        const lv = mkList([h, evalSynQuasiquote(node.v[1], defEnv, evalEnv, stamp, autoSyms, nextStack, nextQuoteDepth, exposedRoots, false, depth + 1)]);
        if (node._span) lv._span = node._span;
        return lv;
      }
      if (node.v.length === 2 && (hName === 'quasiquote' || hName === 'syn-quasiquote')) {
        // 9B-L2: Preserve plain quasiquote mode if already inside plain quasiquote!
        const nextTag = inPlainQq ? 'qq' : (hName === 'quasiquote' ? 'qq' : 'sqq');
        const nextStack = qqStack.concat([nextTag]);
        const lv = mkList([h, evalSynQuasiquote(node.v[1], defEnv, evalEnv, stamp, autoSyms, nextStack, quoteDepth, exposedRoots, false, depth + 1)]);
        if (node._span) lv._span = node._span;
        return lv;
      }
      // Honored at ANY qd (8B-C3.2 + 9B-H1 quoteDepth tracking!)
      if (hName === 'quote') {
        const nextQuoteDepth = quoteDepth >= 0 ? quoteDepth : qd;
        const lv = mkList([h, ...node.v.slice(1).map((x) => evalSynQuasiquote(x, defEnv, evalEnv, stamp, autoSyms, qqStack, nextQuoteDepth, exposedRoots, false, depth + 1))]);
        if (node._span) lv._span = node._span;
        return lv;
      }
      // Root def: expose ONLY node.v[1] (NEVER RHS — 8B-C3.4 + 9B-L2 2-level syn-closure unwrap!); root defn/defmacro: expose name + self-recursion!
      const isRootDef = isRoot && qd === 0 && !inQuote && hName === 'def' && node.v.length >= 2 && (
        (node.v[1].t === 'sym' && !node.v[1]._gsId && !node.v[1].v.endsWith('#')) ||
        (node.v[1].t === 'syn-closure' && !node.v[1]._gsId)
      );
      let nextExposed = exposedRoots;
      if (isRoot && qd === 0 && !inQuote && (hName === 'defn' || hName === 'defmacro') &&
          node.v.length >= 2 && node.v[1].t === 'sym' && !node.v[1]._gsId && !node.v[1].v.endsWith('#')) {
        nextExposed = new Set(exposedRoots || []);
        nextExposed.add(node.v[1].v);
      }
      const out = [];
      for (let idx = 0; idx < node.v.length; idx++) {
        const el = node.v[idx];
        if (isRootDef && idx === 1) { chargeAlloc(16); out.push(el.t === 'syn-closure' ? mkSym(el.sym) : el); continue; }
        if (qd === 0 && isSpliceForm(el)) {
          const spliced = reqT('unquote-splicing', evalNode(el.v[1], evalEnv), 'list').v;
          chargeAlloc(spliced.length * 16);
          for (let k = 0; k < spliced.length; k++) out.push(spliced[k]);
        } else {
          chargeAlloc(16);
          out.push(evalSynQuasiquote(el, defEnv, evalEnv, stamp, autoSyms, qqStack, quoteDepth, nextExposed, false, depth + 1));
        }
      }
      const lv = mkListOwn(out);
      if (node._span) lv._span = node._span;
      return lv;
    }

    function expandMacroOnce(form, env) {
      if (!form || form.t !== 'list' || form.v.length === 0) return { expanded: false, form };
      const head = form.v[0];
      let callee = null;
      if (head.t === 'sym') {
        if (SPECIAL_FORMS.has(head.v)) return { expanded: false, form };
        callee = envGet(env, symEnvKey(head));
      } else if (head.t === 'syn-closure') {
        if (SPECIAL_FORMS.has(head.sym)) return { expanded: false, form };
        callee = resolveSynClosure(head, env);
      }
      if (!callee || callee === SHADOW_SENTINEL || callee.t !== 'macro') return { expanded: false, form };
      callSiteEnvStack.push(env);
      try {
        const res = callFn({ t: 'fn', name: callee.name, params: callee.params, body: callee.body, env: callee.env }, form.v.slice(1), env);
        return { expanded: true, form: res };
      } finally { callSiteEnvStack.pop(); }
    }

    function macroexpandFull(form, env, budget) {
      let cur = form;
      for (let step = 0; step < 200; step++) {
        const r = expandMacroOnce(cur, env);
        if (!r.expanded) return cur;
        if (budget && ++budget.count > 2000) throw new ShimuError('E_MACRO_STEPS: macroexpand-all exceeded 2000 cumulative expansions');
        cur = r.form;
      }
      throw new ShimuError('macroexpand: expansion depth exceeded (limit: 200)');
    }

    // Shared implicit-do sequential def/defn/defmacro body expander (fixes 8B-M1 + 9B-M3!)
    function expandBodyForms(forms, shadow, b, depth) {
      const out = [];
      for (let k = 0; k < forms.length; k++) {
        const ex = macroexpandAll(forms[k], shadow, b, depth + 1);
        out.push(ex);
        if (ex && ex.t === 'list' && ex.v.length >= 2) {
          const ek = ex.v[0].t === 'sym' ? ex.v[0].v : (ex.v[0].t === 'syn-closure' ? ex.v[0].sym : null);
          if ((ek === 'def' || ek === 'defn' || ek === 'defmacro') && (ex.v[1].t === 'sym' || ex.v[1].t === 'syn-closure')) {
            shadow.map.set(symKeyOf('macroexpand-all', ex.v[1]), SHADOW_SENTINEL);
          }
        }
      }
      return out;
    }

    function macroexpandAll(form, env, budget, depth) {
      chargeStep();
      if (depth > maxEvalDepth) throw new ShimuError('macroexpand-all: recursion limit exceeded');
      const b = budget || { count: 0 };
      const cur = macroexpandFull(form, env, b);
      if (!cur || cur.t !== 'list' || cur.v.length === 0) return cur;
      const head = cur.v[0];
      const kw = head.t === 'sym' ? head.v : (head.t === 'syn-closure' ? head.sym : null);
      if (kw === 'quote' || kw === 'quasiquote' || kw === 'syn-quasiquote' || kw === 'defmacro') return cur;
      if (kw === '->' || kw === '->>') {
        const out = [cur.v[0]];
        if (cur.v.length >= 2) out.push(macroexpandAll(cur.v[1], env, b, depth + 1));
        for (let k = 2; k < cur.v.length; k++) {
          const st = cur.v[k];
          if (st.t === 'list' && st.v.length >= 1) out.push(mkList([st.v[0], ...st.v.slice(1).map((x) => macroexpandAll(x, env, b, depth + 1))]));
          else out.push(st);
        }
        return mkList(out);
      }
      if (kw === 'cond') {
        const out = [cur.v[0]];
        for (let k = 1; k < cur.v.length; k++) {
          const cl = cur.v[k];
          if (cl.t === 'list' && cl.v.length >= 1) {
            const c0 = cl.v[0];
            const isElse = (c0.t === 'sym' && c0.v === 'else') || (c0.t === 'syn-closure' && c0.sym === 'else');
            if (isElse) out.push(mkList([c0, ...expandBodyForms(cl.v.slice(1), makeEnv(env), b, depth)]));
            else out.push(mkList([macroexpandAll(c0, env, b, depth + 1), ...expandBodyForms(cl.v.slice(1), makeEnv(env), b, depth)]));
          } else out.push(cl);
        }
        return mkList(out);
      }
      // 9B-M3: Nested do executes in enclosing env (top-level macroexpand-all isolates env once) + when/unless/while implicit-do!
      if (kw === 'do') return mkList([cur.v[0], ...expandBodyForms(cur.v.slice(1), env, b, depth)]);
      if ((kw === 'when' || kw === 'unless' || kw === 'while') && cur.v.length >= 2) {
        return mkList([cur.v[0], macroexpandAll(cur.v[1], env, b, depth + 1), ...expandBodyForms(cur.v.slice(2), env, b, depth)]);
      }
      if ((kw === 'let' || kw === 'loop') && cur.v.length >= 2 && cur.v[1].t === 'list') {
        const shadow = makeEnv(env);
        const newBinds = [];
        for (const pair of cur.v[1].v) {
          if (pair.t === 'list' && pair.v.length >= 2 && (pair.v[0].t === 'sym' || pair.v[0].t === 'syn-closure')) {
            const isRecFn = kw === 'let' && pair.v[1].t === 'list' && pair.v[1].v.length > 0 &&
              ((pair.v[1].v[0].t === 'sym' && pair.v[1].v[0].v === 'fn') || (pair.v[1].v[0].t === 'syn-closure' && pair.v[1].v[0].sym === 'fn'));
            if (isRecFn) shadow.map.set(symKeyOf('macroexpand-all', pair.v[0]), SHADOW_SENTINEL);
            newBinds.push(mkList([pair.v[0], macroexpandAll(pair.v[1], shadow, b, depth + 1)]));
            shadow.map.set(symKeyOf('macroexpand-all', pair.v[0]), SHADOW_SENTINEL);
          } else newBinds.push(pair);
        }
        return mkList([cur.v[0], mkList(newBinds), ...expandBodyForms(cur.v.slice(2), shadow, b, depth)]);
      }
      if (kw === 'for' && cur.v.length >= 2 && cur.v[1].t === 'list' && cur.v[1].v.length === 2) {
        const seqExp = macroexpandAll(cur.v[1].v[1], env, b, depth + 1);
        const shadow = makeEnv(env);
        shadow.map.set(symKeyOf('macroexpand-all', cur.v[1].v[0]), SHADOW_SENTINEL);
        return mkList([cur.v[0], mkList([cur.v[1].v[0], seqExp]), ...expandBodyForms(cur.v.slice(2), shadow, b, depth)]);
      }
      if (kw === 'try' && cur.v.length >= 2) {
        const out = [cur.v[0], macroexpandAll(cur.v[1], env, b, depth + 1)];
        for (let k = 2; k < cur.v.length; k++) {
          const cl = cur.v[k];
          const ck = (cl.t === 'list' && cl.v.length >= 1) ? (cl.v[0].t === 'sym' ? cl.v[0].v : (cl.v[0].t === 'syn-closure' ? cl.v[0].sym : null)) : null;
          if (ck === 'catch' && cl.v.length >= 2) {
            const shadow = makeEnv(env);
            shadow.map.set(symKeyOf('macroexpand-all', cl.v[1]), SHADOW_SENTINEL);
            out.push(mkList([cl.v[0], cl.v[1], ...expandBodyForms(cl.v.slice(2), shadow, b, depth)]));
          } else if (ck === 'finally') {
            out.push(mkList([cl.v[0], ...expandBodyForms(cl.v.slice(1), makeEnv(env), b, depth)]));
          } else out.push(macroexpandAll(cl, env, b, depth + 1));
        }
        return mkList(out);
      }
      if ((kw === 'fn' || kw === 'defn') && cur.v.length >= 2) {
        const pIdx = kw === 'defn' ? 2 : 1;
        const shadow = makeEnv(env);
        if (kw === 'defn' && cur.v[1] && (cur.v[1].t === 'sym' || cur.v[1].t === 'syn-closure')) {
          shadow.map.set(symKeyOf('macroexpand-all', cur.v[1]), SHADOW_SENTINEL);
        }
        if (cur.v[pIdx] && cur.v[pIdx].t === 'list') {
          for (const p of cur.v[pIdx].v) {
            if ((p.t === 'sym' || p.t === 'syn-closure') && p.v !== '&') shadow.map.set(symKeyOf('macroexpand-all', p), SHADOW_SENTINEL);
          }
        }
        return mkList([...cur.v.slice(0, pIdx + 1), ...expandBodyForms(cur.v.slice(pIdx + 1), shadow, b, depth)]);
      }
      return mkList(cur.v.map((el) => macroexpandAll(el, env, b, depth + 1)));
    }

    defB('macroexpand-1', '(macroexpand-1 form) -> form', (xs, env) => expandMacroOnce(req1('macroexpand-1', xs), env).form);
    defB('macroexpand', '(macroexpand form) -> form', (xs, env) => macroexpandFull(req1('macroexpand', xs), env));
    defB('macroexpand-all', '(macroexpand-all form) -> form', (xs, env) => macroexpandAll(req1('macroexpand-all', xs), makeEnv(env), { count: 0 }, 0));

    let evalDepth = 0;
    function evalNode(node, env) {
      chargeStep();
      const nt = node.t;
      if (nt === 'syn-closure') {
        const v = resolveSynClosure(node, env);
        if (v !== null) return v;
        throw new ShimuError('unbound hygienic symbol: ' + node.sym);
      }
      if (nt !== 'list' && nt !== 'sym') return node;
      if (nt === 'sym') {
        const v = envGet(env, symEnvKey(node));
        if (v !== null && v !== SHADOW_SENTINEL) return v;
        const hints = suggestSymbol(env, node.v);
        throw new ShimuError('unbound symbol: ' + node.v + (hints.length ? ' (did you mean: ' + hints.join(', ') + '?)' : ''));
      }
      if (++evalDepth > maxEvalDepth) { evalDepth--; throw new ShimuError('recursion limit exceeded'); }
      try {
        if (node.v.length === 0) return node;
        const head = node.v[0];
        const rest = node.v.slice(1);
        const headKw = head.t === 'sym'
          ? (SPECIAL_FORMS.has(head.v) ? head.v : null)
          : (head.t === 'syn-closure' && SPECIAL_FORMS.has(head.sym) ? head.sym : null);
        if (headKw !== null) {
          switch (headKw) {
            case 'quote': return rest[0] || NIL;
            case 'quasiquote': return evalQuasiquote(rest[0] || NIL, env, 0);
            case 'syn-quasiquote': return evalSynQuasiquote(rest[0] || NIL, env, env, ++synStampCounter, new Map(), [], -1, null, true, 0);
            case 'def': {
              const name = symKeyOf('def', rest[0]);
              const val = evalNode(rest[1] || NIL, env);
              env.map.set(name, val);
              return val;
            }
            case 'set!': {
              const val = evalNode(rest[1] || NIL, env);
              if (rest[0] && rest[0].t === 'syn-closure') {
                if (!setSynClosure(rest[0], env, val)) throw new ShimuError('set!: unbound hygienic symbol: ' + rest[0].sym);
                return val;
              }
              const name = symKeyOf('set!', rest[0]);
              if (!envSet(env, name, val)) throw new ShimuError('set!: unbound symbol: ' + (rest[0] ? rest[0].v : name));
              return val;
            }
            case 'fn': {
              const pList = reqT('fn', rest[0], 'list').v;
              return { t: 'fn', name: 'anon', params: pList.map((p) => symKeyOf('fn param', p)), paramNames: pList.map(symDisplayName), body: rest.slice(1), env, _span: node._span };
            }
            case 'defn': {
              const name = symKeyOf('defn', rest[0]);
              const pList = reqT('defn', rest[1], 'list').v;
              const fn = { t: 'fn', name: symDisplayName(rest[0]), params: pList.map((p) => symKeyOf('defn param', p)), paramNames: pList.map(symDisplayName), body: rest.slice(2), env, _span: node._span };
              env.map.set(name, fn);
              return fn;
            }
            case 'defmacro': {
              const name = symKeyOf('defmacro', rest[0]);
              const pList = reqT('defmacro', rest[1], 'list').v;
              const m = { t: 'macro', name: symDisplayName(rest[0]), params: pList.map((p) => symKeyOf('defmacro param', p)), paramNames: pList.map(symDisplayName), body: rest.slice(2), env, _span: node._span };
              env.map.set(name, m);
              return m;
            }
            case 'let': {
              const binds = reqT('let', rest[0], 'list').v;
              const frame = makeEnv(env);
              for (const pair of binds) {
                const pv = reqT('let binding', pair, 'list').v;
                frame.map.set(symKeyOf('let var', pv[0]), evalNode(pv[1] || NIL, frame));
              }
              let res = NIL;
              for (let k = 1; k < rest.length; k++) res = evalNode(rest[k], frame);
              return res;
            }
            case 'if':
              if (rest.length < 1) throw new ShimuError('if: expected (if cond then [else])');
              return isTruthy(evalNode(rest[0], env)) ? evalNode(rest[1] || NIL, env) : (rest[2] ? evalNode(rest[2], env) : NIL);
            case 'when': {
              if (rest.length < 1) throw new ShimuError('when: expected (when cond body...)');
              if (!isTruthy(evalNode(rest[0], env))) return NIL;
              let res = NIL;
              for (let k = 1; k < rest.length; k++) res = evalNode(rest[k], env);
              return res;
            }
            case 'unless': {
              if (rest.length < 1) throw new ShimuError('unless: expected (unless cond body...)');
              if (isTruthy(evalNode(rest[0], env))) return NIL;
              let res = NIL;
              for (let k = 1; k < rest.length; k++) res = evalNode(rest[k], env);
              return res;
            }
            case 'cond': {
              for (const clause of rest) {
                const cv = reqT('cond clause', clause, 'list').v;
                if (cv.length === 0) throw new ShimuError('cond: empty clause');
                const isElse = (cv[0].t === 'sym' && cv[0].v === 'else') || (cv[0].t === 'syn-closure' && cv[0].sym === 'else');
                if (isElse || isTruthy(evalNode(cv[0], env))) {
                  let res = NIL;
                  for (let k = 1; k < cv.length; k++) res = evalNode(cv[k], env);
                  return res;
                }
              }
              return NIL;
            }
            case 'do': {
              let res = NIL;
              for (const f of rest) res = evalNode(f, env);
              return res;
            }
            case 'and': {
              let res = TRUE;
              for (const f of rest) { res = evalNode(f, env); if (!isTruthy(res)) return res; }
              return res;
            }
            case 'or': {
              let res = FALSE;
              for (const f of rest) { res = evalNode(f, env); if (isTruthy(res)) return res; }
              return res;
            }
            case 'defined?': {
              if (rest.length !== 1) throw new ShimuError('defined?: expected (defined? sym)');
              if (rest[0].t === 'syn-closure') return mkBool(resolveSynClosure(rest[0], env) !== null);
              if (rest[0].t !== 'sym') throw new ShimuError('defined?: expected (defined? sym)');
              const dv = envGet(env, symEnvKey(rest[0]));
              return mkBool(dv !== null && dv !== SHADOW_SENTINEL);
            }
            case 'break': {
              if (rest.length > 1) throw new ShimuError('break: expected (break [val])');
              throw new CtrlSignal('break', rest.length === 1 ? evalNode(rest[0], env) : NIL);
            }
            case 'continue': {
              if (rest.length !== 0) throw new ShimuError('continue: expected (continue)');
              throw new CtrlSignal('continue', NIL);
            }
            case 'return': {
              if (rest.length > 1) throw new ShimuError('return: expected (return [val])');
              throw new CtrlSignal('return', rest.length === 1 ? evalNode(rest[0], env) : NIL);
            }
            case 'recur': {
              const vals = rest.map((a) => evalNode(a, env));
              throw new CtrlSignal('recur', vals);
            }
            case 'while': {
              if (rest.length < 1) throw new ShimuError('while: expected (while cond body...)');
              let res = NIL;
              while (true) {
                chargeStep();
                let cond;
                try { cond = evalNode(rest[0], env); }
                catch (err) {
                  if (err instanceof CtrlSignal) {
                    if (err.kind === 'break') return err.val;
                    if (err.kind === 'continue') continue;
                  }
                  throw err;
                }
                if (!isTruthy(cond)) break;
                let cont = false;
                try { for (let k = 1; k < rest.length; k++) res = evalNode(rest[k], env); }
                catch (err) {
                  if (err instanceof CtrlSignal) {
                    if (err.kind === 'break') return err.val;
                    if (err.kind === 'continue') cont = true;
                    else throw err;
                  } else throw err;
                }
                if (cont) continue;
              }
              return res;
            }
            case 'for': {
              if (rest.length < 1 || rest[0].t !== 'list' || rest[0].v.length !== 2 || (rest[0].v[0].t !== 'sym' && rest[0].v[0].t !== 'syn-closure'))
                throw new ShimuError('for: expected (for (sym seq) body...)');
              const sym = symKeyOf('for', rest[0].v[0]);
              const seqExpr = rest[0].v[1];
              const seqHeadVal = (seqExpr.t === 'list' && (seqExpr.v.length === 2 || seqExpr.v.length === 3))
                ? (seqExpr.v[0].t === 'sym' ? envGet(env, symEnvKey(seqExpr.v[0])) : (seqExpr.v[0].t === 'syn-closure' ? resolveSynClosure(seqExpr.v[0], env) : null))
                : null;
              if (seqHeadVal === rangeBuiltin) {
                const a0 = reqT('range', evalNode(seqExpr.v[1], env), 'int').v;
                let st = 0n, en = a0;
                if (seqExpr.v.length === 3) { st = a0; en = reqT('range', evalNode(seqExpr.v[2], env), 'int').v; }
                if (en > st && (en - st) > 1000000n) throw new ShimuError('range: length exceeds limit (1000000)');
                let res = NIL;
                for (let ri = st; ri < en; ri++) {
                  chargeStep();
                  const frame = makeEnv(env);
                  frame.map.set(sym, mkInt(ri));
                  try { for (let k = 1; k < rest.length; k++) res = evalNode(rest[k], frame); }
                  catch (err) {
                    if (err instanceof CtrlSignal) { if (err.kind === 'break') return err.val; if (err.kind === 'continue') continue; }
                    throw err;
                  }
                }
                return res;
              }
              const seq = reqT('for', evalNode(seqExpr, env), 'list').v;
              let res = NIL;
              for (const el of seq) {
                chargeStep();
                const frame = makeEnv(env);
                frame.map.set(sym, el);
                try { for (let k = 1; k < rest.length; k++) res = evalNode(rest[k], frame); }
                catch (err) {
                  if (err instanceof CtrlSignal) { if (err.kind === 'break') return err.val; if (err.kind === 'continue') continue; }
                  throw err;
                }
              }
              return res;
            }
            case 'loop': {
              if (rest.length < 1 || rest[0].t !== 'list') throw new ShimuError('loop: expected (loop ((k v) ...) body...)');
              const binds = rest[0].v, names = [];
              let frame = makeEnv(env);
              for (const pair of binds) {
                const pv = reqT('loop', pair, 'list').v;
                if (pv.length !== 2 || (pv[0].t !== 'sym' && pv[0].t !== 'syn-closure')) throw new ShimuError('loop: binding must be (sym expr)');
                const kn = symKeyOf('loop', pv[0]); names.push(kn); frame.map.set(kn, evalNode(pv[1], frame));
              }
              while (true) {
                chargeStep();
                let res = NIL, didRecur = false;
                try { for (let k = 1; k < rest.length; k++) res = evalNode(rest[k], frame); }
                catch (err) {
                  if (err instanceof CtrlSignal) {
                    if (err.kind === 'recur') {
                      if (err.val.length !== names.length) throw new ShimuError('recur: arity mismatch');
                      const nframe = makeEnv(env);
                      for (let i = 0; i < names.length; i++) nframe.map.set(names[i], err.val[i]);
                      frame = nframe; didRecur = true;
                    } else if (err.kind === 'break') return err.val;
                    else throw err;
                  } else throw err;
                }
                if (!didRecur) return res;
              }
            }
            case 'try': {
              const clauseKw = (n) => (n && n.t === 'list' && n.v.length >= 1)
                ? (n.v[0].t === 'sym' ? n.v[0].v : (n.v[0].t === 'syn-closure' ? n.v[0].sym : null)) : null;
              let cform = null, fform = null;
              if (rest.length === 2) {
                const k1 = clauseKw(rest[1]);
                if (k1 === 'catch') cform = rest[1]; else if (k1 === 'finally') fform = rest[1];
              } else if (rest.length === 3 && clauseKw(rest[1]) === 'catch' && clauseKw(rest[2]) === 'finally') {
                cform = rest[1]; fform = rest[2];
              }
              if ((!cform && !fform) || (cform && (cform.v.length < 3 || (cform.v[1].t !== 'sym' && cform.v[1].t !== 'syn-closure'))) || (fform && fform.v.length < 2)) {
                throw new ShimuError('try: expected (try expr [(catch sym handler...)] [(finally cleanup...)])');
              }
              let fuelFault = false;
              try {
                try { return evalNode(rest[0], env); }
                catch (err) {
                  if (err instanceof FuelError) { fuelFault = true; throw err; }
                  if (err instanceof CtrlSignal || !(err instanceof ShimuError) || !cform) throw err;
                  const cframe = makeEnv(env);
                  cframe.map.set(symKeyOf('catch', cform.v[1]), mkStr(err.message || String(err)));
                  let res = NIL;
                  try { for (let k = 2; k < cform.v.length; k++) res = evalNode(cform.v[k], cframe); }
                  catch (err2) { if (err2 instanceof FuelError) fuelFault = true; throw err2; }
                  return res;
                }
              } finally {
                if (fform && !fuelFault && (stepsUsed <= maxSteps) && (allocBytesUsed <= maxAllocBytes)) {
                  for (let k = 1; k < fform.v.length; k++) evalNode(fform.v[k], env);
                }
              }
            }
            case '->': {
              if (rest.length < 1) throw new ShimuError('->: expected at least 1 arg');
              let acc = evalNode(rest[0], env);
              for (let k = 1; k < rest.length; k++) {
                const step = rest[k];
                if (step.t === 'list' && step.v.length === 0) throw new ShimuError('->: empty step form');
                const form = step.t === 'list' ? mkList([step.v[0], mkList([mkSym('quote'), acc]), ...step.v.slice(1)])
                                               : mkList([step, mkList([mkSym('quote'), acc])]);
                acc = evalNode(form, env);
              }
              return acc;
            }
            case '->>': {
              if (rest.length < 1) throw new ShimuError('->>: expected at least 1 arg');
              let acc = evalNode(rest[0], env);
              for (let k = 1; k < rest.length; k++) {
                const step = rest[k];
                if (step.t === 'list' && step.v.length === 0) throw new ShimuError('->>: empty step form');
                const form = step.t === 'list' ? mkList([...step.v, mkList([mkSym('quote'), acc])])
                                               : mkList([step, mkList([mkSym('quote'), acc])]);
                acc = evalNode(form, env);
              }
              return acc;
            }
          }
        }
        const callee = evalNode(head, env);
        if (callee.t === 'macro') {
          callSiteEnvStack.push(env);
          let expanded;
          try { expanded = callFn({ t: 'fn', name: callee.name, params: callee.params, body: callee.body, env: callee.env }, rest, env); }
          finally { callSiteEnvStack.pop(); }
          return evalNode(expanded, env);
        }
        const evalArgs = rest.map((a) => evalNode(a, env));
        return callFn(callee, evalArgs, env);
      } finally {
        evalDepth--;
      }
    }

` + s.slice(evalEnd);

fs.writeFileSync(SCRATCH_PATH, s, 'utf8');
const patchedLoc = s.split('\n').length;
const patchedGz = zlib.gzipSync(Buffer.from(s, 'utf8'), { level: 9 }).length;

const tBoot0 = performance.now();
const ctx = vm.createContext({ TextEncoder, TextDecoder, console, BigInt, Uint8Array, Int32Array, Uint32Array, Int16Array, DataView, ArrayBuffer, Map, Set, Math, Date, JSON, Error, RegExp, Object, Array, String, Number, Boolean, Promise, performance, WebAssembly });
vm.runInContext(s, ctx);
const Shimu = ctx.Shimu;
const bootMs = +(performance.now() - tBoot0).toFixed(2);

const report = {
  sizeDelta: {
    baseline: { loc: baseLoc, rawBytes: Buffer.byteLength(baseSrc), gzBytes: baseGz },
    patched:  { loc: patchedLoc, rawBytes: Buffer.byteLength(s), gzBytes: patchedGz },
    delta:    { loc: patchedLoc - baseLoc, rawBytes: Buffer.byteLength(s) - Buffer.byteLength(baseSrc), gzBytes: patchedGz - baseGz },
    engineLoadMs: bootMs,
  },
  tests: {},
};

function testCase(name, fn) {
  const t0 = performance.now();
  try { report.tests[name] = { pass: true, ms: +(performance.now() - t0).toFixed(2), out: fn() }; }
  catch (e) { report.tests[name] = { pass: false, ms: +(performance.now() - t0).toFixed(2), error: e.message }; }
}

// ---- AUDIT 5B + 6B C1 & H1: ALL 23 FUEL & CPU-HANG REPRODUCERS ----
testCase('C1_H1_all_23_fuel_and_hang_bombs', () => {
  const bombs = [
    ['while_cpu', '(while true 1)', { maxSteps: 10000 }, 'E_FUEL_STEPS'],
    ['str_doubling', '(def s "AAAAAAAAAAAAAAAA") (for (i (range 30)) (set! s (str s s)))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['assoc_map_20k', '(def m (map)) (for (i (range 20000)) (set! m (assoc m i i)))', { maxAllocBytes: 10240 }, 'E_FUEL_ALLOC'],
    ['map_merge_5k', '(def m (map)) (for (i (range 500)) (set! m (assoc m i i))) (map/merge m m)', { maxAllocBytes: 18000 }, 'E_FUEL_ALLOC'],
    ['gfx_fb_64mb', '(gfx/fb 4096 4096)', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['gfx_circle_20m', '(let ((fb (gfx/fb 1 1))) (gfx/circle fb 0 0 20000000 "red" false) 1)', { maxSteps: 500 }, 'E_FUEL_STEPS'],
    ['gfx_line_10m', '(let ((fb (gfx/fb 1 1))) (gfx/line fb 0 0 10000000 10000000 "red") 1)', { maxSteps: 500 }, 'E_FUEL_STEPS'],
    ['gfx_to_bmp', '(let ((fb (gfx/fb 200 200))) (len (gfx/to-bmp fb)))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['gfx_to_ppm', '(let ((fb (gfx/fb 512 512))) (len (gfx/to-ppm fb)))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['audio_seq_60s', '(len (audio/seq "A4:60000"))', { maxAllocBytes: 10240 }, 'E_FUEL_ALLOC'],
    ['audio_synth_steps', '(len (audio/synth (map "sample_rate" 48000 "duration_ms" 60000)))', { maxSteps: 500, maxAllocBytes: 100000000 }, 'E_FUEL_STEPS'],
    ['str_replace_bytes_cpu', '(def s (str/repeat (str/from-bytes (list 255)) 40000)) (def old (str (str/repeat (str/from-bytes (list 255)) 10000) "b")) (str/len (str/replace s old "c"))', { maxSteps: 500 }, 'E_FUEL_STEPS'],
    ['str_pad_16mb', '(str/len (str/pad-left "x" 16777216 "A"))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['str_join_10mb', '(def s (str/repeat "A" 1024)) (def xs (list/repeat 10000 s)) (str/len (str/join "" xs))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['str_replace_10mb', '(def a (str/repeat "a" 10000)) (def b (str/repeat "b" 1000)) (str/len (str/replace a "a" b))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['json_encode_10mb', '(def xs (list/repeat 50000 (str/repeat "a" 100))) (str/len (json/encode xs))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['list_repeat_2m', '(len (list/repeat 2000000 1))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['range_1m', '(len (range 1000000))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['str_range_100k', '(str/len (str (range 100000)))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['utf8_emoji_repeat', '(def s (str/repeat "😀" 400000))', { maxAllocBytes: 1048576 }, 'E_FUEL_ALLOC'],
    ['pbkdf2_50k', '(len (crypto/pbkdf2-sha256 "p" "s" 50000 32))', { maxSteps: 10000 }, 'E_FUEL_STEPS'],
    ['empty_for_1m', '(for (i (range 1000000)))', { maxSteps: 10000 }, 'E_FUEL_STEPS'],
    ['type_check_50k', '(type/check (type/list-of "int") (list/repeat 50000 1))', { maxSteps: 500 }, 'E_FUEL_STEPS'],
  ];
  const results = {};
  for (const [label, code, opts, want] of bombs) {
    const m = Shimu.createVM(opts);
    let err = null;
    try { m.run(code); } catch (e) { err = e.message; }
    if (!err || !err.includes(want)) throw new Error(`Bomb ${label} bypassed! Expected ${want}, got ${err}`);
    results[label] = err.split(':')[0];
  }
  return results;
});

// ---- AUDIT 6B-H2: ALL 6 NEW evalSynQuasiquote + for-range REPRODUCERS + ALL 5B HYGIENE TESTS ----
testCase('H2_all_syn_quasiquote_and_for_range_reproducers', () => {
  const m = Shimu.createVM();
  const out = Shimu.valToStr(m.run(`
    ;; 1. Header/clause unquotes & splicing!
    (defmacro m-let-u (bs & body) #\`(let ,bs ,@body))
    (defmacro m-let-sp (bs & body) #\`(let (,@bs) ,@body))
    (defmacro m-fn-u (ps & body) #\`(fn ,ps ,@body))
    (defmacro m-fn-sp (ps & body) #\`(fn (,@ps) ,@body))
    (defmacro m-for-u (sp & body) #\`(for ,sp ,@body))
    (defmacro m-cond-sp (cs) #\`(cond ,@cs (else "d")))
    (defmacro m-try-sp (e cs) #\`(try ,e ,@cs))
    ;; 2. quote + unquote!
    (defmacro qe (x) #\`(quote ,x))
    (defmacro qe-list (x) #\`'(a ,x))
    ;; 3. Nested qd unquote-splicing!
    (defmacro test-nested-sp ()
      (let ((xs (list 10 20)))
        #\`(list ,@xs)))
    ;; 4. Recursive let inside #\`!
    (def f (fn (n) 999))
    (defmacro fact5 () #\`(let ((f (fn (n) (if (= n 0) 1 (* n (f (- n 1))))))) (f 5)))
    ;; 5. Sequential def in do!
    (def x 10)
    (defmacro do-seq () #\`(do (def old x) (def x 20) (list old x)))
    ;; 6. for range fast-path under hygienic shadowed range!
    (defmacro shadow-range () #\`(let ((range (fn (n) (list 42)))) (for (i (range 3)) i)))
    (json/encode (map
      "let_u" (m-let-u ((z 21)) (* z 2))
      "let_sp" (m-let-sp ((z 20) (w 22)) (+ z w))
      "fn_u" ((m-fn-u (a b) (+ a b)) 19 23)
      "fn_sp" ((m-fn-sp (a b) (+ a b)) 10 32)
      "for_u" (m-for-u (k (list 1 2 42)) k)
      "cond_sp" (m-cond-sp (((= 1 2) "no")))
      "try_sp" (m-try-sp (error "err1") ((catch e e)))
      "qe" (qe 42)
      "qe_list" (repr (qe-list 42))
      "fact5" (fact5)
      "do_seq" (do-seq)
      "shadow_range" (shadow-range)
      "nested_sp" (test-nested-sp)))
  `), false);
  const p = JSON.parse(out);
  if (p.let_u !== 42 || p.let_sp !== 42 || p.fn_u !== 42 || p.fn_sp !== 42 ||
      p.for_u !== 42 || p.cond_sp !== 'd' || p.try_sp !== 'err1' || p.qe !== 42 ||
      p.qe_list !== '(a 42)' || p.fact5 !== 120 || p.do_seq[0] !== 10 || p.do_seq[1] !== 20 ||
      p.shadow_range !== 42 || p.nested_sp[0] !== 10 || p.nested_sp[1] !== 20) {
    throw new Error('Failed 6B-H2: ' + out);
  }
  return p;
});

// ---- AUDIT 7B COMPLETE SUITE: C1..C4, H1..H3, M1..M4, L1 ----
testCase('Audit7B_C1_C4_H1_H3_M1_M4_L1_all_reproducers', () => {
  const checkErr = (name, code, opts, expectSub) => {
    const m = Shimu.createVM(opts);
    try {
      const r = m.run(code);
      throw new Error(name + ' DID NOT THROW! got=' + Shimu.valToStr(r, true));
    } catch (e) {
      if (e.name !== 'ShimuError' && e.name !== 'FuelError') throw new Error(name + ' RAW JS ERROR: ' + e.name + ': ' + e.message);
      if (expectSub && !e.message.includes(expectSub)) throw new Error(name + ' wrong msg: ' + e.message);
      return e.message.split(':')[0];
    }
  };
  const checkVal = (name, code, expected) => {
    const m = Shimu.createVM({ maxSteps: 200000, maxAllocBytes: 16 * 1024 * 1024 });
    const got = Shimu.valToStr(m.run(code), true);
    if (got !== expected) throw new Error(name + ' MISMATCH: expected ' + expected + ', got ' + got);
    return got;
  };
  const r = {
    C1_nan_poison: checkErr('C1_nan', '(try (audio/synth (map "sample_rate" "poison")) (catch e nil)) (def n 0) (while (< n 50000) (set! n (+ n 1)))', { maxSteps: 200, maxAllocBytes: 10000 }, 'E_FUEL_STEPS'),
    C2_wasm_denied: checkErr('C2_wasm', '(wasm/load (list 0 97 115 109 1 0 0 0 5 4 1 0 128 2))', { maxSteps: 100, maxAllocBytes: 1024 }, 'capability denied: wasm'),
    C3_finally_ret: checkErr('C3_ret', '(defn f () (try (gfx/fb 4096 4096) (finally (return 42)))) (f)', { maxSteps: 1000, maxAllocBytes: 1024 }, 'E_FUEL_ALLOC'),
    C3_finally_brk: checkErr('C3_brk', '(while true (try (gfx/fb 4096 4096) (finally (break 99))))', { maxSteps: 1000, maxAllocBytes: 1024 }, 'E_FUEL_ALLOC'),
    C4_gfx_loop: checkErr('C4_loop', '(gfx/loop (gfx/open 1 1) 60 identity)', { maxSteps: 50 }, 'E_FUEL_STEPS'),
    C4_comb: checkErr('C4_comb', '(math/comb 50000 25000)', { maxSteps: 100 }, ''),
    C4_perm: checkErr('C4_perm', '(math/perm 20000 20000)', { maxSteps: 100 }, ''),
    C4_ellipse: checkErr('C4_ell', '(let ((fb (gfx/fb 1 1))) (gfx/ellipse fb 0 0 8000 8000 "red") 1)', { maxSteps: 100 }, 'E_FUEL_STEPS'),
    C4_dist: checkErr('C4_dist', '(str/distance (str/repeat "a" 4000) (str/repeat "b" 4000))', { maxSteps: 100 }, 'E_FUEL_STEPS'),
    C4_glob: checkErr('C4_glob', '(glob/match? (str "*" (str/repeat "a" 5000) "b") (str/repeat "a" 30000))', { maxSteps: 100 }, 'E_FUEL_STEPS'),
    C4_lastIdx: checkErr('C4_li', '(str/last-index-of (str/repeat "a" 40000) (str (str/repeat "a" 10000) "b"))', { maxSteps: 100 }, 'E_FUEL_STEPS'),
    C4_rsplit: checkErr('C4_rs', '(str/rsplit-once (str/repeat "a" 40000) (str (str/repeat "a" 10000) "b"))', { maxSteps: 100 }, 'E_FUEL_STEPS'),
    C4_domDag: checkErr('C4_dom', '(def x (list "a" "b")) (for (i (range 18)) (set! x (list "d" x x))) (dom/render x)', { maxSteps: 500, maxAllocBytes: 65536 }, 'E_FUEL'),
    C4_eqDag: checkErr('C4_eq', '(def x (list 1)) (def y (list 1)) (for (i (range 22)) (set! x (list x x)) (set! y (list y y))) (= x y)', { maxSteps: 500 }, 'E_FUEL_STEPS'),
    H1_fromEntries: checkErr('H1_fe', '(def ps (list/map (fn (i) (list i 1)) (range 500))) (for (i (range 500)) (map/from-entries ps))', { maxSteps: 50000, maxAllocBytes: 100000 }, 'E_FUEL_ALLOC'),
    H1_cowClone: checkErr('H1_cow', '(def ks (range 2000)) (def m0 (zip-map ks ks)) (for (i (range 500)) (let ((m1 (assoc m0 "x" i))) (get m0 "x")))', { maxSteps: 50000, maxAllocBytes: 150000 }, 'E_FUEL_ALLOC'),
    H1_template: checkErr('H1_tpl', '(str/len (str/template (str/repeat "{{a}}" 30000) (map "a" (str/repeat "A" 20000))))', { maxSteps: 1000, maxAllocBytes: 600000 }, 'E_FUEL'),
    H2_myLet: checkVal('H2_myLet', '(def x 999) (defmacro my-let (bs & b) #\`(let ,bs ,@b)) (defmacro u () #\`(my-let ((x 42)) x)) (u)', '42'),
    H2_impDo: checkVal('H2_impDo', '(def x 999) (defmacro m () #\`(let () (def x 42) x)) (m)', '42'),
    H2_mdm: checkVal('H2_mdm', '(defmacro def-adder (nm n) #\`(defmacro ,nm (x) #\`(+ ,x ,,n))) (let ((+ (fn (a b) 999))) (def-adder add5 5) (add5 10))', '15'),
    H2_outerInner: checkVal('H2_oi', '(def a 999) (defmacro outer () #\`(do (def a 10) (defmacro inner () #\`(+ a 1)) (inner))) (outer)', '11'),
    H2_recDefn: checkVal('H2_rd', '(defmacro df () #\`(defn fact (n) (if (= n 0) 1 (* n (fact (- n 1)))))) (let () (df) (fact 5))', '120'),
    H2_mutualLet: checkVal('H2_ml', '(defmacro m () #\`(let ((even? (fn (n) (if (= n 0) true (odd? (- n 1))))) (odd? (fn (n) (if (= n 0) false (even? (- n 1)))))) (even? 4))) (m)', 'true'),
    H2_nestedDo: checkVal('H2_nd', '(defmacro nd () #\`(do (do (def a 42)) a)) (nd)', '42'),
    H2_fwdDef: checkVal('H2_fd', '(defmacro fd () #\`(do (defn get-x () x) (def x 42) (get-x))) (fd)', '42'),
    H2_zeroLeak: checkVal('H2_zl', '(defmacro loc () #\`(do (defmacro localm () 77) (localm))) (list (loc) (defined? localm))', '(77 false)'),
    H2_synCloseGs: checkVal('H2_sc', '(defmacro g () (list (quote quote) (first (first (nth #\`(let ((x# 1)) x#) 1))))) (let ((x 10)) (defmacro t () (let ((s (g))) #\`(let ((,s 99)) ,(syn-close s)))) (t))', '99'),
    H3_scalarKey: checkVal('H3_sk', '(defmacro get-gs () (list (quote quote) (first (first (nth #\`(let ((x# 1)) x#) 1))))) (let ((g (get-gs))) (list (= (quote x) g) (len (list/unique (list (quote x) g))) (set/subset? (list g) (list (quote x))) (set/disjoint? (list (quote x)) (list g))))', '(false 2 false true)'),
    M1_sysCap: checkVal('M1_cap', '(sys/cap? "core")', 'true'),
    M2_not0: checkErr('M2_not', '(not)', {}, ''),
    M2_mx0: checkErr('M2_mx', '(macroexpand-all)', {}, ''),
    M2_if0: checkErr('M2_if', '(if)', {}, ''),
    M2_parseDepth: checkErr('M2_pd', '(parse (str (str/repeat "(" 2000) (str/repeat ")" 2000)))', {}, 'nesting limit'),
    M3_cond: checkVal('M3_cond', '(defmacro else (x) 999) (macroexpand-all (quote (cond ((= 1 2) 1) (else 42))))', '(cond ((= 1 2) 1) (else 42))'),
    M3_defn: checkVal('M3_defn', '(defmacro f (x) 999) (macroexpand-all (quote (defn f (n) (if (= n 0) 1 (f (- n 1))))))', '(defn f (n) (if (= n 0) 1 (f (- n 1))))'),
    M3_do: checkVal('M3_do', '(defmacro m (x) 999) (macroexpand-all (quote (do (def m (fn (x) (+ x 1))) (m 5))))', '(do (def m (fn (x) (+ x 1))) (m 5))'),
    M3_thread: checkVal('M3_th', '(defmacro inc (x) (list (quote +) x 1)) (macroexpand-all (quote (-> 10 (inc))))', '(-> 10 (inc))'),
    L1_fnInfo: checkVal('L1_fi', '(defmacro mkf () #\`(fn (alpha beta) (+ alpha beta))) (get (fn/info (mkf)) "params")', '(alpha beta)'),
    L1_typeRefEq: checkVal('L1_tr', '(defn T () "int") (= (type/ref T) (type/ref T))', 'true'),
    L1_spanQuote: checkVal('L1_sq', '(get (ast/span (first (parse "\'hello"))) "line")', '1'),
    // ---- AUDIT 8B COMPLETE REPRODUCER SUITE (C1..C3, H1..H2, M1..M2) ----
    B8_C1a_catchFinally: checkErr('8B_C1a', '(defn f () (try (error "x") (catch e (gfx/fb 4096 4096)) (finally (return 42)))) (f)', { maxSteps: 500, maxAllocBytes: 1024 }, 'E_FUEL_ALLOC'),
    B8_C1b_jsonFinally: checkErr('8B_C1b', '(defn f () (def j (str "[" (str/repeat "1," 3000) "1]")) (try (json/parse j) (finally (return 42)))) (f)', { maxSteps: 10000, maxAllocBytes: 60000 }, 'E_FUEL_ALLOC'),
    B8_C1c_jwtFinally: checkErr('8B_C1c', '(defn f () (def j (str "{\\"a\\":[" (str/repeat "1," 2000) "1]}")) (def seg (b64/url-encode j)) (try (jwt/decode (str seg "." seg ".sig")) (finally (return 42)))) (f)', { maxSteps: 10000, maxAllocBytes: 70000 }, 'E_FUEL_ALLOC'),
    B8_C2a_lineUlp: checkErr('8B_C2a', '(def fb (gfx/fb 1 1)) (gfx/line fb 9007199254740992 0 9007199254740994 0 "red")', { maxSteps: 50 }, 'gfx/line'),
    B8_C2b_lineTh: checkErr('8B_C2b', '(def fb (gfx/fb 512 512)) (gfx/line fb 0 0 511 0 "#ff000080" 512)', { maxSteps: 50 }, 'E_FUEL_STEPS'),
    B8_C2c_poly: checkErr('8B_C2c', '(def fb (gfx/fb 1 4096)) (def pts (list/interleave (list/repeat 10000 (list 0 0)) (list/repeat 10000 (list 0 4095)))) (gfx/poly fb pts "red" true)', { maxSteps: 50 }, 'E_FUEL_STEPS'),
    B8_C2d_blit: checkErr('8B_C2d', '(def dst (gfx/fb 512 512)) (def src (gfx/fb 128 128 "#ff000080")) (for (i (range 50)) (gfx/blit dst src 0 0 (map "scale" 32)))', { maxSteps: 500 }, 'E_FUEL_STEPS'),
    B8_C2e_suggest: checkErr('8B_C2e', '(def s1 (to-sym (str/repeat "a" 25000))) (def s2 (to-sym (str/repeat "b" 25000))) (eval (list (quote def) s1 1)) (eval s2)', { maxSteps: 500 }, 'unbound symbol'),
    B8_C2f_joinSym: checkErr('8B_C2f', '(def sym (to-sym (str/repeat "a" 50000))) (def xs (list/repeat 2000 sym)) (str/len (str/join "" xs))', { maxAllocBytes: 250000 }, 'E_FUEL_ALLOC'),
    B8_C2g_pbkdf2: checkErr('8B_C2g', '(len (crypto/pbkdf2-sha256 "p" (str/repeat "s" 20000) 1 8160))', { maxSteps: 200 }, 'E_FUEL_STEPS'),
    B8_C3a_defNest: checkVal('8B_C3a', '(defmacro def-nest (nm) #\`(defmacro ,nm (n acc) (if (= n 0) acc #\`(let ((tmp ,n)) (,\',nm ,(- n 1) (list tmp ,acc)))))) (def-nest nest) (nest 3 0)', '(1 (2 (3 0)))'),
    B8_C3b_mkSyms: checkVal('8B_C3b', '(defmacro mk-syms (v) #\` \`(foo bar ,v)) (let ((r (mk-syms 42))) (list (sym? (first r)) (= (first r) (quote foo)) (nth r 2)))', '(true true 42)'),
    B8_C3c_defQuoter: checkVal('8B_C3c', '(defmacro def-quoter (nm) #\`(defmacro ,nm () #\`(quote foo))) (def-quoter q) (let ((r (q))) (list (sym? r) (= r (quote foo))))', '(true true)'),
    B8_C3d_firstClass: checkVal('8B_C3d', '(def a 999) (defmacro outer () #\`(let ((a 10)) (defmacro inner () #\`a) inner)) (def m (outer)) (m)', '10'),
    B8_C3e_defIncX: checkVal('8B_C3e', '(def x 10) (defmacro def-inc-x () #\`(def x (+ x 1))) (let ((x 999)) (def-inc-x) x)', '11'),
    B8_C3f_synCloseBind: checkVal('8B_C3f', '(def x 10) (defmacro m () (let ((sc (syn-close (quote x)))) (list (quote let) (list (list sc 99)) (list (quote list) sc (quote x))))) (m)', '(99 10)'),
    B8_H1a_window: checkErr('8B_H1a', '(def xs (range 2000)) (len (list/window xs 1000))', { maxSteps: 500 }, 'E_FUEL_STEPS'),
    B8_H1b_deepMerge: checkErr('8B_H1b', '(def m (map "a" 1)) (for (i (range 22)) (set! m (map "l" m "r" m))) (map/deep-merge m m)', { maxSteps: 500 }, 'E_FUEL_STEPS'),
    B8_H1c_setUnionFns: checkErr('8B_H1c', '(def fns (list/map (fn (i) (fn () i)) (range 1500))) (len (set/union fns fns))', { maxSteps: 20000 }, 'E_FUEL_STEPS'),
    B8_H2a_noteHz: checkErr('8B_H2a', '(audio/note->hz 999999)', {}, 'MIDI note out of range'),
    B8_H2b_err0: checkErr('8B_H2b', '(error)', {}, 'error'),
    B8_H2c_assertEq1: checkErr('8B_H2c', '(assert-eq 1)', {}, 'assert-eq'),
    B8_M1_letDefMx: checkVal('8B_M1', '(defmacro m (x) 999) (macroexpand-all (quote (let () (def m (fn (x) (+ x 1))) (m 5))))', '(let () (def m (fn (x) (+ x 1))) (m 5))'),
    B8_M2_updateInFail: checkErr('8B_M2', '(def R (record/define "R" (list (map "name" "x" "type" "int")))) (def r (record/make R (map "x" 1))) (update-in r (list "bad") (fn (v) 99))', {}, 'undeclared field'),
    // ---- AUDIT 9B COMPLETE REPRODUCER SUITE (C1..C2, H1..H2, M1..M3, L1..L2) ----
    B9_C1_flatMapOom: checkErr('9B_C1', '(def inner (list/repeat 4000 1)) (def xs (list/repeat 4000 inner)) (len (list/flat-map identity xs))', { maxSteps: 100, maxAllocBytes: 500000 }, 'E_FUEL'),
    B9_C2a_commonPref: checkErr('9B_C2a', '(def s (str/repeat "a" 50000)) (def xs (list/repeat 5000 s)) (str/len (str/common-prefix xs))', { maxSteps: 100, maxAllocBytes: 1048576 }, 'E_FUEL'),
    B9_C2b_selectKeys: checkErr('9B_C2b', '(def s (str/repeat "a" 50000)) (def ks (list/repeat 3000 s)) (len (select-keys (map) ks))', { maxSteps: 100, maxAllocBytes: 1048576 }, 'E_FUEL'),
    B9_C2c_setUnionBytes: checkErr('9B_C2c', '(def b (str/from-bytes (list 255))) (def s1 (str/repeat b 20000)) (def xs (list/repeat 2000 s1)) (len (set/union xs xs))', { maxSteps: 100, maxAllocBytes: 1000000 }, 'E_FUEL'),
    B9_C2d_sortStr: checkErr('9B_C2d', '(def base (str/repeat "a" 20000)) (def s1 (str base "1")) (def s2 (str base "2")) (def xs (list/interleave (list/repeat 2500 s2) (list/repeat 2500 s1))) (len (list/sort xs))', { maxSteps: 100, maxAllocBytes: 1048576 }, 'E_FUEL'),
    B9_C2e_containsBytes: checkErr('9B_C2e', '(def b (str/from-bytes (list 255))) (def s1 (str (str/repeat b 20000) "a")) (def s2 (str (str/repeat b 20000) "b")) (def xs (list/repeat 2000 s1)) (list/contains? xs s2)', { maxSteps: 100, maxAllocBytes: 1000000 }, 'E_FUEL'),
    B9_H1a_quoteUnqParam: checkVal('9B_H1a', '(defmacro def-q (nm) #\`(defmacro ,nm (x) #\`(quote (a ,(+ x 1))))) (def-q q) (q 10)', '(a 11)'),
    B9_H1b_quoteUnqOp: checkVal('9B_H1b', '(defmacro def-q (nm) #\`(defmacro ,nm () #\`(quote (a ,(+ 1 2))))) (let ((+ (fn (a b) 999))) (def-q q) (q))', '(a 3)'),
    B9_H1c_quoteSplice: checkVal('9B_H1c', '(defmacro def-qs (nm) #\`(defmacro ,nm (xs) #\`(quote (a ,@(list/reverse xs))))) (def-qs qs) (qs (1 2 3))', '(a 3 2 1)'),
    B9_H2_mxShadowHyg: checkVal('9B_H2', '(defmacro foo (x) 999) (defmacro gen () #\`(let ((foo (fn (x) (+ x 1)))) (foo 10))) (eval (macroexpand-all (quote (gen))))', '11'),
    B9_M1a_get1: checkErr('9B_M1a', '(get (map "a" 1))', {}, 'get'),
    B9_M1b_has1: checkErr('9B_M1b', '(has? (map "a" 1))', {}, 'has?'),
    B9_M1c_splice200k: checkVal('9B_M1c', '(def xs (list/repeat 150000 1)) (len \`(,@xs))', '150000'),
    B9_M1d_replace64mb: checkErr('9B_M1d', '(str/replace (str/repeat "a" 50000) "a" (str/repeat "b" 20000))', {}, '64 MiB'),
    B9_M2a_utf8Len: checkErr('9B_M2a', '(def s (str/repeat "a" 100000)) (for (i (range 20)) (utf8/len s))', { maxSteps: 100 }, 'E_FUEL_STEPS'),
    B9_M2b_crc32: checkErr('9B_M2b', '(def s (str/repeat "a" 100000)) (for (i (range 20)) (hash/crc32 s))', { maxSteps: 100 }, 'E_FUEL_STEPS'),
    B9_M2c_replace1b: checkErr('9B_M2c', '(def b (str/from-bytes (list 255))) (str/len (str/replace (str/repeat b 100000) b "a"))', { maxSteps: 100 }, 'E_FUEL_STEPS'),
    B9_M3a_nestedDoMx: checkVal('9B_M3a', '(defmacro m (x) 999) (eval (macroexpand-all (quote (do (do (def m (fn (x) (+ x 1)))) (m 5)))))', '6'),
    B9_M3b_whenDoMx: checkVal('9B_M3b', '(defmacro m (x) 999) (eval (macroexpand-all (quote (let () (when true (def m (fn (x) (+ x 1))) (m 5))))))', '6'),
    B9_L1_circleUlp: checkErr('9B_L1', '(gfx/circle (gfx/fb 1 1) 0 -9223372036854775808 9223372036854775807 "red" true)', {}, 'gfx/circle'),
    B9_L2a_sqqInQq: checkVal('9B_L2a', '(defmacro m () #\` \`(a #\`(b c))) (sym? (first (nth (nth (m) 1) 1)))', 'true'),
    B9_L2b_defDefiner: checkVal('9B_L2b', '(defmacro def-definer (nm) #\`(defmacro ,nm () #\`(def foo 42))) (def-definer mkfoo) (mkfoo) foo', '42'),
  };
  return r;
});

// ---- AUDIT 6B-M1/M3/M4/M5: SHADOW_SENTINEL, assoc-in/update-in on T_RECORD, import \0gs: filter, ShimuError missing args ----
testCase('M1_M3_M4_M5_sentinel_records_import_errors', () => {
  const vfs = new Map();
  vfs.set('/mod.shimu', new TextEncoder().encode('(defmacro mk () #\`(do (def priv 1) priv)) (def val (mk))'));
  const m = Shimu.createVM({ vfs });
  const out = Shimu.valToStr(m.run(`
    ;; M1: macroexpand-all shadowed local returns :NOT_FOUND (not nil!) + depth cap
    (defmacro check-res (s) (list 'quote (macro/resolve s ':NOT_FOUND)))
    (def m-shadow (repr (macroexpand-all '(let ((x 10)) (check-res x)))))
    ;; M3: assoc-in & update-in preserve T_RECORD & enforce field contracts!
    (def R (record/define "R" (list (map "name" "x" "type" "int"))))
    (def r (record/make R (map "x" 10)))
    (def r-ai (assoc-in r (list "x") 20))
    (def r-ai-bad (try (assoc-in r (list "x") "bad") (catch e e)))
    (def m-ui (update-in (map "a" r) (list "a" "x") (fn (v) (+ v 5))))
    ;; M4: import filters out internal \\0gs: gensyms!
    (def mod-keys (keys (import "/mod.shimu")))
    ;; M5: missing args throw ShimuError (not JS TypeError!)
    (def e1 (try (type/check "int") (catch e e)))
    (def e2 (try (record/define) (catch e e)))
    (def e3 (try (record/name) (catch e e)))
    (def e4 (try (fields) (catch e e)))
    (def e5 (try (union/define) (catch e e)))
    ;; LOW: deepEq normalizes "int" vs 'int on type-contract
    (def teq (= (type/list-of "int") (type/list-of 'int)))
    (json/encode (map
      "m_shadow" m-shadow
      "r_ai_is_record" (record? r-ai)
      "r_ai_x" (get r-ai "x")
      "r_ai_bad_rejected" (str/contains? r-ai-bad "type mismatch")
      "m_ui_is_record" (record? (get m-ui "a"))
      "m_ui_x" (get (get m-ui "a") "x")
      "mod_keys" mod-keys
      "e1_clean" (str/contains? e1 "expected 2 args")
      "e2_clean" (str/contains? e2 "expected 2..3 args")
      "e3_clean" (str/contains? e3 "expected 1 arg")
      "e4_clean" (str/contains? e4 "expected 1 arg")
      "e5_clean" (str/contains? e5 "expected 2 args")
      "teq" teq))
  `), false);
  const p = JSON.parse(out);
  if (!p.m_shadow.includes(':NOT_FOUND') || !p.r_ai_is_record || p.r_ai_x !== 20 || !p.r_ai_bad_rejected ||
      !p.m_ui_is_record || p.m_ui_x !== 15 || p.mod_keys.join(',') !== 'mk,val' ||
      !p.e1_clean || !p.e2_clean || !p.e3_clean || !p.e4_clean || !p.e5_clean || !p.teq) {
    throw new Error('Failed 6B M1/M3/M4/M5: ' + out);
  }
  return p;
});

const allPassed = Object.values(report.tests).every((t) => t.pass);
console.log(JSON.stringify({ allPassed, ...report }, null, 2));
if (!allPassed) process.exit(1);
