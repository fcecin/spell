/* ============================================================================
 * shimu Pure-JS Runtime (Browser + Node.js)
 * Plain-text, zero dependencies, BigInt exact 64-bit integers, RFC 8032 Ed25519,
 * FIPS 180-4 SHA-256/SHA-1/SHA-512, HMAC, JSON/CSV/INI/dotenv/Hex/Base64/JWT,
 * Hiccup XML/SVG, executable Markdown (--md), and capability sandboxing.
 * ============================================================================ */
(function (root) {
  'use strict';

  const SHIMU_VERSION = '0.1.1';
  const I64_MASK = (1n << 64n) - 1n;
  const I64_SIGN = 1n << 63n;
  const I64_MIN = -9223372036854775808n;
  const I64_MAX = 9223372036854775807n;
  function i64(n) {
    let x = BigInt(n) & I64_MASK;
    return x >= I64_SIGN ? x - (1n << 64n) : x;
  }

  // ---- UTF-8 & Byte Helpers -------------------------------------------------
  const te = new TextEncoder();
  const td = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });
  const tdStrict = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const strToBytes = (s) => te.encode(s);
  const bytesToStr = (u8) => td.decode(u8);

  function mkStrFromBytes(u8) {
    const raw = u8 instanceof Uint8Array ? u8 : new Uint8Array(u8);
    _noteAlloc(raw.length + 16);
    try {
      return { t: 'str', v: tdStrict.decode(raw) };
    } catch (_) {
      return { t: 'str', v: td.decode(raw), bytes: new Uint8Array(raw) };
    }
  }

  function mkStrNoNul(where, u8, alt) {
    for (let i = 0; i < u8.length; i++) {
      if (u8[i] === 0) {
        throw new ShimuError(where + ': NUL byte not allowed in str' + (alt ? '; use ' + alt : ''));
      }
    }
    return mkStrFromBytes(u8);
  }

  function valStrBytes(v) {
    if (v.bytes) return v.bytes;
    if (v.v.length > 64) _noteStep(Math.max(1, v.v.length >> 7));
    return strToBytes(v.v);
  }

  function bytesToRawKey(u8) {
    if (u8.length > 0) _noteStep(Math.max(1, u8.length >> 7));
    let s = '';
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return s;
  }

  function rawKeyToBytes(k) {
    const out = new Uint8Array(k.length);
    for (let i = 0; i < k.length; i++) out[i] = k.charCodeAt(i) & 0xff;
    return out;
  }

  function strToRawKey(s) {
    return bytesToRawKey(strToBytes(s));
  }

  // ---- Tagged Values --------------------------------------------------------
  const NIL = Object.freeze({ t: 'nil' });
  const TRUE = Object.freeze({ t: 'bool', v: true });
  const FALSE = Object.freeze({ t: 'bool', v: false });
  const mkBool = (b) => (b ? TRUE : FALSE);
  const SMALL_INT_MIN = -128;
  const SMALL_INT_MAX = 383;
  const SMALL_INTS = new Array(SMALL_INT_MAX - SMALL_INT_MIN + 1);
  for (let i = SMALL_INT_MIN; i <= SMALL_INT_MAX; i++) {
    SMALL_INTS[i - SMALL_INT_MIN] = Object.freeze({ t: 'int', v: BigInt(i) });
  }
  function mkInt(n) {
    if (typeof n === 'number') {
      if (n >= SMALL_INT_MIN && n <= SMALL_INT_MAX && Number.isInteger(n)) return SMALL_INTS[n - SMALL_INT_MIN];
      return { t: 'int', v: i64(n) };
    }
    if (typeof n === 'bigint') {
      if (n >= -128n && n <= 383n) return SMALL_INTS[Number(n) - SMALL_INT_MIN];
      if (n >= I64_MIN && n <= I64_MAX) return { t: 'int', v: n };
    }
    return { t: 'int', v: i64(n) };
  }
  let _activeAllocHook = null;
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
  const mkSym = (s) => { const str = String(s); if (_activeAllocHook !== null) _activeAllocHook(str.length * 2 + 24); return { t: 'sym', v: str }; };
  const mkGensym = (base, id) => ({ t: 'sym', v: String(base), _gsId: id });
  const symEnvKey = (v) => (v._gsId ? ('\0gs:' + v._gsId) : v.v);
  function normTypeName(c) { return (c && (c.t === 'str' || c.t === 'sym') && !c._gsId) ? c.v : null; }

  class ListVal {
    constructor(arr) { this.t = 'list'; this._a = arr; this._d = null; }
    get v() {
      if (this._a !== null) return this._a;
      const chain = [];
      let cur = this;
      while (cur._a === null) { chain.push(cur._d); cur = cur._d.next; if ((chain.length & 63) === 0) _noteStep(1); }
      _noteAlloc(cur._a.length * 16 + 24);
      _noteStep(Math.max(1, (cur._a.length + chain.length) >> 5));
      const clone = cur._a.slice();
      for (let i = chain.length - 1; i >= 0; i--) {
        const d = chain[i];
        if (d.kind === 0) clone.length = d.oldLen;
        else clone[d.idx] = d.oldVal;
      }
      this._a = clone;
      this._d = null;
      return clone;
    }
  }
  const mkList = (arr) => {
    const a = Array.isArray(arr) ? arr.slice() : Array.from(arr);
    _noteAlloc(a.length * 16 + 24);
    return new ListVal(a);
  };
  const mkListOwn = (arr) => {
    _noteAlloc(arr.length * 16 + 24);
    return new ListVal(arr);
  };

  class MapVal {
    constructor(m) { this.t = 'map'; this._m = m; this._d = null; }
    get v() {
      if (this._m !== null) return this._m;
      const chain = [];
      let cur = this;
      while (cur._m === null) { chain.push(cur._d); cur = cur._d.next; if ((chain.length & 63) === 0) _noteStep(1); }
      _noteAlloc(cur._m.size * 32 + 32);
      _noteStep(Math.max(1, (cur._m.size + chain.length) >> 5));
      const clone = new Map(cur._m);
      for (let ci = chain.length - 1; ci >= 0; ci--) {
        const undo = chain[ci].undo;
        for (let ui = undo.length - 1; ui >= 0; ui--) {
          const [k, had, ov] = undo[ui];
          if (had) clone.set(k, ov); else clone.delete(k);
        }
      }
      this._m = clone;
      this._d = null;
      return clone;
    }
  }
  const mkMap = (entries) => {
    const m = new Map();
    if (entries instanceof Map) {
      _noteAlloc(entries.size * 32 + 32);
      for (const [k, v] of entries) m.set(k, v);
    } else if (entries) {
      _noteAlloc((entries.length || 0) * 32 + 32);
      for (const [k, v] of entries) m.set(strToRawKey(String(k)), v);
    }
    return new MapVal(m);
  };
  function mapSetCharged(m, k, v) { _noteAlloc(32); m.v.set(k, v); }
  function valScalarKey(v) {
    switch (v.t) {
      case 'int':  return 'I:' + v.v;
      case 'str':  return 'S:' + (v.bytes ? bytesToRawKey(v.bytes) : v.v);
      case 'bool': return v.v ? 'B:1' : 'B:0';
      case 'nil':  return 'N';
      case 'sym':  return 'Y:' + (v._gsId ? ('\0gs:' + v._gsId) : v.v);
      default:     return null;
    }
  }
  const isTruthy = (val) => !(val.t === 'nil' || (val.t === 'bool' && !val.v));

  class ShimuError extends Error {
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
        if (!a.bytes && !b.bytes) {
          if (a.v.length > 128 && a.v.length === b.v.length) _noteStep(Math.max(1, a.v.length >> 7));
          return a.v === b.v;
        }
        const ba = valStrBytes(a), bb = valStrBytes(b);
        if (ba.length !== bb.length) return false;
        _noteStep(Math.max(1, ba.length >> 7));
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
        return a.sym === b.sym && a.env === b.env && (a._gsId || 0) === (b._gsId || 0) &&
               ((a.marks ? a.marks.join('.') : '') === (b.marks ? b.marks.join('.') : ''));
      default: _noteStep(1); return a === b;
    }
  }

  function pushAscii(out, s) {
    for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  }

  function pushU8(out, u8) {
    for (let i = 0; i < u8.length; i++) out.push(u8[i]);
  }

  function escapeBytesToArr(u8, out, isJson) {
    _noteAlloc(u8.length);
    out.push(0x22);
    for (let i = 0; i < u8.length; i++) {
      const c = u8[i];
      if (c === 0x5c) { out.push(0x5c, 0x5c); }
      else if (c === 0x22) { out.push(0x5c, 0x22); }
      else if (c === 0x0a) { out.push(0x5c, 0x6e); }
      else if (c === 0x09) { out.push(0x5c, 0x74); }
      else if (c === 0x0d) { out.push(0x5c, 0x72); }
      else if (isJson && c === 0x08) { out.push(0x5c, 0x62); }
      else if (isJson && c === 0x0c) { out.push(0x5c, 0x66); }
      else if (c < 0x20) {
        const hx = c.toString(16).padStart(4, '0');
        out.push(0x5c, 0x75, hx.charCodeAt(0), hx.charCodeAt(1), hx.charCodeAt(2), hx.charCodeAt(3));
      } else {
        out.push(c);
      }
    }
    out.push(0x22);
  }

  function valToBytesArr(v, repr, out, depth = 0) {
    if (depth > 512) throw new ShimuError('valToBytes: nesting limit exceeded');
    if (_activeAllocHook !== null) {
      const prev = out._ch || 0;
      if (out.length - prev >= 1024) { _activeAllocHook(out.length - prev); out._ch = out.length; }
    }
    switch (v.t) {
      case 'nil': pushAscii(out, 'nil'); return;
      case 'bool': pushAscii(out, v.v ? 'true' : 'false'); return;
      case 'int': pushAscii(out, v.v.toString()); return;
      case 'str': {
        const b = valStrBytes(v);
        _noteAlloc(b.length);
        if (repr) escapeBytesToArr(b, out, false);
        else pushU8(out, b);
        out._ch = out.length;
        return;
      }
      case 'sym': { const sb = strToBytes(v.v); _noteAlloc(sb.length); pushU8(out, sb); out._ch = out.length; return; }
      case 'list':
        out.push(0x28);
        for (let i = 0; i < v.v.length; i++) {
          if (i > 0) out.push(0x20);
          _noteStep(1); valToBytesArr(v.v[i], true, out, depth + 1);
        }
        out.push(0x29);
        return;
      case 'map': {
        out.push(0x7b);
        let first = true;
        for (const [k, val] of v.v) {
          if (!first) out.push(0x20);
          first = false;
          escapeBytesToArr(rawKeyToBytes(k), out, false);
          out.push(0x20);
          _noteStep(1); valToBytesArr(val, true, out, depth + 1);
        }
        out.push(0x7d);
        return;
      }
      case 'fn':
        pushU8(out, strToBytes((v.name && v.name !== 'anon' && v.name !== '<fn>') ? '<fn:' + v.name + '>' : '<fn>'));
        return;
      case 'macro':
        pushU8(out, strToBytes((v.name && v.name !== 'anon' && v.name !== '<macro>') ? '<macro:' + v.name + '>' : '<macro>'));
        return;
      case 'builtin':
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
          _noteStep(1); valToBytesArr(v.slots[i], true, out, depth + 1);
        }
        out.push(0x3e);
        return;
      }
      default:
        pushAscii(out, '<val>');
        return;
    }
  }

  function valToBytes(v, repr) {
    if (v.t === 'str' && !repr) return valStrBytes(v);
    const out = [];
    valToBytesArr(v, repr, out);
    return new Uint8Array(out);
  }

  function valToMapKey(v) {
    return bytesToRawKey(valToBytes(v, false));
  }

  function valToStr(v, repr) {
    if (v.t === 'str' && !repr && !v.bytes) return v.v;
    return bytesToStr(valToBytes(v, repr));
  }

  function valToJsonBytesArr(v, out, depth = 0) {
    if (depth > 512) throw new ShimuError('json/encode: nesting limit exceeded');
    if (_activeAllocHook !== null) {
      const prev = out._ch || 0;
      if (out.length - prev >= 1024) { _activeAllocHook(out.length - prev); out._ch = out.length; }
      else _activeAllocHook(16);
    }
    switch (v.t) {
      case 'nil': pushAscii(out, 'null'); return;
      case 'bool': pushAscii(out, v.v ? 'true' : 'false'); return;
      case 'int': pushAscii(out, v.v.toString()); return;
      case 'str': escapeBytesToArr(valStrBytes(v), out, true); return;
      case 'sym': escapeBytesToArr(strToBytes(v.v), out, true); return;
      case 'list':
        out.push(0x5b);
        for (let i = 0; i < v.v.length; i++) {
          if (i > 0) out.push(0x2c);
          _noteStep(1); valToJsonBytesArr(v.v[i], out, depth + 1);
        }
        out.push(0x5d);
        return;
      case 'map': {
        out.push(0x7b);
        let first = true;
        for (const [k, val] of v.v) {
          if (!first) out.push(0x2c);
          first = false;
          escapeBytesToArr(rawKeyToBytes(k), out, true);
          out.push(0x3a);
          _noteStep(1); valToJsonBytesArr(val, out, depth + 1);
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
          _noteStep(1); valToJsonBytesArr(v.slots[i], out, depth + 1);
        }
        out.push(0x7d);
        return;
      }
      default:
        escapeBytesToArr(valToBytes(v, false), out, true);
        return;
    }
  }

  function valToJsonBytes(v) {
    const out = [];
    valToJsonBytesArr(v, out);
    return new Uint8Array(out);
  }

  function valToJson(v) {
    return bytesToStr(valToJsonBytes(v));
  }

  function jsToVal(x, depth = 0) {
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
  }

  function isAsciiWs(b) {
    return b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d || b === 0x0b || b === 0x0c;
  }

  function hasLoneSurrogate(s) {
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 0xD800 && c <= 0xDBFF) {
        if (i + 1 >= s.length) return true;
        const lo = s.charCodeAt(i + 1);
        if (lo < 0xDC00 || lo > 0xDFFF) return true;
        i++;
      } else if (c >= 0xDC00 && c <= 0xDFFF) {
        return true;
      }
    }
    return false;
  }

  function requireValidUtf8(where, v) {
    if (v.bytes) {
      try { return tdStrict.decode(v.bytes); }
      catch (_) { throw new ShimuError(where + ': invalid UTF-8'); }
    }
    if (hasLoneSurrogate(v.v)) throw new ShimuError(where + ': invalid UTF-8');
    return v.v;
  }

  function validateJsonStrings(src) {
    if (hasLoneSurrogate(src)) throw new ShimuError('json/parse: unpaired UTF-16 surrogate');
    const n = src.length;
    let i = 0;
    while (i < n) {
      if (src[i] !== '"') { i++; continue; }
      i++;
      while (i < n) {
        const ch = src[i++];
        if (ch === '"') break;
        if (ch === '\\') {
          if (i >= n) break;
          const e = src[i++];
          if (e === 'u' && i + 4 <= n && /^[0-9a-fA-F]{4}$/.test(src.slice(i, i + 4))) {
            const cp = parseInt(src.slice(i, i + 4), 16);
            i += 4;
            if (cp === 0) throw new ShimuError('json/parse: NUL byte (\\u0000) not allowed in str');
            if (cp >= 0xD800 && cp <= 0xDBFF) {
              if (i + 6 <= n && src[i] === '\\' && src[i + 1] === 'u' && /^[0-9a-fA-F]{4}$/.test(src.slice(i + 2, i + 6))) {
                const lo = parseInt(src.slice(i + 2, i + 6), 16);
                if (lo >= 0xDC00 && lo <= 0xDFFF) { i += 6; continue; }
              }
              throw new ShimuError('json/parse: unpaired UTF-16 surrogate');
            }
            if (cp >= 0xDC00 && cp <= 0xDFFF) {
              throw new ShimuError('json/parse: unpaired UTF-16 surrogate');
            }
          }
        }
      }
    }
  }

  function concatU8(chunks) {
    let tot = 0;
    for (const c of chunks) tot += c.length;
    const out = new Uint8Array(tot);
    let off = 0;
    for (const c of chunks) { out.set(c, off); off += c.length; }
    return out;
  }

  function cmpStrBytes(a, b) {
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
  }

  function valListToU8(name, v) {
    if (!v || v.t !== 'list') throw new ShimuError(name + ': expected list, got ' + (v ? v.t : 'none'));
    const out = new Uint8Array(v.v.length);
    for (let i = 0; i < v.v.length; i++) {
      const b = v.v[i];
      if (b.t !== 'int' || b.v < 0n || b.v > 255n) {
        throw new ShimuError(name + ': byte out of range 0..255');
      }
      out[i] = Number(b.v);
    }
    return out;
  }

  function valToU8(name, v) {
    if (v && v.t === 'str') return valStrBytes(v);
    return valListToU8(name, v);
  }

  function u8ToVal(u8) {
    _noteAlloc(u8.length * 16 + 24);
    const arr = new Array(u8.length);
    for (let i = 0; i < u8.length; i++) arr[i] = SMALL_INTS[u8[i] - SMALL_INT_MIN];
    return new ListVal(arr);
  }

  function bytesToHex(u8) {
    let out = '';
    for (let i = 0; i < u8.length; i++) out += u8[i].toString(16).padStart(2, '0');
    return out;
  }

  function hexToBytes(h) {
    if (h.length % 2 !== 0) throw new ShimuError('hex/decode: odd hex length');
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) {
      const byte = parseInt(h.slice(i * 2, i * 2 + 2), 16);
      if (Number.isNaN(byte) || !/^[0-9a-fA-F]{2}$/.test(h.slice(i * 2, i * 2 + 2))) {
        throw new ShimuError('hex/decode: invalid hex');
      }
      out[i] = byte;
    }
    return out;
  }

  // ---- Pure-JS Crypto (SHA-1, SHA-256, SHA-512, HMAC, CRC-32, Ed25519) ------
  const SHA256_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);

  function sha256Bytes(msg) {
    const ml = msg.length;
    _noteStep(Math.max(1, ml >> 7));
    const total = ((ml + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total);
    buf.set(msg);
    buf[ml] = 0x80;
    const bitLen = BigInt(ml) * 8n;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
    dv.setUint32(total - 4, Number(bitLen & 0xffffffffn), false);
    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
        const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => odv.setUint32(i * 4, v, false));
    return out;
  }

  function sha1Bytes(msg) {
    const ml = msg.length;
    _noteStep(Math.max(1, ml >> 7));
    const total = ((ml + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total);
    buf.set(msg);
    buf[ml] = 0x80;
    const bitLen = BigInt(ml) * 8n;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
    dv.setUint32(total - 4, Number(bitLen & 0xffffffffn), false);
    let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
    const w = new Uint32Array(80);
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 80; i++) {
        const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
        w[i] = ((x << 1) | (x >>> 31)) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else { f = b ^ c ^ d; k = 0xca62c1d6; }
        const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) >>> 0;
        e = d; d = c; c = ((b << 30) | (b >>> 2)) >>> 0; b = a; a = t;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
    }
    const out = new Uint8Array(20);
    const odv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4].forEach((v, i) => odv.setUint32(i * 4, v, false));
    return out;
  }

  const SHA512_K = [
    0x428a2f98d728ae22n,0x7137449123ef65cdn,0xb5c0fbcfec4d3b2fn,0xe9b5dba58189dbbcn,
    0x3956c25bf348b538n,0x59f111f1b605d019n,0x923f82a4af194f9bn,0xab1c5ed5da6d8118n,
    0xd807aa98a3030242n,0x12835b0145706fben,0x243185be4ee4b28cn,0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn,0x80deb1fe3b1696b1n,0x9bdc06a725c71235n,0xc19bf174cf692694n,
    0xe49b69c19ef14ad2n,0xefbe4786384f25e3n,0x0fc19dc68b8cd5b5n,0x240ca1cc77ac9c65n,
    0x2de92c6f592b0275n,0x4a7484aa6ea6e483n,0x5cb0a9dcbd41fbd4n,0x76f988da831153b5n,
    0x983e5152ee66dfabn,0xa831c66d2db43210n,0xb00327c898fb213fn,0xbf597fc7beef0ee4n,
    0xc6e00bf33da88fc2n,0xd5a79147930aa725n,0x06ca6351e003826fn,0x142929670a0e6e70n,
    0x27b70a8546d22ffcn,0x2e1b21385c26c926n,0x4d2c6dfc5ac42aedn,0x53380d139d95b3dfn,
    0x650a73548baf63den,0x766a0abb3c77b2a8n,0x81c2c92e47edaee6n,0x92722c851482353bn,
    0xa2bfe8a14cf10364n,0xa81a664bbc423001n,0xc24b8b70d0f89791n,0xc76c51a30654be30n,
    0xd192e819d6ef5218n,0xd69906245565a910n,0xf40e35855771202an,0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n,0x1e376c085141ab53n,0x2748774cdf8eeb99n,0x34b0bcb5e19b48a8n,
    0x391c0cb3c5c95a63n,0x4ed8aa4ae3418acbn,0x5b9cca4f7763e373n,0x682e6ff3d6b2b8a3n,
    0x748f82ee5defb2fcn,0x78a5636f43172f60n,0x84c87814a1f0ab72n,0x8cc702081a6439ecn,
    0x90befffa23631e28n,0xa4506cebde82bde9n,0xbef9a3f7b2c67915n,0xc67178f2e372532bn,
    0xca273eceea26619cn,0xd186b8c721c0c207n,0xeada7dd6cde0eb1en,0xf57d4f7fee6ed178n,
    0x06f067aa72176fban,0x0a637dc5a2c898a6n,0x113f9804bef90daen,0x1b710b35131c471bn,
    0x28db77f523047d84n,0x32caab7b40c72493n,0x3c9ebe0a15c9bebcn,0x431d67c49c100d4cn,
    0x4cc5d4becb3e42b6n,0x597f299cfc657e2an,0x5fcb6fab3ad6faecn,0x6c44198c4a475817n
  ];
  const ror64 = (x, n) => ((x >> BigInt(n)) | ((x << BigInt(64 - n)) & I64_MASK)) & I64_MASK;

  function sha512Bytes(msg) {
    const ml = msg.length;
    _noteStep(Math.max(1, ml >> 5));
    const total = ((ml + 17 + 127) >> 7) << 7;
    const buf = new Uint8Array(total);
    buf.set(msg);
    buf[ml] = 0x80;
    const bitLen = BigInt(ml) * 8n;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 8, Number((bitLen >> 32n) & 0xffffffffn), false);
    dv.setUint32(total - 4, Number(bitLen & 0xffffffffn), false);
    let H = [
      0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
      0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
    ];
    const w = new Array(80);
    for (let off = 0; off < total; off += 128) {
      for (let i = 0; i < 16; i++) {
        w[i] = (BigInt(dv.getUint32(off + i * 8, false)) << 32n) | BigInt(dv.getUint32(off + i * 8 + 4, false));
      }
      for (let i = 16; i < 80; i++) {
        const s0 = ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^ (w[i - 15] >> 7n);
        const s1 = ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^ (w[i - 2] >> 6n);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & I64_MASK;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 80; i++) {
        const S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        const ch = (e & f) ^ ((~e & I64_MASK) & g);
        const t1 = (h + S1 + ch + SHA512_K[i] + w[i]) & I64_MASK;
        const S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) & I64_MASK;
        h = g; g = f; f = e; e = (d + t1) & I64_MASK;
        d = c; c = b; b = a; a = (t1 + t2) & I64_MASK;
      }
      H = [
        (H[0] + a) & I64_MASK, (H[1] + b) & I64_MASK, (H[2] + c) & I64_MASK, (H[3] + d) & I64_MASK,
        (H[4] + e) & I64_MASK, (H[5] + f) & I64_MASK, (H[6] + g) & I64_MASK, (H[7] + h) & I64_MASK
      ];
    }
    const out = new Uint8Array(64);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) {
      odv.setUint32(i * 8, Number((H[i] >> 32n) & 0xffffffffn), false);
      odv.setUint32(i * 8 + 4, Number(H[i] & 0xffffffffn), false);
    }
    return out;
  }

  function hmacBytes(hashFn, blockSize, key, msg) {
    let k = key.length > blockSize ? hashFn(key) : key;
    const ipad = new Uint8Array(blockSize + msg.length);
    const opad = new Uint8Array(blockSize + hashFn(new Uint8Array(0)).length);
    for (let i = 0; i < blockSize; i++) {
      const kb = i < k.length ? k[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    ipad.set(msg, blockSize);
    opad.set(hashFn(ipad), blockSize);
    return hashFn(opad);
  }

  function crc32Bytes(u8) {
    let c = 0xffffffff;
    for (let i = 0; i < u8.length; i++) {
      c ^= u8[i];
      for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
    return (c ^ 0xffffffff) >>> 0;
  }

  // ---- Pure-JS RFC 8032 Ed25519 (BigInt) ------------------------------------
  const ED_P = (1n << 255n) - 19n;
  const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const edMod = (x, m = ED_P) => ((x % m) + m) % m;
  function edPow(base, exp, m = ED_P) {
    let res = 1n, b = edMod(base, m), e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % m;
      b = (b * b) % m;
      e >>= 1n;
    }
    return res;
  }
  const edInv = (x) => edPow(x, ED_P - 2n);
  const ED_D = edMod(-121665n * edInv(121666n));
  const ED_I = edPow(2n, (ED_P - 1n) / 4n);
  const ED_BY = edMod(4n * edInv(5n));
  function edRecoverX(y, sign) {
    if (y >= ED_P) return null;
    const x2 = edMod((y * y - 1n) * edInv(edMod(ED_D * y * y + 1n)));
    if (x2 === 0n) return sign ? null : 0n;
    let x = edPow(x2, (ED_P + 3n) / 8n);
    if (edMod(x * x - x2) !== 0n) x = edMod(x * ED_I);
    if (edMod(x * x - x2) !== 0n) return null;
    if ((x & 1n) !== BigInt(sign)) x = ED_P - x;
    return x;
  }
  const ED_B = [edRecoverX(ED_BY, 0), ED_BY, 1n, edMod(edRecoverX(ED_BY, 0) * ED_BY)];
  function edAdd(P, Q) {
    const A = edMod((P[1] - P[0]) * (Q[1] - Q[0]));
    const B = edMod((P[1] + P[0]) * (Q[1] + Q[0]));
    const C = edMod(2n * P[3] * Q[3] * ED_D);
    const D = edMod(2n * P[2] * Q[2]);
    const E = edMod(B - A), F = edMod(D - C), G = edMod(D + C), H = edMod(B + A);
    return [edMod(E * F), edMod(G * H), edMod(F * G), edMod(E * H)];
  }
  function edMul(P, s) {
    let Q = [0n, 1n, 1n, 0n], R = P, k = s;
    while (k > 0n) {
      if (k & 1n) Q = edAdd(Q, R);
      R = edAdd(R, R);
      k >>= 1n;
    }
    return Q;
  }
  function edLeToInt(u8) {
    let n = 0n;
    for (let i = u8.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(u8[i]);
    return n;
  }
  function edIntToLe(n, len) {
    const out = new Uint8Array(len);
    let x = n;
    for (let i = 0; i < len; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  }
  function edEncodePoint(P) {
    const zi = edInv(P[2]);
    const x = edMod(P[0] * zi), y = edMod(P[1] * zi);
    const out = edIntToLe(y, 32);
    out[31] |= Number((x & 1n) << 7n);
    return out;
  }
  function edDecodePoint(b) {
    if (b.length !== 32) return null;
    const sign = (b[31] >> 7) & 1;
    const copy = new Uint8Array(b);
    copy[31] &= 0x7f;
    const y = edLeToInt(copy);
    const x = edRecoverX(y, sign);
    if (x === null) return null;
    return [x, y, 1n, edMod(x * y)];
  }
  function edRandomBytes(n) {
    const out = new Uint8Array(n);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
      crypto.getRandomValues(out);
    } else {
      for (let i = 0; i < n; i++) out[i] = Math.floor(Math.random() * 256);
    }
    return out;
  }
  function edKeypair(seedOpt) {
    _noteStep(256);
    const seed = seedOpt ? new Uint8Array(seedOpt) : edRandomBytes(32);
    if (seed.length !== 32) throw new ShimuError('crypto/ed25519-keypair: seed must be 32 bytes');
    const h = sha512Bytes(seed);
    h[0] &= 248; h[31] &= 127; h[31] |= 64;
    const a = edLeToInt(h.subarray(0, 32));
    const pub = edEncodePoint(edMul(ED_B, a));
    return { seed, pub };
  }
  function edSign(seed, msg) {
    _noteStep(256);
    if (seed.length !== 32) throw new ShimuError('crypto/ed25519-sign: seed must be 32 bytes');
    const h = sha512Bytes(seed);
    const prefix = h.subarray(32, 64);
    const clamped = new Uint8Array(h.subarray(0, 32));
    clamped[0] &= 248; clamped[31] &= 127; clamped[31] |= 64;
    const a = edLeToInt(clamped);
    const pub = edEncodePoint(edMul(ED_B, a));
    const rIn = new Uint8Array(32 + msg.length);
    rIn.set(prefix, 0); rIn.set(msg, 32);
    const r = edMod(edLeToInt(sha512Bytes(rIn)), ED_L);
    const R = edEncodePoint(edMul(ED_B, r));
    const kIn = new Uint8Array(64 + msg.length);
    kIn.set(R, 0); kIn.set(pub, 32); kIn.set(msg, 64);
    const k = edMod(edLeToInt(sha512Bytes(kIn)), ED_L);
    const S = edMod(r + k * a, ED_L);
    const sig = new Uint8Array(64);
    sig.set(R, 0); sig.set(edIntToLe(S, 32), 32);
    return sig;
  }
  function edVerify(pub, msg, sig) {
    _noteStep(256);
    if (pub.length !== 32) throw new ShimuError('crypto/ed25519-verify?: pubkey must be 32 bytes');
    if (sig.length !== 64) throw new ShimuError('crypto/ed25519-verify?: sig must be 64 bytes');
    const A = edDecodePoint(pub);
    const R = edDecodePoint(sig.subarray(0, 32));
    if (!A || !R) return false;
    const S = edLeToInt(sig.subarray(32, 64));
    if (S >= ED_L) return false;
    const kIn = new Uint8Array(64 + msg.length);
    kIn.set(sig.subarray(0, 32), 0); kIn.set(pub, 32); kIn.set(msg, 64);
    const k = edMod(edLeToInt(sha512Bytes(kIn)), ED_L);
    const lhs = edEncodePoint(edMul(ED_B, S));
    const rhs = edEncodePoint(edAdd(R, edMul(A, k)));
    for (let i = 0; i < 32; i++) if (lhs[i] !== rhs[i]) return false;
    return true;
  }

  // ---- Base64 ---------------------------------------------------------------
  const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64EncodeBytes(u8, urlSafe) {
    let out = '';
    for (let i = 0; i < u8.length; i += 3) {
      const a = u8[i], b = i + 1 < u8.length ? u8[i + 1] : 0, c = i + 2 < u8.length ? u8[i + 2] : 0;
      const n = (a << 16) | (b << 8) | c;
      out += B64_STD[(n >> 18) & 63] + B64_STD[(n >> 12) & 63];
      out += i + 1 < u8.length ? B64_STD[(n >> 6) & 63] : (urlSafe ? '' : '=');
      out += i + 2 < u8.length ? B64_STD[n & 63] : (urlSafe ? '' : '=');
    }
    return urlSafe ? out.replace(/\+/g, '-').replace(/\//g, '_') : out;
  }
  function b64DecodeBytes(s) {
    let clean = s.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    while (clean.length % 4 !== 0) clean += '=';
    const out = [];
    for (let i = 0; i < clean.length; i += 4) {
      const c0 = B64_STD.indexOf(clean[i]);
      const c1 = B64_STD.indexOf(clean[i + 1]);
      const c2 = clean[i + 2] === '=' ? -1 : B64_STD.indexOf(clean[i + 2]);
      const c3 = clean[i + 3] === '=' ? -1 : B64_STD.indexOf(clean[i + 3]);
      if (c0 < 0 || c1 < 0 || (clean[i + 2] !== '=' && c2 < 0) || (clean[i + 3] !== '=' && c3 < 0)) {
        throw new ShimuError('b64/decode: invalid base64');
      }
      out.push((c0 << 2) | (c1 >> 4));
      if (c2 >= 0) out.push(((c1 & 15) << 4) | (c2 >> 2));
      if (c3 >= 0) out.push(((c2 & 3) << 6) | c3);
    }
    return new Uint8Array(out);
  }

  // ---- Lexer & Parser -------------------------------------------------------
  function parseProgram(src, fileName) {
    const bytes = src instanceof Uint8Array ? src : strToBytes(String(src));
    _noteStep(Math.max(1, bytes.length >> 10));
    let i = 0, line = 1, lineStart = 0;
    const len = bytes.length;
    if (len >= 2 && bytes[0] === 0x23 && bytes[1] === 0x21) {
      while (i < len && bytes[i] !== 0x0a) i++;
    }
    const mkSpan = (ln, col) => ({ file: fileName || '<eval>', line: ln, col });
    function hexVal(b) {
      if (b >= 0x30 && b <= 0x39) return b - 0x30;
      if (b >= 0x61 && b <= 0x66) return b - 0x61 + 10;
      if (b >= 0x41 && b <= 0x46) return b - 0x41 + 10;
      return -1;
    }
    function isAtomDelim(b) {
      return b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d ||
             b === 0x28 || b === 0x29 || b === 0x3b || b === 0x22 ||
             b === 0x60 || b === 0x2c || b === 0x27;
    }
    function skipWs() {
      while (i < len) {
        const b = bytes[i];
        if (b === 0x20 || b === 0x09 || b === 0x0d) { i++; }
        else if (b === 0x0a) { i++; line++; lineStart = i; }
        else if (b === 0x3b) { while (i < len && bytes[i] !== 0x0a) i++; }
        else break;
      }
    }
    function parseForm(depth = 0) {
      if (depth > 512) throw new ShimuError('parse error (line ' + line + '): nesting limit exceeded');
      skipWs();
      if (i >= len) return null;
      const b = bytes[i];
      const formLine = line;
      const formCol = (i - lineStart) + 1;
      if (b === 0x23 && i + 1 < len && bytes[i + 1] === 0x60) {
        i += 2;
        const f = parseForm(depth + 1);
        if (!f) throw new ShimuError('parse error (line ' + formLine + "): unexpected EOF after #`");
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
          if (ch === 0x22) { const sv = mkStrFromBytes(new Uint8Array(rawBytes)); sv._span = mkSpan(formLine, formCol); return sv; }
          if (ch === 0x00) throw new ShimuError('parse error (line ' + startLine + '): NUL byte not allowed in string');
          if (ch === 0x0a) { line++; lineStart = i; }
          if (ch === 0x5c) {
            if (i >= len) throw new ShimuError('parse error (line ' + startLine + '): unterminated escape in string');
            const e = bytes[i++];
            if (e === 0x6e) rawBytes.push(0x0a);
            else if (e === 0x74) rawBytes.push(0x09);
            else if (e === 0x72) rawBytes.push(0x0d);
            else if (e === 0x22) rawBytes.push(0x22);
            else if (e === 0x5c) rawBytes.push(0x5c);
            else if (e === 0x78) {
              if (i + 2 > len) throw new ShimuError('parse error (line ' + startLine + '): invalid \\x escape in string');
              const h0 = hexVal(bytes[i]), h1 = hexVal(bytes[i + 1]);
              if (h0 < 0 || h1 < 0) throw new ShimuError('parse error (line ' + startLine + '): invalid \\x escape in string');
              const bv = (h0 << 4) | h1;
              if (bv === 0) throw new ShimuError('parse error (line ' + startLine + '): NUL byte (\\x00) not allowed in string');
              i += 2;
              rawBytes.push(bv);
            } else if (e === 0x75) {
              if (i + 4 > len) throw new ShimuError('parse error (line ' + startLine + '): invalid \\u escape in string');
              const h0 = hexVal(bytes[i]), h1 = hexVal(bytes[i + 1]), h2 = hexVal(bytes[i + 2]), h3 = hexVal(bytes[i + 3]);
              if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) throw new ShimuError('parse error (line ' + startLine + '): invalid \\u escape in string');
              const cp = (h0 << 12) | (h1 << 8) | (h2 << 4) | h3;
              if (cp === 0) throw new ShimuError('parse error (line ' + startLine + '): NUL byte (\\u0000) not allowed in string');
              if (cp >= 0xD800 && cp <= 0xDFFF) throw new ShimuError('parse error (line ' + startLine + '): invalid surrogate \\u escape in string');
              i += 4;
              const enc = strToBytes(String.fromCodePoint(cp));
              for (let k = 0; k < enc.length; k++) rawBytes.push(enc[k]);
            } else {
              throw new ShimuError('parse error (line ' + startLine + "): unknown escape '\\" + String.fromCharCode(e) + "' in string");
            }
          } else {
            rawBytes.push(ch);
          }
        }
        throw new ShimuError('parse error (line ' + startLine + '): unterminated string');
      }
      const start = i;
      while (i < len && !isAtomDelim(bytes[i])) {
        if (bytes[i] === 0) throw new ShimuError('parse error (line ' + line + '): NUL byte not allowed in atom');
        i++;
      }
      const tok = bytesToStr(bytes.subarray(start, i));
      if (tok === 'nil') return NIL;
      if (tok === 'true') return TRUE;
      if (tok === 'false') return FALSE;
      if (/^-?[0-9]+$/.test(tok)) {
        const bi = BigInt(tok);
        if (bi < -9223372036854775808n || bi > 9223372036854775807n)
          throw new ShimuError('parse error (line ' + line + '): integer literal overflow: ' + tok);
        return mkInt(bi);
      }
      if (/^-?0[xX][0-9a-fA-F]+$/.test(tok)) {
        const neg = tok.startsWith('-');
        const bi = neg ? -BigInt(tok.slice(1)) : BigInt(tok);
        if (bi < -9223372036854775808n || bi > 9223372036854775807n)
          throw new ShimuError('parse error (line ' + line + '): integer literal overflow: ' + tok);
        return mkInt(bi);
      }
      const symNode = mkSym(tok); symNode._span = mkSpan(formLine, formCol); return symNode;
    }
    const forms = [];
    while (true) {
      skipWs();
      if (i >= len) break;
      forms.push(parseForm());
    }
    return forms;
  }

  function extractMarkdownBlocks(mdText) {
    const lines = mdText.split(/\r?\n/);
    const blocks = [];
    let inBlock = false, buf = [];
    for (const ln of lines) {
      if (!inBlock) {
        if (/^```shimu(\s|$)/.test(ln.trim())) { inBlock = true; buf = []; }
      } else {
        if (/^```\s*$/.test(ln.trim())) { blocks.push(buf.join('\n')); inBlock = false; }
        else buf.push(ln);
      }
    }
    return blocks;
  }

  // ---- Levenshtein "did you mean?" ------------------------------------------
  function levenshtein(a, b) {
    const m = a.length, n = b.length;
    const dp = new Int32Array(n + 1);
    for (let j = 0; j <= n; j++) dp[j] = j;
    for (let i = 1; i <= m; i++) {
      let prev = dp[0];
      dp[0] = i;
      for (let j = 1; j <= n; j++) {
        const tmp = dp[j];
        dp[j] = a[i - 1] === b[j - 1] ? prev : 1 + Math.min(prev, dp[j], dp[j - 1]);
        prev = tmp;
      }
    }
    return dp[n];
  }

  // ---- VM Instance ----------------------------------------------------------
  function createVM(opts) {
    opts = opts || {};
    const stdout = [];
    const stderr = [];
    const htmlOutputs = [];
    const args = (opts.args || []).map(mkStr);
    const vfs = opts.vfs || new Map(); // path -> Uint8Array
    const allowSet = opts.allow ? new Set(opts.allow) : null;
    const denySet = new Set(opts.deny || []);
    const trace = [];
    let gensymCounter = 0;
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
    }
    function reqCap(cap, fn, target) {
      if (!capAllowed(cap)) throw new ShimuError('capability denied: ' + cap);
      trace.push({ fn, cap, target: target || '' });
    }
    function emitOut(s) {
      stdout.push(s);
      if (opts.onStdout) opts.onStdout(s);
    }

    function makeEnv(parent) { return { parent, map: new Map() }; }
    function envGet(env, name) {
      let cur = env;
      while (cur) {
        if (cur.map.has(name)) return cur.map.get(name);
        cur = cur.parent;
      }
      return null;
    }
    function envSet(env, name, val) {
      let cur = env;
      while (cur) {
        if (cur.map.has(name)) { cur.map.set(name, val); return true; }
        cur = cur.parent;
      }
      return false;
    }
    function suggestSymbol(env, name) {
      if (!name || name.length > 48) return [];
      const cands = [];
      let cur = env;
      while (cur && cands.length < 512) {
        for (const k of cur.map.keys()) { if (!k.startsWith('\0') && k.length <= 48) { cands.push(k); if (cands.length >= 512) break; } }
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
    }

    const rootEnv = makeEnv(null);
    const sigs = new Map();
    function defB(name, sig, fn) {
      sigs.set(name, sig);
      rootEnv.map.set(name, { t: 'builtin', name, fn });
    }

    function reqT(where, v, t) {
      if (!v || v.t !== t) throw new ShimuError(where + ': expected ' + t + ', got ' + (v ? v.t : 'none'));
      return v;
    }

    // ---- Core & Math Builtins -----------------------------------------------
    defB('+', '(+ a ...) -> int', (xs) => mkInt(xs.reduce((a, x) => a + reqT('+', x, 'int').v, 0n)));
    defB('-', '(- a [b ...]) -> int', (xs) => {
      if (xs.length === 0) throw new ShimuError('-: expected >= 1 arg');
      const f = reqT('-', xs[0], 'int').v;
      if (xs.length === 1) return mkInt(-f);
      return mkInt(xs.slice(1).reduce((a, x) => a - reqT('-', x, 'int').v, f));
    });
    defB('*', '(* a ...) -> int', (xs) => mkInt(xs.reduce((a, x) => a * reqT('*', x, 'int').v, 1n)));
    defB('/', '(/ a b ...) -> int', (xs) => {
      if (xs.length < 2) throw new ShimuError('/: expected >= 2 args');
      let acc = reqT('/', xs[0], 'int').v;
      for (let i = 1; i < xs.length; i++) {
        const d = reqT('/', xs[i], 'int').v;
        if (d === 0n) throw new ShimuError('/: division by zero');
        acc = i64(acc / d);
      }
      return mkInt(acc);
    });
    defB('%', '(% a b) -> int', (xs) => {
      const a = reqT('%', xs[0], 'int').v, b = reqT('%', xs[1], 'int').v;
      if (b === 0n) throw new ShimuError('%: division by zero');
      return mkInt(a % b);
    });
    defB('=', '(= a b ...) -> bool', (xs) => {
      if (xs.length < 2) throw new ShimuError('=: expected at least 2 args, got ' + xs.length);
      for (let i = 1; i < xs.length; i++) if (!deepEq(xs[i - 1], xs[i])) return FALSE;
      return TRUE;
    });
    defB('!=', '(!= a b) -> bool', (xs) => {
      if (xs.length !== 2) throw new ShimuError('!=: expected 2 args, got ' + xs.length);
      return mkBool(!deepEq(xs[0], xs[1]));
    });
    function cmpOp(name, cmp) {
      defB(name, '(' + name + ' a b ...) -> bool', (xs) => {
        if (xs.length < 2) throw new ShimuError(name + ': expected at least 2 args, got ' + xs.length);
        const t0 = xs[0].t;
        if (t0 !== 'int' && t0 !== 'str') throw new ShimuError(name + ': expected int or str');
        for (let i = 1; i < xs.length; i++) if (xs[i].t !== t0) throw new ShimuError(name + ': expected int or str');
        for (let i = 1; i < xs.length; i++) {
          const d = t0 === 'str' ? cmpStrBytes(xs[i - 1], xs[i])
                                 : (xs[i - 1].v < xs[i].v ? -1 : xs[i - 1].v > xs[i].v ? 1 : 0);
          if (!cmp(d)) return FALSE;
        }
        return TRUE;
      });
    }
    cmpOp('<', (d) => d < 0);
    cmpOp('<=', (d) => d <= 0);
    cmpOp('>', (d) => d > 0);
    cmpOp('>=', (d) => d >= 0);
    const req1 = (fn, xs) => { if (xs.length < 1 || !xs[0]) throw new ShimuError(fn + ': expected at least 1 arg'); return xs[0]; };
    defB('not', '(not x) -> bool', (xs) => mkBool(!isTruthy(req1('not', xs))));

    defB('math/abs', '(math/abs n) -> int', (xs) => { const v = reqT('math/abs', xs[0], 'int').v; return mkInt(v < 0n ? -v : v); });
    defB('math/min', '(math/min a ...) -> int', (xs) => mkInt(xs.reduce((a, x) => { const v = reqT('math/min', x, 'int').v; return v < a ? v : a; }, reqT('math/min', xs[0], 'int').v)));
    defB('math/max', '(math/max a ...) -> int', (xs) => mkInt(xs.reduce((a, x) => { const v = reqT('math/max', x, 'int').v; return v > a ? v : a; }, reqT('math/max', xs[0], 'int').v)));
    defB('min', '(min a ...) -> int', (xs) => mkInt(xs.reduce((a, x) => { const v = reqT('min', x, 'int').v; return v < a ? v : a; }, reqT('min', xs[0], 'int').v)));
    defB('max', '(max a ...) -> int', (xs) => mkInt(xs.reduce((a, x) => { const v = reqT('max', x, 'int').v; return v > a ? v : a; }, reqT('max', xs[0], 'int').v)));
    defB('math/pow', '(math/pow base exp) -> int', (xs) => {
      let b = reqT('math/pow', xs[0], 'int').v, e = reqT('math/pow', xs[1], 'int').v;
      if (e < 0n) throw new ShimuError('math/pow: negative exponent');
      let r = 1n;
      while (e > 0n) { if (e & 1n) r = i64(r * b); b = i64(b * b); e >>= 1n; }
      return mkInt(r);
    });
    defB('bit/and', '(bit/and a b) -> int', (xs) => mkInt(reqT('bit/and', xs[0], 'int').v & reqT('bit/and', xs[1], 'int').v));
    defB('bit/or', '(bit/or a b) -> int', (xs) => mkInt(reqT('bit/or', xs[0], 'int').v | reqT('bit/or', xs[1], 'int').v));
    defB('bit/xor', '(bit/xor a b) -> int', (xs) => mkInt(reqT('bit/xor', xs[0], 'int').v ^ reqT('bit/xor', xs[1], 'int').v));
    defB('bit/not', '(bit/not a) -> int', (xs) => mkInt(~reqT('bit/not', xs[0], 'int').v));
    defB('bit/shl', '(bit/shl a n) -> int', (xs) => mkInt(reqT('bit/shl', xs[0], 'int').v << (reqT('bit/shl', xs[1], 'int').v & 63n)));
    defB('bit/shr', '(bit/shr a n) -> int', (xs) => mkInt((reqT('bit/shr', xs[0], 'int').v & I64_MASK) >> (reqT('bit/shr', xs[1], 'int').v & 63n)));

    // ---- Types, I/O & Reflection --------------------------------------------
    defB('type-of', '(type-of x) -> str', (xs) => mkStr(req1('type-of', xs).t));
    defB('nil?', '(nil? x) -> bool', (xs) => mkBool(req1('nil?', xs).t === 'nil'));
    defB('bool?', '(bool? x) -> bool', (xs) => mkBool(req1('bool?', xs).t === 'bool'));
    defB('int?', '(int? x) -> bool', (xs) => mkBool(req1('int?', xs).t === 'int'));
    defB('str?', '(str? x) -> bool', (xs) => mkBool(req1('str?', xs).t === 'str'));
    defB('sym?', '(sym? x) -> bool', (xs) => mkBool(req1('sym?', xs).t === 'sym'));
    defB('list?', '(list? x) -> bool', (xs) => mkBool(req1('list?', xs).t === 'list'));
    defB('map?', '(map? x) -> bool', (xs) => mkBool(req1('map?', xs).t === 'map'));
    defB('fn?', '(fn? x) -> bool', (xs) => { const v = req1('fn?', xs); return mkBool(v.t === 'fn' || v.t === 'builtin'); });
    defB('fn/arity', '(fn/arity f) -> {min,max,variadic,builtin}', (xs) => {
      const f = req1('fn/arity', xs);
      if (f.t === 'fn') {
        const idx = f.params.indexOf('&');
        const variadic = idx >= 0;
        const min = variadic ? idx : f.params.length;
        return mkMap([['min', mkInt(min)], ['max', variadic ? NIL : mkInt(f.params.length)], ['variadic', mkBool(variadic)], ['builtin', FALSE]]);
      }
      if (f.t === 'builtin') {
        return mkMap([['min', mkInt(0)], ['max', NIL], ['variadic', TRUE], ['builtin', TRUE]]);
      }
      throw new ShimuError('fn/arity: type mismatch (expected fn, got ' + f.t + ')');
    });
    defB('to-str', '(to-str x) -> str', (xs) => { const v = req1('to-str', xs); return v.t === 'str' ? v : mkStrFromBytes(valToBytes(v, false)); });
    defB('repr', '(repr x) -> str', (xs) => mkStrFromBytes(valToBytes(req1('repr', xs), true)));
    defB('to-int', '(to-int x [radix]) -> int', (xs) => {
      if (xs.length < 1 || xs.length > 2) throw new ShimuError('to-int: expected 1..2 args, got ' + xs.length);
      if (xs.length === 2) {
        const sVal = reqT('to-int', xs[0], 'str');
        const radBi = reqT('to-int radix', xs[1], 'int').v;
        if (radBi < 2n || radBi > 36n) throw new ShimuError('to-int: radix must be between 2 and 36');
        const rad = Number(radBi);
        if (sVal.bytes) throw new ShimuError("to-int: cannot parse '" + sVal.v + "' in radix " + rad);
        let s = sVal.v.replace(/^[ \t\n\r]+|[ \t\n\r]+$/g, '');
        let neg = false;
        if (s.startsWith('-')) { neg = true; s = s.slice(1); }
        else if (s.startsWith('+')) { s = s.slice(1); }
        if (s.length === 0) throw new ShimuError("to-int: cannot parse '" + sVal.v + "' in radix " + rad);
        let acc = 0n;
        const base = BigInt(rad);
        const lim = neg ? (I64_MAX + 1n) : I64_MAX;
        for (let i = 0; i < s.length; i++) {
          const code = s.charCodeAt(i);
          const d = (code >= 48 && code <= 57) ? (code - 48)
                  : (code >= 97 && code <= 122) ? (code - 97 + 10)
                  : (code >= 65 && code <= 90) ? (code - 65 + 10) : -1;
          if (d < 0 || d >= rad) throw new ShimuError("to-int: cannot parse '" + sVal.v + "' in radix " + rad);
          acc = acc * base + BigInt(d);
          if (acc > lim) throw new ShimuError('to-int: integer overflow');
        }
        return mkInt(neg ? -acc : acc);
      }
      const v = xs[0];
      if (v.t === 'int') return v;
      if (v.t === 'bool') return mkInt(v.v ? 1n : 0n);
      if (v.t === 'str') {
        if (v.bytes) throw new ShimuError("to-int: cannot parse '" + v.v + "' as int");
        const s = v.v.replace(/^[ \t\n\r]+|[ \t\n\r]+$/g, '');
        if (/^[+-]?[0-9]+$/.test(s)) {
          const bi = BigInt(s);
          if (bi < I64_MIN || bi > I64_MAX) throw new ShimuError('to-int: integer overflow');
          return mkInt(bi);
        }
        throw new ShimuError("to-int: cannot parse '" + v.v + "' as int");
      }
      throw new ShimuError('to-int: unsupported type');
    });
    defB('str', '(str x ...) -> str', (xs) => {
      if (xs.every((x) => x.t === 'str' && !x.bytes)) {
        let tot = 0; for (const x of xs) tot += x.v.length;
        if (tot > 67108864) throw new ShimuError('str: result exceeds limit');
        chargeAlloc(tot); return mkStr(xs.map((x) => x.v).join(''));
      }
      const parts = []; let tot = 0;
      for (const x of xs) {
        const p = valToBytes(x, false);
        tot += p.length;
        if (tot > 67108864) throw new ShimuError('str: result exceeds limit');
        chargeAlloc(p.length);
        parts.push(p);
      }
      return mkStrFromBytes(concatU8(parts));
    });
    defB('println', '(println x ...) -> nil', (xs) => { emitOut(xs.map((x) => valToStr(x, false)).join(' ') + '\n'); return NIL; });
    defB('print', '(print x ...) -> nil', (xs) => { emitOut(xs.map((x) => valToStr(x, false)).join(' ')); return NIL; });
    defB('eprint', '(eprint x ...) -> nil', (xs) => { stderr.push(xs.map((x) => valToStr(x, false)).join(' ')); return NIL; });
    defB('eprintln', '(eprintln x ...) -> nil', (xs) => { stderr.push(xs.map((x) => valToStr(x, false)).join(' ') + '\n'); return NIL; });
    defB('io/write-stderr-bytes', '(io/write-stderr-bytes bytes) -> int', (xs) => {
      if (xs.length !== 1) throw new ShimuError('io/write-stderr-bytes: expected 1 arg, got ' + xs.length);
      const u8 = valListToU8('io/write-stderr-bytes', xs[0]);
      stderr.push(bytesToStr(u8));
      return mkInt(u8.length);
    });
    defB('assert', '(assert cond [msg]) -> true', (xs) => {
      if (!isTruthy(req1('assert', xs))) throw new ShimuError(xs[1] ? valToStr(xs[1], false) : 'assertion failed');
      return TRUE;
    });
    defB('error', '(error msg) -> throws', (xs) => { throw new ShimuError(valToStr(req1('error', xs), false)); });
    defB('gensym', '(gensym [prefix]) -> sym', (xs) => mkSym((xs[0] ? valToStr(xs[0], false) : '__g') + (++gensymCounter)));
    defB('parse', '(parse s) -> list of forms', (xs) => mkList(parseProgram(valStrBytes(reqT('parse', xs[0], 'str')))));
    defB('eval', '(eval form) -> val', (xs, env) => evalNode(req1('eval', xs), env));
    defB('apply', '(apply f args) -> val', (xs, env) => callFn(req1('apply', xs), reqT('apply', xs[1], 'list').v, env));
    defB('identity', '(identity x) -> x', (xs) => req1('identity', xs));

    // ---- Strings ------------------------------------------------------------
    defB('str/len', '(str/len s) -> int (byte len)', (xs) => mkInt(valStrBytes(reqT('str/len', xs[0], 'str')).length));
    defB('str/slice', '(str/slice s start [end]) -> str', (xs) => {
      const b = valStrBytes(reqT('str/slice', xs[0], 'str'));
      let s = Number(reqT('str/slice', xs[1], 'int').v);
      let e = xs[2] ? Number(reqT('str/slice', xs[2], 'int').v) : b.length;
      if (s < 0) s = Math.max(0, b.length + s);
      if (e < 0) e = Math.max(0, b.length + e);
      return mkStrFromBytes(b.subarray(Math.max(0, s), Math.min(b.length, e)));
    });
    defB('str/split', '(str/split s sep) -> list', (xs) => {
      const sv = reqT('str/split', xs[0], 'str'), sepv = reqT('str/split', xs[1], 'str');
      const sb = valStrBytes(sv), sepb = valStrBytes(sepv);
      if (sepb.length === 0) return mkList(Array.from(sb, (b) => mkStrFromBytes(new Uint8Array([b]))));
      if (!sv.bytes && !sepv.bytes) return mkList(sv.v.split(sepv.v).map(mkStr));
      const out = [];
      let pos = 0;
      while (true) {
        const hit = bytesIndexOf(sb, sepb, pos);
        if (hit < 0) { out.push(mkStrFromBytes(sb.subarray(pos))); break; }
        out.push(mkStrFromBytes(sb.subarray(pos, hit)));
        pos = hit + sepb.length;
      }
      return mkList(out);
    });
    defB('str/split-ws', '(str/split-ws s) -> list', (xs) => {
      const b = valStrBytes(reqT('str/split-ws', xs[0], 'str'));
      const out = [];
      let i = 0;
      const n = b.length;
      while (i < n) {
        while (i < n && isAsciiWs(b[i])) i++;
        if (i >= n) break;
        const st = i;
        while (i < n && !isAsciiWs(b[i])) i++;
        out.push(mkStrFromBytes(b.subarray(st, i)));
      }
      return mkList(out);
    });
    defB('str/join', '(str/join sep xs) -> str', (xs) => {
      const sepv = reqT('str/join', xs[0], 'str');
      const list = reqT('str/join', xs[1], 'list').v;
      const sepbLen = valStrBytes(sepv).length;
      let est = list.length > 1 ? sepbLen * (list.length - 1) : 0;
      for (let i = 0; i < list.length; i++) {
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
      }
      return mkStrFromBytes(concatU8(chunks));
    });
    defB('str/trim', '(str/trim s [chars]) -> str', (xs) => {
      const b = valStrBytes(reqT('str/trim', xs[0], 'str'));
      let lo = 0, hi = b.length;
      if (xs.length >= 2) {
        const cs = valStrBytes(reqT('str/trim', xs[1], 'str'));
        if (cs.length > 0) {
          const set = new Uint8Array(256);
          for (let i = 0; i < cs.length; i++) set[cs[i]] = 1;
          while (lo < hi && set[b[lo]]) lo++;
          while (hi > lo && set[b[hi - 1]]) hi--;
        }
      } else {
        while (lo < hi && isAsciiWs(b[lo])) lo++;
        while (hi > lo && isAsciiWs(b[hi - 1])) hi--;
      }
      return mkStrFromBytes(b.subarray(lo, hi));
    });
    defB('str/upper', '(str/upper s) -> str', (xs) => {
      const b = valStrBytes(reqT('str/upper', xs[0], 'str'));
      const out = new Uint8Array(b.length);
      for (let i = 0; i < b.length; i++) {
        const c = b[i];
        out[i] = (c >= 0x61 && c <= 0x7a) ? (c - 32) : c;
      }
      return mkStrFromBytes(out);
    });
    defB('str/lower', '(str/lower s) -> str', (xs) => {
      const b = valStrBytes(reqT('str/lower', xs[0], 'str'));
      const out = new Uint8Array(b.length);
      for (let i = 0; i < b.length; i++) {
        const c = b[i];
        out[i] = (c >= 0x41 && c <= 0x5a) ? (c + 32) : c;
      }
      return mkStrFromBytes(out);
    });
    defB('str/replace', '(str/replace s old new) -> str', (xs) => {
      const sv = reqT('str/replace', xs[0], 'str'), ov = reqT('str/replace', xs[1], 'str'), nv = reqT('str/replace', xs[2], 'str');
      const sb0 = valStrBytes(sv), ob0 = valStrBytes(ov), nb0 = valStrBytes(nv);
      if (ob0.length > 0 && nb0.length > ob0.length) {
        let count = 0, p0 = 0;
        while ((p0 = bytesIndexOf(sb0, ob0, p0)) >= 0) {
          count++; p0 += ob0.length;
          const est = sb0.length + count * (nb0.length - ob0.length);
          if (est > 67108864) throw new ShimuError('str/replace: result exceeds 64 MiB limit');
          if (est > maxAllocBytes) chargeAlloc(maxAllocBytes + 1);
        }
        chargeAlloc(sb0.length + count * (nb0.length - ob0.length));
      }
      if (!sv.bytes && !ov.bytes && !nv.bytes) {
        return ov.v === '' ? sv : mkStr(sv.v.split(ov.v).join(nv.v));
      }
      const sb = valStrBytes(sv), ob = valStrBytes(ov), nb = valStrBytes(nv);
      if (ob.length === 0) return sv;
      const chunks = [];
      let pos = 0;
      while (true) {
        const hit = bytesIndexOf(sb, ob, pos);
        if (hit < 0) { chunks.push(sb.subarray(pos)); break; }
        chunks.push(sb.subarray(pos, hit), nb);
        pos = hit + ob.length;
      }
      return mkStrFromBytes(concatU8(chunks));
    });
    defB('str/contains?', '(str/contains? s sub) -> bool', (xs) => {
      const sv = reqT('str/contains?', xs[0], 'str'), sub = reqT('str/contains?', xs[1], 'str');
      if (!sv.bytes && !sub.bytes) return mkBool(sv.v.includes(sub.v));
      return mkBool(bytesIndexOf(valStrBytes(sv), valStrBytes(sub), 0) >= 0);
    });
    defB('str/starts-with?', '(str/starts-with? s pre) -> bool', (xs) => {
      const sv = reqT('str/starts-with?', xs[0], 'str'), pre = reqT('str/starts-with?', xs[1], 'str');
      if (!sv.bytes && !pre.bytes) return mkBool(sv.v.startsWith(pre.v));
      const sb = valStrBytes(sv), pb = valStrBytes(pre);
      if (pb.length > sb.length) return FALSE;
      for (let i = 0; i < pb.length; i++) if (sb[i] !== pb[i]) return FALSE;
      return TRUE;
    });
    defB('str/ends-with?', '(str/ends-with? s suf) -> bool', (xs) => {
      const sv = reqT('str/ends-with?', xs[0], 'str'), suf = reqT('str/ends-with?', xs[1], 'str');
      if (!sv.bytes && !suf.bytes) return mkBool(sv.v.endsWith(suf.v));
      const sb = valStrBytes(sv), sf = valStrBytes(suf);
      if (sf.length > sb.length) return FALSE;
      const off = sb.length - sf.length;
      for (let i = 0; i < sf.length; i++) if (sb[off + i] !== sf[i]) return FALSE;
      return TRUE;
    });
    defB('str/index-of', '(str/index-of s sub [start]) -> int', (xs) => {
      const a = valStrBytes(reqT('str/index-of', xs[0], 'str'));
      const b = valStrBytes(reqT('str/index-of', xs[1], 'str'));
      let start = xs.length >= 3 ? Number(reqT('str/index-of', xs[2], 'int').v) : 0;
      if (start < 0) start = 0;
      if (start > a.length) return mkInt(-1);
      return mkInt(bytesIndexOf(a, b, start));
    });
    defB('str/repeat', '(str/repeat s n) -> str', (xs) => {
      const sv = reqT('str/repeat', xs[0], 'str');
      const nBi = reqT('str/repeat', xs[1], 'int').v;
      const bl = valStrBytes(sv).length;
      if (nBi > 0n && BigInt(bl) * nBi > 67108864n) throw new ShimuError('str/repeat: result exceeds limit');
      const n = Math.max(0, Number(nBi));
      chargeAlloc(bl * n);
      if (!sv.bytes) return mkStr(sv.v.repeat(n));
      const b = valStrBytes(sv);
      const out = new Uint8Array(b.length * n);
      for (let i = 0; i < n; i++) out.set(b, i * b.length);
      return mkStrFromBytes(out);
    });
    defB('str/chars', '(str/chars s) -> list of UTF-8 codepoint strs', (xs) => {
      const s = requireValidUtf8('str/chars', reqT('str/chars', xs[0], 'str'));
      return mkList(Array.from(s).map(mkStr));
    });
    defB('str/to-bytes', '(str/to-bytes s) -> list of byte ints', (xs) => u8ToVal(valStrBytes(reqT('str/to-bytes', xs[0], 'str'))));
    defB('str/from-bytes', '(str/from-bytes xs) -> str', (xs) => {
      const arr = reqT('str/from-bytes', xs[0], 'list').v;
      const out = new Uint8Array(arr.length);
      for (let i = 0; i < arr.length; i++) {
        const b = arr[i];
        if (b.t !== 'int' || b.v < 1n || b.v > 255n) {
          throw new ShimuError('str/from-bytes: byte value out of range (1..255)');
        }
        out[i] = Number(b.v);
      }
      return mkStrFromBytes(out);
    });
    defB('str/const-eq?', '(str/const-eq? a b) -> bool', (xs) => {
      const a = valStrBytes(reqT('str/const-eq?', xs[0], 'str'));
      const b = valStrBytes(reqT('str/const-eq?', xs[1], 'str'));
      let diff = a.length ^ b.length;
      const n = Math.min(a.length, b.length);
      for (let i = 0; i < n; i++) diff |= a[i] ^ b[i];
      return mkBool(diff === 0);
    });
    defB('bytes/const-eq?', '(bytes/const-eq? a b) -> bool', (xs) => {
      if (xs.length !== 2) throw new ShimuError('bytes/const-eq?: expected 2 args, got ' + xs.length);
      const a = valListToU8('bytes/const-eq?', xs[0]);
      const b = valListToU8('bytes/const-eq?', xs[1]);
      let diff = a.length ^ b.length;
      const n = Math.min(a.length, b.length);
      for (let i = 0; i < n; i++) diff |= a[i] ^ b[i];
      return mkBool(diff === 0);
    });
    defB('path/abs?', '(path/abs? p) -> bool', (xs) => {
      const s = reqT('path/abs?', xs[0], 'str').v;
      return mkBool(s.startsWith('/') || /^[A-Za-z]:[\/\\]/.test(s));
    });
    defB('path/abs', '(path/abs p) -> str', (xs) => {
      const s = reqT('path/abs', xs[0], 'str').v;
      if (/^[A-Za-z]:[\/\\]/.test(s)) {
        const drive = s.slice(0, 2);
        const parts = s.slice(2).replace(/\\/g, '/').split('/'), out = [];
        for (const seg of parts) {
          if (!seg || seg === '.') continue;
          if (seg === '..') { if (out.length > 0) out.pop(); }
          else out.push(seg);
        }
        return mkStr(drive + '/' + out.join('/'));
      }
      const raw = s.startsWith('/') ? s : ('/' + s);
      const parts = raw.split('/'), out = [];
      for (const seg of parts) {
        if (!seg || seg === '.') continue;
        if (seg === '..') { if (out.length > 0) out.pop(); }
        else out.push(seg);
      }
      return mkStr('/' + out.join('/'));
    });

    // ---- Lists & Maps -------------------------------------------------------
    defB('list', '(list x ...) -> list', (xs) => mkList(xs));
    function reqRecordKey(where, v) {
      if (!v || v.t !== 'str') throw new ShimuError(where + ': record field key must be str, got ' + (v ? v.t : 'none'));
      return requireValidUtf8(where, v);
    }
    defB('len', '(len x) -> int', (xs) => {
      const v = req1('len', xs);
      if (v.t === 'list') return mkInt(v.v.length);
      if (v.t === 'map') return mkInt(v.v.size);
      if (v.t === 'record') return mkInt(v.slots.length);
      if (v.t === 'str') return mkInt(valStrBytes(v).length);
      throw new ShimuError('len: expected list, map, record, or str');
    });
    defB('empty?', '(empty? x) -> bool', (xs) => {
      const v = req1('empty?', xs);
      if (v.t === 'list') return mkBool(v.v.length === 0);
      if (v.t === 'map') return mkBool(v.v.size === 0);
      if (v.t === 'record') return mkBool(v.slots.length === 0);
      if (v.t === 'str') return mkBool(valStrBytes(v).length === 0);
      throw new ShimuError('empty?: expected list, map, record, or str');
    });
    defB('first', '(first xs) -> val|nil', (xs) => { const a = reqT('first', xs[0], 'list').v; return a.length ? a[0] : NIL; });
    defB('rest', '(rest xs) -> list', (xs) => mkList(reqT('rest', xs[0], 'list').v.slice(1)));
    defB('nth', '(nth xs idx [default]) -> val', (xs) => {
      const a = reqT('nth', xs[0], 'list').v;
      let idx = Number(reqT('nth', xs[1], 'int').v);
      if (idx < 0) idx = a.length + idx;
      if (idx < 0 || idx >= a.length) {
        if (xs.length >= 3) return xs[2];
        throw new ShimuError('nth: index out of range');
      }
      return a[idx];
    });
    defB('push', '(push xs item ...) -> list', (xs) => {
      if (xs.length < 2) throw new ShimuError('push: expected at least 2 args');
      const lv = reqT('push', xs[0], 'list');
      const arr = lv.v;
      const oldLen = arr.length;
      for (let i = 1; i < xs.length; i++) arr.push(xs[i]);
      const nl = mkListOwn(arr);
      lv._a = null;
      lv._d = { kind: 0, next: nl, oldLen };
      return nl;
    });
    defB('concat', '(concat xs ...) -> list', (xs) => {
      let tot = 0; const arrs = xs.map((x) => { const a = reqT('concat', x, 'list').v; tot += a.length; return a; });
      if (tot > 4000000) throw new ShimuError('concat: result exceeds limit');
      chargeAlloc(tot * 16);
      const out = new Array(tot); let off = 0;
      for (const a of arrs) for (let i = 0; i < a.length; i++) out[off++] = a[i];
      return mkListOwn(out);
    });
    defB('range', '(range [start] end [step]) -> list', (xs) => {
      let s = 0n, e = 0n, step = 1n;
      if (xs.length === 1) e = reqT('range', xs[0], 'int').v;
      else { s = reqT('range', xs[0], 'int').v; e = reqT('range', xs[1], 'int').v; if (xs[2]) step = reqT('range', xs[2], 'int').v; }
      if (step === 0n) throw new ShimuError('range: step must not be 0');
      const cnt = (step > 0n && e > s) ? ((e - s + step - 1n) / step) : (step < 0n && s > e) ? ((s - e - step - 1n) / (-step)) : 0n;
      if (cnt > 1000000n) throw new ShimuError('range: length exceeds limit (1000000)');
      chargeAlloc(Number(cnt) * 16);
      const out = [];
      for (let i = s; step > 0n ? i < e : i > e; i += step) out.push(mkInt(i));
      return mkListOwn(out);
    });
    defB('list/last', '(list/last xs) -> val|nil', (xs) => { const a = reqT('list/last', xs[0], 'list').v; return a.length ? a[a.length - 1] : NIL; });
    defB('list/set', '(list/set xs idx val) -> list', (xs) => {
      if (xs.length !== 3) throw new ShimuError('list/set: expected 3 args');
      const lv = reqT('list/set', xs[0], 'list');
      const a = lv.v;
      let idx = Number(reqT('list/set', xs[1], 'int').v);
      if (idx < 0) idx += a.length;
      if (idx < 0 || idx >= a.length) throw new ShimuError('list/set: index out of bounds');
      const oldVal = a[idx];
      a[idx] = xs[2];
      const nl = mkListOwn(a);
      lv._a = null;
      lv._d = { kind: 1, next: nl, idx, oldVal };
      return nl;
    });
    defB('list/reverse', '(list/reverse xs) -> list', (xs) => mkList([...reqT('list/reverse', xs[0], 'list').v].reverse()));
    defB('list/slice', '(list/slice xs start [end]) -> list', (xs) => {
      const a = reqT('list/slice', xs[0], 'list').v;
      let s = Number(reqT('list/slice', xs[1], 'int').v);
      let e = xs[2] ? Number(reqT('list/slice', xs[2], 'int').v) : a.length;
      if (s < 0) s = Math.max(0, a.length + s);
      if (e < 0) e = Math.max(0, a.length + e);
      return mkList(a.slice(s, e));
    });
    defB('list/take', '(list/take xs n) -> list', (xs) => mkList(reqT('list/take', xs[0], 'list').v.slice(0, Math.max(0, Number(reqT('list/take', xs[1], 'int').v)))));
    defB('list/drop', '(list/drop xs n) -> list', (xs) => mkList(reqT('list/drop', xs[0], 'list').v.slice(Math.max(0, Number(reqT('list/drop', xs[1], 'int').v)))));
    defB('list/repeat', '(list/repeat n val) -> list', (xs) => {
      if (xs.length !== 2) throw new ShimuError('list/repeat: expected 2 args');
      const nBi = reqT('list/repeat', xs[0], 'int').v;
      if (nBi > 4000000n) throw new ShimuError('list/repeat: count exceeds limit');
      const n = Math.max(0, Number(nBi));
      chargeAlloc(n * 16);
      return mkListOwn(Array.from({ length: n }, () => xs[1]));
    });
    defB('list/map', '(list/map f xs) -> list', (xs, env) => mkList(reqT('list/map', xs[1], 'list').v.map((el) => callFn(xs[0], [el], env))));
    defB('list/filter', '(list/filter pred xs) -> list', (xs, env) => mkList(reqT('list/filter', xs[1], 'list').v.filter((el) => isTruthy(callFn(xs[0], [el], env)))));
    defB('list/reduce', '(list/reduce f init xs) -> val', (xs, env) => reqT('list/reduce', xs[2], 'list').v.reduce((acc, el) => callFn(xs[0], [acc, el], env), xs[1]));
    defB('list/flat-map', '(list/flat-map f xs) -> list', (xs, env) => {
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
    });
    defB('list/flatten', '(list/flatten xs) -> list', (xs) => {
      const src = reqT('list/flatten', xs[0], 'list').v;
      let tot = 0; for (const el of src) tot += (el.t === 'list' ? el.v.length : 1);
      if (tot > 4000000) throw new ShimuError('list/flatten: result exceeds limit');
      chargeAlloc(tot * 16);
      const out = new Array(tot); let off = 0;
      for (const el of src) { if (el.t === 'list') { for (const sub of el.v) out[off++] = sub; } else out[off++] = el; }
      return mkListOwn(out);
    });
    defB('list/sort', '(list/sort xs) -> list', (xs) => {
      const a = [...reqT('list/sort', xs[0], 'list').v];
      a.sort((x, y) => (x.t === 'str' && y.t === 'str') ? cmpStrBytes(x, y) : (x.v < y.v ? -1 : x.v > y.v ? 1 : 0));
      return mkList(a);
    });
    defB('list/sort-by', '(list/sort-by key-fn xs) -> list', (xs, env) => {
      const pairs = reqT('list/sort-by', xs[1], 'list').v.map((el, i) => [callFn(xs[0], [el], env), i, el]);
      pairs.sort((a, b) => {
        const d = (a[0].t === 'str' && b[0].t === 'str') ? cmpStrBytes(a[0], b[0]) : (a[0].v < b[0].v ? -1 : a[0].v > b[0].v ? 1 : 0);
        return d !== 0 ? d : (a[1] - b[1]);
      });
      return mkList(pairs.map((p) => p[2]));
    });
    defB('list/contains?', '(list/contains? xs item) -> bool', (xs) => mkBool(reqT('list/contains?', xs[0], 'list').v.some((el) => deepEq(el, xs[1]))));
    defB('list/unique', '(list/unique xs) -> list', (xs) => {
      const seenS = new Set(), seenC = [], out = [];
      for (const el of reqT('list/unique', xs[0], 'list').v) {
        const sk = valScalarKey(el);
        if (sk !== null) {
          if (!seenS.has(sk)) { seenS.add(sk); out.push(el); }
        } else {
          chargeStep(Math.max(1, seenC.length >> 3));
          if (!seenC.some((x) => deepEq(x, el))) { seenC.push(el); out.push(el); }
        }
      }
      return mkListOwn(out);
    });
    defB('list/sum', '(list/sum xs) -> int', (xs) => mkInt(reqT('list/sum', xs[0], 'list').v.reduce((a, x) => a + reqT('list/sum', x, 'int').v, 0n)));
    defB('list/zip', '(list/zip xs ys) -> list', (xs) => {
      const a = reqT('list/zip', xs[0], 'list').v, b = reqT('list/zip', xs[1], 'list').v;
      const n = Math.min(a.length, b.length), out = [];
      for (let i = 0; i < n; i++) out.push(mkList([a[i], b[i]]));
      return mkList(out);
    });
    defB('list/enumerate', '(list/enumerate xs) -> list', (xs) => mkList(reqT('list/enumerate', xs[0], 'list').v.map((el, i) => mkList([mkInt(i), el]))));

    defB('map', '(map k v ...) -> map', (xs) => {
      if (xs.length % 2 !== 0) throw new ShimuError('map: even number of arguments required');
      chargeAlloc((xs.length >> 1) * 32 + 32);
      const m = mkMap();
      for (let i = 0; i < xs.length; i += 2) m.v.set(valToMapKey(xs[i]), xs[i + 1]);
      return m;
    });
    defB('get', '(get m key [default]) -> val', (xs) => {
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
      const mv = reqT('assoc', xs[0], 'map');
      const base = mv.v;
      const undo = [];
      for (let i = 1; i < xs.length; i += 2) {
        const k = valToMapKey(xs[i]);
        undo.push([k, base.has(k), base.get(k)]);
        base.set(k, xs[i + 1]);
      }
      const nm = new MapVal(base);
      mv._m = null;
      mv._d = { next: nm, undo };
      return nm;
    });
    defB('dissoc', '(dissoc m k ...) -> map', (xs) => {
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
    });
    defB('map/merge', '(map/merge m1 m2 ...) -> map', (xs) => {
      const m = mkMap();
      for (const arg of xs) {
        const am = reqT('map/merge', arg, 'map').v;
        chargeAlloc(am.size * 32);
        for (const [k, v] of am) m.v.set(k, v);
      }
      return m;
    });

    // ---- Codecs, Crypto & Formats -------------------------------------------
    defB('json/parse', '(json/parse s) -> val', (xs) => {
      const s = requireValidUtf8('json/parse', reqT('json/parse', xs[0], 'str'));
      validateJsonStrings(s);
      try { return jsToVal(JSON.parse(s)); }
      catch (e) { if (e instanceof FuelError) throw e; throw new ShimuError('json/parse: ' + e.message); }
    });
    defB('json/encode', '(json/encode v) -> str', (xs) => mkStrFromBytes(valToJsonBytes(req1('json/encode', xs))));
    defB('hex/encode', '(hex/encode s) -> str', (xs) => mkStr(bytesToHex(valStrBytes(reqT('hex/encode', xs[0], 'str')))));
    defB('hex/decode', '(hex/decode h) -> str', (xs) => mkStrNoNul('hex/decode', hexToBytes(reqT('hex/decode', xs[0], 'str').v), 'hex/decode-bytes'));
    defB('hex/encode-bytes', '(hex/encode-bytes bs) -> str', (xs) => mkStr(bytesToHex(valToU8('hex/encode-bytes', xs[0]))));
    defB('hex/decode-bytes', '(hex/decode-bytes h) -> list', (xs) => u8ToVal(hexToBytes(reqT('hex/decode-bytes', xs[0], 'str').v)));
    defB('b64/encode', '(b64/encode s) -> str', (xs) => { reqCap('base64', 'b64/encode'); return mkStr(b64EncodeBytes(valStrBytes(reqT('b64/encode', xs[0], 'str')), false)); });
    defB('b64/decode', '(b64/decode s) -> str', (xs) => { reqCap('base64', 'b64/decode'); return mkStrNoNul('b64/decode', b64DecodeBytes(reqT('b64/decode', xs[0], 'str').v), 'b64/decode-bytes'); });
    defB('b64/encode-bytes', '(b64/encode-bytes bs) -> str', (xs) => { reqCap('base64', 'b64/encode-bytes'); return mkStr(b64EncodeBytes(valToU8('b64/encode-bytes', xs[0]), false)); });
    defB('b64/decode-bytes', '(b64/decode-bytes s) -> list', (xs) => { reqCap('base64', 'b64/decode-bytes'); return u8ToVal(b64DecodeBytes(reqT('b64/decode-bytes', xs[0], 'str').v)); });
    defB('b64/url-encode', '(b64/url-encode s) -> str', (xs) => { reqCap('base64', 'b64/url-encode'); return mkStr(b64EncodeBytes(valStrBytes(reqT('b64/url-encode', xs[0], 'str')), true)); });
    defB('b64/url-encode-bytes', '(b64/url-encode-bytes bs) -> str', (xs) => { reqCap('base64', 'b64/url-encode-bytes'); return mkStr(b64EncodeBytes(valToU8('b64/url-encode-bytes', xs[0]), true)); });
    defB('b64/url-decode', '(b64/url-decode s) -> str', (xs) => { reqCap('base64', 'b64/url-decode'); return mkStrNoNul('b64/url-decode', b64DecodeBytes(reqT('b64/url-decode', xs[0], 'str').v), 'b64/url-decode-bytes'); });
    defB('b64/url-decode-bytes', '(b64/url-decode-bytes s) -> list', (xs) => { reqCap('base64', 'b64/url-decode-bytes'); return u8ToVal(b64DecodeBytes(reqT('b64/url-decode-bytes', xs[0], 'str').v)); });
    defB('jwt/decode', '(jwt/decode token) -> {header,payload,signature}', (xs) => {
      if (xs.length !== 1) throw new ShimuError('jwt/decode: expected 1 arg, got ' + xs.length);
      const tok = reqT('jwt/decode', xs[0], 'str');
      if (tok.bytes) throw new ShimuError('jwt/decode: invalid base64url segment');
      const parts = tok.v.split('.');
      if (parts.length !== 3) throw new ShimuError('jwt/decode: expected 3 dot-separated segments');
      if (!parts[0] || !parts[1]) throw new ShimuError('jwt/decode: empty header or payload segment');
      if (!/^[A-Za-z0-9_-]+$/.test(parts[0]) || parts[0].length % 4 === 1) throw new ShimuError('jwt/decode: invalid header base64url');
      if (!/^[A-Za-z0-9_-]+$/.test(parts[1]) || parts[1].length % 4 === 1) throw new ShimuError('jwt/decode: invalid payload base64url');
      if (!/^[A-Za-z0-9_-]*$/.test(parts[2])) throw new ShimuError('jwt/decode: invalid signature base64url');
      let hStr, pStr, hv, pv;
      try {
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
      }
      if (pv.t !== 'map') throw new ShimuError('jwt/decode: payload must be JSON object');
      return mkMap([
        ['header', hv],
        ['payload', pv],
        ['signature', mkStr(parts[2])]
      ]);
    });

    defB('hash/sha256', '(hash/sha256 s) -> hex', (xs) => { reqCap('crypto-hash', 'hash/sha256'); return mkStr(bytesToHex(sha256Bytes(valStrBytes(reqT('hash/sha256', xs[0], 'str'))))); });
    defB('hash/sha256-bytes', '(hash/sha256-bytes bs) -> hex', (xs) => { reqCap('crypto-hash', 'hash/sha256-bytes'); return mkStr(bytesToHex(sha256Bytes(valToU8('hash/sha256-bytes', xs[0])))); });
    defB('hash/sha1', '(hash/sha1 s) -> hex', (xs) => { reqCap('crypto-hash', 'hash/sha1'); return mkStr(bytesToHex(sha1Bytes(valStrBytes(reqT('hash/sha1', xs[0], 'str'))))); });
    defB('hash/sha512', '(hash/sha512 s) -> hex', (xs) => { reqCap('crypto-hash', 'hash/sha512'); return mkStr(bytesToHex(sha512Bytes(valStrBytes(reqT('hash/sha512', xs[0], 'str'))))); });
    defB('hash/hmac-sha256', '(hash/hmac-sha256 key msg) -> hex', (xs) => { reqCap('crypto-hash', 'hash/hmac-sha256'); return mkStr(bytesToHex(hmacBytes(sha256Bytes, 64, valStrBytes(reqT('hash/hmac-sha256', xs[0], 'str')), valStrBytes(reqT('hash/hmac-sha256', xs[1], 'str'))))); });
    defB('hash/hmac-sha512', '(hash/hmac-sha512 key msg) -> hex', (xs) => {
      if (xs.length !== 2) throw new ShimuError('hash/hmac-sha512: expected 2 args, got ' + xs.length);
      reqCap('crypto-hash', 'hash/hmac-sha512');
      return mkStr(bytesToHex(hmacBytes(sha512Bytes, 128, valStrBytes(reqT('hash/hmac-sha512', xs[0], 'str')), valStrBytes(reqT('hash/hmac-sha512', xs[1], 'str')))));
    });
    defB('crypto/pbkdf2-sha256', '(crypto/pbkdf2-sha256 pass salt iters len) -> byte list', (xs) => {
      if (xs.length !== 4) throw new ShimuError('crypto/pbkdf2-sha256: expected 4 args, got ' + xs.length);
      reqCap('crypto-hash', 'crypto/pbkdf2-sha256');
      const iters = Number(reqT('crypto/pbkdf2-sha256', xs[2], 'int').v);
      const dkLen = Number(reqT('crypto/pbkdf2-sha256', xs[3], 'int').v);
      if (iters < 1 || iters > 1000000) throw new ShimuError('crypto/pbkdf2-sha256: iterations must be 1..1000000');
      if (dkLen < 0 || dkLen > 8160) throw new ShimuError('crypto/pbkdf2-sha256: length must be 0..8160');
      const pass = xs[0].t === 'str' ? valStrBytes(xs[0]) : valListToU8('crypto/pbkdf2-sha256', xs[0]);
      const salt = xs[1].t === 'str' ? valStrBytes(xs[1]) : valListToU8('crypto/pbkdf2-sha256', xs[1]);
      if (dkLen === 0) return mkList([]);
      const dk = new Uint8Array(dkLen);
      const sb = new Uint8Array(salt.length + 4);
      sb.set(salt, 0);
      let written = 0, blk = 1;
      while (written < dkLen) {
        chargeStep(10 + (salt.length >> 7));
        chargeAlloc(salt.length + 64);
        sb[salt.length] = (blk >>> 24) & 255;
        sb[salt.length + 1] = (blk >>> 16) & 255;
        sb[salt.length + 2] = (blk >>> 8) & 255;
        sb[salt.length + 3] = blk & 255;
        let u = hmacBytes(sha256Bytes, 64, pass, sb);
        const t = new Uint8Array(u);
        for (let c = 1; c < iters; c++) {
          chargeStep(10);
          u = hmacBytes(sha256Bytes, 64, pass, u);
          for (let k = 0; k < 32; k++) t[k] ^= u[k];
        }
        const take = Math.min(32, dkLen - written);
        dk.set(t.subarray(0, take), written);
        written += take;
        blk++;
      }
      return u8ToVal(dk);
    });
    defB('hash/crc32', '(hash/crc32 s) -> hex', (xs) => { const b = valStrBytes(reqT('hash/crc32', xs[0], 'str')); chargeStep(Math.max(1, b.length >> 7)); return mkStr(crc32Bytes(b).toString(16).padStart(8, '0')); });
    defB('crypto/random-bytes', '(crypto/random-bytes n) -> byte list', (xs) => u8ToVal(edRandomBytes(Math.max(0, Math.min(65536, Number(reqT('crypto/random-bytes', xs[0], 'int').v))))));
    defB('crypto/ed25519-keypair', '(crypto/ed25519-keypair [seed]) -> {seed,public}', (xs) => {
      const kp = edKeypair(xs[0] ? valToU8('crypto/ed25519-keypair', xs[0]) : null);
      return mkMap([['seed', u8ToVal(kp.seed)], ['public', u8ToVal(kp.pub)]]);
    });
    defB('crypto/ed25519-sign', '(crypto/ed25519-sign seed msg) -> 64B list', (xs) => u8ToVal(edSign(valToU8('crypto/ed25519-sign', xs[0]), valToU8('crypto/ed25519-sign', xs[1]))));
    defB('crypto/ed25519-verify?', '(crypto/ed25519-verify? pub msg sig) -> bool', (xs) => mkBool(edVerify(valToU8('crypto/ed25519-verify?', xs[0]), valToU8('crypto/ed25519-verify?', xs[1]), valToU8('crypto/ed25519-verify?', xs[2]))));

    // ---- Hiccup XML / SVG & Browser DOM Output ------------------------------
    function emitXmlNode(v, depth = 0) {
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
    });

    // ---- Sandboxed Virtual Filesystem (Browser Drag-and-Drop / Node) --------
    function vfsReadU8(p) {
      const raw = vfs.get(p);
      return raw instanceof Uint8Array ? raw : strToBytes(String(raw));
    }
    function stripNulU8(u8) {
      let hasNul = false;
      for (let i = 0; i < u8.length; i++) if (u8[i] === 0) { hasNul = true; break; }
      if (!hasNul) return u8;
      const out = [];
      for (let i = 0; i < u8.length; i++) if (u8[i] !== 0) out.push(u8[i]);
      return new Uint8Array(out);
    }
    defB('fs/read', '(fs/read path) -> str [cap: fs-read]', (xs) => {
      const p = reqT('fs/read', xs[0], 'str').v;
      reqCap('fs-read', 'fs/read', p);
      if (!vfs.has(p)) throw new ShimuError('fs/read: file not found in sandbox: ' + p);
      return mkStrFromBytes(stripNulU8(vfsReadU8(p)));
    });
    defB('fs/read-bytes', '(fs/read-bytes path [offset [max-len]]) -> byte list [cap: fs-read]', (xs) => {
      if (xs.length < 1 || xs.length > 3) throw new ShimuError('fs/read-bytes: expected 1..3 args, got ' + xs.length);
      const p = reqT('fs/read-bytes', xs[0], 'str').v;
      let off = 0, maxLen = -1;
      if (xs.length >= 2) {
        const oi = reqT('fs/read-bytes offset', xs[1], 'int').v;
        if (oi < 0n) throw new ShimuError('fs/read-bytes: offset must be >= 0');
        off = oi > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(oi);
      }
      if (xs.length === 3) {
        const ml = reqT('fs/read-bytes max-len', xs[2], 'int').v;
        if (ml < 0n) throw new ShimuError('fs/read-bytes: max-len must be >= 0');
        maxLen = ml > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(ml);
      }
      reqCap('fs-read', 'fs/read-bytes', p);
      if (!vfs.has(p)) throw new ShimuError('fs/read-bytes: file not found in sandbox: ' + p);
      const raw = vfsReadU8(p);
      if (maxLen === 0 || off >= raw.length) return mkList([]);
      const end = maxLen < 0 ? raw.length : Math.min(raw.length, off + maxLen);
      return u8ToVal(off === 0 && end === raw.length ? raw : raw.subarray(off, end));
    });
    defB('fs/write', '(fs/write path content) -> true [cap: fs-write]', (xs) => {
      const p = reqT('fs/write', xs[0], 'str').v;
      reqCap('fs-write', 'fs/write', p);
      vfs.set(p, new Uint8Array(valStrBytes(reqT('fs/write', xs[1], 'str'))));
      if (opts.onVfsChange) opts.onVfsChange();
      return TRUE;
    });
    defB('fs/write-bytes', '(fs/write-bytes path bytes) -> true [cap: fs-write]', (xs) => {
      const p = reqT('fs/write-bytes', xs[0], 'str').v;
      reqCap('fs-write', 'fs/write-bytes', p);
      vfs.set(p, valToU8('fs/write-bytes', xs[1]));
      if (opts.onVfsChange) opts.onVfsChange();
      return TRUE;
    });
    function vfsValidateMode(name, modeVal) {
      if (modeVal.t === 'int') {
        if (modeVal.v < 0n || modeVal.v > 4095n) throw new ShimuError(name + ': mode out of range (0..4095)');
      } else if (modeVal.t === 'str') {
        const ms = modeVal.v;
        if (ms.length === 0 || ms.length > 5 || !/^[0-7]+$/.test(ms)) throw new ShimuError(name + ": invalid octal mode '" + ms + "'");
        if (parseInt(ms, 8) > 4095) throw new ShimuError(name + ': mode out of range (0..4095)');
      } else {
        throw new ShimuError(name + ': expected int or octal str mode');
      }
    }
    defB('fs/write-atomic', '(fs/write-atomic path content [mode]) -> true [cap: fs-write]', (xs) => {
      if (xs.length < 2 || xs.length > 3) throw new ShimuError('fs/write-atomic: expected 2..3 args, got ' + xs.length);
      const p = reqT('fs/write-atomic', xs[0], 'str').v;
      reqCap('fs-write', 'fs/write-atomic', p);
      const content = reqT('fs/write-atomic', xs[1], 'str');
      if (xs.length === 3 && xs[2].t !== 'nil') vfsValidateMode('fs/write-atomic', xs[2]);
      if (!p) throw new ShimuError("fs/write-atomic: invalid target ''");
      vfs.set(p, new Uint8Array(valStrBytes(content)));
      if (opts.onVfsChange) opts.onVfsChange();
      return TRUE;
    });
    defB('fs/write-bytes-atomic', '(fs/write-bytes-atomic path bytes [mode]) -> true [cap: fs-write]', (xs) => {
      if (xs.length < 2 || xs.length > 3) throw new ShimuError('fs/write-bytes-atomic: expected 2..3 args, got ' + xs.length);
      const p = reqT('fs/write-bytes-atomic', xs[0], 'str').v;
      reqCap('fs-write', 'fs/write-bytes-atomic', p);
      const data = valListToU8('fs/write-bytes-atomic', xs[1]);
      if (xs.length === 3 && xs[2].t !== 'nil') vfsValidateMode('fs/write-bytes-atomic', xs[2]);
      if (!p) throw new ShimuError("fs/write-bytes-atomic: invalid target ''");
      vfs.set(p, data);
      if (opts.onVfsChange) opts.onVfsChange();
      return TRUE;
    });
    defB('fs/list', '(fs/list [dir]) -> list [cap: fs-read]', (xs) => {
      reqCap('fs-read', 'fs/list', xs[0] ? valToStr(xs[0], false) : '.');
      return mkList(Array.from(vfs.keys()).sort().map(mkStr));
    });
    defB('fs/exists?', '(fs/exists? path) -> bool [cap: fs-read]', (xs) => {
      const p = reqT('fs/exists?', xs[0], 'str').v;
      reqCap('fs-read', 'fs/exists?', p);
      return mkBool(vfs.has(p));
    });

    // ---- System Introspection -----------------------------------------------
    const scriptStack = opts.scriptPath ? [pathNorm(opts.scriptPath)] : [];
    let loadDepth = 0;
    const modCache = new Map();
    const importingSet = new Set();
    function pathDirname(p) {
      let s = p;
      if (/^[A-Za-z]:[\/\\]/.test(s)) {
        s = s.replace(/\\/g, '/');
        while (s.length > 3 && s.endsWith('/')) s = s.slice(0, -1);
        if (s.length <= 3) return s.slice(0, 2) + '/';
        const idx = s.lastIndexOf('/');
        return idx <= 2 ? (s.slice(0, 2) + '/') : s.slice(0, idx);
      }
      while (s.length > 1 && s.endsWith('/')) s = s.slice(0, -1);
      if (!s) return '.';
      if (s === '/') return '/';
      const idx = s.lastIndexOf('/');
      if (idx < 0) return '.';
      return idx === 0 ? '/' : s.slice(0, idx);
    }
    function pathNorm(p) {
      if (/^[A-Za-z]:[\/\\]/.test(p)) {
        const drive = p.slice(0, 2);
        const parts = p.slice(2).replace(/\\/g, '/').split('/');
        const stack = [];
        for (const seg of parts) {
          if (!seg || seg === '.') continue;
          if (seg === '..') { if (stack.length) stack.pop(); }
          else stack.push(seg);
        }
        return drive + '/' + stack.join('/');
      }
      const abs = p.startsWith('/');
      const parts = p.split('/');
      const stack = [];
      for (const seg of parts) {
        if (!seg || seg === '.') continue;
        if (seg === '..') {
          if (stack.length && stack[stack.length - 1] !== '..') stack.pop();
          else if (!abs) stack.push('..');
        } else {
          stack.push(seg);
        }
      }
      return (abs ? '/' : '') + stack.join('/') || (abs ? '/' : '.');
    }
    const sysHome = opts.home ? pathNorm(opts.home) : '/';
    defB('sys/runtime', '(sys/runtime) -> "js"', () => mkStr(opts.runtimeName || 'js'));
    defB('sys/args', '(sys/args) -> list', () => mkList(args));
    defB('sys/script-path', '(sys/script-path) -> str|nil', () => scriptStack.length ? mkStr(scriptStack[scriptStack.length - 1]) : NIL);
    defB('sys/script-dir', '(sys/script-dir) -> str|nil', () => scriptStack.length ? mkStr(pathDirname(scriptStack[scriptStack.length - 1])) : NIL);
    defB('sys/main?', '(sys/main?) -> bool', () => mkBool(loadDepth === 0));
    defB('sys/home', '(sys/home) -> str', () => mkStr(sysHome));
    defB('import', '(import path [prefix]) -> map [cap: fs-read]', (xs, env) => {
      if (xs.length < 1 || xs.length > 2) throw new ShimuError('import: expected 1..2 args, got ' + xs.length);
      const raw = reqT('import', xs[0], 'str').v;
      const hasPfx = xs.length === 2;
      let pfx = hasPfx ? reqT('import prefix', xs[1], 'str').v : '';
      while (pfx.endsWith('/')) pfx = pfx.slice(0, -1);
      reqCap('fs-read', 'import', raw);
      if (!raw) throw new ShimuError("import: cannot read ''");
      let resolved;
      const isAbs = raw.startsWith('/') || /^[A-Za-z]:[\/\\]/.test(raw);
      const isRel = raw === '.' || raw === '..' || raw.startsWith('./') || raw.startsWith('../');
      if (isAbs) {
        resolved = raw;
      } else if (isRel) {
        if (scriptStack.length > 0) {
          const d = pathDirname(scriptStack[scriptStack.length - 1]);
          resolved = d.endsWith('/') ? d + raw : (d === '.' ? raw : d + '/' + raw);
        } else {
          resolved = raw;
        }
      } else {
        resolved = sysHome.endsWith('/') ? sysHome + raw : sysHome + '/' + raw;
      }
      const norm = pathNorm(resolved);
      if (!vfs.has(resolved) && vfs.has(norm)) resolved = norm;
      if (!vfs.has(resolved)) throw new ShimuError("import: cannot read '" + raw + "' (looked in '" + norm + "')");
      function bindPrefix(mod) {
        if (!hasPfx) return;
        for (const [k, v] of mod.v.entries()) {
          const ks = bytesToStr(rawKeyToBytes(k));
          const nm = !pfx ? ks : (ks.startsWith(pfx + '/') ? ks : pfx + '/' + ks);
          env.map.set(nm, v);
        }
      }
      if (modCache.has(resolved)) {
        const cached = modCache.get(resolved);
        bindPrefix(cached);
        return cached;
      }
      if (importingSet.has(resolved)) throw new ShimuError("import: circular dependency detected: '" + resolved + "'");
      importingSet.add(resolved);
      scriptStack.push(resolved);
      loadDepth++;
      const menv = makeEnv(rootEnv);
      try {
        const forms = parseProgram(stripNulU8(vfsReadU8(resolved)), resolved);
        for (const f of forms) evalTopLevel(f, menv);
      } catch (err) {
        if (err instanceof CtrlSignal) throw strayCtrlErr(err);
        throw err;
      } finally {
        loadDepth--;
        scriptStack.pop();
        importingSet.delete(resolved);
      }
      const keys = Array.from(menv.map.keys()).filter((k) => !k.startsWith('_') && !k.startsWith('\0')).sort();
      const mod = mkMap(keys.map((k) => [k, menv.map.get(k)]));
      modCache.set(resolved, mod);
      bindPrefix(mod);
      return mod;
    });
    defB('sys/now-ms', '(sys/now-ms) -> int', () => mkInt(Date.now()));
    defB('sys/caps', '(sys/caps) -> map', () => mkMap([
      ['core', mkStr('builtin-js')],
      ['fs-read', mkStr(capAllowed('fs-read') ? 'sandbox-vfs' : 'denied')],
      ['fs-write', mkStr(capAllowed('fs-write') ? 'sandbox-vfs' : 'denied')],
      ['crypto-hash', mkStr(capAllowed('crypto-hash') ? 'builtin-js' : 'denied')],
      ['base64', mkStr(capAllowed('base64') ? 'builtin-js' : 'denied')],
      ['wasm', mkStr(typeof WebAssembly !== 'undefined' ? 'builtin-wasi' : 'none')],
      ['dom', mkStr(typeof document !== 'undefined' ? 'browser' : 'none')]
    ]));

    // ---- Native Browser / JS WASI Preview 1 Executor (runs shimu-cc --target wasm32) ----
    defB('wasi/run-bytes', '(wasi/run-bytes bytes [stdin-str]) -> {code:int,out:str,err:str}', (xs) => {
      reqCap('wasm', 'wasi/run-bytes', '');
      if (typeof WebAssembly === 'undefined') throw new ShimuError('wasi/run-bytes: WebAssembly unavailable');
      const raw = valToU8('wasi/run-bytes', xs[0]);
      const inBytes = xs[1] && xs[1].t === 'str' ? valStrBytes(xs[1]) : new Uint8Array(0);
      let inOff = 0, exitCode = 0, mem = null;
      const outChunks = [], errChunks = [];
      const EXIT_SENTINEL = {};
      const imports = {
        wasi_snapshot_preview1: {
          fd_write: (fd, iovs, iovsLen, nwritten) => {
            const dv = new DataView(mem.buffer);
            const u8 = new Uint8Array(mem.buffer);
            let total = 0;
            for (let i = 0; i < iovsLen; i++) {
              const ptr = dv.getUint32(iovs + i * 8, true);
              const len = dv.getUint32(iovs + i * 8 + 4, true);
              const slice = u8.slice(ptr, ptr + len);
              if (fd === 1) outChunks.push(slice);
              else if (fd === 2) errChunks.push(slice);
              total += len;
            }
            dv.setUint32(nwritten, total, true);
            return 0;
          },
          fd_read: (fd, iovs, iovsLen, nread) => {
            const dv = new DataView(mem.buffer);
            const u8 = new Uint8Array(mem.buffer);
            let total = 0;
            if (fd === 0) {
              for (let i = 0; i < iovsLen && inOff < inBytes.length; i++) {
                const ptr = dv.getUint32(iovs + i * 8, true);
                const len = dv.getUint32(iovs + i * 8 + 4, true);
                const take = Math.min(len, inBytes.length - inOff);
                u8.set(inBytes.subarray(inOff, inOff + take), ptr);
                inOff += take;
                total += take;
              }
            }
            dv.setUint32(nread, total, true);
            return 0;
          },
          proc_exit: (code) => { exitCode = code | 0; throw EXIT_SENTINEL; }
        }
      };
      let inst;
      try { inst = new WebAssembly.Instance(new WebAssembly.Module(raw), imports); } catch (e) { throw new ShimuError('wasi/run-bytes: ' + (e.message || String(e))); }
      mem = inst.exports.memory;
      if (mem && mem.buffer) chargeAlloc(mem.buffer.byteLength);
      try { inst.exports._start(); } catch (e) { if (e !== EXIT_SENTINEL) throw (e instanceof ShimuError ? e : new ShimuError('wasi/run-bytes: ' + (e.message || String(e)))); }
      const joinU8 = (arr) => {
        let tot = 0;
        for (const c of arr) tot += c.length;
        const res = new Uint8Array(tot);
        let o = 0;
        for (const c of arr) { res.set(c, o); o += c.length; }
        return bytesToStr(res);
      };
      return mkMap([['code', mkInt(exitCode)], ['out', mkStr(joinU8(outChunks))], ['err', mkStr(joinU8(errChunks))]]);
    });

    // ---- Generic Interactive WebAssembly Module Pool (wasm/*) ----
    const wasmInsts = new Map();
    let wasmNextId = 1;
    defB('wasm/load', '(wasm/load bytes) -> {id,exports}', (xs) => {
      reqCap('wasm', 'wasm/load', '');
      if (typeof WebAssembly === 'undefined') throw new ShimuError('wasm/load: WebAssembly unavailable');
      const raw = valToU8('wasm/load', xs[0]);
      let mem = null;
      const outChunks = [];
      const imports = {
        wasi_snapshot_preview1: {
          fd_write: (fd, iovs, iovsLen, nwritten) => {
            const dv = new DataView(mem.buffer), u8 = new Uint8Array(mem.buffer);
            let tot = 0;
            for (let i = 0; i < iovsLen; i++) {
              const p = dv.getUint32(iovs + i * 8, true), l = dv.getUint32(iovs + i * 8 + 4, true);
              if (fd === 1) outChunks.push(u8.slice(p, p + l));
              tot += l;
            }
            dv.setUint32(nwritten, tot, true); return 0;
          },
          fd_read: (_fd, _iovs, _len, nread) => { new DataView(mem.buffer).setUint32(nread, 0, true); return 0; },
          proc_exit: () => {}
        }
      };
      let inst;
      try { inst = new WebAssembly.Instance(new WebAssembly.Module(raw), imports); } catch (e) { throw new ShimuError('wasm/load: ' + (e.message || String(e))); }
      mem = inst.exports.memory || null;
      if (mem && mem.buffer) chargeAlloc(mem.buffer.byteLength);
      const id = wasmNextId++;
      wasmInsts.set(id, { inst, mem, outChunks });
      return mkMap([['id', mkInt(id)], ['exports', mkList(Object.keys(inst.exports).map(mkStr))]]);
    });
    defB('wasm/call', '(wasm/call inst fn-name args...) -> int|nil', (xs) => {
      reqCap('wasm', 'wasm/call', '');
      const idv = reqT('wasm/call', xs[0], 'map').v.get('id');
      const rec = idv && wasmInsts.get(Number(idv.v));
      if (!rec) throw new ShimuError('wasm/call: invalid wasm handle');
      const fnName = reqT('wasm/call', xs[1], 'str').v;
      const fn = rec.inst.exports[fnName];
      if (typeof fn !== 'function') throw new ShimuError('wasm/call: missing export: ' + fnName);
      const callArgs = xs.slice(2).map((a) => (a.t === 'int' ? Number(a.v) : 0));
      let rv;
      try { rv = fn(...callArgs); } catch (e) { if (e instanceof ShimuError) throw e; throw new ShimuError('wasm/call: ' + (e.message || String(e))); }
      if (rv === undefined) return NIL;
      return typeof rv === 'bigint' ? mkInt(rv) : mkInt(Math.trunc(rv));
    });
    defB('wasm/mem-read', '(wasm/mem-read inst offset len) -> byte-list', (xs) => {
      const idv = reqT('wasm/mem-read', xs[0], 'map').v.get('id');
      const rec = idv && wasmInsts.get(Number(idv.v));
      if (!rec || !rec.mem) throw new ShimuError('wasm/mem-read: invalid wasm handle or no exported memory');
      reqCap('wasm', 'wasm/mem-read', '');
      const off = gi('wasm/mem-read', xs[1]), n = gi('wasm/mem-read', xs[2]);
      if (off < 0 || n < 0 || off + n > rec.mem.buffer.byteLength) throw new ShimuError('wasm/mem-read: out of bounds');
      chargeAlloc(n * 16);
      const u8 = new Uint8Array(rec.mem.buffer, off, n);
      const out = new Array(n);
      for (let i = 0; i < n; i++) out[i] = mkInt(u8[i]);
      return mkList(out);
    });
    defB('wasm/mem-write', '(wasm/mem-write inst offset bytes) -> int', (xs) => {
      const idv = reqT('wasm/mem-write', xs[0], 'map').v.get('id');
      const rec = idv && wasmInsts.get(Number(idv.v));
      if (!rec || !rec.mem) throw new ShimuError('wasm/mem-write: invalid wasm handle or no exported memory');
      reqCap('wasm', 'wasm/mem-write', '');
      const off = gi('wasm/mem-write', xs[1]);
      const raw = valToU8('wasm/mem-write', xs[2]);
      if (off < 0 || off + raw.length > rec.mem.buffer.byteLength) throw new ShimuError('wasm/mem-write: out of bounds');
      new Uint8Array(rec.mem.buffer, off, raw.length).set(raw);
      return mkInt(raw.length);
    });

    // ---- Zero-Library Real-Time WebAudio Streaming & Synth (audio/*) ----
    const audStreams = new Map();
    let audNextId = 1;
    const activeRafs = new Set();
    const AudioCtxCtor = typeof AudioContext !== 'undefined' ? AudioContext : (typeof webkitAudioContext !== 'undefined' ? webkitAudioContext : null);

    defB('audio/backends', '(audio/backends) -> map', () => {
      const hasWeb = !!AudioCtxCtor;
      return mkMap([
        ['pipe', FALSE], ['coreaudio', FALSE], ['winmm', FALSE],
        ['webaudio', hasWeb ? TRUE : FALSE], ['headless', TRUE],
        ['default', mkStr(hasWeb ? 'webaudio' : 'headless')]
      ]);
    });
    function audioNoteToMhz(v) {
      let midi = 69;
      if (v.t === 'int') { midi = Number(v.v); }
      else if (v.t === 'str') {
        const m = /^([A-Ga-g])([#b]?)(-?\d+)$/.exec(v.v.trim());
        if (!m) throw new ShimuError('audio/note->hz: invalid note: ' + v.v);
        const base = { C:0, D:2, E:4, F:5, G:7, A:9, B:11 }[m[1].toUpperCase()];
        const acc = m[2] === '#' ? 1 : (m[2] === 'b' ? -1 : 0);
        midi = (parseInt(m[3], 10) + 1) * 12 + base + acc;
      } else throw new ShimuError('audio/note->hz: expected MIDI int or note string');
      if (!Number.isFinite(midi) || midi < -128 || midi > 256) throw new ShimuError('audio/note->hz: MIDI note out of range (-128..256)');
      return Math.round(440000 * Math.pow(2, (midi - 69) / 12));
    }
    defB('audio/note->hz', '(audio/note->hz note) -> int-mHz', (xs) => mkInt(audioNoteToMhz(req1('audio/note->hz', xs))));
    defB('sys/os', '(sys/os) -> str', () => mkStr('browser'));
    defB('sys/arch', '(sys/arch) -> str', () => mkStr('unknown'));
    defB('sys/mono-ms', '(sys/mono-ms) -> int', () => mkInt(Math.floor(typeof performance !== 'undefined' ? performance.now() : Date.now())));
    defB('audio/synth', '(audio/synth spec-map) -> sample-list', (xs) => {
      const m = reqT('audio/synth', xs[0], 'map').v;
      const wave = m.has('wave') ? reqT('audio/synth wave', m.get('wave'), 'str').v : 'sine';
      const sr = m.has('sample_rate') ? gi('audio/synth sample_rate', m.get('sample_rate')) : 22050;
      const dur = m.has('duration_ms') ? gi('audio/synth duration_ms', m.get('duration_ms')) : 250;
      const amp = m.has('amp') ? gi('audio/synth amp', m.get('amp')) : 500;
      if (sr < 1 || sr > 192000) throw new ShimuError('audio/synth: sample_rate must be 1..192000');
      if (dur < 0) throw new ShimuError('audio/synth: duration_ms must be >= 0');
      let freq = 440;
      if (m.has('freq_mhz')) freq = gi('audio/synth freq_mhz', m.get('freq_mhz')) / 1000;
      else if (m.has('freq_hz')) freq = gi('audio/synth freq_hz', m.get('freq_hz'));
      else if (m.has('note')) freq = audioNoteToMhz(m.get('note')) / 1000;
      const ns = Math.max(1, Math.min(2646000, Math.floor(sr * dur / 1000)));
      chargeAlloc(ns * 16);
      chargeStep(Math.ceil(ns / 32));
      const out = new Array(ns);
      let rng = 1;
      for (let i = 0; i < ns; i++) {
        const ph = (i * freq / sr) % 1;
        let v = 0;
        if (wave === 'square') v = ph < 0.5 ? 1 : -1;
        else if (wave === 'saw') v = 2 * ph - 1;
        else if (wave === 'triangle') v = ph < 0.5 ? (4 * ph - 1) : (3 - 4 * ph);
        else if (wave === 'noise') { rng = (Math.imul(rng, 1664525) + 1013904223) | 0; v = ((rng >>> 16) / 32768) - 1; }
        else v = Math.sin(2 * Math.PI * ph);
        const env = (i < 64 ? i / 64 : (i > ns - 64 ? (ns - i) / 64 : 1));
        const sv = Math.max(-32768, Math.min(32767, Math.round(v * env * (amp / 1000) * 32767)));
        out[i] = (sv >= SMALL_INT_MIN && sv <= SMALL_INT_MAX) ? SMALL_INTS[sv - SMALL_INT_MIN] : { t: 'int', v: BigInt(sv) };
      }
      return mkListOwn(out);
    });
    defB('audio/mix', '(audio/mix tracks [gain-permille]) -> sample-list', (xs) => {
      const tracks = reqT('audio/mix', xs[0], 'list').v;
      const gain = xs.length >= 2 ? gi('audio/mix', xs[1]) : 1000;
      let maxN = 0;
      for (const tr of tracks) { reqT('audio/mix', tr, 'list'); if (tr.v.length > maxN) maxN = tr.v.length; }
      chargeAlloc(maxN * 16);
      chargeStep(Math.ceil((maxN * Math.max(1, tracks.length)) / 32));
      const out = new Array(maxN);
      for (let i = 0; i < maxN; i++) {
        let sum = 0;
        for (const tr of tracks) if (i < tr.v.length) sum += gi('audio/mix sample', tr.v[i]);
        const v = Math.trunc((sum * gain) / 1000);
        out[i] = mkInt(Math.max(-32768, Math.min(32767, v)));
      }
      return mkList(out);
    });
    defB('audio/wav-encode', '(audio/wav-encode samples [rate]) -> wav-bytes', (xs) => {
      const ls = reqT('audio/wav-encode', xs[0], 'list').v;
      const sr = xs.length >= 2 ? gi('audio/wav-encode', xs[1]) : 22050;
      const dsz = ls.length * 2, buf = new Uint8Array(44 + dsz), dv = new DataView(buf.buffer);
      buf.set([82,73,70,70], 0); dv.setUint32(4, 36 + dsz, true);
      buf.set([87,65,86,69,102,109,116,32], 8); dv.setUint32(16, 16, true);
      dv.setUint16(20, 1, true); dv.setUint16(22, 1, true); dv.setUint32(24, sr, true);
      dv.setUint32(28, sr * 2, true); dv.setUint16(32, 2, true); dv.setUint16(34, 16, true);
      buf.set([100,97,116,97], 36); dv.setUint32(40, dsz, true);
      for (let i = 0; i < ls.length; i++) dv.setInt16(44 + i * 2, Number(ls[i].v) | 0, true);
      return u8ToVal(buf);
    });
    defB('audio/open', '(audio/open [opts]) -> stream', (xs) => {
      const o = xs.length >= 1 && xs[0].t === 'map' ? xs[0].v : new Map();
      const rate = o.has('rate') ? gi('audio/open', o.get('rate')) : 22050;
      const ch = o.has('channels') ? gi('audio/open', o.get('channels')) : 1;
      const req = o.has('backend') ? reqT('audio/open', o.get('backend'), 'str').v : 'auto';
      if (rate < 8000 || rate > 48000) throw new ShimuError('audio/open: rate must be int 8000..48000');
      if (ch !== 1 && ch !== 2) throw new ShimuError('audio/open: channels must be 1 or 2');
      let bk = 'headless', ctx = null;
      if (req === 'auto' || req === 'webaudio') {
        if (AudioCtxCtor) {
          try { ctx = new AudioCtxCtor({ sampleRate: rate }); if (ctx.state === 'suspended' && ctx.resume) ctx.resume().catch(() => {}); bk = 'webaudio'; }
          catch (_) { if (req === 'webaudio') throw new ShimuError('audio/open: backend unavailable: webaudio'); }
        } else if (req === 'webaudio') {
          throw new ShimuError('audio/open: backend unavailable: webaudio');
        }
      } else if (req !== 'headless') {
        throw new ShimuError('audio/open: backend unavailable: ' + req);
      }
      const id = audNextId++;
      audStreams.set(id, { id, rate, ch, bk, ctx, nextTime: 0, samples: 0, peak: 0 });
      return mkMap([['id', mkInt(id)], ['rate', mkInt(rate)], ['channels', mkInt(ch)], ['backend', mkStr(bk)]]);
    });
    function audScheduleInt16(st, s16) {
      const ns = s16.length;
      for (let i = 0; i < ns; i++) { const av = Math.abs(s16[i]); if (av > st.peak) st.peak = av; }
      st.samples += ns;
      if (st.bk !== 'webaudio' || !st.ctx || ns === 0) return;
      if (st.ctx.state === 'suspended' && st.ctx.resume) st.ctx.resume().catch(() => {});
      const frames = Math.floor(ns / st.ch);
      if (frames <= 0) return;
      const ab = st.ctx.createBuffer(st.ch, frames, st.rate);
      for (let c = 0; c < st.ch; c++) {
        const dst = ab.getChannelData(c);
        for (let i = 0; i < frames; i++) dst[i] = s16[i * st.ch + c] / 32768;
      }
      const src = st.ctx.createBufferSource();
      src.buffer = ab;
      src.connect(st.ctx.destination);
      const now = st.ctx.currentTime;
      if (st.nextTime < now + 0.015) st.nextTime = now + 0.025;
      src.start(st.nextTime);
      st.nextTime += frames / st.rate;
    }
    defB('audio/write', '(audio/write stream samples) -> int', (xs) => {
      const idv = reqT('audio/write', xs[0], 'map').v.get('id');
      const st = idv && audStreams.get(Number(idv.v));
      if (!st) throw new ShimuError('audio/write: audio stream is closed or unknown');
      const ls = reqT('audio/write', xs[1], 'list').v;
      const s16 = new Int16Array(ls.length);
      for (let i = 0; i < ls.length; i++) {
        const sv = gi('audio/write', ls[i]);
        if (sv < -32768 || sv > 32767) throw new ShimuError('audio/write: sample must be int -32768..32767');
        s16[i] = sv;
      }
      audScheduleInt16(st, s16);
      return mkInt(ls.length);
    });
    defB('audio/write-pcm', '(audio/write-pcm stream bytes) -> int', (xs) => {
      const idv = reqT('audio/write-pcm', xs[0], 'map').v.get('id');
      const st = idv && audStreams.get(Number(idv.v));
      if (!st) throw new ShimuError('audio/write-pcm: audio stream is closed or unknown');
      const raw = valToU8('audio/write-pcm', xs[1]);
      if ((raw.length & 1) !== 0) throw new ShimuError('audio/write-pcm: s16le byte list must have even length');
      const ns = raw.length >>> 1;
      const s16 = new Int16Array(ns);
      const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      for (let i = 0; i < ns; i++) s16[i] = dv.getInt16(i * 2, true);
      audScheduleInt16(st, s16);
      return mkInt(ns);
    });
    defB('audio/close', '(audio/close stream) -> map', (xs) => {
      const idv = reqT('audio/close', xs[0], 'map').v.get('id');
      const st = idv && audStreams.get(Number(idv.v));
      if (!st) throw new ShimuError('audio/close: audio stream is closed or unknown');
      if (st.ctx && st.ctx.close) { try { st.ctx.close(); } catch (_) {} }
      audStreams.delete(st.id);
      return mkMap([['samples', mkInt(st.samples)], ['peak', mkInt(st.peak)], ['backend', mkStr(st.bk)]]);
    });

    // ---- 2D Pixel Framebuffer, Font & Browser HTML5 <canvas> Windowing (gfx/*) ----
    const GFX_FONT = [
      [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],[0x18,0x3C,0x3C,0x18,0x18,0x00,0x18,0x00],[0x66,0x66,0x24,0x00,0x00,0x00,0x00,0x00],[0x36,0x36,0x7F,0x36,0x7F,0x36,0x36,0x00],
      [0x0C,0x3E,0x03,0x1E,0x30,0x1F,0x0C,0x00],[0x00,0x63,0x33,0x18,0x0C,0x66,0x63,0x00],[0x1C,0x36,0x1C,0x6E,0x3B,0x33,0x6E,0x00],[0x18,0x18,0x0C,0x00,0x00,0x00,0x00,0x00],
      [0x18,0x0C,0x06,0x06,0x06,0x0C,0x18,0x00],[0x06,0x0C,0x18,0x18,0x18,0x0C,0x06,0x00],[0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00],[0x00,0x18,0x18,0x7E,0x18,0x18,0x00,0x00],
      [0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x0C],[0x00,0x00,0x00,0x7E,0x00,0x00,0x00,0x00],[0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00],[0x60,0x30,0x18,0x0C,0x06,0x03,0x01,0x00],
      [0x3E,0x63,0x73,0x7B,0x6F,0x67,0x3E,0x00],[0x0C,0x0E,0x0C,0x0C,0x0C,0x0C,0x3F,0x00],[0x1E,0x33,0x30,0x1C,0x06,0x33,0x3F,0x00],[0x1E,0x33,0x30,0x1C,0x30,0x33,0x1E,0x00],
      [0x38,0x3C,0x36,0x33,0x7F,0x30,0x78,0x00],[0x3F,0x03,0x1F,0x30,0x30,0x33,0x1E,0x00],[0x1C,0x06,0x03,0x1F,0x33,0x33,0x1E,0x00],[0x3F,0x33,0x30,0x18,0x0C,0x0C,0x0C,0x00],
      [0x1E,0x33,0x33,0x1E,0x33,0x33,0x1E,0x00],[0x1E,0x33,0x33,0x3E,0x30,0x18,0x0E,0x00],[0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x00],[0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x0C],
      [0x18,0x0C,0x06,0x03,0x06,0x0C,0x18,0x00],[0x00,0x00,0x7E,0x00,0x00,0x7E,0x00,0x00],[0x06,0x0C,0x18,0x30,0x18,0x0C,0x06,0x00],[0x1E,0x33,0x30,0x18,0x0C,0x00,0x0C,0x00],
      [0x3E,0x63,0x7B,0x7B,0x7B,0x03,0x1E,0x00],[0x0C,0x1E,0x33,0x33,0x3F,0x33,0x33,0x00],[0x3F,0x66,0x66,0x3E,0x66,0x66,0x3F,0x00],[0x3C,0x66,0x03,0x03,0x03,0x66,0x3C,0x00],
      [0x1F,0x36,0x66,0x66,0x66,0x36,0x1F,0x00],[0x7F,0x46,0x16,0x1E,0x16,0x46,0x7F,0x00],[0x7F,0x46,0x16,0x1E,0x16,0x06,0x0F,0x00],[0x3C,0x66,0x03,0x03,0x73,0x66,0x7C,0x00],
      [0x33,0x33,0x33,0x3F,0x33,0x33,0x33,0x00],[0x1E,0x0C,0x0C,0x0C,0x0C,0x0C,0x1E,0x00],[0x78,0x30,0x30,0x30,0x33,0x33,0x1E,0x00],[0x67,0x66,0x36,0x1E,0x36,0x66,0x67,0x00],
      [0x0F,0x06,0x06,0x06,0x46,0x66,0x7F,0x00],[0x63,0x77,0x7F,0x7F,0x6B,0x63,0x63,0x00],[0x63,0x67,0x6F,0x7B,0x73,0x63,0x63,0x00],[0x1C,0x36,0x63,0x63,0x63,0x36,0x1C,0x00],
      [0x3F,0x66,0x66,0x3E,0x06,0x06,0x0F,0x00],[0x1E,0x33,0x33,0x33,0x3B,0x1E,0x38,0x00],[0x3F,0x66,0x66,0x3E,0x36,0x66,0x67,0x00],[0x1E,0x33,0x07,0x0E,0x38,0x33,0x1E,0x00],
      [0x3F,0x2D,0x0C,0x0C,0x0C,0x0C,0x1E,0x00],[0x33,0x33,0x33,0x33,0x33,0x33,0x3F,0x00],[0x33,0x33,0x33,0x33,0x33,0x1E,0x0C,0x00],[0x63,0x63,0x63,0x6B,0x7F,0x77,0x63,0x00],
      [0x63,0x63,0x36,0x1C,0x1C,0x36,0x63,0x00],[0x33,0x33,0x33,0x1E,0x0C,0x0C,0x1E,0x00],[0x7F,0x63,0x31,0x18,0x4C,0x66,0x7F,0x00],[0x1E,0x06,0x06,0x06,0x06,0x06,0x1E,0x00],
      [0x03,0x06,0x0C,0x18,0x30,0x60,0x40,0x00],[0x1E,0x18,0x18,0x18,0x18,0x18,0x1E,0x00],[0x08,0x1C,0x36,0x63,0x00,0x00,0x00,0x00],[0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF],
      [0x0C,0x0C,0x18,0x00,0x00,0x00,0x00,0x00],[0x00,0x00,0x1E,0x30,0x3E,0x33,0x6E,0x00],[0x07,0x06,0x06,0x3E,0x66,0x66,0x3B,0x00],[0x00,0x00,0x1E,0x33,0x03,0x33,0x1E,0x00],
      [0x38,0x30,0x30,0x3E,0x33,0x33,0x6E,0x00],[0x00,0x00,0x1E,0x33,0x3F,0x03,0x1E,0x00],[0x1C,0x36,0x06,0x0F,0x06,0x06,0x0F,0x00],[0x00,0x00,0x6E,0x33,0x33,0x3E,0x30,0x1F],
      [0x07,0x06,0x36,0x6E,0x66,0x66,0x67,0x00],[0x0C,0x00,0x0E,0x0C,0x0C,0x0C,0x1E,0x00],[0x30,0x00,0x30,0x30,0x30,0x33,0x33,0x1E],[0x07,0x06,0x66,0x36,0x1E,0x36,0x67,0x00],
      [0x0E,0x0C,0x0C,0x0C,0x0C,0x0C,0x1E,0x00],[0x00,0x00,0x33,0x7F,0x7F,0x6B,0x63,0x00],[0x00,0x00,0x1F,0x33,0x33,0x33,0x33,0x00],[0x00,0x00,0x1E,0x33,0x33,0x33,0x1E,0x00],
      [0x00,0x00,0x3B,0x66,0x66,0x3E,0x06,0x0F],[0x00,0x00,0x6E,0x33,0x33,0x3E,0x30,0x78],[0x00,0x00,0x3B,0x6E,0x66,0x06,0x0F,0x00],[0x00,0x00,0x3E,0x03,0x1E,0x30,0x1F,0x00],
      [0x08,0x0C,0x3E,0x0C,0x0C,0x2C,0x18,0x00],[0x00,0x00,0x33,0x33,0x33,0x33,0x6E,0x00],[0x00,0x00,0x33,0x33,0x33,0x1E,0x0C,0x00],[0x00,0x00,0x63,0x6B,0x7F,0x7F,0x36,0x00],
      [0x00,0x00,0x63,0x36,0x1C,0x36,0x63,0x00],[0x00,0x00,0x33,0x33,0x33,0x3E,0x30,0x1F],[0x00,0x00,0x3F,0x19,0x0C,0x26,0x3F,0x00],[0x38,0x0C,0x0C,0x07,0x0C,0x0C,0x38,0x00],
      [0x18,0x18,0x18,0x00,0x18,0x18,0x18,0x00],[0x07,0x0C,0x0C,0x38,0x0C,0x0C,0x07,0x00],[0x6E,0x3B,0x00,0x00,0x00,0x00,0x00,0x00]
    ];
    const GFX_FONT5 = [
      [0,0,0,0,0,0,0,0],[4,4,4,4,4,0,4,0],[10,10,0,0,0,0,0,0],[10,31,10,10,31,10,0,0],
      [4,30,5,14,20,15,4,0],[19,11,4,2,25,24,0,0],[6,9,6,21,9,9,14,0],[4,4,2,0,0,0,0,0],
      [8,4,2,2,2,4,8,0],[2,4,8,8,8,4,2,0],[0,10,14,31,14,10,0,0],[0,4,4,31,4,4,0,0],
      [0,0,0,0,0,4,4,2],[0,0,0,15,0,0,0,0],[0,0,0,0,0,4,4,0],[16,8,8,4,2,2,1,0],
      [14,25,21,21,19,17,14,0],[4,6,4,4,4,4,14,0],[14,17,16,12,2,1,31,0],[14,17,16,12,16,17,14,0],
      [8,12,10,9,31,8,8,0],[31,1,15,16,16,17,14,0],[14,1,15,17,17,17,14,0],[31,16,8,4,2,2,2,0],
      [14,17,17,14,17,17,14,0],[14,17,17,30,16,8,14,0],[0,4,4,0,4,4,0,0],[0,4,4,0,4,4,2,0],
      [8,4,2,1,2,4,8,0],[0,0,31,0,31,0,0,0],[2,4,8,16,8,4,2,0],[14,17,16,12,4,0,4,0],
      [14,17,29,21,29,1,14,0],[14,17,17,31,17,17,17,0],[15,17,17,15,17,17,15,0],[14,17,1,1,1,17,14,0],
      [7,9,17,17,17,9,7,0],[31,1,1,15,1,1,31,0],[31,1,1,15,1,1,1,0],[14,17,1,29,17,17,14,0],
      [17,17,17,31,17,17,17,0],[14,4,4,4,4,4,14,0],[28,8,8,8,9,9,6,0],[17,9,5,3,5,9,17,0],
      [1,1,1,1,1,1,31,0],[17,27,21,21,17,17,17,0],[17,19,21,25,17,17,17,0],[14,17,17,17,17,17,14,0],
      [15,17,17,15,1,1,1,0],[14,17,17,17,21,9,14,16],[15,17,17,15,5,9,17,0],[14,17,1,14,16,17,14,0],
      [31,4,4,4,4,4,4,0],[17,17,17,17,17,17,14,0],[17,17,17,17,17,10,4,0],[17,17,17,21,21,27,17,0],
      [17,17,10,4,10,17,17,0],[17,17,10,4,4,4,4,0],[31,16,8,4,2,1,31,0],[14,2,2,2,2,2,14,0],
      [1,2,2,4,8,8,16,0],[14,8,8,8,8,8,14,0],[4,10,17,0,0,0,0,0],[0,0,0,0,0,0,31,0],
      [2,4,0,0,0,0,0,0],[0,0,14,16,30,17,30,0],[1,1,15,17,17,17,15,0],[0,0,14,1,1,17,14,0],
      [16,16,30,17,17,17,30,0],[0,0,14,17,31,1,14,0],[12,2,15,2,2,2,2,0],[0,0,30,17,17,30,16,14],
      [1,1,15,17,17,17,17,0],[4,0,4,4,4,4,4,0],[8,0,8,8,8,9,9,6],[1,1,9,5,3,5,9,0],
      [4,4,4,4,4,4,12,0],[0,0,11,21,21,21,17,0],[0,0,15,17,17,17,17,0],[0,0,14,17,17,17,14,0],
      [0,0,15,17,17,15,1,1],[0,0,30,17,17,30,16,16],[0,0,13,19,1,1,1,0],[0,0,30,1,14,16,15,0],
      [2,2,15,2,2,18,12,0],[0,0,17,17,17,17,30,0],[0,0,17,17,17,10,4,0],[0,0,17,21,21,21,10,0],
      [0,0,17,10,4,10,17,0],[0,0,17,17,17,30,16,14],[0,0,31,8,4,2,31,0],[12,2,2,1,2,2,12,0],
      [4,4,4,4,4,4,4,0],[6,8,8,16,8,8,6,0],[2,21,8,0,0,0,0,0],
    ];
    const GFX_NAMED = {
      transparent: 0, none: 0, black: 0x000000FF, white: 0xFFFFFFFF, red: 0xFF0000FF,
      green: 0x008000FF, lime: 0x00FF00FF, blue: 0x0000FFFF, yellow: 0xFFFF00FF,
      cyan: 0x00FFFFFF, magenta: 0xFF00FFFF, gray: 0x808080FF, grey: 0x808080FF,
      silver: 0xC0C0C0FF, tkgray: 0xD9D9D9FF, 'tk-gray': 0xD9D9D9FF,
      navy: 0x000080FF, orange: 0xFFA500FF, purple: 0x800080FF
    };
    const gfxFbs = new Map();
    const gfxWins = new Map();
    let gfxNextFb = 1, gfxNextWin = 1;
    const gi = (fn, v) => Number(reqT(fn, v, 'int').v);
    function gfxParseColor(v) {
      if (!v) return 0x000000FF;
      if (v.t === 'int') {
        const iv = Number(v.v);
        return iv <= 0xFFFFFF && iv >= 0 ? (((iv << 8) | 0xFF) >>> 0) : (iv >>> 0);
      }
      if (v.t === 'str') {
        const s = v.v;
        if (s.startsWith('#')) {
          const h = s.slice(1);
          if ((h.length === 3 || h.length === 4) && /^[0-9a-fA-F]+$/.test(h)) {
            const r = parseInt(h[0], 16) * 17, g = parseInt(h[1], 16) * 17, b = parseInt(h[2], 16) * 17;
            const a = h.length === 4 ? parseInt(h[3], 16) * 17 : 255;
            return (((r << 24) | (g << 16) | (b << 8) | a) >>> 0);
          }
          if ((h.length === 6 || h.length === 8) && /^[0-9a-fA-F]+$/.test(h)) {
            const n = parseInt(h, 16) >>> 0;
            return h.length === 6 ? (((n << 8) | 0xFF) >>> 0) : n;
          }
          throw new ShimuError('gfx: invalid hex color ' + s);
        }
        const lo = s.toLowerCase();
        if (Object.prototype.hasOwnProperty.call(GFX_NAMED, lo)) return GFX_NAMED[lo] >>> 0;
      }
      throw new ShimuError('gfx: invalid color');
    }
    function gfxGetFb(fn, v) {
      const m = reqT(fn, v, 'map');
      const idv = m.v.get('id');
      if (!idv || idv.t !== 'int' || !gfxFbs.has(Number(idv.v))) throw new ShimuError(fn + ': invalid framebuffer');
      return gfxFbs.get(Number(idv.v));
    }
    function gfxBlend(dst, src) {
      const sa = src & 0xFF;
      if (sa === 255) return src >>> 0;
      if (sa === 0) return dst >>> 0;
      const ia = 255 - sa;
      const rr = (((src >>> 24) * sa + (dst >>> 24) * ia) / 255) | 0;
      const rg = ((((src >>> 16) & 255) * sa + ((dst >>> 16) & 255) * ia) / 255) | 0;
      const rb = ((((src >>> 8) & 255) * sa + ((dst >>> 8) & 255) * ia) / 255) | 0;
      const ra = Math.min(255, sa + (((dst & 255) * ia) / 255 | 0));
      return (((rr << 24) | (rg << 16) | (rb << 8) | ra) >>> 0);
    }
    function gfxPut(fb, x, y, c) {
      if (x < 0 || y < 0 || x >= fb.w || y >= fb.h) return;
      const idx = y * fb.w + x;
      fb.px[idx] = gfxBlend(fb.px[idx], c);
    }
    function gfxFillRect(fb, x, y, w, h, c) {
      if (w <= 0 || h <= 0) return;
      const x0 = Math.max(0, x), y0 = Math.max(0, y), x1 = Math.min(fb.w, x + w), y1 = Math.min(fb.h, y + h);
      if (x0 >= x1 || y0 >= y1) return;
      const area = (x1 - x0) * (y1 - y0);
      chargeStep(Math.max(1, area >> 8));
      const cu = c >>> 0;
      if ((cu & 255) === 255) {
        for (let ry = y0; ry < y1; ry++) {
          const base = ry * fb.w;
          fb.px.fill(cu, base + x0, base + x1);
        }
      } else {
        for (let ry = y0; ry < y1; ry++) {
          const base = ry * fb.w;
          for (let rx = x0; rx < x1; rx++) fb.px[base + rx] = gfxBlend(fb.px[base + rx], cu);
        }
      }
    }
    function gfxLine(fb, x0, y0, x1, y1, c, th) {
      if (!Number.isSafeInteger(x0) || !Number.isSafeInteger(y0) || !Number.isSafeInteger(x1) || !Number.isSafeInteger(y1) ||
          Math.abs(x0) > 10000000 || Math.abs(y0) > 10000000 || Math.abs(x1) > 10000000 || Math.abs(y1) > 10000000) {
        throw new ShimuError('gfx/line: coordinates out of safe bounds');
      }
      th = Math.max(1, Math.min(512, th | 0));
      const dx = Math.abs(x1 - x0), dy = Math.abs(y1 - y0);
      const sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1;
      let err = dx - dy; const half = (th / 2) | 0;
      const maxStepsLine = Math.max(dx, dy) + 1;
      chargeStep(Math.ceil((maxStepsLine * Math.max(1, th * th >> 6)) / 16));
      for (;;) {
        if (th === 1) gfxPut(fb, x0, y0, c); else gfxFillRect(fb, x0 - half, y0 - half, th, th, c);
        if (x0 === x1 && y0 === y1) break;
        const e2 = err * 2;
        if (e2 > -dy) { err -= dy; x0 += sx; }
        if (e2 < dx)  { err += dx; y0 += sy; }
      }
    }
    defB('gfx/backends', '(gfx/backends) -> map', () => {
      const hasDom = typeof document !== 'undefined';
      return mkMap([
        ['wayland', FALSE], ['x11', FALSE], ['cocoa', FALSE], ['win32', FALSE],
        ['web', FALSE], ['tty', FALSE], ['browser', hasDom ? TRUE : FALSE],
        ['headless', TRUE], ['default', mkStr(hasDom ? 'browser' : 'headless')]
      ]);
    });
    defB('gfx/fb', '(gfx/fb w h [color]) -> fb', (xs) => {
      const w = gi('gfx/fb', xs[0]), h = gi('gfx/fb', xs[1]);
      if (w < 1 || h < 1 || w > 4096 || h > 4096) throw new ShimuError('gfx/fb: invalid dimensions');
      const c = xs.length >= 3 ? gfxParseColor(xs[2]) : 0x000000FF;
      chargeAlloc(w * h * 4);
      const id = gfxNextFb++;
      const px = new Uint32Array(w * h); px.fill(c >>> 0);
      gfxFbs.set(id, { id, w, h, px });
      return mkMap([['id', mkInt(id)], ['w', mkInt(w)], ['h', mkInt(h)]]);
    });
    defB('gfx/fb-free', '(gfx/fb-free fb) -> true', (xs) => {
      const idv = reqT('gfx/fb-free', xs[0], 'map').v.get('id');
      if (idv && idv.t === 'int') gfxFbs.delete(Number(idv.v));
      return TRUE;
    });
    defB('gfx/clear', '(gfx/clear fb col) -> fb', (xs) => {
      const fb = gfxGetFb('gfx/clear', xs[0]); fb.px.fill(gfxParseColor(xs[1]) >>> 0); return xs[0];
    });
    defB('gfx/pixel', '(gfx/pixel fb x y col) -> fb', (xs) => {
      gfxPut(gfxGetFb('gfx/pixel', xs[0]), gi('gfx/pixel', xs[1]), gi('gfx/pixel', xs[2]), gfxParseColor(xs[3]));
      return xs[0];
    });
    defB('gfx/get-pixel', '(gfx/get-pixel fb x y) -> int', (xs) => {
      const fb = gfxGetFb('gfx/get-pixel', xs[0]);
      const x = gi('gfx/get-pixel', xs[1]), y = gi('gfx/get-pixel', xs[2]);
      return mkInt(x < 0 || y < 0 || x >= fb.w || y >= fb.h ? 0 : (fb.px[y * fb.w + x] >>> 0));
    });
    defB('gfx/rect', '(gfx/rect fb x y w h col [fill?]) -> fb', (xs) => {
      const fb = gfxGetFb('gfx/rect', xs[0]);
      const x = gi('gfx/rect', xs[1]), y = gi('gfx/rect', xs[2]);
      const w = gi('gfx/rect', xs[3]), h = gi('gfx/rect', xs[4]);
      const c = gfxParseColor(xs[5]); const fill = xs.length >= 7 ? isTruthy(xs[6]) : true;
      if (fill) gfxFillRect(fb, x, y, w, h, c);
      else if (w > 0 && h > 0) {
        gfxFillRect(fb, x, y, w, 1, c);
        if (h > 1) gfxFillRect(fb, x, y + h - 1, w, 1, c);
        if (h > 2) { gfxFillRect(fb, x, y + 1, 1, h - 2, c); if (w > 1) gfxFillRect(fb, x + w - 1, y + 1, 1, h - 2, c); }
      }
      return xs[0];
    });
    defB('gfx/line', '(gfx/line fb x0 y0 x1 y1 col [thick]) -> fb', (xs) => {
      const fb = gfxGetFb('gfx/line', xs[0]);
      gfxLine(fb, gi('gfx/line', xs[1]), gi('gfx/line', xs[2]),
              gi('gfx/line', xs[3]), gi('gfx/line', xs[4]),
              gfxParseColor(xs[5]), xs.length >= 7 ? gi('gfx/line', xs[6]) : 1);
      return xs[0];
    });
    defB('gfx/circle', '(gfx/circle fb cx cy r col [fill?]) -> fb', (xs) => {
      const fb = gfxGetFb('gfx/circle', xs[0]);
      const cx = gi('gfx/circle', xs[1]), cy = gi('gfx/circle', xs[2]), r = gi('gfx/circle', xs[3]);
      if (!Number.isSafeInteger(cx) || !Number.isSafeInteger(cy) || !Number.isSafeInteger(r) || Math.abs(cx) > 1e12 || Math.abs(cy) > 1e12 || Math.abs(r) > 1e12) throw new ShimuError('gfx/circle: coordinate/radius out of bounds');
      const c = gfxParseColor(xs[4]); const fill = xs.length >= 6 ? isTruthy(xs[5]) : true;
      if (r === 0) gfxPut(fb, cx, cy, c);
      else if (r > 0) {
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
            if ((y & 63) === 0) chargeStep();
            gfxPut(fb, cx + x, cy + y, c); gfxPut(fb, cx + y, cy + x, c);
            gfxPut(fb, cx - y, cy + x, c); gfxPut(fb, cx - x, cy + y, c);
            gfxPut(fb, cx - x, cy - y, c); gfxPut(fb, cx - y, cy - x, c);
            gfxPut(fb, cx + y, cy - x, c); gfxPut(fb, cx + x, cy - y, c);
            y++; if (d < 0) d += 2 * y + 1; else { x--; d += 2 * (y - x) + 1; }
          }
        }
      }
      return xs[0];
    });
    defB('gfx/ellipse', '(gfx/ellipse fb cx cy rx ry col [fill?]) -> fb', (xs) => {
      const fb = gfxGetFb('gfx/ellipse', xs[0]);
      const cx = gi('gfx/ellipse', xs[1]), cy = gi('gfx/ellipse', xs[2]);
      const rx = gi('gfx/ellipse', xs[3]), ry = gi('gfx/ellipse', xs[4]);
      if (!Number.isSafeInteger(cx) || !Number.isSafeInteger(cy) || !Number.isSafeInteger(rx) || !Number.isSafeInteger(ry) || Math.abs(cx) > 1e12 || Math.abs(cy) > 1e12 || Math.abs(rx) > 1e12 || Math.abs(ry) > 1e12) throw new ShimuError('gfx/ellipse: coordinate/radius out of bounds');
      const c = gfxParseColor(xs[5]); const fill = xs.length >= 7 ? isTruthy(xs[6]) : true;
      if (rx === 0 && ry === 0) gfxPut(fb, cx, cy, c);
      else if (rx === 0 && ry > 0) gfxFillRect(fb, cx, cy - ry, 1, ry * 2 + 1, c);
      else if (ry === 0 && rx > 0) gfxFillRect(fb, cx - rx, cy, rx * 2 + 1, 1, c);
      else if (rx > 0 && ry > 0) {
        chargeStep(Math.max(1, Math.min(ry, 1000000)));
        const dyMin = Math.max(-ry, -cy), dyMax = Math.min(ry, fb.h - 1 - cy);
        let pdx = -1;
        for (let dy = dyMin; dy <= dyMax; dy++) {
          chargeStep(1);
          const ratio = dy / ry;
          const dx = Math.floor(rx * Math.sqrt(Math.max(0, 1 - ratio * ratio)));
          if (fill || dy === -ry || dy === ry) gfxFillRect(fb, cx - dx, cy + dy, dx * 2 + 1, 1, c);
          else {
            const lo = Math.min(dx, pdx >= 0 ? pdx : dx), hi = Math.max(dx, pdx >= 0 ? pdx : dx);
            gfxFillRect(fb, cx - hi, cy + dy, hi - lo + 1, 1, c);
            gfxFillRect(fb, cx + lo, cy + dy, hi - lo + 1, 1, c);
          }
          pdx = dx;
        }
      }
      return xs[0];
    });
    defB('gfx/poly', '(gfx/poly fb pts col [fill?]) -> fb', (xs) => {
      const fb = gfxGetFb('gfx/poly', xs[0]);
      const pts = reqT('gfx/poly', xs[1], 'list').v.map((p) => {
        const pl = reqT('gfx/poly', p, 'list').v;
        return [gi('gfx/poly', pl[0]), gi('gfx/poly', pl[1])];
      });
      const c = gfxParseColor(xs[2]); const fill = xs.length >= 4 ? isTruthy(xs[3]) : true;
      const n = pts.length;
      if (n < 2) return xs[0];
      if (!fill || n < 3) {
        for (let i = 0; i < n; i++) gfxLine(fb, pts[i][0], pts[i][1], pts[(i + 1) % n][0], pts[(i + 1) % n][1], c, 1);
      } else {
        let minY = pts[0][1], maxY = pts[0][1];
        for (const p of pts) { if (p[1] < minY) minY = p[1]; if (p[1] > maxY) maxY = p[1]; }
        minY = Math.max(0, minY); maxY = Math.min(fb.h - 1, maxY);
        for (let y = minY; y <= maxY; y++) {
          chargeStep(Math.max(1, n >> 4));
          const nodes = [];
          for (let i = 0, j = n - 1; i < n; j = i++) {
            const yi = pts[i][1], yj = pts[j][1];
            if ((yi < y && yj >= y) || (yj < y && yi >= y))
              nodes.push(pts[i][0] + Math.trunc(((y - yi) * (pts[j][0] - pts[i][0])) / (yj - yi)));
          }
          nodes.sort((a, b) => a - b);
          for (let i = 0; i + 1 < nodes.length; i += 2)
            if (nodes[i + 1] >= nodes[i]) gfxFillRect(fb, nodes[i], y, nodes[i + 1] - nodes[i] + 1, 1, c);
        }
      }
      return xs[0];
    });
    function gfxParseFont(fn, who) {
      if (!fn || fn === '8x8') return 0;
      if (fn === '5x7') return 1;
      if (fn === 'sans') return 2;
      if (fn === '8x16') return 3;
      throw new ShimuError(`${who}: unknown font '${fn}' (expected 8x8, 5x7, sans, or 8x16)`);
    }
    function gfxF5Bounds(gi) {
      let lo = 5, hi = -1; const g = GFX_FONT5[gi];
      for (let r = 0; r < 8; r++) { const b = g[r]; if (!b) continue; for (let ci = 0; ci < 5; ci++) if ((b >> ci) & 1) { if (ci < lo) lo = ci; if (ci > hi) hi = ci; } }
      return [lo, hi];
    }
    defB('gfx/text', '(gfx/text fb x y text col [scale [font]]) -> fb', (xs) => {
      const fb = gfxGetFb('gfx/text', xs[0]);
      const x = gi('gfx/text', xs[1]), y = gi('gfx/text', xs[2]);
      const s = reqT('gfx/text', xs[3], 'str').v, c = gfxParseColor(xs[4]);
      const sc = Math.max(1, Math.min(16, (xs.length >= 6 && xs[5].t !== 'nil') ? gi('gfx/text', xs[5]) : 1));
      const fid = (xs.length >= 7 && xs[6].t !== 'nil') ? gfxParseFont(reqT('gfx/text', xs[6], 'str').v, 'gfx/text') : 0;
      let cx = x, cy = y;
      const lh = (fid === 3 ? 16 : (fid === 2 ? 9 : 8)) * sc;
      const tabw = (fid === 1 ? 24 : (fid === 2 ? 16 : 32)) * sc;
      for (let i = 0; i < s.length; i++) {
        chargeStep(Math.max(1, (sc * sc) >> 2));
        const ch = s.charCodeAt(i);
        if (ch === 10) { cx = x; cy += lh; continue; }
        if (ch === 13) continue;
        if (ch === 9) { cx += tabw; continue; }
        const gi2 = (ch >= 32 && ch <= 126 ? ch : 63) - 32;
        if (fid === 0) {
          const g = GFX_FONT[gi2];
          for (let r = 0; r < 8; r++) {
            const bits = g[r]; if (!bits) continue;
            for (let ci = 0; ci < 8; ci++) if ((bits >> ci) & 1) { if (sc === 1) gfxPut(fb, cx + ci, cy + r, c); else gfxFillRect(fb, cx + ci * sc, cy + r * sc, sc, sc, c); }
          }
          cx += 8 * sc;
        } else if (fid === 1) {
          const g = GFX_FONT5[gi2];
          for (let r = 0; r < 8; r++) {
            const bits = g[r]; if (!bits) continue;
            for (let ci = 0; ci < 5; ci++) if ((bits >> ci) & 1) { if (sc === 1) gfxPut(fb, cx + ci, cy + r, c); else gfxFillRect(fb, cx + ci * sc, cy + r * sc, sc, sc, c); }
          }
          cx += 6 * sc;
        } else if (fid === 2) {
          if (ch === 32) { cx += 3 * sc; continue; }
          const [lo, hi] = gfxF5Bounds(gi2);
          if (hi < lo) { cx += 3 * sc; continue; }
          const g = GFX_FONT5[gi2];
          for (let r = 0; r < 8; r++) {
            const bits = g[r]; if (!bits) continue;
            for (let ci = lo; ci <= hi; ci++) if ((bits >> ci) & 1) { const dx = ci - lo; if (sc === 1) gfxPut(fb, cx + dx, cy + r, c); else gfxFillRect(fb, cx + dx * sc, cy + r * sc, sc, sc, c); }
          }
          cx += (hi - lo + 2) * sc;
        } else {
          const g = GFX_FONT[gi2];
          for (let r = 0; r < 8; r++) {
            const bits = g[r]; if (!bits) continue;
            const bn = r < 7 ? g[r + 1] : 0;
            const py0 = cy + (1 + r * 2) * sc;
            for (let ci = 0; ci < 8; ci++) if ((bits >> ci) & 1) {
              const px0 = cx + ci * sc;
              if (sc === 1) gfxPut(fb, px0, py0, c); else gfxFillRect(fb, px0, py0, sc, sc, c);
              const lf = ci > 0 ? ((bits >> (ci - 1)) & 1) : 0, rt = ci < 7 ? ((bits >> (ci + 1)) & 1) : 0, bl = (bn >> ci) & 1;
              if (bl || !(lf && rt)) { if (sc === 1) gfxPut(fb, px0, py0 + 1, c); else gfxFillRect(fb, px0, py0 + sc, sc, sc, c); }
            }
          }
          cx += 8 * sc;
        }
      }
      return xs[0];
    });
    defB('gfx/text-size', '(gfx/text-size text [scale [font]]) -> {w,h}', (xs) => {
      const s = reqT('gfx/text-size', xs[0], 'str').v;
      const sc = Math.max(1, Math.min(16, (xs.length >= 2 && xs[1].t !== 'nil') ? gi('gfx/text-size', xs[1]) : 1));
      const fid = (xs.length >= 3 && xs[2].t !== 'nil') ? gfxParseFont(reqT('gfx/text-size', xs[2], 'str').v, 'gfx/text-size') : 0;
      const lh = (fid === 3 ? 16 : (fid === 2 ? 9 : 8)) * sc;
      const tabw = (fid === 1 ? 24 : (fid === 2 ? 16 : 32)) * sc;
      let cx = 0, mx = 0, lines = 1;
      for (let i = 0; i < s.length; i++) {
        const ch = s.charCodeAt(i);
        if (ch === 10) { if (cx > mx) mx = cx; cx = 0; lines++; continue; }
        if (ch === 13) continue;
        if (ch === 9) { cx += tabw; continue; }
        const gi2 = (ch >= 32 && ch <= 126 ? ch : 63) - 32;
        if (fid === 0 || fid === 3) cx += 8 * sc;
        else if (fid === 1) cx += 6 * sc;
        else if (ch === 32) cx += 3 * sc;
        else { const [lo, hi] = gfxF5Bounds(gi2); cx += (hi < lo ? 3 : (hi - lo + 2)) * sc; }
      }
      if (cx > mx) mx = cx;
      return mkMap([['w', mkInt(mx)], ['h', mkInt(lines * lh)]]);
    });
    defB('gfx/blit', '(gfx/blit dst src dx dy [opts]) -> dst', (xs) => {
      const dst = gfxGetFb('gfx/blit', xs[0]), src = gfxGetFb('gfx/blit', xs[1]);
      let dx = gi('gfx/blit', xs[2]), dy = gi('gfx/blit', xs[3]);
      let sx = 0, sy = 0, sw = src.w, sh = src.h, sc = 1;
      if (xs.length >= 5 && xs[4].t === 'map') {
        const o = xs[4].v;
        if (o.has('sx')) sx = Number(o.get('sx').v); if (o.has('sy')) sy = Number(o.get('sy').v);
        if (o.has('sw')) sw = Number(o.get('sw').v); if (o.has('sh')) sh = Number(o.get('sh').v);
        if (o.has('scale')) sc = Math.max(1, Math.min(32, Number(o.get('scale').v)));
      }
      if (sx < 0) { sw += sx; dx -= sx * sc; sx = 0; }
      if (sy < 0) { sh += sy; dy -= sy * sc; sy = 0; }
      sw = Math.min(sw, src.w - sx); sh = Math.min(sh, src.h - sy);
      for (let y = 0; y < sh; y++) {
        chargeStep(Math.max(1, (sw * sc * sc) >> 6));
        for (let x = 0; x < sw; x++) {
          const c = src.px[(sy + y) * src.w + sx + x];
          if ((c & 255) === 0) continue;
          if (sc === 1) gfxPut(dst, dx + x, dy + y, c);
          else gfxFillRect(dst, dx + x * sc, dy + y * sc, sc, sc, c);
        }
      }
      return xs[0];
    });
    defB('gfx/blit-indexed', '(gfx/blit-indexed fb pixels-or-path [palette]) -> fb', (xs) => {
      if (xs.length < 2 || xs.length > 3) throw new ShimuError('gfx/blit-indexed: expected 2..3 args, got ' + xs.length);
      const fb = gfxGetFb('gfx/blit-indexed', xs[0]);
      const npix = fb.w * fb.h;
      const inlinePal = xs.length < 3 || xs[2].t === 'nil';
      let pixBytes = null, pixl = null, plen = 0;
      if (xs[1].t === 'str') {
        const p = xs[1].v;
        reqCap('fs-read', 'gfx/blit-indexed', p);
        const raw = p ? (vfs.has(p) ? vfs.get(p) : vfs.get(pathNorm(p))) : undefined;
        if (raw === undefined) throw new ShimuError(`gfx/blit-indexed: cannot read '${p}'`);
        pixBytes = raw instanceof Uint8Array ? raw : strToBytes(String(raw));
        plen = pixBytes.length;
      } else if (xs[1].t === 'list') {
        pixl = xs[1].v;
        plen = pixl.length;
      } else {
        throw new ShimuError('gfx/blit-indexed: expected byte list or file path str');
      }
      const pal = new Uint32Array(256);
      if (inlinePal) {
        if (plen < npix + 768) throw new ShimuError('gfx/blit-indexed: expected pixels+768-byte RGB palette when palette is nil');
        if (pixBytes) {
          for (let i = 0; i < 256; i++) {
            const r = pixBytes[npix + i * 3], g = pixBytes[npix + i * 3 + 1], b = pixBytes[npix + i * 3 + 2];
            pal[i] = (((r << 24) | (g << 16) | (b << 8) | 255) >>> 0);
          }
        } else {
          for (let i = 0; i < 256; i++) {
            const vr = pixl[npix + i * 3], vg = pixl[npix + i * 3 + 1], vb = pixl[npix + i * 3 + 2];
            const r = vr.t === 'int' ? (Number(vr.v) & 255) : 0;
            const g = vg.t === 'int' ? (Number(vg.v) & 255) : 0;
            const b = vb.t === 'int' ? (Number(vb.v) & 255) : 0;
            pal[i] = (((r << 24) | (g << 16) | (b << 8) | 255) >>> 0);
          }
        }
      } else {
        const pl = reqT('gfx/blit-indexed', xs[2], 'list').v;
        if (pl.length === 768) {
          for (let i = 0; i < 256; i++) {
            const vr = pl[i * 3], vg = pl[i * 3 + 1], vb = pl[i * 3 + 2];
            const r = vr.t === 'int' ? (Number(vr.v) & 255) : 0;
            const g = vg.t === 'int' ? (Number(vg.v) & 255) : 0;
            const b = vb.t === 'int' ? (Number(vb.v) & 255) : 0;
            pal[i] = (((r << 24) | (g << 16) | (b << 8) | 255) >>> 0);
          }
        } else {
          const lim = Math.min(256, pl.length);
          for (let i = 0; i < lim; i++) pal[i] = gfxParseColor(pl[i]);
        }
      }
      const lim = Math.min(npix, plen);
      if (pixBytes) {
        for (let i = 0; i < lim; i++) fb.px[i] = pal[pixBytes[i]];
      } else {
        for (let i = 0; i < lim; i++) fb.px[i] = pal[pixl[i].t === 'int' ? (Number(pixl[i].v) & 255) : 0];
      }
      return xs[0];
    });
    defB('gfx/blit-rgb', '(gfx/blit-rgb fb bytes-or-path) -> fb', (xs) => {
      if (xs.length !== 2) throw new ShimuError('gfx/blit-rgb: expected 2 args, got ' + xs.length);
      const fb = gfxGetFb('gfx/blit-rgb', xs[0]);
      const npix = fb.w * fb.h;
      if (xs[1].t === 'list') {
        const bl = xs[1].v, lim = Math.min(npix, (bl.length / 3) | 0);
        for (let i = 0; i < lim; i++) {
          const r = gi('gfx/blit-rgb', bl[i * 3]) & 255, g = gi('gfx/blit-rgb', bl[i * 3 + 1]) & 255, b = gi('gfx/blit-rgb', bl[i * 3 + 2]) & 255;
          fb.px[i] = (((r << 24) | (g << 16) | (b << 8) | 255) >>> 0);
        }
        return xs[0];
      }
      if (xs[1].t === 'str') {
        const p = xs[1].v;
        reqCap('fs-read', 'gfx/blit-rgb', p);
        const raw = p ? (vfs.has(p) ? vfs.get(p) : vfs.get(pathNorm(p))) : undefined;
        if (raw === undefined) throw new ShimuError(`gfx/blit-rgb: cannot read '${p}'`);
        const bytes = raw instanceof Uint8Array ? raw : strToBytes(String(raw));
        const lim = Math.min(npix, (bytes.length / 3) | 0);
        for (let i = 0; i < lim; i++) {
          fb.px[i] = (((bytes[i * 3] << 24) | (bytes[i * 3 + 1] << 16) | (bytes[i * 3 + 2] << 8) | 255) >>> 0);
        }
        return xs[0];
      }
      throw new ShimuError('gfx/blit-rgb: expected RGB byte-list or file path string');
    });
    defB('gfx/to-bmp', '(gfx/to-bmp fb) -> bytes', (xs) => {
      const fb = gfxGetFb('gfx/to-bmp', xs[0]);
      const rb = fb.w * 3, pad = (4 - (rb & 3)) & 3, st = rb + pad, isz = st * fb.h, tot = 54 + isz;
      chargeAlloc(tot * 16 + tot);
      const b = new Uint8Array(tot);
      const dv = new DataView(b.buffer);
      b[0] = 66; b[1] = 77; dv.setUint32(2, tot, true); dv.setUint32(10, 54, true);
      dv.setUint32(14, 40, true); dv.setUint32(18, fb.w, true); dv.setUint32(22, fb.h, true);
      dv.setUint16(26, 1, true); dv.setUint16(28, 24, true); dv.setUint32(34, isz, true);
      for (let y = 0; y < fb.h; y++) {
        const srcOff = (fb.h - 1 - y) * fb.w, dstOff = 54 + y * st;
        for (let x = 0; x < fb.w; x++) {
          const c = fb.px[srcOff + x];
          b[dstOff + x * 3] = (c >>> 8) & 255; b[dstOff + x * 3 + 1] = (c >>> 16) & 255; b[dstOff + x * 3 + 2] = (c >>> 24) & 255;
        }
      }
      return mkList(Array.from(b, (v) => mkInt(v)));
    });
    defB('gfx/to-ppm', '(gfx/to-ppm fb) -> bytes', (xs) => {
      const fb = gfxGetFb('gfx/to-ppm', xs[0]);
      const hdr = strToBytes('P6\n' + fb.w + ' ' + fb.h + '\n255\n');
      chargeAlloc((hdr.length + fb.px.length * 3) * 16);
      const out = [];
      for (let i = 0; i < hdr.length; i++) out.push(mkInt(hdr[i]));
      for (let i = 0; i < fb.px.length; i++) {
        const c = fb.px[i];
        out.push(mkInt((c >>> 24) & 255), mkInt((c >>> 16) & 255), mkInt((c >>> 8) & 255));
      }
      return mkList(out);
    });
    defB('gfx/to-ansi', '(gfx/to-ansi fb [opts]) -> str', (xs) => {
      const fb = gfxGetFb('gfx/to-ansi', xs[0]);
      let mw = 0, mh = 0;
      if (xs.length >= 2 && xs[1].t === 'map') {
        if (xs[1].v.has('max_w')) mw = Number(xs[1].v.get('max_w').v);
        if (xs[1].v.has('max_h')) mh = Number(xs[1].v.get('max_h').v);
      }
      let tw = mw > 0 ? Math.min(fb.w, mw) : fb.w, th = mh > 0 ? Math.min(fb.h, mh * 2) : fb.h;
      tw = Math.max(1, tw); th = Math.max(1, th);
      chargeAlloc(Math.ceil(th / 2) * tw * 16);
      let out = '';
      for (let y = 0; y < th; y += 2) {
        chargeStep(Math.max(1, tw >> 4));
        const sy0 = Math.min(fb.h - 1, Math.trunc((y * fb.h) / th));
        const sy1 = y + 1 < th ? Math.min(fb.h - 1, Math.trunc(((y + 1) * fb.h) / th)) : -1;
        let lt = -1, lb = -1;
        for (let x = 0; x < tw; x++) {
          const sx = Math.min(fb.w - 1, Math.trunc((x * fb.w) / tw));
          const ct = (fb.px[sy0 * fb.w + sx] >>> 8) >>> 0;
          const cb = sy1 >= 0 ? ((fb.px[sy1 * fb.w + sx] >>> 8) >>> 0) : -2;
          if (ct !== lt || cb !== lb) {
            out += sy1 >= 0
              ? `\x1b[38;2;${(ct >>> 16) & 255};${(ct >>> 8) & 255};${ct & 255};48;2;${(cb >>> 16) & 255};${(cb >>> 8) & 255};${cb & 255}m`
              : `\x1b[38;2;${(ct >>> 16) & 255};${(ct >>> 8) & 255};${ct & 255};49m`;
            lt = ct; lb = cb;
          }
          out += '\u2580';
        }
        out += '\x1b[0m';
        if (y + 2 < th) out += '\n';
      }
      return mkStr(out);
    });
    defB('gfx/open', '(gfx/open w h [opts]) -> win', (xs) => {
      const w = gi('gfx/open', xs[0]), h = gi('gfx/open', xs[1]);
      const o = xs.length >= 3 && xs[2].t === 'map' ? xs[2].v : new Map();
      const title = o.has('title') ? o.get('title').v : 'shimu';
      const sc = o.has('scale') ? Math.max(1, Math.min(8, gi('gfx/open', o.get('scale')))) : 1;
      const hasDom = typeof document !== 'undefined' && opts.canvasContainer;
      const reqBk = o.has('backend') ? o.get('backend').v : 'auto';
      const bk = reqBk === 'auto' ? (hasDom ? 'browser' : 'headless') : reqBk;
      const id = gfxNextWin++;
      const win = { id, bk, w, h, scale: sc, title, evq: [], canvas: null, ctx: null, btns: 0, open: true };
      if (bk === 'browser' && hasDom) {
        const c = document.createElement('canvas');
        c.width = w; c.height = h; c.tabIndex = 0;
        c.style.cssText = 'image-rendering:pixelated;border:2px outset #fff;background:#111;display:block;max-width:100%;width:' + (w * sc) + 'px;height:' + (h * sc) + 'px';
        const pos = (e) => { const r = c.getBoundingClientRect(); return [Math.floor((e.clientX - r.left) * c.width / r.width), Math.floor((e.clientY - r.top) * c.height / r.height)]; };
        c.addEventListener('mousedown', (e) => { c.focus(); const [px, py] = pos(e); const b = e.button === 0 ? 1 : e.button === 1 ? 2 : 3; win.btns |= (1 << (b - 1)); win.evq.push(mkMap([['type', mkStr('mouse')], ['action', mkStr('down')], ['button', mkInt(b)], ['buttons', mkInt(win.btns)], ['x', mkInt(px)], ['y', mkInt(py)], ['ctrl', e.ctrlKey ? TRUE : FALSE], ['alt', e.altKey ? TRUE : FALSE], ['shift', e.shiftKey ? TRUE : FALSE]])); });
        c.addEventListener('mouseup', (e) => { const [px, py] = pos(e); const b = e.button === 0 ? 1 : e.button === 1 ? 2 : 3; win.btns &= ~(1 << (b - 1)); win.evq.push(mkMap([['type', mkStr('mouse')], ['action', mkStr('up')], ['button', mkInt(b)], ['buttons', mkInt(win.btns)], ['x', mkInt(px)], ['y', mkInt(py)], ['ctrl', e.ctrlKey ? TRUE : FALSE], ['alt', e.altKey ? TRUE : FALSE], ['shift', e.shiftKey ? TRUE : FALSE]])); });
        c.addEventListener('mousemove', (e) => { const [px, py] = pos(e); win.evq.push(mkMap([['type', mkStr('mouse')], ['action', mkStr(win.btns ? 'drag' : 'move')], ['button', mkInt(0)], ['buttons', mkInt(win.btns)], ['x', mkInt(px)], ['y', mkInt(py)], ['ctrl', e.ctrlKey ? TRUE : FALSE], ['alt', e.altKey ? TRUE : FALSE], ['shift', e.shiftKey ? TRUE : FALSE]])); });
        const pushKey = (act, e) => {
          const k = e.key === ' ' ? 'space' : e.key === 'Escape' ? 'esc' : e.key === 'ArrowLeft' ? 'left' : e.key === 'ArrowRight' ? 'right' : e.key === 'ArrowUp' ? 'up' : e.key === 'ArrowDown' ? 'down' : e.key;
          win.evq.push(mkMap([['type', mkStr('key')], ['action', mkStr(act)], ['key', mkStr(k)], ['code', mkInt(k.length === 1 ? k.charCodeAt(0) : 0)], ['ctrl', e.ctrlKey ? TRUE : FALSE], ['alt', e.altKey ? TRUE : FALSE], ['shift', e.shiftKey ? TRUE : FALSE]]));
        };
        c.addEventListener('keydown', (e) => { pushKey('down', e); });
        c.addEventListener('keyup', (e) => { pushKey('up', e); });
        opts.canvasContainer.appendChild(c);
        win.canvas = c; win.ctx = c.getContext('2d');
        if (opts.onCanvasPresent) opts.onCanvasPresent();
      }
      gfxWins.set(id, win);
      return mkMap([['id', mkInt(id)], ['backend', mkStr(bk)], ['w', mkInt(w)], ['h', mkInt(h)], ['scale', mkInt(sc)], ['title', mkStr(title)]]);
    });
    defB('gfx/present', '(gfx/present win fb) -> true', (xs) => {
      const idv = reqT('gfx/present', xs[0], 'map').v.get('id');
      const win = idv && gfxWins.get(Number(idv.v));
      if (!win) throw new ShimuError('gfx/present: invalid window');
      const fb = gfxGetFb('gfx/present', xs[1]);
      if (win.ctx) {
        if (win.canvas.width !== fb.w) win.canvas.width = fb.w;
        if (win.canvas.height !== fb.h) win.canvas.height = fb.h;
        const img = win.ctx.createImageData(fb.w, fb.h);
        const d = img.data;
        for (let i = 0; i < fb.px.length; i++) {
          const c = fb.px[i];
          d[i * 4] = (c >>> 24) & 255; d[i * 4 + 1] = (c >>> 16) & 255; d[i * 4 + 2] = (c >>> 8) & 255; d[i * 4 + 3] = 255;
        }
        win.ctx.putImageData(img, 0, 0);
        if (opts.onCanvasPresent) opts.onCanvasPresent();
      }
      return TRUE;
    });
    defB('gfx/push-event', '(gfx/push-event win ev) -> true', (xs) => {
      const idv = reqT('gfx/push-event', xs[0], 'map').v.get('id');
      const win = idv && gfxWins.get(Number(idv.v));
      if (!win) throw new ShimuError('gfx/push-event: invalid window');
      win.evq.push(reqT('gfx/push-event', xs[1], 'map'));
      return TRUE;
    });
    defB('gfx/poll-event', '(gfx/poll-event win [ms]) -> ev|nil', (xs) => {
      const idv = reqT('gfx/poll-event', xs[0], 'map').v.get('id');
      const win = idv && gfxWins.get(Number(idv.v));
      if (!win) throw new ShimuError('gfx/poll-event: invalid window');
      return win.evq.length ? win.evq.shift() : NIL;
    });
    defB('gfx/set-title', '(gfx/set-title win title) -> true', (xs) => {
      const idv = reqT('gfx/set-title', xs[0], 'map').v.get('id');
      const win = idv && gfxWins.get(Number(idv.v));
      if (!win) throw new ShimuError('gfx/set-title: invalid window');
      win.title = reqT('gfx/set-title', xs[1], 'str').v;
      return TRUE;
    });
    defB('gfx/close', '(gfx/close win) -> true', (xs) => {
      const idv = reqT('gfx/close', xs[0], 'map').v.get('id');
      if (idv && gfxWins.has(Number(idv.v))) { gfxWins.get(Number(idv.v)).open = false; gfxWins.delete(Number(idv.v)); }
      return TRUE;
    });
    defB('gfx/loop', '(gfx/loop win fps step-fn) -> int', (xs, env) => {
      const idv = reqT('gfx/loop', xs[0], 'map').v.get('id');
      const win = idv && gfxWins.get(Number(idv.v));
      if (!win) throw new ShimuError('gfx/loop: invalid window');
      const fps = gi('gfx/loop', xs[1]);
      if (fps < 1 || fps > 240) throw new ShimuError('gfx/loop: fps must be 1..240');
      if (xs.length < 3 || !xs[2]) throw new ShimuError('gfx/loop: expected 3 args');
      const fn = xs[2];
      if (fn.t !== 'fn' && fn.t !== 'builtin') throw new ShimuError('gfx/loop: expected callable step function');
      if (win.bk === 'browser' && typeof requestAnimationFrame === 'function') {
        const minDt = 1000 / fps;
        let frame = 0, lastT = 0;
        const state = { cancelled: false, rafId: 0 };
        activeRafs.add(state);
        const tick = (now) => {
          if (state.cancelled || !win.open) { activeRafs.delete(state); return; }
          if (!lastT || now - lastT >= minDt - 1) {
            lastT = now;
            try {
              const rv = withFuelHook(() => callFn(fn, [mkInt(frame++)], env));
              if (rv.t === 'nil' || (rv.t === 'bool' && !rv.v) || !win.open) { activeRafs.delete(state); return; }
            } catch (err) { activeRafs.delete(state); if (opts.onAsyncError) opts.onAsyncError(err); return; }
          }
          state.rafId = requestAnimationFrame(tick);
        };
        state.rafId = requestAnimationFrame(tick);
        return mkInt(0);
      }
      let frame = 0;
      while (win.open) {
        chargeStep(1);
        const rv = callFn(fn, [mkInt(frame++)], env);
        if (rv.t === 'nil' || (rv.t === 'bool' && !rv.v) || !win.open) break;
      }
      return mkInt(frame);
    });

    // ---- Tier-1 Parity Builtins (Core, Random, Audio, List, Str, Map, Set, Math, Bit, Path, Glob, JSON, UTF-8, Bytes, Sys) ----
    // Core
    defB('type', '(type x) -> str', (xs) => {
      if (xs.length !== 1) throw new ShimuError('type: expected 1 arg, got ' + xs.length);
      const t = xs[0].t;
      return mkStr(t === 'builtin' ? 'fn' : t);
    });
    defB('macro?', '(macro? x) -> bool', (xs) => mkBool(req1('macro?', xs).t === 'macro'));
    defB('entries', '(entries m) -> list', (xs) => {
      const m = reqT('entries', xs[0], 'map').v;
      const out = [];
      for (const [k, v] of m) out.push(mkList([mkStrFromBytes(rawKeyToBytes(k)), v]));
      return mkList(out);
    });
    defB('get-in', '(get-in m path [default]) -> val', (xs) => {
      const path = reqT('get-in', xs[1], 'list').v;
      const defv = xs.length >= 3 ? xs[2] : NIL;
      let cur = xs[0];
      for (const seg of path) {
        if (cur.t === 'record') {
          if (seg.t !== 'str') return defv;
          const idx = cur.td.nameToIdx.get(requireValidUtf8('get-in', seg));
          if (idx === undefined) return defv;
          cur = cur.slots[idx];
        } else if (cur.t === 'map') {
          const k = valToMapKey(seg);
          if (!cur.v.has(k)) return defv;
          cur = cur.v.get(k);
        } else if (cur.t === 'list') {
          if (seg.t !== 'int') return defv;
          const idx = Number(seg.v);
          if (idx < 0 || idx >= cur.v.length) return defv;
          cur = cur.v[idx];
        } else {
          return defv;
        }
      }
      return cur;
    });
    function assocInRec(cur, path, idx, val, env) {
      if (idx > 512) throw new ShimuError('assoc-in: nesting limit exceeded');
      chargeStep(1);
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
      if (xs.length !== 3) throw new ShimuError('assoc-in: expected 3 args');
      const path = reqT('assoc-in', xs[1], 'list').v;
      if (path.length === 0) return xs[2];
      if (path.length > 512) throw new ShimuError('assoc-in: path depth exceeded 512');
      return assocInRec(xs[0], path, 0, xs[2], env);
    });
    defB('update', '(update data k f) -> new data with (f old)', (xs, env) => {
      if (xs.length !== 3) throw new ShimuError('update: expected 3 args, got ' + xs.length);
      const fn = xs[2];
      if (!fn || (fn.t !== 'fn' && fn.t !== 'builtin')) throw new ShimuError('update: expected callable');
      if (xs[0].t === 'record') {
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
      const m = xs[0].t === 'nil' ? mkMap() : mkMap(reqT('update', xs[0], 'map').v);
      const k = valToMapKey(xs[1]);
      const cur = m.v.has(k) ? m.v.get(k) : NIL;
      m.v.set(k, callFn(fn, [cur], env));
      return m;
    });
    defB('update-in', '(update-in data path f) -> new data with (f old)', (xs, env) => {
      if (xs.length !== 3) throw new ShimuError('update-in: expected 3 args, got ' + xs.length);
      const path = reqT('update-in', xs[1], 'list').v;
      const fn = xs[2];
      if (!fn || (fn.t !== 'fn' && fn.t !== 'builtin')) throw new ShimuError('update-in: expected callable');
      if (path.length === 0) throw new ShimuError('update-in: path must be non-empty');
      let cur = xs[0];
      for (const seg of path) {
        if (cur && cur.t === 'record') {
          const kStr = reqRecordKey('update-in', seg);
          const fi = cur.td.nameToIdx.get(kStr);
          if (fi === undefined) throw new ShimuError('update-in: undeclared field "' + kStr + '"');
          cur = cur.slots[fi];
        } else if (cur && cur.t === 'map') { const k = valToMapKey(seg); cur = cur.v.has(k) ? cur.v.get(k) : NIL; }
        else { cur = NIL; break; }
      }
      const nv = callFn(fn, [cur], env);
      return assocInRec(xs[0], path, 0, nv, env);
    });
    defB('select-keys', '(select-keys m ks) -> map', (xs) => {
      const m = reqT('select-keys', xs[0], 'map').v;
      const ks = reqT('select-keys', xs[1], 'list').v;
      const out = mkMap();
      for (const kv of ks) { const k = valToMapKey(kv); if (m.has(k)) mapSetCharged(out, k, m.get(k)); }
      return out;
    });
    defB('omit-keys', '(omit-keys m ks) -> map', (xs) => {
      const m = mkMap(reqT('omit-keys', xs[0], 'map').v);
      const ks = reqT('omit-keys', xs[1], 'list').v;
      for (const kv of ks) m.v.delete(valToMapKey(kv));
      return m;
    });
    defB('zip-map', '(zip-map ks vs) -> map', (xs) => {
      const ks = reqT('zip-map', xs[0], 'list').v, vs = reqT('zip-map', xs[1], 'list').v;
      const n = Math.min(ks.length, vs.length), m = mkMap();
      chargeAlloc(n * 32);
      for (let i = 0; i < n; i++) m.v.set(valToMapKey(ks[i]), vs[i]);
      return m;
    });
    defB('dbg', '(dbg label val) -> val', (xs) => {
      if (xs.length < 1) throw new ShimuError('dbg: expected 1..2 args');
      if (xs.length === 1) { stderr.push('[dbg] ' + valToStr(xs[0], true) + '\n'); return xs[0]; }
      stderr.push('[dbg ' + valToStr(xs[0], false) + '] ' + valToStr(xs[1], true) + '\n');
      return xs[1];
    });
    defB('assert-eq', '(assert-eq actual expected [msg]) -> true', (xs) => {
      if (xs.length < 2) throw new ShimuError('assert-eq: expected 2..3 args');
      if (!deepEq(xs[0], xs[1])) {
        const prefix = xs[2] ? valToStr(xs[2], false) + ': ' : '';
        throw new ShimuError(prefix + 'expected ' + valToStr(xs[1], true) + ', got ' + valToStr(xs[0], true));
      }
      return TRUE;
    });

    // Deterministic SplitMix64 PRNG & UUID
    let randState = 0n, randSeeded = false;
    function randNextU64() {
      if (!randSeeded) {
        randSeeded = true;
        randState = (BigInt(Math.floor(Date.now() / 1000)) * 6364136223846793005n + 1442695040888963407n) & I64_MASK;
      }
      randState = (randState + 0x9e3779b97f4a7c15n) & I64_MASK;
      let z = randState;
      z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & I64_MASK;
      z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & I64_MASK;
      return (z ^ (z >> 31n)) & I64_MASK;
    }
    defB('rand/seed', '(rand/seed n) -> nil', (xs) => {
      if (xs.length !== 1) throw new ShimuError('rand/seed: expected 1 arg');
      randState = BigInt.asUintN(64, reqT('rand/seed', xs[0], 'int').v);
      randSeeded = true;
      return NIL;
    });
    defB('rand/int', '(rand/int [lo] hi) -> int', (xs) => {
      let lo = 0n, hi = 0n;
      if (xs.length === 1) { hi = reqT('rand/int', xs[0], 'int').v; }
      else if (xs.length === 2) { lo = reqT('rand/int', xs[0], 'int').v; hi = reqT('rand/int', xs[1], 'int').v; }
      else throw new ShimuError('rand/int: expected 1 or 2 args');
      if (hi <= lo) throw new ShimuError('rand/int: hi must be > lo');
      const uspan = hi - lo;
      if (uspan > I64_MAX) throw new ShimuError('rand/int: range overflow');
      const u63 = randNextU64() & 0x7fffffffffffffffn;
      return mkInt(lo + (u63 % uspan));
    });
    defB('uuid/v4', '(uuid/v4) -> str', () => {
      const b = new Uint8Array(16);
      if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
        crypto.getRandomValues(b);
      } else {
        const r1 = randNextU64(), r2 = randNextU64();
        for (let i = 0; i < 8; i++) { b[i] = Number((r1 >> BigInt(i * 8)) & 0xffn); b[i + 8] = Number((r2 >> BigInt(i * 8)) & 0xffn); }
      }
      b[6] = (b[6] & 0x0f) | 0x40;
      b[8] = (b[8] & 0x3f) | 0x80;
      const h = bytesToHex(b);
      return mkStr(h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20));
    });
    defB('uuid/valid?', '(uuid/valid? s) -> bool', (xs) => {
      const s = reqT('uuid/valid?', xs[0], 'str').v;
      return mkBool(/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(s));
    });

    // Audio parity: audio/seq & audio/wav-decode
    function audioSynthOne(wave, sr, dur, amp, freqHz, seedVal, outArr) {
      const ns = Math.floor(sr * dur / 1000);
      if (ns <= 0) return;
      let rng = (seedVal | 0) || 1;
      for (let i = 0; i < ns; i++) {
        const ph = (i * freqHz / sr) % 1;
        let v = 0;
        if (wave === 'square') v = ph < 0.5 ? 1 : -1;
        else if (wave === 'saw') v = 2 * ph - 1;
        else if (wave === 'triangle') v = ph < 0.5 ? (4 * ph - 1) : (3 - 4 * ph);
        else if (wave === 'noise') { rng = (Math.imul(rng, 1664525) + 1013904223) | 0; v = ((rng >>> 16) / 32768) - 1; }
        else v = Math.sin(2 * Math.PI * ph);
        const env = (i < 64 ? i / 64 : (i > ns - 64 ? (ns - i) / 64 : 1));
        outArr.push(mkInt(Math.max(-32768, Math.min(32767, Math.round(v * env * (amp / 1000) * 32767)))));
      }
    }
    defB('audio/seq', '(audio/seq mml [opts]) -> sample-list', (xs) => {
      if (xs.length < 1 || xs.length > 2) throw new ShimuError('audio/seq: expected 1 or 2 args');
      const mml = reqT('audio/seq', xs[0], 'str').v;
      const m = xs.length === 2 ? reqT('audio/seq', xs[1], 'map').v : new Map();
      const wave = m.has('wave') ? reqT('audio/seq', m.get('wave'), 'str').v : 'sine';
      const sr = m.has('sample_rate') ? gi('audio/seq', m.get('sample_rate')) : 22050;
      if (sr < 8000 || sr > 48000) throw new ShimuError('audio/seq: sample_rate must be 8000..48000');
      const amp = m.has('amp') ? gi('audio/seq', m.get('amp')) : 500;
      const seedVal = m.has('seed') ? gi('audio/seq', m.get('seed')) : 1;
      let baseDur = 150;
      if (m.has('tempo')) {
        const tempo = gi('audio/seq', m.get('tempo'));
        if (tempo < 20 || tempo > 600) throw new ShimuError('audio/seq: tempo must be 20..600');
        baseDur = Math.floor(60000 / tempo);
      }
      if (m.has('duration_ms')) {
        baseDur = gi('audio/seq', m.get('duration_ms'));
        if (baseDur < 1 || baseDur > 60000) throw new ShimuError('audio/seq: duration_ms must be 1..60000');
      }
      const tokens = mml.split(/[ \t\r\n]+/).filter((t) => t.length > 0);
      const out = [];
      let total = 0;
      for (const tok of tokens) {
        const ci = tok.indexOf(':');
        const notePart = ci >= 0 ? tok.slice(0, ci) : tok;
        let dur = baseDur;
        if (ci >= 0) {
          const ds = tok.slice(ci + 1);
          if (!/^[0-9]+$/.test(ds)) throw new ShimuError("audio/seq: invalid step duration in '" + tok + "'");
          dur = Number(ds);
          if (dur < 1 || dur > 60000) throw new ShimuError("audio/seq: invalid step duration in '" + tok + "'");
        }
        const ns = Math.floor(sr * dur / 1000);
        if (total + ns > 2646000) throw new ShimuError('audio/seq: output exceeds 2646000 sample limit');
        chargeAlloc(ns * 16);
        chargeStep(Math.ceil(ns / 32));
        total += ns;
        if (notePart === 'R' || notePart === 'r' || notePart === '-') {
          for (let k = 0; k < ns; k++) out.push(mkInt(0));
        } else {
          const freqHz = audioNoteToMhz(mkStr(notePart)) / 1000;
          audioSynthOne(wave, sr, dur, amp, freqHz, seedVal, out);
        }
      }
      return mkList(out);
    });
    defB('audio/wav-decode', '(audio/wav-decode wav-bytes) -> {sample_rate,channels,bits,samples}', (xs) => {
      const buf = valToU8('audio/wav-decode', xs[0]);
      if (buf.length < 44 || buf.length > 16777216) throw new ShimuError('audio/wav-decode: invalid WAV size');
      if (buf[0] !== 82 || buf[1] !== 73 || buf[2] !== 70 || buf[3] !== 70 ||
          buf[8] !== 87 || buf[9] !== 65 || buf[10] !== 86 || buf[11] !== 69) {
        throw new ShimuError('audio/wav-decode: missing RIFF/WAVE header');
      }
      const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
      let pos = 12, fmtFound = false, dataOff = -1, dataLen = 0;
      let audioFmt = 0, ch = 0, sr = 0, bits = 0;
      while (pos + 8 <= buf.length) {
        const id = String.fromCharCode(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
        const csz = dv.getUint32(pos + 4, true);
        pos += 8;
        if (pos + csz > buf.length) throw new ShimuError('audio/wav-decode: truncated chunk');
        if (id === 'fmt ') {
          if (csz < 16) throw new ShimuError('audio/wav-decode: truncated fmt chunk');
          audioFmt = dv.getUint16(pos, true);
          ch = dv.getUint16(pos + 2, true);
          sr = dv.getUint32(pos + 4, true);
          bits = dv.getUint16(pos + 14, true);
          fmtFound = true;
        } else if (id === 'data') {
          dataOff = pos; dataLen = csz;
        }
        pos += csz + (csz & 1);
      }
      if (!fmtFound || dataOff < 0) throw new ShimuError('audio/wav-decode: missing fmt or data chunk');
      if (audioFmt !== 1 || bits !== 16 || (ch !== 1 && ch !== 2)) throw new ShimuError('audio/wav-decode: only 16-bit PCM mono/stereo supported');
      const ns = Math.floor(dataLen / 2);
      if (ns > 2646000) throw new ShimuError('audio/wav-decode: exceeds 2646000 sample limit');
      chargeStep(Math.max(1, ns >> 6)); chargeAlloc(ns * 16);
      const samples = new Array(ns);
      for (let i = 0; i < ns; i++) samples[i] = mkInt(dv.getInt16(dataOff + i * 2, true));
      return mkMap([['sample_rate', mkInt(sr)], ['channels', mkInt(ch)], ['bits', mkInt(bits)], ['samples', mkList(samples)]]);
    });

    // Complete List Parity (54/54)
    defB('list/take-last', '(list/take-last xs n) -> list', (xs) => {
      const a = reqT('list/take-last', xs[0], 'list').v;
      const n = Math.max(0, Number(reqT('list/take-last', xs[1], 'int').v));
      return mkList(n === 0 ? [] : a.slice(Math.max(0, a.length - n)));
    });
    defB('list/drop-last', '(list/drop-last xs n) -> list', (xs) => {
      const a = reqT('list/drop-last', xs[0], 'list').v;
      const n = Math.max(0, Number(reqT('list/drop-last', xs[1], 'int').v));
      return mkList(a.slice(0, Math.max(0, a.length - n)));
    });
    defB('list/split-at', '(list/split-at xs n) -> (take drop)', (xs) => {
      const a = reqT('list/split-at', xs[0], 'list').v;
      const n = Math.max(0, Number(reqT('list/split-at', xs[1], 'int').v));
      return mkList([mkList(a.slice(0, n)), mkList(a.slice(n))]);
    });
    defB('list/all?', '(list/all? pred xs) -> bool', (xs, env) => mkBool(reqT('list/all?', xs[1], 'list').v.every((el) => isTruthy(callFn(xs[0], [el], env)))));
    defB('list/any?', '(list/any? pred xs) -> bool', (xs, env) => mkBool(reqT('list/any?', xs[1], 'list').v.some((el) => isTruthy(callFn(xs[0], [el], env)))));
    defB('list/find', '(list/find pred xs) -> val', (xs, env) => {
      for (const el of reqT('list/find', xs[1], 'list').v) if (isTruthy(callFn(xs[0], [el], env))) return el;
      return NIL;
    });
    defB('list/find-index', '(list/find-index pred xs) -> int', (xs, env) => {
      const a = reqT('list/find-index', xs[1], 'list').v;
      for (let i = 0; i < a.length; i++) if (isTruthy(callFn(xs[0], [a[i]], env))) return mkInt(i);
      return mkInt(-1);
    });
    defB('list/index-of', '(list/index-of xs item) -> int', (xs) => {
      const a = reqT('list/index-of', xs[0], 'list').v;
      for (let i = 0; i < a.length; i++) if (deepEq(a[i], xs[1])) return mkInt(i);
      return mkInt(-1);
    });
    defB('list/count', '(list/count pred xs) -> int', (xs, env) => {
      let c = 0;
      for (const el of reqT('list/count', xs[1], 'list').v) if (isTruthy(callFn(xs[0], [el], env))) c++;
      return mkInt(c);
    });
    defB('list/compact', '(list/compact xs) -> list', (xs) => mkList(reqT('list/compact', xs[0], 'list').v.filter((el) => isTruthy(el))));
    defB('list/dedupe', '(list/dedupe xs) -> list', (xs) => {
      const a = reqT('list/dedupe', xs[0], 'list').v, out = [];
      for (const el of a) if (out.length === 0 || !deepEq(out[out.length - 1], el)) out.push(el);
      return mkList(out);
    });
    defB('list/reject', '(list/reject pred xs) -> list', (xs, env) => mkList(reqT('list/reject', xs[1], 'list').v.filter((el) => !isTruthy(callFn(xs[0], [el], env)))));
    defB('list/chunk', '(list/chunk xs n) -> list', (xs) => {
      const a = reqT('list/chunk', xs[0], 'list').v, n = gi('list/chunk', xs[1]);
      if (n <= 0) throw new ShimuError('list/chunk: size must be > 0');
      const out = [];
      for (let i = 0; i < a.length; i += n) out.push(mkList(a.slice(i, i + n)));
      return mkList(out);
    });
    defB('list/window', '(list/window xs n) -> list', (xs) => {
      const a = reqT('list/window', xs[0], 'list').v, n = gi('list/window', xs[1]);
      if (n <= 0) throw new ShimuError('list/window: size must be > 0');
      const cnt = a.length >= n ? (a.length - n + 1) : 0;
      chargeStep(Math.ceil((cnt * n) / 64));
      chargeAlloc(cnt * (n * 16 + 24));
      const out = [];
      for (let i = 0; i + n <= a.length; i++) { chargeStep(1); out.push(mkList(a.slice(i, i + n))); }
      return mkList(out);
    });
    defB('list/flatten-deep', '(list/flatten-deep xs) -> list', (xs) => {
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
    });
    defB('list/group-by', '(list/group-by key-fn xs) -> map', (xs, env) => {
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
    });
    defB('list/frequencies-by', '(list/frequencies-by key-fn xs) -> map', (xs, env) => {
      const m = mkMap();
      for (const el of reqT('list/frequencies-by', xs[1], 'list').v) {
        chargeStep(); chargeAlloc(32);
        const k = valToMapKey(callFn(xs[0], [el], env));
        m.v.set(k, mkInt((m.v.has(k) ? m.v.get(k).v : 0n) + 1n));
      }
      return m;
    });
    defB('list/partition', '(list/partition pred xs) -> (matched unmatched)', (xs, env) => {
      const yes = [], no = [];
      for (const el of reqT('list/partition', xs[1], 'list').v) {
        if (isTruthy(callFn(xs[0], [el], env))) yes.push(el); else no.push(el);
      }
      return mkList([mkList(yes), mkList(no)]);
    });
    defB('list/zip-with', '(list/zip-with f xs ys) -> list', (xs, env) => {
      const a = reqT('list/zip-with', xs[1], 'list').v, b = reqT('list/zip-with', xs[2], 'list').v;
      const n = Math.min(a.length, b.length), out = [];
      for (let i = 0; i < n; i++) out.push(callFn(xs[0], [a[i], b[i]], env));
      return mkList(out);
    });
    defB('list/interleave', '(list/interleave xs ys) -> list', (xs) => {
      const a = reqT('list/interleave', xs[0], 'list').v, b = reqT('list/interleave', xs[1], 'list').v;
      const n = Math.min(a.length, b.length), out = [];
      for (let i = 0; i < n; i++) { out.push(a[i]); out.push(b[i]); }
      return mkList(out);
    });
    defB('list/interpose', '(list/interpose sep xs) -> list', (xs) => {
      const a = reqT('list/interpose', xs[1], 'list').v, out = [];
      for (let i = 0; i < a.length; i++) { if (i > 0) out.push(xs[0]); out.push(a[i]); }
      return mkList(out);
    });
    defB('list/init', '(list/init xs) -> list', (xs) => {
      const a = reqT('list/init', xs[0], 'list').v;
      return mkList(a.length <= 1 ? [] : a.slice(0, -1));
    });
    defB('list/rotate', '(list/rotate xs n) -> list', (xs) => {
      const a = reqT('list/rotate', xs[0], 'list').v;
      if (a.length === 0) return mkList([]);
      const n = Number(reqT('list/rotate', xs[1], 'int').v % BigInt(a.length));
      const k = ((n % a.length) + a.length) % a.length;
      return mkList([...a.slice(k), ...a.slice(0, k)]);
    });
    defB('list/scan', '(list/scan f init xs) -> list', (xs, env) => {
      const a = reqT('list/scan', xs[2], 'list').v;
      let acc = xs[1];
      const out = [acc];
      for (const el of a) { acc = callFn(xs[0], [acc, el], env); out.push(acc); }
      return mkList(out);
    });
    defB('list/take-while', '(list/take-while pred xs) -> list', (xs, env) => {
      const out = [];
      for (const el of reqT('list/take-while', xs[1], 'list').v) {
        if (!isTruthy(callFn(xs[0], [el], env))) break;
        out.push(el);
      }
      return mkList(out);
    });
    defB('list/drop-while', '(list/drop-while pred xs) -> list', (xs, env) => {
      const a = reqT('list/drop-while', xs[1], 'list').v;
      let i = 0;
      while (i < a.length && isTruthy(callFn(xs[0], [a[i]], env))) i++;
      return mkList(a.slice(i));
    });
    defB('list/span', '(list/span pred xs) -> (take-while drop-while)', (xs, env) => {
      const a = reqT('list/span', xs[1], 'list').v;
      let i = 0;
      while (i < a.length && isTruthy(callFn(xs[0], [a[i]], env))) i++;
      return mkList([mkList(a.slice(0, i)), mkList(a.slice(i))]);
    });
    defB('list/transpose', '(list/transpose rows) -> list', (xs) => {
      const rows = reqT('list/transpose', xs[0], 'list').v;
      if (rows.length === 0) return mkList([]);
      let minLen = Infinity;
      for (const r of rows) { const rv = reqT('list/transpose', r, 'list').v; if (rv.length < minLen) minLen = rv.length; }
      const out = [];
      for (let c = 0; c < minLen; c++) out.push(mkList(rows.map((r) => r.v[c])));
      return mkList(out);
    });
    defB('list/product', '(list/product xs) -> int', (xs) => {
      if (xs.length !== 1) throw new ShimuError('list/product: expected 1 arg, got ' + xs.length);
      let p = 1n;
      for (const el of reqT('list/product', xs[0], 'list').v) p = i64(p * reqT('list/product', el, 'int').v);
      return mkInt(p);
    });
    defB('list/sort-with', '(list/sort-with cmp xs) -> list', (xs, env) => {
      const pairs = reqT('list/sort-with', xs[1], 'list').v.map((el, i) => [el, i]);
      pairs.sort((a, b) => {
        const r = callFn(xs[0], [a[0], b[0]], env);
        const d = r.t === 'int' ? (r.v < 0n ? -1 : r.v > 0n ? 1 : 0) : (isTruthy(r) ? -1 : 1);
        return d !== 0 ? d : (a[1] - b[1]);
      });
      return mkList(pairs.map((p) => p[0]));
    });
    defB('list/min-by', '(list/min-by key-fn xs) -> val', (xs, env) => {
      const a = reqT('list/min-by', xs[1], 'list').v;
      if (a.length === 0) return NIL;
      let best = a[0], bestK = callFn(xs[0], [a[0]], env);
      for (let i = 1; i < a.length; i++) {
        const k = callFn(xs[0], [a[i]], env);
        const d = (k.t === 'str' && bestK.t === 'str') ? cmpStrBytes(k, bestK) : (k.v < bestK.v ? -1 : k.v > bestK.v ? 1 : 0);
        if (d < 0) { best = a[i]; bestK = k; }
      }
      return best;
    });
    defB('list/max-by', '(list/max-by key-fn xs) -> val', (xs, env) => {
      const a = reqT('list/max-by', xs[1], 'list').v;
      if (a.length === 0) return NIL;
      let best = a[0], bestK = callFn(xs[0], [a[0]], env);
      for (let i = 1; i < a.length; i++) {
        const k = callFn(xs[0], [a[i]], env);
        const d = (k.t === 'str' && bestK.t === 'str') ? cmpStrBytes(k, bestK) : (k.v < bestK.v ? -1 : k.v > bestK.v ? 1 : 0);
        if (d > 0) { best = a[i]; bestK = k; }
      }
      return best;
    });
    defB('list/distinct-by', '(list/distinct-by key-fn xs) -> list', (xs, env) => {
      const seenS = new Set(), seenC = [], out = [];
      for (const el of reqT('list/distinct-by', xs[1], 'list').v) {
        const k = callFn(xs[0], [el], env);
        const sk = valScalarKey(k);
        if (sk !== null) {
          if (!seenS.has(sk)) { seenS.add(sk); out.push(el); }
        } else {
          chargeStep(Math.max(1, seenC.length >> 3));
          if (!seenC.some((s) => deepEq(s, k))) { seenC.push(k); out.push(el); }
        }
      }
      return mkListOwn(out);
    });
    defB('list/index-by', '(list/index-by key-fn xs) -> map', (xs, env) => {
      const m = mkMap();
      for (const el of reqT('list/index-by', xs[1], 'list').v) { chargeStep(); mapSetCharged(m, valToMapKey(callFn(xs[0], [el], env)), el); }
      return m;
    });

    // Complete String Parity (57/57)
    const STR_PAD_MAX = 16777216;
    function strPadHelper(fn, xs) {
      const sb = valStrBytes(reqT(fn, xs[0], 'str'));
      const w = reqT(fn, xs[1], 'int').v;
      if (w > BigInt(STR_PAD_MAX)) throw new ShimuError(fn + ': width exceeds limit');
      const width = Number(w);
      const chb = xs.length >= 3 ? valStrBytes(reqT(fn, xs[2], 'str')) : strToBytes(' ');
      if (chb.length === 0) throw new ShimuError(fn + ': pad string must be non-empty');
      if (width <= sb.length) return xs[0];
      chargeAlloc(width);
      const need = width - sb.length;
      const fillBytes = (n) => {
        const out = new Uint8Array(n);
        for (let i = 0; i < n; i++) out[i] = chb[i % chb.length];
        return out;
      };
      const out = new Uint8Array(width);
      if (fn === 'str/pad-left') {
        out.set(fillBytes(need), 0);
        out.set(sb, need);
      } else if (fn === 'str/pad-right') {
        out.set(sb, 0);
        out.set(fillBytes(need), sb.length);
      } else {
        const left = Math.floor(need / 2), right = need - left;
        out.set(fillBytes(left), 0);
        out.set(sb, left);
        out.set(fillBytes(right), left + sb.length);
      }
      return mkStrFromBytes(out);
    }
    defB('str/pad-left', '(str/pad-left s width [ch]) -> str', (xs) => strPadHelper('str/pad-left', xs));
    defB('str/pad-right', '(str/pad-right s width [ch]) -> str', (xs) => strPadHelper('str/pad-right', xs));
    defB('str/pad-center', '(str/pad-center s width [ch]) -> str', (xs) => strPadHelper('str/pad-center', xs));
    defB('str/reverse', '(str/reverse s) -> str', (xs) => {
      const b = valStrBytes(reqT('str/reverse', xs[0], 'str'));
      const out = new Uint8Array(b.length);
      for (let i = 0; i < b.length; i++) out[i] = b[b.length - 1 - i];
      return mkStrFromBytes(out);
    });
    defB('str/truncate', '(str/truncate s max-len [ellipsis]) -> str', (xs) => {
      const sb = valStrBytes(reqT('str/truncate', xs[0], 'str'));
      const maxLen = Math.max(0, Number(reqT('str/truncate', xs[1], 'int').v));
      const ell = xs.length >= 3 ? valStrBytes(reqT('str/truncate', xs[2], 'str')) : strToBytes('...');
      if (sb.length <= maxLen) return xs[0];
      if (maxLen <= ell.length) return mkStrFromBytes(ell.subarray(0, maxLen));
      const out = new Uint8Array(maxLen);
      out.set(sb.subarray(0, maxLen - ell.length), 0);
      out.set(ell, maxLen - ell.length);
      return mkStrFromBytes(out);
    });
    defB('str/blank?', '(str/blank? s) -> bool', (xs) => {
      const b = valStrBytes(reqT('str/blank?', xs[0], 'str'));
      for (let i = 0; i < b.length; i++) if (!isAsciiWs(b[i])) return FALSE;
      return TRUE;
    });
    defB('str/trim-left', '(str/trim-left s) -> str', (xs) => {
      const b = valStrBytes(reqT('str/trim-left', xs[0], 'str'));
      let i = 0; while (i < b.length && isAsciiWs(b[i])) i++;
      return mkStrFromBytes(b.subarray(i));
    });
    defB('str/trim-right', '(str/trim-right s) -> str', (xs) => {
      const b = valStrBytes(reqT('str/trim-right', xs[0], 'str'));
      let e = b.length; while (e > 0 && isAsciiWs(b[e - 1])) e--;
      return mkStrFromBytes(b.subarray(0, e));
    });
    defB('str/capitalize', '(str/capitalize s) -> str', (xs) => {
      const s = reqT('str/capitalize', xs[0], 'str').v;
      return mkStr(s.length === 0 ? '' : s[0].toUpperCase() + s.slice(1).toLowerCase());
    });
    defB('str/title', '(str/title s) -> str', (xs) => {
      const s = reqT('str/title', xs[0], 'str').v;
      let out = '', inW = false;
      for (let i = 0; i < s.length; i++) {
        const c = s[i];
        if (/[A-Za-z0-9]/.test(c)) { out += inW ? c.toLowerCase() : c.toUpperCase(); inW = true; }
        else { out += c; inW = false; }
      }
      return mkStr(out);
    });
    defB('str/lines', '(str/lines s) -> list', (xs) => {
      const s = reqT('str/lines', xs[0], 'str').v;
      if (s.length === 0) return mkList([]);
      const lines = s.replace(/\r\n/g, '\n').split('\n');
      if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
      return mkList(lines.map(mkStr));
    });
    defB('str/count', '(str/count s sub) -> int', (xs) => {
      const a = valStrBytes(reqT('str/count', xs[0], 'str')), b = valStrBytes(reqT('str/count', xs[1], 'str'));
      if (b.length === 0) return mkInt(0);
      let c = 0, pos = 0;
      while (true) { const hit = bytesIndexOf(a, b, pos); if (hit < 0) break; c++; pos = hit + b.length; }
      return mkInt(c);
    });
    defB('str/compare', '(str/compare a b) -> int', (xs) => {
      const d = cmpStrBytes(reqT('str/compare', xs[0], 'str'), reqT('str/compare', xs[1], 'str'));
      return mkInt(d < 0 ? -1 : d > 0 ? 1 : 0);
    });
    defB('str/byte-at', '(str/byte-at s idx) -> int', (xs) => {
      const b = valStrBytes(reqT('str/byte-at', xs[0], 'str'));
      let idx = Number(reqT('str/byte-at', xs[1], 'int').v);
      if (idx < 0) idx += b.length;
      if (idx < 0 || idx >= b.length) throw new ShimuError('str/byte-at: index out of range');
      return mkInt(b[idx]);
    });
    defB('str/last-index-of', '(str/last-index-of s sub) -> int', (xs) => {
      const a = valStrBytes(reqT('str/last-index-of', xs[0], 'str')), b = valStrBytes(reqT('str/last-index-of', xs[1], 'str'));
      if (b.length === 0) return mkInt(a.length);
      if (b.length > a.length) return mkInt(-1);
      let ops = 0;
      for (let i = a.length - b.length; i >= 0; i--) {
        let ok = true;
        for (let j = 0; j < b.length; j++) { if ((++ops & 255) === 0) chargeStep(1); if (a[i + j] !== b[j]) { ok = false; break; } }
        if (ok) return mkInt(i);
      }
      return mkInt(-1);
    });
    defB('str/replace-first', '(str/replace-first s old new) -> str', (xs) => {
      const a = valStrBytes(reqT('str/replace-first', xs[0], 'str'));
      const o = valStrBytes(reqT('str/replace-first', xs[1], 'str'));
      const n = valStrBytes(reqT('str/replace-first', xs[2], 'str'));
      if (o.length === 0) return xs[0];
      const hit = bytesIndexOf(a, o, 0);
      if (hit < 0) return xs[0];
      const out = new Uint8Array(a.length - o.length + n.length);
      out.set(a.subarray(0, hit), 0);
      out.set(n, hit);
      out.set(a.subarray(hit + o.length), hit + n.length);
      return mkStrFromBytes(out);
    });
    defB('str/split-once', '(str/split-once s sep) -> (before after) | nil', (xs) => {
      const a = valStrBytes(reqT('str/split-once', xs[0], 'str')), b = valStrBytes(reqT('str/split-once', xs[1], 'str'));
      if (b.length === 0) return mkList([mkStr(''), xs[0]]);
      const hit = bytesIndexOf(a, b, 0);
      if (hit < 0) return NIL;
      return mkList([mkStrFromBytes(a.subarray(0, hit)), mkStrFromBytes(a.subarray(hit + b.length))]);
    });
    defB('str/rsplit-once', '(str/rsplit-once s sep) -> (before after) | nil', (xs) => {
      const a = valStrBytes(reqT('str/rsplit-once', xs[0], 'str')), b = valStrBytes(reqT('str/rsplit-once', xs[1], 'str'));
      if (b.length === 0) return mkList([xs[0], mkStr('')]);
      if (b.length > a.length) return NIL;
      let ops = 0;
      for (let i = a.length - b.length; i >= 0; i--) {
        let ok = true;
        for (let j = 0; j < b.length; j++) { if ((++ops & 255) === 0) chargeStep(1); if (a[i + j] !== b[j]) { ok = false; break; } }
        if (ok) return mkList([mkStrFromBytes(a.subarray(0, i)), mkStrFromBytes(a.subarray(i + b.length))]);
      }
      return NIL;
    });
    defB('str/strip-prefix', '(str/strip-prefix s pfx) -> str', (xs) => {
      const a = valStrBytes(reqT('str/strip-prefix', xs[0], 'str')), b = valStrBytes(reqT('str/strip-prefix', xs[1], 'str'));
      if (b.length <= a.length) {
        let ok = true;
        for (let i = 0; i < b.length; i++) if (a[i] !== b[i]) { ok = false; break; }
        if (ok) return mkStrFromBytes(a.subarray(b.length));
      }
      return xs[0];
    });
    defB('str/strip-suffix', '(str/strip-suffix s suf) -> str', (xs) => {
      const a = valStrBytes(reqT('str/strip-suffix', xs[0], 'str')), b = valStrBytes(reqT('str/strip-suffix', xs[1], 'str'));
      if (b.length <= a.length) {
        let ok = true;
        for (let i = 0; i < b.length; i++) if (a[a.length - b.length + i] !== b[i]) { ok = false; break; }
        if (ok) return mkStrFromBytes(a.subarray(0, a.length - b.length));
      }
      return xs[0];
    });
    defB('str/ensure-prefix', '(str/ensure-prefix s pfx) -> str', (xs) => {
      const a = valStrBytes(reqT('str/ensure-prefix', xs[0], 'str')), b = valStrBytes(reqT('str/ensure-prefix', xs[1], 'str'));
      let ok = b.length <= a.length;
      if (ok) for (let i = 0; i < b.length; i++) if (a[i] !== b[i]) { ok = false; break; }
      if (ok) return xs[0];
      const out = new Uint8Array(b.length + a.length); out.set(b, 0); out.set(a, b.length);
      return mkStrFromBytes(out);
    });
    defB('str/ensure-suffix', '(str/ensure-suffix s suf) -> str', (xs) => {
      const a = valStrBytes(reqT('str/ensure-suffix', xs[0], 'str')), b = valStrBytes(reqT('str/ensure-suffix', xs[1], 'str'));
      let ok = b.length <= a.length;
      if (ok) for (let i = 0; i < b.length; i++) if (a[a.length - b.length + i] !== b[i]) { ok = false; break; }
      if (ok) return xs[0];
      const out = new Uint8Array(a.length + b.length); out.set(a, 0); out.set(b, a.length);
      return mkStrFromBytes(out);
    });
    defB('str/common-prefix', '(str/common-prefix xs) -> str', (xs) => {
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
    });
    function splitCaseWords(s) {
      const words = [];
      let cur = '';
      for (let i = 0; i < s.length; i++) {
        const c = s[i];
        if (!/[A-Za-z0-9]/.test(c)) {
          if (cur) { words.push(cur); cur = ''; }
        } else {
          const isU = c >= 'A' && c <= 'Z';
          const prev = cur.length > 0 ? cur[cur.length - 1] : '';
          const prevL = prev >= 'a' && prev <= 'z';
          const prevU = prev >= 'A' && prev <= 'Z';
          const prevD = prev >= '0' && prev <= '9';
          const next = i + 1 < s.length ? s[i + 1] : '';
          const nextL = next >= 'a' && next <= 'z';
          if (cur && ((isU && (prevL || prevD)) || (isU && prevU && nextL))) {
            words.push(cur); cur = c;
          } else {
            cur += c;
          }
        }
      }
      if (cur) words.push(cur);
      return words;
    }
    defB('str/camel-case', '(str/camel-case s) -> str', (xs) => {
      const ws = splitCaseWords(reqT('str/camel-case', xs[0], 'str').v);
      return mkStr(ws.map((w, i) => i === 0 ? w.toLowerCase() : (w[0].toUpperCase() + w.slice(1).toLowerCase())).join(''));
    });
    defB('str/pascal-case', '(str/pascal-case s) -> str', (xs) => {
      const ws = splitCaseWords(reqT('str/pascal-case', xs[0], 'str').v);
      return mkStr(ws.map((w) => w[0].toUpperCase() + w.slice(1).toLowerCase()).join(''));
    });
    defB('str/snake-case', '(str/snake-case s) -> str', (xs) => {
      const ws = splitCaseWords(reqT('str/snake-case', xs[0], 'str').v);
      return mkStr(ws.map((w) => w.toLowerCase()).join('_'));
    });
    defB('str/kebab-case', '(str/kebab-case s) -> str', (xs) => {
      const ws = splitCaseWords(reqT('str/kebab-case', xs[0], 'str').v);
      return mkStr(ws.map((w) => w.toLowerCase()).join('-'));
    });
    defB('str/slugify', '(str/slugify s) -> str', (xs) => {
      const s = reqT('str/slugify', xs[0], 'str').v.toLowerCase();
      return mkStr(s.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, ''));
    });
    defB('str/indent', '(str/indent s prefix) -> str', (xs) => {
      const s = reqT('str/indent', xs[0], 'str').v, pfx = reqT('str/indent', xs[1], 'str').v;
      if (s.length === 0) return mkStr('');
      const lines = s.split('\n');
      const est = s.length + lines.length * pfx.length;
      if (est > 67108864) throw new ShimuError('str/indent: result exceeds limit');
      chargeAlloc(est);
      return mkStr(lines.map((l) => pfx + l).join('\n'));
    });
    defB('str/dedent', '(str/dedent s) -> str', (xs) => {
      const s = reqT('str/dedent', xs[0], 'str').v;
      const lines = s.split('\n');
      let minInd = Infinity;
      for (const l of lines) {
        if (l.trim().length === 0) continue;
        let n = 0; while (n < l.length && (l[n] === ' ' || l[n] === '\t')) n++;
        if (n < minInd) minInd = n;
      }
      if (!isFinite(minInd) || minInd === 0) return mkStr(s);
      return mkStr(lines.map((l) => l.length >= minInd ? l.slice(minInd) : l.trimStart()).join('\n'));
    });
    defB('str/wrap', '(str/wrap s width) -> str', (xs) => {
      const s = reqT('str/wrap', xs[0], 'str').v, w = gi('str/wrap', xs[1]);
      if (w <= 0) throw new ShimuError('str/wrap: width must be > 0');
      const paras = s.split('\n');
      const out = [];
      for (const p of paras) {
        const words = p.split(/[ \t]+/).filter((x) => x.length > 0);
        if (words.length === 0) { out.push(''); continue; }
        let line = words[0];
        for (let i = 1; i < words.length; i++) {
          if (line.length + 1 + words[i].length <= w) line += ' ' + words[i];
          else { out.push(line); line = words[i]; }
        }
        out.push(line);
      }
      return mkStr(out.join('\n'));
    });
    defB('str/template', '(str/template tpl map) -> str', (xs) => {
      const tpl = reqT('str/template', xs[0], 'str').v, m = reqT('str/template', xs[1], 'map').v;
      let outLen = 0;
      const out = tpl.replace(/\{\{([^{}]+)\}\}/g, (all, k) => {
        chargeStep(1);
        const rk = strToRawKey(k.trim());
        const rep = m.has(rk) ? valToStr(m.get(rk), false) : all;
        outLen += rep.length;
        if (outLen > 67108864) throw new ShimuError('str/template: result exceeds limit');
        chargeAlloc(rep.length);
        return rep;
      });
      return mkStr(out);
    });
    defB('str/html-escape', '(str/html-escape s) -> str', (xs) => {
      const s = reqT('str/html-escape', xs[0], 'str').v;
      return mkStr(s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'));
    });
    defB('str/html-unescape', '(str/html-unescape s) -> str', (xs) => {
      const s = reqT('str/html-unescape', xs[0], 'str').v;
      return mkStr(s.replace(/&(amp|lt|gt|quot|apos|#x[0-9a-fA-F]+|#[0-9]+);/g, (all, ent) => {
        if (ent === 'amp') return '&';
        if (ent === 'lt') return '<';
        if (ent === 'gt') return '>';
        if (ent === 'quot') return '"';
        if (ent === 'apos') return "'";
        const cp = ent[1] === 'x' ? parseInt(ent.slice(2), 16) : parseInt(ent.slice(1), 10);
        if (!Number.isInteger(cp) || cp <= 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return all;
        return String.fromCodePoint(cp);
      }));
    });
    defB('str/escape-regex', '(str/escape-regex s) -> str', (xs) => {
      const s = reqT('str/escape-regex', xs[0], 'str').v;
      return mkStr(s.replace(/[.^$*+?()[\]{}|\\]/g, '\\$&'));
    });
    defB('str/distance', '(str/distance a b) -> int', (xs) => {
      const a = valStrBytes(reqT('str/distance', xs[0], 'str')), b = valStrBytes(reqT('str/distance', xs[1], 'str'));
      const m = a.length, n = b.length;
      chargeAlloc((n + 1) * 8);
      chargeStep(Math.ceil((m * n) / 64));
      let prev = new Int32Array(n + 1), cur = new Int32Array(n + 1);
      for (let j = 0; j <= n; j++) prev[j] = j;
      for (let i = 1; i <= m; i++) {
        cur[0] = i;
        for (let j = 1; j <= n; j++) {
          const cost = a[i - 1] === b[j - 1] ? 0 : 1;
          cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
        }
        const tmp = prev; prev = cur; cur = tmp;
      }
      return mkInt(prev[n]);
    });
    defB('str/shell-quote', '(str/shell-quote s) -> str', (xs) => {
      const s = reqT('str/shell-quote', xs[0], 'str').v;
      return mkStr("'" + s.replace(/'/g, "'\\''") + "'");
    });
    defB('str/shell-split', '(str/shell-split s) -> list', (xs) => {
      const s = reqT('str/shell-split', xs[0], 'str').v;
      const out = [];
      let cur = '', hasTok = false, i = 0;
      while (i < s.length) {
        const c = s[i];
        if (c === ' ' || c === '\t' || c === '\r' || c === '\n') {
          if (hasTok) { out.push(mkStr(cur)); cur = ''; hasTok = false; }
          i++;
        } else if (c === "'") {
          hasTok = true; i++;
          while (i < s.length && s[i] !== "'") cur += s[i++];
          if (i >= s.length) throw new ShimuError('str/shell-split: unclosed single quote');
          i++;
        } else if (c === '"') {
          hasTok = true; i++;
          while (i < s.length && s[i] !== '"') {
            if (s[i] === '\\' && i + 1 < s.length && '"\\$`\n'.includes(s[i + 1])) { cur += s[i + 1]; i += 2; }
            else cur += s[i++];
          }
          if (i >= s.length) throw new ShimuError('str/shell-split: unclosed double quote');
          i++;
        } else if (c === '\\') {
          hasTok = true; i++;
          if (i >= s.length) throw new ShimuError('str/shell-split: trailing backslash');
          cur += s[i++];
        } else {
          hasTok = true; cur += c; i++;
        }
      }
      if (hasTok) out.push(mkStr(cur));
      return mkList(out);
    });

    // Complete Map Parity (10/10)
    defB('map/compact', '(map/compact m) -> map', (xs) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/compact', xs[0], 'map').v) if (v.t !== 'nil') mapSetCharged(out, k, v);
      return out;
    });
    function deepMergeMaps(a, b, depth = 0) {
      chargeStep(1);
      if (depth > 512) throw new ShimuError('map/deep-merge: nesting limit exceeded');
      const out = mkMap(a.v);
      for (const [k, v] of b.v) {
        chargeStep(1);
        if (v.t === 'map' && out.v.has(k) && out.v.get(k).t === 'map') mapSetCharged(out, k, deepMergeMaps(out.v.get(k), v, depth + 1));
        else mapSetCharged(out, k, v);
      }
      return out;
    }
    defB('map/deep-merge', '(map/deep-merge m1 m2 ...) -> map', (xs) => {
      let acc = mkMap();
      for (const arg of xs) acc = deepMergeMaps(acc, reqT('map/deep-merge', arg, 'map'));
      return acc;
    });
    defB('map/diff', '(map/diff a b) -> {added,removed,changed}', (xs) => {
      const a = reqT('map/diff', xs[0], 'map').v, b = reqT('map/diff', xs[1], 'map').v;
      const added = mkMap(), removed = [], changed = mkMap();
      for (const [k, v] of a) {
        if (!b.has(k)) removed.push(mkStrFromBytes(rawKeyToBytes(k)));
        else if (!deepEq(v, b.get(k))) mapSetCharged(changed, k, mkMap([['old', v], ['new', b.get(k)]]));
      }
      for (const [k, v] of b) if (!a.has(k)) mapSetCharged(added, k, v);
      return mkMap([['added', added], ['removed', mkList(removed)], ['changed', changed]]);
    });
    defB('map/filter', '(map/filter pred m) -> map', (xs, env) => {
      const out = mkMap();
      for (const [k, v] of reqT('map/filter', xs[1], 'map').v) {
        const kv = mkStrFromBytes(rawKeyToBytes(k));
        if (isTruthy(callFn(xs[0], [kv, v], env))) mapSetCharged(out, k, v);
      }
      return out;
    });
    defB('map/from-entries', '(map/from-entries pairs) -> map', (xs) => {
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
    });

    // Complete Set Parity (6/6, O(N+M) hash fast path for scalars)
    function makeSetIndex(arr) {
      const s = new Set(), c = [];
      for (const el of arr) {
        const sk = valScalarKey(el);
        if (sk !== null) s.add(sk); else c.push(el);
      }
      return { s, c };
    }
    function setIndexHas(idx, el) {
      const sk = valScalarKey(el);
      if (sk !== null) return idx.s.has(sk);
      chargeStep(Math.max(1, idx.c.length >> 3));
      return idx.c.some((x) => deepEq(x, el));
    }
    const setAddUnique = (seenS, seenC, out, el) => {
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
    });
    defB('set/subset?', '(set/subset? a b) -> bool', (xs) => {
      const bIdx = makeSetIndex(reqT('set/subset?', xs[1], 'list').v);
      return mkBool(reqT('set/subset?', xs[0], 'list').v.every((el) => setIndexHas(bIdx, el)));
    });
    defB('set/disjoint?', '(set/disjoint? a b) -> bool', (xs) => {
      const bIdx = makeSetIndex(reqT('set/disjoint?', xs[1], 'list').v);
      return mkBool(!reqT('set/disjoint?', xs[0], 'list').v.some((el) => setIndexHas(bIdx, el)));
    });

    // Math, Int & Bit Parity
    defB('math/clamp', '(math/clamp x lo hi) -> int', (xs) => {
      const x = reqT('math/clamp', xs[0], 'int').v, lo = reqT('math/clamp', xs[1], 'int').v, hi = reqT('math/clamp', xs[2], 'int').v;
      if (lo > hi) throw new ShimuError('math/clamp: lo must be <= hi');
      return mkInt(x < lo ? lo : x > hi ? hi : x);
    });
    defB('math/sign', '(math/sign x) -> int', (xs) => {
      const x = reqT('math/sign', xs[0], 'int').v;
      return mkInt(x < 0n ? -1n : x > 0n ? 1n : 0n);
    });
    defB('math/gcd', '(math/gcd a b) -> int', (xs) => {
      let a = reqT('math/gcd', xs[0], 'int').v, b = reqT('math/gcd', xs[1], 'int').v;
      if (a < 0n) a = -a;
      if (b < 0n) b = -b;
      while (b !== 0n) { const t = a % b; a = b; b = t; }
      return mkInt(a);
    });
    defB('math/lcm', '(math/lcm a b) -> int', (xs) => {
      let a = reqT('math/lcm', xs[0], 'int').v, b = reqT('math/lcm', xs[1], 'int').v;
      if (a === 0n || b === 0n) return mkInt(0n);
      if (a < 0n) a = -a;
      if (b < 0n) b = -b;
      let ga = a, gb = b;
      while (gb !== 0n) { const t = ga % gb; ga = gb; gb = t; }
      return mkInt((a / ga) * b);
    });
    defB('math/isqrt', '(math/isqrt n) -> int', (xs) => {
      const n = reqT('math/isqrt', xs[0], 'int').v;
      if (n < 0n) throw new ShimuError('math/isqrt: negative input');
      if (n < 2n) return mkInt(n);
      let x = n, y = (x + 1n) >> 1n;
      while (y < x) { x = y; y = (x + n / x) >> 1n; }
      return mkInt(x);
    });
    defB('math/log2', '(math/log2 n) -> int', (xs) => {
      let n = reqT('math/log2', xs[0], 'int').v;
      if (n <= 0n) throw new ShimuError('math/log2: expected positive int');
      let r = 0n;
      while (n > 1n) { n >>= 1n; r++; }
      return mkInt(r);
    });
    defB('math/divmod', '(math/divmod a b) -> (quot rem)', (xs) => {
      const a = reqT('math/divmod', xs[0], 'int').v, b = reqT('math/divmod', xs[1], 'int').v;
      if (b === 0n) throw new ShimuError('math/divmod: division by zero');
      if (a === I64_MIN && b === -1n) throw new ShimuError('math/divmod: overflow');
      return mkList([mkInt(a / b), mkInt(a % b)]);
    });
    defB('math/factorial', '(math/factorial n) -> int', (xs) => {
      const n = reqT('math/factorial', xs[0], 'int').v;
      if (n < 0n || n > 20n) throw new ShimuError('math/factorial: n must be 0..20');
      let r = 1n;
      for (let i = 2n; i <= n; i++) r *= i;
      return mkInt(r);
    });
    defB('math/comb', '(math/comb n k) -> int', (xs) => {
      const n = reqT('math/comb', xs[0], 'int').v, k0 = reqT('math/comb', xs[1], 'int').v;
      if (n < 0n || k0 < 0n) throw new ShimuError('math/comb: negative argument');
      if (k0 > n) return mkInt(0n);
      const k = k0 > n - k0 ? n - k0 : k0;
      let r = 1n;
      for (let i = 1n; i <= k; i++) { chargeStep(1); r = (r * (n - k + i)) / i; if (r > I64_MAX) throw new ShimuError('math/comb: i64 overflow'); }
      return mkInt(r);
    });
    defB('math/perm', '(math/perm n k) -> int', (xs) => {
      const n = reqT('math/perm', xs[0], 'int').v, k = reqT('math/perm', xs[1], 'int').v;
      if (n < 0n || k < 0n) throw new ShimuError('math/perm: negative argument');
      if (k > n) return mkInt(0n);
      let r = 1n;
      for (let i = 0n; i < k; i++) { chargeStep(1); r *= (n - i); if (r > I64_MAX) throw new ShimuError('math/perm: i64 overflow'); }
      return mkInt(r);
    });
    defB('math/stats', '(math/stats xs) -> {count,sum,min,max,mean,median}', (xs) => {
      const a = reqT('math/stats', xs[0], 'list').v;
      if (a.length === 0) throw new ShimuError('math/stats: empty list');
      const nums = a.map((x) => reqT('math/stats', x, 'int').v);
      let sum = 0n, mn = nums[0], mx = nums[0];
      for (const v of nums) { sum += v; if (v < mn) mn = v; if (v > mx) mx = v; }
      const sorted = [...nums].sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
      const mid = sorted.length >> 1;
      const median = sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2n;
      return mkMap([
        ['count', mkInt(nums.length)], ['sum', mkInt(sum)],
        ['min', mkInt(mn)], ['max', mkInt(mx)],
        ['mean', mkInt(sum / BigInt(nums.length))], ['median', mkInt(median)]
      ]);
    });
    defB('int/format', '(int/format n radix) -> str', (xs) => {
      const n = reqT('int/format', xs[0], 'int').v, r = gi('int/format', xs[1]);
      if (r < 2 || r > 36) throw new ShimuError('int/format: radix must be 2..36');
      return mkStr(n.toString(r));
    });
    defB('bit/ushr', '(bit/ushr a n) -> int', (xs) => {
      const a = BigInt.asUintN(64, reqT('bit/ushr', xs[0], 'int').v);
      const n = reqT('bit/ushr', xs[1], 'int').v;
      if (n < 0n || n > 63n) throw new ShimuError('bit/ushr: shift out of range 0..63');
      return mkInt(a >> n);
    });
    defB('bit/popcount', '(bit/popcount n) -> int', (xs) => {
      let u = BigInt.asUintN(64, reqT('bit/popcount', xs[0], 'int').v), c = 0n;
      while (u !== 0n) { u &= (u - 1n); c++; }
      return mkInt(c);
    });
    defB('bit/clz', '(bit/clz n) -> int', (xs) => {
      let u = BigInt.asUintN(64, reqT('bit/clz', xs[0], 'int').v);
      if (u === 0n) return mkInt(64);
      let c = 0;
      for (let bit = 63n; bit >= 0n; bit--) { if ((u >> bit) & 1n) break; c++; }
      return mkInt(c);
    });
    defB('bit/ctz', '(bit/ctz n) -> int', (xs) => {
      let u = BigInt.asUintN(64, reqT('bit/ctz', xs[0], 'int').v);
      if (u === 0n) return mkInt(64);
      let c = 0;
      while ((u & 1n) === 0n) { u >>= 1n; c++; }
      return mkInt(c);
    });

    // Path, Glob, JSON, UTF-8 & Bytes Parity
    function pathNormStr(p) {
      if (!p) return '.';
      const abs = p.startsWith('/');
      const parts = p.split('/');
      const stk = [];
      for (const seg of parts) {
        if (!seg || seg === '.') continue;
        if (seg === '..') {
          if (stk.length > 0 && stk[stk.length - 1] !== '..') stk.pop();
          else if (!abs) stk.push('..');
        } else {
          stk.push(seg);
        }
      }
      const res = (abs ? '/' : '') + stk.join('/');
      return res || (abs ? '/' : '.');
    }
    defB('path/norm', '(path/norm p) -> str', (xs) => mkStr(pathNormStr(reqT('path/norm', xs[0], 'str').v)));
    defB('path/join', '(path/join parts...) -> str', (xs) => {
      let res = '';
      for (const x of xs) {
        const s = reqT('path/join', x, 'str').v;
        if (!s) continue;
        if (s.startsWith('/')) res = s;
        else res = res ? (res.endsWith('/') ? res + s : res + '/' + s) : s;
      }
      return mkStr(res);
    });
    defB('path/dirname', '(path/dirname p) -> str', (xs) => {
      let p = reqT('path/dirname', xs[0], 'str').v.replace(/\/+$/, '');
      if (!p) return mkStr(reqT('path/dirname', xs[0], 'str').v.startsWith('/') ? '/' : '.');
      const i = p.lastIndexOf('/');
      if (i < 0) return mkStr('.');
      return mkStr(i === 0 ? '/' : p.slice(0, i));
    });
    defB('path/basename', '(path/basename p) -> str', (xs) => {
      let p = reqT('path/basename', xs[0], 'str').v.replace(/\/+$/, '');
      if (!p) return mkStr(reqT('path/basename', xs[0], 'str').v.startsWith('/') ? '/' : '');
      const i = p.lastIndexOf('/');
      return mkStr(i < 0 ? p : p.slice(i + 1));
    });
    defB('path/ext', '(path/ext p) -> str', (xs) => {
      let b = reqT('path/ext', xs[0], 'str').v.replace(/\/+$/, '');
      const si = b.lastIndexOf('/'); if (si >= 0) b = b.slice(si + 1);
      const di = b.lastIndexOf('.');
      return mkStr(di <= 0 ? '' : b.slice(di));
    });
    defB('path/stem', '(path/stem p) -> str', (xs) => {
      let b = reqT('path/stem', xs[0], 'str').v.replace(/\/+$/, '');
      const si = b.lastIndexOf('/'); if (si >= 0) b = b.slice(si + 1);
      const di = b.lastIndexOf('.');
      return mkStr(di <= 0 ? b : b.slice(0, di));
    });
    defB('path/rel', '(path/rel base target) -> str', (xs) => {
      const b = pathNormStr(reqT('path/rel', xs[0], 'str').v);
      const t = pathNormStr(reqT('path/rel', xs[1], 'str').v);
      if (b.startsWith('/') !== t.startsWith('/')) throw new ShimuError('path/rel: cannot mix absolute and relative paths');
      const bs = b === '/' || b === '.' ? [] : b.replace(/^\//, '').split('/');
      const ts = t === '/' || t === '.' ? [] : t.replace(/^\//, '').split('/');
      let i = 0;
      while (i < bs.length && i < ts.length && bs[i] === ts[i]) i++;
      for (let j = i; j < bs.length; j++) if (bs[j] === '..') throw new ShimuError("path/rel: cannot ascend past '..'");
      const out = [];
      for (let j = i; j < bs.length; j++) out.push('..');
      for (let j = i; j < ts.length; j++) out.push(ts[j]);
      return mkStr(out.length === 0 ? '.' : out.join('/'));
    });
    function globMatchStr(pat, txt) {
      let pi = 0, ti = 0, starP = -1, starT = 0, ops = 0;
      while (ti < txt.length) {
        if ((++ops & 63) === 0) chargeStep(1);
        if (pi < pat.length && pat[pi] === '\\' && pi + 1 < pat.length) {
          if (txt[ti] === pat[pi + 1]) { pi += 2; ti++; continue; }
        } else if (pi < pat.length && pat[pi] === '?') {
          pi++; ti++; continue;
        } else if (pi < pat.length && pat[pi] === '*') {
          starP = pi++; starT = ti; continue;
        } else if (pi < pat.length && pat[pi] === '[') {
          let j = pi + 1, neg = false, matched = false;
          if (j < pat.length && (pat[j] === '!' || pat[j] === '^')) { neg = true; j++; }
          const ch = txt[ti];
          while (j < pat.length && pat[j] !== ']') {
            if (j + 2 < pat.length && pat[j + 1] === '-' && pat[j + 2] !== ']') {
              if (ch >= pat[j] && ch <= pat[j + 2]) matched = true;
              j += 3;
            } else {
              if (ch === pat[j]) matched = true;
              j++;
            }
          }
          if (j < pat.length && pat[j] === ']') {
            if (neg ? !matched : matched) { pi = j + 1; ti++; continue; }
          } else if (txt[ti] === '[') { pi++; ti++; continue; }
        } else if (pi < pat.length && pat[pi] === txt[ti]) {
          pi++; ti++; continue;
        }
        if (starP >= 0) { pi = starP + 1; ti = ++starT; continue; }
        return false;
      }
      while (pi < pat.length && pat[pi] === '*') pi++;
      return pi === pat.length;
    }
    defB('glob/match?', '(glob/match? pat text) -> bool', (xs) => mkBool(globMatchStr(reqT('glob/match?', xs[0], 'str').v, reqT('glob/match?', xs[1], 'str').v)));
    defB('glob/filter', '(glob/filter pat xs) -> list', (xs) => {
      const pat = reqT('glob/filter', xs[0], 'str').v;
      return mkList(reqT('glob/filter', xs[1], 'list').v.filter((x) => globMatchStr(pat, reqT('glob/filter', x, 'str').v)));
    });
    defB('json/valid?', '(json/valid? s) -> bool', (xs) => {
      const s = requireValidUtf8('json/valid?', reqT('json/valid?', xs[0], 'str'));
      chargeStep(Math.max(1, s.length >> 8));
      chargeAlloc(s.length);
      try { validateJsonStrings(s); JSON.parse(s); return TRUE; }
      catch (e) { if (e instanceof FuelError) throw e; return FALSE; }
    });
    defB('json/ptr', '(json/ptr val ptr [default]) -> val', (xs) => {
      const ptr = reqT('json/ptr', xs[1], 'str').v;
      const defv = xs.length >= 3 ? xs[2] : NIL;
      if (ptr === '') return xs[0];
      if (!ptr.startsWith('/')) throw new ShimuError('json/ptr: pointer must start with /');
      const segs = ptr.slice(1).split('/').map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
      let cur = xs[0];
      for (const seg of segs) {
        if (cur.t === 'map') {
          const k = strToRawKey(seg);
          if (!cur.v.has(k)) return defv;
          cur = cur.v.get(k);
        } else if (cur.t === 'list') {
          if (!/^(0|[1-9][0-9]*)$/.test(seg)) return defv;
          const idx = Number(seg);
          if (idx < 0 || idx >= cur.v.length) return defv;
          cur = cur.v[idx];
        } else {
          return defv;
        }
      }
      return cur;
    });
    function jsonMergePatch(target, patch, depth = 0) {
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
    }
    defB('json/merge-patch', '(json/merge-patch target patch) -> val', (xs) => { if (xs.length !== 2) throw new ShimuError('json/merge-patch: expected 2 args'); return jsonMergePatch(xs[0], xs[1]); });
    defB('utf8/valid?', '(utf8/valid? s) -> bool', (xs) => {
      const sv = reqT('utf8/valid?', xs[0], 'str');
      if (!sv.bytes) return TRUE;
      try { tdStrict.decode(sv.bytes); return TRUE; } catch (_) { return FALSE; }
    });
    defB('utf8/len', '(utf8/len s) -> int', (xs) => {
      const st = requireValidUtf8('utf8/len', reqT('utf8/len', xs[0], 'str'));
      chargeStep(Math.max(1, st.length >> 6));
      let cnt = 0; for (let i = 0; i < st.length; i++) { const c = st.charCodeAt(i); if (c >= 0xd800 && c <= 0xdbff && i + 1 < st.length) i++; cnt++; }
      return mkInt(cnt);
    });
    defB('utf8/chars', '(utf8/chars s) -> list', (xs) => { const st = requireValidUtf8('utf8/chars', reqT('utf8/chars', xs[0], 'str')); chargeStep(Math.max(1, st.length >> 6)); chargeAlloc(st.length * 4); return mkList(Array.from(st).map(mkStr)); });
    defB('utf8/codepoints', '(utf8/codepoints s) -> list', (xs) => { const st = requireValidUtf8('utf8/codepoints', reqT('utf8/codepoints', xs[0], 'str')); chargeStep(Math.max(1, st.length >> 6)); chargeAlloc(st.length * 4); return mkList(Array.from(st).map((c) => mkInt(c.codePointAt(0)))); });
    defB('utf8/from-codepoints', '(utf8/from-codepoints xs) -> str', (xs) => {
      const arr = reqT('utf8/from-codepoints', xs[0], 'list').v;
      let s = '';
      for (const item of arr) {
        const cp = Number(reqT('utf8/from-codepoints', item, 'int').v);
        if (!Number.isInteger(cp) || cp < 1 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
          throw new ShimuError('utf8/from-codepoints: invalid scalar value ' + cp);
        }
        s += String.fromCodePoint(cp);
      }
      return mkStr(s);
    });
    defB('utf8/slice', '(utf8/slice s start [end]) -> str', (xs) => {
      const st = requireValidUtf8('utf8/slice', reqT('utf8/slice', xs[0], 'str'));
      chargeStep(Math.max(1, st.length >> 6)); chargeAlloc(st.length * 4);
      const cs = Array.from(st);
      let s = Number(reqT('utf8/slice', xs[1], 'int').v);
      let e = xs.length >= 3 ? Number(reqT('utf8/slice', xs[2], 'int').v) : cs.length;
      if (s < 0) s = Math.max(0, cs.length + s);
      if (e < 0) e = Math.max(0, cs.length + e);
      return mkStr(cs.slice(Math.max(0, s), Math.min(cs.length, e)).join(''));
    });
    defB('bytes/xor', '(bytes/xor data key) -> bytes', (xs) => {
      const d = valToU8('bytes/xor', xs[0]), k = valToU8('bytes/xor', xs[1]);
      if (k.length === 0) throw new ShimuError('bytes/xor: key must be non-empty');
      const out = new Uint8Array(d.length);
      for (let i = 0; i < d.length; i++) out[i] = d[i] ^ k[i % k.length];
      return u8ToVal(out);
    });
    defB('bytes/index-of', '(bytes/index-of data needle [start]) -> int', (xs) => {
      const a = valToU8('bytes/index-of', xs[0]), b = valToU8('bytes/index-of', xs[1]);
      let start = xs.length >= 3 ? Number(reqT('bytes/index-of', xs[2], 'int').v) : 0;
      if (start < 0) start = 0;
      if (start > a.length) return mkInt(-1);
      return mkInt(bytesIndexOf(a, b, start));
    });
    defB('bytes/starts-with?', '(bytes/starts-with? data pfx) -> bool', (xs) => {
      const a = valToU8('bytes/starts-with?', xs[0]), b = valToU8('bytes/starts-with?', xs[1]);
      if (b.length > a.length) return FALSE;
      for (let i = 0; i < b.length; i++) if (a[i] !== b[i]) return FALSE;
      return TRUE;
    });
    defB('bytes/ends-with?', '(bytes/ends-with? data suf) -> bool', (xs) => {
      const a = valToU8('bytes/ends-with?', xs[0]), b = valToU8('bytes/ends-with?', xs[1]);
      if (b.length > a.length) return FALSE;
      const off = a.length - b.length;
      for (let i = 0; i < b.length; i++) if (a[off + i] !== b[i]) return FALSE;
      return TRUE;
    });
    defB('bytes/pack-be', '(bytes/pack-be n width) -> bytes', (xs) => {
      const n = BigInt.asUintN(64, reqT('bytes/pack-be', xs[0], 'int').v);
      const w = gi('bytes/pack-be', xs[1]);
      if (w < 1 || w > 8) throw new ShimuError('bytes/pack-be: width must be 1..8');
      const out = new Uint8Array(w);
      for (let i = 0; i < w; i++) out[w - 1 - i] = Number((n >> BigInt(i * 8)) & 0xffn);
      return u8ToVal(out);
    });
    defB('bytes/pack-le', '(bytes/pack-le n width) -> bytes', (xs) => {
      const n = BigInt.asUintN(64, reqT('bytes/pack-le', xs[0], 'int').v);
      const w = gi('bytes/pack-le', xs[1]);
      if (w < 1 || w > 8) throw new ShimuError('bytes/pack-le: width must be 1..8');
      const out = new Uint8Array(w);
      for (let i = 0; i < w; i++) out[i] = Number((n >> BigInt(i * 8)) & 0xffn);
      return u8ToVal(out);
    });
    defB('bytes/unpack-be', '(bytes/unpack-be bytes) -> int', (xs) => {
      const b = valToU8('bytes/unpack-be', xs[0]);
      if (b.length < 1 || b.length > 8) throw new ShimuError('bytes/unpack-be: expected 1..8 bytes');
      let v = 0n;
      for (let i = 0; i < b.length; i++) v = (v << 8n) | BigInt(b[i]);
      return mkInt(v);
    });
    defB('bytes/unpack-le', '(bytes/unpack-le bytes) -> int', (xs) => {
      const b = valToU8('bytes/unpack-le', xs[0]);
      if (b.length < 1 || b.length > 8) throw new ShimuError('bytes/unpack-le: expected 1..8 bytes');
      let v = 0n;
      for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]);
      return mkInt(v);
    });

    // Sys Core Introspection Parity
    defB('sys/version', '(sys/version) -> str', () => mkStr(SHIMU_VERSION));
    defB('sys/time', '(sys/time) -> int', () => mkInt(Math.floor(Date.now() / 1000)));
    defB('sys/time-ms', '(sys/time-ms) -> int', () => mkInt(Date.now()));
    defB('sys/cwd', '(sys/cwd) -> str', () => mkStr('/'));
    defB('sys/cap?', '(sys/cap? name) -> bool', (xs) => mkBool(capAllowed(reqT('sys/cap?', xs[0], 'str').v)));
    defB('sys/api', '(sys/api) -> map', () => {
      const fns = mkMap();
      for (const [k, v] of sigs) fns.v.set(strToRawKey(k), mkStr(v));
      return mkMap([['version', mkStr(SHIMU_VERSION)], ['runtime', mkStr('js')], ['functions', fns]]);
    });
    defB('sys/spec', '(sys/spec) -> map', () => {
      const fns = mkMap();
      for (const [k, v] of sigs) fns.v.set(strToRawKey(k), mkStr(v));
      return mkMap([
        ['name', mkStr('shimu')], ['version', mkStr(SHIMU_VERSION)],
        ['runtime', mkStr('js')], ['os', mkStr('browser')], ['functions', fns]
      ]);
    });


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
      if (!sv || /[\x00-\x20\x7f()"';,`]/.test(sv) || RESERVED_LITERALS.has(sv) || /^-?(?:[0-9]+|0[xX][0-9a-fA-F]+)$/.test(sv)) {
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

    defB('record?', '(record? x) -> bool', (xs) => mkBool(req1('record?', xs).t === 'record'));
    defB('record-type?', '(record-type? x) -> bool', (xs) => mkBool(req1('record-type?', xs).t === 'record-type'));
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
    defB('union?', '(union? x) -> bool', (xs) => mkBool(req1('union?', xs).t === 'union-type'));
    defB('union/variants', '(union/variants u) -> map', (xs) => {
      const u = reqT('union/variants', xs[0], 'union-type');
      const m = mkMap();
      for (const [k, v] of u.variants) mapSetCharged(m, strToRawKey(k), v);
      return m;
    });

    defB('syn-close', '(syn-close sym) -> syn-closure', (xs, env) => { const sym = reqT('syn-close', xs[0], 'sym'); return { t: 'syn-closure', sym: sym.v, _gsId: sym._gsId || 0, marks: sym._gsId ? [] : [++synStampCounter], env, prev: null }; });
    defB('syn-closure?', '(syn-closure? x) -> bool', (xs) => mkBool(req1('syn-closure?', xs).t === 'syn-closure'));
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
        ['params', mkList((f.paramNames || f.params.map((p) => p.startsWith('\0') ? p.slice(p.lastIndexOf(':') + 1) : p)).map((p) => mkSym(p)))],
        ['variadic?', mkBool(variadic)], ['doc', doc], ['span', sp], ['body', mkList(f.body)],
      ]);
    });

    if (opts.extraBuiltins && typeof opts.extraBuiltins === 'object') {
      for (const [bName, bDef] of Object.entries(opts.extraBuiltins)) {
        if (typeof bDef === 'function') defB(bName, '(' + bName + ' ...)', bDef);
        else if (bDef && typeof bDef.fn === 'function') defB(bName, bDef.sig || '(' + bName + ' ...)', bDef.fn);
      }
    }

    const rangeBuiltin = rootEnv.map.get('range');
    // ---- Evaluator ----------------------------------------------------------
    class CtrlSignal {
      constructor(kind, val) { this.kind = kind; this.val = val; }
    }
    function strayCtrlErr(sig) {
      if (sig.kind === 'break') return new ShimuError('break: not inside loop');
      if (sig.kind === 'continue') return new ShimuError('continue: not inside loop');
      if (sig.kind === 'return') return new ShimuError('return: not inside function');
      return new ShimuError('recur: not inside loop or fn');
    }
    function bindFnParams(frame, params, argList, who, strictArity) {
      let pi = 0, ai = 0;
      while (pi < params.length) {
        const pname = params[pi++];
        if (pname === '&') {
          if (pi >= params.length) throw new ShimuError('fn: missing rest param after &');
          frame.map.set(params[pi++], mkList(argList.slice(ai)));
          ai = argList.length;
          break;
        }
        if (strictArity && ai >= argList.length) {
          const restIdx = params.indexOf('&', pi - 1);
          if (restIdx >= 0) throw new ShimuError(`${who}: arity mismatch (expected at least ${restIdx} args, got ${argList.length})`);
          throw new ShimuError(`${who}: arity mismatch (expected ${params.length} args, got ${argList.length})`);
        }
        frame.map.set(pname, ai < argList.length ? argList[ai++] : NIL);
      }
      if (strictArity && ai < argList.length) throw new ShimuError(`${who}: too many arguments (got ${argList.length})`);
    }
    function callFn(fn, evalArgs, env) {
      if (fn.t === 'builtin') { chargeStep(1); return fn.fn(evalArgs, env); }
      if (fn.t === 'fn') {
        let curArgs = evalArgs;
        let who = 'fn', strict = false;
        while (true) {
          const frame = makeEnv(fn.env);
          bindFnParams(frame, fn.params, curArgs, who, strict);
          let res = NIL;
          try {
            for (const form of fn.body) res = evalNode(form, frame);
            return res;
          } catch (err) {
            if (err instanceof CtrlSignal) {
              if (err.kind === 'return') return err.val;
              if (err.kind === 'recur') { curArgs = err.val; who = 'recur'; strict = true; continue; }
              throw strayCtrlErr(err);
            }
            throw err;
          }
        }
      }
      throw new ShimuError('not callable: ' + valToStr(fn, true));
    }

    function evalQuasiquote(node, env, depth = 0) {
      chargeStep(1);
      if (depth > maxEvalDepth) throw new ShimuError('quasiquote: nesting limit exceeded');
      if (node.t !== 'list') return node;
      if (node.v.length === 2 && node.v[0].t === 'sym' && node.v[0].v === 'unquote') {
        return evalNode(node.v[1], env);
      }
      const out = [];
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
      return mkListOwn(out);
    }

    const SPECIAL_FORMS = new Set([
      'quote', 'quasiquote', 'syn-quasiquote', 'def', 'set!', 'fn', 'defn', 'defmacro',
      'let', 'if', 'when', 'unless', 'cond', 'do', 'and', 'or', 'defined?',
      'break', 'continue', 'return', 'recur', 'while', 'for', 'loop', 'try', '->', '->>',
    ]);

    function synClosureKey(sc) {
      if (sc._gsId) return '\0gs:' + sc._gsId;
      if (sc.marks && sc.marks.length) return '\0sc:' + sc.marks.join('.') + ':' + sc.sym;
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
        const gLocal = envGet(env, '\0gs:' + sc._gsId);
        if (gLocal === SHADOW_SENTINEL) return null;
        if (gLocal !== null) return gLocal;
      }
      if (sc.marks && sc.marks.length) {
        const local = envGet(env, '\0sc:' + sc.marks.join('.') + ':' + sc.sym);
        if (local === SHADOW_SENTINEL) return null;
        if (local !== null) return local;
      }
      const defKey = sc.prev ? synClosureKey(sc.prev) : (sc._gsId ? ('\0gs:' + sc._gsId) : sc.sym);
      const defv = envGet(sc.env, defKey);
      if (defv === SHADOW_SENTINEL) return null;
      if (defv !== null) return defv;
      if (sc.prev) return resolveSynClosure(sc.prev, sc.env);
      return null;
    }
    function setSynClosure(sc, env, val) {
      if (sc._gsId && envSet(env, '\0gs:' + sc._gsId, val)) return true;
      if (sc.marks && sc.marks.length && envSet(env, '\0sc:' + sc.marks.join('.') + ':' + sc.sym, val)) return true;
      const defKey = sc.prev ? synClosureKey(sc.prev) : (sc._gsId ? ('\0gs:' + sc._gsId) : sc.sym);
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

    const userEnv = makeEnv(rootEnv);

    function evalTopLevel(form, env) {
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
    }

    function stop() {
      for (const st of activeRafs) { st.cancelled = true; if (typeof cancelAnimationFrame === 'function' && st.rafId) cancelAnimationFrame(st.rafId); }
      activeRafs.clear();
      for (const w of gfxWins.values()) w.open = false;
      for (const st of audStreams.values()) { if (st.ctx && st.ctx.close) { try { st.ctx.close(); } catch (_) {} } }
      audStreams.clear();
    }

    return {
      run,
      stop,
      evalNode: (n) => withFuelHook(() => evalNode(n, userEnv)),
      parse: parseProgram,
      valToStr,
      valToJson,
      stdout,
      stderr,
      htmlOutputs,
      vfs,
      trace,
      sigs,
      fuelStats: () => ({ stepsUsed, allocBytesUsed }),
    };
  }

  root.Shimu = { createVM, parseProgram, extractMarkdownBlocks, valToStr, valToJson, strToBytes, bytesToStr };
  if (typeof module !== 'undefined' && module.exports) module.exports = root.Shimu;
})(typeof globalThis !== 'undefined' ? globalThis : window);
