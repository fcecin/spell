/* host/worker_src.js — Shared 7-Pin SPELL/1 Worker Engine
 *
 * Runs Shimu (`shimu.wasm` Tier-1 or `01_engine.js` Tier-0) and compiled guest
 * WASM32 modules off the main thread so a main-thread watchdog can hard-kill
 * runaway loops (`while(1);`) via `worker.terminate()`.
 *
 * Also supports direct in-process instantiation (`globalThis.__SPELL_CREATE_CORE__`)
 * ONLY as a transparent fallback when strict `file://` SOP blocks Blob Workers.
 */
(function (root) {
  'use strict';

  const _SHA_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);

  function sha256U8(bytes) {
    const bitLen = bytes.length * 8;
    const padLen = ((bytes.length + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padLen - 4, bitLen >>> 0, false);
    let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    const w = new Uint32Array(64);
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((w[i-15]>>>7)|(w[i-15]<<25)) ^ ((w[i-15]>>>18)|(w[i-15]<<14)) ^ (w[i-15]>>>3);
        const s1 = ((w[i-2]>>>17)|(w[i-2]<<15)) ^ ((w[i-2]>>>19)|(w[i-2]<<13)) ^ (w[i-2]>>>10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
      }
      let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + _SHA_K[i] + w[i]) >>> 0;
        const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
      }
      h0=(h0+a)>>>0; h1=(h1+b)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;
      h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;
    }
    return [h0,h1,h2,h3,h4,h5,h6,h7].map((x) => x.toString(16).padStart(8, '0')).join('');
  }
  const enc = new TextEncoder();
  const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });
  const sha256Str = (s) => sha256U8(enc.encode(String(s)));

  function b64ToU8(s) {
    let b = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (b.length % 4) b += '=';
    const bin = atob(b);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function inflateRawBytes(u8) {
    const ds = new DecompressionStream('deflate-raw');
    const w = ds.writable.getWriter();
    w.write(u8);
    w.close();
    return new Uint8Array(await new Response(ds.readable).arrayBuffer());
  }

  // ---- Pre-Instantiation WASM Binary & Memory-Section Validator ----
  const MAX_WASM_BIN_BYTES = 1048576;   // 1 MiB binary cap
  const MAX_WASM_INIT_PAGES = 128;      // 8 MiB initial linear memory cap
  const MAX_WASM_MAX_PAGES = 256;       // 16 MiB maximum linear memory cap
  const MAX_WASM_LIVE_BYTES = MAX_WASM_MAX_PAGES * 65536;

  function encodeU32Leb(val) {
    const out = [];
    let v = val >>> 0;
    do {
      let b = v & 0x7f;
      v >>>= 7;
      if (v !== 0) b |= 0x80;
      out.push(b);
    } while (v !== 0);
    return out;
  }

  // Validates WASM binary and injects a declared max <= MAX_WASM_MAX_PAGES whenever
  // Section 5 omits max (fl=0), so V8 enforces the 16 MiB cap natively during `memory.grow`!
  function validateWasmBinary(u8) {
    if (!(u8 instanceof Uint8Array) || u8.length < 8) {
      throw new Error('E_BAD_WASM: binary too short');
    }
    if (u8.length > MAX_WASM_BIN_BYTES) {
      throw new Error('E_FUEL: wasm binary exceeds 1 MiB limit');
    }
    if (u8[0] !== 0 || u8[1] !== 97 || u8[2] !== 115 || u8[3] !== 109 ||
        u8[4] !== 1 || u8[5] !== 0  || u8[6] !== 0  || u8[7] !== 0) {
      throw new Error('E_BAD_WASM: invalid \\x00asm\\x01\\x00\\x00\\x00 header');
    }
    let pos = 8;
    function readU32() {
      let res = 0, shift = 0;
      for (let k = 0; k < 5; k++) {
        if (pos >= u8.length) throw new Error('E_BAD_WASM: truncated LEB128');
        const b = u8[pos++];
        res |= (b & 0x7f) << shift;
        if ((b & 0x80) === 0) return res >>> 0;
        shift += 7;
      }
      throw new Error('E_BAD_WASM: LEB128 overflow');
    }
    function skipName() {
      const n = readU32();
      if (pos + n > u8.length) throw new Error('E_BAD_WASM: truncated name');
      const s = dec.decode(u8.subarray(pos, pos + n));
      pos += n;
      return s;
    }
    let patchedParts = [];
    let lastEnd = 0;
    while (pos < u8.length) {
      const secStart = pos;
      const secId = u8[pos++];
      const secSize = readU32();
      const secEnd = pos + secSize;
      if (secEnd > u8.length) throw new Error('E_BAD_WASM: truncated section');
      if (secId === 2) {
        // Import section: allow only wasi_snapshot_preview1 functions; forbid imported memory!
        const cnt = readU32();
        for (let i = 0; i < cnt; i++) {
          const mod = skipName();
          skipName();
          const kind = u8[pos++];
          if (kind === 2) throw new Error('E_WASM_MEM: imported memory is forbidden');
          if (mod !== 'wasi_snapshot_preview1') {
            throw new Error('E_BAD_WASM: forbidden import module ' + mod);
          }
          if (kind === 0) readU32();
          else if (kind === 1) { pos++; const fl = u8[pos++]; readU32(); if (fl & 1) readU32(); }
          else if (kind === 3) { pos += 2; }
          else throw new Error('E_BAD_WASM: unknown import kind ' + kind);
        }
      } else if (secId === 4) {
        // Table section: allow ONLY funcref (0x70) / externref (0x6f), cap <= 10000, inject max=10000 when omitted, and verify exact section length!
        const cnt = readU32();
        if (cnt > 8) throw new Error('E_FUEL: wasm table count exceeds cap (8)');
        const rebuiltEntries = [];
        let needPatchTable = false;
        for (let i = 0; i < cnt; i++) {
          const elemType = u8[pos++];
          if (elemType !== 0x70 && elemType !== 0x6f) {
            throw new Error('E_BAD_WASM: unsupported table element type 0x' + elemType.toString(16));
          }
          const fl = u8[pos++];
          if (fl !== 0 && fl !== 1) {
            throw new Error('E_BAD_WASM: invalid table limits flags 0x' + fl.toString(16));
          }
          const initT = readU32();
          const maxT = (fl & 1) ? readU32() : null;
          if (initT > 10000 || (maxT !== null && maxT > 10000)) {
            throw new Error('E_FUEL: wasm table size exceeds cap (10000)');
          }
          if (maxT === null) {
            needPatchTable = true;
            rebuiltEntries.push(elemType, 1, ...encodeU32Leb(initT), ...encodeU32Leb(10000));
          } else {
            rebuiltEntries.push(elemType, fl, ...encodeU32Leb(initT), ...encodeU32Leb(maxT));
          }
        }
        if (pos !== secEnd) {
          throw new Error('E_BAD_WASM: trailing bytes in table section');
        }
        if (needPatchTable) {
          const newPayload = [...encodeU32Leb(cnt), ...rebuiltEntries];
          const newSec = new Uint8Array([4, ...encodeU32Leb(newPayload.length), ...newPayload]);
          patchedParts.push(u8.subarray(lastEnd, secStart), newSec);
          lastEnd = secEnd;
        }
      } else if (secId === 5) {
        // Memory section: strictly enforce page limits and inject declared max when omitted!
        const cnt = readU32();
        if (cnt > 1) throw new Error('E_WASM_MEM: multiple memories forbidden');
        if (cnt === 1) {
          const fl = u8[pos++];
          const initP = readU32();
          const maxP = (fl & 1) ? readU32() : null;
          if (initP > MAX_WASM_INIT_PAGES) {
            throw new Error('E_FUEL: wasm initial memory (' + initP + ' pages) exceeds cap (' + MAX_WASM_INIT_PAGES + ')');
          }
          if (maxP !== null && maxP > MAX_WASM_MAX_PAGES) {
            throw new Error('E_FUEL: wasm maximum memory (' + maxP + ' pages) exceeds cap (' + MAX_WASM_MAX_PAGES + ')');
          }
          if (maxP === null) {
            const newPayload = [1, 1, ...encodeU32Leb(initP), ...encodeU32Leb(MAX_WASM_MAX_PAGES)];
            const newSec = new Uint8Array([5, ...encodeU32Leb(newPayload.length), ...newPayload]);
            patchedParts.push(u8.subarray(lastEnd, secStart), newSec);
            lastEnd = secEnd;
          }
        }
      }
      pos = secEnd;
    }
    if (patchedParts.length === 0) return u8;
    patchedParts.push(u8.subarray(lastEnd));
    let total = 0;
    for (const p of patchedParts) total += p.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of patchedParts) { out.set(p, off); off += p.length; }
    return out;
  }

  function decodeWasmBytes(src) {
    if (src instanceof Uint8Array) return src;
    if (typeof src === 'string') return b64ToU8(src);
    if (Array.isArray(src)) return new Uint8Array(src);
    throw new Error('E_BAD_WASM: expected byte array or base64');
  }

  // ---- Build One Isolated Engine Core ----
  function createCore(emitAsync) {
    let payload = null;
    let wasmBytesCache = null;
    let forceJs = false;
    let allowLayerOverride = false;
    let activeRuntime = 'js';

    const baseSpells = Object.create(null);
    const baseCas = new Map();       // ONLY built-in shipped spell hashes (never previous casts!)
    const hashToName = new Map();

    // Persistent content-addressed WebAssembly.Module cache (keyed by SHA-256(wasmBytes) — unpoisonable!)
    // Note: `ccCache` (cSrc -> wasmBytes) is cleared on every `resetVm()` so zero cross-cast poisoning is possible.
    const CC_CACHE_MAX = 64;
    const ccCache = new Map();
    const WASM_MOD_CACHE_MAX = 64;
    const wasmModCache = new Map();

    // Per-VM runtime state (cleared cleanly on every fresh VM reset!)
    let runJson = null;
    let vfsSetFn = null;
    let workerDocShim = null;
    let jsCanvasWrap = null;
    let vmEpoch = 0;
    let vmSecret = '';
    let vmCallSeq = 0;
    let castCasStore = new Map();
    let wasmInstances = new Map();

    function randHex32() {
      const b = new Uint8Array(32);
      if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
        crypto.getRandomValues(b);
      } else {
        for (let i = 0; i < 32; i++) b[i] = (Math.random() * 256) | 0;
      }
      let s = '';
      for (let i = 0; i < 32; i++) s += b[i].toString(16).padStart(2, '0');
      return s;
    }

    // Encode JS strings safely for Shimu's reader (never emit \b, \f, \uXXXX escapes
    // or NUL bytes inside str/from-bytes; for boot sources with NUL, encode as raw octet list!)
    function encodeShimuStr(val, allowBinaryList = false) {
      const s = String(val ?? '');
      if (s.indexOf('\x00') >= 0) {
        if (allowBinaryList) {
          const bs = enc.encode(s);
          const parts = [];
          for (let i = 0; i < bs.length; i++) parts.push(bs[i]);
          return `(list ${parts.join(' ')})`;
        }
        // Shimu strings cannot contain 0x00; replace NUL cleanly for text-channel replies
        const safe = s.replace(/\x00/g, '\ufffd');
        return encodeShimuStr(safe, false);
      }
      if (!/[\x01-\x08\x0b\x0c\x0e-\x1f]/.test(s)) {
        return JSON.stringify(s);
      }
      const bs = enc.encode(s);
      const parts = [];
      for (let i = 0; i < bs.length; i++) parts.push(bs[i]);
      return `(str/from-bytes (list ${parts.join(' ')}))`;
    }

    function callHarness(op, argForms) {
      vmCallSeq += 1;
      const mac = sha256Str(vmSecret + ':' + vmCallSeq + ':' + op);
      return runJson(`(__host_dispatch ${JSON.stringify(mac)} ${vmCallSeq} ${JSON.stringify(op)} ${argForms})`);
    }

    function isCoreSpellName(k) {
      const norm = k.endsWith('.spell') ? k : (k + '.spell');
      return Object.prototype.hasOwnProperty.call(baseSpells, k) ||
             Object.prototype.hasOwnProperty.call(baseSpells, norm);
    }
    let wasmNextId = 1;
    let lastWasmMeta = null;
    let surfaceRamps = new Map();
    let surfaceEvents = new Map();
    let roomInboxes = new Map(); // topic -> string[] (capped at MAX_ROOM_INBOX per topic)
    const MAX_ROOM_INBOX = 256;

    // Per-command collected outputs returned to main thread
    let outOps = [];
    let outFrames = [];
    let outBeeps = [];
    let rootBlittedThisStep = false;

    function indexCastCas(txt, prefName) {
      const h = sha256Str(txt);
      castCasStore.set(h, txt);
      if (vfsSetFn) vfsSetFn('/spell/cas/' + h, txt);
      if (prefName && !hashToName.has(h)) hashToName.set(h, prefName);
      return h;
    }

    function applyLuminanceRamp(src, byteLen, ramp) {
      const [r0, r1, g0, g1, b0, b1] = ramp.map(Number);
      const out = new Uint8ClampedArray(byteLen);
      for (let i = 0; i < byteLen; i += 4) {
        const lum = (src[i] * 30 + src[i + 1] * 59 + src[i + 2] * 11) / 25500;
        out[i]     = Math.max(0, Math.min(255, (r0 + lum * r1) | 0));
        out[i + 1] = Math.max(0, Math.min(255, (g0 + lum * g1) | 0));
        out[i + 2] = Math.max(0, Math.min(255, (b0 + lum * b1) | 0));
        out[i + 3] = 255;
      }
      return out;
    }

    function copyBlitFrame(sid, rec, ptr, w, h, rampArg) {
      if (!rec || !rec.inst.exports.memory) throw new Error('E_WASM_MEM: missing memory');
      if (w <= 0 || h <= 0 || w > 1280 || h > 800) {
        throw new Error('E_WASM_OOB: invalid blit dimensions ' + w + 'x' + h);
      }
      const byteLen = w * h * 4;
      const memBuf = rec.inst.exports.memory.buffer;
      if (ptr < 0 || ptr + byteLen > memBuf.byteLength) {
        throw new Error('E_WASM_OOB: blit range exceeds linear memory');
      }
      const srcView = new Uint8ClampedArray(memBuf, ptr, byteLen);
      const ramp = (Array.isArray(rampArg) && rampArg.length === 6)
        ? rampArg
        : (surfaceRamps.get(sid) || null);
      const copy = ramp ? applyLuminanceRamp(srcView, byteLen, ramp) : new Uint8ClampedArray(srcView);
      outFrames.push({ sid, w, h, buf: copy.buffer });
      if (sid === 's0') rootBlittedThisStep = true;
    }

    // Minimal OffscreenCanvas shim for Tier-0 JS fallback inside Worker
    function makeWorkerDocShim() {
      const canvases = [];
      const shim = {
        canvases,
        createElement(tag) {
          if (String(tag).toLowerCase() === 'canvas') {
            let cv;
            if (typeof OffscreenCanvas !== 'undefined') {
              cv = new OffscreenCanvas(640, 400);
              cv.style = {};
              cv.setAttribute = () => {};
              if (typeof cv.addEventListener !== 'function') cv.addEventListener = () => {};
              if (typeof cv.removeEventListener !== 'function') cv.removeEventListener = () => {};
              if (typeof cv.focus !== 'function') cv.focus = () => {};
              if (typeof cv.remove !== 'function') cv.remove = () => {};
              if (typeof cv.getBoundingClientRect !== 'function') {
                cv.getBoundingClientRect = () => ({ left: 0, top: 0, width: cv.width, height: cv.height });
              }
            } else {
              cv = {
                width: 640, height: 400, style: {},
                setAttribute() {}, addEventListener() {}, removeEventListener() {},
                focus() {}, remove() {}, getContext: () => null,
                getBoundingClientRect: () => ({ left: 0, top: 0, width: 640, height: 400 }),
              };
            }
            canvases.push(cv);
            return cv;
          }
          return {
            style: {}, appendChild() {}, remove() {}, addEventListener() {},
            querySelector: () => canvases[0] || null,
          };
        },
      };
      return shim;
    }

    const hostPorts = {
      surface(cmd, arg) {
        const args = Array.isArray(arg) ? arg : [];
        if (cmd === 'open' && args.length >= 4) {
          const sid = String(args[0]);
          const w = Number(args[1]) || 640;
          const h = Number(args[2]) || 400;
          const title = String(args[3] || sid);
          const badge = String(args[4] || '[surface]');
          surfaceRamps.delete(sid);
          surfaceEvents.set(sid, []);
          outOps.push({ kind: 'surface_open', sid, w, h, title, badge });
          return true;
        }
        if (cmd === 'title' && args.length >= 2) {
          outOps.push({ kind: 'surface_title', sid: String(args[0]), title: String(args[1]) });
          return true;
        }
        if (cmd === 'badge' && args.length >= 2) {
          outOps.push({ kind: 'surface_badge', sid: String(args[0]), badge: String(args[1]) });
          return true;
        }
        if (cmd === 'filter' && args.length >= 2) {
          const sid = String(args[0]);
          const ramp = (Array.isArray(args[1]) && args[1].length === 6) ? args[1].map(Number) : null;
          if (ramp) surfaceRamps.set(sid, ramp);
          else surfaceRamps.delete(sid);
          outOps.push({ kind: 'surface_filter', sid, ramp });
          return true;
        }
        if (cmd === 'draw' && args.length >= 2) {
          const sid = String(args[0]);
          if (Array.isArray(args[1]) && args[1].length > 0) {
            outOps.push({ kind: 'surface_draw', sid, cmds: args[1] });
          }
          return true;
        }
        if (cmd === 'blit' && args.length >= 5) {
          const sid = String(args[0]);
          const rec = wasmInstances.get(String(args[1]));
          copyBlitFrame(sid, rec, Number(args[2]) | 0, Number(args[3]) | 0, Number(args[4]) | 0, args[5]);
          return true;
        }
        if (cmd === 'present') return true;
        if (cmd === 'poll' && args.length >= 1) {
          const q = surfaceEvents.get(String(args[0]));
          return q ? q.splice(0, q.length) : [];
        }
        if (cmd === 'close' && args.length >= 1) {
          const sid = String(args[0]);
          surfaceRamps.delete(sid);
          surfaceEvents.delete(sid);
          outOps.push({ kind: 'surface_close', sid });
          return true;
        }
        return null;
      },

      net(cmd, arg) {
        const args = Array.isArray(arg) ? arg : [];
        if (cmd === 'req' && args.length >= 6) {
          const [rid, method, url, hdrs, body, replyCh] = args;
          emitAsync({
            type: 'net_req',
            epoch: vmEpoch,
            rid: String(rid),
            method: String(method || 'GET'),
            url: String(url || ''),
            hdrs: hdrs || {},
            body: body ? String(body) : '',
            replyCh: String(replyCh),
          });
          return true;
        }
        return null;
      },

      chan(cmd, arg) {
        const args = Array.isArray(arg) ? arg : [];
        if (cmd === 'topic_join' && args.length >= 1) {
          const topic = String(args[0] || '');
          if (topic) emitAsync({ type: 'chan_join', topic });
          return true;
        }
        if (cmd === 'bcast_send' && args.length > 0) {
          const topic = args.length >= 2 ? String(args[0] || '') : '';
          const msg = args.length >= 2 ? String(args[1]) : String(args[0]);
          emitAsync({ type: 'chan_bcast', topic, msg });
          return true;
        }
        if (cmd === 'bcast_poll') {
          const topic = args.length >= 1 ? String(args[0] || '') : '';
          const q = roomInboxes.get(topic);
          return q ? q.splice(0, q.length) : [];
        }
        return null;
      },

      cas(cmd, arg) {
        const args = Array.isArray(arg) ? arg : [];
        if (cmd === 'put' && args.length > 0) {
          const txt = String(args[0]);
          const h = indexCastCas(txt, null);
          outOps.push({ kind: 'cas_put', hash: h, text: txt });
          return '/c/' + h;
        }
        if (cmd === 'get' && args.length > 0) {
          const r = String(args[0]).trim();
          const h = r.startsWith('/c/') ? r.slice(3) : r;
          if (castCasStore.has(h)) return castCasStore.get(h);
          if (baseCas.has(h)) return baseCas.get(h);
          return null;
        }
        return null;
      },

      compute(cmd, arg) {
        const args = Array.isArray(arg) ? arg : [];
        if (cmd === 'cc_get' && args.length > 0) {
          const h = sha256Str(String(args[0]));
          const hit = ccCache.get(h);
          if (!hit) return null;
          ccCache.delete(h); ccCache.set(h, hit);
          return Array.from(hit);
        }
        if (cmd === 'cc_put' && args.length >= 2) {
          const h = sha256Str(String(args[0]));
          const u8 = decodeWasmBytes(args[1]);
          if (ccCache.size >= CC_CACHE_MAX) ccCache.delete(ccCache.keys().next().value);
          ccCache.set(h, u8);
          return true;
        }
        if (cmd === 'compile' && args.length > 0) {
          const u8 = validateWasmBinary(decodeWasmBytes(args[0]));
          const sha = sha256U8(u8);
          let entry = wasmModCache.get(sha);
          let cached = true;
          let compileMs = 0;
          if (!entry) {
            cached = false;
            const t0 = performance.now();
            const mod = new WebAssembly.Module(u8);
            compileMs = performance.now() - t0;
            entry = { mod, bytes: u8, compileMs, hits: 0 };
            if (wasmModCache.size >= WASM_MOD_CACHE_MAX) {
              wasmModCache.delete(wasmModCache.keys().next().value);
            }
            wasmModCache.set(sha, entry);
          } else {
            entry.hits = (entry.hits || 0) + 1;
            wasmModCache.delete(sha);
            wasmModCache.set(sha, entry);
          }
          const inst = new WebAssembly.Instance(entry.mod, {
            wasi_snapshot_preview1: {
              fd_write() { return 0; },
              fd_read() { return 0; },
              fd_close() { return 0; },
              fd_seek() { return 29; },
              proc_exit() {},
            },
          });
          if (inst.exports.memory && inst.exports.memory.buffer.byteLength > MAX_WASM_LIVE_BYTES) {
            throw new Error('E_FUEL: wasm linear memory exceeds 16 MiB cap');
          }
          if (wasmInstances.size >= 32) {
            wasmInstances.delete(wasmInstances.keys().next().value);
          }
          const id = 'w' + (wasmNextId++);
          wasmInstances.set(id, { inst, bytes: u8, sha256: sha, compileMs, cached });
          lastWasmMeta = {
            id,
            bytes: u8.length,
            sha256: sha,
            compile_ms: Math.round(compileMs * 100) / 100,
            cached,
            hits: entry.hits,
            cache_size: wasmModCache.size,
            exports: Object.keys(inst.exports),
          };
          return lastWasmMeta;
        }
        if (cmd === 'drop' && args.length >= 1) {
          return wasmInstances.delete(String(args[0]));
        }
        if (cmd === 'call' && args.length >= 2) {
          const rec = wasmInstances.get(String(args[0]));
          if (!rec) throw new Error('E_WASM_HANDLE: unknown instance ' + args[0]);
          const fn = rec.inst.exports[String(args[1])];
          if (typeof fn !== 'function') throw new Error('E_WASM_EXPORT: missing fn ' + args[1]);
          const callArgs = args.slice(2).map((v) => (Number(v) | 0));
          const res = fn(...callArgs);
          if (rec.inst.exports.memory && rec.inst.exports.memory.buffer.byteLength > MAX_WASM_LIVE_BYTES) {
            throw new Error('E_FUEL: wasm memory growth exceeded 16 MiB cap');
          }
          return typeof res === 'bigint' ? Number(res) : (Number(res) || 0);
        }
        if (cmd === 'read' && args.length >= 3) {
          const rec = wasmInstances.get(String(args[0]));
          if (!rec || !rec.inst.exports.memory) return '';
          const ptr = Number(args[1]) | 0;
          const maxLen = Math.max(0, Math.min(1048576, Number(args[2]) | 0));
          const mode = String(args[3] || 'bytes');
          const mem = new Uint8Array(rec.inst.exports.memory.buffer);
          if (ptr < 0 || ptr >= mem.length) return mode === 'bytes' ? [] : '';
          if (mode === 'cstr') {
            let end = ptr;
            const lim = Math.min(mem.length, ptr + (maxLen || 256));
            while (end < lim && mem[end] !== 0) end++;
            return dec.decode(mem.subarray(ptr, end));
          }
          const safeLen = Math.min(maxLen, mem.length - ptr);
          const slice = mem.subarray(ptr, ptr + safeLen);
          if (mode === 'utf8') return dec.decode(slice);
          return Array.from(slice);
        }
        if (cmd === 'write-i32' && args.length >= 3) {
          const rec = wasmInstances.get(String(args[0]));
          if (!rec || !rec.inst.exports.memory) return false;
          const ptr = Number(args[1]) | 0;
          const buf = rec.inst.exports.memory.buffer;
          if (ptr < 0 || ptr + 4 > buf.byteLength) {
            throw new Error('E_WASM_OOB: write-i32 out of bounds at ' + ptr);
          }
          new DataView(buf).setInt32(ptr, Number(args[2]) | 0, true);
          return true;
        }
        return null;
      },
    };

    // Sealed lexical harness:
    // - Uses ONE cryptographically authenticated rolling-MAC dispatcher (`__host_dispatch`)
    //   bound to a 256-bit lexical secret VALUE (zero secret symbol names -> immune to
    //   `suggestSymbol` error hints; rolling `SHA-256(secret:seq:op)` -> immune to replay
    //   or op substitution even if a guest wraps `__host_dispatch`!).
    // - Captures `host/call`, `cc/compile`, `sys/mono-ms`, `fs/*`, `vmsdk/*`, `hash/sha256`,
    //   and comparison/list builtins inside private lexical closures.
    // - Seals ALL ambient side-effecting globals (`host/call`, `cc/compile`, `sys/*`, `fs/*`,
    //   `gfx/*`, `audio/*`, `vmsdk/*`, `_VMSDK_MOD`) BEFORE any guest tape can execute!
    function buildHarnessBoot(secretHex) {
      return `
      (def __host_dispatch nil)

      (let ((_secret ${JSON.stringify(secretHex)})
            (_seq 0)
            (_sha hash/sha256)
            (_eq =)
            (_lte <=)
            (_not not)
            (_error error)
            (_str str)
            (_to-str to-str)
            (_list list)
            (_list? list?)
            (_fn? fn?)
            (_len len)
            (_nth nth)
            (_hc host/call)
            (_cc (if (defined? cc/compile) cc/compile nil))
            (_mono (if (defined? sys/mono-ms) sys/mono-ms (fn () 0)))
            (_fs-exists? fs/exists?)
            (_fs-read fs/read)
            (_v-new vmsdk/new)
            (_v-set-mode! vmsdk/set-mode!)
            (_v-present! vmsdk/present!)
            (_v-translate vmsdk/translate-event)
            (_v-pin vmsdk/pin)
            (_beeps (list))
            (cur-m nil)
            (cur-mode nil)
            (xray-m nil)
            (xray-on false))

        (let ((hw (_v-new (map "backend" "browser" "audio" false
                               "on_beep" (fn (f d) (set! _beeps (push _beeps (_list (to-int f) (to-int d)))))))))

          (defn drain-beeps! ()
            (let ((o _beeps)) (set! _beeps (_list)) o))

          (let ((hw-ref    (map "get" (fn () hw) "set" (fn (nh) (set! hw nh) nh)))
                (clock-pin (fn (c _a)
                             (cond ((_eq c "mono-ms") (_mono))
                                   (else (error (_str "clock pin: unknown command '" c "'"))))))
                (cas-obj   (cloud/new-cas))
                (chan-obj  (cloud/new-chan (map "host_call" _hc))))
            (let ((crt-pin      (_v-pin hw-ref))
                  (raw-chan-pin (get chan-obj "pin")))
              (let ((chan-pin (fn (cmd av)
                                (cond
                                  ((and (_eq cmd "send") (_eq (_len av) 1)) (_hc "chan" "bcast_send" av))
                                  ((and (_eq cmd "poll") (_eq (_len av) 0)) (_hc "chan" "bcast_poll" (_list)))
                                  (else (raw-chan-pin cmd av)))))
                    (net-obj  (cloud/new-net raw-chan-pin (map "async_host" true "host_call" _hc)))
                    (surf-mgr (cloud/new-surface-manager (map "backend" "browser-host" "max_surfaces" 8 "host_call" _hc)))
                    (base-res (fn (ref)
                                (let ((clean (str/trim (_to-str ref))))
                                  (let ((cas-h (boot/cas-hex clean)))
                                    (cond
                                      ((_not (nil? cas-h))
                                       (if (_fs-exists? (_str "/spell/cas/" cas-h))
                                         (_list (_str "/c/" (str/slice cas-h 0 12)) (_fs-read (_str "/spell/cas/" cas-h)))
                                         (error (_str "E_NOT_FOUND: '" clean "' not in Sea CAS"))))
                                      ((or (_eq (str/len clean) 0) (str/starts-with? clean "/") (str/contains? clean ".."))
                                       (error (_str "E_NOT_FOUND: unconfined ref '" clean "'")))
                                      ((_fs-exists? (_str "/spell/spells/" clean))
                                       (_list clean (_fs-read (_str "/spell/spells/" clean))))
                                      ((_fs-exists? (_str "/spell/spells/" clean ".spell"))
                                       (_list (_str clean ".spell") (_fs-read (_str "/spell/spells/" clean ".spell"))))
                                      (else (error (_str "E_NOT_FOUND: '" clean "' not resolved in Sea VFS")))))))))
                (let ((cloud-resolve ((get cas-obj "resolver") base-res))
                      (cas-pin (fn (cmd av)
                                 (cond
                                   ((and (_eq cmd "put") (> (_len av) 0))
                                    (let ((ref ((get cas-obj "put!") (_nth av 0))))
                                      (try (_hc "cas" "put" (_list (_nth av 0))) (catch _ nil))
                                      ref))
                                   (else ((get cas-obj "pin") cmd av)))))
                      (compute-pin
                        (if (_fn? _cc)
                          (fn (cmd av)
                            (cond
                              ((_eq cmd "has-exec?") true)
                              ((and (_eq cmd "compile-c") (> (_len av) 0))
                               (let ((csrc (_to-str (_nth av 0))))
                                 (let ((hit (_hc "compute" "cc_get" (_list csrc))))
                                   (if (_list? hit)
                                     hit
                                     (let ((bs (_cc csrc (map "target" "wasm32" "preamble" false))))
                                       (try (_hc "compute" "cc_put" (_list csrc bs)) (catch _ nil))
                                       bs)))))
                              ((or (_eq cmd "compile") (_eq cmd "call") (_eq cmd "read") (_eq cmd "write-i32") (_eq cmd "drop"))
                               (_hc "compute" cmd av))
                              (else (error (_str "E_NO_PIN: compute command '" cmd "' not permitted")))))
                          nil)))
                  (let ((proc-mgr  (cloud/new-proc-manager (map "resolve" cloud-resolve
                                                                "cas" cas-obj
                                                                "surf_mgr" surf-mgr
                                                                "clock" clock-pin)))
                        (root-surf ((get surf-mgr "open!") (map "w" 640 "h" 400 "title" "Root" "root" true) true)))
                    (let ((proc-pin ((get proc-mgr "make-pin") false))
                          (base-pins (map "surface" root-surf
                                          "crt"     crt-pin
                                          "chan"    chan-pin
                                          "cas"     cas-pin
                                          "net"     (get net-obj "pin")
                                          "clock"   clock-pin)))
                      (let ((pins (let ((p1 (assoc base-pins "proc" proc-pin)))
                                    (if (_fn? compute-pin) (assoc p1 "compute" compute-pin) p1))))

                        (defn capture-mode ()
                          (if (_eq (get hw "mode") "text")
                            (_list "text" (get hw "tcols") (get hw "trows"))
                            (_list "video" (get hw "vw") (get hw "vh"))))

                        (defn apply-mode! (md)
                          (when (_not (nil? md))
                            (set! hw (_v-set-mode! hw (_nth md 0) (_nth md 1) (_nth md 2)))))

                        (defn active-machine () (if xray-on xray-m cur-m))

                        (defn do-net! (reply-ch rid url status body err)
                          (raw-chan-pin "send" (_list reply-ch (map "id" rid "url" url "status" status "body" body "err" err))))

                        (defn do-boot! (src name)
                          (when (and (map? cur-m) (_fn? (get cur-m "dispose!" nil)))
                            (try ((get cur-m "dispose!")) (catch _ nil)))
                          ((get proc-mgr "kill-all!"))
                          (let ((m (boot/run src name pins "/spell/spells" (map "resolve" cloud-resolve))))
                            (set! cur-m m)
                            (set! cur-mode (capture-mode))
                            (set! xray-on false)
                            (let ((m-errs (try (let ((r (get m "reg" nil)))
                                                 (if (_fn? r) (let ((es (r "errors"))) (if (_list? es) es (_list))) (_list)))
                                            (catch _ (_list)))))
                              (map "tick"    ((get m "has-hook?") "tick")
                                   "fps"     (get m "fps" 30)
                                   "clocks"  (get m "clocks" "event-driven")
                                   "lineage" ((get m "lineage"))
                                   "pins"    ((get m "pins"))
                                   "readers" ((get m "readers"))
                                   "ops"     ((get m "user_ops"))
                                   "errors"  m-errs))))

                        (defn do-xray! ()
                          (if xray-on
                            (do
                              (set! xray-on false)
                              (apply-mode! cur-mode)
                              (_list false ((get cur-m "has-hook?") "tick")))
                            (do
                              (when (nil? xray-m)
                                (set! xray-m (boot/load "xray" pins "/spell/spells" (map "resolve" base-res))))
                              (set! hw (_v-set-mode! hw "text" 80 25))
                              ((get xray-m "set-inspect!") cur-m)
                              (set! xray-on true)
                              (_list true false))))

                        (defn do-key! (k act txt)
                          (let ((m (active-machine)))
                            (when (_not (nil? m))
                              ((get m "hook!") "key" (_list k act txt)))))

                        (defn do-mouse! (act btn wx wy)
                          (let ((m (active-machine)))
                            (when (_not (nil? m))
                              (let ((tev (_v-translate hw (map "type" "mouse" "action" act "button" btn "x" wx "y" wy))))
                                ((get m "hook!") "mouse" (_list act btn (get tev "vx" 0) (get tev "vy" 0)))))))

                        (defn do-step! (do-tick)
                          (set! hw (assoc hw "ticks" (+ (get hw "ticks" 0) 1)))
                          (let ((m (active-machine)))
                            (when (_not (nil? m))
                              (when do-tick ((get m "hook!") "tick" (_list)))
                              ((get m "hook!") "draw" (_list))
                              (set! hw (_v-present! hw))))
                          (drain-beeps!))

                        (set! __host_dispatch
                          (fn (mac seq op & av)
                            ; Strictly monotonic seq (immune to global `+` rebind & pre-dispatch arg errors!)
                            (when (or (_lte seq _seq)
                                      (_not (_eq mac (_sha (_str _secret ":" seq ":" op)))))
                              (_error "E_NO_PIN: host dispatch sealed"))
                            (set! _seq seq)
                            (cond
                              ((_eq op "boot")  (do-boot! (_nth av 0) (_nth av 1)))
                              ((_eq op "step")  (do-step! (_nth av 0)))
                              ((_eq op "key")   (do-key! (_nth av 0) (_nth av 1) (_nth av 2)))
                              ((_eq op "mouse") (do-mouse! (_nth av 0) (_nth av 1) (_nth av 2) (_nth av 3)))
                              ((_eq op "xray")  (do-xray!))
                              ((_eq op "net")   (do-net! (_nth av 0) (_nth av 1) (_nth av 2) (_nth av 3) (_nth av 4) (_nth av 5)))
                              (else (_error "E_NO_PIN: unknown host op")))))))))))

          ; Seal ALL ambient side-effecting globals before any guest tape can execute!
          (let ((_seal (fn (lbl) (fn (& _) (_error (_str "E_NO_PIN: ambient " lbl " is sealed"))))))
            (set! host/call (_seal "host/call"))
            (when (defined? cc/compile)     (set! cc/compile (_seal "cc/compile")))
            (when (defined? sys/mono-ms)    (set! sys/mono-ms (_seal "sys/mono-ms")))
            (when (defined? sys/time-ms)    (set! sys/time-ms (_seal "sys/time-ms")))
            (when (defined? sys/now-ms)     (set! sys/now-ms (_seal "sys/now-ms")))
            (when (defined? sys/time)       (set! sys/time (_seal "sys/time")))
            (when (defined? fs/read)        (set! fs/read (_seal "fs/read")))
            (when (defined? fs/read-bytes)  (set! fs/read-bytes (_seal "fs/read-bytes")))
            (when (defined? fs/exists?)     (set! fs/exists? (_seal "fs/exists?")))
            (when (defined? fs/file?)       (set! fs/file? (_seal "fs/file?")))
            (when (defined? fs/dir?)        (set! fs/dir? (_seal "fs/dir?")))
            (when (defined? fs/list)        (set! fs/list (_seal "fs/list")))
            (when (defined? fs/stat)        (set! fs/stat (_seal "fs/stat")))
            (when (defined? fs/realpath)    (set! fs/realpath (_seal "fs/realpath")))
            (when (defined? gfx/open)       (set! gfx/open (_seal "gfx/open")))
            (when (defined? gfx/fb)         (set! gfx/fb (_seal "gfx/fb")))
            (when (defined? gfx/fb-free)    (set! gfx/fb-free (_seal "gfx/fb-free")))
            (when (defined? gfx/present)    (set! gfx/present (_seal "gfx/present")))
            (when (defined? gfx/clear)      (set! gfx/clear (_seal "gfx/clear")))
            (when (defined? gfx/pixel)      (set! gfx/pixel (_seal "gfx/pixel")))
            (when (defined? gfx/rect)       (set! gfx/rect (_seal "gfx/rect")))
            (when (defined? gfx/line)       (set! gfx/line (_seal "gfx/line")))
            (when (defined? gfx/circle)     (set! gfx/circle (_seal "gfx/circle")))
            (when (defined? gfx/text)       (set! gfx/text (_seal "gfx/text")))
            (when (defined? gfx/blit)       (set! gfx/blit (_seal "gfx/blit")))
            (when (defined? gfx/ellipse)    (set! gfx/ellipse (_seal "gfx/ellipse")))
            (when (defined? gfx/poly)       (set! gfx/poly (_seal "gfx/poly")))
            (when (defined? gfx/blit-rgb)   (set! gfx/blit-rgb (_seal "gfx/blit-rgb")))
            (when (defined? gfx/blit-indexed) (set! gfx/blit-indexed (_seal "gfx/blit-indexed")))
            (when (defined? gfx/get-pixel)  (set! gfx/get-pixel (_seal "gfx/get-pixel")))
            (when (defined? gfx/poll-event) (set! gfx/poll-event (_seal "gfx/poll-event")))
            (when (defined? gfx/to-bmp)     (set! gfx/to-bmp (_seal "gfx/to-bmp")))
            (when (defined? gfx/set-title)  (set! gfx/set-title (_seal "gfx/set-title")))
            (when (defined? gfx/close)      (set! gfx/close (_seal "gfx/close")))
            (when (defined? audio/open)     (set! audio/open (_seal "audio/open")))
            (when (defined? audio/write)    (set! audio/write (_seal "audio/write")))
            (when (defined? audio/write-pcm) (set! audio/write-pcm (_seal "audio/write-pcm")))
            (when (defined? audio/beep)     (set! audio/beep (_seal "audio/beep")))
            (when (defined? audio/close)    (set! audio/close (_seal "audio/close")))
            (when (defined? _VMSDK_MOD)     (set! _VMSDK_MOD nil))
            (when (defined? vmsdk/new)      (set! vmsdk/new (_seal "vmsdk/new")))
            (when (defined? vmsdk/set-mode!) (set! vmsdk/set-mode! (_seal "vmsdk/set-mode!")))
            (when (defined? vmsdk/clear!)   (set! vmsdk/clear! (_seal "vmsdk/clear!")))
            (when (defined? vmsdk/pixel!)   (set! vmsdk/pixel! (_seal "vmsdk/pixel!")))
            (when (defined? vmsdk/rect!)    (set! vmsdk/rect! (_seal "vmsdk/rect!")))
            (when (defined? vmsdk/line!)    (set! vmsdk/line! (_seal "vmsdk/line!")))
            (when (defined? vmsdk/circle!)  (set! vmsdk/circle! (_seal "vmsdk/circle!")))
            (when (defined? vmsdk/text!)    (set! vmsdk/text! (_seal "vmsdk/text!")))
            (when (defined? vmsdk/sprite-new!)  (set! vmsdk/sprite-new! (_seal "vmsdk/sprite-new!")))
            (when (defined? vmsdk/sprite-px!)   (set! vmsdk/sprite-px! (_seal "vmsdk/sprite-px!")))
            (when (defined? vmsdk/sprite-draw!) (set! vmsdk/sprite-draw! (_seal "vmsdk/sprite-draw!")))
            (when (defined? vmsdk/free-sprites!) (set! vmsdk/free-sprites! (_seal "vmsdk/free-sprites!")))
            (when (defined? vmsdk/tclear!)  (set! vmsdk/tclear! (_seal "vmsdk/tclear!")))
            (when (defined? vmsdk/tcell!)   (set! vmsdk/tcell! (_seal "vmsdk/tcell!")))
            (when (defined? vmsdk/tputs!)   (set! vmsdk/tputs! (_seal "vmsdk/tputs!")))
            (when (defined? vmsdk/beep!)    (set! vmsdk/beep! (_seal "vmsdk/beep!")))
            (when (defined? vmsdk/present!) (set! vmsdk/present! (_seal "vmsdk/present!")))
            (when (defined? vmsdk/translate-event) (set! vmsdk/translate-event (_seal "vmsdk/translate-event")))
            (when (defined? vmsdk/poll-event) (set! vmsdk/poll-event (_seal "vmsdk/poll-event")))
            (when (defined? vmsdk/close!)   (set! vmsdk/close! (_seal "vmsdk/close!")))
            (when (defined? vmsdk/pin)      (set! vmsdk/pin (_seal "vmsdk/pin")))))))
    `;
    }

    function buildVfsMap(castExtras) {
      const vfs = new Map();
      vfs.set('/spell/machine.shimu', payload.machine);
      for (const [k, v] of Object.entries(baseSpells)) {
        vfs.set('/spell/spells/' + k, v);
      }
      if (castExtras && typeof castExtras === 'object') {
        for (const [k, v] of Object.entries(castExtras)) {
          if (typeof v !== 'string') continue;
          if (!allowLayerOverride && isCoreSpellName(k)) continue;
          vfs.set('/spell/spells/' + k, v);
        }
      }
      // Mount ONLY built-in shipped CAS + THIS cast's CAS closure (never earlier casts!)
      for (const [h, txt] of baseCas.entries()) {
        vfs.set('/spell/cas/' + h, txt);
      }
      for (const [h, txt] of castCasStore.entries()) {
        vfs.set('/spell/cas/' + h, txt);
      }
      return vfs;
    }

    async function resetVm(castExtras) {
      vmEpoch += 1;
      vmSecret = randHex32();
      vmCallSeq = 0;
      ccCache.clear();
      wasmInstances = new Map();
      surfaceRamps = new Map();
      surfaceEvents = new Map();
      roomInboxes = new Map();
      lastWasmMeta = null;
      const vfs = buildVfsMap(castExtras);

      if (!forceJs && wasmBytesCache && root.ShimuWasm) {
        const wvm = await root.ShimuWasm.createVM({
          wasmBytes: wasmBytesCache,
          vfs,
          allow: ['core', 'fs-read', 'gui', 'audio', 'crypto-hash'],
          ports: hostPorts,
          maxMemoryMB: 64,
          onPresent(rgbaView, w, h) {
            if (rootBlittedThisStep) return;
            const copy = new Uint8ClampedArray(rgbaView);
            outFrames.push({ sid: 's0', w, h, buf: copy.buffer });
          },
        });
        activeRuntime = 'wasm32';
        runJson = (code) => wvm.run(code);
        vfsSetFn = (p, txt) => wvm.vfsSet(p, txt);
        jsCanvasWrap = null;
      } else {
        // Persist a single Worker canvas shim across VM resets (fixes H2!)
        if (typeof root.document === 'undefined') {
          if (!workerDocShim) workerDocShim = makeWorkerDocShim();
          root.document = workerDocShim;
        }
        if (workerDocShim && root.document === workerDocShim) {
          workerDocShim.canvases.length = 0;
        }
        const wrap = root.document.createElement('div');
        jsCanvasWrap = wrap;
        const jvm = root.Shimu.createVM({
          vfs,
          allow: ['core', 'fs-read', 'gui', 'audio', 'crypto-hash'],
          ports: hostPorts,
          canvasContainer: wrap,
        });
        jvm.run('(when (not (try (fn? fs/file?) (catch _ false))) (defn fs/file? (p) (fs/exists? p)))');
        jvm.run('(def _orig_str_join str/join) (defn str/join (a b) (if (list? a) (_orig_str_join b a) (_orig_str_join a b)))');
        activeRuntime = 'js';
        runJson = (code) => JSON.parse(root.Shimu.valToJson(jvm.run(code)));
        vfsSetFn = (p, txt) => { vfs.set(p, txt); };
      }

      runJson(payload.vmsdk);
      runJson(payload.boot);
      runJson(payload.cloud);
      runJson(payload.machine);
      runJson(buildHarnessBoot(vmSecret));
    }

    function captureJsCanvasFrame() {
      if (activeRuntime !== 'js' || rootBlittedThisStep) return;
      let cv = null;
      if (workerDocShim && workerDocShim.canvases.length > 0) {
        cv = workerDocShim.canvases[workerDocShim.canvases.length - 1];
      } else if (jsCanvasWrap && typeof jsCanvasWrap.querySelector === 'function') {
        cv = jsCanvasWrap.querySelector('canvas');
      }
      if (!cv) return;
      const c2 = cv.getContext && cv.getContext('2d');
      if (!c2 || !c2.getImageData) return;
      try {
        const img = c2.getImageData(0, 0, cv.width, cv.height);
        outFrames.push({ sid: 's0', w: cv.width, h: cv.height, buf: img.data.buffer });
      } catch (_) {}
    }

    function drainOutput() {
      const ops = outOps; outOps = [];
      const frames = outFrames; outFrames = [];
      const beeps = outBeeps; outBeeps = [];
      const transfers = frames.map((f) => f.buf);
      return { ops, frames, beeps, wasmMeta: lastWasmMeta, transfers };
    }

    async function handle(msg) {
      outOps = [];
      outFrames = [];
      outBeeps = [];
      rootBlittedThisStep = false;

      if (msg.cmd === 'init') {
        payload = msg.payload;
        forceJs = Boolean(msg.forceJs);
        allowLayerOverride = Boolean(msg.allowLayerOverride);
        for (const [k, v] of Object.entries(payload.spells || {})) {
          baseSpells[k] = v;
          const h = (payload.hashes && payload.hashes[k]) || sha256Str(v);
          baseCas.set(h, v);
          hashToName.set(h, k);
        }
        if (!forceJs && msg.wasmDeflateB64 && typeof WebAssembly !== 'undefined' && typeof DecompressionStream !== 'undefined' && root.ShimuWasm) {
          try {
            wasmBytesCache = await inflateRawBytes(b64ToU8(msg.wasmDeflateB64));
          } catch (_) {
            wasmBytesCache = null;
          }
        }
        const t0 = performance.now();
        await resetVm(null);
        return {
          runtime: activeRuntime,
          bootMs: Math.round(performance.now() - t0),
          ...drainOutput(),
        };
      }

      if (msg.cmd === 'boot') {
        const src = String(msg.source || '');
        const name = String(msg.name || 'dream.spell');
        const castExtras = Object.assign({}, msg.extraSpells || {});
        if (allowLayerOverride || !isCoreSpellName(name)) {
          castExtras[name] = src;
        }
        // Per-cast CAS isolation: reset castCasStore so earlier casts are NEVER readable!
        castCasStore = new Map();
        if (msg.cas && typeof msg.cas === 'object') {
          for (const [h, txt] of Object.entries(msg.cas)) {
            if (typeof txt === 'string') castCasStore.set(h, txt);
          }
        }
        indexCastCas(src, name);
        for (const [ek, ev] of Object.entries(castExtras)) {
          if (typeof ev === 'string') indexCastCas(ev, ek);
        }
        // Always boot inside a brand-new isolated VM instance (zero cross-cast poisoning!)
        await resetVm(castExtras);
        const meta = callHarness('boot', `${encodeShimuStr(src, true)} ${encodeShimuStr(name)}`);
        const beeps = callHarness('step', 'false') || [];
        for (const b of beeps) outBeeps.push(b);
        captureJsCanvasFrame();
        return { meta, ...drainOutput() };
      }

      if (msg.cmd === 'step') {
        const doTick = Boolean(msg.doTick);
        if (Array.isArray(msg.bcastMsgs)) {
          for (const item of msg.bcastMsgs) {
            const topic = (item && typeof item === 'object') ? String(item.topic || '') : '';
            const text = (item && typeof item === 'object') ? String(item.msg || '') : String(item);
            if (!roomInboxes.has(topic)) roomInboxes.set(topic, []);
            const q = roomInboxes.get(topic);
            if (q.length < MAX_ROOM_INBOX) q.push(text);
          }
        }
        if (Array.isArray(msg.surfEvents)) {
          for (const se of msg.surfEvents) {
            if (!surfaceEvents.has(se.sid)) surfaceEvents.set(se.sid, []);
            surfaceEvents.get(se.sid).push(se.ev);
          }
        }
        const beeps = callHarness('step', doTick ? 'true' : 'false') || [];
        for (const b of beeps) outBeeps.push(b);
        captureJsCanvasFrame();
        return { ok: true, ...drainOutput() };
      }

      if (msg.cmd === 'key') {
        callHarness('key', `${encodeShimuStr(msg.key || '')} ${encodeShimuStr(msg.action || 'down')} ${encodeShimuStr(msg.text || '')}`);
        return { ok: true, ...drainOutput() };
      }

      if (msg.cmd === 'mouse') {
        callHarness('mouse', `${encodeShimuStr(msg.action || 'down')} ${Number(msg.button) | 0} ${Number(msg.x) | 0} ${Number(msg.y) | 0}`);
        return { ok: true, ...drainOutput() };
      }

      if (msg.cmd === 'toggle_xray') {
        const res = callHarness('xray', '');
        const beeps = callHarness('step', 'false') || [];
        for (const b of beeps) outBeeps.push(b);
        captureJsCanvasFrame();
        return { on: Boolean(res[0]), tick: Boolean(res[1]), ...drainOutput() };
      }

      if (msg.cmd === 'deliver_net') {
        // Drop stale network replies from a previous VM epoch!
        if (typeof msg.epoch === 'number' && msg.epoch !== vmEpoch) {
          return { ok: true, dropped: true, ...drainOutput() };
        }
        callHarness('net', `${encodeShimuStr(msg.replyCh)} ${encodeShimuStr(msg.rid)} ${encodeShimuStr(msg.url)} ${Number(msg.status) | 0} ${encodeShimuStr(msg.body || '')} ${msg.err === null || msg.err === undefined ? 'nil' : encodeShimuStr(msg.err)}`);
        return { ok: true, ...drainOutput() };
      }

      throw new Error('worker: unknown cmd ' + msg.cmd);
    }

    return { handle, getEpoch: () => vmEpoch };
  }

  // Export factory & validator utilities for strict file:// fallback and unit tests
  root.__SPELL_CREATE_CORE__ = createCore;
  root.__SPELL_WORKER_UTILS__ = { validateWasmBinary, sha256U8, sha256Str };

  // When running inside a Web Worker, bind `self.onmessage` automatically!
  if (typeof self !== 'undefined' && typeof self.postMessage === 'function' && typeof window === 'undefined') {
    const core = createCore((ev) => self.postMessage(ev));
    self.onmessage = async (e) => {
      const msg = e.data;
      if (!msg || typeof msg.id === 'undefined') return;
      try {
        const res = await core.handle(msg);
        const transfers = res.transfers || [];
        delete res.transfers;
        self.postMessage({ id: msg.id, ok: true, result: res }, transfers);
      } catch (err) {
        self.postMessage({ id: msg.id, ok: false, error: String(err && err.message || err) });
      }
    };
  }
})(typeof globalThis !== 'undefined' ? globalThis : self);
