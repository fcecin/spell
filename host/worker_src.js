/* ============================================================================
 * host/worker_src.js — Shared 7-Pin SPELL/1 Worker Engine
 *
 * Invariants:
 *   - Role: runs Shimu (`shimu.wasm` Tier-1 or `01_engine.js` Tier-0) and
 *     compiled guest WASM32 modules off the main thread so the watchdog can
 *     terminate runaway loops via `worker.terminate()`.
 *   - Confinement: fresh VM + cleared `ccCache` + per-cast CAS VFS on every
 *     boot; loads `host/harness.shimu` and invokes one-shot `__host_init_harness`.
 *   - Bounds: validates WASM binaries pre-instantiation (<= 1 MiB, <= 128 init
 *     pages, injected <= 256 max pages, injected <= 10,000 table entries).
 *   - Dependency: requires `host/sha256.js` (`root.__SPELL_SHA256__`) loaded first.
 * ============================================================================ */
(function (root) {
  'use strict';

  const { sha256U8, sha256Str } = root.__SPELL_SHA256__;
  const enc = new TextEncoder();
  const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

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
        return `(list ${enc.encode(s).join(' ')})`;
      }
      // Shimu strings cannot contain 0x00; replace NUL cleanly for text-channel replies
      const safe = s.replace(/\x00/g, '\ufffd');
      return encodeShimuStr(safe, false);
    }
    if (!/[\x01-\x08\x0b\x0c\x0e-\x1f]/.test(s)) {
      return JSON.stringify(s);
    }
    return `(str/from-bytes (list ${enc.encode(s).join(' ')}))`;
  }

  function applyLuminanceRamp(src, byteLen, ramp, dst) {
    const [r0, r1, g0, g1, b0, b1] = ramp.map(Number);
    const out = (dst && dst.byteLength === byteLen) ? dst : new Uint8ClampedArray(byteLen);
    for (let i = 0; i < byteLen; i += 4) {
      const lum = (src[i] * 30 + src[i + 1] * 59 + src[i + 2] * 11) / 25500;
      out[i]     = Math.max(0, Math.min(255, (r0 + lum * r1) | 0));
      out[i + 1] = Math.max(0, Math.min(255, (g0 + lum * g1) | 0));
      out[i + 2] = Math.max(0, Math.min(255, (b0 + lum * b1) | 0));
      out[i + 3] = 255;
    }
    return out;
  }

  function createCore(emitAsync) {
    let payload = null;
    let wasmBytesCache = null;
    let forceJs = false;
    let allowLayerOverride = false;
    let activeRuntime = 'js';

    const baseSpells = Object.create(null);
    const baseCas = new Map();       // ONLY built-in shipped spell hashes (never previous casts!)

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
    let vmVirgin = false;
    let freeBlitBuf = null;
    let castCasStore = new Map();
    let machineStore = new Map();
    let machineStoreBytes = 0;
    const MAX_STORE_KEYS = 256;
    const MAX_STORE_VAL_BYTES = 65536;
    const MAX_STORE_TOTAL_BYTES = 2 * 1024 * 1024;
    let viewport = { w: 1280, h: 800 };
    let wasmInstances = new Map();

    function callHarness(op, argForms) {
      vmVirgin = false;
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

    // Per-command collected outputs returned to main thread (bounded against watchdog-bypass floods)
    const MAX_OUT_OPS_PER_STEP = 64;
    const MAX_DRAW_CMDS_PER_STEP = 2048;
    const MAX_BEEPS_PER_STEP = 16;
    let outOps = [];
    let outDrawCmds = 0;
    let outBootOps = 0;
    let outFrames = [];
    let outBeeps = [];
    let rootBlittedThisStep = false;

    function pushOp(op) {
      if (!op || outOps.length >= MAX_OUT_OPS_PER_STEP) return false;
      if (op.kind === 'surface_boot' || op.kind === 'surface_boot_src') {
        if (outBootOps >= 1) return false;
        outBootOps += 1;
        outOps.push(op);
        return true;
      }
      if (op.kind === 'surface_draw') {
        const rem = MAX_DRAW_CMDS_PER_STEP - outDrawCmds;
        if (rem <= 0) return false;
        const cmds = op.cmds.length > rem ? op.cmds.slice(0, rem) : op.cmds;
        outDrawCmds += cmds.length;
        outOps.push({ kind: 'surface_draw', sid: op.sid, cmds });
        return true;
      }
      outOps.push(op);
      return true;
    }

    function indexCastCas(txt, mount = true) {
      const h = sha256Str(txt);
      castCasStore.set(h, txt);
      if (mount && vfsSetFn) vfsSetFn('/spell/cas/' + h, txt);
      return h;
    }

    function takeBlitDst(sid, byteLen) {
      const prevIdx = outFrames.findIndex((f) => f.sid === sid);
      if (prevIdx >= 0 && outFrames[prevIdx].buf && outFrames[prevIdx].buf.byteLength === byteLen) {
        return { dst: new Uint8ClampedArray(outFrames[prevIdx].buf), prevIdx };
      }
      if (sid === 's0' && freeBlitBuf) {
        const buf = freeBlitBuf;
        freeBlitBuf = null;
        if (buf.byteLength === byteLen) {
          return { dst: new Uint8ClampedArray(buf), prevIdx };
        }
      }
      return { dst: new Uint8ClampedArray(byteLen), prevIdx };
    }

    function copyBlitFrame(sid, rec, ptr, w, h, rampArg) {
      if (!rec || !rec.inst.exports.memory) throw new Error('E_WASM_MEM: missing memory');
      if (w <= 0 || h <= 0 || w > 2048 || h > 1600 || (w * h) > 1048576) {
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
      const { dst, prevIdx } = takeBlitDst(sid, byteLen);
      if (ramp) applyLuminanceRamp(srcView, byteLen, ramp, dst);
      else dst.set(srcView);
      const frame = { sid, w, h, buf: dst.buffer };
      if (prevIdx >= 0) outFrames[prevIdx] = frame;
      else outFrames.push(frame);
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

    function compileWasmModule(srcArg) {
      const u8 = validateWasmBinary(decodeWasmBytes(srcArg));
      const sha = sha256U8(u8);
      let entry = wasmModCache.get(sha);
      let cached = true;
      let compileMs = 0;
      if (!entry) {
        cached = false;
        const t0 = performance.now();
        const mod = new WebAssembly.Module(u8);
        compileMs = performance.now() - t0;
        entry = { mod, hits: 0 };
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
      wasmInstances.set(id, { inst });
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
          pushOp({ kind: 'surface_open', sid, w, h, title, badge });
          return true;
        }
        if (cmd === 'title' && args.length >= 2) {
          pushOp({ kind: 'surface_title', sid: String(args[0]), title: String(args[1]) });
          return true;
        }
        if (cmd === 'badge' && args.length >= 2) {
          pushOp({ kind: 'surface_badge', sid: String(args[0]), badge: String(args[1]) });
          return true;
        }
        if (cmd === 'filter' && args.length >= 2) {
          const sid = String(args[0]);
          const ramp = (Array.isArray(args[1]) && args[1].length === 6) ? args[1].map(Number) : null;
          if (ramp) surfaceRamps.set(sid, ramp);
          else surfaceRamps.delete(sid);
          pushOp({ kind: 'surface_filter', sid, ramp });
          return true;
        }
        if (cmd === 'draw' && args.length >= 2) {
          const sid = String(args[0]);
          if (Array.isArray(args[1]) && args[1].length > 0) {
            pushOp({ kind: 'surface_draw', sid, cmds: args[1] });
          }
          return true;
        }
        if (cmd === 'blit' && args.length >= 5) {
          const sid = String(args[0]);
          const rec = wasmInstances.get(String(args[1]));
          copyBlitFrame(sid, rec, Number(args[2]) | 0, Number(args[3]) | 0, Number(args[4]) | 0, args[5]);
          return true;
        }
        if (cmd === 'copy' && args.length >= 2) {
          const txt = String(args[1] || '').replace(/[\r\n\x00-\x1f\x7f]/g, '').slice(0, 256);
          if (txt) pushOp({ kind: 'surface_copy', sid: String(args[0]), text: txt });
          return true;
        }
        if (cmd === 'viewport') {
          return [viewport.w, viewport.h];
        }
        if (cmd === 'boot' && args.length >= 2) {
          const ref = String(args[1] || '').replace(/[\r\n\x00-\x1f\x7f]/g, '').trim().slice(0, 256);
          if (ref) pushOp({ kind: 'surface_boot', sid: String(args[0]), ref });
          return true;
        }
        if (cmd === 'boot_src' && args.length >= 2) {
          const source = String(args[1] || '').slice(0, 65536);
          const rawName = String(args[2] || '').replace(/[\r\n\x00-\x1f\x7f/\\]/g, '').replace(/\.\./g, '').trim().slice(0, 63);
          const name = rawName || 'sketch.spell';
          if (source.startsWith('#!')) {
            pushOp({ kind: 'surface_boot_src', sid: String(args[0]), source, name });
          }
          return true;
        }
        if (cmd === 'back') {
          pushOp({ kind: 'surface_back', sid: String(args[0] || 's0') });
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
          pushOp({ kind: 'surface_close', sid });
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
        if (cmd === 'topic_join') {
          const topic = args.length >= 1 ? String(args[0] || '') : '';
          emitAsync({ type: 'chan_join', topic });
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
          const h = indexCastCas(txt);
          pushOp({ kind: 'cas_put', hash: h, text: txt });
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

      clock(cmd) {
        if (cmd === 'seed') {
          let v = 0;
          if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
            const u = new Uint32Array(1);
            crypto.getRandomValues(u);
            v = u[0] & 0x7fffffff;
          } else {
            v = ((Date.now() ^ Math.floor(Math.random() * 0x7fffffff)) & 0x7fffffff);
          }
          return v > 0 ? v : 1;
        }
        return 0;
      },

      store(cmd, arg) {
        const args = Array.isArray(arg) ? arg : [];
        if (cmd === 'get' && args.length >= 1) {
          const k = String(args[0] || '');
          return machineStore.has(k) ? machineStore.get(k) : null;
        }
        if (cmd === 'put' && args.length >= 2) {
          const k = String(args[0] || '').slice(0, 128);
          const v = String(args[1] ?? '');
          if (!k || k.indexOf('\x00') >= 0 || v.indexOf('\x00') >= 0) return false;
          const vBytes = enc.encode(v).length;
          if (vBytes > MAX_STORE_VAL_BYTES) return false;
          const prev = machineStore.has(k) ? enc.encode(machineStore.get(k)).length : 0;
          if (!machineStore.has(k) && machineStore.size >= MAX_STORE_KEYS) return false;
          if (machineStoreBytes - prev + vBytes > MAX_STORE_TOTAL_BYTES) return false;
          machineStore.set(k, v);
          machineStoreBytes = machineStoreBytes - prev + vBytes;
          pushOp({ kind: 'store_put', key: k, val: v });
          return true;
        }
        if (cmd === 'del' && args.length >= 1) {
          const k = String(args[0] || '');
          if (machineStore.has(k)) {
            machineStoreBytes = Math.max(0, machineStoreBytes - enc.encode(machineStore.get(k)).length);
            machineStore.delete(k);
            pushOp({ kind: 'store_del', key: k });
          }
          return true;
        }
        if (cmd === 'list') {
          return Array.from(machineStore.keys()).sort();
        }
        if (cmd === 'pack') {
          const out = [];
          const keys = Array.from(machineStore.keys()).sort();
          for (const k of keys) {
            const kb = enc.encode(k);
            const vb = enc.encode(machineStore.get(k) || '');
            if (out.length + kb.length + 1 + vb.length + 1 > 65534) break;
            for (let i = 0; i < kb.length; i++) out.push(kb[i]);
            out.push(0);
            for (let i = 0; i < vb.length; i++) out.push(vb[i]);
            out.push(0);
          }
          return out;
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
          return compileWasmModule(args[0]);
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
        if (cmd === 'write-bytes' && args.length >= 3) {
          const rec = wasmInstances.get(String(args[0]));
          if (!rec || !rec.inst.exports.memory) return false;
          const ptr = Number(args[1]) | 0;
          let src = Array.isArray(args[2]) ? args[2] : enc.encode(String(args[2] || ''));
          if (args.length >= 4) {
            const cap = Math.max(0, Number(args[3]) | 0);
            if (src.length > cap) src = Array.isArray(src) ? src.slice(0, cap) : src.subarray(0, cap);
          }
          const mem = new Uint8Array(rec.inst.exports.memory.buffer);
          if (ptr < 0 || ptr + src.length > mem.length) {
            throw new Error('E_WASM_OOB: write-bytes out of bounds at ' + ptr);
          }
          for (let i = 0; i < src.length; i++) mem[ptr + i] = src[i] & 255;
          return src.length;
        }
        return null;
      },
    };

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
      vmVirgin = false;
      freeBlitBuf = null;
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
            const { dst, prevIdx } = takeBlitDst('s0', rgbaView.byteLength);
            dst.set(rgbaView);
            const frame = { sid: 's0', w, h, buf: dst.buffer };
            if (prevIdx >= 0) outFrames[prevIdx] = frame;
            else outFrames.push(frame);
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
      runJson(payload.harness);
      runJson(`(__host_init_harness ${JSON.stringify(vmSecret)})`);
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
        const prevIdx = outFrames.findIndex((f) => f.sid === 's0');
        const frame = { sid: 's0', w: cv.width, h: cv.height, buf: img.data.buffer };
        if (prevIdx >= 0) outFrames[prevIdx] = frame;
        else outFrames.push(frame);
      } catch (_) {}
    }

    function drainOutput() {
      const ops = outOps; outOps = [];
      outDrawCmds = 0;
      outBootOps = 0;
      const frames = outFrames; outFrames = [];
      const beeps = outBeeps; outBeeps = [];
      const transfers = frames.map((f) => f.buf);
      return { ops, frames, beeps, wasmMeta: lastWasmMeta, transfers };
    }

    function stepAndCapture(doTick) {
      const beeps = callHarness('step', doTick ? 'true' : 'false') || [];
      for (const b of beeps) {
        if (outBeeps.length >= MAX_BEEPS_PER_STEP) break;
        outBeeps.push(b);
      }
      captureJsCanvasFrame();
    }

    async function handle(msg) {
      outOps = [];
      outDrawCmds = 0;
      outBootOps = 0;
      outFrames = [];
      outBeeps = [];
      rootBlittedThisStep = false;
      if (msg && msg.recycleBuf instanceof ArrayBuffer && msg.recycleBuf.byteLength > 0) {
        freeBlitBuf = msg.recycleBuf;
      }

      if (msg.cmd === 'init') {
        payload = msg.payload;
        forceJs = Boolean(msg.forceJs);
        allowLayerOverride = Boolean(msg.allowLayerOverride);
        if (msg.viewport && Number(msg.viewport.w) >= 64 && Number(msg.viewport.h) >= 64) {
          viewport = {
            w: Math.min(2048, Math.floor(Number(msg.viewport.w))),
            h: Math.min(1600, Math.floor(Number(msg.viewport.h))),
          };
        }
        if (msg.store && typeof msg.store === 'object') {
          machineStore = new Map();
          machineStoreBytes = 0;
          for (const [k, v] of Object.entries(msg.store)) {
            const ks = String(k || '').slice(0, 128);
            const vs = String(v ?? '');
            if (!ks || ks.indexOf('\x00') >= 0 || vs.indexOf('\x00') >= 0) continue;
            const vb = enc.encode(vs).length;
            if (vb > MAX_STORE_VAL_BYTES || machineStore.size >= MAX_STORE_KEYS) continue;
            if (machineStoreBytes + vb > MAX_STORE_TOTAL_BYTES) continue;
            machineStore.set(ks, vs);
            machineStoreBytes += vb;
          }
        }
        for (const [k, v] of Object.entries(payload.spells || {})) {
          if (typeof v !== 'string') throw new Error('E_BAD_PACK: non-string spell entry ' + k);
          baseSpells[k] = v;
          const h = sha256Str(v);
          if (payload.hashes && payload.hashes[k] && payload.hashes[k] !== h) {
            throw new Error('E_INTEGRITY: digest mismatch for ' + k);
          }
          baseCas.set(h, v);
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
        vmVirgin = true;
        return {
          runtime: activeRuntime,
          bootMs: Math.round(performance.now() - t0),
          ...drainOutput(),
        };
      }

      if (msg.cmd === 'boot') {
        if (msg.viewport && Number(msg.viewport.w) >= 64 && Number(msg.viewport.h) >= 64) {
          viewport = {
            w: Math.min(2048, Math.floor(Number(msg.viewport.w))),
            h: Math.min(1600, Math.floor(Number(msg.viewport.h))),
          };
        }
        if (msg.store && typeof msg.store === 'object') {
          machineStore = new Map();
          machineStoreBytes = 0;
          for (const [k, v] of Object.entries(msg.store)) {
            const ks = String(k || '').slice(0, 128);
            const vs = String(v ?? '');
            if (!ks || ks.indexOf('\x00') >= 0 || vs.indexOf('\x00') >= 0) continue;
            const vb = enc.encode(vs).length;
            if (vb > MAX_STORE_VAL_BYTES || machineStore.size >= MAX_STORE_KEYS) continue;
            if (machineStoreBytes + vb > MAX_STORE_TOTAL_BYTES) continue;
            machineStore.set(ks, vs);
            machineStoreBytes += vb;
          }
        }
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
        indexCastCas(src, false);
        for (const ev of Object.values(castExtras)) {
          if (typeof ev === 'string') indexCastCas(ev, false);
        }
        if (vmVirgin) {
          // Cold-boot fast path: zero guest code ever ran in the freshly initialized VM.
          vmVirgin = false;
          vmEpoch += 1;
          surfaceEvents = new Map();
          roomInboxes = new Map();
          for (const [k, v] of Object.entries(castExtras)) {
            if (typeof v !== 'string') continue;
            if (!allowLayerOverride && isCoreSpellName(k)) continue;
            if (vfsSetFn) vfsSetFn('/spell/spells/' + k, v);
          }
          for (const [h, txt] of castCasStore.entries()) {
            if (vfsSetFn) vfsSetFn('/spell/cas/' + h, txt);
          }
        } else {
          // Always boot inside a brand-new isolated VM instance (zero cross-cast poisoning!)
          await resetVm(castExtras);
        }
        const meta = callHarness('boot', `${encodeShimuStr(src, true)} ${encodeShimuStr(name)}`);
        stepAndCapture(false);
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
        if (Array.isArray(msg.mouseMove) && msg.mouseMove.length >= 2) {
          callHarness('mouse', `"move" 0 ${Number(msg.mouseMove[0]) | 0} ${Number(msg.mouseMove[1]) | 0}`);
        }
        stepAndCapture(doTick);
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

      if (msg.cmd === 'resize') {
        const rw = Math.max(64, Math.min(2048, Math.floor(Number(msg.w) || viewport.w)));
        const rh = Math.max(64, Math.min(1600, Math.floor(Number(msg.h) || viewport.h)));
        viewport = { w: rw, h: rh };
        try { callHarness('resize', `${rw} ${rh}`); } catch (_) {}
        return { ok: true, ...drainOutput() };
      }

      if (msg.cmd === 'toggle_xray') {
        const res = callHarness('xray', '');
        stepAndCapture(false);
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
