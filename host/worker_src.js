/* ============================================================================
 * host/worker_src.js — Shared 8-Pin SPELL/1 Worker Engine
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

  function mapRgbWithRamp(r, g, b, ramp) {
    if (!ramp || ramp.length !== 6) return [r, g, b];
    const lum = (r * 30 + g * 59 + b * 11) / 25500;
    return [
      Math.max(0, Math.min(255, (Number(ramp[0]) + lum * Number(ramp[1])) | 0)),
      Math.max(0, Math.min(255, (Number(ramp[2]) + lum * Number(ramp[3])) | 0)),
      Math.max(0, Math.min(255, (Number(ramp[4]) + lum * Number(ramp[5])) | 0)),
    ];
  }

  function applyCssRamp(col, ramp) {
    if (!ramp || ramp.length !== 6 || typeof col !== 'string') return col;
    if (col[0] === '#' && col.length === 7) {
      const [ar, ag, ab] = mapRgbWithRamp(parseInt(col.slice(1, 3), 16) || 0, parseInt(col.slice(3, 5), 16) || 0, parseInt(col.slice(5, 7), 16) || 0, ramp);
      return 'rgb(' + ar + ',' + ag + ',' + ab + ')';
    }
    if (col[0] === '#' && col.length === 4) {
      const [ar, ag, ab] = mapRgbWithRamp((parseInt(col[1], 16) || 0) * 17, (parseInt(col[2], 16) || 0) * 17, (parseInt(col[3], 16) || 0) * 17, ramp);
      return 'rgb(' + ar + ',' + ag + ',' + ab + ')';
    }
    const m = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)$/i.exec(col);
    if (m) {
      const [ar, ag, ab] = mapRgbWithRamp(Number(m[1]) || 0, Number(m[2]) || 0, Number(m[3]) || 0, ramp);
      return m[4] !== undefined ? ('rgba(' + ar + ',' + ag + ',' + ab + ',' + m[4] + ')') : ('rgb(' + ar + ',' + ag + ',' + ab + ')');
    }
    return col;
  }

  function parseCssColorRgba(col, ramp) {
    let r = 255, g = 255, b = 255, a = 255;
    const s = String(col || '#fff').trim();
    if (s[0] === '#' && s.length === 7) {
      r = parseInt(s.slice(1, 3), 16) || 0;
      g = parseInt(s.slice(3, 5), 16) || 0;
      b = parseInt(s.slice(5, 7), 16) || 0;
    } else if (s[0] === '#' && s.length === 4) {
      r = (parseInt(s[1], 16) || 0) * 17;
      g = (parseInt(s[2], 16) || 0) * 17;
      b = (parseInt(s[3], 16) || 0) * 17;
    } else {
      const m = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)$/i.exec(s);
      if (m) {
        r = Math.max(0, Math.min(255, Number(m[1]) | 0));
        g = Math.max(0, Math.min(255, Number(m[2]) | 0));
        b = Math.max(0, Math.min(255, Number(m[3]) | 0));
        if (m[4] !== undefined) a = Math.max(0, Math.min(255, Math.round(Number(m[4]) * 255)));
      }
    }
    if (ramp && ramp.length === 6) {
      [r, g, b] = mapRgbWithRamp(r, g, b, ramp);
    }
    return [r, g, b, a];
  }

  function draw2dCommands(ctx, w, h, cmds, ramp) {
    if (!Array.isArray(cmds) || cmds.length === 0) return;
    const lim = Math.min(cmds.length, 2048);
    ctx.save();
    ctx.textBaseline = 'top';
    for (let i = 0; i < lim; i++) {
      const it = cmds[i];
      if (!Array.isArray(it) || it.length < 2) continue;
      const op = it[0];
      if (op === 'clear') {
        ctx.fillStyle = applyCssRamp(String(it[1] || '#000'), ramp);
        ctx.fillRect(0, 0, w, h);
      } else if (op === 'rect' && it.length >= 6) {
        const x = Number(it[1]) || 0, y = Number(it[2]) || 0, rw = Number(it[3]) || 0, rh = Number(it[4]) || 0;
        const col = applyCssRamp(String(it[5] || '#fff'), ramp);
        if (it.length >= 7 ? Boolean(it[6]) : true) { ctx.fillStyle = col; ctx.fillRect(x, y, rw, rh); }
        else { ctx.strokeStyle = col; ctx.lineWidth = 1; ctx.strokeRect(x + 0.5, y + 0.5, Math.max(0, rw - 1), Math.max(0, rh - 1)); }
      } else if (op === 'line' && it.length >= 6) {
        ctx.strokeStyle = applyCssRamp(String(it[5] || '#fff'), ramp); ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(Number(it[1]) + 0.5, Number(it[2]) + 0.5); ctx.lineTo(Number(it[3]) + 0.5, Number(it[4]) + 0.5); ctx.stroke();
      } else if (op === 'circle' && it.length >= 5) {
        const col = applyCssRamp(String(it[4] || '#fff'), ramp);
        const rad = Math.max(0, Math.min(2048, Number(it[3]) || 0));
        ctx.beginPath(); ctx.arc(Number(it[1]) || 0, Number(it[2]) || 0, rad, 0, Math.PI * 2);
        if (it.length >= 6 ? Boolean(it[5]) : true) { ctx.fillStyle = col; ctx.fill(); } else { ctx.strokeStyle = col; ctx.stroke(); }
      } else if (op === 'pixel' && it.length >= 4) {
        ctx.fillStyle = applyCssRamp(String(it[3] || '#fff'), ramp);
        ctx.fillRect(Number(it[1]) | 0, Number(it[2]) | 0, 1, 1);
      } else if (op === 'text' && it.length >= 4) {
        const sc = Math.max(1, Math.min(16, Number(it[5]) || 1)), fnt = String(it[6] || '8x8');
        const px = (fnt === '5x7' ? 10 : (fnt === '8x16' ? 14 : 11)) * sc;
        ctx.font = 'bold ' + px + 'px ui-monospace, SFMono-Regular, Menlo, monospace';
        ctx.fillStyle = applyCssRamp(String(it[4] || '#fff'), ramp);
        ctx.fillText(String(it[3] || '').slice(0, 256), Number(it[1]) || 0, Number(it[2]) || 0);
      }
    }
    ctx.restore();
  }

  // Compact 3x5 bitmap font (ASCII 32..95, 15 bits/glyph, row-major MSB->LSB) for headless software fallback
  const SW_FONT_3X5 = [
    0x0000,0x2492,0x5500,0x5F5F,0x3E7B,0x494A,0x252B,0x2400,0x1491,0x4494,0x05FA,0x04E4,0x0002,0x00E0,0x0002,0x1248,
    0x7B6F,0x2692,0x73E7,0x739F,0x5BC9,0x79CF,0x79EF,0x7248,0x7BEF,0x7BC9,0x0404,0x0402,0x1489,0x038E,0x4891,0x73A2,
    0x7B5F,0x2BFA,0x6BEB,0x7927,0x6B6E,0x79E7,0x79E4,0x79AF,0x5BFA,0x7497,0x325E,0x5BCA,0x4927,0x5F6D,0x7B6D,0x7B6F,
    0x6BE4,0x7B7B,0x6BEA,0x79CF,0x7492,0x5B6F,0x5B6A,0x5B7D,0x5ACA,0x5AA2,0x72A7,0x3493,0x4889,0x6496,0x2A00,0x0007,
  ];

  function draw2dSoftware(emb, cmds, ramp) {
    if (!Array.isArray(cmds) || cmds.length === 0) return;
    const w = Math.max(1, emb.w | 0);
    const h = Math.max(1, emb.h | 0);
    const byteLen = w * h * 4;
    if (!emb.rgba || emb.rgba.byteLength !== byteLen || emb.bufW !== w || emb.bufH !== h) {
      const nextBytes = new Uint8ClampedArray(byteLen);
      const next32 = new Uint32Array(nextBytes.buffer);
      if (emb.hadBlitSinceDraw && emb.rgba32 && emb.bufW > 0 && emb.bufH > 0) {
        const ow = emb.bufW, oh = emb.bufH, src32 = emb.rgba32;
        for (let py = 0; py < h; py++) {
          const sy = Math.min(oh - 1, ((py * oh) / h) | 0);
          const sRow = sy * ow, dRow = py * w;
          for (let px = 0; px < w; px++) {
            const sx = Math.min(ow - 1, ((px * ow) / w) | 0);
            next32[dRow + px] = src32[sRow + sx];
          }
        }
      }
      emb.rgba = nextBytes;
      emb.rgba32 = next32;
      emb.bufW = w;
      emb.bufH = h;
    }
    emb.hadBlitSinceDraw = false;
    const buf32 = emb.rgba32;
    const plot = (x, y, r, g, b, a, u32) => {
      if (x < 0 || x >= w || y < 0 || y >= h || a <= 0) return;
      const idx = y * w + x;
      if (a >= 255) {
        buf32[idx] = u32;
      } else {
        const dst = buf32[idx];
        const inv = 255 - a;
        const nr = (((dst & 255) * inv + r * a) >> 8) & 255;
        const ng = ((((dst >>> 8) & 255) * inv + g * a) >> 8) & 255;
        const nb = ((((dst >>> 16) & 255) * inv + b * a) >> 8) & 255;
        buf32[idx] = ((0xFF000000 | (nb << 16) | (ng << 8) | nr) >>> 0);
      }
    };
    const fillRectSw = (rx, ry, rw, rh, r, g, b, a, u32) => {
      const x0 = Math.max(0, rx | 0);
      const y0 = Math.max(0, ry | 0);
      const x1 = Math.min(w, (rx + rw) | 0);
      const y1 = Math.min(h, (ry + rh) | 0);
      if (x0 >= x1 || y0 >= y1 || a <= 0) return;
      if (a >= 255) {
        for (let py = y0; py < y1; py++) buf32.fill(u32, py * w + x0, py * w + x1);
      } else {
        for (let py = y0; py < y1; py++) {
          for (let px = x0; px < x1; px++) plot(px, py, r, g, b, a, u32);
        }
      }
    };
    const lim = Math.min(cmds.length, 2048);
    for (let i = 0; i < lim; i++) {
      const it = cmds[i];
      if (!Array.isArray(it) || it.length < 2) continue;
      const op = it[0];
      if (op === 'clear') {
        const [r, g, b] = parseCssColorRgba(it[1] || '#000', ramp);
        const u32 = ((0xFF000000 | (b << 16) | (g << 8) | r) >>> 0);
        buf32.fill(u32);
      } else if (op === 'rect' && it.length >= 6) {
        const x = Number(it[1]) | 0, y = Number(it[2]) | 0, rw = Number(it[3]) | 0, rh = Number(it[4]) | 0;
        const [r, g, b, a] = parseCssColorRgba(it[5] || '#fff', ramp);
        const u32 = ((0xFF000000 | (b << 16) | (g << 8) | r) >>> 0);
        const filled = it.length >= 7 ? Boolean(it[6]) : true;
        if (filled) {
          fillRectSw(x, y, rw, rh, r, g, b, a, u32);
        } else if (rw > 0 && rh > 0) {
          fillRectSw(x, y, rw, 1, r, g, b, a, u32);
          fillRectSw(x, y + rh - 1, rw, 1, r, g, b, a, u32);
          fillRectSw(x, y, 1, rh, r, g, b, a, u32);
          fillRectSw(x + rw - 1, y, 1, rh, r, g, b, a, u32);
        }
      } else if (op === 'pixel' && it.length >= 4) {
        const [r, g, b, a] = parseCssColorRgba(it[3] || '#fff', ramp);
        const u32 = ((0xFF000000 | (b << 16) | (g << 8) | r) >>> 0);
        plot(Number(it[1]) | 0, Number(it[2]) | 0, r, g, b, a, u32);
      } else if (op === 'line' && it.length >= 6) {
        let x0 = Number(it[1]) | 0, y0 = Number(it[2]) | 0;
        const x1 = Number(it[3]) | 0, y1 = Number(it[4]) | 0;
        const [r, g, b, a] = parseCssColorRgba(it[5] || '#fff', ramp);
        const u32 = ((0xFF000000 | (b << 16) | (g << 8) | r) >>> 0);
        const dx = Math.abs(x1 - x0), sx = x0 < x1 ? 1 : -1;
        const dy = -Math.abs(y1 - y0), sy = y0 < y1 ? 1 : -1;
        let err = dx + dy;
        for (let step = 0; step < 4096; step++) {
          plot(x0, y0, r, g, b, a, u32);
          if (x0 === x1 && y0 === y1) break;
          const e2 = err << 1;
          if (e2 >= dy) { err += dy; x0 += sx; }
          if (e2 <= dx) { err += dx; y0 += sy; }
        }
      } else if (op === 'circle' && it.length >= 5) {
        const cx = Number(it[1]) | 0, cy = Number(it[2]) | 0;
        const rad = Math.max(0, Math.min(2048, Number(it[3]) | 0));
        const [r, g, b, a] = parseCssColorRgba(it[4] || '#fff', ramp);
        const u32 = ((0xFF000000 | (b << 16) | (g << 8) | r) >>> 0);
        const filled = it.length >= 6 ? Boolean(it[5]) : true;
        if (filled) {
          const r2 = rad * rad;
          const y0 = Math.max(0, cy - rad), y1 = Math.min(h - 1, cy + rad);
          for (let py = y0; py <= y1; py++) {
            const dy = py - cy;
            const span = Math.floor(Math.sqrt(Math.max(0, r2 - dy * dy)));
            fillRectSw(cx - span, py, span * 2 + 1, 1, r, g, b, a, u32);
          }
        } else {
          let x = rad, y = 0, err = 1 - x;
          while (x >= y) {
            plot(cx + x, cy + y, r, g, b, a, u32); plot(cx + y, cy + x, r, g, b, a, u32);
            plot(cx - y, cy + x, r, g, b, a, u32); plot(cx - x, cy + y, r, g, b, a, u32);
            plot(cx - x, cy - y, r, g, b, a, u32); plot(cx - y, cy - x, r, g, b, a, u32);
            plot(cx + y, cy - x, r, g, b, a, u32); plot(cx + x, cy - y, r, g, b, a, u32);
            y++;
            if (err < 0) err += 2 * y + 1;
            else { x--; err += 2 * (y - x + 1); }
          }
        }
      } else if (op === 'text' && it.length >= 4) {
        const tx = Number(it[1]) | 0, ty = Number(it[2]) | 0;
        const str = String(it[3] || '').slice(0, 256);
        const [r, g, b, a] = parseCssColorRgba(it[4] || '#fff', ramp);
        const u32 = ((0xFF000000 | (b << 16) | (g << 8) | r) >>> 0);
        const sc = Math.max(1, Math.min(16, Number(it[5]) || 1));
        const stepX = 4 * sc;
        let cx = tx;
        for (let k = 0; k < str.length; k++) {
          let code = str.charCodeAt(k);
          if (code >= 97 && code <= 122) code -= 32;
          if (code >= 32 && code <= 95) {
            const bits = SW_FONT_3X5[code - 32];
            for (let gy = 0; gy < 5; gy++) {
              for (let gx = 0; gx < 3; gx++) {
                if ((bits >>> (14 - (gy * 3 + gx))) & 1) {
                  fillRectSw(cx + gx * sc, ty + gy * sc, sc, sc, r, g, b, a, u32);
                }
              }
            }
          }
          cx += stepX;
        }
      }
    }
    emb.hasFrame = true;
    emb.ramped = Boolean(ramp);
    emb.dirty2d = false;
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
    let vmDispatchSym = '__host_dispatch';
    let vmCallSeq = 0;
    let vmVirgin = false;
    let freeBlitBuf = null;
    let castCasStore = new Map();
    let machineStore = new Map();
    let machineStoreBytes = 0;
    const MAX_STORE_KEYS = 256;
    const MAX_STORE_VAL_BYTES = 4095;
    const MAX_STORE_TOTAL_BYTES = 65536;
    let viewport = { w: 1280, h: 800 };
    let wasmInstances = new Map();

    function replaceMachineStore(rawObj) {
      machineStore = new Map();
      machineStoreBytes = 0;
      if (!rawObj || typeof rawObj !== 'object') return;
      for (const [k, v] of Object.entries(rawObj)) {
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

    function callHarness(op, argForms) {
      vmVirgin = false;
      vmCallSeq += 1;
      const mac = sha256Str(vmSecret + ':' + vmCallSeq + ':' + op);
      return runJson(`(${vmDispatchSym} ${JSON.stringify(mac)} ${vmCallSeq} ${JSON.stringify(op)} ${argForms})`);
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
    let surfaceDims = new Map();
    let embedSurfaces = new Map();
    let embedBySlot = new Array(8).fill(null);
    let pendingHostBadges = [];
    let lastHostBadges = [];
    let everHadEmbed = false;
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

    const PORTAL_FALLBACK_U32 = 0xFF161210;
    const HOST_RAIL_H = 14;
    const HOST_RAIL_BG_U32 = 0xFF17191C;   // #1c1917 warm espresso-charcoal
    const HOST_RAIL_LINE_U32 = 0xFF30353B; // #3b3530 warm 1px bottom hairline

    function embedChildHeight(ch) {
      return ch > 18 ? (ch - HOST_RAIL_H) : ch;
    }

    function pushSurfaceEvent(sid, ev) {
      let q = surfaceEvents.get(sid);
      if (!q) {
        q = [];
        surfaceEvents.set(sid, q);
      }
      if (q.length < 64) q.push(ev);
    }

    function flushEmbed2d(emb) {
      if (!emb || !emb.dirty2d) return;
      emb.dirty2d = false;
      if (!emb.offCtx || !emb.offCanvas || typeof emb.offCtx.getImageData !== 'function') return;
      const w = emb.offCanvas.width | 0;
      const h = emb.offCanvas.height | 0;
      if (w <= 0 || h <= 0) return;
      try {
        const img = emb.offCtx.getImageData(0, 0, w, h);
        const bytes = w * h * 4;
        if (!emb.rgba || emb.rgba.byteLength !== bytes) {
          emb.rgba = new Uint8ClampedArray(bytes);
          emb.rgba32 = new Uint32Array(emb.rgba.buffer);
        }
        emb.rgba.set(img.data.subarray(0, bytes));
        emb.bufW = w;
        emb.bufH = h;
        emb.hasFrame = true;
        emb.ramped = Boolean(emb.ramp);
      } catch (_) {}
    }

    function renderEmbed2d(emb, cmds) {
      if (!emb || !Array.isArray(cmds) || cmds.length === 0) return;
      if (typeof OffscreenCanvas !== 'undefined') {
        if (!emb.offCanvas) {
          emb.offCanvas = new OffscreenCanvas(emb.w, emb.h);
          emb.offCtx = emb.offCanvas.getContext('2d', { willReadFrequently: true });
        } else if (emb.offCanvas.width !== emb.w || emb.offCanvas.height !== emb.h) {
          emb.offCanvas.width = emb.w;
          emb.offCanvas.height = emb.h;
          if (!emb.offCtx) emb.offCtx = emb.offCanvas.getContext('2d', { willReadFrequently: true });
        }
        if (emb.offCtx) {
          if (emb.hadBlitSinceDraw && emb.rgba && emb.bufW > 0 && emb.bufH > 0) {
            emb.hadBlitSinceDraw = false;
            try {
              const mkImg = () => {
                if (typeof ImageData !== 'undefined') {
                  return new ImageData(emb.rgba, emb.bufW, emb.bufH);
                }
                if (typeof emb.offCtx.createImageData === 'function') {
                  const id = emb.offCtx.createImageData(emb.bufW, emb.bufH);
                  id.data.set(emb.rgba.subarray(0, id.data.length));
                  return id;
                }
                return { width: emb.bufW, height: emb.bufH, data: emb.rgba };
              };
              if (emb.bufW === emb.w && emb.bufH === emb.h) {
                if (typeof emb.offCtx.putImageData === 'function') emb.offCtx.putImageData(mkImg(), 0, 0);
              } else if (typeof emb.offCtx.drawImage === 'function') {
                if (!emb.tmpCanvas || emb.tmpCanvas.width !== emb.bufW || emb.tmpCanvas.height !== emb.bufH) {
                  emb.tmpCanvas = new OffscreenCanvas(emb.bufW, emb.bufH);
                  emb.tmpCtx = emb.tmpCanvas.getContext('2d', { willReadFrequently: true });
                }
                if (emb.tmpCtx && typeof emb.tmpCtx.putImageData === 'function') {
                  emb.tmpCtx.putImageData(mkImg(), 0, 0);
                  emb.offCtx.imageSmoothingEnabled = false;
                  emb.offCtx.drawImage(emb.tmpCanvas, 0, 0, emb.w, emb.h);
                }
              }
            } catch (_) {}
          }
          draw2dCommands(emb.offCtx, emb.w, emb.h, cmds, emb.ramp);
          emb.dirty2d = true;
          emb.ramped = Boolean(emb.ramp);
          return;
        }
      }
      draw2dSoftware(emb, cmds, emb.ramp);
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

      const embTarget = embedSurfaces.get(sid);
      if (embTarget) {
        if (!embTarget.rgba || embTarget.rgba.byteLength !== byteLen) {
          embTarget.rgba = new Uint8ClampedArray(byteLen);
          embTarget.rgba32 = new Uint32Array(embTarget.rgba.buffer);
        }
        if (ramp) applyLuminanceRamp(srcView, byteLen, ramp, embTarget.rgba);
        else embTarget.rgba.set(srcView);
        embTarget.bufW = w;
        embTarget.bufH = h;
        embTarget.hasFrame = true;
        embTarget.ramped = Boolean(ramp);
        embTarget.dirty2d = false;
        embTarget.hadBlitSinceDraw = true;
        return;
      }

      if (sid === 's0' && (embedSurfaces.size > 0 || everHadEmbed)) {
        for (const emb of embedSurfaces.values()) {
          if (emb.dirty2d) flushEmbed2d(emb);
        }
        const { dst: outBytes, prevIdx } = takeBlitDst('s0', byteLen);
        if (ramp) applyLuminanceRamp(srcView, byteLen, ramp, outBytes);
        else outBytes.set(srcView);
        const totalPx = w * h;
        const out32 = new Uint32Array(outBytes.buffer, outBytes.byteOffset, totalPx);
        const src32 = (ptr & 3) === 0 ? new Uint32Array(memBuf, ptr, totalPx) : null;
        pendingHostBadges = [];

        const hasRamp = Boolean(ramp);
        const rr0 = hasRamp ? Number(ramp[0]) : 0;
        const rr1 = hasRamp ? Number(ramp[1]) : 0;
        const rg0 = hasRamp ? Number(ramp[2]) : 0;
        const rg1 = hasRamp ? Number(ramp[3]) : 0;
        const rb0 = hasRamp ? Number(ramp[4]) : 0;
        const rb1 = hasRamp ? Number(ramp[5]) : 0;

        const railBgU32 = hasRamp
          ? (() => {
              const [nr, ng, nb] = mapRgbWithRamp(0x1c, 0x19, 0x17, ramp);
              return ((0xFF000000 | (nb << 16) | (ng << 8) | nr) >>> 0);
            })()
          : HOST_RAIL_BG_U32;
        const railLineU32 = hasRamp
          ? (() => {
              const [nr, ng, nb] = mapRgbWithRamp(0x3b, 0x35, 0x30, ramp);
              return ((0xFF000000 | (nb << 16) | (ng << 8) | nr) >>> 0);
            })()
          : HOST_RAIL_LINE_U32;

        for (let s = 1; s <= 7; s++) {
          const emb = embedBySlot[s];
          if (!emb || !emb.visible || emb.cw <= 0 || emb.ch <= 0) continue;
          const ecx = emb.cx | 0;
          const ecy = emb.cy | 0;
          const ecw = emb.cw | 0;
          const ech = emb.ch | 0;
          const x0 = Math.max(0, ecx);
          const y0 = Math.max(0, ecy);
          const x1 = Math.min(w, ecx + ecw);
          const y1 = Math.min(h, ecy + ech);
          if (x0 >= x1 || y0 >= y1) continue;

          const hasRail = ech > 18;
          const railH = hasRail ? HOST_RAIL_H : 0;
          const childY0 = ecy + railH;
          const childH = Math.max(1, ech - railH);

          const hasChildPx = Boolean(emb.hasFrame && emb.rgba32 && emb.bufW > 0 && emb.bufH > 0);
          const needRampChild = hasRamp && !emb.ramped;
          const childBufW = emb.bufW;
          const childBufH = emb.bufH;
          const child32 = emb.rgba32;

          let xMap = null;
          if (hasChildPx) {
            const spanW = x1 - x0;
            xMap = new Int32Array(spanW);
            for (let i = 0; i < spanW; i++) {
              let sx = ((((x0 + i) - ecx) * childBufW) / ecw) | 0;
              if (sx < 0) sx = 0;
              else if (sx >= childBufW) sx = childBufW - 1;
              xMap[i] = sx;
            }
          }

          let visPx = 0;
          let visMinX = w, visMinY = h, visMaxX = -1, visMaxY = -1;

          for (let py = y0; py < y1; py++) {
            const rowOff = py * w;
            if (hasRail && py < childY0) {
              const railPx = (py === childY0 - 1) ? railLineU32 : railBgU32;
              for (let px = x0; px < x1; px++) {
                const idx = rowOff + px;
                const tag = src32 ? (src32[idx] >>> 24) : srcView[(idx << 2) + 3];
                if (tag !== s) continue;
                visPx++;
                if (px < visMinX) visMinX = px;
                if (px > visMaxX) visMaxX = px;
                if (py < visMinY) visMinY = py;
                if (py > visMaxY) visMaxY = py;
                out32[idx] = railPx;
              }
              continue;
            }
            let childRowOff = 0;
            if (hasChildPx) {
              let sy = (((py - childY0) * childBufH) / childH) | 0;
              if (sy < 0) sy = 0;
              else if (sy >= childBufH) sy = childBufH - 1;
              childRowOff = sy * childBufW;
            }
            for (let px = x0; px < x1; px++) {
              const idx = rowOff + px;
              const tag = src32 ? (src32[idx] >>> 24) : srcView[(idx << 2) + 3];
              if (tag !== s) continue;
              visPx++;
              if (px < visMinX) visMinX = px;
              if (px > visMaxX) visMaxX = px;
              if (py < visMinY) visMinY = py;
              if (py > visMaxY) visMaxY = py;
              if (hasChildPx) {
                let cpx = (child32[childRowOff + xMap[px - x0]] | 0xFF000000) >>> 0;
                if (needRampChild) {
                  const cr = cpx & 255;
                  const cg = (cpx >>> 8) & 255;
                  const cb = (cpx >>> 16) & 255;
                  const lum = (cr * 30 + cg * 59 + cb * 11) / 25500;
                  const nr = Math.max(0, Math.min(255, (rr0 + lum * rr1) | 0));
                  const ng = Math.max(0, Math.min(255, (rg0 + lum * rg1) | 0));
                  const nb = Math.max(0, Math.min(255, (rb0 + lum * rb1) | 0));
                  cpx = ((0xFF000000 | (nb << 16) | (ng << 8) | nr) >>> 0);
                }
                out32[idx] = cpx;
              } else {
                out32[idx] = PORTAL_FALLBACK_U32;
              }
            }
          }

          if (visPx > 0 && emb.badge && (emb.badgeLocked || emb.hasFrame)) {
            const rawLbl = String(emb.badge).slice(0, 48);
            const maxBw = Math.max(36, ecw - 8);
            const bw = Math.min(Math.max(36, rawLbl.length * 6 + 10), maxBw);
            const label = rawLbl.slice(0, Math.max(4, Math.floor((bw - 10) / 6)));
            const isPriv = /\b(net|proc|store)\b/.test(rawLbl);
            const fgBase = isPriv ? '#e8a830' : '#ece5d8';
            const bdBase = isPriv ? '#b88220' : '#4a433d';
            const fgCol = hasRamp ? applyCssRamp(fgBase, ramp) : fgBase;
            const bdCol = hasRamp ? applyCssRamp(bdBase, ramp) : bdBase;
            // Full-area ownership coverage (eliminates 9-point probe bypass via 1-px parent dot poking)
            const rectOwnRatio = (bx, by, rw, rh) => {
              const rx0 = Math.max(0, bx | 0);
              const ry0 = Math.max(0, by | 0);
              const rx1 = Math.min(w, (bx + rw) | 0);
              const ry1 = Math.min(h, (by + rh) | 0);
              if (rx0 >= rx1 || ry0 >= ry1) return 0;
              let own = 0;
              for (let py = ry0; py < ry1; py++) {
                const row = py * w;
                for (let px = rx0; px < rx1; px++) {
                  const tidx = row + px;
                  const t = src32 ? (src32[tidx] >>> 24) : srcView[(tidx << 2) + 3];
                  if (t === s) own++;
                }
              }
              return own / (rw * rh);
            };
            const railBh = 13;
            const trX = Math.max(0, Math.min(w - bw, ecx + ecw - bw - 4));
            const tlX = Math.max(0, Math.min(w - bw, ecx + 4));
            const railY = Math.max(0, Math.min(h - railBh, ecy));
            const railBgCss = hasRamp ? applyCssRamp('#1c1917', ramp) : '#1c1917';
            const rTr = hasRail ? rectOwnRatio(trX, railY, bw, railBh) : 0;
            const rTl = hasRail ? rectOwnRatio(tlX, railY, bw, railBh) : 0;
            if (hasRail && rTr >= 0.5) {
              pendingHostBadges.push(
                ['rect', trX, railY, bw, railBh, railBgCss, true],
                ['text', trX + 5, railY + 2, label, fgCol, 1, '5x7'],
              );
            } else if (hasRail && rTl >= 0.5) {
              pendingHostBadges.push(
                ['rect', tlX, railY, bw, railBh, railBgCss, true],
                ['text', tlX + 5, railY + 2, label, fgCol, 1, '5x7'],
              );
            } else {
              const fbBh = 14;
              const bgCol = hasRamp ? applyCssRamp('rgba(28,25,23,0.90)', ramp) : 'rgba(28,25,23,0.90)';
              let bx = -1, by = -1;
              if (!hasRail && rectOwnRatio(trX, ecy + 2, bw, fbBh) >= 0.5) {
                bx = trX; by = ecy + 2;
              } else if (!hasRail && rectOwnRatio(tlX, ecy + 2, bw, fbBh) >= 0.5) {
                bx = tlX; by = ecy + 2;
              } else if ((visMaxX - visMinX + 1) >= bw + 6 && (visMaxY - visMinY + 1) >= fbBh + 6) {
                const fbX = Math.max(0, Math.min(w - bw, visMinX + 4));
                const fbY = Math.max(0, Math.min(h - fbBh, visMinY + 4));
                if (rectOwnRatio(fbX, fbY, bw, fbBh) >= 0.5) {
                  bx = fbX; by = fbY;
                }
              }
              if (bx >= 0 && by >= 0) {
                pendingHostBadges.push(
                  ['rect', bx, by, bw, fbBh, bgCol, true],
                  ['rect', bx, by, bw, fbBh, bdCol, false],
                  ['text', bx + 5, by + 2, label, fgCol, 1, '5x7'],
                );
              } else if (hasRail && (rTr > 0 || rTl > 0)) {
                const rx = (rTr >= rTl) ? trX : tlX;
                pendingHostBadges.push(
                  ['rect', rx, railY, bw, railBh, railBgCss, true],
                  ['text', rx + 5, railY + 2, label, fgCol, 1, '5x7'],
                );
              } else {
                const fx = Math.max(0, Math.min(w - bw, visMinX + 4));
                const fy = Math.max(0, Math.min(h - fbBh, visMinY + 4));
                pendingHostBadges.push(
                  ['rect', fx, fy, bw, fbBh, bgCol, true],
                  ['rect', fx, fy, bw, fbBh, bdCol, false],
                  ['text', fx + 5, fy + 2, label, fgCol, 1, '5x7'],
                );
              }
            }
          }
        }

        if (!hasRamp) {
          for (let i = 0; i < totalPx; i++) {
            const a = out32[i] >>> 24;
            if (a >= 1 && a <= 7) out32[i] = PORTAL_FALLBACK_U32;
          }
        }

        lastHostBadges = pendingHostBadges.slice();

        const frame = { sid: 's0', w, h, buf: outBytes.buffer };
        if (prevIdx >= 0) outFrames[prevIdx] = frame;
        else outFrames.push(frame);
        rootBlittedThisStep = true;
        return;
      }

      const { dst, prevIdx } = takeBlitDst(sid, byteLen);
      if (ramp) applyLuminanceRamp(srcView, byteLen, ramp, dst);
      else dst.set(srcView);
      const frame = { sid, w, h, buf: dst.buffer };
      if (prevIdx >= 0) outFrames[prevIdx] = frame;
      else outFrames.push(frame);
      if (sid === 's0') {
        lastHostBadges = [];
        rootBlittedThisStep = true;
      }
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
      if (wasmInstances.size >= 32) {
        throw new Error('E_FUEL: max live WASM instances (32) reached');
      }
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
          const w = Math.max(1, Math.min(2048, Number(args[1]) || 640));
          const h = Math.max(1, Math.min(1600, Number(args[2]) || 400));
          const title = String(args[3] || sid);
          const badge = String(args[4] || '[surface]');
          const embed = Boolean(args[5]);
          let slot = args.length >= 7 ? (Number(args[6]) | 0) : 0;
          surfaceRamps.delete(sid);
          surfaceEvents.set(sid, []);
          surfaceDims.set(sid, { w, h });
          if (embed && sid !== 's0') {
            if (slot === 0) {
              for (let s = 1; s <= 7; s++) {
                if (!embedBySlot[s]) { slot = s; break; }
              }
            }
            if (slot < 1 || slot > 7 || embedBySlot[slot] !== null || embedSurfaces.has(sid)) {
              throw new Error('E_FUEL: invalid or duplicate embedded portal slot ' + slot);
            }
            const childH = embedChildHeight(h);
            surfaceDims.set(sid, { w, h: childH });
            const emb = {
              sid,
              slot,
              w,
              h: childH,
              cx: 0,
              cy: 0,
              cw: w,
              ch: h,
              visible: false,
              title,
              badge,
              badgeLocked: false,
              ramp: null,
              rgba: null,
              rgba32: null,
              bufW: 0,
              bufH: 0,
              hasFrame: false,
              ramped: false,
              dirty2d: false,
              hadBlitSinceDraw: false,
              offCanvas: null,
              offCtx: null,
            };
            embedSurfaces.set(sid, emb);
            embedBySlot[slot] = emb;
            everHadEmbed = true;
            return true;
          }
          pushOp({ kind: 'surface_open', sid, w, h, title, badge });
          return true;
        }
        if (cmd === 'place' && args.length >= 5) {
          const sid = String(args[0]);
          const cx = Number(args[1]) | 0;
          const cy = Number(args[2]) | 0;
          const cw = Math.max(0, Math.min(2048, Number(args[3]) | 0));
          const ch = Math.max(0, Math.min(1600, Number(args[4]) | 0));
          const visible = args.length >= 6 ? Boolean(args[5]) : true;
          const emb = embedSurfaces.get(sid);
          if (emb) {
            emb.cx = cx;
            emb.cy = cy;
            emb.cw = cw;
            emb.ch = ch;
            if (cw > 0 && ch > 0) {
              const childH = embedChildHeight(ch);
              emb.w = cw;
              emb.h = childH;
              surfaceDims.set(sid, { w: cw, h: childH });
            }
            emb.visible = visible;
          } else if (cw > 0 && ch > 0) {
            surfaceDims.set(sid, { w: cw, h: ch });
          }
          return true;
        }
        if (cmd === 'title' && args.length >= 2) {
          const sid = String(args[0]);
          const title = String(args[1]);
          const emb = embedSurfaces.get(sid);
          if (emb) {
            emb.title = title;
            pushSurfaceEvent(sid, { type: 'title', title });
            return true;
          }
          pushOp({ kind: 'surface_title', sid, title });
          return true;
        }
        if (cmd === 'badge' && args.length >= 2) {
          const sid = String(args[0]);
          const badge = String(args[1]);
          const emb = embedSurfaces.get(sid);
          if (emb) {
            if (!emb.badgeLocked) {
              emb.badge = badge;
              emb.badgeLocked = true;
            }
            return true;
          }
          pushOp({ kind: 'surface_badge', sid, badge });
          return true;
        }
        if (cmd === 'filter' && args.length >= 2) {
          const sid = String(args[0]);
          const ramp = (Array.isArray(args[1]) && args[1].length === 6) ? args[1].map(Number) : null;
          if (ramp) surfaceRamps.set(sid, ramp);
          else surfaceRamps.delete(sid);
          const emb = embedSurfaces.get(sid);
          if (emb) {
            emb.ramp = ramp;
            return true;
          }
          pushOp({ kind: 'surface_filter', sid, ramp });
          return true;
        }
        if (cmd === 'draw' && args.length >= 2) {
          const sid = String(args[0]);
          if (Array.isArray(args[1]) && args[1].length > 0) {
            const emb = embedSurfaces.get(sid);
            if (emb) {
              renderEmbed2d(emb, args[1]);
              return true;
            }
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
          const sid = String(args[0] || '');
          if (sid !== 's0') return false;
          const txt = String(args[1] || '').replace(/[\r\n\x00-\x1f\x7f]/g, '').slice(0, 256);
          if (txt) pushOp({ kind: 'surface_copy', sid, text: txt });
          return true;
        }
        if (cmd === 'viewport') {
          const sid = (args.length >= 1 && args[0]) ? String(args[0]) : 's0';
          if (sid !== 's0') {
            const dim = surfaceDims.get(sid);
            return dim ? [dim.w, dim.h] : [640, 400];
          }
          return [viewport.w, viewport.h];
        }
        if (cmd === 'boot' && args.length >= 2) {
          const sid = String(args[0] || 's0');
          const ref = String(args[1] || '').replace(/[\r\n\x00-\x1f\x7f]/g, '').trim().slice(0, 256);
          if (ref) {
            if (sid !== 's0') pushSurfaceEvent(sid, { type: 'boot', ref });
            else pushOp({ kind: 'surface_boot', sid, ref });
          }
          return true;
        }
        if (cmd === 'boot_src' && args.length >= 2) {
          const sid = String(args[0] || 's0');
          const source = String(args[1] || '').slice(0, 65536);
          const rawName = String(args[2] || '').replace(/[\r\n\x00-\x1f\x7f/\\]/g, '').replace(/\.\./g, '').trim().slice(0, 63);
          const name = rawName || 'sketch.spell';
          if (source.startsWith('#!')) {
            if (sid !== 's0') pushSurfaceEvent(sid, { type: 'boot_src', source, name });
            else pushOp({ kind: 'surface_boot_src', sid, source, name });
          }
          return true;
        }
        if (cmd === 'back') {
          const sid = String(args[0] || 's0');
          if (sid !== 's0') pushSurfaceEvent(sid, { type: 'back' });
          else pushOp({ kind: 'surface_back', sid });
          return true;
        }
        if (cmd === 'present') {
          if (args.length >= 1) {
            const emb = embedSurfaces.get(String(args[0]));
            if (emb && emb.dirty2d) flushEmbed2d(emb);
          }
          return true;
        }
        if (cmd === 'poll' && args.length >= 1) {
          const q = surfaceEvents.get(String(args[0]));
          return q ? q.splice(0, q.length) : [];
        }
        if (cmd === 'close' && args.length >= 1) {
          const sid = String(args[0]);
          surfaceRamps.delete(sid);
          surfaceEvents.delete(sid);
          surfaceDims.delete(sid);
          const emb = embedSurfaces.get(sid);
          if (emb) {
            if (emb.slot >= 1 && emb.slot <= 7 && embedBySlot[emb.slot] === emb) {
              embedBySlot[emb.slot] = null;
            }
            embedSurfaces.delete(sid);
            return true;
          }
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
        if (cmd === 'topic_leave') {
          const topic = args.length >= 1 ? String(args[0] || '') : '';
          if (topic) {
            roomInboxes.delete(topic);
            emitAsync({ type: 'chan_leave', topic });
          }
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
          if (!k || k === '__id_pub' || k.indexOf('\x00') >= 0 || v.indexOf('\x00') >= 0) return false;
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
          if (k === '__id_pub') return false;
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
          if (src instanceof Uint8Array) mem.set(src, ptr);
          else for (let i = 0; i < src.length; i++) mem[ptr + i] = src[i] & 255;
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
      surfaceDims = new Map();
      embedSurfaces = new Map();
      embedBySlot = new Array(8).fill(null);
      pendingHostBadges = [];
      lastHostBadges = [];
      everHadEmbed = false;
      roomInboxes = new Map();
      lastWasmMeta = null;
      const vfs = buildVfsMap(castExtras);

      if (!forceJs && wasmBytesCache && root.ShimuWasm) {
        const wvm = await root.ShimuWasm.createVM({
          wasmBytes: wasmBytesCache,
          vfs,
          allow: ['core', 'fs-read', 'gui', 'audio', 'crypto-hash'],
          ports: hostPorts,
          maxMemoryMB: 128,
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
      vmDispatchSym = 'h' + sha256Str('sym:' + vmSecret).slice(0, 23);
      const sealedHarness = String(payload.harness)
        .replace('(def __host_dispatch nil)', `(def __host_dispatch nil)\n(def ${vmDispatchSym} nil)`)
        .replace(
          '(set! __host_dispatch _dispatch)',
          `(set! ${vmDispatchSym} _dispatch)\n        (set! __host_dispatch (fn (& _) (_error "E_NO_PIN: host dispatch sealed")))`,
        );
      if (sealedHarness === String(payload.harness) || !sealedHarness.includes(`(set! ${vmDispatchSym} _dispatch)`)) {
        throw new Error('E_SEAL: harness dispatch seal failed');
      }
      runJson(sealedHarness);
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
      if (pendingHostBadges.length > 0) {
        outOps.push({ kind: 'surface_draw', sid: 's0', cmds: pendingHostBadges });
        pendingHostBadges = [];
      } else if (lastHostBadges.length > 0 && outOps.some((o) => o.kind === 'surface_draw' && o.sid === 's0')) {
        outOps.push({ kind: 'surface_draw', sid: 's0', cmds: lastHostBadges.slice() });
      }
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
      pendingHostBadges = [];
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
          replaceMachineStore(msg.store);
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
          replaceMachineStore(msg.store);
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
          surfaceDims = new Map();
          embedSurfaces = new Map();
          embedBySlot = new Array(8).fill(null);
          pendingHostBadges = [];
          lastHostBadges = [];
          everHadEmbed = false;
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
        const mods = (Number(msg.mods) | 0) & 15;
        callHarness('key', `${encodeShimuStr(msg.key || '')} ${encodeShimuStr(msg.action || 'down')} ${encodeShimuStr(msg.text || '')} ${mods}`);
        return { ok: true, ...drainOutput() };
      }

      if (msg.cmd === 'paste') {
        const raw = String(msg.text ?? '').replace(/\r\n?/g, '\n').slice(0, 4096);
        if (raw.length > 0 && runJson && !vmVirgin) {
          callHarness('paste', encodeShimuStr(raw));
        }
        return { ok: true, ...drainOutput() };
      }

      if (msg.cmd === 'sync_store') {
        if (msg.store && typeof msg.store === 'object') {
          replaceMachineStore(msg.store);
        }
        if (runJson && !vmVirgin) {
          try { callHarness('sync_store', ''); } catch (_) {}
        }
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
