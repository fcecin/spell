/* ============================================================================
 * host/runtime_src.js — Shared Main-Thread Browser Host for `web/` and `magic/`
 *
 * Invariants:
 *   - Role: manages off-main-thread Blob Web Worker lifecycle, hard wall-clock
 *     watchdog (`worker.terminate()`), JS-enforced `net` SSRF/origin allowlist,
 *     streaming 512 KiB URL codec, multi-surface tiles, topic BroadcastChannels,
 *     and fixed-timestep 60 Hz accumulator.
 *   - Isolation: fails closed outside `file://` if Worker init fails; preserves
 *     queued `boot` RPCs across non-init watchdogs with `init` unshifted first.
 *   - Dependency: requires `host/sha256.js` (`root.__SPELL_SHA256__`) loaded first.
 * ============================================================================ */
(function (root) {
  'use strict';

  const { sha256U8, sha256Str } = root.__SPELL_SHA256__;
  const enc = new TextEncoder();
  const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

  // Safe 5-character HTML escaping for text and attribute sinks.
  function escHtml(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // ---- Deflate-Raw + Base64URL Codec with Streaming Zip-Bomb Cap (512 KiB) ----
  const MAX_DECOMPRESS_BYTES = 512 * 1024;

  function u8ToB64Url(u8) {
    let bin = '';
    for (let i = 0; i < u8.length; i += 8192) bin += String.fromCharCode(...u8.subarray(i, i + 8192));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64ToU8(s) {
    let b = String(s).replace(/-/g, '+').replace(/_/g, '/');
    while (b.length % 4) b += '=';
    const bin = atob(b);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function readStreamCapped(readable, maxBytes) {
    const reader = readable.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch (_) {}
          throw new Error('E_FUEL: payload exceeds ' + maxBytes + ' byte limit');
        }
        chunks.push(value);
      }
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { out.set(c, off); off += c.byteLength; }
    return out;
  }

  async function inflateRawCapped(u8, maxBytes = MAX_DECOMPRESS_BYTES) {
    const ds = new DecompressionStream('deflate-raw');
    const writer = ds.writable.getWriter();
    const writePromise = writer.write(u8).then(() => writer.close()).catch(() => {});
    const out = await readStreamCapped(ds.readable, maxBytes);
    await writePromise;
    return out;
  }

  async function compressSpell(text) {
    const raw = enc.encode(String(text));
    if (typeof CompressionStream !== 'undefined') {
      try {
        const cs = new CompressionStream('deflate-raw');
        const w = cs.writable.getWriter();
        w.write(raw); w.close();
        const buf = new Uint8Array(await new Response(cs.readable).arrayBuffer());
        return 'z.' + u8ToB64Url(buf);
      } catch (_) {}
    }
    return 'u.' + u8ToB64Url(raw);
  }

  async function decompressSpell(tok, maxBytes = MAX_DECOMPRESS_BYTES) {
    const s = String(tok || '');
    if (s.length > maxBytes * 2) throw new Error('E_FUEL: encoded URL payload too large');
    if (s.startsWith('u.')) {
      const u8 = b64ToU8(s.slice(2));
      if (u8.byteLength > maxBytes) throw new Error('E_FUEL: decoded payload exceeds cap');
      return dec.decode(u8);
    }
    const payload = s.startsWith('z.') ? s.slice(2) : s;
    const u8 = await inflateRawCapped(b64ToU8(payload), maxBytes);
    return dec.decode(u8);
  }

  // ---- JS Host-Enforced Origin Allowlist & SSRF Blocker ----
  const DEFAULT_NET_ORIGINS = [
    'https://raw.githubusercontent.com',
    'https://fcecin.github.io',
    'https://ces.pubcom.org',
  ];

  function isPrivateOrBlockedHost(hostname) {
    const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
    if (!h) return true;
    if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local')) return true;
    if (h.includes(':')) return true; // Block all raw IPv6 literals (::1, fe80::, fc00::, ::ffff:...)
    // Block pure integer / hex / octal IP notations (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
    if (/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(h)) return true;
    const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);
    if (m) {
      const [a, b] = [Number(m[1]), Number(m[2])];
      if (a === 0 || a === 10 || a === 127) return true;
      if (a === 169 && b === 254) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
      if (a === 192 && b === 168) return true;
      if (a === 100 && b >= 64 && b <= 127) return true;
    }
    return false;
  }

  const SAFE_REL_URL_RE = /^[A-Za-z0-9][A-Za-z0-9._/?&=%-]{0,510}$/;
  const BLOB_REL_RE = /^blob\/[0-9a-f]{64}$/;
  const CAS_ROOT_RE = /^\/c\/[0-9a-f]{64}$/;
  const KEY_HEAD_ROOT_RE = /^\/k\/[0-9a-f]{64}\/[A-Za-z0-9._-]{1,64}$/;
  const MAX_INFLIGHT_NET = 4;
  const MAX_NET_RESP_BYTES = 262144;

  function isSafeRelativeNetUrl(urlStr) {
    if (typeof urlStr !== 'string') return false;
    if (!SAFE_REL_URL_RE.test(urlStr)) return false;
    if (urlStr.includes('..') || urlStr.includes('//')) return false;
    const qIdx = urlStr.indexOf('?');
    const pathPart = (qIdx >= 0 ? urlStr.slice(0, qIdx) : urlStr).toLowerCase();
    if (pathPart.includes('%2e') || pathPart.includes('%2f') || pathPart.includes('%5c')) return false;
    return true;
  }

  function isAllowedCasOrKeyHead(resolved, rawStr = '') {
    const raw = String(rawStr || '');
    const rawLo = raw.toLowerCase();
    if (resolved.search || resolved.hash || raw.includes('?') || raw.includes('#') || raw.includes('\\')) return false;
    if (rawLo.includes('..') || rawLo.includes('%2e') || rawLo.includes('%2f') || rawLo.includes('%5c')) return false;
    const p = resolved.pathname;
    if (CAS_ROOT_RE.test(p)) return true;
    if (KEY_HEAD_ROOT_RE.test(p) && !p.includes('..') && !p.endsWith('/.')) return true;
    return false;
  }

  function deriveServiceBase(baseUrl, explicitBase) {
    if (typeof explicitBase === 'string') {
      const trimmed = explicitBase.trim().replace(/\/+$/, '');
      if (!trimmed || trimmed === '/') return '';
      return trimmed.startsWith('/') ? trimmed : ('/' + trimmed);
    }
    let p = String(baseUrl.pathname || '/');
    if (p === '/' || p === '') return '';
    if (p.endsWith('/')) {
      p = p.replace(/\/+$/, '');
      return p === '/' ? '' : p;
    }
    const lastSlash = p.lastIndexOf('/');
    const lastSeg = lastSlash >= 0 ? p.slice(lastSlash + 1) : p;
    if (lastSeg.includes('.')) {
      return lastSlash > 0 ? p.slice(0, lastSlash) : '';
    }
    return p;
  }

  function isAllowedSameOriginRoute(resolved, method, serviceBase, rawStr = '') {
    if (method === 'GET' || method === 'HEAD') {
      if (isAllowedCasOrKeyHead(resolved, rawStr)) return true;
    }
    const pfx = serviceBase + '/';
    if (!resolved.pathname.startsWith(pfx)) return false;
    const rel = resolved.pathname.slice(pfx.length);
    if (method === 'GET' || method === 'HEAD') {
      if (rel === 'sea' || rel === 'atlas' || rel === 'peers') return true;
      if (BLOB_REL_RE.test(rel) && !resolved.search && !String(rawStr || '').includes('?')) return true;
      return false;
    }
    if (method === 'POST') {
      return rel === 'publish' && !resolved.search && !String(rawStr || '').includes('?');
    }
    return false;
  }

  function isAllowedNetUrl(urlStr, opts = {}) {
    const raw = String(urlStr ?? '');
    if (/[\x00-\x1f\x7f]/.test(raw)) return false;
    let u;
    try { u = new URL(raw); } catch { return false; }
    if (u.username || u.password || u.protocol !== 'https:' || isPrivateOrBlockedHost(u.hostname)) return false;
    const qIdx = raw.indexOf('?');
    const rawPath = (qIdx >= 0 ? raw.slice(0, qIdx) : raw).toLowerCase();
    if (rawPath.includes('/..') || rawPath.includes('../') || rawPath.includes('%2e%2e')) return false;
    if (opts.allowAnyHttps) return true;
    const allow = opts.allowOrigins || DEFAULT_NET_ORIGINS;
    return allow.includes(u.origin);
  }

  function resolveNetRequestUrl(urlStr, method = 'GET', opts = {}) {
    const raw = String(urlStr ?? '');
    if (/[\x00-\x1f\x7f]/.test(raw)) return null;
    const meth = String(method || 'GET').toUpperCase();
    if (meth !== 'GET' && meth !== 'HEAD' && meth !== 'POST') return null;

    const baseHref = opts.baseHref !== undefined
      ? opts.baseHref
      : (typeof location !== 'undefined' && location && typeof location.href === 'string' ? location.href : null);

    let base = null;
    let serviceBase = '';
    if (baseHref) {
      try {
        const parsed = new URL(baseHref);
        if ((parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.origin && parsed.origin !== 'null') {
          base = parsed;
          serviceBase = deriveServiceBase(parsed, opts.serviceBase);
        }
      } catch {}
    }

    if (raw.startsWith('/') && !raw.startsWith('//')) {
      if (!base) return null;
      const rawLo = raw.toLowerCase();
      if (raw.includes('?') || raw.includes('#') || raw.includes('\\') || raw.slice(1).includes('//') ||
          rawLo.includes('..') || rawLo.includes('%2e') || rawLo.includes('%2f') || rawLo.includes('%5c')) {
        return null;
      }
      let resolved;
      try {
        resolved = new URL(raw, base.origin);
      } catch {
        return null;
      }
      if (resolved.origin !== base.origin || resolved.protocol !== base.protocol) return null;
      if (resolved.username || resolved.password) return null;
      if (!isAllowedSameOriginRoute(resolved, meth, serviceBase, raw)) return null;
      return { url: resolved.href, sameOrigin: true };
    }

    if (isSafeRelativeNetUrl(raw)) {
      if (!base) return null;
      let resolved;
      try {
        resolved = new URL(raw, base.origin + serviceBase + '/');
      } catch {
        return null;
      }
      if (resolved.origin !== base.origin || resolved.protocol !== base.protocol) return null;
      if (resolved.username || resolved.password) return null;
      if (!isAllowedSameOriginRoute(resolved, meth, serviceBase, raw)) return null;
      return { url: resolved.href, sameOrigin: true };
    }

    // Absolute URL: reject traversal segments unconditionally
    const qIdx = raw.indexOf('?');
    const rawPath = (qIdx >= 0 ? raw.slice(0, qIdx) : raw).toLowerCase();
    if (rawPath.includes('..') || rawPath.includes('%2e') || rawPath.includes('\\')) return null;

    let resolved;
    try { resolved = new URL(raw); } catch { return null; }
    if (resolved.username || resolved.password) return null;

    // Same-origin absolute URLs are strictly confined to the active service's allowed routes!
    if (base && resolved.origin === base.origin) {
      if (resolved.protocol !== base.protocol) return null;
      if (!isAllowedSameOriginRoute(resolved, meth, serviceBase, raw)) return null;
      return { url: resolved.href, sameOrigin: true };
    }

    // External allowlisted origins: GET/HEAD ONLY (never cross-origin POST!)
    if (meth !== 'GET' && meth !== 'HEAD') return null;
    if (!isAllowedNetUrl(raw, opts)) return null;
    return { url: resolved.href, sameOrigin: false };
  }

  async function fetchCappedBytes(url, init = {}, maxBytes = 1048576, timeoutMs = 10000) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(new Error('E_NET_TIMEOUT')), timeoutMs);
    try {
      // Never blindly follow cross-origin/loopback redirects past the SSRF allowlist,
      // and NEVER transmit ambient same-origin cookies/auth from untrusted guest spells!
      const resp = await fetch(url, Object.assign({}, init, {
        credentials: 'omit',
        redirect: 'error',
        signal: ctrl.signal,
      }));
      const cl = Number(resp.headers.get('content-length') || 0);
      if (cl > maxBytes) throw new Error('E_FUEL: HTTP body exceeds ' + maxBytes + ' byte limit');
      const u8 = resp.body
        ? await readStreamCapped(resp.body, maxBytes)
        : new Uint8Array(await resp.arrayBuffer());
      if (u8.byteLength > maxBytes) throw new Error('E_FUEL: HTTP body exceeds ' + maxBytes + ' byte limit');
      return { status: resp.status, ok: resp.ok, bytes: u8 };
    } finally {
      clearTimeout(timer);
    }
  }

  // ---- Shared Studio-Grade Multi-Waveform WebAudio Synth ----
  const WAVE_TYPES = ['square', 'sine', 'triangle', 'sawtooth'];
  const MAX_ACTIVE_VOICES = 16;

  function createAudio() {
    let audioCtx = null;
    let noiseBuf = null;
    let enabled = true;
    let activeVoiceEnds = [];
    return {
      isEnabled: () => enabled,
      setEnabled(v) { enabled = Boolean(v); return enabled; },
      play(freq, ms, wave, vol) {
        if (!enabled) return;
        try {
          if (!audioCtx) audioCtx = new (window.AudioContext || window.webkitAudioContext)();
          if (audioCtx.state === 'suspended') audioCtx.resume();
          const now = audioCtx.currentTime;
          activeVoiceEnds = activeVoiceEnds.filter((t) => t > now);
          if (activeVoiceEnds.length >= MAX_ACTIVE_VOICES) return;
          const f = Math.max(30, Math.min(8000, Number(freq) || 440));
          const dur = Math.max(0.005, Math.min(1.0, (Number(ms) || 25) / 1000));
          const w = (wave === undefined || wave === null) ? 0 : Math.max(0, Math.min(4, Number(wave) | 0));
          const v = (vol === undefined || vol === null) ? 50 : Math.max(1, Math.min(100, Number(vol) || 50));
          const atk = Math.min(0.003, dur * 0.25);
          const end = now + dur;
          const endTs = end + 0.01;
          activeVoiceEnds.push(endTs);
          let released = false;
          const releaseVoice = () => {
            if (released) return;
            released = true;
            const idx = activeVoiceEnds.indexOf(endTs);
            if (idx >= 0) activeVoiceEnds.splice(idx, 1);
          };
          const peakScale = w === 4 ? 0.16 : ((w === 1 || w === 2) ? 0.14 : 0.09);
          const peak = Math.max(0.0005, (v / 100) * peakScale);

          const gain = audioCtx.createGain();
          if (typeof gain.gain.setValueAtTime === 'function' &&
              typeof gain.gain.linearRampToValueAtTime === 'function' &&
              typeof gain.gain.exponentialRampToValueAtTime === 'function') {
            gain.gain.setValueAtTime(0.0001, now);
            gain.gain.linearRampToValueAtTime(peak, now + atk);
            gain.gain.exponentialRampToValueAtTime(0.0001, Math.max(now + atk + 0.002, end));
          } else {
            gain.gain.value = peak;
          }
          gain.connect(audioCtx.destination);

          if (w === 4 && typeof audioCtx.createBuffer === 'function' && typeof audioCtx.createBufferSource === 'function') {
            const sr = audioCtx.sampleRate || 44100;
            if (!noiseBuf || noiseBuf.sampleRate !== sr) {
              noiseBuf = audioCtx.createBuffer(1, sr, sr);
              const ch = noiseBuf.getChannelData(0);
              for (let i = 0; i < sr; i++) ch[i] = Math.random() * 2 - 1;
            }
            const src = audioCtx.createBufferSource();
            src.buffer = noiseBuf;
            src.loop = true;
            if (typeof audioCtx.createBiquadFilter === 'function') {
              const flt = audioCtx.createBiquadFilter();
              if (f < 250) {
                flt.type = 'lowpass';
                flt.frequency.value = f;
                flt.Q.value = 1.8;
              } else if (f < 2500) {
                flt.type = 'bandpass';
                flt.frequency.value = f;
                flt.Q.value = 1.2;
              } else {
                flt.type = 'highpass';
                flt.frequency.value = Math.min(f, sr * 0.45);
                flt.Q.value = 0.8;
              }
              src.connect(flt);
              flt.connect(gain);
            } else {
              src.connect(gain);
            }
            src.onended = releaseVoice;
            src.start(now, Math.random() * 0.5);
            src.stop(end + 0.005);
          } else {
            const osc = audioCtx.createOscillator();
            osc.type = WAVE_TYPES[w] || 'square';
            if (typeof osc.frequency.setValueAtTime === 'function') osc.frequency.setValueAtTime(f, now);
            else osc.frequency.value = f;
            osc.connect(gain);
            osc.onended = releaseVoice;
            osc.start(now);
            osc.stop(end + 0.005);
          }
        } catch (_) {}
      },
    };
  }

  function normKey(e) {
    const m = {
      ' ': 'space', Enter: 'enter', Escape: 'escape', Backspace: 'backspace',
      Tab: 'tab', ArrowLeft: 'left', ArrowRight: 'right', ArrowUp: 'up', ArrowDown: 'down',
      Home: 'home', F1: 'f1', F2: 'f2', F3: 'f3', F4: 'f4', F12: 'f12',
    };
    return m[e.key] || String(e.key || '').toLowerCase();
  }

  function canvasPoint(canvas, e) {
    const r = canvas.getBoundingClientRect();
    return [
      Math.floor((e.clientX - r.left) * canvas.width / r.width),
      Math.floor((e.clientY - r.top) * canvas.height / r.height),
    ];
  }

  function mouseButton(e) {
    return e.button === 0 ? 1 : (e.button === 1 ? 2 : 3);
  }

  function keyText(e) {
    return (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) ? e.key : '';
  }

  function keyMods(e) {
    if (!e) return 0;
    return (e.shiftKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.altKey ? 4 : 0) | (e.metaKey ? 8 : 0);
  }

  function extractShebangRef(src) {
    if (!src || !src.startsWith('#!')) return null;
    const nl = src.indexOf('\n');
    const line = (nl < 0 ? src.slice(2) : src.slice(2, nl)).replace(/\r$/, '').trim();
    if (!line) return null;
    return line.split(/[ \t]+/)[0];
  }

  function ghRefToUrl(ref) {
    if (!ref.startsWith('gh:')) return null;
    const parts = ref.slice(3).split('/');
    if (parts.length < 3) return null;
    const owner = parts[0];
    const repoAt = parts[1];
    const rest = parts.slice(2).join('/');
    const at = repoAt.indexOf('@');
    const repo = at < 0 ? repoAt : repoAt.slice(0, at);
    const branch = at < 0 ? 'main' : repoAt.slice(at + 1);
    return 'https://raw.githubusercontent.com/' + owner + '/' + repo + '/' + branch + '/' + rest;
  }

  function applyCssRamp(col, ramp) {
    if (!ramp || ramp.length !== 6 || typeof col !== 'string') return col;
    const [r0, r1, g0, g1, b0, b1] = ramp.map(Number);
    const mapRgb = (r, g, b) => {
      const lum = (r * 30 + g * 59 + b * 11) / 25500;
      return [
        Math.max(0, Math.min(255, (r0 + lum * r1) | 0)),
        Math.max(0, Math.min(255, (g0 + lum * g1) | 0)),
        Math.max(0, Math.min(255, (b0 + lum * b1) | 0)),
      ];
    };
    if (col[0] === '#' && col.length === 7) {
      const [ar, ag, ab] = mapRgb(parseInt(col.slice(1,3),16), parseInt(col.slice(3,5),16), parseInt(col.slice(5,7),16));
      return 'rgb(' + ar + ',' + ag + ',' + ab + ')';
    }
    if (col[0] === '#' && col.length === 4) {
      const [ar, ag, ab] = mapRgb(parseInt(col[1],16)*17, parseInt(col[2],16)*17, parseInt(col[3],16)*17);
      return 'rgb(' + ar + ',' + ag + ',' + ab + ')';
    }
    const m = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([0-9.]+))?\s*\)$/i.exec(col);
    if (m) {
      const [ar, ag, ab] = mapRgb(Number(m[1]) || 0, Number(m[2]) || 0, Number(m[3]) || 0);
      return m[4] !== undefined ? ('rgba(' + ar + ',' + ag + ',' + ab + ',' + m[4] + ')') : ('rgb(' + ar + ',' + ag + ',' + ab + ')');
    }
    return col;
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
        const x = Number(it[1])||0, y = Number(it[2])||0, rw = Number(it[3])||0, rh = Number(it[4])||0;
        const col = applyCssRamp(String(it[5]||'#fff'), ramp);
        if (it.length >= 7 ? Boolean(it[6]) : true) { ctx.fillStyle = col; ctx.fillRect(x, y, rw, rh); }
        else { ctx.strokeStyle = col; ctx.lineWidth = 1; ctx.strokeRect(x+0.5, y+0.5, Math.max(0,rw-1), Math.max(0,rh-1)); }
      } else if (op === 'line' && it.length >= 6) {
        ctx.strokeStyle = applyCssRamp(String(it[5]||'#fff'), ramp); ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(Number(it[1])+0.5, Number(it[2])+0.5); ctx.lineTo(Number(it[3])+0.5, Number(it[4])+0.5); ctx.stroke();
      } else if (op === 'circle' && it.length >= 5) {
        const col = applyCssRamp(String(it[4]||'#fff'), ramp);
        const rad = Math.max(0, Math.min(2048, Number(it[3]) || 0));
        ctx.beginPath(); ctx.arc(Number(it[1])||0, Number(it[2])||0, rad, 0, Math.PI*2);
        if (it.length >= 6 ? Boolean(it[5]) : true) { ctx.fillStyle = col; ctx.fill(); } else { ctx.strokeStyle = col; ctx.stroke(); }
      } else if (op === 'pixel' && it.length >= 4) {
        ctx.fillStyle = applyCssRamp(String(it[3]||'#fff'), ramp);
        ctx.fillRect(Number(it[1])|0, Number(it[2])|0, 1, 1);
      } else if (op === 'text' && it.length >= 4) {
        const sc = Math.max(1, Math.min(16, Number(it[5]) || 1)), fnt = String(it[6] || '8x8');
        const px = (fnt === '5x7' ? 10 : (fnt === '8x16' ? 14 : 11)) * sc;
        ctx.font = 'bold ' + px + 'px ui-monospace, SFMono-Regular, Menlo, monospace';
        ctx.fillStyle = applyCssRamp(String(it[4]||'#fff'), ramp);
        ctx.fillText(String(it[3] || '').slice(0, 256), Number(it[1]) || 0, Number(it[2]) || 0);
      }
    }
    ctx.restore();
  }

  function filterSafeHeaders(rawHdrs) {
    if (!rawHdrs || typeof rawHdrs !== 'object') return undefined;
    const forbidden = new Set(['host', 'origin', 'cookie', 'referer', 'connection', 'content-length']);
    const out = {};
    let n = 0;
    for (const [k, v] of Object.entries(rawHdrs)) {
      const lk = String(k).trim().toLowerCase();
      if (!lk || forbidden.has(lk) || lk.startsWith('sec-') || lk.startsWith('proxy-')) continue;
      out[k] = String(v);
      n++;
      if (n >= 16) break;
    }
    return n > 0 ? out : undefined;
  }

  // ---- Main-Thread Worker Host with Hard `worker.terminate()` Watchdog ----
  async function createHost(opts) {
    const payload = opts.payload;
    const wasmDeflateB64 = opts.wasmDeflateB64 || '';
    const forceJs = Boolean(opts.forceJs);
    const allowLayerOverride = Boolean(opts.allowLayerOverride);
    const canvas = opts.canvas;
    const rootCtx = canvas.getContext('2d', { alpha: false });
    const crtFrameEl = opts.crtFrameEl;
    const cloudStageEl = opts.cloudStageEl;
    const channelTopic = opts.channelTopic || 'spell-chan-v1';
    const roomWsUrl = opts.roomWsUrl || null;
    const onRoomMessage = opts.onRoomMessage || null;
    const onRoomStatus = opts.onRoomStatus || null;
    let defaultChanTopic = '';
    const joinedTopics = new Set();
    const explicitTopics = new Set();
    const MAX_JOINED_TOPICS = 4;
    const allowOrigins = opts.allowOrigins || DEFAULT_NET_ORIGINS;
    const serviceBaseOpt = opts.serviceBase;
    const netPostGestureMs = opts.netPostGestureMs !== undefined ? Number(opts.netPostGestureMs) : 5000;
    const netPostCooldownMs = opts.netPostCooldownMs !== undefined ? Number(opts.netPostCooldownMs) : 3000;
    const requirePostGesture = opts.requirePostGesture !== undefined ? Boolean(opts.requirePostGesture) : true;
    const bootCooldownMs = opts.bootCooldownMs !== undefined ? Number(opts.bootCooldownMs) : 1000;
    const bootTimeoutMs = opts.bootTimeoutMs || 3500;
    const stepTimeoutMs = opts.stepTimeoutMs || 450;
    const allowInProcessFallback = opts.allowInProcessFallback !== undefined
      ? Boolean(opts.allowInProcessFallback)
      : (typeof location !== 'undefined' && location.protocol === 'file:');
    const audio = opts.audio || createAudio();
    const onCasPut = opts.onCasPut || null;
    const storeMirror = Object.assign({}, opts.initialStore || {});
    const onStorePut = (k, v) => {
      storeMirror[k] = v;
      if (opts.onStorePut) opts.onStorePut(k, v);
    };
    const onStoreDel = (k) => {
      delete storeMirror[k];
      if (opts.onStoreDel) opts.onStoreDel(k);
    };
    const onBootRef = opts.onBootRef || null;
    const onBootSrc = opts.onBootSrc || null;
    const onBootBack = opts.onBootBack || null;
    const fetchBlob = typeof opts.fetchBlob === 'function' ? opts.fetchBlob : null;
    const getViewport = opts.getViewport || (() => ({
      w: (typeof window !== 'undefined' && window.innerWidth) ? window.innerWidth : 1280,
      h: (typeof window !== 'undefined' && window.innerHeight) ? window.innerHeight : 800,
    }));
    const onWasmMeta = opts.onWasmMeta || null;
    const onDirty = opts.onDirty || (() => {});

    const cloudSurfaces = new Map();
    const topicChans = new Map(); // topic -> BroadcastChannel (fallback when roomWsUrl is unset)
    const MAX_PENDING_BCAST = 256;
    const MAX_WS_OUT_QUEUE = 32;
    let roomWs = null;
    let roomWsOpen = false;
    let roomWsClosed = false;
    let roomWsBackoffMs = 500;
    let roomWsTimer = null;
    const pendingWsOut = [];
    let rootRamp = null;
    let lastAr = '';
    let recycledBuf = null;
    let lastGestureMs = -1e9;
    let lastUngesturedBootMs = -1e9;
    let lastNetPostMs = -1e9;
    let inflightNetCount = 0;
    let pendingSurfEvents = [];
    let pendingBcastMsgs = [];
    let offCanvas = null, offCtx = null;
    let runtime = 'js';
    let isolatedWorker = false;
    let worker = null;
    let workerUrl = null;
    let workerGen = 0;
    let bootSeq = 0;
    let fallbackCore = null;
    let fallbackChain = Promise.resolve();
    let respawnPromise = null;
    let nextReqId = 1;
    let activeRpc = null;
    let rpcQueue = [];
    let bootingInFlight = false;

    function pushBcastMsg(topic, msg) {
      if (pendingBcastMsgs.length >= MAX_PENDING_BCAST) pendingBcastMsgs.shift();
      pendingBcastMsgs.push({ topic: String(topic || ''), msg: String(msg) });
      onDirty();
    }

    function ensureTopicChannel(topic) {
      const t = String(topic || '');
      if (typeof BroadcastChannel === 'undefined') return null;
      if (topicChans.has(t)) return topicChans.get(t);
      if (topicChans.size >= MAX_JOINED_TOPICS) return null;
      try {
        const wireTopic = t || defaultChanTopic;
        const wireName = wireTopic ? (channelTopic + ':' + wireTopic) : channelTopic;
        const ch = new BroadcastChannel(wireName);
        ch.onmessage = (ev) => {
          if (typeof ev.data === 'string') pushBcastMsg(t, ev.data);
        };
        topicChans.set(t, ch);
        return ch;
      } catch (_) {
        return null;
      }
    }

    function clearNonDefaultTopics() {
      for (const tp of Array.from(joinedTopics)) {
        if (tp !== defaultChanTopic) joinedTopics.delete(tp);
      }
      explicitTopics.clear();
    }

    function canTriggerSurfaceBoot() {
      const nowMs = performance.now();
      if ((nowMs - lastGestureMs) < 5000) return true;
      if ((nowMs - lastUngesturedBootMs) >= bootCooldownMs) {
        lastUngesturedBootMs = nowMs;
        return true;
      }
      return false;
    }

    function clearTopicChannels() {
      for (const [k, ch] of Array.from(topicChans.entries())) {
        if (k !== '') {
          try { ch.close(); } catch (_) {}
          topicChans.delete(k);
        }
      }
    }

    function sendRoomJson(obj) {
      if (!roomWsUrl) return false;
      let text;
      try { text = JSON.stringify(obj); } catch (_) { return false; }
      if (text.length > 32768) return false;
      if (roomWs && roomWsOpen && roomWs.readyState === 1) {
        try { roomWs.send(text); return true; } catch (_) { return false; }
      }
      if (pendingWsOut.length >= MAX_WS_OUT_QUEUE) pendingWsOut.shift();
      pendingWsOut.push(text);
      return false;
    }

    function connectRoomWs() {
      if (!roomWsUrl || roomWsClosed || typeof WebSocket === 'undefined') return;
      try {
        const ws = new WebSocket(roomWsUrl);
        roomWs = ws;
        ws.onopen = () => {
          if (roomWs !== ws) return;
          roomWsOpen = true;
          roomWsBackoffMs = 500;
          if (onRoomStatus) onRoomStatus(true);
          for (const tp of joinedTopics) {
            try { ws.send(JSON.stringify({ type: 'chan_join', topic: tp })); } catch (_) {}
          }
          while (pendingWsOut.length > 0 && ws.readyState === 1) {
            try { ws.send(pendingWsOut.shift()); } catch (_) { break; }
          }
        };
        ws.onmessage = (ev) => {
          if (roomWs !== ws || typeof ev.data !== 'string') return;
          let d;
          try { d = JSON.parse(ev.data); } catch (_) { return; }
          if (!d || typeof d !== 'object') return;
          if (d.type === 'chan' && typeof d.msg === 'string') {
            const incomingTopic = String(d.topic || '');
            if (defaultChanTopic && incomingTopic === defaultChanTopic) {
              pushBcastMsg('', d.msg);
              if (explicitTopics.has(incomingTopic)) pushBcastMsg(incomingTopic, d.msg);
            } else {
              pushBcastMsg(incomingTopic, d.msg);
            }
          } else if (onRoomMessage) {
            onRoomMessage(d);
          }
        };
        const onDrop = () => {
          if (roomWs !== ws) return;
          roomWs = null;
          const wasOpen = roomWsOpen;
          roomWsOpen = false;
          if (wasOpen && onRoomStatus) onRoomStatus(false);
          if (!roomWsClosed && !roomWsTimer) {
            const wait = roomWsBackoffMs;
            roomWsBackoffMs = Math.min(5000, roomWsBackoffMs * 2);
            roomWsTimer = setTimeout(() => { roomWsTimer = null; connectRoomWs(); }, wait);
          }
        };
        ws.onclose = onDrop;
        ws.onerror = () => { try { ws.close(); } catch (_) {} };
      } catch (_) {}
    }

    // Use WebSocket room transport when configured; otherwise fall back to same-browser BroadcastChannel
    if (roomWsUrl) {
      connectRoomWs();
    } else {
      ensureTopicChannel('');
    }

    function syncCloudLayout() {
      if (!cloudStageEl || !crtFrameEl) return;
      const tiles = Array.from(cloudSurfaces.values());
      const active = tiles.length > 0;
      cloudStageEl.classList.toggle('active', active);
      crtFrameEl.classList.toggle('hidden-for-cloud', active);
      for (let i = 0; i < tiles.length; i++) {
        tiles[i].el.classList.toggle('span2', tiles.length >= 3 && tiles.length % 2 === 1 && i === tiles.length - 1);
      }
    }

    function clearCloudSurfaces() {
      for (const s of cloudSurfaces.values()) s.el.remove();
      cloudSurfaces.clear();
      clearTopicChannels();
      rootRamp = null;
      pendingSurfEvents = [];
      syncCloudLayout();
    }

    function paintFrame(frame) {
      const surf = frame.sid === 's0' ? null : cloudSurfaces.get(frame.sid);
      const targetCtx = frame.sid === 's0' ? rootCtx : (surf && surf.ctx);
      const targetCanvas = frame.sid === 's0' ? canvas : (surf && surf.canvas);
      if (!targetCtx || !targetCanvas) return;
      if (frame.sid === 's0') {
        const wantW = (frame.w > 640 || frame.h > 400) ? frame.w : 640;
        const wantH = (frame.w > 640 || frame.h > 400) ? frame.h : 400;
        if (targetCanvas.width !== wantW || targetCanvas.height !== wantH) {
          targetCanvas.width = wantW;
          targetCanvas.height = wantH;
        }
        if (crtFrameEl && crtFrameEl.style) {
          const ar = String(wantW / wantH);
          if (ar !== lastAr) {
            lastAr = ar;
            crtFrameEl.style.setProperty('--crt-ar', ar);
          }
        }
      }
      const rgba = new Uint8ClampedArray(frame.buf);
      if (frame.w === targetCanvas.width && frame.h === targetCanvas.height) {
        targetCtx.putImageData(new ImageData(rgba, frame.w, frame.h), 0, 0);
      } else {
        if (!offCanvas || offCanvas.width !== frame.w || offCanvas.height !== frame.h) {
          offCanvas = document.createElement('canvas');
          offCanvas.width = frame.w;
          offCanvas.height = frame.h;
          offCtx = offCanvas.getContext('2d');
        }
        offCtx.putImageData(new ImageData(rgba, frame.w, frame.h), 0, 0);
        targetCtx.imageSmoothingEnabled = false;
        targetCtx.drawImage(offCanvas, 0, 0, targetCanvas.width, targetCanvas.height);
      }
      if (isolatedWorker && frame.sid === 's0' && frame.buf instanceof ArrayBuffer && frame.buf.byteLength > 0) {
        recycledBuf = frame.buf;
      }
    }

    function openCloudTile(op) {
      const tile = document.createElement('div');
      tile.className = 'cloud-tile';
      tile.dataset.sid = op.sid;
      const bar = document.createElement('div');
      bar.className = 'cloud-tile-bar';
      const tSpan = document.createElement('span');
      tSpan.className = 'tile-title';
      tSpan.textContent = op.title;
      const pSpan = document.createElement('span');
      pSpan.className = 'tile-pins';
      pSpan.title = 'Host-Computed Event Horizon Pin Badge';
      pSpan.textContent = op.badge;
      const xBtn = document.createElement('button');
      xBtn.type = 'button';
      xBtn.className = 'tile-close';
      xBtn.title = 'Close sub-window';
      xBtn.textContent = '×';
      xBtn.style.cssText = 'border:0;background:transparent;color:inherit;cursor:pointer;padding:0 4px;font:inherit;opacity:0.7;';
      xBtn.addEventListener('click', () => {
        pendingSurfEvents.push({ sid: op.sid, ev: { type: 'close' } });
        onDirty();
      });
      bar.appendChild(tSpan);
      bar.appendChild(pSpan);
      bar.appendChild(xBtn);
      const cv = document.createElement('canvas');
      cv.width = op.w; cv.height = op.h; cv.tabIndex = 0;
      tile.appendChild(bar); tile.appendChild(cv);
      cloudStageEl.appendChild(tile);
      const rec = { el: tile, canvas: cv, ctx: cv.getContext('2d'), titleEl: tSpan, badgeEl: pSpan, w: op.w, h: op.h, ramp: null };
      const sendTileMouse = (action, e) => {
        const [x, y] = canvasPoint(cv, e);
        pendingSurfEvents.push({
          sid: op.sid,
          ev: { type: 'mouse', action, button: mouseButton(e), x, y },
        });
        onDirty();
      };
      const sendTileKey = (action, e) => {
        const k = normKey(e);
        if (['space','left','right','up','down','tab','backspace'].includes(k)) e.preventDefault();
        pendingSurfEvents.push({
          sid: op.sid,
          ev: { type: 'key', key: k, action, text: keyText(e), mods: keyMods(e) },
        });
        onDirty();
      };
      let lastMoveTs = 0;
      cv.addEventListener('mousedown', (e) => { cv.focus(); sendTileMouse('down', e); });
      cv.addEventListener('mouseup', (e) => sendTileMouse('up', e));
      cv.addEventListener('mousemove', (e) => {
        const now = performance.now();
        if (now - lastMoveTs < 16) return;
        lastMoveTs = now;
        const [x, y] = canvasPoint(cv, e);
        pendingSurfEvents.push({ sid: op.sid, ev: { type: 'mouse', action: 'move', button: 0, x, y } });
        onDirty();
      });
      cv.addEventListener('keydown', (e) => sendTileKey('down', e));
      cv.addEventListener('keyup', (e) => sendTileKey('up', e));
      cloudSurfaces.set(op.sid, rec);
      syncCloudLayout();
    }

    function applyOutput(res, allowCopy = false) {
      if (!res) return;
      const drawOps = [];
      if (Array.isArray(res.ops)) {
        for (const op of res.ops) {
          if (op.kind === 'surface_draw') {
            drawOps.push(op);
          } else if (op.kind === 'surface_open' && cloudStageEl) {
            openCloudTile(op);
          } else if (op.kind === 'surface_title') {
            const s = cloudSurfaces.get(op.sid);
            if (s) s.titleEl.textContent = op.title;
          } else if (op.kind === 'surface_badge') {
            const s = cloudSurfaces.get(op.sid);
            if (s) s.badgeEl.textContent = op.badge;
          } else if (op.kind === 'surface_filter') {
            if (op.sid === 's0') {
              rootRamp = op.ramp;
            } else {
              const s = cloudSurfaces.get(op.sid);
              if (s) s.ramp = op.ramp;
            }
          } else if (op.kind === 'surface_close') {
            const s = cloudSurfaces.get(op.sid);
            if (s) { s.el.remove(); cloudSurfaces.delete(op.sid); syncCloudLayout(); }
          } else if (op.kind === 'surface_copy') {
            if (allowCopy && op.text && (performance.now() - lastGestureMs) < 1500 && typeof navigator !== 'undefined' && navigator.clipboard) {
              lastGestureMs = -1e9;
              navigator.clipboard.writeText(String(op.text)).catch(() => {});
            }
          } else if (op.kind === 'surface_boot' && onBootRef && op.ref) {
            if (canTriggerSurfaceBoot()) {
              setTimeout(() => onBootRef(String(op.ref)), 0);
            }
          } else if (op.kind === 'surface_boot_src' && onBootSrc && op.source) {
            if (canTriggerSurfaceBoot()) {
              setTimeout(() => onBootSrc(String(op.source), String(op.name || 'sketch.spell')), 0);
            }
          } else if (op.kind === 'surface_back' && onBootBack) {
            setTimeout(() => onBootBack(), 0);
          } else if (op.kind === 'store_put' && onStorePut) {
            onStorePut(op.key, op.val);
          } else if (op.kind === 'store_del' && onStoreDel) {
            onStoreDel(op.key);
          } else if (op.kind === 'cas_put' && onCasPut) {
            onCasPut(op.hash, op.text);
          }
        }
      }
      if (Array.isArray(res.frames)) {
        for (const f of res.frames) paintFrame(f);
      }
      for (const op of drawOps) {
        if (op.sid === 's0') draw2dCommands(rootCtx, canvas.width, canvas.height, op.cmds, rootRamp);
        else {
          const s = cloudSurfaces.get(op.sid);
          if (s) draw2dCommands(s.ctx, s.w, s.h, op.cmds, s.ramp);
        }
      }
      if (Array.isArray(res.beeps)) {
        for (const b of res.beeps) {
          if (Array.isArray(b)) audio.play(b[0], b[1], b[2], b[3]);
        }
      }
      if (onWasmMeta && res.wasmMeta) onWasmMeta(res.wasmMeta);
    }

    // Handle async `net_req` & topic-scoped `chan_*` messages from Worker with JS-host enforcement!
    async function handleAsyncEvent(ev, gen) {
      if (!ev || gen !== workerGen) return;
      if (ev.type === 'chan_join') {
        const rawTp = String(ev.topic || '');
        const tp = rawTp || defaultChanTopic;
        if (roomWsUrl) {
          if (tp) {
            if (!joinedTopics.has(tp)) {
              if (joinedTopics.size >= MAX_JOINED_TOPICS) return;
              joinedTopics.add(tp);
            }
            if (rawTp) explicitTopics.add(rawTp);
            sendRoomJson({ type: 'chan_join', topic: tp });
          }
        } else {
          if (ensureTopicChannel(rawTp) && rawTp) explicitTopics.add(rawTp);
        }
        return;
      }
      if (ev.type === 'chan_leave') {
        const rawTp = String(ev.topic || '');
        if (!rawTp) return;
        explicitTopics.delete(rawTp);
        if (roomWsUrl) {
          if (rawTp !== defaultChanTopic) joinedTopics.delete(rawTp);
        } else {
          const ch = topicChans.get(rawTp);
          if (ch) {
            try { ch.close(); } catch (_) {}
            topicChans.delete(rawTp);
          }
        }
        return;
      }
      if (ev.type === 'chan_bcast') {
        const rawTp = String(ev.topic || '');
        const tp = rawTp || defaultChanTopic;
        if (roomWsUrl) {
          if (tp && !joinedTopics.has(tp)) {
            if (joinedTopics.size >= MAX_JOINED_TOPICS) return;
            joinedTopics.add(tp);
          }
          if (rawTp) explicitTopics.add(rawTp);
          sendRoomJson({ type: 'chan', topic: tp, msg: String(ev.msg) });
        } else {
          const ch = ensureTopicChannel(rawTp);
          if (ch) {
            if (rawTp) explicitTopics.add(rawTp);
            try { ch.postMessage(String(ev.msg)); } catch (_) {}
          }
        }
        return;
      }
      if (ev.type === 'net_req') {
        let status = 0, body = '', err = null;
        const method = String(ev.method || 'GET').toUpperCase();
        const rawUrl = String(ev.url || '');
        const blobMatch = (method === 'GET' && fetchBlob) ? /^blob\/([0-9a-f]{64})$/.exec(rawUrl) : null;
        const resolved = resolveNetRequestUrl(rawUrl, method, { allowOrigins, serviceBase: serviceBaseOpt });
        const nowMs = performance.now();
        if (!blobMatch && !resolved) {
          err = 'E_NET_DENIED: JS host blocked disallowed route, cross-origin POST, or private URL ' + ev.url;
        } else if (method === 'POST' && requirePostGesture && (nowMs - lastGestureMs) >= netPostGestureMs) {
          err = 'E_NET_DENIED: POST /publish requires a recent user gesture';
        } else if (method === 'POST' && (nowMs - lastNetPostMs) < netPostCooldownMs) {
          err = 'E_NET_DENIED: POST /publish cooldown active';
        } else if (inflightNetCount >= MAX_INFLIGHT_NET) {
          err = 'E_FUEL: concurrent net_req limit (' + MAX_INFLIGHT_NET + ') exceeded';
        } else {
          if (method === 'POST') lastNetPostMs = nowMs;
          inflightNetCount++;
          try {
            let satisfied = false;
            if (blobMatch) {
              try {
                const got = await fetchBlob(blobMatch[1]);
                if (got !== null && got !== undefined) {
                  const bytes = got instanceof Uint8Array ? got : enc.encode(String(got));
                  if (bytes.byteLength > MAX_NET_RESP_BYTES) {
                    throw new Error('E_FUEL: HTTP body exceeds ' + MAX_NET_RESP_BYTES + ' byte limit');
                  }
                  status = 200;
                  body = got instanceof Uint8Array ? dec.decode(got) : String(got);
                  satisfied = true;
                }
              } catch (be) {
                const bmsg = String(be && be.message || be);
                if (bmsg.includes('E_INTEGRITY') || bmsg.includes('E_FUEL') || !resolved) {
                  throw be;
                }
              }
            }
            if (!satisfied && resolved) {
              const init = { method };
              const hdrs = filterSafeHeaders(ev.hdrs) || {};
              if (method !== 'GET' && method !== 'HEAD') {
                const hasCt = Object.keys(hdrs).some((k) => k.toLowerCase() === 'content-type');
                if (!hasCt) hdrs['Content-Type'] = 'application/json';
                if (ev.body !== undefined && ev.body !== null) init.body = String(ev.body);
              }
              if (Object.keys(hdrs).length > 0) init.headers = hdrs;
              const r = await fetchCappedBytes(resolved.url, init, MAX_NET_RESP_BYTES, 10000);
              status = r.status;
              body = dec.decode(r.bytes);
            } else if (!satisfied) {
              status = 404;
              err = 'E_NOT_FOUND: blob/' + blobMatch[1];
            }
          } catch (e) {
            err = String(e && e.message || e);
          } finally {
            if (gen === workerGen) inflightNetCount = Math.max(0, inflightNetCount - 1);
          }
        }
        // Drop reply if Worker was terminated/respawned while fetch was in flight (fixes M-1!)
        if (gen !== workerGen) return;
        try {
          await callWorker({ cmd: 'deliver_net', epoch: ev.epoch, replyCh: ev.replyCh, rid: ev.rid, url: ev.url, status, body, err }, 2000);
          onDirty();
        } catch (_) {}
      }
    }

    function rejectAllPending(reason, keepQueuedBoots = false) {
      if (activeRpc) {
        clearTimeout(activeRpc.timer);
        const cur = activeRpc;
        activeRpc = null;
        cur.reject(new Error(reason));
      }
      const queued = rpcQueue.splice(0, rpcQueue.length);
      for (const q of queued) {
        if (keepQueuedBoots && q.msg && q.msg.cmd === 'boot') {
          rpcQueue.push(q);
        } else {
          q.reject(new Error(reason));
        }
      }
    }

    function dispatchNextRpc() {
      if (activeRpc || rpcQueue.length === 0 || !worker) return;
      const next = rpcQueue.shift();
      activeRpc = next;
      // Start watchdog timer ONLY when this RPC actually begins executing!
      next.timer = setTimeout(() => {
        if (activeRpc !== next) return;
        activeRpc = null;
        terminateWorker();
        const isInit = next.msg && next.msg.cmd === 'init';
        const errMsg = 'E_FUEL: guest execution exceeded budget (' + next.timeoutMs + ' ms) — worker terminated';
        // Preserve any innocent queued `boot` RPCs across a non-init watchdog respawn!
        rejectAllPending(errMsg, !isInit);
        next.reject(new Error(errMsg));
        if (!isInit) {
          respawnPromise = spawnWorker()
            .then(() => { dispatchNextRpc(); })
            .catch(() => {})
            .finally(() => { respawnPromise = null; });
        }
      }, next.timeoutMs);
      const wire = Object.assign({ id: next.id }, next.msg);
      const xfer = [];
      if (next.msg && next.msg.cmd === 'step' && recycledBuf && recycledBuf.byteLength > 0) {
        wire.recycleBuf = recycledBuf;
        xfer.push(recycledBuf);
        recycledBuf = null;
      }
      if (xfer.length > 0) worker.postMessage(wire, xfer);
      else worker.postMessage(wire);
    }

    function buildWorkerBlobUrl() {
      const engEl = document.getElementById('shimu-engine-src');
      const whEl = document.getElementById('shimu-wasm-host-src');
      const shaEl = document.getElementById('spell-sha256-src');
      const wkEl = document.getElementById('spell-worker-src');
      const parts = [
        engEl ? engEl.textContent : '',
        '\n',
        whEl ? whEl.textContent : '',
        '\n',
        shaEl ? shaEl.textContent : '',
        '\n',
        wkEl ? wkEl.textContent : '',
      ];
      return URL.createObjectURL(new Blob(parts, { type: 'application/javascript' }));
    }

    function terminateWorker() {
      if (worker) {
        try { worker.terminate(); } catch (_) {}
        worker = null;
      }
      if (workerUrl) {
        try { URL.revokeObjectURL(workerUrl); } catch (_) {}
        workerUrl = null;
      }
    }

    function buildInitMsg() {
      return {
        cmd: 'init',
        payload,
        wasmDeflateB64,
        forceJs,
        allowLayerOverride,
        viewport: getViewport(),
        store: Object.assign({}, storeMirror),
      };
    }

    async function initFallbackCore(myGen) {
      terminateWorker();
      isolatedWorker = false;
      if (!root.__SPELL_CREATE_CORE__) {
        const wkEl = document.getElementById('spell-worker-src');
        if (wkEl) {
          const s = document.createElement('script');
          s.textContent = wkEl.textContent;
          document.head.appendChild(s);
        }
      }
      fallbackCore = root.__SPELL_CREATE_CORE__((ev) => handleAsyncEvent(ev, myGen));
      const initRes = await callWorker(buildInitMsg(), 15000);
      runtime = initRes.runtime || 'js';
      return initRes;
    }

    async function spawnWorker() {
      terminateWorker();
      clearCloudSurfaces();
      clearNonDefaultTopics();
      recycledBuf = null;
      inflightNetCount = 0;
      fallbackCore = null;
      isolatedWorker = false;
      const myGen = ++workerGen;
      try {
        if (typeof Worker !== 'undefined' && typeof Blob !== 'undefined') {
          workerUrl = buildWorkerBlobUrl();
          worker = new Worker(workerUrl);
          worker.onmessage = (e) => {
            if (myGen !== workerGen) return;
            const d = e.data;
            if (!d) return;
            if (d.type === 'net_req' || d.type === 'chan_bcast' || d.type === 'chan_join' || d.type === 'chan_leave') {
              handleAsyncEvent(d, myGen);
              return;
            }
            if (!activeRpc || activeRpc.id !== d.id) return;
            const p = activeRpc;
            activeRpc = null;
            clearTimeout(p.timer);
            if (d.ok) p.resolve(d.result);
            else p.reject(new Error(d.error || 'Worker error'));
            dispatchNextRpc();
          };
          worker.onerror = (e) => {
            if (myGen !== workerGen) return;
            rejectAllPending('Worker crash: ' + (e && e.message || 'unknown'));
          };
          isolatedWorker = true;
          // Push `init` to the FRONT of rpcQueue so preserved `boot` RPCs never outrun `init`!
          const initRes = await callWorker(buildInitMsg(), 15000, true);
          runtime = initRes.runtime || 'js';
          return initRes;
        }
      } catch (e) {
        if (myGen !== workerGen) {
          throw new Error('Superseded by new cast');
        }
        terminateWorker();
        isolatedWorker = false;
        // Fail closed outside `file://` so the hard Worker watchdog NEVER vanishes silently!
        if (!allowInProcessFallback) {
          throw new Error('E_WORKER_REQUIRED: isolated Web Worker failed to initialize (' + String(e && e.message || e) + ')');
        }
      }
      return initFallbackCore(myGen);
    }

    function callWorker(msg, timeoutMs, front = false, clearBeforeApply = false) {
      const allowCopy = Boolean(msg && (msg.cmd === 'key' || msg.cmd === 'mouse'));
      if (!isolatedWorker && fallbackCore) {
        const run = fallbackChain.then(() => fallbackCore.handle(msg)).then((res) => {
          if (clearBeforeApply) clearCloudSurfaces();
          applyOutput(res, allowCopy);
          return res;
        });
        fallbackChain = run.catch(() => {});
        return run;
      }
      if (!worker) return Promise.reject(new Error('Worker not initialized'));
      return new Promise((resolve, reject) => {
        const id = nextReqId++;
        const entry = {
          id,
          msg,
          timeoutMs,
          timer: null,
          resolve(res) {
            if (clearBeforeApply) clearCloudSurfaces();
            applyOutput(res, allowCopy);
            resolve(res);
          },
          reject,
        };
        if (front) rpcQueue.unshift(entry);
        else rpcQueue.push(entry);
        dispatchNextRpc();
      });
    }

    const initInfo = await spawnWorker();

    return {
      get runtime() { return runtime; },
      get isolatedWorker() { return isolatedWorker; },
      get workerGen() { return workerGen; },
      get roomConnected() { return roomWsOpen; },
      bootMs: initInfo.bootMs || 0,
      cloudSurfaces,
      audio,
      sendRoomJson,
      async boot(source, name, extraSpells, casObj) {
        lastGestureMs = -1e9;
        clearNonDefaultTopics();
        const myBoot = ++bootSeq;
        // If a previous boot is stuck in-flight, hard-reset the Worker cleanly first!
        if (bootingInFlight && isolatedWorker) {
          rejectAllPending('Superseded by new cast', false);
          await spawnWorker();
          if (myBoot !== bootSeq) throw new Error('Superseded by new cast');
        }
        if (respawnPromise) {
          await respawnPromise;
          if (myBoot !== bootSeq) throw new Error('Superseded by new cast');
        }
        if (!worker && !fallbackCore) {
          await spawnWorker();
          if (myBoot !== bootSeq) throw new Error('Superseded by new cast');
        }
        clearCloudSurfaces();
        bootingInFlight = true;
        try {
          return await callWorker({
            cmd: 'boot',
            source,
            name,
            extraSpells: extraSpells || {},
            cas: casObj || {},
            store: Object.assign({}, storeMirror),
            viewport: getViewport(),
          }, bootTimeoutMs, false, true);
        } finally {
          if (myBoot === bootSeq) bootingInFlight = false;
        }
      },
      step(doTick, mouseMove) {
        const bcastMsgs = pendingBcastMsgs.splice(0, pendingBcastMsgs.length);
        const surfEvents = pendingSurfEvents.splice(0, pendingSurfEvents.length);
        const msg = { cmd: 'step', doTick: Boolean(doTick), bcastMsgs, surfEvents };
        if (Array.isArray(mouseMove) && mouseMove.length >= 2) {
          msg.mouseMove = [Number(mouseMove[0]) | 0, Number(mouseMove[1]) | 0];
        }
        return callWorker(msg, stepTimeoutMs);
      },
      sendKey(key, action, text, mods = 0) {
        if (action === 'down') lastGestureMs = performance.now();
        return callWorker({ cmd: 'key', key, action, text, mods: (Number(mods) | 0) & 15 }, stepTimeoutMs);
      },
      sendPaste(text) {
        lastGestureMs = performance.now();
        return callWorker({ cmd: 'paste', text: String(text ?? '').slice(0, 8192) }, Math.max(stepTimeoutMs, 1500));
      },
      syncStore(kv) {
        const next = {};
        if (kv && typeof kv === 'object') {
          for (const [k, v] of Object.entries(kv)) {
            if (k && v !== undefined && v !== null) next[String(k)] = String(v);
          }
        }
        for (const k of Object.keys(storeMirror)) delete storeMirror[k];
        Object.assign(storeMirror, next);
        return callWorker({ cmd: 'sync_store', store: next }, stepTimeoutMs).then((res) => {
          onDirty();
          return res;
        });
      },
      sendMouse(action, button, x, y) {
        if (action === 'down') lastGestureMs = performance.now();
        return callWorker({ cmd: 'mouse', action, button, x, y }, stepTimeoutMs);
      },
      sendResize(w, h) {
        return callWorker({ cmd: 'resize', w, h }, stepTimeoutMs);
      },
      setDefaultChanTopic(tp) {
        const next = String(tp || '');
        if (next !== defaultChanTopic) {
          if (defaultChanTopic) joinedTopics.delete(defaultChanTopic);
          if (!roomWsUrl) {
            const oldCh = topicChans.get('');
            if (oldCh) { try { oldCh.close(); } catch (_) {} topicChans.delete(''); }
          }
        }
        defaultChanTopic = next;
        if (roomWsUrl && defaultChanTopic) {
          if (!joinedTopics.has(defaultChanTopic) && joinedTopics.size >= MAX_JOINED_TOPICS) {
            for (const k of joinedTopics) {
              if (k !== defaultChanTopic) { joinedTopics.delete(k); break; }
            }
          }
          joinedTopics.add(defaultChanTopic);
          sendRoomJson({ type: 'chan_join', topic: defaultChanTopic });
        } else if (!roomWsUrl) {
          ensureTopicChannel('');
        }
      },
      toggleXray() {
        return callWorker({ cmd: 'toggle_xray' }, bootTimeoutMs);
      },
      injectRoomMsg(msg, topic = '') {
        pushBcastMsg(topic, msg);
      },
      setStoreKey(k, v) {
        onStorePut(String(k), String(v));
      },
      delStoreKey(k) {
        onStoreDel(String(k));
      },
    };
  }

  // ---- Fixed-Timestep 60 Hz Loop (120/144 Hz Monitor Safe, Zero Overlapping Steps!) ----
  function createFixedLoop(opts) {
    const stepMs = 1000 / (opts.fps || 60);
    let lastNow = 0;
    let accum = 0;
    let inFlight = false;
    let frames = 0;
    let dtSum = 0;
    let fpsClock = performance.now();

    function frame(now) {
      if (!lastNow) lastNow = now;
      const elapsed = Math.min(100, Math.max(0, now - lastNow));
      lastNow = now;

      if (!inFlight && opts.isActive()) {
        const wantsTick = opts.hasTickLoop();
        const targetStepMs = opts.getStepMs ? opts.getStepMs() : stepMs;
        if (wantsTick) {
          accum += elapsed;
          if (accum + 1.5 >= targetStepMs) {
            accum = Math.max(0, Math.min(accum - targetStepMs, targetStepMs * 2));
            inFlight = true;
            const t0 = performance.now();
            Promise.resolve(opts.onStep(true))
              .then(() => {
                dtSum += performance.now() - t0;
                frames++;
                if (now - fpsClock >= 1000) {
                  if (opts.onFps) opts.onFps(frames, dtSum / Math.max(1, frames));
                  frames = 0; dtSum = 0; fpsClock = now;
                }
              })
              .catch((e) => { if (opts.onError) opts.onError(e); })
              .finally(() => { inFlight = false; });
          }
        } else if (opts.isDirty()) {
          inFlight = true;
          const t0 = performance.now();
          Promise.resolve(opts.onStep(false))
            .then(() => {
              if (opts.onIdleStep) opts.onIdleStep(performance.now() - t0);
            })
            .catch((e) => { if (opts.onError) opts.onError(e); })
            .finally(() => { inFlight = false; });
        }
      }
      requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  root.SpellHost = {
    escHtml,
    sha256U8,
    sha256Str,
    compressSpell,
    decompressSpell,
    isSafeRelativeNetUrl,
    isAllowedNetUrl,
    resolveNetRequestUrl,
    fetchCappedBytes,
    readStreamCapped,
    createAudio,
    normKey,
    canvasPoint,
    mouseButton,
    keyText,
    keyMods,
    extractShebangRef,
    ghRefToUrl,
    createHost,
    createFixedLoop,
    DEFAULT_NET_ORIGINS,
  };
})(typeof globalThis !== 'undefined' ? globalThis : window);
