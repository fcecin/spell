(async function () {
  'use strict';
  const H = window.SpellHost;
  const PAYLOAD = window.__SPELL_PAYLOAD__; delete window.__SPELL_PAYLOAD__;
  const WASM_DEFLATE_B64 = window.__SPELL_WASM_B64__; delete window.__SPELL_WASM_B64__;
  const REMOTE = window.__SPELL_REMOTE__ || null; delete window.__SPELL_REMOTE__;

  const glassShell = document.getElementById('glass-shell');
  const cloudStage = document.getElementById('cloud-stage');
  const canvas = document.getElementById('crt-canvas');

  const params = new URLSearchParams(location.search);
  const safeMode = params.has('safe');
  const forceJs = params.get('rt') === 'js';
  const isLocalHost = !REMOTE && (location.hostname === '127.0.0.1' || location.hostname === 'localhost') && location.protocol.startsWith('http');

  function parseActiveRoom() {
    const valid = (s) => (/^[a-z0-9-]{1,32}$/.test(String(s || '')) ? String(s) : '');
    if (REMOTE && valid(REMOTE.room)) return REMOTE.room;
    const m = location.pathname.match(/\/r\/([a-z0-9-]{1,32})\/?$/);
    if (m) return m[1];
    if (valid(params.get('room'))) return params.get('room');
    const h = location.hash || '';
    if (h.startsWith('#room=') && valid(h.slice(6))) return h.slice(6);
    return 'commons';
  }
  const activeRoom = parseActiveRoom();
  const roomBase = REMOTE ? String(REMOTE.base || '').replace(/\/$/, '') : '';
  const wsProto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  const roomWsUrl = REMOTE
    ? (wsProto + location.host + roomBase + '/ws?room=' + encodeURIComponent(activeRoom) + (safeMode ? '&safe=1' : ''))
    : (isLocalHost ? ('ws://' + location.host + '/ws?room=' + encodeURIComponent(activeRoom) + (safeMode ? '&safe=1' : '')) : null);

  // Content-addressed file index: files mounted from spell-pack/1 + individual /c/<sha256> fetches
  const coreSpells = Object.freeze(Object.assign({}, PAYLOAD.spells || {}));
  let castOverlay = Object.create(null);
  const casMap = new Map();
  const hashToName = new Map();
  for (const [fn, txt] of Object.entries(coreSpells)) {
    const h = (PAYLOAD.hashes && PAYLOAD.hashes[fn]) || H.sha256Str(txt);
    casMap.set(h, txt);
    hashToName.set(h, fn);
  }

  let dirty = true;
  let paused = false;
  let hasTickLoop = false;
  let pendingMove = null;
  let curWorld = null;
  let lastWasmMeta = null;
  let lastFpsText = '';
  let lastError = '';
  let sseConnected = false;
  let bootedFromHash = false;
  let lastCastKey = '';
  let onRoomMsgRef = null;

  const host = await H.createHost({
    payload: PAYLOAD,
    wasmDeflateB64: WASM_DEFLATE_B64,
    forceJs,
    allowLayerOverride: false,
    canvas,
    crtFrameEl: glassShell,
    cloudStageEl: cloudStage,
    channelTopic: 'spell-magic-chan-v1',
    roomWsUrl,
    onRoomMessage(d) { if (onRoomMsgRef) onRoomMsgRef(d); },
    onCasPut(hash, txt) { casMap.set(hash, txt); },
    onWasmMeta(meta) { lastWasmMeta = meta; },
    onDirty() { dirty = true; },
  });

  function reportErr(msg) {
    lastError = String(msg || '');
    if (lastError) console.warn('[spell]', lastError);
  }

  // ---- Content-Addressed File & Pack Fetcher (Same-Origin Only — Zero Hardcoded Fallback CDNs!) ----
  const ORIGIN_ROOT = location.protocol.startsWith('http') ? location.origin : null;
  const BLOB_BASE = (REMOTE || isLocalHost) ? (location.origin + roomBase + '/blob/') : null;
  const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

  function isCoreSpellName(k) {
    const norm = k.endsWith('.spell') ? k : (k + '.spell');
    return Object.prototype.hasOwnProperty.call(coreSpells, k) ||
           Object.prototype.hasOwnProperty.call(coreSpells, norm);
  }

  // Mount a content-addressed `spell-pack/1` bundle (`/c/<sha256>`, plain or gzipped JSON) into an overlay.
  async function mountPackBytes(bytes, overlayMap) {
    let rawBytes = bytes;
    if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b && typeof DecompressionStream !== 'undefined') {
      rawBytes = new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
    }
    const obj = JSON.parse(dec.decode(rawBytes));
    if (!obj || obj.format !== 'spell-pack/1' || !obj.files || typeof obj.files !== 'object') {
      throw new Error('E_BAD_PACK: expected spell-pack/1');
    }
    const ov = overlayMap || castOverlay;
    for (const [fn, txt] of Object.entries(obj.files)) {
      if (typeof txt !== 'string') continue;
      const fh = H.sha256Str(txt);
      casMap.set(fh, txt);
      if (!hashToName.has(fh)) hashToName.set(fh, fn);
      if (!isCoreSpellName(fn)) ov[fn] = txt;
    }
    return obj;
  }

  async function fetchRef(ref, overlayMap) {
    const ov = overlayMap || castOverlay;
    const clean = String(ref || '').trim();
    if (Object.prototype.hasOwnProperty.call(coreSpells, clean)) return { name: clean, raw: coreSpells[clean] };
    if (Object.prototype.hasOwnProperty.call(ov, clean)) return { name: clean, raw: ov[clean] };
    if (Object.prototype.hasOwnProperty.call(coreSpells, clean + '.spell')) return { name: clean + '.spell', raw: coreSpells[clean + '.spell'] };
    if (Object.prototype.hasOwnProperty.call(ov, clean + '.spell')) return { name: clean + '.spell', raw: ov[clean + '.spell'] };
    if (/^(\/c\/|blob\/)[0-9a-f]{64}$/.test(clean)) {
      const h = clean.startsWith('blob/') ? clean.slice(5) : clean.slice(3);
      if (casMap.has(h)) return { name: hashToName.get(h) || ('c-' + h.slice(0, 10) + '.spell'), raw: casMap.get(h) };
      const urls = [];
      if (BLOB_BASE) urls.push(BLOB_BASE + h);
      if (ORIGIN_ROOT) {
        urls.push(ORIGIN_ROOT + '/c/' + h);
        urls.push(ORIGIN_ROOT + '/p/cas/' + h);
      }
      for (const url of urls) {
        try {
          const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
          if (!r.ok) continue;
          const actual = H.sha256U8(r.bytes);
          if (actual !== h) throw new Error('E_INTEGRITY: digest mismatch for /c/' + h);
          const raw = dec.decode(r.bytes);
          const nm = 'c-' + h.slice(0, 10) + '.spell';
          casMap.set(h, raw);
          if (!hashToName.has(h)) hashToName.set(h, nm);
          if (!isCoreSpellName(nm)) ov[nm] = raw;
          return { name: nm, raw };
        } catch (e) { if (String(e).includes('E_INTEGRITY')) throw e; }
      }
    }
    if (clean.startsWith('gh:')) {
      const url = H.ghRefToUrl(clean);
      if (!url || !H.isAllowedNetUrl(url)) throw new Error('E_NET_DENIED: invalid gh: ref ' + clean);
      const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
      if (!r.ok) throw new Error('E_NOT_FOUND: ' + clean);
      const raw = dec.decode(r.bytes);
      const h = H.sha256U8(r.bytes);
      const nm = clean.split('/').pop() || ('gh-' + h.slice(0, 8) + '.spell');
      casMap.set(h, raw);
      if (!isCoreSpellName(nm)) ov[nm] = raw;
      ov[clean] = raw;
      return { name: nm, raw };
    }
    throw new Error('E_NOT_FOUND: ' + clean);
  }

  async function warmChain(src, seen, neededCas, overlayMap) {
    const s = seen || new Set();
    let cur = src;
    for (let i = 0; i < 16; i++) {
      for (const ln of String(cur).split('\n')) {
        const t = ln.trim();
        if (!t.startsWith('window ')) continue;
        const q1 = t.indexOf('"');
        const q2 = q1 >= 0 ? t.indexOf('"', q1 + 1) : -1;
        const after = q2 >= 0 ? t.slice(q2 + 1) : t;
        const arr = after.indexOf('->');
        if (arr < 0) continue;
        const tok = after.slice(arr + 2).trim().split(/\s+/)[0];
        if (tok && (/^\/c\/[0-9a-f]{64}$/.test(tok) || tok.startsWith('gh:')) && !s.has(tok)) {
          s.add(tok);
          const gotW = await fetchRef(tok, overlayMap);
          if (neededCas) neededCas[H.sha256Str(gotW.raw)] = gotW.raw;
          await warmChain(gotW.raw, s, neededCas, overlayMap);
        }
      }
      const r = H.extractShebangRef(cur);
      if (!r || s.has(r)) break;
      s.add(r);
      const nl = cur.indexOf('\n');
      if (nl >= 0 && cur.slice(nl + 1).startsWith('#!')) await warmChain(cur.slice(nl + 1), s, neededCas, overlayMap);
      const got = await fetchRef(r, overlayMap);
      if (neededCas) neededCas[H.sha256Str(got.raw)] = got.raw;
      cur = got.raw;
    }
  }

  async function postAck(ackObj) {
    if (!ackObj.seq) return;
    if (roomWsUrl && host && typeof host.sendRoomJson === 'function') {
      host.sendRoomJson(Object.assign({ type: 'ack' }, ackObj));
    }
    if (!isLocalHost) return;
    try {
      await fetch('/ack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ackObj),
      });
    } catch (_) {}
  }

  let castGen = 0;

  async function runSpell(opts) {
    const myGen = ++castGen;
    lastError = '';
    const wasRunning = Boolean(curWorld) && !paused;
    let bootStarted = false;
    paused = true;
    lastWasmMeta = null;
    const myOverlay = Object.create(null);
    const seq = Number(opts.seq) || 0;
    const t0 = performance.now();
    try {
      const src = String(opts.source || '');
      const name = String(opts.name || 'program.spell');
      const title = String(opts.title || name.replace(/\.spell$/, ''));
      const caption = String(opts.caption || '');
      const extras = opts.extra_spells || {};
      const neededCas = Object.create(null);
      for (const [ek, ev] of Object.entries(extras)) {
        let esrc = typeof ev === 'string' ? ev : String(ev && ev.source || '');
        if (!esrc && ev && typeof ev === 'object') {
          const eref = ev.ref || ev.true_name || (ev.sha256 ? '/c/' + ev.sha256 : '');
          if (eref) {
            const gotE = await fetchRef(eref, myOverlay);
            esrc = gotE.raw;
          }
        }
        if (esrc && !isCoreSpellName(ek)) {
          myOverlay[ek] = esrc;
          const eh = H.sha256Str(esrc);
          casMap.set(eh, esrc);
          neededCas[eh] = esrc;
        }
      }
      if (!isCoreSpellName(name)) myOverlay[name] = src;
      const h = H.sha256Str(src);
      casMap.set(h, src);
      neededCas[h] = src;
      await warmChain(src, null, neededCas, myOverlay);
      if (myGen !== castGen) return false;
      castOverlay = myOverlay;

      bootStarted = true;
      const res = await host.boot(src, name, myOverlay, neededCas);
      if (myGen !== castGen) return false;
      const meta = res.meta || {};
      const bootErrors = Array.isArray(meta.errors) ? meta.errors.filter(Boolean) : [];
      if (bootErrors.length > 0) throw new Error('E_BOOT_ERRORS: ' + bootErrors.join('; '));
      hasTickLoop = Boolean(meta.tick);
      let tickMs = 0;
      if (hasTickLoop) {
        const tt0 = performance.now();
        await host.step(true);
        tickMs = Math.round((performance.now() - tt0) * 10) / 10;
        if (myGen !== castGen) return false;
      }
      const bootMs = Math.round((performance.now() - t0) * 10) / 10;
      curWorld = { seq, name, title, caption, source: src, trueName: h, publishedUrl: opts.published_url || '', meta };
      paused = false;
      lastFpsText = hasTickLoop
        ? (tickMs.toFixed(1) + ' ms/tick · boot ' + bootMs.toFixed(1) + ' ms')
        : ((meta.clocks || 'event-driven') + ' · boot ' + bootMs.toFixed(1) + ' ms');
      canvas.focus();
      await postAck({
        seq,
        ok: true,
        err: '',
        bloom_ms: bootMs,
        tick_ms: tickMs,
        fps: lastFpsText,
        lineage: meta.lineage || [],
        pins: meta.pins || [],
        wasm_bytes: lastWasmMeta ? lastWasmMeta.bytes : 0,
        runtime: host.runtime,
        isolated_worker: host.isolatedWorker,
      });
      return true;
    } catch (e) {
      if (myGen !== castGen) return false;
      if (!bootStarted && wasRunning) paused = false;
      const emsg = String(e && e.message || e);
      reportErr(emsg);
      await postAck({
        seq,
        ok: false,
        err: emsg,
        bloom_ms: Math.round((performance.now() - t0) * 10) / 10,
        runtime: host.runtime,
        isolated_worker: host.isolatedWorker,
      });
      return false;
    }
  }

  function bootHomeSpell() {
    if (coreSpells['magic-home.spell']) {
      return runSpell({ name: 'magic-home.spell', title: 'spell', source: coreSpells['magic-home.spell'] });
    }
    return Promise.resolve(false);
  }

  function handleRuntimeError(e) {
    paused = true;
    const emsg = String(e && e.message || e);
    reportErr(emsg);
    if (curWorld && curWorld.seq) {
      postAck({ seq: curWorld.seq, ok: false, err: emsg, runtime: host.runtime, isolated_worker: host.isolatedWorker });
    }
  }

  // ---- Direct Canvas Input Routing (Zero Host UI Interception!) ----
  let audioUnlocked = false;
  function unlockAudio() {
    if (audioUnlocked) return;
    audioUnlocked = true;
    try { host.audio.setEnabled(true); } catch (_) {}
  }
  function sendKey(act, e) {
    if (paused || !curWorld) return;
    unlockAudio();
    const k = H.normKey(e);
    if (['space', 'left', 'right', 'up', 'down', 'tab', 'backspace', 'home'].includes(k)) e.preventDefault();
    host.sendKey(k, act, H.keyText(e)).then(() => { dirty = true; }).catch(handleRuntimeError);
  }
  canvas.addEventListener('keydown', (e) => sendKey('down', e));
  canvas.addEventListener('keyup', (e) => sendKey('up', e));
  canvas.addEventListener('pointerdown', (e) => {
    if (paused || !curWorld) return;
    unlockAudio();
    canvas.focus();
    const [x, y] = H.canvasPoint(canvas, e);
    host.sendMouse('down', H.mouseButton(e), x, y).then(() => { dirty = true; }).catch(handleRuntimeError);
  });
  canvas.addEventListener('pointerup', (e) => {
    if (paused || !curWorld) return;
    const [x, y] = H.canvasPoint(canvas, e);
    host.sendMouse('up', H.mouseButton(e), x, y).then(() => { dirty = true; }).catch(handleRuntimeError);
  });
  canvas.addEventListener('pointermove', (e) => { if (!paused && curWorld) pendingMove = H.canvasPoint(canvas, e); });

  async function applyIncomingRun(data) {
    if (!data || typeof data !== 'object') return;
    const sha = String(data.sha256 || '').replace(/^\/c\//, '') ||
                String(data.true_name || '').replace(/^\/c\//, '');
    const key = String(data.seq || 0) + ':' + sha + ':' + String(data.published_url || '');
    if (key === lastCastKey) return;
    let source = data.source;
    if (!source && /^[0-9a-f]{64}$/.test(sha)) {
      const got = await fetchRef('/c/' + sha);
      source = got.raw;
    } else if (source && /^[0-9a-f]{64}$/.test(sha)) {
      if (H.sha256Str(source) !== sha) {
        reportErr('E_INTEGRITY: payload digest mismatch');
        return;
      }
    }
    if (!source) return;
    lastCastKey = key;
    await runSpell(Object.assign({}, data, { source }));
  }

  onRoomMsgRef = async (d) => {
    try {
      if (d.type === 'welcome') {
        if (!safeMode && !bootedFromHash && d.current) await applyIncomingRun(d.current);
      } else if (d.type === 'cast') {
        await applyIncomingRun(d);
      } else if (d.type === 'last_failed') {
        reportErr('Skipped crashed run #' + d.seq + ' (' + d.name + '): ' + d.err);
      } else if (d.type === 'reset') {
        lastCastKey = '';
        await bootHomeSpell();
      }
    } catch (e) {
      reportErr(e && e.message || e);
    }
  };

  // ---- Boot from URL Hash OR Default Pack Entry (`?safe` skips room replay) ----
  let bootedInitial = false;
  let initialErr = '';
  const hash = location.hash || '';
  if (!safeMode && hash.startsWith('#play=')) {
    try {
      const decSrc = await H.decompressSpell(hash.slice(6));
      bootedInitial = await runSpell({ name: 'shared.spell', title: 'shared', source: decSrc });
      bootedFromHash = bootedInitial;
    } catch (e) { initialErr = String(e && e.message || e); }
  } else if (!safeMode && (hash.startsWith('#c=') || hash.startsWith('#gh='))) {
    try {
      const ref = hash.startsWith('#c=')
        ? ('/c/' + decodeURIComponent(hash.slice(3)).replace(/^\/c\//, ''))
        : ('gh:' + decodeURIComponent(hash.slice(4)));
      const got = await fetchRef(ref);
      bootedInitial = await runSpell({ name: got.name, title: got.name, source: got.raw });
      bootedFromHash = bootedInitial;
    } catch (e) { initialErr = String(e && e.message || e); }
  }
  if (!bootedInitial) {
    await bootHomeSpell();
    if (initialErr) reportErr(initialErr);
  }

  // Keep /events connected on localhost (for local stdio MCP closed-loop parity alongside WS)
  if (isLocalHost && typeof EventSource !== 'undefined') {
    const es = new EventSource(safeMode ? '/events?safe=1' : '/events');
    es.onopen = () => { sseConnected = true; };
    es.addEventListener('cast', async (ev) => {
      try { await applyIncomingRun(JSON.parse(ev.data)); } catch (_) {}
    });
    es.addEventListener('last_failed', (ev) => {
      try {
        const d = JSON.parse(ev.data);
        reportErr('Skipped crashed run #' + d.seq + ' (' + d.name + '): ' + d.err);
      } catch (_) {}
    });
    es.addEventListener('reset', async () => {
      lastCastKey = '';
      await bootHomeSpell();
    });
    es.onerror = () => { sseConnected = false; };
  }

  // ---- Fixed-Timestep 60 Hz Loop (Watchdog-Protected) ----
  H.createFixedLoop({
    fps: 60,
    isActive: () => !paused && Boolean(curWorld),
    hasTickLoop: () => hasTickLoop,
    getStepMs: () => (curWorld && curWorld.meta && curWorld.meta.fps >= 60) ? (1000 / 60) : (1000 / 30),
    isDirty: () => dirty || Boolean(pendingMove),
    async onStep(doTick) {
      if (pendingMove) {
        const [mx, my] = pendingMove; pendingMove = null;
        await host.sendMouse('move', 0, mx, my);
      }
      dirty = false;
      await host.step(doTick);
    },
    onFps(fps, avgMs) { lastFpsText = fps + ' FPS · ' + avgMs.toFixed(1) + ' ms'; },
    onIdleStep(dt) { if (curWorld) lastFpsText = (curWorld.meta.clocks || 'live') + ' · ' + dt.toFixed(1) + ' ms'; },
    onError: handleRuntimeError,
  });

  window.__MAGIC__ = {
    get runtime() { return host.runtime; },
    get isolatedWorker() { return host.isolatedWorker; },
    get room() { return activeRoom; },
    get lastError() { return lastError; },
    manifestSpell: runSpell,
    runSpell,
    bootHomeSpell,
    mountPackBytes,
    getWorld: () => curWorld,
    isSseConnected: () => sseConnected,
    isRoomConnected: () => host.roomConnected,
    cloudSurfaces: host.cloudSurfaces,
    ready: true,
  };
})();
