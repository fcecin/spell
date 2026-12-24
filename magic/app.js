(async function () {
  'use strict';
  const H = window.SpellHost;
  const PAYLOAD = window.__SPELL_PAYLOAD__; delete window.__SPELL_PAYLOAD__;
  const WASM_DEFLATE_B64 = window.__SPELL_WASM_B64__; delete window.__SPELL_WASM_B64__;
  const REMOTE = window.__SPELL_REMOTE__ || null; delete window.__SPELL_REMOTE__;

  const glassShell = document.getElementById('glass-shell');
  const cloudStage = document.getElementById('cloud-stage');
  const canvas = document.getElementById('crt-canvas');
  const dock = document.getElementById('dock');
  const dockToast = document.getElementById('dock-toast');
  const btnVeil = document.getElementById('btn-veil');
  const btnMcp = document.getElementById('btn-mcp');
  const btnShare = document.getElementById('btn-share');
  const btnSound = document.getElementById('btn-sound');
  const veilBackdrop = document.getElementById('veil-backdrop');
  const veilTitle = document.getElementById('veil-title');
  const veilCaption = document.getElementById('veil-caption');
  const veilPerf = document.getElementById('veil-perf');
  const veilHash = document.getElementById('veil-hash');
  const veilSpine = document.getElementById('veil-spine');
  const veilParchment = document.getElementById('veil-parchment');
  const veilFoot = document.getElementById('veil-foot');
  const errPill = document.getElementById('err-pill');
  errPill.addEventListener('click', () => showErr(''));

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

  const coreSpells = Object.freeze(Object.assign({}, PAYLOAD.spells));
  let castOverlay = Object.create(null);
  const casMap = new Map();
  const hashToName = new Map();
  for (const [fn, txt] of Object.entries(coreSpells)) {
    const h = PAYLOAD.hashes[fn] || H.sha256Str(txt);
    casMap.set(h, txt);
    hashToName.set(h, fn);
  }

  let dirty = true;
  let paused = false;
  let hasTickLoop = false;
  let pendingMove = null;
  let curWorld = null;
  let lastWasmMeta = null;
  let veilOpen = false;
  let veilSelected = null;
  let lastFpsText = '—';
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

  function getSpellText(name) {
    if (Object.prototype.hasOwnProperty.call(coreSpells, name)) return coreSpells[name];
    if (Object.prototype.hasOwnProperty.call(castOverlay, name)) return castOverlay[name];
    return undefined;
  }

  function showErr(msg) {
    if (!msg) { errPill.style.display = 'none'; errPill.textContent = ''; return; }
    errPill.style.display = 'block';
    errPill.textContent = msg;
  }

  // ---- Binary-Safe CAS / Sea Prefetch ----
  const CAS_GATEWAYS = [
    ...(location.protocol.startsWith('http') ? [location.origin + '/'] : []),
    'https://fcecin.github.io/spell/',
    'https://ces.pubcom.org/',
  ];
  const BLOB_BASE = (REMOTE || isLocalHost) ? (location.origin + roomBase + '/blob/') : null;
  const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

  function isCoreSpellName(k) {
    const norm = k.endsWith('.spell') ? k : (k + '.spell');
    return Object.prototype.hasOwnProperty.call(coreSpells, k) ||
           Object.prototype.hasOwnProperty.call(coreSpells, norm);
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
      if (casMap.has(h)) return { name: hashToName.get(h) || ('c-' + h.slice(0,10) + '.spell'), raw: casMap.get(h) };
      const urls = [];
      if (BLOB_BASE) urls.push(BLOB_BASE + h);
      for (const gw of CAS_GATEWAYS) urls.push(gw.replace(/\/$/, '') + '/c/' + h);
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
      const nm = clean.split('/').pop() || ('gh-' + h.slice(0,8) + '.spell');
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
      // Also prefetch #! sea window ... "title" -> /c/<64-hex>|gh:... child targets!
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
    // Send live boot/error/FPS telemetry over the active room WebSocket (works on remote CES + localhost!)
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

  async function manifestSpell(opts) {
    const myGen = ++castGen;
    showErr('');
    const wasRunning = Boolean(curWorld) && !paused;
    let bootStarted = false;
    paused = true;
    lastWasmMeta = null;
    const myOverlay = Object.create(null);
    const seq = Number(opts.seq) || 0;
    const t0 = performance.now();
    try {
      const src = String(opts.source || '');
      const name = String(opts.name || 'dream.spell');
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

      // Pass ONLY THIS cast's resolved CAS closure (never prior casts from earlier sessions!)
      bootStarted = true;
      const res = await host.boot(src, name, myOverlay, neededCas);
      if (myGen !== castGen) return false;
      const meta = res.meta || {};
      const bootErrors = Array.isArray(meta.errors) ? meta.errors.filter(Boolean) : [];
      if (bootErrors.length > 0) {
        throw new Error('E_BOOT_ERRORS: ' + bootErrors.join('; '));
      }
      hasTickLoop = Boolean(meta.tick);
      let tickMs = 0;
      // Verify first tick succeeds BEFORE acknowledging ok:true to MCP (catches tick hangs!)
      if (hasTickLoop) {
        const tt0 = performance.now();
        await host.step(true);
        tickMs = Math.round((performance.now() - tt0) * 10) / 10;
        if (myGen !== castGen) return false;
      }
      const bloomMs = Math.round((performance.now() - t0) * 10) / 10;
      curWorld = { seq, name, title, caption, source: src, trueName: h, publishedUrl: opts.published_url || '', meta };
      paused = false;
      lastFpsText = hasTickLoop
        ? ('measured ' + tickMs.toFixed(1) + ' ms/tick · bloom ' + bloomMs.toFixed(1) + ' ms')
        : ((meta.clocks || 'event-driven') + ' · bloom ' + bloomMs.toFixed(1) + ' ms');
      if (opts.pulse !== false) {
        glassShell.classList.add('bloom');
        setTimeout(() => glassShell.classList.remove('bloom'), 380);
      }
      if (veilOpen) renderVeil();
      canvas.focus();
      await postAck({
        seq,
        ok: true,
        err: '',
        bloom_ms: bloomMs,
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
      // If pre-boot fetch/validation failed, keep the previous living world running!
      if (!bootStarted && wasRunning) paused = false;
      const emsg = String(e && e.message || e);
      showErr(emsg);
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

  // ---- Safe Read-Only Veil (Tokenizes BEFORE Escaping — Zero Apostrophe Corruption M8!) ----
  function colorizeReadOnly(src) {
    return String(src).split('\n').map((ln, idx) => {
      if (idx < 4 && ln.startsWith('#!')) return '<span class="t-sh">' + H.escHtml(ln) + '</span>';
      if (ln.trim().startsWith(';') || ln.trim().startsWith('//')) return '<span class="t-com">' + H.escHtml(ln) + '</span>';
      let out = '';
      const re = /"(?:\\.|[^"\\])*"|-?\b\d+\b|[^"\d-]+|./g;
      let m;
      while ((m = re.exec(ln)) !== null) {
        const tok = m[0];
        if (tok[0] === '"') out += '<span class="t-str">' + H.escHtml(tok) + '</span>';
        else if (/^-?\d+$/.test(tok)) out += '<span class="t-num">' + H.escHtml(tok) + '</span>';
        else out += H.escHtml(tok);
      }
      return out;
    }).join('\n');
  }

  function localLayerName(ref, allowCas) {
    if (!ref) return null;
    if (getSpellText(ref) !== undefined) return ref;
    if (getSpellText(ref + '.spell') !== undefined) return ref + '.spell';
    if (allowCas && ref.startsWith('/c/')) return hashToName.get(ref.slice(3)) || null;
    return null;
  }

  function perfText() {
    return lastWasmMeta
      ? (lastFpsText + ' · ' + (lastWasmMeta.bytes / 1024).toFixed(1) + ' KiB .wasm')
      : lastFpsText;
  }

  function buildLayerStack(topName) {
    const chain = [];
    const seen = new Set();
    let cur = topName;
    while (cur && !seen.has(cur) && getSpellText(cur) !== undefined) {
      seen.add(cur);
      chain.unshift(cur);
      const src = getSpellText(cur);
      const nl = src.indexOf('\n');
      if (nl >= 0) {
        const t2 = localLayerName(H.extractShebangRef(src.slice(nl + 1)), false);
        if (t2 && !seen.has(t2)) { seen.add(t2); chain.unshift(t2); }
      }
      cur = localLayerName(H.extractShebangRef(src), true);
    }
    return chain;
  }

  function renderVeil() {
    if (!curWorld) return;
    veilTitle.textContent = curWorld.title;
    veilCaption.textContent = curWorld.caption || '';
    veilHash.textContent = 'sha256: ' + curWorld.trueName.slice(0, 12) + '…';
    veilPerf.textContent = perfText();

    const stack = buildLayerStack(curWorld.name);
    if (!veilSelected || !stack.includes(veilSelected)) veilSelected = curWorld.name;

    veilSpine.textContent = '';
    const fl = document.createElement('span');
    fl.className = 'spine-node floor';
    fl.textContent = '[' + host.runtime + (host.isolatedWorker ? ' worker' : ' floor') + ']';
    veilSpine.appendChild(fl);
    for (const f of stack) {
      const sep = document.createElement('span');
      sep.className = 'spine-sep';
      sep.textContent = '›';
      veilSpine.appendChild(sep);
      const node = document.createElement('span');
      node.className = 'spine-node' + (f === veilSelected ? ' active' : '');
      node.dataset.layer = f;
      node.textContent = f;
      node.addEventListener('click', () => { veilSelected = f; renderVeil(); });
      veilSpine.appendChild(node);
    }

    const viewSrc = getSpellText(veilSelected) || curWorld.source;
    veilParchment.innerHTML = colorizeReadOnly(viewSrc);
    const pins = (curWorld.meta && curWorld.meta.pins) ? curWorld.meta.pins.join(', ') : 'sealed';
    const mcpHint = (REMOTE || isLocalHost)
      ? (' · MCP: ' + location.origin + roomBase + '/r/' + encodeURIComponent(activeRoom) + '/mcp')
      : '';
    veilFoot.textContent = 'Viewing ' + veilSelected + ' (' + viewSrc.length + ' B) · Pins: [' + pins + ']' + mcpHint + ' · Esc to close';
  }

  function setVeil(open) {
    if (open && !curWorld) return;
    veilOpen = open;
    veilBackdrop.classList.toggle('open', open);
    glassShell.classList.toggle('veil-dim', open);
    cloudStage.classList.toggle('veil-dim', open);
    btnVeil.classList.toggle('on', open);
    dock.classList.toggle('lit', open);
    if (open) { veilSelected = curWorld.name; renderVeil(); }
    else canvas.focus();
  }

  function flashToast(msg) {
    dockToast.textContent = msg;
    dockToast.classList.add('show');
    dock.classList.add('lit');
    setTimeout(() => { dockToast.classList.remove('show'); if (!veilOpen) dock.classList.remove('lit'); }, 1800);
  }

  btnVeil.addEventListener('click', () => setVeil(!veilOpen));
  if (btnMcp) {
    btnMcp.addEventListener('click', () => {
      if (REMOTE || isLocalHost) {
        const mcpUrl = location.origin + roomBase + '/r/' + encodeURIComponent(activeRoom) + '/mcp';
        navigator.clipboard?.writeText(mcpUrl).catch(() => {});
        flashToast('MCP URL copied');
      } else {
        flashToast('Static page — host on CES or ./dev.sh magic for MCP');
      }
    });
  }
  document.getElementById('btn-veil-close').addEventListener('click', () => setVeil(false));
  veilBackdrop.addEventListener('click', (e) => { if (e.target === veilBackdrop) setVeil(false); });
  veilHash.addEventListener('click', () => {
    if (!curWorld) return;
    navigator.clipboard?.writeText('#! /c/' + curWorld.trueName).catch(() => {});
    flashToast('Copied #! /c/' + curWorld.trueName.slice(0, 8) + '…');
  });
  btnShare.addEventListener('click', async () => {
    if (!curWorld) return;
    if (REMOTE && !curWorld.publishedUrl) {
      const roomUrl = location.origin + roomBase + '/r/' + encodeURIComponent(activeRoom);
      navigator.clipboard?.writeText(roomUrl).catch(() => {});
      flashToast('Room link copied');
      return;
    }
    let url = curWorld.publishedUrl;
    if (!url) {
      const tok = await H.compressSpell(curWorld.source);
      const base = isLocalHost
        ? 'https://fcecin.github.io/spell/magic/'
        : (location.origin + location.pathname);
      url = base + '#play=' + tok;
      if (!isLocalHost) history.replaceState(null, '', '#play=' + tok);
      navigator.clipboard?.writeText(url).catch(() => {});
      const hasExtras = Object.keys(castOverlay).some((k) => k !== curWorld.name);
      flashToast((hasExtras ? 'Link copied (root only, ' : 'Link copied (') + ('#play=' + tok).length + ' B)');
    } else {
      navigator.clipboard?.writeText(url).catch(() => {});
      flashToast('Public CES link copied');
    }
  });
  btnSound.addEventListener('click', () => {
    const on = host.audio.setEnabled(!host.audio.isEnabled());
    btnSound.textContent = on ? 'audio' : 'muted';
    flashToast(on ? 'Audio on' : 'Muted');
  });

  function bootHomeSpell() {
    if (coreSpells['magic-home.spell']) {
      return manifestSpell({
        name: 'magic-home.spell',
        title: 'magic',
        caption: '',
        source: coreSpells['magic-home.spell'],
        pulse: false,
      });
    }
    return Promise.resolve(false);
  }

  function handleRuntimeError(e) {
    paused = true;
    const emsg = String(e && e.message || e);
    showErr(emsg);
    if (curWorld && curWorld.seq) {
      postAck({ seq: curWorld.seq, ok: false, err: emsg, runtime: host.runtime, isolated_worker: host.isolatedWorker });
    }
  }

  // ---- Input Routing (Gated on !paused and Wired to handleRuntimeError) ----
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && veilOpen) { e.preventDefault(); setVeil(false); }
    else if (e.altKey && (e.key === 'v' || e.key === 'V')) { e.preventDefault(); setVeil(!veilOpen); }
  });
  function sendKey(act, e) {
    if (paused || veilOpen || !curWorld) return;
    const k = H.normKey(e);
    if (['space','left','right','up','down','tab','backspace','home'].includes(k)) e.preventDefault();
    host.sendKey(k, act, H.keyText(e)).then(() => { dirty = true; }).catch(handleRuntimeError);
  }
  canvas.addEventListener('keydown', (e) => sendKey('down', e));
  canvas.addEventListener('keyup', (e) => sendKey('up', e));
  canvas.addEventListener('pointerdown', (e) => {
    if (paused || veilOpen || !curWorld) return;
    canvas.focus();
    const [x, y] = H.canvasPoint(canvas, e);
    host.sendMouse('down', H.mouseButton(e), x, y).then(() => { dirty = true; }).catch(handleRuntimeError);
  });
  canvas.addEventListener('pointerup', (e) => {
    if (paused || veilOpen || !curWorld) return;
    const [x, y] = H.canvasPoint(canvas, e);
    host.sendMouse('up', H.mouseButton(e), x, y).then(() => { dirty = true; }).catch(handleRuntimeError);
  });
  canvas.addEventListener('pointermove', (e) => { if (!paused && !veilOpen && curWorld) pendingMove = H.canvasPoint(canvas, e); });

  async function applyIncomingCast(data) {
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
        showErr('E_INTEGRITY: cast payload digest mismatch');
        return;
      }
    }
    if (!source) return;
    lastCastKey = key;
    await manifestSpell(Object.assign({}, data, { source }));
  }

  onRoomMsgRef = async (d) => {
    try {
      if (d.type === 'welcome') {
        if (!safeMode && !bootedFromHash && d.current) {
          await applyIncomingCast(d.current);
        }
      } else if (d.type === 'cast') {
        await applyIncomingCast(d);
      } else if (d.type === 'last_failed') {
        showErr('Skipped crashing cast #' + d.seq + ' (' + d.name + '): ' + d.err + ' — click to dismiss');
      } else if (d.type === 'reset') {
        lastCastKey = '';
        await bootHomeSpell();
      }
    } catch (e) {
      showErr(String(e && e.message || e));
    }
  };

  // ---- Boot from URL Hash OR Silent Phosphor Horizon (?safe skips SSE/WS replay!) ----
  let bootedInitial = false;
  let initialErr = '';
  const hash = location.hash || '';
  if (!safeMode && hash.startsWith('#play=')) {
    try {
      const decSrc = await H.decompressSpell(hash.slice(6));
      bootedInitial = await manifestSpell({ name: 'shared.spell', title: 'Shared Spell', source: decSrc });
      bootedFromHash = bootedInitial;
    } catch (e) { initialErr = String(e && e.message || e); }
  } else if (!safeMode && (hash.startsWith('#c=') || hash.startsWith('#gh='))) {
    try {
      const ref = hash.startsWith('#c=')
        ? ('/c/' + decodeURIComponent(hash.slice(3)).replace(/^\/c\//, ''))
        : ('gh:' + decodeURIComponent(hash.slice(4)));
      const got = await fetchRef(ref);
      bootedInitial = await manifestSpell({ name: got.name, title: got.name, source: got.raw });
      bootedFromHash = bootedInitial;
    } catch (e) { initialErr = String(e && e.message || e); }
  }
  if (!bootedInitial) {
    await bootHomeSpell();
    if (initialErr) showErr(initialErr);
  }

  // Keep /events connected on localhost (for local MCP closed-loop compatibility alongside WS)
  if (isLocalHost && typeof EventSource !== 'undefined') {
    const es = new EventSource(safeMode ? '/events?safe=1' : '/events');
    es.onopen = () => { sseConnected = true; };
    es.addEventListener('cast', async (ev) => {
      try { await applyIncomingCast(JSON.parse(ev.data)); } catch (_) {}
    });
    es.addEventListener('last_failed', (ev) => {
      try {
        const d = JSON.parse(ev.data);
        showErr('Skipped crashing cast #' + d.seq + ' (' + d.name + '): ' + d.err + ' — click to dismiss');
      } catch (_) {}
    });
    es.addEventListener('reset', async () => {
      lastCastKey = '';
      await bootHomeSpell();
    });
    es.onerror = () => { sseConnected = false; };
  }

  // ---- Fixed-Timestep 60 Hz Loop (Watchdog-Protected!) ----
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
    onFps(fps, avgMs) {
      lastFpsText = fps + ' FPS · ' + avgMs.toFixed(1) + ' ms';
      if (veilOpen) veilPerf.textContent = perfText();
    },
    onIdleStep(dt) {
      if (curWorld) lastFpsText = (curWorld.meta.clocks || 'live') + ' · ' + dt.toFixed(1) + ' ms';
    },
    onError: handleRuntimeError,
  });

  window.__MAGIC__ = {
    get runtime() { return host.runtime; },
    get isolatedWorker() { return host.isolatedWorker; },
    get room() { return activeRoom; },
    manifestSpell,
    bootHomeSpell,
    setVeil,
    getWorld: () => curWorld,
    isSseConnected: () => sseConnected,
    isRoomConnected: () => host.roomConnected,
    cloudSurfaces: host.cloudSurfaces,
    ready: true,
  };
})();
