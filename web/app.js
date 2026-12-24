(async function () {
  'use strict';
  const H = window.SpellHost;
  const PAYLOAD = window.__SPELL_PAYLOAD__; delete window.__SPELL_PAYLOAD__;
  const WASM_DEFLATE_B64 = window.__SPELL_WASM_B64__; delete window.__SPELL_WASM_B64__;
  const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

  const canvas = document.getElementById('crt-canvas');
  const crtFrameEl = document.getElementById('crt-frame');
  const cloudStageEl = document.getElementById('cloud-stage');
  const tapeEl = document.getElementById('tape');
  const mirrorEl = document.getElementById('code-mirror');
  const gutterEl = document.getElementById('gutter');
  const vfsTreeEl = document.getElementById('vfs-tree');
  const towerBarEl = document.getElementById('tower-bar');
  const shebangBarEl = document.getElementById('shebang-bar');
  const peekDrawerEl = document.getElementById('peek-drawer');
  const provStripEl = document.getElementById('prov-strip');
  const errBox = document.getElementById('err-box');
  const rtPill = document.getElementById('rt-pill');
  const urlBytesEl = document.getElementById('url-bytes');
  const fpsPill = document.getElementById('fps-pill');
  const wasmPill = document.getElementById('wasm-pill');
  const castStatus = document.getElementById('cast-status');
  const veilBtn = document.getElementById('btn-veil');
  const soundBtn = document.getElementById('btn-sound');
  const xrayBtn = document.getElementById('btn-xray-cur');
  const seaInput = document.getElementById('sea-input');
  const trueNamePill = document.getElementById('true-name-pill');
  const codeWrapEl = document.getElementById('code-wrap');
  const graphWrapEl = document.getElementById('graph-wrap');
  const graphMetaEl = document.getElementById('graph-meta');
  const seaGraphSvg = document.getElementById('sea-graph-svg');
  const graphBtn = document.getElementById('btn-graph-toggle');

  const params = new URLSearchParams(location.search);
  const forceJs = params.get('rt') === 'js';

  const spellFiles = Object.assign({}, PAYLOAD.spells);
  const casMap = new Map();
  const hashToName = new Map();
  for (const [fname, content] of Object.entries(spellFiles)) {
    const h = (PAYLOAD.hashes && PAYLOAD.hashes[fname]) || H.sha256Str(content);
    casMap.set(h, content);
    hashToName.set(h, fname);
  }

  let catalogState = { shelves: [], worldSet: new Set(), tools: [], toolSet: new Set(), toolPrio: {} };
  let graphOpen = false;
  let viewingFile = null;
  let runningCart = 'tiny_1kb.spell';
  let navHist = [];
  let navIdx = -1;
  let peekOpen = false;
  let paused = false;
  let hasTickLoop = true;
  let dirty = true;
  let pendingMove = null;
  let liveMeta = { clocks: '', lineage: [], pins: ['surface'], readers: [], ops: [] };
  let curTrueName = '';
  let lastWasmMeta = null;

  function sanitizeVfsName(raw) {
    const base = String(raw || '').trim().replace(/[<>:"'/\\\x00-\x1f]/g, '_').replace(/\.\./g, '_');
    const clean = base || 'custom.spell';
    return clean.endsWith('.spell') ? clean : (clean + '.spell');
  }

  function updateWasmPill(meta) {
    lastWasmMeta = meta;
    if (!meta) { wasmPill.style.display = 'none'; return; }
    wasmPill.style.display = 'inline-block';
    const tag = meta.cached ? ('RAM hit #' + meta.hits) : (meta.compile_ms.toFixed(1) + ' ms AOT');
    wasmPill.textContent = '⚡ AOT: ' + meta.bytes.toLocaleString() + ' B (' + tag + ' · ' + (meta.cache_size || 1) + ' cached)';
    wasmPill.title = 'Content-Addressed AOT Cache — sha256: ' + meta.sha256;
  }

  wasmPill.addEventListener('click', () => {
    if (!lastWasmMeta) return;
    navigator.clipboard?.writeText(lastWasmMeta.sha256).catch(() => {});
    const orig = wasmPill.textContent;
    wasmPill.textContent = 'sha256 copied (' + lastWasmMeta.sha256.slice(0, 12) + '…)';
    setTimeout(() => { wasmPill.textContent = orig; }, 1600);
  });

  let vfsTreeScheduled = false;
  function scheduleVfsTreeRender() {
    if (vfsTreeScheduled) return;
    vfsTreeScheduled = true;
    requestAnimationFrame(() => { vfsTreeScheduled = false; renderVfsTree(); });
  }

  const host = await H.createHost({
    payload: PAYLOAD,
    wasmDeflateB64: WASM_DEFLATE_B64,
    forceJs,
    allowLayerOverride: true,
    canvas,
    crtFrameEl,
    cloudStageEl,
    channelTopic: 'spell-web-chan-v1',
    onCasPut(hash, txt) {
      casMap.set(hash, txt);
      const snapName = 'snap-' + hash.slice(0, 8) + '.spell';
      if (spellFiles[snapName] === undefined) {
        spellFiles[snapName] = txt;
        hashToName.set(hash, snapName);
        scheduleVfsTreeRender();
      }
    },
    onWasmMeta(meta) { updateWasmPill(meta); },
    onDirty() { dirty = true; },
  });

  if (host.runtime === 'wasm32') {
    rtPill.textContent = 'Shimu WASM32' + (host.isolatedWorker ? ' Worker' : '') + ' (' + host.bootMs + ' ms)';
    rtPill.classList.add('wasm');
  } else {
    rtPill.textContent = 'Shimu JS' + (host.isolatedWorker ? ' Worker' : ' (Tier-0)');
  }
  rtPill.addEventListener('click', () => {
    const next = host.runtime === 'wasm32' ? '?rt=js' : '';
    location.href = location.pathname + next + location.hash;
  });

  // ---- Pure DNA-Driven Sea Catalog ----
  function parseCatalog() {
    const src = spellFiles['catalog.spell'] || '';
    const shelves = [], worldSet = new Set(), tools = [], toolSet = new Set(), toolPrio = {};
    let curShelf = null;
    for (const rawLn of src.split('\n')) {
      const ln = rawLn.trim();
      if (!ln || ln.startsWith(';')) continue;
      if (ln.startsWith('@shelf ')) {
        curShelf = { title: ln.slice(7).trim(), items: [] };
        shelves.push(curShelf);
      } else if (ln.startsWith('@tool ')) {
        const parts = ln.slice(6).split('|').map((s) => s.trim());
        const file = parts[0], prio = Number(parts[1] || 2), desc = parts[2] || file;
        const tag = file.replace(/\.spell$/, '');
        tools.push({ file, tag, prio, desc });
        toolSet.add(file);
        toolPrio[tag] = prio;
      } else {
        const fname = ln.split('|')[0].trim();
        if (fname && spellFiles[fname] !== undefined) {
          if (!curShelf) { curShelf = { title: 'Worlds', items: [] }; shelves.push(curShelf); }
          curShelf.items.push(fname);
          worldSet.add(fname);
        }
      }
    }
    catalogState = { shelves, worldSet, tools, toolSet, toolPrio };
    return catalogState;
  }

  function isWorldFile(fname) {
    if (!fname || fname === 'catalog.spell' || catalogState.toolSet.has(fname)) return false;
    if (catalogState.worldSet.has(fname)) return true;
    return fname.startsWith('snap-') || /^c-[0-9a-f]{10}\.spell$/.test(fname) || fname === 'url.spell';
  }
  function isLayerFile(fname) { return !isWorldFile(fname); }

  function indexCas(txt, preferredName) {
    const h = H.sha256Str(txt);
    casMap.set(h, txt);
    if (preferredName && !hashToName.has(h)) hashToName.set(h, preferredName);
    return h;
  }

  // ---- Mounted Sea Drivers (Binary-Safe /c/ + SSRF-Blocked web:) ----
  const enabledDrivers = { vfs: true, cas: true, gh: true, web: true };
  const CAS_GATEWAYS = [
    ...(location.protocol.startsWith('http') ? [location.origin + location.pathname.replace(/[^/]*$/, '')] : []),
    'https://fcecin.github.io/spell/',
    'https://ces.pubcom.org/',
  ];
  for (const el of document.querySelectorAll('.drv-chip')) {
    el.addEventListener('click', () => {
      const k = el.dataset.drv;
      enabledDrivers[k] = !enabledDrivers[k];
      el.classList.toggle('off', !enabledDrivers[k]);
    });
  }

  async function fetchOneSeaRef(ref) {
    const clean = String(ref || '').trim();
    if (!clean) throw new Error('E_BAD_HEADER: empty Sea reference');

    if (enabledDrivers.vfs) {
      if (spellFiles[clean] !== undefined) return { name: clean, raw: spellFiles[clean], source: 'vfs' };
      if (spellFiles[clean + '.spell'] !== undefined) return { name: clean + '.spell', raw: spellFiles[clean + '.spell'], source: 'vfs' };
    }

    if (/^\/c\/[0-9a-f]{64}$/.test(clean)) {
      const expected = clean.slice(3);
      if (casMap.has(expected)) {
        return { name: hashToName.get(expected) || ('c-' + expected.slice(0, 10) + '.spell'), raw: casMap.get(expected), source: 'cas-local' };
      }
      if (!enabledDrivers.cas) throw new Error('E_NOT_FOUND: cas:/c/ driver is disabled for ' + clean);
      for (const gw of CAS_GATEWAYS) {
        try {
          const url = gw.replace(/\/$/, '') + '/c/' + expected;
          const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
          if (!r.ok) continue;
          const actual = H.sha256U8(r.bytes);
          if (actual !== expected) throw new Error('E_INTEGRITY: ' + clean + ' digest mismatch from ' + gw);
          const raw = dec.decode(r.bytes);
          const nm = 'c-' + expected.slice(0, 10) + '.spell';
          spellFiles[nm] = raw;
          indexCas(raw, nm);
          return { name: nm, raw, source: 'cas:' + gw };
        } catch (err) {
          if (String(err && err.message || err).includes('E_INTEGRITY')) throw err;
        }
      }
      throw new Error('E_NOT_FOUND: ' + clean + ' not found in mounted /c/ gateways');
    }

    if (clean.startsWith('gh:')) {
      if (!enabledDrivers.gh) throw new Error('E_NOT_FOUND: gh: driver is disabled for ' + clean);
      const url = H.ghRefToUrl(clean);
      if (!url || !H.isAllowedNetUrl(url)) throw new Error('E_NET_DENIED: invalid gh: ref ' + clean);
      const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
      if (!r.ok) throw new Error('E_NOT_FOUND: GitHub HTTP ' + r.status + ' for ' + clean);
      const raw = dec.decode(r.bytes);
      const base = sanitizeVfsName(clean.split('/').pop() || 'remote.spell');
      const h = H.sha256U8(r.bytes);
      const fname = (spellFiles[base] !== undefined && spellFiles[base] !== raw)
        ? ('remote-' + h.slice(0, 8) + '-' + base) : base;
      spellFiles[fname] = raw;
      indexCas(raw, fname);
      return { name: fname, raw, source: 'gh', aliasKey: clean };
    }

    if (clean.startsWith('web:') || clean.startsWith('https://')) {
      if (!enabledDrivers.web) throw new Error('E_NOT_FOUND: web: driver is disabled for ' + clean);
      const url = clean.startsWith('web:') ? clean.slice(4) : clean;
      if (!H.isAllowedNetUrl(url, { allowAnyHttps: true })) {
        throw new Error('E_NET_DENIED: blocked private or non-HTTPS URL ' + url);
      }
      const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
      if (!r.ok) throw new Error('E_NOT_FOUND: Web HTTP ' + r.status + ' for ' + url);
      const raw = dec.decode(r.bytes);
      const base = sanitizeVfsName(url.split('/').pop().split('?')[0] || 'web.spell');
      const h = H.sha256U8(r.bytes);
      const fname = (spellFiles[base] !== undefined && spellFiles[base] !== raw)
        ? ('remote-' + h.slice(0, 8) + '-' + base) : base;
      spellFiles[fname] = raw;
      indexCas(raw, fname);
      return { name: fname, raw, source: 'web', aliasKey: clean };
    }

    throw new Error('E_NOT_FOUND: no mounted Sea driver resolved "' + clean + '"');
  }

  async function preResolveSea(src, seenRefs, extraMap) {
    const seen = seenRefs || new Set();
    const extras = extraMap || Object.create(null);
    let cur = src;
    for (let hop = 0; hop < 16; hop++) {
      const ref = H.extractShebangRef(cur);
      if (!ref || seen.has(ref)) break;
      seen.add(ref);
      if (ref === 'alias' || ref === 'alias.spell') {
        const lines = cur.split('\n');
        for (let i = 1; i < lines.length; i++) {
          const t = lines[i].trim();
          if (t === '---') { await preResolveSea(lines.slice(i + 1).join('\n'), seen, extras); break; }
          const eq = t.indexOf('=');
          if (eq > 0 && !t.startsWith(';')) {
            const tgt = t.slice(eq + 1).trim();
            if (tgt && !seen.has(tgt)) {
              try {
                const fetched = await fetchOneSeaRef(tgt);
                if (fetched.aliasKey) extras[fetched.aliasKey] = fetched.raw;
                await preResolveSea(fetched.raw, seen, extras);
              } catch (_) {}
            }
          }
        }
      }
      const nl = cur.indexOf('\n');
      if (nl >= 0 && cur.slice(nl + 1).startsWith('#!')) await preResolveSea(cur.slice(nl + 1), seen, extras);
      const res = await fetchOneSeaRef(ref);
      if (res.aliasKey) extras[res.aliasKey] = res.raw;
      cur = res.raw;
    }
    return extras;
  }

  function resolveRefName(ref) {
    const clean = String(ref || '').trim();
    if (!clean) return null;
    if (/^\/c\/[0-9a-f]{64}$/.test(clean)) return hashToName.get(clean.slice(3)) || null;
    if (spellFiles[clean] !== undefined) return clean;
    if (spellFiles[clean + '.spell'] !== undefined) return clean + '.spell';
    const base = clean.split('/').pop();
    if (base && spellFiles[base] !== undefined) return base;
    return null;
  }

  function computeStaticTower(fname) {
    const chain = [], seen = new Set();
    let cur = fname;
    while (cur && !seen.has(cur) && spellFiles[cur] !== undefined) {
      seen.add(cur);
      chain.unshift(cur);
      const src = spellFiles[cur];
      const ref = H.extractShebangRef(src);
      const nl = src.indexOf('\n');
      if (nl >= 0) {
        const ref2 = H.extractShebangRef(src.slice(nl + 1));
        const tgt2 = ref2 ? resolveRefName(ref2) : null;
        if (tgt2 && !seen.has(tgt2)) { seen.add(tgt2); chain.unshift(tgt2); }
      }
      cur = ref ? resolveRefName(ref) : null;
    }
    return chain;
  }

  // ---- Safe Syntax Mirror ----
  const KW_SET = new Set(['reg','local','set','if','else','while','return','opcode','reader','on','use','def','def-imm','end','begin','then','repeat','defn','let','fn','map','list','cond']);
  function highlightLine(line, lineNo, readerNames, opNames) {
    if ((lineNo === 0 || lineNo === 1) && line.startsWith('#!')) {
      return '<span class="tok-shebang">' + H.escHtml(line) + '</span>';
    }
    let codePart = line, comPart = '', inStr = false, esc = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (inStr) { if (esc) esc = false; else if (ch === '\\') esc = true; else if (ch === '"') inStr = false; }
      else if (ch === '"') inStr = true;
      else if (ch === ';') { codePart = line.slice(0, i); comPart = line.slice(i); break; }
    }
    let out = '';
    const re = /"(?:\\.|[^"\\])*"|[A-Za-z_@#][A-Za-z0-9_.*?!-]*|-?\b\d+\b|\s+|./g;
    let m;
    while ((m = re.exec(codePart)) !== null) {
      const t = m[0], e = H.escHtml(t);
      if (t[0] === '"') out += '<span class="tok-str">' + e + '</span>';
      else if (/^-?\d+$/.test(t)) out += '<span class="tok-num">' + e + '</span>';
      else if (readerNames.some((r) => t === r || (r.endsWith('.') && t.startsWith(r)))) out += '<span class="tok-reader">' + e + '</span>';
      else if (opNames.has(t)) out += '<span class="tok-op">' + e + '</span>';
      else if (KW_SET.has(t)) out += '<span class="tok-kw">' + e + '</span>';
      else out += e;
    }
    if (comPart) out += '<span class="tok-com">' + H.escHtml(comPart) + '</span>';
    return out;
  }

  function renderMirrorAndGutter() {
    const lines = tapeEl.value.split('\n');
    const readerNames = (liveMeta.readers || []).map((r) => r[0]).filter((r) => r && r.length > 0);
    const opNames = new Set((liveMeta.ops || []).map((o) => o[0]));
    let htmlLines = '', gutLines = '';
    for (let i = 0; i < lines.length; i++) {
      htmlLines += highlightLine(lines[i], i, readerNames, opNames) + '\n';
      gutLines += (i + 1) + '\n';
    }
    mirrorEl.innerHTML = htmlLines;
    gutterEl.textContent = gutLines;
  }

  function syncScroll() {
    mirrorEl.scrollTop = tapeEl.scrollTop;
    mirrorEl.scrollLeft = tapeEl.scrollLeft;
    gutterEl.scrollTop = tapeEl.scrollTop;
  }
  tapeEl.addEventListener('scroll', syncScroll);

  // Read-only SHA-256 preview (NEVER leaks intermediate keystrokes into casMap!)
  function previewTrueNameBadge(src) {
    try {
      curTrueName = H.sha256Str(src);
      trueNamePill.textContent = 'sha256: ' + curTrueName.slice(0, 12) + '..';
    } catch (_) {}
  }

  trueNamePill.addEventListener('click', async () => {
    if (!curTrueName) return;
    try { await navigator.clipboard.writeText('#! /c/' + curTrueName); } catch (_) {}
    const orig = trueNamePill.textContent;
    trueNamePill.textContent = 'Copied #! /c/' + curTrueName.slice(0, 8) + '..';
    setTimeout(() => { trueNamePill.textContent = orig; }, 1400);
  });

  // ---- Safe DOM Builders (Zero Attribute XSS!) ----
  function renderToolButtons() {
    const bar = document.getElementById('inj-bar');
    if (!bar) return;
    bar.textContent = '';
    for (const t of catalogState.tools) {
      const btn = document.createElement('button');
      btn.className = 'tiny inj-btn';
      btn.dataset.inj = t.tag;
      btn.title = t.desc;
      btn.textContent = '+ #! ' + t.tag;
      btn.addEventListener('click', () => toggleCascadeTool(t.tag));
      bar.appendChild(btn);
    }
    syncInjBtns();
  }

  function renderVfsTree() {
    parseCatalog();
    const allNames = Object.keys(spellFiles);
    const listed = new Set();
    vfsTreeEl.textContent = '';

    function appendGroup(title, okColor) {
      const g = document.createElement('div');
      g.className = 'vfs-group';
      if (okColor) g.style.color = 'var(--ok)';
      g.textContent = title;
      vfsTreeEl.appendChild(g);
    }
    function appendItem(f) {
      const sh = H.extractShebangRef(spellFiles[f]);
      const row = document.createElement('div');
      row.className = ['vfs-item', f === viewingFile ? 'viewing' : '', f === runningCart ? 'running' : ''].filter(Boolean).join(' ');
      row.dataset.file = f;
      const dot = document.createElement('span'); dot.className = 'dot';
      const fn = document.createElement('span'); fn.className = 'fname'; fn.textContent = f;
      const tag = document.createElement('span'); tag.className = 'tag';
      tag.textContent = f === 'catalog.spell' ? 'atlas' : (sh ? ('#!' + (sh.length > 10 ? sh.slice(0, 9) + '…' : sh)) : 'floor');
      row.appendChild(dot); row.appendChild(fn); row.appendChild(tag);
      row.addEventListener('click', () => openFile(f, true, isWorldFile(f)));
      vfsTreeEl.appendChild(row);
    }

    for (let si = 0; si < catalogState.shelves.length; si++) {
      const sh = catalogState.shelves[si];
      appendGroup(sh.title, si === 0);
      for (const f of sh.items) { listed.add(f); appendItem(f); }
    }
    const extraWorlds = allNames.filter((f) => !listed.has(f) && isWorldFile(f)).sort();
    if (extraWorlds.length > 0) {
      appendGroup('Live Sea / Sealed', false);
      for (const f of extraWorlds) { listed.add(f); appendItem(f); }
    }
    const layers = allNames.filter((f) => !listed.has(f)).sort((a, b) => {
      if (a === 'catalog.spell') return -1;
      if (b === 'catalog.spell') return 1;
      const ta = catalogState.toolSet.has(a) ? 0 : 1;
      const tb = catalogState.toolSet.has(b) ? 0 : 1;
      return ta !== tb ? ta - tb : a.localeCompare(b);
    });
    appendGroup('Languages & DNA', false);
    for (const f of layers) appendItem(f);

    renderToolButtons();
    if (graphOpen) renderSeaGraph();
  }

  function directParents(fname) {
    const src = spellFiles[fname];
    if (!src) return [];
    const out = [];
    const lines = src.split('\n');
    for (let i = 0; i < lines.length && i < 8; i++) {
      const ln = lines[i].trim();
      if (!ln.startsWith('#!')) break;
      const r = ln.slice(2).trim();
      const t = r ? resolveRefName(r) : null;
      if (t && t !== fname && !out.includes(t)) out.push(t);
    }
    return out;
  }

  function renderSeaGraph() {
    const names = Object.keys(spellFiles);
    const depthMap = new Map();
    function getDepth(f, vis) {
      if (depthMap.has(f)) return depthMap.get(f);
      if (vis.has(f)) return 1;
      vis.add(f);
      const ps = directParents(f);
      const d = ps.length === 0 ? 1 : (1 + Math.max(...ps.map((p) => getDepth(p, vis))));
      depthMap.set(f, d);
      return d;
    }
    for (const f of names) getDepth(f, new Set());

    const activeSpine = new Set([runningCart]);
    const queue = [runningCart];
    while (queue.length > 0) {
      const cur = queue.shift();
      for (const p of directParents(cur)) {
        if (!activeSpine.has(p)) { activeSpine.add(p); queue.push(p); }
      }
    }
    let spineBytes = 0;
    for (const f of activeSpine) spineBytes += (spellFiles[f] || '').length;
    const maxD = Math.max(1, ...Array.from(depthMap.values()));

    graphMetaEl.innerHTML =
      '<span>STANDING ON: <b>' + H.escHtml(runningCart) + '</b></span>' +
      '<span>·</span><span>' + activeSpine.size + ' layers (' + spineBytes.toLocaleString() + ' B leveraged from ' + names.length + '-node Sea)</span>' +
      '<span class="spacer"></span><span style="color:var(--cyan)">Click world to boot · click language to inspect</span>';

    const cols = Array.from({ length: maxD + 1 }, () => []);
    cols[0].push('__FLOOR__');
    for (const f of names) cols[depthMap.get(f)].push(f);
    for (let c = 1; c < cols.length; c++) {
      cols[c].sort((a, b) => (activeSpine.has(a) ? 0 : 1) - (activeSpine.has(b) ? 0 : 1) || a.localeCompare(b));
    }

    const colW = 148, nodeW = 122, nodeH = 22, rowGap = 27, padX = 14, padY = 24;
    const maxRows = Math.max(...cols.map((c) => c.length));
    const svgW = Math.max(620, padX * 2 + cols.length * colW);
    const svgH = Math.max(358, padY * 2 + maxRows * rowGap);
    const pos = new Map();
    for (let c = 0; c < cols.length; c++) {
      const list = cols[c];
      const startY = Math.max(padY, Math.floor((svgH - list.length * rowGap) / 2));
      for (let r = 0; r < list.length; r++) pos.set(list[r], { x: padX + c * colW, y: startY + r * rowGap });
    }

    let dimEdgesSvg = '', hotEdgesSvg = '', nodesSvg = '';
    for (const f of names) {
      const to = pos.get(f);
      const ps = directParents(f);
      for (const p of (ps.length > 0 ? ps : ['__FLOOR__'])) {
        const fr = pos.get(p);
        if (!fr || !to) continue;
        const hot = activeSpine.has(f) && (p === '__FLOOR__' || activeSpine.has(p));
        const x1 = fr.x + nodeW, y1 = fr.y + nodeH / 2, x2 = to.x, y2 = to.y + nodeH / 2, mx = (x1 + x2) / 2;
        const pathSvg = '<path d="M' + x1 + ' ' + y1 + ' C' + mx + ' ' + y1 + ' ' + mx + ' ' + y2 + ' ' + x2 + ' ' + y2 + '" fill="none" stroke="' +
          (hot ? '#ffe066' : '#25324a') + '" stroke-width="' + (hot ? '2.4' : '1') + '" opacity="' + (hot ? '0.96' : '0.55') + '"/>';
        if (hot) hotEdgesSvg += pathSvg; else dimEdgesSvg += pathSvg;
      }
    }
    for (const [id, pt] of pos.entries()) {
      const isFloor = id === '__FLOOR__', hot = isFloor || activeSpine.has(id), isRun = id === runningCart, isView = id === viewingFile && !isRun, isMach = isLayerFile(id);
      const fill = isFloor ? '#12291f' : (isRun ? '#2f2010' : (hot ? '#182b3f' : (isMach ? '#131926' : '#111520')));
      const stroke = isFloor ? '#7bf1a8' : (isRun ? '#e05a2b' : (isView ? '#a78bfa' : (hot ? '#5ce1e6' : '#2c374f')));
      const label = isFloor ? ('[' + host.runtime + ']') : id.replace(/\.spell$/, '');
      const shortLbl = label.length > 16 ? label.slice(0, 15) + '…' : label;
      const titleTxt = isFloor ? 'Translucent Floor substrate' : (id + ' (' + (spellFiles[id] || '').length + ' B)');
      nodesSvg += '<g class="g-node" data-gnode="' + H.escHtml(id) + '"><title>' + H.escHtml(titleTxt) + '</title>' +
        '<rect x="' + pt.x + '" y="' + pt.y + '" width="' + nodeW + '" height="' + nodeH + '" rx="5" fill="' + fill + '" stroke="' + stroke + '" stroke-width="' + (hot || isView ? '1.8' : '1') + '"' + (isView ? ' stroke-dasharray="3,2"' : '') + '/>' +
        '<text x="' + (pt.x + 8) + '" y="' + (pt.y + 15) + '" fill="' + (hot || isView ? '#ffffff' : '#8fa0ba') + '" font-family="ui-monospace,monospace" font-size="10.5">' + H.escHtml(shortLbl) + '</text></g>';
    }
    seaGraphSvg.setAttribute('viewBox', '0 0 ' + svgW + ' ' + svgH);
    seaGraphSvg.setAttribute('width', String(svgW));
    seaGraphSvg.setAttribute('height', String(svgH));
    seaGraphSvg.innerHTML = dimEdgesSvg + hotEdgesSvg + nodesSvg;
    for (const g of seaGraphSvg.querySelectorAll('[data-gnode]')) {
      g.addEventListener('click', () => {
        const id = g.getAttribute('data-gnode');
        if (!id || id === '__FLOOR__') return;
        const isMach = isLayerFile(id);
        openFile(id, true, !isMach);
        if (isMach && graphOpen) {
          graphOpen = false;
          graphWrapEl.classList.remove('open'); codeWrapEl.classList.remove('hidden');
          graphBtn.classList.remove('active'); graphBtn.textContent = '✦ Sea Graph';
        }
      });
    }
  }

  graphBtn.addEventListener('click', () => {
    graphOpen = !graphOpen;
    graphWrapEl.classList.toggle('open', graphOpen);
    codeWrapEl.classList.toggle('hidden', graphOpen);
    graphBtn.classList.toggle('active', graphOpen);
    graphBtn.textContent = graphOpen ? '✦ Code View' : '✦ Sea Graph';
    if (graphOpen) renderSeaGraph();
  });

  function renderTowerAndShebang() {
    const tower = computeStaticTower(viewingFile);
    towerBarEl.textContent = '';
    const rib = document.createElement('span');
    rib.className = 'tower-node ribosome';
    rib.textContent = '[' + host.runtime + (host.isolatedWorker ? ' worker' : '') + ']';
    towerBarEl.appendChild(rib);
    for (const f of tower) {
      const sep = document.createElement('span'); sep.className = 'tower-sep'; sep.textContent = '›';
      const nd = document.createElement('span');
      nd.className = 'tower-node' + (f === viewingFile ? ' current' : '');
      nd.textContent = f;
      nd.addEventListener('click', () => openFile(f, true, false));
      towerBarEl.appendChild(sep); towerBarEl.appendChild(nd);
    }
    if (viewingFile !== runningCart) {
      const sp = document.createElement('span'); sp.className = 'spacer';
      const br = document.createElement('button'); br.className = 'tiny'; br.textContent = 'Running: ' + runningCart + ' ↩';
      br.addEventListener('click', () => openFile(runningCart, true, false));
      towerBarEl.appendChild(sp); towerBarEl.appendChild(br);
    }

    const ref = H.extractShebangRef(tapeEl.value);
    const target = ref ? resolveRefName(ref) : null;
    if (ref && target) {
      shebangBarEl.classList.add('visible');
      shebangBarEl.textContent = '';
      const lbl = document.createElement('span'); lbl.textContent = '↳ Line 1 delegates to';
      const lnk = document.createElement('span'); lnk.className = 'shebang-link'; lnk.textContent = '#! ' + ref + ' → ' + target + ' ↗';
      lnk.addEventListener('click', () => openFile(target, true, false));
      const pk = document.createElement('button'); pk.className = 'tiny'; pk.textContent = peekOpen ? '▾ Hide Peek' : '▸ Peek Inline';
      pk.addEventListener('click', () => { peekOpen = !peekOpen; renderTowerAndShebang(); });
      shebangBarEl.appendChild(lbl); shebangBarEl.appendChild(lnk); shebangBarEl.appendChild(pk);

      if (peekOpen) {
        const psrc = spellFiles[target] || '';
        const pref = H.extractShebangRef(psrc);
        const ptgt = pref ? resolveRefName(pref) : null;
        peekDrawerEl.classList.add('open');
        peekDrawerEl.textContent = '';
        const hd = document.createElement('div'); hd.className = 'peek-head';
        const hs = document.createElement('span'); hs.textContent = 'PEEK: ' + target + ' (' + psrc.split('\n').length + ' lines)';
        const be = document.createElement('button'); be.className = 'tiny'; be.textContent = 'Open & Edit ' + target + ' ↗';
        be.addEventListener('click', () => openFile(target, true, false));
        hd.appendChild(hs); hd.appendChild(be);
        if (ptgt) {
          const bp = document.createElement('button'); bp.className = 'tiny'; bp.textContent = 'Jump parent #! ' + pref + ' → ' + ptgt;
          bp.addEventListener('click', () => openFile(ptgt, true, false));
          hd.appendChild(bp);
        }
        peekDrawerEl.appendChild(hd);
        peekDrawerEl.appendChild(document.createTextNode(psrc));
      } else {
        peekDrawerEl.classList.remove('open');
      }
    } else {
      shebangBarEl.classList.remove('visible');
      peekDrawerEl.classList.remove('open');
      peekOpen = false;
    }
  }

  function renderProvenanceStrip() {
    provStripEl.textContent = '';
    const pins = (liveMeta.pins || []).join(', ') || 'none';
    const c1 = document.createElement('span'); c1.className = 'chip meta'; c1.textContent = liveMeta.clocks || 'event-driven';
    const c2 = document.createElement('span'); c2.className = 'chip meta'; c2.textContent = 'pins: [' + pins + ']';
    provStripEl.appendChild(c1); provStripEl.appendChild(c2);

    for (const [rd, orig] of (liveMeta.readers || [])) {
      const ch = document.createElement('span');
      ch.className = 'chip reader';
      ch.title = 'Click to jump to reader in ' + orig;
      ch.textContent = 'reader ' + rd + ' ← ' + String(orig).replace('.spell', '');
      ch.addEventListener('click', () => jumpToSymbol(orig, rd));
      provStripEl.appendChild(ch);
    }
    for (const [op, orig] of (liveMeta.ops || []).slice(0, 7)) {
      if (orig && spellFiles[orig] !== undefined) {
        const ch = document.createElement('span');
        ch.className = 'chip op';
        ch.title = 'Click to jump to ' + op + ' in ' + orig;
        ch.textContent = op + ' ← ' + String(orig).replace('.spell', '');
        ch.addEventListener('click', () => jumpToSymbol(orig, op));
        provStripEl.appendChild(ch);
      }
    }
  }

  function jumpToSymbol(targetFile, sym) {
    const resolved = resolveRefName(targetFile);
    if (!resolved) return;
    openFile(resolved, true, false);
    const lines = (spellFiles[resolved] || '').split('\n');
    let hitLine = -1;
    for (let i = 0; i < lines.length; i++) {
      const ln = lines[i];
      if (ln.trim().startsWith(';')) continue;
      if (ln.includes('reader ' + sym) || ln.includes('opcode ' + sym) || ln.includes('def ' + sym) || ln.includes('(defn ' + sym)) {
        hitLine = i; break;
      }
    }
    if (hitLine < 0) {
      for (let i = 0; i < lines.length; i++) { if (lines[i].includes(sym)) { hitLine = i; break; } }
    }
    if (hitLine < 0) hitLine = 0;
    let pos = 0;
    for (let i = 0; i < hitLine; i++) pos += lines[i].length + 1;
    tapeEl.focus();
    tapeEl.setSelectionRange(pos, pos + (lines[hitLine] || '').length);
    tapeEl.scrollTop = Math.max(0, hitLine * 19 - 80);
    syncScroll();
    castStatus.textContent = 'Jumped to ' + sym + ' in ' + resolved + ':' + (hitLine + 1);
  }

  tapeEl.addEventListener('click', (e) => {
    if (!e.ctrlKey && !e.metaKey) return;
    const pos = tapeEl.selectionStart || 0, src = tapeEl.value;
    const lineStart = src.lastIndexOf('\n', pos - 1) + 1;
    const lineEnd = src.indexOf('\n', pos);
    const line = src.slice(lineStart, lineEnd < 0 ? src.length : lineEnd);
    if (line.startsWith('#!')) {
      const tgt = resolveRefName(line.slice(2).trim().split(/[ \t]+/)[0]);
      if (tgt) { openFile(tgt, true, false); return; }
    }
    let a = pos, b = pos;
    const isTok = (c) => c && /[A-Za-z0-9_.*?!@-]/.test(c);
    while (a > 0 && isTok(src[a - 1])) a--;
    while (b < src.length && isTok(src[b])) b++;
    const tok = src.slice(a, b);
    if (!tok) return;
    for (const [rd, orig] of (liveMeta.readers || [])) {
      if (tok === rd || (rd.endsWith('.') && tok.startsWith(rd))) { jumpToSymbol(orig, rd); return; }
    }
    for (const [op, orig] of (liveMeta.ops || [])) {
      if (tok === op && orig) { jumpToSymbol(orig, op); return; }
    }
    if (line.trim().startsWith('use ')) {
      const tgt = resolveRefName(line.trim().slice(4).trim());
      if (tgt) openFile(tgt, true, false);
    }
  });

  function syncInjBtns() {
    const lines = (tapeEl.value || '').split('\n');
    const active = new Set();
    for (let i = 0; i < lines.length && i < 8; i++) {
      const ln = lines[i].trim();
      if (!ln.startsWith('#!')) break;
      active.add(ln.slice(2).trim().replace(/\.spell$/, ''));
    }
    for (const btn of document.querySelectorAll('.inj-btn')) {
      const tag = btn.dataset.inj, on = active.has(tag);
      btn.classList.toggle('active', on);
      btn.textContent = (on ? '✓ #! ' : '+ #! ') + tag;
    }
  }

  async function toggleCascadeTool(tag) {
    if (!viewingFile || isLayerFile(viewingFile)) return;
    const lines = (tapeEl.value || '').split('\n');
    let headEnd = 0, foundIdx = -1;
    while (headEnd < lines.length && lines[headEnd].trim().startsWith('#!')) {
      if (lines[headEnd].trim().slice(2).trim().replace(/\.spell$/, '') === tag) foundIdx = headEnd;
      headEnd++;
    }
    if (foundIdx >= 0) lines.splice(foundIdx, 1);
    else {
      const wantPrio = catalogState.toolPrio[tag] ?? 2;
      let insAt = 0;
      while (insAt < headEnd) {
        const curPrio = catalogState.toolPrio[lines[insAt].trim().slice(2).trim().replace(/\.spell$/, '')] ?? 99;
        if (curPrio > wantPrio) break;
        insAt++;
      }
      lines.splice(insAt, 0, '#! ' + tag);
    }
    const nextSrc = lines.join('\n');
    tapeEl.value = nextSrc;
    saveToVfs(viewingFile, nextSrc);
    await bootCartridge(viewingFile);
    syncInjBtns();
  }

  function syncXrayBtn(on) {
    xrayBtn.classList.toggle('active', Boolean(on));
    xrayBtn.textContent = on ? 'Exit X-Ray' : '80×25 X-Ray';
  }

  function showErr(msg) {
    if (!msg) { errBox.style.display = 'none'; errBox.textContent = ''; return; }
    errBox.style.display = 'block';
    errBox.textContent = msg;
  }

  async function updateUrlBadge(src, pushHash) {
    const tok = await H.compressSpell(src);
    const prefix = document.body.classList.contains('veil-dropped') ? '#play=' : '#s=';
    const hashStr = prefix + tok;
    urlBytesEl.textContent = 'URL: ' + hashStr.length + ' B' + (hashStr.length <= 1024 ? ' (< 1 KB!)' : '');
    if (pushHash) history.replaceState(null, '', hashStr);
    return tok;
  }

  function saveToVfs(fname, src) {
    spellFiles[fname] = src;
    indexCas(src, fname);
  }

  let bootGen = 0;

  async function bootCartridge(fname) {
    const myGen = ++bootGen;
    showErr('');
    paused = true;
    updateWasmPill(null);
    const t0 = performance.now();
    try {
      const src = spellFiles[fname];
      if (src === undefined) throw new Error('E_NOT_FOUND: missing VFS file ' + fname);
      const extras = await preResolveSea(src);
      if (myGen !== bootGen) return false;
      const allVfs = Object.assign({}, spellFiles, extras);
      const casObj = Object.fromEntries(casMap.entries());
      const res = await host.boot(src, fname, allVfs, casObj);
      if (myGen !== bootGen) return false;
      const info = res.meta || {};
      runningCart = fname;
      hasTickLoop = Boolean(info.tick);
      liveMeta = info;
      paused = false;
      syncXrayBtn(false);
      const dt = performance.now() - t0;
      if (!hasTickLoop) fpsPill.textContent = (liveMeta.clocks || 'Event-driven') + ' (' + dt.toFixed(1) + ' ms)';
      renderVfsTree();
      renderTowerAndShebang();
      renderProvenanceStrip();
      renderMirrorAndGutter();
      syncInjBtns();
      previewTrueNameBadge(tapeEl.value);
      castStatus.textContent = 'Booted ' + fname + ' (' + src.length + ' B)';
      return true;
    } catch (e) {
      if (myGen !== bootGen) return false;
      showErr(String(e && e.message || e));
      castStatus.textContent = '';
      renderVfsTree();
      renderTowerAndShebang();
      renderMirrorAndGutter();
      return false;
    }
  }

  async function openFile(fname, pushHistory, alsoBoot) {
    if (spellFiles[fname] === undefined) return;
    if (viewingFile && viewingFile !== fname && spellFiles[viewingFile] !== undefined) {
      saveToVfs(viewingFile, tapeEl.value);
    }
    viewingFile = fname;
    peekOpen = false;
    if (navHist.length === 0 || (pushHistory && navHist[navIdx] !== fname)) {
      navHist = navHist.slice(0, navIdx + 1);
      navHist.push(fname);
      navIdx = navHist.length - 1;
    }
    tapeEl.value = spellFiles[fname];
    tapeEl.scrollTop = 0;
    syncScroll();
    previewTrueNameBadge(tapeEl.value);
    updateUrlBadge(tapeEl.value, false);
    if (alsoBoot) {
      await bootCartridge(fname);
    } else {
      renderVfsTree();
      renderTowerAndShebang();
      renderMirrorAndGutter();
      if (isLayerFile(fname)) {
        castStatus.textContent = fname === 'catalog.spell'
          ? 'Editing Sea Atlas catalog.spell (Ctrl+Enter reloads shelves live)'
          : 'Editing layer ' + fname + ' (Ctrl+Enter saves & reboots ' + runningCart + ')';
      }
    }
  }

  async function bootFromSeaRef(ref) {
    showErr('');
    castStatus.textContent = 'Resolving ' + ref + ' across Sea...';
    try {
      const fetched = await fetchOneSeaRef(ref);
      await preResolveSea(fetched.raw);
      await openFile(fetched.name, true, true);
      castStatus.textContent = 'Booted ' + fetched.name + ' from [' + fetched.source + ']';
      return true;
    } catch (e) {
      showErr(String(e && e.message || e));
      castStatus.textContent = '';
      return false;
    }
  }

  document.getElementById('btn-sea-boot').addEventListener('click', () => { const r = seaInput.value.trim(); if (r) bootFromSeaRef(r); });
  seaInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') { const r = seaInput.value.trim(); if (r) bootFromSeaRef(r); } });
  document.getElementById('btn-sea-gh-demo').addEventListener('click', () => {
    const ref = 'gh:fcecin/spell@main/ext/spell/spells/budget.csv.spell';
    seaInput.value = ref;
    bootFromSeaRef(ref);
  });

  document.getElementById('btn-cast').addEventListener('click', async () => {
    saveToVfs(viewingFile, tapeEl.value);
    if (viewingFile === 'catalog.spell') {
      renderVfsTree();
      castStatus.textContent = 'Reloaded Sea Atlas (catalog.spell) live!';
      return;
    }
    const target = isLayerFile(viewingFile) ? runningCart : viewingFile;
    if (await bootCartridge(target)) {
      await updateUrlBadge(spellFiles[runningCart], true);
      if (isLayerFile(viewingFile)) castStatus.textContent = 'Saved ' + viewingFile + ' & rebooted ' + runningCart + ' live!';
      canvas.focus();
    }
  });

  document.getElementById('btn-new-spell').addEventListener('click', () => {
    const raw = prompt('New .spell filename (e.g. my-world.spell, my-sheet.csv.spell):', 'custom.spell');
    if (!raw) return;
    const nm = sanitizeVfsName(raw);
    if (spellFiles[nm] === undefined) {
      const tmpl = nm.includes('.csv.')
        ? '#! csv-sheet\nItem,Qty,Price,Total\nWidget,4,250,=B1*C1\nTotal,,,=SUM(D1:D1)\n'
        : nm.includes('.md.')
          ? '#! md\n# New Living Note\n\nWrite calm prose here.\n'
          : '#! crt\n; New custom spell\nhw.mode "video" 320 200\non draw () {\n  hw.clear "#0b1020"\n  hw.text 24 90 "HELLO FROM ' + nm.toUpperCase() + '" "#5ce1e6" 1 "8x8"\n}\n';
      saveToVfs(nm, tmpl);
    }
    openFile(nm, true, true);
  });

  document.getElementById('btn-nav-back').addEventListener('click', () => { if (navIdx > 0) { navIdx--; openFile(navHist[navIdx], false, false); } });
  document.getElementById('btn-nav-fwd').addEventListener('click', () => { if (navIdx < navHist.length - 1) { navIdx++; openFile(navHist[navIdx], false, false); } });

  xrayBtn.addEventListener('click', async () => {
    try {
      const res = await host.toggleXray();
      hasTickLoop = Boolean(res.tick);
      syncXrayBtn(res.on);
      if (!hasTickLoop) fpsPill.textContent = 'Event-driven (0% idle)';
      canvas.focus();
    } catch (e) { showErr(String(e && e.message || e)); }
  });

  tapeEl.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); document.getElementById('btn-cast').click(); }
    else if (e.key === 'Tab') {
      e.preventDefault();
      const s = tapeEl.selectionStart, end = tapeEl.selectionEnd;
      tapeEl.value = tapeEl.value.slice(0, s) + '  ' + tapeEl.value.slice(end);
      tapeEl.selectionStart = tapeEl.selectionEnd = s + 2;
      renderMirrorAndGutter();
    }
  });

  let inputDebounce = null;
  tapeEl.addEventListener('input', () => {
    spellFiles[viewingFile] = tapeEl.value;
    renderMirrorAndGutter();
    renderTowerAndShebang();
    if (inputDebounce) clearTimeout(inputDebounce);
    inputDebounce = setTimeout(() => {
      previewTrueNameBadge(tapeEl.value);
      updateUrlBadge(tapeEl.value, false);
    }, 300);
  });

  async function copyShareUrl(modePrefix, btn) {
    const tok = await H.compressSpell(spellFiles[runningCart] || tapeEl.value);
    const full = location.origin + location.pathname + '#' + modePrefix + '=' + tok;
    history.replaceState(null, '', '#' + modePrefix + '=' + tok);
    urlBytesEl.textContent = 'URL: ' + ('#' + modePrefix + '=' + tok).length + ' B';
    try { await navigator.clipboard.writeText(full); } catch (_) {}
    const orig = btn.textContent;
    btn.textContent = 'Copied! (' + tok.length + ' B)';
    setTimeout(() => { btn.textContent = orig; }, 1600);
  }
  document.getElementById('btn-copy-play').addEventListener('click', (e) => copyShareUrl('play', e.target));
  document.getElementById('btn-copy-work').addEventListener('click', (e) => copyShareUrl('s', e.target));

  function syncVeilBtn() { veilBtn.textContent = document.body.classList.contains('veil-dropped') ? 'Show IDE' : 'Full CRT'; }
  veilBtn.addEventListener('click', () => { document.body.classList.toggle('veil-dropped'); syncVeilBtn(); });
  soundBtn.addEventListener('click', () => {
    const on = host.audio.setEnabled(!host.audio.isEnabled());
    soundBtn.textContent = 'SFX: ' + (on ? 'ON' : 'OFF');
  });

  function handleInputErr(err) {
    paused = true;
    showErr(String(err && err.message || err));
  }
  function sendKey(act, e) {
    if (paused) return;
    const k = H.normKey(e);
    if (['space','left','right','up','down','tab','backspace','home'].includes(k)) e.preventDefault();
    const txt = (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) ? e.key : '';
    host.sendKey(k, act, txt).then(() => { dirty = true; }).catch(handleInputErr);
  }
  canvas.addEventListener('keydown', (e) => sendKey('down', e));
  canvas.addEventListener('keyup', (e) => sendKey('up', e));
  function canvasPos(e) {
    const r = canvas.getBoundingClientRect();
    return [Math.floor((e.clientX - r.left) * canvas.width / r.width), Math.floor((e.clientY - r.top) * canvas.height / r.height)];
  }
  canvas.addEventListener('mousedown', (e) => {
    if (paused) return;
    canvas.focus();
    const [x, y] = canvasPos(e);
    host.sendMouse('down', e.button===0?1:(e.button===1?2:3), x, y).then(() => { dirty = true; }).catch(handleInputErr);
  });
  canvas.addEventListener('mouseup', (e) => {
    if (paused) return;
    const [x, y] = canvasPos(e);
    host.sendMouse('up', e.button===0?1:(e.button===1?2:3), x, y).then(() => { dirty = true; }).catch(handleInputErr);
  });
  canvas.addEventListener('mousemove', (e) => { if (!paused) pendingMove = canvasPos(e); });

  let bootedFromUrl = false;
  let urlBootErr = '';
  const h = location.hash || '';
  if (h.startsWith('#gh=')) {
    const ref = 'gh:' + decodeURIComponent(h.slice(4));
    seaInput.value = ref;
    bootedFromUrl = await bootFromSeaRef(ref);
  } else if (h.startsWith('#c=')) {
    const ref = '/c/' + decodeURIComponent(h.slice(3)).replace(/^\/c\//, '');
    seaInput.value = ref;
    bootedFromUrl = await bootFromSeaRef(ref);
  } else if (h.startsWith('#web=')) {
    const ref = 'web:' + decodeURIComponent(h.slice(5));
    seaInput.value = ref;
    bootedFromUrl = await bootFromSeaRef(ref);
  } else if (h.startsWith('#play=') || h.startsWith('#s=')) {
    const isPlay = h.startsWith('#play=');
    try {
      const decoded = await H.decompressSpell(h.slice(isPlay ? 6 : 3));
      saveToVfs('url.spell', decoded);
      if (isPlay) { document.body.classList.add('veil-dropped'); syncVeilBtn(); }
      await openFile('url.spell', true, true);
      await updateUrlBadge(decoded, false);
      bootedFromUrl = true;
    } catch (e) { urlBootErr = 'Failed to decode URL spell: ' + String(e && e.message || e); }
  }
  if (!bootedFromUrl) {
    await openFile('tiny_1kb.spell', false, true);
    await updateUrlBadge(spellFiles['tiny_1kb.spell'], false);
    if (urlBootErr) showErr(urlBootErr);
  }

  H.createFixedLoop({
    fps: 60,
    isActive: () => !paused,
    hasTickLoop: () => hasTickLoop,
    getStepMs: () => (liveMeta && liveMeta.fps >= 60) ? (1000 / 60) : (1000 / 30),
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
      fpsPill.textContent = fps + ' FPS (' + avgMs.toFixed(1) + ' ms/f)';
    },
    onIdleStep(dt) {
      fpsPill.textContent = (liveMeta.clocks || 'Event-driven') + ' (' + dt.toFixed(1) + ' ms/f)';
    },
    onError(e) {
      paused = true;
      showErr(String(e && e.message || e));
    },
  });

  window.__SPELL_WEB__ = {
    get runtime() { return host.runtime; },
    get isolatedWorker() { return host.isolatedWorker; },
    openFile,
    bootCartridge,
    bootFromSeaRef,
    saveToVfs,
    spellFiles,
    casMap,
    cloudSurfaces: host.cloudSurfaces,
    getLastWasmMeta: () => lastWasmMeta,
    vmSha256: H.sha256Str,
    injectRoomMsg: (msg) => host.injectRoomMsg(msg),
    getViewing: () => viewingFile,
    getRunning: () => runningCart,
    compress: H.compressSpell,
    decompress: H.decompressSpell,
    bootedFromUrl,
    ready: true,
  };
})();
