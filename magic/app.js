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
  const isLoopbackOrigin = (
    location.hostname === '127.0.0.1' ||
    location.hostname === 'localhost' ||
    location.hostname === '[::1]' ||
    location.hostname === '::1' ||
    location.protocol === 'file:'
  );
  const isLocalHost = !REMOTE && (
    location.hostname === '127.0.0.1' ||
    location.hostname === 'localhost' ||
    location.hostname === '[::1]' ||
    location.hostname === '::1'
  ) && location.protocol.startsWith('http');

  // ---- Private Persistent Phantom-Localhost Machine ID (Zero Shared Rooms!) ----
  function getOrCreateMachineId() {
    const valid = (s) => (/^[a-f0-9]{16,32}$/.test(String(s || '')) ? String(s) : '');
    if (isLoopbackOrigin) {
      const qsId = valid(params.get('m'));
      if (qsId) return qsId;
    }
    try {
      const saved = valid(localStorage.getItem('spell-machine-id-v1'));
      if (saved) return saved;
    } catch (_) {}
    const bytes = new Uint8Array(12);
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i++) bytes[i] = (Math.random() * 256) | 0;
    }
    let id = '';
    for (let i = 0; i < bytes.length; i++) id += bytes[i].toString(16).padStart(2, '0');
    try { localStorage.setItem('spell-machine-id-v1', id); } catch (_) {}
    return id;
  }

  const machineId = getOrCreateMachineId();
  const serviceBase = REMOTE ? String(REMOTE.base || '').replace(/\/$/, '') : '';
  const wsProto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  const machineWsUrl = REMOTE
    ? (wsProto + location.host + serviceBase + '/ws?m=' + encodeURIComponent(machineId))
    : (isLocalHost ? ('ws://' + location.host + '/ws?m=' + encodeURIComponent(machineId)) : null);
  const machineMcpUrl = (REMOTE || isLocalHost)
    ? (location.origin + serviceBase + '/m/' + encodeURIComponent(machineId) + '/mcp')
    : '';

  // Stamp exact private machine MCP manifest in DOM for browser agents/extensions
  try {
    const manEl = document.getElementById('magic-agent-manifest');
    if (manEl && machineMcpUrl) {
      const man = JSON.parse(manEl.textContent || '{}');
      man.machine_id = machineId;
      man.mcp_url = machineMcpUrl;
      manEl.textContent = JSON.stringify(man);
    }
  } catch (_) {}

  // Content-addressed file index: strictly SHA-256 verified (NEVER trust unverified payload.hashes!)
  const rawSpellsIn = (PAYLOAD && PAYLOAD.spells && typeof PAYLOAD.spells === 'object' && !Array.isArray(PAYLOAD.spells))
    ? PAYLOAD.spells : {};
  const verifiedCore = Object.create(null);
  const pinnedCasKeys = new Set();
  const casMap = new Map();
  const hashToName = new Map();
  let dynamicCasBytes = 0;
  const MAX_RAM_CAS_BYTES = 16 * 1024 * 1024;
  const MAX_RAM_CAS_ENTRIES = 512;

  for (const [fn, txt] of Object.entries(rawSpellsIn)) {
    if (typeof txt !== 'string') throw new Error('E_BAD_PACK: non-string spell entry ' + fn);
    const h = H.sha256Str(txt);
    if (PAYLOAD.hashes && PAYLOAD.hashes[fn] && PAYLOAD.hashes[fn] !== h) {
      throw new Error('E_INTEGRITY: digest mismatch for ' + fn);
    }
    verifiedCore[fn] = txt;
    casMap.set(h, txt);
    pinnedCasKeys.add(h);
    hashToName.set(h, fn);
  }
  const coreSpells = Object.freeze(verifiedCore);
  const packSpells = Object.create(null);
  let castOverlay = Object.create(null);

  function putRamCas(h, txt, pin = false) {
    if (!/^[0-9a-f]{64}$/.test(h) || typeof txt !== 'string') return;
    if (pin) pinnedCasKeys.add(h);
    if (casMap.has(h)) {
      if (!pinnedCasKeys.has(h)) {
        const prev = casMap.get(h);
        casMap.delete(h);
        casMap.set(h, prev);
      }
      return;
    }
    const sz = txt.length * 2;
    if (!pinnedCasKeys.has(h)) {
      dynamicCasBytes += sz;
      while (dynamicCasBytes > MAX_RAM_CAS_BYTES || (casMap.size - pinnedCasKeys.size) >= MAX_RAM_CAS_ENTRIES) {
        let evicted = false;
        for (const [ek, ev] of casMap.entries()) {
          if (pinnedCasKeys.has(ek)) continue;
          casMap.delete(ek);
          dynamicCasBytes = Math.max(0, dynamicCasBytes - (ev.length * 2));
          evicted = true;
          break;
        }
        if (!evicted) break;
      }
    }
    casMap.set(h, txt);
  }

  const rawPackHash = (PAYLOAD && typeof PAYLOAD.pack_hash === 'string' && /^[0-9a-f]{64}$/.test(PAYLOAD.pack_hash))
    ? PAYLOAD.pack_hash
    : ((REMOTE && typeof REMOTE.pack === 'string' && /^\/c\/[0-9a-f]{64}$/.test(REMOTE.pack)) ? REMOTE.pack.slice(3) : '');
  const isUntrustedPack = Boolean(
    PAYLOAD && (
      PAYLOAD.pack_untrusted === true ||
      (PAYLOAD.pack_hash && PAYLOAD.default_pack_hash && PAYLOAD.pack_hash !== PAYLOAD.default_pack_hash)
    )
  );
  const untrustedPackNs = isUntrustedPack ? ('pack:' + (rawPackHash || 'untrusted') + ':') : '';
  const hasImmutableHash = (h) => h.startsWith('#play=') || h.startsWith('#c=') || h.startsWith('#gh=');
  const initialHash = String(location.hash || '');

  let dirty = true;
  let paused = false;
  let hasTickLoop = false;
  let pendingMove = null;
  let curWorld = null;
  let lastWasmMeta = null;
  let lastFpsText = '';
  let lastError = '';
  let sseConnected = false;
  let viewingImmutable = isUntrustedPack || hasImmutableHash(initialHash);
  let openedImmutableUrl = isUntrustedPack || hasImmutableHash(initialHash);
  let lastCastKey = '';
  let onMachineMsgRef = null;

  // ---- Tier-0 Persistent Browser IndexedDB (`spell-cas-v1` v3: blobs + machine + kv + spell_id_v1) ----
  const IDB_NAME = 'spell-cas-v1';
  const IDB_STORE = 'blobs';
  const IDB_MACHINE = 'machine';
  const IDB_KV = 'kv';
  const IDB_ID = 'spell_id_v1';
  const IDB_MAX_BYTES = 32 * 1024 * 1024;
  const MAX_PACK_DECOMPRESS_BYTES = 16 * 1024 * 1024;
  const MAX_STORE_TOTAL_BYTES = 65536;
  const MAX_STORE_VALUE_BYTES = 4095;
  const MAX_STORE_KEY_BYTES = 128;
  const MAX_RPC_RES_BYTES = 32000;
  const LKG_LS_KEY = 'spell-lkg-booting-v1:' + machineId;
  let idbPromise = null;
  let idbEnabled = false;
  let idbApproxBytes = 0;
  let idbBytesSeeded = false;
  let idbEvicting = false;
  const enc = new TextEncoder();

  function openCasDb() {
    if (idbPromise) return idbPromise;
    if (typeof indexedDB === 'undefined') {
      idbPromise = Promise.resolve(null);
      return idbPromise;
    }
    idbPromise = new Promise((resolve) => {
      try {
        const req = indexedDB.open(IDB_NAME, 3);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(IDB_STORE)) {
            const st = db.createObjectStore(IDB_STORE, { keyPath: 'sha' });
            st.createIndex('atime', 'atime', { unique: false });
          }
          if (!db.objectStoreNames.contains(IDB_MACHINE)) {
            db.createObjectStore(IDB_MACHINE, { keyPath: 'id' });
          }
          if (!db.objectStoreNames.contains(IDB_KV)) {
            db.createObjectStore(IDB_KV, { keyPath: 'k' });
          }
          if (!db.objectStoreNames.contains(IDB_ID)) {
            db.createObjectStore(IDB_ID, { keyPath: 'id' });
          }
        };
        req.onsuccess = () => { idbEnabled = true; resolve(req.result); };
        req.onerror = () => resolve(null);
      } catch (_) { resolve(null); }
    });
    return idbPromise;
  }

  async function idbGet(sha) {
    const db = await openCasDb();
    if (!db) return null;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_STORE, 'readonly');
        const req = tx.objectStore(IDB_STORE).get(sha);
        req.onsuccess = () => resolve(req.result && typeof req.result.text === 'string' ? req.result.text : null);
        req.onerror = () => resolve(null);
      } catch (_) { resolve(null); }
    });
  }

  async function idbDelete(sha) {
    const db = await openCasDb();
    if (!db) return;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_STORE, 'readwrite');
        tx.objectStore(IDB_STORE).delete(sha);
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      } catch (_) { resolve(); }
    });
  }

  async function idbEvictIfNeeded(db) {
    if (idbEvicting) return;
    idbEvicting = true;
    try {
      await new Promise((resolve) => {
        try {
          const tx = db.transaction(IDB_STORE, 'readwrite');
          const st = tx.objectStore(IDB_STORE);
          const req = st.getAll();
          req.onsuccess = () => {
            const rows = Array.isArray(req.result) ? req.result : [];
            let total = 0;
            for (const r of rows) total += Number(r.bytes) || 0;
            if (total > IDB_MAX_BYTES) {
              rows.sort((a, b) => (Number(a.atime) || 0) - (Number(b.atime) || 0));
              for (const r of rows) {
                if (total <= IDB_MAX_BYTES) break;
                st.delete(r.sha);
                total = Math.max(0, total - (Number(r.bytes) || 0));
              }
            }
            idbApproxBytes = total;
            idbBytesSeeded = true;
          };
          tx.oncomplete = () => resolve();
          tx.onerror = () => resolve();
        } catch (_) { resolve(); }
      });
    } finally {
      idbEvicting = false;
    }
  }

  async function idbPut(sha, text) {
    const db = await openCasDb();
    if (!db || !/^[0-9a-f]{64}$/.test(sha)) return false;
    const bytes = enc.encode(text).byteLength;
    if (bytes > 2 * 1024 * 1024) return false;
    await new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_STORE, 'readwrite');
        tx.objectStore(IDB_STORE).put({ sha, text, bytes, atime: Date.now() });
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      } catch (_) { resolve(); }
    });
    idbApproxBytes += bytes;
    if (!idbBytesSeeded || idbApproxBytes > IDB_MAX_BYTES) {
      await idbEvictIfNeeded(db);
    }
    return true;
  }

  async function idbStats() {
    const db = await openCasDb();
    if (!db) return { count: 0, bytes: 0 };
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_STORE, 'readonly');
        const req = tx.objectStore(IDB_STORE).getAll();
        req.onsuccess = () => {
          const rows = Array.isArray(req.result) ? req.result : [];
          let bytes = 0;
          for (const r of rows) bytes += Number(r.bytes) || 0;
          idbApproxBytes = bytes;
          idbBytesSeeded = true;
          resolve({ count: rows.length, bytes });
        };
        req.onerror = () => resolve({ count: 0, bytes: 0 });
      } catch (_) { resolve({ count: 0, bytes: 0 }); }
    });
  }

  // Persistent phantom-localhost machine state (`active` / `previous` / `lkg_booting` + app `kv` disk)
  async function loadMachineSlot(slotKey) {
    const db = await openCasDb();
    if (!db) return null;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_MACHINE, 'readonly');
        const req = tx.objectStore(IDB_MACHINE).get(slotKey);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => resolve(null);
      } catch (_) { resolve(null); }
    });
  }

  async function saveMachineSlot(slotKey, rec) {
    const db = await openCasDb();
    if (!db) return;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_MACHINE, 'readwrite');
        tx.objectStore(IDB_MACHINE).put(Object.assign({}, rec, { id: slotKey }));
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      } catch (_) { resolve(); }
    });
  }

  async function deleteMachineSlot(slotKey) {
    const db = await openCasDb();
    if (!db) return;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_MACHINE, 'readwrite');
        tx.objectStore(IDB_MACHINE).delete(slotKey);
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      } catch (_) { resolve(); }
    });
  }

  async function loadSavedMachineState() {
    const rec = await loadMachineSlot('current:' + machineId);
    return (rec && rec.source) ? rec : null;
  }

  async function saveMachineState(rec) {
    return saveMachineSlot('current:' + machineId, rec);
  }

  async function clearMachineState() {
    return deleteMachineSlot('current:' + machineId);
  }

  async function loadPreviousMachineState() {
    const rec = await loadMachineSlot('previous:' + machineId);
    return (rec && rec.source) ? rec : null;
  }

  async function savePreviousMachineState(rec) {
    return saveMachineSlot('previous:' + machineId, rec);
  }

  async function clearPreviousMachineState() {
    return deleteMachineSlot('previous:' + machineId);
  }

  function setLkgBooting(sha) {
    const clean = /^[0-9a-f]{64}$/.test(String(sha || '')) ? String(sha) : '';
    if (!clean) return;
    try { localStorage.setItem(LKG_LS_KEY, clean); } catch (_) {}
    saveMachineSlot('lkg_booting:' + machineId, { sha256: clean, ts: Date.now() }).catch(() => {});
  }

  function clearLkgBooting() {
    try {
      if (typeof localStorage.removeItem === 'function') localStorage.removeItem(LKG_LS_KEY);
      else localStorage.setItem(LKG_LS_KEY, '');
    } catch (_) {}
    deleteMachineSlot('lkg_booting:' + machineId).catch(() => {});
  }

  async function readLkgBooting() {
    try {
      const ls = String(localStorage.getItem(LKG_LS_KEY) || '');
      if (/^[0-9a-f]{64}$/.test(ls)) return ls;
    } catch (_) {}
    const rec = await loadMachineSlot('lkg_booting:' + machineId);
    const idbSha = rec ? String(rec.sha256 || '') : '';
    return /^[0-9a-f]{64}$/.test(idbSha) ? idbSha : '';
  }

  // ---- Zero-Custody Sovereign Cryptographic Identity (`spell_id_v1` outside Event Horizon) ----
  function bytesToHex(u8) {
    let out = '';
    for (let i = 0; i < u8.length; i++) out += u8[i].toString(16).padStart(2, '0');
    return out;
  }

  async function loadOrMintIdentity() {
    const db = await openCasDb();
    let saved = null;
    if (db && db.objectStoreNames && db.objectStoreNames.contains(IDB_ID)) {
      saved = await new Promise((resolve) => {
        try {
          const tx = db.transaction(IDB_ID, 'readonly');
          const req = tx.objectStore(IDB_ID).get('sovereign');
          req.onsuccess = () => resolve(req.result || null);
          req.onerror = () => resolve(null);
        } catch (_) { resolve(null); }
      });
    }
    if (saved && /^[0-9a-f]{64}$/.test(String(saved.pub || ''))) {
      return { pub: String(saved.pub), alg: String(saved.alg || 'ed25519') };
    }
    let pubHex = '';
    let alg = 'ed25519';
    let record = null;
    try {
      if (typeof crypto !== 'undefined' && crypto.subtle && typeof crypto.subtle.generateKey === 'function') {
        const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
        const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
        if (rawPub.byteLength === 32) {
          pubHex = bytesToHex(rawPub);
          record = {
            id: 'sovereign',
            alg: 'ed25519',
            pub: pubHex,
            privateKey: kp.privateKey,
            publicKey: kp.publicKey,
            created_ms: Date.now(),
          };
        }
      }
    } catch (_) {}
    if (!pubHex) {
      alg = 'sha256-seed';
      const seed = new Uint8Array(32);
      if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
        crypto.getRandomValues(seed);
      } else {
        for (let i = 0; i < 32; i++) seed[i] = (Math.random() * 256) | 0;
      }
      pubHex = H.sha256U8(seed);
      record = { id: 'sovereign', alg, pub: pubHex, seed, created_ms: Date.now() };
    }
    if (db && record && db.objectStoreNames && db.objectStoreNames.contains(IDB_ID)) {
      const persisted = await new Promise((resolve) => {
        try {
          const tx = db.transaction(IDB_ID, 'readwrite');
          tx.objectStore(IDB_ID).put(record);
          tx.oncomplete = () => resolve(true);
          tx.onerror = () => resolve(false);
        } catch (_) { resolve(false); }
      });
      if (!persisted) {
        await new Promise((resolve) => {
          try {
            const tx = db.transaction(IDB_ID, 'readwrite');
            tx.objectStore(IDB_ID).put({ id: 'sovereign', alg, pub: pubHex, created_ms: record.created_ms });
            tx.oncomplete = () => resolve();
            tx.onerror = () => resolve();
          } catch (_) { resolve(); }
        });
      }
    }
    return { pub: pubHex, alg };
  }

  async function loadAllMachineKv() {
    const db = await openCasDb();
    if (!db) return Object.create(null);
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_KV, 'readonly');
        const req = tx.objectStore(IDB_KV).getAll();
        req.onsuccess = () => {
          const out = Object.create(null);
          const rows = Array.isArray(req.result) ? req.result : [];
          for (const r of rows) {
            if (r && typeof r.k === 'string' && typeof r.v === 'string') out[r.k] = r.v;
          }
          resolve(out);
        };
        req.onerror = () => resolve(Object.create(null));
      } catch (_) { resolve(Object.create(null)); }
    });
  }

  async function putMachineKv(k, v) {
    const db = await openCasDb();
    if (!db) return;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_KV, 'readwrite');
        tx.objectStore(IDB_KV).put({ k: String(k), v: String(v), ts: Date.now() });
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      } catch (_) { resolve(); }
    });
  }

  async function delMachineKv(k) {
    const db = await openCasDb();
    if (!db) return;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(IDB_KV, 'readwrite');
        tx.objectStore(IDB_KV).delete(String(k));
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      } catch (_) { resolve(); }
    });
  }

  const rawKvMap = await loadAllMachineKv();
  const sovereignId = await loadOrMintIdentity();
  let activeStoreNamespace = '';
  let syncingStoreMirror = false;
  let transientLastErr = '';
  let lkgRecoveredFrom = '';
  let prevHealthyRoot = null;
  const activeMirrorKeys = new Set();

  function isReservedNamespaceKey(rawKey) {
    return rawKey.startsWith('app:') || rawKey.startsWith('pack:');
  }

  function activeNamespaceBytes(ns, nextKey, nextVal) {
    let total = 0;
    let seenNext = false;
    for (const [rk, rv] of Object.entries(rawKvMap)) {
      let lk = '';
      if (ns) {
        if (!rk.startsWith(ns)) continue;
        lk = rk.slice(ns.length);
      } else {
        if (isReservedNamespaceKey(rk)) continue;
        lk = rk;
      }
      if (!lk || lk === '__id_pub') continue;
      if (nextKey !== undefined && lk === nextKey) {
        seenNext = true;
        if (nextVal !== null) total += enc.encode(lk).byteLength + enc.encode(String(nextVal)).byteLength;
      } else {
        total += enc.encode(lk).byteLength + enc.encode(String(rv)).byteLength;
      }
    }
    if (nextKey !== undefined && !seenNext && nextVal !== null) {
      total += enc.encode(nextKey).byteLength + enc.encode(String(nextVal)).byteLength;
    }
    return total;
  }

  const PIGMENT_CALLSIGNS = [
    'cobalt', 'ochre', 'saffron', 'cinnabar',
    'viridian', 'indigo', 'umber', 'sienna',
    'verdigris', 'carmine', 'bistre', 'ultramarine',
    'madder', 'azurite', 'orpiment', 'malachite',
  ];

  function defaultPigmentHandle(pubHex) {
    const p = String(pubHex || '').toLowerCase();
    if (/^[0-9a-f]{4}/.test(p)) {
      const idx = ((parseInt(p[0], 16) << 1) ^ parseInt(p[1], 16) ^ parseInt(p[3], 16)) & 15;
      return PIGMENT_CALLSIGNS[idx] + '-' + p.slice(0, 4);
    }
    return 'cobalt-0000';
  }

  function currentIdHandle() {
    const custom = rawKvMap['__id_handle'];
    if (typeof custom === 'string' && custom.trim().length > 0 && !/^id-[0-9a-f]{4}$/i.test(custom.trim())) {
      return custom;
    }
    return defaultPigmentHandle(sovereignId.pub);
  }

  function buildStoreMirrorSnapshot() {
    const snap = Object.create(null);
    if (activeStoreNamespace) {
      for (const [rk, rv] of Object.entries(rawKvMap)) {
        if (rk.startsWith(activeStoreNamespace)) {
          const lk = rk.slice(activeStoreNamespace.length);
          if (lk && lk !== '__last_err') snap[lk] = rv;
        }
      }
    } else {
      for (const [rk, rv] of Object.entries(rawKvMap)) {
        if (!isReservedNamespaceKey(rk) && rk !== '__last_err' && rk !== '__id_pub') {
          snap[rk] = rv;
        }
      }
      if (sovereignId.pub) {
        snap['__id_pub'] = sovereignId.pub;
        snap['__id_handle'] = currentIdHandle();
      }
    }
    if (transientLastErr) snap['__last_err'] = transientLastErr;
    return snap;
  }

  function syncStoreNamespace(nextNs) {
    activeStoreNamespace = nextNs;
    syncingStoreMirror = true;
    try {
      for (const k of Array.from(activeMirrorKeys)) {
        host.delStoreKey(k);
      }
      activeMirrorKeys.clear();
      const snap = buildStoreMirrorSnapshot();
      for (const [k, v] of Object.entries(snap)) {
        host.setStoreKey(k, v);
        activeMirrorKeys.add(k);
      }
    } finally {
      syncingStoreMirror = false;
    }
  }

  async function pushStoreToRunningHost() {
    syncStoreNamespace(activeStoreNamespace);
    if (host && typeof host.syncStore === 'function') {
      await host.syncStore(buildStoreMirrorSnapshot());
      dirty = true;
    }
  }

  // Opt-in explicit CAS mirrors (from `?mirror=<https-url>` or loaded `?atlas=<https-url>` — zero stealth fallbacks!)
  const casMirrors = [];
  let loadedAtlas = null;
  function addMirror(baseUrl, kind = 'cas') {
    const clean = String(baseUrl || '').trim().replace(/\/+$/, '');
    const normKind = String(kind || 'cas');
    if (!clean || casMirrors.some((m) => m.base === clean && m.kind === normKind)) return false;
    if (!H.isAllowedNetUrl(clean + '/c/' + '0'.repeat(64))) return false;
    casMirrors.push({ base: clean, kind: normKind });
    return true;
  }
  for (const m of params.getAll('mirror')) addMirror(m, 'cas');

  let bootRefHandler = null;
  let bootSrcHandler = null;
  let bootBackHandler = null;
  const NAV_BAR_H = 28;
  let navCollapsed = false;
  const bootStack = [];
  function currentViewport() {
    const barH = navCollapsed ? 0 : NAV_BAR_H;
    return {
      w: Math.max(320, Math.floor(window.innerWidth || 1280)),
      h: Math.max(200, Math.floor((window.innerHeight || 800) - barH)),
    };
  }
  let navEls = null;
  let copyResetTimer = null;
  let wsLiveState = false;

  async function copyTextReal(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {}
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0;';
      document.body.appendChild(ta);
      ta.select();
      ta.setSelectionRange(0, text.length);
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return Boolean(ok);
    } catch (_) {
      return false;
    }
  }

  function prettyNavName(rec) {
    if (!rec) return 'spell';
    if (rec.name === 'magic-home.spell') return 'spell';
    const raw = String(rec.title || rec.name || '').trim();
    if (!raw || /^c-[0-9a-f]{8,}(\.spell)?$/i.test(raw)) {
      return rec.trueName ? ('#c/' + String(rec.trueName).slice(0, 8)) : 'spell';
    }
    return raw.replace(/(\.c)?\.spell$/i, '');
  }

  function mountNavBar() {
    if (typeof document === 'undefined' || !document.body || navEls) return;
    const bar = document.createElement('div');
    bar.id = 'spell-nav-bar';
    bar.className = 'spell-nav-bar';

    const backBtn = document.createElement('button');
    backBtn.type = 'button';
    backBtn.id = 'spell-nav-back';
    backBtn.className = 'spell-nav-btn hidden';
    backBtn.textContent = '← Back';
    backBtn.title = 'Return to previous (Shift+Esc or Browser Back)';
    backBtn.addEventListener('click', () => {
      if (bootStack.length > 0 && bootBackHandler) bootBackHandler();
      else if (viewingImmutable) {
        try { location.href = location.origin + serviceBase + '/'; } catch (_) {}
      }
    });

    const worldLbl = document.createElement('span');
    worldLbl.id = 'spell-nav-world';
    worldLbl.className = 'spell-nav-world';
    worldLbl.textContent = 'spell';

    const mcpWrap = document.createElement('div');
    mcpWrap.className = 'spell-nav-mcp';
    const led = document.createElement('span');
    led.id = 'spell-nav-led';
    led.className = 'spell-nav-led';
    led.title = 'MCP WebSocket cable';
    const lbl = document.createElement('span');
    lbl.className = 'spell-nav-lbl';
    lbl.textContent = 'MCP';
    const urlInput = document.createElement('input');
    urlInput.type = 'text';
    urlInput.id = 'spell-nav-url';
    urlInput.className = 'spell-nav-url';
    urlInput.readOnly = true;
    urlInput.spellcheck = false;
    urlInput.setAttribute('aria-label', 'Personal machine MCP URL');
    urlInput.value = machineMcpUrl || (location.origin + '/mcp');
    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.id = 'spell-nav-copy';
    copyBtn.className = 'spell-nav-btn';
    copyBtn.textContent = 'Copy';
    const doCopy = async () => {
      const target = urlInput.value;
      const ok = await copyTextReal(target);
      if (copyResetTimer) clearTimeout(copyResetTimer);
      if (ok) {
        copyBtn.textContent = 'Copied';
        copyBtn.classList.add('ok');
      } else {
        urlInput.focus();
        urlInput.select();
        copyBtn.textContent = 'Ctrl+C';
        copyBtn.classList.remove('ok');
      }
      copyResetTimer = setTimeout(() => {
        copyBtn.textContent = 'Copy';
        copyBtn.classList.remove('ok');
      }, 1800);
    };
    copyBtn.addEventListener('click', doCopy);
    urlInput.addEventListener('click', () => { urlInput.select(); });
    mcpWrap.appendChild(led);
    mcpWrap.appendChild(lbl);
    mcpWrap.appendChild(urlInput);
    mcpWrap.appendChild(copyBtn);

    const right = document.createElement('div');
    right.className = 'spell-nav-right';
    const resetBtn = document.createElement('button');
    resetBtn.type = 'button';
    resetBtn.id = 'spell-nav-reset';
    resetBtn.className = 'spell-nav-btn';
    resetBtn.textContent = 'Reset';
    resetBtn.title = 'Clear saved browser machine state & boot fresh SPELL/OS';
    resetBtn.addEventListener('click', async () => {
      lastCastKey = '';
      bootStack.length = 0;
      transientLastErr = '';
      lkgRecoveredFrom = '';
      prevHealthyRoot = null;
      if (isUntrustedPack) {
        viewingImmutable = true;
        openedImmutableUrl = true;
        try { if (location.hash) history.replaceState(null, '', location.pathname + location.search); } catch (_) {}
        await bootEmptyMachine();
        syncNavBar();
        return;
      }
      viewingImmutable = false;
      openedImmutableUrl = false;
      clearLkgBooting();
      try { if (location.hash) history.replaceState(null, '', location.pathname + location.search); } catch (_) {}
      await clearMachineState();
      await clearPreviousMachineState();
      if (Object.prototype.hasOwnProperty.call(rawKvMap, 'os_mat')) {
        delete rawKvMap['os_mat'];
        delMachineKv('os_mat').catch(() => {});
      }
      await bootEmptyMachine();
      syncNavBar();
    });

    const hideBtn = document.createElement('button');
    hideBtn.type = 'button';
    hideBtn.id = 'spell-nav-hide';
    hideBtn.className = 'spell-nav-btn';
    hideBtn.textContent = '▾';
    hideBtn.title = 'Collapse bar';
    hideBtn.addEventListener('click', () => setNavCollapsed(true));
    right.appendChild(resetBtn);
    right.appendChild(hideBtn);

    bar.appendChild(backBtn);
    bar.appendChild(worldLbl);
    bar.appendChild(mcpWrap);
    bar.appendChild(right);
    document.body.appendChild(bar);

    const tab = document.createElement('div');
    tab.id = 'spell-nav-tab';
    tab.className = 'spell-nav-tab';
    const tabBack = document.createElement('button');
    tabBack.type = 'button';
    tabBack.id = 'spell-nav-tab-back';
    tabBack.textContent = '← Back';
    tabBack.style.display = 'none';
    tabBack.addEventListener('click', () => {
      if (bootStack.length > 0 && bootBackHandler) bootBackHandler();
      else if (viewingImmutable) {
        try { location.href = location.origin + serviceBase + '/'; } catch (_) {}
      }
    });
    const showBtn = document.createElement('button');
    showBtn.type = 'button';
    showBtn.id = 'spell-nav-show';
    showBtn.textContent = '▴ MCP';
    showBtn.title = 'Expand bar';
    showBtn.addEventListener('click', () => setNavCollapsed(false));
    tab.appendChild(tabBack);
    tab.appendChild(showBtn);
    document.body.appendChild(tab);

    navEls = { bar, backBtn, worldLbl, led, urlInput, copyBtn, resetBtn, tab, tabBack };
    document.documentElement.style.setProperty('--nav-bar-h', NAV_BAR_H + 'px');
  }

  function setNavCollapsed(flag) {
    navCollapsed = Boolean(flag);
    document.documentElement.style.setProperty('--nav-bar-h', (navCollapsed ? 0 : NAV_BAR_H) + 'px');
    syncNavBar();
    if (!paused && curWorld && typeof host.sendResize === 'function') {
      const vp = currentViewport();
      host.sendResize(vp.w, vp.h).then(() => { dirty = true; }).catch(() => {});
    }
  }

  function syncNavBar() {
    if (!navEls) return;
    navEls.bar.classList.toggle('hidden', navCollapsed);
    navEls.tab.classList.toggle('visible', navCollapsed);
    const hasStackBack = bootStack.length > 0;
    const hasHomeBack = !hasStackBack && Boolean(viewingImmutable);
    const hasBack = hasStackBack || hasHomeBack;
    navEls.backBtn.textContent = hasHomeBack ? '← SPELL/OS' : '← Back';
    navEls.backBtn.title = hasHomeBack ? 'Return to SPELL/OS' : 'Return to previous (Shift+Esc or Browser Back)';
    navEls.tabBack.textContent = hasHomeBack ? '← OS' : '← Back';
    navEls.backBtn.classList.toggle('hidden', !hasBack);
    navEls.tabBack.style.display = hasBack ? 'inline' : 'none';
    navEls.worldLbl.textContent = prettyNavName(curWorld);
    navEls.led.classList.toggle('live', wsLiveState);
    navEls.resetBtn.classList.remove('hidden');
  }

  mountNavBar();

  let wsKeepaliveTimer = null;
  function stopWsKeepalive() {
    if (wsKeepaliveTimer !== null) {
      try { clearInterval(wsKeepaliveTimer); } catch (_) {}
      wsKeepaliveTimer = null;
    }
  }
  function startWsKeepalive() {
    stopWsKeepalive();
    if (!machineWsUrl || typeof setInterval !== 'function') return;
    wsKeepaliveTimer = setInterval(() => {
      if (!wsLiveState) { stopWsKeepalive(); return; }
      if (host && typeof host.sendRoomJson === 'function') {
        host.sendRoomJson({ type: 'ping' });
      }
    }, 25000);
    if (wsKeepaliveTimer && typeof wsKeepaliveTimer.unref === 'function') wsKeepaliveTimer.unref();
  }

  const host = await H.createHost({
    payload: PAYLOAD,
    wasmDeflateB64: WASM_DEFLATE_B64,
    forceJs,
    allowLayerOverride: false,
    canvas,
    crtFrameEl: glassShell,
    cloudStageEl: cloudStage,
    channelTopic: 'spell-magic-chan-v1',
    roomWsUrl: machineWsUrl,
    bootTimeoutMs: 12000,
    stepTimeoutMs: 4000,
    initialStore: {},
    getViewport: currentViewport,
    onRoomStatus(up) {
      wsLiveState = Boolean(up);
      if (wsLiveState) startWsKeepalive();
      else stopWsKeepalive();
      syncNavBar();
    },
    onRoomMessage(d) { if (onMachineMsgRef) return onMachineMsgRef(d); },
    onCasPut(hash, txt) { putRamCas(hash, txt); idbPut(hash, txt).catch(() => {}); },
    onStorePut(k, v) {
      if (syncingStoreMirror) return;
      const key = String(k);
      const val = String(v);
      const revertMirror = () => {
        syncingStoreMirror = true;
        try {
          const rk = activeStoreNamespace ? (activeStoreNamespace + key) : key;
          if (key === '__id_pub') {
            if (!activeStoreNamespace && sovereignId.pub) host.setStoreKey('__id_pub', sovereignId.pub);
            else host.delStoreKey('__id_pub');
          } else if (Object.prototype.hasOwnProperty.call(rawKvMap, rk) && (activeStoreNamespace || !isReservedNamespaceKey(key))) {
            host.setStoreKey(key, rawKvMap[rk]);
          } else {
            host.delStoreKey(key);
          }
        } finally {
          syncingStoreMirror = false;
        }
      };
      if (!key || enc.encode(key).byteLength > MAX_STORE_KEY_BYTES) {
        revertMirror();
        return;
      }
      if (key === '__id_pub') {
        revertMirror();
        return;
      }
      if (!activeStoreNamespace && isReservedNamespaceKey(key)) {
        revertMirror();
        return;
      }
      if (key === '__last_err') {
        if (viewingImmutable || activeStoreNamespace) {
          revertMirror();
          return;
        }
        const vb = enc.encode(val).byteLength;
        if (vb > MAX_STORE_VALUE_BYTES || activeNamespaceBytes('', key, val) > MAX_STORE_TOTAL_BYTES) {
          revertMirror();
          return;
        }
        activeMirrorKeys.add(key);
        transientLastErr = val;
        rawKvMap[key] = val;
        putMachineKv(key, val).catch(() => {});
        return;
      }
      const vb = enc.encode(val).byteLength;
      if (vb > MAX_STORE_VALUE_BYTES) {
        revertMirror();
        return;
      }
      if (activeNamespaceBytes(activeStoreNamespace, key, val) > MAX_STORE_TOTAL_BYTES) {
        revertMirror();
        return;
      }
      activeMirrorKeys.add(key);
      const rawKey = activeStoreNamespace ? (activeStoreNamespace + key) : key;
      rawKvMap[rawKey] = val;
      putMachineKv(rawKey, val).catch(() => {});
    },
    onStoreDel(k) {
      if (syncingStoreMirror) return;
      const key = String(k);
      if (key === '__id_pub') {
        if (!activeStoreNamespace && sovereignId.pub) {
          syncingStoreMirror = true;
          try { host.setStoreKey('__id_pub', sovereignId.pub); } finally { syncingStoreMirror = false; }
        }
        return;
      }
      if (!activeStoreNamespace && isReservedNamespaceKey(key)) return;
      if (key === '__last_err') {
        if (viewingImmutable || activeStoreNamespace) return;
        activeMirrorKeys.delete(key);
        transientLastErr = '';
        delete rawKvMap[key];
        delMachineKv(key).catch(() => {});
        return;
      }
      activeMirrorKeys.delete(key);
      const rawKey = activeStoreNamespace ? (activeStoreNamespace + key) : key;
      delete rawKvMap[rawKey];
      delMachineKv(rawKey).catch(() => {});
    },
    onBootRef(ref) { if (bootRefHandler) bootRefHandler(ref); },
    onBootSrc(src, name) { if (bootSrcHandler) bootSrcHandler(src, name); },
    onBootBack() { if (bootBackHandler) bootBackHandler(); },
    fetchBlob: async (sha) => (await fetchRef('/c/' + sha)).raw,
    onWasmMeta(meta) { lastWasmMeta = meta; },
    onDirty() { dirty = true; },
  });
  if (wsLiveState || host.roomConnected) {
    wsLiveState = true;
    startWsKeepalive();
  }

  function reportErr(msg) {
    lastError = String(msg || '');
    if (lastError) console.warn('[spell]', lastError);
  }

  // ---- Multi-Source Content-Addressed Fetcher (Tier-0 RAM/IDB -> Origin -> Stage -> Explicit Mirrors) ----
  const ORIGIN_ROOT = location.protocol.startsWith('http') ? location.origin : null;
  const BLOB_BASE = (REMOTE || isLocalHost) ? (location.origin + serviceBase + '/blob/') : null;
  const STAGE_BASE = (REMOTE || isLocalHost) ? (location.origin + serviceBase + '/stage/') : null;
  const dec = new TextDecoder('utf-8', { fatal: false, ignoreBOM: true });

  function isCoreSpellName(k) {
    const norm = k.endsWith('.spell') ? k : (k + '.spell');
    return Object.prototype.hasOwnProperty.call(coreSpells, k) ||
           Object.prototype.hasOwnProperty.call(coreSpells, norm);
  }

  async function mountPackBytes(bytes, overlayMap) {
    let rawBytes = bytes;
    if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b && typeof DecompressionStream !== 'undefined') {
      const ds = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
      rawBytes = await H.readStreamCapped(ds, MAX_PACK_DECOMPRESS_BYTES);
    } else if (bytes.length > MAX_PACK_DECOMPRESS_BYTES) {
      throw new Error('E_FUEL: spell-pack/1 exceeds 16 MiB limit');
    }
    const obj = JSON.parse(dec.decode(rawBytes));
    if (!obj || obj.format !== 'spell-pack/1' || !obj.files || typeof obj.files !== 'object' || Array.isArray(obj.files)) {
      throw new Error('E_BAD_PACK: expected spell-pack/1');
    }
    for (const [fn, txt] of Object.entries(obj.files)) {
      if (typeof txt !== 'string') throw new Error('E_BAD_PACK: non-string entry ' + fn);
      const fh = H.sha256Str(txt);
      if (obj.hashes && obj.hashes[fn] && obj.hashes[fn] !== fh) {
        throw new Error('E_INTEGRITY: pack entry digest mismatch for ' + fn);
      }
      putRamCas(fh, txt, true);
      if (!hashToName.has(fh)) hashToName.set(fh, fn);
      if (!isCoreSpellName(fn)) {
        packSpells[fn] = txt;
        if (overlayMap) overlayMap[fn] = txt;
      }
    }
    return obj;
  }

  function casSourceUrls(h) {
    const urls = [];
    if (STAGE_BASE) urls.push(STAGE_BASE + h);
    if (BLOB_BASE) urls.push(BLOB_BASE + h);
    if (ORIGIN_ROOT) {
      urls.push(ORIGIN_ROOT + '/c/' + h);
      urls.push(ORIGIN_ROOT + '/p/cas/' + h);
    }
    for (const m of casMirrors) {
      urls.push(m.kind === 'ces-service' ? (m.base + '/blob/' + h) : (m.base + '/c/' + h));
    }
    return urls;
  }

  async function mountPackRef(ref, overlayMap) {
    const clean = String(ref || '').trim().replace(/^\/c\//, '');
    if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error('E_BAD_HEADER: expected /c/<sha256> pack ref');
    for (const url of casSourceUrls(clean)) {
      try {
        const r = await H.fetchCappedBytes(url, {}, 4 * 1024 * 1024, 10000);
        if (!r.ok) continue;
        const actual = H.sha256U8(r.bytes);
        if (actual !== clean) throw new Error('E_INTEGRITY: pack digest mismatch for /c/' + clean);
        return await mountPackBytes(r.bytes, overlayMap);
      } catch (e) { if (String(e).includes('E_INTEGRITY')) throw e; }
    }
    throw new Error('E_NOT_FOUND: /c/' + clean);
  }

  async function fetchRef(ref, overlayMap) {
    const ov = overlayMap || castOverlay;
    const clean = String(ref || '').trim();
    if (Object.prototype.hasOwnProperty.call(coreSpells, clean)) return { name: clean, raw: coreSpells[clean] };
    if (Object.prototype.hasOwnProperty.call(packSpells, clean)) return { name: clean, raw: packSpells[clean] };
    if (Object.prototype.hasOwnProperty.call(ov, clean)) return { name: clean, raw: ov[clean] };
    if (Object.prototype.hasOwnProperty.call(coreSpells, clean + '.spell')) return { name: clean + '.spell', raw: coreSpells[clean + '.spell'] };
    if (Object.prototype.hasOwnProperty.call(packSpells, clean + '.spell')) return { name: clean + '.spell', raw: packSpells[clean + '.spell'] };
    if (Object.prototype.hasOwnProperty.call(ov, clean + '.spell')) return { name: clean + '.spell', raw: ov[clean + '.spell'] };
    if (/^(\/c\/|blob\/|stage\/)[0-9a-f]{64}$/.test(clean)) {
      const h = clean.slice(clean.length - 64);
      if (casMap.has(h)) return { name: hashToName.get(h) || ('c-' + h.slice(0, 10) + '.spell'), raw: casMap.get(h) };
      const cached = await idbGet(h);
      if (cached !== null) {
        if (H.sha256Str(cached) === h) {
          const nm = hashToName.get(h) || ('c-' + h.slice(0, 10) + '.spell');
          putRamCas(h, cached);
          if (!isCoreSpellName(nm)) ov[nm] = cached;
          return { name: nm, raw: cached };
        }
        await idbDelete(h);
      }
      for (const url of casSourceUrls(h)) {
        try {
          const r = await H.fetchCappedBytes(url, {}, 1048576, 10000);
          if (!r.ok) continue;
          const actual = H.sha256U8(r.bytes);
          if (actual !== h) throw new Error('E_INTEGRITY: digest mismatch for /c/' + h);
          const raw = dec.decode(r.bytes);
          const nm = hashToName.get(h) || ('c-' + h.slice(0, 10) + '.spell');
          putRamCas(h, raw);
          if (!hashToName.has(h)) hashToName.set(h, nm);
          if (!isCoreSpellName(nm)) ov[nm] = raw;
          idbPut(h, raw).catch(() => {});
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
      putRamCas(h, raw);
      if (!isCoreSpellName(nm)) ov[nm] = raw;
      ov[clean] = raw;
      idbPut(h, raw).catch(() => {});
      return { name: nm, raw };
    }
    throw new Error('E_NOT_FOUND: ' + clean);
  }

  // Optional `?atlas=<url>` bootstrap
  const atlasParam = params.get('atlas');
  if (atlasParam) {
    try {
      const resolvedUrlObj = new URL(atlasParam, location.href);
      const isSameOrigin = location.protocol.startsWith('http') && resolvedUrlObj.origin === location.origin;
      if (isSameOrigin || H.isAllowedNetUrl(resolvedUrlObj.href)) {
        const r = await H.fetchCappedBytes(resolvedUrlObj.href, {}, 2 * 1024 * 1024, 10000);
        if (r.ok) {
          const parsed = JSON.parse(dec.decode(r.bytes));
          if (parsed && parsed.format === 'spell-atlas/1' && parsed.nodes) {
            loadedAtlas = parsed;
            for (const m of (parsed.mirrors || [])) if (m && m.base) addMirror(m.base, m.kind || 'cas');
            for (const [h, nd] of Object.entries(parsed.nodes)) {
              if (/^[0-9a-f]{64}$/.test(h) && nd && Array.isArray(nd.names) && nd.names[0] && !hashToName.has(h)) {
                hashToName.set(h, String(nd.names[0]));
              }
            }
          }
        }
      }
    } catch (e) { reportErr('atlas load failed: ' + String(e && e.message || e)); }
  }

  const qsPack = params.get('pack');
  if (qsPack && !REMOTE) {
    try { await mountPackRef(qsPack); } catch (e) { reportErr(e && e.message || e); }
  }

  async function warmChain(src, seen, neededCas, overlayMap) {
    const s = seen || new Set();
    let cur = src;
    for (let i = 0; i < 16; i++) {
      for (const ln of String(cur).split('\n')) {
        const t = ln.trim();
        if (/^\/c\/[0-9a-f]{64}$/.test(t) && !s.has(t)) {
          s.add(t);
          const gotRef = await fetchRef(t, overlayMap);
          if (neededCas) neededCas[H.sha256Str(gotRef.raw)] = gotRef.raw;
          await warmChain(gotRef.raw, s, neededCas, overlayMap);
          continue;
        }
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
    if (machineWsUrl && host && typeof host.sendRoomJson === 'function') {
      host.sendRoomJson(Object.assign({ type: 'ack' }, ackObj));
    }
    if (!isLocalHost || !ackObj.seq) return;
    try {
      await fetch('/ack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ackObj),
      });
    } catch (_) {}
  }

  let castGen = 0;
  let snapCanvas = null;
  let snapCtx = null;

  function captureSnapData(crop) {
    if (!canvas || typeof document === 'undefined') return null;
    try {
      if (!snapCanvas) {
        snapCanvas = document.createElement('canvas');
        snapCtx = snapCanvas.getContext('2d');
      }
      if (!snapCtx) return null;
      const cw = canvas.width || 640;
      const ch = canvas.height || 400;
      let sx = 0, sy = 0, sw = cw, sh = ch, hasCrop = false;
      if (crop && Number(crop.w) > 0 && Number(crop.h) > 0) {
        sx = Math.max(0, Math.min(cw - 16, Math.floor(Number(crop.x) || 0)));
        sy = Math.max(0, Math.min(ch - 16, Math.floor(Number(crop.y) || 0)));
        sw = Math.max(16, Math.min(cw - sx, Math.floor(Number(crop.w))));
        sh = Math.max(16, Math.min(ch - sy, Math.floor(Number(crop.h))));
        hasCrop = true;
      }
      const scale = Math.min(1, 320 / sw, 200 / sh);
      const baseW = Math.max(16, Math.round(sw * scale));
      const baseH = Math.max(16, Math.round(sh * scale));
      const attempts = hasCrop
        ? [[baseW, baseH, 0.88], [baseW, baseH, 0.68], [Math.max(16, Math.round(baseW * 0.75)), Math.max(16, Math.round(baseH * 0.75)), 0.58]]
        : [[baseW, baseH, 0.76], [baseW, baseH, 0.50], [Math.max(16, Math.round(baseW * 0.75)), Math.max(16, Math.round(baseH * 0.75)), 0.55]];
      for (const [w, h, q] of attempts) {
        if (snapCanvas.width !== w || snapCanvas.height !== h) {
          snapCanvas.width = w;
          snapCanvas.height = h;
        }
        snapCtx.imageSmoothingEnabled = !(hasCrop && w === sw && h === sh);
        snapCtx.drawImage(canvas, sx, sy, sw, sh, 0, 0, w, h);
        const url = snapCanvas.toDataURL('image/jpeg', q);
        const idx = url.indexOf(',');
        const b64 = idx >= 0 ? url.slice(idx + 1) : '';
        if (b64 && b64.length <= 25500) {
          return { mime: 'image/jpeg', w, h, data: b64, crop: hasCrop ? { x: sx, y: sy, w: sw, h: sh } : null };
        }
      }
      return null;
    } catch (_) { return null; }
  }

  function sendLiveSnap(seq, crop, reqId = 0) {
    if (!machineWsUrl || !host || typeof host.sendRoomJson !== 'function') return false;
    const snap = captureSnapData(crop);
    if (!snap) return false;
    const payload = {
      type: 'snap',
      seq: Number(seq) || 0,
      mime: snap.mime,
      w: snap.w,
      h: snap.h,
      data: snap.data,
    };
    const rid = Math.floor(Number(reqId) || 0);
    if (rid > 0) payload.req_id = rid;
    if (snap.crop) payload.crop = snap.crop;
    host.sendRoomJson(payload);
    return true;
  }

  function scheduleSnap(myGen, seq, delayMs = 240) {
    setTimeout(() => {
      if (myGen !== castGen || paused || !curWorld) return;
      sendLiveSnap(seq);
    }, delayMs);
  }

  async function runSpell(opts) {
    const myGen = ++castGen;
    lastError = '';
    const wasRunning = Boolean(curWorld) && !paused;
    let bootStarted = false;
    paused = true;
    lastWasmMeta = null;
    const myOverlay = Object.assign(Object.create(null), packSpells);
    const seq = Number(opts.seq) || 0;
    const isolateStore = Boolean(opts.isolateStore);
    const persist = opts.persist !== false && !viewingImmutable && !isUntrustedPack && !isolateStore;
    const trackLkg = !viewingImmutable && !isUntrustedPack && !isolateStore && String(opts.name || 'program.spell') !== 'magic-home.spell' && (persist || opts.lkgTrack === true);
    let lkgMarked = false;
    const t0 = performance.now();
    try {
      const src = String(opts.source || '');
      const name = String(opts.name || 'program.spell');
      const title = String(opts.title || name.replace(/\.spell$/, ''));
      const caption = String(opts.caption || '');
      const extras = opts.extra_spells || {};
      const extraResolved = Object.create(null);
      const neededCas = Object.create(null);
      for (const [pk, pv] of Object.entries(packSpells)) {
        neededCas[H.sha256Str(pv)] = pv;
      }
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
          extraResolved[ek] = esrc;
          const eh = H.sha256Str(esrc);
          putRamCas(eh, esrc);
          neededCas[eh] = esrc;
        }
      }
      if (!isCoreSpellName(name)) myOverlay[name] = src;
      const h = H.sha256Str(src);
      putRamCas(h, src);
      idbPut(h, src).catch(() => {});
      neededCas[h] = src;
      await warmChain(src, null, neededCas, myOverlay);
      if (myGen !== castGen) return false;
      castOverlay = myOverlay;

      // Orthogonal multiplayer: default unnamed `chan` bus scopes cleanly to this exact program's SHA-256
      if (typeof host.setDefaultChanTopic === 'function') {
        host.setDefaultChanTopic('app:' + h);
      }

      // Isolate persistent IDB_KV store for untrusted ?pack=, immutable links (#c=/#play=/#gh=), and sys_boot children
      const nextStoreNs = isUntrustedPack
        ? untrustedPackNs
        : ((viewingImmutable || isolateStore) ? ('app:' + h + ':') : '');
      syncStoreNamespace(nextStoreNs);

      // 3-Slot Atomic LKG guard: mark lkg_booting BEFORE booting any non-default persisted root on /
      if (trackLkg) {
        setLkgBooting(h);
        lkgMarked = true;
      }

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
      curWorld = { seq, name, title, caption, source: src, trueName: h, publishedUrl: opts.published_url || '', meta, isolateStore };
      paused = false;
      syncNavBar();
      lastFpsText = hasTickLoop
        ? (tickMs.toFixed(1) + ' ms/tick · boot ' + bootMs.toFixed(1) + ' ms')
        : ((meta.clocks || 'event-driven') + ' · boot ' + bootMs.toFixed(1) + ' ms');
      canvas.focus();

      const savedRec = {
        name, title, caption, source: src, sha256: h,
        extra_spells: extraResolved, updated_ms: Date.now(),
      };
      // Persist onto your phantom-localhost machine (IndexedDB) & rotate previous healthy LKG slot
      if (persist && !viewingImmutable && !isUntrustedPack && !isolateStore && name !== 'magic-home.spell') {
        if (prevHealthyRoot && prevHealthyRoot.sha256 && prevHealthyRoot.sha256 !== h) {
          savePreviousMachineState(prevHealthyRoot).catch(() => {});
        }
        saveMachineState(savedRec).catch(() => {});
      }
      if (!viewingImmutable && !isUntrustedPack && !isolateStore && name !== 'magic-home.spell') {
        prevHealthyRoot = savedRec;
      }

      await postAck({
        seq,
        ok: true,
        err: '',
        name,
        title,
        sha256: h,
        canvas_w: canvas.width,
        canvas_h: canvas.height,
        bloom_ms: bootMs,
        tick_ms: tickMs,
        fps: lastFpsText,
        lineage: meta.lineage || [],
        pins: meta.pins || [],
        wasm_bytes: lastWasmMeta ? lastWasmMeta.bytes : 0,
        runtime: host.runtime,
        isolated_worker: host.isolatedWorker,
      });
      if (lkgMarked) clearLkgBooting();
      scheduleSnap(myGen, seq, 60);
      if (hasTickLoop) scheduleSnap(myGen, seq, 450);
      return true;
    } catch (e) {
      if (myGen !== castGen) return false;
      if (lkgMarked && !opts.lkgTrack) clearLkgBooting();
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

  function bootEmptyMachine() {
    if (coreSpells['magic-home.spell']) {
      return runSpell({ name: 'magic-home.spell', title: 'spell', source: coreSpells['magic-home.spell'], persist: false });
    }
    return Promise.resolve(false);
  }

  function triggerBootBack() {
    if (bootStack.length === 0) return;
    if (history.state && Number(history.state.spellBootDepth) > 0) {
      try { history.back(); return; } catch (_) {}
    }
    popBootParent().catch(handleRuntimeError);
  }
  bootBackHandler = triggerBootBack;
  function snapshotParent() {
    if (!curWorld || !curWorld.source) return null;
    return {
      name: curWorld.name,
      title: curWorld.title,
      caption: curWorld.caption,
      source: curWorld.source,
      viewingImmutable,
      isolateStore: Boolean(curWorld.isolateStore),
    };
  }
  function pushBootParent(parent) {
    if (!parent) return;
    bootStack.push(parent);
    if (bootStack.length > 16) bootStack.shift();
    syncNavBar();
    try { history.pushState({ spellBootDepth: bootStack.length }, ''); } catch (_) {}
  }
  async function popBootParent() {
    if (bootStack.length === 0) return false;
    const prev = bootStack.pop();
    syncNavBar();
    transientLastErr = '';
    viewingImmutable = isUntrustedPack || openedImmutableUrl || Boolean(prev.viewingImmutable);
    return runSpell({
      name: prev.name,
      title: prev.title,
      caption: prev.caption,
      source: prev.source,
      persist: false,
      isolateStore: Boolean(prev.isolateStore),
    });
  }

  bootRefHandler = async (ref) => {
    const parent = snapshotParent();
    transientLastErr = '';
    try {
      const got = await fetchRef(ref);
      const isTrustedHome = !isUntrustedPack && !openedImmutableUrl && !viewingImmutable &&
        got.name === 'magic-home.spell' && got.raw === coreSpells['magic-home.spell'];
      const ok = await runSpell({
        name: got.name,
        title: got.name,
        source: got.raw,
        persist: false,
        isolateStore: !isTrustedHome,
      });
      if (ok) {
        transientLastErr = '';
        if (!viewingImmutable && !activeStoreNamespace && Object.prototype.hasOwnProperty.call(rawKvMap, '__last_err')) {
          delete rawKvMap['__last_err'];
          delMachineKv('__last_err').catch(() => {});
        }
        if (parent) pushBootParent(parent);
      } else {
        const emsg = String(lastError || 'Boot failed').slice(0, 240);
        transientLastErr = emsg;
        if (parent) {
          viewingImmutable = isUntrustedPack || openedImmutableUrl || Boolean(parent.viewingImmutable);
          await runSpell({
            name: parent.name,
            title: parent.title,
            caption: parent.caption,
            source: parent.source,
            persist: false,
            isolateStore: Boolean(parent.isolateStore),
          });
        }
      }
    } catch (e) {
      const emsg = String(e && e.message || e).slice(0, 240);
      reportErr('sys_boot failed: ' + emsg);
      transientLastErr = emsg;
      if (parent) {
        viewingImmutable = isUntrustedPack || openedImmutableUrl || Boolean(parent.viewingImmutable);
        await runSpell({
          name: parent.name,
          title: parent.title,
          caption: parent.caption,
          source: parent.source,
          persist: false,
          isolateStore: Boolean(parent.isolateStore),
        });
      }
    }
  };

  bootSrcHandler = async (source, name) => {
    const parent = snapshotParent();
    transientLastErr = '';
    try {
      const src = String(source || '');
      if (!src.startsWith('#!') || !H.extractShebangRef(src)) {
        throw new Error('E_BAD_HEADER: sys_boot_src requires a valid #! spell header');
      }
      const cleanName = String(name || 'sketch.spell').replace(/[\r\n\x00-\x1f\x7f/\\]/g, '').replace(/\.\./g, '').trim().slice(0, 63) || 'sketch.spell';
      const isTrustedHome = !isUntrustedPack && !openedImmutableUrl && !viewingImmutable &&
        cleanName === 'magic-home.spell' && src === coreSpells['magic-home.spell'];
      const ok = await runSpell({
        name: cleanName,
        title: cleanName,
        source: src,
        persist: false,
        isolateStore: !isTrustedHome,
      });
      if (ok) {
        transientLastErr = '';
        if (!viewingImmutable && !activeStoreNamespace && Object.prototype.hasOwnProperty.call(rawKvMap, '__last_err')) {
          delete rawKvMap['__last_err'];
          delMachineKv('__last_err').catch(() => {});
        }
        if (parent) pushBootParent(parent);
      } else {
        const emsg = String(lastError || 'Compile or boot failed').slice(0, 240);
        transientLastErr = emsg;
        if (parent) {
          viewingImmutable = isUntrustedPack || openedImmutableUrl || Boolean(parent.viewingImmutable);
          await runSpell({
            name: parent.name,
            title: parent.title,
            caption: parent.caption,
            source: parent.source,
            persist: false,
            isolateStore: Boolean(parent.isolateStore),
          });
        }
      }
    } catch (e) {
      const emsg = String(e && e.message || e).slice(0, 240);
      reportErr('sys_boot_src failed: ' + emsg);
      transientLastErr = emsg;
      if (parent) {
        viewingImmutable = isUntrustedPack || openedImmutableUrl || Boolean(parent.viewingImmutable);
        await runSpell({
          name: parent.name,
          title: parent.title,
          caption: parent.caption,
          source: parent.source,
          persist: false,
          isolateStore: Boolean(parent.isolateStore),
        });
      }
    }
  };

  function handleRuntimeError(e) {
    paused = true;
    const emsg = String(e && e.message || e);
    reportErr(emsg);
    if (curWorld) {
      postAck({ seq: curWorld.seq || 0, ok: false, err: emsg, runtime: host.runtime, isolated_worker: host.isolatedWorker });
    }
  }

  // ---- Direct Canvas Input Routing (Zero Host UI Interception!) ----
  let audioUnlocked = false;
  function unlockAudio() {
    if (audioUnlocked) return;
    audioUnlocked = true;
    try { host.audio.setEnabled(true); } catch (_) {}
  }
  function keyMods(e) {
    return (e.shiftKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.altKey ? 4 : 0) | (e.metaKey ? 8 : 0);
  }
  function isNavOrInputFocused() {
    const active = document.activeElement;
    if (!active) return false;
    if (active.id === 'spell-nav-url') return true;
    return active !== canvas && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA');
  }
  async function deliverPasteText(rawText) {
    if (paused || !curWorld) return false;
    const txt = String(rawText || '').slice(0, 4096);
    if (!txt) return false;
    unlockAudio();
    if (typeof host.sendPaste === 'function') {
      await host.sendPaste(txt);
      dirty = true;
      return true;
    }
    const capped = txt.slice(0, 512);
    for (let i = 0; i < capped.length; i++) {
      const ch = capped[i];
      if (ch === '\r') continue;
      if (ch === '\n') await host.sendKey('enter', 'down', '', 0);
      else if (ch === '\t') await host.sendKey('tab', 'down', '', 0);
      else await host.sendKey(ch.toLowerCase(), 'down', ch, 0);
    }
    dirty = true;
    return true;
  }
  function isAppKeyChord(k, e) {
    if (e.ctrlKey || e.metaKey) {
      if (k === 'v') return false;
      return k === 's' || k === 'enter' || k === 'q';
    }
    if (e.altKey && !e.ctrlKey && !e.metaKey) {
      return k === 'p' || (k.length === 1 && k >= '1' && k <= '7');
    }
    return false;
  }
  function sendKey(act, e) {
    if (paused || !curWorld) return;
    if (e.isComposing || e.key === 'Process') return;
    unlockAudio();
    const k = H.normKey(e);
    const mods = keyMods(e);
    if (!isNavOrInputFocused()) {
      if (['space', 'left', 'right', 'up', 'down', 'tab', 'backspace', 'home'].includes(k) || (act === 'down' && isAppKeyChord(k, e))) {
        e.preventDefault();
      }
    }
    host.sendKey(k, act, H.keyText(e), mods).then(() => { dirty = true; }).catch(handleRuntimeError);
  }
  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && e.shiftKey && bootStack.length > 0) {
      e.preventDefault();
      e.stopPropagation();
      triggerBootBack();
      return;
    }
    if (!paused && curWorld && !isNavOrInputFocused()) {
      if (isAppKeyChord(H.normKey(e), e)) e.preventDefault();
    }
  }, true);
  canvas.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && e.shiftKey && bootStack.length > 0) return;
    sendKey('down', e);
  });
  canvas.addEventListener('keyup', (e) => sendKey('up', e));
  const handledDomEvents = typeof WeakSet !== 'undefined' ? new WeakSet() : null;
  function handlePasteEvent(e) {
    if (!e || (handledDomEvents && handledDomEvents.has(e))) return;
    if (handledDomEvents) handledDomEvents.add(e);
    if (paused || !curWorld || isNavOrInputFocused()) return;
    const cd = e.clipboardData || window.clipboardData;
    const txt = cd && typeof cd.getData === 'function' ? (cd.getData('text/plain') || cd.getData('text') || '') : '';
    if (!txt) return;
    if (typeof e.preventDefault === 'function') e.preventDefault();
    deliverPasteText(txt).catch(handleRuntimeError);
  }
  function handleCompositionEnd(e) {
    if (!e || (handledDomEvents && handledDomEvents.has(e))) return;
    if (handledDomEvents) handledDomEvents.add(e);
    if (paused || !curWorld || isNavOrInputFocused()) return;
    const txt = String(e.data || '');
    if (!txt) return;
    deliverPasteText(txt).catch(handleRuntimeError);
  }
  window.addEventListener('paste', handlePasteEvent);
  canvas.addEventListener('paste', handlePasteEvent);
  window.addEventListener('compositionend', handleCompositionEnd);
  canvas.addEventListener('compositionend', handleCompositionEnd);
  canvas.addEventListener('contextmenu', (e) => e.preventDefault());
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

  let resizeTimer = null;
  window.addEventListener('resize', () => {
    if (resizeTimer) clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      resizeTimer = null;
      if (!paused && curWorld && typeof host.sendResize === 'function') {
        const vp = currentViewport();
        host.sendResize(vp.w, vp.h).then(() => { dirty = true; }).catch(() => {});
      }
    }, 80);
  });

  async function applyIncomingRun(data) {
    if (!data || typeof data !== 'object') return;
    if (openedImmutableUrl || isUntrustedPack) return;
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
    bootStack.length = 0;
    viewingImmutable = false;
    transientLastErr = '';
    lkgRecoveredFrom = '';
    await runSpell(Object.assign({}, data, { source, persist: true }));
  }

  // ---- Harness-Owned Case File & Bidirectional WS `rpc_req` (`state` / `drive` / `casefile`) ----
  function buildCaseFile() {
    const keys = [];
    for (const [rk, rv] of Object.entries(rawKvMap)) {
      if (activeStoreNamespace) {
        if (!rk.startsWith(activeStoreNamespace)) continue;
        const lk = rk.slice(activeStoreNamespace.length);
        if (!lk || lk === '__last_err') continue;
        keys.push({ key: lk, bytes: enc.encode(String(rv)).byteLength });
      } else {
        if (isReservedNamespaceKey(rk) || rk === '__last_err' || rk === '__id_pub') continue;
        keys.push({ key: rk, bytes: enc.encode(String(rv)).byteLength });
      }
    }
    keys.sort((a, b) => (a.key < b.key ? -1 : (a.key > b.key ? 1 : 0)));
    const vp = currentViewport();
    const cw = (canvas && Number(canvas.width) > 0) ? canvas.width : vp.w;
    const ch = (canvas && Number(canvas.height) > 0) ? canvas.height : vp.h;
    return {
      active_name: (curWorld && curWorld.name) || 'magic-home.spell',
      active_sha256: (curWorld && curWorld.trueName) || '',
      lineage: (curWorld && curWorld.meta && Array.isArray(curWorld.meta.lineage)) ? curWorld.meta.lineage.slice(0, 16) : [],
      identity: {
        pub: sovereignId.pub || '',
        handle: currentIdHandle(),
      },
      store_keys: keys,
      last_err: transientLastErr || lastError || '',
      lkg: {
        recovered_from: lkgRecoveredFrom || '',
      },
      viewport: [cw, ch],
      tabs: 1,
    };
  }

  function sendRpcRes(reqId, payload) {
    if (!machineWsUrl || !host || typeof host.sendRoomJson !== 'function') return false;
    const rid = Math.floor(Number(reqId) || 0);
    const msg = Object.assign({ type: 'rpc_res', req_id: rid }, payload);
    let json = '';
    try { json = JSON.stringify(msg); } catch (_) { return false; }
    if (enc.encode(json).byteLength > MAX_RPC_RES_BYTES) {
      return host.sendRoomJson({
        type: 'rpc_res',
        req_id: rid,
        ok: false,
        error: 'E_PAYLOAD_TOO_LARGE: RPC response exceeds 32 KiB WS frame limit',
      });
    }
    return host.sendRoomJson(msg);
  }

  function personalStoreBytes(overrides = null) {
    let total = 0;
    const seen = new Set();
    for (const [k, v] of Object.entries(rawKvMap)) {
      if (isReservedNamespaceKey(k) || k === '__id_pub') continue;
      seen.add(k);
      const val = (overrides && Object.prototype.hasOwnProperty.call(overrides, k)) ? overrides[k] : v;
      if (val === null) continue;
      total += enc.encode(k).byteLength + enc.encode(String(val)).byteLength;
    }
    if (overrides) {
      for (const [k, v] of Object.entries(overrides)) {
        if (seen.has(k) || v === null || isReservedNamespaceKey(k) || k === '__id_pub') continue;
        total += enc.encode(k).byteLength + enc.encode(String(v)).byteLength;
      }
    }
    return total;
  }

  async function handleRpcState(args) {
    if (viewingImmutable || isUntrustedPack) {
      return { ok: false, error: 'E_FORBIDDEN: machine_state unavailable in immutable view' };
    }
    const op = String((args && args.op) || '').trim().toLowerCase();
    if (op === 'list') {
      const keys = [];
      let totalBytes = 0;
      for (const [k, v] of Object.entries(rawKvMap)) {
        if (isReservedNamespaceKey(k) || k === '__id_pub') continue;
        const vb = enc.encode(String(v)).byteLength;
        totalBytes += enc.encode(k).byteLength + vb;
        keys.push({ key: k, bytes: vb });
      }
      keys.sort((a, b) => (a.key < b.key ? -1 : (a.key > b.key ? 1 : 0)));
      return { ok: true, data: { keys, total_bytes: totalBytes, max_bytes: MAX_STORE_TOTAL_BYTES } };
    }
    if (op === 'get') {
      const key = String((args && args.key) || '');
      if (!key || enc.encode(key).byteLength > MAX_STORE_KEY_BYTES || isReservedNamespaceKey(key)) {
        return { ok: false, error: 'E_BAD_ARGS: invalid key' };
      }
      if (key === '__id_pub') {
        return { ok: true, data: { key, exists: Boolean(sovereignId.pub), value: sovereignId.pub || null, bytes: sovereignId.pub ? sovereignId.pub.length : 0, readonly: true } };
      }
      if (key === '__id_handle') {
        const h = currentIdHandle();
        return { ok: true, data: { key, exists: true, value: h, bytes: enc.encode(h).byteLength } };
      }
      const has = Object.prototype.hasOwnProperty.call(rawKvMap, key);
      const val = has ? String(rawKvMap[key]) : null;
      return { ok: true, data: { key, exists: has, value: val, bytes: has ? enc.encode(val).byteLength : 0 } };
    }
    if (op === 'put') {
      const key = String((args && args.key) || '');
      if (!key || enc.encode(key).byteLength > MAX_STORE_KEY_BYTES || isReservedNamespaceKey(key) ||
          key === '__proto__' || key === 'constructor' || key === 'prototype') {
        return { ok: false, error: 'E_BAD_ARGS: invalid key' };
      }
      if (key === '__id_pub') {
        return { ok: false, error: 'E_FORBIDDEN: __id_pub is read-only' };
      }
      if (typeof args.value !== 'string') {
        return { ok: false, error: 'E_BAD_ARGS: value must be a string' };
      }
      const val = args.value;
      const vb = enc.encode(val).byteLength;
      if (vb > MAX_STORE_VALUE_BYTES) {
        return { ok: false, error: 'E_PAYLOAD_TOO_LARGE: value exceeds 4095 byte limit' };
      }
      const ov = Object.create(null);
      ov[key] = val;
      const projected = personalStoreBytes(ov);
      if (projected > MAX_STORE_TOTAL_BYTES) {
        return { ok: false, error: 'E_FUEL: total store exceeds 64 KiB cap' };
      }
      rawKvMap[key] = val;
      if (key === '__last_err') transientLastErr = val;
      await putMachineKv(key, val);
      await pushStoreToRunningHost();
      return { ok: true, data: { key, bytes: vb, total_bytes: projected } };
    }
    if (op === 'del') {
      const key = String((args && args.key) || '');
      if (!key || enc.encode(key).byteLength > MAX_STORE_KEY_BYTES || isReservedNamespaceKey(key)) {
        return { ok: false, error: 'E_BAD_ARGS: invalid key' };
      }
      if (key === '__id_pub') {
        return { ok: false, error: 'E_FORBIDDEN: __id_pub is read-only' };
      }
      const existed = Object.prototype.hasOwnProperty.call(rawKvMap, key);
      delete rawKvMap[key];
      if (key === '__last_err') transientLastErr = '';
      await delMachineKv(key);
      await pushStoreToRunningHost();
      return { ok: true, data: { key, deleted: existed, total_bytes: personalStoreBytes() } };
    }
    if (op === 'export') {
      const bundle = Object.create(null);
      const keys = Object.keys(rawKvMap)
        .filter((k) => !isReservedNamespaceKey(k) && k !== '__id_pub' && k !== '__last_err')
        .sort();
      let totalBytes = 0;
      for (const k of keys) {
        const v = String(rawKvMap[k]);
        bundle[k] = v;
        totalBytes += enc.encode(k).byteLength + enc.encode(v).byteLength;
      }
      return { ok: true, data: { bundle, count: keys.length, total_bytes: totalBytes } };
    }
    if (op === 'import') {
      const bundle = args && args.bundle;
      if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
        return { ok: false, error: 'E_BAD_ARGS: bundle must be an object' };
      }
      const overrides = Object.create(null);
      const skipped = [];
      const toWrite = [];
      for (const [k, v] of Object.entries(bundle)) {
        if (k === '__id_pub') {
          skipped.push(k);
          continue;
        }
        if (!k || enc.encode(k).byteLength > MAX_STORE_KEY_BYTES || isReservedNamespaceKey(k) || typeof v !== 'string') {
          return { ok: false, error: 'E_BAD_ARGS: invalid bundle entry ' + String(k).slice(0, 32) };
        }
        if (enc.encode(v).byteLength > MAX_STORE_VALUE_BYTES) {
          return { ok: false, error: 'E_PAYLOAD_TOO_LARGE: bundle value exceeds 4095 byte limit for ' + k };
        }
        overrides[k] = v;
        toWrite.push([k, v]);
      }
      const projected = personalStoreBytes(overrides);
      if (projected > MAX_STORE_TOTAL_BYTES) {
        return { ok: false, error: 'E_FUEL: imported store exceeds 64 KiB cap' };
      }
      for (const [k, v] of toWrite) {
        rawKvMap[k] = v;
        if (k === '__last_err') transientLastErr = v;
        await putMachineKv(k, v);
      }
      await pushStoreToRunningHost();
      return { ok: true, data: { imported: toWrite.length, skipped, total_bytes: projected } };
    }
    return { ok: false, error: 'E_BAD_ARGS: unknown state op ' + op };
  }

  async function handleRpcDrive(args) {
    if (paused || !curWorld) {
      return { ok: false, error: 'E_NOT_READY: no active running world' };
    }
    const acts = args && Array.isArray(args.actions) ? args.actions : null;
    if (!acts || acts.length < 1 || acts.length > 32) {
      return { ok: false, error: 'E_BAD_ARGS: actions must be an array of 1..32 items' };
    }
    let executed = 0;
    for (const a of acts) {
      if (!a || typeof a !== 'object') return { ok: false, error: 'E_BAD_ARGS: invalid action' };
      const tp = String(a.type || '');
      if (tp === 'key') {
        const k = String(a.key || '').toLowerCase().slice(0, 32);
        const mods = (Number(a.mods) || 0) & 15;
        const txt = typeof a.text === 'string' ? a.text.slice(0, 16) : ((k.length === 1 && !(mods & 14)) ? k : '');
        const act = String(a.action || 'press');
        if (act === 'down') {
          await host.sendKey(k, 'down', txt, mods);
        } else if (act === 'up') {
          await host.sendKey(k, 'up', '', mods);
        } else {
          await host.sendKey(k, 'down', txt, mods);
          await host.sendKey(k, 'up', '', mods);
        }
        executed++;
      } else if (tp === 'text') {
        const txt = String(a.text || '').slice(0, 512);
        for (let i = 0; i < txt.length; i++) {
          const ch = txt[i];
          if (ch === '\r') continue;
          if (ch === '\n') await host.sendKey('enter', 'down', '', 0);
          else if (ch === '\t') await host.sendKey('tab', 'down', '', 0);
          else await host.sendKey(ch.toLowerCase(), 'down', ch, 0);
        }
        executed++;
      } else if (tp === 'paste') {
        await deliverPasteText(String(a.text || '').slice(0, 4096));
        executed++;
      } else if (tp === 'mouse') {
        const x = Math.max(0, Math.min(4096, Math.floor(Number(a.x) || 0)));
        const y = Math.max(0, Math.min(4096, Math.floor(Number(a.y) || 0)));
        const btn = Math.max(1, Math.min(3, Math.floor(Number(a.button) || 1)));
        const act = String(a.action || 'click');
        if (act === 'move') {
          await host.step(false, [x, y]);
        } else if (act === 'down') {
          await host.sendMouse('down', btn, x, y);
        } else if (act === 'up') {
          await host.sendMouse('up', btn, x, y);
        } else {
          await host.sendMouse('down', btn, x, y);
          await host.sendMouse('up', btn, x, y);
        }
        executed++;
      } else {
        return { ok: false, error: 'E_BAD_ARGS: unsupported action type ' + tp };
      }
    }
    dirty = true;
    await host.step(hasTickLoop);
    let imageCaptured = false;
    if (args.include_image === true) {
      imageCaptured = sendLiveSnap(curWorld.seq || 0);
    }
    return {
      ok: true,
      data: { executed, image_captured: imageCaptured },
      casefile: args.include_casefile === false ? undefined : buildCaseFile(),
    };
  }

  onMachineMsgRef = async (d) => {
    try {
      if (d.type === 'welcome') {
        if (curWorld) {
          scheduleSnap(castGen, curWorld.seq || 0, 120);
          postAck({
            seq: curWorld.seq || 0,
            ok: true,
            err: '',
            name: curWorld.name,
            title: curWorld.title,
            sha256: curWorld.trueName,
            canvas_w: canvas.width,
            canvas_h: canvas.height,
            fps: lastFpsText,
            lineage: (curWorld.meta && curWorld.meta.lineage) || [],
            pins: (curWorld.meta && curWorld.meta.pins) || [],
            runtime: host.runtime,
            isolated_worker: host.isolatedWorker,
          });
        }
      } else if (d.type === 'cast') {
        await applyIncomingRun(d);
      } else if (d.type === 'snap_req') {
        if (curWorld && !paused) {
          const crop = (Number(d.w) > 0 && Number(d.h) > 0)
            ? { x: Number(d.x) || 0, y: Number(d.y) || 0, w: Number(d.w), h: Number(d.h) }
            : null;
          sendLiveSnap(curWorld.seq || 0, crop, Number(d.req_id) || 0);
        }
      } else if (d.type === 'rpc_req') {
        const reqId = Math.floor(Number(d.req_id) || 0);
        if (reqId <= 0) return;
        const op = String(d.op || '');
        const rpcArgs = (d.args && typeof d.args === 'object') ? d.args : {};
        try {
          if (op === 'state') {
            sendRpcRes(reqId, await handleRpcState(rpcArgs));
          } else if (op === 'drive') {
            sendRpcRes(reqId, await handleRpcDrive(rpcArgs));
          } else if (op === 'casefile') {
            sendRpcRes(reqId, { ok: true, data: buildCaseFile() });
          } else {
            sendRpcRes(reqId, { ok: false, error: 'E_UNKNOWN_OP: ' + op });
          }
        } catch (re) {
          sendRpcRes(reqId, { ok: false, error: String(re && re.message || re).slice(0, 512) });
        }
      } else if (d.type === 'last_failed') {
        reportErr('Skipped crashed run #' + d.seq + ' (' + d.name + '): ' + d.err);
      } else if (d.type === 'reset') {
        if (openedImmutableUrl || isUntrustedPack) return;
        lastCastKey = '';
        bootStack.length = 0;
        viewingImmutable = false;
        transientLastErr = '';
        lkgRecoveredFrom = '';
        prevHealthyRoot = null;
        clearLkgBooting();
        await clearMachineState();
        await clearPreviousMachineState();
        await bootEmptyMachine();
      }
    } catch (e) {
      reportErr(e && e.message || e);
    }
  };

  // ---- Boot Priority: (1) Immutable Hash URL (#c= / #play= / #gh=) -> (2) Saved Local Machine -> (3) Empty Bare Metal ----
  let bootedInitial = false;
  let initialErr = '';
  async function bootFromHash(rawHash) {
    const hash = String(rawHash || '');
    if (hash.startsWith('#play=')) {
      const decSrc = await H.decompressSpell(hash.slice(6));
      viewingImmutable = true;
      return runSpell({ name: 'shared.spell', title: 'shared', source: decSrc, persist: false });
    }
    if (hash.startsWith('#c=') || hash.startsWith('#gh=')) {
      const ref = hash.startsWith('#c=')
        ? ('/c/' + decodeURIComponent(hash.slice(3)).replace(/^\/c\//, ''))
        : ('gh:' + decodeURIComponent(hash.slice(4)));
      const got = await fetchRef(ref);
      viewingImmutable = true;
      return runSpell({ name: got.name, title: got.name, source: got.raw, persist: false });
    }
    return false;
  }

  if (!safeMode && (location.hash.startsWith('#play=') || location.hash.startsWith('#c=') || location.hash.startsWith('#gh='))) {
    try {
      bootedInitial = await bootFromHash(location.hash);
    } catch (e) { initialErr = String(e && e.message || e); }
  }
  if (!bootedInitial && !safeMode && !isUntrustedPack) {
    try {
      const crashedSha = await readLkgBooting();
      const saved = await loadSavedMachineState();
      const prev = await loadPreviousMachineState();
      const triggerLkgFallback = async (badSha) => {
        lkgRecoveredFrom = badSha;
        const lkgMsg = 'LKG recovered from crashed root ' + badSha.slice(0, 12);
        transientLastErr = lkgMsg;
        reportErr(lkgMsg);
        clearLkgBooting();
        const savedSha = saved ? (saved.sha256 || H.sha256Str(saved.source)) : '';
        const prevSha = prev ? (prev.sha256 || H.sha256Str(prev.source)) : '';
        if (saved && saved.source && savedSha && savedSha !== badSha) {
          const okSaved = await runSpell(Object.assign({}, saved, { persist: false, lkgTrack: true }));
          if (okSaved) return true;
          clearLkgBooting();
        }
        if (prev && prev.source && prevSha !== badSha) {
          await saveMachineState(prev);
          await clearPreviousMachineState();
          const okPrev = await runSpell(Object.assign({}, prev, { persist: false, lkgTrack: true }));
          if (okPrev) return true;
          clearLkgBooting();
        }
        await clearMachineState();
        await clearPreviousMachineState();
        return false;
      };
      if (crashedSha) {
        bootedInitial = await triggerLkgFallback(crashedSha);
      } else if (saved && saved.source) {
        const latestHome = packSpells['magic-home.spell'] || '';
        const isStaleStockHome = saved.name === 'magic-home.spell' && latestHome && saved.source !== latestHome;
        if (isStaleStockHome) {
          await clearMachineState();
          await clearPreviousMachineState();
        } else {
          bootedInitial = await runSpell(Object.assign({}, saved, { persist: false, lkgTrack: true }));
          if (!bootedInitial) {
            const badSha = saved.sha256 || H.sha256Str(saved.source);
            bootedInitial = await triggerLkgFallback(badSha);
          }
        }
      }
    } catch (e) { initialErr = String(e && e.message || e); }
  }
  if (!bootedInitial) {
    if (!isUntrustedPack) clearLkgBooting();
    await bootEmptyMachine();
    if (initialErr) reportErr(initialErr);
  }

  window.addEventListener('popstate', async () => {
    if (bootStack.length > 0) {
      try { await popBootParent(); } catch (e) { reportErr(e && e.message || e); }
    }
  });

  window.addEventListener('hashchange', async () => {
    try {
      transientLastErr = '';
      if (location.hash.startsWith('#play=') || location.hash.startsWith('#c=') || location.hash.startsWith('#gh=')) {
        await bootFromHash(location.hash);
      } else if (isUntrustedPack) {
        viewingImmutable = true;
        openedImmutableUrl = true;
        await bootEmptyMachine();
      } else {
        viewingImmutable = false;
        openedImmutableUrl = false;
        const saved = await loadSavedMachineState();
        if (saved && saved.source) await runSpell(Object.assign({}, saved, { persist: false }));
        else await bootEmptyMachine();
      }
    } catch (e) { reportErr(e && e.message || e); }
  });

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
      if (openedImmutableUrl || isUntrustedPack) return;
      lastCastKey = '';
      bootStack.length = 0;
      viewingImmutable = false;
      transientLastErr = '';
      lkgRecoveredFrom = '';
      prevHealthyRoot = null;
      clearLkgBooting();
      await clearMachineState();
      await clearPreviousMachineState();
      await bootEmptyMachine();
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
      const mv = pendingMove; pendingMove = null;
      dirty = false;
      await host.step(doTick, mv);
    },
    onFps(fps, avgMs) { lastFpsText = fps + ' FPS · ' + avgMs.toFixed(1) + ' ms'; },
    onIdleStep(dt) { if (curWorld) lastFpsText = (curWorld.meta.clocks || 'live') + ' · ' + dt.toFixed(1) + ' ms'; },
    onError: handleRuntimeError,
  });

  window.__MAGIC__ = {
    get runtime() { return host.runtime; },
    get isolatedWorker() { return host.isolatedWorker; },
    get machineId() { return machineId; },
    get mcpUrl() { return machineMcpUrl; },
    get identity() { return { pub: sovereignId.pub, handle: currentIdHandle(), alg: sovereignId.alg }; },
    get lkgRecoveredFrom() { return lkgRecoveredFrom; },
    getCaseFile: buildCaseFile,
    get lastError() { return lastError; },
    get bootDepth() { return bootStack.length; },
    get navCollapsed() { return navCollapsed; },
    setNavCollapsed,
    bootBack: () => popBootParent(),
    manifestSpell: runSpell,
    runSpell,
    bootEmptyMachine,
    bootHomeSpell: bootEmptyMachine,
    mountPackBytes,
    mountPackRef,
    fetchRef,
    addMirror,
    getAtlas: () => loadedAtlas,
    captureSnap: captureSnapData,
    async casStats() {
      const st = await idbStats();
      return { ram_count: casMap.size, idb_enabled: idbEnabled, idb_count: st.count, idb_bytes: st.bytes, mirrors: [...casMirrors] };
    },
    getWorld: () => curWorld,
    isSseConnected: () => sseConnected,
    isRoomConnected: () => host.roomConnected,
    cloudSurfaces: host.cloudSurfaces,
    ready: true,
  };
})();
