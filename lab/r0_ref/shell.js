// r0_ref/shell.js — Hardened v4 Single-File Reference ces-kernel/2 Supervisor (Post-Audits #5A, #5C, #6A, #7A)
// Closes EVERY Audit #7A finding (H1, H2, M1, M2, L3, L5):
//  - 7A-H1: Sanitizes & locks `document.documentElement` (`inert=false`, `hidden=false`, `!important` clip/opacity/transform/zoom resets)
//           so HTML5 duplicate-`<html>` attribute merging in `static_html` can NEVER disable/hide the Control Bar!
//  - 7A-H2: Freezes/undefines `['Worker','SharedWorker','BroadcastChannel','importScripts']` pre-boot inside `WORKER_SRC` (fail-closed!);
//           `Pause` sends `pause_all` terminating active Worker pools (stopping background timers!) & pauses Plane-3 frames;
//           `Resume` respawns cleanly from `isl.stateJson` and drains `isl.eventQueue`!
//  - 7A-M1: Serializes `uiTree` as <=262 KiB JSON string in `WORKER_SRC`, rejects oversized `uiTreeJson`/`nextStateJson` cleanly
//           (never slicing JSON!), commits `p.loadedSha = job.msg.engineSha`, and replaces `Object.entries(attrs.style)` with bounded `for..in`!
//  - 7A-M2: `bootWorkerHost()` hooks `globalKillAbort` so `Kill` mid-boot cancels the 3s timer cleanly + `try/catch` around boot!
//  - 7A-L3/L5: `E_USER_KILLED` on `Kill`-abort, `sha256Hex` `try/catch` releasing `rd.reserved`, `destroyPool` on `terminateAfter` error paths,
//              `eventQueue` capped at 64, and `..` rejected in `SAFE_HREF`!
(function () {
  'use strict';
  const BOOT_SYM = Symbol.for('ces.r0.booted');
  if (window[BOOT_SYM] === true) return;
  window[BOOT_SYM] = true;

  const MAX_CAS_BYTES = 4 * 1024 * 1024;
  const MAX_TOTAL_CAS_BYTES = 24 * 1024 * 1024;
  const MAX_CONCURRENT_FETCHES = 4;
  const FETCH_TIMEOUT_MS = 10000;
  const WORKER_HOST_TIMEOUT_MS = 3000;
  const FRAME_BOOT_TIMEOUT_MS = 2000;
  const MAX_SHEBANG_DEPTH = 8;
  const MAX_DEPS = 32;
  const MAX_SLOTS = 16;
  const MAX_STAGES = 8;
  const MAX_UI_NODES = 4000;
  const MAX_UI_VISITS = MAX_UI_NODES * 2;
  const MAX_UI_DEPTH = 32;
  const MAX_TEXT_LEN = 32768;
  const MAX_STATE_BYTES = 262144;
  const MAX_FAULTS = 3;
  const HEX64_RE = /^[0-9a-f]{64}$/;
  const SLOT_ID_RE = /^ces-slot-[a-zA-Z0-9_-]{1,64}$/;
  const SHEBANG_RE = /^#!([^\s;]+)(?:\s+([^;\r\n]*))?(?:\s*;[^\r\n]*)?\r?\n/;
  const td = new TextDecoder('utf-8');

  // ---- Inlined Plane-2 Helper Script (authorized ONLY via exact `'sha256-...'` CSP hash — ZERO HTTP URLs!) ----
  const WORKER_HOST_SCRIPT = `(function(){'use strict';
const WORKER_SRC=\`'use strict';
const post=self.postMessage.bind(self);
const origImportScripts=typeof self.importScripts==='function'?self.importScripts.bind(self):null;
const LOCKED_WORKER_APIS=['Worker','SharedWorker','BroadcastChannel','importScripts'];
for(let obj=self;obj&&obj!==Object.prototype;obj=Object.getPrototypeOf(obj)){
  for(const k of LOCKED_WORKER_APIS){
    if(Object.prototype.hasOwnProperty.call(obj,k)){
      try{Object.defineProperty(obj,k,{value:undefined,writable:false,configurable:false});}catch(_){}
    }
  }
}
for(const k of LOCKED_WORKER_APIS){
  if(typeof self[k]!=='undefined')throw new Error('E_WORKER_LOCKDOWN_FAILED:'+k);
}
let cachedSha=null,ShimuRef=null;
function loadEngine(sha,code){
  if(ShimuRef&&cachedSha===sha)return ShimuRef;
  const fn=new Function('self',code+';return self.Shimu||(typeof Shimu!=="undefined"?Shimu:null);');
  ShimuRef=fn(self);cachedSha=sha;return ShimuRef;
}
self.onmessage=async(ev)=>{
  const msg=ev.data||{};
  if(msg.type==='probe_egress'){
    const out={id:msg.id,ok:true,fetchBlocked:null,wsBlocked:null,importScriptsBlocked:null,nestedWorkerBlocked:typeof self.Worker==='undefined'};
    try{await fetch(msg.gatewayBase+'/c/probe_worker_leak');out.fetchLeaked=true;}catch(e){out.fetchBlocked=e.name||'Error';}
    try{if(!origImportScripts)throw new Error('Disabled');origImportScripts(msg.gatewayBase+'/s/r0/v2/shell.js?d=WORKER_EXFIL');out.importScriptsLeaked=true;}catch(e){out.importScriptsBlocked=e.name||'Error';}
    try{
      const ws=new WebSocket(msg.gatewayBase.replace(/^http/,'ws')+'/live/leak');
      await new Promise((r)=>{ws.onerror=()=>{out.wsBlocked='onerror';r();};ws.onopen=()=>{out.wsLeaked=true;ws.close();r();};setTimeout(()=>{if(!out.wsBlocked&&!out.wsLeaked)out.wsBlocked='blocked';r();},120);});
    }catch(e){out.wsBlocked=e.name||'SecurityError';}
    post(out);return;
  }
  if(msg.type==='eval_stage'||msg.type==='eval_tea'){
    try{
      const Shimu=loadEngine(msg.engineSha,msg.engineCode);
      const mkS=(s)=>({t:'str',v:String(s)});
      const vm=Shimu.createVM({
        caps:{},
        maxSteps:msg.maxSteps||500000,
        maxAllocBytes:msg.maxAllocBytes||(16*1024*1024),
        extraBuiltins:{
          'sys/stdin':()=>mkS(msg.stdinText||''),
          'sys/state-json':()=>mkS(msg.stateJson||'null'),
          'sys/event':()=>mkS(msg.event||'init'),
          'sys/tail-json':()=>mkS(msg.tailJson||'[]'),
        }
      });
      const res=vm.run(msg.programSrc);
      const outStr=Shimu.valToStr(res,false);
      if(msg.type==='eval_stage'){
        if(outStr.length>262144)throw new Error('E_STDOUT_TOO_LARGE');
        post({id:msg.id,ok:true,stdout:outStr});return;
      }
      const parsed=JSON.parse(outStr);
      const stateStr=JSON.stringify(parsed.state===undefined?null:parsed.state);
      if(stateStr.length>262144)throw new Error('E_STATE_TOO_LARGE');
      const uiStr=JSON.stringify(parsed.ui===undefined?null:parsed.ui);
      if(uiStr.length>262144)throw new Error('E_UI_TOO_LARGE');
      post({id:msg.id,ok:true,nextStateJson:stateStr,uiTreeJson:uiStr});
    }catch(e){
      const m=String(e&&e.message||e).slice(0,512);
      const code=m.includes('E_FUEL_ALLOC')?'E_FUEL_ALLOC':m.includes('E_FUEL_STEPS')?'E_FUEL_STEPS':m.includes('E_STATE_TOO_LARGE')?'E_STATE_TOO_LARGE':m.includes('E_UI_TOO_LARGE')?'E_UI_TOO_LARGE':m.includes('E_STDOUT_TOO_LARGE')?'E_STDOUT_TOO_LARGE':'E_RUNTIME';
      post({id:msg.id,ok:false,code,detail:m});
    }
  }
};\`;
const blobUrl=URL.createObjectURL(new Blob([WORKER_SRC],{type:'text/javascript'}));
const pools=new Map();
let hostPort=null,killedAll=false,booted=false;
const MAX_QUEUE=64;
const WORKER_ERR_CODES=new Set(['E_FUEL_ALLOC','E_FUEL_STEPS','E_STATE_TOO_LARGE','E_UI_TOO_LARGE','E_STDOUT_TOO_LARGE','E_RUNTIME']);
function getPool(key){
  let p=pools.get(key);
  if(!p){p={key,worker:null,loadedSha:null,queue:[],active:null};pools.set(key,p);}
  return p;
}
function destroyPool(key){
  const p=pools.get(key);
  if(!p)return;
  if(p.active){clearTimeout(p.active.timer);settleFail(p.active.msg.id,'E_POOL_TERMINATED','Pool terminated');p.active=null;}
  while(p.queue.length){const q=p.queue.shift();settleFail(q.id,'E_POOL_TERMINATED','Pool terminated');}
  if(p.worker){try{p.worker.terminate();}catch(_){}p.worker=null;p.loadedSha=null;}
  pools.delete(key);
}
function settleFail(id,code,detail,limit_hit){
  hostPort.postMessage({id,ok:false,code,detail:String(detail||'').slice(0,512),limit_hit:limit_hit||null});
}
function pump(p){
  if(killedAll||p.active||p.queue.length===0)return;
  const msg=p.queue.shift();
  if(!p.worker){
    p.worker=new Worker(blobUrl);
    p.loadedSha=null;
    p.worker.onmessage=(ev)=>{
      if(!p.active){
        // 8A-M2: Terminate rogue idle Worker sending unsolicited messages!
        try{p.worker.terminate();}catch(_){}p.worker=null;p.loadedSha=null;return;
      }
      const d=ev.data;
      if(!d||typeof d!=='object'||d.id!==p.active.msg.id){
        const job=p.active;p.active=null;clearTimeout(job.timer);
        try{p.worker.terminate();}catch(_){}p.worker=null;p.loadedSha=null;
        settleFail(job.msg.id,'E_PROTOCOL_SPOOF','Mismatched worker response id');
        if(job.msg.terminateAfter){destroyPool(p.key);return;}
        pump(p);return;
      }
      const job=p.active;p.active=null;clearTimeout(job.timer);
      const safe={id:d.id,ok:!!d.ok};
      const failBad=(code,detail)=>{
        try{p.worker.terminate();}catch(_){}p.worker=null;p.loadedSha=null;
        settleFail(d.id,code,detail);
        if(job.msg.terminateAfter){destroyPool(p.key);return;}
        pump(p);
      };
      if(d.ok){
        if(job.msg.type==='eval_stage'){
          if(typeof d.stdout!=='string'||d.stdout.length>262144){failBad('E_STDOUT_TOO_LARGE','Invalid or oversized stage stdout');return;}
          safe.stdout=d.stdout;
        }
        if(d.nextStateJson!==undefined){
          if(typeof d.nextStateJson!=='string'||d.nextStateJson.length>262144){failBad('E_STATE_TOO_LARGE','State JSON exceeded 256 KiB');return;}
          safe.nextStateJson=d.nextStateJson;
        }
        if(d.uiTreeJson!==undefined){
          if(typeof d.uiTreeJson!=='string'||d.uiTreeJson.length>262144){failBad('E_UI_TOO_LARGE','UI tree JSON exceeded 256 KiB');return;}
          safe.uiTreeJson=d.uiTreeJson;
        }
        // 9A-H1: Gate egress-probe fields strictly to probe_egress and coerce to <= 64-char strings!
        if(job.msg.type==='probe_egress'&&d.fetchBlocked!==undefined){
          const s64=(v)=>typeof v==='string'?v.slice(0,64):null;
          safe.fetchBlocked=s64(d.fetchBlocked);safe.fetchLeaked=!!d.fetchLeaked;
          safe.wsBlocked=s64(d.wsBlocked);safe.wsLeaked=!!d.wsLeaked;
          safe.importScriptsBlocked=s64(d.importScriptsBlocked);safe.importScriptsLeaked=!!d.importScriptsLeaked;
          safe.nestedWorkerBlocked=!!d.nestedWorkerBlocked;
        }
        if(job.msg.engineSha)p.loadedSha=job.msg.engineSha;
      }else{
        // 8A-H2 & 9A-L2: Strict Worker error code allowlist, zero untrusted limit_hit, string-only detail!
        const rawCode=typeof d.code==='string'?d.code:'E_RUNTIME';
        safe.code=WORKER_ERR_CODES.has(rawCode)?rawCode:'E_RUNTIME';
        safe.detail=typeof d.detail==='string'?d.detail.slice(0,512):'';
        safe.limit_hit=null;
      }
      hostPort.postMessage(safe);
      if(job.msg.terminateAfter){destroyPool(p.key);return;}
      pump(p);
    };
    p.worker.onerror=(ev)=>{
      if(!p.active){try{p.worker.terminate();}catch(_){}p.worker=null;p.loadedSha=null;return;}
      const job=p.active;p.active=null;clearTimeout(job.timer);
      try{p.worker.terminate();}catch(_){}p.worker=null;p.loadedSha=null;
      settleFail(job.msg.id,'E_WORKER_CRASH',String(ev.message||'crash'));
      if(job.msg.terminateAfter){destroyPool(p.key);return;}
      pump(p);
    };
  }
  const sendMsg=Object.assign({},msg);
  const isCold = !!(sendMsg.engineSha && p.loadedSha !== sendMsg.engineSha);
  if(sendMsg.engineSha&&p.loadedSha===sendMsg.engineSha){sendMsg.engineCode='';}
  const tms=isCold?(msg.coldTimeoutMs||1500):(msg.timeoutMs||150);
  const timer=setTimeout(()=>{
    if(!p.active||p.active.msg.id!==msg.id)return;
    p.active=null;
    const t0=performance.now();
    try{p.worker.terminate();}catch(_){}p.worker=null;p.loadedSha=null;
    settleFail(msg.id,'E_TIMEOUT_KILL','Terminated stalled Worker after '+tms+' ms (kill='+Math.round(performance.now()-t0)+' ms)',tms+'ms');
    if(msg.terminateAfter){destroyPool(p.key);return;}
    pump(p);
  },tms);
  p.active={msg,timer};
  p.worker.postMessage(sendMsg);
}
function onInit(ev){
  if(booted||ev.source!==window.parent)return;
  if(!ev.data||ev.data.type!=='init_worker_host'||!ev.ports||ev.ports.length!==1)return;
  booted=true;
  window.removeEventListener('message',onInit);
  hostPort=ev.ports[0];
  hostPort.onmessage=(mEv)=>{
    const msg=mEv.data||{};
    if(msg.type==='kill_all'||msg.type==='pause_all'){
      const isKill=msg.type==='kill_all';
      if(isKill)killedAll=true;
      for(const p of pools.values()){
        if(p.active){clearTimeout(p.active.timer);settleFail(p.active.msg.id,isKill?'E_USER_KILLED':'E_PAUSED',isKill?'Halted':'Paused');p.active=null;}
        while(p.queue.length){const q=p.queue.shift();settleFail(q.id,isKill?'E_USER_KILLED':'E_PAUSED',isKill?'Halted':'Paused');}
        if(p.worker){try{p.worker.terminate();}catch(_){}p.worker=null;p.loadedSha=null;}
      }
      pools.clear();
      return;
    }
    if(killedAll){if(msg.id!==undefined)settleFail(msg.id,'E_USER_KILLED','Halted');return;}
    if(msg.type==='terminate_pool'){destroyPool(String(msg.poolKey||''));return;}
    const p=getPool(String(msg.poolKey||'default'));
    if(p.queue.length>=MAX_QUEUE){settleFail(msg.id,'E_QUEUE_FULL','Worker queue full');return;}
    p.queue.push(msg);pump(p);
  };
  hostPort.postMessage({type:'host_ready'});
}
window.addEventListener('message',onInit);
})();`;

  // ---- Inlined Plane-3 DOM Guest Bootstrap (authorized ONLY via exact `'sha256-...'` CSP hash — ZERO HTTP URLs, ZERO blob:!) ----
  const GUEST_SCRIPT = `(function(){'use strict';
const RTC_KEYS=['RTCPeerConnection','webkitRTCPeerConnection','mozRTCPeerConnection','RTCDataChannel','RTCIceTransport','RTCIceCandidate','RTCSessionDescription'];
for(const k of RTC_KEYS){
  if(k in window){
    try{Object.defineProperty(window,k,{value:undefined,writable:false,configurable:false});}catch(_){}
    if(typeof window[k]!=='undefined')throw new Error('E_WEBRTC_FREEZE_FAILED:'+k);
  }
}
let booted=false,pauseHandlers=[];
function onInit(ev){
  if(booted||ev.source!==window.parent)return;
  if(!ev.data||ev.data.type!=='boot_guest_html'||!ev.ports||ev.ports.length!==1||typeof ev.data.gatewayBase!=='string')return;
  booted=true;
  window.removeEventListener('message',onInit);
  const port=ev.ports[0];
  port.onmessage=(m)=>{
    if(m.data&&(m.data.type==='pause'||m.data.type==='resume')){
      for(const fn of pauseHandlers){try{fn(m.data.type==='pause');}catch(_){}}
    }
  };
  window.__CES_GUEST__=Object.freeze({
    gatewayBase:ev.data.gatewayBase,
    report:(obj)=>port.postMessage(obj),
    onPause:(fn)=>{if(typeof fn==='function')pauseHandlers.push(fn);},
  });
  const tpl=document.createElement('template');
  tpl.innerHTML=String(ev.data.html||'');
  const scripts=[];
  for(const sc of tpl.content.querySelectorAll('script')){
    const t=(sc.getAttribute('type')||'').trim().toLowerCase();
    if(!t||t==='text/javascript'||t==='application/javascript'){scripts.push(sc.textContent);sc.remove();}
  }
  document.body.appendChild(tpl.content);
  for(const code of scripts){(new Function(code))();}
}
window.addEventListener('message',onInit);
})();`;

  // Compact FIPS 180-4 SHA-256
  const K256 = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
  ]);
  function sha256RawBytes(u8) {
    const bitLen = u8.length * 8;
    const padLen = ((u8.length + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(u8); buf[u8.length] = 0x80;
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
        const t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
        const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
      }
      h0=(h0+a)>>>0; h1=(h1+b)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;
      h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;
    }
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    [h0,h1,h2,h3,h4,h5,h6,h7].forEach((v, idx) => odv.setUint32(idx * 4, v, false));
    return out;
  }
  const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
  const toB64 = (u8) => btoa(String.fromCharCode(...u8));
  const te = new TextEncoder();

  const WH_CSP_HASH = 'sha256-' + toB64(sha256RawBytes(te.encode(WORKER_HOST_SCRIPT)));
  const GUEST_CSP_HASH = 'sha256-' + toB64(sha256RawBytes(te.encode(GUEST_SCRIPT)));

  async function sha256Hex(u8) {
    if (globalThis.crypto && crypto.subtle && typeof crypto.subtle.digest === 'function') {
      try { return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', u8))); } catch (_) {}
    }
    return toHex(sha256RawBytes(u8));
  }

  function kErr(code, stage, detail, extra) {
    return Object.assign({ ok: false, code, stage, detail }, extra || {});
  }

  function validateOriginBase(raw) {
    const s = String(raw || '').replace(/\/$/, '');
    if (!/^https?:\/\/[a-zA-Z0-9.\-:[\]]+$/.test(s)) throw new Error('E_BAD_ORIGIN_BASE');
    const u = new URL(s);
    if (u.origin !== s) throw new Error('E_BAD_ORIGIN_BASE');
    const isLocal = u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]';
    if (u.protocol !== 'https:' && !isLocal) throw new Error('E_INSECURE_ORIGIN_BASE');
    return s;
  }

  function escAttr(s) {
    return String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  // ---- 1. Strict <head>-Scoped Manifest + Concurrency/RAM-Bounded CAS Loader ----
  const manifestEl = document.head && document.head.querySelector('script[type="application/json"][id="ces-manifest"]');
  if (!manifestEl) return;
  const manifest = JSON.parse(manifestEl.textContent || '{}');
  const originBase = validateOriginBase(manifest.gatewayBase);
  const dataSnapshots = (manifest.data_snapshots && typeof manifest.data_snapshots === 'object') ? manifest.data_snapshots : {};

  let killed = false, paused = false;
  const globalKillAbort = new AbortController();
  const casCache = new Map();
  let reservedCasBytes = 0; // Synchronous reservation prevents 32-way parallel 24 MiB TOCTOU!
  const lineage = [];

  // 4-way fetch semaphore (bounds simultaneous memory & sockets)
  let inFlightFetches = 0;
  const fetchWaiters = [];
  function acquireFetchSlot() {
    if (inFlightFetches < MAX_CONCURRENT_FETCHES) { inFlightFetches++; return Promise.resolve(); }
    return new Promise((r) => fetchWaiters.push(r));
  }
  function releaseFetchSlot() {
    if (fetchWaiters.length > 0) { const n = fetchWaiters.shift(); n(); }
    else inFlightFetches = Math.max(0, inFlightFetches - 1);
  }

  async function readResponseCapped(resp, maxBytes) {
    let myReserved = 0;
    try {
      if (!resp.body || typeof resp.body.getReader !== 'function') {
        const ab = await resp.arrayBuffer();
        if (ab.byteLength > maxBytes) return { ok: false, code: 'E_CAS_TOO_LARGE', bytesRead: ab.byteLength };
        if (reservedCasBytes + ab.byteLength > MAX_TOTAL_CAS_BYTES) return { ok: false, code: 'E_CAS_RAM_BUDGET', bytesRead: ab.byteLength };
        reservedCasBytes += ab.byteLength;
        myReserved = ab.byteLength;
        return { ok: true, bytes: new Uint8Array(ab), reserved: myReserved };
      }
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          reservedCasBytes -= myReserved; myReserved = 0;
          try { await reader.cancel(); } catch (_) {}
          return { ok: false, code: 'E_CAS_TOO_LARGE', bytesRead: total };
        }
        if (reservedCasBytes + value.byteLength > MAX_TOTAL_CAS_BYTES) {
          reservedCasBytes -= myReserved; myReserved = 0;
          try { await reader.cancel(); } catch (_) {}
          return { ok: false, code: 'E_CAS_RAM_BUDGET', bytesRead: total };
        }
        reservedCasBytes += value.byteLength;
        myReserved += value.byteLength;
        chunks.push(value);
      }
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { out.set(c, off); off += c.byteLength; }
      return { ok: true, bytes: out, reserved: myReserved };
    } catch (e) {
      reservedCasBytes -= myReserved;
      return { ok: false, code: killed ? 'E_USER_KILLED' : (e.name === 'AbortError' ? 'E_CAS_TIMEOUT' : 'E_CAS_NET'), detail: String(e.message || e) };
    }
  }

  function fetchCas(hex) {
    if (!HEX64_RE.test(hex)) return Promise.resolve(kErr('E_BAD_CAS_REF', 'cas.fetch', 'Invalid 64-hex CAS digest', { sha8: String(hex).slice(0, 8) }));
    if (casCache.has(hex)) return casCache.get(hex);
    const p = (async () => {
      if (killed) return kErr('E_USER_KILLED', 'cas.fetch', 'Halted');
      await acquireFetchSlot();
      const ctrl = new AbortController();
      const onGlobalKill = () => ctrl.abort();
      globalKillAbort.signal.addEventListener('abort', onGlobalKill, { once: true });
      const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
      try {
        if (killed) return kErr('E_USER_KILLED', 'cas.fetch', 'Halted');
        let resp;
        try {
          resp = await fetch(`${originBase}/c/${hex}`, { mode: 'cors', credentials: 'omit', redirect: 'error', signal: ctrl.signal });
        } catch (e) {
          return kErr(killed ? 'E_USER_KILLED' : (e.name === 'AbortError' ? 'E_CAS_TIMEOUT' : 'E_CAS_NET'), 'cas.fetch', String(e.message || e), { sha8: hex.slice(0, 8) });
        }
        if (!resp.ok) return kErr('E_CAS_HTTP_' + resp.status, 'cas.fetch', 'HTTP ' + resp.status, { sha8: hex.slice(0, 8) });
        const rd = await readResponseCapped(resp, MAX_CAS_BYTES);
        if (!rd.ok) {
          return kErr(rd.code, 'cas.stream', rd.detail || `Exceeded cap`, { sha8: hex.slice(0, 8), limit_hit: rd.code === 'E_CAS_TOO_LARGE' ? MAX_CAS_BYTES : MAX_TOTAL_CAS_BYTES, bytes_read: rd.bytesRead });
        }
        let actual;
        try {
          actual = await sha256Hex(rd.bytes);
        } catch (e) {
          reservedCasBytes -= rd.reserved;
          return kErr('E_SHA_ERR', 'cas.verify', String(e && e.message || e), { sha8: hex.slice(0, 8) });
        }
        if (actual !== hex) {
          reservedCasBytes -= rd.reserved;
          return kErr('E_SHA_MISMATCH', 'cas.verify', `Expected ${hex.slice(0, 12)}, got ${actual.slice(0, 12)}`, { sha8: hex.slice(0, 8), actual_sha8: actual.slice(0, 8) });
        }
        lineage.push({ sha256: hex, bytes: rd.bytes.byteLength });
        return { ok: true, bytes: rd.bytes, sha256: hex };
      } finally {
        clearTimeout(timer);
        globalKillAbort.signal.removeEventListener('abort', onGlobalKill);
        releaseFetchSlot();
      }
    })();
    casCache.set(hex, p);
    return p;
  }

  // ---- 2. Upfront Closed #! Chain Resolution (exact depth 8, true N-hop!) ----
  function parseShebang(u8) {
    if (u8.length < 2 || u8[0] !== 0x23 || u8[1] !== 0x21) return null;
    let nl = -1;
    for (let i = 2; i < Math.min(u8.length, 512); i++) { if (u8[i] === 0x0a) { nl = i; break; } }
    if (nl < 0) return null;
    const head = td.decode(u8.subarray(0, nl + 1));
    const m = SHEBANG_RE.exec(head);
    if (!m) return { err: kErr('E_BAD_SHEBANG', 'shebang.parse', 'Malformed #! header') };
    return { target: m[1], argv: (m[2] || '').trim() ? m[2].trim().split(/\s+/) : [], payload: u8.subarray(nl + 1) };
  }

  async function resolveChain(rootCasHex) {
    const frames = [];
    const seen = new Set();
    let curRef = 'cas:' + rootCasHex;
    for (let depth = 0; depth <= MAX_SHEBANG_DEPTH; depth++) {
      if (curRef === 'js' || curRef === 'html') return { ok: true, native: curRef, frames };
      if (depth === MAX_SHEBANG_DEPTH) break;
      if (!curRef.startsWith('cas:')) return kErr('E_CLOSED_SHEBANG_ONLY', 'shebang.resolve', `Disallowed target "${curRef}"`);
      const hex = curRef.slice(4);
      if (seen.has(hex)) return kErr('E_SHEBANG_CYCLE', 'shebang.resolve', 'Cycle in #! chain', { sha8: hex.slice(0, 8) });
      seen.add(hex);
      const blob = await fetchCas(hex);
      if (!blob.ok) return blob;
      const parsed = parseShebang(blob.bytes);
      if (!parsed) return kErr('E_MISSING_SHEBANG', 'shebang.parse', 'Executable CAS cell missing #! at byte 0', { sha8: hex.slice(0, 8) });
      if (parsed.err) return parsed.err;
      frames.push({ ref: curRef, sha256: hex, argv: parsed.argv, bytes: parsed.payload });
      curRef = parsed.target;
    }
    return kErr('E_SHEBANG_DEPTH', 'shebang.resolve', `Exceeded max #! depth ${MAX_SHEBANG_DEPTH}`);
  }

  // ---- 3. Plane-2 Confined Zero-Egress Helper Iframe (Tracked for Kill, 3s Timeout) ----
  let workerHostPort = null;
  let workerHostFrame = null;
  let reqSeq = 1;
  const pendingWorkerJobs = new Map();

  function bootWorkerHost() {
    if (killed) return Promise.resolve(null);
    return new Promise((resolve, reject) => {
      const f = document.createElement('iframe');
      f.setAttribute('sandbox', 'allow-scripts');
      f.setAttribute('aria-hidden', 'true');
      f.style.cssText = 'position:fixed!important;width:0!important;height:0!important;border:0!important;visibility:hidden!important;pointer-events:none!important';
      const innerCsp = [
        "default-src 'none'",
        `script-src '${WH_CSP_HASH}' 'unsafe-eval' blob:`,
        "connect-src 'none'",
        "worker-src blob:",
        "frame-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
      ].join('; ');
      f.srcdoc = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><meta http-equiv="Content-Security-Policy" content="${escAttr(innerCsp)}"></head><body><script>${WORKER_HOST_SCRIPT}<\/script></body></html>`;
      const ch = new MessageChannel();
      let settled = false;
      const onKill = () => {
        if (settled) return;
        settled = true; clearTimeout(timer);
        try { ch.port1.close(); } catch (_) {}
        f.remove();
        if (workerHostFrame === f) workerHostFrame = null;
        resolve(null);
      };
      globalKillAbort.signal.addEventListener('abort', onKill, { once: true });
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        globalKillAbort.signal.removeEventListener('abort', onKill);
        try { ch.port1.close(); } catch (_) {}
        f.remove(); reject(new Error('E_WORKER_HOST_TIMEOUT'));
      }, WORKER_HOST_TIMEOUT_MS);
      ch.port1.onmessage = (ev) => {
        const msg = ev.data || {};
        if (msg.type === 'host_ready') {
          if (settled) return;
          settled = true; clearTimeout(timer);
          globalKillAbort.signal.removeEventListener('abort', onKill);
          if (killed) { ch.port1.postMessage({ type: 'kill_all' }); ch.port1.close(); f.remove(); resolve(null); return; }
          workerHostPort = ch.port1;
          resolve(ch.port1);
          return;
        }
        const pend = pendingWorkerJobs.get(msg.id);
        if (pend) { pendingWorkerJobs.delete(msg.id); pend(msg); }
      };
      f.addEventListener('load', () => {
        if (settled || killed || !f.contentWindow) { onKill(); return; }
        f.contentWindow.postMessage({ type: 'init_worker_host', gatewayBase: originBase }, '*', [ch.port2]);
      }, { once: true });
      f.addEventListener('error', () => {
        if (settled) return;
        settled = true; clearTimeout(timer);
        globalKillAbort.signal.removeEventListener('abort', onKill);
        reject(new Error('worker_host failed'));
      });
      workerHostFrame = f;
      document.documentElement.appendChild(f);
    });
  }

  function runWorkerJob(payload) {
    if (killed || !workerHostPort) return Promise.resolve(kErr('E_USER_KILLED', 'worker', 'Halted'));
    return new Promise((resolve) => {
      const id = reqSeq++;
      pendingWorkerJobs.set(id, resolve);
      workerHostPort.postMessage(Object.assign({ id }, payload));
    });
  }

  // ---- 4. 4-Layer Safe UI Tree Renderer (Depth + Visit + Style + Length Caps) ----
  const ALLOWED_TAGS = new Set([
    'div','span','p','h3','h4','ul','ol','li','table','thead','tbody','tr','th','td',
    'button','strong','em','code','pre','small','hr','br','a','meter','progress','dl','dt','dd',
  ]);
  const ALLOWED_STYLE_PROPS = new Set([
    'color','background','padding','margin','gap','display','flexDirection','alignItems',
    'justifyContent','fontWeight','fontSize','fontFamily','border','borderRadius','opacity','textAlign',
  ]);
  const SAFE_STYLE_VAL = /^[a-zA-Z0-9#(),.%\s\-_:\/]+$/;
  const SAFE_HREF = /^(https?:\/\/|#|\/h\/)/i;

  function renderSafeNode(node, state, onAction, depth) {
    if (++state.visits > MAX_UI_VISITS || state.count >= MAX_UI_NODES || depth > MAX_UI_DEPTH) {
      state.clamped = true; return null;
    }
    if (node == null || node === false) return null;
    if (typeof node === 'string' || typeof node === 'number') {
      state.count++;
      const txt = String(node);
      return document.createTextNode(txt.length > MAX_TEXT_LEN ? txt.slice(0, MAX_TEXT_LEN) : txt);
    }
    if (!Array.isArray(node) || typeof node[0] !== 'string') return null;
    const tag = node[0].toLowerCase();
    if (!ALLOWED_TAGS.has(tag)) return null;
    state.count++;
    const el = document.createElement(tag);
    let idx = 1;
    if (node[1] && typeof node[1] === 'object' && !Array.isArray(node[1])) {
      const attrs = node[1];
      idx = 2;
      if (typeof attrs.class === 'string') {
        const toks = attrs.class.slice(0, 256).split(/\s+/).filter((c) => /^u-[a-zA-Z0-9_-]{1,32}$/.test(c));
        if (toks.length) el.className = toks.join(' ');
      }
      if (attrs.style && typeof attrs.style === 'object') {
        let styleChecked = 0;
        for (const k in attrs.style) {
          if (!Object.prototype.hasOwnProperty.call(attrs.style, k)) continue;
          if (++styleChecked > 24 || ++state.visits > MAX_UI_VISITS) { state.clamped = true; break; }
          const v = attrs.style[k];
          if (ALLOWED_STYLE_PROPS.has(k) && typeof v === 'string' && v.length <= 80 && SAFE_STYLE_VAL.test(v) && !/url\s*\(/i.test(v)) {
            el.style[k] = v;
          }
        }
      }
      if (tag === 'a' && typeof attrs.href === 'string' && attrs.href.length <= 512 && SAFE_HREF.test(attrs.href) && !attrs.href.includes('..')) {
        el.setAttribute('href', attrs.href); el.setAttribute('rel', 'noopener noreferrer');
      }
      if (tag === 'td' || tag === 'th') {
        if (Number.isInteger(attrs.colspan) && attrs.colspan >= 1 && attrs.colspan <= 32) el.colSpan = attrs.colspan;
        if (Number.isInteger(attrs.rowspan) && attrs.rowspan >= 1 && attrs.rowspan <= 32) el.rowSpan = attrs.rowspan;
      }
      if (tag === 'button' && attrs.disabled) el.disabled = true;
      if (typeof attrs['data-action'] === 'string' && attrs['data-action'].length <= 64) {
        const action = attrs['data-action'];
        el.setAttribute('data-action', action);
        el.addEventListener('click', (ev) => { ev.preventDefault(); onAction(action); });
      }
    }
    for (; idx < node.length; idx++) {
      if (++state.visits > MAX_UI_VISITS) { state.clamped = true; break; }
      const ch = node[idx];
      if (Array.isArray(ch) && ch.length > 0 && Array.isArray(ch[0])) {
        for (const sub of ch) {
          if (++state.visits > MAX_UI_VISITS) { state.clamped = true; break; }
          const dom = renderSafeNode(sub, state, onAction, depth + 1);
          if (dom) el.appendChild(dom);
        }
      } else {
        const dom = renderSafeNode(ch, state, onAction, depth + 1);
        if (dom) el.appendChild(dom);
      }
    }
    return el;
  }

  function renderDiagnostic(slotEl, errObj) {
    slotEl.textContent = '';
    const box = document.createElement('div');
    box.style.cssText = 'border:1px solid #b44;background:#fff5f5;color:#711;padding:10px 12px;border-radius:6px;font:12px/1.45 monospace';
    const title = document.createElement('strong');
    title.textContent = `[ces-kernel/2] ${errObj.code || 'E_FAULT'} (${errObj.stage || 'runtime'})`;
    const body = document.createElement('div');
    body.textContent = JSON.stringify({ sha8: errObj.sha8 || null, detail: String(errObj.detail || '').slice(0, 300), limit_hit: errObj.limit_hit || null, faults: errObj.faults || null });
    box.append(title, body);
    slotEl.appendChild(box);
  }

  // ---- 5. Hardened Closed-ShadowRoot Control Bar (Audit 7A-H1: sanitize & lock `<html>` against duplicate-<html> merge!) ----
  const islands = new Map();
  const guestFrames = [];
  const guestFramePorts = [];
  const frameAbortResolvers = [];
  const resumeWaiters = [];
  let veilPanel = null;
  let barHostEl = null;

  function waitUntilResumed() {
    if (!paused || killed) return Promise.resolve();
    return new Promise((r) => resumeWaiters.push(r));
  }
  function wakeResumeWaiters() {
    while (resumeWaiters.length) { const fn = resumeWaiters.shift(); fn(); }
  }

  function mountControlBar() {
    // 7A-H1: Neutralize any HTML5 duplicate-`<html>` attribute merging (`inert`, `hidden`, `clip-path`, `opacity`, `zoom`, `transform`)!
    const root = document.documentElement;
    root.inert = false; root.hidden = false;
    root.removeAttribute('inert'); root.removeAttribute('hidden'); root.removeAttribute('style');
    const rootResets = [
      ['clip-path', 'none'], ['opacity', '1'], ['filter', 'none'], ['transform', 'none'],
      ['translate', 'none'], ['scale', 'none'], ['rotate', 'none'], ['zoom', '1'],
      ['visibility', 'visible'], ['display', 'block'], ['pointer-events', 'auto'],
      ['contain', 'none'], ['content-visibility', 'visible'],
    ];
    for (const [prop, val] of rootResets) root.style.setProperty(prop, val, 'important');

    const host = document.createElement('div');
    barHostEl = host;
    const pinnedStyles = [
      ['position', 'fixed'], ['right', '12px'], ['bottom', '12px'], ['top', 'auto'], ['left', 'auto'],
      ['z-index', '2147483647'], ['display', 'block'], ['visibility', 'visible'], ['opacity', '1'],
      ['pointer-events', 'auto'], ['transform', 'none'], ['translate', 'none'], ['scale', 'none'],
      ['rotate', 'none'], ['clip-path', 'none'], ['filter', 'none'], ['content-visibility', 'visible'],
      ['width', 'auto'], ['height', 'auto'], ['overflow', 'visible'],
    ];
    for (const [prop, val] of pinnedStyles) host.style.setProperty(prop, val, 'important');
    const shadow = host.attachShadow({ mode: 'closed' });
    const resetStyle = document.createElement('style');
    resetStyle.textContent = ':host { all: initial !important; position: fixed !important; right: 12px !important; bottom: 12px !important; z-index: 2147483647 !important; display: block !important; visibility: visible !important; opacity: 1 !important; pointer-events: auto !important; transform: none !important; clip-path: none !important; filter: none !important; }';
    const bar = document.createElement('div');
    bar.style.cssText = 'display:flex;gap:6px;align-items:center;background:#111;color:#eee;padding:6px 10px;border-radius:999px;font:12px/1 system-ui,sans-serif;box-shadow:0 4px 16px rgba(0,0,0,.28)';
    const mkBtn = (label, onClick) => {
      const b = document.createElement('button');
      b.textContent = label;
      b.style.cssText = 'background:#2a2a2a;color:#fff;border:1px solid #444;border-radius:999px;padding:3px 9px;cursor:pointer;font:inherit';
      b.addEventListener('click', onClick);
      return b;
    };
    const pauseBtn = mkBtn('Pause', () => {
      paused = !paused;
      pauseBtn.textContent = paused ? 'Resume' : 'Pause';
      if (paused) {
        // Hard-SIGSTOP all Plane-2 Workers (kills background timers) + advisory pause signal to Plane-3 frames
        if (workerHostPort) { try { workerHostPort.postMessage({ type: 'pause_all' }); } catch (_) {} }
        for (const p of guestFramePorts) { try { p.postMessage({ type: 'pause' }); } catch (_) {} }
      } else {
        wakeResumeWaiters();
        for (const p of guestFramePorts) { try { p.postMessage({ type: 'resume' }); } catch (_) {} }
        for (const isl of islands.values()) { if (isl.drain) isl.drain(); }
      }
    });
    const killBtn = mkBtn('Kill', () => {
      killed = true;
      wakeResumeWaiters();
      globalKillAbort.abort();
      for (const fn of frameAbortResolvers) fn();
      frameAbortResolvers.length = 0;
      for (const p of guestFramePorts) { try { p.close(); } catch (_) {} }
      guestFramePorts.length = 0;
      for (const f of guestFrames) f.remove();
      guestFrames.length = 0;
      if (workerHostPort) { try { workerHostPort.postMessage({ type: 'kill_all' }); workerHostPort.close(); } catch (_) {} }
      if (workerHostFrame) { workerHostFrame.remove(); workerHostFrame = null; workerHostPort = null; }
      for (const [id, pend] of pendingWorkerJobs.entries()) { pendingWorkerJobs.delete(id); pend(kErr('E_USER_KILLED', 'ring0.control', 'Halted')); }
      for (const isl of islands.values()) renderDiagnostic(isl.el, kErr('E_USER_KILLED', 'ring0.control', 'Halted by user SIGKILL'));
    });
    const veilBtn = mkBtn('Veil', () => {
      veilPanel.hidden = !veilPanel.hidden;
      if (!veilPanel.hidden) {
        veilPanel.textContent = JSON.stringify({
          kernel: 'ces-kernel/2', origin: window.origin, lineage,
          islands: Array.from(islands.values(), (i) => ({ id: i.id, faults: i.faults, open: i.circuitOpen })),
        }, null, 2);
      }
    });
    veilPanel = document.createElement('pre');
    veilPanel.hidden = true;
    veilPanel.style.cssText = 'position:fixed;right:12px;bottom:52px;max-width:460px;max-height:50vh;overflow:auto;background:#111;color:#9ef;padding:10px;border-radius:8px;font:11px/1.4 monospace;margin:0;white-space:pre-wrap';
    bar.append(pauseBtn, killBtn, veilBtn);
    shadow.append(resetStyle, bar, veilPanel);
    document.documentElement.appendChild(host);
    return { clickPause: () => pauseBtn.click(), clickKill: () => killBtn.click(), openVeil: () => { if (veilPanel.hidden) veilBtn.click(); return veilPanel.textContent; } };
  }

  // Pack N-hop chain `[F_0 (leaf), ..., F_{k-1} (top userland interp), F_k (JS VM)]` into `{ engineSha, engineCode, programSrc, tailJson }`!
  function prepareJsChainJob(chain) {
    if (chain.native !== 'js' || chain.frames.length < 2) {
      return { ok: false, err: kErr('E_NATIVE_MISMATCH', 'shebang.validate', `Island requires >=2-hop #!cas:engine -> #!js (got native=${chain.native}, len=${chain.frames.length})`) };
    }
    const last = chain.frames.length - 1;
    const engineFrame = chain.frames[last];
    const interpFrame = chain.frames[last - 1];
    // Remaining frames from outer-to-inner (`[F_{last-2}, ..., F_0]`) passed cleanly via (sys/tail-json)!
    const tailFrames = [];
    for (let i = last - 2; i >= 0; i--) {
      const f = chain.frames[i];
      tailFrames.push({ ref: f.ref, sha256: f.sha256, argv: f.argv, text: td.decode(f.bytes) });
    }
    return {
      ok: true,
      engineSha: engineFrame.sha256,
      engineCode: td.decode(engineFrame.bytes),
      programSrc: td.decode(interpFrame.bytes),
      tailJson: JSON.stringify(tailFrames),
    };
  }

  // ---- 6. Unified Multi-Stage Pipeline Island (Per-Stage Isolated Workers!) & !frame DOM Guest ----
  async function mountIsland(slotDef) {
    if (killed || !SLOT_ID_RE.test(slotDef.id)) return;
    const slotEl = document.getElementById(slotDef.id);
    if (!slotEl) return;
    slotEl.style.cssText = 'contain:layout style paint;isolation:isolate;max-height:80vh;overflow:auto;border:1px solid #ddd;padding:10px;border-radius:6px;margin:10px 0';

    const stages = Array.isArray(slotDef.stages) ? slotDef.stages.slice(0, MAX_STAGES) : [];
    if (Array.isArray(slotDef.stages) && slotDef.stages.length > MAX_STAGES) {
      renderDiagnostic(slotEl, kErr('E_TOO_MANY_STAGES', 'pipe.validate', `Stage count exceeded ${MAX_STAGES}`));
      return;
    }
    let initStateJson = 'null';
    try {
      initStateJson = JSON.stringify(slotDef.init_state === undefined ? null : slotDef.init_state);
      if (initStateJson.length > MAX_STATE_BYTES) throw new Error('E_STATE_TOO_LARGE');
    } catch (_) {
      renderDiagnostic(slotEl, kErr('E_BAD_INIT_STATE', 'slot.init', 'Invalid or oversized init_state'));
      return;
    }

    const isl = {
      id: slotDef.id, el: slotEl, stateJson: initStateJson,
      faults: 0, circuitOpen: false, lastDiag: null, upstreamStdin: '',
      eventQueue: [], runningEvent: false,
    };
    islands.set(slotDef.id, isl);

    // Run upstream stages 0..N-2 ONCE in DISTINCT isolated Workers terminated immediately on completion (Audit 6A-H1)!
    let pipeData = '';
    for (let sIdx = 0; sIdx < stages.length - 1; sIdx++) {
      if (killed) return;
      const st = stages[sIdx];
      if (st.kind === 'mutable_data') {
        if (!Object.prototype.hasOwnProperty.call(dataSnapshots, st.ref)) {
          isl.lastDiag = kErr('E_MISSING_DATA_SNAPSHOT', 'pipe.data', `No server-inlined snapshot for ${st.ref}`);
          renderDiagnostic(slotEl, isl.lastDiag); return;
        }
        pipeData = String(dataSnapshots[st.ref]);
        continue;
      }
      if (st.kind === 'cas') {
        const ch = await resolveChain(st.sha);
        if (killed) return;
        if (!ch.ok) { isl.lastDiag = ch; renderDiagnostic(slotEl, ch); return; }
        const jobSpec = prepareJsChainJob(ch);
        if (!jobSpec.ok) { isl.lastDiag = jobSpec.err; renderDiagnostic(slotEl, jobSpec.err); return; }
        let r;
        while (true) {
          if (paused) await waitUntilResumed();
          if (killed) return;
          r = await runWorkerJob({
            type: 'eval_stage', poolKey: `${isl.id}:stage:${sIdx}`, terminateAfter: true, timeoutMs: 150,
            engineSha: jobSpec.engineSha, engineCode: jobSpec.engineCode,
            programSrc: jobSpec.programSrc, tailJson: jobSpec.tailJson, stdinText: pipeData,
          });
          if (killed) return;
          // 9A-M1: Trust E_PAUSED regardless of rapid Pause->Resume toggle (Workers cannot forge E_PAUSED!)
          if (r && r.code === 'E_PAUSED') continue;
          break;
        }
        if (!r.ok) { isl.lastDiag = r; renderDiagnostic(slotEl, r); return; }
        pipeData = r.stdout;
      } else {
        isl.lastDiag = kErr('E_BAD_STAGE_KIND', 'pipe.validate', `Unknown stage kind ${st.kind}`);
        renderDiagnostic(slotEl, isl.lastDiag); return;
      }
    }
    isl.upstreamStdin = pipeData;

    const term = stages[stages.length - 1];
    if (!term || term.kind !== 'cas') {
      isl.lastDiag = kErr('E_BAD_TERMINAL_STAGE', 'pipe.validate', 'Terminal stage must be cas');
      renderDiagnostic(slotEl, isl.lastDiag); return;
    }
    const chain = await resolveChain(term.sha);
    if (killed) return;
    if (!chain.ok) { isl.lastDiag = chain; renderDiagnostic(slotEl, chain); return; }
    const termJob = prepareJsChainJob(chain);
    if (!termJob.ok) { isl.lastDiag = termJob.err; renderDiagnostic(slotEl, termJob.err); return; }

    async function drainEvents() {
      if (isl.runningEvent) return;
      isl.runningEvent = true;
      try {
        while (isl.eventQueue.length > 0 && !killed && !paused && !isl.circuitOpen) {
          const evName = isl.eventQueue.shift();
          const res = await runWorkerJob({
            type: 'eval_tea', poolKey: `${isl.id}:term`, timeoutMs: 150,
            engineSha: termJob.engineSha, engineCode: termJob.engineCode,
            programSrc: termJob.programSrc, tailJson: termJob.tailJson,
            stdinText: isl.upstreamStdin, stateJson: isl.stateJson, event: evName,
          });
          if (killed) return;
          if (rIsPaused(res)) { isl.eventQueue.unshift(evName); return; }
          if (!res.ok) {
            isl.faults++;
            const code = isl.faults >= MAX_FAULTS ? 'E_CIRCUIT_OPEN' : (res.code || 'E_ISLAND_FAULT');
            if (isl.faults >= MAX_FAULTS) isl.circuitOpen = true;
            isl.lastDiag = kErr(code, 'worker.tea', res.detail || 'Island fault', {
              sha8: term.sha.slice(0, 8), limit_hit: res.limit_hit || null, faults: `${isl.faults}/${MAX_FAULTS}`,
            });
            renderDiagnostic(slotEl, isl.lastDiag);
            continue;
          }
          try {
            const uiTree = JSON.parse(res.uiTreeJson || 'null');
            const renderMeta = { count: 0, visits: 0, clamped: false };
            const dom = renderSafeNode(uiTree, renderMeta, (act) => { dispatch(act); }, 0);
            isl.stateJson = typeof res.nextStateJson === 'string' ? res.nextStateJson : 'null';
            slotEl.textContent = '';
            if (dom) slotEl.appendChild(dom);
            if (renderMeta.clamped) {
              const note = document.createElement('small');
              note.textContent = '[clamped]';
              slotEl.appendChild(note);
            }
          } catch (renderErr) {
            isl.faults++;
            if (isl.faults >= MAX_FAULTS) isl.circuitOpen = true;
            isl.lastDiag = kErr(isl.circuitOpen ? 'E_CIRCUIT_OPEN' : 'E_UI_RENDER', 'ui.render', String(renderErr.message || renderErr), { faults: `${isl.faults}/${MAX_FAULTS}` });
            renderDiagnostic(slotEl, isl.lastDiag);
          }
        }
      } finally {
        isl.runningEvent = false;
        if (!paused && !killed && !isl.circuitOpen && isl.eventQueue.length > 0) drainEvents();
      }
    }
    function rIsPaused(res) { return !!(res && res.code === 'E_PAUSED'); }

    function dispatch(evName) {
      if (killed || paused || isl.circuitOpen || isl.eventQueue.length >= 64) return Promise.resolve();
      isl.eventQueue.push(evName);
      return drainEvents();
    }
    isl.dispatch = dispatch;
    isl.drain = drainEvents;
    // 9A-M2: Never drop 'init' if Pause was clicked during initial CAS fetch!
    if (paused) await waitUntilResumed();
    if (killed) return;
    await dispatch('init');
  }

  async function mountDomFrame(slotDef) {
    if (paused) await waitUntilResumed();
    if (killed || !SLOT_ID_RE.test(slotDef.id)) return null;
    const slotEl = document.getElementById(slotDef.id);
    if (!slotEl) return null;
    const st = (slotDef.stages || [])[0];
    if (!st || st.kind !== 'cas') return kErr('E_BAD_FRAME_STAGE', 'frame.validate', 'Frame requires cas stage');
    const chain = await resolveChain(st.sha);
    if (paused) await waitUntilResumed();
    if (killed) return null;
    if (!chain.ok) { renderDiagnostic(slotEl, chain); return chain; }
    if (chain.native !== 'html' || chain.frames.length !== 1) {
      const e = kErr('E_NATIVE_MISMATCH', 'shebang.validate', `Frame requires 1-hop #!html (got native=${chain.native}, len=${chain.frames.length})`);
      renderDiagnostic(slotEl, e); return e;
    }
    const htmlCode = td.decode(chain.frames[0].bytes);
    const f = document.createElement('iframe');
    f.setAttribute('sandbox', 'allow-scripts');
    f.style.cssText = slotDef.kind === 'world' ? 'width:100%;height:80vh;border:0' : 'width:100%;height:140px;border:1px solid #ccc;border-radius:6px';
    const innerCsp = [
      "default-src 'none'",
      `script-src '${GUEST_CSP_HASH}' 'unsafe-eval'`,
      "style-src 'unsafe-inline'",
      "img-src data: blob:",
      "connect-src 'none'",
      "worker-src 'none'",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; ');
    f.srcdoc = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><meta http-equiv="Content-Security-Policy" content="${escAttr(innerCsp)}"></head><body><script>${GUEST_SCRIPT}<\/script></body></html>`;
    const ch = new MessageChannel();
    guestFramePorts.push(ch.port1);
    const doneP = new Promise((resolve) => {
      let settled = false;
      const finish = (val) => {
        if (settled) return;
        settled = true; clearTimeout(t);
        ch.port1.onmessage = null; // 8A-M3: Disarm inbound listener after boot report (keeps outbound pause/resume open)
        resolve(val);
      };
      const t = setTimeout(() => finish({ ok: false, code: 'E_FRAME_TIMEOUT' }), FRAME_BOOT_TIMEOUT_MS);
      frameAbortResolvers.push(() => finish({ ok: false, code: 'E_USER_KILLED' }));
      ch.port1.onmessage = (ev) => finish(ev.data);
    });
    f.addEventListener('load', () => {
      if (!killed && f.contentWindow) f.contentWindow.postMessage({ type: 'boot_guest_html', html: htmlCode, gatewayBase: originBase }, '*', [ch.port2]);
    }, { once: true });
    guestFrames.push(f);
    slotEl.textContent = '';
    slotEl.appendChild(f);
    return doneP;
  }

  // ---- 7. Boot Sequence (Independent Manifest Caps + 4-Way CAS Prefetch -> Helper -> Parallel Slots) ----
  (async () => {
    const t0 = performance.now();
    const ctrl = mountControlBar();
    const rawDeps = Array.isArray(manifest.deps_closure) ? manifest.deps_closure.slice(0, MAX_DEPS) : [];
    const rawSlots = Array.isArray(manifest.slots) ? manifest.slots.slice(0, MAX_SLOTS) : [];
    const seenIds = new Set();
    const validSlots = rawSlots.filter((sl) => sl && typeof sl.id === 'string' && SLOT_ID_RE.test(sl.id) && !seenIds.has(sl.id) && (seenIds.add(sl.id), true));

    await Promise.all(rawDeps.map((hex) => fetchCas(hex)));
    const tPrefetch = Math.round(performance.now() - t0);
    if (killed) return;

    try {
      await bootWorkerHost();
    } catch (bootErr) {
      for (const sl of validSlots) {
        const el = document.getElementById(sl.id);
        if (el) renderDiagnostic(el, kErr('E_WORKER_HOST_BOOT', 'ring0.boot', String(bootErr && bootErr.message || bootErr)));
      }
      return;
    }
    if (killed || !workerHostPort) return;

    const workerEgressProbe = manifest.runEgressProbe
      ? await runWorkerJob({ type: 'probe_egress', poolKey: '_probe', terminateAfter: true, gatewayBase: originBase })
      : null;

    const frameResults = {};
    await Promise.allSettled(validSlots.map(async (sl) => {
      if (killed) return;
      if (sl.kind === 'island') await mountIsland(sl);
      else if (sl.kind === 'frame' || sl.kind === 'world') frameResults[sl.id] = await mountDomFrame(sl);
    }));

    window.__KERNEL_V2__ = {
      origin: window.origin,
      cspHashes: { workerHost: WH_CSP_HASH, guest: GUEST_CSP_HASH },
      prefetchMs: tPrefetch,
      totalBootMs: Math.round(performance.now() - t0),
      workerEgressProbe,
      frameResults,
      triggerIsland: (id, ev) => islands.get(id).dispatch(ev),
      getIslandState: (id) => {
        const i = islands.get(id);
        return i ? { state: JSON.parse(i.stateJson), faults: i.faults, circuitOpen: i.circuitOpen, lastDiag: i.lastDiag, html: i.el.innerHTML } : null;
      },
      getVeil: () => ctrl.openVeil(),
      clickPause: () => ctrl.clickPause(),
      clickKill: () => ctrl.clickKill(),
      shadowVisibleFromOuterDom: barHostEl.shadowRoot !== null,
      ready: true,
    };
  })();
})();
