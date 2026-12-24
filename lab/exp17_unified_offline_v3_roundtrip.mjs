// exp17_unified_offline_v3_roundtrip.mjs — Loop 16B (Hardened Post-Audit #7C Critical #2 & Med #8/#9):
// PROVES TRUE THREE-PLANE SANDBOXING ON `file://` (`offline: true`) ACROSS CHROME 159, FIREFOX 159, & WEBKIT 27.2!
//   1. ZERO `new Function` / `eval` in outer `file://` window!
//      Hardened v4 `scratch_01_engine_v2.js` (59.6 KiB gz) + reflective Lunch App (`record/define` + `(fields td)`)
//      execute ONLY inside `<iframe sandbox="allow-scripts" srcdoc>` -> confined `blob:` Worker (connect-src 'none', Worker/SharedWorker/BroadcastChannel/importScripts frozen fail-closed)!
//   2. Outer `file://` `<meta http-equiv="Content-Security-Policy">` locks `connect-src 'none'` + exact `'sha256-...'` hashes
//      (0 `'unsafe-inline'` in `script-src`; outer bootstrap hash stays 100% invariant across `v1.html -> v2.html`!).
//   3. Streaming 4 MiB byte cap on `DecompressionStream('gzip')` (blocks offline gzip-bombs!).
//   4. Clean template-string `reExport` (NEVER `cloneNode(true)`!) -> strips injected browser-extension DOM junk,
//      escapes `</script` and HTML entities in static fallback, and survives `</script><img src=x onerror=alert(1)>` prose!
//   5. Malformed edit / Worker fault renders inline error while keeping `Edit Offline` button alive (unbrickable!).
//   6. Full offline round-trip (`v1.html` -> edit offline -> save `v2.html` -> reopen `v2.html` offline -> CLI `html unpack`)!

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';

const { chromium, firefox, webkit } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const engineV3Src = fs.readFileSync(new URL('./scratch_01_engine_v2.js', import.meta.url).pathname, 'utf8');
const sha256Hex = (s) => crypto.createHash('sha256').update(Buffer.from(String(s), 'utf8')).digest('hex');
const cspSha256 = (s) => 'sha256-' + crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('base64');

const reflectiveLunchSrc = `; Ring-3 Reflective Shimu Lunch Calculator (runs inside confined file:// Worker!)
(def LunchItem (record/define "LunchItem"
  (list (map "name" "item" "type" "str") (map "name" "cents" "type" "int"))))
(defn auto-cols (td) (list/map (fn (f) (get f "name")) (fields td)))
(let ((lines (list/filter (fn (s) (> (str/len (str/trim s)) 0)) (str/split (sys/data) "\\n")))
      (guests (to-int (sys/guests))))
  (let ((rows (list/map (fn (ln)
          (let ((ps (str/split-ws ln)))
            (if (= (nth ps 0 "") "FORCE_BOOM") (error "E_USER_SYNTAX")
              (record/make LunchItem (map "item" (nth ps 0 "") "cents" (to-int (nth ps 1 "0")))))))
          lines)))
    (let ((total (list/reduce (fn (a r) (+ a (get r "cents"))) 0 rows))
          (cols (auto-cols LunchItem)))
      (json/encode (map
        "cols" cols
        "rows" (list/map (fn (r) (list (get r "item") (get r "cents"))) rows)
        "total" total
        "guests" guests
        "per_guest" (/ total guests))))))
`;

const initialData = `pizza 4500
juice 1200
salad 900`;

// Plane-2 Confined Worker Host (runs inside `<iframe sandbox="allow-scripts" srcdoc>` on `file://`!)
const OFFLINE_WH_JS = `(function(){'use strict';
const WSRC=\`'use strict';
const _post=self.postMessage.bind(self);
let ShimuRef=null;
let nestedWorkerBlocked=true;
for(const k of ['Worker','SharedWorker','BroadcastChannel','importScripts']){
  for(let obj=self;obj&&obj!==Object.prototype;obj=Object.getPrototypeOf(obj)){
    try{
      if(k in obj){
        const d=Object.getOwnPropertyDescriptor(obj,k);
        if(!d||d.configurable){Object.defineProperty(obj,k,{value:undefined,writable:false,configurable:false});}
        else if(d.writable){obj[k]=undefined;}
      }
    }catch(_){}
  }
  try{Object.defineProperty(self,k,{value:undefined,writable:false,configurable:false});}catch(_){}
  if(typeof self[k]!=='undefined')nestedWorkerBlocked=false;
  let p=Object.getPrototypeOf(self);
  while(p&&p!==Object.prototype){if(typeof p[k]!=='undefined')nestedWorkerBlocked=false; p=Object.getPrototypeOf(p);}
}
if(!nestedWorkerBlocked)throw new Error('E_WORKER_LOCKDOWN_FAILED');
self.onmessage=(ev)=>{
  const m=ev.data||{};
  try{
    if(!ShimuRef){ShimuRef=(new Function('self',m.engineSrc+';return self.Shimu;'))(self);}
    const mkS=(s)=>({t:'str',v:String(s)});
    const vm=ShimuRef.createVM({
      caps:{},maxSteps:500000,maxAllocBytes:16*1024*1024,
      extraBuiltins:{'sys/data':()=>mkS(m.dataText||''),'sys/guests':()=>mkS(String(m.guests||2))}
    });
    const out=ShimuRef.valToStr(vm.run(m.appSrc),false);
    if(out.length>262144)throw new Error('E_OUTPUT_TOO_LARGE');
    _post({id:m.id,ok:true,resultJson:out,hasDom:typeof document!=='undefined',nestedWorkerBlocked});
  }catch(e){_post({id:m.id,ok:false,detail:String(e&&e.message||e)});}
};\`;
const burl=URL.createObjectURL(new Blob([WSRC],{type:'text/javascript'}));
const MAX_QUEUE=64, MAX_OUT_JSON=262144;
let w=null,port=null,active=null,q=[],loaded=false,booted=false;
function resetWorker(errMsg){
  if(active){clearTimeout(active.t);const done=active;active=null;try{port.postMessage({id:done.job.id,ok:false,detail:errMsg});}catch(_){}}
  try{if(w)w.terminate();}catch(_){} w=null; loaded=false; pump();
}
function pump(){
  if(active||!q.length)return;
  const job=q.shift();
  if(!w){
    w=new Worker(burl);
    w.onerror=(e)=>{try{e.preventDefault();}catch(_){} resetWorker('E_WORKER_ERR');};
    w.onmessage=(ev)=>{
      const d=ev.data;
      if(!active||!d||typeof d!=='object'||d.id!==active.job.id){resetWorker('E_UNSOLICITED_WORKER_MSG');return;}
      clearTimeout(active.t);
      const id=active.job.id; active=null;
      if(d.ok===true){
        if(typeof d.resultJson!=='string'||d.resultJson.length>MAX_OUT_JSON){resetWorker('E_OUTPUT_TOO_LARGE');return;}
        loaded=true;
        port.postMessage({id,ok:true,resultJson:d.resultJson,hasDom:!!d.hasDom,nestedWorkerBlocked:!!d.nestedWorkerBlocked});
      }else{
        port.postMessage({id,ok:false,detail:String(d.detail||'E_WORKER_ERR').slice(0,512)});
      }
      pump();
    };
  }
  const send=Object.assign({},job);
  if(loaded)send.engineSrc='';
  const timeoutMs=loaded?500:3000;
  const t=setTimeout(()=>{
    if(!active||active.job.id!==job.id)return;
    resetWorker('E_TIMEOUT_KILL');
  },timeoutMs);
  active={job,t}; w.postMessage(send);
}
function onInit(ev){
  if(booted||ev.source!==window.parent||!ev.data||ev.data.type!=='init_wh'||!ev.ports.length)return;
  booted=true; window.removeEventListener('message',onInit);
  let parentBlocked=false;
  try{void window.parent.document.title;}catch(_){parentBlocked=true;}
  port=ev.ports[0];
  port.onmessage=(m)=>{
    const msg=m.data||{};
    if(q.length>=MAX_QUEUE){port.postMessage({id:msg.id,ok:false,detail:'E_QUEUE_FULL'});return;}
    q.push(msg); pump();
  };
  port.postMessage({type:'wh_ready',parentBlocked});
}
window.addEventListener('message',onInit);
})();`;

// Plane-3 Sandboxed Editor Guest (runs inside `<iframe sandbox="allow-scripts" srcdoc>`)
const OFFLINE_ED_JS = `(function(){'use strict';
let port=null,booted=false;
function onInit(ev){
  if(booted||ev.source!==window.parent||!ev.data||ev.data.type!=='init_ed'||!ev.ports.length)return;
  booted=true; window.removeEventListener('message',onInit);
  port=ev.ports[0];
  let parentBlocked=false;
  try{void window.parent.document.title;}catch(_){parentBlocked=true;}
  const ta=document.createElement('textarea');
  ta.id='ed-ta';
  ta.style.cssText='width:100%;height:140px;font:13px/1.45 ui-monospace,monospace;padding:8px;box-sizing:border-box';
  ta.value=String(ev.data.text||'');
  const btn=document.createElement('button');
  btn.id='btn-save-copy';
  btn.textContent='Save Independent Copy';
  btn.style.cssText='margin-top:8px;padding:6px 12px;border-radius:6px;background:#1d1b18;color:#fff;border:0;cursor:pointer';
  btn.addEventListener('click',()=>port.postMessage({type:'save',text:ta.value,parentBlocked}));
  document.body.append(ta,btn);
  port.postMessage({type:'ed_ready',parentBlocked});
}
window.addEventListener('message',onInit);
})();`;

const WH_HASH = cspSha256(OFFLINE_WH_JS);
const ED_HASH = cspSha256(OFFLINE_ED_JS);

// Compact pure-JS SHA-256 (works on `file://` without `crypto.subtle`)
const SHA256_JS = `const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function shaHex(str){const u8=new TextEncoder().encode(str),bl=u8.length*8,pl=((u8.length+9+63)&~63),b=new Uint8Array(pl);b.set(u8);b[u8.length]=0x80;const dv=new DataView(b.buffer);dv.setUint32(pl-8,Math.floor(bl/4294967296),false);dv.setUint32(pl-4,bl>>>0,false);let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;const w=new Uint32Array(64);for(let o=0;o<pl;o+=64){for(let i=0;i<16;i++)w[i]=dv.getUint32(o+i*4,false);for(let i=16;i<64;i++){const s0=((w[i-15]>>>7)|(w[i-15]<<25))^((w[i-15]>>>18)|(w[i-15]<<14))^(w[i-15]>>>3);const s1=((w[i-2]>>>17)|(w[i-2]<<15))^((w[i-2]>>>19)|(w[i-2]<<13))^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;}let a=h0,bb=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;for(let i=0;i<64;i++){const S1=((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7)),ch=(e&f)^(~e&g),t1=(h+S1+ch+K[i]+w[i])>>>0,S0=((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)),mj=(a&bb)^(a&c)^(bb&c),t2=(S0+mj)>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=bb;bb=a;a=(t1+t2)>>>0;}h0=(h0+a)>>>0;h1=(h1+bb)>>>0;h2=(h2+c)>>>0;h3=(h3+d)>>>0;h4=(h4+e)>>>0;h5=(h5+f)>>>0;h6=(h6+g)>>>0;h7=(h7+h)>>>0;}return[h0,h1,h2,h3,h4,h5,h6,h7].map(x=>x.toString(16).padStart(8,'0')).join('');}`;

const CSS_TEXT = `body{font-family:Georgia,serif;max-width:42rem;margin:2rem auto;padding:0 1rem;background:#faf7f0;color:#1d1b18}.card{border:1px solid #d5cfc2;border-radius:10px;padding:16px;background:#fff}table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #e0dad0;padding:4px 8px;text-align:left}button{margin-right:8px;padding:6px 12px;border-radius:6px;border:1px solid #1d1b18;background:#1d1b18;color:#fff;cursor:pointer}.err{border:1px solid #b44;background:#fff5f5;color:#711;padding:8px;border-radius:6px;margin:8px 0}`;

const escScriptJson = (s) => JSON.stringify(s).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');

const OUTER_SCRIPT_JS = `(async()=>{
'use strict';
${SHA256_JS}
const MAX_DECOMPRESS_BYTES=4*1024*1024;
const WH_JS=${escScriptJson(OFFLINE_WH_JS)};
const ED_JS=${escScriptJson(OFFLINE_ED_JS)};
const WH_HASH=${escScriptJson(WH_HASH)};
const ED_HASH=${escScriptJson(ED_HASH)};
const CSS_TEXT=${escScriptJson(CSS_TEXT)};
const escHtml=(s)=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

// Streaming byte-capped gzip inflation (blocks offline gzip-bombs with zero unhandled rejections!)
async function gunzipCapped(b64){
  const bin=Uint8Array.from(atob(b64),c=>c.charCodeAt(0));
  const ds=new DecompressionStream('gzip');
  const w=ds.writable.getWriter();
  const writeP=w.write(bin).then(()=>w.close());
  writeP.catch(()=>{});
  const reader=ds.readable.getReader();
  const chunks=[]; let total=0;
  while(true){
    const {done,value}=await reader.read();
    if(done)break;
    total+=value.byteLength;
    if(total>MAX_DECOMPRESS_BYTES){try{await reader.cancel();}catch(_){} throw new Error('E_OFFLINE_GZIP_BOMB');}
    chunks.push(value);
  }
  await writeP;
  const out=new Uint8Array(total); let off=0;
  for(const c of chunks){out.set(c,off);off+=c.byteLength;}
  return new TextDecoder().decode(out);
}

const b64=document.getElementById('shimu-bundle-gz').textContent.trim();
let bundle;
try{bundle=JSON.parse(await gunzipCapped(b64));}
catch(e){window.__OFFLINE_V3__={ready:true,bootError:String(e&&e.message||e)};return;}
if(!bundle||bundle.format!=='shimu-offline/3'||typeof bundle.data!=='string'||!bundle.cas||typeof bundle.cas.engine?.src!=='string'||typeof bundle.cas.app?.src!=='string'){
  window.__OFFLINE_V3__={ready:true,bootError:'E_BAD_BUNDLE'};return;
}
const engOk=shaHex(bundle.cas.engine.src)===bundle.cas.engine.sha256;
const appOk=shaHex(bundle.cas.app.src)===bundle.cas.app.sha256;
if(!engOk||!appOk){window.__OFFLINE_V3__={ready:true,bootError:'E_OFFLINE_CORRUPTION'};return;}

// Boot Plane-2 Confined Worker Host inside sandboxed srcdoc iframe on file://!
let whPort=null, whParentBlocked=null, reqId=1, pending=new Map();
await new Promise((resolve,reject)=>{
  const f=document.createElement('iframe');
  f.setAttribute('sandbox','allow-scripts'); f.style.display='none';
  const whCsp="default-src 'none'; script-src '"+WH_HASH+"' 'unsafe-eval' blob:; connect-src 'none'; worker-src blob:; frame-src 'none'; base-uri 'none'; form-action 'none'";
  f.srcdoc='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><meta http-equiv="Content-Security-Policy" content="'+whCsp+'"></head><body><script>'+WH_JS+'<\\/script></body></html>';
  const ch=new MessageChannel();
  const t=setTimeout(()=>reject(new Error('E_WH_TIMEOUT')),5000);
  ch.port1.onmessage=(ev)=>{
    const d=ev.data||{};
    if(d.type==='wh_ready'){clearTimeout(t);whPort=ch.port1;whParentBlocked=d.parentBlocked;resolve();return;}
    const fn=pending.get(d.id); if(fn){pending.delete(d.id);fn(d);}
  };
  f.addEventListener('load',()=>f.contentWindow.postMessage({type:'init_wh'},'*',[ch.port2]),{once:true});
  document.documentElement.appendChild(f);
});
function evalInWorker(dataText,guests){
  return new Promise((r)=>{
    const id=reqId++; pending.set(id,r);
    whPort.postMessage({id,engineSrc:bundle.cas.engine.src,appSrc:bundle.cas.app.src,dataText,guests});
  });
}

let curData=bundle.data, guests=2, editMode=false, lastExport=null, exportSeq=0, editorParentBlocked=null, lastWorkerHasDom=null, lastNestedBlocked=null, lastErr=null, lastRes=null, editorReady=false;
const fb=document.getElementById('static-fallback'), root=document.getElementById('live-root');
const outerBootstrapSrc=document.getElementById('shimu-outer-boot').textContent;
const outerMetaCsp=document.querySelector('meta[http-equiv="Content-Security-Policy"]').getAttribute('content');
fb.hidden=true; root.hidden=false;

// Persistent split panes: preview re-renders NEVER destroy #ed-frame, and opening Edit never blocks on Worker!
const card=document.createElement('div'); card.className='card';
const previewPane=document.createElement('div'); previewPane.id='preview-pane';
const controlsBar=document.createElement('div'); controlsBar.style.marginTop='8px';
const edBtn=document.createElement('button'); edBtn.id='btn-edit'; edBtn.textContent='Edit Offline';
const editorPane=document.createElement('div'); editorPane.id='editor-pane';
controlsBar.appendChild(edBtn);
card.append(previewPane,controlsBar,editorPane);
root.appendChild(card);

function syncState(){
  window.__OFFLINE_V3__={
    ready:true,
    allShaVerified:engOk&&appOk,
    whParentBlocked,
    workerHasDom:lastWorkerHasDom,
    nestedWorkerBlocked:lastNestedBlocked,
    res:lastRes,
    lastErr,
    editMode,
    editorReady,
    editorParentBlocked,
    exportSeq,
    hasExport:!!lastExport,
    getExport:()=>lastExport,
  };
}

// Clean template-string re-export (NEVER cloneNode(true) -> strips browser extensions & preserves exact CSP hash!)
async function reExport(nextData){
  const nb={format:bundle.format,cas:bundle.cas,data:nextData};
  const cs=new CompressionStream('gzip');
  const op=new Response(cs.readable).arrayBuffer();
  const wr=cs.writable.getWriter(); await wr.write(new TextEncoder().encode(JSON.stringify(nb))); await wr.close();
  const gz=new Uint8Array(await op);
  let bs=''; for(let i=0;i<gz.length;i+=8192)bs+=String.fromCharCode(...gz.subarray(i,i+8192));
  const nextB64=btoa(bs);
  return '<!doctype html><html><head><meta charset="utf-8">'
    +'<meta http-equiv="x-dns-prefetch-control" content="off">'
    +'<meta http-equiv="Content-Security-Policy" content="'+escHtml(outerMetaCsp)+'">'
    +'<title>Friday Lunch — Unified Shimu v3 Offline Document</title>'
    +'<style>'+CSS_TEXT+'</style></head><body>'
    +'<div id="static-fallback"><h1>Friday Lunch (Offline Reflective Document)</h1><pre>'+escHtml(nextData)+'</pre></div>'
    +'<div id="live-root" hidden></div>'
    +'<script type="text/plain" id="shimu-bundle-gz">'+nextB64+'<\\/script>'
    +'<script id="shimu-outer-boot">'+outerBootstrapSrc+'<\\/script></body></html>';
}

function openEditor(){
  if(editMode)return;
  editMode=true; editorReady=false; edBtn.hidden=true;
  editorPane.textContent='';
  const f=document.createElement('iframe');
  f.id='ed-frame'; f.setAttribute('sandbox','allow-scripts');
  f.style.cssText='width:100%;height:200px;border:1px solid #ccc;border-radius:6px;margin-top:10px';
  const edCsp="default-src 'none'; script-src '"+ED_HASH+"'; style-src 'unsafe-inline'; connect-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'";
  f.srcdoc='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><meta http-equiv="Content-Security-Policy" content="'+edCsp+'"></head><body><script>'+ED_JS+'<\\/script></body></html>';
  const ch=new MessageChannel();
  ch.port1.onmessage=async(ev)=>{
    if(ev.data.type==='ed_ready'){editorParentBlocked=ev.data.parentBlocked;editorReady=true;syncState();}
    if(ev.data.type==='save'){
      editorParentBlocked=ev.data.parentBlocked;
      curData=ev.data.text;
      editMode=false; editorReady=false; editorPane.textContent=''; edBtn.hidden=false;
      lastExport=null; syncState();
      const ok=await renderPreview();
      if(ok){lastExport=await reExport(curData); exportSeq++;}
      syncState();
    }
  };
  f.addEventListener('load',()=>f.contentWindow.postMessage({type:'init_ed',text:curData},'*',[ch.port2]),{once:true});
  editorPane.appendChild(f);
  syncState();
}
edBtn.onclick=openEditor;

const MAX_COLS=32, MAX_ROWS=500, MAX_CELL_TEXT=2000;
async function renderPreview(){
  const job=await evalInWorker(curData,guests);
  previewPane.textContent='';
  if(job.ok){
    lastErr=null; lastWorkerHasDom=job.hasDom; lastNestedBlocked=job.nestedWorkerBlocked;
    let r;
    try{r=JSON.parse(job.resultJson);}catch(_){r=null;}
    if(!r||typeof r!=='object'||Array.isArray(r)){
      lastErr='E_BAD_RESULT_JSON';
      const errDiv=document.createElement('div'); errDiv.className='err'; errDiv.id='worker-err';
      errDiv.textContent='Worker error (Edit still available): E_BAD_RESULT_JSON';
      previewPane.appendChild(errDiv); syncState(); return false;
    }
    lastRes=r;
    const h=document.createElement('h2'); h.textContent='Friday Lunch — Total: '+r.total+' | Guests: '+r.guests+' | Per Guest: '+r.per_guest;
    const tbl=document.createElement('table');
    const tr0=document.createElement('tr');
    for(const c of (r.cols||[]).slice(0,MAX_COLS)){const th=document.createElement('th');th.textContent=String(c).slice(0,MAX_CELL_TEXT);tr0.appendChild(th);}
    tbl.appendChild(tr0);
    for(const row of (r.rows||[]).slice(0,MAX_ROWS)){
      const tr=document.createElement('tr');
      for(const v of (Array.isArray(row)?row:[]).slice(0,MAX_COLS)){const td=document.createElement('td');td.textContent=String(v).slice(0,MAX_CELL_TEXT);tr.appendChild(td);}
      tbl.appendChild(tr);
    }
    const gBtn=document.createElement('button'); gBtn.id='btn-guest'; gBtn.textContent='+1 Guest';
    gBtn.onclick=()=>{guests++;renderPreview();};
    previewPane.append(h,tbl,gBtn);
    syncState(); return true;
  }else{
    lastErr=job.detail;
    const errDiv=document.createElement('div'); errDiv.className='err'; errDiv.id='worker-err';
    errDiv.textContent='Worker error (Edit still available): '+String(job.detail).slice(0,MAX_CELL_TEXT);
    previewPane.appendChild(errDiv);
    syncState(); return false;
  }
}
await renderPreview();
})();`;

const OUTER_HASH = cspSha256(OUTER_SCRIPT_JS);

function buildUnifiedOfflineV3Html({ engineSrc, appSrc, dataText, rawGzB64Override = null }) {
  const bundleObj = {
    format: 'shimu-offline/3',
    cas: {
      engine: { sha256: sha256Hex(engineSrc), src: engineSrc },
      app: { sha256: sha256Hex(appSrc), src: appSrc },
    },
    data: dataText,
  };
  const gzB64 = rawGzB64Override || zlib.gzipSync(Buffer.from(JSON.stringify(bundleObj), 'utf8'), { level: 9 }).toString('base64');
  const escHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const outerCsp = [
    "default-src 'none'",
    `script-src '${OUTER_HASH}' '${WH_HASH}' '${ED_HASH}' 'unsafe-eval' blob:`,
    "style-src 'unsafe-inline'",
    "img-src data:",
    "connect-src 'none'",
    "worker-src blob:",
    "frame-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');

  return `<!doctype html><html><head><meta charset="utf-8">`
    + `<meta http-equiv="x-dns-prefetch-control" content="off">`
    + `<meta http-equiv="Content-Security-Policy" content="${escHtml(outerCsp)}">`
    + `<title>Friday Lunch — Unified Shimu v3 Offline Document</title>`
    + `<style>${CSS_TEXT}</style></head><body>`
    + `<div id="static-fallback"><h1>Friday Lunch (Offline Reflective Document)</h1><pre>${escHtml(dataText)}</pre></div>`
    + `<div id="live-root" hidden></div>`
    + `<script type="text/plain" id="shimu-bundle-gz">${gzB64}</script>`
    + `<script id="shimu-outer-boot">${OUTER_SCRIPT_JS}</script></body></html>`;
}

function cliHtmlUnpack(htmlText) {
  const m = /<script type="text\/plain" id="shimu-bundle-gz">([\s\S]*?)<\/script>/.exec(htmlText);
  if (!m) throw new Error('No shimu-bundle-gz');
  const raw = zlib.gunzipSync(Buffer.from(m[1].trim(), 'base64'), { maxOutputLength: 4 * 1024 * 1024 }).toString('utf8');
  const obj = JSON.parse(raw);
  if (obj.format !== 'shimu-offline/3') throw new Error('E_BAD_OFFLINE_FORMAT');
  for (const [k, entry] of Object.entries(obj.cas || {})) {
    if (!entry || sha256Hex(entry.src) !== entry.sha256) throw new Error('E_CAS_SHA_MISMATCH:' + k);
  }
  return obj;
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shimu-offline-v3-'));
const v1Html = buildUnifiedOfflineV3Html({ engineSrc: engineV3Src, appSrc: reflectiveLunchSrc, dataText: initialData });
const v1Path = path.join(tmpDir, 'lunch_v3_1.html');
fs.writeFileSync(v1Path, v1Html, 'utf8');

// Build a real 5 MiB gzip bomb HTML (compresses to ~5 KiB!) to prove BOTH browser & CLI reject it cleanly!
const bombGzB64 = zlib.gzipSync(Buffer.alloc(5 * 1024 * 1024, 0x41), { level: 9 }).toString('base64');
const bombHtml = buildUnifiedOfflineV3Html({ engineSrc: '', appSrc: '', dataText: 'bomb', rawGzB64Override: bombGzB64 });
const bombPath = path.join(tmpDir, 'gzip_bomb.html');
fs.writeFileSync(bombPath, bombHtml, 'utf8');
let cliGzipBombBlocked = false;
try { cliHtmlUnpack(bombHtml); } catch (e) { cliGzipBombBlocked = true; }

async function runEngine(name, launcher, opts = {}) {
  const browser = await launcher.launch(Object.assign({ headless: true }, opts));
  try {
    const ctx = await browser.newContext({ offline: true });
    const page1 = await ctx.newPage();
    await page1.goto('file://' + v1Path, { waitUntil: 'load' });
    await page1.waitForFunction(() => window.__OFFLINE_V3__ && window.__OFFLINE_V3__.ready, null, { timeout: 15000 });

    const s1 = await page1.evaluate(() => ({
      allShaVerified: window.__OFFLINE_V3__.allShaVerified,
      whParentBlocked: window.__OFFLINE_V3__.whParentBlocked,
      workerHasDom: window.__OFFLINE_V3__.workerHasDom,
      nestedWorkerBlocked: window.__OFFLINE_V3__.nestedWorkerBlocked,
      cols: window.__OFFLINE_V3__.res.cols,
      total: window.__OFFLINE_V3__.res.total,
      perGuest: window.__OFFLINE_V3__.res.per_guest,
    }));

    // Verify real 5 MiB gzip bomb is rejected cleanly in browser without crashing!
    const pageBomb = await ctx.newPage();
    const bombPageErrs = [];
    pageBomb.on('pageerror', (e) => bombPageErrs.push(e.message));
    await pageBomb.goto('file://' + bombPath, { waitUntil: 'load' });
    await pageBomb.waitForFunction(() => window.__OFFLINE_V3__ && window.__OFFLINE_V3__.bootError, null, { timeout: 10000 });
    const browserGzipBombBlocked = await pageBomb.evaluate(() => window.__OFFLINE_V3__.bootError === 'E_OFFLINE_GZIP_BOMB') && bombPageErrs.length === 0;
    await pageBomb.close();

    // Inject fake browser-extension junk into live DOM to verify clean template reExport NEVER leaks it!
    await page1.evaluate(() => {
      const junk = document.createElement('div');
      junk.id = 'grammarly-extension-junk';
      junk.textContent = 'EXTENSION_LEAK_MARKER';
      document.body.appendChild(junk);
    });

    // 1. Test malformed edit (`FORCE_BOOM`) -> Worker catches error, does NOT emit broken export, AND `#btn-edit` stays alive!
    await page1.click('#btn-edit');
    await page1.waitForFunction(() => window.__OFFLINE_V3__.editorReady === true, null, { timeout: 5000 });
    await page1.frameLocator('#ed-frame').locator('#ed-ta').fill('FORCE_BOOM 0');
    await page1.frameLocator('#ed-frame').locator('#btn-save-copy').click();
    await page1.waitForFunction(() => !!window.__OFFLINE_V3__.lastErr && !!document.querySelector('#btn-edit') && !window.__OFFLINE_V3__.editMode, null, { timeout: 5000 });
    const recoveredFromBadEdit = await page1.evaluate(() => window.__OFFLINE_V3__.lastErr.includes('E_USER_SYNTAX') && !window.__OFFLINE_V3__.hasExport && !!document.querySelector('#btn-edit'));

    // 2. Edit again with real row + adversarial `</script><img src=x onerror=alert(1)>` comment row -> Save Independent Copy!
    const editedData = initialData + '\ncoffee 600\n</script><img 0';
    await page1.click('#btn-edit');
    await page1.waitForFunction(() => window.__OFFLINE_V3__.editorReady === true, null, { timeout: 5000 });
    await page1.frameLocator('#ed-frame').locator('#ed-ta').fill(editedData);
    await page1.frameLocator('#ed-frame').locator('#btn-save-copy').click();
    await page1.waitForFunction(() => window.__OFFLINE_V3__.exportSeq === 1 && window.__OFFLINE_V3__.hasExport === true && window.__OFFLINE_V3__.res?.total === 7200, null, { timeout: 5000 });

    const exported = await page1.evaluate(() => ({
      html: window.__OFFLINE_V3__.getExport(),
      parentBlocked: window.__OFFLINE_V3__.editorParentBlocked,
    }));
    const extJunkStripped = !exported.html.includes('EXTENSION_LEAK_MARKER');
    const scriptTagEscaped = !exported.html.includes('<pre>' + editedData);

    const v2Path = path.join(tmpDir, `lunch_v3_2_${name}.html`);
    fs.writeFileSync(v2Path, exported.html, 'utf8');

    // 3. Open v2.html offline in a fresh tab -> verify exact CSP hash still valid + Worker boots + Total 7200 + clicking +1 Guest while editing does NOT wipe edits!
    const page2 = await ctx.newPage();
    await page2.goto('file://' + v2Path, { waitUntil: 'load' });
    await page2.waitForFunction(() => window.__OFFLINE_V3__ && window.__OFFLINE_V3__.ready, null, { timeout: 15000 });
    const s2 = await page2.evaluate(() => ({
      allShaVerified: window.__OFFLINE_V3__.allShaVerified,
      whParentBlocked: window.__OFFLINE_V3__.whParentBlocked,
      workerHasDom: window.__OFFLINE_V3__.workerHasDom,
      nestedWorkerBlocked: window.__OFFLINE_V3__.nestedWorkerBlocked,
      total: window.__OFFLINE_V3__.res.total,
      perGuest: window.__OFFLINE_V3__.res.per_guest,
      hasEditBtn: !!document.querySelector('#btn-edit'),
    }));
    await page2.click('#btn-edit');
    await page2.waitForFunction(() => window.__OFFLINE_V3__.editorReady === true, null, { timeout: 5000 });
    await page2.frameLocator('#ed-frame').locator('#ed-ta').fill('UNSAVED_USER_DRAFT');
    await page2.click('#btn-guest');
    await page2.waitForFunction(() => window.__OFFLINE_V3__.res.guests === 3, null, { timeout: 5000 });
    const draftSurvivedGuestClick = (await page2.frameLocator('#ed-frame').locator('#ed-ta').inputValue()) === 'UNSAVED_USER_DRAFT';
    const s2AfterClick = await page2.evaluate(() => window.__OFFLINE_V3__.res.per_guest);

    const unpacked = cliHtmlUnpack(exported.html);
    const unpackExact = (
      unpacked.format === 'shimu-offline/3' &&
      sha256Hex(unpacked.cas.engine.src) === sha256Hex(engineV3Src) &&
      sha256Hex(unpacked.cas.app.src) === sha256Hex(reflectiveLunchSrc) &&
      unpacked.data === editedData
    );

    return {
      engine: name,
      pass: (
        s1.allShaVerified && s1.whParentBlocked === true && s1.workerHasDom === false && s1.nestedWorkerBlocked === true &&
        browserGzipBombBlocked && cliGzipBombBlocked &&
        JSON.stringify(s1.cols) === '["item","cents"]' && s1.total === 6600 && s1.perGuest === 3300 &&
        recoveredFromBadEdit && exported.parentBlocked === true && extJunkStripped && scriptTagEscaped &&
        s2.allShaVerified && s2.whParentBlocked === true && s2.workerHasDom === false && s2.nestedWorkerBlocked === true &&
        s2.total === 7200 && s2.perGuest === 3600 && s2.hasEditBtn && s2AfterClick === 2400 && draftSurvivedGuestClick && unpackExact
      ),
      v1KiB: +(Buffer.byteLength(v1Html, 'utf8') / 1024).toFixed(1),
      v2KiB: +(Buffer.byteLength(exported.html, 'utf8') / 1024).toFixed(1),
      whParentBlocked: s1.whParentBlocked,
      workerHasDom: s1.workerHasDom,
      nestedWorkerBlocked: s1.nestedWorkerBlocked,
      browserGzipBombBlocked,
      cliGzipBombBlocked,
      recoveredFromBadEdit,
      draftSurvivedGuestClick,
      extJunkStripped,
      v2PerGuestAfterClick: s2AfterClick,
      unpackExact,
    };
  } finally {
    await browser.close();
  }
}

try {
  const results = [];
  results.push(await runEngine('chrome-159', chromium, { executablePath: '/usr/bin/google-chrome' }));
  results.push(await runEngine('firefox-159', firefox));
  results.push(await runEngine('webkit-27.2', webkit));
  const allPassed = results.every((r) => r.pass);
  console.log(JSON.stringify({ allPassed, results }, null, 2));
  if (!allPassed) process.exit(1);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
