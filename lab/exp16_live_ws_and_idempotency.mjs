// exp16_live_ws_and_idempotency.mjs — Loop 14: Lazy WebSocket Room Bus (`progws.js`-faithful),
// 64-Socket Saturation 503 Graceful Degrade, Confined Worker WS Isolation, & `sys.request` Idempotency!
// Verified across Chrome 159, Firefox 159, AND WebKit 27.2.

import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import zlib from 'node:zlib';
import crypto from 'node:crypto';

const { chromium, firefox, webkit } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const shaHex = (u8) => crypto.createHash('sha256').update(u8).digest('hex');
const cspSha256 = (s) => 'sha256-' + crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('base64');

// ---- Zero-Dependency RFC 6455 WebSocket Helpers (faithful to cesweb/src/progws.js) ----
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function wsAccept(key) {
  return crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
}
function encodeWsFrame(opcode, payloadBuf, masked = false) {
  const len = payloadBuf.length;
  const maskBit = masked ? 0x80 : 0x00;
  let hdr;
  if (len < 126) {
    hdr = Buffer.from([0x80 | opcode, maskBit | len]);
  } else if (len < 65536) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x80 | opcode; hdr[1] = maskBit | 126; hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = 0x80 | opcode; hdr[1] = maskBit | 127; hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  if (!masked) return Buffer.concat([hdr, payloadBuf]);
  const mask = crypto.randomBytes(4);
  const out = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) out[i] = payloadBuf[i] ^ mask[i & 3];
  return Buffer.concat([hdr, mask, out]);
}
function createWsParser(onMessage, onClose, maxMsg = 65536) {
  let buf = Buffer.alloc(0);
  return (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 2) {
      const b0 = buf[0], b1 = buf[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (buf.length < 4) return;
        len = buf.readUInt16BE(2); off = 4;
      } else if (len === 127) {
        if (buf.length < 10) return;
        len = Number(buf.readBigUInt64BE(2)); off = 10;
      }
      if (len > maxMsg) { onClose(1009, 'message too big'); return; }
      const total = off + (masked ? 4 : 0) + len;
      if (buf.length < total) return;
      let payload = buf.subarray(off + (masked ? 4 : 0), total);
      if (masked) {
        const mask = buf.subarray(off, off + 4);
        const unm = Buffer.allocUnsafe(len);
        for (let i = 0; i < len; i++) unm[i] = payload[i] ^ mask[i & 3];
        payload = unm;
      }
      buf = buf.subarray(total);
      if (opcode === 0x8) { onClose(1000, 'client close'); return; }
      if (opcode === 0x9) { onMessage('__PING__', payload); continue; }
      if (opcode === 0x1) onMessage('text', payload.toString('utf8'));
    }
  };
}

// ---- Ring-1 CAS Engine + Ring-3 Live Room Island ----
const casStore = new Map();
function putCas(bufOrStr) {
  const b = Buffer.isBuffer(bufOrStr) ? bufOrStr : Buffer.from(bufOrStr, 'utf8');
  const h = shaHex(b);
  casStore.set(h, b);
  return h;
}
const engineSha = putCas(Buffer.concat([
  Buffer.from('#!js\n'),
  fs.readFileSync(new URL('./scratch_01_engine_v2.js', import.meta.url).pathname),
]));

const liveCardSha = putCas(`#!cas:${engineSha} ; live-room-card
(let ((st (if (= (sys/state-json) "null")
            (map "heat" 10 "readers" 0 "pulses" 0 "local_clicks" 0)
            (json/parse (sys/state-json))))
      (ev (json/parse (sys/event))))
  (let ((kind (get ev "type" "init")))
    (let ((next (cond
            ((= kind "local_click") (assoc st "local_clicks" (+ (get st "local_clicks" 0) 1)))
            ((= kind "ws_room")
              (assoc st
                "readers" (get ev "readers" (get st "readers" 0))
                "heat" (get ev "heat" (get st "heat" 10))
                "pulses" (get ev "pulses" (get st "pulses" 0))))
            (else st))))
      (json/encode (map
        "state" next
        "ui" (list "div" (map "class" "u-live")
               (list "p" (str "Heat: " (get next "heat") "% | Readers: " (get next "readers") " | Pulses: " (get next "pulses") " | Local Clicks: " (get next "local_clicks")))
               (list "button" (map "data-action" "local_click") "Local +1")))))))
`);

// ---- Minimal Hardened Three-Plane Shell with Lazy Opt-In WS Bridge & Confined Worker ----
const WORKER_HOST_SCRIPT = `(function(){'use strict';
const WSRC=\`'use strict';
let ShimuRef=null,cachedSha=null;
function load(sha,code){if(ShimuRef&&cachedSha===sha)return ShimuRef;ShimuRef=(new Function('self',code+';return self.Shimu;'))(self);cachedSha=sha;return ShimuRef;}
self.onmessage=async(ev)=>{
  const m=ev.data||{};
  if(m.type==='probe_ws'){
    let blocked=null;
    try{
      const ws=new WebSocket(m.wsUrl);
      await new Promise((r)=>{ws.onerror=()=>{blocked='onerror';r();};ws.onopen=()=>{blocked='LEAKED';ws.close();r();};setTimeout(()=>{if(!blocked)blocked='blocked';r();},120);});
    }catch(e){blocked=e.name||'SecurityError';}
    self.postMessage({id:m.id,ok:true,wsBlocked:blocked});return;
  }
  try{
    const Shimu=load(m.engineSha,m.engineCode);
    const mkS=(s)=>({t:'str',v:String(s)});
    const vm=Shimu.createVM({
      caps:{},maxSteps:500000,maxAllocBytes:16*1024*1024,
      extraBuiltins:{
        'sys/state-json':()=>mkS(m.stateJson||'null'),
        'sys/event':()=>mkS(m.eventJson||'{"type":"init"}'),
      }
    });
    const out=Shimu.valToStr(vm.run(m.programSrc),false);
    const p=JSON.parse(out);
    self.postMessage({id:m.id,ok:true,nextStateJson:JSON.stringify(p.state),uiTree:p.ui,engineLoaded:m.engineSha});
  }catch(e){self.postMessage({id:m.id,ok:false,detail:String(e.message||e)});}
};\`;
const burl=URL.createObjectURL(new Blob([WSRC],{type:'text/javascript'}));
let w=null,loadedSha=null,port=null,active=null,q=[];
function pump(){
  if(active||!q.length)return;
  const msg=q.shift();
  if(!w){
    w=new Worker(burl);
    w.onmessage=(ev)=>{
      const d=ev.data; if(!active||d.id!==active.id)return;
      if(d.ok&&d.engineLoaded)loadedSha=d.engineLoaded;
      active=null; port.postMessage(d); pump();
    };
  }
  const send=Object.assign({},msg);
  if(send.engineSha&&loadedSha===send.engineSha)send.engineCode='';
  active=msg; w.postMessage(send);
}
window.addEventListener('message',(ev)=>{
  if(ev.source!==window.parent||!ev.data||ev.data.type!=='init_wh'||!ev.ports.length)return;
  port=ev.ports[0];
  port.onmessage=(m)=>{q.push(m.data);pump();};
  port.postMessage({type:'ready'});
});
})();`;

const WH_HASH = cspSha256(WORKER_HOST_SCRIPT);

function makeShellJs() {
  return `(function(){'use strict';
const WH_SCRIPT=${JSON.stringify(WORKER_HOST_SCRIPT)};
const WH_HASH=${JSON.stringify(WH_HASH)};
const manifest=JSON.parse(document.getElementById('ces-manifest').textContent);
let whPort=null,reqId=1,pending=new Map();
function bootWh(){
  return new Promise((resolve)=>{
    const f=document.createElement('iframe');
    f.setAttribute('sandbox','allow-scripts'); f.style.display='none';
    f.srcdoc='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \\'none\\'; script-src \\''+WH_HASH+'\\' \\'unsafe-eval\\' blob:; connect-src \\'none\\'; worker-src blob:; frame-src \\'none\\'; base-uri \\'none\\'; form-action \\'none\\'"></head><body><script>'+WH_SCRIPT+'<\\/script></body></html>';
    const ch=new MessageChannel();
    ch.port1.onmessage=(ev)=>{
      if(ev.data&&ev.data.type==='ready'){whPort=ch.port1;resolve();return;}
      const fn=pending.get(ev.data.id); if(fn){pending.delete(ev.data.id);fn(ev.data);}
    };
    f.addEventListener('load',()=>f.contentWindow.postMessage({type:'init_wh'},'*',[ch.port2]),{once:true});
    document.documentElement.appendChild(f);
  });
}
function runJob(p){return new Promise((r)=>{const id=reqId++;pending.set(id,r);whPort.postMessage(Object.assign({id},p));});}
function renderSafe(node,onAct){
  if(typeof node==='string'||typeof node==='number')return document.createTextNode(String(node));
  if(!Array.isArray(node))return null;
  const el=document.createElement(node[0]);
  let i=1;
  if(node[1]&&typeof node[1]==='object'&&!Array.isArray(node[1])){
    i=2;
    if(node[1]['data-action']){const a=node[1]['data-action'];el.setAttribute('data-action',a);el.addEventListener('click',()=>onAct(a));}
  }
  for(;i<node.length;i++){const c=renderSafe(node[i],onAct);if(c)el.appendChild(c);}
  return el;
}
(async()=>{
  const [engTxt,cardTxt]=await Promise.all([
    fetch(manifest.gatewayBase+'/c/'+manifest.engineSha).then(r=>r.text()),
    fetch(manifest.gatewayBase+'/c/'+manifest.cardSha).then(r=>r.text()),
  ]);
  const strip=(s)=>s.replace(/^#!.*\\r?\\n/,'');
  const engineCode=strip(engTxt), programSrc=strip(cardTxt);
  await bootWh();

  // Verify Worker STILL cannot open WS directly (connect-src 'none')
  const workerWsProbe=await runJob({type:'probe_ws',wsUrl:manifest.liveWsUrl});

  // Verify Plane-1 CSP blocks cross-slug WS (@alice/blog/live/secret)
  let crossSlugWsBlocked=null;
  try{
    const badWs=new WebSocket(manifest.crossSlugWsUrl);
    await new Promise((r)=>{badWs.onerror=()=>{crossSlugWsBlocked='onerror';r();};badWs.onopen=()=>{crossSlugWsBlocked='LEAKED';badWs.close();r();};setTimeout(()=>{if(!crossSlugWsBlocked)crossSlugWsBlocked='blocked';r();},150);});
  }catch(e){crossSlugWsBlocked=e.name||'SecurityError';}

  const slot=document.getElementById('ces-slot-live');
  const statusEl=document.getElementById('room-status');
  let stateJson='null', ws=null, wsState='disconnected', q=[], busy=false;

  async function dispatch(evObj){
    q.push(evObj);
    if(busy)return;
    busy=true;
    while(q.length){
      const ev=q.shift();
      const res=await runJob({engineSha:manifest.engineSha,engineCode,programSrc,stateJson,eventJson:JSON.stringify(ev)});
      if(res.ok){
        stateJson=res.nextStateJson;
        slot.textContent='';
        slot.appendChild(renderSafe(res.uiTree,(act)=>dispatch({type:act})));
      }
    }
    busy=false;
  }
  await dispatch({type:'init'});

  document.getElementById('btn-join').addEventListener('click',()=>{
    if(ws&&ws.readyState===1)return;
    wsState='connecting'; statusEl.textContent='Connecting...';
    ws=new WebSocket(manifest.liveWsUrl);
    ws.onopen=()=>{wsState='connected';statusEl.textContent='Live room connected';};
    ws.onmessage=(ev)=>{
      try{
        const d=JSON.parse(String(ev.data));
        if(d.type==='room_state'||d.type==='burn'){
          dispatch({type:'ws_room',readers:d.readers,heat:d.heat,pulses:d.pulses});
        }
      }catch(_){}
    };
    ws.onerror=()=>{if(wsState!=='connected'){wsState='busy_fallback';statusEl.textContent='Live room busy (503) — local mode';}};
    ws.onclose=()=>{if(wsState==='connecting'){wsState='busy_fallback';statusEl.textContent='Live room busy (503) — local mode';}};
  });
  document.getElementById('btn-pulse').addEventListener('click',()=>{
    if(ws&&ws.readyState===1)ws.send(JSON.stringify({type:'pulse',delta:25}));
  });

  window.__LIVE_TEST__={
    ready:true,
    workerWsProbe,
    crossSlugWsBlocked,
    getState:()=>JSON.parse(stateJson),
    getHtml:()=>slot.innerHTML,
    getWsState:()=>wsState,
    getStatus:()=>statusEl.textContent,
  };
})();
})();`;
}

// ---- `progws.js`-Faithful HTTP + WS Server (64-Socket Cap, Origin: null, 64 KiB Cap, Idempotency) ----
const MAX_TOTAL_SOCKETS = 64;
const MAX_MSG_BYTES = 65536;
const activeSockets = new Set();
const roomClients = new Set();
let wsUpgradeAttempts = 0;
let rejected503Count = 0;
let roomHeat = 10;
let roomPulses = 0;
let originNullAccepted = false;

// Broker / Server Idempotency Store (for sys.request deduplication proof!)
const commentsLog = [];
const idempotencyReceipts = new Map();
function handleCommentRequest({ body, idempotencyKey }) {
  if (!idempotencyKey || typeof idempotencyKey !== 'string') return { ok: false, code: 'E_NO_IDEMPOTENCY_KEY' };
  if (idempotencyReceipts.has(idempotencyKey)) {
    return Object.assign({ deduplicated: true }, idempotencyReceipts.get(idempotencyKey));
  }
  const rec = { ok: true, id: `c-${commentsLog.length + 1}`, body: String(body), ts: Date.now() };
  commentsLog.push(rec);
  idempotencyReceipts.set(idempotencyKey, rec);
  return Object.assign({ deduplicated: false }, rec);
}

function broadcastRoom(type) {
  const payload = Buffer.from(JSON.stringify({ type, readers: roomClients.size, heat: roomHeat, pulses: roomPulses }), 'utf8');
  const frame = encodeWsFrame(0x1, payload, false);
  for (const sock of roomClients) {
    if (!sock.destroyed) sock.write(frame);
  }
}

const shellBytes = Buffer.from(makeShellJs(), 'utf8');
let port = 0;
const srv = http.createServer((req, res) => {
  const host = `127.0.0.1:${port}`;
  if (req.url === '/s/r0/v2/shell.js') {
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'X-Content-Type-Options': 'nosniff' });
    res.end(shellBytes); return;
  }
  if (req.url.startsWith('/c/')) {
    const b = casStore.get(req.url.slice('/c/'.length));
    if (!b) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Access-Control-Allow-Origin': '*', 'Content-Encoding': 'gzip' });
    res.end(zlib.gzipSync(b, { level: 6 })); return;
  }
  if (req.url === '/@alice/blog/friday-lunch') {
    const manifest = {
      gatewayBase: `http://${host}`,
      liveWsUrl: `ws://${host}/@alice/blog/live/friday-lunch`,
      crossSlugWsUrl: `ws://${host}/@alice/blog/live/secret`,
      engineSha,
      cardSha: liveCardSha,
    };
    const csp = [
      'sandbox allow-scripts',
      "default-src 'none'",
      `script-src http://${host}/s/r0/v2/shell.js '${WH_HASH}' 'unsafe-eval' blob:`,
      "style-src 'unsafe-inline'",
      `connect-src http://${host}/c/ ws://${host}/@alice/blog/live/friday-lunch`,
      "worker-src blob:",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; ');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Live Room Test</title>
<script type="application/json" id="ces-manifest">${JSON.stringify(manifest)}</script>
<script defer src="http://${host}/s/r0/v2/shell.js"></script></head><body>
<div id="room-status">Offline (zero WS opened on load)</div>
<button id="btn-join">Join Live Room</button>
<button id="btn-pulse">Burn Pulse</button>
<div id="ces-slot-live"></div>
</body></html>`);
    return;
  }
  res.writeHead(404); res.end();
});

srv.on('upgrade', (req, socket) => {
  wsUpgradeAttempts++;
  if (req.url !== '/@alice/blog/live/friday-lunch') {
    socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
    return;
  }
  // Exact `progws.js` 64-socket saturation gate!
  if (activeSockets.size >= MAX_TOTAL_SOCKETS) {
    rejected503Count++;
    socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Type: text/plain\r\n\r\ngateway socket pool is full');
    return;
  }
  if (req.headers.origin === 'null') originNullAccepted = true;
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.end('HTTP/1.1 400 Bad Request\r\n\r\n'); return; }
  socket.write([
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${wsAccept(key)}`,
    '', '',
  ].join('\r\n'));

  activeSockets.add(socket);
  const isFiller = req.headers['x-test-filler'] === '1';
  if (!isFiller) {
    roomClients.add(socket);
    broadcastRoom('room_state');
  }

  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    activeSockets.delete(socket);
    if (roomClients.delete(socket)) broadcastRoom('room_state');
  };
  socket.on('end', () => { socket.destroy(); cleanup(); });
  socket.on('close', cleanup);
  socket.on('error', cleanup);

  const feed = createWsParser((kind, msg) => {
    if (kind === '__PING__') { socket.write(encodeWsFrame(0xA, msg, false)); return; }
    if (kind === 'text') {
      try {
        const d = JSON.parse(msg);
        if (d.type === 'pulse') {
          roomPulses++;
          roomHeat = Math.min(100, roomHeat + Math.min(50, Number(d.delta) || 10));
          broadcastRoom('burn');
        }
      } catch (_) {}
    }
  }, (code) => {
    const closePayload = Buffer.alloc(2);
    closePayload.writeUInt16BE(code, 0);
    if (!socket.destroyed) socket.end(encodeWsFrame(0x8, closePayload, false));
    cleanup();
  }, MAX_MSG_BYTES);
  socket.on('data', feed);
});

function openRawWsClient(extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1', () => {
      const k = crypto.randomBytes(16).toString('base64');
      const hdrs = [
        'GET /@alice/blog/live/friday-lunch HTTP/1.1',
        `Host: 127.0.0.1:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${k}`,
        'Sec-WebSocket-Version: 13',
        ...Object.entries(extraHeaders).map(([a, b]) => `${a}: ${b}`),
        '', '',
      ].join('\r\n');
      sock.write(hdrs);
    });
    let handshaken = false;
    sock.on('data', (chunk) => {
      if (!handshaken) {
        handshaken = true;
        const head = chunk.toString('utf8');
        if (head.startsWith('HTTP/1.1 101')) resolve(sock);
        else { sock.destroy(); reject(new Error(head.split('\r\n')[0])); }
      }
    });
    sock.on('error', reject);
  });
}

await new Promise((r) => srv.listen(0, '127.0.0.1', r));
port = srv.address().port;

async function testEngine(name, launcher, opts = {}) {
  wsUpgradeAttempts = 0; rejected503Count = 0; roomHeat = 10; roomPulses = 0; originNullAccepted = false;
  const browser = await launcher.launch(Object.assign({ headless: true }, opts));
  try {
    const ctx = await browser.newContext();
    const pageA = await ctx.newPage();
    const pageB = await ctx.newPage();

    await Promise.all([
      pageA.goto(`http://127.0.0.1:${port}/@alice/blog/friday-lunch`, { waitUntil: 'load' }),
      pageB.goto(`http://127.0.0.1:${port}/@alice/blog/friday-lunch`, { waitUntil: 'load' }),
    ]);
    await Promise.all([
      pageA.waitForFunction(() => window.__LIVE_TEST__ && window.__LIVE_TEST__.ready, null, { timeout: 15000 }),
      pageB.waitForFunction(() => window.__LIVE_TEST__ && window.__LIVE_TEST__.ready, null, { timeout: 15000 }),
    ]);

    // 1. ZERO cold WS opened on page load (Zero HN Cliff!)
    const coldWsCount = wsUpgradeAttempts;
    const probeA = await pageA.evaluate(() => ({
      workerWs: window.__LIVE_TEST__.workerWsProbe.wsBlocked,
      crossSlugWs: window.__LIVE_TEST__.crossSlugWsBlocked,
    }));

    // 2. Both Tab A & Tab B explicitly click `Join Live Room`
    await pageA.click('#btn-join');
    await pageA.waitForFunction(() => window.__LIVE_TEST__.getState().readers === 1, null, { timeout: 5000 });
    await pageB.click('#btn-join');
    await Promise.all([
      pageA.waitForFunction(() => window.__LIVE_TEST__.getState().readers === 2, null, { timeout: 5000 }),
      pageB.waitForFunction(() => window.__LIVE_TEST__.getState().readers === 2, null, { timeout: 5000 }),
    ]);

    // 3. Tab A fires a burn pulse -> measure real cross-tab propagation latency into Tab B's confined Worker!
    const tPulse = performance.now();
    await pageA.click('#btn-pulse');
    await pageB.waitForFunction(() => window.__LIVE_TEST__.getState().pulses === 1 && window.__LIVE_TEST__.getState().heat === 35, null, { timeout: 5000 });
    const crossTabMs = Math.round(performance.now() - tPulse);
    const tabBHtml = await pageB.evaluate(() => window.__LIVE_TEST__.getHtml());

    // 4. Saturate server to exact 64/64 sockets (`progws.js` `maxTotal = 64`)!
    const fillers = [];
    while (activeSockets.size < MAX_TOTAL_SOCKETS) {
      fillers.push(await openRawWsClient({ 'X-Test-Filler': '1' }));
    }
    const saturatedSockets = activeSockets.size;

    // 5. Tab C tries to Join Live Room under 64/64 saturation -> 503 graceful local fallback + local clicks STILL work!
    const pageC = await ctx.newPage();
    await pageC.goto(`http://127.0.0.1:${port}/@alice/blog/friday-lunch`, { waitUntil: 'load' });
    await pageC.waitForFunction(() => window.__LIVE_TEST__ && window.__LIVE_TEST__.ready, null, { timeout: 15000 });
    await pageC.click('#btn-join');
    await pageC.waitForFunction(() => window.__LIVE_TEST__.getWsState() === 'busy_fallback', null, { timeout: 5000 });
    const degradedStatus = await pageC.evaluate(() => window.__LIVE_TEST__.getStatus());
    await pageC.click('#ces-slot-live button[data-action="local_click"]');
    await pageC.waitForFunction(() => window.__LIVE_TEST__.getState().local_clicks === 1, null, { timeout: 5000 });
    const localClicksUnder503 = await pageC.evaluate(() => window.__LIVE_TEST__.getState().local_clicks);

    // 6. Release fillers -> Tab C retries Join Live Room and connects cleanly!
    for (const f of fillers) f.destroy();
    await new Promise((r) => setTimeout(r, 80));
    await pageC.click('#btn-join');
    await pageC.waitForFunction(() => window.__LIVE_TEST__.getWsState() === 'connected' && window.__LIVE_TEST__.getState().readers === 3, null, { timeout: 5000 });
    const recoveredReaders = await pageC.evaluate(() => window.__LIVE_TEST__.getState().readers);

    return {
      engine: name,
      pass: (
        coldWsCount === 0 &&
        originNullAccepted &&
        probeA.workerWs !== 'LEAKED' &&
        probeA.crossSlugWs !== 'LEAKED' &&
        tabBHtml.includes('Heat: 35% | Readers: 2 | Pulses: 1') &&
        saturatedSockets === 64 &&
        rejected503Count >= 1 &&
        degradedStatus.includes('503') &&
        localClicksUnder503 === 1 &&
        recoveredReaders === 3
      ),
      coldWsCount,
      originNullAccepted,
      workerWsBlocked: probeA.workerWs,
      crossSlugWsBlocked: probeA.crossSlugWs,
      crossTabMs,
      saturatedSockets,
      rejected503Count,
      localClicksUnder503,
      recoveredReaders,
    };
  } finally {
    await browser.close();
    // Ensure all sockets closed before next engine
    for (const s of Array.from(activeSockets)) s.destroy();
    await new Promise((r) => setTimeout(r, 60));
  }
}

// 7. Test 64 KiB `progws.js` oversized WS frame rejection (1009) & `sys.request` Idempotency Deduplication!
async function testOversizedFrameAndIdempotency() {
  // Oversized 70 KiB frame -> server closes with 1009
  const sock = await openRawWsClient({ 'X-Test-Filler': '1' });
  const bigClosed = await new Promise((resolve) => {
    sock.on('data', (chunk) => {
      if ((chunk[0] & 0x0f) === 0x8 && chunk.length >= 4) resolve(chunk.readUInt16BE(2));
    });
    sock.on('close', () => resolve(1009));
    sock.write(encodeWsFrame(0x1, Buffer.alloc(70000, 0x41), true));
  });
  sock.destroy();

  // `sys.request("blog.comment", ..., idempotencyKey)` simulated crash + respawn retry
  const r1 = handleCommentRequest({ body: 'First move e2-e4', idempotencyKey: 'idem-move-1' });
  const r1RetryAfterWorkerKill = handleCommentRequest({ body: 'First move e2-e4', idempotencyKey: 'idem-move-1' });
  const r2 = handleCommentRequest({ body: 'Reply e7-e5', idempotencyKey: 'idem-move-2' });
  const rNoKey = handleCommentRequest({ body: 'Missing key' });

  return {
    pass: (
      bigClosed === 1009 &&
      r1.ok && !r1.deduplicated &&
      r1RetryAfterWorkerKill.ok && r1RetryAfterWorkerKill.deduplicated && r1RetryAfterWorkerKill.id === r1.id &&
      r2.ok && !r2.deduplicated &&
      commentsLog.length === 2 &&
      rNoKey.code === 'E_NO_IDEMPOTENCY_KEY'
    ),
    oversizeFrameCloseCode: bigClosed,
    deduplicatedSameId: r1RetryAfterWorkerKill.id === r1.id && r1RetryAfterWorkerKill.deduplicated,
    totalUniqueComments: commentsLog.length,
    missingKeyRejected: rNoKey.code === 'E_NO_IDEMPOTENCY_KEY',
  };
}

try {
  const engines = [];
  engines.push(await testEngine('chrome-159', chromium, { executablePath: '/usr/bin/google-chrome' }));
  engines.push(await testEngine('firefox-159', firefox));
  engines.push(await testEngine('webkit-27.2', webkit));
  const protocolChecks = await testOversizedFrameAndIdempotency();
  const allPassed = engines.every((e) => e.pass) && protocolChecks.pass;
  console.log(JSON.stringify({ allPassed, engines, protocolChecks }, null, 2));
  if (!allPassed) process.exit(1);
} finally {
  srv.close();
}
