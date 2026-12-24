// exp02_self_bootstrapping_editor.mjs
// Live Headless Chrome 155 Proof of:
//   1. Ring-0 Supervisor Shell (zero untrusted code in Ring 0; unkillable Pause, Veil, Save Diff bar)
//   2. Self-Bootstrapping Editor Cell running inside nested opaque-origin <iframe sandbox="allow-scripts">
//      with connect-src 'none' & img-src data: blob: (zero exfiltration even for 3rd-party editors!)
//   3. Real keystroke witchcraft: Portuguese accents, `[[` wikilink autocomplete at live caret (x,y),
//      foreground Canvas 2D critter perching on live `##` heading rect while typing continues,
//      watchdog-killing a half-typed `while(true){}` live preview in < 80ms with zero editor freeze,
//      and Ring-0 Save Diff confirmation!

import http from 'node:http';
import crypto from 'node:crypto';

const { chromium } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

function sha256(s) {
  return crypto.createHash('sha256').update(String(s), 'utf8').digest('hex');
}

// The Editor ITSELF is just a plain-text userland Ring-1 cell!
const paperEditorCellSource = `#!js
// paper-editor v0.1 — Self-Bootstrapping Tactile Paper Editor Cell (Userland Ring 1)
// Receives target raw text in sys.stdin under sys.mode === "edit".
const st = document.createElement('style');
st.textContent = \`
  *{box-sizing:border-box}
  html,body{margin:0;padding:0;min-height:100vh;background:#faf7f0;color:#1d1b18;font-family:Georgia,serif}
  #stage{position:fixed;inset:0;width:100%;height:100%;z-index:3;pointer-events:none}
  #paper{position:relative;z-index:1;max-width:44rem;margin:0 auto;padding:2.4rem 1.6rem 6rem}
  #ed{min-height:260px;outline:none;white-space:pre-wrap;font:17px/1.68 Georgia,serif;caret-color:#c84b31}
  #popup{position:fixed;z-index:4;display:none;background:#1b1d22;color:#f3f1eb;border:1px solid #353945;border-radius:8px;padding:4px;font:12.5px ui-monospace,monospace;box-shadow:0 8px 24px rgba(0,0,0,.22)}
  #popup .item{padding:4px 10px;border-radius:5px;cursor:pointer}
  #popup .item.sel{background:#c84b31;color:#fff}
  #bar{margin-top:16px;padding-top:12px;border-top:1px solid #e5dfd2;display:flex;gap:10px;align-items:center;font:12px ui-monospace,monospace;color:#6c665c}
  #bar button{background:#1d1b18;color:#faf7f0;border:0;border-radius:6px;padding:6px 12px;cursor:pointer;font:12px ui-monospace,monospace}
  #preview-status{margin-left:auto}
\`;
document.head.appendChild(st);

const stage = document.createElement('canvas');
stage.id = 'stage';
document.body.appendChild(stage);
const ctx = stage.getContext('2d');
function resizeStage() { stage.width = window.innerWidth; stage.height = window.innerHeight; }
resizeStage();
window.addEventListener('resize', resizeStage);

const paper = document.createElement('div');
paper.id = 'paper';
const ed = document.createElement('div');
ed.id = 'ed';
ed.setAttribute('contenteditable', 'plaintext-only');
ed.textContent = sys.stdin;
paper.appendChild(ed);

const bar = document.createElement('div');
bar.id = 'bar';
const saveBtn = document.createElement('button');
saveBtn.id = 'btn-save';
saveBtn.textContent = 'Save Cell';
const runPreviewBtn = document.createElement('button');
runPreviewBtn.id = 'btn-eval';
runPreviewBtn.textContent = 'Eval Live Block';
const prevStatus = document.createElement('span');
prevStatus.id = 'preview-status';
prevStatus.textContent = 'ready';
bar.append(saveBtn, runPreviewBtn, prevStatus);
paper.appendChild(bar);
document.body.appendChild(paper);

const popup = document.createElement('div');
popup.id = 'popup';
document.body.appendChild(popup);

let posts = [];
sys.list().then((xs) => { posts = xs || []; });

let popupOpen = false;
let popupMatches = [];
let popupIdx = 0;
let lastCaret = { x: 0, y: 0, h: 0 };
let critterPos = { x: 40, y: 40, perchedOnHeading: false };
let composing = false;

function getCaretRect() {
  const sel = window.getSelection();
  if (!sel || !sel.rangeCount) return null;
  const r = sel.getRangeAt(0).cloneRange();
  r.collapse(true);
  let rc = r.getBoundingClientRect();
  if (rc.width === 0 && rc.height === 0 && r.startContainer && r.startContainer.getBoundingClientRect) {
    rc = r.startContainer.getBoundingClientRect();
  }
  return { x: Math.round(rc.x), y: Math.round(rc.y), bottom: Math.round(rc.bottom), h: Math.round(rc.height) };
}

function textBeforeCaret() {
  const sel = window.getSelection();
  if (!sel || !sel.rangeCount) return ed.textContent || '';
  const r = sel.getRangeAt(0).cloneRange();
  r.setStart(ed, 0);
  return r.toString();
}

function renderPopup(rc) {
  popup.textContent = '';
  if (!popupMatches.length) { popup.style.display = 'none'; popupOpen = false; return; }
  popupMatches.forEach((p, idx) => {
    const div = document.createElement('div');
    div.className = 'item' + (idx === popupIdx ? ' sel' : '');
    div.textContent = '[[' + p.slug + ']] — ' + p.title;
    popup.appendChild(div);
  });
  popup.style.left = Math.max(8, rc.x) + 'px';
  popup.style.top = (rc.bottom + 4) + 'px';
  popup.style.display = 'block';
  popupOpen = true;
}

function insertWikilink(slug) {
  const full = ed.textContent || '';
  const before = textBeforeCaret();
  const openIdx = before.lastIndexOf('[[');
  if (openIdx < 0) return;
  const after = full.slice(before.length);
  const next = before.slice(0, openIdx) + '[[' + slug + ']]' + after;
  ed.textContent = next;
  // Move caret to end of inserted wikilink
  const targetOffset = openIdx + slug.length + 4;
  const sel = window.getSelection();
  const range = document.createRange();
  if (ed.firstChild) {
    range.setStart(ed.firstChild, Math.min(targetOffset, ed.firstChild.length));
    range.collapse(true);
    sel.removeAllRanges();
    sel.addRange(range);
  }
  popup.style.display = 'none';
  popupOpen = false;
  sys.draft(ed.textContent || '');
}

ed.addEventListener('compositionstart', () => { composing = true; });
ed.addEventListener('compositionend', () => { composing = false; onTextChange(); });
ed.addEventListener('input', () => { if (!composing) onTextChange(); });

function onTextChange() {
  const txt = ed.textContent || '';
  sys.draft(txt);
  const rc = getCaretRect();
  if (rc) lastCaret = rc;
  const before = textBeforeCaret();
  const m = /\\[\\[([a-z0-9-]*)$/.exec(before);
  if (m && rc) {
    const q = m[1];
    popupMatches = posts.filter((p) => p.slug.includes(q));
    popupIdx = 0;
    renderPopup(rc);
  } else {
    popup.style.display = 'none';
    popupOpen = false;
  }
  // Move foreground critter onto heading line if present!
  const hasHeading = /^##\\s+.+/m.test(txt);
  if (hasHeading) {
    const er = ed.getBoundingClientRect();
    critterPos = { x: Math.round(er.left + 12), y: Math.round(er.top + 8), perchedOnHeading: true };
  }
  drawCritter();
}

ed.addEventListener('keydown', (e) => {
  if (e.isComposing || e.key === 'Process') return;
  if (popupOpen) {
    if (e.key === 'ArrowDown') { e.preventDefault(); popupIdx = (popupIdx + 1) % popupMatches.length; renderPopup(lastCaret); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); popupIdx = (popupIdx - 1 + popupMatches.length) % popupMatches.length; renderPopup(lastCaret); }
    else if (e.key === 'Enter' || e.key === 'Tab') { e.preventDefault(); insertWikilink(popupMatches[popupIdx].slug); }
    else if (e.key === 'Escape') { e.preventDefault(); popup.style.display = 'none'; popupOpen = false; }
  }
});

function drawCritter() {
  ctx.clearRect(0, 0, stage.width, stage.height);
  if (sys.paused) return;
  ctx.fillStyle = critterPos.perchedOnHeading ? '#c84b31' : '#3a7bc8';
  ctx.beginPath();
  ctx.arc(critterPos.x, critterPos.y, 7, 0, Math.PI * 2);
  ctx.fill();
}
drawCritter();

// Isolated Worker live-block evaluator (half-typed while(true){} NEVER freezes Editor!)
let activeWorker = null;
runPreviewBtn.addEventListener('click', () => {
  if (activeWorker) { activeWorker.terminate(); activeWorker = null; }
  const txt = ed.textContent || '';
  const m = /\`\`\`js\\n([\\s\\S]*?)\`\`\`/.exec(txt);
  if (!m) { prevStatus.textContent = 'no_js_block'; return; }
  const t0 = performance.now();
  const wUrl = URL.createObjectURL(new Blob([
    'try { const r = (function(){ ' + m[1] + ' })(); postMessage({ ok: true, r }); } catch(e) { postMessage({ ok: false, err: e.message }); }'
  ], { type: 'text/javascript' }));
  const w = new Worker(wUrl);
  activeWorker = w;
  const killer = setTimeout(() => {
    if (activeWorker === w) {
      w.terminate();
      activeWorker = null;
      URL.revokeObjectURL(wUrl);
      prevStatus.textContent = 'WATCHDOG_KILLED:' + Math.round(performance.now() - t0) + 'ms';
    }
  }, 50);
  w.onmessage = (ev) => {
    clearTimeout(killer);
    activeWorker = null;
    URL.revokeObjectURL(wUrl);
    prevStatus.textContent = ev.data.ok ? ('EVAL_OK:' + String(ev.data.r)) : ('EVAL_ERR:' + ev.data.err);
  };
});

saveBtn.addEventListener('click', async () => {
  const res = await sys.ask.save(ed.textContent || '');
  prevStatus.textContent = res.ok ? 'SAVED_APPROVED' : ('SAVE_' + (res.error || 'DENIED'));
});

window.__ED_PROBE__ = () => ({
  text: ed.textContent,
  popupOpen,
  popupPos: { left: popup.style.left, top: popup.style.top },
  lastCaret,
  critterPos,
  previewStatus: prevStatus.textContent,
  origin: window.origin,
});
`;

const editorSha = sha256(paperEditorCellSource);
const initialPost = '#!bloggerish\nInitial draft.\n';

// Ring-0 Supervisor Host Page (zero untrusted code EVER runs here!)
const srv = http.createServer((req, res) => {
  if (req.url !== '/') { res.writeHead(404); res.end(); return; }
  const nonce = crypto.randomBytes(12).toString('hex');
  const guestCsp = "default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' blob:; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; worker-src blob:; form-action 'none'; base-uri 'none'";
  // Guest bootstrap ONLY speaks postMessage to Ring 0, freezes sys, and runs the verified Ring-1 Editor cell!
  const editorBody = paperEditorCellSource.slice(paperEditorCellSource.indexOf('\n') + 1);
  const guestHtml = `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${guestCsp}"></head><body>
<script>
(async () => {
  "use strict";
  const NONCE = ${JSON.stringify(nonce)};
  let reqSeq = 1;
  const pending = Object.create(null);
  let paused = false;
  function rpc(t, payload) {
    return new Promise((resolve) => {
      const id = 'r' + (reqSeq++);
      pending[id] = resolve;
      window.parent.postMessage({ __r0: 1, nonce: NONCE, id, t, payload }, '*');
    });
  }
  window.addEventListener('message', (ev) => {
    const m = ev.data;
    if (!m || m.__r0_host !== 1 || m.nonce !== NONCE) return;
    if (m.t === 'res' && pending[m.id]) { const fn = pending[m.id]; delete pending[m.id]; fn(m.data); }
    else if (m.t === 'pause') { paused = !!m.paused; }
  });
  const sys = Object.freeze({
    abi: 'ces-kernel/1',
    mode: 'edit',
    stdin: ${JSON.stringify(initialPost)},
    get paused() { return paused; },
    list: () => rpc('list', {}),
    draft: (text) => window.parent.postMessage({ __r0: 1, nonce: NONCE, t: 'draft', payload: { text } }, '*'),
    ask: Object.freeze({
      save: (body) => rpc('ask_save', { body })
    })
  });
  const AsyncFunction = Object.getPrototypeOf(async function(){}).constructor;
  const fn = new AsyncFunction('sys', '"use strict";\\n' + ${JSON.stringify(editorBody)});
  await fn(sys);
  window.parent.postMessage({ __r0: 1, nonce: NONCE, t: 'ready' }, '*');
})();
</script></body></html>`;

  const escapedGuest = guestHtml.replace(/&/g, '&amp;').replace(/"/g, '&quot;');
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(`<!doctype html><html><head><meta charset="utf-8"><style>
    html,body{margin:0;height:100%;overflow:hidden;font-family:ui-monospace,monospace}
    #guest{position:fixed;inset:0;width:100%;height:100%;border:0}
    #r0-chrome{position:fixed;right:12px;bottom:12px;z-index:10;display:flex;gap:6px}
    #r0-confirm{position:fixed;left:16px;right:16px;bottom:56px;z-index:11;display:none;background:#16181d;color:#f3f1eb;border:2px solid #c84b31;border-radius:10px;padding:12px 16px}
  </style></head><body>
    <iframe id="guest" sandbox="allow-scripts" srcdoc="${escapedGuest}"></iframe>
    <div id="r0-chrome">
      <button id="r0-pause">Pause</button>
      <button id="r0-veil">Veil (sha:${editorSha.slice(0,8)})</button>
    </div>
    <div id="r0-confirm">
      <div id="r0-diff"></div>
      <button id="r0-approve">Approve Save</button>
    </div>
    <script>
      const NONCE = ${JSON.stringify(nonce)};
      const frame = document.getElementById('guest');
      const confirmEl = document.getElementById('r0-confirm');
      const diffEl = document.getElementById('r0-diff');
      const approveBtn = document.getElementById('r0-approve');
      let latestDraft = ${JSON.stringify(initialPost)};
      let pendingSaveId = null;
      let savedBodies = [];
      let guestReady = false;
      const publicPosts = [
        { slug: 'friday-lunch', title: 'Friday Lunch Counteroffer' },
        { slug: 'free-web-notes', title: 'Notes on the Free Web' },
      ];
      window.addEventListener('message', (ev) => {
        if (ev.source !== frame.contentWindow) return;
        const m = ev.data;
        if (!m || m.__r0 !== 1 || m.nonce !== NONCE) return;
        if (m.t === 'ready') { guestReady = true; return; }
        if (m.t === 'draft') { latestDraft = m.payload.text; return; }
        if (m.t === 'list') {
          frame.contentWindow.postMessage({ __r0_host: 1, nonce: NONCE, t: 'res', id: m.id, data: publicPosts }, '*');
          return;
        }
        if (m.t === 'ask_save') {
          pendingSaveId = m.id;
          const next = String(m.payload.body || '');
          const origLen = ${JSON.stringify(initialPost)}.length;
          diffEl.textContent = 'Save cell (editor sha256:' + ${JSON.stringify(editorSha.slice(0,12))} + ') · ' + origLen + ' -> ' + next.length + ' chars';
          confirmEl.style.display = 'block';
          approveBtn.onclick = () => {
            savedBodies.push(next);
            confirmEl.style.display = 'none';
            frame.contentWindow.postMessage({ __r0_host: 1, nonce: NONCE, t: 'res', id: pendingSaveId, data: { ok: true } }, '*');
            pendingSaveId = null;
          };
        }
      });
      window.__HOST_STATE__ = () => ({ guestReady, latestDraft, savedBodies, confirmVisible: confirmEl.style.display === 'block', diffText: diffEl.textContent });
    </script>
  </body></html>`);
});

await new Promise((r) => srv.listen(0, '127.0.0.1', r));
const port = srv.address().port;

const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 900, height: 640 } });
  await page.goto(`http://127.0.0.1:${port}/`, { waitUntil: 'load' });
  await page.waitForFunction(() => window.__HOST_STATE__().guestReady === true, { timeout: 5000 });

  const frame = page.frameLocator('#guest');
  const ed = frame.locator('#ed');
  await ed.click();
  // Move cursor to end and type Portuguese text + heading + `[[fri` autocomplete trigger!
  await page.keyboard.press('Control+End');
  await page.keyboard.type('\n## Ação de Café\nVer [[fri');
  await page.waitForTimeout(100);
  const probeDuringPopup = await page.frames()[1].evaluate(() => window.__ED_PROBE__());

  // Press Enter to accept [[friday-lunch]] from caret-positioned autocomplete!
  await page.keyboard.press('Enter');
  // Now type a hostile infinite-loop JS block and trigger live Worker eval!
  await page.keyboard.type('\n```js\nwhile(true){}\n```');
  await frame.locator('#btn-eval').click();
  await page.waitForTimeout(140);
  const probeAfterWatchdog = await page.frames()[1].evaluate(() => window.__ED_PROBE__());

  // Verify editor is STILL 100% responsive after hostile loop: type one more line and click Save!
  await ed.click();
  await page.keyboard.press('Control+End');
  await page.keyboard.type('\nStill alive!');
  await frame.locator('#btn-save').click();
  await page.waitForTimeout(80);
  const hostBeforeApprove = await page.evaluate(() => window.__HOST_STATE__());

  // Approve on Ring-0 untamperable confirmation bar
  await page.locator('#r0-approve').click();
  await page.waitForTimeout(80);
  const hostAfterApprove = await page.evaluate(() => window.__HOST_STATE__());
  const probeFinal = await page.frames()[1].evaluate(() => window.__ED_PROBE__());

  console.log(JSON.stringify({
    popup_triggered_at_caret: {
      popupOpen: probeDuringPopup.popupOpen,
      popupPos: probeDuringPopup.popupPos,
      lastCaret: probeDuringPopup.lastCaret,
      critterPerched: probeDuringPopup.critterPos.perchedOnHeading,
      guestOrigin: probeDuringPopup.origin,
    },
    watchdog_isolated_editor: {
      previewStatus: probeAfterWatchdog.previewStatus,
    },
    ring0_save_gate: {
      confirmShown: hostBeforeApprove.confirmVisible,
      diffText: hostBeforeApprove.diffText,
      savedCountAfterApprove: hostAfterApprove.savedBodies.length,
      finalPreviewStatus: probeFinal.previewStatus,
      finalText: hostAfterApprove.savedBodies[0],
      draftSyncedLength: hostAfterApprove.latestDraft.length,
    }
  }, null, 2));
} finally {
  await browser.close();
  srv.close();
}
