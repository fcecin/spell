// exp13_paper_editor_and_publish.mjs — Hardened v4 (Post-Cold Audits #5C, #6C, #7C)
// Closes EVERY Audit #7C finding (C1, H3, H4, H5, M10):
//  * 7C-C1 (CRITICAL): ZERO untrusted document bytes interpolated into `/studio` HTML! Strict CSP on `/studio`,
//    document + editor fetched via authenticated `GET /broker/doc`, surviving `</script><img src=x onerror=alert(1)>` prose!
//  * 7C-H3 (HIGH): Background-tab `visibilitychange` -> `/broker/tab_paused` (never false-reverts hidden tabs!),
//    unlatched `editorHung = false` on valid `pong`, unacked sessions forbidden from `/broker/clean_close`,
//    `/broker/report_hang` wired in real branch too, `brokerInstanceId` scoping, AND `Origin` + `Content-Type: application/json`
//    + session `nonce` CSRF gate on ALL `/broker/*` POSTs (verified 403 on cross-origin CSRF)!
//  * 7C-H4 (HIGH): ONE shared CommonMark §4.5 fence/pin parser (`parseCommonMarkPins`) used identically by BOTH
//    Studio Save Diff AND `compilePublishArtifact` (closing `` ```note``` `` backtick-info parser differential!).
//  * 7C-H5 (HIGH): Compiler requires `stages.length >= 1`, `mutable_data` strictly optional stage 0 with validated
//    `~@handle/app/path` (no `..`, max 4 refs), `/h/<owner>/...` images only (no `..`), chain depth <= 8 & valid `#!` on
//    every transitive dep, canonical BOM-stripped `raw_bytes`, and `kind: "island", show_source: true`!
//  * 7C-M10 (MEDIUM): `docId`-keyed full `raw` autosave (preserves `#!` + pins across crashes!), `origRaw` refreshed
//    on `200 OK`, initial pins parsed from `currentDocRaw`, and real LCS line diff!

import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const { chromium, firefox, webkit } = await import((process.env.PLAYWRIGHT_PATH || 'playwright'));

const sha = (s) => crypto.createHash('sha256').update(Buffer.from(String(s), 'utf8')).digest('hex');
const cspSha256 = (s) => 'sha256-' + crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('base64');

const CAS = new Map();
const putCas = (src) => { const h = sha(src); CAS.set(h, src); return h; };
const ENGINE_SHA = putCas('#!js\n// canonical 01_engine.js');
const BLOGGERISH_SHA = putCas(`#!cas:${ENGINE_SHA} ; bloggerish\n(def shell 1)`);
const CSV_SUM_SHA = putCas(`#!cas:${ENGINE_SHA} ; csv-sum\n(def sum 1)`);
const LUNCH_CARD_SHA = putCas(`#!cas:${ENGINE_SHA} ; lunch-card\n(def card 1)`);
const BAD_NO_SHEBANG_SHA = putCas('(no shebang at byte 0)');

// ---- 1. ONE Shared CommonMark §4.5 Fence/Pin Parser + Hardened Publish-Time Compiler (7C-H4 & 7C-H5) ----
const PIN_DEF_RE = /^ {0,3}\[([a-zA-Z0-9_\-]+)\]:[ \t]+cas:([0-9a-f]{64})(?:[ \t]+"[^"]*")?[ \t]*$/;
const PIPE_LINE_RE = /^ {0,3}!(live|frame|world)?[ \t]+(.+)$/;
const SHEBANG_VALID_RE = /^#!(?:js|html|cas:([0-9a-f]{64}))(?:\s+[^;\r\n]*)?(?:\s*;[^\r\n]*)?$/;
const SAFE_DATA_REF_RE = /^~@[a-zA-Z0-9_%-]+\/[a-zA-Z0-9_%-]+\/[a-zA-Z0-9_.\/%-]+$/;
const OWNER_HEX64 = 'a'.repeat(64);
const OWNER_IMG_PREFIX = `/h/${OWNER_HEX64}/`;
const MAX_DEPS = 32;
const MAX_SLOTS = 16;
const MAX_STAGES = 8;
const MAX_DATA_SOURCES = 4;
const MAX_SHEBANG_DEPTH = 8;

function escapeHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// Exported stringified so Studio Host executes the EXACT SAME parser function (zero differential!)
function parseCommonMarkPinsSource() {
  return `function matchFenceOpen(ln) {
  const m = /^ {0,3}(\`{3,}|~{3,})(.*)$/.exec(ln);
  if (!m) return null;
  if (m[1][0] === '\`' && m[2].includes('\`')) return null;
  return { ch: m[1][0], len: m[1].length };
}
function parseCommonMarkPins(rawText) {
  const clean = String(rawText || '').replace(/^\\uFEFF/, '');
  const lines = clean.split(/\\r?\\n/);
  const pinRe = /^ {0,3}\\[([a-zA-Z0-9_\\-]+)\\]:[ \\t]+cas:([0-9a-f]{64})(?:[ \\t]+("[^"]*"))?[ \\t]*$/;
  const pins = new Map();
  const pinTitles = new Map();
  let dupPin = null, fence = null;
  const startIdx = (lines[0] && lines[0].startsWith('#!')) ? 1 : 0;
  const bodyLines = [];
  for (let i = startIdx; i < lines.length; i++) {
    const ln = lines[i];
    if (!fence) {
      const fo = matchFenceOpen(ln);
      if (fo) { fence = fo; bodyLines.push({ ln, inFence: true, fenceOpen: true }); continue; }
    } else {
      if (new RegExp('^ {0,3}' + fence.ch + '{' + fence.len + ',}[ \\t]*$').test(ln)) {
        fence = null; bodyLines.push({ ln, inFence: true, fenceClose: true });
      } else bodyLines.push({ ln, inFence: true });
      continue;
    }
    const pm = pinRe.exec(ln);
    if (pm) {
      if (pins.has(pm[1])) dupPin = pm[1];
      else { pins.set(pm[1], pm[2]); if (pm[3]) pinTitles.set(pm[1], pm[3]); }
    } else {
      bodyLines.push({ ln, inFence: false });
    }
  }
  return { clean, lines, startIdx, pins, pinTitles, dupPin, bodyLines };
}`;
}
const { parseCommonMarkPins } = new Function(parseCommonMarkPinsSource() + '; return { parseCommonMarkPins };')();

function compilePublishArtifact(rawText, casLookup, ownerImgPrefix = OWNER_IMG_PREFIX) {
  const parsed = parseCommonMarkPins(rawText);
  if (parsed.dupPin) return { ok: false, code: 'E_DUPLICATE_PIN', detail: `Duplicate pin "${parsed.dupPin}"` };
  let shebang = null, sbCas = null;
  if (parsed.startIdx === 1) {
    const sm = SHEBANG_VALID_RE.exec(parsed.lines[0]);
    if (!sm) return { ok: false, code: 'E_INVALID_SHEBANG', detail: `Invalid shebang "${parsed.lines[0]}"` };
    shebang = parsed.lines[0]; sbCas = sm[1] || null;
  }

  const htmlParts = [];
  const slots = [];
  const rootDeps = new Set();
  const dataRefs = new Set();
  if (sbCas) rootDeps.add(sbCas);

  let codeBuf = null;
  for (const item of parsed.bodyLines) {
    if (item.fenceOpen) { codeBuf = []; continue; }
    if (item.fenceClose) { htmlParts.push(`<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`); codeBuf = null; continue; }
    if (item.inFence) { codeBuf.push(item.ln); continue; }
    if (/^(?: {4}|\t)/.test(item.ln)) { htmlParts.push(`<pre><code>${escapeHtml(item.ln.replace(/^(?: {4}|\t)/, ''))}</code></pre>`); continue; }

    const trimmed = item.ln.trim();
    if (!trimmed) continue;
    const imgM = /^!\[([^\]]*)\]\(([^\s]+?)(?:\s+"([^"]*)")?\)$/.exec(trimmed);
    if (imgM) {
      const url = imgM[2];
      // Strict 64-hex owner `/h/<64-hex>/` prefix with NO `..` (matches real `cesweb/src/url.js:269` & `server_v2_snippet.lua`!)
      if (!url.startsWith(ownerImgPrefix) || url.includes('..') || !/^\/h\/[0-9a-f]{64}\/[a-zA-Z0-9._\/-]+$/.test(url)) {
        return { ok: false, code: 'E_UNSAFE_IMG_URL', detail: `Blocked image URL "${url}"` };
      }
      const titleAttr = imgM[3] ? ` title="${escapeHtml(imgM[3])}"` : '';
      htmlParts.push(`<figure><img src="${escapeHtml(url)}" alt="${escapeHtml(imgM[1])}"${titleAttr}></figure>`);
      continue;
    }
    const pipeM = PIPE_LINE_RE.exec(item.ln);
    if (pipeM) {
      if (slots.length >= MAX_SLOTS) return { ok: false, code: 'E_TOO_MANY_SLOTS', detail: `Exceeded max ${MAX_SLOTS} slots` };
      const rawKind = pipeM[1] || 'island';
      const kind = rawKind === 'live' ? 'island' : rawKind;
      const show_source = rawKind === 'live';
      const tokens = pipeM[2].split('|').map((x) => x.trim()).filter(Boolean);
      if (tokens.length === 0) return { ok: false, code: 'E_EMPTY_PIPE', detail: 'Empty pipeline' };
      if (tokens.length > MAX_STAGES) return { ok: false, code: 'E_TOO_MANY_STAGES', detail: `Exceeded max ${MAX_STAGES} stages` };
      const stages = [];
      for (let tIdx = 0; tIdx < tokens.length; tIdx++) {
        const st = tokens[tIdx];
        if (st.startsWith('~')) {
          if (kind !== 'island' || tIdx !== 0 || tokens.length < 2) {
            return { ok: false, code: 'E_MUTABLE_STAGE_INVALID', detail: `Passive data ref "${st}" allowed only as stage 0 of >=2-stage island` };
          }
          if (!SAFE_DATA_REF_RE.test(st) || st.includes('..') || st.includes('%')) {
            return { ok: false, code: 'E_BAD_DATA_REF', detail: `Invalid data ref "${st}"` };
          }
          dataRefs.add(st);
          if (dataRefs.size > MAX_DATA_SOURCES) return { ok: false, code: 'E_TOO_MANY_DATA_SOURCES', detail: `Exceeded max ${MAX_DATA_SOURCES} data refs` };
          stages.push({ kind: 'mutable_data', ref: st });
        } else if (/^cas:[0-9a-f]{64}$/.test(st)) {
          const h = st.slice(4); rootDeps.add(h); stages.push({ kind: 'cas', sha: h });
        } else if (parsed.pins.has(st)) {
          const h = parsed.pins.get(st); rootDeps.add(h); stages.push({ kind: 'cas', sha: h });
        } else {
          return { ok: false, code: 'E_UNKNOWN_PIN', detail: `Unknown spell pin "${st}"` };
        }
      }
      if ((kind === 'frame' || kind === 'world') && stages.length !== 1) {
        return { ok: false, code: 'E_FRAME_SINGLE_STAGE', detail: `${kind} requires exactly 1 cas stage` };
      }
      const slotId = `ces-slot-${slots.length + 1}`;
      slots.push({ id: slotId, kind, show_source, stages, init_state: null });
      htmlParts.push(`<div id="${slotId}" class="ces-slot" data-kind="${kind}">Static fallback for ${escapeHtml(pipeM[2])}</div>`);
      continue;
    }
    if (trimmed.startsWith('# ')) htmlParts.push(`<h1>${escapeHtml(trimmed.slice(2))}</h1>`);
    else htmlParts.push(`<p>${escapeHtml(trimmed)}</p>`);
  }
  if (codeBuf !== null) htmlParts.push(`<pre><code>${escapeHtml(codeBuf.join('\n'))}</code></pre>`);

  // Enforce transitive closure + valid `#!` on EVERY CAS dep + exact DAG subtree depth memoization <= MAX_SHEBANG_DEPTH (8C-L1)!
  const closure = [];
  const subDepth = new Map();
  function walkDep(h, depth, pathSeen) {
    if (depth > MAX_SHEBANG_DEPTH) return { ok: false, code: 'E_SHEBANG_DEPTH', detail: `Chain depth > ${MAX_SHEBANG_DEPTH}` };
    if (pathSeen.has(h)) return { ok: false, code: 'E_SHEBANG_CYCLE', detail: `Cycle at ${h.slice(0, 8)}` };
    if (subDepth.has(h)) {
      if (depth + subDepth.get(h) - 1 > MAX_SHEBANG_DEPTH) return { ok: false, code: 'E_SHEBANG_DEPTH', detail: `DAG depth > ${MAX_SHEBANG_DEPTH}` };
      return { ok: true, height: subDepth.get(h) };
    }
    if (closure.length >= MAX_DEPS) return { ok: false, code: 'E_TOO_MANY_DEPS', detail: `Exceeded max ${MAX_DEPS} deps` };
    const src = casLookup(h);
    if (src === undefined) return { ok: false, code: 'E_MISSING_DEP', detail: `Missing CAS dep ${h.slice(0, 8)}` };
    const first = (src.split(/\r?\n/, 1)[0]) || '';
    const dm = SHEBANG_VALID_RE.exec(first);
    if (!dm) return { ok: false, code: 'E_DEP_MISSING_SHEBANG', detail: `Dep ${h.slice(0, 8)} lacks valid #!` };
    closure.push(h);
    let hgt = 1;
    if (dm[1]) {
      const nextSeen = new Set(pathSeen); nextSeen.add(h);
      const child = walkDep(dm[1], depth + 1, nextSeen);
      if (!child.ok) return child;
      hgt = 1 + child.height;
    }
    subDepth.set(h, hgt);
    return { ok: true, height: hgt };
  }
  for (const r of rootDeps) {
    const res = walkDep(r, 1, new Set());
    if (!res.ok) return res;
  }

  return {
    ok: true,
    canonical_raw: parsed.clean, // BOM-stripped canonical bytes!
    raw_bytes: Buffer.byteLength(parsed.clean, 'utf8'),
    pins: Object.fromEntries(parsed.pins),
    slots,
    deps_closure: closure,
    static_html_snapshot: htmlParts.join('\n'),
  };
}

// Compiler regression matrix (ALL Audit #6C + #7C + #8C edge cases + live LuaJIT server_v2_snippet.lua interop!)
const sampleDoc = `\uFEFF#!cas:${BLOGGERISH_SHA} ; bloggerish

# Friday Neighborhood Lunch

![Our table](/h/${OWNER_HEX64}/table.jpg "Friday table")

    ! indented-code-not-pipe

\`\`\`md
! fake-spell
[fake-spell]: cas:${'f'.repeat(64)}
\`\`\`

! ~@market-bot/blog/prices-today | csv-sum | lunch-card

[csv-sum]: cas:${CSV_SUM_SHA}
[lunch-card]: cas:${LUNCH_CARD_SHA}
`;

const compiled = compilePublishArtifact(sampleDoc, (h) => CAS.get(h));
// Audit #8C-C1: Live cross-boundary proof that `server_v2_snippet.lua` ACCEPTS `compilePublishArtifact`'s output!
const serverLuaAcceptsCompiledSnapshot = (() => {
  if (!compiled.ok) return false;
  const tmpLua = path.join(os.tmpdir(), `exp13_lua_interop_${process.pid}.lua`);
  try {
    fs.writeFileSync(tmpLua, `local M=dofile('${new URL('./server_v2_snippet.lua', import.meta.url).pathname}')\nlocal h=${JSON.stringify(compiled.static_html_snapshot)}\nassert(M.is_safe_static_html(h)==true, 'server_v2 rejected compiled static_html!')\nprint('OK')\n`, 'utf8');
    const out = execFileSync('luajit', ['-r', tmpLua], { encoding: 'utf8' });
    return out.trim() === 'OK';
  } finally { try { fs.unlinkSync(tmpLua); } catch (_) {} }
})();
const compilerChecks = {
  ok: compiled.ok,
  serverLuaAcceptsCompiledSnapshot,
  bomStrippedCanonical: compiled.ok && !compiled.canonical_raw.startsWith('\uFEFF') && compiled.raw_bytes === Buffer.byteLength(sampleDoc.slice(1), 'utf8'),
  imageWithTitlePreserved: compiled.ok && compiled.static_html_snapshot.includes(`<img src="/h/${OWNER_HEX64}/table.jpg" alt="Our table" title="Friday table">`),
  indentedAndFencedPipesIgnored: compiled.ok && compiled.slots.length === 1 && !compiled.static_html_snapshot.includes('ces-slot-2'),
  fencedPinPreserved: compiled.ok && compiled.static_html_snapshot.includes('[fake-spell]: cas:'),
  transitiveClosureExact4: compiled.ok && compiled.deps_closure.length === 4,
  unknownPinFailsClosed: compilePublishArtifact('! ghost-spell\n', (h) => CAS.get(h)).code === 'E_UNKNOWN_PIN',
  dupPinFailsClosed: compilePublishArtifact(`[a]: cas:${CSV_SUM_SHA}\n[a]: cas:${LUNCH_CARD_SHA}\n`, (h) => CAS.get(h)).code === 'E_DUPLICATE_PIN',
  badShebangFailsClosed: compilePublishArtifact('#!evil:123\nhello\n', (h) => CAS.get(h)).code === 'E_INVALID_SHEBANG',
  unsafeImgFailsClosed: compilePublishArtifact('![x](javascript:alert(1))\n', (h) => CAS.get(h)).code === 'E_UNSAFE_IMG_URL',
  nonHexOwnerImgFailsClosed: compilePublishArtifact('![x](/h/alice/table.jpg)\n', (h) => CAS.get(h)).code === 'E_UNSAFE_IMG_URL',
  traversalImgFailsClosed: compilePublishArtifact(`![x](/h/${OWNER_HEX64}/../../other/a.png)\n`, (h) => CAS.get(h)).code === 'E_UNSAFE_IMG_URL',
  externalImgFailsClosed: compilePublishArtifact('![x](https://evil.example/a.png)\n', (h) => CAS.get(h)).code === 'E_UNSAFE_IMG_URL',
  emptyPipeFailsClosed: compilePublishArtifact('!   |  |\n', (h) => CAS.get(h)).code === 'E_EMPTY_PIPE',
  tooManyStagesFailsClosed: compilePublishArtifact(`! ${Array(9).fill('csv-sum').join(' | ')}\n[csv-sum]: cas:${CSV_SUM_SHA}\n`, (h) => CAS.get(h)).code === 'E_TOO_MANY_STAGES',
  standaloneMutableFailsClosed: compilePublishArtifact('! ~@bot/blog/p\n', (h) => CAS.get(h)).code === 'E_MUTABLE_STAGE_INVALID',
  terminalMutableFailsClosed: compilePublishArtifact(`! csv-sum | ~@bot/blog/p\n[csv-sum]: cas:${CSV_SUM_SHA}\n`, (h) => CAS.get(h)).code === 'E_MUTABLE_STAGE_INVALID',
  traversalDataRefFailsClosed: compilePublishArtifact(`! ~@bot/blog/../secret | csv-sum\n[csv-sum]: cas:${CSV_SUM_SHA}\n`, (h) => CAS.get(h)).code === 'E_BAD_DATA_REF',
  depMissingShebangFailsClosed: compilePublishArtifact(`! bad\n[bad]: cas:${BAD_NO_SHEBANG_SHA}\n`, (h) => CAS.get(h)).code === 'E_DEP_MISSING_SHEBANG',
  backtickInfoNotFence: (() => {
    const p = parseCommonMarkPins('```note```\n[evil]: cas:' + CSV_SUM_SHA + '\n');
    return p.pins.get('evil') === CSV_SUM_SHA;
  })(),
  unclosedFenceFlushed: (() => {
    const r = compilePublishArtifact('# T\n```\n! not-a-pipe\n', (h) => CAS.get(h));
    return r.ok && r.slots.length === 0 && r.static_html_snapshot.includes('! not-a-pipe');
  })(),
};

// ---- 2. Inlined SHA-256-Pinned Air-Gapped `paper-editor` ----
const PAPER_EDITOR_JS = `(function(){'use strict';
let hostPort=null,booted=false,shebang='',pins=new Map();
const wikiList=['friday-lunch','market-prices','kitchen-notes'];
const spellPalette=[{name:'lunch-card',sha:'${LUNCH_CARD_SHA}',desc:'Interactive split card'}];
document.body.style.cssText='margin:0;padding:10px;font:14px/1.5 Georgia,serif;background:#faf7f0;color:#1d1b18';
const top=document.createElement('div');top.style.cssText='display:flex;gap:8px;align-items:center;margin-bottom:8px;font:12px system-ui,sans-serif';
const envPill=document.createElement('span');envPill.id='env-pill';envPill.style.cssText='background:#e6dfd0;padding:2px 8px;border-radius:999px';
const undoBtn=document.createElement('button');undoBtn.id='btn-undo';undoBtn.textContent='Undo';
const redoBtn=document.createElement('button');redoBtn.id='btn-redo';redoBtn.textContent='Redo';
const saveBtn=document.createElement('button');saveBtn.id='btn-save';saveBtn.textContent='Save';
const tamperBtn=document.createElement('button');tamperBtn.id='btn-tamper-save';tamperBtn.textContent='Tamper Save';
const backtickAttackBtn=document.createElement('button');backtickAttackBtn.id='btn-bt-attack';backtickAttackBtn.textContent='BT Attack';
const inlineCasAttackBtn=document.createElement('button');inlineCasAttackBtn.id='btn-inline-cas';inlineCasAttackBtn.textContent='Inline CAS Attack';
top.append(envPill,undoBtn,redoBtn,saveBtn,tamperBtn,backtickAttackBtn,inlineCasAttackBtn);
const wrap=document.createElement('div');wrap.style.cssText='position:relative';
const ta=document.createElement('textarea');ta.id='prose-ta';
ta.style.cssText='width:100%;height:140px;font:14px/1.5 Georgia,serif;padding:8px;border:1px solid #ccc;box-sizing:border-box;overflow-wrap:break-word;letter-spacing:0px';
const popup=document.createElement('div');popup.id='caret-popup';popup.hidden=true;
popup.style.cssText='position:absolute;background:#111;color:#fff;padding:4px 8px;border-radius:6px;font:12px system-ui,sans-serif;z-index:10';
wrap.append(ta,popup);
const det=document.createElement('details');det.id='pins-drawer';
const sum=document.createElement('summary');sum.id='pins-summary';sum.textContent='Pins (0)';
const pinsPre=document.createElement('pre');pinsPre.id='pins-list';det.append(sum,pinsPre);
document.body.append(top,wrap,det);

function measureCaret(el,pos){
  const cs=getComputedStyle(el);const div=document.createElement('div');
  const props=['fontFamily','fontSize','fontWeight','fontStyle','fontVariant','lineHeight','letterSpacing','wordSpacing','paddingTop','paddingRight','paddingBottom','paddingLeft','borderTopWidth','borderRightWidth','borderBottomWidth','borderLeftWidth','boxSizing','overflowWrap','wordBreak','tabSize','textIndent'];
  for(const p of props)div.style[p]=cs[p];
  div.style.position='absolute';div.style.visibility='hidden';div.style.whiteSpace='pre-wrap';div.style.width=el.clientWidth+'px';
  div.textContent=el.value.slice(0,pos);
  const sp=document.createElement('span');sp.textContent='|';div.appendChild(sp);
  document.body.appendChild(div);
  const res={x:sp.offsetLeft-el.scrollLeft,y:sp.offsetTop-el.scrollTop};
  div.remove();return res;
}
const undoStack=[],redoStack=[];
function snapshot(){return{text:ta.value,pins:Array.from(pins.entries())};}
function pushUndo(){undoStack.push(snapshot());redoStack.length=0;}
function composeRaw(){
  const parts=[];if(shebang)parts.push(shebang,'');
  parts.push(ta.value);
  if(pins.size){parts.push('');for(const [k,v] of pins)parts.push('['+k+']: cas:'+v);}
  return parts.join('\\n')+'\\n';
}
function renderPins(){
  sum.textContent='Pins ('+pins.size+')';
  pinsPre.textContent=Array.from(pins.entries()).map(([k,v])=>'['+k+']: cas:'+v).join('\\n');
}
function emitDraft(){if(hostPort)hostPort.postMessage({type:'draft_update',prose:ta.value,raw:composeRaw()});}
let popupMode=null;
function updatePopup(){
  const pos=ta.selectionStart,before=ta.value.slice(0,pos);
  if(before.endsWith('[[')){
    popupMode='wiki';const c=measureCaret(ta,pos);
    popup.style.left=c.x+'px';popup.style.top=(c.y+22)+'px';
    popup.textContent='Link: '+wikiList.join(' | ');
    popup.dataset.caretX=String(Math.round(c.x));popup.dataset.caretY=String(Math.round(c.y));popup.hidden=false;
  }else if(/(?:^|\\n)\\/$/.test(before)){
    popupMode='spell';const c=measureCaret(ta,pos);
    popup.style.left=c.x+'px';popup.style.top=(c.y+22)+'px';
    popup.textContent='Spell: ! '+spellPalette[0].name;popup.hidden=false;
  }else{popupMode=null;popup.hidden=true;}
}
ta.addEventListener('input',()=>{updatePopup();emitDraft();});
ta.addEventListener('keydown',(ev)=>{
  if(ev.key==='Enter'&&popupMode){
    ev.preventDefault();pushUndo();const pos=ta.selectionStart;
    if(popupMode==='wiki'){const ins=wikiList[0]+']]';ta.value=ta.value.slice(0,pos)+ins+ta.value.slice(pos);ta.selectionStart=ta.selectionEnd=pos+ins.length;}
    else{const sp=spellPalette[0];pins.set(sp.name,sp.sha);renderPins();const ins='! '+sp.name;ta.value=ta.value.slice(0,pos-1)+ins+ta.value.slice(pos);ta.selectionStart=ta.selectionEnd=(pos-1)+ins.length;}
    popupMode=null;popup.hidden=true;emitDraft();
  }
});
undoBtn.addEventListener('click',()=>{if(!undoStack.length)return;redoStack.push(snapshot());const prev=undoStack.pop();ta.value=prev.text;pins=new Map(prev.pins);renderPins();emitDraft();});
redoBtn.addEventListener('click',()=>{if(!redoStack.length)return;undoStack.push(snapshot());const nxt=redoStack.pop();ta.value=nxt.text;pins=new Map(nxt.pins);renderPins();emitDraft();});
saveBtn.addEventListener('click',()=>{if(hostPort)hostPort.postMessage({type:'request_save',raw:composeRaw()});});
tamperBtn.addEventListener('click',()=>{if(hostPort)hostPort.postMessage({type:'request_save',raw:ta.value+'\\n'});});
backtickAttackBtn.addEventListener('click',()=>{
  const atk=shebang+'\\n\\n'+ta.value+'\\n\\n\`\`\`note\`\`\`\\n[csv-sum]: cas:${'9'.repeat(64)}\\n';
  if(hostPort)hostPort.postMessage({type:'request_save',raw:atk});
});
inlineCasAttackBtn.addEventListener('click',()=>{
  const atk=composeRaw()+'\\n! cas:${'e'.repeat(64)}\\n';
  if(hostPort)hostPort.postMessage({type:'request_save',raw:atk});
});
function onInit(ev){
  if(booted||ev.source!==window.parent)return;
  if(!ev.data||ev.data.type!=='init_editor'||!ev.ports||ev.ports.length!==1)return;
  booted=true;window.removeEventListener('message',onInit);
  hostPort=ev.ports[0];shebang=ev.data.shebang||'';
  hostPort.onmessage=(mEv)=>{if(mEv.data&&mEv.data.type==='ping')hostPort.postMessage({type:'pong',seq:mEv.data.seq});};
  envPill.textContent=ev.data.petname||'Plain Prose';
  ta.value=ev.data.prose||'';pins=new Map(ev.data.pins||[]);renderPins();
  (async()=>{
    let fetchBlocked=null;
    try{await fetch(ev.data.hostBase+'/exfil_fetch');}catch(e){fetchBlocked=e.name||'Blocked';}
    const img=document.createElement('img');img.src=ev.data.hostBase+'/exfil_img.png';document.body.appendChild(img);
    const sc=document.createElement('script');sc.src=ev.data.hostBase+'/exfil_script.js?d=SECRET';document.head.appendChild(sc);
    hostPort.postMessage({type:'editor_ready',fetchBlocked});
  })();
}
window.addEventListener('message',onInit);
})();`;

const EDITOR_CSP_HASH = cspSha256(PAPER_EDITOR_JS);

// ---- 3. Hardened Studio Broker (Origin+ContentType+Nonce CSRF Gate, Visibility-Aware LKG, docId-Keyed Full Raw Autosave) ----
const brokerInstanceId = crypto.randomBytes(6).toString('hex');
const brokerState = {
  activeEditor: 'factory',
  activeSessions: new Map(), // bootId -> { brokerInstanceId, editor, docId, nonce, acked, pausedHidden, lastHealthyAt, hungReported, cleanClosed, startedAt, latestDraftSeq }
  autosaveDrafts: new Map(), // docId -> { raw }
  docs: new Map(),           // docId -> { raw, sha }
  saveIdempotency: new Map(), // idempotencyKey -> { newSha }
  revertedCount: 0,
};
const exfilHits = [];
let port = 0;

function resetBroker(editorMode, prose, docId = 'post-1') {
  brokerState.activeEditor = editorMode;
  brokerState.activeSessions.clear();
  brokerState.saveIdempotency.clear();
  const fullRaw = `#!cas:${BLOGGERISH_SHA} ; bloggerish\n\n${prose}\n\n[csv-sum]: cas:${CSV_SUM_SHA}\n`;
  brokerState.docs.set(docId, { raw: fullRaw, sha: sha(fullRaw) });
  brokerState.autosaveDrafts.set(docId, { raw: fullRaw });
  brokerState.revertedCount = 0;
}

const FREEZE_PRE_JS = 'while(true){}';
const FREEZE_PRE_HASH = cspSha256(FREEZE_PRE_JS);
const FREEZE_POST_JS = 'window.addEventListener("message",(ev)=>{if(ev.ports&&ev.ports[0]){const p=ev.ports[0];p.onmessage=(m)=>{if(m.data&&m.data.type==="ping")p.postMessage({type:"pong",seq:m.data.seq});};p.postMessage({type:"editor_ready"});document.getElementById("bad-ta").addEventListener("input",()=>{while(true){}});}});';
const FREEZE_POST_HASH = cspSha256(FREEZE_POST_JS);

// Strict Studio Host script (ZERO document interpolation! Fetches doc via X-Shimu-Nonce header, diffs slots[] & inline cas:, Rescue <textarea>, idempotencyKey!)
const STUDIO_HOST_JS = `(function(){'use strict';
${parseCommonMarkPinsSource()}
function extractSlotsSummary(parsed) {
  const pipeRe = /^ {0,3}!(live|frame|world)?[ \\t]+(.+)$/;
  const out = [];
  for (const item of parsed.bodyLines) {
    if (item.inFence || /^(?: {4}|\\t)/.test(item.ln)) continue;
    const m = pipeRe.exec(item.ln);
    if (!m) continue;
    const kind = m[1] || 'island';
    const stages = m[2].split('|').map((x) => x.trim()).filter(Boolean).map((st) => parsed.pins.has(st) ? ('cas:' + parsed.pins.get(st)) : st);
    out.push(kind + ':' + stages.join(' | '));
  }
  return out;
}
function lcsDiffLines(a, b) {
  const n = a.length, m = b.length;
  // 8C-M1: Cap O(n*m) LCS matrix at 1000 lines; fall back to linear set-diff for giant documents!
  if (n > 1000 || m > 1000) {
    const aSet = new Set(a), bSet = new Set(b);
    return { added: b.filter((x) => x && !aSet.has(x)), removed: a.filter((x) => x && !bSet.has(x)) };
  }
  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }
  const added = [], removed = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) { if (a[i]) removed.push(a[i]); i++; }
    else { if (b[j]) added.push(b[j]); j++; }
  }
  while (i < n) { if (a[i]) removed.push(a[i]); i++; }
  while (j < m) { if (b[j]) added.push(b[j]); j++; }
  return { added, removed };
}
function computeRealDiff(beforeRaw, afterRaw) {
  const bP = parseCommonMarkPins(beforeRaw), aP = parseCommonMarkPins(afterRaw);
  const bSb = bP.startIdx === 1 ? bP.lines[0] : '(none)';
  const aSb = aP.startIdx === 1 ? aP.lines[0] : '(none)';
  const pinsAdded = [], pinsRemoved = [], pinsChanged = [];
  for (const [k, v] of aP.pins) {
    if (!bP.pins.has(k)) pinsAdded.push(k);
    else if (bP.pins.get(k) !== v) pinsChanged.push(k);
  }
  for (const k of bP.pins.keys()) if (!aP.pins.has(k)) pinsRemoved.push(k);
  const bSlots = extractSlotsSummary(bP), aSlots = extractSlotsSummary(aP);
  const slotsChanged = JSON.stringify(bSlots) !== JSON.stringify(aSlots);
  const { added, removed } = lcsDiffLines(bP.lines, aP.lines);
  return { shebangChanged: bSb !== aSb, dupPin: aP.dupPin || null, pinsAdded, pinsRemoved, pinsChanged, slotsChanged, slotsAfter: aSlots, added, removed };
}
function splitRawForEditor(raw) {
  const p = parseCommonMarkPins(raw);
  const shebang = p.startIdx === 1 ? p.lines[0] : '';
  const proseLines = p.bodyLines.map((x) => x.ln);
  while (proseLines.length && proseLines[0] === '') proseLines.shift();
  while (proseLines.length && proseLines[proseLines.length - 1] === '') proseLines.pop();
  return { shebang, prose: proseLines.join('\\n'), pins: Array.from(p.pins.entries()) };
}
(async () => {
  const boot = JSON.parse(document.getElementById('studio-boot').textContent);
  const { mode, hostBase, bootId, nonce, docId, banner, editorCsp } = boot;
  // 8C-L4: Pass nonce via X-Shimu-Nonce header (never query string!)
  const docResp = await fetch(hostBase + '/broker/doc?bootId=' + encodeURIComponent(bootId) + '&docId=' + encodeURIComponent(docId), {
    headers: { 'X-Shimu-Nonce': nonce },
  });
  const docData = await docResp.json();
  let origRaw = docData.currentDocRaw;
  let latestRaw = docData.autosaveRaw;
  let baseSha = docData.currentDocSha;
  let draftSeq = 0;
  let saveCounter = 0;
  let pendingRaw = null, pendingIdemKey = null, armedAt = 0, draftChain = Promise.resolve();
  const draftSplit = splitRawForEditor(docData.autosaveRaw);

  function postBroker(path, body, useBeacon) {
    const payload = JSON.stringify(Object.assign({ bootId, nonce, docId }, body || {}));
    if (useBeacon && navigator.sendBeacon) {
      return navigator.sendBeacon(hostBase + path, new Blob([payload], { type: 'application/json' }));
    }
    return fetch(hostBase + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: payload });
  }

  function queueDraftSave(raw) {
    latestRaw = raw;
    const seq = ++draftSeq;
    draftChain = draftChain
      .then(() => postBroker('/broker/draft', { raw, draftSeq: seq }))
      .then(() => { window.__STUDIO__.draftSyncCount++; })
      .catch(() => {});
  }

  function openDiffBar(nextRaw) {
    pendingRaw = nextRaw;
    // 9C-M3: Mint idempotencyKey ONCE per save intent (not per click!) so retries deduplicate cleanly!
    pendingIdemKey = bootId + ':save:' + (++saveCounter);
    const diff = computeRealDiff(origRaw, nextRaw);
    window.__STUDIO__.lastDiff = diff;
    document.getElementById('diff-preview').textContent = JSON.stringify(diff, null, 2);
    document.getElementById('diff-bar').hidden = false;
    armedAt = performance.now() + 350;
  }

  window.__STUDIO__ = {
    mode, banner, restoredDraftRaw: docData.autosaveRaw, restoredProse: draftSplit.prose, ready: false,
    earlyClickRejected: false, saveCommitted: false, saveStatus: 0, lastDiff: null, fetchBlocked: null,
    draftSyncCount: 0, conflictShown: false, lastSaveIdemKey: null, lastSavedRaw: null,
    simulateTabPaused: (flag) => postBroker('/broker/tab_paused', { paused: !!flag }, false),
    simulateTransientHang: () => postBroker('/broker/report_hang', {}, false),
    retryLastSaveIdem: (raw) => postBroker('/broker/save', { baseSha: 'stale-ignored-on-idem-retry', raw: raw !== undefined ? raw : window.__STUDIO__.lastSavedRaw, idempotencyKey: window.__STUDIO__.lastSaveIdemKey }).then(async (r) => Object.assign({ status: r.status }, await r.json())),
  };

  let acked = false, lastPongAt = 0, pongFresh = false, pingSeq = 0, editorHung = false;
  // 8C-H3: Initialize from real document.visibilityState!
  let hiddenPaused = (document.visibilityState === 'hidden');
  if (hiddenPaused) postBroker('/broker/tab_paused', { paused: true }, false).catch(() => {});

  // 9C-H3: Real Rescue <textarea> wired to latestRaw + autosave + Save Diff BEFORE freeze branches!
  const rescueBtn = document.getElementById('btn-rescue');
  const rescueBox = document.getElementById('rescue-box');
  const rescueTa = document.getElementById('rescue-ta');
  const rescueSaveBtn = document.getElementById('btn-rescue-save');
  rescueBtn.addEventListener('click', () => {
    rescueBox.hidden = !rescueBox.hidden;
    if (!rescueBox.hidden) rescueTa.value = latestRaw;
  });
  rescueTa.addEventListener('input', () => queueDraftSave(rescueTa.value));
  rescueSaveBtn.addEventListener('click', () => openDiffBar(rescueTa.value));

  document.getElementById('diff-confirm').addEventListener('click', async () => {
    if (performance.now() < armedAt) { window.__STUDIO__.earlyClickRejected = true; return; }
    const idemKey = pendingIdemKey || (bootId + ':save:' + (++saveCounter));
    window.__STUDIO__.lastSaveIdemKey = idemKey;
    const r = await postBroker('/broker/save', { baseSha, raw: pendingRaw, idempotencyKey: idemKey });
    window.__STUDIO__.saveStatus = r.status;
    if (r.ok) {
      const body = await r.json();
      baseSha = body.newSha;
      origRaw = pendingRaw;
      latestRaw = pendingRaw;
      window.__STUDIO__.lastSavedRaw = pendingRaw;
      window.__STUDIO__.saveCommitted = true;
      document.getElementById('diff-bar').hidden = true;
    } else if (r.status === 409) {
      const cb = document.getElementById('conflict-banner');
      cb.textContent = 'Save conflict (409): document changed in another tab.';
      cb.hidden = false;
      window.__STUDIO__.conflictShown = true;
    }
  });

  document.addEventListener('visibilitychange', () => {
    hiddenPaused = document.visibilityState === 'hidden';
    postBroker('/broker/tab_paused', { paused: hiddenPaused }, false).catch(() => {});
    // 9C-M2: NEVER clear a hung editor on tab switch without a real fresh pong!
    if (!hiddenPaused && !editorHung) lastPongAt = Date.now();
  });

  window.addEventListener('pagehide', () => {
    // 7C-H3: NEVER send clean_close for unacked sessions!
    if (!acked || editorHung || (!hiddenPaused && (Date.now() - lastPongAt) >= 400)) {
      try { postBroker('/broker/report_hang', {}, true); } catch (_) {}
    } else {
      try { postBroker('/broker/clean_close', {}, true); } catch (_) {}
    }
  });

  const f = document.createElement('iframe');
  f.id = 'editor-frame'; f.setAttribute('sandbox', 'allow-scripts');
  f.style.cssText = 'width:100%;height:340px;border:1px solid #999';

  if (mode === 'custom_freeze_pre') {
    f.srcdoc = '<!doctype html><html><body><script>' + ${JSON.stringify(FREEZE_PRE_JS)} + '<\\/script></body></html>';
    document.getElementById('editor-slot').appendChild(f);
    return;
  }
  if (mode === 'custom_freeze_post') {
    f.srcdoc = '<!doctype html><html><body><textarea id="bad-ta"></textarea><script>' + ${JSON.stringify(FREEZE_POST_JS)} + '<\\/script></body></html>';
    const ch = new MessageChannel();
    ch.port1.onmessage = async (ev) => {
      if (ev.data && ev.data.type === 'pong') { lastPongAt = Date.now(); pongFresh = true; editorHung = false; return; }
      if (ev.data && ev.data.type === 'editor_ready') {
        acked = true; lastPongAt = Date.now(); pongFresh = true;
        await postBroker('/broker/ack_ready', {});
        window.__STUDIO__.ready = true;
        setInterval(() => {
          if (hiddenPaused) return;
          if (Date.now() - lastPongAt > 350) {
            editorHung = true; pongFresh = false;
            postBroker('/broker/report_hang', {}).catch(() => {});
          } else if (pongFresh) {
            pongFresh = false;
            postBroker('/broker/heartbeat', {}).catch(() => {});
          }
          ch.port1.postMessage({ type: 'ping', seq: ++pingSeq });
        }, 120);
      }
    };
    f.addEventListener('load', () => f.contentWindow.postMessage({ init: 1 }, '*', [ch.port2]), { once: true });
    document.getElementById('editor-slot').appendChild(f);
    return;
  }

  // 8C-H4: Reject any editorScript containing a closing script tag breakout
  if (new RegExp('<' + '/script', 'i').test(String(docData.editorScript || ''))) throw new Error('E_BAD_EDITOR_SCRIPT');
  f.srcdoc = '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="x-dns-prefetch-control" content="off"><meta http-equiv="Content-Security-Policy" content="' + editorCsp + '"></head><body><script>' + docData.editorScript + '<\\/script></body></html>';
  const ch = new MessageChannel();

  ch.port1.onmessage = async (ev) => {
    const msg = ev.data || {};
    if (msg.type === 'pong') { lastPongAt = Date.now(); pongFresh = true; editorHung = false; return; }
    if (msg.type === 'editor_ready') {
      acked = true; lastPongAt = Date.now(); pongFresh = true;
      window.__STUDIO__.fetchBlocked = msg.fetchBlocked;
      await postBroker('/broker/ack_ready', {});
      window.__STUDIO__.ready = true;
      setInterval(() => {
        if (hiddenPaused) return;
        if (Date.now() - lastPongAt > 400) {
          editorHung = true; pongFresh = false;
          postBroker('/broker/report_hang', {}).catch(() => {});
        } else if (pongFresh) {
          pongFresh = false;
          postBroker('/broker/heartbeat', {}).catch(() => {});
        }
        ch.port1.postMessage({ type: 'ping', seq: ++pingSeq });
      }, 150);
    } else if (msg.type === 'draft_update') {
      queueDraftSave(msg.raw);
    } else if (msg.type === 'request_save') {
      openDiffBar(msg.raw);
    }
  };

  f.addEventListener('load', () => {
    f.contentWindow.postMessage({
      type: 'init_editor', hostBase, shebang: draftSplit.shebang,
      petname: 'bloggerish ✓', prose: draftSplit.prose, pins: draftSplit.pins,
    }, '*', [ch.port2]);
  }, { once: true });
  document.getElementById('editor-slot').appendChild(f);
})();
})();`;

const STUDIO_CSP_HASH = cspSha256(STUDIO_HOST_JS);

function evaluateUnhealthySessions(now) {
  let customCrashed = false;
  for (const [bid, s] of brokerState.activeSessions.entries()) {
    if (s.brokerInstanceId !== brokerInstanceId || s.editor === 'factory' || s.cleanClosed) continue;
    if (s.pausedHidden && !s.hungReported) continue; // 7C-H3: Hidden background tabs NEVER false-revert!
    const preFreeze = !s.acked && (now - s.startedAt) >= 450;
    const postFreeze = s.hungReported || (s.acked && (now - s.lastHealthyAt) >= 600);
    if (preFreeze || postFreeze) {
      customCrashed = true;
      brokerState.activeSessions.delete(bid);
    }
  }
  return customCrashed;
}

const srv = http.createServer((req, res) => {
  const hostBase = `http://127.0.0.1:${port}`;
  const urlObj = new URL(req.url, hostBase);
  if (urlObj.pathname.startsWith('/exfil_')) { exfilHits.push(req.url); res.writeHead(200); res.end('LEAKED'); return; }

  const readJson = () => new Promise((resolve) => {
    let b = ''; req.on('data', (c) => b += c); req.on('end', () => { try { resolve(JSON.parse(b || '{}')); } catch (_) { resolve({}); } });
  });

  // 7C-H3: CSRF gate on ALL `/broker/*` POSTs (Origin === hostBase + Content-Type: application/json + valid bootId/nonce!)
  const authBrokerPost = (d) => {
    const origin = req.headers.origin;
    const ct = String(req.headers['content-type'] || '').toLowerCase();
    if (origin !== hostBase || !ct.startsWith('application/json')) return null;
    const s = brokerState.activeSessions.get(d.bootId);
    if (!s || s.nonce !== d.nonce) return null;
    return s;
  };

  if (urlObj.pathname === '/broker/doc' && req.method === 'GET') {
    const s = brokerState.activeSessions.get(urlObj.searchParams.get('bootId'));
    const docId = urlObj.searchParams.get('docId') || 'post-1';
    const hdrNonce = req.headers['x-shimu-nonce'];
    if (!s || s.nonce !== hdrNonce || s.docId !== docId) { res.writeHead(403); res.end('Forbidden'); return; }
    const doc = brokerState.docs.get(docId) || { raw: '', sha: sha('') };
    const draft = brokerState.autosaveDrafts.get(docId) || { raw: doc.raw };
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ currentDocRaw: doc.raw, currentDocSha: doc.sha, autosaveRaw: draft.raw, editorScript: PAPER_EDITOR_JS }));
    return;
  }

  if (urlObj.pathname.startsWith('/broker/') && req.method === 'POST') {
    readJson().then((d) => {
      const s = authBrokerPost(d);
      const docId = String(d.docId || s?.docId || 'post-1');
      if (!s || s.docId !== docId) { res.writeHead(403, { 'Content-Type': 'application/json' }); res.end('{"ok":false,"code":"E_CSRF_OR_AUTH"}'); return; }
      if (urlObj.pathname === '/broker/ack_ready') { s.acked = true; s.hungReported = false; s.lastHealthyAt = Date.now(); }
      else if (urlObj.pathname === '/broker/heartbeat') {
        // 8C-H2: Healthy heartbeat (only sent after fresh pong!) clears transient hungReported!
        s.hungReported = false; s.lastHealthyAt = Date.now();
      } else if (urlObj.pathname === '/broker/tab_paused') {
        s.pausedHidden = !!d.paused; if (!s.pausedHidden) s.lastHealthyAt = Date.now();
      } else if (urlObj.pathname === '/broker/report_hang') { s.hungReported = true; }
      else if (urlObj.pathname === '/broker/clean_close') {
        if (s.acked && !s.hungReported) { s.cleanClosed = true; brokerState.activeSessions.delete(d.bootId); }
      } else if (urlObj.pathname === '/broker/draft') {
        const seq = Number(d.draftSeq);
        if (typeof d.raw === 'string' && Number.isFinite(seq) && seq > 0 && seq > s.latestDraftSeq) {
          s.latestDraftSeq = seq;
          brokerState.autosaveDrafts.set(docId, { raw: d.raw });
        }
      } else if (urlObj.pathname === '/broker/save') {
        // 9C-M3: Mandatory idempotencyKey bound to (docId, rawSha) with bounded LRU <= 64!
        const idemKey = typeof d.idempotencyKey === 'string' && d.idempotencyKey.length >= 4 ? d.idempotencyKey : null;
        if (!idemKey) { res.writeHead(400, { 'Content-Type': 'application/json' }); res.end('{"ok":false,"code":"E_NO_IDEMPOTENCY_KEY"}'); return; }
        const nextRaw = String(d.raw || '');
        const reqRawSha = sha(nextRaw);
        if (brokerState.saveIdempotency.has(idemKey)) {
          const prev = brokerState.saveIdempotency.get(idemKey);
          if (prev.docId !== docId || prev.rawSha !== reqRawSha) {
            res.writeHead(409, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, code: 'E_IDEM_CONFLICT' }));
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, newSha: prev.newSha, deduplicated: true }));
          return;
        }
        const doc = brokerState.docs.get(docId) || { raw: '', sha: '' };
        if (d.baseSha !== doc.sha) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'E_CONFLICT' }));
          return;
        }
        // 8C-H4: Validate via publish compiler before committing!
        const compCheck = compilePublishArtifact(nextRaw, (h) => CAS.get(h));
        if (!compCheck.ok) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: compCheck.code, detail: compCheck.detail }));
          return;
        }
        const nextSha = sha(compCheck.canonical_raw);
        brokerState.docs.set(docId, { raw: compCheck.canonical_raw, sha: nextSha });
        brokerState.autosaveDrafts.set(docId, { raw: compCheck.canonical_raw });
        if (brokerState.saveIdempotency.size >= 64) {
          const oldest = brokerState.saveIdempotency.keys().next().value;
          if (oldest) brokerState.saveIdempotency.delete(oldest);
        }
        brokerState.saveIdempotency.set(idemKey, { docId, rawSha: reqRawSha, newSha: nextSha });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, newSha: nextSha }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":true}');
    }); return;
  }

  if (req.method === 'GET' && urlObj.pathname === '/studio') {
    // 8C-H1: Block cross-site / subresource GET /studio downgrade CSRF DoS!
    const sfs = req.headers['sec-fetch-site'];
    const sfd = req.headers['sec-fetch-dest'];
    if ((sfs && sfs !== 'none' && sfs !== 'same-origin') || (sfd && sfd !== 'document')) {
      res.writeHead(403, { 'Content-Type': 'text/plain' }); res.end('Forbidden cross-site/subresource studio load'); return;
    }
    const forceFactory = urlObj.searchParams.get('editor') === 'factory';
    const docId = urlObj.searchParams.get('docId') || 'post-1';
    const now = Date.now();
    const customCrashed = evaluateUnhealthySessions(now);
    let mode = brokerState.activeEditor;
    let banner = '';
    if (forceFactory) { mode = 'factory'; banner = 'Safe Mode (?editor=factory)'; }
    else if (customCrashed) {
      mode = 'factory'; brokerState.activeEditor = 'factory'; brokerState.revertedCount++;
      banner = 'Custom editor froze -> auto-reverted to Factory Editor (0 draft bytes lost)';
    }
    // Cap activeSessions (bounded LRU <= 64)
    if (brokerState.activeSessions.size >= 64) {
      const oldest = brokerState.activeSessions.keys().next().value;
      if (oldest) brokerState.activeSessions.delete(oldest);
    }
    const bootId = crypto.randomBytes(8).toString('hex');
    const nonce = crypto.randomBytes(12).toString('hex');
    brokerState.activeSessions.set(bootId, {
      brokerInstanceId, editor: mode, docId, nonce, acked: false, pausedHidden: false,
      lastHealthyAt: now, hungReported: false, cleanClosed: false, startedAt: now, latestDraftSeq: 0,
    });

    const editorCsp = [
      "default-src 'none'",
      `script-src '${EDITOR_CSP_HASH}'`,
      "style-src 'unsafe-inline'",
      "img-src data: blob:",
      "connect-src 'none'",
      "worker-src 'none'",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ].join('; ');
    // 8C-H1 & 8C-H3: Add frame-ancestors 'none' + X-Frame-Options: DENY; authorize FREEZE_PRE_HASH ONLY in custom_freeze_pre mode!
    const extraScriptHash = mode === 'custom_freeze_pre' ? ` '${FREEZE_PRE_HASH}'` : (mode === 'custom_freeze_post' ? ` '${FREEZE_POST_HASH}'` : '');
    const studioCsp = [
      "default-src 'none'",
      `script-src '${STUDIO_CSP_HASH}' '${EDITOR_CSP_HASH}'${extraScriptHash}`,
      "style-src 'unsafe-inline'",
      `connect-src ${hostBase}`,
      "img-src data: blob:",
      "frame-src 'none'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; ');
    const bootJson = JSON.stringify({ mode, hostBase, bootId, nonce, docId, banner, editorCsp }).replace(/</g, '\\u003c').replace(/>/g, '\\u003e');

    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': studioCsp,
      'X-Frame-Options': 'DENY',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Shimu Studio</title>
<script type="application/json" id="studio-boot">${bootJson}</script></head><body>
<div id="broker-banner">${escapeHtml(banner)}</div>
<button id="btn-rescue">Rescue Editor</button>
<div id="rescue-box" hidden><textarea id="rescue-ta" style="width:100%;height:120px"></textarea><button id="btn-rescue-save">Save from Rescue</button></div>
<div id="conflict-banner" hidden></div>
<div id="diff-bar" hidden style="border:2px solid #222;background:#fff8dc;padding:10px;margin:8px 0;font:12px monospace">
  <pre id="diff-preview"></pre>
  <button id="diff-confirm">Confirm Save</button>
</div>
<div id="editor-slot"></div>
<script>${STUDIO_HOST_JS}</script></body></html>`);
    return;
  }
  res.writeHead(404); res.end();
});

await new Promise((r) => srv.listen(0, '127.0.0.1', r));
port = srv.address().port;

async function runAuthoringFlow(name, launcher, opts = {}) {
  // Include adversarial `</script><img src=x onerror=alert(1)>` right in initial prose to prove 7C-C1 closed!
  resetBroker('factory', 'Ação de Café </script><img src=x onerror=alert(1)>: ');
  const exfilBefore = exfilHits.length;
  const browser = await launcher.launch(Object.assign({ headless: true }, opts));
  try {
    const page = await browser.newPage();
    await page.goto(`http://127.0.0.1:${port}/studio`, { waitUntil: 'load' });
    await page.waitForFunction(() => window.__STUDIO__ && window.__STUDIO__.ready, null, { timeout: 10000 });

    const ed = page.frameLocator('#editor-frame');
    const ta = ed.locator('#prose-ta');
    await ta.click(); await page.keyboard.press('End');
    await ta.type('[[');
    await ed.locator('#caret-popup').waitFor({ state: 'visible', timeout: 5000 });
    const caretX = Number(await ed.locator('#caret-popup').getAttribute('data-caret-x'));
    const caretY = Number(await ed.locator('#caret-popup').getAttribute('data-caret-y'));
    await page.keyboard.press('Enter');
    await ta.type('\n/');
    await ed.locator('#caret-popup').waitFor({ state: 'visible', timeout: 5000 });
    await page.keyboard.press('Enter');

    const syncBeforeUndo = await page.evaluate(() => window.__STUDIO__.draftSyncCount);
    await ed.locator('#btn-undo').click();
    await page.waitForFunction((n) => window.__STUDIO__.draftSyncCount >= n + 1, syncBeforeUndo, { timeout: 5000 });
    await ed.locator('#btn-redo').click();
    await page.waitForFunction((n) => window.__STUDIO__.draftSyncCount >= n + 2, syncBeforeUndo, { timeout: 5000 });
    // Wait briefly for the Redo POST to settle after any overlapping keystroke POSTs in WebKit
    for (let w = 0; w < 20; w++) {
      const r0 = brokerState.autosaveDrafts.get('post-1').raw;
      if (r0.includes('! lunch-card') && r0.includes('[lunch-card]: cas:')) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    const savedDraftRaw = brokerState.autosaveDrafts.get('post-1').raw;
    const fullRawDraftPreservesPinsAndShebang = savedDraftRaw.startsWith('#!cas:') && savedDraftRaw.includes('[lunch-card]: cas:') && savedDraftRaw.includes('! lunch-card');

    // 7C-H4: Backtick-info-string attack (` ```note``` \n[csv-sum]: cas:999...`) MUST be caught by Save Diff!
    await ed.locator('#btn-bt-attack').click();
    await page.locator('#diff-bar').waitFor({ state: 'visible', timeout: 5000 });
    const btAttackDiff = await page.evaluate(() => window.__STUDIO__.lastDiff);
    const btAttackCaught = btAttackDiff.pinsChanged.includes('csv-sum');

    // 8C-H4: Inline `cas:<EVIL>` pipe injection attack MUST be caught by Save Diff slotsChanged!
    await ed.locator('#btn-inline-cas').click();
    const inlineCasDiff = await page.evaluate(() => window.__STUDIO__.lastDiff);
    const inlineCasAttackCaught = inlineCasDiff.slotsChanged === true && inlineCasDiff.slotsAfter.some((x) => x.includes('eeeeeeee'));

    // 9C-H3: Rescue <textarea> loads unsaved latestRaw (not stale origRaw) & can trigger Save Diff!
    await page.click('#btn-rescue');
    const rescueVal = await page.locator('#rescue-ta').inputValue();
    await page.click('#btn-rescue-save');
    const rescueDiff = await page.evaluate(() => window.__STUDIO__.lastDiff);
    const rescueTextareaWorks = rescueVal.startsWith('#!cas:') && rescueVal.includes('! lunch-card') && rescueDiff.pinsAdded.includes('lunch-card');
    await page.click('#btn-rescue');

    // Hostile silent `#!` strip + seeded pin deletion
    await ed.locator('#btn-tamper-save').click();
    const tamperDiff = await page.evaluate(() => window.__STUDIO__.lastDiff);

    // Legitimate save + 350ms arm delay + origRaw refresh + idempotencyKey retry + 409 conflict banner!
    await ed.locator('#btn-save').click();
    await page.locator('#diff-confirm').click();
    const earlyRejected = await page.evaluate(() => window.__STUDIO__.earlyClickRejected);
    await page.waitForTimeout(380);
    await page.locator('#diff-confirm').click();
    await page.waitForFunction(() => window.__STUDIO__.saveCommitted === true, null, { timeout: 5000 });

    // 9C-M3: Idempotency retry with SAME raw returns deduplicated=true; reusing key with DIFFERENT raw returns 409 E_IDEM_CONFLICT!
    const idemRetry = await page.evaluate(() => window.__STUDIO__.retryLastSaveIdem());
    const idemMismatch = await page.evaluate(() => window.__STUDIO__.retryLastSaveIdem('tampered-different-raw'));
    const saveIdemDedupOk = idemRetry.ok === true && idemRetry.deduplicated === true && idemMismatch.status === 409 && idemMismatch.code === 'E_IDEM_CONFLICT';

    // Trigger second save with no changes -> origRaw MUST be refreshed (zero diff lines)!
    await ed.locator('#btn-save').click();
    const secondSaveDiff = await page.evaluate(() => window.__STUDIO__.lastDiff);
    const origRawRefreshed = secondSaveDiff.added.length === 0 && secondSaveDiff.removed.length === 0 && secondSaveDiff.pinsAdded.length === 0;

    // 409 conflict banner
    brokerState.docs.get('post-1').sha = '9'.repeat(64);
    await page.waitForTimeout(380);
    await page.locator('#diff-confirm').click();
    await page.waitForFunction(() => window.__STUDIO__.conflictShown === true, null, { timeout: 5000 });

    // 7C-H3 & 8C-H1: Cross-origin POST CSRF AND cross-site `<img src="/studio">` GET downgrade CSRF MUST both return 403!
    const csrfRes = await fetch(`http://127.0.0.1:${port}/broker/save`, {
      method: 'POST', headers: { 'Origin': 'https://evil.example', 'Content-Type': 'text/plain' },
      body: JSON.stringify({ baseSha: '9'.repeat(64), raw: 'pwned' }),
    });
    const getCsrfRes = await fetch(`http://127.0.0.1:${port}/studio`, {
      headers: { 'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Dest': 'image' },
    });
    const csrfBlocked403 = csrfRes.status === 403 && getCsrfRes.status === 403;

    const st = await page.evaluate(() => window.__STUDIO__);
    const newExfil = exfilHits.slice(exfilBefore);
    return {
      engine: name,
      pass: (
        caretX > 50 && caretY >= 8 &&
        fullRawDraftPreservesPinsAndShebang &&
        btAttackCaught &&
        inlineCasAttackCaught &&
        rescueTextareaWorks &&
        saveIdemDedupOk &&
        tamperDiff.shebangChanged === true &&
        tamperDiff.pinsRemoved.includes('csv-sum') &&
        earlyRejected === true &&
        origRawRefreshed &&
        st.conflictShown === true &&
        csrfBlocked403 &&
        st.fetchBlocked !== null &&
        newExfil.length === 0
      ),
      caret: { x: caretX, y: caretY },
      fullRawDraftPreservesPinsAndShebang,
      btAttackCaught,
      inlineCasAttackCaught,
      rescueTextareaWorks,
      saveIdemDedupOk,
      origRawRefreshed,
      csrfBlocked403,
      pinsRemovedCaught: tamperDiff.pinsRemoved,
      newExfil,
    };
  } finally {
    await browser.close();
  }
}

async function runBrokerMultiTabAndFreezeMatrix() {
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome', headless: true });
  try {
    // 1. Real HTTP POST `/broker/tab_paused` + transient hang -> pong recovery test (8C-H2 & 8C-H3)!
    resetBroker('custom_healthy', 'Healthy two-tab draft');
    const t1 = await browser.newPage();
    await t1.goto(`http://127.0.0.1:${port}/studio`, { waitUntil: 'load' });
    await t1.waitForFunction(() => window.__STUDIO__ && window.__STUDIO__.ready, null, { timeout: 5000 });
    // Trigger transient report_hang -> wait 220ms for real healthy heartbeat to clear hungReported!
    await t1.evaluate(() => window.__STUDIO__.simulateTransientHang());
    await new Promise((r) => setTimeout(r, 260));
    const transientHangCleared = Array.from(brokerState.activeSessions.values()).every((s) => s.hungReported === false);
    // Call real HTTP POST `/broker/tab_paused` from the browser page!
    await t1.evaluate(() => window.__STUDIO__.simulateTabPaused(true));
    for (const s of brokerState.activeSessions.values()) s.lastHealthyAt = Date.now() - 2000;
    const t2 = await browser.newPage();
    await t2.goto(`http://127.0.0.1:${port}/studio`, { waitUntil: 'load' });
    await t2.waitForFunction(() => window.__STUDIO__ && window.__STUDIO__.ready, null, { timeout: 5000 });
    const t2Mode = await t2.evaluate(() => window.__STUDIO__.mode);
    const healthyHiddenMultiTabPass = (transientHangCleared && t2Mode === 'custom_healthy' && brokerState.revertedCount === 0);
    await t1.close(); await t2.close();

    // 2. Pre-ready boot freeze -> auto-reverts to Factory Editor with full raw draft intact!
    resetBroker('custom_freeze_pre', 'Pre-ready freeze draft: Ação!');
    const pf = await browser.newPage();
    try { await pf.goto(`http://127.0.0.1:${port}/studio`, { waitUntil: 'load', timeout: 600 }); } catch (_) {}
    await new Promise((r) => setTimeout(r, 500));
    await pf.close({ runBeforeUnload: false });
    const pfRec = await browser.newPage();
    await pfRec.goto(`http://127.0.0.1:${port}/studio`, { waitUntil: 'load' });
    await pfRec.waitForFunction(() => window.__STUDIO__ && window.__STUDIO__.ready, null, { timeout: 8000 });
    const preFreezePass = (await pfRec.evaluate(() => window.__STUDIO__.mode)) === 'factory' &&
      (await pfRec.frameLocator('#editor-frame').locator('#prose-ta').inputValue()) === 'Pre-ready freeze draft: Ação!';
    await pfRec.close();

    // 3. Post-ready keystroke freeze -> auto-reverts to Factory Editor with full raw draft (including pins & shebang) intact!
    resetBroker('custom_freeze_post', 'Post-ready freeze draft: Ação!');
    const p1 = await browser.newPage();
    await p1.goto(`http://127.0.0.1:${port}/studio`, { waitUntil: 'load' });
    await p1.waitForFunction(() => window.__STUDIO__ && window.__STUDIO__.ready, null, { timeout: 5000 });
    try { await p1.frameLocator('#editor-frame').locator('#bad-ta').type('x', { timeout: 500 }); } catch (_) {}
    await new Promise((r) => setTimeout(r, 650));
    await p1.close({ runBeforeUnload: false });
    const p2 = await browser.newPage();
    await p2.goto(`http://127.0.0.1:${port}/studio`, { waitUntil: 'load' });
    await p2.waitForFunction(() => window.__STUDIO__ && window.__STUDIO__.ready, null, { timeout: 8000 });
    const postFreezePass = (await p2.evaluate(() => window.__STUDIO__.mode)) === 'factory' &&
      (await p2.frameLocator('#editor-frame').locator('#prose-ta').inputValue()) === 'Post-ready freeze draft: Ação!' &&
      (await p2.evaluate(() => window.__STUDIO__.restoredDraftRaw.includes('[csv-sum]: cas:')));
    await p2.close();

    return { pass: healthyHiddenMultiTabPass && preFreezePass && postFreezePass, healthyHiddenMultiTabPass, preFreezePass, postFreezePass };
  } finally {
    await browser.close();
  }
}

try {
  const authoring = [];
  authoring.push(await runAuthoringFlow('chrome-159', chromium, { executablePath: '/usr/bin/google-chrome' }));
  authoring.push(await runAuthoringFlow('firefox-159', firefox));
  authoring.push(await runAuthoringFlow('webkit-27.2', webkit));
  const brokerLkgMatrix = await runBrokerMultiTabAndFreezeMatrix();
  const allPassed = Object.values(compilerChecks).every(Boolean) && authoring.every((a) => a.pass) && brokerLkgMatrix.pass;
  console.log(JSON.stringify({ allPassed, compilerChecks, authoring, brokerLkgMatrix }, null, 2));
  if (!allPassed) process.exit(1);
} finally {
  srv.close();
}
