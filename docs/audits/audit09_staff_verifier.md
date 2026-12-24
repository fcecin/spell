# Final Confirmation Audit 9C — Cold Adversarial Architecture, Studio & Offline HTML Verification

*Auditor: Cold Staff Verifier 9C (`8bd1e0d6-b76e-4ccb-b7a7-197968ef5fc8`)*
*Quarantine verified: `audits/` never accessed.*

## Verdict: **8.2 / 10 — CONDITIONAL GO**

**Zero CRITICAL flaws remain.** The core cross-component architecture (`compilePublishArtifact` <-> `server_v2_snippet.lua` <-> `r0_ref/shell.js` <-> real `cesweb`) and the `07`/`08` specs are coherent, verified, and honest. However, ruthless line-by-line inspection of the live reference prototypes uncovered **3 real HIGH** and **4 real MEDIUM** concrete, reproducible defects in `exp17`, `exp14`, and `exp13` that should be closed before calling the prototypes unconditionally locked.

---

## CRITICAL
*None.*

---

## HIGH

### H1. `exp17` v3 Worker Lockdown Only Shadows Own Properties on `self`, Leaving `WorkerGlobalScope.prototype` Unlocked
- **Location:** `experiments/exp17_unified_offline_v3_roundtrip.mjs:52-61` (contrast with `experiments/r0_ref/shell.js:39-53`; claimed closed in `15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md:36`).
- **Defect:**
  ```js
  for(const k of ['Worker','SharedWorker','BroadcastChannel','importScripts']){
    try{Object.defineProperty(self,k,{value:undefined,writable:false,configurable:false});}catch(_){}
    if(typeof self[k]!=='undefined')nestedWorkerBlocked=false;
  }
  ```
  `Object.defineProperty(self, k, ...)` only defines a shadowing own property on `self`. It never walks `Object.getPrototypeOf(self)` (`DedicatedWorkerGlobalScope.prototype` -> `WorkerGlobalScope.prototype`), where `Worker`, `SharedWorker`, `BroadcastChannel`, and `importScripts` actually reside in browsers.
- **Concrete Reproducer:** Inside the confined `file://` Worker (`WSRC`), untrusted userland JS runs:
  ```js
  const wg = Object.getPrototypeOf(Object.getPrototypeOf(self));
  const OrigWorker = wg.Worker;        // still live!
  const origImport = wg.importScripts; // still live!
  new OrigWorker(URL.createObjectURL(new Blob(['while(true){}'], { type: 'text/javascript' })));
  ```
  `nestedWorkerBlocked` falsely reports `true` while nested Workers / `importScripts` remain callable via the prototype chain.
- **Fix:** Port the exact prototype-chain walk from `r0_ref/shell.js:42-49` (`for (let obj = self; obj && obj !== Object.prototype; obj = Object.getPrototypeOf(obj))`) and verify `typeof self[k] === 'undefined'` fail-closed.

### H2. `exp14` v5 CLI `scanActiveLines` Uses `\s{0,3}` Before `isIndented`, Creating a CommonMark §4.4/§4.5 Tab-Fence Parser Differential vs `exp13`
- **Location:** `experiments/exp14_ai_resident_and_cli_inspect.mjs:130, 145, 150, 187, 203, 241` vs `experiments/exp13_paper_editor_and_publish.mjs:34-35, 52, 71, 109`.
- **Defect:** In `exp14:150`, `const fm = /^\s{0,3}(`{3,}|~{3,})(.*)$/.exec(ln);` executes **before** `isIndented` (`exp14:158`) and uses `\s{0,3}` instead of ` {0,3}`. In JS RegExp, `\s` matches `\t` (tab). Under CommonMark §4.4/§4.5 and `exp13:52` (`/^ {0,3}(`{3,}|~{3,})(.*)$/`), a leading `\t` is a 4-space indented code block — never a fence opener or closer (`exp14:145` has the same `\s{0,3}` bug on fence closing).
- **Concrete Reproducer:** Pass this document (line 3 starts with a literal TAB `\t`) to both `exp13:compilePublishArtifact` and `exp14` CLI verbs:
  ```markdown
  #!cas:<BLOGGERISH_SHA>

  	```
  ! cas:<EVIL_64_HEX>
  [evil]: cas:<EVIL_64_HEX>
  ```
  - **`exp13` (`compilePublishArtifact`):** `\t```` is treated as indented code, so `! cas:<EVIL_64_HEX>` and `[evil]: cas:<EVIL_64_HEX>` compile into **live executable `slots[]` and `deps_closure[]`**.
  - **`exp14` CLI (`pin audit`, `cell trace`, `export --plain-md`):** `\t```` opens a fake fence until EOF, marking all following lines `inCode: true`. `pin audit` returns `[]`, `cell trace` misses the evil pipe stage completely, and `export --plain-md` leaves live pins/pipes unstripped.
  - Symmetrically, `\t```` inside a real fence falsely closes it in `exp14` while staying inside the fence in `exp13`.
- **Fix:** Replace `\s{0,3}` with ` {0,3}` (and `\s+`/`\s*$` with `[ \t]+`/`[ \t]*$`) in `scanActiveLines`, `PIN_RE`, and pipe regexes — or share the exact `parseCommonMarkPins` implementation with `exp13`.

### H3. `exp13` Studio Rescue `<textarea>` Is Non-Functional Recovery Theater (Loads Stale `origRaw`, Cannot Save, Unwired During Editor Freezes)
- **Location:** `experiments/exp13_paper_editor_and_publish.mjs:481-489, 509-537, 569-588, 803-804, 864-866` (vs `07:139`, `08:48`, `12:32`).
- **Defect:**
  1. `exp13:487` sets `rescueTa.value = origRaw;` (last committed document) instead of `latestDraftRaw` (`docData.autosaveRaw`, updated on `draft_update`), discarding/hiding unsaved user prose on toggle.
  2. `#rescue-box` (`exp13:804`) has **no `input` autosave listener** and **no Rescue Save button** wired to `#diff-bar` / `/broker/save` — edits typed into `#rescue-ta` can never be saved.
  3. In `custom_freeze_pre` (`exp13:513`) and `custom_freeze_post` (`exp13:536`), `STUDIO_HOST_JS` returns early **before** attaching the `#diff-confirm` listener (`exp13:569`), leaving save confirmation completely dead in the exact failure modes where Rescue Editor is required.
- **Concrete Reproducer:** Open `/studio`, type unsaved prose in `#prose-ta`, click `#btn-rescue` -> `#rescue-ta` shows old `origRaw` without the typed prose, and there is no control or handler to autosave or commit Rescue edits. (`exp13:865` only asserts `inputValue().startsWith('#!cas:')`.)
- **Fix:** Track `let latestRaw = docData.autosaveRaw;` (updated on `draft_update` and `#rescue-ta` `input`), populate `rescueTa.value = latestRaw`, add a `#btn-rescue-save` button that triggers the `#diff-bar` -> `/broker/save` flow, and wire `#diff-confirm` **before** the `custom_freeze_*` branches.

---

## MEDIUM

### M1. `exp17` v3 Missing Helper-Side Worker Output Caps/Filtering, Uncaught `JSON.parse`, & Missing Browser `bundle.format` Check
- **Location:** `experiments/exp17_unified_offline_v3_roundtrip.mjs:72-73, 86-90, 163-165, 265-282`.
- **Reproducers:**
  1. `OFFLINE_WH_JS` (`exp17:87-89`) forwards raw Worker `ev.data` verbatim via `port.postMessage(d)` without checking `typeof d.resultJson === 'string' && d.resultJson.length <= 262144` (that check only exists inside untrusted `WSRC:72`, and `WSRC:73` uses mutable `self.postMessage` instead of a pre-captured bind). Unsolicited idle-Worker messages (`!active`) or spoofed `d.id` are ignored rather than terminating the Worker (contrast `r0_ref/shell.js:116-160`).
  2. `renderPreview()` (`exp17:268`) runs `const r = JSON.parse(job.resultJson);` and accesses `r.total` with **no `try/catch`** and no object check. If a Worker/app emits malformed JSON or `"null"`, `renderPreview()` throws an uncaught `SyntaxError`/`TypeError`, aborting the `save` handler before `#worker-err` renders or `syncState()` runs.
  3. Browser boot (`exp17:163-165`) does not validate `bundle?.format === 'shimu-offline/3'` or `typeof bundle?.cas?.engine?.src === 'string'` before calling `shaHex(...)`, throwing an uncaught `TypeError` on malformed JSON bundles instead of setting `bootError`.

### M2. `exp13` Studio Heartbeat Can Falsely Clear `s.hungReported = false` Without a Fresh `pong`
- **Location:** `experiments/exp13_paper_editor_and_publish.mjs:493-497, 548-560, 705-708, 941-943`.
- **Reproducer:**
  1. Custom editor freezes (`editorHung = true`, `POST /broker/report_hang` sets `s.hungReported = true`).
  2. User switches tabs away and back (`visibilitychange` hidden -> visible): line `496` unconditionally executes `lastPongAt = Date.now()` without checking `!editorHung` or waiting for a `pong`.
  3. 150 ms later, `Date.now() - lastPongAt <= 400` holds, so `setInterval` (`exp13:557`) sends `POST /broker/heartbeat`, clearing `s.hungReported = false` and refreshing `s.lastHealthyAt = Date.now()` (`exp13:707`) on the **still-frozen** editor (directly contradicting the comment `only sent after fresh pong!`). Reloading within the next 400 ms fails to revert to Factory Editor.
  4. Similarly, `exp13:941-943` passes even without a post-hang `pong` because `setInterval` emits `/broker/heartbeat` whenever `Date.now() - lastPongAt <= 400`.
- **Fix:** Set a `pongFresh = true` flag exclusively inside `msg.type === 'pong'`, emit `/broker/heartbeat` only when `pongFresh` is true (then reset it), and do not reset `lastPongAt` on `visibilitychange` if `editorHung === true`.

### M3. `exp13` `idempotencyKey` Minted Per Click (Defeating Retry) + Broker Key Not Bound to `(docId, rawSha)` + `draftChain` Rejection Latch
- **Location:** `experiments/exp13_paper_editor_and_publish.mjs:562-564, 569-573, 711-724, 738`.
- **Reproducers:**
  1. `exp13:572` mints `const idemKey = bootId + ':save:' + (++saveCounter);` on every `#diff-confirm` click rather than once per `request_save` intent (`pendingRaw`). Clicking Confirm Save again after a timeout sends a new key and hits `409 Conflict` instead of deduplicating.
  2. `exp13:718-723` keys `brokerState.saveIdempotency` only by `idemKey` with no `docId` / `sha(raw)` binding and no LRU cap — reusing a key with different `docId` or `raw` silently returns `200 { deduplicated: true }` (demonstrated unintentionally by `exp13:880` passing `'ignored'` as `raw`).
  3. `exp13:563` chains `draftChain = draftChain.then(...)` with no `.catch(() => {})` (one transient network error permanently breaks all later autosaves in that tab), and `exp13:713` (`!seq || seq > s.latestDraftSeq`) lets omitted/`0` `draftSeq` bypass monotonic ordering.

### M4. `exp14` `cliPinAudit` Does Not Surface Inline `cas:<64-hex>` Pipe Stages
- **Location:** `experiments/exp14_ai_resident_and_cli_inspect.mjs:196-213`.
- **Reproducer:** On a post containing `! ~@bot/blog/p | cas:<UNRECOGNIZED_64_HEX>` (with no `[name]:` pin definition), `cliCellTrace` reports `pipe_stage:inline_cas`, but `cliPinAudit` iterates only `PIN_RE` lines and silently omits the inline executable CAS digest.

---

## LOW

1. **`exp13` vs `server_v2_snippet.lua` / `r0_ref/shell.js` minor compiler-side strictness gaps (all fail-closed downstream):**
   - `exp13:37,139` allows `//` and length `> 160` on `~` data refs, whereas `server_v2_snippet.lua:71-75` rejects both.
   - `exp13:115,152` allows `//` in `/h/<64-hex>//x.jpg`, doesn't cap emitted tag length `<= 2048 B` or snapshot size `<= 262144 B` (`server_v2_snippet.lua:99,110`), and `exp13:130` `.filter(Boolean)` silently drops empty pipe stages (`! a | | b`).
   - `exp13:172` accepts a CAS dep whose `#!` line lacks a trailing `\n` (`#!js`), whereas `r0_ref/shell.js:577` requires `0x0a` (`E_MISSING_SHEBANG`).
2. **`exp13:745, 698, 799` `/studio` HTTP method & cache headers:** `urlObj.pathname === '/studio'` omits `&& req.method === 'GET'` (so `HEAD /studio` without `Sec-Fetch-*` mutates session state), and `/studio` & `/broker/doc` omit `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
3. **`exp14:175, 225` edge cases:** `cliCellTrace` starts at `depth = 0` with `if (depth > MAX_SHEBANG_DEPTH)` (allows 9 CAS cells instead of 8; should be `>= MAX_SHEBANG_DEPTH`), and `cliHtmlUnpack` (`exp14:225`) calls `sha256(entry.src)` outside `try/catch` without `typeof entry.src === 'string'`.
4. **Deferred subdomain `mount == ""` relative `/h/` image note (`server_v2_snippet.lua:60,132,270` & `cesweb/src/url.js:116-140`):** Subdomain mode is explicitly shelved in `07` §7.4; note that when un-shelved, relative `<img src="/h/<64-hex>/...">` would resolve to `<alias>.<service_domain>/h/...` (routed to the Lua service by `cesweb/src/url.js:116-140` and blocked by `img-src https://<gateway>/h/<owner>/`), so subdomain mode will need origin-qualified image URLs.
5. **Tiny stale doc count (`08-IMPLEMENTATION-PLAYBOOK.md:49`):** Says `21/21` compiler + live LuaJIT checks, whereas `exp13:223-248` and `12-EDITOR-AND-PUBLISH-LAB.md:3,9` actually have `22/22`. (`exp17:4` comment also still mentions `v4 (59.6 KiB gz)` while docs accurately report v5 `60.8 KiB gz`.)

---

## Verified Clean (What Explicitly Holds)

1. **Cross-component `exp13` <-> `server_v2_snippet.lua` <-> `r0_ref/shell.js` <-> real `cesweb` alignment:**
   - `data-kind` (`island|frame|world`), `/h/<64-hex>/` owner images, `MAX_STAGES = 8`, `MAX_SLOTS = 16`, `MAX_DEPS = 32`, `MAX_DATA_SOURCES = 4`, and `MAX_SHEBANG_DEPTH = 8` align across `exp13`, `server_v2_snippet.lua`, and `r0_ref/shell.js`.
   - `exp13:160-185` DAG depth memoization (`pathSeen` cycle detection + `subDepth` exact subtree height `depth + subDepth.get(h) - 1 > MAX_SHEBANG_DEPTH`) handles shared DAG deps accurately without false `MAX_DEPS` inflation.
   - `server_v2_snippet.lua` O(N) `M.is_safe_static_html` (verified live: `exp20` passed **33/33** under `ljcheck -r`), server-only `data_snapshots` (`32769` read rejecting `> 32768 B` & NUL), fail-closed `shell_sri`, and `r0_ref/shell.js:39-53` prototype-chain Worker lockdown all hold cleanly.
   - Real `cesweb` citations verified verbatim on disk: `file_cache.js:447-452` (directory-hint `index.html` probe), `file_cache.js:515-545` & `:540` (`ACAO: *` line), `url.js:243-259 & 269` (`/s/` trusted static zone & 64-hex `/h/`), `resolver.js:274-296` (`QUARANTINED` -> `FILE_NOT_FOUND`), and `service_proxy.js:344` (`X-Frame-Options: SAMEORIGIN`).
2. **`/studio` security boundaries (`exp13`):**
   - Clickjacking (`frame-ancestors 'none'` + `X-Frame-Options: DENY`), cross-site/subresource `GET /studio` CSRF (`Sec-Fetch-Site`/`Sec-Fetch-Dest` -> `403`), `X-Shimu-Nonce` header on `GET /broker/doc` (never query string), `Origin` + `Content-Type: application/json` + `nonce` + `docId === s.docId` on all `/broker/*` endpoints, zero untrusted prose interpolation into `/studio` HTML, hash-pinned air-gapped `PAPER_EDITOR_JS` (0 HTTP URLs, 0 `blob:`, 0 `'unsafe-eval'`), shared CommonMark §4.5 `parseCommonMarkPins` + slot-aware Save Diff catching backtick-info & inline `cas:` attacks, compiler-validated `/broker/save`, `document.visibilityState`-initialized `hiddenPaused`, and real `FREEZE_PRE_HASH` authorization exclusively in `custom_freeze_pre` mode all hold cleanly.
3. **Offline `.html` (`exp17` v3), CLI (`exp14` v5), & honest `07`/`08` specs:**
   - True `file://` three-plane sandboxing (zero outer `eval`/`new Function`, invariant `'sha256-...'` `<meta>` CSP across `v1.html -> v2.html`), streaming 4 MiB gzip-bomb caps in both browser (`DecompressionStream` cancel + `writeP.catch`) and CLI (`zlib.gunzipSync` `maxOutputLength: 4 MiB`), unified `shimu-offline/3` schema, clean template-string `reExport`, and persistent split preview/editor panes all hold cleanly.
   - Live sizes & slice gates in `07` and `08` are verified accurate (`r0_ref/shell.js`: 1,036 lines / 15.5 KiB gz; `server_v2_snippet.lua`: 15.1 KiB raw / 4.7 KiB gz; `scratch_01_engine_v2.js`: +893 LOC / +11.0 KiB gz; `exp17` v3: 98.7–100.6 KiB -> honest `~110–135 KiB` Slice-6 target; `exp15` `bf-interp` verified to require zero Slice-5 reflection; `src/tools/sync_audit.js:53-68` verified).
