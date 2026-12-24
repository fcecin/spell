# Audit 8C — Cold Staff Systems Architect, Studio Editor & Offline HTML Verification

## Verdict: **6.8 / 10 — CONDITIONAL GO**

The underlying three-plane security architecture, real `cesweb` `/s/` static-zone routing, zero-prose-XSS `/studio` bootstrap, and `file://` zero-outer-`eval` offline round-trip are genuinely sound. However, the audit found **1 CRITICAL** cross-component contract deadlock (publish compiler output is rejected 100% by `server_v2_snippet.lua` and real `cesweb`) and **7 HIGH** concrete defects across `/studio` clickjacking/CSRF-DoS/LKG-latch races, Save Diff bypasses, `exp17` offline Worker lockdown & gzip-bomb handling, `html unpack` schema divergence, and `08` slice-gate ordering. Close **C1** and **H1–H7** before cutting Slice 1+.

---

## Verified Strengths (What Actually Holds)

- **`/studio` prose `</script>` XSS (`exp13:424, 595-604, 678-680`):** Zero untrusted document bytes are interpolated into `/studio` HTML; initial prose (`Ação de Café </script><img src=x onerror=alert(1)>: `) is fetched via JSON (`GET /broker/doc`) and assigned to `ta.value`.
- **`/broker/*` POST CSRF gate (`exp13:586-593, 608-609`):** `Origin === hostBase`, `Content-Type: application/json`, and per-session `(bootId, nonce)` genuinely block cross-origin POST CSRF (`403`).
- **CommonMark §4.5 fence parser sharing (`exp13:48-84`):** `parseCommonMarkPins` implements the backtick-info rule (`` ```note``` `` is not a fence), unclosed-fence EOF flush, and 4-space indented code exclusion, and is shared verbatim between compiler and Save Diff.
- **True `file://` three-plane sandboxing in `exp17` (`exp17:171-190, 203-219, 300-318`):** Zero `new Function` / `eval` runs in the outer `file://` window; `scratch_01_engine_v2.js` + app execute inside `<iframe sandbox="allow-scripts" srcdoc>` → `blob:` Worker; clean template-string `reExport` strips browser-extension DOM junk, escapes `nextData` in `#static-fallback`, and keeps outer `<meta>` CSP hash (`OUTER_HASH`) 100% invariant across `v1.html → v2.html`.
- **Real `cesweb` routing & header physics:**
  - `/s/r0/v<N>/shell.js` natively routes through `cesweb/src/url.js:243-259` (`kind: 'static', zone: 's', trusted: true`) and `cesweb/src/file_cache.js:515-545` (`text/javascript; charset=utf-8`, `max-age=60, stale-while-revalidate=300`, no `pageCsp`).
  - `cesweb/src/service_proxy.js:344` genuinely forces `x-frame-options: SAMEORIGIN`, strips `x-dns-prefetch-control`, and passes `content-security-policy` verbatim (matching `07:122`).
  - `cesweb/src/file_cache.js:540` is the exact insertion point for `Access-Control-Allow-Origin: *` on `/p/cas/<64-hex>` and `/s/r0/v<N>/*.js`, and `304` responses preserve it (`file_cache.js:546-552`).
- **Core byte/LOC metrics verified exact on disk:** `r0_ref/shell.js` = 977 lines / 15.1 KiB gz (`15,416 B`); `server_v2_snippet.lua` = 328 lines / 14.0 KiB raw / 4.3 KiB gz; `src/web/01_engine.js` = 4,637 lines / 49.8 KiB gz (`50,991 B`); `scratch_01_engine_v2.js` = 5,472 lines (+835 LOC) / 59.6 KiB gz (`61,014 B`, +9.8 KiB gz).

---

## CRITICAL Findings

### C1 — Publish Compiler Output Is Unconditionally Rejected by `server_v2_snippet.lua` and Real `cesweb`
- **Locations:**
  - `local/linux-lab/experiments/exp13_paper_editor_and_publish.mjs:38, 117, 158`
  - `local/linux-lab/experiments/server_v2_snippet.lua:26-29, 130, 138`
  - `../ces/cesweb/src/url.js:269`
- **Flaw & Reproducer:**
  1. `exp13:158` emits `<div id="${slotId}" class="ces-slot" data-kind="${kind}">...</div>` for every living slot. `server_v2_snippet.lua:26-29, 130` (`SAFE_ATTRS`) only allows `{ id, class, href, src, alt, title, rel, colspan, rowspan }` — **`data-kind` is absent**. Passing `compiled.static_html_snapshot` from `exp13`'s own `sampleDoc` to `M.render_post_html` returns `nil, "err:unsafe_static_html"` on **100% of living posts**.
  2. `exp13:38, 117` uses `OWNER_IMG_PREFIX = '/h/alice/'` and emits `<img src="/h/alice/table.jpg" ...>`. Both `server_v2_snippet.lua:138` (`^/h/[0-9a-f]+/`) and real `cesweb/src/url.js:269` (`HEX64_RE = /^[0-9a-fA-F]{64}$/`) reject non-hex handles (`cesweb` returns `400 Bad Request: invalid_owner`).
- **Surgical Fix:**
  1. Either remove `data-kind="..."` from `exp13:158` (kind already lives in `#ces-manifest` `slots[]`) or add `["data-kind"]=true` with value validation (`island|frame|world`) in `server_v2_snippet.lua:26-29, 145`.
  2. Require exact 64-hex `/h/<64-hex>/` (or `/@<handle>/files/`) across `exp13:38, 117`, `07:16`, and `server_v2_snippet.lua:138`, and add a cross-boundary integration test feeding `compilePublishArtifact()` output directly into `server_v2_snippet.lua:M.render_post_html`.

---

## HIGH Findings

### H1 — `/studio` Clickjacking + Zero-Click Cross-Origin `GET /studio` Editor-Downgrade CSRF DoS
- **Location:** `local/linux-lab/experiments/exp13_paper_editor_and_publish.mjs:638-680`
- **Flaw & Reproducer:**
  1. `studioCsp` (`exp13:668-677`) omits `frame-ancestors 'none'` and response headers (`exp13:680`) omit `X-Frame-Options: DENY`, enabling cross-origin clickjacking of `/studio` inside an `<iframe>`.
  2. `GET /studio` mutates Broker state without `Sec-Fetch-Site`/`Sec-Fetch-Dest` validation: every `GET` registers a new `acked: false` session in `brokerState.activeSessions` (`exp13:652`) and runs `evaluateUnhealthySessions(now)` (`exp13:642`), with no session cap.
  3. **Reproducer:** While the victim runs `activeEditor = 'custom_healthy'`, any third-party webpage embeds `<img src="http://127.0.0.1:<port>/studio">`, waits 500 ms, then loads `<img src="http://127.0.0.1:<port>/studio?2">`. Request #1 creates an unacked custom-editor session (browser discards HTML so `/broker/ack_ready` never fires); Request #2 trips `preFreeze` (`!s.acked && now - s.startedAt >= 450`) and **force-reverts `activeEditor` to `'factory'`** (and looping `<img>` requests leaks `activeSessions` memory without bound).
- **Surgical Fix:** Add `frame-ancestors 'none'` to `studioCsp` and `X-Frame-Options: DENY` to `/studio` headers. Reject non-navigation / cross-site requests on `GET /studio` (`Sec-Fetch-Dest: document` and `Sec-Fetch-Site` in `none|same-origin`), or register active boot sessions only after an explicit same-origin `POST /broker/boot` (keeping `GET /studio` pure/idempotent) plus a bounded session LRU/TTL.

### H2 — Broker `s.hungReported` One-Way Latch Breaks `pong` Recovery & Causes Permanent False Reversions
- **Locations:** `local/linux-lab/experiments/exp13_paper_editor_and_publish.mjs:474, 502, 566-567, 612-616`; `local/linux-lab/12-EDITOR-AND-PUBLISH-LAB.md:41`
- **Flaw & Reproducer:** `STUDIO_HOST_JS:502` unlatches `editorHung = false` when a delayed `pong` arrives (advertised in `12:41`). However, on the Broker (`exp13:612-616`):
  - `/broker/heartbeat` checks `if (!s.hungReported) s.lastHealthyAt = Date.now();`
  - `/broker/clean_close` checks `if (s.acked && !s.hungReported)` before deleting the session.
  - **Reproducer:** A single transient 401 ms GC pause fires `/broker/report_hang` (`s.hungReported = true`). 20 ms later `pong` arrives, client sets `editorHung = false` and resumes healthy heartbeats, then the user cleanly closes the tab. Because `s.hungReported` is never cleared, heartbeats AND `/broker/clean_close` are silently ignored; the next `/studio` load hits `evaluateUnhealthySessions` (`postFreeze = s.hungReported || ...`) and **falsely reverts the healthy custom editor to Factory**.
- **Surgical Fix:** On `/broker/heartbeat` (only sent when the client has received a fresh `pong` within the healthy window), clear `s.hungReported = false; s.lastHealthyAt = Date.now();` (or emit a dedicated `/broker/recover` event on `pong` after hang). Add a regression test exercising transient hang → `pong` recovery → clean close → next open stays on custom editor.

### H3 — Background-Tab `visibilitychange` Initialization Bug & Two False-Green LKG Tests in `exp13`
- **Locations:** `local/linux-lab/experiments/exp13_paper_editor_and_publish.mjs:444-450, 465-469, 670, 809-810`
- **Flaw & Reproducer:**
  1. `exp13:444` initializes `hiddenPaused = false` instead of `document.visibilityState === 'hidden'`. Opening `/studio` in a background tab (Ctrl+Click / middle-click / session restore) never fires `visibilitychange`, never calls `/broker/tab_paused`, suffers browser `>= 1000 ms` background timer throttling, and falsely reverts after 600 ms.
  2. `exp13:810` (`healthyHiddenMultiTabPass`) never exercises `visibilitychange` or `/broker/tab_paused` — it mutates `s.pausedHidden = true` directly in Node memory!
  3. `exp13:466` (`custom_freeze_pre`) injects `<script>while(true){}</script>` into `f.srcdoc`, which inherits `studioCsp` (`exp13:670`: `'${STUDIO_CSP_HASH}' '${EDITOR_CSP_HASH}' '${FREEZE_POST_HASH}'`). Because `while(true){}`'s hash is NOT in `studioCsp`, Chrome blocks it via CSP instead of executing the loop — **`preFreezePass` never tested an actual pre-ready infinite loop**.
- **Surgical Fix:** Initialize `hiddenPaused = (document.visibilityState === 'hidden')` and immediately report it if `true`; add `FREEZE_PRE_HASH = cspSha256('while(true){}')` to `studioCsp` in `custom_freeze_pre` mode so the loop actually runs; test `/broker/tab_paused` through real browser visibility / page evaluation instead of mutating `brokerState` directly.

### H4 — Studio Save Diff Bypassed by Inline `cas:<hex64>` / `dupPin` / `~data` + Custom Editor `</script>` Breakout
- **Locations:** `local/linux-lab/experiments/exp13_paper_editor_and_publish.mjs:77, 145, 400-412, 496, 619-633, 659, 670`
- **Flaw & Reproducer:**
  1. `compilePublishArtifact` (`exp13:145`) executes inline raw `! cas:<EVIL_64_HEX>` stages without any `[name]: cas:...` definition. `computeRealDiff` (`exp13:400-412`) ONLY diffs line 0 (`#!`) and `pins` (`[name]: cas:...`). A hostile editor leaving `[csv-sum]` untouched and changing `! csv-sum` to `! cas:<EVIL_64_HEX>`, changing `! ~@market-bot/blog/prices` to `! ~@evil/blog/poison`, changing `!` to `!frame`, or appending a second shadowed `[csv-sum]: cas:<EVIL>` (`exp13:77` sets `dupPin` without altering `pins.get('csv-sum')`) produces `shebangChanged: false, pinsAdded: [], pinsRemoved: [], pinsChanged: []`! Worse, `POST /broker/save` (`exp13:619-633`) never calls `compilePublishArtifact`, committing invalid/duplicate-pin payloads with `200 OK`.
  2. `exp13:496` injects `docData.editorScript` raw into `f.srcdoc` (`<script>' + docData.editorScript + '</script>`) and hardcodes only Factory `EDITOR_CSP_HASH` (`exp13:659, 670`). Any custom CAS editor containing the literal substring `</script>` (even inside a string/comment, e.g., an editor that checks for `</script>`) breaks out of `<script>`, breaking boot or injecting arbitrary HTML (`<link rel="preconnect">`, `<meta>`) into the iframe.
- **Surgical Fix:**
  1. Have `computeRealDiff` diff compiled `slots[]` (including inline `cas:` stages, `kind`, `~data` refs, and `dupPin` / compiler errors), and validate `compilePublishArtifact()` inside `POST /broker/save` before committing.
  2. Boot custom editors via the same `GUEST_SCRIPT` + `postMessage` (`MessagePort`) mechanism as Plane-3 DOM Guests (or reject/escape `</script>` and hash the active editor script dynamically in `editorCsp`/`studioCsp`).

### H5 — `exp17` Offline Worker Lacks Lockdown, `onerror` Recovery, and Output/DOM Bounds
- **Location:** `local/linux-lab/experiments/exp17_unified_offline_v3_roundtrip.mjs:53-108, 222-242`
- **Flaw & Reproducer:**
  1. Unlike `r0_ref/shell.js:35-40`, `exp17`'s `WSRC` (`exp17:53-70`) does **not** freeze/undefine `Worker`, `SharedWorker`, `BroadcastChannel`, or `importScripts`. Because `whCsp` (`exp17:175`) allows `worker-src blob:` and `script-src ... blob:`, untrusted offline app/engine code can spawn nested `new Worker(blob)` fork-bombs that escape `w.terminate()` (or call `importScripts`).
  2. `OFFLINE_WH_JS` (`exp17:74-81`) has **no `w.onerror` handler**, **no `MAX_QUEUE` cap**, **no 262 KiB stdout/result cap**, and neither `OFFLINE_WH_JS:92` nor `OFFLINE_ED_JS:105` enforces a one-shot `booted` guard + `removeEventListener`.
  3. Outer `render()` (`exp17:231-233`) inserts unbounded `r.cols` / `r.rows` directly into the outer `file://` DOM with no `MAX_NODES` / `MAX_TEXT_LEN` caps — an untrusted offline doc returning 200k rows freezes the outer tab and prevents clicking `#btn-edit`.
- **Surgical Fix:** Port `r0_ref/shell.js`'s fail-closed Worker global lockdown (`['Worker','SharedWorker','BroadcastChannel','importScripts']`), `w.onerror`, `MAX_QUEUE=64`, `<= 262 KiB` serialized output cap, one-shot `booted` listener removal, and Safe UI Tree node/text bounds into `exp17`.

### H6 — Broken Gzip-Bomb Defenses (Browser & CLI) + Mutually Incompatible `cliHtmlUnpack` Schemas
- **Locations:**
  - `local/linux-lab/experiments/exp17_unified_offline_v3_roundtrip.mjs:147-164, 321-325`
  - `local/linux-lab/experiments/exp14_ai_resident_and_cli_inspect.mjs:202-208`
- **Flaw & Reproducer:**
  1. In `gunzipCapped` (`exp17:150, 157`), calling `await reader.cancel()` on `total > MAX_DECOMPRESS_BYTES` aborts the `DecompressionStream`, which rejects `writeP` (`w.write(bin).then(() => w.close())`). Because line 157 immediately throws `new Error('E_OFFLINE_GZIP_BOMB')` without catching `writeP`, every gzip bomb leaks an `UnhandledPromiseRejection` (and `exp17` never actually tests a gzip bomb!).
  2. Both `exp17:324` (`cliHtmlUnpack`) and `exp14:206` (`cliHtmlUnpack`) call `zlib.gunzipSync(...)` with **no `maxOutputLength` cap** — a ~50 KiB crafted offline `.html` with a 1 GiB gzip bomb OOM-crashes the CLI (`shimu -x blog html unpack`). Moreover, `exp17:321-325` does **not** verify CAS SHA-256 inside `cliHtmlUnpack` itself.
  3. **Incompatible formats:** `exp14:203` parses `<script type="application/json" id="ces-offline-bundle">` (`{ doc_sha256, doc_gz_b64, cas }`), whereas `exp17:322` emits/parses `<script type="text/plain" id="shimu-bundle-gz">` (joint-gzipped `{ format: "shimu-offline/3", cas, data }`). Neither CLI unpacker can read the other's `.html` files.
- **Surgical Fix:** Attach `writeP.catch(() => {})` before cancelling in `gunzipCapped` and add a real 5 MiB gzip-bomb test to `exp17`; pass `{ maxOutputLength: 4 * 1024 * 1024 }` to `zlib.gunzipSync` and verify every CAS SHA-256 inside `cliHtmlUnpack`; unify `exp14` and `exp17` onto ONE canonical offline bundle tag & schema (`shimu-offline/3`).

### H7 — Slice Dependency Ordering Contradiction (`08:29`) & Missing ABI/Gate Implementations (`08:39`)
- **Locations:**
  - `local/linux-lab/08-IMPLEMENTATION-PLAYBOOK.md:29, 39`
  - `local/linux-lab/07-MASTER-ARCHITECTURE-ADR-0010.md:97, 142`
  - `local/linux-lab/experiments/r0_ref/shell.js:68-73, 952`
  - `local/linux-lab/experiments/exp11_real_ces_kernel_v2_e2e.mjs:313-336`
- **Flaw & Reproducer:**
  1. **Slice 1 Gate (`08:29`)** requires `exp11`/`exp12` verification, yet `exp11` tests Slice 2's `/s/r0/v2/shell.js` supervisor (not built until Slice 2) AND `exp12` tests all 89 assertions including Slice 5's generative `T_RECORD`, `` #` `` syntactic closures, `(macro/resolve)`, `(fn/info)`, `peg/parse`, and `(async/do)` — making Slice 1 impossible to pass as written.
  2. **Slice 2 Gate (`08:39`)** requires `sys.spawn` attenuation, `Pause`/`Kill`, and nested-Worker block citing `exp11`. Yet `r0_ref/shell.js` implements **zero** `sys.spawn`, `sys.read`, `sys.port`, `sys.request`, or `show_source` (for `!live`) — only 4 static string builtins (`sys/stdin`, `sys/state-json`, `sys/event`, `sys/tail-json` at `shell.js:68-73`) — and `exp11:313-336` never tests `Pause`/`Resume` and never asserts `boot.workerEgressProbe.nestedWorkerBlocked === true`.
- **Surgical Fix:** Scope Slice 1's gate (`08:29`) explicitly to the Phase-A subset of `exp12` (dual fuel + `extraBuiltins` + `macroexpand` + `to-sym`) and drop `exp11` from Slice 1. Either implement `sys.spawn` attenuation & `show_source` in `r0_ref/shell.js` (plus `Pause` and `nestedWorkerBlocked` assertions in `exp11`) before Slice 2, or explicitly move generalized `sys.spawn` out of Slice 2's gate.

---

## MEDIUM Findings

### M1 — `exp13` Unordered `draft_update` Race, Missing `s.docId` Binding, `O(n*m)` LCS OOM, & Missing Rescue `<textarea>`
- **Locations:** `local/linux-lab/experiments/exp13_paper_editor_and_publish.mjs:382-383, 518-520, 597, 610, 727-731`; `07:155`; `08:52`
- **Flaw:**
  1. `ch.port1.onmessage` (`exp13:518-520`) fires concurrent unqueued `fetch('/broker/draft')` POSTs with no monotonic `draftSeq`; out-of-order HTTP arrival silently overwrites newer keystrokes/Undo/Redo with stale text (worked around by a 500 ms polling hack at `exp13:727-731`).
  2. `GET /broker/doc` (`exp13:597`) and `POST /broker/*` (`exp13:610`) accept arbitrary `d.docId` without checking `docId === s.docId`.
  3. `lcsDiffLines` (`exp13:382-383`) allocates `(n+1)*(m+1)` `Uint16Array` (50 MiB for 5,000 lines, OOM at ~20k lines, wraps at 65,536 lines).
  4. Both `07:155` and `08:52` promise a 1-click Rescue `<textarea>` toggle in Studio Host chrome, which is completely absent from `exp13`.
- **Surgical Fix:** Serialize draft POSTs with monotonic `draftSeq` (reject stale `seq <= latestSeq` on Broker); enforce `docId === s.docId`; cap/replace `O(n*m)` LCS with Myers `O((n+m)d)` or line-count cap; add and test the Rescue `<textarea>` toggle in `exp13`.

### M2 — `exp17` Offline Editor UX & Export Races (`+1 Guest` Wipes Edits, Stale `lastExport` Race)
- **Location:** `local/linux-lab/experiments/exp17_unified_offline_v3_roundtrip.mjs:221-283, 371`
- **Flaw & Reproducer:**
  1. Clicking `#btn-guest` (`+1 Guest`) while `editMode === true` calls `render()`, which clears `root.textContent = ''` (`exp17:223`) and destroys `#ed-frame`, wiping all unsaved prose.
  2. Clicking `#btn-edit` calls `render()`, blocking editor open behind another full `evalInWorker(curData, guests)` call (`exp17:222`, up to 3,000 ms if `curData` stalls).
  3. Saving `FORCE_BOOM 0` still invokes `lastExport = await reExport(curData)` (`exp17:258`), exporting a broken HTML file AND leaving `lastExport` non-null. On the next valid save (`exp17:257-259`), `await render()` sets `window.__OFFLINE_V3__.hasExport = !!lastExport` (`true` from the old `FORCE_BOOM` export!) **before** `await reExport(curData)` finishes — racing with `waitForFunction` (`exp17:371`) so `getExport()` can return the stale broken HTML.
- **Surgical Fix:** Keep the editor pane separate from the preview container so preview re-renders never destroy `#ed-frame` and clicking `Edit Offline` opens immediately without awaiting `evalInWorker`; set `lastExport = null` + bump an `exportSeq` counter before `reExport`, and skip exporting (or require explicit confirmation) when `job.ok === false`.

### M3 — `sys.request` & `caps.read` Spec-vs-Prototype Drift
- **Locations:** `07:96-99, 149, 181`; `08:52`; `15:31`; `exp16:228-238, 558-561`; `exp13:618-633`
- **Flaw:**
  1. `07:99` & `07:181` defer online reader-side `sys.request` to §7 and restrict v1 strictly to Studio Broker (`blog.draft`, `blog.save`, `blog.list` with mandatory `idempotencyKey`), yet `15:31` & `exp16:228-238` only test a synthetic in-process `blog.comment` JS Map (an online reader-side intent, never sent over `MessagePort`), while `exp13` Studio Broker implements zero `sys.request` and zero `idempotencyKey`.
  2. `07:96` lists `caps.read` values `"none" | "cas-only" | "local-and-cas" | "all"` and `07:97` cites `loaderReadScope`, yet neither `"all"` nor `loaderReadScope` is defined anywhere, public reader islands' exact `caps.read` tier is unspecified, and async `sys.read(ref)` is unreconciled with the synchronous `manifest.data_snapshots` → `(sys/stdin)` implementation in `r0_ref/shell.js`.
- **Surgical Fix:** Wire `idempotencyKey` deduplication directly into `exp13`'s `/broker/save` (and label `exp16`'s `blog.comment` test explicitly as a deferred §7 protocol probe); define every `caps.read` enum value and `loaderReadScope` explicitly in `07` §2.2, clarifying that v1 public reader islands receive static pre-resolved stage-0 `data_snapshots` via `(sys/stdin)`.

### M4 — `exp14` 3-AM CLI Inspection Verbs Are Fence-Blind, BOM-Blind, and Inline-CAS-Blind
- **Location:** `local/linux-lab/experiments/exp14_ai_resident_and_cli_inspect.mjs:134-219`
- **Flaw:** `cliCellTrace`, `cliPinAudit`, and `cliExportPlainMd` scan line-by-line with `.trim()` and **zero** CommonMark §4.5 fence tracking, **zero** 4-space indented code exclusion, and **zero** UTF-8 BOM stripping. Fenced or indented `[example]: cas:...` and `! example` inside documentation blocks are reported as live pins/pipes and **deleted/corrupted** by `export --plain-md`. Additionally, `cliCellTrace` (`exp14:167-176`) ignores inline `! cas:<64-hex>` stages (hiding executable CAS code from 3-AM audits!) and lacks `MAX_SHEBANG_DEPTH = 8`.
- **Surgical Fix:** Reuse the shared CommonMark §4.5 `parseCommonMarkPins` parser across all CLI inspection verbs, trace inline `cas:<64-hex>` pipe stages, and enforce `MAX_SHEBANG_DEPTH = 8`.

### M5 — Stale Offline Size Metrics & Uncompressed Outer-Shell Budget Pressure
- **Locations:** `07:31, 174`; `08:62`; `15:41-45`; `exp17:4`
- **Flaw:**
  1. `08:62` reports `exp17` v2 as `93.2–95.0 KiB`, contradicting `15:41-45` (`94.6 KiB` `v1.html`, `95.2 / 95.4 / 96.4 KiB` `v2.html`), and `exp17:4` still cites `scratch_01_engine_v2.js` as `58.5 KiB gz` instead of the measured `59.6 KiB gz`.
  2. Substantively, `exp17`'s `94.6 KiB` bundles only a hardcoded 140-line Lunch shell + bare `<textarea>` (no `ces-kernel/2`, Safe UI Tree, Pause/Kill/Veil, `bloggerish`, or `paper-editor`). Because zero outer `eval` forbids gzipping the outer `<script id="shimu-outer-boot">`, adding a minified `ces-kernel/2` outer bootstrap (`~22–28 KiB` uncompressed) + Base64-gzipped `bloggerish` + `paper-editor` (`~8–15 KiB`) on top of the `81.3 KiB` Base64-gzipped v4 engine puts realistic Slice-6 offline bundles at **`~115–135 KiB`** unless `paper-editor` lives inside the gzipped CAS blob (booted via `GUEST_SCRIPT`) and the offline outer shell is aggressively stripped/minified.
- **Surgical Fix:** Sync `08:62` and `exp17:4` to measured `94.6–96.4 KiB` / `59.6 KiB gz`, state the realistic Slice-6 full-editor target as `~110–135 KiB` (with `paper-editor` gzipped inside `#shimu-bundle-gz`, not raw inside `OUTER_SCRIPT_JS`), and measure with `r0_ref/shell.js` minified.

---

## LOW Findings

### L1 — `exp13` Compiler Edge Cases vs `server_v2_snippet.lua` & Round-Trip Metadata Loss
- **Locations:** `exp13:77, 134-156, 170-185, 291-295`; `server_v2_snippet.lua:14, 180`
- **Flaw:** (a) `compilePublishArtifact` does not cap `stages.length <= 8` (`server_v2_snippet.lua:180` rejects `> 8`); (b) `walkDep` (`exp13:172`) short-circuits `visited.has(h)` without memoizing max subtree depth, allowing a DAG where a deep path merges into a previously visited shallow node to exceed `MAX_SHEBANG_DEPTH = 8` at publish time and fail at runtime; (c) `parseCommonMarkPins` + `composeRaw` (`exp13:291-295`) silently strip optional `[pin]: cas:... "title"` titles on open/save.
- **Surgical Fix:** Add `MAX_STAGES = 8` check; memoize `maxDepthRemaining` per `visited` node in `walkDep`; preserve pin titles in `parseCommonMarkPins`/`composeRaw`.

### L2 — Minor `img` & DNS-Prefetch Policy Drift (`server_v2_snippet.lua` & `exp17`)
- **Locations:** `server_v2_snippet.lua:138`; `07:110`; `exp17:175, 248, 300-313`
- **Flaw:** `server_v2_snippet.lua:138` permits `^https?://` in `img src` (contradicting `07:110` `img-src https://<host>/h/<owner>/ data: blob:` and `exp13:117` `externalImgFailsClosed`), while `exp17:300-313` omits `img-src data:` (blocking embedded offline images) and `<meta http-equiv="x-dns-prefetch-control" content="off">` in outer and `srcdoc` `<head>` blocks.
- **Surgical Fix:** Remove `^https?://` from `server_v2_snippet.lua:138` `src` check (keep `/h/[0-9a-f]{64}/`); add `img-src data:` and `<meta http-equiv="x-dns-prefetch-control" content="off">` in `exp17`.

### L3 — `cesweb` `file_cache.js:385` `QUARANTINED` Fix Overstated
- **Locations:** `07:67, 123`; `08:28`; `../ces/cesweb/src/resolver.js:274-279`; `file_cache.js:385`
- **Flaw:** `07:123` and `08:28` present adding `|| probe.code === 'QUARANTINED'` at `file_cache.js:385` as a required quarantine-eviction bug fix. In real `cesweb`, `resolver.js:274-279` already collapses `QUARANTINED` into `{ found: false, code: 'FILE_NOT_FOUND' }`, so live `cesweb` already evicts quarantined CAS blobs on revalidation.
- **Surgical Fix:** Reclassify `file_cache.js:385` in `07` and `08` as optional defense-in-depth (leaving `file_cache.js:540` `ACAO: *` as the sole mandatory `cesweb` change).

### L4 — Broker Restart LKG Tension, Orphaned `pausedHidden` Leak & Query-String `nonce`
- **Locations:** `exp13:424, 564-566, 595-604`; `08:51`
- **Flaw:** (a) `exp13:564` skips sessions where `s.brokerInstanceId !== brokerInstanceId`, which conflicts with `08:51`'s atomic disk-persisted LKG recovery if the Broker restarts with a fresh `brokerInstanceId` after a system/broker crash; (b) `exp13:565` skips `s.pausedHidden && !s.hungReported` forever, leaking `activeSessions` entries when the OS/browser discards background tabs without `pagehide`; (c) `GET /broker/doc` (`exp13:424, 595`) sends `nonce` in the query string instead of a request header (`X-Shimu-Nonce`).
- **Surgical Fix:** Persist `activeSessions` with a clean-shutdown marker (only ignoring prior-instance sessions after clean Broker shutdown, not crash) plus a max-age TTL on `pausedHidden` sessions; pass `nonce` via `X-Shimu-Nonce` header on `GET /broker/doc`.
