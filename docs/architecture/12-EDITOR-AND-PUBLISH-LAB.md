# 12 — Self-Bootstrapping `paper-editor`, Publish-Time Compiler & Native Broker LKG Recovery (Experiment 13, Hardened v5)

*Status: Hardened v5 Executed & Passed (`allPassed: true`) across Blink (`chrome-159`), Gecko (`firefox-159`), AND WebKit (`webkit-27.2`) + 22/22 CommonMark §4.5 publish-compiler & live LuaJIT `server_v2_snippet.lua` interop assertions + clickjacking/GET+POST CSRF gate + slot-aware Save Diff + Rescue `<textarea>` + `idempotencyKey` deduplication + visibility-aware multi-tab Broker LKG matrix.*

Driver: [`experiments/exp13_paper_editor_and_publish.mjs`](../../lab/exp13_paper_editor_and_publish.mjs).

---

## 1. Fence-Aware Publish-Time Static Compiler (22/22 Checks Passed, Live LuaJIT Interop Verified!)

Hardened against all Cold Audit #5C, #6C, #7C, & #8C edge cases:
- **Live cross-boundary LuaJIT verification (`8C-C1`):** Feeds `compilePublishArtifact(sampleDoc).static_html_snapshot` directly into `server_v2_snippet.lua:M.is_safe_static_html` via `luajit -r` (`serverLuaAcceptsCompiledSnapshot: true`)!
- **Canonical bytes & CommonMark §4.5 compliance:** Strips leading UTF-8 BOM (`bomStrippedCanonical`), enforces CommonMark §4.5 backtick-info rule (`backtickInfoNotFence`), flushes unclosed fences cleanly at EOF (`unclosedFenceFlushed`), ignores 4-space indented code blocks (`indentedAndFencedPipesIgnored`), and preserves fenced pin syntax (`fencedPinPreserved`) and optional pin titles.
- **Strict image, pipe & chain validation (fail-closed):** Permits ONLY exact 64-hex owner `/h/<64-hex>/...` images (matching `cesweb/src/url.js:269` & `server_v2_snippet.lua`; `nonHexOwnerImgFailsClosed`, `unsafeImgFailsClosed`, `traversalImgFailsClosed`, `externalImgFailsClosed`); caps `MAX_STAGES = 8` (`tooManyStagesFailsClosed`), memoizes exact DAG subtree depth `<= 8`, rejects duplicate/unknown pins, bad shebangs, empty pipes, standalone/terminal `~` data stages, traversal in `~` data refs, dep cells missing `#!`, `deps_closure > 32`, and `slots > 16`.
- **Unified canonical slot schema:** Emits `{ id: "ces-slot-1", kind: "island"|"frame"|"world", show_source?, stages, init_state }` matching `server_v2_snippet.lua` and `r0_ref/shell.js` 100%, and shares the exact CommonMark §4.5 pin/fence scanner with the Save Diff UI.

---

## 2. Air-Gapped Native-`<textarea>` `paper-editor` + Strict `/studio` Security Gate (3-Engine Matrix, v5)

Hardened against Audit #7C-C1, #7C-H3/H4, & #8C-H1/H4/M1/M3/L4:
- **Zero untrusted bytes interpolated into `/studio` HTML + Clickjacking & GET/POST CSRF defense:** `/studio` enforces `frame-ancestors 'none'` + `X-Frame-Options: DENY` + strict hash-only `script-src`, blocks cross-site/subresource `GET /studio` (`Sec-Fetch-Site` / `Sec-Fetch-Dest` -> `403`, stopping `<img src="/studio">` downgrade CSRF DoS!), loads initial prose via `X-Shimu-Nonce` header (never query string!), checks `docId === s.docId` & `Origin` + `Content-Type: application/json` + `nonce` on all `/broker/*` POSTs, serializes `draft_update` with monotonic `draftSeq`, validates `POST /broker/save` via `compilePublishArtifact()`, and enforces mandatory `idempotencyKey` deduplication!
- **Plane-3 editor iframe CSP:** `PAPER_EDITOR_JS` is inlined and authorized strictly via exact `'sha256-...'` CSP hash — **0 external HTTP URLs, 0 `blob:`, `connect-src 'none'; base-uri 'none'; form-action 'none'`**, with `</script>` breakout guard.

| Verification Assertion | Chrome 159 | Firefox 159 | WebKit 27.2 |
|---|---:|---:|---:|
| Mirror-div caret `(x, y)` on Portuguese `Ação de Café </script>...: [[` | `(321, 11)` | `(365, 9)` | `(365, 9)` |
| `[[` wikilink & `/` spell picker + serialized `draftSeq` full-`raw` autosave across Undo/Redo | **`true`** | **`true`** | **`true`** |
| **Audit 7C-H4 & 8C-H4:** Backtick-info pin-spoofing (`btAttackCaught`) AND inline `! cas:<EVIL>` pipe injection (`inlineCasAttackCaught`) caught visibly in Save Diff | **`true` / `true`** | **`true` / `true`** | **`true` / `true`** |
| **Audit 8C-M1 & 8C-M3:** 1-click Rescue `<textarea>` toggle works (`rescueTextareaWorks`) AND `idempotencyKey` save retry deduplicates cleanly (`saveIdemDedupOk`) | **`true` / `true`** | **`true` / `true`** | **`true` / `true`** |
| Hostile silent `#!` strip + `[csv-sum]` removal caught + `origRawRefreshed` + `409 Conflict` | PASS (`409`) | PASS (`409`) | PASS (`409`) |
| **Audit 7C-H3 & 8C-H1:** Both cross-origin POST CSRF AND cross-site `<img src="/studio">` GET CSRF blocked (`csrfBlocked403`) | **`403`** | **`403`** | **`403`** |
| Hostile `fetch()` + `<img src>` + `<script src>` exfil inside editor blocked (`newExfil: []`) | `0` leaks | `0` leaks | `0` leaks |

---

## 3. Visibility-Aware Heartbeat Multi-Tab Broker LKG Watchdog (Audit #6C-H1, #7C-H3, #8C-H2/H3 Closed!)

1. Studio Broker tracks bounded LRU (`<= 64`) keyed sessions `(bootId, nonce, editor, docId, acked, pausedHidden, lastHealthyAt, hungReported, latestDraftSeq)`.
2. Studio Host initializes `hiddenPaused = (document.visibilityState === 'hidden')`, reports real HTTP `POST /broker/tab_paused` on visibility changes, and healthy heartbeats clear transient `s.hungReported = false` (`8C-H2`) so a brief GC stall never causes a permanent false reversion!
3. **Verified live in Chrome 159 (`brokerLkgMatrix.pass === true`):**
   - `healthyHiddenMultiTabPass: true` — Transient hang cleared by real heartbeat + real HTTP `POST /broker/tab_paused` from Tab 1 + Tab 2 open: ZERO false trips!
   - `preFreezePass: true` — `FREEZE_PRE_HASH` explicitly authorizes `while(true){}` in `custom_freeze_pre` mode so the real pre-ready infinite loop executes (`8C-H3`), and Broker auto-reverts to Factory Editor with 0 lost draft bytes!
   - `postFreezePass: true` — Custom editor acks `editor_ready`, user types prose, THEN hits `while(true){}` on keystroke: auto-reverts to Factory Editor with 0 lost `docId`-keyed autosaved draft bytes — alongside `?editor=factory` Safe Mode URL!
