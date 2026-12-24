# Cold Audit #7C — Independent Architecture Readiness & Prototype Gate (Hostile-Skeptic Staff Systems Engineer)

*Auditor: Cold Staff Verifier 7C (`42fafae5-6d8d-4655-9ac6-be156cfbb580`)*
*Quarantine respected: `audits/` never accessed. Inspected `07`, `08`, `12`, `14`, `15`, `exp13_paper_editor_and_publish.mjs`, and `exp17_unified_offline_v3_roundtrip.mjs`.*

---

## 1. Overall Convergence & Readiness Score

- **Score:** **`7.4 / 10`**
- **Verdict:** **`CONDITIONAL GO`**
  - **GO** for human Taste Decisions and **Slice 0 (`v2.3.5` static blog baseline)** kickoff immediately — Slice 0 has zero kernel coupling and zero architectural blockers.
  - **HOLD** on treating `07`/`08`/`12`/`15` + `exp13`/`exp17` as converged blueprints for **Slices 1–6** until the two `CRITICAL` prototype security/honesty gaps and five `HIGH` soundness/contract defects below are closed in docs and pre-slice gates.

---

## 2. Findings

### CRITICAL

1. **[Slice 4] Privileged Studio Host Stored XSS & Benign-Prose Self-Brick via Unescaped `</script>` in `JSON.stringify` (`exp13`)**
   - **Location:** `experiments/exp13_paper_editor_and_publish.mjs:342-348` (and `exp13:430`, `exp17:99`, `exp17:153`)
   - **Defect:** `/studio` interpolates untrusted document content (`brokerState.autosaveDraft`, `brokerState.currentDocRaw`) and `PAPER_EDITOR_JS` via raw `JSON.stringify(...)` directly inside an inline `<script>` tag of the privileged `127.0.0.1` Studio Host (which has no CSP and holds `bootId`, `nonce`, and direct `/broker/save` access). `JSON.stringify` does **not** escape `</script>` or `<!--`. Any imported cell or even a normal blog post mentioning `</script>` terminates the outer `<script>` prematurely — breaking Studio on benign prose and granting full Studio-origin RCE (bypassing `EDIT_AIRGAP_CAPS`, the Save Diff bar, and the 350 ms arm delay) on hostile cells.
   - **Minimal Fix:** Never interpolate document data into inline `<script>`; fetch it via `GET /broker/doc` (or escape `<` -> `\u003c`, `-->` -> `--\u003e`, `\u2028`/`\u2029` everywhere `JSON.stringify` enters `<script>`), enforce a strict CSP on `/studio`, and escape `</script` in `srcdoc` editor/bootstrap scripts.

2. **[Slice 6] Offline `file://` Isolation Claim Contradicts `exp17` — Untrusted Engine & App Execute Directly in Outer `file://` Window via `new Function`**
   - **Location:** `07-MASTER-ARCHITECTURE-ADR-0010.md:163`, `15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md:41,46`, `experiments/exp17_unified_offline_v3_roundtrip.mjs:92-96,107-124`
   - **Defect:**
     - `07:163` claims offline `file://` isolates *"untrusted inner code inside `<iframe sandbox="allow-scripts" srcdoc>` and confined Workers."*
     - In reality, `exp17:110-124` runs `bundle.cas.engine.src` via `(new Function('globalThis', bundle.cas.engine.src))(scope)` and `vm.run(bundle.cas.app.src)` **synchronously in the outer `file://` window** with **zero iframe sandbox, zero Worker (no 150 ms wall watchdog), and zero outer `<meta http-equiv="Content-Security-Policy">`**. `(new Function('globalThis', code))(scope)` is not a sandbox (`window`, `document`, `fetch`, `Function('return this')()` are exposed). Only the 19-line editor is sandboxed.
     - Additionally, `exp17:107-109` (`shaHex(bundle.cas.engine.src) === bundle.cas.engine.sha256`) verifies blobs against hashes inside the **same untrusted gzip JSON**, which only detects accidental corruption (redundant with gzip CRC32), not a malicious `.html` sender.
     - Crucially, `file://` -> `<iframe sandbox="allow-scripts" srcdoc>` -> `blob:` Worker has **never been empirically tested** across Chrome/Firefox/WebKit!
   - **Minimal Fix:** Either (a) move `engine.src` + `app.src` inside a `<iframe sandbox="allow-scripts" srcdoc>` + confined Worker (with `<meta>` CSP `connect-src 'none'` on both outer and inner frames, removing `'unsafe-eval'` from outer) and prove it across all 3 engines on `file://`, or (b) amend `07:163` and `15:41-46` immediately to state honestly that `exp17` has NOT yet proven `file://` Worker/iframe execution isolation and that self-bundled SHA-256 checks corruption/pin consistency rather than sender trust.

---

### HIGH

3. **[Slice 4] Broker LKG Heartbeat Watchdog Has Background-Tab False Reversion, Latched `editorHung` Poisoning, Missed Pre-Ready Reload Crash, and Localhost CSRF (`exp13`)**
   - **Location:** `experiments/exp13_paper_editor_and_publish.mjs:263-311,391-399,416-423,438,444-452,570-610` (cross-ref `15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md:27`)
   - **Defects:**
     1. **Background-tab false reversion:** `exp13:305` reverts an acked custom editor after `600 ms` without `/broker/heartbeat`. Modern browsers throttle background `setInterval` to `>= 1000 ms` (and up to 60 s / sleep) — `15:27` itself measured `1969 ms` background throttling in Chrome 159! Leaving Tab 1 in the background for 1 s and opening Tab 2 falsely reverts a healthy editor.
     2. **Permanent `editorHung` latch + missing `report_hang`:** In the real branch (`exp13:445`), a single `> 400 ms` stall sets `editorHung = true`, which `pong` (`exp13:438`) **never clears** — so closing a recovered healthy tab sends `sendBeacon('/broker/report_hang')` at `pagehide`, poisoning the next load! Conversely, the real branch never sends `/broker/report_hang` on stall (only the mock `custom_freeze_post` branch does), contradicting `12:41`.
     3. **Pre-ready freeze false-positive & false-negative:** `450 ms` (`exp13:304`) falsely reverts slow cold custom-editor boots when a second tab opens. Meanwhile, `lastPongAt` is initialized to `Date.now()` (`exp13:391`), so reloading a pre-ready freeze within `< 400 ms` fires `/broker/clean_close` on `pagehide` and erases the hung session!
     4. **Broker restart persistence hole:** Persisting wall-clock `lastHealthyAt` across OS/Broker restarts will falsely treat healthy open tabs from before a reboot as hung sessions on next start.
     5. **Unauthenticated localhost CSRF:** `/broker/draft` and `/broker/save` check neither `Origin`/`Sec-Fetch-Site`, `Content-Type: application/json`, nor session `nonce`.
   - **Minimal Fix:** Track `document.visibilityState` (exempt hidden tabs via `/broker/tab_paused` / resume on `visible`), use realistic foreground timeouts (`5 s` boot / `3–5 s` foreground heartbeat), clear `editorHung = false` on valid `pong`, never allow `clean_close` for unacked sessions, send `/broker/report_hang` from the real branch too, scope persisted LKG crash state by `brokerInstanceId`, and gate all `/broker/*` POSTs on `Origin === http://127.0.0.1:<port>` + `Content-Type: application/json` + per-session `nonce`.

4. **[Slice 4] CommonMark §4.5 Parser Differential Between `extractPinsFenceAware` and `compilePublishArtifact` Bypasses Save Diff Bar (`exp13`)**
   - **Location:** `experiments/exp13_paper_editor_and_publish.mjs:44-49,350-360`
   - **Defect:** `compilePublishArtifact` (`matchFenceOpen`) rejects backtick lines whose info string contains backticks, whereas `extractPinsFenceAware` omits that check, omits `$`, and silently overwrites duplicate pins.
   - **Minimal Fix:** Extract ONE shared fence/shebang/pin parser used by both Studio Host's Save Diff bar and the publish-time compiler.

5. **[Slice 3] Publish-Time Compiler Allows Passive `~` Refs as Executable Stages, Path Traversal in `/h/` Images, Unvalidated External Images, Missing Depth/Shebang/Ref Caps, and BOM Byte-0 Mismatch (`exp13`)**
   - **Location:** `experiments/exp13_paper_editor_and_publish.mjs:36,51,98-118,127-145` (cross-ref `07:51,57,80,86`)
   - **Minimal Fix:** Require `stages.length >= 1`, restrict `mutable_data` strictly to optional stage 0 with validated `~@handle/path` syntax (no `..`) and max 4 unique refs per doc, reject `..` and non-owner `/h/` image URLs (or reconcile `07:80`), enforce chain depth `<= 8` and valid `#!` on every transitive dep, and emit canonical BOM-stripped bytes.

6. **[Slice 1 / Slice 2] Write-Once `/s/r0/v<N>/shell.js` Deploy Contract Leaves `cesweb` Routing, Headers, and Security-Hotfix Semantics Unspecified (`07`, `08`)**
   - **Location:** `07-MASTER-ARCHITECTURE-ADR-0010.md:45,81,83,85`, `08-IMPLEMENTATION-PLAYBOOK.md:19,25`
   - **Minimal Fix:** Specify in `07`/`08` (before Slice 1): (a) the exact `cesweb` immutable static-asset handler & headers for `/s/r0/v<N>/shell.js`, (b) whether SRI is actually emitted (if yes, ANY edit to `shell.js` must bump `v<N>`), and (c) the deprecation/upgrade contract (`shimu -x blog upgrade` + retention window for prior `v<N>`).

7. **[Slice 2 / Slice 3] Internal Spec Contradictions in `07`: Shared Warm Worker vs Per-Stage/Per-Island Workers, and Unscheduled/CSP-Blocked `sys.request` Transport**
   - **Location:** `07-MASTER-ARCHITECTURE-ADR-0010.md:67,80,92,107`, `08-IMPLEMENTATION-PLAYBOOK.md:1-63`, `15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md:31`
   - **Minimal Fix:** Update `07:107` to match per-stage/per-island isolated Workers (`07:92`). Explicitly specify `sys.request`'s online transport or defer reader-side `sys.request` to `07` Section 7 until Slice 4+.

---

### MEDIUM

8. **[Slice 6] Offline `.html` Size Budget Under-Reported Across `07` and `08` vs `exp17` Reality** (`~95–120 KiB` honest Slice-6 target when including `paper-editor` + Worker/Safe-UI-Tree framing).
9. **[Slice 6] `exp17` Self-Re-Export Fragility:** `cloneNode(true)` leaks browser extensions, `DecompressionStream` lacks streaming byte cap, and `evalApp()` lacks `try/catch` inside `render()`.
10. **[Slice 4] `exp13` Autosave Drops Pins & Shebang, Uses Unkeyed Global Draft, Stale `origRaw` After Save, and Index-by-Index Diff Flooding.**
11. **[Slice 2 / Slice 3] Spec & Harness Drift Across `12`, `07`, `08`, and `exp13`** (`E_BAD_SHEBANG` vs `E_INVALID_SHEBANG`, `12:41-45` threshold names, `kind: "live"` collision with `/live/<slug>`, `08:33` splitting `exp15` Phase-A vs Slice-5 gates).

---

### LOW

12. **[Docs] Stale Header Experiment Count (`exp01a–exp15` -> `exp01a–exp19`) & `caps.read` Scope Note in `07`.**

---

## 3. Final Handoff Assessment

Ready to hand off for Taste Decisions & Slice 0 kickoff immediately; close Findings #1–#12 before Slices 1–6.
