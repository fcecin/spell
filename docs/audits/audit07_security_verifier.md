# Cold Audit #7A — Browser Security & CES Sandbox Audit Report

*Auditor: Cold Security Verifier 7A (`6c50aa6d-80d3-4645-b961-746d43a6ef96`)*
*Quarantine respected: `audits/` never accessed. Inspected `02`, `10`, `13`, `15`, `r0_ref/shell.js`, `server_v2_snippet.lua`, `exp11`, `exp16`, `exp18`, `exp20`, and `cesweb/src/{file_cache,service_proxy,progws}.js`. Recomputed SHA-256 hashes and executed Chrome 159 & LuaJIT reproducers live.*

---

## 1. Overall Security Score & Verdict

- **Score:** **`7.4 / 10`**
- **Verdict:** **`CONDITIONAL GO`**
- **Summary:** Zero Critical findings and zero verified network exfiltration leaks across Plane 2 & Plane 3. However, 2 empirically proven High findings (HTML5 duplicate-`<html>` Control Bar defeat, and Plane-2 nested `blob:` Worker fork-bomb / idle CPU / `Pause` bypass) plus 5 Medium findings must be closed before freezing write-once `/s/r0/v2/shell.js` or shipping `server_v2_snippet.lua`.

---

## 2. Findings by Severity

### CRITICAL
None

### HIGH
- **H1 — HTML5 Duplicate-`<html>` Attribute Merge in `post.static_html` Disables & Hides Closed-ShadowRoot Control Bar:** Per HTML5 §13.2.6.4.7, `<html inert>` or `<html style="clip-path:inset(0 0 120px 0)">` inside `static_html` merges onto `document.documentElement` and defeats `:host { all: initial !important }` on `barHostEl` (verified live in Chrome 159 & LuaJIT).
  - **Fix:** Sanitize & lock `document.documentElement` attributes/styles in `r0_ref/shell.js` `mountControlBar()` AND replace `server_v2_snippet.lua`'s denylist with a strict HTML tag/attribute allowlist (rejecting `<html`/`<body`/`<head`/`style=`/`on*`).
- **H2 — Plane-2 Terminal Workers Permit Nested `blob:` Worker Fork-Bombs, Idle CPU Persistence Past 150 ms Watchdog, and Bypass Ring-0 `Pause`:** Terminal `eval_tea` Workers stay alive indefinitely with `self.Worker` unfrozen (verified spawning nested `blob:` Worker & ticking 222 idle ticks in Chrome 159), and `Pause` never terminates idle pools or pauses Plane-3 frames.
  - **Fix:** Freeze `['Worker','SharedWorker','BroadcastChannel','importScripts']` pre-boot in `WORKER_SRC` (fail closed if `Worker` remains defined), send `pause_all` to terminate active pools on `Pause` (draining `isl.eventQueue` on `Resume`), and keep Plane-3 `MessagePort` open to deliver `{ type: 'pause' | 'resume' }`.

### MEDIUM
- **M1:** Unbounded Worker `uiTree` structured clone & `Object.entries(attrs.style)` 571 ms Plane-1 stall -> serialize `uiTree` as <= 262 KiB JSON string in `WORKER_SRC`, reject oversized `uiTreeJson`/`nextStateJson` cleanly instead of slicing JSON, replace `Object.entries(attrs.style)` with bounded `for..in` (`<= 24`), commit `p.loadedSha = job.msg.engineSha`.
- **M2:** `bootWorkerHost()` `Kill` race leaves dangling 3 s timer & unhandled rejection -> hook `globalKillAbort` inside `bootWorkerHost()` and wrap `await bootWorkerHost()` in `try/catch`.
- **M3:** `is_safe_static_html` denylist bypassed by `<img/src=x/onerror=...>`, `<img title=">" onerror=...>`, entity-encoded `javascript:`, `data:text/html` -> replace with strict HTML allowlist sanitizer.
- **M4:** `is_safe_data_ref` accepts `~/h/...` arbitrary paths, `ces.file_read(..., 32768)` silently truncates > 32 KiB, and NUL/control bytes can break JSON -> restrict to `^~@[a-zA-Z0-9_%-]+/[a-zA-Z0-9_%-]+/[a-zA-Z0-9_./%-]+$`, read `32769` and reject `> 32768`, reject NUL bytes, require RFC 8259 control escaping.
- **M5:** Upstream `cesweb/src/file_cache.js:385` (`_scheduleRevalidate`) checks `FILE_NOT_FOUND` without `QUARANTINED` (unlike `:354`) -> add `|| probe.code === 'QUARANTINED'` in Slice 1 `cesweb` patch. *(Confirmed the 2-line CORS patch at `:540` is clean!)*

### LOW
- **L1:** Reject trailing `/` on `cfg` URLs/mount, validate `cfg` HTTP URLs in `render_post_html`, require `type(json_encode) == "function"`, enforce `#sl.stages == 1` for `frame`/`world`.
- **L2:** `service_proxy.js:344` overwrites `X-Frame-Options: DENY` to `SAMEORIGIN` (modern UAs enforce `frame-ancestors 'none'`); sync `02-KERNEL-ABI-SPEC.md` v3 slug regex & LOC.
- **L3:** `readResponseCapped` `E_USER_KILLED` on `Kill`, `sha256Hex` `try/catch` releasing `rd.reserved`, `destroyPool` on `terminateAfter` error paths, cap `isl.eventQueue` at 64.
- **L4:** Strip test-only `probe_egress` / `__KERNEL_V2__` before cutting production write-once `/s/r0/v2/shell.js`.
- **L5:** Document `<link rel="preconnect">` residual side-channel for Plane-3 JS; reject `..` in `SAFE_HREF` `/h/` paths.

---

## 3. Strongest Verified Invariants
1. Exact `'sha256-...'` hashes independently recomputed (`WH_CSP_HASH` & `GUEST_CSP_HASH`) + bit-for-bit pure-JS SHA-256 across 14 boundary lengths.
2. Zero network exfil from Plane 2 & Plane 3 across all 13 tested channels + all 7 `RTC_KEYS` frozen.
3. Synchronous `reservedCasBytes` RAM accounting + 4-way fetch semaphore.
4. Per-stage Worker isolation + upfront depth-8 closed `#!` resolution + `<head>`-scoped `#ces-manifest`.
5. Server-side `data_snapshots` rebuilding + `progws.js` & `file_cache.js:540` quarantine-safe CORS patch.
