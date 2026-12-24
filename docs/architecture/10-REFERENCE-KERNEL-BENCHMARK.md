# 10 — Reference `ces-kernel/2` End-to-End 3-Engine Benchmark (Experiment 11, Hardened v5)

*Status: Hardened v5 Executed & Passed (`allPassed: true`) across Blink (`chrome-159`), Gecko (`firefox-159`), AND WebKit (`webkit-27.2`) · Single deployable file · Zero leaks · All Audit #6A, #7A, AND #8A blockers closed · Real hardened v5 `scratch_01_engine_v2.js` running live.*

Driver: [`experiments/exp11_real_ces_kernel_v2_e2e.mjs`](../../lab/exp11_real_ces_kernel_v2_e2e.mjs) · Reference Supervisor: [`experiments/r0_ref/shell.js`](../../lab/r0_ref/shell.js).

---

## 1. Measured Single-File Reference Kernel Size (Post-Audit #8A Hardened v5)

Hardened v5 closes every finding from Audits #5A–#8A (including prototype-chain Worker API lockdown, strict `WORKER_ERR_CODES` allowlist + `safe.limit_hit = null`, immediate termination of rogue idle Workers, resumable `Pause`/`Resume` across upstream stages & event queues, disarmed Plane-3 `port1.onmessage`, `MAX_STAGES = 8`, `Symbol.for('ces.r0.booted')`, and pre-cancel RAM budget release) in **one single `/s/r0/v2/shell.js`**:

| Module | Lines (LOC) | Raw Bytes | Gzip-9 Wire Bytes | Notes |
|---|---:|---:|---:|---|
| Single-file `r0_ref/shell.js` (v5.2, `/c/`) | **1,050 LOC** | **51,952 B (50.7 KiB)** | **16,234 B (15.9 KiB)** | Hosted via `cesweb`'s `/s/` operator static zone (`url.js:245`); production with lazy WS room + Veil petnames + test hooks stripped: **~1,200–1,600 LOC** (Studio chrome stays separate in `studio_host.js`). |

Exact CSP hashes verified live across all 3 engines (v5.2, `/c/` zone):
- Plane-2 Worker Host (`WORKER_HOST_SCRIPT`): `sha256-TAuWiHt6LPIPKTEqOO9KdpjChPTZB+ICCw5DDMzSueE=`
- Plane-3 DOM Guest (`GUEST_SCRIPT`): `sha256-elvikq0Mt+MnjgjhJynbw7wi2/jcZFeOD/vrb6+7vBU=`

---

## 2. Three-Engine Live Execution Matrix (`exp11` Hardened v5)

| Verification Assertion | Chrome 159 (Blink) | Firefox 159 (Gecko) | WebKit 27.2 (Safari) |
|---|---:|---:|---:|
| Outer Ring-0 `window.origin` | `"null"` | `"null"` | `"null"` |
| Cold boot latency (parallel CAS fetch + 3-stage pipe + Plane-3 frame) | `153 ms` | `235 ms` | `155 ms` |
| **Audit 5A-H1:** Confined Worker `importScripts('.../shell.js?d=WORKER_EXFIL')` blocked | `NetworkError` (`0` leaks) | `NetworkError` (`0` leaks) | `NetworkError` (`0` leaks) |
| **Audit 7A-H2 & 8A-M1:** Prototype-chain freeze of `Worker`/`SharedWorker`/`BroadcastChannel`/`importScripts` (`nestedWorkerBlocked`) | **`true`** | **`true`** | **`true`** |
| **Audit 5A-H1:** `!frame` DOM Guest `<script src=".../shell.js?d=GUEST_EXFIL">` blocked | PASS (`0` leaks) | PASS (`0` leaks) | PASS (`0` leaks) |
| Confined Worker `fetch()` / `new WebSocket()` blocked | `TypeError` / `onerror` | `TypeError` / `NS_ERROR_CONTENT_BLOCKED` | `TypeError` / `SecurityError` |
| `!frame` `fetch()` / all 7 WebRTC constructors frozen / nested `about:blank` / `location.replace()` | `TypeError` / `true` / `SecurityError` / `0` leaks | `TypeError` / `true` / `SecurityError` / `0` leaks | `TypeError` / `true` / `SecurityError` / `0` leaks |
| **Audit 6A-H1, 7A, & 8A-H2/H3/M2/M3:** Per-stage & per-island Workers, `<html>` lock, `uiTreeJson <= 262 KiB`, `Pause -> Resume -> Click` recovery, `WORKER_ERR_CODES` allowlist, 3-stage pipe (`~@market-bot/blog/prices-today \| csv-sum \| lunch-counter-card`) | **`Market Total: 1890 \| Clicks: 3`** | **`Market Total: 1890 \| Clicks: 3`** | **`Market Total: 1890 \| Clicks: 3`** |
| Rapid double-click mutex (2 back-to-back clicks without awaiting -> exact `n=2`) + `eventQueue <= 64` | PASS | PASS | PASS |
| `#!html` placed in an `island` slot rejected (`E_NATIVE_MISMATCH`) | PASS | PASS | PASS |
| Real dual-fuel OOM bomb `(gfx/fb 4096 4096)` inside Worker caught instantaneously | **`E_FUEL_ALLOC`** | **`E_FUEL_ALLOC`** | **`E_FUEL_ALLOC`** |
| Infinite `(while true 1)` caught cleanly (`E_FUEL_STEPS`) + 3-fault Circuit Breaker (`E_CIRCUIT_OPEN`) | PASS | PASS | PASS |
| Per-island isolation: Pipe Island #2 clicks `2→3` unharmed after 3 faults on Island #1 | PASS (`n=3`) | PASS (`n=3`) | PASS (`n=3`) |
| `r0-diag` class spoofing stripped (`class="u-card"` only) + `<script>`/`javascript:` XSS stripped | PASS | PASS | PASS |
| Tampered CAS (`E_SHA_MISMATCH`) & 5 MiB stream bomb (`E_CAS_TOO_LARGE`) | PASS | PASS | PASS |
| Closed ShadowRoot control bar (`shadowRoot === null`) + `Kill` button (`E_USER_KILLED`) | PASS | PASS | PASS |
| **Total server-side leak/exfil hits across entire run** | **`0`** | **`0`** | **`0`** |
