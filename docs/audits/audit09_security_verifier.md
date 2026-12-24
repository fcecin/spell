# Final Confirmation Audit 9A — Cold Adversarial Browser Security & Gateway Audit

*Auditor: Cold Security Verifier 9A (`e31f1928-105f-417a-bcd7-b583eb06af5e`)*
*Quarantine verified: `audits/` never accessed.*

## Verdict & Score

**Verdict: `8.8 / 10 — CONDITIONAL GO`**

- **Zero CRITICAL findings.** `server_v2_snippet.lua` passes ruthless adversarial inspection cleanly (0 bypasses across 48 hostile HTML/parser-mismatch probes, strict O(N) `< 7 ms` on 252 KiB inputs, zero CSP injection, clean `mount == ""`, fail-closed `shell_sri`, 33/33 `exp20` LuaJIT checks). Core Three-Plane isolation, prototype-chain Worker API lockdown, `WORKER_ERR_CODES` allowlist, rogue idle Worker termination, `Symbol.for('ces.r0.booted')`, `MAX_STAGES`, CAS RAM cap accounting, Plane-3 `port1.onmessage` disarming, and doc-vs-code metrics (`02`, `10`, `13`) all hold cleanly.
- **Blocking before final GO:** 1 concrete **HIGH** (Plane-2 → Plane-1 256 KiB payload-cap bypass via ungated egress-probe fields in `shell.js:155`, confirmed live in Chromium) and 2 concrete **MEDIUM** `Pause`/`Resume` state-machine races in `shell.js` (both confirmed live in Chromium). All three are ~10-line fixes (note: editing `WORKER_HOST_SCRIPT` for `H1`/`L1`/`L2` will require recomputing `WH_CSP_HASH` in `exp20` and `10-REFERENCE-KERNEL-BENCHMARK.md`).

---

## Findings

### CRITICAL
*None.*

---

### HIGH

#### H1. Plane-2 → Plane-1 256 KiB Output Cap Bypass via Ungated/Uncapped `fetchBlocked` / `wsBlocked` / `importScriptsBlocked`
- **Location:** `experiments/r0_ref/shell.js:155`
- **Mechanism:** In `WORKER_HOST_SCRIPT`'s `p.worker.onmessage` handler, `eval_stage` stdout (`line 143`), `nextStateJson` (`line 147`), and `uiTreeJson` (`line 151`) are strictly type-checked as strings and capped at `262144` chars. However, line 155 copies `probe_egress` fields onto `safe` **without checking `job.msg.type === 'probe_egress'`** and **without validating types or lengths**:
  ```js
  if(d.fetchBlocked!==undefined){safe.fetchBlocked=d.fetchBlocked;safe.fetchLeaked=!!d.fetchLeaked;safe.wsBlocked=d.wsBlocked;safe.wsLeaked=!!d.wsLeaked;safe.importScriptsBlocked=d.importScriptsBlocked;safe.importScriptsLeaked=!!d.importScriptsLeaked;safe.nestedWorkerBlocked=!!d.nestedWorkerBlocked;}
  ```
- **Reproducer (verified live in Chromium):** Any untrusted `#!js` engine running in a normal `eval_stage` or `eval_tea` Worker replaces `self.onmessage` (or calls `self.postMessage` directly) and replies with `{ id: msg.id, ok: true, nextStateJson: '{"bypass":true}', uiTreeJson: '["p","ok"]', fetchBlocked: new Uint8Array(16 * 1024 * 1024) }` (or larger TypedArrays / deep object graphs on `fetchBlocked`, `wsBlocked`, and `importScriptsBlocked`). Plane 2 accepts it with `faults: 0` and calls `hostPort.postMessage(safe)`, structured-cloning the unbounded payload directly into the Ring-0 Plane-1 main thread.
- **Impact:** Directly defeats the 256 KiB Plane-2 → Plane-1 boundary; a malicious `#!js` island can inflict multi-hundred-MiB memory amplification and main-thread deserialization stalls on Ring 0 (wedging the Control Bar or OOM-crashing the tab) while reporting `ok: true` and `0` faults.
- **Fix:** Gate line 155 on `if (job.msg.type === 'probe_egress' && d.fetchBlocked !== undefined)` and coerce each string field via `typeof d.X === 'string' ? d.X.slice(0, 64) : null`.

---

### MEDIUM

#### M1. Rapid `Pause` → `Resume` Async Race Drops Events, Increments Faults (`E_PAUSED`), Trips `E_CIRCUIT_OPEN`, and Fails `eval_stage` Mount
- **Location:** `experiments/r0_ref/shell.js:847` (`eval_stage`) and `experiments/r0_ref/shell.js:880, 916` (`eval_tea` / `rIsPaused`)
- **Mechanism:**
  - `eval_stage` checks `if (paused && r.code === 'E_PAUSED') continue;` (`line 847`).
  - `eval_tea` checks `if (rIsPaused(res)) { isl.eventQueue.unshift(evName); return; }` where `rIsPaused(res)` is `paused && res && res.code === 'E_PAUSED'` (`line 916`).
  - Because `pause_all` is posted asynchronously over `MessageChannel` to Plane 2, if a user toggles `Pause` → `Resume` before Plane 2's `{ ok: false, code: 'E_PAUSED' }` reply arrives back in Plane 1, `paused` has already flipped back to `false`.
- **Reproducer (verified live in Chromium):** Trigger a ~60 ms `eval_tea` event, then click `Pause` and `Resume` back-to-back ~10 ms later. When `{ id, ok: false, code: 'E_PAUSED', detail: 'Paused' }` returns, `rIsPaused(res)` evaluates to `false`: the event is dropped (`state.n` stays `0`), `isl.faults` increments (`1/3`), and `[ces-kernel/2] E_PAUSED (worker.tea)` renders. Repeating 3 times permanently opens `E_CIRCUIT_OPEN`. During an upstream `eval_stage`, the same toggle breaks out of the retry loop and permanently aborts island mount.
- **Fix:** Remove the `paused &&` predicate on lines 847 and 916 (`if (r && r.code === 'E_PAUSED') continue;` and `return !!(res && res.code === 'E_PAUSED');`). Because `WORKER_ERR_CODES` (`shell.js:105`) excludes `'E_PAUSED'`, untrusted Workers cannot forge it; `finally` in `drainEvents()` will automatically re-drain the unshifted event when `!paused`, and `eval_stage` will loop back to `if (paused) await waitUntilResumed()`.

#### M2. Clicking `Pause` During Initial Boot Permanently Strands Islands (`'init'` Dropped) and Leaves Newly-Mounted Plane-3 Frames Unpaused
- **Location:** `experiments/r0_ref/shell.js:919, 924` (`mountIsland` / `dispatch`) and `experiments/r0_ref/shell.js:927–974` (`mountDomFrame`)
- **Mechanism:** `mountControlBar()` mounts at the very start of boot (`line 979`), before `fetchCas` prefetch and `resolveChain`. If the user clicks `Pause` while CAS blobs are still loading:
  1. `mountIsland()` finishes `resolveChain(term.sha)` and calls `await dispatch('init')` (`line 924`). `dispatch()` (`line 919`) checks `if (killed || paused || ...) return Promise.resolve()`, **silently discarding `'init'` without pushing it to `isl.eventQueue`**. Clicking `Resume` later runs `isl.drain()` on an empty queue, permanently stranding the island on static `"Fallback"`.
  2. `mountDomFrame()` never checks `paused` or awaits `waitUntilResumed()`, and does not send `{ type: 'pause' }` on boot when `paused === true`. Plane-3 DOM guests therefore boot and run actively while the Control Bar displays `Resume` (paused).
- **Reproducer (verified live in Chromium):** Delay `/p/cas/*` responses by 150 ms, click `Pause` at 30 ms, wait for boot completion, then click `Resume`. Result: `stuckWhilePaused: "Fallback"`, `stuckAfterResume: "Fallback"` (never initializes).
- **Fix:** In `mountIsland`, `if (paused) await waitUntilResumed(); if (killed) return;` before `await dispatch('init')` (or enqueue `'init'` into `isl.eventQueue` regardless of `paused` and call `if (!paused) await drainEvents()`). In `mountDomFrame`, await `if (paused) await waitUntilResumed(); if (killed) return null;` before creating/mounting the Plane-3 iframe (or pass/dispatch initial pause state on load).

---

### LOW

#### L1. Retained `origImportScripts` Binding Reachable via `self.onmessage` in `WORKER_SRC`
- **Location:** `experiments/r0_ref/shell.js:43, 64`
- **Mechanism:** `WORKER_SRC` captures `origImportScripts = self.importScripts.bind(self)` before locking down `self.importScripts`, keeping it live inside `self.onmessage`'s `probe_egress` branch. Untrusted `engineCode` can call `self.onmessage({ data: { type: 'probe_egress', gatewayBase: blobUrl + '#' } })` to invoke `origImportScripts` on a self-created `blob:` URL.
- **Impact:** Defense-in-depth hygiene only (not exploitable for egress or escape: Plane-2 CSP `script-src '<WH_HASH>' 'unsafe-eval' blob:` blocks all HTTP/HTTPS URLs, and the Worker already has `'unsafe-eval'`). Strip `origImportScripts` and `probe_egress` from production `WORKER_SRC` (or invoke `self.importScripts` directly in probes so lockdown itself is verified).

#### L2. Unbounded `String(d.detail || '')` Coercion on Non-String Worker Errors in Plane 2
- **Location:** `experiments/r0_ref/shell.js:161`
- **Mechanism:** `safe.detail = String(d.detail || '').slice(0, 512);` stringifies arbitrary structured-cloned objects (e.g., a multi-MiB `Uint8Array` or `Array`) inside Plane 2 before truncating to 512 chars.
- **Fix:** `safe.detail = typeof d.detail === 'string' ? d.detail.slice(0, 512) : '';`.

#### L3. Plane-3 WebRTC Constructor List & HTTP Header Parity Drift in `exp18`
- **Location:** `experiments/exp18_progressive_webgl_and_overlay.mjs:132–133, 218–223`
- **Mechanism:** Line 132 comments `"Freeze all 7 WebRTC constructors pre-boot (fail-closed) matching Plane-3 GUEST_SCRIPT!"`, but freezes `RTCTrackEvent` instead of `RTCIceTransport` (unlike `r0_ref/shell.js:223`). Lines 218–223 also omit `X-Frame-Options: DENY` and `X-DNS-Prefetch-Control: off` HTTP headers (though CSP `frame-ancestors 'none'` and `<meta http-equiv="x-dns-prefetch-control" content="off">` are present).
- **Fix:** Align `exp18:133` with `shell.js:223` (`RTCIceTransport`) and add `X-Frame-Options: DENY` + `X-DNS-Prefetch-Control: off` to `exp18:218–223`.

---

## Explicitly Verified Clean Controls

1. **`experiments/server_v2_snippet.lua` (Clean — 0 flaws):**
   - `M.is_safe_static_html` (`lines 98–178`): Strictly O(N) (`<= 2048 B` tag cap, anchored non-backtracking patterns; stress-tested at 252 KiB valid HTML = `6.58 ms`, 245 KiB space-padded tags = `1.69 ms`, 245 KiB packed attrs = `6.19 ms`). Cleanly rejected 48/48 hostile HTML/XSS/parser-differential vectors (`\x0b` vertical tab in all positions, `< p>`, `</p attr>`, `<img/src=.../onerror=...>`, `<img title=">"...>`, `<!--`, `<!`, `<?`, `</article>`, `<html inert>`, `<body style=...>`, entity-encoded `javascript:`, non-64-hex `img src`, `data:`, `id="ces-manifest"`, invalid `data-kind`, `nan`/`inf`/`0`/`33` `colspan`).
   - `is_safe_data_ref` (`lines 71–75`) + `render_post_html` (`lines 310–316`): Strictly enforces `^~@[a-zA-Z0-9_%-]+/[a-zA-Z0-9_%-]+/[a-zA-Z0-9_./%-]+$`, rejects `~/h/...`, `..`, `//`, `%`, reads `32769 B` and rejects `> 32768 B` and NUL bytes with zero silent truncation.
   - `is_safe_mount` (`lines 58–64`): Cleanly allows `mount == ""` (wildcard subdomain mode) and strict `/...` mounts without trailing `/` or CSP metachars.
   - `cfg.shell_sri` (`lines 325–330`): Fails closed (`err:bad_shell_sri`) on any non-nil malformed value; strict `^sha384%-[A-Za-z0-9+/=]+$`, `<= 128 B`.
   - `response_headers` (`lines 244–290`) & `escape_script_json` (`line 292`): Zero CSP injection paths across `gateway_http`, `gateway_ws`, `r0_base`, `owner_img_prefix`, `mount`, `slug`, `wh_csp_hash`, `guest_csp_hash`; `<`/`>`/`&` escaped in `#ces-manifest`.
   - `exp20_server_lua_sandbox_test.lua`: Executed live via `ljcheck -r`, `33/33` checks passed.

2. **`experiments/r0_ref/shell.js` Controls Verified Holding:**
   - `Symbol.for('ces.r0.booted')` (`lines 14–16`): Immune to HTML DOM clobbering.
   - Prototype-chain Worker API lockdown (`lines 44–54`): Walks `self` through full prototype chain before `Object.prototype`, freezes `Worker`, `SharedWorker`, `BroadcastChannel`, `importScripts` non-configurably and throws `E_WORKER_LOCKDOWN_FAILED` fail-closed.
   - `WORKER_ERR_CODES` allowlist & `safe.limit_hit = null` (`lines 105, 159–162`): Blocks Worker error-code / `E_PAUSED` / `limit_hit` spoofing.
   - Rogue idle Worker termination (`lines 122–125, 169`): Immediately terminates idle Workers emitting unsolicited messages or errors.
   - Plane-3 `port1.onmessage = null` disarming (`line 964`), 7-API WebRTC pre-boot freeze (`lines 223–229`), parent `frame-src 'none'` navigation block, and `<head>`-scoped `#ces-manifest` (`line 408`) hold cleanly.
   - `MAX_STAGES = 8` (`lines 26, 797–800`), `document.documentElement` reset + closed ShadowRoot Control Bar (`lines 681–753`), and CAS 4 MiB / 24 MiB RAM reservation release before `await reader.cancel()` and on SHA error/mismatch (`lines 440–490`) hold cleanly.

3. **`exp18` & Spec-vs-Code Alignment (`02`, `10`, `13`):**
   - `exp18` one-shot `booted` + `ev.source === window.parent` + `removeEventListener` + inner/outer hash-pinned zero-egress CSP hold cleanly (aside from `L3`).
   - Exact live measurements match `02`, `10`, and `13` to the byte and check count: `r0_ref/shell.js` = `1,037 LOC` (`split('\n')`) / `51,322 B` raw / `16,009 B` gz-9; `WH_HASH` = `sha256-JmhZqO2Li8BuQfark9HcWZvy525FKLjy2kGnPn0x4As=`; `GUEST_HASH` = `sha256-elvikq0Mt+MnjgjhJynbw7wi2/jcZFeOD/vrb6+7vBU=`; `server_v2_snippet.lua` = `350 LOC` / `15,438 B` raw / `4,791 B` gz-9; `exp20` = `33/33` checks.
