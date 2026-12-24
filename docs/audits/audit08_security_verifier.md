# Cold Adversarial Security Audit (Audit 8A) — Browser Security, CSP, LuaJIT & Gateway Verification

## Verdict: **7.6 / 10 — CONDITIONAL GO**

The core Three-Plane isolation architecture holds up well under adversarial review: **zero CRITICAL sandbox escapes or network-egress bypasses** were found in `r0_ref/shell.js`, `server_v2_snippet.lua`, or `cesweb`. However, **3 concrete HIGH** flaws (an empirically verified ~130s LuaJIT O(N²) ReDoS in `is_safe_static_html`, a Worker-to-Plane-1 circuit-breaker bypass + unbounded `limit_hit`/`code` DoS, and broken `Pause`/`Resume` recovery + cooperative-only Plane-3 pause) and **5 MEDIUM** hardening/gateway-contract flaws must be closed before production rollout.

---

## Verified Defenses (What Holds)

- **Plane-2 & Plane-3 zero-egress CSP (`shell.js:441-450, 893-907`, `server_v2_snippet.lua:257-269`):** Inlining `WORKER_HOST_SCRIPT` and `GUEST_SCRIPT` inside single-file `shell.js` and authorizing them exclusively via exact `'sha256-...'` hashes removes all HTTP URLs from Plane-2/Plane-3 `script-src` (defeating CSP3 `?query` exfil via `importScripts` and `<script src>`). `connect-src 'none'` blocks `fetch`/`XHR`/`WebSocket`/`EventSource`/`sendBeacon`/`WebTransport`, and `sandbox="allow-scripts"` isolates opaque origins. (Confirmed live SHA-256 hashes of `shell.js` match `10-REFERENCE-KERNEL-BENCHMARK.md:18-19`: `WH_HASH = sha256-a7gx8o4tyYBptrWlT9jl1qSXIE5Zit9nwYn0/USW8L8=`, `GUEST_HASH = sha256-elvikq0Mt+MnjgjhJynbw7wi2/jcZFeOD/vrb6+7vBU=`.)
- **Plane-3 WebRTC lockdown & nested `<iframe>` containment (`shell.js:177-182`):** Pre-boot freezing of all 7 WebRTC constructors on `window`, combined with inherited `sandbox="allow-scripts"` (forcing a fresh opaque origin on nested `about:blank` / `srcdoc` iframes) and inherited `script-src '<GUEST_CSP_HASH>' 'unsafe-eval'` (blocking arbitrary inline scripts inside nested `srcdoc`), blocks WebRTC egress. (The Plane-3 `<link rel="preconnect">` DNS/TCP side channel is already transparently documented in `02-KERNEL-ABI-SPEC.md:55`.)
- **Static HTML allowlist semantics & Control Bar DOM lock (`server_v2_snippet.lua:101-162`, `shell.js:569-645`):** Disallowing `<html>`/`<body>`/`<style>`/`<svg>`/rawtext/foreign tags, comments/declarations, `<` inside tags, unquoted attributes, `>` inside quoted attribute values, and HTML entities in `href`/`src` stops duplicate-`<html>` attribute merging, `<img/src=x/onerror=...>`, `<img title=">" onerror=...>`, and `&#106;avascript:`. Closed ShadowRoot + `document.documentElement` resets hold against CSS/DOM tampering from islands and static HTML.
- **CAS streaming caps & SHA-256 integrity (`shell.js:308-395`):** Synchronous `reservedCasBytes` accounting, 4-way fetch semaphore, 4 MiB per-blob / 24 MiB total RAM caps, `redirect: 'error'`, `credentials: 'omit'`, and SHA-256 verification over canonical uncompressed bytes hold.
- **Safe UI Tree renderer (`shell.js:497-555`):** Tag allowlist, `u-` class prefix, `ALLOWED_STYLE_PROPS` (no `position`/`zIndex`/`transform`), `SAFE_STYLE_VAL` (blocks quotes/backslashes/`*` + `!/url\s*\(/i`), `SAFE_HREF`, `uiTreeJson <= 262 KiB`, bounded `for..in`, and `try/catch` around `JSON.parse` hold against XSS, CSS egress, and deep-JSON crashes.
- **`cesweb` quarantine eviction & WS header stripping (`cesweb/src/resolver.js:290-296`, `file_cache.js:385`, `progws.js:24-34, 49-105`):** Ground truth confirms `resolver.js:292` already normalizes `QUARANTINED` to `code: 'FILE_NOT_FOUND'`, so `file_cache.js:385` already purges quarantined entries on revalidation. `progws.js` never forwards `Origin`, `Cookie`, or `Authorization` to Lua services and atomically reserves `(maxTotal=64, maxPerIp=16)` before async wake/dial.

---

## CRITICAL

*(None.)*

---

## HIGH

### H1. Catastrophic O(N²) ReDoS in `M.is_safe_static_html` hangs single-threaded LuaJIT for ~130s
- **Location:** `lab/server_v2_snippet.lua:117` and `:122`
- **Mechanism / Reproducer:** Both `inner:match("^%s*(.-)%s*$")` (`:117`) and `trimmed:sub(1, -2):match("^(.-)%s*$")` (`:122`) combine a non-greedy `(.-)` capture with a greedy trailing `%s*$`. On a single `<...>` token of the form `"<a" .. string.rep(" ", N) .. "b>"` (within the allowed 262,144-byte limit), Lua's C pattern engine (`lstrlib.c`) backtracks O(N²) times inside a single uninterruptible C call.
  - Empirically measured in real LuaJIT (`ljcheck -r`):
    - `N = 5,000` -> `48.65 ms`
    - `N = 10,000` -> `187.05 ms` (3.85×)
    - `N = 20,000` -> `755.85 ms` (4.04×)
  - Extrapolated at `N = 262,140` (`13.1×` of 20k): **~130 seconds** of 100% CPU hang inside `server.lua`, exceeding `cesweb`'s `max_response_seconds = 60` (`504`) and wedging the single-threaded compute service.
- **Surgical Fix:**
  1. Reject leading whitespace after `<` (matches HTML5, where `< p>` is not a tag) and cap individual tag length (e.g., `if gt - lt > 2048 then return false end`).
  2. Replace both `(.-)%s*$` patterns with an O(N) backward byte-scan trim, and restrict tag whitespace to HTML5 ASCII whitespace (`[ \t\r\n\f]`, excluding `\x0b` vertical tab which Lua `%s` matches but HTML5 does not).

### H2. Unvalidated Worker error pass-through (`d.code`, `d.limit_hit`) allows 3-fault circuit-breaker bypass and Plane-1 main-thread DoS/OOM
- **Location:** `lab/r0_ref/shell.js:127` and `:833`
- **Mechanism / Reproducer:** In `WORKER_HOST_SCRIPT` (`shell.js:127`), when an untrusted `#!js` Worker replies with `ok: false`:
  ```js
  }else{safe.code=String(d.code||'E_RUNTIME');safe.detail=String(d.detail||'').slice(0,512);safe.limit_hit=d.limit_hit||null;}
  ```
  1. **Circuit-breaker bypass & supervisor code spoofing:** A malicious `#!js` engine directly invokes `self.postMessage({ id: msg.id, ok: false, code: 'E_PAUSED' })`. `WORKER_HOST_SCRIPT` forwards `code: 'E_PAUSED'` verbatim to Plane 1, where `shell.js:833` checks `if (killed || res.code === 'E_PAUSED') return;` **before** incrementing `isl.faults++` — bypassing the 3-fault circuit breaker indefinitely and silently aborting `drainEvents()`. It can also forge any Ring-0 diagnostic code (`E_USER_KILLED`, `E_SHA_MISMATCH`, `E_CIRCUIT_OPEN`).
  2. **Plane-1 main-thread DoS/OOM:** `safe.code` has no length cap, and `safe.limit_hit` has zero type or size validation. A malicious Worker can send a multi-megabyte `code` string or a massive nested `limit_hit` object graph; `WORKER_HOST_SCRIPT` forwards it across `hostPort` to Plane 1, where `renderDiagnostic()` (`shell.js:563`) runs `JSON.stringify({ ..., limit_hit: errObj.limit_hit })` and writes it to `textContent` on the main UI thread, freezing or OOMing the supervisor and Control Bar.
- **Surgical Fix:**
  - In `WORKER_HOST_SCRIPT:127`, allowlist Worker-originated `d.code` strictly to `const WORKER_ERR_CODES = new Set(['E_FUEL_ALLOC','E_FUEL_STEPS','E_STATE_TOO_LARGE','E_UI_TOO_LARGE','E_STDOUT_TOO_LARGE','E_RUNTIME']);` (mapping anything else to `'E_RUNTIME'`), and always set `safe.limit_hit = null` for Worker-originated errors (only `WORKER_HOST_SCRIPT`'s own `settleFail` sets `E_PAUSED`, `E_USER_KILLED`, `E_TIMEOUT_KILL`, and `limit_hit`).
  - In Plane 1 (`shell.js:833`), also gate `E_PAUSED` handling on `paused === true`.

### H3. `Pause`/`Resume` state-machine breakage (permanent island death, dropped `'init'`, rapid-toggle stranding) & purely cooperative Plane-3 `Pause`
- **Location:** `lab/r0_ref/shell.js:187-196`, `:601-612`, `:795-805`, `:820-835` (vs `02-KERNEL-ABI-SPEC.md:18`)
- **Mechanism / Reproducer:**
  1. **Permanent island death during upstream stage (`shell.js:795-805`):** Clicking `Pause` while an upstream `eval_stage` Worker is in flight causes `pause_all` to settle the job with `{ ok: false, code: 'E_PAUSED' }`. Line 802 hits `if (!r.ok) { isl.lastDiag = r; renderDiagnostic(slotEl, r); return; }` and exits `mountIsland()` before `isl.dispatch`/`isl.drain` are ever attached — clicking `Resume` can never recover the island.
  2. **Dropped `'init'` / click events & rapid `Pause`→`Resume` race (`shell.js:824-835`):** `evName` is `shift()`ed off `isl.eventQueue` before `await runWorkerJob(...)`. When `E_PAUSED` returns at line 833, `drainEvents()` returns without unshifting `evName` back onto `isl.eventQueue` (if interrupted during `'init'`, the island remains permanently blank on `Resume` with no buttons rendered). Worse, if the user clicks `Pause` then immediately `Resume` before the async `E_PAUSED` reply arrives, `isl.drain()` exits on `if (isl.runningEvent) return;` (`:821`), and when `E_PAUSED` arrives moments later `drainEvents()` exits without draining remaining queued events.
  3. **Cooperative-only Plane-3 `Pause` (`shell.js:187-196, 607`):** Clicking `Pause` only sends `{ type: 'pause' }` to the guest's voluntary `window.__CES_GUEST__.onPause` handler. Any hostile or non-cooperative `#!html` guest ignores `onPause` and continues burning 100% CPU/GPU (`requestAnimationFrame` / WebGL / timers) while the Control Bar displays `"Resume"` (contradicting `02-KERNEL-ABI-SPEC.md:18` and `shell.js:7`).
- **Surgical Fix:**
  - On `E_PAUSED` inside `drainEvents()`, `isl.eventQueue.unshift(evName)` and in `finally { isl.runningEvent = false; if (!paused && !killed && isl.eventQueue.length > 0) drainEvents(); }`.
  - For upstream stages in `mountIsland()`, wait on a `resumePromise` and retry the interrupted stage on `E_PAUSED` instead of aborting `mountIsland()`.
  - For Plane-3 `Pause`: either truthfully tear down & re-mount `f` (or set `f.srcdoc = ''` and re-boot on `Resume` if stateless) OR explicitly document in `02-KERNEL-ABI-SPEC.md` and Control Bar UI that `Pause` is hard-SIGSTOP for Plane-2 Workers and advisory/cooperative for Plane-3 DOM frames (with `Kill` as hard termination).

---

## MEDIUM

### M1. `WORKER_SRC` `importScripts` prototype-chain bypass & incomplete fail-closed lockdown check
- **Location:** `lab/r0_ref/shell.js:38-41`
- **Mechanism / Reproducer:**
  1. `importScripts` is a WebIDL operation defined on `WorkerGlobalScope.prototype` (`Object.getPrototypeOf(Object.getPrototypeOf(self))`), not an own property of `self`. `Object.defineProperty(self, 'importScripts', { value: undefined, ... })` only shadows `self.importScripts`; untrusted `#!js` engine code can still call `Object.getPrototypeOf(Object.getPrototypeOf(self)).importScripts.call(self, blobUrl)`. Empirically confirmed in Chrome 159: `typeof Object.getPrototypeOf(Object.getPrototypeOf(self)).importScripts === 'function'` (`{ configurable: true, writable: true }`). *(Note: Plane-2 CSP `script-src '<WH_CSP_HASH>' 'unsafe-eval' blob:` still blocks HTTP exfiltration, so this bypasses the JS-level `importScripts` lockdown for `blob:` URLs rather than enabling network egress.)*
  2. Line 41 checks **only** `if (typeof self.Worker !== 'undefined') throw ...`, silently swallowing freeze failures for `SharedWorker`, `BroadcastChannel`, and `importScripts` via `catch(_){}`. Because all per-island Workers share the Plane-2 helper iframe's opaque origin, an unfrozen `BroadcastChannel` would open a cross-island covert channel.
- **Surgical Fix:** Walk the prototype chain of `self` up to (excluding) `Object.prototype`, lock down every object that owns any key in `['Worker','SharedWorker','BroadcastChannel','importScripts']`, and assert `typeof self[k] === 'undefined'` (and prototype lookup is `undefined`) for **all four** keys fail-closed.

### M2. Idle warm Worker cross-island helper starvation, `destroyPool` promise leak, and missing `stdout` validation
- **Location:** `lab/r0_ref/shell.js:95-101`, `:109`, `:114-130`, `:803`
- **Mechanism / Reproducer:**
  1. **Cross-island helper iframe DoS from idle Worker (`shell.js:109, 130`):** `if (!p.active) return;` silently discards unsolicited messages and uncaught errors from an idle warm Worker without terminating it. A hostile island can finish `init` cleanly (`faults = 0`) and schedule `setInterval(() => self.postMessage(new Uint8Array(4 * 1024 * 1024)), 1)` (or `setTimeout(() => { while (true) {} }, 10)`), saturating the **shared** Plane-2 helper iframe's event loop and starving all other islands (or burning up to 16 CPU cores silently while idle until `Pause`/`Kill`).
  2. **Orphaned promises in `destroyPool()` (`shell.js:95-101`):** `destroyPool` clears `p.active` and deletes `p` without calling `settleFail()` on `p.active` or `p.queue`, leaving Plane-1 `pendingWorkerJobs` promises hanging indefinitely when `terminate_pool` is used.
  3. **Missing `stdout` / non-terminating oversize violation (`shell.js:114-125, 803`):** If a malicious Worker replies `{ id: msg.id, ok: true }` to `eval_stage` without `stdout`, `WORKER_HOST_SCRIPT` accepts it and `shell.js:803` assigns `pipeData = undefined`. Also, when `d.stdout`/`d.nextStateJson`/`d.uiTreeJson` fails type/size checks, `p.loadedSha` was already committed on line 114 and `p.worker` is not terminated.
- **Surgical Fix:**
  - When `!p.active` in `p.worker.onmessage` or `p.worker.onerror`, immediately `terminate()` the rogue Worker (`p.worker = null; p.loadedSha = null;`) and consider an idle TTL eviction (e.g., 10s) for warm Workers.
  - Drain `p.active` and `p.queue` via `settleFail(..., 'E_POOL_TERMINATED', ...)` inside `destroyPool()`.
  - Require `typeof d.stdout === 'string'` when `job.msg.type === 'eval_stage'`, commit `p.loadedSha` only *after* all payload checks pass, and terminate `p.worker` on protocol/size violations.

### M3. Plane-3 `MessagePort` remains armed after settlement, allowing post-boot Plane-1 main-thread flooding
- **Location:** `lab/r0_ref/shell.js:915`
- **Mechanism / Reproducer:** `mountDomFrame` sets `ch.port1.onmessage = (ev) => finish(ev.data);` and never clears `ch.port1.onmessage` after `finish()` settles (or times out) nor bounds `ev.data`. A malicious `#!html` guest holding `window.__CES_GUEST__.report` can spam multi-megabyte structured-clone payloads in a tight `setInterval`, forcing the Plane-1 main thread to deserialize every message and freezing the Control Bar (`Pause`/`Kill`).
- **Surgical Fix:** Inside `finish()`, clear `ch.port1.onmessage = null` (keeping `ch.port1` open only for outbound `pause`/`resume` messages to the guest) and sanitize/size-cap the single boot report before storing it in `frameResults[sl.id]`.

### M4. `cesweb` & `server_v2_snippet.lua` gateway/contract mismatches (CAS `301` hijack on 404/quarantine, unapplied ACAO patch, `live` slot schema & subdomain mount breakage)
- **Locations:**
  - `../ces/cesweb/src/file_cache.js:447-452` and `:542`
  - `../ces/cesweb/src/service_proxy.js:34-58`
  - `lab/server_v2_snippet.lua:66`, `:188`, `:232`, `:314`
  - `lab/r0_ref/shell.js:955`
- **Details:**
  1. **Missing/quarantined CAS `301` hijack & 2× RPC amplification (`file_cache.js:447-452`):** Because `<64-hex>` contains no `.`, every missing or quarantined `/p/cas/<64-hex>` triggers a second `resolveFile('/p/cas/<64-hex>/index.html')` RPC. Because `/p/` is public-writable, an attacker can upload `/p/cas/<64-hex>/index.html` for a quarantined or absent digest, turning `404` into `301 Location: /p/cas/<64-hex>/`. **Fix:** Skip the directory-hint probe for `/p/cas/` paths (`if (!/^\/p\/cas\/[0-9a-f]{64}$/.test(cesPath))`).
  2. **Live `cesweb/src/file_cache.js:542` ACAO patch is not yet applied:** Currently only `font/` gets `access-control-allow-origin: *` — `/p/cas/<64-hex>` and `/s/r0/v<N>/*.js` do not yet emit ACAO in live `cesweb`.
  3. **`kind: "live"` & `manifest.liveWs` contract split:** `02-KERNEL-ABI-SPEC.md:70` reserves `live` for `live_ws` rooms and `shell.js:955` accepts `sl.kind === 'live'`, yet `server_v2_snippet.lua:188` rejects `"live"` (`err:bad_slot_kind`), and `r0_ref/shell.js` never reads `manifest.liveWs` at all (zero WS room client in the reference shell).
  4. **Subdomain-mode `live_ws` rejection (`server_v2_snippet.lua:66`):** `is_safe_mount` rejects `""` (`#s < 2`), breaking `live_ws` under `cesweb`'s recommended multi-tenant wildcard subdomain mode (`url.js:126`, where `mountPrefix === ''`).
  5. **Fail-open `shell_sri` & stripped `X-DNS-Prefetch-Control`:** `server_v2_snippet.lua:314` silently omits `integrity="..."` when `cfg.shell_sri` is non-nil but malformed (should fail closed if `cfg.shell_sri ~= nil`), and `cesweb/src/service_proxy.js:34-58` strips the HTTP `X-DNS-Prefetch-Control: off` header (`server_v2_snippet.lua:232`) because it is not in `ALLOWED_HEADERS` (the `<meta>` tag in `<head>` still survives).

### M5. `exp18` WebGL/overlay prototype omits Plane-3 security controls and contradicts `r0_ref/shell.js`'s DOM layout model
- **Location:** `lab/exp18_progressive_webgl_and_overlay.mjs:130-198` vs `lab/r0_ref/shell.js:872-923`
- **Details:**
  1. `exp18` does **not** freeze any of the 7 WebRTC constructors (`RTCPeerConnection`, etc.) in `LIVING_VEIL_GUEST_JS`, omits `frame-ancestors 'none'`, `x-dns-prefetch-control`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and lacks a one-shot `booted` guard / `removeEventListener` on `window.addEventListener('message', ...)` (`exp18:130`, allowing duplicate `rAF` loops on re-init).
  2. **Architectural mismatch with `r0_ref/shell.js`:** `exp18` works because it puts `<article>` *inside* the Plane-3 `srcdoc` iframe (`exp18:167-169`) so `#fg-walker` can call `document.querySelector('h2').getBoundingClientRect()`. In `r0_ref/shell.js`, essay prose lives in Plane 1 while Plane-3 `frame`/`world` slots are cross-origin opaque `<iframe>` boxes inside `<div id="ces-slot-...">` — they **cannot** read Plane-1 heading rects or render behind/over Plane-1 prose, and `r0_ref/shell.js` has no `set_heat` telemetry bridge from Plane 1 to Plane 3.
- **Surgical Fix:** Either run `exp18` through `r0_ref/shell.js`'s `GUEST_SCRIPT` + full Plane-3 headers (including WebRTC freeze) and explicitly specify a Plane-1 -> Plane-3 shelf-geometry + `uHot` `MessagePort` protocol, or document `!world` as self-contained prose-inside-iframe with the corresponding accessibility/Ctrl+F trade-offs.

---

## LOW

1. **Unbounded `slotDef.stages` & post-`await` RAM release in `r0_ref/shell.js:331-339, 765`:** `shell.js` caps `MAX_DEPS` (`32`) and `MAX_SLOTS` (`16`) independently of the server, but never caps `slotDef.stages.length` (should slice/enforce `MAX_STAGES = 8`). In `readResponseCapped` (`:331-339`), decrement `reservedCasBytes -= myReserved; myReserved = 0;` **before** `await reader.cancel()` so a slow cancel cannot pin RAM budget for up to 10s.
2. **DOM-clobberable `__CES_R0_BOOTED__` guard (`r0_ref/shell.js:13-14`):** Protected under `server_v2_snippet.lua` (which restricts `id` to `^ces%-slot%-` and bans `name`), but if `shell.js` is mounted on any other host, `<div id="__CES_R0_BOOTED__">` silently aborts supervisor boot. **Fix:** Use `const BOOT_SYM = Symbol.for('ces.r0.booted'); if (window[BOOT_SYM] === true) return; window[BOOT_SYM] = true;`.
3. **Test harness hooks embedded in reference `shell.js` (`r0_ref/shell.js:37, 49-59, 949-975`):** `origImportScripts`, `probe_egress`, `manifest.runEgressProbe`, and `window.__KERNEL_V2__` (`clickKill`, `triggerIsland`, `getIslandState`) should be stripped or gated out of production builds of `/s/r0/v2/shell.js`.
4. **Doc & test drift (`13-CESWEB-SERVER-AND-AI-RESIDENTS.md:52`, `exp20_server_lua_sandbox_test.lua:36-37`, `exp16_live_ws_and_idempotency.mjs:469-473, 537-557`):**
   - `13-CESWEB-SERVER-AND-AI-RESIDENTS.md:52` still cites `ces.file_read(path, 0, 32768, 0)` (would silently truncate `> 32 KiB` instead of using `32769` as in `server_v2_snippet.lua:296`!) and `/h/<pubkey>/prices.csv` (rejected by `server_v2_snippet.lua:78-82`).
   - `exp20_server_lua_sandbox_test.lua:36-37` still hardcodes stale v3 CSP hashes instead of v4 `shell.js`'s actual hashes.
   - `exp16` opens 62 filler sockets from `127.0.0.1` to test `maxTotal = 64` (omitting `progws.js:50`'s `maxPerIp = 16` `429` limit), and its `sys.request` idempotency check (`handleCommentRequest`) is an in-process JS mock rather than a network/Worker boundary test.
