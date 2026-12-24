# Cold Audit #6A — Adversarial Browser Security & CES Sandbox Report

*Auditor: Cold Security Verifier 6A (`cc86cf97-93af-427a-b772-bb40d75761ec`)*
*Quarantine verified: did NOT read anything under `local/linux-lab/audits/`. Audited solely the 6 named targets (plus directly referenced `cesweb/src/{server,url,mime,resolver,service_proxy}.js`). Independently recomputed inlined SHA-256 CSP hashes and checked Plane-1 DOM sinks.*

---

## 1. Overall Score & Verdict

- **Overall Security Score:** **`8.0 / 10`**
- **Architecture / CSP / `cesweb` `file_cache.js` 2-line patch:** **PASS** — zero sandbox escapes, zero network/query/`import()`/`blob:`/CSS/WebRTC/self-nav exfil channels, zero `postMessage` spoofing into Plane 1, zero Safe UI Tree XSS, zero CORS or quarantine regression.
- **Code promotion:** **0 CRITICAL · 1 HIGH · 5 MEDIUM · 5 LOW** concrete surgical fixes before promoting `r0_ref/shell.js` + `server_v2_snippet.lua` to production.

---

## 2. Findings

### HIGH
- **H1 — Cross-stage Worker realm sharing inside multi-stage pipes (`r0_ref/shell.js:595-599, 629-635`):** Upstream stages `0..N-2` and terminal stage `N-1` share `poolKey: isl.id`. Fix: key upstream pools distinctly (`isl.id + ':stage:' + sIdx`, terminal `isl.id + ':term'`) and terminate each upstream stage's Worker immediately after `eval_stage` settles.

### MEDIUM
- **M1 (`r0_ref/shell.js:147-159, 385-414, 534-540, 725-732`):** `Kill` race during `bootWorkerHost()` + helper iframe not removed + post-kill queueing. Fix: track & remove helper iframe on `Kill`, abort `fetchCas` via shared `AbortController`, re-check `if (killed)` before/after `bootWorkerHost()`, and short-circuit `if (killedAll)` in `WORKER_HOST_SCRIPT`.
- **M2 (`r0_ref/shell.js:326-340, 727`):** CAS 24 MiB RAM budget TOCTOU across parallel fetches + unhandled mid-stream `AbortError` inside `readResponseCapped`. Fix: `try { ... } finally { clearTimeout(timer); }` returning `E_CAS_TIMEOUT`/`E_CAS_NET` + synchronous `reservedCasBytes` tracking (and bounded fetch concurrency).
- **M3 (`r0_ref/shell.js:517-522, 555`; `server_v2_snippet.lua:152, 192`):** Author CSS in `static_html` can hide control bar via unset `opacity`/`visibility`/`transform`/`clip-path` or `body { transform }`. Fix: pin all visibility/box/transform/clip/filter/inset properties with `'important'`, add `:host { all: initial !important; }` in closed ShadowRoot, append to `document.documentElement`, and strip `<style>`/`<meta>`/`<base>` from untrusted `static_html`.
- **M4 (`r0_ref/shell.js:109, 113, 442, 454, 458, 633`):** Unguarded `JSON.stringify(isl.state)` outside `try/catch` (cyclic/BigInt bricks island) + unbounded `attrs.style` entries and string lengths. Fix: wrap `JSON.stringify` in `try/catch` + size-cap `stateJson`/`stdout`/`detail`/`attrs.class`/`String(node)` + charge `attrs.style` against `state.visits`.
- **M5 (`server_v2_snippet.lua:24-32, 86, 93, 99-109, 142, 179`):** Discard incoming `post.data_snapshots` and populate only from validated declared `~` refs (`#k <= 160`, UTF-8, no control/`..`); cap `init_state`; validate `cfg.mount`; reject `,` and mismatched schemes in `is_safe_csp_url`; reject `%` in `is_valid_slug`.

### LOW
- **L1:** `service_proxy.js` strips `X-DNS-Prefetch-Control` -> emit `<meta http-equiv="x-dns-prefetch-control" content="off">` in outer `<head>` of `render_post_html`.
- **L2:** Non-200/304 error paths (`404`/`429`/`503`/`416`) on `/p/cas/<64-hex>` omit ACAO -> add ACAO to `sendStaticError` if exact HTTP status diagnostics desired.
- **L3:** Set `p.loadedSha` only after Worker confirms engine load (or reset on error).
- **L4:** Add `bootWorkerHost` timeout, abortable `doneP` on `Kill`, strip/gate `probe_egress` & `__KERNEL_V2__`, enforce manifest caps independently in `shell.js`, emit SRI when deployed.
- **L5:** Align `MAX_DEPTH = 8` multi-hop framing when `tail: Frame[]` lands.

---

## 3. Strongest Security Invariants Achieved
1. **Zero external HTTP URLs in Plane-2 and Plane-3 `script-src` (and zero `blob:` in Plane 3):** Independently verified SHA-256 hashes match docs (`WH_CSP_HASH` & `GUEST_CSP_HASH`); cleanly kills CSP3 `?query` script-URL exfil (`importScripts`, `<script src>`, `import()`).
2. **Zero Plane-1 untrusted code / DOM sinks:** Zero `eval`, `new Function`, `innerHTML`, or `window.addEventListener('message')` in Plane 1.
3. **Hermetic Plane-3 egress lockdown + fail-closed freeze of all 7 WebRTC globals.**
4. **Hardened Plane-2 Worker response validation (`d.id === p.active.msg.id`, field allowlist, bound `postMessage`) + streaming 4 MiB cap + raw SHA-256 verification.**
5. **Safe UI Tree + quarantine-preserving 2-line `cesweb` `file_cache.js` patch verified clean against `url.js`, `mime.js`, `resolver.js`, and `server.js`.**
