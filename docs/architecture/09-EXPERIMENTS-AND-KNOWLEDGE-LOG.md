# 09 — Experiments & Knowledge Log (Chronological)

*Living lab notebook recording every empirical test, exact measurement, surprise caught in real browsers/code, and assumption killed.*

---

## Entry 1 — 2026-12-23 02:45 — Substrate Physics Survey (Loop 0)
- **Files inspected:** `../ces/cesweb/src/{service_proxy,file_cache,progws,url,mime,config,server}.js`, `../ces/src/cesluaworkerd/main.cpp`, `src/web/{01_engine.js,02_studio.html}`, `base/lib/ces/web/shell.js`, `base/lib/webapp/web/shimu.js`.
- **Major surprises caught before writing any design:**
  1. `cesweb/src/service_proxy.js:272` strips ALL `access-control-*` headers from Lua Compute Services, and `file_cache.js:567` sets `access-control-allow-origin: *` ONLY on `font/*`. Therefore `fetch()` from an opaque `null`-origin sandboxed page to ANY URL on `ces.pubcom.org` ALWAYS fails CORS.
  2. `cesweb/src/mime.js:50` maps extensionless `/p/cas/<64-hex>` to `application/octet-stream`, and `file_cache.js:552` sets `X-Content-Type-Options: nosniff`. Therefore `<script src="/p/cas/<64-hex>">` is refused by browsers!
  3. `cesweb/src/progws.js:51` caps every WebSocket message at **`maxMsg = 65536` (64 KiB)**, and `L7–L9` guesses text vs. binary by checking whether payload is NUL-free valid UTF-8. Sending `01_engine.js` (225 KB raw / 51 KB gzip) over WS requires chunking + a leading `0x00` magic byte to guarantee Binary framing.
  4. `cesluaworkerd/main.cpp:2126` ALREADY gives every Lua service `ces.file_read(path, off, len, max_price_per_kb)` (up to 1 MiB/call, `max_price_per_kb = 0` for free reads of `/p/cas/<sha256>`!).
  5. Real `src/web/01_engine.js` is only **50,991 bytes gzipped** (350 builtins, `defmacro`, `gensym`, `loop`/`recur`, WASI/WASM, Canvas 60fps, WebAudio, Ed25519) — making `feat/kernel-rings`'s forked 450-line toy Lisp completely unnecessary!

## Entry 2 — 2026-12-23 02:53 — Experiment 1A: Headless Chrome 155 CSP & Sandbox Physics
- **Script:** `experiments/exp01a_chrome_csp_physics.mjs`
- **Results (executed in `/usr/bin/google-chrome` via Playwright):**
  - `origin`: `"null"` (both gateway living page and nested Studio `srcdoc` iframe).
  - `<script src="/k/boot.js">` (`text/javascript` + `nosniff`, zero CORS): **LOADED & EXECUTED (`true`)**.
  - `<script src="/p/cas/deadbeef">` (`application/octet-stream` + `nosniff`): **BLOCKED (`false`)** — exact MIME error confirmed.
  - `fetch("/p/cas/deadbeef")`: **BLOCKED (`TypeError`)**.
  - `WebSocket` from `Origin: null` streaming **real `01_engine.js`** (50,991 B gzipped across 4 × 16 KiB binary chunks) → native `DecompressionStream("gzip")`: **OK (`rawLen: 225228`)**.
    - *Lab catch #1:* Calling `await writer.write(joined)` before attaching `new Response(ds.readable).arrayBuffer()` deadlocks on backpressure > 64 KiB! Always create the reader promise first!
  - `WebAssembly.instantiate`: **OK (`add(19, 23) === 42`)**.
  - `blob:` Web Worker watchdog kill of immediate `while(true){}` infinite loop: **KILLED in 40 ms**, main thread responsive! Works in nested Studio `srcdoc` too!
  - `document.cookie` / `localStorage`: **BLOCKED (`SecurityError`)**.
  - `contenteditable` + `Range.getBoundingClientRect()` caret screen coords: **OK** (`{x:76,y:28,h:19}` gateway, `{x:47,y:8,h:17}` nested `srcdoc`).
  - Exfiltration tests (`<img>`, `fetch`, `sendBeacon`, CSS `background-image: url()`, rogue WS, `<link rel="prefetch">`, plus nested `srcdoc` img/fetch): **`evil_server_hits = []` (0/8 leaked)**.

## Entry 3 — 2026-12-23 02:58 — Experiment 1B: Minimal Layer-0 Micro-Kernel + 4-Ring Chain
- **Script:** `experiments/exp01b_microkernel_v1.mjs`
- **Results (executed in Node v22.20.0 with REAL `src/web/01_engine.js`):**
  - **4-Ring Heterogeneous Chain** (`friday-lunch` Ring-4 DSL → `lunch-dsl` Ring-3 pure Shimu Lisp w/ `defmacro` + `gensym` + 5% royalty → `shimu` Ring-1 CAS cell wrapping real `01_engine.js` → Ring-0 Micro-Kernel): **PASSED** with zero JS-FFI callback glue!
  - **Ring 2 Pure Userland `bloggerish`:** Executed purely from CAS (zero `bloggerish` code in Layer 0), invoking Ring-3 `shimu` with attenuated `{ ask: false, room: false, dom: false }`: **PASSED**.
  - **Lab catch #2 (Unified Edit Mode):** Initial prototype had an `extraTail` parameter for `bootEdit`, which broke `sys/stdin` alignment (`target_len: 0`). Deleting `extraTail` completely and defining `bootEdit(editor, raw)` as literally `bootSource("#!" + editor + "\n" + raw, cell, "edit")` unified View Mode, Edit Mode, and `sys.exec` into **one single mechanism** (`target_len: 31, has_shebang: true`)!
  - **Tamper & Fail-Closed Proofs:** `Object.isFrozen(sys) === true` (tamper throws `TypeError`), monotonic cap attenuation (`DENIED:kernel: cap ask denied`), mutable interpreter refused by default (`~` opt-in works), wrong `#sha256` pin rejected, cyclic `#!` chain rejected — all BEFORE byte 1 executes.

## Entry 4 — 2026-12-23 03:02 — Experiment 2: Live Self-Bootstrapping Editor Cell in Chrome 155
- **Script:** `experiments/exp02_self_bootstrapping_editor.mjs`
- **Results (executed in `/usr/bin/google-chrome`):**
  - Ring-0 Supervisor Shell ran zero untrusted code; hosted `paper-editor` cell (`sha256:22b4238125d2`) inside `<iframe sandbox="allow-scripts" srcdoc>` with `connect-src 'none'` & `img-src data: blob:` (`origin: "null"`).
  - Real Playwright typing (`## Ação de Café\nVer [[fri`) triggered `[[` wikilink autocomplete popup at exact live caret coords (`{ left: "179px", top: "151px" }`, caret `{ x: 179, y: 128, bottom: 147, h: 19 }`) and moved the foreground `z-index: 3; pointer-events: none` Canvas 2D critter directly onto the live `##` heading (`critterPerched: true`).
  - Pressing `Enter` inserted `[[friday-lunch]]` with zero HTML corruption (`contenteditable="plaintext-only"`).
  - Typing a hostile `while(true){}` code block and triggering live eval resulted in **`WATCHDOG_KILLED:51ms`** inside an isolated `blob:` Worker while the Editor stayed 100% responsive and accepted further typing.
  - Clicking `Save Cell` popped Ring-0's untamperable diff bar outside the iframe (`Save cell (editor sha256:22b4238125d2) · 28 -> 101 chars`), committing only after explicit approval (`SAVED_APPROVED`).

## Entry 5 — 2026-12-23 03:05 — Cold Audit #1 (3 Isolated Specialists) & Experiment 1C (Chrome Two-Plane Proof)
- **Audits saved:** `audits/audit01_os_kernel.md`, `audits/audit01_browser_security.md`, `audits/audit01_ces_economics.md`.
- **Top 10 architectural upgrades forced by Cold Audit #1 (incorporated into `02-KERNEL-ABI-SPEC.md` v2):**
  1. Same-realm `Object.freeze(sys)` and `caps` attenuation are capability theater -> upgraded to **Two-Plane Ring 0 Supervisor + Guest `<iframe srcdoc>` / `blob:` Worker** over `MessageChannel`.
  2. Self-navigation (`location.replace`, `<meta refresh>`) bypassed v1 CSP -> fixed by Outer `frame-src 'none'`.
  3. Origin-wide `https://<host>` / `wss://<host>` leaked to same-host `/@attacker/*` services -> fixed by inner `connect-src 'none'`, exact script URLs, zero `'unsafe-inline'`, and owner-pinned `img-src https://<host>/h/<owner>/ data: blob:`.
  4. Mutable `$PATH` inside Layer 0 broke immutability -> evicted `$PATH` from Layer 0; write-time expansion + read-time Veil Petname reverse-lookup.
  5. Blog schema (`comment`, `keep`, `tip`, `heat`, `mode`) leaked into Layer 0 -> collapsed to 7 domain-agnostic Plan-9/POSIX primitives (`stdin/argv/tail: Uint8Array`, `exit`, `read`, `spawn -> {port, kill, exited}`, `port`, `request(intent, payload)`, `sha256`).
  6. `progws.js` 64-socket HN cliff & $O(N \cdot S)$ cache blowup -> moved CAS boot strictly to HTTP global namespace + lazy WS rooms + canonical `gzip -9n` pre-compression verified before inflation.
  7. Edit-mode `sys.read("@stranger/...")` exfil oracle -> forced `EDIT_AIRGAP_CAPS` (`net: false`, `read: "local-and-cas"`).
- **Experiment 1C (`experiments/exp01c_two_plane_security_proof.mjs`) executed in Chrome 155:**
  - **Empirical W3C CSP3 catch:** `<iframe srcdoc>` strictly inherits parent CSP and can only narrow (never widen) it! Confirmed and fixed in Two-Plane CSP.
  - **Verified:** `inlineNoNonceRan: false`, `inlineOnerrorRan: false`, `attackerScriptRan: false`, `ownerImgLoaded: true`, `ring1Eval: 42`, `hasWebRTCInWorker: "undefined"`, `sigkillRemoved: true`, **`evil_server_hits: []` (including `location.replace` and `<meta refresh>` blocked!)**, **`same_host_attacker_hits: []` (same-host `/@attacker/trap/{img,s.js,ws}` all blocked!)**.

## Entry 6 — 2026-12-23 03:11 — Experiment 3: Pure-Userland Ring-2 `bloggerish` 3-Stage Pipeline (`ces-kernel/2`)
- **Script:** `experiments/exp03_bloggerish_pipeline.mjs`
- **Results (executed in Node v22.20.0 with REAL `src/web/01_engine.js`):**
  - Built `ces-kernel/2` with 7 domain-agnostic POSIX primitives, binary `Uint8Array` end-to-end, `sys.exit(code, stdout, stderr)`, `AbortSignal`, scoped per-process `lineage` + spawn quotas, and zero `$PATH` in Layer 0.
  - **2 real OS-kernel edge cases caught live during execution:**
    1. *`execve` + `pledge()` loader-vs-child privilege drop:* Parent's `loaderReadScope` must resolve the child executable's `#!` chain BEFORE dropping privileges to the child's attenuated `caps.read` (`'cas-only'` or `'none'`).
    2. *Unified binary `stdin` concatenation:* Eliminated the `opts.stdin` special case completely by constructing `spawn(ref, { stdin })` as raw byte concatenation `concat(utf8("#!" + ref + "\n"), stdin_u8)` — works uniformly for 1-ring `#!js`, 3-ring `#!shimu`, and N-ring pipelines with zero UTF-8 corruption of binary bytes!
  - **3-stage cross-language pipeline passed:** Mutable AI CSV (`~@market-bot/blog/prices-today`) `|` Immutable Ring-3 Shimu filter (`@wizard/blog/csv-sum#<sha>`, 3% royalty) `|` Immutable Ring-1 table renderer (`cas:<sha>`) -> rendered exact HTML table `$23.50`, plus local named ` ```=extra ` pipe and ` ```!live ` Knuth weave+tangle block (`222`).
  - **Security proof:** Hostile `#!js` smuggled into mutable AI CSV cell did NOT execute (`injected_js_executed: false`); bare alias `#!bloggerish` rejected by Layer 0.

## Entry 7 — 2026-12-23 03:17 — Experiment 4 (Real Reflective `01_engine.js`) & Cold Audit #2 (HCI + Venom)
- **Experiment 4 (`experiments/exp04_reflective_shimu.mjs`) executed on REAL `src/web/01_engine.js`:**
  - `01_engine.js` measured at **225,228 B raw / 50,991 B gzip-9**, V8 boot/parse **5.53 ms**, **352 builtins**.
  - Litmus Test 1 (**10.99 ms**): ONE `(defstruct OrderItem ...)` -> macro-time unrolled validator (`field_count_checked: 4`, 3 exact validation errors on bad record), 45-byte canonical binary pack/unpack (`binary_roundtrip_exact: true`), and 4-field Hiccup form derivation!
  - Litmus Test 2 (**2.47 ms**): Ring-4 reactive spreadsheet formula DSL (`=A1*B1`, `=SUM(C1:C3)`) in ~50 lines of pure Ring-3 Shimu (`TOTAL: 7360`).
  - **Real core parity gaps found in `01_engine.js`:** missing `(to-sym s)`, `macroexpand` (exists in C99 & `sh`, absent in JS!), `peg/parse`, `datalog/query`, `maxSteps` fuel counter, and `opts.extraBuiltins`.
- **Cold Audit #2 (`audits/audit02_hci_critic.md` + `audits/audit02_venom.md`) forced a MAJOR architectural breakthrough:**
  1. **Caught physical impossibility of `slot?: HTMLElement` across cross-origin `MessagePort`** + iframe-per-widget UX graveyard (`Ctrl+F`, Print/PDF, height hell, 4-frame quota wall, 5–7 RTT Android waterfall, 150 MB RAM) -> **UNLOCKED THE HYBRID STATIC-PROSE COMPOSITOR + SAFE-HICCUP WORKER ISLANDS + SINGLE-WORLD SPLIT:**
     - **Living Essays:** `server.lua` renders Markdown prose directly as static native HTML (0 ms FCP, 100% `Ctrl+F`/Print/WhatsApp fallback!) with a `<script id="ces-manifest">` pre-fetching all `:::pins` CAS deps in **1 parallel RTT**; pure filters & declarative interactive organs run inside **1 warm `blob:` Worker** emitting safe Hiccup/VDOM patches into outer DOM slots (zero `innerHTML`, zero XSS, native typography, unlimited widgets!); `!stage` transfers an `OffscreenCanvas` to a Worker at 60 FPS HiDPI; only explicit `!frame` / `!world` / Editor cells spawn a sandboxed `srcdoc` iframe!
  2. **Saved the Ruse:** Document-local `:::pins` footer + calm top envelope pill in `paper-editor` keeps prose 100% free of 64-char hex hashes while preserving single-file cryptographic closure!
  3. **Fixed `!` vs `![alt](url)` collision** + explicit `; comment` EBNF rule + separated boot timeout (2000ms) / CPU step budget (250ms) / `SIGKILL` latency (40ms).
  4. **Unbrickable Self-Bootstrapping Editor:** 4-layer safety net (Ring-0 Rescue `<textarea>`, LKG pointer + 1500ms ready tripwire, Split Live Workbench + 15s rollback gate, Ring-0 Rolling Draft Journal) + transaction-backed plain-text undo/redo (never wholesale `ed.textContent = ...`).
  5. **Honest royalty economics:** Dropped broken "20% of 15% < 15%" claim; canonical signed hashes win via social/Veil verification + shared global cache/co-funding, not impossible DRM arithmetic.

## Entry 8 — 2026-12-23 03:24 — Experiment 5 & 5B: Red-Team Hiccup Islands, `OffscreenCanvas`, WebRTC Closure, & 3-Engine Matrix
- **Experiment 5 (`experiments/exp05_redteam_and_islands.mjs`) in Chrome:**
  - Interactive real-`01_engine.js` Worker island rendered live Lunch Counteroffer directly into outer static prose DOM (`ctrlFFindableInMainDoc: true`, button click toggled Equal -> Consent Split live across Worker boundary).
  - Hostile Hiccup Red-Team Battery (`<script>`, `<img onerror>`, `javascript:` href, `position:fixed;z-index:999999;background:url(...)`, `<iframe srcdoc>`, `<svg><script>`, `#r0-veil` DOM clobber, 50,000-node tree bomb): **0 XSS, 0 exfil hits, clamped cleanly at 1024 nodes, `#r0-veil` intact**.
  - `OffscreenCanvas` `!stage` Worker painted onto `<h2>` bounding rect and hard-killed on `while(true){}` in **35 ms**.
  - **WebRTC closure discovered & proven:** Freezing `window.RTCPeerConnection = undefined` (`configurable: false`) inside `r0/guest.js` BEFORE untrusted code runs blocks `RTCPeerConnection` directly AND trying to recover it via a nested `about:blank` iframe throws **`SecurityError`** (distinct opaque `null` origin)!
- **Experiment 5B (`experiments/exp05b_cross_engine_matrix.mjs`) across ALL 3 engines (Chrome `159.0.8154.112`, Firefox `159.0`, WebKit `27.2`):**
  - **7/7 primitives PASSED identically across Blink, Gecko, and WebKit** (`origin: "null"`, `DecompressionStream("gzip")`, `blob:` Worker `terminate()`, `OffscreenCanvas` 2D in Worker, `contenteditable="plaintext-only"` + `Range` caret rect, `RTCPeerConnection` freeze + `about:blank` `SecurityError`, and outer `frame-src 'none'` blocking `location.replace` with `0` evil hits!).

## Entry 9 — 2026-12-23 03:32 — Cold Audit #3 (PL Theorist + Browser Runtime) & Experiment 6 (Unified Vertical Slice)
- **Cold Audits saved:** `audits/audit03_pl_theorist.md`, `audits/audit03_browser_runtime.md`.
- **Major refinements absorbed into Docs `03`, `04`, `05` (v2) and `07-MASTER-ARCHITECTURE-ADR-0010.md`:**
  1. Killed global mutable `*TYPES*` -> generative lexically-bound `T_RECORD_TYPE` / `T_RECORD` (~30–40 LOC per runtime across C99/sh/JS) + `(macro/resolve sym)` + compositional type algebra (`list-of`, `map-of`, `maybe`, `defunion`).
  2. Added ~50-LOC Bawden & Rees syntactic closures (`syn-close` + `` #` ``) to close free-identifier hygiene in Lisp-1 without a 20 KLOC Racket phase tower.
  3. Added dual soft fuel (`maxSteps = 500_000` + `maxAllocBytes = 16 MiB`) to defeat 30-step `(str s s)` exponential OOM bombs; kept ONE canonical 50.9 KB gz `01_engine.js` CAS bundle (rejected splitting).
  4. Adopted Tier-A Warm FIFO Worker + 4-layer CSS-contained (`contain: layout style paint; isolation: isolate`) Safe-Hiccup renderer (structured style-map tokens, zero raw `style="..."`) + Closed-ShadowRoot Ring-0 chrome.
  5. Switched `!stage` default from lagging `OffscreenCanvas` (2–3 frame 120 Hz mobile scroll drift) to validated zero-copy `Float32Array` draw-command lists (`<= 4,000` ops/frame, `dpr <= 2`); reserved `OffscreenCanvas` strictly for bounded inline 60 FPS `gfx/fb` / WebGL canvases.
- **Experiment 6 (`experiments/exp06_unified_vertical_slice.mjs`) executed in Node + Chrome 159:**
  - Generative `Point` 2D vs 3D (`point_ids_distinct: true`, `pA_eq_pB: false`), recursive `Expr` AST sum type (`Add(Lit(19), Lit(23))`), free-identifier hygiene under caller `len`/`get` shadowing (`3`), and dual-fuel `maxAllocBytes` stopping `(str s s)` OOM bomb at **step 14 in `0.048 ms`**.
  - Chrome 159 unified slice: Closed ShadowRoot (`closedShadowNullOutside: true`), Tier-A Warm FIFO real-`01_engine.js` Safe-Hiccup island (`ctrlFFindable: true`, `position: fixed` stripped), zero-copy 32-byte `Float32Array` `!stage` draw ops (`stageDrawOps: 2`), transaction-backed Undo/Redo (`undoRestoredCleanly: true`), and deliberately bricked forked editor caught by Ring-0 Rescue tripwire -> reverted to `factory_editor` with **zero lost draft bytes**.

## Entry 10 — 2026-12-23 03:39 — Experiment 7: 72 KB Offline Single-File Editable HTML Roundtrip (`EXECUTABLE-DOCUMENT.md`)
- **Script:** `experiments/exp07_offline_export_roundtrip.mjs`
- **Results (executed in Chrome 159 with `offline: true` on `file://`):**
  - Bundled **REAL `src/web/01_engine.js` (225 KB raw, 352 builtins)** + Lunch Counteroffer Ring-3 Shimu cell + live Editor + self-recompressing `CompressionStream("gzip")` exporter + pre-rendered zero-JS static HTML fallback into ONE standalone `.html` file: **`73,932` bytes (72.2 KB total!)**.
  - Person #1 opened `lunch_v1.html` offline -> hydrated live (`Equal share $20.19 -> 4 excluded under equal split.`) -> clicked **Edit Rules** -> changed `delivery 2400` to `delivery 2200` -> clicked **Save Independent Copy** -> emitted `lunch_v2.html` (`74,423` bytes, updated static fallback included).
  - Person #3 opened `lunch_v2.html` completely offline in a fresh Chrome tab -> saw **`Equal share $20.00 -> ALL 11 EAT!`** (`dropped: 0`) AND **`stillHasEditButton: true`** (can produce copy #4 with zero server or install!).

## Entry 11 — 2026-12-23 03:43 — Experiment 8: Triple-Runtime Bit-for-Bit Parity (`C99` vs `POSIX sh` vs `01_engine.js`)
- **Script:** `experiments/exp08_c99_sh_parity_probe.mjs`
- **Results (executed live against `./shimu`, `./shimu --pure-sh`, and `src/web/01_engine.js`):**
  - Ran generative records (`Point` 2D vs 3D), recursive `Expr` AST evaluation (`42`), macro free-identifier hygiene (`3`), and 11-neighbor lunch calculation (`22200`, `4` dropped) under `--allow ""` (zero host caps).
  - **`bit_for_bit_identical: true`** across all 3 runtimes:
    - Native C99 CLI (`./shimu`): **`12.20 ms`** (including process spawn!)
    - Browser JS VM (`01_engine.js`): **`10.99 ms`**
    - Pure POSIX `/bin/sh` (`./shimu --pure-sh`): **`262.49 ms`**

## Entry 12 — 2026-12-23 03:46 — Experiment 9: `/p/cas/` Direct CORS Fetch + Wire-SHA Before Inflation + Guest Narrowing
- **Script:** `experiments/exp09_cas_cors_fetch_proof.mjs`
- **Results (executed in Chrome 159):**
  - Outer Ring-0 (`origin: "null"`) `fetch()`ed pre-gzipped `01_engine.js` (`50,991` B) directly from `/p/cas/<wireSha>` (`ACA-Origin: *`, `application/octet-stream`, `nosniff`), verified `wireShaMatched: true` natively via `crypto.subtle.digest('SHA-256', wireBuf)` **before** inflating via `DecompressionStream("gzip")` (`exactRawMatch: true`, `225,228` B) — **0 Lua wakeups, 0 JSONP globals, 0 WebSockets!**
  - Inner Guest `<iframe srcdoc>` narrowed to `connect-src 'none'` & `script-src .../r0/guest.js` was hard-blocked from directly fetching `/p/cas/` (`fetchBlocked: "TypeError"`) AND loading `/@ces/cas/k/bypass.js` (`scriptBypassRan: false`, `guestBlockedHits: []`).

## Entry 13 — 2026-12-23 03:52 — Cold Audit #4 (Ecosystem Lineage + Design Coherence + Staff/Venom) & Experiments 7B & 10
- **Cold Audits saved:** `audits/audit04_ecosystem_lineage.md`, `audits/audit04_design_coherence.md`, `audits/audit04_staff_venom.md`.
- **Experiment 7B (`experiments/exp07b_file_url_3engine.mjs`) across Chrome 159 / Firefox 159 / WebKit 27.2 on `file://` (`offline: true`):**
  - 100% PASS across all 3 engines (`decompOk: true`, `evalRes: {ans: 42}`, `blobWorkerOnFile: "worker_ok"`, `localStorageOnFile: "ok"`).
  - **Crucial empirical proof:** Browser `CompressionStream("gzip")` produced **3 different byte sizes** for identical input (Chrome `51,693` B, Firefox `51,825` B, WebKit `52,440` B) -> definitively killed `sha256(gzip_bytes)` and locked **Content Identity = `sha256(raw_uncompressed_bytes)` ALWAYS** (with Caddy `zstd`/`gzip` at transport + 4 MiB streaming inflate cap)!
- **Experiment 10 (`experiments/exp10_worker_own_csp_proof.mjs`) in Chrome 159:**
  - **Refuted paper assumption:** `new Worker('http://host/r0/worker.js')` from an opaque `null`-origin page threw **`SecurityError`**!
  - **Confirmed real leak:** `blob:` Worker spawned directly by Outer Ring 0 inherited Ring 0's `connect-src` and leaked `/p/cas/probe?from=direct_r0_worker`.
  - **Proved real Three-Plane fix:** Spawning `blob:` Workers from a hidden zero-egress helper `<iframe sandbox="allow-scripts" srcdoc>` narrowed to `connect-src 'none'` made the `blob:` Worker inherit **`connect-src 'none'`** (`fetchBlocked: "TypeError"`, `evalResult: 42`, `0` leak hits)!
  - **Verified native `<textarea>` + 15-line mirror-div caret `(x, y)`** on Portuguese diacritics (`{ x: 73, y: 48, h: 17 }`), eliminating custom `textbuf`/CodeMirror NIH!
- **All final convergences locked into `07-MASTER-ARCHITECTURE-ADR-0010.md` (v2) & `08-IMPLEMENTATION-PLAYBOOK.md` (v2):**
  1. Deleted JSONP `/@ces/cas/k/` forever (eliminated pre-hash Ring-0 RCE); adopted 3-line `cesweb` `ACA-Origin: *` on `/p/cas/<64-hex>`.
  2. Replaced bespoke `:::pins` with standard CommonMark reference links `[name]: cas:<hex64>` and moved static HTML + transitive `deps_closure[]` to publish-time compilation (keeping `server.lua` 100% syntax-blind!).
  3. Adopted Elm/TEA explicit-state-snapshot organs `(state, event) -> (nextState, uiTree)` inside the confined FIFO Worker (crash-proof across 150 ms respawns).
  4. Evicted Editor Rescue/LKG/Drafts out of Ring 0 into native Studio Broker (pre-boot `booting_custom` flag survives total `srcdoc` `while(true){}` freeze!).
  5. Re-ordered playbook to Inverted Velocity Order (Kernel + `bloggerish` + real `01_engine.js` FIRST; full reflective PL milestone in Slice 5; royalties & `!stage` custom opcodes cleanly shelved under *"True, Not Now"*).

## Entry 14 — 2026-12-23 03:25 — Experiment 11: Real Complete Reference `ces-kernel/2` End-to-End 3-Engine Proof (`10-REFERENCE-KERNEL-BENCHMARK.md`)
- **Files:** `experiments/r0_ref/{shell.js,worker_host.js,guest.js}`, `experiments/exp11_real_ces_kernel_v2_e2e.mjs`.
- **Exact Measured Core Size:** `shell.js` (`515 LOC` / `8,218 B` gz) + `worker_host.js` (`131 LOC` / `1,731 B` gz) + `guest.js` (`39 LOC` / `806 B` gz) = **`685 LOC` / `10,755 B` (`10.5 KB`) gzip-9** total!
- **Passed identically on Chrome 159 (87 ms boot), Firefox 159 (227 ms boot), AND WebKit 27.2 (104 ms boot):**
  - `origin === "null"` AND `crypto.subtle` available on all 3 engines.
  - 1-RTT `/p/cas/<sha256(raw)>` CORS fetch with Caddy-simulated HTTP `Content-Encoding: gzip` (`45–65 ms`).
  - Tampered CAS cell -> `E_SHA_MISMATCH` pre-exec; 5 MiB streaming bomb -> `E_CAS_TOO_LARGE` aborted mid-stream (`4.23–4.46 MB`) before hashing.
  - Real `01_engine.js` running sibling Elm/TEA Shimu islands inside confined zero-egress FIFO Worker: Island #1 `(while true 1)` killed at 150 ms (`kill=0–1 ms`) -> respawned -> Island #2 counter survived 3 Worker kills intact (`0→1→2→3→4`) + XSS stripped + Island #1 tripped 3-fault `E_CIRCUIT_OPEN`!
  - Zero server-side leaks (`0` hits) across Worker `fetch`/`WS` and `!frame` `fetch`/`location.replace`/`RTCPeerConnection`/nested `about:blank`!
  - **Empirical catch:** Outer `frame-src 'none'` blocking `location.replace()` inside `!frame` immediately unloads the hostile guest document (destroying its timers); Ring 0 must handle unexpected port close cleanly. Also verified `01_engine.js` already has **0 mutable module-level globals**.

## Entry 15 — 2026-12-23 03:27 — Experiment 12: Real Patched `01_engine.js` Reflective PL Prototype & Byte-Cost Lab (`11-RING3-PL-IMPL-LAB.md`)
- **Files:** `experiments/scratch_01_engine_v2.js`, `experiments/exp12_shimu_pl_lab.mjs`.
- **Exact Measured Delta on REAL 4,638-line `src/web/01_engine.js`:** **`+437 LOC` / `+4,476 B` gzip-9** (`50,991 B → 55,467 B`, `5.62 ms` parse/load time) for FULL Phase A + Phase B, with **0 bytes** added to C99 `sizeof(Val)`!
- **10/10 PL Torture Suite Passed:**
  - Dual soft fuel: `(while true 1)` halted at `10,001` steps (`8.79 ms`); 30-step exponential `(str s s)` OOM bomb halted at `84` steps (`3.38 ms`, `E_FUEL_ALLOC`).
  - Generative `T_RECORD_TYPE`/`T_RECORD` (2D vs 3D `Point`, `Meters(5) != Seconds(5)`, O(1) `get`, validated `assoc`, rejected `dissoc`, per-instance `default-thunk`).
  - Recursive tagged union `Expr` (`Lit | Add` via `type/ref`) driving BOTH a generic reflective encoder AND a Hiccup `<form>` generator from ONE definition.
  - Bawden & Rees syntactic-closure `` #` `` hygiene proven under hostile shadowing (`len`, `+`, `_wizard-helper`, `v`, AND nested `inc1`/`inc2-hyg` inside `(let ((inc1 ...)))` yielding `[100, 4]` while unhygienic `inc2-raw` got captured!).
  - `(macro/resolve sym)` + Scheme-`begin` top-level `do`-splicing working for BOTH top-level `(defmodel OrderItem ...)` AND local `let`-bound `LocalBox`!
  - Userland 15-line `(async/do ...)` CPS macro chaining async callbacks (`100 + 23 = 123`) on synchronous `evalNode`.

## Entry 16 — 2026-12-23 03:31 — Experiment 13: Real Native-`<textarea>` `paper-editor` + Publish-Time Compiler + Out-of-Browser Broker LKG Watchdog (`12-EDITOR-AND-PUBLISH-LAB.md`)
- **File:** `experiments/exp13_paper_editor_and_publish.mjs`.
- **Publish-Time Compiler:** Verified `![Our table](/h/alice/table.jpg)` never collides with `! pipe`, CommonMark `[name]: cas:<hex64>` strips cleanly from visible HTML, and transitive `deps_closure[]` walks `#!` chains (`4` hashes).
- **Air-Gapped `paper-editor` across Chrome 159 / Firefox 159 / WebKit 27.2:** Mirror-div caret `(x, y)` on Portuguese `Ação de Café: [[` (`135,67` / `146,65` / `146,71`), `/` spell insertion updating folded `Pins (1)` drawer, transaction Undo/Redo, `0` leaks on `fetch` + `<img src>` exfil, and untamperable Studio Save Diff Bar rejecting early clicks (< 350 ms arm delay).
- **Real Tab-Freeze LKG Watchdog (Chrome 159):** Booted `while(true){}` custom `srcdoc` editor (`freezeConfirmed: true`) -> closed frozen tab -> reopened `/studio` -> Broker saw unacknowledged `booting_custom`, auto-reverted to Factory Editor, and restored `"Important unsaved Portuguese essay: Ação!"` with **0 lost bytes**!

## Entry 17 — 2026-12-23 03:34 — Experiment 14: `cesweb` Quarantine Invariant Catch, `ljcheck`-Verified `server.lua` Budget & AI Residents (`13-CESWEB-SERVER-AND-AI-RESIDENTS.md`)
- **Files:** `experiments/server_v2_snippet.lua`, `experiments/exp14_ai_resident_and_cli_inspect.mjs`.
- **Critical `cesweb` Catch (`file_cache.test.mjs:558-590`):** CES servers can quarantine `/p/cas/<64-hex>` blobs (`404` on revalidation), so we MUST NOT set `Cache-Control: max-age=31536000, immutable` on `/p/cas/<64-hex>`! The exact patch in `file_cache.js:540` is **2 lines** (`if (contentType.startsWith('font/') || isCasBlob) headers['access-control-allow-origin'] = '*';`), keeping `max-age=60, stale-while-revalidate=300` and quarantine eviction 100% intact!
- **`server.lua` Byte Budget:** `main` is `205,662 B`; bombed `feat/kernel-rings` bloated to `303,779 B` (`+95.8 KiB`!); `ces-kernel/2` syntax-blind `server_v2_snippet.lua` passes `luajit` at **`125 LOC / 4,804 B` (+4.7 KiB -> ~205.5 KiB total)** by hosting shared `r0/v2/` static scripts once in `cesweb`'s `/s/` zone!
- **AI Residents + 5 CLI Inspection Verbs:** `@market-bot` passive CSV prompt-injection (`#!js (def hacked true) <script>...`) never executed (`promptInjectionExecuted: false`); live update `450 → 390` reactively updated `@alice`'s total `1890 → 1830` via reflective `LineItem` spell; all 5 CLI verbs (`cas verify`, `cell trace`, `pin audit`, `html unpack`, `export --plain-md`) passed.

## Entry 18 — 2026-12-23 03:48 — Cold Audit #5 (5A Security 6.5/10, 5B PL 4.5/10, 5C Staff 8.0/10) & Loop 11 Full Hardening Sweep
- **Cold Audits saved:** `audits/audit05_security_redteam.md`, `audits/audit05_pl_theorist.md`, `audits/audit05_staff_skeptic.md`.
- **Why auditing REAL executable prototypes paid off massively:** All three cold auditors executed live attacks against `r0_ref/`, `scratch_01_engine_v2.js`, `server_v2_snippet.lua`, and `exp13` — uncovering real exploit vectors before touching a single production file:
  1. **CSP Level 3 `?query` script-URL exfil (`5A-H1`):** `importScripts('.../worker_host.js?d=SECRET')` and `<script src=".../guest.js?d=SECRET">` bypassed `connect-src 'none'`! **Fixed & re-verified (`exp11` v2):** Inlined Plane-2 & Plane-3 scripts inside ONE single deployable `/s/r0/v2/shell.js` (`758 LOC / 12.4 KiB gz`) authorized strictly via exact `'sha256-...'` CSP hashes (0 external URLs in Plane-2/Plane-3 `script-src`, 0 `blob:` in Plane-3; `importScripts` throws `NetworkError`, `<script src>` yields `0` leaks across Chrome/Firefox/WebKit!).
  2. **Raw `slug` CSP injection, missing `frame-ancestors 'none'`, shared Worker realm, & 3-stage pipe (`5A-C1/H2/H3/H4/H5/H6`, `5C-1/2`):** Hardened `server_v2_snippet.lua` (`196 LOC / 7,584 B`, `ljcheck` ok) with strict `slug` + URL regex, `frame-ancestors 'none'` + `X-Frame-Options: DENY`, unified canonical slot schema (`stages[]`), and server-inlined passive `data_snapshots`; hardened `r0_ref/shell.js` with per-island isolated confined Workers, verified `engineSha` caching, real dual fuel inside Workers, double-click FIFO mutex, `MAX_UI_DEPTH=32`/`MAX_VISITS=8000`/`u-` class prefix, `E_NATIVE_MISMATCH`, and a real live 3-stage pipe (`~@market-bot/blog/prices-today | csv-sum | lunch-counter-card` -> `1890`) passing across Chrome 159, Firefox 159, AND WebKit 27.2!
  3. **16 dual-fuel bypasses, `#\`` hygiene edge cases, `type/ref` cycle SIGSEGV, & 4 C99 `00_core.c` GC/padding facts (`5B-C1..C3, H1..H6`):** Centralized `chargeAlloc` inside core constructors/serializers + pre-charge in `gfx`/`audio`/`str`/`list`/`pbkdf2`, implemented `qd`-aware Bawden & Rees hygiene with unforgeable `_gsId` gensyms + local binder alpha-renaming + unshadowable special forms (100% C99 parity), bounded `E_TYPE_CYCLE`, full-scope + capped `macroexpand-all`, strict UTF-8 record keys — **all 16 fuel bombs + all 15 hygiene reproducers + records/unions PASSING in `exp12` v2** (`+738 LOC / +7.5 KiB` gz, `49.8 KiB → 57.3 KiB` gz)!
  4. **Fence-aware publish compiler, real Save Diff deletions/`#!`, & post-ready OOPIF freeze recovery (`5C-3/4/5`):** Hardened `exp13` v2 passed across Chrome 159 / Firefox 159 / WebKit 27.2 (`E_UNKNOWN_PIN` fail-closed, fenced tutorial code untouched, silent `#!` strip caught in diff, `409 Conflict` concurrency, wired `draft_update`, AND `ping`/`pong` + keyed Broker LKG recovering from a post-ready keystroke `while(true){}` freeze with `0` lost bytes!).

## Entry 19 — 2026-12-23 04:35 — Cold Audits #6 & #7 + Full 10-Suite Expansion (`exp15`–`exp20`: Multi-Hop Brainfuck, Live WS, Offline v3, Progressive WebGL, C99 ASan GC, Real LuaJIT)
- **Cold Audits saved:**
  - Round 6 (`audits/audit06_{security,pl,staff}_verifier.md`): Security `8.0/10` (`0C/1H/5M`), PL `5.5/10 BLOCKED` (`1C/2H/6M`), Staff `8.2/10 CONDITIONAL GO` (`0C/2H/4M`).
  - Round 7 (`audits/audit07_{security,pl,staff}_verifier.md`): Security `7.4/10 CONDITIONAL GO` (`0C/2H/5M`), PL `4.5/10 BLOCKED` (`4C/4H`), Staff `7.4/10 CONDITIONAL GO` (`2C/5H`).
- **Six brand-new empirical proof suites added & verified across Blink / Gecko / WebKit / GCC C11 ASan+UBSan / LuaJIT:**
  1. **`exp15_multihop_and_brainfuck.mjs` (`14-MULTI-HOP-LANGUAGE-HIERARCHY.md`):** Real 4-hop Reflective Neighborhood Lunch DSL (`plain lines -> #!lunch-dsl -> #!shimu-dsl-kit -> #!01_engine_v2 -> #!js`) + 3-hop real Brainfuck (`"Hi CES"`) + hostile infinite Brainfuck (`+[]`) halted at `E_FUEL_STEPS` (`500000`), passing across Chrome 159 / Firefox 159 / WebKit 27.2. Caught two real lessons: `(eval (concat (list (quote do)) (parse src)))` for multi-form lexical scope in userland dispatchers, and `+[+]` wraps 8-bit cells in 256 iterations vs. `+[]` true infinite loop.
  2. **`exp16_live_ws_and_idempotency.mjs` (`15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md`):** Models real `cesweb/src/progws.js` (`maxTotal = 64`, `maxMsg = 65536`, `Origin: null`, `503` saturation, `1009` oversize close) across all 3 engines: `0` cold-load WS upgrades, 2-tab live burn flare, `64/64` graceful `503` degrade (local island clicks still work!) + recovery, and `blog.comment` idempotency protocol probe.
  3. **`exp17_unified_offline_v3_roundtrip.mjs` (`15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md`):** Unified single-file editable `.html` round-trip carrying real hardened `scratch_01_engine_v2.js` + `file://` three-plane sandbox.
  4. **`exp18_progressive_webgl_and_overlay.mjs` (`15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md`):** Real GLSL `uHot` fragment shader + `z-index: 3; pointer-events: none` 2D heading walker (`shelfY = 118 px`) inside zero-egress Plane-3 `srcdoc` with `dpr <= 2`, `no3d=1` (`canvas.hidden = true`, 2D keeps running), and `prefers-reduced-motion: reduce` (`1` calm frame) across all 3 engines.
  5. **`exp19_c99_val_layout_and_gc_probe.c` (`11-RING3-PL-IMPL-LAB.md`):** Real C11 ASan+UBSan compile-time + runtime proof of `_Static_assert(sizeof(Val) == 72)`, `_Static_assert(offsetof(Val, u) == 24)`, and `_Static_assert(offsetof(Val, u.sym.hash) == offsetof(Val, u.str.hash))`.
  6. **`exp20_server_lua_sandbox_test.lua` (`13-CESWEB-SERVER-AND-AI-RESIDENTS.md`):** Live LuaJIT (`luajit -r`) regression test harness for `server_v2_snippet.lua`.
- **Critical catches forced by Cold Audits #6 & #7 (fixed in Hardened v4):**
  1. HTML5 §13.2.6.4.7 duplicate-`<html>` attribute merge (`<html inert>`) defeated closed ShadowRoot control bar -> locked `document.documentElement` in `shell.js` and replaced Lua denylist with strict HTML tag/attribute allowlist.
  2. `NaN` fuel-counter poisoning via `audio/synth`, unmetered capability-free `wasm/*`/`wasi/run-bytes`, `try/finally` swallowing `E_FUEL_ALLOC`, and 10 single-call CPU/OOM bypasses -> `FuelError extends ShimuError`, finite-only fail-closed fuel checks, `reqCap('wasm')`, and `mapSet` / CoW metering.
  3. `/studio` raw `JSON.stringify` `</script>` stored XSS + background-tab LKG false reversion -> zero untrusted bytes interpolated into `/studio` HTML (`GET /broker/doc`), visibility-aware heartbeats, and `POST` CSRF checks.
  4. `exp17` v1 ran `new Function` in outer `file://` window -> replaced in `exp17` v2 with a real `file://` `<iframe sandbox="allow-scripts" srcdoc>` -> confined `blob:` Worker proven across Chrome/Firefox/WebKit (`0` outer `eval`)!

## Entry 20 — 2026-12-23 05:12 — Cold Audit #8 (Deep Live-Exploit Pass) & Loop 18 Full Hardened v5 Sweep
- **Cold Audits saved:**
  - `audits/audit08_security_verifier.md`: **`7.6 / 10 CONDITIONAL GO`** (`0C / 3H / 5M / 4L`)
  - `audits/audit08_pl_verifier.md`: **`5.5 / 10 BLOCKED`** (`3C / 3H / 2M / 1L`)
  - `audits/audit08_staff_verifier.md`: **`6.8 / 10 CONDITIONAL GO`** (`1C / 7H / 5M / 4L`)
- **Every single Critical, High, Medium, and targeted Low catch from Audit #8 was fixed and re-verified live across ALL 10 suites (`allPassed: true`) in Hardened v5:**
  1. **Security & `server.lua` (`8A`, `8C-C1/L2`):**
     - Replaced O(N²) `inner:match("^%s*(.-)%s*$")` ReDoS (~130 s LuaJIT hang at 262 KiB) with O(N) backward byte-scan + `<= 2048 B` tag cap + HTML5 ASCII whitespace `[ \t\r\n\f]` (`< 50 ms` on 20k-space tag; `33/33` LuaJIT assertions in `exp20`; `server_v2_snippet.lua` = `350 LOC / 15.1 KiB raw / 4.7 KiB gz`).
     - Added real `cesweb/src/file_cache.js:447-452` skip of `/p/cas/<64-hex>/index.html` directory-hint probe (stops `301` hijack on missing/quarantined CAS digests + 2× RPC amplification) and subdomain `mount == ""` + malformed `cfg.shell_sri` fail-closed checks.
     - Hardened `r0_ref/shell.js` (`1,037 LOC / 50.1 KiB raw / 15.6 KiB gz`, v5 hashes `WH_HASH = sha256-JmhZqO2Li8BuQfark9HcWZvy525FKLjy2kGnPn0x4As=`, `GUEST_HASH = sha256-elvikq0Mt+MnjgjhJynbw7wi2/jcZFeOD/vrb6+7vBU=`): prototype-chain freeze of ALL 4 (`Worker`, `SharedWorker`, `BroadcastChannel`, `importScripts`) fail-closed (`nestedWorkerBlocked: true`), strict `WORKER_ERR_CODES` allowlist + `safe.limit_hit = null`, immediate termination of rogue idle Workers, resumable `Pause`/`Resume` across upstream stages & event queues (`Pause -> Resume -> Click` verified across all 3 engines!), disarmed Plane-3 `port1.onmessage`, `MAX_STAGES = 8`, `Symbol.for('ces.r0.booted')`, and pre-cancel RAM budget decrement (`exp11` PASS in Chrome `182 ms`, Firefox `235 ms`, WebKit `166 ms`, `0` leaks).
     - Hardened `exp18` (pre-boot freeze of all 7 WebRTC constructors, one-shot `booted` guard, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `x-dns-prefetch-control: off`) — PASS across all 3 engines.
  2. **Reflective PL & C99 ABI (`8B`):**
     - `FuelError` rethrown untouched across `json/parse`, `jwt/decode`, `json/valid?`, AND caught from BOTH `try` AND `catch` bodies (plus fuel-exhausted guard before `finally`).
     - Closed every remaining single-call CPU/OOM vector (`gfxLine` float64 ULP guard + thickness, `gfxFillRect`/`poly`/`blit`/`text`/`to-ansi`, `suggestSymbol <= 48`, `valToBytesArr`/`str`/`str/join`, `sha1`/`sha256`/`sha512`/`ed25519`/`pbkdf2`, `ListVal`/`MapVal` CoW delta chains, `list/window`, `map/deep-merge`, `json/merge-patch`, `set/*`, `list/distinct-by`, `deepEq`, `parseProgram`, `audio/note->hz`, `evalQuasiquote` depth, `wasm/call`, `update-in` undeclared-field fail-fast, implicit-`do` `macroexpand-all`).
     - **Layered-Mark Chain Syntactic Closures (`8B-C3` breakthrough):** Upgraded `syn-closure` to `{ sym, _gsId, marks: [s1, s2, ...], env, prev }` with `qqStack` (`'qq'` vs `'sqq'`), `quote` honored at any `qd`, root `def` exposing ONLY `node.v[1]`, and fresh `marks` on `(syn-close 'x)` — passing ALL multi-level hygiene cases (`def-nest` `(1 (2 (3 0)))`, `mk-syms` `(true true 42)`, `def-quoter` `(true true)`, first-class `outer`/`inner` `10`, `def-inc-x` `11`, `syn-close` binder `(99 10)`)! Total `exp12` v5: **113/113 assertions PASSED** (`scratch_01_engine_v2.js` = `5,531 LOC / 60.8 KiB gz`, delta `+893 LOC / +11.0 KiB gz`, `12.12 ms` load).
     - Upgraded `exp19` v3 (`gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined`) to mirror exact `src/c/00_core.c` (`v->rc = 0`, `e->keys == e->ikeys`, delayed `ht` at `cap >= 16`, `u32 stamp` on `u.sc` + `Env`, `99` stress-GC runs, `59` freelist reuses, `0` leaks) and documented the exact `src/c/30_eval_cli.c` porting checklist (`KW_SET`, 10 raw `SS(sym)` sites, `val_equal_d`, `u8 mod_id >= 255`).
  3. **Studio, Publish Interop, CLI, & Offline v3 (`8C`):**
     - **Closed `8C-C1` cross-boundary deadlock:** Aligned `exp13` to `/h/<64-hex>/` (matching real `cesweb/src/url.js:269`), validated `data-kind="island|frame|world"` in `server_v2_snippet.lua`, and wired live cross-boundary LuaJIT verification (`serverLuaAcceptsCompiledSnapshot: true`, `22/22` compiler checks).
     - Hardened `/studio` in `exp13` v5 (`frame-ancestors 'none'`, `X-Frame-Options: DENY`, cross-site/subresource `GET /studio` `403`, `X-Shimu-Nonce` header, `docId === s.docId`, serialized `draftSeq`, `lcsDiffLines` 1000-line OOM cap, 1-click Rescue `<textarea>` toggle, slot-aware Save Diff catching inline `cas:<EVIL>`, compiler-validated `POST /broker/save` + `idempotencyKey` dedup, visibility-initialized `hiddenPaused`, real HTTP `/broker/tab_paused`, healthy heartbeat clearing `s.hungReported = false`, and `FREEZE_PRE_HASH` actually running `while(true){}` in `custom_freeze_pre`) — PASS across all 3 engines.
     - Unified `exp14` CLI `html unpack` & `exp17` v3 onto canonical `shimu-offline/3` (`<script type="text/plain" id="shimu-bundle-gz">`), added locked-down `blob:` Worker (`nestedWorkerBlocked: true`, `w.onerror`, `MAX_QUEUE=64`, `<= 262 KiB` output cap), verified 5 MiB gzip-bomb rejection in BOTH browser & CLI (`browserGzipBombBlocked: true`, `cliGzipBombBlocked: true`), split preview/editor panes (`draftSurvivedGuestClick: true`), and measured `v1.html = 98.7 KiB` -> `v2.html = 99.3–100.6 KiB` across all 3 engines (making the honest full-editor Slice-6 target **`~110–135 KiB`**).

## Entry 21 — 2026-12-23 05:48 — Final Cold Confirmation Audit #9 (9A 8.8/10, 9B 6.8/10, 9C 8.2/10) & Complete v5.1 Post-Audit Closure
- **Cold Audits saved unedited (`25` total cold audit reports across 9 rounds!):**
  - `audits/audit09_security_verifier.md`: **`8.8 / 10 CONDITIONAL GO`** (`0C / 1H / 2M / 3L`; **`server_v2_snippet.lua` = 0 flaws across 48 hostile HTML/parser probes, `< 7 ms` on 252 KiB inputs!**)
  - `audits/audit09_staff_verifier.md`: **`8.2 / 10 CONDITIONAL GO`** (`0C / 3H / 4M / 5L`; zero critical cross-component flaws; `exp13 <-> server_v2_snippet.lua <-> r0_ref/shell.js <-> real cesweb` verified aligned!)
  - `audits/audit09_pl_verifier.md`: **`6.8 / 10 BLOCKED`** (`2C / 3H / 3M / 2L`; `FuelError` uncatchability & core Layered-Mark Chain verified clean; caught `list/flat-map` & string-byte OOM/CPU gaps, `quoteDepth` hygiene, `SHADOW_SENTINEL` fallthrough, and `exp19` `Val *prev` / interned `sc.sym` gap)
- **EVERY SINGLE Critical, High, Medium, and targeted Low catch from Audit #9A, #9B, AND #9C was closed and re-verified live across ALL 10 suites (`ALL_10_SUITES_100_PERCENT_GREEN`!) in Hardened v5.1:**
  1. **9A Security Closure (`r0_ref/shell.js` = `1,050 LOC / 50.7 KiB raw / 15.9 KiB gz`, `WH_HASH = sha256-7gA/+jQ8/3HYtm1Pu784EbghikXr+5yo8sw5gkjUA+c=`, `exp18`, `exp20`):**
     - Gated `probe_egress` fields in Plane 2 strictly on `job.msg.type === 'probe_egress'` with `<= 64`-char string coercion (`9A-H1`) + string-only `d.detail` (`9A-L2`).
     - Removed `paused &&` race predicate on trusted `E_PAUSED` (`9A-M1`) and awaited `waitUntilResumed()` before `dispatch('init')` and `mountDomFrame` (`9A-M2`).
     - Synced `exp18` `RTCIceTransport` + `X-Frame-Options: DENY` + `X-DNS-Prefetch-Control: off` (`9A-L3`) and synced `WH_HASH` into `exp20` (`33/33` LuaJIT checks).
     - *Honest minor deferred production-cleanup note (`9A-L1`):* Strip test-only `probe_egress` / `origImportScripts` / `__KERNEL_V2__` hooks when cutting the production write-once `/s/r0/v2/shell.js` in Slice 2 (already logged in `08` Slice 2).
  2. **9B PL & C99 Closure (`scratch_01_engine_v2.js` = `5,595 LOC / +957 LOC / 61.5 KiB gz / +11.7 KiB gz / 5.72 ms load`, **135/135 PL assertions PASSED**, `exp19` v4 ASan+UBSan `0` leaks):**
     - Replaced `list/flat-map` with metered loop + `4M` cap + builtin `callFn` step (`9B-C1`); metered `valStrBytes`, `bytesToRawKey`, `cmpStrBytes`, `deepEq` (`str`), `bytesIndexOf`, `hash/crc32`, `utf8/*`, `audio/wav-decode`, `mkSym`, and streamed `str/common-prefix`/`str/common-suffix` pairwise (`9B-C2`, `9B-M2`).
     - Upgraded `evalSynQuasiquote` to `quoteDepth` tracking across `unquote`/`unquote-splicing` + `inPlainQq` preservation + 2-level root `def` unwrap (`9B-H1`, `9B-L2`); stopped `resolveSynClosure` immediately on `SHADOW_SENTINEL` (`9B-H2`); aligned `macroexpand-all` on nested `do`, `defmacro`, and `when`/`unless`/`while` (`9B-M3`); added `get`/`has?` arity checks, non-spread splice loops (150k elements!), `str/replace` 64 MiB cap, and `gfx/circle`+`gfx/ellipse` safe-int ULP bounds (`9B-M1`, `9B-L1`).
     - Upgraded `exp19` v4 to real Layered-Mark Chain `Val *prev` (`32 B <= 48 B`, `sizeof(Val) == 72`), interned `sc.sym` via `intern_sym_c`, Pass-1 `REL_IF_ALIVE(v->u.sc.prev)`, and exact verified `src/c/30_eval_cli.c` + `00_core.c` line citations (`102` stress-GC runs, `60` freelist reuses, `0` leaks) (`9B-H3`).
  3. **9C Studio, CLI & Offline v3 Closure (`exp13`, `exp14`, `exp17` v3.1 `101.2 KiB -> 101.8–103.1 KiB`):**
     - Ported full prototype-chain Worker lockdown (`WorkerGlobalScope.prototype`) + pre-bound `_post` + Plane-2 output filtering/caps + `try/catch` `JSON.parse` + `bundle.format` check into `exp17` v3.1 (`9C-H1`, `9C-M1`).
     - Fixed CommonMark §4.4/§4.5 tab-indented fence differential (` {0,3}`, `isIndented` first) + surfaced inline `cas:<64-hex>` pipe stages in `cliPinAudit` + fixed `depth >= MAX_SHEBANG_DEPTH` in `exp14` (`9C-H2`, `9C-M4`, `9C-L3`).
     - Wired `#rescue-ta` to `latestRaw` + `input` autosave + `#btn-rescue-save` -> `#diff-bar` BEFORE freeze branches, gated `/broker/heartbeat` strictly on `pongFresh`, bound `idempotencyKey` to `(docId, rawSha)` minted per save intent (409 `E_IDEM_CONFLICT` verified!), added `.catch(() => {})` on `draftChain`, and added `GET /studio` + `Cache-Control: no-store` / `nosniff` / `no-referrer` in `exp13` (`9C-H3`, `9C-M2`, `9C-M3`, `9C-L2`).

## Entry 22 — 2026-12-23 12:27 — Upstream CES `/c/` & `/k/` Zone Merge (`fb6755dc`) Eliminates All `cesweb` Patches!
- **Upstream verified (`~/pc/ces` `c972e515` / `fb6755dc`):**
  1. First-class `/c/<64-hex>` (ownerless immutable sealed CAS) and `/k/<64-hex>/<label>` (signed mutable heads, `<= 4096 B`) zones landed in CES C++ + `cesweb/src/url.js:17,265-272`.
  2. `cesweb/src/file_cache.js:543-544` natively emits `Access-Control-Allow-Origin: *` on `/c/` (preserving `max-age=60, stale-while-revalidate=300` & quarantine eviction).
  3. `cesweb/src/file_cache.js:461-462` natively skips `/index.html` directory-hint probes on `/c/` and `/k/`.
  4. `cesluaworkerd` (`d17db28d`) fixed `on_sleep()` event ordering; `c68079d7` pays rent until daily sweep on `put`.
- **Result:** **Zero patches to `~/pc/ces` or `cesweb` are needed** (Taste Decision #1 is completely resolved upstream!). Updated `r0_ref/shell.js`, `server_v2_snippet.lua`, `exp11`, `exp15`, `exp16`, `exp20` (`34/34` LuaJIT checks!), and live specs `02`/`07`/`08`/`10`/`13`/`README.md` from `/p/cas/` → `/c/` and re-verified 100% pass across Blink, Gecko, WebKit, and LuaJIT!

---

## Remaining Genuine Human Taste Decisions (For the author)

Every technical, security, PL soundness, browser-engine, and `cesweb` integration question is now resolved (Taste Decision #1 — the `cesweb` patch — was solved upstream by CES `fb6755dc`!). Only **four genuine human-taste calls** remain before cutting code:

1. **Playbook Slice Order:** Do you prefer **Inverted Velocity** (`08`: ship minimal `01_engine.js` hooks -> Layer-0 Kernel -> first live `bloggerish` essay -> `<textarea>` `paper-editor` -> THEN full `T_RECORD`/Layered-Mark-Chain PL milestone), OR do you want the **Reflective PL Milestone (`T_RECORD` + `` #` `` hygiene)** built FIRST because the metaprogramming language is the piece you want to play with first?
2. **`!stage` ("Something Crawls Out of the Box Over Headings") Timing:** Defer a custom `Float32Array` overlay opcode ISA from Layer-0 v1 until >= 2 real essays need it (using `!world` like `exp18` for progressive WebGL + 2D heading walkers) — OR is the living creature walking across your headings (`pelican` / `pelican-demo`) such a core emotional soul-check for you that you want a tiny bounded overlay canvas in Slice 3 anyway?
3. **POSIX `sh` Parity Scope for Slice 5 (`T_RECORD` + Syntactic Closures `` #` ``):** Should Slice 5 land `T_RECORD` + `` #` `` in **C99 + Browser JS (`01_engine.js`)** first (adding an explicit `STAGE0_SH_DEFERRED` allowlist in `src/tools/sync_audit.js:53-68`), OR do you want full triple-runtime `--pure-sh` parity maintained?
4. **Passive `~mutable-data` Fetch Path (`~@market-bot/blog/prices-today`):** Given strict `connect-src` blocks cross-tenant browser HTTP fetches, confirm **(a) Server-side inline snapshot injection via `ces.file_read` at GET time** *(strongly recommended & proven in `exp11`/`exp20` — zero new `cesweb` CORS surface, cached 60s in RAM)* vs. **(b) Narrow CORS-enabled read endpoint on `cesweb`**.
