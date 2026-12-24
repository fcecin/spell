# 07 — ADR-0010: The Linux of Shimu & CES (Converged Master Architecture v2)

- **Status:** Hardened Master Architecture v5.0 (Validated across 24 Live Empirical Experiments `exp01a`–`exp20` in Chrome 159 / Firefox 159 / WebKit 27.2 / Node 22 / GCC C11 ASan+UBSan / POSIX `sh` / LuaJIT `ljcheck -r`, Hardened v5 Executable Reference Prototypes, and 22 Cold Isolated Specialist Audits across 8 Rounds)
- **Date:** 2026-12-23
- **Supersedes:** Monolithic `apps/blog/src/web/kernel.js` prototype on `feat/kernel-rings` (`b5fcdd3`)
- **Related ADRs:** [ADR-0003](../adr/0003-websrv-webapp-and-local-app-hosting.md) (`websrv`/`webapp`/broker shell), [ADR-0009](../adr/0009-lichen-p2p-os-and-ces-separation.md) (bare-metal CES vs. Lichen separation)

---

## 0. Ten-Line Front Door (What a Living Document Actually Looks Like)

Plain prose stays plain zero-JS Markdown (`CSP: default-src 'none'`). To summon live computation, start Byte 0 with `#!` and keep cryptographic pins in standard CommonMark reference definitions (completely invisible in GitHub, Obsidian, pandoc, and `mdbrowser`):

```markdown
#!cas:7e8af39e... ; bloggerish

# Friday Neighborhood Lunch

![Our table](/h/<64-hex>/table.jpg)

! ~@market-bot/blog/prices-today | csv-sum | lunch-card

[csv-sum]:    cas:95faf37f...
[lunch-card]: cas:b4664ba0...
```

### When to Use an Incumbent Instead (Honest Boundary Signs)
- **Want zero-setup static sites with npm/React ecosystems?** Use **Astro** or **Eleventy**.
- **Want an offline single-file personal wiki today with mature plugins?** Use **TiddlyWiki**.
- **Want collaborative JS data notebooks on a hosted SaaS?** Use **Observable** or **Jupyter**.
- **Use this architecture when** you want zero-account CES permanence, zero-JS static prose by default, cryptographically closed cross-language userland pipes (`~mutable-data | immutable-code`), reflective Lisp metaprogramming, self-bootstrapping air-gapped editors, AND ~110–135 KiB offline-editable HTML portability (with true `file://` three-plane sandboxing) with zero SaaS lock-in.

---

## 1. Three Honest Physical Strata (No Fake Architecture Layers)

Per Cold Audit #4B (`layered-system-architect` Five-Axis Split Gate), there are **three** real physical/trust strata (while "Rings 1–4" remains purely a human/pedagogical vocabulary for how userland languages stack — like Linux C → `sh` → Python → Brainfuck):

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ STRATUM 3 — USERLAND CAS CELLS (`/c/<sha256>`, all share identical ABI)     │
│  • Bare-metal libs ("Ring 1"): real `01_engine.js` (49.8 KiB gz), `gl-veil` │
│  • Shells & Editors ("Ring 2"): `bloggerish`, `paper-editor`, domain editors│
│  • Reflective PL ("Ring 3"): real `shimu` (records, unions, hygienic macros)│
│  • Disposable Dialects ("Ring 4"): lunch-dsl, sheets, chess, Orca, Brainfuck│
├─────────────────────────────────────────────────────────────────────────────┤
│ STRATUM 2 — LAYER-0 BROWSER SUPERVISOR (`ces-kernel/2`, ~1,200–1,600 LOC)   │
│  • Single deployable `/s/r0/v2/shell.js` (ref core: 1050 LOC / 15.9 KiB gz);│
│    served natively via `cesweb`'s `/s/` operator static zone (`url.js:243`, │
│    `file_cache.js:515`); Studio chrome lives separately in `studio_host.js`.│
│  • Zero untrusted code EVER executes in Stratum 2's V8 realm or DOM.        │
│  • Three-Plane Isolation: Outer Shell -> Inlined `'sha256-...'` Helper      │
│    iframe (0 HTTP URLs in script-src!) -> Per-Stage / Per-Island `blob:`    │
│    Workers (prototype-chain freeze of Worker/SharedWorker/BC/importScripts) │
│    + Inlined `'sha256-...'` DOM Guest `srcdoc` for `#!html`.                │
│  • Owns: Closed-ShadowRoot (`:host { all: initial !important }`, plus       │
│    `<html>` attr/style lock) Pause/Kill/Veil bar, `/c/` HTTP fetch +        │
│    streaming 4 MiB / 24 MiB RAM caps + raw-bytes SHA-256 verification, true │
│    N-hop `#!` resolver (depth <= 8), Safe UI Tree renderer (`<= 262 KiB`),  │
│    lazy WS room bridge, Studio IPC.                                         │
│  • Zero blog parsing, zero editor rescue UI, zero hardcoded languages.      │
├─────────────────────────────────────────────────────────────────────────────┤
│ STRATUM 1 — CES SUBSTRATE + `cesweb` + SHIMU BROKER (`ADR-0003`, `ADR-0009`)│
│  • `/c/<sha256(raw)>`: native ownerless, irreversible, co-fundable `/bin`.  │
│  • `/k/<64-hex>/<label>`: native Ed25519-signed mutable head pointers.      │
│  • `/h/<64-hex>/...`: mutable personal files & syntax-blind Lua services.   │
│  • `cesweb` (ZERO PATCHES NEEDED — upstream `fb6755dc`!): 256 MiB disk      │
│    `FileCache` natively emits `ACAO: *` on `/c/`, skips `/index.html` for   │
│    `/c/` & `/k/`, evicts `QUARANTINED`, + Caddy `zstd`/`gzip` + `progws`.   │
│  • Native Shimu Broker: Ed25519 keys, PoW fuel, visibility-aware multi-tab  │
│    heartbeat LKG editor guard, GET/POST CSRF + clickjacking defense,        │
│    Rescue `<textarea>`, idempotent saves, and shared CommonMark §4.5 Diff.  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Layer-0 Kernel ABI (`ces-kernel/2`) — Locked Contracts

### 2.1 Byte-Zero Gate & Strictly Closed Addressing
- **No `#!` (`0x23 0x21`) at byte `0x00`:** Static zero-JS HTML (`CSP: default-src 'none'`). Supervisor never loads.
- **`#!` at byte `0x00`:** Parsed on raw `Uint8Array` up to `0x0A` (editor/CLI strip UTF-8 BOM):

```ebnf
shebang := "#!" target [ WS args ] [ WS ";" comment ] LF payload_bytes
target  := "js" | "html" | ("cas:" hex64)
```

- **Strictly closed executable chains:** Layer-0 `#!` accepts ONLY native silicon (`js` → Worker tier, `html` → full-viewport DOM `srcdoc` tier) or full 64-hex `cas:<hex64>`! No mutable `$PATH`, no truncated `hex_prefix`, no executable `#!~` inside Layer 0 v1!
- **Mutable data is strictly passive:** `sys.read("~@handle/blog/slug")` returns inert `Uint8Array` bytes (never executable).
- **Content Identity = `sha256(raw_uncompressed_bytes)` ALWAYS:** Empirically proven by `exp07b` (Chrome, Firefox, and WebKit `CompressionStream("gzip")` produced 3 different compressed lengths — `51,693` vs `51,825` vs `52,440` B — for identical input!). Hashing canonical raw uncompressed bytes guarantees 100% deduplication across CLI, C99, Lua, Chrome, Firefox, and Safari, while Caddy (`encode zstd gzip`) compresses transparently over HTTP/2+3 and Ring 0 enforces a **4 MiB streaming byte cap** before hashing (blocking zip-bombs).

### 2.2 Six Domain-Agnostic Capability Primitives (`MessagePort` Protocol)
Formalized as a versioned structured-clone `MessagePort` protocol (`ces-kernel/2`):
1. **Process Frame:** `stdin: Uint8Array`, `argv: string[]`, `self`, `tail: Frame[]` (each preserving `{ bytes, argv, ref, meta }`), `env: FrozenMap`, `signal: AbortSignal`.
2. **Process Exit:** `exit(code: number, stdout?: Uint8Array, stderr?: Uint8Array)`.
3. **Verified Read (`caps.read`):** `read(ref) -> Promise<{ ok, bytes: Uint8Array, sha256, immutable, meta }>` honoring explicit scoped tiers: `"none"` (no reads), `"cas-only"` (verified `/c/<64-hex>` only), `"local-and-cas"` (Studio Broker owner docs + CAS; used by `EDIT_AIRGAP_CAPS`). On public `ces.pubcom.org` v1 reader islands, declared stage-0 `~@handle/app/path` passive snapshots are resolved server-side into `#ces-manifest.data_snapshots` and handed synchronously via `(sys/stdin)`.
4. **Isolated Spawn:** `spawn(refOrBytes, { stdin?: Uint8Array, argv?, caps?, tier: "worker" | "dom" }) -> Promise<{ port: MessagePort, kill(), exited }>` — resolves `#!` under the supervisor's CAS scope, then spawns the child with monotonically attenuated `caps`. *(In Slice 2 v1, declarative `stages[]` pipelines satisfy island/frame spawning; generalized dynamic userland `sys.spawn` is added once Ring-2 shells need runtime child spawning.)*
5. **Host Event & UI Port:** `port` (`MessagePort`) — carries domain messages (live room/telemetry frames) AND Safe UI Tree patches for mounted island slots.
6. **Broker Request (Studio-Only in v1):** `request(intent: string, payload, idempotencyKey) -> Promise<Result>` — bound strictly to the local Studio Broker in Slice 4 with mandatory `idempotencyKey` (preventing duplicate saves/actions across respawns; online reader-side `sys.request` over `cesweb` is explicitly deferred to §7 until a signed online API route & auth model is designed).

*(Pure-JS `sha256` lives in Ring-1 userland; Ring 0 uses native `crypto.subtle.digest` in secure contexts with pure-JS fallback on `file://`.)*

### 2.3 Empirically Proven Three-Plane Browser Security Envelope
All invariants below are empirically verified in real browsers (`exp01c`, `exp05`, `exp05b`, `exp09`, `exp10`):

1. **Outer Ring-0 Shell (`ces.pubcom.org`, HTTP Headers):**
   ```http
   Content-Security-Policy: sandbox allow-scripts allow-downloads; default-src 'none';
     script-src https://<host>/s/r0/v2/shell.js '<WH_SHA256>' '<GUEST_SHA256>' 'unsafe-eval' blob:;
     style-src 'unsafe-inline';
     img-src https://<host>/h/<owner>/ data: blob:;
     connect-src https://<host>/c/ [wss://<host>/<mount>/live/<valid_slug>];
     worker-src blob:; frame-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
   X-Frame-Options: DENY
   X-DNS-Prefetch-Control: off
   X-Content-Type-Options: nosniff
   Referrer-Policy: no-referrer
   ```
   - **Zero JSONP** (eliminates pre-hash Ring-0 RCE!).
   - **Zero external HTTP URLs in Plane-2 or Plane-3 `script-src` (Audit #5A-H1):** Both `WORKER_HOST_SCRIPT` and `GUEST_SCRIPT` are inlined inside `/s/r0/v2/shell.js` and authorized strictly via exact `'sha256-...'` CSP hashes — completely blocking CSP Level 3 `?query` script-URL exfiltration (`importScripts('.../shell.js?d=SECRET')` -> `NetworkError`, `<script src=".../shell.js?d=SECRET">` -> `0` leaks across Chrome/Firefox/WebKit in `exp11`)!
   - **Exact `/s/r0/v<N>/shell.js` `cesweb` Route & Hotfix Contract (Audit #6C-H2, #7C-H6):** `/s/r0/v<N>/shell.js` ALREADY routes natively through `cesweb`'s operator-trusted static zone (`cesweb/src/url.js:243-259`, `kind: 'static', zone: 's', trusted: true`, served by `FileCache` at `file_cache.js:515-545` with `content-type: text/javascript; charset=utf-8`, `etag`, `cache-control: public, max-age=60, stale-while-revalidate=300`, `nosniff`, `referrer-policy: no-referrer`, and NO `pageCsp` sandbox). **Hotfix policy:** without SRI pinned, Plane-1-only security patches preserving Plane-2/3 bootstrap hashes deploy in-place (`max-age=60`); any Plane-2/3 bootstrap edit (or any edit when SRI is pinned) MUST bump `v<N>` and keep `v<N-1>` live during deprecation while blogs run `shimu -x blog upgrade`!
   - **DNS-Prefetch & XFO Notes (Audit #6A-L1, #7A-L2, #7A-L5):** Because `cesweb/src/service_proxy.js:344` sets `X-Frame-Options: SAMEORIGIN` and strips `X-DNS-Prefetch-Control`, `render_post_html` emits `<meta http-equiv="x-dns-prefetch-control" content="off">` inside outer `<head>` and both `srcdoc` `<head>` blocks while `frame-ancestors 'none'` passes verbatim (honored by modern UAs). Residual Plane-3 side-channel disclosed plainly: untrusted JS in `#!html`/`!frame` can still inject `<link rel="preconnect">` (DNS/TCP timing) even under `connect-src 'none'`.
   - **Zero `cesweb` patches required (upstream CES `fb6755dc`):** `cesweb` natively routes `/c/<64-hex>` & `/k/<64-hex>/<label>` (`url.js:17,265-272`), natively emits `Access-Control-Allow-Origin: *` on `/c/` while preserving `Cache-Control: public, max-age=60, stale-while-revalidate=300` quarantine eviction (`file_cache.js:543-544`, `resolver.js:286`), and natively skips `/index.html` directory-hint probes on `/c/` and `/k/` (`file_cache.js:461-462`)! Classic `<script src="/s/r0/v2/shell.js">` works with zero CORS needed.
   - **Canonical Manifest & Passive `~mutable-data` Resolution (`exp11`, `exp13`, `exp20`, `server_v2_snippet.lua` v5):** Every living page embeds `<head>`-scoped `#ces-manifest` carrying `{ kernel: "ces-kernel/2", gatewayBase, deps_closure[] (<= 32), data_snapshots{} (<= 4 × 32 KiB), slots[] (<= 16) }` where each slot uses canonical schema `{ id: "ces-slot-...", kind: "island"|"frame"|"world", show_source?: boolean, stages: [{ kind: "mutable_data", ref } | { kind: "cas", sha }], init_state }`. `server.lua` validates `static_html` via an O(N) strict HTML tag/attr allowlist (`M.is_safe_static_html`, tag `<= 2048 B`, `/h/<64-hex>/` images, validated `data-kind`, proven live on `compilePublishArtifact()` output via LuaJIT `exp13` + `exp20` `33/33`!), discards author-supplied `data_snapshots`, resolves strictly matched `^~@...` refs via `resolve_data_ref(ref, 32769)` rejecting `> 32768 B` & NUL bytes, and Ring 0 enforces an aggregate **24 MiB CAS RAM budget** (`reservedCasBytes` + 4-way fetch semaphore + 4 MiB streaming cap per blob).
   - Ring-0 chrome resets & locks `document.documentElement` attributes/styles (`7A-H1`) before mounting the **closed ShadowRoot** bar (`:host { all: initial !important }`, `Symbol.for('ces.r0.booted')`, zero predictable DOM ID). `Pause` performs hard-SIGSTOP (resumable Worker teardown) on Plane-2 Workers and advisory/cooperative pause on Plane-3 DOM frames (`Kill` = hard teardown of all planes).
2. **Confined Zero-Egress Worker Host (Inlined `'sha256-...'` `<iframe sandbox="allow-scripts" srcdoc>`):**
   - Narrowed to **`default-src 'none'; script-src '<WH_SHA256>' 'unsafe-eval' blob:; connect-src 'none'; worker-src blob:; frame-src 'none'; base-uri 'none'; form-action 'none'`**.
   - **Per-stage AND per-island isolated confined `blob:` Workers (Audit #6A-H1, #7A-H2, #8A-H2/M1/M2):** Upstream stages `0..N-2` run in distinct Workers (`isl.id + ':stage:' + sIdx`) terminated immediately on completion, and each terminal island (`isl.id + ':term'`) runs in its own isolated Worker walking `Object.getPrototypeOf(self)` to freeze ALL 4 (`Worker`, `SharedWorker`, `BroadcastChannel`, `importScripts`) fail-closed! `WORKER_HOST_SCRIPT` enforces strict `WORKER_ERR_CODES` allowlist + `safe.limit_hit = null`, terminates rogue idle Workers sending unsolicited messages, commits `p.loadedSha` ONLY after all payload validations pass (`uiTreeJson <= 262 KiB`), handles `Pause`/`Resume` without dropping events or bricking stages, and runs real dual fuel (`maxSteps=500k`, `maxAllocBytes=16MiB`) + `1500 ms` cold / `150 ms` warm watchdog!
3. **DOM Guest (Inlined `'sha256-...'` `<iframe sandbox="allow-scripts" srcdoc>`, for `#!html`, `!frame`, `!world`, Editors):**
   - Narrowed to **`default-src 'none'; script-src '<GUEST_SHA256>' 'unsafe-eval'; style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; worker-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'`**.
   - Freezes all 7 WebRTC constructors pre-boot (fail-closed!), `2000 ms` boot timeout, disarms inbound `ch.port1.onmessage = null` after single settlement (`8A-M3`), advisory `pause`/`resume` channel, and outer `frame-src 'none'` hard-blocks self-navigation (`0` leaks across Chrome/Firefox/WebKit in `exp11`). *(Layout honesty per `8A-M5`: inline `!frame` slots live inside Plane-1 prose boxes; full-viewport `!world` living essays like `exp18`'s WebGL + 2D foreground walker render self-contained prose inside the Plane-3 iframe so the walker can read live `<h2>` rects, trading Plane-1 `Ctrl+F` for full viewport physics.)*

---

## 3. Hybrid Static-Prose Execution & Publish-Time Snapshot (Zero `server.lua` Split-Brain!)

Cold Audits #4A and #4B caught `bloggerish` creeping back into `server.lua`. **Publish-Time Compilation eliminates it completely:**

1. **Publish-Time Artifact (Studio / CLI):** On publish, the cell is compiled once into `{ raw_bytes, static_html_snapshot, slots[], deps_closure[] }` (capping `deps_closure.length <= 32`, stripping UTF-8 BOM from canonical bytes, enforcing CommonMark §4.5 backtick-info & full validation).
2. **Syntax-Blind `server.lua` (< 256 KiB):** `server.lua` NEVER parses `bloggerish`, `[name]: cas:...` links, or `!` pipes! It simply validates & serves `static_html_snapshot` (0 ms FCP, 100% `Ctrl+F`, Print/PDF, WhatsApp readable!), embeds `<script type="application/json" id="ces-manifest">` containing the full transitive `deps_closure[]` (**true 1-RTT parallel pre-fetch!**), and serves `/live/<slug>` lazily only when requested.
3. **Two Clean Display Postures in `bloggerish`** (cut down from 6!):
   - **`! <pipeline>`** (plus optional `!live` setting `kind: "island", show_source: true`): Runs upstream filters (`0..N-2`) in ephemeral per-stage confined Workers and Elm/TEA stateful organs (`(state, event) -> (nextState, uiTree)`) in **per-island isolated confined Workers** (fresh `Shimu.createVM` per job, dual fuel `maxSteps = 500_000` + `maxAllocBytes = 16 MiB`, 1500 ms cold / 150 ms warm watchdog + crash circuit-breaker after 3 faults). Renders into `.shimu-island` (`contain: layout style paint; isolation: isolate; max-height: 80vh`) via Ring 0's 4-layer **Safe UI Tree** renderer (`uiTreeJson <= 262 KiB`, strict tag/attr allowlist, structured style tokens only, `MAX_NODES = 4_000`, `colspan/rowspan <= 32`, zero `innerHTML`).
   - **`!frame` / `!world`:** Spawns a sandboxed `srcdoc` DOM iframe (bounded inline or 100vh fullscreen) for full HTML5 / WebGL (`canvas.hidden = !gl`, `dpr <= 2`) / WebAudio organs.
4. **Structured 3-AM Error Envelope & CLI Inspection:** Every island/boot failure renders a calm inline diagnostic (`code`, `stage`, `sha8`, `limit_hit`, `span`) — never silent truncation — paired with non-UI CLI verbs: `shimu -x blog cas verify`, `cell trace`, `html unpack`, `pin audit`, and `export --plain-md`.

---

## 4. Self-Bootstrapping Editor (Pragmatic, Honest, Unbrickable)

- **Editing IS `execve`:** Opening cell `C` with Editor `E` spawns `E` in a DOM guest iframe under `EDIT_AIRGAP_CAPS` (`net: false`, `read: "local-and-cas"`, `request: ["blog.draft", "blog.save", "blog.list"]`, `img-src data: blob:`).
- **Strict Hash-Only `/studio` CSP + CSRF Gate (`exp13` v4, Audit #7C-C1/H3):** Zero untrusted bytes interpolated into `/studio` HTML (`</script>`-proof); Studio Host fetches initial doc via authenticated `GET /broker/doc`, enforces `Origin` + `Content-Type: application/json` + per-session `nonce` CSRF validation on all state-changing `/broker/*` POSTs, and shares ONE CommonMark §4.5 fence parser between Save Diff and publish compiler!
- **Native `<textarea>` + Mirror-Div Caret (`exp10`) instead of Custom CodeMirror:** Preserves rock-solid Portuguese/CJK IME, mobile Gboard swipe, screen readers, and 100% `\n` plain-text parity while providing exact caret `(x, y)` geometry for `[[` wikilink and `/` spell popups! Calm top envelope pill + folded `[name]: cas:...` drawer keeps prose free of raw hex hashes.
- **Unbrickable 2-Layer Studio Host Safety Net (Evicted From Ring 0!):**
  1. **Visibility-Aware Heartbeat Multi-Tab Broker LKG Watchdog (`exp13` v4):** The out-of-browser Studio Broker tracks keyed sessions `(bootId, nonce, editor, acked, hidden, lastHealthyAt, hungReported)` persisted atomically before serving `/studio`, while Studio Host runs `ping`/`pong` over the editor's `MessagePort`, pauses heartbeat timeouts cleanly on `visibilitychange` (`hidden: true`, zero background-tab false reversions!), unlatches `editorHung` on pong recovery, and blocks unacked `clean_close`! BOTH pre-ready AND post-ready/OOPIF `while(true){}` freezes automatically revert to **Factory Editor** on reload with 0 lost `docId`-keyed autosaved draft bytes (plus `?editor=factory` Safe Mode URL)!
  2. **Rescue `<textarea>` Toggle + Untamperable Save Diff Bar:** Studio Host chrome always provides a 1-click Rescue `<textarea>` fallback, `docId`-keyed full-`raw` autosaved drafts, `base_sha256` `409 Conflict` detection, and an untamperable LCS Save Diff bar (350 ms arm delay) highlighting Byte-0 `#!` and pin additions/removals/modifications.

---

## 5. Unified Ring-3 `shimu` Metaprogramming Roadmap

- **ONE canonical `49.8 KiB` gz (`50,991 B`) `01_engine.js` CAS bundle** (never split; **0 mutable module-level globals**).
- **Empirically Measured Hardened Phase A + Phase B Cost (`exp12` v5.1, `scratch_01_engine_v2.js`):** **`+957 LOC` / `+12,015 B` (`+11.7 KiB`) gzip-9** (`49.8 KiB → 61.5 KiB` gz, `5.72 ms` V8 cold load, **135/135 PL assertions passing**!), with **0 bytes** added to C99 `sizeof(Val)` (72 B + exact `offsetof(u.sym.hash) == offsetof(u.str.hash)` + Layered-Mark Chain `Val *prev` & interned `sc.sym` + `v->rc = 0` + `e->keys == e->ikeys` proven under GCC ASan+UBSan in `exp19` v4!)
- **Phase A (Immediate Sandbox Readiness, ~160 LOC in `01_engine.js`):** `opts.extraBuiltins`, fail-closed finite dual soft fuel (`FuelError` bypassing `try`/`catch`/`finally`/`json/parse`/`jwt/decode`, `maxSteps` + `maxAllocBytes` across core constructors, CoW delta-chains, map builders, `gfx`/`audio`/`str`/`list`/`math`/`glob`/`deepEq`/`dom`/`sha`/`ed25519`/`pbkdf2`/`parseProgram`, `suggestSymbol <= 48`, capability-gated `wasm` denied under fuel), `(macroexpand)` + strict `(to-sym)`.
- **Phase B (Full Reflective PL Milestone — JS + C99 first; POSIX `sh` scoped cleanly as Stage-0 bootstrapper with explicit `STAGE0_SH_DEFERRED` allowlist in `sync_audit.js`):**
  - Generative `T_RECORD_TYPE` / `T_RECORD` (`record/define`, `record/make`, valid UTF-8 `str` keys, `fields`, `default_thunk`, O(1) slots, validated `assoc`/`update`/`assoc-in`/`update-in`/`get-in`, bounded `defunion` + `type/ref` cycle guard `E_TYPE_CYCLE`).
  - **Layered-Mark Chain Syntactic Closures** (`` #` `` with `marks` stack + `prev` chain, `qqStack` preserving plain `` ` `` data symbols, `quote` at any `qd`, root `def` exposing ONLY `node.v[1]`, `syn-close` fresh stamp, uniform multi-level hygiene across `def-nest`, `outer`/`inner`, `def-adder`, `my-let`, implicit-`do` `def`, recursive `defn`, mutual `let`, nested `do`, forward `def`, unforgeable `_gsId` auto-gensyms honored by `valScalarKey`, unshadowable special forms matching C99), strict call-site `(macro/resolve sym [not-found])` (`SHADOW_SENTINEL`), top-level `do`-splicing (including `import`), `(fn/info f)` with `paramNames`, `(ast/span form)` on shorthands, implicit-`do`-aware `(macroexpand-all form)`, `peg/parse` in `01_engine.js`, and userland `(async/do ...)` CPS macro.

---

## 6. Offline Single-File Editable HTML (`EXECUTABLE-DOCUMENT.md`)

- **Empirically verified across Chrome 159, Firefox 159, and WebKit 27.2 (`exp17` v3 — TRUE THREE-PLANE SANDBOXING ON `file://`!):**
  - **Zero `new Function` / `eval` in the outer `file://` window:** outer `<meta>` CSP enforces exact `'sha256-...'` hash invariant across `v1.html -> v2.html`, BOTH `scratch_01_engine_v2.js` (`61.5 KiB` gz) and the reflective Lunch app run strictly inside `<iframe sandbox="allow-scripts" srcdoc>` → confined `blob:` Worker with prototype-chain lockdown (`whParentBlocked: true`, `workerHasDom: false`, `nestedWorkerBlocked: true`), streaming 4 MiB gzip-bomb defense verified live in BOTH browser & CLI (`browserGzipBombBlocked: true`, `cliGzipBombBlocked: true`, unified `shimu-offline/3` schema matching `exp14`!), clean template-string `reExport` (`extJunkStripped: true`), split preview/editor panes (`draftSurvivedGuestClick: true`), and unbrickable bad-edit recovery (`recoveredFromBadEdit: true`)!
  - **Measured size (`exp17` v3.1):** **`101.2–103.1 KiB`** with full v5.1 reflective engine (`61.5 KiB` gz) + prototype-walk hardened 3-plane sandbox + minimal editor + static fallback. Because zero outer `eval` forbids gzipping the outer bootstrap, the honest Slice-6 production offline bundle target (with `paper-editor` gzipped inside `#shimu-bundle-gz` and outer shell minified) is **`~110–135 KiB`** — still smaller than a single JPEG while preserving 100% offline editability and three-plane isolation across Chrome, Firefox, and Safari!
  - **Honest security note:** Online `ces.pubcom.org` enforces multi-tenant HTTP-header CSP (`sandbox allow-scripts`); offline `file://` has no HTTP server and browsers ignore `sandbox` in `<meta>` CSP, so the outer minimal `file://` shell isolates untrusted engine/app/editor code inside `<iframe sandbox="allow-scripts" srcdoc>` + confined Workers while pinning its own inline bootstrap via `<meta>` `'sha256-...'`.

---

## 7. Explicitly Shelved ("True, Not Now") With Revisit Conditions

1. **Online Reader-Side `sys.request` (Signed Actions From Public `ces.pubcom.org`):** `sys.request` ships Studio-Broker-only in Slice 4; online reader-side `sys.request` awaits a dedicated signed API route & auth/rate-limit protocol on `cesweb` + `server.lua`.
2. **Signed Wizard Royalties (`royalty_bp` + DAG split caps) & Automatic `deps[]` Keepalive Siphons:** Revisit once real multi-author spells exist and a real usage graph shows rent-funding bottlenecks.
3. **`!stage` Custom `Float32Array` Draw-Opcode Overlay VM:** Revisit once >= 2 real living essays hit limits of inline `OffscreenCanvas` / Safe UI Tree / `!frame` (`exp18` already proves progressive WebGL + 2D foreground overlay inside `!frame`).
4. **Wildcard Per-Service Subdomains (`*.svc.ces.pubcom.org` for Chromium OOPIF renderer-thread isolation of heavy `#!js` worlds):** Requires DNS-01 wildcard TLS on `cesweb`. Revisit when heavy 3D worlds outgrow single-origin `sandbox allow-scripts`.
5. **POSIX `sh` Parity for Advanced Syntactic Closures & `T_RECORD`:** Keep POSIX `sh` as the rock-solid Stage-0 C99 bootstrapper (`./shimu --pure-sh`); ship `T_RECORD` + `` #` `` in C99 + `01_engine.js` first and backport to `sh` only if pure-`sh` scripts genuinely need it.
6. **Ring-3 Reflective Macros Compiling Structs to WASM32 via `cc/compile`:** Revisit once `T_RECORD` + `macroexpand-all` stabilize in daily use.
7. **Multi-Peer CRDT State Sync (`sys.port`):** Userland library once real multiplayer cells outgrow raw ephemeral room broadcasts.
