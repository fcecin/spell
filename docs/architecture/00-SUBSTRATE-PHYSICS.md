# 00 — Empirical Substrate Physics (Ground Truth)

*Measured directly from source code on 2026-12-23. Zero assumptions, zero hand-waving.*

Before designing a single syscall or wire format, every physical constraint of the actual deployed stack (`cesluaworkerd`, `cesweb`, Shimu Studio `websrv`/`webapp`, real `shimu` `01_engine.js`, and Chromium) must be written down as hard facts.

---

## 1. CES Web Gateway (`../ces/cesweb/src/`)

### 1.1 URL Surface (`url.js`)
| Pattern | Route Kind | Trusted? | Notes |
|---|---|---|---|
| `/@<user>/<app>/<subpath>` | `user_service` | No | Resolves handle → pubkey → `/h/<pubkey>/<app>` Compute Service |
| `/@<user>/files/<rel>` | `user_file` | No | Static files from `/h/<pubkey>/<rel>` |
| `/service/<target>/<subpath>` | `service` | No | Direct compute service proxy |
| `/p/<rel>` (incl. `/p/cas/<sha256>`) | `static` | No | Public static zone cached on disk (`FileCache`, 256 MiB LRU) |
| `/h/<hex64>/<rel>` | `static` | No | Owner static zone |
| `/s/<rel>` | `static` | **Yes** | Operator-trusted static zone |

### 1.2 Service HTTP Proxy Hard Laws (`service_proxy.js`)
1. **CSP passthrough (`ALLOWED_HEADERS`, L41–L64):** `content-security-policy`, `content-type`, `cache-control`, `etag`, `last-modified`, `location`, `content-encoding`, `vary`, `link`, `accept-ranges`, `content-range` ARE passed verbatim from Lua Compute Services.
2. **CORS IS STRIPPED UNCONDITIONALLY (`L272`):**
   ```js
   if (name.startsWith('access-control-') || name.startsWith('proxy-')) continue;
   ```
   **Load-bearing consequence:** A page served with `CSP: sandbox allow-scripts` (no `allow-same-origin`) has an opaque `null` origin. Because `cesweb` strips all `Access-Control-*` headers from Lua services AND omits `Access-Control-Allow-Origin` on all non-font static files (`file_cache.js:567`), **`fetch()` and `XMLHttpRequest` from a sandboxed living document to ANY URL on `ces.pubcom.org` will ALWAYS fail CORS.**
3. **Unconditional Gateway Security Headers (`L293–L295`):**
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: no-referrer`
   - `X-Frame-Options: SAMEORIGIN` (cross-origin `<iframe>` embedding of `ces.pubcom.org` is blocked everywhere).
4. **Cookies & Service Workers stripped (`STRIP_HEADERS`, L20–L38):** `set-cookie`, `service-worker-allowed`, `clear-site-data`, `strict-transport-security`, `refresh` are unconditionally stripped.
5. **Micro-cache (`parseCacheableTtlMs`, L109–L134):** `cesweb` micro-caches `GET` responses in RAM (default 64 MiB) for `min(s-maxage || max-age, 3600)` seconds whenever `private`/`no-store`/`no-cache` are absent and `Vary` is empty or `Accept`.
   - **Load-bearing opportunity:** A content-addressed route like `GET /k/<sha256>.js` returning `Cache-Control: public, max-age=3600` hits `cesweb`'s RAM cache for 1 hour with **zero Lua service wakeups** and **zero per-request compute cost**!
6. **Payload Caps (`config.js:5–7`, `service_proxy.js:15`):**
   - Max Lua HTTP request: 4 MiB default (8 MiB hard cap).
   - Max Lua HTTP response: 8 MiB default (12 MiB - 4 KiB hard cap).

### 1.3 Static File Cache & `/p/cas/<sha256>` Trap (`file_cache.js`, `mime.js`)
1. **Zero-price gating (`file_cache.js:244`):** `cesweb` ONLY serves static files where `pricePerKb === 0`.
2. **Untrusted static CSP (`file_cache.js:562–563`):** Static files in `/p/`, `/h/`, `/f/` receive `CSP: sandbox allow-downloads allow-popups allow-popups-to-escape-sandbox` (NO `allow-scripts`, NO `allow-same-origin`).
3. **CRITICAL MIME + `nosniff` TRAP (`mime.js:50–54`, `file_cache.js:552`):**
   - `/p/cas/<64-hex>` has **no file extension**.
   - `contentTypeFor("/p/cas/<64-hex>")` returns `application/octet-stream`.
   - `file_cache.js` sets `X-Content-Type-Options: nosniff` and NO `Access-Control-Allow-Origin` (except `font/*`).
   - **Consequence:** A sandboxed page CANNOT execute `<script src="/p/cas/<64-hex>">` (blocked by `nosniff` + `application/octet-stream`) AND CANNOT `fetch("/p/cas/<64-hex>")` (blocked by opaque `null` origin + no CORS)!
   - **Clean solution discovered:** Either:
     - Fetch `/p/cas/<sha256>` through the co-located Lua service's **WebSocket (`wss://`)** using `ces.file_read("/p/cas/" .. sha, off, len, 0)` (chunked cleanly to <= 48 KiB frames, verified client-side with SHA-256), **AND/OR**
     - Serve the tiny Layer-0 bootloader via `<script src="<mount>/k/<sha256>.js">` (extension `.js` → `Content-Type: text/javascript; charset=utf-8`, backed by `ces.file_read("/p/cas/" .. sha, ...)` + `Cache-Control: public, max-age=3600`!). Classic `<script src>` does **not** require CORS (to be empirically verified in real Chrome in Experiment 1A!).

### 1.4 WebSocket Bridge Hard Laws (`progws.js`)
Every WebSocket to `wss://ces.pubcom.org/@<user>/<app>/<subpath>` bridges straight into the Lua Compute Service via `cesh dial` over `[u32 BE len][payload]` framing:
- **No CORS gate:** Browsers send `Origin: null` from `CSP: sandbox allow-scripts`, and `progws.js` accepts it cleanly!
- **CRITICAL FRAME CEILING (`L51`):** `maxMsg = 65536` bytes (**64 KiB max per WebSocket message** — enforced on `WebSocketServer({ maxPayload: progWs.maxMsg })` in `server.js:230`!).
  - **Consequence:** Any interpreter cell > 48 KiB (such as real `01_engine.js` at ~120–225 KB raw or 51 KB gzipped, or a WASM module) **WILL TERMINATE THE WEBSOCKET** if sent in a single JSON message!
  - **Mandatory Kernel Wire Rule:** Layer 0's `read` RPC MUST support **multi-frame chunked transfer** (e.g., `<= 40 KiB` chunks or binary chunks with `seq`/`total`/`sha256`), OR gzip + chunking (browsers have native `DecompressionStream("gzip")`!).
- **Other hard limits (`L46–L58`):**
  - `maxTotal = 64` concurrent sockets per `cesweb` gateway; `maxPerIp = 16`.
  - `inputBps = 65536` (64 KiB/s client → Lua throttle).
  - `idleMs = 600000` (10 min idle disconnect); `maxMs = 1800000` (30 min hard session cap).
  - `maxBytes = 64 MiB` total session transfer cap.
  - Text vs binary framing (`L7–L9`): valid UTF-8 with no NUL byte is forwarded to the browser as a WebSocket Text frame; anything else (or subprotocol `"binary"`) goes as Binary.

---

## 2. CES Compute Worker (`../ces/src/cesluaworkerd/main.cpp`)

Verified directly in `install_ces_api` (`L3224–L3338`) and `lua_ces_file_read` (`L2126–L2152`):
- **Native host APIs available to Lua services:**
  - `ces.kv` (service-scoped KV store), `ces.store`
  - `ces.file_read(path, offset, len, [max_price_per_kb])` — **reads up to 1 MiB per call!** Passing `max_price_per_kb = 0` enforces **zero credit fee** and reads `/p/cas/<sha256>` directly off the local CES node!
  - `ces.file_stat`, `ces.file_create`, `ces.file_write`, `ces.file_deposit`, `ces.file_withdraw`, `ces.file_set_price`, `ces.file_delete`
  - `ces.sha256`, `ces.sign`, `ces.verify`, `ces.serverVerify`, `ces.random_bytes`
  - `ces.transfer`, `ces.cross_transfer`, `ces.account_read`, `ces.keyname`, `ces.key_of`
  - `ces.load` (server-side Lua module loader), `ces.spawn`, `ces.every`, `ces.chan`, `ces.think`, `ces.gossip`
- **Economic physics of CES Compute:**
  - Service source code pays storage rent; Shimu's `base/lib/ces/lib/cap.shimu` originally capped Lua service payloads at `256 KiB` (`CES_CAP_MAX_LUA_BYTES`), bumped to `512 KiB` only because `feat/kernel-rings` stuffed 79 KB of JS inline into `server.lua`.
  - Compute instances hibernate when idle and wake lazily on HTTP/WS via `cesweb`'s singleflight wake coalescing.
  - `/p/cas/<sha256>` files are **ownerless, irreversible, globally deduplicated, and co-fundable by anyone** (unlike a blog's `post:<slug>` cell, which dies if that one blog owner stops paying service rent).

---

## 3. Real `shimu` Engine (`src/web/01_engine.js` & `src/c/` / `src/sh/`)

Measured directly on disk:
| Artifact | Raw Size | Gzip-9 Size | Capabilities |
|---|---:|---:|---|
| `src/web/01_engine.js` (Real Shimu Browser VM) | 225,228 B | **50,991 B** | **350 builtins**: exact 64-bit `BigInt`, `defmacro` + `gensym` + quasiquote, `parse`, `eval`, `loop`/`recur` (constant-stack TCO), `try`/`catch`/`finally`, `->`/`->>`, Ed25519, SHA-256/512, HMAC, JWT, JSON/CSV/INI, `wasm/load` + WASI Preview 1, `gfx/fb` + `gfx/loop` (60 FPS Canvas), `audio/open` + `audio/synth` + `audio/seq` (WebAudio), `dom/render` (Hiccup), executable Markdown (`--md`). Runs identically in Browser and Node.js! |
| `apps/blog/src/web/kernel.js` (`feat/kernel-rings` kitchen-sink) | 79,564 B | 22,524 B | Layer 0 + hardcoded `bloggerish` + 450-line forked toy Lisp (no `gensym`, no TCO, no parity) + 30 hardcoded fortunes |

**Critical empirical gaps in `01_engine.js` for Ring 3:**
1. **No step budget / fuel metering** in `evalNode` / `while` / `for` / `loop` (only `evalDepth > 1024`). Infinite loops in untrusted Ring-3 cells would hang the main thread unless metered or run in a Web Worker.
2. **No first-class reflective structs yet** (`defstruct`, `fields`, `struct-info`, `type-info`, field metadata inspectable at macro-expansion time and runtime) and `macroexpand` is not yet wired in `01_engine.js` (present in C/sh, missing in `01_engine.js`!).
3. **No custom host-syscall hook in `createVM(opts)`** yet (easy ~10-line addition: `opts.extraBuiltins` so Ring-3 `shimu` binds cleanly onto Layer-0 `sys` without polluting `01_engine.js` with blog/CES opinions).
4. **Triple-runtime parity note:** Adding first-class reflective structs (`defstruct` / `fields` / `type-info`) to real `shimu` (`src/c/`, `src/sh/`, `src/web/01_engine.js`) gives ONE unified language across native C99, POSIX `/bin/sh`, CLI, and Browser Ring 3!

---

## 4. Shimu Studio Sandbox (`ADR-0003`: `base/lib/websrv/` + `base/lib/webapp/` + `base/lib/ces/web/`)

- Studio runs inside an opaque-origin sandboxed iframe (`<iframe sandbox="allow-scripts allow-forms" src="/a/<T>/">`) beneath `shell.js`'s untamperable CES fuel/gear strip.
- Living cells rendered inside Studio run inside a **nested** `<iframe sandbox="allow-scripts" srcdoc="...">` communicating via nonce-authenticated `postMessage`.
- **Untamperable Sovereignty Boundary:** Ed25519 keys and PoW fuel live in the native `shimu` broker process outside the browser completely. Any mutation (`save`, `comment`, `keep`, `tip`) MUST cross Studio's confirmation bar outside the nested sandbox.
- **Open empirical question for Experiment 1A:** Verify exact Chrome behavior for **nested** `sandbox="allow-scripts"` iframes inside `/a/<T>/` (WebGL, Canvas 2D, `blob:` Web Workers, `WebAssembly`, `DecompressionStream`, `contenteditable` / IME / caret geometry, and zero-egress CSP enforcement!).
