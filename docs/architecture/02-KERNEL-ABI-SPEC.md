# 02 — Layer-0 Kernel ABI Specification (`ces-kernel/2`) — Hardened v5

*Status: Hardened v5 (Post-Cold Audits #1–#8 + Single-File 3-Engine Reference Proof in [`10-REFERENCE-KERNEL-BENCHMARK.md`](./10-REFERENCE-KERNEL-BENCHMARK.md) & [`experiments/r0_ref/shell.js`](../../lab/r0_ref/shell.js)).*

---

## 0. Audit Evolution Ledger (v1 → v5)

| Flaw Caught by Cold Audits / Empirical Proofs | Hardened v5 Contract (Verified on Blink, Gecko & WebKit) |
|---|---|
| **Same-realm `boot.js` collapse** (Audit #1) | **Three-Plane Hardware Isolation** over transferred `MessagePort`s. Zero untrusted code EVER runs in Ring 0. |
| **Static-URL Worker `SecurityError` & `blob:` `connect-src` leak** (`exp10`) | Hidden zero-egress helper `<iframe sandbox="allow-scripts" srcdoc>` (`connect-src 'none'`) spawns per-stage & per-island confined `blob:` Workers inheriting `connect-src 'none'`. |
| **CSP3 `?query` script-URL exfil (`importScripts('.../worker_host.js?d=SECRET')`)** (Audit #5A-H1) | **Single-file `/s/r0/v2/shell.js`:** Plane-2 (`WORKER_HOST_SCRIPT`) and Plane-3 (`GUEST_SCRIPT`) are inlined inside `shell.js` and authorized ONLY via exact `'sha256-...'` CSP hashes — **ZERO external HTTP URLs in Plane-2/Plane-3 `script-src`**, and ZERO `blob:` in Plane-3! Verified `NetworkError` / `0` leaks across Chrome/Firefox/WebKit (`exp11`). |
| **Shared Worker realm contamination & `.length` cache collision** (Audit #5A-H4, #6A-H1) | **Per-stage AND per-island isolated confined Workers** (upstream stages terminate immediately on completion; zero shared mutable realm!), engine cached strictly by verified `engineSha` (committed ONLY after all payload validations pass), `ev.data.id === job.msg.id` + strict Worker error allowlist (`WORKER_ERR_CODES`, `safe.limit_hit = null`), rogue idle Workers terminated immediately (`8A-M2`). |
| **Raw `slug` CSP injection & missing `frame-ancestors 'none'`** (Audit #5A-C1/H2, #6A-M5) | Strict `slug` regex (`^[a-zA-Z0-9_-]+$`, `1..128`, no `%`), strict origin-only `cfg.*` URL validation (allowing `mount == ""` for wildcard subdomains), fail-closed malformed `cfg.shell_sri`, `frame-ancestors 'none'` + `<meta http-equiv="x-dns-prefetch-control" content="off">` on BOTH plain prose and living cells (`server_v2_snippet.lua`). *(Note: `cesweb`'s `service_proxy.js:344` sets `X-Frame-Options: SAMEORIGIN`; modern UAs honor `frame-ancestors 'none'`.)* |
| **HTML5 duplicate-`<html>` Control Bar defeat & O(N²) LuaJIT ReDoS** (Audit #7A-H1/M3, #8A-H1) | Two-layer defense: O(N) strict tag/attribute allowlist in `server_v2_snippet.lua` (`M.is_safe_static_html`, tag length `<= 2048 B`, HTML5 ASCII whitespace, `/h/<64-hex>/` images, `< 50 ms` on 20k-space ReDoS probe!) PLUS `mountControlBar()` resetting & locking `document.documentElement` attributes/styles before appending the closed ShadowRoot bar (idempotency keyed on `Symbol.for('ces.r0.booted')`)! |
| **Nested `blob:` Worker fork-bomb, prototype `importScripts` bypass & `Pause` races** (Audit #7A-H2, #8A-H2/H3/M1) | `WORKER_SRC` walks `Object.getPrototypeOf(self)` freezing ALL 4 (`Worker`, `SharedWorker`, `BroadcastChannel`, `importScripts`) fail-closed (`nestedWorkerBlocked: true` across all 3 engines); `Pause` performs **hard-SIGSTOP** on Plane-2 Workers (retrying paused upstream stages & unshifting interrupted events cleanly on `Resume`) and **advisory/cooperative pause** on Plane-3 DOM frames (with `Kill` as hard termination); Plane-3 `ch.port1.onmessage = null` post-boot (`8A-M3`). |
| **Unbounded `uiTree` clone / style stall** (Audit #7A-M1) | Terminal Worker serializes `uiTree` to `uiTreeJson <= 262 KiB` (rejects oversized payloads cleanly without slicing); Plane 1 enforces bounded `for..in` caps on `attrs.style`, `MAX_STAGES = 8`, and `eventQueue <= 64`. |
| **`~mutable-data` blocked by `connect-src` / silent truncation** (Audit #5C-1, #7A-M4) | `server.lua` resolves strictly validated `^~@[a-zA-Z0-9_%-]+/[a-zA-Z0-9_%-]+/[a-zA-Z0-9_./%-]+$` refs server-side via `resolve_data_ref(ref, 32769)`, **rejecting `> 32768 B` (no silent truncation) and NUL bytes**, embedding inert `data_snapshots` in `#ces-manifest`. |
| **Pre-hash JSONP RCE, gzip non-determinism & `/c/` `301` hijack** (Audit #4, #8A-M4, `exp07b`, CES `fb6755dc`) | **Zero JSONP, zero `cesweb` patches required!** CES promoted sealed CAS to native top-level `/c/<64-hex>` (and signed mutable heads to `/k/<64-hex>/<label>`), with `cesweb` natively emitting `Access-Control-Allow-Origin: *` (`file_cache.js:543-544`, preserving `max-age=60` quarantine eviction) and skipping `/index.html` dir-hint probes (`file_cache.js:461-462`)! Ring 0 adds **4 MiB streaming cap**, aggregate **24 MiB CAS RAM cap** (released before `await reader.cancel()`), `10s` timeout, `redirect: 'error'`, and `sha256(raw_uncompressed_bytes)` identity. |

---

## 1. The Three-Plane Hardware Boundary (Stratum 2 — Single-File Supervisor)

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ PLANE 1 — OUTER RING-0 SUPERVISOR (`/s/r0/v2/shell.js`, 1050 LOC / 15.9KiB)│
│ • Zero untrusted code EVER executes in this V8 realm or DOM.               │
│ • `Symbol.for('ces.r0.booted')` guard; `<head>`-scoped `#ces-manifest`.    │
│ • Resets/locks `document.documentElement` attrs/styles before mounting     │
│   Closed ShadowRoot Pause / Kill / Veil (/proc) bar (no predictable ID).   │
│ • 1-RTT parallel `/c/<64-hex>` CORS fetch (4 MiB stream / 24 MiB total     │
│   cap, 4-way semaphore, 10s AbortController, `redirect:'error'`, SHA-256). │
│ • Unified slot pipeline runner (`~mutable_data | filter | Elm/TEA island`) │
│   with `MAX_STAGES=8`, per-island FIFO queue (<= 64), 4-layer Safe UI Tree │
│   (`uiTreeJson <= 262 KiB`, `MAX_DEPTH=32`, `MAX_VISITS=8000`, `u-` class),│
│   3-fault circuit-breaker, hard-SIGSTOP Worker `Pause` (resumable!), and   │
│   advisory Plane-3 `Pause` (`Kill` = hard teardown of all planes).         │
│ • CSP: sandbox allow-scripts allow-downloads; default-src 'none';          │
│        script-src https://<host>/s/r0/v2/shell.js '<WH_HASH>' '<GUEST_HASH>'│
│                   'unsafe-eval' blob:; style-src 'unsafe-inline';          │
│        img-src https://<host>/h/<64-hex>/ data: blob:;                     │
│        connect-src https://<host>/c/ [wss://<host>/<mount>/live/<slug>]    │
│        worker-src blob:; frame-src 'none'; base-uri 'none';                │
│        form-action 'none'; frame-ancestors 'none'                          │
│ • `<meta http-equiv="x-dns-prefetch-control" content="off">`               │
└───────────────┬─────────────────────────────────────────┬──────────────────┘
                │ Transferred MessagePort                 │ Transferred MessagePort
                ▼                                         ▼
┌─────────────────────────────────────────┐ ┌────────────────────────────────┐
│ PLANE 2 — HIDDEN HELPER + WORKERS       │ │ PLANE 3 — DOM GUEST (`srcdoc`) │
│ Inlined script (`'<WH_HASH>'` ONLY!)    │ │ Inlined script (`'<GUEST_HASH>'│
│ • Narrowed: ZERO HTTP URLs in script-src│ │ • Narrowed: ZERO HTTP URLs AND │
│   `connect-src 'none'; worker-src blob:`│ │   ZERO `blob:` in script-src;  │
│   `frame-src 'none'; base-uri 'none'`   │ │   `connect-src 'none';         │
│ • `ev.source === window.parent` guard   │ │   img-src data: blob:;         │
│ • Per-stage & per-island `blob:` Worker │ │   worker-src 'none'`           │
│ • Walks prototype chain freezing ALL 4: │ │ • Freezes ALL 7 WebRTC APIs    │
│   Worker/SharedWorker/BC/importScripts  │ │   pre-boot (fails closed!)     │
│ • Strict `WORKER_ERR_CODES` allowlist + │ │ • `2000 ms` boot timeout +     │
│   terminates rogue idle Workers +       │ │   disarms `port1.onmessage` +  │
│   1500ms cold / 150ms warm watchdog     │ │   advisory `pause`/`resume`    │
│                                         │ │ • Residual note: untrusted JS  │
│                                         │ │   may still trigger DNS/TCP    │
│                                         │ │   via `<link rel="preconnect">`│
└─────────────────────────────────────────┘ └────────────────────────────────┘
```

*(Reference core measured at **1,050 LOC / 51,952 B raw / 16,234 B (15.9 KiB) gzip-9** in ONE deployable file; full production `r0/shell.js` with lazy WS room + Veil petnames + test hooks stripped fits in **~1,200–1,600 LOC**, with Studio authoring chrome kept separate in `studio_host.js`.)*

---

## 2. Byte-Zero Gate, Closed Addressing & Unified Canonical Slot Schema

- **No `#!` (`0x23 0x21`) at byte `0x00`:** Static zero-JS Markdown (`CSP: default-src 'none'; frame-ancestors 'none'`). Ring 0 never loads.
- **`#!` at byte `0x00`:** Parsed on raw `Uint8Array` up to `0x0A`:
  ```ebnf
  shebang := "#!" target [ WS args ] [ WS ";" comment ] LF payload_bytes
  target  := "js" | "html" | ("cas:" hex64)
  ```
- **Strict chain & native validation:** Upfront Ring-0 resolution enforces `MAX_DEPTH = 8`, cycle check, raw SHA-256 verification, and `chain.native` match (`js` for `island`, 1-hop `html` for `frame`/`world` — failing closed with `E_NATIVE_MISMATCH` / `E_CHAIN_SHAPE`).
- **Unified Canonical Slot Schema** (shared verbatim by publish compiler, `server.lua`, and `r0/shell.js`; `live` is reserved unambiguously for `live_ws` rooms, while source-showing islands use `kind: "island", show_source: true`):
  ```json
  {
    "id": "ces-slot-1",
    "kind": "island" | "frame" | "world",
    "show_source": false,
    "stages": [
      { "kind": "mutable_data", "ref": "~@market-bot/blog/prices-today" },
      { "kind": "cas", "sha": "<64-hex>" }
    ],
    "init_state": null
  }
  ```
  Upstream stages `0..N-2` execute once at mount (each in its own ephemeral Worker); their `stdout` is cached as `stdin` to terminal Elm/TEA stage `N-1`.

---

## 3. Six Domain-Agnostic Capability Primitives (`ces-kernel/2` `MessagePort` Protocol)

1. **Process Frame:** `stdin: Uint8Array`, `argv: string[]`, `self`, `tail: Frame[]`, `env: FrozenMap`, `signal: AbortSignal` (injected via VM `extraBuiltins` — zero code-string interpolation).
2. **Process Exit:** `exit(code: number, stdout?: Uint8Array, stderr?: Uint8Array)`.
3. **Verified Read:** `read(ref) -> Promise<{ ok, bytes: Uint8Array, sha256, immutable, meta }>` honoring scoped `caps.read` (`"none" | "cas-only" | "local-and-cas" | "all"` — on public `ces.pubcom.org` reads, passive `~` refs are satisfied from `server.lua`'s manifest `data_snapshots`; inside Studio, from the native Studio Broker).
4. **Isolated Spawn:** `spawn(refOrBytes, { stdin?, argv?, caps?, tier: "worker" | "dom" }) -> Promise<{ port, kill(), exited }>`.
5. **Host Event & UI Port:** `port` (`MessagePort`) — bidirectional domain messages (lazy WS room/telemetry) + Safe UI Tree patches.
6. **Broker Request (Studio-Only in v1):** `request(intent: string, payload, idempotencyKey) -> Promise<Result>` — bound strictly to the authenticated local Studio Broker in Slice 4 (online reader-side `sys.request` over `cesweb` is explicitly deferred to ADR-0010 §7 until a signed online API route & auth model is designed).

---

## 4. CAS Distribution & Quarantine-Safe Caching (Zero `cesweb` Patches Required — CES `fb6755dc`)

1. **Direct `/c/<64-hex>` HTTP CORS (`0` Lua wakeups, shipped natively in `ces` + `cesweb`!):**
   - `cesweb/src/url.js:17,265-272` validates `/c/<64-hex>` (sealed immutable CAS) and `/k/<64-hex>/<label>` (signed mutable heads) as first-class top-level zones (`SEALED_RE` / `HEAD_RE`).
   - `cesweb/src/file_cache.js:543-544` ALREADY emits `Access-Control-Allow-Origin: *` on `entry.path.startsWith('/c/')` while preserving `Cache-Control: public, max-age=60, stale-while-revalidate=300` and quarantine eviction (`resolver.js:286` maps `QUARANTINED` -> `FILE_NOT_FOUND`).
   - `cesweb/src/file_cache.js:461-462` ALREADY skips `/index.html` directory-hint probes for `/c/` and `/k/` (`hasDirs = !cesPath.startsWith('/c/') && !cesPath.startsWith('/k/')`).
   - *(Note: `sendStaticError` still omits ACAO on `404` responses, so a quarantined/404 `/c/<sha>` fetch surfaces as `TypeError` -> `E_CAS_NET`.)*
2. **Signed Mutable Heads (`/k/<64-hex-pubkey>/<label>`):** CES natively supports Ed25519-signed `seq_ms` head pointers (`<= 4096 B`) in `/k/` — ideal for wizard release channels and Veil petname directories (resolved at publish/Studio time while execution stays strictly pinned to immutable `/c/<64-hex>`).
3. **Transparent Wire Compression:** Caddy (`encode zstd gzip`) compresses HTTP responses on the wire while Ring 0 hashes canonical uncompressed raw bytes after enforcing the 4 MiB streaming cap.
4. **Shared `/s/r0/v<N>/shell.js` Operator Static Zone & Hotfix Policy:** Routed natively by `cesweb/src/url.js:245-260` (`kind: 'static', zone: 's', trusted: true`, `content-type: text/javascript; charset=utf-8`, `etag`, `max-age=60, stale-while-revalidate=300`, `nosniff`, NO `pageCsp` sandbox). Classic `<script src="/s/r0/v2/shell.js">` works with **zero CORS / zero `cesweb` edits**. **Hotfix rule:** Plane-1-only security patches preserving Plane-2/3 bootstrap hashes deploy in-place (`max-age=60`); any Plane-2/3 bootstrap edit MUST bump `v<N>` and keep `v<N-1>` live during deprecation while blogs run `shimu -x blog upgrade`.
5. **Lazy Opt-In WebSocket Rooms:** `/live/<slug>` opens ONLY when `post.live_ws == true` and explicitly activated (never relying on cookies/Origin since `progws.js` receives `Origin: null`).
