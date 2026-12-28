# 16 — The Local Cloud 7-Pin ABI & Event Horizon (`Shimu-World/1`)

*Status: Active Architecture & Reference Implementation (`ext/spell/cloud.shimu` + `host/` + `ext/spell/spells/sea.spell`)*
*Date: 2026-12-24 · Lineage: 7-Pin Convergence + Event Horizon*

---

## 1. The Thesis: A Local Cloud of Isolated Surfaces & Spell-Owned Administrivia

A `SPELL/1` runtime should not be a single `640×400` VGA canvas wrapped in bespoke host HTML panels for GitHub fetching, CES sealing, or window management.

Instead, the host Ribosome provides a **minimal, domain-free Local Cloud** of **7 orthogonal capability pins** across native desktop (`ext/spell/cloud.shimu`) and zero-server browsers (`host/worker_src.js` + `host/runtime_src.js`) — with explicit host-capability differences noted below:

1. **`surface`** — Unified display, input, post-filter, browser WASM pixel blit (`E_NO_PIN` natively), and multi-window spawning.
2. **`compute`** — C99→WASM32 AOT compile (both hosts) + wall-clock-watchdog-bounded WASM execution (browser Worker; native is compile-only with `has-exec? = false`).
3. **`chan`** — Bounded capability channels for IPC, pub/sub buses, same-browser cross-tab BroadcastChannel sync, and async completions.
4. **`cas`** — Bounded host-verified Content-Addressed Store (`E_INTEGRITY`).
5. **`net`** — Origin-allowlisted, RFC1918/IPv6 SSRF-blocking async HTTP delivering replies onto a `chan`.
6. **`clock`** — Explicit monotonic clock capability (`mono-ms`; ambient `sys/mono-ms` & `sys/time-ms` sealed in browser Worker).
7. **`proc`** — Child Spell process spawning, read-only telemetry, and killing (cooperative `try/catch` fault-isolated + native OS `isolate`).

Everything above those 7 pins — **`gh:` / `ces:` / `web:` resolution, alias tables, CES publishing, catalog atlases, Sea constellations, multi-window layouts, and `crt` adapters (`cloud/surface->crt`)** — lives above the Event Horizon as ordinary userland Spell code (starting with `#! sea`).

---

## 2. Normative 7-Pin Interface Specification

Every pin in `P` is a callable capability function `(fn (cmd args-list) -> val)`. Unknown commands or missing pins fail closed (`E_NO_PIN` / `E_FLOOR`).

### 2.1 `surface` — Unified Viewport, Blit, Draw, Post-Filter & Multi-Window Spawner

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"info"` | `()` | `map` | `(map "id" sid "w" w "h" h "title" str "kind" "window"\|"tile"\|"headless" "pins_badge" str)` |
| `"title"` | `(str)` | `true` | Sets surface / OS window title |
| `"draw"` | `(cmds)` | `true` | Batched ordered primitives on THIS surface: `("clear" col)`, `("rect" x y w h col fill?)`, `("line" x0 y0 x1 y1 col)`, `("circle" x y r col fill?)`, `("pixel" x y col)`, `("text" x y str col scale font)` |
| `"blit"` | `(wid ptr w h [ramp])` | `true` | Browser Worker: bounds-checked RGBA32 copy from a `compute` WASM instance onto THIS surface (subsequent `"draw"` commands composite on top). Native desktop: fails closed with `E_NO_PIN` (compile-only `compute`). |
| `"filter"` | `(spec)` | `true` | Sets a post-pass 6-number luminance ramp (`(map "ramp" (list r0 r1 g0 g1 b0 b1))` or `nil`), memoized per surface |
| `"present"` | `()` | `true` | Atomically commits pending `blit` + `draw` + `filter` |
| `"poll"` | `()` | `list` | Non-blocking drain of input events (`mouse`, `key`, `close`) targeted at THIS surface |
| `"sub"` | `(opts)` | `surface-pin` | Spawns a child surface (`w`, `h`, `title`) bounded by `max_surfaces` (attenuated away for children) |
| `"close"` | `()` | `true` | Releases framebuffer and closes child window/tile |

**Userland Adapter (`cloud/surface->crt`):** Adapts any `surface` pin into a legacy `crt` pin (`mode` scaling, `clear`, `pixel`, `rect`, `line`, `circle`, `text`, `sprite_new`/`sprite_px`/`sprite_draw`, `tclear`/`tcell`/`tputs`, `blit`, `title`) so existing `crt`-based cartridges run unmodified inside spawned multi-window surfaces.

### 2.2 `compute` — Pure Sandboxed AOT Compile & WASM Execution (Zero Graphics)

| Command | Arguments | Returns |
|---|---|---|
| `"compile-c"` | `(c-src)` | `\x00asm` byte list (LRU-cached by `SHA-256(c-src)` in browser Worker) |
| `"has-exec?"` | `()` | `bool` (`true` in browser Worker; `false` in headless native C99 compile-only mode) |
| `"compile"` | `(bytes [label])` | `(map "id" wid "sha256" hex "bytes" n "exports" [...] "cached" bool "hits" n "compile_ms" ms)` (validated pre-instantiation: `<= 1 MiB` binary, `<= 128` init pages, `<= 256` max pages — injecting `max=256` when omitted so V8 enforces the `16 MiB` cap during `memory.grow`, no imported memory) |
| `"call"` | `(wid fn args...)` | `int` (hard-guarded by main-thread `worker.terminate()` wall-clock whole-cast watchdog & V8 `16 MiB` memory ceiling) |
| `"read"` | `(wid ptr len mode)` | `bytes \| utf8 \| cstr` (bounds-checked, `<= 1 MiB`) |
| `"write-i32"` | `(wid ptr val)` | `true` (bounds-checked) |
| `"drop"` | `(wid)` | `bool` (explicit instance release) |

### 2.3 `chan` — Bounded Capability Channels

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"new"` | `([opts])` | `ch-id` | Allocates a bounded FIFO/bus channel (`cap` default `256`, max `128` live channels, `256 KiB` max msg) |
| `"send"` | `(ch-id msg)` or `(msg)` | `bool` | 2-arg enqueues onto `ch-id` (backpressure `false` when full/closed); 1-arg sends on scoped endpoint / topic BroadcastChannel |
| `"recv"` / `"poll"` | `(ch-id [max])` or `()` | `list` | Non-blocking drain of queued messages |
| `"sub"` | `(ch-id)` | `endpoint-fn` | Subscribes a zero-self-echo pub/sub endpoint (`send`, `poll`, `close`; max `64` subscribers per channel) |
| `"size"` | `(ch-id)` | `int` | Current FIFO queue depth |
| `"close"` | `(ch-id)` | `true` | Marks channel/endpoint permanently closed |

### 2.4 `cas` — Bounded Host-Verified Content-Addressed Store

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"put"` | `(raw)` | `"/c/<64-hex>"` | Enforces `2 MiB` blob / `16 MiB` store caps (`E_FUEL`), hashes via `SHA-256` |
| `"get"` | `(hex-or-ref)` | `raw \| nil` | Verifies `SHA-256(raw) == hex` on retrieval (`E_INTEGRITY` on tampering) |
| `"has?"` | `(hex-or-ref)` | `bool` | Existence check |
| `"list"` | `()` | `list` | Sorted `"/c/<64-hex>"` inventory |

### 2.5 `net` — Origin-Allowlisted, SSRF-Blocking Async HTTP

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"req"` | `(req-map)` | `req-id` | `req-map = (map "method" "GET"\|"POST" "url" url "headers" {...} "body" "" "reply" ch-id)`. Enforced in **both** Shimu (`sea/url-allowed?`) and JS host (`host/runtime_src.js`): blocks userinfo, `localhost`, `127.*`, `0.*`, `10.*`, `172.16-31.*`, `192.168.*`, `169.254.*`, `100.64-127.*`, IPv6 literals, decimal/hex/octal IPs, `file://`. Browser host forwards safe non-forbidden request headers and enforces `10 s` timeout + `1 MiB` streaming body cap; native host delegates to Shimu `http/get`/`http/post`. |

### 2.6 `clock` — Explicit Monotonic Clock

| Command | Arguments | Returns |
|---|---|---|
| `"mono-ms"` | `()` | Monotonic integer milliseconds (omitted for deterministic sealed boots) |

### 2.7 `proc` — Fault-Isolated & OS-Isolated Child Spell Spawner

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"spawn"` | `(spec)` | `pid` | Cooperative fault-isolated spawn (max `32` live procs; host stamps untamperable Event Horizon pin badge via `surf_mgr.set-host-badge!`) OR `"isolate" true` native OS child (`shimu --allow "" --ipc-fds 3,4`, 0 pins, bulletproof `try/catch` kill+reap). Denied on `proc:ro` (`E_NO_PIN`). |
| `"step"` | `(pid [do-tick])` | `bool` | Steps one frame; catches thrown child errors (`alive=false`, records `last_err`) so sibling windows survive. Infinite loops inside a browser cast trip the whole-cast Worker wall-clock watchdog (`E_FUEL`). Denied on `proc:ro`. |
| `"event"` | `(pid ev)` | `bool` | Delivers input event to `pid`; fault-isolated. Denied on `proc:ro`. |
| `"stat"` | `([pid])` | `map \| list` | Read-only live process telemetry (sole command permitted on `proc:ro`). |
| `"kill"` | `(pid)` | `bool` | Calls `dispose!`, closes owned `chan` endpoints & child `surface`, kills/reaps OS child. Denied on `proc:ro`. |

---

## 3. The `#! sea` Declarative Local-Cloud Grammar (`ext/spell/spells/sea.spell`)

```text
#! sea
mount cas
mount gh    https://raw.githubusercontent.com/
mount ces   https://ces.pubcom.org/
alias peer  = multi-board.spell
seal  note  = #! md\n# Sealed from inside #! sea!
chan  lobby
window w1 640x400 "Peer A (RGB + CAS)" -> peer [chan:lobby, cas]
window w2 640x400 "Peer B (P3 Amber)"  -> peer [chan:lobby, amber]
window w3 640x400 "Cloud Monitor"      -> cloud-monitor.spell [proc:ro]
```

---

## 4. The Event Horizon (Irreducible Host Custody Boundary)

Five security invariants stay strictly in the host Ribosome:

1. **Zero In-Browser API Key Custody:** AI authoring happens exclusively through the local MCP boundary (`magic/mcp.shimu`); the browser host holds zero user LLM keys or `localStorage` secrets.
2. **Real Execution Isolation & Hard Watchdog:** Browser execution runs in an off-main-thread Web Worker (`host/worker_src.js`) with a fresh VM per cast, rolling-MAC authenticated `__host_dispatch` (closure-captured `error`/`=`/`not`/`sha256`), sealed ambient `host/call`/`cc/compile`/`sys/*`/`time/now-iso`/`load`/`import`/`fs/*`/`gfx/*`/`audio/*`/`vmsdk/*`, and hard `worker.terminate()` wall-clock watchdog (`E_FUEL`, whole-cast boundary); native untrusted floor evaluation uses OS-isolated `shimu --allow "" --ipc-fds 3,4`.
3. **Host-Computed Event Horizon Pin Badges:** Child surface headers display host-derived badges stamped once at `proc "spawn"` from the actual granted pins using closure-captured helpers, plus a host close button routing `{type: "close"}`. *(Note: sibling `#! sea` windows inside one cast share a single interpreter until per-window Workers exist.)*
4. **JS & Native Host SSRF / Origin Enforcement:** `net` allowlists, IP/IPv6/userinfo checks, `redirect: 'error'`, HTML escaping across all dynamic sinks, and streaming byte caps execute inside host code outside guest reach. *(Note: single-file HTML bundles use `'unsafe-inline'` in CSP `script-src` for zero-server inline bootstrap; XSS defense relies on `escHtml` + Worker isolation.)*
5. **Cryptographic Integrity (`E_INTEGRITY`) & Native Text Input:** Closure-captured SHA-256 verification stays fail-closed in `boot.shimu` and `host/runtime_src.js`.
