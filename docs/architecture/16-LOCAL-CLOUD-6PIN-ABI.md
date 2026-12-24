# 16 — The Local Cloud 6-Pin ABI & Event Horizon (`Shimu-World/2`)

*Status: Active Architecture & Reference Implementation (`ext/spell/cloud.shimu` + `ext/spell/spells/sea.spell`)*
*Date: 2026-12-24 · Lineage: Audit 10A/10B + Philosophy #19 ("The Event Horizon")*

---

## 1. The Thesis: A Local Cloud of Isolated Surfaces & Spell-Owned Administrivia

A `SPELL/1` runtime should not be a single `640×400` VGA canvas wrapped in bespoke host HTML panels for GitHub fetching, CES sealing, Sea graphs, or window management.

Instead, the host Ribosome provides a **minimal, domain-free Local Cloud** of **6 orthogonal capability pins** — identical across native desktop (Wayland / X11 / Cocoa / Win32 / Headless via Shimu's `GFX_MAX_WINS=16` and `proc/spawn` IPC) and zero-server browsers (`web/index.html`):

1. **`surface`** — Unified display, input, post-filter, and multi-window spawning.
2. **`wasm`** — Pure fuel-bounded sandboxed compute (zero graphics).
3. **`proc`** — Child Spell process spawning, read-only telemetry, and killing with strict non-amplification.
4. **`chan`** — Bounded capability channels for IPC, cross-tab rooms, and async completions.
5. **`cas`** — Synchronous local host-verified Content-Addressed Store (`E_INTEGRITY`).
6. **`net`** — Origin-allowlisted async HTTP delivering replies onto a `chan`.

Everything above those 6 pins — **`gh:` / `ces:` / `web:` resolution, alias tables, CES publishing, catalog atlases, Sea constellations, multi-window layouts, and X-Ray process monitors** — collapses across the Event Horizon into ordinary plain-text Spell grammars (starting with `#! sea`).

---

## 2. Normative 6-Pin Interface Specification

Every pin in `P` is a callable capability function `(fn (cmd args-list) -> val)`. Unknown commands or missing pins fail closed (`E_NO_PIN` / `E_FLOOR`).

### 2.1 `surface` — Unified Viewport, Blit, Draw, Post-Filter & Multi-Window Spawner

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"info"` | `()` | `map` | `(map "id" sid "w" w "h" h "title" str "kind" "window"\|"tile"\|"headless")` |
| `"title"` | `(str)` | `true` | Sets surface / OS window title |
| `"draw"` | `(cmds)` | `true` | Batched ordered primitives on THIS surface: `("clear" col)`, `("rect" x y w h col fill?)`, `("line" x0 y0 x1 y1 col)`, `("circle" x y r col fill?)`, `("pixel" x y col)`, `("text" x y str col px font)` |
| `"blit"` | `(src ptr w h [opts])` | `true` | Zero-copy pixel DMA onto THIS surface; subsequent `"draw"` calls composite cleanly on top |
| `"filter"` | `(spec)` | `true` | Sets/composes a post-pass color transform (`(map "ramp" (list r0 r1 g0 g1 b0 b1))` or `nil`) applied at `"present"` across ALL pixels (sprites, text, vector HUDs, and WASM DMA alike) |
| `"present"` | `()` | `true` | Atomically commits pending `blit` + `draw` + `filter` to the OS window (`gfx/present`) or browser `<canvas>` |
| `"poll"` | `()` | `list` | Non-blocking drain of input events targeted at THIS surface (`("key" k act txt)`, `("mouse" act btn x y)`, `("close")`) |
| `"sub"` | `(opts)` | `surface-pin` | Spawns a child surface (`w`, `h`, `title`, `kind`) bounded by host `max_surfaces` (`16` native `GFX_MAX_WINS`, configurable in browser). Omitted when attenuated! |
| `"close"` | `()` | `true` | Releases framebuffer and closes child window/tile |

**Compatibility Bridge (`cloud/surface->crt`):** Adapts any `surface` pin into a `crt` pin (`mode`, `clear`, `rect`, `text`, `sprite_*`, `tclear`/`tputs`, `beep`, `vw`, `vh`) so all 50 existing `Shimu-World/1` cartridges run unmodified inside spawned multi-window child surfaces!

### 2.2 `wasm` — Pure Sandboxed Compute Only (Zero Graphics)

| Command | Arguments | Returns |
|---|---|---|
| `"cc"` | `(c-src)` | `\x00asm` byte list (replaces ambient `cc/compile`) |
| `"compile"` | `(bytes [label])` | `(map "id" wid "sha256" hex "bytes" n "exports" [...] "cached" bool "hits" n "compile_ms" ms)` (LRU-bounded RAM cache) |
| `"call"` | `(wid fn args...)` | `int` (bounded by host fuel/timeout) |
| `"read"` | `(wid ptr len mode)` | `bytes \| utf8 \| cstr` |
| `"write-i32"` | `(wid ptr val)` | `true` |
| `"drop"` | `(wid)` | `bool` (explicit instance release) |

### 2.3 `proc` — Isolated Child Spell Lifecycle & Telemetry

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"spawn"` | `(spec)` | `pid` (`str`) | `spec = (map "ref" r \| "raw" s "name" nm "pins" child-pins "isolate" bool)`. Host enforces **strict non-amplification** ($P_{\text{child}} \preceq P_{\text{caller}}$): a caller cannot grant `"net"`, `"proc"`, `"cas"`, `"cc"`, or `"wasm"` unless it holds them itself! When `"isolate" true` on native C99, spawns a real separate OS `shimu` child process via `proc/spawn` with `ipc: true` (fds `3`/`4`). |
| `"step"` | `(pid [do-tick])` | `bool` | Steps one cooperative frame (`tick` + `draw` + `surface "present"`) and records frame latency |
| `"event"` | `(pid ev)` | `bool` | Delivers a normalized input event to `pid` |
| `"stat"` | `([pid])` | `map \| list` | Read-only telemetry (`pid`, `name`, `true_name`, `alive`, `clocks`, `lineage`, `pins`, `frames`, `last_ms`, `reg_list`). Passing `nil` lists all live processes. |
| `"kill"` | `(pid)` | `bool` | Terminates process, calls `dispose!`, kills OS child if isolated, and closes owned child surfaces |

### 2.4 `chan` — Bounded Capability Channels

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"new"` | `([opts])` | `ch-id` | Allocates a bounded FIFO channel (`cap` default `256`, optional cross-tab `"topic"` if permitted) |
| `"send"` | `(ch-id msg)` | `bool` | Enqueues `msg`; returns `false` on backpressure (full or closed) — zero unbounded OOM |
| `"recv"` | `(ch-id [max])` | `list` | Non-blocking drain of up to `max` messages |
| `"close"` | `(ch-id)` | `true` | Marks channel closed |

Attenuated per-channel handles (`cloud/chan-port` with `"send"` / `"poll"`) drop straight into `coral-room.spell` as its `"room"` pin — **eliminating bespoke single-topic `BroadcastChannel` wiring!**

### 2.5 `cas` — Synchronous Local Content-Addressed Store

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"put"` | `(raw)` | `"/c/<64-hex>"` | Hashes exact raw octets (`SHA-256`), stores locally, zero UI/DOM side effects |
| `"get"` | `(hex-or-ref)` | `raw \| nil` | Verifies `SHA-256(raw) == hex` on retrieval (`E_INTEGRITY` on tampering) |
| `"has?"` | `(hex-or-ref)` | `bool` | Existence check |
| `"list"` | `()` | `list` | Sorted `"/c/<64-hex>"` inventory (omitted when attenuated) |

### 2.6 `net` — Origin-Allowlisted Async HTTP (Zero JSPI Needed!)

| Command | Arguments | Returns | Semantics |
|---|---|---|---|
| `"req"` | `(req-map)` | `req-id` | `req-map = (map "method" "GET"\|"POST" "url" url "headers" {...} "body" "" "reply" ch-id)`. Host enforces strict **origin allowlist & SSRF denial** (blocking `localhost`, `127.0.0.1`, RFC1918, `169.254.*`, `file://`). Delivers `(map "id" req-id "status" code "body" str "err" nil\|str)` asynchronously onto `ch-id`. |

#### How Async `net` + Sync `cas` + `chan` + `proc` Kills `preResolveSea` Forever

```
  User / AI edits `#! sea` tape (gh:, ces:, alias, publish, window, chan)
           │
           ▼  (1) sea.spell parses grammar & emits async `net "req"`
     [ Host `net` pin ]  ── Origin allowlist & SSRF gate
           │
           ▼  (2) Response arrives on bounded `chan`
      sea.spell  ── computes SHA-256, checks E_INTEGRITY, calls `cas "put"`
           │
           ▼  (3) Once dependency closure is warm in local `cas`
    `proc "spawn"`  ── boots `/c/<root-hash>` 100% SYNCHRONOUSLY against local `cas`
           │           with attenuated child pins & child `surface "sub"` window!
           ▼
   Live Multi-Window Local Cloud (OS windows natively · tiled canvases in browser)
```

---

## 3. The `#! sea` Declarative Local-Cloud Grammar (`ext/spell/spells/sea.spell`)

`sea.spell` sucks Sea administrivia AND multi-window process orchestration into a concise, human/AI-editable line grammar:

```text
#! sea
; 1. Declarative Sea resolution & content-addressed administrivia
mount cas
mount gh    https://raw.githubusercontent.com/
mount ces   https://ces.pubcom.org/
alias board = coral-room.spell
fetch gh:fcecin/spell@main/ext/spell/spells/budget.csv.spell
seal  note  = #! md\n# Sealed from inside #! sea!
publish note -> https://ces.pubcom.org/c/

; 2. Multi-process / Multi-surface Local Cloud topology
chan   lobby
window w1 640x400 "Coral Peer A"   -> board      [room:lobby, cas]
window w2 640x400 "Coral Peer B"   -> board      [room:lobby]
window w3 640x400 "Cloud Monitor"  -> @monitor   [proc:ro]
```

Every `window` directive:
1. Spawns a dedicated child surface via `(surface "sub" (map "w" w "h" h "title" title))`.
2. Constructs an **attenuated** child pin environment granting ONLY the capabilities explicitly listed in `[...]` (e.g., `room:lobby` binds a scoped endpoint of `chan lobby`; `proc:ro` grants read-only `stat`-only access, NEVER `spawn` or `kill`!).
3. Spawns the child via `proc "spawn"`, attaches its surface, and routes its per-window mouse/keyboard events cleanly.

---

## 4. The Event Horizon (Irreducible Host Custody Boundary)

Five security invariants MUST NEVER cross into untrusted guest Spell tapes:

1. **Secret Custody:** BYOK AI keys, GitHub PATs, and CES write tokens stay strictly in host custody (`pin "ai"` / credentialed host proxy — use-without-read behind explicit human consent).
2. **Real Per-Process VM Isolation & Watchdog:** Untrusted guests require separate VM instances (native `proc/spawn` OS child processes or isolated browser Web Workers / `shimu.wasm` instances) with killable memory and fuel caps.
3. **Untamperable Trusted Path:** Every spawned surface renders a thin host-owned border/header outside guest pixels showing the process's **true pin list** (`[surface, room:lobby]` vs `[0-pin sealed]`), True Name prefix, and a non-interceptable Kill button/chord.
4. **Host Origin/SSRF Enforcement & Non-Amplification:** `net` allowlists and $P_{\text{child}} \preceq P_{\text{parent}}$ checks execute inside host code, never inside guest-modifiable tables.
5. **Cryptographic Integrity (`E_INTEGRITY`) & Native Text Input:** SHA-256 verification stays fail-closed in the trusted `cas`/`boot` substrate; IME/clipboard code editing remains on native/DOM text controls ("True, not now").
