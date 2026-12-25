# ADR-006: Phantom-Localhost Machines, Zero Rooms & Native Hardware Primitives

- **Status:** Accepted & Implemented
- **Date:** 2026-12-25
- **Supersedes:** Mutable `/r/<room>` slots and the `magic-room.spell` green CRT landing splash.

## Context

The initial CES deployment exposed `/r/<room>` URLs (`/` defaulting to `/r/commons`) and booted a decorative green phosphor CRT screen (`magic-home.spell -> magic-room.spell`) before WebSocket `welcome` arrived. In practice this caused three compounding failures:

1. **Concept explosion (`/r/<room>`):** One URL namespace was overloaded to mean (a) a published shareable app, (b) a single user's live workbench driven by their AI over MCP, and (c) a multiplayer session. Any stranger could overwrite `/r/commons` or `/r/studio`, and users could not tell who owned or could mutate what.
2. **Fake CRT splash:** Opening an app URL flashed a hardcoded green CRT screen for ~150 ms before snapping into the actual app, contradicting the Black Hole invariant (*the URL just IS the running software*).
3. **1985 VGA ceiling & stateless reloads:** A fixed `640×400` (`fb[256000]`) framebuffer and zero persistent local disk trapped apps as cartridges instead of letting an AI boot or fork a full pixel-perfect desktop OS or self-bootstrapping IDE on the user's machine.

## Decision

Collapse the entire product ontology down to **four orthogonal primitives**:

### 1. Phantom-Localhost Personal Machine (`GET /`), Bottom Navigator Bar & Default BIOS Cartridge
- Opening the service URL provisions **your own personal WASM32 machine** in the browser.
- On first visit, the browser generates a private 96-bit hex machine token (`spell-machine-id-v1` in `localStorage`) and persists the currently loaded program in `IndexedDB` (`spell-cas-v1` v2 -> `machine` store). Reloading `/` immediately restores **your** running machine without server-side room storage and without strangers stomping on your screen.
- **Minimal Web Anchor (Collapsible 28px Bottom Navigator Bar):** Just like a browser's own URL bar sits outside web pages, the machine's MCP address, real synchronous clipboard Copy (`navigator.clipboard.writeText` + `execCommand('copy')` fallback inside the DOM click gesture — never an async Worker illusion), `← Back` boot-stack navigation, Reset, and a collapse toggle live in a razor-thin collapsible horizontal bar at the bottom (`0px` overlap on `#crt-canvas`).
- **Default Boot Cartridge (`magic-home.spell`):** An empty machine boots a living, interactive bare-metal `#! c-kit` BIOS/title cartridge (*the Atari 2600 default cartridge*) that reacts to pointer/clicks with harmonic ripples and points down to the MCP Navigator Bar — zero hardcoded starter-app menus (`nothing is first class`). Once an AI casts onto your machine, reloading boots straight into your loaded program.

### 2. Ephemeral Private MCP Cable (`POST /m/<machine-id>/mcp` + `WS /ws?m=<machine-id>`)
- The CES service keeps **zero** persisted room keys in `ces.kv`.
- `cast` stages programs ephemerally in bounded RAM (`GET /stage/<sha256>`, 0 KV rent) and pushes directly over WebSocket to browser tabs matching `<machine-id>`.
- `peek` and `look({ x, y, w, h, refresh })` read live WASM32 `ack` telemetry and 1:1 native-pixel JPEG screenshots (up to `2048×1600` crop bounds) strictly from RAM.

### 3. Immutable Publishing (`publish` MCP Tool & `POST /publish` -> `/#c=<sha256>`)
- Sharing software with others seals the `.spell` file into immutable content-addressed storage (`GET /blob/<sha256>` + Sea ring + `spell-atlas/1` World Map) and mints a permanent shareable URL: `https://.../#c=<sha256>`.
- Opening a `#c=<sha256>` URL boots **only that exact verified program** directly (read-only view, zero splash, never clobbers the visitor's own saved machine state).
- **Orthogonal Multiplayer (`chan`):** In-app multiplayer is decoupled from code-casting. Unnamed default `chan` messages automatically scope to `app:<sha256>`, so two independent machines running the same immutable `#c=<sha256>` app collaborate live without ever exposing code control (`cast`) to each other.

### 4. Real 2026 Machine Hardware Primitives (`c-wasm.spell`, `c-kit.spell`, `harness.shimu`)
- **Pixel-Perfect Dynamic Resolution (`int fb[1048576]`):** Framebuffer lifted to `1,048,576` RGBA32 pixels (4 MiB BSS, 73 WASM pages, 0 extra binary bytes). Fixed retro `640×400` remains the default for existing apps; exporting `frame_w() == 0` opts into exact viewport-adaptive pixel-perfect resolution (with `on_resize(w, h)`), or apps may choose explicit HD sizes (`1280×800`, `1280×720`, `1024×768`). Raw `on_mouse` receives `0..W-1 × 0..H-1` when `W > 640 || H > 400`, else `0..639 × 0..399` (while `c-kit` `mx`/`my` always map into `0..CK_W-1 × 0..CK_H-1`).
- **Persistent Local Machine Disk (`store` Pin -> `IndexedDB`):** Synchronous C99 `store_get(key, out, cap)`, `store_put(key, val)`, and `store_del(key)` pre-loaded into WASM memory before `init()` and persisted to browser `IndexedDB` (`kv` store) across reloads and across apps (enabling real OSes, IDEs, saved sprites, and app registries with zero WASM imports).
- **Self-Bootstrapping Chain-Boot, Pure-Spell Nested Metaphors & Compile-Error Recovery (`sys_boot`, `sys_boot_src`, `sys_back`, `#! frame`):** Any `.spell` OS or launcher can invoke `sys_boot("/c/<sha256>")` or `sys_boot_src(src, name)` to boot another program in-place, and any `.spell` layer or app can invoke `sys_back()` (`surf "back"`) to pop the machine boot stack (synced with `history.pushState`/`popstate` + `Shift+Escape`). **Zero host HTML chrome is ever added:** visible return handles, split-pane runners, debuggers, and multi-level nested metaphors live 100% inside the programmable spell world as composable `#!` layers (such as `#! frame\n#! c-kit\n...` or `#! frame\n/c/<sha256>`). Failed child boots never freeze the machine — the host records the diagnostic in `store_get("__last_err", ...)` and bounces straight back to the parent IDE/OS.
- **Zero-Room 60 FPS Multiplayer (`chan_send(msg)` & `chan_recv(out, cap)`):** Exposes the orthogonal `app:<sha256>` topic directly to C99/WASM32 programs (null-terminated ASCII up to 511 B; `chan_send` returns `0` or `-1` if full, `chan_recv` returns byte length `>= 0` or `-1` if empty), enabling real-time multiplayer across any tabs sharing `#c=<sha256>` with zero rooms and zero code-cast exposure.
- **Multi-Wave Polyphonic WebAudio Synth (`snd_play(hz, ms, wave, vol)`):** Extends WebAudio beyond square-wave beeps to five waveforms (`0=square, 1=sine, 2=triangle, 3=sawtooth, 4=noise`) with volume `1..100` (`hz` 30..8000, `ms` 5..1000, up to 16 voices queued per frame); `snd_beep(hz, ms)` delegates cleanly to `snd_play(hz, ms, 0, 50)`.
- **`c-kit` 2D & Typography Polish:** Adds `fill_grad_v(x, y, w, h, col_top, col_bot)`, `fill_round_rect(x, y, w, h, r, col)`, `draw_text_center(cx, y, s, col, scale)`, and crisp descenders for `g, j, p, q, y`.
- **World Map Ranking & Hygiene (`atlas_search` & owner `sea_prune`):** Published Sea nodes track `updated_ms` so `atlas_search` ranks relevance first and newest `updated_ms` descending on ties, attaches direct `share_url` and `updated_ms` to every result, supports `latest_only` deduplication per name, and provides an owner-signed `sea_prune` `on_l2call` op to clean stale debug builds out of `sea:idx`.

## Consequences

- **Less design, more capability:** Entire classes of bugs (room vandalism, CRT flash races, `r:*` KV rent leaks, VGA cramping) vanish by construction.
- **Self-bootstrapping OS ecosystem & Substrate-vs-World Law:** Real software takes hundreds of iterations of lived human+AI dogfooding per app — trying to hand-polish an entire universe inside one repo turns "spawn the world" into a single curated toy museum. Our job on the substrate is to dogfood real seed apps ruthlessly to surface and crush **universal substrate traps** (one-way boot traps, silent compile-error lockups, missing return stacks, broken input/persistence/P2P paths) so every human + AI pair in the open world can fork, break, inspect, and evolve apps in seconds.
