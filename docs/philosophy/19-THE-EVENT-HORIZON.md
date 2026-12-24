# 19 — The Event Horizon: `SPELL/1.0-rc1` Hardening & The Black Hole

*Recorded: 2026-12-24 · Origin: Two parallel cold architectural audits of `SPELL/1` + the Ribosome, unified with "o pulo do gato" — sucking multi-surface windowing, multi-process spawning, and GH/CES/Sea administrivia into Spell grammars while drawing a razor-sharp Event Horizon around host custody.*

---

## 1. What Cold Audits Caught Beneath the Floorboards (`SPELL/1.0-rc1`)

After the Ribosome Collapse (`18-THE-RIBOSOME-COLLAPSE.md`), two quarantined cold auditors inspected every line of `spec/SPELL-1.md`, `spec/worlds/SHIMU-1.md`, `ext/spell/`, and `web/build.mjs`. Both independently exposed concrete defects that superficial testing had hidden:

1. **OCap Pin Pollution & Amplification (`interp.spell` vs `wasm-jit.spell`):** Stuffing boolean flags (`"no-aot"`, `"force-aot"`) into `pins` let an inner `#! wasm-jit` flip `"no-aot"` back to `false` and regain ambient `cc/compile` — violating `SPELL/1 §7.2`. **Fixed:** AOT compilation is now a real capability `pin "cc"` and timing is a real `pin "clock"`. `#! interp` revokes `(dissoc (dissoc pins "cc") "wasm")`; `#! wasm-jit` asserts `(fn? (get pins "cc" nil))` and fails closed with `E_NO_PIN` if revoked. Zero ambient `cc/compile` or `sys/mono-ms` remain in `ext/spell/spells/`.
2. **Binary-Safety Crash on Delegated `0x00` Bodies:** `boot/parse-header` ran `str/from-bytes` on every delegated body (crashing on `0x00` NUL bytes), and `boot/resolve-file` used `fs/read` (truncating at NUL in C99). **Fixed:** Fast O(1) `str/slice` for UTF-8 tapes + exact raw octet lists (`binary: true`) for NUL / non-UTF-8 payloads + `fs/read-bytes` on native filesystems.
3. **Resolver Confinement & Integrity Bypasses:** `boot/resolve-file` accepted arbitrary absolute paths (`/etc/passwd`), `sea/driver-alias` skipped SHA-256 verification on aliased `/c/<sha256>` targets, and malformed `/c/UPPERCASE` silently downgraded to symbolic lookup. **Fixed:** Strict root + `fs/realpath` symlink confinement (`E_NOT_FOUND`), reserved `/c/` namespace (`E_BAD_HEADER`), and cycle-safe SHA-256-verifying `sea/driver-alias` (`E_INTEGRITY`).
4. **Formal Spec & Bootloader Gaps (`SPELL/1` `1.0-rc.1`):** Added formal `(E-SUB-BOOT)` rule with entry `E_CYCLE` detection, monotonic `d_max` enforcement, per-boot snapshot caching, canonical `E_*` non-masking (`apply_W` wrapped in `E_FLOOR` without swallowing `E_NO_PIN`/`E_FUEL`), and unified native `ext/spell/runner.shimu` onto `boot.shimu` + `sea.shimu`.
5. **Silent Visual Bugs in Curried Layers:** `amber-crt.spell` intercepted dead commands (`"put"`, `"sprite_def"`) while letting `tclear`/`tcell`/`tputs`/`sprite_px`/`circle`/`#rgb`/`rgba()` leak full RGB; `profile.spell` hardcoded `x=348` (clipping off-screen on `320×200` arcade spells) and got overwritten by `_vmsdk-flush-text!` in text mode. **Fixed:** Both now work cleanly across `320×200`, `640×400`, `80×25`/`40×25` text mode, sprites, and 60 FPS WASM.

---

## 2. O Pulo do Gato: Why Spell Is a Black Hole

Every remaining crack in `web/build.mjs` (still ~2,500 LOC, of which only ~15% is true Ribosome physics) traces back to **three split-brains**:

1. **Two Pixel Pipelines (`pin "crt"` vs `pin "wasm"`):** `crt` renders through `vmsdk` (`mode_fb -> crt_fb -> gfx/present`) while `wasm` DMAs straight to `#crt-canvas` via `wasm "blit"` + `wasm "draw2d"` + a hidden `blitted?` boolean latch. That forced `amber-crt.spell` and `profile.spell` to implement every visual effect twice.
2. **Two Sea Resolvers (JS `preResolveSea` vs Shimu `sea.shimu`):** Because browser `host/call` is synchronous while `fetch()` is async, `web/build.mjs` re-implemented `gh:`, `/c/`, `web:`, and `#! alias` in JS — leaving `ext/spell/sea.shimu` orphaned on the web.
3. **One Fixed Canvas + Bespoke Host Administrivia:** The browser page surrounds a single `640×400` VGA screen with hardcoded HTML panels for Sea mounting, GitHub/CES fetching, URL sharing, Sea Graph, and Conjure — while Shimu's native C99 engine already supports **16 simultaneous OS windows (`GFX_MAX_WINS`)** and **32 interactive IPC child processes (`proc/spawn`)**.

A black hole sucks every policy responsibility across its boundary until only irreducible physics remains on the outside. **Administrivia — GH/CES fetching & publishing, Sea mounting, alias tables, catalog atlases, Sea Graphs, multi-window tiling/floating layout, and X-Ray inspection — is NOT substrate physics. It is just Spell grammar operating over minimal OCap pins.**

---

## 3. The Six Orthogonal Pins of the Local Cloud (`Shimu-World/2` Target)

All three split-brains collapse simultaneously into **6 domain-free core pins** (identical on native Wayland/X11/Cocoa/Win32 and in the browser):

| Pin | Responsibility | Replaces |
|---|---|---|
| **`surface`** | Unified pixel + vector + filter + input viewport (`info`, `resize`, `title`, `blit`, `draw`, `filter`, `present`, `poll`, `sub`) | `pin "crt"` display + `wasm "blit"` + `wasm "draw2d"` + `blitted?` + single fixed `<canvas>` |
| **`wasm`** | Pure fuel-bounded sandboxed compute only (`cc`, `compile`, `call`, `mem-read`, `mem-write`, `drop`) — **zero graphics** | Mixed compute+graphics `wasm` + `pin "cc"` |
| **`proc`** | Isolated child Spell process lifecycle (`spawn`, `stat`, `kill`) with strict non-amplification ($P_{\text{child}} \preceq P_{\text{parent}}$) | Shared-global `(eval ...)` + `CUR_M`/`XRAY_M` + 4-slot `runner.shimu` |
| **`chan`** | Bounded capability channels (`new`, `send`, `recv`, `close`) for parent↔child IPC, async replies, and cross-tab rooms | Bespoke single-channel `pin "room"` |
| **`cas`** | Synchronous local host-verified Content-Addressed Store (`get`, `put`, `has?`) — fail-closed `E_INTEGRITY`, zero DOM side effects | 4-way `spellFiles`/`vfs`/`casMap`/`hashToName` mirror |
| **`net`** | Origin-allowlisted async HTTP (`req` delivering replies onto a `chan`) | JS `preResolveSea` + ambient `http/get` |

*(Plus tiny optional leaf pins `audio`, `clock`, `kv`, and a shell-only custody broker `ai`.)*

### Why `net` + `cas` + `chan` + `proc` Kills `preResolveSea` Forever (Zero JSPI Needed)

1. ONE unified `sea.spell` (running identically in browser and native!) implements `gh:`, `ces:`, `web:`, `alias`, CES publishing (`POST /c/`), and driver priority stacks purely over `net` + `cas` + `chan`.
2. When asked to boot a remote ref (e.g., `gh:fcecin/spell@main/...` or `/c/<sha256>`), `sea.spell` asynchronously fetches the dependency closure via `net "req"`, verifies & seals every tape into local `cas "put"`, and once warm spawns `/c/<root-hash>` via `proc "spawn"` — which boots 100% synchronously against local `cas`!
3. Because `surface` combines `blit` + `draw` + composable `filter` + `present` on the **same backing surface** and supports `surface "sub"` (spawning child OS windows via `gfx/open` on native or floating/tiled surfaces in the browser), `amber-crt.spell` shrinks to ~12 lines, `profile.spell` draws once at any resolution, and `shell.spell` (PID 0) owns multi-window tiling, Sea Explorer, Sea Graph, and X-Ray!

---

## 4. The Event Horizon (What MUST NEVER Fall Into Untrusted Spell Tapes)

A black hole needs a crisp Event Horizon, or OCap containment collapses into an ambient-authority soup. Five things stay **permanently outside** untrusted Spell tapes in the host substrate:

1. **Secret Custody (BYOK API Keys, GitHub PATs, CES Write Tokens):** Never readable from Spell memory, `ctx`, or VFS. Exposed strictly as use-without-read host brokers (`pin "ai"`, credentialed origin proxy) gated by explicit human consent.
2. **Real Per-Process VM Isolation & Fuel/WASM Watchdog:** `proc "spawn"` boots each child in a separate isolated VM instance (separate `shimu.wasm` memory / Web Worker / OS process) with hard memory ceilings and killable timeouts — closing today's shared-global `(eval ...)` boundary.
3. **Untamperable Trusted Path:** A thin host-owned chrome strip / OS window border outside guest pixels displaying true cryptographic provenance, active pins (`[0-pin sealed]` vs `[surface, net:github]`), key entry, and a non-interceptable Kill / Escape chord.
4. **Origin / SSRF Policy & Root Capability Minting:** Host enforces scheme/host allowlists on `net` (blocking `localhost` / RFC1918 / link-local unless user-consented) and enforces $P_{\text{child}} \preceq P_{\text{parent}}$ in `proc "spawn"`.
5. **Cryptographic Integrity (`E_INTEGRITY`) & Native Text Input ("True, Not Now"):** SHA-256 checking stays fail-closed in the trusted `cas`/`boot` substrate; accessible IME/clipboard UTF-8 code editing stays on native/DOM text surfaces until a real vector text surface earns replacing it.

---

## 5. Headless-First Stratification Sequence

1. **Slice 1 — Unified `surface` + Pure `wasm`:** Merge `crt` + `wasm "blit"`/`"draw2d"` into `surface` (`info`, `blit`, `draw`, `filter`, `present`, `sub`); delete `blitted?`; prove native multi-window (`GFX_MAX_WINS=16`) + browser multi-surface headlessly.
2. **Slice 2 — Isolated `proc` + `chan` + Async `sea.spell`:** Prove headless multi-process swarm (`sea.spell` warming `gh:`/`/c/` via `net` -> `cas` -> `proc "spawn"` ×2 bridged over `chan` + `xray.spell` reading `proc "stat"`), then delete JS `preResolveSea` / `ghRefToUrl` from `web/build.mjs`.
3. **Slice 3 — PID 0 `shell.spell`:** Move multi-surface tiling, Sea Explorer, Sea Graph, and `conjure.spell` (over host-custody `ai`) into `shell.spell` beneath the untamperable host trust bar.
