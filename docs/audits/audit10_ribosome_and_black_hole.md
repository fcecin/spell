# Audit 10B — Cold Ribosome Elegance & "Black Hole" Stratification Audit

*Date: 2026-12-24 · Role: Quarantined Layered Systems & Design Coherence Auditor · Target: `web/build.mjs`, `ext/spell/vmsdk.shimu`, `ext/spell/runner.shimu`, `ext/spell/sea.shimu`, core `.spell` layers, and the Multi-Surface / GH+CES "Black Hole" Architecture*

---

## Part A — Anatomy of `web/build.mjs` Post-Ribosome-Collapse

Static inspection of `web/build.mjs` (~2,550 LOC) showed that **only ~15% (~395 LOC)** is true Ribosome execution physics. The rest consists of:
- **Bespoke IDE CSS/HTML + JS chrome (~1,570 LOC):** sidebar, omnibar, Conjure drawer, tower bar, peek drawer, syntax highlighter, 112-LOC SVG Sea Graph, URL router, single fixed `640×400` `<canvas>`.
- **Split-brain WASM pixel pipeline (~90 LOC):** `wasm "blit"` + `wasm "draw2d"` + dual frame latches (`wasmBlittedThisFrame` / `lastBlitWasWasm`) bypassing `vmsdk`'s `pin "crt"` framebuffer.
- **Duplicated JS Sea Resolver & SHA-256 (~218 LOC):** `jsSha256U8`, `ghRefToUrl`, `fetchOneSeaRef`, `preResolveSea` re-parsing `#! alias` and `#!` cascades in JS because browser `host/call` is synchronous while `fetch()` is async — leaving `ext/spell/sea.shimu` orphaned on the web.
- **Hardcoded build recipes (~147 LOC):** inline `tiny_1kb.spell` (now extracted to `ext/spell/spells/tiny_1kb.spell` in `bcf6e60`) and 11 hand-assembled `--pages` CAS chains.

### Concrete Bugs Caught & Fixed Immediately (`bcf6e60`)
1. `amber-crt.spell` intercepted non-existent `"put"` / `"sprite_def"` and leaked full RGB on `tclear`, `tcell`, `tputs`, `sprite_px`, `circle`, `#rgb`, `rgba()`, and `vmsdk`'s hardcoded `"#ffd166"` text cursor → **fixed (`0` non-amber pixels verified in Chrome)**.
2. `profile.spell` hardcoded `x=348` (clipping completely off-screen on `320×200` spells like `tiny_1kb` & `invaders`) and got wiped out by `_vmsdk-flush-text!` on text-mode spells (`mode40`, `xray`) → **fixed (adaptive `vw`/`vh` + `tputs` text-mode path + `reg_list`)**.
3. `wasmModCache` was unbounded, `wasmInstances` silently FIFO-evicted live handles, and `hostPorts.cas "put"` called DOM `renderVfsTree()` directly → **fixed (64-entry LRU, `wasm "drop"` + `dispose!`, decoupled dirty flag)**.
4. `--pages` `jitFractalCas` & `amberJitMandelCas` embedded symbolic `#! scheme` / `#! tiny-c` inside `manifest.cas_chains` → **fixed (100% pure `/c/<sha256>`)**.

---

## Part B — Five-Axis Split Gate Audit of "The Black Hole" (*O Pulo do Gato*)

| Subsystem | Verdict | Architectural Boundary |
|---|---|---|
| **Sea drivers (`gh:`, `ces:`, `web:`, `alias`, `catalog`, CES publish)** | **SUCK INTO SPELL** | User-space naming & workflow grammar (`sea.spell`) over domain-free `net` + `cas` + `chan`. |
| **Multi-Window WM, Sea Explorer, Sea Graph, X-Ray** | **SUCK INTO SPELL** | PID 0 `shell.spell` spawning child windows via `surface "sub"` and child processes via `proc "spawn"`, inspecting via `proc "stat"`. |
| **URL hash sharing (`#play=`, `#s=`, `#gh=`, `#c=`)** | **SPLIT** | Codec/format in Spell; `location.hash` & clipboard as shell-only host pin. |
| **Conjure AI authoring** | **SPLIT** | Prompting/tongue-introspection/spawn workflow in `conjure.spell`; **BYOK API keys NEVER leave Host Custody Broker (`pin "ai"`)**. |
| **Process/VM Isolation, Fuel/WASM Watchdog, SSRF/Origin Policy, `E_INTEGRITY`** | **NEVER IN SPELL** | Irreducible host substrate security boundary (Event Horizon). |
| **Untamperable Trust Chrome & Escape/Kill Chord** | **NEVER IN SPELL** | Thin host-owned border outside all guest surface pixels displaying true provenance & active pins. |
| **Rich Accessible UTF-8 Code Editor (`<textarea>`, IME, clipboard)** | **DEFER ("True, not now")** | Keep native/DOM text input surface until a real vector text surface earns replacing it. |

---

## Part C — The Six Orthogonal Core Pins

All three remaining split-brains (`crt` vs `wasm`, JS `preResolveSea` vs `sea.shimu`, single canvas vs multi-window/multi-process local cloud) collapse cleanly onto **6 core pins**:
1. **`surface`** — unified pixel DMA (`blit`), vector/text (`draw`), composable post-filter (`filter`), atomic `present`, per-surface `poll`, and child window/tile spawning (`sub`).
2. **`wasm`** — pure fuel-bounded compute (`cc`, `compile`, `call`, `mem-read`, `mem-write`, `drop`), zero graphics.
3. **`proc`** — isolated child Spell process lifecycle (`spawn` with strict $P_{\text{child}} \preceq P_{\text{parent}}$, `stat`, `kill`).
4. **`chan`** — bounded capability channels (`new`, `send`, `recv`, `close`) unifying parent↔child IPC, async replies, and cross-tab rooms.
5. **`cas`** — synchronous local host-verified Content-Addressed Store (`get`, `put`, `has?`, `list`).
6. **`net`** — origin-allowlisted async HTTP (`req` delivering replies onto a `chan`), killing `preResolveSea` without requiring browser JSPI.

*(Full ABI specification and Event Horizon contract recorded in `docs/architecture/16-LOCAL-CLOUD-7PIN-ABI.md`; see `docs/CURRENT.md` for the live 8-pin runtime.)*
