# 18 — The Ribosome Collapse (Cutting Drift Without Losing Speed)

*Recorded: 2026-12-24 · Origin: Stepping back after our client-side C99→WASM32 AOT breakthrough to run a cold architectural scalpel over every line of incremental drift — without sacrificing a single millisecond of speed*

---

## 1. The Necessary Rhythm: Sprint to Breakthrough, Then Collapse the Drift

When solving a hard performance or bootstrapping problem, local patches accumulate fast: a 741-line multi-language god-file (`wasm-jit.spell`), hardcoded `"amber"` luminance math and `"profile"` sparkline drawing leaked down into the JS host, fixture-overfit global getters (`if contains "int zoom"`), a special-case `#! scheme` hack in `web/boot-spell!`, unconditional `machine.shimu` preloading on every boot, and 45 hardcoded filenames baked into the Ribosome sidebar.

Once the physics is proven, **you go back and burn the scaffolding without touching the invariant** (everything stays `0.7–3.3 ms/f`, `140/140` tests stay green).

---

## 2. What Collapsed (Exact Before → After)

| Smell / Drift | Before | After (Domain-Free Ribosome + Pure DNA) |
|---|---|---|
| **Multi-language god-file** | `wasm-jit.spell` (**741 LOC** hardcoding 4 languages + `reg_zoom`/`reg_depth` hacks) | **`wasm-jit.spell` = 16 LOC** pure OCap pin combinator (`no-aot: false`, `force-aot: true`). Every language owns its own AOT compiler (`tiny-c`, `mini-lua-aot`, `scheme-aot`, `bf-wasm`) sharing [`crt-rt.spell`](../../ext/spell/spells/crt-rt.spell) with generic brace-depth-0 C global discovery. |
| **Host `#! scheme` hack** | `web/boot-spell!` hardcoded `if starts-with "#! scheme"` | **Deleted.** [`scheme.spell`](../../ext/spell/spells/scheme.spell) (15 LOC) dispatches cleanly between `scheme-aot.spell` (AOT) and `scheme-spell0.spell` (`#! crt → #! spell0`) using only OCap `pins`. |
| **Hardcoded `"amber"` & `"profile"` in JS** | JS Ribosome contained P3 Amber RGB math and a hardcoded 40-bar profiler overlay | **Deleted.** `pin "wasm"` exposes only 6 domain-free primitives: `compile`, `call`, `blit` (with an optional generic 6-number luminance ramp `[r0, r1, g0, g1, b0, b1]`), `draw2d` (`rect`, `text`), unified `read` (`bytes`/`utf8`/`cstr`), and `write-i32`. `amber-crt.spell` passes its own ramp; `profile.spell` draws its own sparkline. |
| **Hardcoded sidebar shelves & tool buttons** | 5 hardcoded JS filename arrays + 4 hardcoded HTML buttons | **Deleted.** Parsed live from plain-text DNA [`catalog.spell`](../../ext/spell/spells/catalog.spell) (`@shelf` + `@tool`). Edit `catalog.spell` in the editor and press `Ctrl+Enter` to reshape the shelves and tool buttons live. |
| **Unconditional `machine.shimu` preload** | Parsed all 752 LOC of `spell0` compiler on every boot even for C/CSV/Lua/WASM | **Lazy-loaded inside [`spell0.spell`](../../ext/spell/spells/spell0.spell)** only when a `spell0` cartridge actually boots. |

---

## 3. Speed Invariant Verified After Collapse

Every benchmark stayed fast — and cleaner — after removing all host hacks:
- `mandelbrot.c.spell` (30× `Up`-spam to `zoom=6`): **`1.65 ms/f`** (0 crashes, `RAM hit #1` on reboot)
- `fractal.scm.spell` (10× `Up`-spam to `depth=4`): **`1.03 ms/f`**
- `life.lua.spell`: **`1.12 ms/f`** · `life_hd.lua.spell` (`16,000` cells): **`0.76 ms/f`**
- `mandelbrot_hd.c.spell` (deep zoom): **`3.27 ms/f`** · `sierpinski.bf.spell`: **`1,552 B` exact**
- 4-layer `#! profile → #! amber-crt → #! wasm-jit → #! tiny-c`: P3 Amber RGB `[48, 32, 4]` + live sparkline through a **100% domain-free Ribosome execution kernel** (`140/140` native tests + 0 Chrome console errors).
