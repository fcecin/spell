# Landmark 02 — The Self-Rewriting UTF-8 Machine on Shimu's Native VM-SDK

*Recorded: 2026-12-23 · Status: Working native Wayland/X11/Cocoa/Win32 + headless CI milestone · Zero browser, zero HTML, zero external SDL*

> **Why this landmark matters:** Landmark #1 ran inside Chrome. Landmark #2 strips away the web browser completely to prove what **`spell` itself** can do on raw hardware silicon: one pure **`640×400` raw glass** window — **zero etched bezel, zero hardcoded chrome** — driven by a **100% host- & domain-blind self-rewriting UTF-8 virtual machine**. Pixel `(0, 0)..(639, 399)` belongs completely to whatever `.spell` boots on the machine.

---

## Launch Live or Run Headless CI

```sh
# From a clone of fcecin/spell:
./dev.sh machine              # Opens the live native window (Wayland/X11/Cocoa/Win32)
./dev.sh test                 # Runs deterministic headless CI suite + FPS benchmarks

# Or installed cleanly via Shimu 0.2.1+ sparse subdir install (~12–40 KiB, zero lab/docs):
shimu -x ext add https://github.com/fcecin/spell.git#ext/spell
shimu -x ext run spell machine
shimu -x ext run spell test
```

### Inside the Pure `640×400` Glass Window (Zero Etched Chrome, Zero Browser)
Zero hardcoded tabs or bars are painted onto the screen. In the default native showcase (`./dev.sh machine`), host hotkeys **`F1`–`F4`** swap between 4 bundled cartridges (`F12` closes); with `--spell <file>` or in the browser workbench ([`web/index.html`](../../web/index.html)), every pixel and keystroke belongs 100% to the booted spell:

| Key / Tab | Cartridge (`.spell`) | Vertical `#!` Lineage | Hardware Mode | What It Proves |
|---|---|---|---|---|
| **`F1`** | `spells/invaders.spell` | `invaders.spell` → `arcade.spell` → Byte-0 seed | `video 320×200` (2× CRT) | `arcade.spell` invents a **character-level `sprite` reader macro** that eats multi-line ASCII pixel art straight off the UTF-8 tape (`sprite squid #ff6b9d ... end`). Playable Space Invaders (`Left`/`Right` or `A`/`D`, `Space` to fire, `R` to restart) + synth bleeps at **`3 ms/frame`**. |
| **`F2`** | `spells/sheet.spell` | `sheet.spell` → `forms.spell` → Byte-0 seed | `video 640×400` (1× VGA) | Exact same machine morphs into a Motif/Win95 **Forms toolkit** (`forms.spell` invents `button` reader macro + 3D beveled panels + hit-testing). Click cells or buttons (`+1 Qty`, `Budget`, `Clear`), type numbers or `=SUM(D1:D4)` / `=B1*C1` formulas + `Enter` at **`8 ms/frame`**. |
| **`F3`** | `spells/xray.spell` | `xray.spell` → Byte-0 seed | `text 80×25` (IBM VGA `8x16`) | **Live Machine X-Ray** inspecting whichever machine you were just using: vertical `#!` lineage, live installed character `readers`, dynamically invented `opcodes`, live RAM `registers`, and (`Tab`) scrollable raw UTF-8 tape at **`7 ms/redraw`**. |
| **`F4`** | `spells/mode40.spell` | `mode40.spell` → Byte-0 seed | `text 40×25` (chunky `8x8`@2×) | Proves a **single-character UTF-8 reader macro (`reader @`)**: `@3,2,#ff6b9d HELLO` becomes native machine syntax from the very next byte onward. Move cursor + `Space` to stamp `*`. |

---

## Honest Findings — What Building This Taught Us About `spell`

1. **Zero domain AND host leakage really works (`pin` Header + 8-Line Userland `crt.spell` Driver).**
   After cutting ALL 16 hardcoded `hw.*` opcodes out of [`ext/spell/machine.shimu`](../../ext/spell/machine.shimu) and replacing them with **one single capability pin boundary (`pin <port> <cmd> args...` + `sys.pins`)**, the machine kernel itself knows ZERO about pixels, fonts, audio, networks, or AI:
   - **0-pin sealed VM:** `(spell-machine/new spells-dir)` runs custom self-rewriting `reader` + `opcode` spells purely in memory, reports `sys.pins == ()`, and fails closed with `E_NO_PIN` if a spell attempts `pin "crt" ...`.
   - **Non-GUI `"stdio"` pin:** Mounting a 3-line Unix text-filter pin runs a custom `>` reader spell with zero `vmsdk.shimu`; calling `unmount! "stdio"` immediately revokes access (`E_NO_PIN`).
   - **Pure `.spell` CRT device driver ([`ext/spell/spells/crt.spell`](../../ext/spell/spells/crt.spell)):** 8 lines of pure UTF-8 `.spell` (`reader hw.`) compile `hw.<cmd> args...` straight into `pin "crt" "<cmd>" args...` at read time!
   - `test_machine.shimu`: **`32/32 PASSED`** (0-pin sealed VM, `stdio` pin + revocation, `#!` metamorphosis, Space Invaders gameplay, Forms Sheet `7300 -> 9550 -> 5800`, 80×25 X-Ray showing `Pins: [crt]` + `hw. [crt.spell]`, 40×25 `@` macro, and `E_FUEL` infinite-loop guard).

2. **Empirical PL Discovery #1 — Phase Separation (`tape.emit`) Is Mandatory.**
   Our first draft of `mode40.spell` mutated a machine register (`add_at`) directly inside `reader @ { ... }` at read time — and immediately crashed (`unbound register '_banner_ops'`) because `reg _banner_ops` had been parsed into AST to execute later at eval time! Switching `reader @` and `reader button` to emit source via **`tape.emit`** fixed it cleanly.

3. **Empirical PL Discovery #2 — Device Drivers Must Be Compile-Time Reader Macros, NOT Runtime Wrapper Opcodes (Real Benchmarks!).**
   Moving `hw.*` out of `machine.shimu` into userland `crt.spell` immediately exposed two subtle traps when we measured real frame times:

   | `crt.spell` Driver Strategy | Native C `invaders` | Native C `sheet` | Native C `xray` | Chrome JS `invaders` | Chrome JS `sheet` | What Happened |
   |---|---|---|---|---|---|---|
   | Hardcoded `hw.*` in kernel (before) | `3 ms/f` | `8–9 ms/f` | `7–8 ms` | — | — | Fast, but leaked graphics into the VM kernel |
   | 16 runtime `opcode hw.*` wrappers | `4 ms/f` | `16 ms/f` | `13 ms` | `40.4 ms/f` | `105.7 ms/f` | 2×–2.7× slowdown from per-draw call frames + `nil` optional-arg trap + 16 boilerplate ops cluttering X-Ray |
   | `reader hw.` char-by-char (`tape.peek`/`next`) | `17 ms/f` | `45 ms/f` | `43 ms` | — | — | **58,653 load steps** (`797 ms` load) bloated Shimu's C GC heap and dragged down later frames! |
   | **8-line `reader hw.` + 1-step `tape.stmt`** | **`6 ms/f`** | **`13 ms/f`** | **`10 ms`** | **`19.3 ms/f`** | **`39.2 ms/f`** | **594 load steps (`28 ms`), 2.1×–2.7× faster in Chrome, 0 boilerplate opcodes in X-Ray, 0 `nil` padding bugs!** |

   *Lesson:* Adding ONE domain-blind 1-step tape scanner primitive (`tape.stmt` — scan to `\n`, `;`, or `}` outside string quotes) gives userland device drivers (`crt.spell`, and later `ces.spell`, `room.spell`, `stdio.spell`) compile-time macro expansion directly into `pin` calls with zero runtime wrapper frames and zero GC bloat.

4. **Empirical PL Discovery #3 — Dual-Tier Shimu Browser Engine (`shimu.wasm` Tier 1 + `01_engine.js` Tier 0).**
   Running `machine.shimu` inside Shimu's plain-text JS tree-walker (`01_engine.js`) initially crawled at `139 ms/f` (**7 FPS**) on `sheet.spell` and `65 ms/f` (15 FPS) on `invaders.spell` due to triple interpretation + JS pixel copying + unthrottled `mousemove` + spinning 30×/sec on static spells.
   Rather than tossing Shimu overboard, compiling **Shimu's actual C99 VM (`src/c/*.c`) to `wasm32-wasi` (`dist/shimu.wasm`, `316 KiB` gzipped, `31 ms` boot, zero-copy `<canvas>` `ImageData` over `wasm.memory.buffer`)** + coalescing `mousemove` + event-driven redraw for non-ticking spells (`has-hook? "tick"`) transformed Chrome performance while running **100% unmodified `machine.shimu` + `vmsdk.shimu`**:
   - `tiny_1kb.spell`: `17.7 ms/f` → **`1.30 ms/f`** (**772 FPS** headroom, 13.6× faster)
   - `invaders.spell`: `65.5 ms/f` (15 FPS) → **`7.90 ms/f`** (**127 FPS** headroom, 8.3× faster)
   - `sheet.spell`: `139.3 ms/f` (**7 FPS**) → **`19.35 ms/f`** (**52 FPS** + **0% idle CPU**, 7.2× faster)
   - `mode40.spell`: `48.3 ms/f` (20 FPS) → **`3.97 ms/f`** (**252 FPS** headroom + **0% idle CPU**, 12.2× faster)
   - `01_engine.js` remains 100% intact as automatic Tier-0 fallback (and live-switchable via `?rt=js` or clicking the runtime pill).

5. **What `spell` Still Needs Next.**
   - **Live tape editing inside X-Ray (`F3`):** Right now `xray.spell` reads the live UTF-8 tape read-only. Making the 80×25 X-Ray buffer live-editable closes the full self-bootstrapping loop on bare Shimu silicon.
   - **First-class reflective records inside `.spell`:** Bring the generative `record/define` + `(fields ...)` reflection proved in Landmark #1 (`scratch_01_engine_v2.js`) into `machine.shimu` so spells can auto-derive Forms, spreadsheets, and binary codecs from one struct declaration.
   - **CES `/c/` & Lichen room pins (`ces.spell` / `room.spell`):** Mount `"cas"` and `"room"` pins through the exact same `pin <port> <cmd>` header (never hardcoded into `machine.shimu`!) so `#! cas:<sha256>` sealing and multiplayer rooms follow the exact same 8-line compile-time driver pattern as `crt.spell`.
