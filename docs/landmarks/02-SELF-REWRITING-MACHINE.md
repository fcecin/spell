# Landmark 02 — The Self-Rewriting UTF-8 Machine on Shimu's Native VM-SDK

*Recorded: 2026-12-23 · Status: Working native Wayland/X11/Cocoa/Win32 + headless CI milestone · Zero browser, zero HTML, zero external SDL*

> **Why this landmark matters:** Landmark #1 ran inside Chrome. Landmark #2 strips away the web browser completely to prove what **`spell` itself** can do on raw hardware silicon: one bounded `640×420` native Shimu window (`20px` unhijackable **Bezel** + `640×400` **CRT Glass**) driven by a **100% domain-blind self-rewriting UTF-8 virtual machine**.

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

### Inside the Live Window (`640×420` — One Native Window, Zero Browser)
Click the top 20px **Bezel** tabs or press **`F1`–`F4`** (`F12` or `[X]` to close):

| Key / Tab | Cartridge (`.spell`) | Vertical `#!` Lineage | Hardware Mode | What It Proves |
|---|---|---|---|---|
| **`F1`** | `spells/invaders.spell` | `invaders.spell` → `arcade.spell` → Byte-0 seed | `video 320×200` (2× CRT) | `arcade.spell` invents a **character-level `sprite` reader macro** that eats multi-line ASCII pixel art straight off the UTF-8 tape (`sprite squid #ff6b9d ... end`). Playable Space Invaders (`Left`/`Right` or `A`/`D`, `Space` to fire, `R` to restart) + synth bleeps at **`3 ms/frame`**. |
| **`F2`** | `spells/sheet.spell` | `sheet.spell` → `forms.spell` → Byte-0 seed | `video 640×400` (1× VGA) | Exact same machine morphs into a Motif/Win95 **Forms toolkit** (`forms.spell` invents `button` reader macro + 3D beveled panels + hit-testing). Click cells or buttons (`+1 Qty`, `Budget`, `Clear`), type numbers or `=SUM(D1:D4)` / `=B1*C1` formulas + `Enter` at **`8 ms/frame`**. |
| **`F3`** | `spells/xray.spell` | `xray.spell` → Byte-0 seed | `text 80×25` (IBM VGA `8x16`) | **Live Machine X-Ray** inspecting whichever machine you were just using: vertical `#!` lineage, live installed character `readers`, dynamically invented `opcodes`, live RAM `registers`, and (`Tab`) scrollable raw UTF-8 tape at **`7 ms/redraw`**. |
| **`F4`** | `spells/mode40.spell` | `mode40.spell` → Byte-0 seed | `text 40×25` (chunky `8x8`@2×) | Proves a **single-character UTF-8 reader macro (`reader @`)**: `@3,2,#ff6b9d HELLO` becomes native machine syntax from the very next byte onward. Move cursor + `Space` to stamp `*`. |

---

## Honest Findings — What Building This Taught Us About `spell`

1. **Zero domain leakage really works — and it is fast.**
   Not a single line of Space Invaders, Forms, buttons, or Spreadsheet logic exists in [`ext/spell/machine.shimu`](../../ext/spell/machine.shimu) or [`ext/spell/vmsdk.shimu`](../../ext/spell/vmsdk.shimu). Measured headlessly on Shimu's native C runtime:
   - `invaders.spell` (`320×200`): **`3 ms/frame`** (~330 FPS headroom)
   - `sheet.spell` (`640×400` Forms): **`8 ms/frame`** (~125 FPS headroom)
   - `xray.spell` (`80×25` IBM VGA): **`7 ms`** full redraw + present
   - `test_machine.shimu`: **`24/24 PASSED`** (including laser-hits-invader gameplay, Forms button click recalculating `=SUM(D1:D4)` from `7300` → `9550`, live X-Ray introspection, `@` macro, and `E_FUEL` halting an infinite loop).

2. **Empirical PL Discovery #1 — Phase Separation (`tape.emit`) Is Mandatory.**
   Our first draft of `mode40.spell` mutated a machine register (`add_at`) directly inside `reader @ { ... }` at read time — and immediately crashed (`unbound register '_banner_ops'`) because `reg _banner_ops` had been parsed into AST to execute later at eval time! Switching `reader @` and `reader button` to emit source via **`tape.emit`** fixed it cleanly. This empirically proved why Lisp/Nim reader macros must distinguish **read-time expansion** from **eval-time execution**.

3. **Empirical PL Discovery #2 — The Exact Seam Between VM-SDK Silicon and `.spell` Tongues.**
   Double-interpreting per-pixel `hw.pixel` loops every frame would crawl; letting `arcade.spell`'s `sprite` reader macro stamp ASCII art *once* into a VM-SDK hardware sprite framebuffer (`hw.sprite_new` / `hw.sprite_draw`) + batching contiguous `(fg, bg)` runs in `vmsdk/text` turned pure `.spell` rendering into 3–8 ms/frame. Hardware silicon owns fast blits, text-cell flushing, audio PCM, and the 20px unhijackable bezel; `.spell` owns syntax, sprites, widgets, formulas, and worlds.

4. **Empirical PL Discovery #3 — What `spell` Still Needs Next.**
   - **Live tape editing inside X-Ray (`F3`):** Right now `xray.spell` reads the live UTF-8 tape read-only. Making the 80×25 X-Ray buffer live-editable (tweak an alien sprite or a button coordinate right on the tape and re-cast the machine live!) closes the full self-bootstrapping loop on bare Shimu silicon.
   - **First-class reflective records inside `.spell`:** Bring the generative `record/define` + `(fields ...)` reflection proved in Landmark #1 (`scratch_01_engine_v2.js`) into `machine.shimu` so spells can auto-derive Forms, spreadsheets, and binary codecs from one struct declaration.
   - **Byte-0 `#! cas:<sha256>` sealing over CES/Lichen:** Right now `#! arcade` resolves from `spells/`; next step is resolving sealed `/c/<sha256>` tongues directly via Shimu's `base/lib/ces` and `base/lib/lichen`!
   - **Hosting the exact same machine in `wasm32` / Browser `<canvas>` (The Grand Unification of Landmarks #1 and #2):** Because the entire machine talks ONLY to the bounded `640×420` VM-SDK (`gfx/*` + `audio/*` + `key`/`mouse`), compiling Shimu's C99 VM to `wasm32` (or running it on Shimu's existing `01_engine.js` `gfx/*` + WebAudio browser runtime!) puts this **exact pixel-for-pixel self-rewriting CRT** inside any browser Chalk Circle or standalone offline `.html` — zero HTML/CSS pollution, identical `.spell` cartridges across Linux Wayland, macOS, Windows, `wasm32` Web, and Headless CI!
