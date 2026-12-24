# Landmark 05 — The 11-Language Zoo & Interactive `✦ Sea Graph` Constellation

*Recorded: 2026-12-24 · Status: Live at [`https://fcecin.github.io/spell/`](https://fcecin.github.io/spell/) · `118/118` native tests + dual-tier Chrome CDP verified (WASM32 & JS)*

> **Why this landmark matters:** Landmark #4 proved `SPELL/1` Level 1 and escaped `localhost`. Landmark #5 turns `spell` into a **touchable Language Zoo** of **11 distinct paradigms** running on the exact same 8-line bootloader and blank `640×400` glass canvas — including **Scheme with R5RS Proper Tail Calls bootstrapped inside `spell0`** — paired with an interactive **`✦ Sea Graph`** SVG constellation that lights up the exact spine of languages and bytes you are standing on.

---

## Pure Zero-Alias `#c=` Live Deep-Links (Fetched Over HTTP/2, SHA-256 Verified)

- **4-Layer Bootstrapped Scheme (`#! /c/<scheme> → #! /c/<crt> → #! /c/<spell0>`):**
  [`https://fcecin.github.io/spell/#c=bf779b5bd16b7ccecfdf507cc95b75c0e99c6d86af38cc89027f9f7269764045`](https://fcecin.github.io/spell/#c=bf779b5bd16b7ccecfdf507cc95b75c0e99c6d86af38cc89027f9f7269764045)
- **Fixed-Point Tiny-C Mandelbrot (`#! /c/<tiny-c>`):**
  [`https://fcecin.github.io/spell/#c=74cb2710e46fb2be783048be3f8be66254e7cf59420a9361402828ef648fe530`](https://fcecin.github.io/spell/#c=74cb2710e46fb2be783048be3f8be66254e7cf59420a9361402828ef648fe530)
- **Full 34-Node Sea Browser + `✦ Sea Graph`:**
  [`https://fcecin.github.io/spell/`](https://fcecin.github.io/spell/)

---

## The 7 New Zoo Languages (Alongside CSV, Markdown, Forth, Arcade/Forms)

All 7 languages live in [`ext/spell/spells/`](../../ext/spell/spells/) and are verified headlessly in [`lab/exp17_language_zoo.shimu`](../../lab/exp17_language_zoo.shimu) (`24/24 PASSED`, including 5-layer `#! amber-crt` curried composition) and live in headless Chrome (WASM32 + JS, 0 console errors):

| World Cartridge | Language (`#!`) | Stack Depth | What It Proves |
|---|---|---|---|
| [`fractal.scm.spell`](../../ext/spell/spells/fractal.scm.spell) | [`scheme.spell`](../../ext/spell/spells/scheme.spell) (`#! crt`) | **4 layers** (`[wasm32] › spell0 › crt › scheme › fractal.scm`) | Real lexical-closure Scheme with R5RS Proper Tail Calls **bootstrapped inside `spell0`** via `reader "("`. Interactive Sierpinski depth `0..4` (`Up`/`Down`), `891 B` Play URL. |
| [`life.lua.spell`](../../ext/spell/spells/life.lua.spell) | [`mini-lua.spell`](../../ext/spell/spells/mini-lua.spell) | 2 layers | Recursive-descent Lua with mutable table heap (`{}`). Live clickable Conway's Game of Life (`Space`, `S`, `G`, `R`, `C`) at `3.5 ms/f`. |
| [`mandelbrot.c.spell`](../../ext/spell/spells/mandelbrot.c.spell) | [`tiny-c.spell`](../../ext/spell/spells/tiny-c.spell) | 2 layers | Recursive-descent C (`int`, `void`, `for`, `while`, `if/else`, globals). Interactive fixed-point Mandelbrot (`Up`/`Down` zoom, `Left`/`Right` pan, `R` reset). |
| [`spiro.logo.spell`](../../ext/spell/spells/spiro.logo.spell) | [`logo.spell`](../../ext/spell/spells/logo.spell) | 2 layers | Classic Logo Turtle (`TO...END`, `REPEAT`, `FD`/`BK`/`RT`/`LT`, `HOME`, `COLOR`). Live twist/zoom mandala (`222` segments, `2.1 ms/f`, `377 B` Play URL). |
| [`heist.tracker.spell`](../../ext/spell/spells/heist.tracker.spell) | [`tracker.spell`](../../ext/spell/spells/tracker.spell) | 2 layers | Plain-text 4-channel chiptune song (`TITLE`, `BPM`, `CH1..CH4`). Clickable 16-step neon sequencer + VU spectrum + WebAudio synth (`325 B` Play URL). |
| [`sierpinski.bf.spell`](../../ext/spell/spells/sierpinski.bf.spell) | [`bf.spell`](../../ext/spell/spells/bf.spell) | 2 layers | Pure 127-op Brainfuck running `257,761` steps to halt cleanly on a live 256-cell visual memory tape (`1.9 ms/f`, `357 B` Play URL). |
| [`bounce.bas.spell`](../../ext/spell/spells/bounce.bas.spell) | [`basic.spell`](../../ext/spell/spells/basic.spell) | 2 layers | 1981 line-numbered BASIC (`LET`, `FOR/NEXT`, `IF/THEN`, `GOTO`, `PLOT`, `LINE`, `PRINT`). Live bouncing graphic curves (`62` draws, `SUM=55`). |

---

## Interactive `✦ Sea Graph` Constellation

Click **`✦ Sea Graph`** inside the Sea Browser (`web/index.html` or `https://fcecin.github.io/spell/`) to swap the left code pane into a live SVG DAG of all **34 spells** anchored to `[wasm32 floor]`:

- Golden bezier curves trace the **exact active ancestor spine** of the running world (`STANDING ON: fractal.scm.spell · 4 layers (13,010 B leveraged from 34-node Sea)`).
- Click any **world node** to boot it immediately and watch the glowing spine leap across the Sea.
- Click any **language/driver node** to jump straight into its source code.

---

## 3 Root Flaws Uncovered in `machine.shimu`

Pressuring `spell0` with a self-bootstrapped Scheme interpreter surfaced three real flaws in [`ext/spell/machine.shimu`](../../ext/spell/machine.shimu), all fixed and regression-tested:

1. `reader` now accepts quoted non-word prefixes (`reader "(" { ... }`).
2. `_read-string` now decodes `\r` (`114`) instead of silently turning `"\r"` into `"r"`.
3. `parse-if` / `eval-stmts` now compile `if / else if / else` chains into an O(1)-stack flat branch list instead of O(N) nested AST frames.
