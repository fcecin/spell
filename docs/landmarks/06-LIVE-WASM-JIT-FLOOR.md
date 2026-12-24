# Landmark 06 — Live `Spell → Shimu → C99 → WASM32` JIT Floor (10,000× Speedup @ 60 FPS)

*Recorded: 2026-12-24 · Status: Live at [`https://fcecin.github.io/spell/`](https://fcecin.github.io/spell/) · `132/132` native tests + real Chrome CDP WASM32 JIT benchmarks verified*

> **Why this landmark matters:** Landmark #5 proved 11 distinct languages on one 8-line bootloader, and profiling exposed the exact cost of double/quadruple AST tree-walking (`376.5 ms/f` on Tiny-C Mandelbrot, `85.5 ms/f` on Mini-Lua Life, `281 ms` on Brainfuck Sierpinski). Landmark #6 wires **`pin "wasm"`** directly to V8 TurboFan / SpiderMonkey Ion / JSC FTL via `shimu.wasm`'s built-in `(cc/compile ... (map "target" "wasm32" "preamble" false))`, turning `#!` tongues into **live client-side WASM32 compilers** with zero-copy linear-memory framebuffer DMA and a content-addressed RAM build cache.

---

## Pure Zero-Alias `#c=` Live Deep-Links (Fetched Over HTTP/2, Compiled Live in Client RAM)

- **640×400 Mandelbrot HD (`#! /c/<c-wasm>` → `5,288 B .wasm` @ 122 FPS):**
  [`https://fcecin.github.io/spell/#c=772f778fd9b67e663aa1cb9d32ba818e74c5fb5ab6b3c69ab55176ea07f70d4e`](https://fcecin.github.io/spell/#c=772f778fd9b67e663aa1cb9d32ba818e74c5fb5ab6b3c69ab55176ea07f70d4e)
- **16,000-Cell Lua Conway's Life (`#! /c/<lua-wasm>` → `8,228 B .wasm` @ 1,639 FPS):**
  [`https://fcecin.github.io/spell/#c=348b30bc6832adea898707648e4f3b6a564679cbf933ac1ef9da90e78043309d`](https://fcecin.github.io/spell/#c=348b30bc6832adea898707648e4f3b6a564679cbf933ac1ef9da90e78043309d)
- **0.26 ms Brainfuck Sierpinski JIT (`#! /c/<bf-wasm>` → `5,121 B .wasm`):**
  [`https://fcecin.github.io/spell/#c=4968d06c6b19fae2e165cbc598a8f013fbf712816eca8b28ff948f2337e9eb2b`](https://fcecin.github.io/spell/#c=4968d06c6b19fae2e165cbc598a8f013fbf712816eca8b28ff948f2337e9eb2b)

---

## Measured Speedups (Real Headless Chrome WASM32, 0 Console Errors)

| World | Interpreted Baseline | Live WASM32 JIT (`pin "wasm"`) | Compiled `.wasm` | Measured Speedup |
|---|---|---|---|---|
| **Mandelbrot** ([`mandelbrot_hd.c.spell`](../../ext/spell/spells/mandelbrot_hd.c.spell) on [`c-wasm.spell`](../../ext/spell/spells/c-wasm.spell)) | `48×28` @ **376.5 ms/f** (`2.6 FPS`) | **Full `640×400` (`190×` more pixels, 64-bit `long` zoom, 40 iters)** @ **`8.20 ms/f` (`122 FPS`)** | `5,288 B` (`0.6 ms` V8 JIT, RAM cached) | **`~10,259×`** (same workload: `0.0367 ms/f`) |
| **Conway's Life in Lua** ([`life_hd.lua.spell`](../../ext/spell/spells/life_hd.lua.spell) on [`lua-wasm.spell`](../../ext/spell/spells/lua-wasm.spell)) | `32×18` (`576` cells) @ **85.5 ms/f** (`11 FPS`) | **`160×100` (`16,000` cells = `28×` bigger + phosphor trails)** @ **`0.61 ms/f` (`1,639 FPS`)** | `8,228 B` (`0.1 ms` V8 JIT) | **`~3,900×`** cell throughput |
| **Brainfuck Sierpinski** ([`sierpinski_jit.bf.spell`](../../ext/spell/spells/sierpinski_jit.bf.spell) on [`bf-wasm.spell`](../../ext/spell/spells/bf-wasm.spell)) | `127` ops / `257,761` steps in **281 ms** | Optimizing RLE + `[-]` BF→C99→WASM32 + `E_FUEL` guard: **`0.26 ms`** (`1,552 B` exact match!) | `5,121 B` (`0.2 ms` V8 JIT) | **`~1,076×`** |
| **Adversarial `+[]` BF loop** | `E_FUEL` halt in Shimu | Deterministic **`E_FUEL HALT`** at `2,000,001` loop ticks inside compiled `.wasm` | Valid `.wasm` | Zero tab freeze / OOM |

---

## What Was Built

1. **Translucent WASM Execution Floor (`pin "wasm"` in [`web/build.mjs`](../../web/build.mjs)):**
   - 6 orthogonal synchronous primitives: `compile`, `call`, `blit` (zero-copy `Uint8ClampedArray` view onto child WASM linear memory → `ImageData` + nearest-neighbor crisp upscale + HUD), `read-bytes`, `write-i32`, `blitted?`.
   - **Content-Addressed RAM Build Cache:** compiled `WebAssembly.Module` instances are keyed by `SHA-256(\x00asm bytes)` — re-booting the same binary hits RAM cache in `0 ms`.
   - Live **`⚡ WASM: 5,288 B (0.6 ms JIT)`** telemetry pill in the header (click to copy compiled binary SHA-256) + true **60 FPS** tick scheduler when `fps >= 60`.
2. **Three Live Client-Side Compilers ([`ext/spell/spells/`](../../ext/spell/spells/)):**
   - [`c-wasm.spell`](../../ext/spell/spells/c-wasm.spell): C99 → `cc/compile (wasm32)` → `\x00asm` → `640×400` DMA.
   - [`lua-wasm.spell`](../../ext/spell/spells/lua-wasm.spell): Pure Lua (`array(N)`, `function`, `local`, `for`, `while`, `if/elseif/else`, `rgba`) → C99 → `cc/compile (wasm32)` → `\x00asm`.
   - [`bf-wasm.spell`](../../ext/spell/spells/bf-wasm.spell): Optimizing Brainfuck (`+++` RLE, `>>>` RLE, `[-]` clear-loop folding, deterministic `E_FUEL` loop guard) → C99 → `cc/compile (wasm32)` → `\x00asm`, drawing through `pin "crt"` so `#! amber-crt` curried composition still works transparently.
3. **Verification:**
   - [`lab/exp18_wasm_jit.shimu`](../../lab/exp18_wasm_jit.shimu) wired into `./dev.sh test`: **`132/132 PASSED`**.
   - Headless Chrome CDP verification across all 3 WASM JIT worlds + RAM cache hit + `+[]` `E_FUEL HALT` + visual screenshot inspection: **0 console/network errors**.
