# Landmark 06 — Live `Spell → Shimu → C99 → WASM32` AOT Floor (`5.25 ms/f` Mandelbrot, `1.52 ms/f` Lua Life, `0.25 ms` BF)

*Recorded: 2026-12-24 · Status: Live at [`https://fcecin.github.io/spell/`](https://fcecin.github.io/spell/) · Verified against committed `.spell` sources in Node V8 + headless Chrome*

> **Why this landmark matters:** Landmark #5 proved 11 distinct languages on one 8-line bootloader, and profiling exposed the exact cost of double/quadruple AST tree-walking on Shimu (`376.5 ms/f` on Tiny-C Mandelbrot, `85.5 ms/f` on Mini-Lua Life, `281 ms` on Brainfuck Sierpinski). Landmark #6 wires **`pin "compute"`** directly to V8 TurboFan / SpiderMonkey Ion / JSC FTL via `shimu.wasm`'s built-in `(cc/compile ... (map "target" "wasm32" "preamble" false))`, turning `#!` tongues into **live client-side WASM32 AOT compilers** with bounds-checked `surface "blit"` and a content-addressed RAM build cache.

---

## Pure Zero-Alias `#c=` Live Deep-Links (Fetched Over HTTP/2, Compiled Live in Client RAM)

- **320×200 Mandelbrot HD (upscaled crisp 2× to 640×400, `#! c-wasm` → `5,359 B .wasm` @ `5.25 ms/f`):**
  [`https://fcecin.github.io/spell/`](https://fcecin.github.io/spell/) (`mandelbrot_hd.c.spell`)
- **160×100 (16,000-Cell) Lua Conway's Life (`#! lua-wasm` → `9,297 B .wasm` @ `1.52 ms/f`):**
  [`https://fcecin.github.io/spell/`](https://fcecin.github.io/spell/) (`life_hd.lua.spell`)
- **0.25 ms Brainfuck Sierpinski JIT (`#! bf-wasm` → `5,121 B .wasm`):**
  [`https://fcecin.github.io/spell/`](https://fcecin.github.io/spell/) (`sierpinski_jit.bf.spell`)

---

## Measured Compute Headroom (Node V8 WASM32 against Committed `.spell` Sources)

*(Method: compiled the exact committed `.spell` sources via Shimu `cc/compile` → `wasm32`, warmed up 10 iterations, and averaged 100–200 frames in Node V8 on Linux x86-64. Browser display presentation is paced by a fixed-timestep `60 Hz` accumulator; FPS figures denote uncapped per-frame compute headroom `1000 / ms_per_frame`. Note that the interpreted baselines are our own Tiny-C / Mini-Lua / Brainfuck AST interpreters running on Shimu, and `mandelbrot_hd.c.spell` also applies an O(1) main-cardioid & period-2 bulb reject that the tiny baseline did not implement.)*

| World | Interpreted Baseline (AST on Shimu) | Live WASM32 AOT (`pin "compute"`, committed source) | Compiled `.wasm` | Throughput Ratio vs. Baseline |
|---|---|---|---|---|
| **Mandelbrot** ([`mandelbrot_hd.c.spell`](../../ext/spell/spells/mandelbrot_hd.c.spell) on [`c-wasm.spell`](../../ext/spell/spells/c-wasm.spell)) | `48×28` (`1,344` px) @ **376.5 ms/f** (`2.6 FPS`) | **`320×200` (`64,000` px = `47.6×` more pixels, 2× crisp upscale to 640×400, 64-bit `long` zoom, 40 iters, cardioid/bulb skip)** @ **`5.25 ms/f` (`~190 FPS` headroom)** | `5,359 B` (`0.60 ms` V8 compile, RAM cached) | **`~3,415×`** pixel throughput (`(376.5/5.25) × (64000/1344)`) |
| **Conway's Life in Lua** ([`life_hd.lua.spell`](../../ext/spell/spells/life_hd.lua.spell) on [`lua-wasm.spell`](../../ext/spell/spells/lua-wasm.spell)) | `32×18` (`576` cells) @ **85.5 ms/f** (`11 FPS`) | **`160×100` (`16,000` cells = `27.8×` bigger + phosphor trails)** @ **`1.52 ms/f` (`~659 FPS` headroom)** | `9,297 B` (`0.44 ms` V8 compile) | **`~1,563×`** cell throughput (`(85.5/1.52) × (16000/576)`) |
| **Brainfuck Sierpinski** ([`sierpinski_jit.bf.spell`](../../ext/spell/spells/sierpinski_jit.bf.spell) on [`bf-wasm.spell`](../../ext/spell/spells/bf-wasm.spell)) | `127` ops / `257,761` steps in **281 ms** | Optimizing RLE + `[-]` BF→C99→WASM32 + `E_FUEL` guard: **`0.25 ms`** (`1,552 B` exact match!) | `5,121 B` (`0.96 ms` V8 compile) | **`~1,124×`** |
| **Adversarial `+[]` BF loop** | `E_FUEL` halt in Shimu | Deterministic **`E_FUEL HALT`** at `2,000,001` loop ticks inside compiled `.wasm` (plus main-thread Worker wall-clock watchdog for arbitrary C loops) | Valid `.wasm` | Zero tab freeze / OOM |

---

## What Was Built

1. **Separated `compute` + `surface` Pins ([`host/worker_src.js`](../../host/worker_src.js) + [`host/runtime_src.js`](../../host/runtime_src.js)):**
   - **`compute`** (`compile-c`, `has-exec?`, `compile`, `call`, `read`, `write-i32`, `drop`): pure zero-graphics WASM32 compilation and execution inside the isolated Web Worker, with pre-instantiation memory-section validation (injecting a hard `256`-page / `16 MiB` maximum whenever a binary omits `max`).
   - **`surface "blit"`**: bounds-checked RGBA32 copy from child WASM linear memory into a transferable `Uint8ClampedArray` shipped to the main thread's `ImageData` + nearest-neighbor crisp upscale + HUD compositing.
   - **Content-Addressed RAM Build Cache:** compiled `WebAssembly.Module` instances are keyed by `SHA-256(\x00asm bytes)` inside the Worker — re-booting the same binary hits RAM cache in `0 ms`.
2. **Three Live Client-Side Compilers ([`ext/spell/spells/`](../../ext/spell/spells/)):**
   - [`c-wasm.spell`](../../ext/spell/spells/c-wasm.spell): C99 → `cc/compile (wasm32)` → `\x00asm` → `surface "blit"`.
   - [`lua-wasm.spell`](../../ext/spell/spells/lua-wasm.spell): Pure Lua (`array(N)`, `function`, `local`, 2/3-arg `for`, `while`, `if/elseif/else`, `rgba`) → C99 → `cc/compile (wasm32)` → `\x00asm`.
   - [`bf-wasm.spell`](../../ext/spell/spells/bf-wasm.spell): Optimizing Brainfuck (`+++` RLE, `>>>` RLE, `[-]` clear-loop folding, deterministic `E_FUEL` loop guard) → C99 → `cc/compile (wasm32)` → `\x00asm`, drawing through `pin "crt"` so `#! amber-crt` curried composition still works transparently.
3. **Verification:**
   - [`lab/exp18_wasm_jit.shimu`](../../lab/exp18_wasm_jit.shimu) wired into `./dev.sh test`: compiles all 3 tongues and executes their `.wasm` output in real Node `WebAssembly.Instance`, verifying exact `320×200` Mandelbrot pixels, `160×100` Lua Life cells, Sierpinski `*` output, and `+[]` fuel-halt `rc=-1`.
   - Headless Chrome CDP verification (`0` console/network errors) confirms live rendering across both `web/` and `magic/`.
