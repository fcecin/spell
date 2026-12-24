# 16 — The WASM Floor, Self-Bootstrapping, and Client-Side RAM Physics

*Recorded: 2026-12-24 · Origin: Profiling our multi-layer AST interpreters to the exact call count — and realizing Shimu's built-in `cc/compile (target: wasm32)` turns every browser tab's V8/Ion/FTL JIT into the Translucent Floor*

---

## 1. The Ground-Truth Profile (Why Double-Interpretation Hurts)

Before optimizing anything, we profiled `mandelbrot.c.spell`, `fractal.scm.spell`, and `life.lua.spell` across both native C (`shimu`) and Chrome `shimu.wasm`:

- **Canvas drawing (`present!`) was NOT the bottleneck** (`0.5–1.0 ms/f` = 0.2% of frame time).
- **WASM32 was NOT slower than Native C** (`shimu.wasm` beat native `shimu` by 10–25%).
- **99.8% of frame time was genuine multi-layer AST tree-walking:**
  - `mandelbrot.c.spell` (48×28): **7,156,790** `eval_node_inner` calls, **1,132,409** lexical `Env` allocations, **39,338,838** parent-env hops, and **89 full mark-sweep GCs** (`81 ms/f`) — **per single frame (`376.5 ms/f`)**.
  - `fractal.scm.spell` (4 layers): **5,683,964** `eval_node_inner` calls and **58 GCs** per frame (`227.1 ms/f`).
  - `life.lua.spell` (576 cells): **1,214,325** `eval_node_inner` calls and **15 GCs** per frame (`85.5 ms/f`).

---

## 2. The Mother Lode: `Spell → Shimu → C → WASM32` (and Self-Bootstrapping)

You don't have to hand-write Mike Pall's x86-64/ARM64 JIT compiler from scratch. Every browser tab already ships V8 TurboFan / SpiderMonkey Ion / JSC FTL behind `WebAssembly.instantiate`, and `shimu.wasm` **already ships a zero-dependency C99-to-WASM32 compiler (`cc/compile` with `target: "wasm32"`) inside its `core` capability**.

Instead of *interpreting* a language's AST on every frame, a `#!` language becomes a **compiler**:

```text
Spell (#! lang)  ──►  Shimu (or self-bootstrapped L-compiler.wasm)
                 ──►  C99 / \x00asm bytes (~5–8 KiB in ~1–8 ms inside client RAM)
                 ──►  pin "compute" (WebAssembly.Module + Instance, cached by SHA-256)
                 ──►  Bounds-checked RGBA32 transferable blit -> 640x400 Glass CRT targeting 60 Hz
```

### The Self-Bootstrapping Loop

Why write a compiler in your own Spell language?
1. **Stage 0 (Slow, runs once):** Write `L → C` (or `L → WASM`) in Shimu or in `L` itself interpreted slowly. Even if Stage 0 takes 300 ms once, it emits raw `\x00asm`.
2. **Stage 1 (Self-Bootstrap):** Feed `L-compiler.spell` into Stage 0 → out pops **`L-compiler.wasm`**, running on V8 TurboFan at native speed. Seal `L-compiler.wasm` at `/c/<sha256>` in the Sea. Nobody ever pays Stage 0 again, yet anyone can deterministically replay Stage 0 from plain text to verify the binary hash bit-for-bit.
3. **Stage 2 (60+ FPS Forever):** Every cartridge saying `#! L` compiles in `< 1 ms` and runs natively — and because `#!` decouples the cartridge from its execution engine, upgrading `#! tiny-c` or `#! bf` from an AST walker to a WASM JIT requires **zero edits to existing cartridges**.

---

## 3. Compiled WASM via `pin "compute"` (Beside `#!` and Shimu Floor)

Raw Shimu parentheses and compiled `.wasm` modules sit cleanly across the `SPELL/1` boundary:

- **Compiled `\x00asm` via `pin "compute"`:** `#!` compiler tongues (`#! c-wasm`, `#! lua-wasm`, `#! bf-wasm`) compile plain-text source to `.wasm` and execute it through `pin "compute"` (`WebAssembly.Module` + `Instance` with hard 16 MiB memory cap). *(Raw binary floor tapes are rejected with `E_FLOOR` by `Shimu-World/1`.)*
- **`#! <ref>` at Byte 0:** Delegates to `<ref>` (interpreter, `→ C → WASM` compiler, or curried OCap filter like `#! amber-crt`).
- **Anything else (e.g. `(defn ...)`):** Drops straight to the **Shimu Floor** (`shimu.wasm`) — raw Shimu parentheses work immediately whenever no `#!` above replaces the grammar.

---

## 4. Client-Side RAM & Honest Security Boundaries

- **The web server is completely outside the execution and security boundary.** A static host (`fcecin.github.io` or a `/c/` CES mirror) only serves read-only immutable tapes.
- **Read-only Sea + Read-write Client RAM:** Imported `/c/<sha256>` spells are immutable; live edits and compiled `.wasm` modules live purely in client RAM (cached by `SHA-256(wasm_bytes)`), becoming permanent only when explicitly sealed to a URL, GitHub, or CES.
- **Gas/Fuel (`E_FUEL`) is client anti-freeze / anti-OOM protection**, not server billing: our `bf-wasm.spell` compiler injects a deterministic `fuel_used > 2000000` guard directly inside the emitted `.wasm` loop so an adversarial `+[]` cartridge halts cleanly (`E_FUEL HALT`) without freezing the browser tab.
