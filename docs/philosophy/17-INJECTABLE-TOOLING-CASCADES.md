# 17 — Injectable Tooling Cascades (`#! wasm-jit`, `#! profile`, `#! amber-crt`)

*Recorded: 2026-12-24 · Origin: Realizing that curried `#!` layers are not just syntax skins or toy pixel demos — you can inject an entire JIT compiler or live profiler directly into a language cascade as a single `#!` line*

---

## 1. Beyond Pixels and Sound: Tooling *Is* a Language Layer

Every mainstream toolchain hardcodes the boundary between "your language" and "the compiler / profiler / debugger." Those tools live outside the program in separate binaries, CLI flags, and build scripts.

In `SPELL/1`, because `#!` delegation is curried and capability-passing (`M(body, pins, param)`), **advanced systems tooling becomes an ordinary, composable `#!` layer** you can prepend to *any* spell:

```text
#! profile
#! amber-crt
#! wasm-jit
#! tiny-c
// ... completely unmodified mandelbrot.c.spell ...
```

Look at what each single line injects without touching a single character below it:

1. **`#! tiny-c`** — The program's language (pure C99).
2. **`#! wasm-jit`** — Intercepts the language below it, compiles it straight to `\x00asm` via `cc/compile (target: wasm32)`, caches the binary by SHA-256 in client RAM, and routes rendering through `pin "wasm"` — collapsing `mandelbrot.c.spell` from **`474.6 ms/f` → `2.87 ms/f` (`165×` in P3 amber, `0.94 ms/f` raw = `401×`)**, `fractal.scm.spell` (beta-reducing its `(make-palette ...)` higher-order closure factory!) from **`294.1 ms/f` → `0.78 ms/f` (`377×`, Depth-5 729 triangles in `0.96 ms/f`)**, `life.lua.spell` from **`85.5 ms/f` → `0.90 ms/f` (`95×`)**, and `sierpinski.bf.spell` from **`281 ms` → `0.19 ms` (`1,479×`)**.
3. **`#! amber-crt`** — Intercepts BOTH `pin "crt"` AND `pin "wasm"` (`blit` pixel luminance transform), converting even the JIT-compiled 60 FPS WebAssembly framebuffer into authentic 1982 IBM P3 Amber Phosphor.
4. **`#! profile`** — Wraps `boot`, `hook!`, `pin "crt"`, and `pin "wasm"` to measure exact `boot_ms`, frame latency, CRT op counts, and WASM call counts — drawing a live 40-bar microsecond sparkline right over the CRT.

---

## 2. Why This Matters

- **Zero modification to the cartridge:** You don't fork `mandelbrot.c.spell` into `mandelbrot_fast.c` or `mandelbrot_profiled.c`. You inject `#! wasm-jit` or `#! profile` on Line 1 (or click `+ #! wasm-jit` / `+ #! profile` in the Layer-IDE, which literally edits Line 1 and reboots!).
- **Every injected layer stays visible in `✦ Sea Graph`:** Clicking `✦ Sea Graph` on `amber-jit-mandelbrot.c.spell` lights up all **5 layers (`68,856 B` leveraged from the 44-node Sea)** simultaneously — proving the tooling isn't hidden host magic; it's inspectable plain text floating in the exact same Sea.
- **Same mechanism scales to any advanced tooling:** debuggers (`#! trace`), time-travel replay recorders (`#! record`), determinism verifiers (`#! replay-check`), capability firewalls (`#! readonly-crt`), and future self-bootstrapped `.wasm` compilers (`#! /c/<compiler-wasm>`).

---

## 3. Why It's Actually Content-Addressed AOT (Not JIT)

Calling this "JIT" is slightly misleading. We are not tracing hot loops mid-execution with deoptimization guards. What actually happens when you invoke a world is **blocking Content-Addressed Ahead-of-Time (AOT) compilation of the whole `#!` stack**:

1. **The Sea contains zero pre-compiled binaries** — only plain UTF-8 source text (`/c/<sha256>`).
2. **Invoking a world compiles the stack AOT at boot time** into `.wasm` binaries cached in client RAM (keyed by `SHA-256(compiler_tape || input_tape)`).
3. **Shared downward path caching:** When a second world walks down the same `#!` path (`#! tiny-c`, `#! scheme`, `#! mini-lua`, `#! bf`, or a self-compiled compiler layer), it hits the already-AOT-compiled binary in client RAM (`0 ms` rebuild).
4. **Default = AOT fast; `#! interp` = opt-in slow AST walker:** Clicking `mandelbrot.c.spell`, `fractal.scm.spell`, `life.lua.spell`, or `sierpinski.bf.spell` now AOT-compiles automatically on boot (`1.2–1.8 ms/f`, zero `E_FUEL` crash when spamming `Up` on `mandelbrot.c.spell`!), while injecting `#! interp` on Line 1 drops back to the AST interpreter on demand.
