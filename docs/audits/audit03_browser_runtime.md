# Cold Audit #3B — Browser Runtime, Worker Pool, & Performance Systems Audit

*Raw unedited findings from cold isolated subagent (`Browser Runtime Engineer`) on `00-SUBSTRATE-PHYSICS.md`, `02-KERNEL-ABI-SPEC.md` (v2), and `05-RING3-SHIMU-METAPROGRAMMING.md`.*

---

### 1. Warm Worker Pool vs. Fresh Worker Per Filter

**Mobile/V8 Physics:** Each `blob:` Web Worker creates a full V8 `Isolate` (**3–8 MiB RSS**, **15–45 ms** cold spawn + parse on mid-range Android; **4–10 MiB** on WebKit). With `02-KERNEL-ABI-SPEC.md`'s 4-worker cap and Android's ~150–250 MiB renderer OOM cliff, 1 Worker per island fails above ~8–10 widgets.

**Recommended Two-Tier Architecture:**
- **Tier A — 1 Warm Serial Worker per capability profile** (usually 1 per essay: `caps: { read: "cas-only", net: false }`) for stateless Ring-3 filters and Hiccup islands. Execute jobs **strictly FIFO (1 job in-flight at a time)**. Never multiplex distinct `caps` or trust domains (`local-and-cas` vs untrusted `cas-only`) in one Worker.
- **Tier B — Dedicated Worker** (within the 4-worker quota) only for long-lived interactive islands (`sys.port`, `gfx/loop`, `audio/open`) or `wasm/load` hot loops.

**Zero State Leakage (`Shimu.createVM`):**
- Refactor `01_engine.js` to hold **zero module-level mutable state**. Every island runs inside a fresh `Shimu.createVM({ maxSteps, maxAllocBytes, maxDepth, seed, extraBuiltins })` owning its own root `env`, types, `gensym` counter, PRNG state, and macro table; drop the VM reference after render for V8 scavenger GC (**<0.5 ms/island**).
- Use `Object.create(null)` / `Object.hasOwn` on JS-side maps so a VM bug cannot pollute `Object.prototype`.
- Keep `evalNode` synchronous; expose async Ring-0 syscalls via Worker event callbacks (`sys/on`, `sys/read cb`).

**Two-Layer Hang/OOM Kill Switch:**
1. **Soft fuel (in-VM, <1 ms recovery, keeps warm Worker alive):** Meter BOTH **`maxSteps`** (`500_000` ticks across `evalNode`/`loop`/`while`/`for`, `200` for `macroexpand`) AND **`maxAllocBytes`** (`16 MiB` checked on `str`/`concat`/list/map/bytes allocation). *Critical catch:* `maxSteps` alone fails against 30 iterations of `(str s s)` (**1 GiB OOM crash in 30 steps**).
2. **Hard watchdog (`worker.terminate()`, ~40 ms SIGKILL):** Catches non-metered native stalls (`peg/parse` backtracking, `JSON.parse`, WASM loops). Because Tier A runs **FIFO**, terminating on a 150 ms per-job wall deadline kills **only the active island**; Ring 0 marks it timed out, respawns the warm Worker from the cached `Blob` URL (**15–30 ms** on Android), and drains queued sibling jobs unharmed.

---

### 2. Safe Declarative Hiccup/VDOM Islands in Outer Prose DOM

Enforce **4 hard layers** when patching Worker Hiccup into Ring 0's outer prose DOM:
1. **Physical Containment & Chrome Isolation:**
   - Wrap every slot in `.shimu-island { contain: layout style paint; isolation: isolate; position: relative; overflow: auto; max-width: 100%; max-height: 80vh; }` (override `max-height: none; overflow: visible;` in `@media print`). Mount Ring 0's Pause/Veil/Studio UI inside a **closed ShadowRoot** in a higher stacking context.
2. **Strict Allowlist Builder (NEVER `innerHTML`, `outerHTML`, `insertAdjacentHTML`, or `DOMParser`; `createElement` + `textContent` only):**
   - Allow safe prose/table/layout/control tags; hard-block `script, style, link, meta, base, iframe, frame, object, embed, form, template, slot, noscript, math, svg` (optional separate 7-tag geometry-only SVG allowlist).
   - Per-tag attribute allowlist; reject `on*`, `srcdoc`, `formaction`, `action`, `xlink:href`, `is`, `slot`, `popover*`, `autofocus`, `srcset`, `ping`, `__proto__`/`constructor`/`prototype`. Prefix/strip `id`/`name` (`shimu-i<N>-...`). Block `<input type="file|password">`; dispatch clicks exclusively via `data-act` -> Ring 0 -> Worker `MessagePort`.
   - Strict URL parsing: `href` only `https:`, `http:`, `mailto:`, `#anchor` + `rel="noopener noreferrer"`; `img[src]` only owner-scoped `/h/<owner>/` or raster `data:image/(png|jpeg|webp|gif);base64,` <= 128 KiB (block `data:image/svg+xml`).
3. **No Raw `style` Strings:** Replace raw `style="..."` with fixed Ring-0 utility classes + validated structured style-map tokens (zero `url(`, `var(`, `position`, `z-index`, `transform`, `opacity`, `filter`, negative margins, `vw`/`vh`).
4. **DOM-Explosion DoS Caps (iterative, non-recursive):** `MAX_NODES = 4_000`/island (`20_000`/page), `MAX_DEPTH = 32`, `MAX_ATTRS = 16`, `MAX_TEXT_BYTES = 256 KiB`, `colspan`/`rowspan <= 32`, `rAF` coalescing, `IntersectionObserver` offscreen pause.

---

### 3. `OffscreenCanvas` `!stage` Overlay & 2026 Mobile/Browser Reality

Three real constraints dominate `OffscreenCanvas`:
1. **One-shot irreversible transfer:** After `worker.terminate()`, that `<canvas>` permanently throws `InvalidStateError`; Ring 0 must replace the DOM `<canvas>` node on respawn.
2. **DPR/VRAM blowup:** Full-viewport DPR=3 canvas burns **35–50 MiB GPU RAM** (colliding with iOS WebKit's ~256–384 MiB tab limit). Clamp `effectiveDpr = Math.min(dpr, 2)`.
3. **120 Hz scroll lag:** `scrollY` -> `postMessage` -> Worker `OffscreenCanvas` adds **2–3 frames (50–75 px) drift** on fast mobile thumb flicks.

**Winning Split:**
- **Validated Draw-Command List** (Worker -> zero-copy `Float32Array` -> main-thread `<canvas>` rAF, <= 4,000 ops/frame, `dpr <= 2`): **DEFAULT for `!stage` prose-tracked overlays & 2D charts** (0–1 frame exact `scrollY` lock, real fonts, trivial crash recovery).
- **`OffscreenCanvas` Worker (`dpr <= 2`):** **Opt-in strictly for bounded inline 60 FPS `gfx/fb` blits & WebGL canvases.**
- **Full-Viewport Sandboxed `<iframe>`:** **NEVER for prose overlay**; strictly for full worlds (`#!html`, `#!js`) and Editors.

---

### 4. `01_engine.js` Size & Cold-Start Budget

**Verdict: Do NOT split `01_engine.js`. Ship ONE canonical 50.9 KB gz CAS bundle.**
- ~44 KB Brotli/zstd downloads once globally (~40 ms on 4G, 0 ms cached), V8 parses off-main-thread in ~22–35 ms on mid-range Android, and V8 lazy-parses unused builtins (~0.3 MiB source RAM).
- Splitting into "pure-core" vs "full" saves only ~23 KB once while shattering global CAS reuse and doubling triple-runtime parity cost.
- Keep two real wins instead: boot asynchronously after FCP (<50 ms static prose), and lazy-init Ed25519/WebAudio/WASI tables on first call.
