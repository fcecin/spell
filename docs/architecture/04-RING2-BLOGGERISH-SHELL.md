# 04 — Ring 2 (`bloggerish`): Hybrid Static-Prose Shell & Declarative Islands (Refined v2)

> [!NOTE]
> **v4 Convergence Pointer (Post-Audits #4–#7):** This doc captures the Loop 3–4 hybrid static-prose unlock. Five concrete refinements superseded details below and are verified live in [`07-MASTER-ARCHITECTURE-ADR-0010.md`](07-MASTER-ARCHITECTURE-ADR-0010.md), [`10-REFERENCE-KERNEL-BENCHMARK.md`](10-REFERENCE-KERNEL-BENCHMARK.md), and [`12-EDITOR-AND-PUBLISH-LAB.md`](12-EDITOR-AND-PUBLISH-LAB.md): (1) standard CommonMark `[name]: cas:<hex64>` reference links replaced `:::pins`; (2) Markdown-to-HTML + `deps_closure[]` compilation moved to **publish time** so `server.lua` stays 100% syntax-blind (`exp13`, `exp20`); (3) **per-stage AND per-island isolated confined Workers** (zero shared mutable realm across stages/islands) replaced a single shared FIFO Worker; (4) canonical slot schema uses `kind: "island" | "frame" | "world"` with optional `show_source: true` (reserving `live` for `live_ws` rooms); (5) custom `!stage` `Float32Array` opcode VM is shelved under ADR-0010 §7 (*"True, Not Now"*), while `exp18` proves progressive WebGL + 2D foreground overlay cleanly inside `!frame`.

*Refined v2 · Original Loop 3–4 design incorporating Cold Audits #2A, #2B, and #3B (`exp05`, `exp05b`).*

---

## 1. The Great Unlock: Keep Prose Outside the Sandbox Iframe!

Cold Audits #2A, #2B, and #3B uncovered a decisive architectural flaw in v1: trapping an entire `bloggerish` prose essay inside a guest `<iframe srcdoc>` broke `Ctrl+F`, Print/PDF, copy-paste, WhatsApp offline previews, and made `sys.spawn(..., { slot: HTMLElement })` physically impossible across cross-origin `MessagePort`s.

**v2 flips the model right side up:**

1. **Static Native HTML Prose First (0 ms FCP):**
   - For a `bloggerish` essay (`#!cas:<bloggerish_sha> ; bloggerish`), `server.lua` renders the Markdown prose directly into **clean, semantic outer HTML** (preserving 100% `Ctrl+F`, Print/PDF, screen readers, native typography, dark mode, and static WhatsApp WebView readability!), placing `<div class="shimu-island" data-pipe-id="p0"></div>` slots between paragraphs and a `<script type="application/json" id="ces-manifest">` listing all transitive `:::pins` CAS hashes so Ring 0 pre-fetches everything in **1 parallel HTTP RTT** (killing the 5–7 RTT Android waterfall!).
2. **Three Honest Execution Tiers (Matching the Right Plane to the Job):**
   - **Tier 1 — Pure Byte Filters (Stages `0..N-2`):** Stateless `Uint8Array -> Uint8Array` pipelines running inside **1 warm FIFO `blob:` Worker** per capability profile (zero DOM, zero WebRTC, dual fuel `maxSteps = 500_000` + `maxAllocBytes = 16 MiB`, hard 150 ms wall watchdog with ~40 ms `worker.terminate()` kill & respawn!).
   - **Tier 2 — Safe Declarative Hiccup Islands (Default for Terminal Interactive Organs):** Terminal stages (`sheet`, `lunch-dsl`, interactive charts, calculators, forms) run in the warm/dedicated Worker and emit **safe Hiccup JSON trees** that Ring 0 patches directly into `.shimu-island` slots (`contain: layout style paint; isolation: isolate;` + strict tag/attribute/structured-style allowlist + `MAX_NODES = 4_000` + `colspan/rowspan <= 32` + zero `innerHTML`).
     - **Result:** Native `Ctrl+F`, Print/PDF, inherited typography/dark-mode, unlimited widgets per essay, zero iframe height-hell, ~15 MB RAM instead of 150 MB!
   - **Tier 3 — Full Sandboxed `<iframe>` (`!frame` / `!world` / Self-Bootstrapping Editors):** Used ONLY when a cell genuinely needs full WebGL / WebAudio / arbitrary HTML5 / caret-IME DOM ownership (bounded `!frame` with ResizeObserver height clamp `[48..4096px]`, or 100vh `!world` / Editor).
3. **`!stage` ("Leaves the Box" Over Headings & Paragraphs — Zero 120 Hz Scroll Lag!):**
   - Cold Audit #3B proved `OffscreenCanvas` in a Worker suffers 2–3 frame (50–75 px) scroll lag on 120 Hz mobile thumb flicks.
   - **Default `!stage`:** Worker emits a **validated zero-copy `Float32Array` draw-command list** (`<= 4,000` ops/frame) that Ring 0 renders onto a `z-index: 3; pointer-events: none` `<canvas>` (`dpr <= 2`) synced at **0-frame scroll lag** to live `<h2>`/`<p>` bounding rects!
   - **`OffscreenCanvas` Worker (`dpr <= 2`):** Reserved strictly for bounded inline 60 FPS `gfx/fb` blits & WebGL shaders (where inline canvases scroll natively with the compositor!).

---

## 2. Clean Syntax Grammar (Zero Markdown Collisions, Zero Inline Hex Hashes)

```markdown
#!cas:7e8af39eb1a93e7083a8bd53661b38093aa19051d5dea2ba638743bba262b485 ; bloggerish

# Neighborhood Grocery Cooperative

![Our market stall](/h/<owner>/stall.jpg)

Today's live prices from our AI resident, aggregated by a wizard's immutable formula:

! ~@market-bot/blog/prices-today | csv-sum | lunch-sheet

```=local-extra
item,cents
bread,350
milk,500
```

!live $local-extra | csv-sum

```!stage pelican
perch h2
```

:::pins
csv-sum     = @wizard/blog/csv-sum#95faf37f0714
lunch-sheet = cas:b4664ba096fd01f6e03f9ad6e19a9a50397a3e8c213ebd480cbc38f5d726b423
pelican     = @wizard/blog/pelican#44aa221199cc
:::
```

### Exact Disambiguation Rules
1. **Zero Markdown Image Collision:** An invocation line MUST match `^!(?:live|veil|stage|frame|world)?\s+` (`!` followed by an optional posture keyword and **mandatory whitespace**). `![alt](url)` is NEVER matched and stays 100% standard Markdown!
2. **Document-Local `:::pins` Footer:** Prose contains ONLY readable human words (`csv-sum`, `lunch-sheet`, `pelican`). Every bare name MUST resolve inside the document's own `:::pins` block to a cryptographically closed `cas:<hex64>` or `@handle/blog/slug#<hex_prefix>`. Single-file `cat >> file.txt` parity and zero external mutable `$PATH` are both preserved!
3. **Inert Mutable Data vs. Closed Immutable Code:** Leading `~ref` (or `$local`) in pipe source position (`stage[0]` before `|`) is read strictly as passive `Uint8Array` bytes via `sys.read` — NEVER executed even if it starts with `#!js`.
4. **Bi-Directional Bret Victor Binding:** When upstream `~@market-bot/prices-today` changes (or a human edits a value inside a mounted `lunch-sheet` island), updates flow cleanly over the island's `MessagePort`:
   - Upstream change → re-runs Tier-1 pure Worker filters → pushes fresh bytes to mounted island without destroying focus/selection!
   - Downstream user edit → emits structured delta (`data` event) → in Edit Mode patches the upstream ` ```=local-extra ` block via the editor's undoable transaction log; in View Mode holds a local forkable counteroffer!
