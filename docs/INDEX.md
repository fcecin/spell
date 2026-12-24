# `spell` — Documentation & Laboratory Index

Everything in this repository is tracked publicly in git as the idea evolves. Start with the [**Normative Specification (`spec/SPELL-1.md`)**](../spec/SPELL-1.md), **Philosophy & Lexicon** for the soul of the project, **Master Architecture** for the converged engineering design, or **Runnable Lab** to run the prototypes live.

## 1. Landmarks, Philosophy & Living Vocabulary

- [**`landmarks/06-LIVE-WASM-JIT-FLOOR.md`**](landmarks/06-LIVE-WASM-JIT-FLOOR.md) — **Landmark #6 (Live WASM32 JIT Floor & Injectable Tooling Cascades).** `pin "wasm"` + content-addressed RAM build cache + 1-click injectable `#! wasm-jit` & `#! profile` tooling layers: unmodified `fractal.scm` `294 ms → 0.78 ms` (`377×`), `mandelbrot.c` `474 ms → 0.94 ms` (`401×`), `life.lua` `85 ms → 0.90 ms`, `sierpinski.bf` `281 ms → 0.19 ms` (`1,479×`), plus 4-layer `#! profile → #! amber-crt → #! wasm-jit → #! tiny-c` cascade (`140/140` tests).
- [**`landmarks/05-THE-LANGUAGE-ZOO.md`**](landmarks/05-THE-LANGUAGE-ZOO.md) — **Landmark #5 (The 11-Language Zoo & Interactive `✦ Sea Graph`).** Seven new real languages on the same 8-line bootloader — **Bootstrapped Scheme inside `spell0`** (R5RS TCO + closures), Mini-Lua (Conway's Life), Tiny-C (Mandelbrot), Logo Turtle, 4-Channel Chiptune Tracker, Visual Brainfuck, and 1981 BASIC — plus the interactive 34-node SVG Sea Constellation and 3 root fixes in `machine.shimu` (`118/118` tests).
- [**`landmarks/04-THE-SEA-OF-SPELLS.md`**](landmarks/04-THE-SEA-OF-SPELLS.md) — **Landmark #4 (Into the Sea of Expressibility).** Full `SPELL/1` Level-1 conformance (`30/30`), composable `sea.shimu` (`gh:`, `/c/`, `web:`, `alias`), curried P3 Amber OCap attenuator (`amber-crt.spell`), live multiplayer `coral-room.spell`, 11-world headless Sea swarm (`exp16`), and live static site at `https://fcecin.github.io/spell/`.
- [**`landmarks/03-OUROBOROS-LAYER-IDE.md`**](landmarks/03-OUROBOROS-LAYER-IDE.md) — **Landmark #3 (8-Line Ouroboros, 4-Paradigm Pantheon & VS Code-y Layer-IDE).** One 8-line bootloader (`boot.shimu`) running 1× ribosome CSV spreadsheets (`budget.csv.spell`), 0-clock static Markdown paper (`manifesto.md.spell`), zero-grammar Forth stack VMs (`stars.forth.spell`), and 4-layer macro arcade games (`invaders.spell` / `tiny_1kb.spell`) inside a navigable VFS + `#!` tower + `Ctrl+Click` Layer-IDE on `shimu.wasm`.
- [**`landmarks/02-SELF-REWRITING-MACHINE.md`**](landmarks/02-SELF-REWRITING-MACHINE.md) — **Landmark #2 (Zero-Browser Self-Rewriting UTF-8 Machine).** One native Shimu window (`640×400` pure raw glass), polymorphic DOS-style modes (`320×200` Space Invaders ↔ `640×400` Forms Spreadsheet ↔ `80×25` IBM VGA Live X-Ray ↔ `40×25` `@` Reader Macro), Plan-9 `pin` boundary + 8-line `crt.spell` driver, and dual-tier `shimu.wasm` benchmarks.
- [**`landmarks/01-FIRST-FIRE-SHOWCASE.md`**](landmarks/01-FIRST-FIRE-SHOWCASE.md) — **Landmark #1 ("First Fire").** Exact 1-command reproduction instructions (for humans & cold AIs) for the four-exhibit live browser showcase, plain-English guide to what each exhibit proves, and threads to pull.
- [**`philosophy/00-GENESIS-SPELL.md`**](philosophy/00-GENESIS-SPELL.md) — **Start here for the soul.** How a blog post turned into the anatomy of magic, why the name is *spell*, vertical vs. horizontal links, glass vs. mud, painting with an alien brain, Spell + Lichen, and our founding UX lesson.
- [**`philosophy/01-DECOUPLED-GROWTH-STRATEGY.md`**](philosophy/01-DECOUPLED-GROWTH-STRATEGY.md) — Why `spell` stays decoupled from Shimu Blog, builds directly on Shimu's programmable primitives (`websrv`/`webapp`/CES/Lichen), and keeps three future convergence horizons open (open web, Blog, and Lichen Text Nodes).
- [**`philosophy/02-VISUAL-GROUND-TRUTH-WORKBENCH.md`**](philosophy/02-VISUAL-GROUND-TRUTH-WORKBENCH.md) — Solving the programmable-workbench paradox: the fixed 32px **Bezel** (physical ground truth) + Cartridge #0 Two-Pane **Text | Screen** Workbench with clickable vertical `#!` lens stack.
- [**`philosophy/03-THE-SELF-BUILDING-MACHINE.md`**](philosophy/03-THE-SELF-BUILDING-MACHINE.md) — **Rock-bottom Turing limit:** stripping away the browser entirely to run `spell` as a **self-rewriting UTF-8 virtual machine** directly on Shimu's native **Virtual Machine Application SDK** (one window, polymorphic DOS-style Text / Video / Forms modes — Space Invaders morphing into a Forms Spreadsheet).
- [**`philosophy/04-THE-URL-IS-THE-MACHINE.md`**](philosophy/04-THE-URL-IS-THE-MACHINE.md) — **The URL Is the Machine:** compressing self-rewriting `.spell` machines into `< 1 KB` `#play=...` / `#s=...` URLs running pixel-for-pixel inside a zero-server `640×420` browser CRT ([`web/index.html`](../web/index.html)).
- [**`philosophy/05-END-OF-THE-APPLICATION-DEBATE.md`**](philosophy/05-END-OF-THE-APPLICATION-DEBATE.md) — **The Endgame:** ending the application debate by focusing purely on capability-wired infrastructure (`Silicon` + `Grammar` + `CES/Lichen` + `Conjure`) and letting the AI conjure any `.spell` application (e.g. MMO Space Invaders) on demand inside the chalk circle.
- [**`philosophy/06-QUANTUM-FLOOR-AND-LAYER-COLLAPSE.md`**](philosophy/06-QUANTUM-FLOOR-AND-LAYER-COLLAPSE.md) — Zero-grammar Byte-0 substrate & empirical 5-layer stage collapse (`lab/exp15_quantum_floor.shimu`, `1.07×–1.08×` cost).
- [**`philosophy/07-PRE-JIT-ENSHRINED-TRUTHS.md`**](philosophy/07-PRE-JIT-ENSHRINED-TRUTHS.md) — Pre-JIT enshrined mathematical truths (`SHA256(bytecode) -> native C99`).
- [**`philosophy/08-MEDIEVAL-CATS-IN-THE-ELECTRON.md`**](philosophy/08-MEDIEVAL-CATS-IN-THE-ELECTRON.md) — Rich substrate underneath simple grammars (the ribosome insight) & zero-clock documents.
- [**`philosophy/09-A-MACHINE-IS-A-LANGUAGE.md`**](philosophy/09-A-MACHINE-IS-A-LANGUAGE.md) — Collapsing the fake PL vs. VM vs. Environment boundary into the 8-line Ouroboros.
- [**`philosophy/10-CYBORG-TASTE-AND-MYTHOLOGY.md`**](philosophy/10-CYBORG-TASTE-AND-MYTHOLOGY.md) — Design traits as mythology, cyborg taste channeled through physical constraints, and the 4-paradigm pantheon.
- [**`philosophy/11-THE-TRANSLUCENT-FLOOR.md`**](philosophy/11-THE-TRANSLUCENT-FLOOR.md) — **The Translucent Floor:** why Spell is a pure 6-line spec with an explicit hole at the bottom, replaceable cats inside the electron, "world-bound physics" vs. C++ UB, and finishing Unix `#!`.
- [**`philosophy/12-REALITY-CHECK-LISP-AND-RACKET.md`**](philosophy/12-REALITY-CHECK-LISP-AND-RACKET.md) — **Reality Check:** steelmanning the grumpy PL critic (Lisp reader macros, Forth, Nim macros, Racket `#lang`) and stating plainly what is inherited lineage vs. what genuinely changed.
- [**`philosophy/13-GRAMMAR-AS-ESCAPE-VELOCITY.md`**](philosophy/13-GRAMMAR-AS-ESCAPE-VELOCITY.md) — **Grammar as Escape Velocity:** why syntax invokes a persona, marrying total grammatical newness to one real runtime (Shimu + CES + Lichen), 0%-server-CPU static web physics, and mounted `#! gh:` / multi-git / `/c/` resolvers.
- [**`philosophy/14-BLOCKCHAIN-WITHOUT-A-CHAIN.md`**](philosophy/14-BLOCKCHAIN-WITHOUT-A-CHAIN.md) — **Blockchain Without a Chain:** why `SPELL/1` + CES `/c/` + `E_FUEL` + Lichen hits the exact same permissionless composability nerve as smart contracts with zero global consensus.
- [**`philosophy/15-PHENOMENOLOGY-AND-THE-HEIST.md`**](philosophy/15-PHENOMENOLOGY-AND-THE-HEIST.md) — **Phenomenology, the Heist, and Touching Marvels:** connectivity in reverse, touching intricacy via `✦ Sea Graph`, and the 3 root discoveries forced out of `machine.shimu` by bootstrapping Scheme inside `spell0`.
- [**`philosophy/16-THE-WASM-FLOOR-AND-SELF-BOOTSTRAPPING.md`**](philosophy/16-THE-WASM-FLOOR-AND-SELF-BOOTSTRAPPING.md) — **The WASM Floor & Self-Bootstrapping:** exact profiler breakdown (`7.15M` AST evals/frame), `Spell → Shimu → C99 → WASM32` (`10,259×` speedup), unified 3-way Byte-0 dispatch (`\x00asm` / `#!` / raw Shimu), and client-side RAM & `E_FUEL` boundaries.
- [**`philosophy/17-INJECTABLE-TOOLING-CASCADES.md`**](philosophy/17-INJECTABLE-TOOLING-CASCADES.md) — **Injectable Tooling Cascades:** why `#! wasm-jit`, `#! profile`, and `#! amber-crt` turn JIT compilers and live profilers into first-class composable `#!` layers with zero edits to cartridges.
- [**`philosophy/18-THE-RIBOSOME-COLLAPSE.md`**](philosophy/18-THE-RIBOSOME-COLLAPSE.md) — **The Ribosome Collapse:** cutting 741 LOC of god-file drift, evicting hardcoded shelves/amber/profiler/scheme hacks out of the Ribosome into pure DNA (`catalog.spell`, `crt-rt.spell`, 16-LOC `wasm-jit.spell`) without losing a millisecond of AOT speed.
- [**`LEXICON.md`**](LEXICON.md) — Living dictionary of ordinary English words appropriated to describe exploded `#!` layers and how they flow (*spell*, *sealed*, *spelled in*, *chalk circle*, *hearth*, *reef*, *glass*, *mud*, *veil*, *for a spell*, *bezel*, *screen*, *VM-SDK*, *mode*).

## 2. Converged Architecture & Design Trail (`architecture/`)

The overnight design & experimentation trail (v5.1/v5.2, validated across Chrome, Firefox, WebKit, Node, GCC ASan+UBSan, POSIX `sh`, and LuaJIT):

| # | Document | What's Inside |
|---|---|---|
| **07** | [**07-MASTER-ARCHITECTURE-ADR-0010.md**](architecture/07-MASTER-ARCHITECTURE-ADR-0010.md) | **Master Architecture.** Three physical strata, single-file `ces-kernel/2` (`15.9 KiB gz`), per-island prototype-locked Workers, CommonMark §4.5 publish compiler, air-gapped self-bootstrapping `paper-editor`, reflective `shimu` PL, and `shimu-offline/3` standalone offline `.html`. |
| **08** | [**08-IMPLEMENTATION-PLAYBOOK.md**](architecture/08-IMPLEMENTATION-PLAYBOOK.md) | Six-slice "Infinite Bread" implementation plan (zero `cesweb` patches required thanks to native `/c/` & `/k/`). |
| **09** | [**09-EXPERIMENTS-AND-KNOWLEDGE-LOG.md**](architecture/09-EXPERIMENTS-AND-KNOWLEDGE-LOG.md) | Full chronological lab notebook: 22 empirical entries, 9 audit rounds, killed assumptions, and open taste forks. |
| 00 | [00-SUBSTRATE-PHYSICS.md](architecture/00-SUBSTRATE-PHYSICS.md) | Measured limits of `cesweb`, `cesluaworkerd`, Caddy compression, and `01_engine.js`. |
| 01 | [01-AUTOPSY-FEAT-KERNEL-RINGS.md](architecture/01-AUTOPSY-FEAT-KERNEL-RINGS.md) | Forensic post-mortem of the earliest monolithic prototype (why layer inversion failed and what was salvaged). |
| 02 | [02-KERNEL-ABI-SPEC.md](architecture/02-KERNEL-ABI-SPEC.md) | Locked `ces-kernel/2` ABI: Byte-Zero `#!` EBNF, 6 domain-agnostic `MessagePort` primitives, and Three-Plane CSP envelope. |
| 03 | [03-KEYBOARD-WITCHCRAFT-AND-EDITOR.md](architecture/03-KEYBOARD-WITCHCRAFT-AND-EDITOR.md) | Keystroke-time editing, air-gapped `execve` editors, folded pins, and unbrickable Rescue fallback. |
| 04 | [04-RING2-BLOGGERISH-SHELL.md](architecture/04-RING2-BLOGGERISH-SHELL.md) | `/bin/sh` for prose: inert mutable data (`~ref`) piped into hash-pinned immutable spells. |
| 05 | [05-RING3-SHIMU-METAPROGRAMMING.md](architecture/05-RING3-SHIMU-METAPROGRAMMING.md) | Reflective PL design for `shimu`: generative `T_RECORD`, `defunion`, Layered-Mark Chain hygiene, and dual fuel. |
| 06 | [06-ECONOMICS-CAS-AND-SECURITY.md](architecture/06-ECONOMICS-CAS-AND-SECURITY.md) | `/c/` reef economics, red-team threat model, 3-engine security matrix, and offline `.html` portability. |
| 10 | [10-REFERENCE-KERNEL-BENCHMARK.md](architecture/10-REFERENCE-KERNEL-BENCHMARK.md) | `r0_ref/shell.js` 3-engine benchmark & security proofs (`exp11`). |
| 11 | [11-RING3-PL-IMPL-LAB.md](architecture/11-RING3-PL-IMPL-LAB.md) | 135/135 reflective PL assertions (`exp12`) + GCC C11 ASan/UBSan GC layout probe (`exp19`). |
| 12 | [12-EDITOR-AND-PUBLISH-LAB.md](architecture/12-EDITOR-AND-PUBLISH-LAB.md) | CommonMark §4.5 publish compiler, LuaJIT interop, Save Diff, and visibility-aware Broker LKG (`exp13`). |
| 13 | [13-CESWEB-SERVER-AND-AI-RESIDENTS.md](architecture/13-CESWEB-SERVER-AND-AI-RESIDENTS.md) | O(N) ReDoS-proof LuaJIT HTML allowlist (`exp20`), AI Residents, and CLI inspection verbs (`exp14`). |
| 14 | [14-MULTI-HOP-LANGUAGE-HIERARCHY.md](architecture/14-MULTI-HOP-LANGUAGE-HIERARCHY.md) | 4-hop Reflective Lunch DSL + 3-hop Brainfuck + `+[]` dual-fuel halt (`exp15`). |
| 15 | [15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md](architecture/15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md) | Lazy WS rooms (`exp16`), ~100 KiB 3-plane `file://` offline round-trip (`exp17`), progressive WebGL + 2D walker (`exp18`). |

## 3. Cold Isolated Audits (`audits/`)

25 quarantined specialist reviews across 9 rounds ([`docs/audits/`](audits/)).

## 4. Runnable Prototypes (`../lab/`)

- **`lab/live_showcase.mjs`** — Interactive local browser showcase (`shimu -x ext run spell showcase`, or `node lab/live_showcase.mjs`).
- **`lab/r0_ref/shell.js`** — Hardened single-file `ces-kernel/2` reference supervisor (`1,050 LOC / 15.9 KiB gz`).
- **`lab/scratch_01_engine_v2.js`** — Hardened reflective Shimu Lisp-1 engine (`record/define`, `fields`, `defunion`, hygienic macros, dual fuel).
- **`lab/server_v2_snippet.lua`** — O(N) LuaJIT HTML allowlist & manifest emitter.
- **`lab/exp01a_*` .. `lab/exp20_*`** — The 24 empirical browser, Node, C11, POSIX `sh`, and LuaJIT verification suites.
