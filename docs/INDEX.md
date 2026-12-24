# `spell` — Documentation & Laboratory Index

Everything in this repository is tracked publicly in git as the idea evolves. Start with **Philosophy & Lexicon** for the soul of the project, **Master Architecture** for the converged engineering design, or **Runnable Lab** to run the prototypes live.

## 1. Landmarks, Philosophy & Living Vocabulary

- [**`landmarks/02-SELF-REWRITING-MACHINE.md`**](landmarks/02-SELF-REWRITING-MACHINE.md) — **Landmark #2 (Zero-Browser Self-Rewriting UTF-8 Machine).** One native Shimu window (`640×420`), polymorphic DOS-style modes (`320×200` Space Invaders ↔ `640×400` Forms Spreadsheet ↔ `80×25` IBM VGA Live X-Ray ↔ `40×25` `@` Reader Macro) at 3–8 ms/frame, plus honest PL findings.
- [**`landmarks/01-FIRST-FIRE-SHOWCASE.md`**](landmarks/01-FIRST-FIRE-SHOWCASE.md) — **Landmark #1 ("First Fire").** Exact 1-command reproduction instructions (for humans & cold AIs) for the four-exhibit live browser showcase, plain-English guide to what each exhibit proves, and threads to pull.
- [**`philosophy/00-GENESIS-SPELL.md`**](philosophy/00-GENESIS-SPELL.md) — **Start here for the soul.** How a blog post turned into the anatomy of magic, why the name is *spell*, vertical vs. horizontal links, glass vs. mud, painting with an alien brain, Spell + Lichen, and our founding UX lesson.
- [**`philosophy/01-DECOUPLED-GROWTH-STRATEGY.md`**](philosophy/01-DECOUPLED-GROWTH-STRATEGY.md) — Why `spell` stays decoupled from Shimu Blog, builds directly on Shimu's programmable primitives (`websrv`/`webapp`/CES/Lichen), and keeps three future convergence horizons open (open web, Blog, and Lichen Text Nodes).
- [**`philosophy/02-VISUAL-GROUND-TRUTH-WORKBENCH.md`**](philosophy/02-VISUAL-GROUND-TRUTH-WORKBENCH.md) — Solving the programmable-workbench paradox: the fixed 32px **Bezel** (physical ground truth) + Cartridge #0 Two-Pane **Text | Screen** Workbench with clickable vertical `#!` lens stack.
- [**`philosophy/03-THE-SELF-BUILDING-MACHINE.md`**](philosophy/03-THE-SELF-BUILDING-MACHINE.md) — **Rock-bottom Turing limit:** stripping away the browser entirely to run `spell` as a **self-rewriting UTF-8 virtual machine** directly on Shimu's native **Virtual Machine Application SDK** (one window, polymorphic DOS-style Text / Video / Forms modes — Space Invaders morphing into a Forms Spreadsheet).
- [**`philosophy/04-THE-URL-IS-THE-MACHINE.md`**](philosophy/04-THE-URL-IS-THE-MACHINE.md) — **The URL Is the Machine:** compressing self-rewriting `.spell` machines into `< 1 KB` `#play=...` / `#s=...` URLs running pixel-for-pixel inside a zero-server `640×420` browser CRT ([`web/index.html`](../web/index.html)).
- [**`philosophy/05-END-OF-THE-APPLICATION-DEBATE.md`**](philosophy/05-END-OF-THE-APPLICATION-DEBATE.md) — **The Endgame:** ending the application debate by focusing purely on capability-wired infrastructure (`Silicon` + `Grammar` + `CES/Lichen` + `Conjure`) and letting the AI conjure any `.spell` application (e.g. MMO Space Invaders) on demand inside the chalk circle.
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
