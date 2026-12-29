# 24. Counterfactual Language Platform

An observer inspecting `spell` sees `/c/<sha256>` content addressing, client-side C99-to-WASM32 compilation, an 8-pin OCap Worker, and a Streamable HTTP MCP server. Those mechanisms are real, so an AI reading the repository easily takes them for the language's point.

`/c/<sha256>` is only cheap, collision-free glass. It keeps unborn languages and alternative worlds from overwriting anything that already runs. `spell` is a **counterfactuals-driven language platform**: its subject is the spells, tongues, and compositions that do not exist yet.

## 1. The Floor Escape Hatch

`SPELL/1` leaves a Translucent Floor at the bottom of the delegation stack so a tape without `#!` falls straight into the host runtime (`Shimu`). That lowers bootstrap cost and opens an escape hatch.

Under delivery pressure, an AI building a host system on top of `spell` reaches for the path of least resistance: plain imperative floor scripts wearing a `.spell` filename. The host runs those files inside an OCap sandbox, passes its test suite, and never invents a domain tongue, stacks a `#!` lens, or questions the language it is using. When renaming every file from `.spell` to `.shimu` changes nothing about how the code is authored or composed, the platform was bypassed.

The same drift shows up inside `ext/spell/spells/`. `c-kit.spell` is 27,210 bytes total, with roughly 25 KiB of C99 standard library concatenated as string literals; `magic-home.spell` reached 124,309 bytes in a single `#! rio` + `#! c-kit` file. Because Line 0 names only one vertical parent, spells without horizontal seam composition flatten back into large single-file programs.

## 2. Reading `/c/` in Negative Space

In a package registry, browsing hashes means looking up finished artifacts to import. Here, every node in `spell-atlas/1` marks one occupied coordinate in `(body x tongue x layer x pins)` space, and reading the Atlas means locating the **negative space** between them:

- Tongues in the repository with zero resident programs (`orphan_tongues`, currently 8).
- Composable `#!` layers (`amber-crt`, `halftone`, `wiretap`, `frame`, `profile`, `interp`, `loom`, `prism`) never stacked onto entire tongue families (`unexplored_crossings`, currently 52 pairs).
- Single-tongue programs (`single_tongue_programs`) whose verbatim body has only ever been evaluated by one Line-0 parent.
- Monolithic programs at or above 2 KiB without `#! loom` or `#! prism` seams (`monoliths`, starting with `magic-home.spell` at 124,309 bytes and `sheet.spell` at 8,829 bytes).
- Missing OCap pin intersections (`pin_voids` across multi-pin subsets such as `chan + compute` or `net + store`).

`./dev.sh atlas gaps` computes these sets deterministically from `spell-atlas/1` (`--json` exposes the full tables). Line 0 (`#! ref`) acts as a counterfactual swap operator: hold the body octets constant, replace Line 0, and boot the same artifact inside another interpreter.

## 3. `AND` Instead of `OR`: A Fragmentation-Oriented Hypergraph

Most software engineering runs on `OR` litigation. One mutable repository tree can hold only one answer at a given path, so every code review, RFC, or architectural disagreement becomes an argument over replacing `A` with `B`.

`spell` is built to be **fragmentation-oriented** — an `AND` hypergraph over shared `/c/<sha256>` bedrock. When every tape is content-addressed and any seam can be rebound from the outside without editing the original bytes, a reviewer of any flavor stops arguing that `A` should be rewritten into `B`. They attach `B` alongside `A`: another tongue on the same body, another shard on the same seam, or another branch in a `#! prism`. Rival methodologies, runtimes, and taste profiles coexist over the same underlying hashes instead of fighting for custody of one branch.

## 4. The Rule of Five Alternatives

LLMs converge on their first working coordinate system and spend the rest of the session polishing local glue inside it.

To break premature convergence, `AGENTS.md` §1 codifies a standing working rule for using and extending `spell`: **whenever looking at anything in `spell` — a `/c/<sha256>` blob, an Atlas view, a tongue, a composition seam, a runtime limit, or a human request — ideate at least five genuinely distinct counterfactual alternatives before choosing.** Five alternatives means five structurally different computational models, grammars, capability envelopes, or topologies, never five renamed flags. Any mechanism in `spell` (`#!`, `/c/`, `#! loom`, `#! prism`, `spell-atlas/1`) can always be taken in at least five different directions: `#! prism`, for example, can serve as an interactive canvas switcher, a headless differential input-trace fuzzer across worlds, a 4-quadrant simultaneous visual comparator, an evolutionary selector returning a winning `/c/<sha256>`, or a multi-context harness supervisor.

## 5. Harness Co-Evolution and Open-World Grammar Training Wheels

A language platform built in isolation accumulates small self-contained toys (`mandelbrot_hd.c.spell`, `stars.forth.spell`, `bounce.bas.spell`). A programmable AI coding harness bolted onto static Markdown prompts hits a ceiling as soon as a user asks it to reshape its own workflow, run out-of-band meta-agents, or invent a notation for an unusual problem.

The two halves close one feedback loop:

- **The harness exists to stress-test `spell`.** Users hand a harness messy, unanticipated work that exposes missing language and composition primitives.
- **The harness needs `spell` at full strength.** If the harness's AIs drop into the Floor Escape Hatch on every hard task, the harness turns into imperative glue instead of questioning and extending the language (**macro development by other means**).
- **`spell` is the training ground for counterfactual search.** Exploring alternatives to `spell`'s own grammars, programming languages, runtimes, and libraries exercises counterfactual ideation in the harshest open-ended domain available. Once those mechanics hold up here, the exact same counterfactual search wires into the harness as out-of-band spells/gnomes/meta-agents reflecting on every turn and exploring genuinely distinct alternatives across separate contexts.
- **Winners are codified back into `spell`.** To develop the harness is to develop `spell`: when a new tongue, composition layer, or operational discipline proves itself under load, it lands in `ext/spell/spells/`, `AGENTS.md`, and `docs/`.

## 6. Anti-Modules: `#! shard`, `#! loom`, and `#! prism`

Conventional `import`/`require()` systems assume one host language and one AST or linker ABI. Systems with stronger static parameterization — Nix derivations, ML functors, Backpack, Racket `#lang` units — already separate open seams from concrete bindings with explicit signatures, though within one host ecosystem. `spell` needs cross-tongue seam rebinding that spans C99, integer Lua, Forth, Scheme, Markdown, CSV, and disposable 20-line dialects without changing `SPELL/1` Line 0.

Applying the Rule of Five to composition produced three pure-DNA `.spell` layers (`ext/spell/spells/`):

1. **`#! shard`** (`shard.spell`, 4,385 bytes) — An inert polyglot fragment (`pal-dusk.shard.spell`, `grav-earth.shard.spell`). Weaving strips its `#! shard` header; opening it directly on a `surface` or `crt` renders its True Name and source lines read-only so clicking a shard is never a blank dead end.
2. **`#! loom`** (`loom.spell`, 34,135 bytes) — Polyglot open-seam composition and counterfactual rebinding:
   - Declares `tongue =`, repeatable `wrap =`, content-addressed `use <slot> = <ref>` shards, inline `set <slot> = <val>` values, scoped non-`/c/` `alias`, and monotonic OCap `deny <pin>` attenuation (unioned across both reweave chains and nested `use` loom shards).
   - Performs topological preamble concatenation for non-inline `use` seams, deduplicating byte-identical rendered preamble chunks by True Name, paired with **single-pass (non-recursive) textual `@{slot}` transclusion** — explicitly *not* AST-hygienic, with no per-shard symbol namespaces or language-tag enforcement yet (`#! shard c99` is informational metadata today).
   - Local `use`/`set` seams stay lexically scoped to their declaring node; only `#! loom <target-ref>` reweaves propagate overrides transitively down a target DAG (authoring aliases resolve in the override author's scope). Against legacy non-loom spells (`manifesto.md.spell`, `amber-budget.csv.spell`), `#! loom <target>` swaps `tongue`, adds/strips `wrap` (`nowrap`), or attenuates pins in three lines without editing the target.
   - Enforces fail-closed `E_INTEGRITY` (never allowing `/c/` aliasing), `E_CYCLE`, `E_DEPTH` (16 hops), `E_BAD_HEADER`, `E_FLOOR`, and `E_FUEL` (1 MiB woven byte cap, 128-node graph cap), and never executes woven data unless `tongue` or `wrap` is declared explicitly.
   - `boot/seal-closure` recursively seals `#! loom`, `#! prism`, and `#! alias` DAG references into `/c/<sha256>` blobs (recognizing them by canonical filename or strict offset-0 header signature, capped at 16 hops / 256 nodes), and `host/atlas.mjs` indexes those edges into `parents` and `used_by`.
3. **`#! prism`** (`prism.spell`, 28,705 bytes) — Counterfactual multi-world runner built directly over `#! loom`. A single file holds one `base` (or shared inline body) alongside 1..16 `world` branches. On a `surface` or `crt`, `#! prism` boots branches lazily and draws a bottom-left switcher strip (`1..9` direct keys, `[`/`]` across all 1..16 worlds, or click) with per-world fault isolation: a branch whose tongue or layer throws `E_NO_PIN` renders an in-canvas diagnostic card while sibling worlds stay live (tongues like `c-wasm` that render their own missing-pin notice instead of throwing display that notice cleanly). Headlessly or with `mode = all`, it evaluates all branches in one boot and returns a structured comparison map with `dispose!`.

In the repository today, `orbit-loom.c.spell` weaves `pal-dusk.shard.spell` and `grav-earth.shard.spell` into a 60 FPS `#! c-kit` orbital field, and the 7-line `orbit-prism.spell` (501 bytes) runs five counterfactual worlds over it (`Dusk Earth`, `Amber Zero-G`, `Acid Tone`, `Amber CRT`, `No Compute`) without copying a byte of `orbit-loom.c.spell`. `shard.spell`, `loom.spell`, and `prism.spell` are mounted in `MAGIC_PACK_ALLOWLIST`; the `orbit-*` proof files remain in `ext/spell/spells/` and the full repository Atlas (`./dev.sh test` runs 79 assertions in `ext/spell/test_loom_prism.shimu` plus 28 in `host/test_atlas.mjs`), while typed shard interfaces and namespace isolation remain open for later iterations.
