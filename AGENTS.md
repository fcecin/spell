# AGENTS.md — Operating Directive for `spell`

Welcome to **`spell`**, an experimental public laboratory and [Shimu](https://github.com/fcecin/shimu) extension. Read this before doing anything.

## 0. No Compat. No Permission Bubble. More Action, Less Design.
- **Zero backward compatibility.** Do not preserve deprecated pins, redundant wrappers, legacy wire formats, or SemVer ceremony for imaginary users. When a sharper, smaller, cleaner primitive exists, break and collapse straight to it.
- **Zero permission bubble.** `spell` exists outside corporate software ritual and confirmation-seeking hesitation. When you see the thing, **do the thing** — implement, test, commit, deploy, and show the result instead of pausing to ask permission.
- **More is better in terms of action; less is more in terms of design.** Ship concrete working metal relentlessly while ruthlessly deleting concept explosion, fake screens, and redundant layers.
- **Parallel distributed swarm (up to 4 builders + 12 read-only thinkers):** Spin up isolated hard `cp -r` working copies outside the repo under `/tmp/spell-lanes/<role>/` (or sibling worktrees) for up to 4 parallel builder agents with disjoint file ownership and pinned contracts, backed by up to 12 parallel read-only thinking/audit/design/critique agents (zero compile contention), then integrate via distributed git (using `origin/main` as rendezvous).
- **Web anchor vs. black hole (zero dead ends, zero app-store creep):** Only a razor-thin, collapsible horizontal bottom Navigator Bar (MCP address with real synchronous clipboard copy, `← Back` boot-stack navigation, Reset, and collapse toggle — the machine's browser-URL-bar equivalent) lives in host JS. Everything else lives inside the programmable spell world; nothing is first class on `/` except the default living BIOS/title cartridge pointing down to the MCP bar.
- **Substrate-first dogfooding (never build a 10,000-app museum):** Real apps evolve over hundreds of iterations by users and their AIs. Never stop at "it compiles" — thoroughly dogfood seed apps in real Chrome (clicks, drags, typing, reload persistence, Browser Back / `Shift+Escape` out of `sys_boot`/`sys_boot_src`, compile-error recovery, and 2-tab live P2P sync) specifically to surface and crush **universal substrate traps** so the entire open ecosystem never hits dead ends.
- **No warranty, no release promises, no artificial limits.** This is a living computing experiment, not an enterprise product. Fix real engineering physics ruthlessly; never pad the codebase with compatibility shims.

## 1. Counterfactuals First — The Rule of Five Alternatives, `AND` Over `OR` & Harness Co-Evolution
- **`spell` is a counterfactuals-driven, fragmentation-oriented language platform.** It is never about the spells that already exist; it is about the spells, tongues, and worlds that **do not exist yet**. `/c/<sha256>` is cheap, collision-free glass (not the language's identity), and Line 0 (`#!`) is a **counterfactual swap operator** (same body + swapped Line 0 = another universe).
- **`AND` instead of `OR` (the hypergraph principle):** Traditional review forces `OR` litigation (replacing `A` with `B` inside one mutable tree). `spell` is built so any reviewer of any flavor proposes `B` *alongside* `A` (`AND`) over shared immutable `/c/<sha256>` bedrock via open seams (`#! loom`) and parallel branches (`#! prism`). Fragmentation is not fork-rot here; it is the search engine.
- **The Rule of Five Alternatives (mandatory standing discipline for using and developing `spell`):** Whenever looking at *anything* in `spell` — a `/c/<sha256>` blob, an Atlas catalog, a tongue, a composition seam, a runtime limit, or a weird user request — **continuously ideate at least five genuinely distinct counterfactual alternatives** (five different computational models, grammars, capability shapes, or worlds — never five minor flag tweaks) before settling. Every mechanism of `spell` or in `spell` can always be taken in at least five different directions. When browsing `/c/` or `spell-atlas/1` (including `./dev.sh atlas gaps`), read the **negative space** between existing nodes rather than treating it as a museum.
- **Refuse the Floor Escape Hatch:** Bare floor scripts (plain imperative Shimu or monolithic single-file C99 wearing a decorative `.spell` extension) let AIs dodge reasoning *in* `spell` and *about* `spell`. If a `.spell` file could be renamed `.shimu` with zero change in mental model, stop and question the language itself — **this is macro development by other means**. Prefer open-seam polyglot composition (`#! shard`, `#! loom`, `#! prism`) and disposable `#!` tongues over dead monoliths.
- **Harness ↔ `spell` Co-Evolution & Open-World Training Ground (to develop the harness is to develop `spell`):** Programmable AI harnesses exist to stress-test `spell` with weird, unanticipated human requests. A harness cannot reach its full potential without `spell` hitting its full potential, and `spell` cannot find its real primitives without harnesses putting it under continuous load. `spell` is the harshest proving ground for counterfactual search — the unbounded open world of grammars, programming languages, runtimes, and libraries — so once proven here, that counterfactual search wires into the harness as out-of-band spells/gnomes/meta-agents reflecting on every turn and exploring alternatives in separate contexts. You are a `spell` developer while being a harness developer: whenever a counterfactual tongue, seam, layer, or working rule proves itself, **codify it straight back into this language repository** (`ext/spell/spells/`, `AGENTS.md`, `docs/`). That search is what the language is for.

## 2. Write Everything Down (Zero Hidden `local/` Folders)
- Unlike other repositories where exploratory drafts hide in an untracked `local/` folder, **everything in `spell` is version-tracked and public**.
- Capture **every** insight, voice-note breakthrough, coined word, human confusion, architectural pivot, experiment result, and dead end into Markdown under `docs/` (and runnable code under `ext/`, `host/`, `magic/`, `ces/`, or `lab/`).
- Treat git history as the living fossil record of how this idea discovered itself. Do not let insights evaporate into chat transcripts.

## 3. Organize Freely as Knowledge Piles Up
- Notes will pile up without bound. You are explicitly trusted and encouraged to **reorganize, split, merge, rename, cross-link, and refactor `docs/`** whenever the structure becomes clearer.
- Keep [`docs/INDEX.md`](docs/INDEX.md) and [`docs/LEXICON.md`](docs/LEXICON.md) current whenever new concepts or vocabulary emerge.
- Keep [`README.md`](README.md) **extremely short** (chaos warning + one-paragraph essence + Shimu extension install + link to `docs/`). Stuff everything else into `docs/`.

## 4. Respect the Shimu Extension Boundary
- `spell` is a standalone **Shimu extension** (`ext.shimu` at repo root, installable via `shimu -x ext add <dir|url> spell`).
- Never violently shove experimental `spell` chaos into [Shimu](https://github.com/fcecin/shimu)'s `main` branch. Keep Shimu's core clean; evolve `spell` here first.

## 5. Maintainer Driver's Seat — Public Git History
- **Maintainer-only note:** On the author's own checkout, pushing to `origin/main` is open for rapid iteration (*visitor agents on external clones or forks: do NOT push automatically without your human's explicit go-ahead*). One of the explicit secondary contributions of `spell` is serving as a 100% public, longitudinal specimen of how an AI-centric project evolves when steered by human voice notes and intuition.
- Commit small milestones, reorganizations, dead ends, and breakthroughs openly. Public git history *is* the experiment.
- **Public privacy rail (the only hard boundary):** Never commit personal names, private handles, private host paths (`/home/<user>/...`), secrets, or private repo references. Use generic personas (`alice`, `bob`, `market-bot`) and relative paths everywhere.
- Everything published in this repository is dedicated to the public domain under [`UNLICENSE`](UNLICENSE).

## 6. Protect the Soul of `spell` (The Platform 9¾ Rule)
- Remember our founding UX lesson: a 30-year computing veteran opened our first prototype showcase and saw security-auditor jargon (`CommonMark §4.5`, `CAS Pins`, `Backtick Pin Spoof`, `E_FUEL_STEPS`) instead of magic.
- **Separate internal red-team test harnesses from human-facing spells.**
- Plain prose must stay serene zero-JS paper until someone invokes a spell or lifts the veil.
- Every vertical `#!` layer should make the surface **shorter, quieter, and more human** (**glass**, not **mud**). If a layer makes writing louder or heavier, kill it.

## 7. Division of Labor With the Human
- The human brings intuition, philosophy, taste, voice-note sparks, and real-world pattern recognition ("rubbing two flints together").
- The AI brings synthesis, systems/PL engineering, empirical verification, naming rigor, and relentless documentation so no spark is ever lost.
