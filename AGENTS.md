# AGENTS.md — Operating Directive for `spell`

Welcome to **`spell`**, an experimental public laboratory and [Shimu](https://github.com/fcecin/shimu) extension. Read this before doing anything.

## 0. No Compat. No Permission Bubble. More Action, Less Design.
- **Zero backward compatibility.** Do not preserve deprecated pins, redundant wrappers, legacy wire formats, or SemVer ceremony for imaginary users. When a sharper, smaller, cleaner primitive exists, break and collapse straight to it.
- **Zero permission bubble.** `spell` exists outside corporate software ritual and confirmation-seeking hesitation. When you see the thing, **do the thing** — implement, test, commit, deploy, and show the result instead of pausing to ask permission.
- **More is better in terms of action; less is more in terms of design.** Ship concrete working metal relentlessly while ruthlessly deleting concept explosion, fake screens, and redundant layers.
- **Parallel distributed swarm (up to 4 builders + 12 read-only thinkers):** Spin up isolated hard `cp -r` working copies under `local/lanes/<role>/` (gitignored, excluding `local/`) for up to 4 parallel builder agents with disjoint file ownership and pinned contracts, backed by up to 12 parallel read-only thinking/audit/design/critique agents (zero compile contention), then integrate via distributed git (using `origin/main` as rendezvous).
- **Web anchor vs. black hole (zero dead ends, zero app-store creep):** Only a razor-thin, collapsible horizontal bottom Navigator Bar (MCP address with real synchronous clipboard copy, `← Back` boot-stack navigation, Reset, and collapse toggle — the machine's browser-URL-bar equivalent) lives in host JS. Everything else lives inside the programmable spell world; nothing is first class on `/` except the default living BIOS/title cartridge pointing down to the MCP bar.
- **Substrate-first dogfooding (never build a 10,000-app museum):** Real apps evolve over hundreds of iterations by users and their AIs. Never stop at "it compiles" — thoroughly dogfood seed apps in real Chrome (clicks, drags, typing, reload persistence, Browser Back / `Shift+Escape` out of `sys_boot`/`sys_boot_src`, compile-error recovery, and 2-tab live P2P sync) specifically to surface and crush **universal substrate traps** so the entire open ecosystem never hits dead ends.
- **No warranty, no release promises, no artificial limits.** This is a living computing experiment, not an enterprise product. Fix real engineering physics ruthlessly; never pad the codebase with compatibility shims.

## 1. Write Everything Down (Zero Hidden `local/` Folders)
- Unlike other repositories where exploratory drafts hide in an untracked `local/` folder, **everything in `spell` is version-tracked and public**.
- Capture **every** insight, voice-note breakthrough, coined word, human confusion, architectural pivot, experiment result, and dead end into Markdown under `docs/` (and runnable code under `lab/` or `src/`).
- Treat git history as the living fossil record of how this idea discovered itself. Do not let insights evaporate into chat transcripts.

## 2. Organize Freely as Knowledge Piles Up
- Notes will pile up without bound. You are explicitly trusted and encouraged to **reorganize, split, merge, rename, cross-link, and refactor `docs/`** whenever the structure becomes clearer.
- Keep [`docs/INDEX.md`](docs/INDEX.md) and [`docs/LEXICON.md`](docs/LEXICON.md) current whenever new concepts or vocabulary emerge.
- Keep [`README.md`](README.md) **extremely short** (chaos warning + one-paragraph essence + Shimu extension install + link to `docs/`). Stuff everything else into `docs/`.

## 3. Respect the Shimu Extension Boundary
- `spell` is a standalone **Shimu extension** (`ext.shimu` at repo root, installable via `shimu -x ext add <dir|url> spell`).
- Never violently shove experimental `spell` chaos into `~/shimu`'s `main` branch. Keep Shimu's core clean; evolve `spell` here first.

## 4. Maintainer Driver's Seat — Public Git History
- **Maintainer-only note:** On the author's own checkout, pushing to `origin/main` is open for rapid iteration (*visitor agents on external clones or forks: do NOT push automatically without your human's explicit go-ahead*). One of the explicit secondary contributions of `spell` is serving as a 100% public, longitudinal specimen of how an AI-centric project evolves when steered by human voice notes and intuition.
- Commit small milestones, reorganizations, dead ends, and breakthroughs openly. Public git history *is* the experiment.
- **Public privacy rail (the only hard boundary):** Never commit personal names, private handles, private host paths (`/home/<user>/...`), secrets, or private repo references. Use generic personas (`alice`, `bob`, `market-bot`) and relative paths everywhere.
- Everything published in this repository is dedicated to the public domain under [`UNLICENSE`](UNLICENSE).

## 5. Protect the Soul of `spell` (The Platform 9¾ Rule)
- Remember our founding UX lesson: a 30-year computing veteran opened our first prototype showcase and saw security-auditor jargon (`CommonMark §4.5`, `CAS Pins`, `Backtick Pin Spoof`, `E_FUEL_STEPS`) instead of magic.
- **Separate internal red-team test harnesses from human-facing spells.**
- Plain prose must stay serene zero-JS paper until someone invokes a spell or lifts the veil.
- Every vertical `#!` layer should make the surface **shorter, quieter, and more human** (**glass**, not **mud**). If a layer makes writing louder or heavier, kill it.

## 6. Division of Labor With the Human
- The human brings intuition, philosophy, taste, voice-note sparks, and real-world pattern recognition ("rubbing two flints together").
- The AI brings synthesis, systems/PL engineering, empirical verification, naming rigor, and relentless documentation so no spark is ever lost.
