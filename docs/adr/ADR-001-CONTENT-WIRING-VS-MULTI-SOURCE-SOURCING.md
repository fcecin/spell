# ADR-001: Content Wiring vs. Multi-Source Sourcing & Client-Side Audit

- **Status:** Accepted
- **Date:** 2026-12-24
- **Scope:** `spell` (`SPELL/1`), browser host (`magic/`, `host/`), CES service (`ces/`), and native Shimu/Lichen bridge

---

## 1. Context & Problem

Modern software pretends to be wired by Git or language module systems, but in practice is wired by **Microsoft/GitHub** (`github.com/org/repo`, `raw.githubusercontent.com`, `npm`, `PyPI`). The **identity of a dependency** is conflated with **the corporate server hosting it**. If GitHub goes dark or renames a repo, builds break globally even when every machine already holds the bytes.

`spell` replaces host-bound wiring with **content addressing (`/c/<sha256>`)**, while still permitting **live locators** (`gh:`, `/k/<pubkey>/<label>`, `https://`) when mutable semantics are explicitly desired. That raises two non-trivial systems problems:

1. **The Sourcing Problem:** Once a `.spell` program wires `#! /c/<sha256>`, *where do the bytes come from* across browsers, local machines, GitHub mirrors, CES nodes, and Lichen swarms — and how does a cold AI agent discover what `/c/<sha256>` programs exist in the world?
2. **The Limit-Case Problem:** In the limit case, a client retrieves every `.spell` file it cares about into a local content-indexed database (`sha256 -> bytes`). Once retrieved, programs include each other purely by hash with zero network calls. How do we bridge N=1 today cleanly to that limit case without requiring critical mass on Day 1?

---

## 2. Decision

### 2.1 Hard Separation: Wiring vs. Sourcing vs. Live Specification

Every reference in `SPELL/1` belongs to exactly one of two semantic categories:

| Category | Syntax | Meaning | Caching & Mutability |
|---|---|---|---|
| **Content Wiring** | `#! /c/<sha256>` (or `#! <name>` resolved inside a content-addressed `spell-pack/1`) | *What* the code is (immutable mathematical identity) | Cacheable forever (`IndexedDB` + local CAS); fetchable from **any** untrusted mirror and verified fail-closed via `SHA-256(bytes) === <sha256>` |
| **Live Specification Locator** | `#! /k/<pubkey>/<label>`, `#! gh:<owner>/<repo>/<path>`, `#! https://...` | *Who* speaks right now (the locator itself is part of the live specification) | Mutable by design; must be resolved on demand or explicitly pinned to `/c/<sha256>` via `boot/seal-closure` for reproducible freezes |

**Core invariant:** Content wiring (`/c/<sha256>`) MUST NEVER depend on any single host surviving. Hosts (GitHub Pages, `ces.pubcom.org`, peer CES gateways, Lichen rocks, local disk) are strictly **interchangeable sourcing tiers**.

### 2.2 The 5-Tier Multi-Source Sourcing Stack (Untrusted Mirrors, Verified by Hash)

Any client (browser or CLI) resolves `/c/<sha256>` through an ordered read-through cache stack, verifying `SHA-256(bytes) === <sha256>` on every miss before admitting bytes to Tier 0:

```text
Tier 0 — Local Content-Addressed Cache
         Browser IndexedDB (`spell-cas-v1`) / Local Disk (`~/.shimu/magic/cas/`)
         [0 ms, offline, persistent across sessions — approaches the limit case]
   │ miss
   ▼
Tier 1 — Mounted `spell-pack/1` Bundles (`/c/<pack-sha256>`)
         [1 fetch yields dozens/hundreds of content-addressed spells, indexed by name AND sha256]
   │ miss
   ▼
Tier 2 — Active CES Room Working Memory (`GET <service>/blob/<sha256>` in `ces.kv`)
         [ephemeral live drafts, remixes, and AI edits before permanent sealing]
   │ miss
   ▼
Tier 3 — Fast Front-Load Mirrors (Optional / Explicit: e.g. GitHub Pages `/c/<sha256>` + `atlas.json`)
         [free global CDN, $0, 0 PoW — demoted from "Lord of the Namespace" to dumb untrusted mirror]
   │ miss
   ▼
Tier 4 — Sovereign CES `/c/<sha256>` & Lichen Multi-Rock Swarm
         (`https://ces.pubcom.org/c/<sha256>`, peer CES gateways, `shimu -x lichen get`)
         [Microsoft-free, co-funded permanence; survives GitHub disappearing]
```

**Why front-loading with GitHub + using CES for working memory works:**
- Because wiring uses `/c/<sha256>` (not GitHub URLs), front-loading mirrors and catalogs on GitHub Pages gives instant Day-1 speed and $0 bandwidth while **zero code is locked to GitHub**.
- Meanwhile, CES (`spell_service.lua` + `ces.kv`) serves as the **live working memory** for rooms, multiplayer WebSockets, and zero-install Remote MCP — and **Lichen** replicates permanent `/c/` files and `/k/` archives across independent CES rocks.

### 2.3 Security & Anti-Theater: Client-Side Cold Intelligence + Sandbox, Not Server Sanitizers

We explicitly **reject** server-side LLM sanitization (`ces.think` airlock) and premature Web-of-Trust reputation graphs at N=1:
- **Execution containment is already hard-enforced by the substrate:** browsers run every spell inside an isolated `shimu.wasm` Web Worker (`0 fs`, `0 shell`, hard `worker.terminate()` watchdog, strict CSP, rolling-MAC pin dispatch, WebCrypto SHA-256 verification).
- **Source inspection is solved on the client with real intelligence:** an agent auditing an unknown 3 KB `.spell` starts a cold, read-only check on its own frontier model (*"is this hostile?"*), without inventing centralized server-side AI gatekeepers or requiring critical-mass curator networks.

---

## 3. Consequences

- **Positive:** Zero vendor lock-in to GitHub; instant offline warm boots via browser `IndexedDB`; clear mental model separating working memory (CES `ces.kv`), fast mirrors (GitHub Pages), and sovereign permanence (CES `/c/` + Lichen).
- **Tradeoff:** Clients must manage a small persistent local cache (`IndexedDB` quota cap, e.g., 32 MiB LRU) and explicitly distinguish pinned `/c/` imports from mutable live locators (`gh:`, `/k/`).
