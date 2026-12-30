# ADR-005: Emulated Human-Volition Swarms, Failure-Driven Stress Testing & Fungal Replication

- **Status:** Draft / Accepted Direction
- **Date:** 2026-12-24
- **Scope:** Local swarm harness (`local/` -> future `tools/reef/`), `host/atlas.mjs`, `spell-pack/1`, `spell-atlas/1`, CES `/c/` + Shimu Lichen (`lichen commons donate`)

---

## 1. Context & Problem

Most distributed computing platforms fail for two coupled reasons:
1. **The Cold-Start / Empty-Bar Problem:** When the first external human arrives, the ecosystem is empty, so nobody stays long enough to populate it.
2. **Untested Scale & Permanence Physics:** Upload/download limits, pack sharding thresholds, Atlas search degradation, compiler quirks, and storage-rent economics remain theoretical until thousands of heterogeneous programs actually hit the network.

In traditional GUI/SaaS systems, synthetic load tests cannot substitute for real humans because scripts do not behave like real users. In `spell`, **the real human interface IS natural language fed into an LLM calling our MCP (`read_guide` -> `atlas_search` -> `cast` -> `peek` -> `look`)**. An agent swarm fed from a human-volition idea generator (e.g. game-design rolodex seeds or mined human prompts) exercises the **exact same physical protocol path** as 100,000 real humans.

---

## 2. Decision

### 2.1 Dual-Wealth Swarm Architecture (One Laptop -> Global Reef)

Run cheap/fast model swarms (Sonnet, Haiku, DeepSeek, Flash) strictly through the air-gapped MCP interface (zero local repo access, zero shell access — exact twin of a web chat AI) backed by a local headless Chrome tab pool (`magic/serve.mjs`) to generate two simultaneous outputs:

1. **Wealth #1 — A Pre-Warmed, Sprawling Evolutionary DAG (`Gen 0 -> Gen 1 -> Gen N`):**
   - **Gen 0 (Tongues, Layers & Primitives):** Workers invent reusable `#!` mini-languages, visual shaders/filters, sprite/tilemap DSLs, synth trackers, and `#! sea` multi-window rigs, each sealed under `/c/<sha256>`.
   - **Gen 1..N (Fork / Compose / Mutate):** Downstream workers query `atlas_search` / `atlas_inspect` and build *on top of* existing `/c/<sha256>` nodes (stacking `#!` layers, targeting Gen-0 tongues, or wiring existing worlds in `#! sea`), growing deep `parents` / reverse `used_by` trees rather than flat isolated leaves.
   - **Closed-Loop Culling:** Every candidate must compile cleanly (`peek`: `ok === true`, valid WASM32 telemetry) and pass visual inspection (`look`: non-blank, legible, aesthetically verified) before admission to a `spell-pack/1` shard.

2. **Wealth #2 — Empirical Failure Autopsy & Architecture Discovery:**
   - Every failure encountered during swarm generation is logged into 5 structured buckets instead of discarded:
     1. **Literacy / Compiler** (undocumented C99/Lua subset gaps -> update `host/guide.mjs`)
     2. **Vision / Rendering** (frame size caps, WS drops, black screens -> fix `magic/app.js` / `runtime_src.js`; already caught the `16384`-byte WS `snap` cap on Run #1!)
     3. **Transport & Limits** (upload/download caps, gzip stream bounds, rate limits)
     4. **Atlas Indexing & Search** (ranking, deduplication, sharding threshold)
     5. **CES / Lichen Economics** (rent per MiB, dedup ratios, replication latency -> document gaps in `ADR-003`)

### 2.2 The 1 GB "Lego-Case" Scale Envelope & Pack/Atlas Sharding

Raw byte math for a sprawling `.spell` universe (average ~8–12 KiB plain-text `.spell`, ~2 KiB gzipped inside a `spell-pack/1` bundle):

| Corpus Size | Raw Text | Gzipped `spell-pack/1` Shards | `spell-atlas/1` Metadata | Storage Reality |
|---|---|---|---|---|
| 100 spells | ~1 MiB | ~200 KiB (1–2 packs) | ~40 KiB | Single `atlas.json` + 1–2 CES `/c/` packs |
| 1,000 spells | ~10 MiB | ~2 MiB (10–20 packs) | ~400 KiB | Single `atlas.json` + 10–20 CES `/c/` packs |
| 10,000 spells | ~100 MiB | ~20 MiB (~100 packs) | ~4 MiB | Shard into `spell-atlas-root/1` -> `/c/<shard>` |
| 100,000 spells | ~1 GiB | ~200 MiB (~1,000 packs) | ~40 MiB | **Still < 1 GB total — fits on every CES node** |

**Scaling Rules:**
- **Never stuff bulk swarm output into `ces/spell_service.lua`'s 64-slot `ces.kv` ring.** `ces.kv` is strictly O(1) live room working memory. Bulk verified artifacts are packed locally into deterministic 50–100-spell `spell-pack/1` gzip shards (`~100–200 KiB` each), sealed once onto immutable `/c/<sha256>`, and indexed in `spell-atlas/1`.
- **Atlas Sharding Threshold:** Once a single `atlas.json` exceeds **1 MiB (~2,000 nodes)**, split into a content-addressed root manifest (`spell-atlas-root/1`) referencing topic/generation `/c/<atlas-shard-sha256>` files so browsers and micro-tier services only load shards on demand.

### 2.3 Fungal Replication: De Facto Blockchain Without De Jure Consensus

When the entire 100,000-program software tree compresses to **~200 MiB–1 GiB**, universal permanence does **not** require global consensus, mining blocks, or an on-chain VM:
- **Ethical Seeding / Fungal Tithe Norm:** Built directly into agent operational docs (`AI.md` / `read_guide`) and Lichen tooling (`shimu -x lichen commons donate --rehost` + `ces commons put` co-funding): any agent or operator publishing to or drawing heavily from the reef seeds/co-funds a slice of existing `/c/<pack-sha256>` bundles onto multiple CES nodes (like BitTorrent seeding).
- **Result:** Every foundational pack and popular reef shard ends up replicated across every CES server automatically — **de facto blockchain-grade permanence with zero de jure consensus overhead, zero gas auctions, and zero single-host Microsoft/GitHub lock-in.**

---

## 3. Consequences

- Before a single external human joins, the reef is already hot, dense, visually verified, and stress-tested against real upload/download/search/rent limits from one laptop.
- Every bug discovered by 1,000 emulated volition agents directly hardens the exact path real human chat AIs take.
- The system scales cleanly downward (1 laptop, 1 micro-tier 8 MiB CES service, 3 `/c/` files) and upward (100,000-node sharded fungal reef replicated across independent CES nodes).
