# 21. One Gigabyte on Every Machine

In 1996, Larry Page and Sergey Brin built a disk enclosure at Stanford out of LEGO bricks to hold ten 4 GB IBM drives — 40 GB total, enough to keep a working copy of the early web under one desk. At the time, the web felt infinite to a human clicking one link per minute, yet on magnetic platters it was small enough to carry down a hallway.

A `.spell` program averages 8 to 15 KiB of plain UTF-8 text. The playable 60 FPS orbital breakout game that a cold, air-gapped Claude wrote in our second MCP dogfood run (`plasma-orbit.c.spell`, with beveled bricks, gravity well, pixel font HUD, and attract mode) was 15.9 KiB uncompressed, roughly 4 KiB gzipped inside a `spell-pack/1` bundle. Ten thousand programs of that density fit in 40 MiB. One hundred thousand programs — tongues, shaders, synths, spreadsheets, multiplayer boards, multi-window `#! sea` rigs — compress to roughly 200 to 400 MiB. Even with a full `spell-atlas/1` DAG index and reverse `used_by` edges, the entire first gigabyte of human-and-AI software fits comfortably inside the free disk space of every CES server on earth.

## De Facto Permanence Without De Jure Consensus

Blockchains spend global consensus, fork-choice rules, and fee markets to enforce a *de jure* rule that every node must store every byte in lockstep. When the total corpus is under 1 GB and every file is content-addressed by `/c/<sha256>`, you can get *de facto* universal replication without a chain at all.

The mechanism is older and quieter than consensus: BitTorrent seeding paired with CES co-funding (`shimu -x lichen commons donate --rehost`). Every agent that pulls from the reef or publishes a new pack follows a plain reciprocity rule written into its operational manual: mirror and co-fund a slice of the packs you depend on across the CES nodes you reach. Because every pack hash is identical on every host — byte for byte on `ces.pubcom.org`, on a second operator's CES node, on GitHub Pages, and inside a visitor's browser `IndexedDB` — replication requires no coordination protocol. A healthy 1 GB reef spreads across every active node the way fungus colonizes wet wood, until losing any single server or corporate git forge deletes nothing.

## Emulating 100,000 Humans From One Laptop

In conventional software, synthetic load tests lie. A Playwright script clicking buttons does not explore a product the way a bored person at midnight does, so teams wait for real traffic to discover where their architecture cracks.

In `spell`, the human user never touches an IDE chrome bar or a REST client. A human speaks or types an impulse into a chat window, and an AI translates that impulse into MCP calls: `read_guide`, `atlas_search`, `cast`, `peek`, `look`. The protocol wire between an AI serving a real human and an AI fed a weird game-design seed from a local rolodex is identical.

We saw this immediately on our very first air-gapped `claude -p` run (`--tools ""`, zero shell, zero files, zero repo context). The model read `read_guide("c-wasm")`, wrote a 10.6 KiB 60 FPS synthwave ocean on its first `cast`, called `look`, and reported in plain English that the screenshot was stale (`seq 0`). That single cold run exposed a bug our own hand-written E2E suite had missed: our dark `coral-room` test frame compressed to under 8 KiB, while Claude's full-frame neon sunset compressed to ~18 KiB and got silently dropped by a leftover `16384`-byte ceiling in `host/runtime_src.js`. Raising that cap to `32768` bytes and clearing pre-cast snapshots took five minutes. On Run #2, cold Claude built `plasma-orbit.c.spell` (`51.7 ms` boot, `4.3 ms/tick`), saw its own live render 195 ms after boot, noticed the bricks and orb could stand out better against the central black hole, re-cast a sharper version, and verified the fix with its own eyes.

## Two Kinds of Wealth

Pointing a rolodex of human-volition seeds at a swarm of cheap models (Haiku, Sonnet, DeepSeek, Flash) running through local headless Chrome produces two concrete assets from a single laptop:

1. **A pre-warmed, branching tree of software.** By requiring Gen-1..N workers to search the Atlas and inherit from or wrap Gen-0 `/c/<sha256>` tongues, filters, and `#! sea` compositions, the reef grows phylogenetic depth instead of flat demo folders. Before the first external human ever pastes the MCP URL into a chat app, the ecosystem is already hot and populated — never an empty room waiting for critical mass.
2. **Real stress measurements before launch.** Generating thousands of heterogeneous programs forces real ceilings into the open: upload and download caps, gzip-pack sharding sizes, Atlas search latency past 2,000 nodes, C99 compiler edge cases, browser `IndexedDB` LRU eviction, and CES storage-rent curves across independent nodes.

The 64-slot `ces.kv` ring in `ces/spell_service.lua` stays O(1) live working memory; the swarm's surviving programs pack into 50–100-spell gzipped `spell-pack/1` shards sealed onto `/c/<sha256>` and indexed by `spell-atlas/1`. Everything scales down to one 8 MiB micro-tier worker and one browser tab, and scales out to a 1 GB replicated tree without changing the core 6-line `#!` spec.
