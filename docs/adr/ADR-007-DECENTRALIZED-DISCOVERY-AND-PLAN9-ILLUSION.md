# ADR-007: Decentralized CES/Lichen Discovery & Plan-9 Diminutive-Machine Illusion

- **Status:** Accepted (Phase 1 Implemented; Phase 2 Blueprint Locked)
- **Date:** 2026-12-25
- **Supersedes / Extends:** Extends `ADR-002` (`spell-pack/1` & `spell-atlas/1`), `ADR-003` (Lichen & CES gaps), `ADR-005` (fungal replication), and `ADR-006` (Phantom-Localhost).

---

## 1. Problem Statement

A single CES service (`ces/spell_service.lua`) with one bounded 64-entry rolling `/sea` ring is only a **single node**, not a decentralized software world:
1. **Discovery & App-Store Decentralization:** Bundling a default OS (`magic-home.spell`) is fine for boot ergonomics, just like every OS ships core tools. But almost all software must live *out there* across independent CES rocks and peer-signed Lichen archives, discoverable and runnable by humans and remote AIs without a centralized app store.
2. **ABI & Containment Illusion ("What does a spell think it's running on?"):** When you pull an arbitrary `.spell` from decentralized search, it usually has **no idea** `SPELL/OS` (`#! rio`) exists — it expects to own a machine (a VGA framebuffer, a `store`, a `chan` topic, or even just `println` stdout). Conversely, an OS-aware spell may want to detect whether it is hosted in a portal without needing extra privileges.

---

## 2. Decision Part A — Decentralized Discovery Plane (CES + Lichen)

Use the existing bare-metal **CES** and **Lichen** primitives directly (zero custom centralized broker, zero edits to upstream `shimu` / `ces` / `lichen`):

### Implemented in Phase 1 (`host/lichen_net.mjs`, `ces/spell_service.lua`, `host/runtime_src.js`, `host/desktop.mjs`, `lab/flagship/whisper.c.spell`)
1. **Same-Origin `/c/` & `/k/` Unlock:** Browser (`host/runtime_src.js`) and native desktop (`host/desktop.mjs`) allow read-only `GET`/`HEAD` (no query string, no control chars, no traversal, `credentials: 'omit'`, `redirect: 'error'`) to `/c/<64-hex>`, `/k/<64-hex>/<label>`, and `peers`.
2. **Micro-Tier Peer Gossip (`ces/spell_service.lua`):**
   - `GET /peers` exposes **0-fee live CES rock topology** (`ces.server_info()` + `ces.peers()`, 30 s RAM cache, bounded `MAX_ROCK_PEERS = 32`) alongside a bounded O(1) `MAX_PEERS = 32` registry of peer spell-service URLs, signed Lichen archives (`/k/<pub>/archive-<name>`), and opaque wind rooms (`lichen:r1:...`).
   - `POST /peers` has its own rate-limit bucket, strict public-HTTPS / `/k/` / `lichen:r1:` validation, owner `pinned` protection against anonymous overwrite/eviction, and never burns `/publish`'s daily KV-deposit breaker on overwrite.
   - Exposed in `/agent.json`, `/atlas`, and MCP tool `discover_peers` (14th MCP tool).
3. **CLI & Native Decentralized Plane (`host/lichen_net.mjs` + `./dev.sh discover | archive | wind`):**
   - `discover`: walks live CES rocks (`shimu -x ces server find --json`, 0 cost), inspects `lichen trust`, crawls DNS-validated public `/peers` + `/atlas`, verifies Ed25519 `CESH1|pub|label|seq|sha256` heads fail-closed (`node:crypto` Ed25519 SPKI), and merges a provenance-tagged `spell-discovery/1` index.
   - `archive`: wraps `shimu -x lichen archive put|ls|verify|get|fund` (cryptographically signed `/k/<pub>/archive-<name>` -> `/c/<catalog_hash>`) and `shimu -x lichen commons donate <pct> --rehost` (peer-salted HRW fungal replication).
   - `wind`: mints opaque zero-server-address `lichen room` invites (`lichen:r1:...`) and bridges live ephemeral whispers & clickable `/c/<sha>` / `/k/<pub>` spell slips bidirectionally between `lichen room` and CES WebSocket `chan`.
4. **Ambient Discovery Wind (`lab/flagship/whisper.c.spell`):**
   - `< 24 KiB` `#! c-kit` ephemeral chat + drifting clickable `/c/` & `/k/` spell slips (zero accounts, zero scrollback, zero feed; clicking any drifting slip calls `sys_boot(ref)` to open it directly).

### Phase 2 Blueprint (In-OS Search & 1,000–100,000 Spell Sharding)
1. **Verified Lichen Wire Formats (`cesweb` + `shimu` ground truth):**
   - Signed head `/k/<pub>/<label>`: `{"v":1,"pubkey":"<64-hex>","label":"...","seq":<ms>,"payload_b64":"...","sha256":"<64-hex>","sig":"00<128-hex>"}`, signed over `"CESH1|pub|label|seq|sha256"`.
   - Archive head `/k/<pub>/archive-<name>` decodes `{"v":1,"format":"lichen-archive/v1","name":"...","catalog_hash":"<64-hex>",...}` -> immutable `/c/<catalog_hash>` (`Access-Control-Allow-Origin: *` already live on `/c/*` across `cesweb` rocks!) -> `lichen:f1:` single blob or `lichen:c1:` chunked manifest.
   - Profile head `/k/<pub>/profile` already supports `roots` (`<= 32` entries) for `archive-spell`, `atlas`, and `follow-<nick>: /k/<peer_pub>/profile` Web-of-Trust crawling with zero upstream schema changes.
2. **Host-Side Virtual Search & `host/lichen_web.js` + `host/ed25519.js`:**
   - Keep Ed25519, gzip, and multi-thousand-node indexing in the JS/native host (`magic/app.js` + `host/desktop.mjs`), exposing compact paged `net_get("search?...")` and `net_get("lichen/archive/<pub>/<name>")` to `magic-home.spell` (Grimoire tabs `ALL | SEA | ATLAS | ARCH | PEERS`, 1-click spawn into `#! rio` portal).
3. **Multi-Pack `spell-atlas-root/1` Sharding (`host/atlas.mjs` + `ces/spell_service.lua`):**
   - Compress `exportCompactIndex` by omitting redundant 64-hex parents already resolved inside the core pack (`8,132 B -> ~4,900 B`).
   - Add immutable `/c/<atlas-root-sha>` (`spell-atlas-root/1`, ~180 B/shard -> ~2.2 KiB for 1,000 spells, ~18 KiB for 10,000 spells) + 1 optional `atlas_root` field (+128 B Lua RAM, 0 extra KV slots) so `fetchRef` hydrates 50–100 spells in one `/c/<pack-sha>` fetch cached in IndexedDB.
4. **Honest Upstream Walls:**
   - `cesweb` currently emits `Access-Control-Allow-Origin: *` on `/c/*` and `font/*`, NOT `/k/*`, and strips CORS headers from Lua services (`ADR-003 Gap 2`). Browser reads `/k/` same-origin + `/c/` cross-origin from any `cesweb` rock; native `desktop.mjs` / `lichen_net.mjs` bypasses CORS and walks UDP rocks directly.

---

## 3. Decision Part B — Plan-9 Diminutive-Machine Illusion (`#! rio` ABI)

Inside `shimu.wasm`, spells never see host OS primitives (`host/harness.shimu` seals `fs/*`, `sys/*`, `net/*`, `gfx/*`, `audio/*`, `host/call`, `cc/compile` before byte 0). Every spell runs purely against the 8 OCap pins (`surface`, `compute`, `chan`, `cas`, `net`, `clock`, `proc`, `store`).

### Principle: 99% OS-Unaware Spells, Virtualized by the Outer `#! rio` World
To run arbitrary spells found via decentralized search without breaking or leaking host privileges:
1. **Diminutive Virtual Terminal Fallback (~170 LOC across `harness.shimu`, `cloud.shimu`, `rio.spell`, `magic-home.spell`):**
   - Capture `print`/`println`/`eprint`/`eprintln` inside a closure-private `with-stdout` sink (128 lines / 16 KiB per `pid`).
   - If a spawned spell never paints its `surface`, returns a non-machine value, or faults cleanly (`E_NO_PIN`, `E_NOT_FOUND`, `E_NOT_MACHINE`), render its captured output, return value, OCap grant hint, and source preview inside a scrollable diminutive TTY directly in its portal framebuffer pixels (zero extra JS chrome; scrollable via Up/Down/PgUp/PgDn).
2. **Virtualized 16 KiB RAM Scratch `store` inside `#! rio` Portals (~73 LOC):**
   - When `WIN_CAP_STORE` is not granted (`P_CAPS_DEF = 31`), give the portal an isolated 16 KiB ephemeral RAM `store` with an unlinkable anonymous portal `__id_pub` (wiped on `kill`/`respawn`, preserved across `win_wrap`, zero access to host IndexedDB, neutral Event Horizon rail).
3. **Aspect-Honest Diminutive VGA + Bijective Mouse (~62 LOC in `worker_src.js` & `cloud.shimu`):**
   - Fixed-resolution spells (`320x200` VGA, `256x256` / `320x180` `#! machine05`, `160x100` `lua-wasm`) letterbox/pillarbox with pure-integer `calcFitRect` and bijective mouse remapping (dropping bezel margin clicks cleanly); dynamic `frame_w() == 0` spells remain edge-to-edge.
4. **Zero-Privilege 1% OS-Aware Probe:**
   - Read-only synthetic store keys: `store_get("__host")` returns `"rio"` inside portals and `-1` standalone; `store_get("__store")` returns `"ram"` or `"disk"` inside portals and `-1` standalone. Zero new WASM imports or host pins.

---

## 4. Consequences
- **No centralized gatekeeper:** Anyone (human or AI) can publish spells to a signed `/k/<pub>/archive-spell`, replicate across rocks via `lichen commons donate --rehost`, announce in `/peers` or toss into a `lichen:r1:` wind room, and be found and booted inside a diminutive virtual machine by any other peer.
- **No browser/native split in spell authoring:** The same unmodified `.spell` runs standalone in a browser tab, inside `#! rio`, in `./dev.sh desktop`, or in `native/spell-native` (`114 KiB` pure C99).
