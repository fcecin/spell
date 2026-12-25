# ADR-003: Lichen & CES Upstream Gaps Discovered by Building `spell` on Top

- **Status:** Living Audit (Build-On-Top First; Upstream Improvements Tracked Here)
- **Date:** 2026-12-24
- **Scope:** Observed friction while keeping `spell` 100% outside external Shimu (`base/lib/lichen/`, `base/lib/ces/`) and CES (`ces`, `cesh`, `cesweb`) repositories

---

## 1. Principle

`spell` is strictly a **consumer** of CES, `cesweb`, and Shimu/Lichen. Wherever `spell` can build cleanly on top of existing primitives (`spell-pack/1`, `spell-atlas/1`, `ces.kv` working memory, `progws` WebSockets, Streamable HTTP MCP), we build in `spell` without infecting lower layers.

This ADR records **concrete, measured gaps** found during real deployment on `ces.pubcom.org:53830` and real audit of `base/lib/lichen/` + `cesweb/`, ranked by operational impact.

---

## 2. What Worked Out-of-the-Box (Zero Upstream Changes Needed)

- **CES `/c/<sha256>` + `cesweb` `file_cache.js`:** Serves immutable zero-price blobs with `Access-Control-Allow-Origin: *`, ETag, and disk LRU. Re-uploading unchanged blobs deduplicates for `0 cr`.
- **Micro-tier `cesluaworkerd` + `cesweb` `service_proxy.js` & `progws.js`:** Single `ces.conn` listener cleanly demultiplexes HTTP/1.1 (`GET`, `POST /cast`, `POST /mcp`) AND `[u32 BE len]` WebSockets on one 8 MiB micro-tier service.
- **Shimu `ces/ensure-fuel!` auto-mining:** Fresh wallets automatically mine RandomX PoW for `ces commons put`, `ces service create|upgrade|fund`, and `ces call` without manual faucet intervention.
- **Lichen `lichen-archive/v1`:** Signed `/k/<pub>/archive-<name>` heads pointing to immutable `/c/<catalog_hash>` JSON catalogs with co-funding (`lichen archive fund`) and full cryptographic verification (`lichen archive verify`).

---

## 3. Concrete Upstream Gaps (Actionable Candidates for Future Lichen / CES Work)

### Gap 1 (High) — Lichen Tokens Embed UDP `host:port` Rocks, Not HTTPS `cesweb` Gateways
- **Observed:** `lichen:f1:`, `lichen:c1:`, and `lichen-archive/v1` pointers carry CES UDP endpoints (`ces.pubcom.org:53830`). Native `shimu -x lichen` speaks UDP `cesh`, but **browsers can only speak HTTPS/WSS to `cesweb` gateways**.
- **Current `spell` workaround:** `spell-atlas/1` carries explicit `mirrors: [{ kind: "ces", base: "https://ces.pubcom.org" }]` alongside `/c/<sha256>`.
- **Upstream improvement candidate (Lichen / CES):** Have Lichen record each rock's advertised `web_gateway` (already in CES `server_info`!) in `lichen-archive/v1` pointers and add `lichen archive export-web` so browser clients can pull Lichen archives directly over HTTPS without a native bridge.

### Gap 2 (High) — `cesweb` Omits `Access-Control-Allow-Origin: *` on `/k/<pubkey>/<label>` Signed Heads
- **Observed (`cesweb/src/file_cache.js:543`):** `cesweb` emits `Access-Control-Allow-Origin: *` for `font/*` and `/c/*`, but **not** for `/k/*`.
- **Impact:** A browser page on `https://node-a.example/service/spell/` can fetch `/c/<sha256>` cross-origin from `https://node-b.example/c/<sha256>`, **but cannot fetch a Lichen archive head `/k/<pub>/archive-spell` cross-origin from `node-b`** without proxying.
- **Current `spell` workaround:** Read `/k/` same-origin or publish `atlas.json` on CORS-enabled mirrors (GitHub Pages / `/c/`).
- **Upstream improvement candidate (`cesweb`):** Emit `Access-Control-Allow-Origin: *` on public `/k/*` signed heads (same public-content rationale as `/c/*`).

### Gap 3 (Medium) — Lichen `archive put` Is Single-File Only (N× Head Writes for N Spells)
- **Observed (`base/lib/lichen/lib/commons.shimu`):** `lichen archive put` re-seals the catalog `/c/<cat_hash>` and updates `/k/<pub>/archive-<name>` on **every single file**. Publishing 33 spells individually costs 33 catalog seals + 33 head writes.
- **Current `spell` workaround:** Bundle spells into one content-addressed `spell-pack/1` (`59.8 KiB` gz) and upload/archive it in **1** operation.
- **Upstream improvement candidate (Lichen):** Add `lichen archive put-dir <archive> <dir>` (single batch catalog seal + single head write).

### Gap 4 (Medium) — Micro-Tier Lua Services Cannot Seal Working-Memory Blobs Into `/c/`
- **Observed:** `cesluaworkerd` micro-tier gives `ces.kv` (private to the service, erasable, per-key rent), with no `ces.file_seal` API to promote a popular room blob directly into ownerless `/c/<sha256>`.
- **Current `spell` workaround:** `spell_service.lua` cleanly treats `ces.kv` (`/blob/<sha256>`) as **ephemeral working memory** (bounded 64-entry ring) while native `shimu -x ces commons put` / `lichen share` handles permanent `/c/<sha256>` promotion.
- **Upstream improvement candidate (CES):** Optional metered `ces.cas_seal(bytes, deposit)` (or a dedicated promoter job) if services ever need to graduate ephemeral drafts straight into `/c/` without a client wallet.

### Gap 5 (Medium) — `ces doctor` Checks `cesh` Presence, Not RPC Method Compatibility
- **Observed during live deploy:** Local `~/.shimu/ext/_data/cesh/build/cesh` passed `ces doctor` (`OK`), yet failed mid-upload with `cesh rpc does not support file_seal` after `CESH_REF` was bumped upstream in `ext/tools/cesh/ext.shimu`.
- **Current `spell` workaround:** `ces/deploy.mjs` detects that error and finishes sealing the already-staged file via a `seal`-capable `cesh` CLI binary without double-paying upload fees.
- **Upstream improvement candidate (Shimu `ces doctor`):** Compare `cesh rpc version` commit/methods against `CESH_REF` in `ext/tools/cesh/ext.shimu` and print a `WARN: stale cesh binary` with rebuild command.

### Gap 6 (Low) — Micro-Tier Wake Reserve Documentation vs Initial Deposit
- **Observed on `ces.pubcom.org:53830`:** Creating a micro-tier service with `--deposit 20M` (`0.20 cr`) ran one 10-minute wake (`~13.8M` RSS/slot) leaving `6.14M`, causing the next wake to return `HTTP 402` (`canWake: false`).
- **Current `spell` workaround:** `ces/deploy.mjs` defaults to `--deposit 100M` (`1.00 cr`) and supports `--fund <amt>` on upgrades.
- **Upstream improvement candidate (Shimu `ces service create`):** Warn if `--deposit` is below ~2× the server's `feeComputeRssByteDay` wake reserve so fresh deploys don't hibernate into immediate `402`.
