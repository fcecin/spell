# ADR-002: `spell-pack/1` Content-Addressed Bundles & `spell-atlas/1` World Map

- **Status:** Accepted
- **Date:** 2026-12-24
- **Scope:** `host/atlas.mjs`, `ces/deploy.mjs`, `ces/spell_service.lua`, `magic/app.js`, `web/build.mjs`, `magic/serve.mjs`

---

## 1. Context & Problem

Two operational problems arise immediately when `.spell` programs are wired by `/c/<sha256>`:

1. **Packing:** Fetching 50 tiny `.spell` tongues as 50 separate HTTP/CES requests wastes latency and per-file rent deposits, yet ad-hoc bundling ("smuggling spells inside host JS") breaks content addressing and couples programs to the host binary.
2. **Discoverability & Navigability (The Map of the World):** A cold AI connecting to a live browser room via MCP (`/r/<room>/mcp`) — without cloning GitHub — needs to know *what* tongues, packs, and live room programs exist, *how* they chain together (`#!` forward dependencies and reverse `used_by` backlinks), *what pins* they request, and *where* to fetch their bytes.

---

## 2. Decision

### 2.1 `spell-pack/1` — A Bundle IS a Content-Addressed File

A bundle of `.spell` files is a first-class immutable file stored at `/c/<pack-sha256>` (plain UTF-8 JSON or gzip-compressed JSON; clients auto-detect gzip magic `0x1f 0x8b`):

```json
{
  "format": "spell-pack/1",
  "files": {
    "c-wasm.spell": "; ...",
    "coral-room.spell": "; ..."
  },
  "hashes": {
    "c-wasm.spell": "<64-hex-sha256-of-utf8-bytes>",
    "coral-room.spell": "<64-hex-sha256-of-utf8-bytes>"
  }
}
```

**Invariants:**
1. **Strict Host/Pack Separation:** The browser host (`/c/<host-sha256>`) contains **zero `.spell` programs**. Every built-in or third-party deck is mounted as a `/c/<pack-sha256>` file (and swappable per room URL via `?pack=/c/<sha256>`).
2. **Dual Indexing on Mount:** Unpacking a verified `spell-pack/1` indexes every file by **both** its logical filename (`c-wasm.spell`) **and** its individual `SHA-256` (`/c/<file-sha256>`), verifying `SHA-256(files[k]) === hashes[k]` when provided.
3. **Composable with Lichen:** A `spell-pack/1` gzip file is a single opaque blob for `shimu -x ces commons put`, `shimu -x lichen share --public`, or `shimu -x lichen archive put` — 1 upload, 1 seal, 1 co-fundable `/c/<sha256>`.

### 2.2 `spell-atlas/1` — The Content-Indexed World Map Database

An **Atlas** is a deterministic, mergeable, content-indexed catalog mapping every known `sha256` to its structural metadata, DAG edges, and sourcing locations:

```json
{
  "format": "spell-atlas/1",
  "generated_at": "2026-12-24T00:00:00.000Z",
  "packs": [
    { "ref": "/c/<pack-sha256>", "sha256": "<pack-sha256>", "bytes": 61200, "count": 33, "sources": ["ces:/c/<pack-sha256>", "gh-pages:/c/<pack-sha256>"] }
  ],
  "mirrors": [
    { "kind": "ces", "base": "https://ces.pubcom.org" },
    { "kind": "gh-pages", "base": "https://fcecin.github.io/spell" }
  ],
  "nodes": {
    "<64-hex-sha256>": {
      "sha256": "<64-hex-sha256>",
      "names": ["coral-room.spell"],
      "kind": "tongue",
      "bytes": 6210,
      "stack": [],
      "parents": [],
      "used_by": ["<multi-board-sha256>"],
      "pins": ["crt", "surface", "chan", "cas"],
      "summary": "1x Ribosome Multiplayer Shared-Board + CAS Snapshot Machine",
      "sources": ["pack:/c/<pack-sha256>", "ces:/c/<sha256>"]
    }
  }
}
```

**Properties:**
1. **Content-Indexed Primary Key:** `nodes` is keyed strictly by 64-hex lowercase `sha256`. Multiple names/aliases or multiple mirrors pointing to the same bytes merge cleanly into ONE node with `names[]` and `sources[]` unions.
2. **Bidirectional DAG:** Forward `#!` header references (`parents`) and `#! sea` child targets populate reverse `used_by` arrays automatically, so any AI can traverse both *down* to the floor and *up* to every example built on a tongue.
3. **Zero-Server-Bloat Micro-Tier Fit:** `ces/deploy.mjs` stamps a compact index (`pack_index` ~3.5 KiB) into `spell_service.lua`, which merges live `ces.kv` room casts (`state.sea`) on the fly to serve `GET /atlas` and MCP tools `atlas_search` / `atlas_inspect` / `atlas_packs` well inside the 8 MiB micro-tier RAM cap.
4. **Front-Loadable Anywhere:** `./dev.sh atlas` builds `atlas.json` offline, merges remote CES `/sea` or Lichen archive exports, verifies transitive closures, and `web/build.mjs --pages` publishes `atlas.json` + `/c/<sha256>` directly to GitHub Pages as a fast untrusted Tier-3 mirror.

---

## 3. Consequences

- A cold AI connecting ONLY to `https://ces.pubcom.org/service/spell/r/<room>/mcp` (zero GitHub clone) can immediately search the full World Map (`atlas_search`), inspect `#!` ancestry and reverse `used_by` examples (`atlas_inspect`), fetch the raw `spell-pack/1` directly from `/c/<pack>`, and remix live.
- Any independent author or tool can publish a `spell-pack/1` + `spell-atlas/1` on GitHub Pages, CES `/c/`, or a Lichen `/k/` archive and merge them deterministically by `sha256`.
