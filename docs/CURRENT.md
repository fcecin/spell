# CURRENT.md — Single Source of Truth for `spell` (Current Architecture)

> **Purpose:** `docs/architecture/00`–`15`, `docs/landmarks/01`–`08`, and `docs/audits/audit01`–`audit09` are preserved historical stratigraphy from earlier spikes (`ces-kernel/2`, `/r/<room>`, 6-pin drafts). **This page is the canonical live map of the current stack.** If any older document contradicts this file, this file wins.

---

## 1. Live Routes & Chrome Contract (`ces/spell_service.lua` + `magic/app.js` + `magic/serve.mjs`)

- **Live Zero-VPS Deployment:** `https://ces.pubcom.org/service/spell/` (plus static mirror at `https://fcecin.github.io/spell/magic/`).
- **Zero Rooms (ADR-006):** `/r/<room>` is dead. Every browser tab is a private **Phantom-Localhost Machine** (`<machine-id>` in `localStorage`, persisted state in IndexedDB `IDB_MACHINE` + `IDB_KV`).
- **Host HTML Chrome Boundary:** Exactly ONE razor-thin collapsible 28 px bottom **Navigator Bar** (active world label, live MCP URL + synchronous `Copy`, `← Back` boot-stack button, always-visible `Reset` to clear saved IndexedDB machine state and boot fresh `SPELL/OS`, and collapse toggle). Zero sidebars and zero hover docks; `SPELL/OS` (`#! rio`) uses zero DOM `.cloud-tile` overlays so every pixel above the bar belongs to the running `.spell` framebuffer (`1280×684` default, up to `2048×1600`), while the legacy `#! sea` multi-window layer mounts `.cloud-tile` DOM containers inside `<div class="cloud-stage">`.
- **Exact HTTP & WebSocket Endpoints:**
  - `GET  /` — ~2 KiB shell fetching 3 immutable `/c/<sha256>` assets (`wasm`, `host`, `spell-pack/1`) with `Cache-Control: no-store`.
  - `GET  /#c=<sha256>` / `/#play=...` / `/#gh=...` — Read-only immutable share links (never overwrite your saved personal machine).
  - `POST /m/<machine-id>/mcp` — Streamable HTTP MCP (`2025-03-26`) private bearer cable for this machine (RAM-only RPC, 0 CES KV rent).
  - `POST /m/<machine-id>/cast` — Push inline `#!` source (`<= 192 KiB`) or `/c/<sha256>` ref directly to this browser machine.
  - `WS   /ws?m=<machine-id>` — Live browser cable for MCP RPC (`cast`, `peek`, `look`, `machine_state`, `machine_drive`) + orthogonal multiplayer `chan` pub/sub topics.
  - `POST /publish` — Seal a `.spell` blob (`<= 192 KiB`) into CES `ces.kv` + World Atlas inside a **64-entry rolling Sea ring** (owner-pinned entries are preserved across FIFO eviction; truly permanent archives live in immutable `/c/<sha256>`), returning a `/#c=<sha256>` `share_url`.
  - `GET  /sea?latest=1` — Bounded newest-first published Sea catalog.
  - `GET  /atlas` — Content-indexed `spell-atlas/1` DAG (`parents`, reverse `used_by`, `pins`, `sources`).
  - `GET  /blob/<sha256>` — Immutable raw `.spell` source (`Cache-Control: public, max-age=31536000, immutable`).
  - `GET  /stage/<sha256>` — Ephemeral staged `.spell` source (`Cache-Control: no-store`, falling back to published `/blob/<sha256>`).
  - `GET  /peers` — Bounded O(1) decentralized federation directory: 0-fee live CES rock topology (`ces.server_info()` + `ces.peers()`, 30 s RAM cache) plus up to `32` announced peer spell services, signed Lichen archives (`/k/<pub>/archive-<name>`), and opaque `lichen:r1:...` wind rooms (`POST /peers` rate-limited, SSRF-hardened, owner `pinned` protected).
  - `GET  /agent.json` — Machine-readable discovery manifest (includes `peers_url`).
  - **Same-Origin Guest `net` Routes:** Read-only `GET`/`HEAD` to `/c/<64-hex>`, `/k/<64-hex>/<label>`, `peers`, `sea`, `atlas`, and `blob/<64-hex>` (strictly rejecting control chars, query strings on `/c/`+`/k/`, traversal, and non-GET/HEAD).
  - **CLI Decentralized Plane (`./dev.sh discover | archive | wind`, `host/lichen_net.mjs`):** Multi-rock `ces server find` + DNS-verified `/peers`/`/atlas` + Ed25519-verified `/k/<pub>/archive-*` crawler (`spell-discovery/1`), signed `lichen archive` & `lichen commons donate --rehost` wrapper, and opaque `lichen:r1:...` room <-> CES WS `wind` bridge.
  - **Pure-C99 Standalone Runtime (`./dev.sh native`, `native/spell-native`):** Zero-Node, zero-Chrome ~`115 KiB` stripped C99 WASM32 VM + X11/PNG + TLS 1.2+/RFC 6455 WS runtime.
    - **Compile trust:** `spell-native` finds `ext/spell` from `$SPELL_ROOT` or next to its own executable, and never from the current directory. It checks one canonical form of the guest C and compiles that same text.
    - **Compile cache:** The file name covers the full C source, the `shimu --build-id` and the Stage-2 tier. A cached run thus also needs `ext/spell` and `shimu`. Stage-0 output never enters the cache. The `app:<sha256>` identity covers only the spell bytes.
  - **Sandboxed Lua 5.4.7 WASM32 Tongue (`#! machine05`, `tools/machine05/machine05.wasm`):** 0-import `272 KiB` Lua 5.4.7 WASM32 reactor (`0.55 ms/f`, `__gc`-disabled, pattern-ReDoS & `E_FUEL` budgeted) pinned as a 4th immutable `/c/` asset.
  - **Local-only dev endpoints (`magic/serve.mjs`):** Single-machine shorthand and dev routes `POST /mcp`, `POST /cast`, `GET|POST /ack`, `POST /reset`, `GET /state`, `GET /events`, and local CAS `GET /c/<sha256>`.

---

## 2. The 8 Orthogonal OCap Pins (`host/harness.shimu` + `ext/spell/cloud.shimu`)

Older docs cite 6 pins (before `clock` and `store` were separated) or 7 pins (before persistent local `store` was promoted to a full pin alongside `cloud.shimu`'s 7 pins). The live browser runtime grants **8 explicit OCap pins** (plus the `crt` adapter derived user-side from `surface`):

| # | Pin | Role & Enforcement Boundary |
|---|---|---|
| 1 | `surface` | Unified RGBA blit, 2D draw, post-filter luminance ramp, input poll, viewport, and embedded `#! rio` alpha-tagged (`1..7`) portal `sub` surfaces with host-enforced 14 px warm-ink Event Horizon capability rails. |
| 2 | `compute` | Client-side C99→WASM32 AOT (`cc/compile` with V8 `ccCache`) + WASM32 execution (`<= 1 MiB` binary, `<= 16 MiB` linear RAM per guest instance). |
| 3 | `chan` | Bounded capability FIFO pipes + topic-scoped P2P pub/sub (`BroadcastChannel` + CES WebSocket). |
| 4 | `cas` | Bounded SHA-256 verified Content-Addressed Store (`E_INTEGRITY` fail-closed, per-cast isolated). |
| 5 | `net` | Same-origin / allowlisted async HTTP (`credentials: 'omit'`, `redirect: 'error'`, RFC1918/IPv6 SSRF-blocked, `<= 4` in-flight, `<= 256 KiB` body cap, gesture + cooldown gated on `POST /publish`). |
| 6 | `clock` | Explicit monotonic clock & seed capability. |
| 7 | `proc` | Multi-process `#!` Spell spawner (`spawn`, `stat`, `step`, `event`, `kill`; strict $P_{\text{child}} \preceq P_{\text{parent}}$; zero-capability OS `isolate: true` on native CLI). |
| 8 | `store` | Persistent browser IndexedDB key-value disk (`get`/`put`/`del`/`list`/`pack`, `<= 64 KiB` total, `<= 4095 B` per value; `__id_pub` read-only Ed25519 identity; namespaced per-app on immutable `/#c=` views). |

Inside `#! rio` portals (`ext/spell/spells/rio.spell`), child handles are strictly attenuated per slot (`owned-wids`, `owned-chans`, `owned-inboxes`, `surface blit` handle guard); `#! rio` portals omit `store` and `proc:ro` by default (`P_CAPS_DEF = 31`), except shell `spawn <symbolic-name>` which explicitly grants `proc:ro` for introspection tools.

---

## 3. Exact Live MCP Tool Inventory (14 Tools)

Exposed over `POST /m/<machine-id>/mcp` (`ces/spell_service.lua` & `magic/serve.mjs`):
1. `read_guide` — Dialect ABIs (`overview`, `c-kit`, `c-wasm`, `lua-wasm`, `coral-room`, `tracker`, `classic`, `all`)
2. `cast` — Push inline `#!` source or `/c/<sha256>` ref onto this live machine
3. `publish` — Seal `.spell` blob into the 64-entry rolling Sea ring (owner-pinned entries preserved) + mint `/#c=<sha256>` `share_url`
4. `look` — Single-call live browser screenshot (`refresh=true`, optional 1:1 native-pixel `x,y,w,h` crop)
5. `peek` — Machine telemetry & source (`detail='casefile'` for deterministic live Case File + Ed25519 identity)
6. `sea` — List newest published immutable spells
7. `fetch_blob` — Read raw source by 64-hex SHA-256
8. `list_tongues` — List built-in compilers, `#!` layers, and pins
9. `atlas_search` — Search `spell-atlas/1` DAG by query, kind, parent, or pin
10. `atlas_inspect` — Inspect forward `#!` parents, reverse `used_by` backlinks, and source
11. `atlas_packs` — List mounted `/c/<sha256>` pack URLs & sourcing mirrors
12. `machine_state` — Read/write/export/import browser IndexedDB `store` over RAM-only WS RPC
13. `machine_drive` — Drive live running OS/world with bounded `key`/`text`/`paste`/`mouse` actions without rebooting
14. `discover_peers` — List live CES rock peers (`ces.peers()`), federated spell services, signed Lichen `/k/<pub>/archive-*` heads, and opaque `lichen:r1:...` wind rooms

---

## 4. Audit Generation & Honest Ceilings

- **Audited Generation:**
  - `docs/audits/audit01`–`audit09` targeted **Spike 0 / Spike 1** (`ces-kernel/2` / `01_engine.js`), which is superseded.
  - `docs/audits/audit10_spell1_spec_and_kernel.md` and `audit10_ribosome_and_black_hole.md` audited `SPELL/1` `1.0-rc.1`, `boot.shimu`, `sea.shimu`, and the Local Cloud split.
  - **Current Stack (8-pin Worker + `#! rio` + Native Desktop Host + `magic` + `ces/spell_service.lua` + `[AI]` Citizens):** Independently audited in [**`docs/audits/11-CURRENT-STACK-COLD-AUDIT.md`**](audits/11-CURRENT-STACK-COLD-AUDIT.md) (**`GO`** at `583c573`: Security/OCap `9.0/10`, Runtime/Desktop `9.0/10`, CES/MCP/WS `9.0/10`, Doc Honesty `9.8/10`; all 20 findings + 4 residuals closed) and backed by automated regression suites (`SPELL_OFFLINE=1 ./dev.sh test`: `host/test_host.mjs` 278 checks, `host/test_desktop.mjs` 81 checks, `magic/test_serve.mjs` 100 checks, `ces/test_spell_service.lua` 112 checks, `host/test_atlas.mjs` 20 checks, Shimu conformance/cloud/WASM/MCP suites, plus `lab/test_citizens.mjs` 49 checks, flagship suites, and `./dev.sh e2e-ces` 20/20 real Chrome+CES E2E).
- **Honest Known Ceilings (Experimental Instrument, Not Hardened Multi-Tenant Cloud):**
  - Sibling `#! rio` / `#! sea` portals inside one browser tab share one Web Worker (`ShimuWasm`, 128 MiB cap) and one whole-cast wall-clock watchdog (`stepTimeoutMs = 4000 ms` in `magic/app.js`): one uncooperative infinite loop inside a portal terminates the whole tab's Worker (recovered cleanly via LKG / `Reset`). Within `#! rio`, compiled WASM32 and built-in declarative/layer tongues (`c-kit`, `c-wasm`, `lua-wasm`, `coral-room`, `tracker`, `md`, `wiretap`, `halftone`, `biti`, `amber-crt`, `profile`, `frame`) run inside isolated WASM linear memory / sealed closures with zero guest Shimu evaluation; raw untrusted Shimu-language children (`#! shimu` / custom Shimu tongues) share the Worker's single Shimu interpreter scope (host dispatch uses an unguessable per-cast symbol + rolling MAC, while strong isolation for untrusted Shimu code requires a separate `/#c=<sha256>` tab or native `proc "spawn"` with `isolate: true`).
  - Opening standalone `file://` HTML falls back to in-process JS without a hard Worker watchdog (`https://` / `http://` fail closed if Worker init fails).
  - Single-file offline `magic/index.html` / `web/index.html` rely on Worker isolation + strict HTML escaping rather than nonce CSP; hosted CES `/` serves `Content-Security-Policy` with `frame-ancestors 'none'` and same-origin `connect-src` (no wildcard `wss:` or loopback `ws://`), while keeping `'unsafe-inline'` for the ~2 KiB inline loader shell + embedded JSON manifest (relying on strict HTML escaping + Web Worker isolation).
  - `/m/<machine-id>/mcp` is a bearer capability URL: treat your machine's MCP URL like a private key to that browser tab.
  - Zero-VPS CES economics, 100k-spell fungal replication (`ADR-005`), and open-internet abuse moderation remain experimental hypotheses, not production SLA guarantees.
