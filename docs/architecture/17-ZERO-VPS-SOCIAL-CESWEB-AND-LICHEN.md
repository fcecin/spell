# 17 — Zero-VPS Social Web: `spell` on `cesweb` & Shimu Lichen

> **Scope & Repo Boundary:** `spell` is strictly a **user** of CES, `cesweb`, and Shimu (`shimu -x ces` + `shimu -x lichen`). Nothing in this design modifies the CES server, `cesweb`, `cesdk`, or Shimu source trees. All code lives in `spell`.

---

## 1. Why Localhost & Static Pages Alone Fail the Social Loop

`spell`'s client-side engine (`SPELL/1` + 7-Pin Local Cloud + isolated `shimu.wasm` Web Worker + C99→WASM32 AOT) is complete, but two structural walls still block real multi-human, multi-agent play on the open internet:

1. **Ordinary web visitors will never install a binary or mine RandomX.**
   - People who install `shimu` do so for the broader Unix/CES/Lichen toolkit. Someone clicking a shared link on a phone or laptop will not download `shimu`, compile `cesh`, or run a RandomX CPU miner just to join a room.
   - Browser WASM cannot competitively mine RandomX proofs either.
2. **Solo static URLs and solo localhost servers cannot host shared rooms.**
   - Static GitHub Pages (`#play=...`, `#c=...`) is one-way: visitors can run a snapshot, and `BroadcastChannel` only talks to other tabs in the *same browser on the same machine*.
   - `magic/serve.mjs` (`127.0.0.1:4319` + stdio MCP) traps live casting inside a single developer's machine. Neither a friend nor a remote AI agent can cast into or play inside a live room without cloning the repo and running local processes.

**The entire point of CES is zero-VPS public hosting:** you talk to your computer and a living, networked world appears at a real URL on the open internet — no VPS rental, no DNS/TLS/Docker setup, no accounts, no visitor wallet. Notice the browser security irony: a WASM page loaded from the internet is rightly forbidden from touching your local disk, yet freely allowed to talk HTTPS/WSS back to its origin — so when that origin is **CES (`cesweb`)**, **CES is the networked disk that the website economizes and pays for on the visitor's behalf.** Meanwhile, **`shimu -x lichen` (~86K LOC already in Shimu)** provides the zero-address `/c/<sha256>` swarm, collaborative archives, and P2P protocol layer for native peers.

---

## 2. Two Existing Planes (Zero Reinvention)

`spell` composes two planes that already exist and run today:

| Plane | Substrate | Audience | Addressing & Transport | Who Pays |
|---|---|---|---|---|
| **Web Plane (Zero-Install)** | One micro-tier Lua Compute Service (`ces/spell_service.lua`) behind `cesweb` (`https://ces.pubcom.org/@<user>/spell` or `/service/spell/`) | Anyone with a browser (phone/desktop) and any external AI agent speaking plain HTTPS | Clean HTTPS URLs, `wss://.../ws?room=<id>` (`progws.js`), immutable `/c/<sha256>` assets (`file_cache.js`, `ACAO: *`) | Service wallet + `cesweb` gateway (IP-rate-limited, bounded ring buffers) |
| **Native / Power-User Plane** | `shimu -x lichen` + `shimu -x ces` (already built into Shimu) | Users/agents with `shimu` + `cesh` | `lichen share --public` (`/c/<sha256>` swarms + co-funding), `lichen archive` (signed `/k/` catalogs), `lichen room` (E2E encrypted `room_v1`), `ces service create\|upgrade\|fund\|alias`, `ces call` | Caller's local CES wallet (PoW-mined credits) |

### Key `cesweb` & CES Runtime Facts (Verified Against Upstream)

- **Compute Services set their own CSP:** Untrusted static file zones (`/h/`, `/f/`, `/p/`, `/@user/files/`) are forced by `cesweb` into `Content-Security-Policy: sandbox` (scripts off). Compute Services (`/@<user>/<app>`, `/service/<alias>`) emit their own CSP headers — so `spell_service.lua` can serve a page permitting `wasm-unsafe-eval`, `worker-src blob:`, and `connect-src 'self' wss:`.
- **Sealed `/c/<sha256>` assets load cross-origin for free:** `cesweb`'s `file_cache.js` caches `price_per_kb == 0` immutable `/c/<sha256>` blobs in RAM + disk LRU and serves them with `Access-Control-Allow-Origin: *`.
- **Real WebSockets via `progws.js` + `ces.conn`:** Each WebSocket frame is framed on the Lua connection as `[u32 BE len][payload]` (max `65,536` bytes/frame). Frame 0 from `cesweb` is the HTTP upgrade request line + headers (`GET /ws?room=... HTTP/1.1`, `Host`, `X-Forwarded-Prefix`). Valid UTF-8 frames without NUL arrive in the browser as text strings.
- **Micro-tier Compute Service budget (default, zero VPS):** `8 MiB` RAM, `50 ms` continuous CPU slice (yield via `ces.sleep(0)`), `256` concurrent connections, `2 MiB` tx backpressure (`conn:write` returns `nil, "tx_backpressure"`), idle sleep after `600 s` (configurable via `--idle-sleep`), durable per-key rent-paid `ces.kv` store (`max key 256 B`, `max value 1 MiB`, `on_sleep()` hook). `cesweb` enforces gateway WS caps (`maxTotal = 64`, `maxPerIp = 16`).

---

## 3. Architecture of `ces/spell_service.lua` (Micro-Tier 8 MiB)

To stay comfortably inside the `8 MiB` micro-tier limit and avoid shoving `1.2 MiB` HTML through Lua on every visit, the service separates **immutable runtime silicon** from **live social state**:

```text
  Browser / Phone / External AI                 ces.pubcom.org (Zero VPS)
  ─────────────────────────────                 ─────────────────────────
  GET  /@<user>/spell/r/<room>  ──► cesweb ──► spell_service.lua (~2 KiB HTML shell)
  GET  /c/<runtime-sha256>      ──► cesweb ──► file_cache.js (shimu.wasm, host/*.js, app.*)
  WSS  /@<user>/spell/ws?room=X ──► progws ──► spell_service.lua (live chan + cast fan-out)
  POST /@<user>/spell/r/X/mcp   ──► cesweb ──► spell_service.lua (Streamable HTTP MCP 2025-03-26)
  POST /@<user>/spell/r/X/cast  ──► cesweb ──► spell_service.lua (validate #!, store ces.kv,
                                                                   fan-out cast to room X)
  GET  /@<user>/spell/agent.json ─► cesweb ──► spell_service.lua (AI discovery + live state)
  GET  /@<user>/spell/sea       ──► cesweb ──► spell_service.lua (recent Sea cast index)

  Native Shimu / Lichen Peers
  ───────────────────────────
  shimu -x lichen share --public ──────────► /c/<sha256> ownerless CAS swarm (co-funded)
  shimu -x lichen archive       ───────────► signed /k/<pub>/archive-spell catalog
  shimu -x ces service upgrade  ───────────► deploys/updates spell_service.lua in place
  shimu -x ces call spell ...   ───────────► on_l2call (signed owner/citizen cast & stat)
```

### 3.1 Immutable `/c/<sha256>` Runtime & Pack Separation (3 Files, ~435 KiB Total)
Published via `shimu -x ces commons put` (or `shimu -x lichen share --public`, `price_per_kb = 0`):
- `wasm` (~316 KiB): raw-deflated `shimu.wasm` (C99/WASM32 floor; deduplicated for `0 cr` on upgrades).
- `host` (~59 KiB gz): pure browser Worker host + 5 kernel `.shimu` files (`vmsdk`, `boot`, `sea`, `cloud`, `harness`) — **zero `.spell` programs, zero `01_engine.js` fallback dead weight, zero HTML UI chrome, zero external fallback CDNs**.
- `pack` (~60 KiB gz): first-class content-addressed `spell-pack/1` bundle (`{ format: "spell-pack/1", files, hashes }`) of `.spell` programs — addressed, fetched, and SHA-256 verified identically to single `/c/<sha256>` files, and overridable per URL via `?pack=/c/<sha256>`.
- `spell_service.lua` embeds only those 3 hashes (+ monotonic `DEFAULT_ASSETS_REV`) and serves a ~4 KiB zero-chrome HTML canvas shell (`0` buttons, `0` dock, `0` modal overlays) with invisible `#magic-agent-manifest`.

### 3.2 HTTP & WebSocket Routes
1. **`GET /` and `GET /r/<room>`**
   - Serves the ~2 KiB Magic Glass HTML boot shell with strict CSP (`default-src 'none'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; worker-src blob:; connect-src 'self' wss: https:; img-src 'self' blob: data:`) and `window.__SPELL_REMOTE__ = { base, room, assets }`.
   - Room names strictly match `^[a-z0-9-]{1,32}$` (default: `commons`).
2. **`GET /agent.json`**
   - Machine-readable discovery for any external AI agent (zero install, zero local server): advertises the room URL, active spell `sha256`/lineage, `GET /sea`, `GET /blob/<sha256>`, `POST /r/<room>/cast`, size/rate caps, and honest scope.
3. **`GET /sea` and `GET /r/<room>/state`**
   - Returns recent sealed casts (bounded ring of most recent `N = 64` Sea entries + active room cast), including `sha256`, `name`, `title`, `stack`, `bytes`, `ts`, `room`, and parent `#!` references so any AI can swim the lineage graph and fork a spell.
4. **`GET /blob/<sha256>`**
   - Returns the raw UTF-8 `.spell` text stored in `ces.kv` under `b:<sha256>` (`Content-Type: text/plain; charset=utf-8`, `Cache-Control: public, max-age=31536000, immutable`). Browser verifies `SHA-256(bytes) === <sha256>` fail-closed identically to `/c/<sha256>`.
5. **`POST /r/<room>/cast`** (Bankrolled Anonymous + External-AI Casting)
   - Accepts `application/json`: `{ source, name?, title?, caption?, extra_spells? }`.
   - Enforces `#!` line-0 validation, UTF-8 non-NUL check, `<= 64 KiB` source cap (max 8 `extra_spells`), global + per-room token bucket, and a **service wallet balance floor** (refuses anonymous writes with `503` before threatening 24h service rent).
   - Computes `sha = hex(ces.sha256(source))`, stores `b:<sha>` in `ces.kv` (one key per blob so CES content moderation can erase a single bad key without touching the rest of the store), updates `room:<room>` + bounded Sea ring (`sea:idx`, evicting oldest blobs beyond the ring cap to bound daily rent to O(1)), and broadcasts `{ type: "cast", room, seq, sha256, name, title, ref: "blob/" + sha }` to every WebSocket connected to `<room>`.
6. **`POST /mcp` & `POST /r/<room>/mcp`** (Zero-Install Remote Streamable HTTP MCP `2025-03-26`)
   - Exposes `initialize`, `202 notifications/initialized`, `ping`, `tools/list`, and `tools/call` (`cast`, `peek`, `sea`, `fetch_blob`, `list_tongues`) straight over `cesweb` with zero local installs.
   - Browser tabs send `{ type: "ack", seq, ok, err, bloom_ms, tick_ms, runtime, isolated_worker, lineage, pins, wasm_bytes }` back up their room WebSocket (stored in RAM only — 0 `ces.kv` rent), closing the full remote AI ↔ browser compile/error loop on `peek`.
7. **`WSS /ws?room=<room>`** (Live Multiplayer `chan` + Live Cast + Browser `ack` Fan-Out)
   - Upgrades over `cesweb/src/progws.js` (`ces.conn.set_listener`).
   - Caps rooms (`<= 32`), connections per room (`<= 32`), message size (`<= 16 KiB`), and per-connection send rate (`<= 30 msg/s`).
   - Incoming `{ type: "chan", topic, msg }` from any peer fans out to all *other* peers in the same `(room, topic)` (zero self-echo; drops non-blocking on `"tx_backpressure"`).
   - On connect, sends `{ type: "welcome", room, peers, current }` so newcomers immediately load the room's active spell and join live play.
7. **`on_l2call` (Native Shimu / Lichen / Owner Control)**
   - `ping`, `stat`, `sea`, `room <id>`, and owner-signed `pin-assets <json>` / `cast <room> <json>` / `purge <sha256>` / `pause-public <0|1>` so `shimu -x ces call` controls the live service directly without HTTP exposure of admin ops.
8. **Optional Phase-2: `POST /r/<room>/dream` (`ces.think`)**
   - Off by default until explicitly enabled with a daily credit ceiling. When enabled, lets a visitor with *no AI of their own* type a short wish on the page; `ces.think` (subsidized on `ces.pubcom.org`) generates a `#!` spell and casts it straight into the shared room.

---

## 4. Browser `chan` Upgrade (Zero Changes to Any `.spell`)

All cartridges (`multi-board.spell`, `coral-room.spell`, `#! sea`, multiplayer games) already talk exclusively to the 7-pin `chan` capability (`send` / `poll` / `sub`). Only the host transport in `host/runtime_src.js` needs an upgrade:

- **When `roomWsUrl` is configured** (CES service or local dev server): `host/runtime_src.js` opens ONE resilient WebSocket to `wss://<host><prefix>/ws?room=<room>`, sends `{ type: "chan", topic, msg }` on `chan_bcast`, and feeds incoming `{ type: "chan", ... }` frames straight into the Worker's `bcastMsgs` queue.
- **When running offline or on static GitHub Pages** (`roomWsUrl == null`): falls back cleanly to same-browser `BroadcastChannel` (preserving 100% static-site offline operation).
- **Live casts over the same WebSocket:** `magic/app.js` handles `{ type: "cast", ... }` frames from the room WebSocket identically to local SSE `/events` — fetching `/blob/<sha256>` (or `/c/<sha256>`), verifying `SHA-256`, and hot-swapping the isolated Worker in place.

---

## 5. Direct Reuse of Shimu's `lichen` & `ces` (No Reimplementation)

Inside `spell` (`magic/mcp.shimu` + `dev.sh`), drop bespoke CLI plumbing in favor of Shimu's existing 86K-line `lichen` and `ces` primitives:

- **Swarm & Co-Funded Permanence:** `shimu -x lichen share --public <file>` for publishing `/c/<sha256>` runtime assets and Spell closures (ownerless CAS + replica healing + commons tithe).
- **Collaborative Spell Archive:** `shimu -x lichen archive put|ls|verify|fund` for curating shared multi-layer tongue/world corpora verifiable and co-fundable by any peer.
- **Private E2E Rooms:** `shimu -x lichen room new|post|sync` (ChaCha20-Poly1305 blind `room_v1.lua`) when peers want private rooms rather than public `cesweb` rooms.
- **Zero-VPS Deploy:** `./dev.sh deploy-ces` wraps `shimu -x ces service create|upgrade|fund|alias` + `shimu -x ces service resolve` to publish assets, deploy `ces/spell_service.lua`, and print the live `https://ces.pubcom.org/...` URL.

---

## 6. Economics, Security & Honest Limits

| Risk | Mitigation |
|---|---|
| **Anonymous storage / rent drain** | Strictly O(1) bounded rings in `ces.kv` (`<= 64` blobs × `64 KiB` + `<= 64` persisted rooms LRU, oldest peerless rooms and unreferenced blobs erased automatically), `0.001 cr` per-key deposit with 0-dep graceful fallback near the 24h reserve, on-wake `ces.spawn(keep_keys)` upkeep, RAM-only zero-rent `last_ack`, token-bucket `429`, and owner `on_l2call pause`/`purge`. |
| **Malicious spell uploaded to public room** | Every visitor executes casts strictly inside the hardened isolated Web Worker (`shimu.wasm`, rolling-MAC `__host_dispatch`, sealed ambient globals, 16 MiB V8 WASM memory/table caps, hard `worker.terminate()` watchdog, `?safe` escape hatch). |
| **Content moderation & single bad entry** | One `ces.kv` key per cast (`b:<sha256>`), never one giant monolithic blob, so CES server moderation can erase a single abusive key without destroying the store. |
| **WebSocket flood / micro-tier backpressure** | `cesweb` enforces `maxPerIp = 16` / `maxTotal = 64`; Lua enforces `<= 16 KiB/frame`, `<= 30 msg/s` per socket, and drops frames on `"tx_backpressure"` rather than buffering unboundedly. |
| **Honest visibility & ephemerality** | Public `cesweb` rooms are unencrypted and public; `cesweb` observes visitor IPs for rate limiting; `ces.kv` and `/c/` blobs persist only while rent is funded (and services sleep after idle timeout, waking transparently on next visit). |

---

## 7. Implementation Waves

1. **Wave 1 — Browser WebSocket `chan` + Live Room Casts (`host/runtime_src.js`, `magic/app.js`, `magic/serve.mjs`):**
   Add `roomWsUrl` transport to `createHost` and a matching local `/ws?room=...` endpoint to `magic/serve.mjs` (zero new npm deps — RFC 6455 handshake in ~40 lines or shared WS test harness), verified end-to-end across **two independent headless Chrome tabs** playing a live multiplayer spell (`multi-board.spell` + live `POST /r/<room>/cast`).
2. **Wave 2 — Self-Contained `ces/spell_service.lua` (`spell` repo only):**
   Implement HTTP + `progws` WebSocket framing + `ces.kv` bounded Sea ring + bankrolled `POST /r/<room>/cast` + `GET /agent.json` + `on_l2call`, verified locally against a local `ces` + `cesweb` dev instance (zero edits to `pc/ces` or `pc/cesdk`).
3. **Wave 3 — `./dev.sh deploy-ces` + `shimu -x lichen` Archive/Share Integration:**
   Wire one-command `/c/<sha256>` asset publishing (`lichen share --public` / `ces commons put`), `ces service create|upgrade|alias`, and `magic/mcp.shimu` remote casting straight to the live `https://ces.pubcom.org/...` URL.
