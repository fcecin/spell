# AI.md — Cold-Start Operational Manual for `spell`

> **STOP:** Do **NOT** read `docs/philosophy/`, `docs/audits/`, or `lab/` unless the user explicitly asks for history. Everything you need to run, deploy, and control live 60 FPS `.spell` browser rooms is on this page.

---

## 1. Three Ways to Connect

### A. Zero-Install Live Room (Already Running on CES — No Clone Needed)
- Human opens any room URL in a browser: `https://ces.pubcom.org/service/spell/r/<room>` (e.g. `commons`, `arcade`, or any `^[a-z0-9-]{1,32}$` slug; swap packs with `?pack=/c/<sha256>`).
- Connect any Streamable HTTP MCP (`2025-03-26`) client to:
  `https://ces.pubcom.org/service/spell/r/<room>/mcp`
- Or call plain HTTP directly:
  - `GET  https://ces.pubcom.org/service/spell/agent.json`
  - `GET  https://ces.pubcom.org/service/spell/atlas` (content-indexed `spell-atlas/1` DAG of mounted pack + live room files)
  - `POST https://ces.pubcom.org/service/spell/r/<room>/cast` (`{"source":"#! ...","name":"app.spell"}`)
  - `GET  https://ces.pubcom.org/service/spell/r/<room>/state` (active file + connected browser peer count + real WASM32 Worker `last_ack`)

### B. Self-Deploy Your Own Zero-VPS CES Instance (Zero Pre-Existing Credits Needed)
Any machine can deploy and fund its own `spell` instance on a public CES server (`ces.pubcom.org:53830` or any CES node). **`shimu -x ces` automatically mines RandomX PoW credits when your local wallet balance is below the required amount** — you do not need pre-existing credits or a VPS.

```sh
# 1. Bootstrap pinned Shimu + build the native cesh client (once per machine):
./dev.sh bootstrap
./dev.sh shimu -x ext install cesh

# 2. Point your wallet at a CES server and switch mining to multi-core boost:
./dev.sh shimu -x ces server add ces.pubcom.org:53830
./dev.sh shimu -x ces boost            # Uses multiple CPU cores for fast auto-mining (default 'idle' is 1 core)
./dev.sh shimu -x ces doctor           # Verify cesh, wallet, and server health

# 3. Preview exact upload & rent cost (0 spend) for the 3 immutable /c/ files (wasm, host, spell-pack/1):
./dev.sh deploy-ces --dry-run

# 4. Deploy live (auto-mines PoW as needed; any /c/ file already on the server deduplicates for 0 cr):
#    Default service deposit is 100M (1.00 cr), enough for multi-wake + room storage.
#    Note: omit --alias on shared servers unless picking your own unique slug (e.g. --alias my-spell).
./dev.sh deploy-ces --live --service spell

# 5. Optional: keep your service & pins topped up automatically in the background:
./dev.sh shimu -x ces pilot on
# Or manually top up an existing service later:
./dev.sh shimu -x ces service fund spell 100M
# Or upgrade code/pack in place (preserving wallet & ces.kv):
./dev.sh deploy-ces --live --service spell [--fund 100M]
```

### C. Local Dev Server (`127.0.0.1:4319`)
```sh
./dev.sh bootstrap                     # Once on a clean clone without shimu on PATH
./dev.sh magic                         # Starts http://127.0.0.1:4319/ (zero-chrome canvas + WS rooms + HTTP MCP)
# Connect via Streamable HTTP MCP: http://127.0.0.1:4319/r/commons/mcp
# Or via local stdio MCP (set MAGIC_URL to target a remote CES service):
./dev.sh shimu --mcp magic/mcp.shimu
MAGIC_URL=https://ces.pubcom.org/service/spell ./dev.sh shimu --mcp magic/mcp.shimu
```

Every room HTML page embeds an invisible `<script type="application/json" id="magic-agent-manifest">` with its exact `mcp_url`, `cast_url`, `state_url`, `agent_url`, and mounted `/c/<pack>` hash. The canvas itself has **zero HTML buttons or overlays** — every pixel belongs to the running `.spell` program.

---

## 2. MCP Tools, Vision & Content-Indexed Atlas

Remote Streamable HTTP (`/r/<room>/mcp`) implements full MCP `2025-03-26` (`tools/*`, `resources/*` for `spell://guide/*`, and `prompts/*`) and exposes 10 tools:
- `read_guide` — `{ topic? }`: read exact verified tongue ABIs, integer-only compiler rules, keycodes, and runnable examples (`overview`, `c-wasm`, `lua-wasm`, `coral-room`, `tracker`, `classic`, `all`).
- `cast` — `{ source, name?, title?, caption?, room?, extra_spells? }`: validate Line 0 (`#!`), store in the room, and broadcast live over WebSocket to all connected Chrome tabs.
- `look` — `{ room?, refresh? }`: **multimodal computer vision** — returns the live rendered `320×200` JPEG screenshot captured directly from the connected browser CRT tab as an MCP `image` block alongside WASM32 telemetry.
- `peek` — `{ room?, include_image? }`: read active room file, live peer count, real browser WASM32 Worker `last_ack` (`ok`, `err`, `runtime`, `isolated_worker`, `bloom_ms`, `lineage`, `pins`), and source.
- `sea` — `{ limit? }`: list recent files in the service's bounded 64-entry index.
- `fetch_blob` — `{ sha256 }`: read raw `.spell` text stored under a 64-hex SHA-256.
- `list_tongues` — `{}`: list built-in compilers, multiplayer tongues, `/atlas` endpoint, and mounted `/c/<pack>` URL.
- `atlas_search` — `{ query?, kind?, parent?, pin?, limit? }`: search the merged `spell-atlas/1` World Map (mounted `spell-pack/1` + live room casts) by name, hash prefix, kind (`tongue`/`layer`/`program`), parent tongue, or OCap pin.
- `atlas_inspect` — `{ ref }`: inspect any node by name or `/c/<sha256>` (metadata, `#!` parents, reverse `used_by` backlinks, sourcing URLs, and live `source` when in working memory).
- `atlas_packs` — `{}`: list mounted immutable `/c/<sha256>` URLs (`wasm`, `host`, `pack`), `/atlas` URL, and mirrors.

Local CLI tools: `./dev.sh atlas [build|search|inspect|closure|verify|pack|merge]` builds, searches, merges, and verifies `spell-atlas/1` catalogs and deterministic `spell-pack/1` bundles offline. Local stdio MCP (`magic/mcp.shimu`) adds `seal`, `publish_ces` (seals transitive `/c/` closure via `ces commons put`), `open_room` (`#! sea` / `shimu -x lichen room new`), and `reset`.

Optional browser URL parameters: `?pack=/c/<sha256>` swaps the mounted `spell-pack/1` bundle; `?atlas=<url>` and `?mirror=<https-origin>` add opt-in SHA-256-verified sourcing mirrors (cached persistently in browser `IndexedDB` `spell-cas-v1`).

---

## 3. Fast Recipes (60 FPS Client-Side WASM32 AOT)

1. **60 Hz Pixel Program (`#! c-wasm`):**
   - `int fb[256000];` (`640×400` RGBA32 little-endian: `(-16777216) | (r&255) | ((g&255)<<8) | ((b&255)<<16)`).
   - Required export: `int render(int tick)`. Optional exports: `int frame_w(void)`, `int frame_h(void)`, `int init(void)`, `int tick(void)`, `int on_key(int code)` (`1=Up 2=Dn 3=Lt 4=Rt 5=Space 6=R 7=P`), `int on_mouse(int act, int x, int y)`.
   - Exported C functions MUST have `<= 6` params and NOT start with `_`.
   ```c
   #! c-wasm
   int render(int t) {
     for (int y = 0; y < 400; y++)
       for (int x = 0; x < 640; x++)
         fb[y * 640 + x] = (-16777216) | ((x + t) & 255) | ((y & 255) << 8) | (140 << 16);
     return 0;
   }
   ```
2. **60 Hz Lua-Subset Program (`#! lua-wasm`):**
   - Integer-only Lua-like subset compiled to C99 → WASM32 (`fb[y * w + x] = rgba(r, g, b)`, default `160×100`, override with `frame_w()` / `frame_h()`).
3. **Multiplayer Shared Pixel Board (`#! coral-room`):**
   - Body lines: `x y #rrggbb` (`0..39`, `0..19`). Syncs live across all browser tabs in the room over WebSocket `chan`.
4. **Composable `#!` Layers:** `#! amber-crt`, `#! profile`, `#! interp`, `#! sea` (multi-window Local Cloud).

For exact `SPELL/1` syntax & error rules, read [`spec/SPELL-1.md`](spec/SPELL-1.md) only if needed.

---

## 4. Honest Boundary (Refuse Custodial SaaS)

`spell` + `CES` are for **public, shareable, client-side WASM32 programs, live WebSocket rooms, and content-addressed `/c/` packs** running at **0% server app CPU**. They are **not** for custodial multi-tenant SaaS backends, private server-side SQL databases, or secret server business logic. Never write private user data to public CES `/c/` or room storage.
