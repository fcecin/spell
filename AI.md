# AI.md — Cold-Start Operational Manual for `spell`

> **STOP:** Do **NOT** read `docs/philosophy/`, `docs/audits/`, or `lab/` unless the user explicitly asks for history. Everything you need to connect, discover, build, inspect, and publish live 60 FPS `.spell` browser programs is on this page (canonical architecture map: [`docs/CURRENT.md`](docs/CURRENT.md)).

## 0. Counterfactuals First (The Rule of Five Alternatives & `AND` Over `OR`)
- `spell` is a **counterfactuals-driven, fragmentation-oriented language platform**: `/c/<sha256>` is cheap collision-free glass, and Line 0 (`#!`) is a counterfactual swap operator (same body + different Line 0 = another universe). Reviewers attach alternatives (`AND`) alongside existing `/c/<sha256>` nodes rather than litigating replacements (`OR`).
- **Rule of Five Alternatives:** Whenever browsing `/c/`, reading the Atlas (`./dev.sh atlas gaps`), or answering a request, ideate **at least five genuinely distinct counterfactual alternatives** (different tongues, seam bindings, capability envelopes, or computational models) before locking into one path.
- **Refuse the Floor Escape Hatch:** Do not write giant monolithic floor scripts wearing a `.spell` extension when a tiny `#!` tongue, `#! loom` open-seam composition, or `#! prism` counterfactual comparison fits cleaner. When a new tongue or seam works, codify it back into `spell`.

---

## 1. Three Ways to Connect

### A. Zero-Install Live Machine (Already Running on CES — No Clone Needed)
- Human opens `https://ces.pubcom.org/service/spell/` in a browser (swap packs with `?pack=/c/<sha256>`, or open any immutable share link at `/#c=<sha256>`, `/#play=...`, or `/#gh=...`).
- Each browser automatically mints a private persistent `<machine-id>` (`^[a-f0-9]{16,32}$`) shown in the slim collapsible bottom **Navigator Bar** (MCP URL with one-click Copy, `← Back` boot-stack navigation, Reset, and collapse toggle).
- Connect any Streamable HTTP MCP (`2025-03-26`) client to the machine's MCP URL:
  `https://ces.pubcom.org/service/spell/m/<machine-id>/mcp`
- Plain HTTP endpoints:
  - `GET  https://ces.pubcom.org/service/spell/agent.json`
  - `GET  https://ces.pubcom.org/service/spell/atlas` (content-indexed `spell-atlas/1` DAG of mounted pack + published programs)
  - `GET  https://ces.pubcom.org/service/spell/sea?latest=1` (published immutable catalog, newest entry per filename)
  - `POST https://ces.pubcom.org/service/spell/publish` (`{"source":"#! ...","name":"app.spell","title":"..."}` -> stores blob in the bounded 64-entry rolling Sea ring with owner-pinned entries preserved across FIFO eviction, returning a `/#c=<sha256>` `share_url`; permanent immutable blobs live in `/c/<sha256>`)
  - `POST https://ces.pubcom.org/service/spell/m/<machine-id>/cast` (`{"source":"#! ...","name":"app.spell"}` or `{"ref":"/c/<sha256>"}`, ephemeral RAM cable, 0 KV rent)
  - `GET  https://ces.pubcom.org/service/spell/blob/<sha256>` (immutable published `.spell` source)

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
#    Default service deposit is 100M (1.00 cr).
#    Note: omit --alias on shared servers unless picking your own unique slug (e.g. --alias my-spell).
./dev.sh deploy-ces --live --service spell

# 5. Optional: keep your service & pins topped up automatically in the background:
./dev.sh shimu -x ces pilot on
# Or manually top up / upgrade code & pack in place (preserving wallet & ces.kv):
./dev.sh shimu -x ces service fund spell 100M
./dev.sh deploy-ces --live --service spell [--fund 100M]
```

### C. Local Dev Server (`127.0.0.1:4319`)
```sh
./dev.sh bootstrap                     # Once on a clean clone without shimu on PATH
./dev.sh magic                         # Starts http://127.0.0.1:4319/ (canvas + Navigator Bar + WS + HTTP MCP)
# Connect via Streamable HTTP MCP: http://127.0.0.1:4319/m/<machine-id>/mcp (or /mcp)
# Or via local stdio MCP (set MAGIC_URL to target a remote CES service):
./dev.sh shimu --mcp magic/mcp.shimu
MAGIC_URL=https://ces.pubcom.org/service/spell ./dev.sh shimu --mcp magic/mcp.shimu
```

Every page embeds `<script type="application/json" id="magic-agent-manifest">` with its exact `machine_id`, `mcp_url`, `publish_url`, `atlas_url`, `sea_url`, `agent_url`, and mounted `/c/<pack>` hash. Only the collapsible slim bottom **Navigator Bar** lives in host HTML; every pixel of the canvas belongs to the running `.spell` program.

---

## 2. MCP Tools (13 Local / 14 on CES), Bidirectional Mind Bridge & Web-of-Search Atlas

Nothing is first class on `/`: every program, tongue, and composable layer is an equal immutable `/c/<sha256>` node discovered through the World Map.

Streamable HTTP (`/m/<machine-id>/mcp`) implements MCP `2025-03-26` (`tools/*`, `resources/*` for `spell://guide/*`, and `prompts/*`) and exposes **13 tools** on local `magic/serve.mjs` (**14** on CES `ces/spell_service.lua`, which adds `discover_peers`):
- `read_guide` — `{ topic? }`: exact verified tongue ABIs, integer-only compiler rules, keycodes, and runnable examples (`overview`, `c-kit`, `c-wasm`, `lua-wasm`, `coral-room`, `tracker`, `classic`, `all`). Start with `topic: "c-kit"`.
- `cast` — `{ source?, ref?, name?, title?, caption?, extra_spells? }`: validate inline `#!` source (<= 192 KiB) or boot an immutable `/c/<sha256>` via `ref` live onto this machine over WebSocket (ephemeral RAM cable, 0 KV rent; persisted in the user's browser `IndexedDB`).
- `publish` — `{ source?, name?, title?, caption? }`: store inline `source` (or this machine's currently cast program) in the bounded 64-entry rolling Sea ring + World Map Atlas (owner-pinned entries preserved; permanent immutable blobs live in `/c/<sha256>`), returning a shareable `/#c=<sha256>` `share_url`.
- `look` — `{ refresh?, x?, y?, w?, h? }`: **single-call multimodal computer vision** — returns the live rendered JPEG screenshot from the connected browser tab as an MCP `image` block alongside WASM32 telemetry (`fresh`, `crop_matched`, `seq`, `w`, `h`, `crop`, `last_ack`). Pass `refresh: true` (or `x, y, w, h, refresh: true` for crisp 1:1 native-pixel zoom crops up to `2048x1600`) to wait for and receive the fresh frame in one call.
- `peek` — `{ detail?, include_image? }`: read active machine program, connected tab count, real browser WASM32 Worker `last_ack` (`ok`, `err`, `canvas_w`, `canvas_h`, `runtime`, `isolated_worker`, `bloom_ms`, `lineage`, `pins`), and source (or orientation pointers `active_name`, `sea_url`, `atlas_url`, `hint` on an empty/default machine). Pass `detail: "casefile"` to query the live browser over RAM-only RPC for one compact deterministic Case File snapshot: `{ active_name, active_sha256, lineage, identity: { pub, handle }, store_keys: [{ key, bytes }], last_err, lkg: { recovered_from }, viewport: [w, h], tabs }`.
- `machine_state` — `{ op: "list"|"get"|"put"|"del"|"export"|"import", key?, value?, bundle? }`: read, write, snapshot (`export`), or hydrate (`import`) the connected browser's persistent `IndexedDB` `store` (workspace files & Petnames, `<= 4095 B`/value, `<= 64 KiB` total, `__id_pub` read-only) over RAM-only WebSocket RPC (**0 CES KV rent**), syncing changes live into the running WASM OS without rebooting.
- `machine_drive` — `{ actions: [{ type: "key"|"text"|"paste"|"mouse", key?, text?, x?, y?, button?, action?, mods? }], include_casefile?, include_image? }`: execute bounded (`1..32`) live input actions directly against the running OS/program without rebooting it, returning the resulting Case File and optional fresh JPEG screenshot.
- `sea` — `{ limit?, latest_only? }`: list published immutable programs in the bounded 64-entry catalog (newest first, with `share_url`; `latest_only: true` keeps newest per filename).
- `fetch_blob` — `{ sha256 }`: read raw `.spell` text stored under a 64-hex SHA-256 (or pack `guide_topic` + `pack_url` pointer).
- `list_tongues` — `{}`: list built-in AOT compilers, multiplayer tongues, composable layers (`loom`, `prism`, `shard`, `frame`, `rio`, `wiretap`, `halftone`, `biti`, `amber-crt`, `profile`, `wasm-jit`, `interp`, `alias`, `sea`), OCap pins, `/atlas`, and mounted `/c/<pack>` URL.
- `atlas_search` — `{ query?, kind?, parent?, pin?, latest_only?, limit? }`: search the merged `spell-atlas/1` World Map (mounted `spell-pack/1` + published programs) by tokens, `kind` (`tongue|layer|shard|program|catalog`), `parent`, or OCap `pin` (`surface|crt|compute|chan|cas|store|net|clock|proc`).
- `atlas_inspect` — `{ ref }`: inspect any node by name or `/c/<sha256>` (metadata, `#!` parents, reverse `used_by` backlinks, `share_url`, sourcing URLs, and source or `guide_topic`).
- `atlas_packs` — `{}`: list mounted immutable `/c/<sha256>` URLs (`wasm`, `host`, `pack`), `/atlas` URL, and mirrors.

Local CLI tools: `./dev.sh atlas [build|search|inspect|closure|gaps|verify|pack|merge]` builds, searches, merges, inspects negative-space counterfactual gaps, and verifies `spell-atlas/1` catalogs and deterministic `spell-pack/1` bundles offline.

Browser terminal invariants:
- **Sovereign Ed25519 Identity:** On `/`, the browser mints a persistent keypair in `IndexedDB` (`spell_id_v1`, private key never leaves IDB) and injects read-only `__id_pub` (64-hex) and default `__id_handle` (`<pigment>-<first4hex>`, e.g. `cobalt-a1b2`, preserving any customized `__id_handle` in `IDB_KV`) into `store_*`. Immutable links (`#c=`, `#play=`, `#gh=`) isolate `store_*` under `app:<sha256>:` and never see personal keys or `__id_pub`.
- **3-Slot Atomic LKG Unbrickability (`active` / `previous` / `factory`):** Before booting any non-default persisted root on `/`, the browser writes `lkg_booting: <sha256>` and clears it on first `ack(ok:true)`. If a reload finds `lkg_booting` still set, it falls back automatically to `previous` then `factory` (`magic-home.spell`), writes `"LKG recovered from crashed root <sha12>"` into `__last_err`, and reports `lkg.recovered_from` in the Case File.
- **Clipboard Paste, IME & Modifiers:** `Ctrl+V`/`Cmd+V` paste and `compositionend` (Unicode/Portuguese IME) route straight to the canvas (never hijacking `#spell-nav-url`), and key events carry modifier bits (`1=Shift, 2=Ctrl, 4=Alt, 8=Meta`).
- **Optional URL parameters:** `?pack=/c/<sha256>` swaps the mounted `spell-pack/1` bundle; `?atlas=<url>` and `?mirror=<https-origin>` add opt-in SHA-256-verified sourcing mirrors (cached persistently in browser `IndexedDB` `spell-cas-v1`).

---

## 3. Fast Recipes (60 FPS Client-Side WASM32 AOT)

1. **60 Hz Application & Game Stdlib (`#! c-kit`, Recommended):**
   - Stacked over `#! c-wasm` with zero runtime overhead: `int fb[1048576];` (up to `1,048,576` RGBA32 pixels — `640x400` default, `1280x720`/`1280x800`, or **dynamic native viewport** via `int frame_w(void) { return 0; }` + optional `int on_resize(int w, int h)`).
   - Pre-injected 95-glyph 5x7 font (`draw_text`, `draw_text_center`, `draw_int`), clipped 2D/gradient/round-rect/alpha primitives (`rgb`, `clear_fb`, `fill_rect`, `fill_grad_v`, `fill_round_rect`, `draw_line`, `fill_circle`), immediate-mode UI (`ui_panel`, `ui_button`, `ui_slider`, auto-tracked `mx`/`my`/`mdown`/`mclicked`), fixed-point math (`ksin`, `kcos`, `isqrt`, `krand`).
   - Hardware primitives (available in both `#! c-kit` and `#! c-wasm`):
     - **Persistent browser disk:** `store_get(key, out, cap)`, `store_put(key, val)`, `store_del(key)`.
     - **Zero-room 60 FPS multiplayer:** `chan_send(msg)`, `chan_recv(out, cap)` (automatically scoped to `app:<sha256>` across all tabs running the same hash).
     - **Async HTTPS networking:** `net_get(url)`, `net_post(url, body)`, `net_poll(&status, out, cap)` (returns `rid >= 1` or `0` when idle; JS host origin allowlist & SSRF guard).
     - **Multi-wave polyphonic WebAudio:** `snd_play(hz, ms, wave, vol)` (`wave`: `0=square 1=sine 2=triangle 3=sawtooth 4=noise`; up to 16 voices/frame) and `snd_beep(hz, ms)`.
     - **Self-bootstrapping & clipboard:** `sys_boot("/c/<sha256>")`, `sys_boot_src(src, name)` (compile errors bounce back to parent with `__last_err`), `sys_back()`, `sys_copy(text)`.
     - **Full input:** `on_char(int ch)` (ASCII `32..126` + `8/9/13/27/127`), `on_key(int code)`, `on_mouse` / `on_mouse_btn`.
   - Integer-only C99 rules: NO `float`/`double`, NO `switch`/`case`, NO 2D arrays, NO `#include`, `<= 6` params per function.
   ```c
   #! c-kit
   int frame_w(void) { return 0; } // dynamic native viewport (or fixed W*H <= 1048576)
   int render(int t) {
     clear_fb(rgb(12, 15, 22));
     ui_panel(16, 16, CK_W - 32, CK_H - 32, "LIVE C-KIT", rgb(18, 22, 30), rgb(48, 60, 80), rgb(92, 225, 230));
     if (ui_button(32, 52, 96, 24, "CHIME", 0)) snd_play(440, 120, 1, 60);
     return 0;
   }
   ```
2. **Bare-Metal 60 Hz C99 (`#! c-wasm`):**
   - `int fb[1048576];` (`W * H <= 1048576`, RGBA32 little-endian: `(-16777216) | (r&255) | ((g&255)<<8) | ((b&255)<<16)`). Required export: `int render(int t)`. Shares all `store_*`, `chan_*`, `net_*`, `snd_play`, `sys_boot*`, and input hooks above.
3. **60 Hz Lua-Subset (`#! lua-wasm`):**
   - Integer-only Lua subset compiled to C99 -> WASM32 (`fb[256000]`, `W * H <= 256000`, default `160x100`, override with `frame_w()` / `frame_h()`).
4. **Multiplayer Shared Pixel Board (`#! coral-room`) & Synth (`#! tracker`):**
   - `#! coral-room` body lines: `x y #rrggbb` (`0..39`, `0..19`), auto-synced across peers by app SHA-256 over WebSocket `chan`.
   - `#! tracker`: 4-channel 16-step WebAudio chiptune sequencer.
5. **Composable `#!` Layers & Counterfactual Anti-Modules:**
   - `#! loom` / `#! shard` — Polyglot open-seam content-addressed weaver (`use slot = ref`, `set slot = val`, single-pass `@{slot}` textual transclusion, topological preamble dedup by True Name, `tongue =`, `wrap =`, monotonic `deny <pin>`) AND 3-line counterfactual re-binder (`#! loom /c/<sha256>` overrides any transitive seam, tongue, wrapper, or pin without editing the original).
   - `#! prism` — Live counterfactual multi-world runner (`world "Label" ...`) flipping between 1..16 alternative universes live on canvas (`1..9`, `[`/`]`, click) or evaluating all branches in headless `mode = all`.
   - `#! frame` (pure-canvas `<- BACK` return frame layer stackable above any inline spell or `/c/<sha256>` ref), `#! rio` (Plan-9 spatial portal compositor with attenuated capabilities), `#! biti` (serigraph pixel familiar OCap overlay wrapping `surface`, `chan`, and `clock`), `#! wiretap` (live transparent OCap/FPS/chan HUD overlay), `#! halftone` (real-time serigraph halftone/edge filter), `#! amber-crt`, `#! profile`, `#! wasm-jit`, `#! interp`, `#! alias`, `#! sea` (multi-window Local Cloud).

For exact `SPELL/1` syntax & error rules, read [`spec/SPELL-1.md`](spec/SPELL-1.md) only if needed.

---

## 4. Honest Boundary (Refuse Custodial SaaS)

`spell` + `CES` are for **public, shareable, client-side WASM32 programs, ephemeral machine cables, orthogonal WebSocket `chan` topics, and content-addressed `/c/` packs** running at **0% server app CPU**. They are **not** for custodial multi-tenant SaaS backends, private server-side SQL databases, or secret server business logic. Never write private user data to public CES `/c/` or published Sea storage.
