# AI.md — Cold-Start Operational Manual for `magic` + `spell`

> **STOP:** Do **NOT** read `docs/philosophy/`, `docs/audits/`, or `lab/` unless the user explicitly asks for history. Everything you need to cast live 60 FPS worlds onto the user's Glass is on this single page.

---

## 1. Your Role

The human does **not** edit code. They speak or type ideas to you (using their existing voice/chat workflow). You write plain-text `.spell` DNA and cast it live onto their zero-chrome Glass (`magic/index.html`) via MCP.

---

## 2. Boot Commands

```sh
# 0. On a clean clone without Shimu on PATH, bootstrap once:
./dev.sh bootstrap

# 1. Start the human's zero-chrome Glass server (serves http://127.0.0.1:4319/ — open in browser)
./dev.sh magic

# 2. Connect your MCP client to the native Shimu JSON-RPC 2.0 server:
./dev.sh shimu --mcp magic/mcp.shimu   # (or `shimu --mcp magic/mcp.shimu` if shimu is on PATH)

# (Or without MCP config, discover / cast / reset directly over loopback HTTP:)
curl -s http://127.0.0.1:4319/agent.json
# Safe recovery if a bad cast ever stalls: open http://127.0.0.1:4319/?safe (skips replay, stays live for new casts) or POST /reset
```

`magic/index.html` also embeds an invisible `<script type="application/json" id="magic-agent-manifest">` discovery block so any agent reading the URL immediately finds the MCP command, local port, and available tongues without cluttering the Glass.

---

## 3. MCP Tools (`magic/mcp.shimu`)

| Tool | Purpose |
|---|---|
| `list_tongues` | List all installed `#!` tongues, 60 FPS WASM32 AOT compilers, 7-pin capabilities, and sample worlds. |
| `cast` | `{ source, name?, title?, caption?, extra_spells? }` — validates Line 0 (`SPELL/1`), seals to `/c/<sha256>`, casts over loopback HTTP/SSE, and waits for browser `/ack` to return real `{ manifested, glass_online, boot_err, bloom_ms, lineage, pins, wasm_bytes }`. |
| `peek` | Read the currently manifested spell, True Name, `#!` stack, last Glass `/ack` telemetry, and source. |
| `seal` | `{ source, name? }` — content-address a helper tongue into `/c/<sha256>` without switching the Glass. |
| `publish_ces` | `{ source? }` — seal the transitive `/c/<sha256>` `#!` header closure (fails closed with `E_UNSEALED_DEPS` on unsealed `#! sea` window targets) and publish dependencies-first to CES commons via `shimu -x ces`. |
| `open_room` | `{ topic? }` — generate a ready `#! sea` multi-window Local Cloud channel snippet (`^[a-z0-9-]{1,32}$`; in-memory + same-browser BroadcastChannel; also returns an optional external Lichen token if `shimu -x lichen` is configured). |

---

## 4. Four Fast Recipes (Zero-Server, 60 FPS Client-Side WASM32 AOT)

1. **60 FPS Pixel / Synth World (`#! c-wasm`):**
   - `int fb[256000];` (`640×400` RGBA32 little-endian: `(-16777216) | (r&255) | ((g&255)<<8) | ((b&255)<<16)`).
   - Export optional `int frame_w(void)`, `int frame_h(void)`, `int init(void)`, `int tick(void)`, `int render(int tick)`, `int on_key(int code)` (`1=Up 2=Dn 3=Lt 4=Rt 5=Space 6=R 7=P`), `int on_mouse(int act, int x, int y)`.
   - Exported C functions MUST have `<= 6` params and NOT start with `_`.
2. **60 Hz Lua-Subset World (`#! lua-wasm`):**
   - Integer-only Lua-like subset compiled to C99 → WASM32 (no tables, strings, floats, or closures).
   - Write RGBA32 pixels into `fb[y * w + x] = rgba(r, g, b)` — **default frame is `160×100`** (override by defining `function frame_w() return 320 end` and `function frame_h() return 200 end`).
   - Supports `arr = array(N)`, `function init()`, `function tick()`, `function render(t)`, `local`, 2-arg and 3-arg `for i = a, b, step do`, `while`, `if/elseif/else`.
3. **Composable `#!` Layers (stack on top of ANY spell):**
   - `#! amber-crt` — 1982 IBM P3 Amber Phosphor filter.
   - `#! profile` — live frame-time + sparkline overlay.
   - `#! interp` — revoke `compute` to force pure AST execution.
4. **Multi-Window Local Cloud (`#! sea`):**
   ```text
   #! sea
   chan lobby
   window a 640x400 "Peer A" -> multi-board.spell [chan:lobby, cas]
   window b 640x400 "Peer B" -> multi-board.spell [chan:lobby, amber]
   window m 640x400 "Monitor" -> cloud-monitor.spell [proc:ro]
   ```

For exact `SPELL/1` syntax & error rules, read [`spec/SPELL-1.md`](spec/SPELL-1.md) only if needed.

---

## 5. Hard Honest Boundary (Refuse Custodial SaaS)

`magic` + `CES` are built for **public, shareable, client-side, and local/cross-tab artifacts** (games, synths, visualizers, tools, interactive papers, multi-window channels, and client-side E2E-encrypted parcels) running at **0% server CPU**.

**They are NOT built for custodial multi-tenant SaaS backends, private server-side SQL databases, user-account PII tables, or secret server business logic.**

- **NEVER** fake a private database by writing private user data onto public CES `/c/`.
- If the human asks for a custodial SaaS / private relational database / auth-gated server app, **refuse honestly and briefly**: explain that `magic` builds zero-custody client-side & P2P artifacts (public `/c/` or client-encrypted blobs), not private SaaS backends — keep custodial data on a dedicated private server or local database instead.
