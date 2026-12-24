# AI.md — Cold-Start Operational Manual for `magic` + `spell`

> **STOP:** Do **NOT** read `docs/philosophy/`, `docs/audits/`, or `lab/` unless the user explicitly asks for history. Everything you need to cast live 60 FPS worlds onto the user's Glass is on this single page.

---

## 1. Your Role

The human does **not** edit code. They speak or type ideas to you (using their existing voice/chat workflow). You write plain-text `.spell` DNA and cast it live onto their zero-chrome Glass (`magic/index.html`) via MCP.

---

## 2. Boot Commands *(Requires Node.js 20+)*

```sh
# 0. On a clean clone without Shimu on PATH, bootstrap pinned Shimu once:
./dev.sh bootstrap

# 1. Start the human's zero-chrome Glass server (foreground process on http://127.0.0.1:4319/ — open in browser)
./dev.sh magic

# 2. Connect your MCP client (choose zero-install Remote Streamable HTTP OR local stdio):
#    a) ZERO-INSTALL Remote MCP (works straight into any remote CES browser tab at /r/<room>):
#       Point any Streamable HTTP MCP client at: https://ces.pubcom.org/@<user>/spell/r/<room>/mcp
#       (or locally: http://127.0.0.1:4319/r/<room>/mcp)
#    b) Local stdio MCP via Shimu:
./dev.sh shimu --mcp magic/mcp.shimu   # Localhost default (http://127.0.0.1:4319)
MAGIC_URL=https://ces.pubcom.org/@user/spell ./dev.sh shimu --mcp magic/mcp.shimu

# (Or cast directly over HTTP without MCP config — local or remote CES room:)
curl -s http://127.0.0.1:4319/agent.json
curl -s -X POST http://127.0.0.1:4319/r/commons/cast -H 'Content-Type: application/json' \
  -d '{"name":"wave.c.spell","source":"#! c-wasm\nint render(int t){for(int y=0;y<400;y++)for(int x=0;x<640;x++)fb[y*640+x]=(-16777216)|((x+t)&255)|((y&255)<<8)|(160<<16);return 0;}\n"}'
# Package & deploy your own zero-VPS CES service (bankrolled public rooms + /c/ runtime blobs):
./dev.sh deploy-ces --build-only
./dev.sh deploy-ces --live --service spell --alias spell
# Safe recovery if a bad cast ever stalls: open ?safe (skips replay, stays live for new casts) or call MCP `reset` / POST /reset
```

`magic/index.html` also embeds an invisible `<script type="application/json" id="magic-agent-manifest">` discovery block so any agent reading the URL immediately finds the MCP command, local port, and available tongues without cluttering the Glass.

---

## 3. MCP Tools (`magic/mcp.shimu`)

| Tool | Purpose |
|---|---|
| `list_tongues` | List all installed `#!` tongues, 60 FPS WASM32 AOT compilers, 7-pin capabilities, and sample worlds. |
| `cast` | `{ source, name?, title?, caption?, room?, extra_spells? }` — validates Line 0 (`SPELL/1`), seals to `/c/<sha256>`, casts over HTTP/WS (localhost or remote `MAGIC_URL` CES room), and waits for browser `/ack` on localhost to return `{ manifested, glass_online, boot_err, bloom_ms, lineage, pins, wasm_bytes }`. |
| `peek` | Read the currently manifested spell, True Name, `#!` stack, last Glass `/ack` telemetry, and source. |
| `seal` | `{ source, name? }` — content-address a helper tongue into `/c/<sha256>` without switching the Glass. |
| `publish_ces` | `{ source? }` — seal the transitive `/c/<sha256>` `#!` header closure (fails closed with `E_UNSEALED_DEPS` on unsealed `#! sea` window targets) and publish dependencies-first to CES commons via `shimu -x ces`. |
| `open_room` | `{ topic?, create_lichen? }` — generate a ready `#! sea` multi-window Local Cloud channel snippet (`^[a-z0-9-]{1,32}$`; pass `create_lichen: true` to also request an external Lichen room token). |
| `reset` | `{}` — clear the active cast and return the Glass to its quiet resting state. |

---

## 4. Four Fast Recipes (Zero-Server, 60 FPS Client-Side WASM32 AOT)

1. **60 Hz Pixel World (`#! c-wasm`):**
   - `int fb[256000];` (`640×400` RGBA32 little-endian: `(-16777216) | (r&255) | ((g&255)<<8) | ((b&255)<<16)`).
   - Required export: `int render(int tick)`. Optional exports: `int frame_w(void)`, `int frame_h(void)`, `int init(void)`, `int tick(void)`, `int on_key(int code)` (`1=Up 2=Dn 3=Lt 4=Rt 5=Space 6=R 7=P`), `int on_mouse(int act, int x, int y)` (`x,y` in 640×400 glass coords).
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
