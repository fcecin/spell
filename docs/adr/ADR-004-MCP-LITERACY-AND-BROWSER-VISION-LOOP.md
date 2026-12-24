# ADR-004: Chat-Client MCP Literacy & Zero-GPU Browser Computer Vision (`look`)

- **Status:** Accepted
- **Date:** 2026-12-24
- **Scope:** `host/guide.mjs`, `magic/app.js`, `ces/spell_service.lua`, `ces/deploy.mjs`, `magic/serve.mjs`, `AI.md`

---

## 1. Context & Insight

### 1.1 What MCP Actually Is (`shimu sh` for Sandboxed Chat Windows)
Stripped of marketing, Streamable HTTP MCP (`2025-03-26`) is minimal JSON-RPC 2.0 over `POST` exposing:
- `tools/list` + `tools/call` (actions)
- `resources/list` + `resources/read` (read-only manuals/files)
- `prompts/list` + `prompts/get` (starter workflows)

For a developer inside a terminal agent (Claude Code, etc.) with `bash` and `curl`, MCP is just typed RPC convenience over plain HTTP (`/agent.json`, `/atlas`, `/r/<room>/cast`). **Where MCP becomes genuinely transformative is sandboxed chat interfaces** (Claude.ai web/mobile, Claude Desktop, ChatGPT Connectors, IDE chat panes) that have **no terminal, no git, no local install, and no arbitrary `curl`**. Pasting a single live URL (`https://ces.pubcom.org/service/spell/r/<room>/mcp`) gives a non-technical user's chat AI live hands on their open browser CRT — zero VPS, zero local install.

### 1.2 The Two Missing Halves for Cold Chat AIs
1. **The Literacy Problem:** Handing a cold chat AI `cast` without exact, self-contained dialect documentation forces blind trial-and-error. Specifically, `c-wasm` compiles a strict integer-only C99 subset (no `float`/`double`, no `switch`, no 2D arrays, no `#include`/stdlib, pre-declared `int fb[256000]`, exact `on_key` codes `1..13`, canvas-space `on_mouse`). A chat AI with no shell cannot `curl | gunzip /c/<pack>` to discover these rules.
2. **The Blindness Problem:** Even when a program compiles with `ok: true` and 60 FPS telemetry (`peek`), an AI coding visual/interactive programs blind cannot tell whether its colors clipped to black, its geometry sits off-screen, or its text is illegible.

---

## 2. Decision

### 2.1 Single-Source MCP Literacy (`host/guide.mjs` -> `read_guide` + `resources/*` + `prompts/*`)
- Maintain one canonical, empirically verified manual in `host/guide.mjs` (every C/Lua/coral-room/tracker rule and example is verified against the actual Shimu `cc/compile` compiler in tests).
- `ces/deploy.mjs` stamps `host/guide.mjs` into `ces/dist/spell_service.lua` (~8 KiB total — ~0.1% of the 8 MiB micro-tier RAM cap), and `magic/serve.mjs` imports it directly (zero drift).
- Expose the manual through **both**:
  - Standard MCP `resources/list` + `resources/read` (`spell://guide/overview`, `spell://guide/c-wasm`, `spell://guide/lua-wasm`, `spell://guide/coral-room`, `spell://guide/tracker`, `spell://guide/classic`)
  - A first-class `read_guide({ topic })` tool (because many chat UIs invoke tools more eagerly than resources), advertised right in `initialize.instructions`.
- Implement `prompts/list` + `prompts/get` (`create-world`) and return `204 No Content` on HTTP `OPTIONS` and `DELETE` so strict chat connectors connect with zero `-32601` or `405` errors.

### 2.2 Zero-Server-GPU Computer Vision (`snap` over WS -> MCP `look` Image Blocks)
**The user's browser IS both the GPU and the eye:**
1. After `magic/app.js` boots and paints a cast (and on explicit server `{ type: "snap_req" }`), it downscales `#crt-canvas` (`640×400` → `320×200`) to a compact JPEG (`quality 0.78`, falling back to `0.52` to stay strictly `<= 24 KiB` base64) and sends `{ type: "snap", seq, mime: "image/jpeg", w: 320, h: 200, data }` over the existing room WebSocket.
2. `ces/spell_service.lua` (and `magic/serve.mjs`) validates MIME allowlist (`image/jpeg|png|webp`), base64 charset, size (`<= 26,000` chars inside `MAX_WS_FRAME = 32768`), and `seq` match, then stores `state.snaps[room]` **strictly in RAM** with a bounded LRU (`MAX_LIVE_SNAPS = 8` → `<= 208 KiB` RAM worst case, **0 `ces.kv` rent**).
3. MCP `look({ room?, refresh? })` (and `peek({ include_image: true })`) returns a standard multimodal MCP `2025-03-26` content array:
   - Block 0 (`type: "text"`): room metadata, `seq`, `age_ms`, `peers`, and `last_ack` WASM32 telemetry.
   - Block 1 (`type: "image"`, `mimeType: "image/jpeg"`, `data`): the real rendered frame from the user's browser CRT.
4. Calling `look({ refresh: true })` sends `{ type: "snap_req" }` over WebSocket to capture a fresh frame after animations or human pointer/keyboard interaction — zero event-loop blocking inside LuaJIT.

### 2.3 Automated Cold-AI Dogfooding Protocol
Debug MCP literacy and visual closed-loop quality **without forcing the human to manually test**:
- Open a live browser (headless Chrome) watching a test room (e.g. `https://ces.pubcom.org/service/spell/r/cold-dogfood`).
- Run a completely air-gapped cold AI CLI restricted strictly to our live MCP server (`claude -p --strict-mcp-config --mcp-config <url-only> --tools "" --allowedTools "mcp__spell__*"` — zero Bash, zero Read, zero WebFetch, zero local repo context).
- Give it plain-English creative prompts, inspect every MCP call, verify it uses `read_guide` → `cast` → `peek` → `look` (seeing its own rendered image!), measure first-cast compile rate, and fix any literacy gap in `host/guide.mjs` before handing back to humans.

---

## 3. Anti-Relitigation Invariants

1. **Never ship `cast` without `read_guide` + `look`:** Any remote MCP room for chat AIs must ship both self-contained dialect literacy and multimodal visual feedback.
2. **Never store `snap` frames in `ces.kv`:** Vision frames are ephemeral live telemetry kept in a strictly bounded RAM LRU (`<= 8` rooms, `<= 26 KiB` each) so vision costs **0 storage rent**.
3. **Never run server-side headless browsers or GPUs inside CES:** The connected client browser renders at 60 FPS and streams its own compact JPEG eye back over the existing WebSocket.
4. **Every compiler rule in `host/guide.mjs` must be empirically probed against Shimu's `cc/compile`:** Never document guessed C99 features without compiling them first.
