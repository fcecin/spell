# 20 — The Second Spike: Steve Jobs' iPhone Glass & The Invisible Engine Room

*Recorded: 2026-12-24 · Origin: Wiping the UI board completely after exhausting visual/engineering complexity in Spike 1 (`web/index.html` Layer-IDE) — separating the AI's MCP instrument from the human's zero-chrome living glass.*

---

## 1. Why Spike 1 Is Done — And Why It Is NOT the Product

Spike 1 ([`web/index.html`](../../web/index.html)) served its exact purpose: it exerted maximum pressure on the substrate until every core capability was proven beyond doubt (`SPELL/1.0-rc1`, 11-language Zoo, 10,000× C99→WASM32 AOT, `/c/` True Name integrity, 6-Pin Local Cloud multi-window `#! sea`, and `shimu --allow ""` OS isolation — `195/195` tests).

As a **human experience**, however, that window full of 50 controls (sidebar, omnibar, driver chips, Conjure drawer, `<textarea>`, tower bar, injector buttons, X-Ray, URL buttons) is **not it**. It assumes the human is going to sit inside a browser IDE and type `.spell` code.

**The human is never going to type code.** The human is going to dream out loud to their own local AI.

---

## 2. The Radical Split: Two Honest Planes

Applying the Five-Axis Split Gate (Audience & Ontology), Spike 2 wipes the UI board inside a clean new sub-project in the `spell` monorepo (keeping Spike 1's `web/` engine-room intact as archive & lab) and splits the world cleanly into **two planes**:

### Plane A — The Human's Plane (*Steve Jobs' iPhone Glass*)
- **Zero `<textarea>`. Zero VFS sidebar. Zero Sea omnibar. Zero driver toggles. Zero tool injector buttons. Zero API key forms.**
- **Surface State (Default):** 100% full-bleed pure glass running live 60 FPS worlds (single surface or multi-surface Local Cloud). When empty, a single calm room waiting silently for a spell. The instant the AI casts over MCP, the glass wakes up silently with zero page reload.
- **One Quiet Gesture — "Peek Beneath the Medieval Painting" (*Lift the Veil*):** A single unobtrusive corner glyph parts the glass to reveal the **read-only illuminated universe behind the painting**: the glowing constellation of `#!` layers, True Names (`/c/...`), live frame telemetry, and host Event Horizon pin badges. Clicking any node lets you **collect the brushwork with your eyes** (read-only syntax-highlighted parchment, never an editor). Close the veil → back to pure magic.
- **One Quiet Share Action:** A single link to hand a friend — already mined, paid, and published by the AI underneath without ever showing the human a mining dial, PoW bar, or deploy dialog.

### Plane B — The AI's Plane (*Native `shimu --mcp` Instrument*)
- A human clones `spell` (or opens the live glass), points their local AI (Antigravity, Claude Code, Codex, Cursor, OpenCode) at `README.md`, and says what they dream of.
- `README.md` directs the AI straight into the `spell` + `shimu` + `ces` + `lichen` rabbit hole and connects it to **`shimu --mcp`** (Shimu's built-in native JSON-RPC 2.0 MCP server mode!).
- Through a tiny, sharp MCP toolset (`cast`, `peek`, `spawn_cloud`, `seal`, `publish_ces`, `open_room`), the AI holds **100% of the engineering power**:
  - Invents tongues, compiles to 60 FPS WASM32, composes `#! amber-crt` / `#! profile` / `#! sea` multi-window clouds, and streams live updates straight onto the human's glass via local WebSocket.
  - Quietly mines & pays to publish `/c/<sha256>` dependency closures into **CES** so the human hears *"it's already public, hand them this URL"* without ever knowing what CES or PoW is.
  - Quietly wires **Lichen** rooms when the human says *"let my friend play with me here"* — zero server deployment, zero human DevOps.

---

## 3. The Five-Beat Phenomenological Explosion

1. **Blank Glass:** Human opens one calm, chrome-free window. No buttons, no jargon, no intimidation.
2. **Dreaming Into Glass:** Human speaks to their AI (*"give me a rain-soaked 1984 oscilloscope synth"*). Half a second later, the glass blooms at 60 FPS with sound.
3. **Collecting With Your Eyes:** Out of curiosity, the human lifts the single Veil glyph, sees the translucent 3-layer tower of plain text behind the painting, admires how small and crystalline it is, and drops the veil back down.
4. **"Wait, It's Already Public?!" (CES Vanishes):** Human asks to share it. AI silently publishes the `/c/` closure via CES in Shimu and hands back a URL. A friend opens that URL on their device — pulls the pure JS+WASM32 Ribosome once, verifies the `/c/` bytes, AOT-compiles locally in 8 ms, and touches the exact same marvel.
5. **"Let's Jam Together" (Lichen Vanishes):** Human asks for multiplayer. AI says *"piece of cake"*, wires a Lichen channel into `#! sea`, and two humans share a live instrument invented 60 seconds ago — with zero servers deployed and zero code typed by a human.

---

## 4. Concrete Spike 2 Monorepo Shape (Zero Vaporware)

Everything required already exists in `~/shimu` (`--mcp`, `websrv`, `ces`, `lichen`, `shimu.wasm`, `cc/compile`) and `~/spell` (`SPELL/1.0-rc1`, `cloud.shimu`, `sea.spell`):

- **Keep untouched:** `spec/`, `ext/spell/`, `web/` (Spike 1 Engine Room), `lab/` (`195/195` tests).
- **Build new Spike 2 vertical slice (`magic/`):**
  1. `magic/mcp.shimu` — Native `shimu --mcp` server exposing 6 AI tools (`cast`, `list_tongues`, `peek`, `seal`, `publish_ces`, `open_room`) writing atomic live state.
  2. `magic/serve.mjs` — Zero-dependency local HTTP + SSE Glass host streaming instant `event: cast` updates (`< 10 ms`).
  3. `magic/index.html` — The Steve Jobs iPhone Glass: pure full-bleed surface(s) + ONE Veil button opening a read-only illuminated constellation & brushwork viewer + ONE Share URL pill. Zero `<textarea>`, zero sidebar, zero omnibar, zero controls, zero redundant voice widget (humans keep using their existing AI voice workflow).
  4. Sterile, philosophy-free [`AI.md`](../../AI.md) onboarding card so cold AIs never drown in `docs/philosophy/` before casting.

---

## 5. Honest Boundary: Why `magic` Refuses Custodial SaaS

CES is built for ownerless `/c/<sha256>` commons and prepaid encrypted blobs — **not** custodial multi-tenant SaaS backends or private server-side relational databases. Rather than faking private databases on top of public CES (or bolting a custodial server layer onto `magic`), **`AI.md` states the refusal plainly**: `magic` builds zero-custody client-side 60 FPS marvels and P2P rooms; wishes requiring private multi-tenant SQL databases miss the point and belong on a dedicated private server box.
