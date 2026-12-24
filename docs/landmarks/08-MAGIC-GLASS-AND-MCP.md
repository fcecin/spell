# Landmark #8 — `magic`: Steve Jobs' iPhone Glass & Native `shimu --mcp` Wand

*Recorded: 2026-12-24 · Preceded by: Landmark #7 (`07-LOCAL-CLOUD-BLACK-HOLE.md`) and Philosophy #20 (`20-THE-SECOND-SPIKE-IPHONE-GLASS.md`)*

---

## 1. What Changed (Wiping the 50-Control IDE Board Clean)

Spike 1 ([`web/index.html`](../../web/index.html)) proved the engine room (`SPELL/1.0-rc1`, 60 FPS WASM32 AOT, `/c/` integrity, 11 languages, 6-Pin Local Cloud). Spike 2 — **`magic/`** — wipes the UI board completely for the actual human workflow:

- **Humans never type code.** They speak or dream to their existing local AI (Antigravity / Claude Code / Codex / Cursor — keeping voice transcription inside the AI harness where it belongs).
- **The Human's Screen (`magic/index.html`):** Zero `<textarea>`, zero sidebar, zero omnibar, zero tool buttons. Just full-bleed 60 FPS pure glass (or multi-window Local Cloud tiles) + **3 whisper-quiet corner icons** (`✦ Veil`, `↗`, `♪`).
- **Read-Only "Peek Beneath the Medieval Painting" (`✦ Veil`):** Tapping `✦ Veil` dims the living painting underneath and opens a translucent museum plaque displaying the vertical `#!` layer spine, True Name, live telemetry, Event Horizon pin badges, and read-only syntax-colored brushwork ("collecting with your eyes").
- **The AI's Wand (`magic/mcp.shimu` + `magic/serve.mjs`):** Native Shimu JSON-RPC 2.0 MCP server (`shimu --mcp magic/mcp.shimu`) exposing 6 surgical tools (`cast`, `list_tongues`, `peek`, `seal`, `publish_ces`, `open_room`) + zero-dep local SSE hot-bloom (`< 10 ms`, zero page reload) + invisible machine-readable `<script id="magic-agent-manifest">` & `/agent.json` discovery + CSRF-guarded `POST /cast`.
- **Cold-AI Entry Point & Honest Boundary (`AI.md`):** A 70-line, philosophy-free operational card so cold agents start casting in 5 seconds without drowning in `docs/philosophy/`, paired with an explicit refusal of custodial multi-tenant SaaS / private server SQL databases.

---

## 2. Exact 1-Command Reproduction

```sh
git clone https://github.com/fcecin/spell.git && cd spell

# 0. Bootstrap pinned local Shimu (if shimu is not already installed)
./dev.sh bootstrap

# 1. Run full native verification suite (including real stdio JSON-RPC 2.0 MCP exp20!)
./dev.sh test

# 2. Launch the zero-chrome Magic Glass (serves http://127.0.0.1:4319/)
./dev.sh magic

# 3. Connect any MCP-capable AI to the native Shimu wand:
./dev.sh shimu --mcp magic/mcp.shimu
```

**Live public standalone Glass:** [`https://fcecin.github.io/spell/magic/`](https://fcecin.github.io/spell/magic/)
