# magic

**Words are spelled (`spell`). What manifests on the glass without ever seeing the code is `magic`.**

- **For humans:** Dynamic native-viewport canvas (`1280×684` default, up to `2048×1600`) with only a slim collapsible 28 px bottom Navigator Bar (MCP URL, Copy, Back, Reset, collapse) — zero sidebars, zero hover docks, zero DOM tile overlays. Every pixel above the bar belongs to the running `.spell` program.
- **For AIs:** Read [**`../AI.md`**](../AI.md) and [**`../docs/CURRENT.md`**](../docs/CURRENT.md) (or connect directly via Streamable HTTP MCP at `/m/<machine-id>/mcp`).

## Quick Start

```sh
# 0. On a clean clone without Shimu on PATH, bootstrap once:
./dev.sh bootstrap

# 1. Build & serve the zero-chrome Glass (open http://127.0.0.1:4319/ in your browser)
./dev.sh magic

# 2. Point your MCP client at the native Shimu wand:
./dev.sh shimu --mcp magic/mcp.shimu
```

**Live standalone Glass (0% server CPU):** [`https://fcecin.github.io/spell/magic/`](https://fcecin.github.io/spell/magic/)

## Honest Scope

`magic` conjures client-side 60 FPS worlds, interactive tools, shareable `/c/<sha256>` artifacts, and Local Cloud / same-browser cross-tab channels. It is **not** a custodial SaaS backend or private server-side database — CES is public/commons + prepaid encrypted blobs, so wishes requiring private multi-tenant SQL servers are cleanly out of scope.
