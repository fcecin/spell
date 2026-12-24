# magic

**Words are spelled (`spell`). What manifests on the glass without ever seeing the code is `magic`.**

- **For humans:** Open one quiet piece of glass, tell your local AI (via your normal chat or voice workflow) what you dream of, and watch it bloom at 60 FPS. Hover the bottom-right corner and tap **`source`** (or press **`Alt+V`**) whenever you want to peek beneath the painting and inspect the layers — read-only, zero IDE clutter.
- **For AIs:** Read [**`../AI.md`**](../AI.md) (single-page operational manual, zero philosophy).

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
