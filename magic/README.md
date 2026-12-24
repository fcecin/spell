# magic

**Words are spelled (`spell`). What manifests on the glass without ever seeing the code is `magic`.**

- **For humans:** Open one quiet piece of glass, tell your local AI (via your normal chat or voice workflow) what you dream of, and watch it bloom at 60 FPS. Tap **`✦ Veil`** whenever you want to peek beneath the painting and collect the layers with your eyes — read-only, zero IDE clutter.
- **For AIs:** Read [**`../AI.md`**](../AI.md) (single-page operational manual, zero philosophy).

## Quick Start

```sh
# 1. Build & launch the zero-chrome Glass (http://127.0.0.1:4319/)
./dev.sh magic

# 2. Point your MCP client at the native Shimu wand:
shimu --mcp magic/mcp.shimu
```

**Live standalone Glass (0% server CPU):** [`https://fcecin.github.io/spell/magic/`](https://fcecin.github.io/spell/magic/)

## Honest Scope

`magic` conjures client-side 60 FPS worlds, interactive tools, shareable `/c/<sha256>` artifacts, and peer-to-peer rooms. It is **not** a custodial SaaS backend or private server-side database — CES is public/commons + prepaid encrypted blobs, so wishes requiring private multi-tenant SQL servers are cleanly out of scope.
