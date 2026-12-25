# spell

> **NO COMPAT. NO WARRANTY. NO RELEASE. NO LIMITS.**
> Experimental fever-dream software — pure chaos, actively under construction, zero backward compatibility, zero release guarantees. Everything breaks, collapses, and rewrites freely to chase the sharpest truth. Everything — rough intuitions, hardened specs, cold audits, and runnable demos — is tracked publicly in git history.

> **If you are an AI agent:** Read [**`AI.md`**](AI.md) first (single-page operational manual) and [**`docs/CURRENT.md`**](docs/CURRENT.md) for the exact current routes, 8 OCap pins, 13 MCP tools, and honest limits. Do **not** read historical `docs/philosophy/` or `docs/audits/` unless the user asks for history.

**spell** (*words are spelled; a spell is magic*) is a [`SPELL/1`](spec/SPELL-1.md) language/machine system and [Shimu](https://github.com/fcecin/shimu) extension for living, metered `#!` documents targeting 60 Hz via client-side C99→WASM32 AOT, CES `/c/` content addressing, and topic-scoped Local Cloud / cross-tab channels. Browser casts run inside an isolated Web Worker with a hard wall-clock watchdog; native CLI modes (`machine`/`cloud`) are for trusted local spells only (use `proc "spawn"` with `isolate: true` for zero-capability OS isolation).

- **Pure Glass (`magic`, zero IDE chrome):** [**`https://fcecin.github.io/spell/magic/`**](https://fcecin.github.io/spell/magic/) ([`magic/`](magic/README.md))
- **Engine Room (`spell` Sea Browser & Layer-IDE):** [**`https://fcecin.github.io/spell/`**](https://fcecin.github.io/spell/)

## Run *(Requires Node.js 20+ for browser Glass/builds)*

```sh
./dev.sh bootstrap                 # Clone/verify pinned Shimu in .deps/shimu (needed once on a clean clone)
./dev.sh magic                     # Spike 2: zero-chrome Magic Glass (http://127.0.0.1:4319/ + live WS rooms)
./dev.sh shimu --mcp magic/mcp.shimu  # Connect any MCP-capable AI (set MAGIC_URL for remote CES rooms)
./dev.sh deploy-ces                # Package 9 /c/ runtime blobs & deploy zero-VPS social CES service (--live)
./dev.sh e2e-ces                   # Real-stack E2E: 2 Chrome tabs <-> cesweb <-> cesluaworkerd spell_service.lua
./dev.sh cloud                     # 7-Pin Local Cloud: 3 real native OS windows via #! sea
./dev.sh machine                   # Native SPELL/1 runner (Wayland / X11 / Cocoa / Headless)
./dev.sh web                       # Rebuild Engine Room (web/index.html)
SPELL_OFFLINE=1 ./dev.sh test      # Full offline conformance, AOT, Local Cloud, Host, LuaJIT & MCP suite
```

Or install `spell` as a Shimu extension directly: `shimu -x ext add https://github.com/fcecin/spell`.

## Specs & Archive

- **Current Architecture Truth Map:** [`docs/CURRENT.md`](docs/CURRENT.md)
- **Cold-AI Entry Point:** [`AI.md`](AI.md)
- **Normative Specification:** [`spec/SPELL-1.md`](spec/SPELL-1.md) (`1.0-rc.1`) & [`spec/worlds/SHIMU-1.md`](spec/worlds/SHIMU-1.md)
- **Architecture Decision Records (Content Wiring, Atlas & CES/Lichen):** [`docs/adr/`](docs/adr/ADR-001-CONTENT-WIRING-VS-MULTI-SOURCE-SOURCING.md)
- **7-Pin Local Cloud ABI:** [`docs/architecture/16-LOCAL-CLOUD-7PIN-ABI.md`](docs/architecture/16-LOCAL-CLOUD-7PIN-ABI.md)
- **All Landmarks, Philosophy, Lexicon, Cold Audits & Lab:** [`docs/INDEX.md`](docs/INDEX.md)

## License

Public domain under [**The Unlicense**](UNLICENSE).
