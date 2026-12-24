# spell

> **NO COMPAT. NO WARRANTY. NO RELEASE. NO LIMITS.**
> Experimental fever-dream software — pure chaos, actively under construction, zero backward compatibility, zero release guarantees. Everything breaks, collapses, and rewrites freely to chase the sharpest truth. Everything — rough intuitions, hardened specs, cold audits, and runnable demos — is tracked publicly in git history.

> **If you are an AI agent:** Read [**`AI.md`**](AI.md) first (single-page operational manual). Do **not** read `docs/philosophy/` or `docs/audits/` unless the user asks for history.

**spell** (*words are spelled; a spell is magic*) is a [`SPELL/1`](spec/SPELL-1.md) language/machine system and [Shimu](https://github.com/fcecin/shimu) extension for living, metered, sandboxed `#!` documents running at 60 FPS via client-side C99→WASM32 AOT, CES `/c/` content addressing, and bounded Local Cloud / cross-tab channels.

- **Pure Glass (`magic`, zero IDE chrome):** [**`https://fcecin.github.io/spell/magic/`**](https://fcecin.github.io/spell/magic/) ([`magic/`](magic/README.md))
- **Engine Room (`spell` Sea Browser & Layer-IDE):** [**`https://fcecin.github.io/spell/`**](https://fcecin.github.io/spell/)

## Run

```sh
./dev.sh bootstrap                 # Clone/verify local Shimu in .deps/shimu (needed once on a clean clone)
./dev.sh magic                     # Spike 2: zero-chrome Magic Glass (serves http://127.0.0.1:4319/) + MCP ready
./dev.sh shimu --mcp magic/mcp.shimu  # Connect any MCP-capable AI (Antigravity, Claude Code, Codex, Cursor)
./dev.sh cloud                     # 7-Pin Local Cloud: 3 real native OS windows via #! sea
./dev.sh machine                   # Native SPELL/1 runner (Wayland / X11 / Cocoa / Win32 / Headless)
./dev.sh web                       # Rebuild Engine Room (web/index.html)
./dev.sh test                      # Full headless conformance, AOT, Local Cloud, Host & MCP test suite
```

Or install `spell` as a Shimu extension directly: `shimu -x ext install https://github.com/fcecin/spell`.

## Specs & Archive

- **Cold-AI Entry Point:** [`AI.md`](AI.md)
- **Normative Specification:** [`spec/SPELL-1.md`](spec/SPELL-1.md) (`1.0-rc.1`) & [`spec/worlds/SHIMU-1.md`](spec/worlds/SHIMU-1.md)
- **7-Pin Local Cloud ABI:** [`docs/architecture/16-LOCAL-CLOUD-6PIN-ABI.md`](docs/architecture/16-LOCAL-CLOUD-6PIN-ABI.md)
- **All Landmarks, Philosophy, Lexicon, Cold Audits & Lab:** [`docs/INDEX.md`](docs/INDEX.md)

## License

Public domain under [**The Unlicense**](UNLICENSE).
