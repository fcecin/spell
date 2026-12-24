# spell

> **WARNING: Experimental software — pure chaos, actively under construction, not guaranteed to be usable.**
> This repository is live-developed almost entirely by AI driven by human voice notes, philosophical detours, and wild experiments. Everything here — rough intuitions, failed prototypes, hardened specs, vocabulary, and runnable demos — is tracked publicly in git history as it evolves.

**spell** (*words are spelled; a spell is magic; stay a spell*) is a [Shimu](https://github.com/fcecin/shimu) extension exploring living, metered, sandboxed `#!` documents — writing software the way humans write stories, wikis, recipes, and tiny disposable tongues, backed by CES content-addressed coral (`/c/`) and Lichen P2P rooms.

## Install or run

```sh
# Install as a Shimu extension
shimu -x ext add https://github.com/fcecin/spell.git spell
shimu -x ext run spell --help

# Or hack & run the self-contained dev/demo environment directly from a clone
./dev.sh showcase        # Launch Landmark #1 (4 live browser exhibits)
./dev.sh spell --help    # Live-load ./ext/spell/ via SHIMU_EXT_PATH (zero touch to Shimu)
./dev.sh bootstrap       # Optional: pull Shimu locally into .deps/shimu/
```

## Everything else

- **Start with Landmark #1:** [**First Fire — Four-Exhibit Live Showcase**](docs/landmarks/01-FIRST-FIRE-SHOWCASE.md) (`node lab/live_showcase.mjs` or `shimu -x ext run spell showcase`).
- All philosophy, vocabulary, architecture specs, cold audits, and live laboratory experiments live in [**`docs/`**](docs/INDEX.md) and [**`lab/`**](lab/).

## License

Public domain under [**The Unlicense**](UNLICENSE).
