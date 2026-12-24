# spell

> **WARNING: Experimental software — pure chaos, actively under construction, not guaranteed to be usable.**
> This repository is live-developed almost entirely by AI driven by human voice notes, philosophical detours, and wild experiments. Everything here — rough intuitions, failed prototypes, hardened specs, vocabulary, and runnable demos — is tracked publicly in git history as it evolves.

**spell** (*words are spelled; a spell is magic; stay a spell*) is a [`SPELL/1`](spec/SPELL-1.md) language/machine system and [Shimu](https://github.com/fcecin/shimu) extension exploring living, metered, sandboxed `#!` documents — writing software with total grammatical freedom on a single replaceable runtime (`shimu.wasm` / `shimu-native` + CES `/c/` coral + Lichen rooms).

**Live zero-server Sea Browser & Layer-IDE (0% server CPU):** [**`https://fcecin.github.io/spell/`**](https://fcecin.github.io/spell/)

## Install or run

```sh
# Install only ext/spell/ via Shimu 0.2.1+ sparse git install (or full repo on 0.2.0)
shimu -x ext add https://github.com/fcecin/spell.git#ext/spell
shimu -x ext run spell machine     # Live native window (Space Invaders / Forms Sheet / VGA X-Ray)
shimu -x ext run spell test        # Headless deterministic VM-SDK test suite

# Or hack & run directly from a clone (zero touch to ~/shimu)
./dev.sh machine                   # Landmark #2: zero-browser native self-rewriting UTF-8 machine
./dev.sh web                       # Rebuild zero-server web/index.html ("The URL Is the Machine")
./dev.sh showcase                  # Landmark #1: 4-exhibit live browser showcase
./dev.sh test                      # Full headless VM-SDK + lab verification
```

## Everything else

- **Specification:** [**`SPELL/1` — Language & Machine Specification**](spec/SPELL-1.md) ([`spec/`](spec/README.md))
- **Landmark #4:** [**Into the Sea of Expressibility (`SPELL/1` Level 1 + Live `fcecin.github.io/spell`)**](docs/landmarks/04-THE-SEA-OF-SPELLS.md)
- **Landmark #3:** [**The 8-Line Ouroboros, 4-Paradigm Pantheon & Navigable Layer-IDE**](docs/landmarks/03-OUROBOROS-LAYER-IDE.md)
- **Landmark #2:** [**The Self-Rewriting UTF-8 Machine (Zero-Browser Native VM-SDK)**](docs/landmarks/02-SELF-REWRITING-MACHINE.md)
- **Landmark #1:** [**First Fire — Four-Exhibit Live Browser Showcase**](docs/landmarks/01-FIRST-FIRE-SHOWCASE.md)
- All philosophy, vocabulary, architecture specs, cold audits, and live laboratory experiments live in [**`docs/`**](docs/INDEX.md) and [**`lab/`**](lab/).

## License

Public domain under [**The Unlicense**](UNLICENSE).
