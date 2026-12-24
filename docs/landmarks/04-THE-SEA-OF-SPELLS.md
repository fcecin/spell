# Landmark 04 — Into the Sea of Expressibility (`SPELL/1` Level 1 + Live Public `fcecin.github.io/spell`)

*Recorded: 2026-12-24 · Status: Live public 0%-server-CPU website at [`https://fcecin.github.io/spell/`](https://fcecin.github.io/spell/) · `94/94` headless native tests + dual-tier Chrome CDP verified*

> **Why this landmark matters:** Landmarks #1–#3 proved the self-rewriting machine and 8-line Ouroboros on `localhost`. Landmark #4 **escapes `localhost` completely**: achieves full [`SPELL/1` Level-1 conformance](../../spec/SPELL-1.md) (`30/30` vectors `TV-01`..`TV-12`), proves `#include <hash>` (`/c/<sha256>`) and mounted resolver drivers (`gh:`, `cas:/c/`, `web:`, `alias`) across an **11-world headless swarm**, adds curried OCap hardware attenuation (`#! amber-crt`) and zero-server cross-tab multiplayer (`#! coral-room`), and publishes the live static Sea Browser + 22 immutable `/c/<sha256>` True Names at **`https://fcecin.github.io/spell/`**.

---

## Try It Live on the Public Internet (0% Server CPU)

- **Main Sea Browser & Layer-IDE:** [`https://fcecin.github.io/spell/`](https://fcecin.github.io/spell/)
- **Pure Zero-Alias `#include <hash>` Boot (`#! /c/<sha256>` → 1× Ribosome CSV Sheet):**
  [`https://fcecin.github.io/spell/#c=0db3055a54603afc6c6b171974e61851465fce5e9b2d67aaedb7e0d782a7575f`](https://fcecin.github.io/spell/#c=0db3055a54603afc6c6b171974e61851465fce5e9b2d67aaedb7e0d782a7575f)
- **Pure Zero-Alias Curried P3 Amber Phosphor CSV (`#! /c/<amber>` → `#! /c/<csv>`):**
  [`https://fcecin.github.io/spell/#c=f8030248bb1854bb05371a9ff7b76ca65760aca3eb61c084388984d6bb78b4b5`](https://fcecin.github.io/spell/#c=f8030248bb1854bb05371a9ff7b76ca65760aca3eb61c084388984d6bb78b4b5)
- **Live Direct GitHub Boot (`#gh=...` → `raw.githubusercontent.com`):**
  [`https://fcecin.github.io/spell/#gh=fcecin/spell@main/ext/spell/spells/amber-budget.csv.spell`](https://fcecin.github.io/spell/#gh=fcecin/spell@main/ext/spell/spells/amber-budget.csv.spell)
- **Static True Name Manifest:** [`https://fcecin.github.io/spell/manifest.json`](https://fcecin.github.io/spell/manifest.json)

---

## What Was Proven (All Real, Measured, Zero Theater)

1. **Full `SPELL/1` Level-1 Conformance ([`spec/conformance_test.shimu`](../../spec/conformance_test.shimu) — `30/30 PASSED`):**
   - Offset-0 binary-safe `#!` parsing without stripping UTF-8 BOM (`TV-01`..`TV-04`).
   - Fail-closed `E_BAD_HEADER` on empty `#!`, NUL, C0/DEL/C1 controls, mid-line CR, invalid UTF-8 (`TV-05`, `TV-06`).
   - Verbatim untouched `body` + trimmed opaque `param` (`TV-07`, `TV-08`).
   - Direct and aliased cycle detection by `SHA-256(T)` (`E_CYCLE`, `TV-09`) + depth bound $D_{\max}=32$ (`E_DEPTH`, `TV-10`).
   - Mandatory cryptographic SHA-256 verification on `/c/<64-hex>` (`TV-11`, `TV-12` `E_INTEGRITY`).
   - Curried step-by-step `(E-FLOOR)` / `(E-DELEGATE)` with `E_NOT_MACHINE` and `0-pin` `E_NO_PIN`.

2. **Composable Mounted Sea Resolver ([`ext/spell/sea.shimu`](../../ext/spell/sea.shimu)) & Alias Extension ([`alias.spell`](../../ext/spell/spells/alias.spell)):**
   - Mount any stack of drivers in any order: `sea/driver-dir`, `sea/driver-mem-cas`, `sea/driver-alias`, `sea/driver-gh`, `sea/driver-ces`, `sea/driver-web`.
   - [`alias.spell`](../../ext/spell/spells/alias.spell) (28 lines) proves aliases are NOT baked into `SPELL/1` — a tape can declare its own scoped `name = /c/<sha256>` manifest above `---` and delegate cleanly to human names below `---`.

3. **Curried OCap Hardware Attenuation ([`amber-crt.spell`](../../ext/spell/spells/amber-crt.spell) + [`amber-budget.csv.spell`](../../ext/spell/spells/amber-budget.csv.spell)):**
   - Stacking `#! amber-crt` on line 1 of *any* paradigm (`csv-sheet`, `forth`, `md`, `arcade`, `forms`) intercepts `pin "crt"` and remaps every color into authentic 1982 IBM P3 Amber Phosphor (`RGB [195, 142, 24]`) at **`3.6 ms/f`** in Chrome with zero edits to the underlying spell.

4. **Zero-Server Cross-Tab Multiplayer & `/c/` Snapshot Sealing ([`coral-room.spell`](../../ext/spell/spells/coral-room.spell) + [`multi-board.spell`](../../ext/spell/spells/multi-board.spell)):**
   - Wired via Shimu's universal `(host/call ...)` to `BroadcastChannel` (`pin "room"`) and live content-addressed storage (`pin "cas"`).
   - Open two browser tabs on `multi-board.spell` to paint together live; click **`[Seal /c/]`** on the CRT to mint an immutable `/c/<sha256>` snapshot directly into the VFS.

5. **11-World Headless Distributed Sea Swarm ([`lab/exp16_sea_swarm.shimu`](../../lab/exp16_sea_swarm.shimu) — `22/22 PASSED`):**
   - Simultaneously proves: 0-pin sealing (`W1`), a **4-layer Space Invaders tower using ONLY `/c/<sha256>` with zero aliases (`W2`)**, a 1-bit tampered mirror rejected by `E_INTEGRITY` (`W3`), **LIVE HTTPS `gh:fcecin/spell@main/...` fetch & boot (`W4`)**, `#! alias` manifest (`W5`), `amber-crt` over CSV (`W6`) and Forth (`W7`), and 3 multiplayer nodes (`W8–W10`) converging bit-for-bit, sealing `/c/<sha256>`, and booting a fresh Node 11 (`W11`) straight from that True Name.

6. **Optional Zero-Server `✦ Conjure` AI Drawer:**
   - Built into [`web/index.html`](../../web/index.html) (BYOK Gemini / OpenAI-compatible or local Ollama `localhost:11434`) — injects the active 15–80 line tongue verbatim into context so models conjure clean `.spell` cartridges straight onto the CRT.
