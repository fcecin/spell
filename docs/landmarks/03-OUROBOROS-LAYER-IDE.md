# Landmark 03 — The 8-Line Ouroboros, Four-Paradigm Pantheon & Navigable Layer-IDE

*Recorded: 2026-12-24 · Status: Live in [`web/index.html`](../../web/index.html) (Shimu WASM32 Tier-1 + Tier-0 JS fallback) and headless native CI (`42/42 PASSED`)*

> **Why this landmark matters:** Landmarks #1 and #2 proved that a browserless UTF-8 machine can invent its own syntax (`sprite`, `button`, `@`, `hw.`). Landmark #3 collapses the wall between *"programming language"* and *"virtual machine"* completely via an **8-line Ouroboros bootloader ([`ext/spell/boot.shimu`](../../ext/spell/boot.shimu))** — running **four completely different computational paradigms** on the exact same `640×400` pure raw glass, inspected through a **VS Code-y Navigable Layer-IDE** where `#!` lines, reader macros, and invented opcodes are live cross-layer hyperlinks.

---

## One 8-Line Law (`ext/spell/boot.shimu`)

Every `.spell` file is plain UTF-8 text. There is only one rule:
- If line 0 starts with `#! <ref>`, strip line 0 and hand the remaining bytes to the machine booted from `<ref>`.
- If line 0 does NOT start with `#!`, evaluate the file directly on the **Shimu ribosome** (`shimu.wasm` / `shimu-native` at **1× native speed** — no forced double-interpretation tax!).

Because the root is a rich Turing-complete ribosome ("medieval cats inside the electron" — [`docs/philosophy/08-MEDIEVAL-CATS-IN-THE-ELECTRON.md`](../philosophy/08-MEDIEVAL-CATS-IN-THE-ELECTRON.md)), every `.spell` gets to choose its own number of clocks, its own syntax, and its own tower depth.

---

## Four Paradigms on One Pure `640×400` Glass

Open [`web/index.html`](../../web/index.html) directly from disk (zero server, zero build step — or click the runtime pill to compare Tier-1 `shimu.wasm` vs Tier-0 `01_engine.js`):

| Paradigm | Cartridge (`.spell`) | Vertical `#!` Tower | Clocks | Chrome WASM32 | Chrome JS (Tier-0) | What It Proves |
|---|---|---|---|---|---|---|
| **1× Ribosome Data App** | [`budget.csv.spell`](../../ext/spell/spells/budget.csv.spell) | `[wasm32]` → `csv-sheet.spell` → `budget.csv.spell` | Event-driven (**0% idle**) | **`4.4–8.4 ms/f`** | `10.9–16.5 ms/f` | **153 bytes of raw CSV** (`Item,Qty,Price,Total` + `=B1*C1`, `=SUM(D1:D3)`) boots directly into a live interactive spreadsheet — **16×–32× faster** than double-interpreted `sheet.spell` (`139 ms/f` on JS). |
| **0-Clock Static Paper** | [`manifesto.md.spell`](../../ext/spell/spells/manifesto.md.spell) | `[wasm32]` → `md.spell` → `manifesto.md.spell` | **0-clock** (zero code exec, **0% idle**) | **`3.2–4.4 ms/f`** | `8.4–10.9 ms/f` | `cat >> file.txt` prose with ZERO code execution — yet clicking `#! md` opens `md.spell`, where editing `#f5f1e6` to `#0f172a` + `Ctrl+Enter` flips the essay to dark mode live. |
| **Zero-Grammar Stack VM** | [`stars.forth.spell`](../../ext/spell/spells/stars.forth.spell) | `[wasm32]` → `forth.spell` → `stars.forth.spell` | 2-clock (`30 FPS`) | **`18.8–22.1 ms/f`** | `37.1–38.0 ms/f` | Starts at Byte 0 with zero hardcoded `;`, `"`, `if`, `while`, or `hw.*`; boots its own 15-line immediate-word layer, collapses `hw.rect` straight to flat `PIN`, and animates a live parallax starfield. |
| **4-Layer Macro Console** | [`tiny_1kb.spell`](../../web/build.mjs) / [`invaders.spell`](../../ext/spell/spells/invaders.spell) | `[wasm32]` → `spell0.spell` → `crt.spell` → `arcade.spell` → cartridge | 2-clock (`30 FPS`) | **`12.9–13.4 ms/f`** | `43.0–142.0 ms/f` | Deep multi-layer macro composition (`reader hw.` + `reader sprite` + custom opcodes) compressed into `< 750 B` `#play=` URLs. |

---

## Inside the VS Code-y Navigable Layer-IDE (`web/index.html`)

- **Spell VFS Explorer (`+ New`):** Lists all 15 live `.spell` files split into **Cartridges (Worlds)** and **Machines & Tongues**, with live green dot on the running world and cyan highlight on the layer currently open in the editor.
- **Vertical `#!` Tower Breadcrumb:** Shows the exact provenance chain from silicon (`[wasm32]` or `[js]`) up through every `#!` hop to the active file. Clicking any node jumps straight into that layer; editing a lower layer (`md.spell`, `crt.spell`, `arcade.spell`, `csv-sheet.spell`, `forth.spell`) and hitting **`Ctrl+Enter`** saves it into the live VFS and reboots the running world immediately.
- **Clickable `#!` Bar + Inline Peek Drawer:** Line 1 exposes a clickable `#! <ref> → <file> ↗` link plus a `▸ Peek Inline` toggle to read the parent machine without leaving the file.
- **Live Machine-Driven Highlight & `Ctrl+Click` Go-to-Definition:** Queries the running machine's live `readers` and `user_ops` tables (with exact origin provenance) to highlight invented syntax (`hw.clear`, `sprite`, `draw_sprite`) and jump straight to its definition line across layers via `Ctrl+Click` or the clickable provenance chips below the editor.
- **Pure `640×400` Raw Glass + `80×25` X-Ray Toggle:** Zero etched chrome on the screen; click **`Inspect in 80×25 X-Ray`** at any time to inspect the live running machine on an IBM VGA text screen and return without losing state.
