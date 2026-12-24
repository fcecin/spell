# 03 — The Self-Building Machine & The Virtual Machine Application SDK

*Captured from late-night voice notes (2026-12-23) — pushing `spell` to the Turing rock-bottom limit.*

---

## 1. Why Borrowing a Browser Pollutes `spell`

When `spell` runs inside HTML/CSS/DOM, Chrome silently lends it thirty years of W3C machinery (`<div>`, `<textarea>`, CSS layout, DOM events). You can never tell how much power belongs to **`spell` itself** versus how much was borrowed from the browser.

To maximally stress `spell` and find out how far down it can truly claim, we strip away the browser completely and drop all the way to the **Turing limit**:

> **A machine that builds itself — manipulating a Virtual Machine Application SDK in place of physical silicon.**

---

## 2. The Virtual Machine Application SDK (VM-SDK)

Why has nobody called it a **Virtual Machine Application SDK** before? Because historically, the SDK for building a virtual machine was **C**, written by humans emulating one frozen 1981 chip once and suffering forever. For an **AI** (and a self-modifying interpreter), a dedicated VM-SDK makes total sense.

**Provided natively by Shimu** (zero browser, zero Electron, zero external SDL install — using Shimu's built-in `gfx/*` + `audio/*` native backends across Wayland, X11, Cocoa, Win32, and headless):

- **Bounded hardware surface (v1):** **One physical window owned by the human / OS compositor.**
  - *Wayland reality & the CRT insight:* Fighting a Wayland compositor over programmatic window moves (literally forbidden in `xdg-shell`) or forced resizes (ignored by tiling WMs) is a trap. Real DOS/VGA hardware solved this in 1987: **your CRT monitor never physically shrank or grew on your desk when you switched from `80×25` Text Mode to `320×200` Mode 13h!**
  - The human/WM owns the physical window size (delivering `resize` events via `gfx/poll-event`); the VM-SDK owns the **virtual screen mode inside the glass** (`640×400` canonical CRT surface: `80×25` IBM VGA `8x16` text = exact `640×400`, `320×200` Mode 13h blitted `scale: 2` = exact `640×400`, `640×400` Forms Mode — scaling/letterboxing cleanly into whatever window size the user drags).
  - *GitHub CI testing (zero Xvfb, zero Wayland, zero flake):* Shimu's `gfx/open` already supports `backend: "headless"` + `gfx/push-event` (synthetic `key`, `mouse`, `resize`, `close`) + `gfx/to-bmp` / `hash/sha256-bytes`, letting CI drive every mode switch, game tick, and spreadsheet keystroke deterministically on Linux, macOS, and Windows.
- **Polymorphic Hardware Modes (like DOS VGA `INT 10h`):**
  The single window is not trapped in one UI paradigm. Just like an old PC switching between 80-column text mode and Mode 13h graphics, the VM-SDK can flip modes cleanly inside the same window:
  1. **Text Mode (`80×25` / `40×25` UTF-8 grid)** — character cells, foreground/background colors, cursor, instant terminal/TUI/tape-inspector physics.
  2. **Video / Pixel Mode (`320×200` / `640×400` RGBA framebuffer)** — direct pixels, sprites, crisp built-in bitmap fonts (`8x8`, `5x7`, `8x16` IBM VGA, `sans`), 60 FPS game loops, audio bleeps.
  3. **Forms / Widget Mode** — buttons, inputs, tables, menus, dialogs mounted directly inside the same window (rendered onto the exact same framebuffer — zero OS-native widget trap, zero HTML).

---

## 3. `spell` as a Self-Rewriting UTF-8 Machine

Just as a macro-extensible compiler starts with a tiny core grammar and rewrites its own syntax mid-file, **`spell` as a machine** starts at Byte 0 with a microscopic seed ISA (plain UTF-8 characters/words — efficiency is secondary to total expressibility) and **rewrites its own opcode table, registers, and hardware mode as it executes**:

1. **Seed State (Byte 0):** A handful of primordial UTF-8 instructions — just enough to define new instructions, allocate/mutate machine registers, hook events/frames, and call VM-SDK mode/pixel/text/audio syscalls.
2. **Metamorphosis (Rewiring the Machine):**
   - A spell defines a sprite register bank, collision opcodes, and switches the VM-SDK to **Video Mode (`320×200`)** → the exact same machine *becomes* a live arcade console running **Space Invaders**.
   - Switch spells (or toggle modes inside the same running machine) → the machine rewires its registers and flips the VM-SDK to **Forms / Grid Mode** → the exact same window *becomes* a live interactive **Spreadsheet** with clickable buttons, editable cells, and formula recalculation.
   - Flip to **80-col Text Mode** → inspect or live-edit the raw UTF-8 tape and opcode table currently inhabiting the machine.

---

## 4. Landmark #2 Target (The Rock-Bottom Stress Proof)

Build this **zero-browser, pure-Shimu native VM-SDK MVP** inside `~/spell` (never touching `~/shimu` unless we discover a genuine missing VM-SDK primitive for `0.2.1`):

- **One native Shimu window** driven by a tiny **UTF-8 Self-Rewriting Machine** written in `spell`.
- **Live Mode Morphing inside the exact same machine:**
  1. **Mode A — Video Mode (`320×200`):** Playable **Space Invaders** (defined by a UTF-8 spell that invents its own game opcodes & registers on the fly).
  2. **Mode B — Forms Mode:** Interactive **Forms & Spreadsheet** (buttons, selectable/editable cells, live `=SUM` recalculation, defined by a UTF-8 spell that invents form/cell opcodes on the fly).
  3. **Mode C — 80-Column Text / Tape Mode:** Live view of the UTF-8 spell tape and the machine's dynamically rewritten opcode & register table.
- Works both **live in a native desktop window** (`gfx/open` Wayland/X11/Cocoa/Win32) AND **deterministically headless** (automated test suite verifying pixel frames, inputs, mode switches, and spreadsheet math with zero display required).
