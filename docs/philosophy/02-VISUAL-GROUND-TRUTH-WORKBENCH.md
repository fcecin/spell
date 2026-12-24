# 02 — Visual Ground Truth: The Bezel, the Text, and the Screen

*Captured from late-night voice notes (2026-12-23) — solving the "programmable workbench" paradox.*

---

## 1. The Paradox

> *"My closest reference is the HotJava Browser or the Applet Viewer... a two-pane workbench: text on the left, an emulator screen on the right. Like an IDE, except not boring. And somehow this entire thing is also programmable. So where is the visual ground truth?"*

If *everything* is programmable — the text pane, the screen, the context drawers, even the layout — then where does the human eye anchor itself so the world doesn't dissolve into shapeless nothingness?

---

## 2. The Answer: Two Strata of Visual Truth

### Fixed Ground Truth: The 32px Physical Bezel (The Chalk Circle Made Visible)
Think of a CRT monitor case, a Game Boy shell, or an oscilloscope front panel. No matter what program runs on the phosphor, **the physical casing never lies**:

- **Cartridge / Spell slot** — what spell is loaded (`friday-lunch`, `cas:7e8a…`, or a local file).
- **Physical hardware switches** (strictly outside the sandbox; no spell can hide, repaint, or hijack them):
  - **`Pause`** — freezes all Workers / animation frames cleanly.
  - **`Veil`** — toggles between **Workbench** (Left Text + Right Screen) and **Pure Screen** (the Platform 9¾ reading/playing mode).
  - **`Eject / Reset`** — instantaneously returns to the safe Seed Workbench if a custom programmable workbench ever crashes or hangs.
  - **`Hearth / Save`** — live heat/TTL indicator + Ring-0 diff confirmation gate.

Everything **above** the glass is fixed physical truth. Everything **inside** the glass is programmable clay.

### Seed Ground Truth: Cartridge #0 — The Two-Pane Spell Workbench
When you open `spell` without loading a custom workspace, it boots the **Seed Workbench** (itself just a spell, replaceable like a cartridge):

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ [Bezel]  spell: friday-lunch   [Pause] [Veil: Split] [Eject] [Export]  │
├───────────────────────────────────┬─────────────────────────────────────┤
│  VERTICAL LENS STACK (clickable)  │                                     │
│  [friday-lunch] › lunch-dsl › kit │                                     │
│ ───────────────────────────────── │         THE LIVING SCREEN           │
│                                   │                                     │
│  pizza 4500                       │   (Reacts live to every keystroke   │
│  juice 1200                       │    on the left — table, game,       │
│  salad 900                        │    shader, Brainfuck, or Lichen     │
│                                   │    room running in a chalk circle)  │
│                                   │                                     │
│  (context appears ONLY when you   │                                     │
│   touch a link, pin, or lens)     │                                     │
└───────────────────────────────────┴─────────────────────────────────────┘
```

### Why This Solves Every Confusion From Landmark #1
Landmark #1 ("First Fire") separated text from screen across four disconnected pages. The Two-Pane Workbench unites them in one visceral loop:
1. Edit **`pizza 4500`** on the left → the **Right Screen** updates immediately.
2. Click **`lunch-dsl`** in the vertical lens stack above the text → the left pane smoothly switches to the 20-line tongue underneath! Edit the tongue itself → the **Right Screen** morphs live while your 3-line receipt stays intact.
3. Flip **`Veil`** on the bezel → the left pane slides away and the **Right Screen** fills 100% of the viewport (HotJava Applet Viewer / calm reader mode).
4. Want a completely different workbench (3 panes, inline overlay where creatures walk over the text, Vim bindings, live Lichen room sidebar)? Load another workbench spell into the glass — knowing **`Eject`** on the bezel always brings you home safely.

---

## 3. Connection to `anima`

Inspired by the tactile simplicity of `anima` (one self-contained file running in a sandboxed worker sending validated state/frames to a crisp host player — zero IDE chrome, zero build-system bureaucracy), except here the **text** and the **screen** sit side-by-side live in one warm instrument.
