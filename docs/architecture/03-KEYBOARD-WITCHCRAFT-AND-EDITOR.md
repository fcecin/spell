# 03 — Character Witchcraft, The Keyboard, & The Self-Bootstrapping Editor (Refined v2)

> [!NOTE]
> **v4 Convergence Pointer (Post-Audits #4–#7):** This doc preserves the core UX/anthropology rationale from Loops 2–4. Four concrete implementation upgrades superseded details below and are verified live in [`07-MASTER-ARCHITECTURE-ADR-0010.md`](07-MASTER-ARCHITECTURE-ADR-0010.md) and [`12-EDITOR-AND-PUBLISH-LAB.md`](12-EDITOR-AND-PUBLISH-LAB.md) (`exp13` v4): (1) standard CommonMark `[name]: cas:<hex64>` link references replaced bespoke `:::pins`; (2) native `<textarea>` + 15-line mirror-div caret `(x, y)` replaced `contenteditable` / custom `textbuf`; (3) Rescue `<textarea>`, visibility-aware multi-tab heartbeat LKG watchdog, `docId`-keyed drafts, strict hash-only `/studio` CSP, CSRF gate, and shared CommonMark §4.5 Save Diff live in **Studio Host + Native Broker** (evicted from Ring 0); (4) `img-src` in `EDIT_AIRGAP_CAPS` is tightened to `data: blob:`.

*Refined v2 · Original Loop 2–4 exploration incorporating Cold Audits #2A (HCI Critic) & #2B (Venom).*

---

## 1. Anthropology of the Keyboard

- **Clerk's Keyboard:** Dead `<textarea>` + "Submit / Preview" form submission. Authoring and execution live in two separate worlds.
- **Mechanic's Keyboard:** Corporate API ceremony (`B.onChar()`), build toolchains, developer broom closets.
- **Character Witchcraft:** Every keystroke is immediately alive at the caret `(x, y)` in 0 ms; words invoke machines; **the editor itself is made of the same stuff as the document** — while staying serene, warm, zero-clutter paper until your fingers summon more.

---

## 2. The Core Inversion: Editing IS `execve` Under Air-Gapped Capabilities

In `ces-kernel/2`, there is **zero** editor subsystem and **zero** `sys.mode` flag inside Layer 0.
Opening cell `C` with Editor cell `E` is simply:

```js
Ring0.spawn(concat(utf8(`#!${E} --edit\n`), C.raw_bytes), {
  tier: "dom",
  caps: EDIT_AIRGAP_CAPS,
});
```

Where `EDIT_AIRGAP_CAPS` enforces:
- **`net: false`** — ZERO live room or external network egress (`connect-src 'none'`, `img-src https://<host>/h/<owner>/ data: blob:`). Even a hostile third-party editor cannot exfiltrate your unpublished draft.
- **`read: "local-and-cas"`** — blocks cross-blog `@stranger/<secret>` lookup oracles while holding unpublished prose.
- **`request: ["blog.draft", "blog.save", "blog.list"]`** — every save crosses Ring-0/Studio's untamperable confirmation bar showing a real line-by-line before/after diff (highlighting Byte-0 `#!` and `:::pins` changes) with 350 ms anti-clickjacking arm delay.
- **`spawn.maxCaps: { read: "cas-only", net: false, request: [] }`** — live preview of the edited cell runs in a separate Ring-0 sibling iframe or isolated Worker, never in the Editor's own JS realm!

---

## 3. Saving the Ruse: Envelope Pill + Folded `:::pins` Drawer

Cold Audit #2A caught a fatal UX failure in v1: dumping raw `#!cas:7e8af39e...` and inline 64-char hex hashes straight into the writer's prose turns the essay into blockchain bureaucracy.

**Solution — Zero Compromise to Layer 0's Closed-Hash Requirement:**
1. On disk / on CES, the plain-text file stays 100% cryptographically closed:
   - Line 1: `#!cas:<hex64> ; bloggerish`
   - Body: pure human words (`! ~@market-bot/prices | csv-sum | sheet`)
   - Trailing footer: `:::pins` mapping each bare spell name (`csv-sum`, `sheet`) to its exact verified `@wizard/blog/...#<sha>` or `cas:<hex64>`.
2. Inside `paper-editor`:
   - Line 1 renders as a calm top **envelope pill** (`Paper · bloggerish`), not editable body noise (click to inspect/change or open Veil).
   - `:::pins` folds into a quiet bottom drawer (`2 pinned spells ▸`). Typing `! ` or `/` opens caret-anchored spell autocomplete; picking a wizard spell by name silently writes its verified hash into `:::pins`! A human writer **never** types or stares at a 64-char hex hash.

---

## 4. Honest Engineering of `paper-editor` (Killing Demo-Trap Myths)

Cold Audits #2A and #2B exposed real browser editor pitfalls. We explicitly respect browser physics rather than pretending a 10-line `<div contenteditable>` replaces CodeMirror:

1. **Transaction-Backed Plain-Text Core (Never Wholesale `ed.textContent = next`):**
   - Route BOTH human typing and programmatic insertions (`[[wikilink]]`, spell pins, dropped CAS images `![alt](cas:...)`) through one transaction log + immutable undo/redo stack, handling `beforeinput` (`historyUndo`/`historyRedo`) cleanly so `Cmd+Z` / `Ctrl+Z` is NEVER wiped.
   - Normalize multi-node/paste DOM mutations cleanly into canonical `\n`-delimited UTF-8 plain text (`cat >> file.txt` parity).
   - Respect `compositionstart` / `compositionend` and `e.isComposing` for Portuguese diacritics (`ã`, `ç`, `é`) and mobile Gboard swipe/IME — flushing autocomplete triggers cleanly after composition commits.
2. **Honest Scope Split Between Core Engine & Forkable Witchcraft:**
   - The subtle IME/selection/undo text-buffer core is a **tested, reusable immutable Ring-1 CAS library** (`cas:<textbuf_sha>`), while `paper-editor` layers the **small, truly 20-line-forkable witchcraft** on top (keystroke triggers, `/` palette, `[[` graph popup, Vim bindings, live heading stage critters, AI `@librarian` completions)! That way forking an editor is genuinely effortless without re-implementing CodeMirror!
3. **Scroll-Synced HiDPI Stage + Touch & ARIA:**
   - Measure real per-heading/paragraph DOM rects (never faked `ed.top + 8`), repaint on `scroll` + `ResizeObserver` via `rAF` at `effectiveDpr = Math.min(devicePixelRatio, 2)`.
   - Wire `pointerdown` (`preventDefault()`) on every autocomplete item for mobile touch, plus full ARIA `role="textbox"` / `role="listbox"` / `aria-activedescendant`.

---

## 5. The Unbrickable Four-Layer Self-Bootstrapping Safety Net

A user who forks `paper-editor` into `my-editor` and introduces a syntax error must **never** brick their own studio:

1. **Ring-0 Built-in Rescue Editor:** A ~20-line zero-userland `<textarea>` + Save/Revert fallback built directly into Ring 0, always reachable via `Veil → Safe Mode` or `Shift+Edit`.
2. **Atomic LKG Pointer (`{ active, previous, factory }`) + Boot/Error Tripwire:** If a custom editor fails to emit `ready` within **1,500 ms** or throws an uncaught `error`/`unhandledrejection`, Ring 0 drops a Rescue Bar over the frame showing the exact error line plus two 1-click buttons: **`[Fix my-editor in Factory Editor]`** and **`[Revert to Previous Editor]`**.
3. **Split Live Workbench + 15-Second "Keep This Editor?" Rollback Gate:** Forking an editor opens a split view (trusted factory editor on the left editing `my-editor`, live scratch preview on the right). Promoting `my-editor` to default runs a live boot-and-type trial with an automatic 15-second rollback unless confirmed (classic OS display-settings safety!).
4. **Ring-0 Rolling Draft Journal:** Every `sys.request("blog.draft", ...)` snapshot persists in Ring-0 storage keyed by `(cell_ref, timestamp)` — a mid-sentence editor crash loses zero keystrokes.
