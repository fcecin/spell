# Cold Audit #2A — HCI / MIT Media Lab / Tactile Authoring Critique

*Raw unedited findings from cold isolated subagent (`MIT Media Lab HCI Critic`) on `03-KEYBOARD-WITCHCRAFT-AND-EDITOR.md`, `04-RING2-BLOGGERISH-SHELL.md`, `exp02`, and `exp03`.*

---

### 1. The Ruse Is Dead: Raw Hash Horror & Broken Markdown

**Failure Modes:**
- **Blockchain bureaucracy in prose:** `exp02:55` dumps raw `sys.stdin` straight into `#ed`. Look at `exp03:357–375`: a writer trying to write a grocery note opens their essay to `#!cas:7e8af39eb1a9... ; bloggerish` on line 1, followed mid-essay by `! ~@market-bot/blog/prices-today | @wizard/blog/csv-sum#95faf37f0714 | cas:b4664ba096fd...`. On a phone, an unbreakable 64-char hex string wraps into 3 lines of visual noise, triggers mobile spellcheck/autocorrect chaos, ruins quoting/copy-pasting, and completely shatters `03` §2’s promise of *"serene warm paper, zero visible code."*
- **Broken Markdown image syntax:** `exp03:322` parses `if (tr.startsWith('!'))` as a pipeline! Every standard Markdown image at column 0 (`![alt](url)`)—or any paragraph starting with `!`—crashes `bloggerish` by feeding `[alt](url)` into `runPipeline`.

**Fix — Document-Local Pin Footer + Envelope Header (Zero Compromise to Layer 0):**
1. **Separate words from pins inside the same plain-text file (Markdown reference-link / `go.sum` pattern):** Layer 0 stays 100% blind (`#!cas:<64hex> ; bloggerish` stays at Byte 0). Inside the essay body, the writer ONLY writes human words:
   ```markdown
   ! ~@market-bot/prices | csv-sum | table
   ```
   `bloggerish` resolves bare words against a trailing **in-document pin block** at the bottom of the UTF-8 file (e.g., `:::pins` with `csv-sum = @wizard/blog/csv-sum#95faf37f0714`, `table = cas:b4664b...`). Single-file `cat` parity and offline cryptographic closure stay intact.
2. **Present the envelope and pins like a real instrument in `paper-editor`:**
   - Render line 1 (`#!...`) as a calm top **envelope pill** (`Paper · bloggerish`), not editable body noise; clicking it reveals/edits the hash or opens Veil.
   - Fold the trailing `:::pins` block into a subtle bottom drawer (`3 pinned spells ▸`). Typing `! ` or `/` autocomplete picks a wizard spell by name from the user’s spellbook and **silently writes/updates its hash in `:::pins`**. Unknown words get a gentle amber underline with one-tap *"Pin `@wizard/csv-sum`?"*—a writer never pastes a 64-char hex hash, yet hovering/tapping any spell word reveals author + short fingerprint.
3. **Fix the shell sigil:** Require `! ` (bang + space) or `![` exemption so Markdown images never collide with invocations.

---

### 2. Real Browser Editor Nightmares (`exp02` Is a Demo Trap)

**Failure Modes:**
- **Native Undo/Redo destroyed:** `exp02:125` runs `ed.textContent = next` in `insertWikilink`. Mutating `.textContent` wipes the browser’s entire native Undo/Redo stack. Write three paragraphs, accept one `[[friday-lunch]]`, press `Cmd+Z`—your history is gone. This directly violates `03` §3.2’s claimed *"immutable undo/redo stack,"* which `exp02` never builds.
- **Broken caret math on multiline text:** `exp02:129–130` assumes `ed.firstChild` is a single `Text` node (`range.setStart(ed.firstChild, ...)`). Real `contenteditable="plaintext-only"` splits text across multiple nodes and `<br>` elements on `Enter`/paste; `ed.firstChild.length` stops at line 1 and slams the caret onto the wrong line.
- **Cross-browser & mobile Portuguese IME breakage:** Older Firefox/Android WebViews ignore `plaintext-only` and fall back to rich `contenteditable="true"`, where pasted `<div>a</div><div>b</div>` collapses via `ed.textContent` into `"ab"` (silent newline loss). Worse, Android Gboard fires `compositionstart`/`compositionend` on **every swiped or accented Portuguese word** (`ação`, `café`). `exp02:141` (`if (!composing) onTextChange()`) blinds autocomplete/drafting mid-word, and replacing `ed.textContent` during mobile composition desyncs the IME span into duplicated garbage (`[[fri[[friday-lunch]]`).
- **Scroll drift, fake rects, blurry canvas, unusable on touch:** `#stage` is `position: fixed` (`exp02:27`), yet `drawCritter()` only runs on `onTextChange`—no `scroll` listener! Scroll a 2-page essay and critters float over the wrong paragraphs. `exp02:158` fakes heading coordinates as `ed.top + 8` instead of measuring the actual heading line. `exp02:43` ignores `devicePixelRatio` (blurry on Retina/phones). `exp02:108–112` gives popup `.item` `cursor: pointer` with **zero click/touch handler**—mobile users cannot tap completions—and zero ARIA (`role="textbox"`, `role="listbox"`, `aria-activedescendant`) or iframe focus-escape.

**Fix:**
1. **Own a single transaction-backed plain-text engine:** Maintain an explicit immutable undo/redo stack (or line-per-`<div>` plain-text editor where every line is strictly one `\n`-delimited string, normalized on `beforeinput`/paste). Route BOTH typing and programmatic insertions (`insertWikilink`, spell pins, image drops) through one transaction log, intercepting `beforeinput` `historyUndo`/`historyRedo` and flushing triggers only after `compositionend`. Never call `ed.textContent = ...` wholesale.
2. **Real geometry + HiDPI + touch/a11y:** Scale `#stage` by `devicePixelRatio`, measure real heading/paragraph rects via per-line DOM blocks (or `Range.getClientRects()` handling wrap boundaries), and repaint on `scroll` + `ResizeObserver` via `rAF`. Wire `pointerdown` (with `preventDefault()` so focus isn’t stolen) on every popup item, add full ARIA listbox semantics, and intercept image `drop`/`paste` to store blobs in Ring-0 CAS and insert `![alt](cas:...)` undoably.

---

### 3. Interactive Visual Pipes vs. Static Text Pipes (+ Same-Realm XSS)

**Failure Modes:**
- **Same-realm XSS bomb:** `exp03:256–257` concatenates unescaped CSV (`x.item`) straight into `<table><tr><td>...`. If `bloggerish` inserts `tableView`’s `stdout` HTML string into its own DOM via `innerHTML`, hostile data from `@market-bot` achieves XSS inside `bloggerish`, hijacking `bloggerish`’s `sys.read`/`sys.spawn` capabilities and forging UI.
- **Category error (dead strings vs. living organs):** `exp03:290–298` `await`s `proc.exited` for every stage. A live spreadsheet (`sheet` with editable cells, formulas, click events, live room updates) or a `!stage` critter **cannot call `sys.exit(0, html)`**—exiting kills its event loop and state! Nor does `04` answer where a reader’s/writer’s edits inside a mounted `sheet` go.

**Fix — Unix Filters (`worker`) vs. Mounted Visual Organs (`frame`) + Bi-Directional Ports:**
1. **Two distinct stage tiers:**
   - **Stages `0..N-2` (filters):** One-shot `Uint8Array -> Uint8Array` Workers (zero DOM, 40 ms watchdog).
   - **Terminal interactive stage (`N-1`, plus `!stage`/`!world`/`!veil`):** `bloggerish` NEVER injects child HTML into its own DOM. It calls `sys.mount(ref, { slot, posture, stdin: upstreamBytes })`, and **Ring-0** mounts the organ in its **own sandboxed opaque-origin `<iframe>`** (`connect-src 'none'`), connected to `bloggerish` via a `MessagePort` (for auto-height resize, `blocks` geometry, and live data). If a terminal stage exits immediately with static bytes instead of mounting, `bloggerish` renders it safely as inert text/data (`textContent`), never raw `innerHTML`.
2. **Reactive upstream + bi-directional downstream (Bret Victor binding):**
   - When `~@market-bot/prices` updates, `bloggerish` re-runs the pure Worker stages (`csv-sum`) and pushes fresh bytes over the mounted `sheet` organ’s `MessagePort` **without destroying scroll/focus/selection**.
   - When the human edits a cell inside `sheet`, the organ emits a structured delta (`sys.emit("data", nextBytes)`) back over its port. In `edit` mode, `paper-editor` patches the upstream ` ```=prices ` block via its undoable transaction log; in `view` mode, it holds a local counteroffer fork ready to share/save.

---

### 4. The "Self-Bootstrapping Cliff" (Bricking Your Own Editor)

**Failure Modes:**
- In `03` §2, a writer forks `paper-editor` → introduces a syntax error or runtime crash in `my-editor` → binds `$PATH["editor"]`. Next click on **Edit**—even on `my-editor` itself to fix the typo—boots into a white screen/crash loop. Worse, a subtle bug lets them write for 20 minutes and crashes on `Save`, losing prose.

**Fix — Unbrickable Four-Layer Safety Net (Smalltalk Emergency Evaluator + Display-Settings Auto-Rollback):**
1. **Ring-0 Immutable Rescue Editor:** Always ship a ~20-line zero-userland `<textarea>` + Save/Revert fallback inside Ring-0 chrome, reachable via `Veil → Safe Mode` or `Shift+Edit`.
2. **Atomic LKG Pointer (`{ active, previous, factory }`) + Boot/Error Tripwire:** If a custom editor fails to send `ready` (`exp02:255`) within 1,500 ms or hits an uncaught `error`/`unhandledrejection`, Ring-0 immediately drops a Rescue Bar over the iframe showing the exact error line plus two one-click escapes: **`[Fix my-editor in Factory Editor]`** (jumps straight to the broken line) and **`[Revert to Previous Editor]`**.
3. **Split Live Workbench + "Keep This Editor?" Gate:** Forking an editor never overwrites `$PATH["editor"]` directly. It opens a split view: your working/factory editor on the left editing `my-editor`, and a live scratch preview of `my-editor` on the right. Promoting `my-editor` to default runs a boot-and-type trial with an automatic 15-second rollback unless confirmed.
4. **Ring-0 Rolling Draft Journal:** Persist `sys.draft()` snapshots in Ring-0 IndexedDB keyed by `(cell_ref, timestamp)` so a mid-sentence editor crash never loses a single keystroke.
