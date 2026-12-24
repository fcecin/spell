# Cold Audit #2B — Hostile Skeptic ("Venom") Architecture & Narrative Audit

*Raw unedited findings from cold isolated subagent (`Hostile Skeptic Venom`) on `02-KERNEL-ABI-SPEC.md` (v2), `03-KEYBOARD-WITCHCRAFT-AND-EDITOR.md`, and `04-RING2-BLOGGERISH-SHELL.md`.*

---

### LETHAL ARCHITECTURAL TRUTHS

1. **The `slot?: HTMLElement` Composition Boundary Is Physically Impossible**
   - `02` §3 defines `sys.spawn(..., { tier: "dom", slot?: HTMLElement })` as Ring 0 spawning a *"true isolated sibling iframe"* inline between `bloggerish`'s paragraphs (`04` §2).
   - `bloggerish` runs inside a `sandbox="allow-scripts"` (opaque `null`-origin) `srcdoc` iframe. **You cannot send an `HTMLElement` over `MessagePort`** (`DataCloneError`), and Ring 0 **cannot insert a sibling iframe into `bloggerish`'s cross-origin DOM**.
   - The workarounds are both fatal: if `bloggerish` nests `srcdoc` iframes itself, Ring 0 loses direct `SIGKILL`/Veil/CSP custody; if Ring 0 floats sibling iframes over `bloggerish` synced via async `getBoundingClientRect()` IPC, touch-scrolling on mobile turns into nauseating 1–2 frame desync jank.
   - The exact same boundary kills `!veil` (*"CSS typography shift"* in `04` §2 — CSS cannot cross an iframe boundary) and `!stage` (async `MessagePort` rect updates lag compositor-thread scrolling).

2. **Iframe-per-Widget UX Graveyard + Self-Inflicted 4-Frame Quota Wall**
   - Even if inline `srcdoc` mounting worked, an iframe per `!` widget buys every classic Web-OS death: **auto-sizing height hell** (no ResizeObserver/height-negotiation protocol exists in the spec → 150 px clipping, CLS thrash, infinite responsive resize loops, nested double scrollbars), **broken `Ctrl+F`**, **broken cross-block select/copy-paste**, **broken Print/PDF/accessibility/focus-tabbing**, and **CSS/font discontinuity** (every blank `srcdoc` loses typography and dark mode unless you invent a theme-injection ABI).
   - Worse: `02` §3 hard-caps child quotas at **`max 4 workers / 4 frames per process`**. An essay with 5 inline `!` widgets—or 3 widgets + `!veil` + `!stage`—**literally bricks itself against its own kernel limit**.

3. **Brutal Mid-Range Android Cold-Start Waterfall & RAM Tax**
   - Trace ONE post with ONE piped table (`! ~prices | csv-sum#9a1b2c | cas:44ee...`):
     - **5–7 serial RTTs** before first table paint: HTML → `shell.js` → `bloggerish` CAS → boot & parse Markdown → `~prices` + `csv-sum` → `01_engine.js` (51 KB gz, ~180 KB raw) → `table` CAS. Ring 0's upfront `#!` chain resolver **cannot pre-fetch** inner `!` refs hidden inside `bloggerish` prose. At 100 ms 4G RTT, that's **600–1,200+ ms network stall** before JIT/layout.
     - **4 separate V8 realms + 3 DOM/layout trees** (Ring 0 + `bloggerish` iframe + `shimu` Worker + `table` iframe) = **~30–60 MB RAM** for one table; a 4-widget essay with WebGL `!veil` + Canvas `!stage` hits **80–150+ MB**, inviting Android LMK tab kills.
     - Booting a fresh `blob:` Worker + 51 KB gz interpreter just to sum a CSV is absurd—and `04` §3 calls the watchdog a **"40 ms watchdog kill"**. On a Snapdragon 6xx/7xx phone, cold Worker spawn + parsing 51 KB gz JS routinely exceeds 40 ms and will **SIGKILL itself before running line 1** (and `02` never separates kill latency from CPU timeout budget).

4. **`bloggerish` Collides Directly With Standard Markdown & Leaks EBNF Syntax**
   - `04` §2 claims Form 1 supports ordinary Markdown **images** AND Form 2 claims **`!` at column 0** with unspaced postures (`!live`, `!veil`, `!stage`, `!world`). Standard Markdown images at column 0 are `![alt](image.png)`—a direct prefix collision at byte 0 of the line.
   - `02` §2 writes `#!cas:<hex64> ; shimu`, yet its own EBNF (`shebang := "#!" ref [ WS args ] LF`) defines **no comment token**, leaking `[";", "shimu"]` straight into `sys.argv` of every interpreter.

5. **3-AM Microkernel Cathedral**
   - Six hops (Caddy/`cesweb` → Ring 0 → `/r0/guest.js` → `bloggerish` iframe → Worker `shimu` → widget iframe) trading binary `Uint8Array`s across transferred `MessagePort`s in anonymous `about:srcdoc` / `blob:` `null`-origin frames. One UTF-8 BOM silently disables the Byte-Zero Gate; one `gzip -9n` OS-byte mismatch silently fails SHA-256; DevTools shows nameless frames with zero unified stack traces. Nobody will debug a broken iOS Safari widget at 3 AM.

---

### NARRATIVE SELF-OWNS

1. **Doc 03 Contradicts Doc 02's Evicted ABI:** `03` still builds on primitives `02` §0 explicitly deleted (`sys.mode`, `$PATH["editor"]`, `sys.ask.save`, `sys.draft`, `sys.onKey`, `sys.room.send`) and specifies a different `img-src` CSP (`data: blob:` vs `https://<host>/h/<owner>/ data: blob:`). The three specs are not describing one coherent system.
2. **"WhatsApp Offline Executable HTML" Violates Ring-0 CSP:** `03` §2 promises bundling `[Layer 0 + cell + CAS + editor]` into a standalone offline `.html` file sent over WhatsApp. Yet `02` §1 forbids `'unsafe-inline'` and pins `script-src` to `https://<host>/r0/shell.js` + `r0/guest.js`—**dead on arrival offline / `file://`**. (Also, browsers ignore `sandbox` in `<meta>` CSP, and WhatsApp/Android `content://` + iOS QuickLook cripple local HTML JS/Workers.)
3. **The "10-Line Forkable `paper-editor`" Illusion:** `03` §3.2–3.3 promises `contenteditable="plaintext-only"` plain-text byte parity **and** live heading/paragraph DOM `getBoundingClientRect()` shelves **and** flawless CJK/Portuguese IME + custom immutable undo/redo. Mapping plain-text `(selStart, selEnd)` + mobile Gboard/IME composition across live structured blocks is why CodeMirror 6 and ProseMirror are ~100 KLOC warzones—not a cute forkable cell.
4. **The Platform 9¾ Ruse Breaks the Moment You Use `bloggerish`:** Any essay authored in `bloggerish` puts `#!cas:<bloggerish_sha>` at Byte `0x00`, immediately forfeiting the zero-JS static path even if the post is 99% prose with one tiny calculator.
5. **Broken Crypto-Royalty Math (`02` §4):** Reinvesting 20% of a ≤15% royalty (≤3%) into CAS storage rent does *not* make canonical hashes "economically cheaper" than stripping attribution (saving 15% of tips)—unless storage rent exceeds 15% of all tips, in which case hosting CAS blobs is uneconomical for everyone.

---

### INCUMBENT DOGMA TO IGNORE (True Moats — Defend These)

1. **Byte-Zero `#!` Gate (Zero-JS Static Default):** Shipping zero JS (`default-src 'none'`) for static prose is a real weapon against 4 MB SPA blogs (Notion/Substack/Observable). Defend it—and preserve it by keeping prose outside the guest iframe (hydrate isolated islands or render prose natively in a static/trusted outer plane instead of trapping the entire essay inside a sandboxed iframe!).
2. **Cryptographically Closed Code + Inert Mutable Data Pipes (`~ref | sha-pinned`):** Reading leading `~ref` mutable feeds as passive `Uint8Array` `stdin` while requiring SHA-256 pins on every executable stage is legitimately great security design—immune to link-rot and `#!js` feed injection. Ignore complaints that hashes are "ugly"; write-time expansion + Veil Petnames is the right UX answer.
3. **Editing IS `execve` Under Air-Gapped Caps:** Running untrusted third-party domain editors inside `connect-src 'none'` with an untamperable Ring-0 save-diff is genuine Smalltalk/Emacs sovereignty without SaaS lock-in. Defend plain-text canonical bytes against proprietary JSON trees.
4. **Small Domain-Agnostic Kernel ABI & HTTP-Only CAS Boot:** Evicting blog verbs from Ring 0 and killing WebSockets on cold boot were sharp architectural cuts. Keep the 7-syscall discipline—just fix the browser DOM/layout physics and cold-start waterfall underneath it.
