# Landmark 01 — First Fire (The Four-Exhibit Live Showcase)

*Recorded: 2026-12-23 · Status: Eternalized working milestone · Runnable offline on localhost with Node 22+ and any modern browser*

> **Why this landmark exists:** This four-exhibit browser showcase is the exact moment the idea stopped being theory and caught fire. Every exhibit runs the real hardened v5.1 Three-Plane `ces-kernel/2` supervisor (`lab/r0_ref/shell.js`, `15.9 KiB gz`) and real reflective Shimu Lisp engine (`lab/scratch_01_engine_v2.js`) — zero mocks, real browser CSP chalk circles. Anyone — human or AI — can pull a thread from any of these four exhibits and grow an entire world out of it.

---

## Run the Exact Showcase (For Humans & Cold AIs)

### Option A — Via Shimu Extension
```sh
shimu -x ext add https://github.com/fcecin/spell.git spell
shimu -x ext run spell showcase
```

### Option B — Direct Clone (Only Node 20/22+ Required)
```sh
git clone https://github.com/fcecin/spell.git
cd spell
node lab/live_showcase.mjs
```

Then open **`http://127.0.0.1:41975/`** in any browser (set `SHOWCASE_PORT=NNNN` to change the port).
Starting the server also generates a standalone **`~99 KiB` `file://` HTML file** at `lab/friday_lunch_offline_v3.html` that you can double-click completely offline with the server stopped.

---

## The Four Exhibits — What Each One Proves & Which Thread to Pull

### Exhibit 1 — Linux `#!` Shebangs Inside a Web Page (`/@alice/blog/linux-hierarchy`)
- **What you see:** One normal serif page containing four independent living islands plus an unkillable **Ring-0 Control Bar** pinned at top-right (**Pause / Resume**, **Lift the Veil**, **Kill**).
- **What is actually happening underneath:**
  1. **4-Hop Reflective Lunch DSL:** The actual leaf post is **3 plain human lines** (`pizza 4500`, `juice 1200`, `salad 900` — zero HTML, zero JS, zero Lisp). Byte 0 says `#!cas:<lunch-dsl>` → `#!cas:<shimu-dsl-kit>` (which uses reflection `(fields LunchRow)` to auto-build the HTML table!) → `#!cas:<01_engine_v2>` → `#!js`. Clicking **`+1 Guest`** re-evaluates cleanly inside a locked Web Worker.
  2. **3-Stage Unix Pipe (`~@market-bot CSV | csv-sum | market-card`):** Stage 0 is a mutable CSV updated by an AI bot that *attempts* a prompt-injection attack (`#!js alert(...)` on line 1). Because mutable streams are strictly inert bytes, the attack is neutralized while the immutable stages compute live.
  3. **3-Hop Real Brainfuck Post:** A Brainfuck source post (`++++++++[>+++++++++<-]>...`) interpreted by a Brainfuck interpreter written in Shimu Lisp inside the exact same kernel (`BF stdout: Hi CES`). Proves the browser is not hardcoded to one language.
  4. **Hostile Infinite Brainfuck (`+[]`):** Killed cleanly by dual-fuel (`E_FUEL_STEPS` at 500,000 steps) while Islands 1–3 keep running untouched.
- **Threads to pull:** Build new 20-line tongues (`chess`, `sheet`, `poll`, `music`, `screenplay`), chain user-written Lisp macros across `/c/` hashes, or connect Stage 0 to live Lichen `/k/` heads and rooms.
- **Source files:** [`lab/r0_ref/shell.js`](../../lab/r0_ref/shell.js), [`lab/scratch_01_engine_v2.js`](../../lab/scratch_01_engine_v2.js), [`lab/exp15_multihop_and_brainfuck.mjs`](../../lab/exp15_multihop_and_brainfuck.mjs).

### Exhibit 2 — Something Comes Out of the Box (`/veil`)
- **What you see:** Calm readable serif prose with a progressive WebGL shader behind it and a little creature walking right across the real `<h2>` headings and `<blockquote>` borders — while you can still highlight text straight through it (`z-index: 3; pointer-events: none`).
- **What is actually happening underneath:**
  - Drag the **CES `uHot` Heat slider** or hit **Simulate Fuel Burn (0.95)**: the creature warms up, speeds up, throws sparks, and hops shelves reacting to live thermodynamic telemetry passed across the sandbox boundary.
  - Turn off 3D (or click **Force 3D-Off Fallback**): `canvas.hidden = !gl` hides WebGL cleanly with **0 errors**, while the 2D foreground creature keeps walking across your headings.
  - Runs inside an opaque-origin `sandbox="allow-scripts"` `srcdoc` with `connect-src 'none'` and all 7 WebRTC constructors frozen fail-closed.
- **Threads to pull:** Drive `uHot` and TTL decay from real CES PoW burns, let readers wake hibernating essays when they tip or keep-alive, or turn headings/paragraphs into physical game terrain.
- **Source files:** [`lab/exp18_progressive_webgl_and_overlay.mjs`](../../lab/exp18_progressive_webgl_and_overlay.mjs).

### Exhibit 3 — Running a Stranger's Text Editor Without Getting Robbed (`/studio`)
- **What you see:** A self-bootstrapping text editor where typing **`[[`** pops a live wiki-link menu at your cursor `(x, y)` and typing **`/`** on a new line summons a live spell and folds its SHA-256 True Name into the pin drawer.
- **What is actually happening underneath:**
  - **The editor itself is untrusted userland code**, running inside a total **air-gap** (`connect-src 'none'`). On boot it deliberately tries to `fetch()` home and gets blocked (`fetch() blocked (TypeError) · broker exfil hits=0`).
  - **The editor cannot save.** Clicking **Save** hands the proposed raw text to the trusted Ring-0 host outside the sandbox, which runs a shared CommonMark §4.5 diff and requires a 350ms-armed human confirmation.
  - The three red **Simulate Evil Editor** buttons test what happens if a compromised third-party editor tries to secretly strip `#!`, spoof a pin behind backticks, or inject raw `cas:` calls on Save — Ring-0 catches all three red-handed.
  - **Open Rescue `<textarea>`** proves you can never brick your own workspace even if a custom editor crashes or freezes.
- **Threads to pull:** Build domain-specific editors (screenplay, music grid, spreadsheet, Vim, outliner) as swappable `/c/` spells with zero trust risk.
- **Source files:** [`lab/exp13_paper_editor_and_publish.mjs`](../../lab/exp13_paper_editor_and_publish.mjs).

### Exhibit 4 — A Self-Editing Lisp Machine Inside One ~99 KiB `.html` File (`/offline`)
- **What you see:** A clean lunch-split table with **`+1 Guest`** and **`Edit Offline & Re-Export .html`**.
- **What is actually happening underneath:**
  - It is **one single ~99 KiB self-contained `.html` file** (`lab/friday_lunch_offline_v3.html`) — zero server, zero internet, zero Shimu installed.
  - Gzipped inside that single file is the **entire hardened Shimu Lisp interpreter + reflective struct engine**, plus the Lunch spell, plus your data.
  - On `file://` open, it verifies SHA-256 hashes of its own code, boots Shimu inside a 3-plane sandboxed Web Worker (prototype-locked, `connect-src 'none'`), runs `(fields LunchItem)` reflection, and renders live.
  - Click **`Edit Offline`**, add a line like `tacos 1500`, and save → it recomputes live **and downloads a brand-new ~99 KiB standalone `.html` file** containing your changes (stripping any browser-extension DOM junk and preserving exact CSP hashes), still runnable offline decades from now.
- **Threads to pull:** Turn any `spell` (note, calculator, tracker, interactive essay, Lichen archive snapshot) into a permanent zero-server `.html` heirloom you can email, AirDrop, or archive forever.
- **Source files:** [`lab/exp17_unified_offline_v3_roundtrip.mjs`](../../lab/exp17_unified_offline_v3_roundtrip.mjs).

---

## Automated Verification Command (For Cold AIs)

After starting `node lab/live_showcase.mjs`, verify all 4 exhibits cleanly (or run the standalone LuaJIT + Node checks directly without Playwright):

```sh
# 1. Verify syntax of all prototypes
for f in lab/*.mjs lab/r0_ref/*.js lab/scratch_01_engine_v2.js; do node --check "$f"; done

# 2. Verify AI Residents + CLI inspection verbs + gzip-bomb rejection (Node only)
node lab/exp14_ai_resident_and_cli_inspect.mjs

# 3. Verify O(N) LuaJIT HTML allowlist & manifest emitter (LuaJIT)
luajit lab/exp20_server_lua_sandbox_test.lua
```
