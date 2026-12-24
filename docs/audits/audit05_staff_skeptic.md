# Cold Audit #5C — Final Pre-Implementation Convergence Gate

*Auditor: Cold Staff Systems Engineer & Architecture Coherence Reviewer (`af83180c-0828-4983-9d14-996c2f416336`)*
*Quarantine respected: zero files read inside `docs/architecture/audits/`. Findings grounded strictly in `02`, `07`–`13`, `r0_ref/`, `exp11`–`exp14`, `server_v2_snippet.lua`, `src/tools/sync_audit.js`, `src/web/01_engine.js`, and `../ces/cesweb/src/file_cache.js`.*

---

## 1. Overall Verdict: **8.0 / 10 — CONDITIONAL GO**

The **core Three-Stratum architecture earns its keep and is ready to ship**: Three-Plane browser isolation (`685 LOC` ref / `10.5 KiB gz`), raw-bytes SHA-256 identity, quarantine-safe 2-line `cesweb` CORS patch (verified at `file_cache.js:540` with `entry.path` + `pricePerKb === 0` gating + `file_cache.test.mjs:558-590`), publish-time compilation keeping `server.lua` syntax-blind, native `<textarea>` + mirror-div `paper-editor`, out-of-browser Broker LKG recovery, and single-bundle `01_engine.js` (`+437 LOC / +4.4 KiB gz`, verified).

**Greenlight Slice 0 and Slice 1 now.** Do **not** cut Slice 2–4 production code until the 2 CRITICAL and 5 HIGH contract/edge-case gaps below are closed in spec & harness — all are small, concrete fixes (zero new layers or speculative bloat).

---

## 2. Concrete Findings (Severity-Ordered, Minimal Fixes)

### CRITICAL (Unclosed Loops / Contract Breaks That Fail Day 1)

1. **`~mutable-data` reads are physically blocked by `ces-kernel/2`'s own CSP (`07` §2.3, `02` §1, `server_v2_snippet.lua:77-88`).**
   - Outer Ring 0's `connect-src` allows **only** `/p/cas/` and optional `wss://.../live/<slug>`. Plane 2 (`worker_host.js`) and Plane 3 (`guest.js`) both enforce `connect-src 'none'`. **No plane can call `sys.read("~@market-bot/blog/prices-today")`.**
   - *Minimal fix:* Pick one explicit path before Slice 3 (recommend **(a)**):
     - **(a)** Server-side inline snapshot injection: `server.lua` resolves referenced `~ref`s at page GET time via existing `ces.file_read` and embeds inert bytes/base64 into `#ces-manifest` (preserves strict `connect-src` and zero new gateway CORS surface).
     - **(b)** Narrow CORS-enabled read-only mutable-data endpoint on `cesweb` (changes cross-tenant privacy/threat model).

2. **Three-way slot schema mismatch across `exp13` ↔ `server_v2_snippet.lua` ↔ `r0_ref/shell.js` (zero multi-stage pipe actually runs in browsers yet).**
   - `exp13:86-94` emits `{ id, posture: "island"|"live"|"frame"|"world", stages: [{ kind: "mutable_data"|"cas"|"literal", ... }] }`.
   - `server_v2_snippet.lua:41-48` rejects anything without `{ id, kind: "island"|"frame"|"world", cas: hex64 }` (no `posture`, no `"live"`, no `stages[]` — **fails `exp13` output with `err:bad_slot_kind`**) and silently drops `init_state` despite documenting it at line 8.
   - `r0_ref/shell.js:330-421` handles only single-CAS `"island"|"frame"` (no `"world"`, no `"live"`, no `stages[]`), and `worker_host.js:40-48` injects `*state-json*`/`*event*` globals instead of the `07` §2.2 Process Frame (`stdin`, `argv`, `tail`, `env`).
   - *Minimal fix:* Lock **one** canonical slot JSON schema before Slice 2: `{ id, kind: "island"|"live"|"frame"|"world", stages: [...], init_state?, stdin_ref? }`. Cache stage `0..N-2` `stdout: Uint8Array` as `stdin` to the terminal Elm/TEA stage `N-1` (so button clicks don't re-run upstream filters).

---

### HIGH (Security, Data-Loss, & Parser Correctness)

3. **`exp13` Save Diff Bar hides deletions, `#!` removal, pin swaps, and duplicates (`exp13:395-396`).**
   - `const oldSet = new Set(origRaw.split('\n')); const added = msg.raw.split('\n').filter((l) => l && !oldSet.has(l));`
   - A hostile custom editor can **silently delete `[lunch-card]: cas:...`, delete the `#!` shebang, or reorder a line to byte 0** and the "untamperable" Diff Bar displays zero changes.
   - *Minimal fix:* Always show (1) explicit Byte-0 `#!` `before -> after`, (2) explicit `[name]: cas:...` pin diff (`+`/`-`/`~`), and (3) a real line-level diff showing both deletions and additions. Also check `res.ok` on `POST /broker/save` (`exp13:409`).

4. **`exp13` Publish-Time Compiler is not fence-aware and silently drops/corrupts Markdown & errors (`exp13:42-116`).**
   - Pass 1 (`exp13:59`) strips `[foo]: cas:...` **even inside ```` ```md ```` tutorial fences** and accepts 4+ leading spaces (which in CommonMark are indented code blocks, not link reference defs per §4.7).
   - Pass 2 (`exp13:75`) compiles `! foo` **even inside fenced code blocks** into executable `ces-slot`s and `deps_closure[]` entries! It also only handles `# `, standalone `![alt](url)` (breaks on titles `![a](u "t")`), and `<p>`.
   - Pass 3 (`exp13:90,106`) silently turns typo'd pin names into `{ kind: 'literal' }`, silently truncates `deps_closure` at `MAX_DEPS = 32` (contradicting `07` §3.4 "never silent truncation"), enforces no `MAX_SLOTS = 16` (vs `server_v2_snippet.lua:14`), and only walks `#!` on line 1 (misses nested `spawn`/sub-pins — fine if documented as "`#!`-chain closure").
   - *Minimal fix:* In Slice 3, extend the **existing** blog Markdown scanner (track ```` ``` ````/`~~~` fence state and `<= 3` leading spaces), fail publish on unknown pin names, `deps_closure > 32`, or `slots > 16`, and reject `![alt](url "title")` misparsing.

5. **`exp13` Broker LKG Watchdog fails on two tabs, post-ready hangs, and has an unclosed `draft_update` loop (`exp13:144,244,292,362-406`).**
   - **Two tabs / slow load:** Global `bootState = 'booting_custom'` (`exp13:362`) causes Tab B (or a normal reload during a 500 ms load) to falsely trip and flip `activeEditor = 'factory'` across all tabs — or Tab B's `ack_ready` clears Tab A's freeze flag.
   - **Post-ready hang (permanent brick loop):** `POST /broker/ack_ready` (`exp13:292`) flips `bootState = 'idle'`. A custom editor that acks `editor_ready` and then hangs 2 s later (or on keystroke / `Save`) re-boots the exact same broken editor forever.
   - **Unclosed `draft_update` & Save races:** `PAPER_EDITOR_JS` posts `draft_update` on `input`/`Enter` (`exp13:244,268`), **but Studio Host never listens for it** (`exp13:389-406`), and Undo/Redo (`exp13:273-286`) never emits `draft_update`. `POST /broker/save` has no `base_sha256` optimistic-concurrency check (multi-tab silent clobber), and `POST /broker/ack_ready` has no `boot_id`/session nonce.
   - *Minimal fix:* Key boot tracking by `(boot_id, editor_sha256, started_at)` + Broker nonce; clear unclean flag only on clean close (`pagehide`) or offer an always-documented `?editor=factory` Safe Mode flag; wire `draft_update` (debounced + Undo/Redo) to atomic broker disk writes; require `base_sha256` (`409` on mismatch) on `/broker/save`.

6. **`r0_ref/worker_host.js` omits dual fuel and caches engine by `.length` (`worker_host.js:14,42`).**
   - `cachedEngineHash === code.length` collides for any two interpreter builds of equal length.
   - `Shimu.createVM({ caps: {} })` passes **no `maxSteps` or `maxAllocBytes`** (contradicting `07` §3.3; `exp11` relied solely on the 150 ms wall kill, never testing `exp12` fuel inside the Worker!).
   - *Minimal fix:* Key engine cache in Worker by verified `engineSha` (and stop re-decoding + double-`postMessage`-cloning 225 KB `engineCode` on every click in `shell.js:354-355`!); pass `{ maxSteps: 500_000, maxAllocBytes: 16 * 1024 * 1024 }`.

7. **Missing `frame-ancestors 'none'` on living cells + unclarified `static_html` sanitization locus (`server_v2_snippet.lua:69,75-90,119`).**
   - Plain prose emits `frame-ancestors 'none'` (line 69), **living cells omit it** (clickjacking risk over interactive buttons).
   - `07` §3.2 claims `server.lua` serves "sanitized `static_html_snapshot`", yet `server_v2_snippet.lua:119` interpolates `post.static_html` raw. A hostile author's `static_html` can inject `<script defer src=".../s/r0/v2/shell.js">` (allowed by `script-src`!) to double-boot `shell.js` or shadow `#ces-manifest`/`#r0-bar`.
   - *Minimal fix:* Add `frame-ancestors 'none'` to living-cell CSP, add an idempotent `if (window.__CES_R0_BOOTED__) return;` guard at line 1 of `shell.js`, and state explicitly whether `static_html` is sanitized server-side (HTML tag allowlist) or trusted author-side within the outer CSP envelope.

---

### MEDIUM (Real Production Bugs / LOC & Paper-vs-Code Drift)

8. **Kernel lifecycle bugs in `r0_ref/shell.js` (`exp11`).**
   - **Lost clicks:** `dispatch()` (`shell.js:346-378`) has no per-island FIFO mutex; double-clicking `+1` sends both events with stale state and drops an increment.
   - **Boot deadlock:** `mountDomFrame` (`shell.js:392,419`) awaits `ch.port1.onmessage` with no timeout inside a serial `for` loop — a `!frame` hitting `location.replace()` before `report()` (per `10` §4 catch #1) hangs the entire page boot forever.
   - **3+-ring chain drop:** `shell.js:354` reads `chain.frames[chain.frames.length - 1]`, silently dropping middle frames (`lunch-dsl -> shimu-lib -> 01_engine.js`).
   - **Leak on `Kill` & unbounded cache:** `kill_all` (`worker_host.js:116`) drops pending jobs without settling `pendingWorkerJobs` in `shell.js`; `casCache` retains up to `32 × 4 MiB = 128 MiB` raw `Uint8Array`s forever.
   - *Minimal fix:* Per-island serialized queue, parallel `Promise.allSettled` slot boot with frame-init timeout, settle pending promises on `kill_all`, drop raw `bytes` once compiled into Worker when unused.

9. **LOC / byte budget optimism & minor spec drift (`07`, `08`, `10`, `11`).**
   - `685 LOC` ref core (`wc -l`: `514 + 130 + 38 = 682` lines) omits: multi-stage pipelines, `sys.read`/`sys.spawn`/`sys.request` + `idempotencyKey`, Tier-B Workers, lazy WS `/live/<slug>`, `!world`/`!live`, `img-src` blob proxy for editors, Studio IPC + Save Diff UI, and Veil petname lookup. Realistic prod `r0/` budget is **~1,400–1,800 LOC** *unless* Studio chrome stays in a separate `studio_host.js` (recommended — keeps Ring 0 lean!).
   - **`07` §5 unit mix:** `"50.9 KB -> 54.2 KB gz"` mixes decimal KB (`50,991 B = 49.8 KiB / 51.0 KB`) with binary KiB (`55,467 B = 54.2 KiB / 55.5 KB`), understating the real `+4,476 B` (`+4.4 KiB`) delta as `3.3 KB`.
   - **`server.lua` budget baseline:** `205,662 B + 4,804 B = 210,466 B (205.5 KiB)` (verified) is measured against **bare `main`**, NOT `main` + Quick Pack #1–#8 (`feat/kernel-rings` was `303,779 B`). Still likely `< 256 KiB`, just unmeasured.
   - **Slice 1 speculative work:** `08` Slice 1 asks to *"lazy-init Ed25519/WebAudio/WASI"*, which was never measured or implemented in `exp12` (`01_engine.js` already parses in `5.53 ms`). Drop it from Slice 1 unless profiling demands it.

10. **Mirror-div caret drift (`exp13:216`).** Copies `font`/`padding`/`border`/`cs.width`, omits `lineHeight`, `letterSpacing`, `overflowWrap`, and scrollbar offset (`ta.clientWidth`). Copy those 4 props in Slice 4 (~2 lines).

---

### LOW (Honest Scope Notes)

11. `exp13` `bootState` persistence is in-memory JS only; Slice 4 must `write` + `fsync` + `rename` before `res.end(studioHtml)`. `wikiList`/`spellPalette`/owner-image `blob:` proxying are hardcoded/untested in `exp13`.
12. `exp11` `r0_ref/guest.js:27-35` runs inline `<script>`s via `new Function(code)()`, skipping `<script type="module">` and breaking cross-script top-level `let`/`const` sharing.
13. `server_v2_snippet.lua:79` interpolates `slug` into CSP `connect-src` without verifying it's `[a-zA-Z0-9_-]+`; validate upstream or enforce regex.
14. `07` §1 says `1,200–1,600 LOC` while `08`/`10` say `1,000–1,350 LOC`; align once `studio_host.js` is explicitly split from `r0/`.

---

## 3. Three-Stratum Coherence & Slice 0–6 Assessment

- **Slice 0 (Clean Blog Baseline):** Standalone value **YES**. Pure, low-risk, zero coupling. Note: measure `server.lua` after Quick Pack #1–#8 before finalizing the `256 KiB` claim.
- **Slice 1 (`01_engine.js` minimal hooks + 2-line `cesweb` patch):** Small clean enabler (~60 LOC). **Drop lazy-init Ed25519/WebAudio/WASI** (unmeasured, not needed). Note cross-repo deploy ordering: `cesweb` patch must land before Slice 2 works online. (`(macroexpand)` is already in `TIER2_BUILTINS` in `sync_audit.js:119`; verify `to-sym` won't trip any JS test assumptions.)
- **Slice 2 (`ces-kernel/2` Three-Plane Supervisor):** Standalone value **moderate** (proves real substrate online). Lock the unified slot schema (Finding #2), fuel + `engineSha` caching (Finding #6), `frame-ancestors 'none'` + double-boot guard (Finding #7), and per-island queue + frame timeout (Finding #8) as Slice 2 acceptance criteria. Keep `studio_host.js` separate from `r0/`.
- **Slice 3 (`bloggerish` + Publish-Time Snapshot):** **First major user-visible milestone.** Gated on Finding #1 (`~mutable-data` read path) and Finding #4 (fence-aware Markdown compiler).
- **Slice 4 (`paper-editor` + Broker LKG):** Standalone value **YES**. Gated on Findings #3 and #5 (real diff bar, keyed boot tracking, post-ready crash handling, wired `draft_update`, `base_sha256` save guard).
- **Slice 5 (Reflective PL Milestone):** Standalone value **YES**; properly sequenced *after* real essays reveal friction.
- **Slice 6 (72 KB Offline `.html` + CLI Verbs + `release-refiner`):** Clean finish line. Anti-bloat stopping line is clear (`07` §7 *"True, Not Now"* list holds well — keep royalties, `!stage` opcode VM, wildcard subdomains, WASM32 macro compilation, and CRDTs shelved).

---

## 4. Assessment of the 4 Human Taste Decisions in `09`

All 4 forks in `09-EXPERIMENTS-AND-KNOWLEDGE-LOG.md` are **genuine, well-framed human/operational calls** (not disguised engineering bugs):

1. **2-line `cesweb` patch (`file_cache.js:540`):** **YES** — genuine cross-repo policy call. Clean, minimal, verified against `file_cache.test.mjs:558-590`.
2. **Inverted Velocity vs. Reflective PL First:** **YES** — pure sequencing/motivation taste call.
3. **`!stage` heading-crawler timing:** **YES** — emotional soul-check vs. Layer-0 minimalism.
4. **POSIX `sh` parity scope for Slice 5:** **YES — with one missing caveat to disclose to the author:** `src/tools/sync_audit.js:53-68` currently enforces **100% `C <-> sh` builtin & signature parity (508/508)**. Choosing C99 + JS first requires deliberately adding a `STAGE0_SH_DEFERRED` allowlist in `sync_audit.js` (breaking the current repo-wide parity invariant).

**Recommended 5th decision to add (from Critical Finding #1):** How should browsers obtain passive `~mutable-data` (`~@market-bot/blog/prices-today`) given `connect-src` blocks non-CAS HTTP fetches — **(a) server-side inline snapshot injection via `ces.file_read` at GET time** *(recommended: zero new CORS surface, keeps `connect-src` tight)* vs. **(b) narrow CORS-enabled read endpoint on `cesweb`**?
