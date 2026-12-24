# Cold Audit #6C — Independent Readiness Gate (Hostile-Skeptic Staff Systems Engineer)

*Auditor: Cold Staff Verifier 6C (`34efa77f-f0fc-4c15-9dcb-7ff3f2b967cb`)*
*Quarantine respected: `audits/` never accessed. Inspected only `07`, `08`, `09`, `10`, `12`, and `experiments/exp13_paper_editor_and_publish.mjs`.*

---

## 1. Overall Convergence & Go/No-Go Score

**`8.2 / 10` — CONDITIONAL GO** (GO for the 5 Taste Decisions & Slice 0 kickoff; targeted fixes required before Slices 2, 3, and 4 ship — **do NOT spin another architecture-lab round**).

The core architecture (three physical strata, raw-bytes SHA-256 identity, HTTP-header Three-Plane CSP with inlined `'sha256-...'` Plane-2/Plane-3 scripts, syntax-blind `server.lua` + publish-time static HTML snapshot, separate `studio_host.js`, `STAGE0_SH_DEFERRED` caveat in `sync_audit.js`, and Inverted-Velocity Slice 0–6 ordering) has **genuinely converged**. Zero fundamental design contradictions remain, and nothing blocks Slice 0.

---

## 2. Findings (Ordered by Severity, Tagged by Slice)

### CRITICAL — None

### HIGH (Real Engineering Blockers Before Slices 2 / 4)

1. **`exp13` Broker LKG falsely trips on EVERY healthy multi-tab open after 400 ms (Slice 4)**
   - **Where:** `exp13_paper_editor_and_publish.mjs:336,370-374,382-386` vs. claims in `08:49` and `12:35-41`.
   - **Bug:** `staleUncleanCustom` marks *any* session with `s.editor !== 'factory' && !s.cleanClosed && (now - s.startedAt) >= 400` as crashed and resets `brokerState.activeEditor = 'factory'`. A healthy Tab 1 open > 400 ms triggers a guaranteed false reversion when Tab 2 opens `/studio`.
   - **Minimal fix:** Add `POST /broker/heartbeat` (updating `s.lastHealthyAt` while `!editorHung && Date.now() - lastPongAt < 500`) + `POST /broker/report_hang` on hung close; evaluate staleness against `lastHealthyAt`, plus add a 2-tab healthy-open test and `custom_freeze_pre` test.

2. **Missing immutable-version / hash-sync deploy contract between `/s/r0/v2/shell.js` and `server.lua` CSP headers (Slice 2)**
   - **Where:** `07:103,114`, `08:32-36`, `10:18-19`.
   - **Risk:** Updating `/s/r0/v2/shell.js` in place without bumping its version URL breaks every blog whose `server.lua` carries prior `'<WH_SHA256>'`/`'<GUEST_SHA256>'` CSP hashes.
   - **Minimal fix:** Lock one explicit rule in `07` + `08` Slice 2: `/s/r0/v<N>/shell.js` (or `/s/r0/<sha8>/shell.js`) is **write-once immutable** — any change to Plane-2/Plane-3 bootstrap bytes MUST bump `v<N>` and keep prior versions live.

### MEDIUM (Fix Inside Their Respective Slices)

3. **`exp13` `editorCsp` still uses external URL `${hostBase}/r0/paper_editor.js` + `blob:` in Plane-3 `script-src` and omits `base-uri`/`form-action` (Slice 4)** — inline/hash-pin `PAPER_EDITOR_JS`, remove `blob:`, add `base-uri 'none'; form-action 'none'`.
4. **`compilePublishArtifact` 5 edge cases (Slice 3):** unclosed code fence EOF flush, duplicate pin name -> `E_DUPLICATE_PIN`, 4-space indented code blocks not treated as `!` pipes, backticks in info strings, invalid shebang / missing dep fail-closed + image URL scheme validation.
5. **`computeRealDiff` + `exp13` authoring assertions (Slice 4):** seed 1 initial pin in `origRaw` to test `pinsRemoved`, fence-aware `extractPins`, `\r\n` normalization, order-aware diff, Undo/Redo `draftSyncCount` delta check, caret bounds assertion, `409` conflict banner, longhand font CSSOM props.
6. **Spec sync in `07` (5-min edit):** Update `07:145` (still describes old single-flag `booting_custom` watchdog), add canonical slot schema + `data_snapshots` + `24 MiB` cap to `07`, and note `/h/` `max_price_per_kb=0` verification in `08` Slice 3.

### LOW
- KiB vs KB unit mixing (`07:42`, `07:164-165`, `09:177`); align `cesweb` patch scope note (`07:48` vs `07:115`) to include `/s/r0/v*/` for SRI.

---

## 3. Verdict
**Ready to hand off to the author for the 5 Taste Decisions and Slice 0 kickoff right now.**
