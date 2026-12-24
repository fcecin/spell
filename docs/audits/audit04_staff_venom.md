# Cold Audit #4C — Final Staff Engineer & Hostile-Skeptic ("Venom") Re-Audit

*Raw unedited findings from cold isolated subagent (`Staff & Venom Re-Auditor`) on `07-MASTER-ARCHITECTURE-ADR-0010.md` and `08-IMPLEMENTATION-PLAYBOOK.md`.*

---

### Scores (v1 Pre-Refinement)
1. **Architectural Coherence & Layering Honesty — 5.5/10**
2. **Security & Sandbox Soundness — 4.5/10**
3. **Operational Economics & Real-Device Usability — 6.0/10**
4. **Execution Realism — 4.0/10**

---

### Remaining LETHAL ARCHITECTURAL TRUTHS

1. **Shared-Thread `srcdoc` Freeze Kills the "Unbrickable" Safety Net**
   - `while(true){}` in `<iframe sandbox="allow-scripts" srcdoc>` shares Ring 0's Blink renderer main thread (without OOPIF), freezing Ring 0's `Pause`/`Kill`/`Rescue` UI and preventing in-tab `1,500 ms` / `15 s` timers from firing.
   - **Fix:** Run live-preview userland inside a Worker wherever possible; persist a **pre-boot LKG watchdog flag in the native Studio Broker** (outside the browser!) so a forced tab-kill auto-reverts to Factory Editor on next launch.

2. **Broken §3.3 CSP: `fetch()` Blocked, JSONP Breaks Ring-0 Invariant, `blob:` Workers & `srcdoc` Leak Caps**
   - (a) Outer `connect-src wss://...` blocks Ring 0's own `fetch('/p/cas/...')`.
   - (b) JSONP `/@ces/cas/k/<sha>.js` executes untrusted JS in Ring 0 before SHA-256 verification.
   - (c) `blob:` Workers inherit Ring 0's `connect-src`/`script-src`/`worker-src`, allowing direct WS/Worker spawning.
   - (d) Inner `srcdoc` inherits `img-src /h/<owner>/` and `worker-src blob:`.
   - **Fix:** Kill JSONP; set Outer `connect-src https://<host>/p/cas/ wss://<host>/<mount>/live/<slug>`; load Tier-A Workers from static `/r0/worker.js` served with its OWN HTTP header `CSP: default-src 'none'; script-src 'self' 'unsafe-eval' blob:; connect-src 'none'; worker-src 'none'`; narrow inner `srcdoc` to `connect-src 'none'; img-src data: blob:; worker-src 'none'`.

3. **Tier-A "1 Warm FIFO Worker + Fresh VM Per Job" Cannot Run Stateful Organs or 120 Hz `!stage`**
   - Re-creating `Shimu.createVM` on every click destroys stateful islands; holding persistent VMs inside one Worker causes collateral wipes on 150 ms kill.
   - **Fix:** Separate stateless pure filters & explicit-state-snapshot Elm/TEA organs (`(state, event) -> (nextState, view)`) in the FIFO Worker from dedicated Tier-B Workers (capped <= 4) for long-lived `gfx/loop`/`audio` organs. Defer `!stage` custom overlay ISA.

4. **Opaque Origin + Offline `file://` Break Persistence, Boot, and Re-Save**
   - Opaque `sandbox` blocks `localStorage`/`IndexedDB` on online gateway pages -> LKG/Draft persistence MUST live in Studio Broker RPC.
   - Document offline `file://` envelope honestly (self-contained inlined bootstrapper, `<iframe sandbox="allow-scripts" srcdoc>` isolation instead of outer HTTP `sandbox`, and explicit static-fallback update policy).

5. **Slice-1 POSIX-`sh` Parity & Slice-4 Custom `textbuf` Are Hidden Multi-Month Tar Pits**
   - Decouple Slices 1–3 from triple-runtime POSIX-`sh` syntactic closures; build `paper-editor` on a **native `<textarea>` + mirror-div caret measurer** instead of reinventing CodeMirror 6!

---

### 3 Highest-Leverage Simplifications (50% Less Build Risk, 95% of the Magic)
1. **Invert Slices 1–3 & Quarantine POSIX-`sh` Parity:** Build minimal Ring 0 + HTTP `/p/cas/` (3-line `cesweb` CORS, zero JSONP) + `/r0/worker.js` + `bloggerish` FIRST using current `01_engine.js` (+ dual fuel & zero module globals only). Add JS `T_RECORD`/macros once real essays exist; backport C99/`sh` after the surface API stabilizes.
2. **Honest Ring-0 Split + Native-`<textarea>` Editor:** Cut Ring 0 to a real minimal supervisor; move Veil badges, diff UI, and LKG/Draft recovery into Studio Host chrome; build `paper-editor` on native `<textarea>` + mirror-div caret tracking.
3. **Cut v1 Spec Drag & Close Addressing Grammar:** Defer signed royalties, DAG payout splits, and `deps[]` keepalive siphons to *"True, Not Now"*; restrict Layer-0 `#!` strictly to `native | cas:<hex64>` (with full transitive `deps[]` in `ces-manifest` for true 1-RTT boot, and standard CommonMark reference links `[name]: cas:<hex64>` instead of `:::pins`).
