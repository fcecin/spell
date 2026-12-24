# Cold Audit #4B — Design Coherence & Layered-Systems Architecture Audit

*Raw unedited findings from cold isolated subagent (`Design Coherence Auditor`) on `07-MASTER-ARCHITECTURE-ADR-0010.md`, `08-IMPLEMENTATION-PLAYBOOK.md`, and `exp06_unified_vertical_slice.mjs`.*

---

**End-to-end test sentence:** Keep plain essays 0-JS static HTML while running hash-pinned interactive code safely inside a minimal browser supervisor over CES CAS without leaking keys, data, or blog schema into the kernel.

---

## 1. FIX INVARIANT (Load-Bearing Security & Layering Defects)

### 1.1 `bloggerish` Quietly Collapsed Back Into `server.lua` (Split-Brain Layering Violation)
`07` §2 claims `bloggerish` is an "ordinary immutable Ring-2 userland CAS cell," yet `07` §4 and `08` Slice 3/5 hardcode `bloggerish`'s exact concrete syntax (`:::pins`, `^!(?:live|veil|stage|frame|world)?\s+`, Markdown slots, `<script id="ces-manifest">`, and `deps[]` scraping) directly inside `server.lua`.
- **Concrete fix (Option A — Publish-Time SSR Artifact):** On `blog.save`, Studio/CLI compiles the cell once into `{ raw_source, static_html_snapshot, slots[], deps[] }`. `server.lua` serves sanitized `static_html_snapshot`, injects `#ces-manifest` from `deps[]`, and never parses `bloggerish` syntax.

### 1.2 Four Interlocking CSP & JSONP Security Bypasses (`07` §3.3 & §6)
1. **Ring-0 RCE via JSONP (`07` §6):** Loading `/@ces/cas/k/<sha256>.js` as a classic `<script>` executes untrusted network JS directly inside Ring 0's privileged V8 realm **before** SHA-256 verification.
2. **DOM Guest `caps.read` & SHA-256 Bypass (`07` §3.3):** Inherited `script-src .../@ces/cas/k/` lets any DOM guest inject `<script src="https://<host>/@ces/cas/k/<any>.js">`.
3. **Airgapped Editor Exfil via Inherited `img-src`:** Inner `srcdoc` inherits `img-src https://<host>/h/<owner>/`, letting a hostile editor exfiltrate drafts via `new Image().src = "https://<host>/h/<owner>/<encoded-draft>"`.
4. **Outer `connect-src` Breaks Preferred `fetch('/p/cas/...')`:** Outer `connect-src wss://<host>/<mount>/live/<slug>` hard-blocks Ring 0 `fetch('https://<host>/p/cas/<sha>')`.
- **Concrete fix:** Delete JSONP completely. Serve raw CAS bytes with `Access-Control-Allow-Origin: *` on `/p/cas/<64-hex>`. Set Outer `connect-src https://<host>/p/cas/ wss://<host>/<mount>/live/<slug>;` and `script-src .../r0/shell.js .../r0/guest.js 'unsafe-eval' blob:;`. Narrow Inner `srcdoc` `<meta CSP>` to `img-src data: blob:; connect-src 'none'; script-src .../r0/guest.js 'unsafe-eval' blob:;` (routing owner images via `sys.read` -> `blob:` URLs).

### 1.3 Unclosed `ces-kernel/2` ABI Seams (`07` §3.1–§4)
- **Missing Execution-Tier Dispatch:** Formalize terminal native `#!`: `#!js` / `#!worker` boots a Worker; `#!html` boots a full-viewport `srcdoc` DOM iframe; child spawns pass `{ tier: "worker" | "dom" }`.
- **Ghost Syscalls & Editor Leakage in Ring 0:** Formalize Safe-Hiccup slot frames over `sys.port` (syscall #5); evict Editor Rescue `<textarea>`, LKG `{active, previous, factory}`, 15 s rollback, and Rolling Draft Journal OUT of Ring 0 into Shimu Studio Host chrome (Ring 0 only reports generic `boot_error`/`ready_timeout`).
- **Unverified `file://` Physics:** Prototype offline editable `.html` on `file://` across Chrome, Firefox, and WebKit before committing.

### 1.4 `exp06` Tests Browser Primitives, NOT Full `ces-kernel/2`
Relabel `exp06` honestly as a browser-primitive spike; gate Slice 2 on an end-to-end `ces-kernel/2` harness (`#!` chain + SHA-256 + `sys.spawn` + `caps` + uncaught-error/hang kill + 3-engine CSP probe).

---

## 2. COLLAPSE / DELETE (Speculative Over-Splitting & N=1 Scaffolding)

1. **DELETE JSONP `/@ces/cas/k/` path.**
2. **COLLAPSE "Rings 1–4" into ONE physical "Userland CAS Cells" layer** (3 honest strata: Substrate / Layer-0 Kernel / Userland CAS Cells; keep "Rings" strictly as conceptual vocabulary).
3. **DEFER `!stage` `Float32Array` custom draw-opcode VM from Ring-0 v1** (N=1 scaffolding; ship Safe-Hiccup + inline `OffscreenCanvas` / `!frame` first).
4. **DEFER Ring-3 PL feature explosion out of Slice 1:** Slice 1 ships ONLY the 4 `01_engine.js` sandbox hooks (zero module globals, `extraBuiltins`, dual fuel `maxSteps`/`maxAllocBytes`, lazy init); prove `ces-kernel/2` + living cells first, then build the full reflective PL milestone!
5. **COLLAPSE N=1 `textbuf` split, 4-layer editor rollback -> 2-layer Studio Rescue/LKG, and defer Signed Royalties (`royalty_bp`) to §7 ("True, Not Now").**

---

## 3. KEEP (EARNS ITS KEEP)

- Byte-Zero `#!` Gate (0-JS static prose default)
- Two-Plane Browser Boundary (once CSP fixed)
- Closed `#!` Addressing + Upfront SHA-256 verification
- Tier-A Warm FIFO `blob:` Worker + Safe-Hiccup 4-Layer Containment + Dual Fuel + 150 ms Watchdog
- Out-of-Browser Shimu Broker (`sys.request`)
- Direct HTTP CAS via `cesweb` `FileCache` (`ACA-Origin: *` on `/p/cas/<64-hex>`)
- One Unified `01_engine.js`
