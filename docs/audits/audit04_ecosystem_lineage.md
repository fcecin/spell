# Cold Audit #4A — Ecosystem Lineage & Negative-Space Unfelt-Pain Audit

*Raw unedited findings from cold isolated subagent (`Ecosystem Lineage Auditor`) on `07-MASTER-ARCHITECTURE-ADR-0010.md` and `08-IMPLEMENTATION-PLAYBOOK.md`.*

---

## 1. Plain-English Anatomy & Social Tribes

Stripping private vocabulary (`bloggerish`, `Veil`, `ces-kernel/2`, `Ring 0..4`, `Platform 9¾ Ruse`, `charades`):

| Architecture Layer (`07 §2`) | Plain-English Role | Nearest Ecosystem Landmarks |
|---|---|---|
| **Substrate** (CES `/p/cas/`, `/h/<pubkey>/`, `cesweb`, Broker) | Content-addressed immutable blob store + per-user Lua edge host + out-of-browser Ed25519 signer | Nix store / IPFS + Cloudflare Workers + `ssh-agent` / Passkeys |
| **Ring 0** (`r0/shell.js`, `r0/guest.js`, claimed ~300–400 LOC) | Client-side island/iframe supervisor: parses `#!`, fetches/verifies scripts, bridges Worker/`srcdoc` over `MessageChannel`, renders JSON vDOM + canvas overlay, draws kill/inspect bar | Astro Islands + Figma plugin sandbox + Deno/WASI host |
| **Ring 1** (`01_engine.js`, `textbuf`, `gl-veil`, `sheet`, `pelican`) | Hash-pinned browser libraries (Lisp VM, custom text-editor engine, WebGL background, spreadsheet, canvas overlay) | `esm.sh` immutable modules + CodeMirror 6 (`@codemirror/state`) |
| **Ring 2** (`bloggerish`, `paper-editor`) | Markdown island/pipe syntax + self-hosting web editor with rollback | MDX / Quarto / Astro + TiddlyWiki self-modifying editor |
| **Ring 3** (`shimu` in C99 + POSIX `sh` + JS, 50.9 KB gz) | Custom Lisp with hygienic macros, records, sum types, PEG parser in 3 runtimes | Racket `#lang` / ClojureScript / Babashka |
| **Ring 4 + `.html` export** | Small interactive essays/applets bundled as single editable HTML files | HyperCard / TiddlyWiki / Observable Notebooks |

**Social Tribes & Day-1 Dissonance:**
Five tribes collide in the first five seconds: **IndieWeb/Markdown writers**, **Frontend Security engineers**, **PL/Lisp hackers**, **Systems/OS engineers**, and **P2P/Crypto builders**. Branding a browser JS/CSP/Worker island loader as "Ring 0 Linux syscalls" sets OS-level expectations it cannot physically meet, while scaring off Markdown authors with `#!cas:hex64`, `:::pins`, and Lisp macro specs.

---

## 2. NIH / Bespoke Control vs. Open Standards (Cell-by-Cell)

| Bespoke Mechanism (`07` / `08`) | Open Standard Alternative | Verdict | Rationale |
|---|---|---|---|
| **`:::pins` footer block** (`07 §2, §4`; `08 §3`) | CommonMark link reference definitions `[name]: <cas:...>` or YAML frontmatter | **`REPLACE CONTROL WITH STANDARD`** | `:::pins` leaks raw noise into every external Markdown viewer (GitHub, Obsidian, pandoc) and forces bespoke parsing into `server.lua`. CommonMark reference links are natively invisible in all Markdown renderers. |
| **Safe-Hiccup JSON + structured style-map** (`07 §4`; `08 §2`) | Web Components / HTML Sanitizer API / Markdown+JSON | **`KEEP AS MOAT`** | Web Components run untrusted JS in the outer realm; `Sanitizer` API lacks cross-browser maturity and reactive Worker-to-DOM diffing. Rename away from Clojure jargon and cap style-map to a tiny fixed token schema. |
| **`Float32Array` custom draw-command opcodes for `!stage`** (`07 §4`; `08 §2–§3`) | Standard `OffscreenCanvas` 2D/WebGL or restricted declarative SVG | **`REPLACE CONTROL WITH STANDARD`** | Inventing a proprietary binary graphics opcode ISA inside a "minimal 300-LOC kernel" creates permanent Ring-0 ABI versioning debt. |
| **Canonical `gzip -9n` OS-byte `0x03`** (`07 §3.1, §6`; `08 §2`) | Standard HTTP `Content-Encoding: gzip/br` over raw plaintext SHA-256 identity + streaming 4 MiB inflate cap | **`REPLACE CONTROL WITH STANDARD`** | GNU `gzip -9n`, BSD/macOS `gzip`, `zlib`, and browser `CompressionStream("gzip")` emit *different bytes* for identical input, breaking browser-vs-CLI CAS deduplication. Hash canonical uncompressed bytes; rely on HTTP transport compression + streaming 4 MiB inflate cap. |
| **`ces-kernel/2` 7 syscalls** (`07 §3.2`; `08 §2`) | WASI Component Model / raw `MessageChannel` | **`DE-UNCANNY / COMFORT UPGRADE`** *(WASI = **`PROUD NON-GOAL`**)* | Keep the 6–7 capability primitives over standard `MessageChannel`, drop OS "syscall" mystique, formalize a versioned structured-clone `MessagePort` protocol, and demote `sys.sha256` to Ring 1 unless guests need Ring-0 hashing. |

*(Bonus NIH flag: **`textbuf` (`08 §4`)** reinvents CodeMirror 6's hardest browser surface — **`REPLACE CONTROL WITH STANDARD`**: pin minimal CodeMirror 6 or start with native `<textarea>`.)*

---

## 3. Six Negative-Space Unfelt-Pain Proxies

1. **Cognitive & working-memory load — `CUT / SIMPLIFY`:** 15+ new concepts before a 10-line essay works; 6 `!` modes (`!`, `!live`, `!veil`, `!stage`, `!frame`, `!world`). Collapse `!` modes to 2–3 and put a 10-line essay at the top of `07`.
2. **3-AM debugging dread — `GUARD / ILLUMINATE`:** Closed ShadowRoot hides state from DevTools; no structured error envelope distinguishing fetch failure, hash mismatch, inflate cap, fuel exhaustion, 150 ms wall-kill, or `MAX_NODES` truncation; missing CLI inspect/verify/unpack tools (`cas verify`, `cell trace`, `html unpack`).
3. **Hidden operational cost & physics — `CUT / SIMPLIFY`:**
   - **Broken layer boundary:** `07 §4` & `08 §3, §5` bake `bloggerish` Markdown, `:::pins`, `^!...` regexes, slot injection, manifest, and `deps[]` extraction directly into `server.lua` while claiming `bloggerish` is an ordinary Ring-2 cell! Compile static fallback HTML + flat `deps[]` at publish time so `server.lua` stays syntax-blind.
   - **Shared-Worker head-of-line thrashing:** Needs a per-island crash circuit-breaker.
   - **Unbounded keepalive drain & LOC fantasy:** Cap `deps[]` per post/blog; acknowledge realistic `r0/shell.js + r0/guest.js` size (~1,000–2,000 LOC, not 300–400 LOC).
4. **Maintenance & complexity fatigue — `CUT / SIMPLIFY`:** Slice 1 is a multi-month triple-runtime compiler rewrite disguised as a thin slice. Don't hold Slices 2–3 hostage to triple-runtime POSIX `sh` syntactic closures!
5. **Lifecycle, teardown & portability leaks — `GUARD / ILLUMINATE`:** Define explicit `file://` offline bootstrap/storage rules and idempotency guards on `sys.request` across Worker respawns.
6. **Missing companion verbs & boundary signs — `ACCEPT WITH HONESTY`:** Add upgrade/audit pinned hashes, un-pin/GC, strip-to-plain-Markdown export, local author replay CLI, and a calm "When to use Astro, TiddlyWiki, or Observable instead" section.
