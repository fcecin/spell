# 07 — The Pre-JIT: Enshrined Mathematical Truths (Software That Is Really Hardware)

*Captured from voice notes (2026-12-24) — transparent hash-pinned acceleration without runtime JIT risk or API bloat.*

---

## 1. Runtime JIT vs. Pre-JIT

A **runtime JIT** compiles arbitrary code on the fly (requiring dynamic `W^X` executable memory, complex compiler attack surface, and permissions banned in locked-down browsers and iOS).

A **Pre-JIT** works the opposite way — and fits content-addressed `/c/<sha256>` spells like a key in a lock:

1. **The plain UTF-8 `.spell` text is ALWAYS the canonical truth.**
   A foundational layer (e.g., the Level-0 Quantum Floor loop, a sprite blitter, a SHA-256 kernel, a physics solver, a spreadsheet evaluator) is discovered and written as pure readable UTF-8 `.spell` text, then sealed at its immutable hash `H = sha256(utf8_bytes)`.
2. **Enshrining a mathematical discovery into silicon:**
   Once a piece of software proves so foundational that it is effectively "software that is really hardware," a fast host (`shimu.wasm` or `shimu-native`) can carry a static AOT-compiled C99/Wasm implementation **keyed strictly by `sha256(source)`**.
3. **100% transparent acceleration & 100% graceful de-optimization:**
   - When the machine loads a spell whose exact `sha256` matches an enshrined Pre-JIT entry, the host transparently swaps in the bare-metal compiled equivalent (bit-exact to interpreting the UTF-8 spec).
   - **Zero API pollution:** no new hardcoded namespaces (`hw.*`, `physics.*`, `spell.*`) leak into the language. To every layer above, you simply loaded plain UTF-8 text.
   - **Zero lock-in:** any minimal interpreter without that Pre-JIT (Tier-0 JS, POSIX `sh`, a future machine 50 years from now) simply interprets the plain UTF-8 bytes verbatim and gets the exact same result.
   - **Mutate 1 byte → instant fallback:** edit even a single character of the `.spell` file, its `sha256` no longer matches the enshrined hash, and the machine seamlessly drops back to interpreting your modified UTF-8 text live.

---

## 2. Lineage & Difference

This is the same deep insight behind Urbit's **Nock Jets** and HotSpot's **`@HotSpotIntrinsicCandidate`**, freed from unreadable numeric trees and centralized registries:

- **Readable UTF-8 specs**, not binary soup.
- **No runtime `W^X` JIT** — works inside strict `wasm32`, locked-down mobile OSes, and sandboxed iframes.
- **Evolutionary:** you *first* discover and prove the layer in pure UTF-8 (Wolfram-style exploration on the workbench), and *only* enshrine its `sha256` into a host Pre-JIT once it has earned the status of a mathematical truth.
