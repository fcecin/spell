# Shimu-World/1 — Reference World Binding Profile for `SPELL/1`

| Field | Value |
|---|---|
| **Profile Identifier** | `Shimu-World/1` |
| **Implements** | [`SPELL/1`](../SPELL-1.md) |
| **Status** | Experimental Reference Binding |
| **Reference Bootloader** | [`ext/spell/boot.shimu`](../../ext/spell/boot.shimu) |

---

## 1. Purpose

This document binds the abstract Translucent Floor of [`SPELL/1`](../SPELL-1.md) onto the **Shimu** substrate (C99 native `shimu-native`, `wasm32` reactor `shimu.wasm`, and Tier-0 `01_engine.js`), fulfilling Section 6.3 of `SPELL/1`.

---

## 2. Floor Substrate (`FLOOR_Shimu`)

When a Tape $T$ is a `floor-tape` (does not begin with `0x23 0x21`):

- $T$ MUST be valid UTF-8 Shimu source text.
- `FLOOR_Shimu` parses $T$ with `(parse T)` and evaluates the resulting forms in a fresh lexical scope `(eval (concat (list 'let ()) forms))` on top of the active Shimu runtime.
- Execution inherits Shimu's immutable-value semantics (with Perceus-style O(1) FBIP in-place updates when refcount = 1).
- Syntax or runtime errors inside $T$ map to `E_FLOOR`.

---

## 3. Machine Applicability (`apply_Shimu`)

A value $M$ returned by `FLOOR_Shimu` (or by a prior Machine) is an applicable **Machine** if `(fn? M)` is true.

- **Invocation:** `apply_Shimu(M, body, param)` calls $M$ with a context map containing the raw `body`, `param`, active `pins`, `spells_dir`, `resolve`, and vertical `chain` metadata.
- **Terminal Value (App Map):** A top-level tape MAY evaluate to a live instance map implementing the host hook protocol (`"has-hook?"`, `"hook!"`, `"lineage"`, `"pins"`, `"readers"`, `"user_ops"`, `"reg_list"`, `"tape"`). Attempting to delegate *to* a non-`fn` map fails closed with `E_NOT_MACHINE`.

### Reference Floor Machines Shipped in This Repository

| Floor Tape (World-Bound) | Paradigm | Example Delegated Tape (World-Independent) |
|---|---|---|
| [`ext/spell/spells/spell0.spell`](../../ext/spell/spells/spell0.spell) | Brace/macro VM (`machine.shimu`) | `crt.spell` → `arcade.spell` → `invaders.spell` / `tiny_1kb.spell` |
| [`ext/spell/spells/csv-sheet.spell`](../../ext/spell/spells/csv-sheet.spell) | 1× ribosome CSV spreadsheet | `budget.csv.spell` (`#! csv-sheet`) |
| [`ext/spell/spells/md.spell`](../../ext/spell/spells/md.spell) | 0-clock static Markdown paper | `manifesto.md.spell` (`#! md`) |
| [`ext/spell/spells/forth.spell`](../../ext/spell/spells/forth.spell) | Zero-grammar stack VM | `stars.forth.spell` (`#! forth`) |

---

## 4. Pin Protocol and Root Pin Set ($P_0$)

- **Representation:** $P$ is a Shimu `map` from port-name strings (`"crt"`, `"stdio"`, etc.) to Shimu functions `(fn (cmd args-list) -> result)`.
- **Missing Pin:** Invoking an absent port fails closed with `E_NO_PIN`.
- **Standard Interactive Profile (`P_0`):** Mounts `"crt"` backed by `vmsdk/pin` (one `640×400` pure raw glass window, polymorphic text/video modes, keyboard/mouse translation, synth beep).
- **0-Pin Sealed Profile (`P_0 = (map)`):** Supported unconditionally for headless pure/static evaluation and tests.

---

## 5. Resolver Policy ($R_0$) and Resource Bounds ($\mathcal{L}_{\text{Shimu}}$)

- **Symbolic Resolution:** Searches the configured `spells/` directory (or in-memory browser VFS `/spell/spells/`) for `<ref>` or `<ref>.spell`.
- **Browser Tier-1 (`shimu.wasm`):** Enforces a hard `64 MiB` linear memory ceiling via imported `WebAssembly.Memory({ initial: 320, maximum: 1024 })` and zero-authority WASI stubs.
- **Machine Fuel:** `spell0` and `forth` enforce per-invocation step caps failing closed with `E_FUEL`.

---

## 6. Current Reference Implementation Conformance Delta

As of `1.0-draft.1`, [`ext/spell/boot.shimu`](../../ext/spell/boot.shimu) is a **pre-conformance prototype** tracking `SPELL/1` Level 0. Known deltas to close in the next hardening pass:

1. **Empty `#!` header (`TV-05`):** `boot.shimu` currently falls through on empty `#!` instead of rejecting with `E_BAD_HEADER`.
2. **Line-0 control-byte validation & `param` split (`TV-06`, `TV-07`):** `boot.shimu` trims Line 0 as a single `ref` without rejecting embedded NUL/C0/mid-line CR or splitting optional `param`.
3. **Depth bound & True-Name cycle tracking (`TV-09`, `TV-10`):** `boot.shimu` currently tracks cycles by filename string rather than `SHA-256(T)` and does not yet enforce $D_{\max}$ (`E_DEPTH`).
4. **Curried vs. batched delegation (`§5.2`):** `boot.shimu` currently passes the remaining `tail` list to the root Floor machine (equivalent for single-family towers like `spell0`, `csv-sheet`, `md`, `forth`, but not yet step-by-step curried for arbitrary cross-machine interposition).
5. **Level-1 `/c/<sha256>` verification (`TV-11`, `TV-12`):** Not yet wired in `boot.shimu` (CES `/c/` integration pending).
