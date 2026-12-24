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

## 6. Conformance Status (`SPELL/1` Level 1 — Verified)

[`ext/spell/boot.shimu`](../../ext/spell/boot.shimu) passes **all 12/12 normative test vectors** (`TV-01`..`TV-12`, **30/30 assertions**) via [`spec/conformance_test.shimu`](../conformance_test.shimu):

- Offset-0 binary-safe `#!` parsing without BOM stripping (`TV-01`..`TV-04`).
- Fail-closed `E_BAD_HEADER` on empty ref, NUL/C0/DEL/C1 controls, mid-line `CR`, and invalid UTF-8 (`TV-05`, `TV-06`).
- Verbatim untouched `body` preservation + opaque trimmed `param` (`TV-07`, `TV-08`).
- Direct and aliased cycle detection by True Name `SHA-256(T)` (`E_CYCLE`, `TV-09`) and finite depth cap `D_max = 32` (`E_DEPTH`, `TV-10`).
- Level-1 `/c/<64-lowercase-hex>` cryptographic SHA-256 verification with fail-closed `E_INTEGRITY` (`TV-11`, `TV-12`).
- Curried step-by-step `(E-FLOOR)` / `(E-DELEGATE)` supporting both `(fn? M)` and `map` Machines carrying `"apply"`, `E_NOT_MACHINE`, `0-pin` `E_NO_PIN`, and OCap pin attenuation.
