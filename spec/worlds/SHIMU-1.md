# Shimu-World/1 — Reference World Binding Profile for `SPELL/1`

| Field | Value |
|---|---|
| **Profile Identifier** | `Shimu-World/1` |
| **Implements** | [`SPELL/1`](../SPELL-1.md) (`1.0-rc.1`) |
| **Status** | Reference Binding Profile |
| **Reference Bootloader** | [`ext/spell/boot.shimu`](../../ext/spell/boot.shimu) |

---

## 1. Purpose

This document binds the abstract Translucent Floor of [`SPELL/1`](../SPELL-1.md) onto the **Shimu** substrate (C99 native `shimu`, `wasm32` reactor `shimu.wasm`, and Tier-0 `01_engine.js`), fulfilling Section 6.3 of `SPELL/1`.

---

## 2. Floor Substrate (`FLOOR_Shimu`) & Honest Containment Status

When a Tape $T$ is a `floor-tape` (does not begin with `0x23 0x21`):

- $T$ MUST be valid UTF-8 Shimu source text (no embedded `0x00` NUL bytes; raw binary floor tapes fail closed with `E_FLOOR`).
- `FLOOR_Shimu` parses $T$ with `(parse T)` and evaluates the resulting forms in a fresh lexical scope `(eval (concat (list 'let ()) forms))` on top of the active Shimu runtime.
- Syntax or unclassified runtime errors inside `FLOOR_Shimu` or `apply_Shimu` map to `E_FLOOR`, while canonical `SPELL/1` errors (`E_NO_PIN`, `E_FUEL`, `E_CYCLE`, `E_DEPTH`, `E_INTEGRITY`, `E_NOT_FOUND`, `E_BAD_HEADER`, `E_NOT_MACHINE`) propagate intact without masking.
- **Honest Containment Boundary Disclosure:**
  - All shipped DNA spells in `ext/spell/spells/` consume host authority exclusively through explicit OCap pins (`crt`, `wasm`, `cc`, `clock`, `cas`, `room`).
  - However, because current `boot.shimu` evaluates `FLOOR_Shimu` in-process via `(eval ...)` on the host Shimu interpreter rather than spawning a fresh per-process isolated VM, an **adversarial** floor tape currently shares the host Shimu global namespace and lacks an interpreter-wide `E_FUEL` step timer. Full adversarial isolation requires per-process isolated VM spawning (`proc "spawn"`, see [`docs/philosophy/19-THE-EVENT-HORIZON.md`](../../docs/philosophy/19-THE-EVENT-HORIZON.md)).

---

## 3. Octet Representation (`SPELL/1 §6.3.2`)

- **UTF-8 Text Tapes:** Represented natively as Shimu `str` values; `boot/parse-header` inspects only Line 0 byte-by-byte and slices `body` verbatim via `(str/slice raw (+ lf 1))` without `\r\n` normalization or UTF-8 loss.
- **Binary Tapes / Binary Bodies (containing `0x00` or non-UTF-8 bytes):** Represented as Shimu `list` of integer octets `0..255` (read via `fs/read-bytes` on native filesystems so C `strlen` never truncates at NUL). When a delegated tape has a binary `body`, `boot/parse-header` preserves `"body"` as the exact octet `list` (never crashing `str/from-bytes`) alongside `"binary" true`.

---

## 4. Machine Applicability (`apply_Shimu`)

A value $M$ returned by `FLOOR_Shimu` (or by a prior Machine) is an applicable **Machine** if either:
1. `(fn? M)` is true (`(M ctx)`), OR
2. `(map? M)` is true and `(fn? (get M "apply" nil))` is true (`((get M "apply") ctx)` — used by stateful multi-layer Machine towers such as `spell0.spell`).

Delegating to any other value fails closed with `E_NOT_MACHINE`.

### Exact `ctx` Map Contract Passed to `apply_Shimu`

| Key | Type | Meaning |
|---|---|---|
| `"name"` | `str` | Display name of the current tape |
| `"body"` | `str` \| `list<u8>` | Verbatim untouched body after Line 0's first `LF` |
| `"binary"` | `bool` | `true` if `body` is a raw octet list (`0x00` / non-UTF-8) |
| `"param"` | `str` | Opaque trimmed Line-0 argument tail (`""` if absent) |
| `"raw"` | `str` \| `list<u8>` | Complete raw tape octets |
| `"ref"` | `str` | Raw Line-0 reference token |
| `"true_name"` | `str` | 64-hex lowercase `SHA-256(raw)` |
| `"parent_name"` | `str` | Resolved name of parent tape $T_p$ |
| `"parent_true_name"` | `str` | 64-hex lowercase `SHA-256(T_p)` |
| `"pins"` | `map<str, fn>` | Active OCap pin environment $P$ (strictly capability functions) |
| `"resolve"` | `fn(ref) -> (name raw)` | Snapshot-consistent, Level-1 SHA-256-verified resolver $R$ |
| `"boot"` | `fn(raw name pins [opts])` | Recursive `(E-SUB-BOOT)` inheriting ancestry $S$, depth $d+1$, and monotonic `d_max` |

### Terminal App Map Convention

Interactive terminal Worlds return a `map` implementing `"has-hook?"`, `"hook!"`, `"root_name"`, `"tape"`, `"lineage"`, `"pins"`, `"readers"`, `"user_ops"`, `"reg"`, and `"reg_list"` (plus optional `"fps"`, `"clocks"`, `"set-inspect!"`).

---

## 5. Pin Protocol and Root Pin Set ($P_0$)

- **Representation:** $P$ is a Shimu `map` from port-name strings strictly to Shimu capability functions `(fn (cmd args-list) -> result)`. Boolean config flags are **forbidden** inside $P$.
- **Missing Pin:** Invoking an absent port fails closed with `E_NO_PIN`.
- **0-Pin Sealed Profile (`P_0 = (map)`):** Supported unconditionally; any pin request fails closed with `E_NO_PIN`.

### Mounted Root Pins (`Shimu-World/1`)

| Port | Mounted In | Commands | Purpose |
|---|---|---|---|
| `"crt"` | Native + Browser | `mode`, `clear`, `pixel`, `rect`, `line`, `circle`, `text`, `sprite_new`, `sprite_px`, `sprite_draw`, `tclear`, `tcell`, `tputs`, `tcursor`, `beep`, `title`, `ticks`, `info_mode`, `vw`, `vh` | 640×400 polymorphic raw-glass display + audio synth |
| `"cc"` | Browser (WASM32) + AOT tests | `compile-wasm (c-src)` → `\x00asm` byte list | Explicit OCap C99-to-WASM32 AOT compiler (`#! interp` revokes via `dissoc`) |
| `"wasm"` | Browser | `compile`, `call`, `blit` (optional 6-num luminance ramp), `draw2d`, `read` (`bytes`/`utf8`/`cstr`), `write-i32`, `drop`, `blitted?` | Content-addressed RAM `.wasm` cache & execution floor |
| `"clock"` | Native + Browser | `mono-ms` → int ms | Explicit monotonic clock (omitted for deterministic sealed boots) |
| `"cas"` | Native + Browser | `put (raw)` → `"/c/<hex64>"`, `get (ref)` → `raw\|nil` | Content-addressed snapshot storage |
| `"room"` | Browser (optional) | `send (msg)`, `poll ()` → list | Cross-tab peer-to-peer broadcast channel |

---

## 6. Resolver Policy ($R_0$) and Resource Bounds ($\mathcal{L}_{\text{Shimu}}$)

- **Confinement (`boot/resolve-file`, `sea/driver-dir`, `web/resolve`):** Strictly rejects empty refs, leading `/` or `\`, `..`, NUL, and symlinks resolving outside the configured root directory (`E_NOT_FOUND`).
- **Reserved `/c/` Namespace:** Any ref starting with `/c/` must match `/c/<64-lowercase-hex>` (`E_BAD_HEADER` otherwise) and pass SHA-256 verification (`E_INTEGRITY` on mismatch, including through `sea/driver-alias`).
- **Per-Boot Snapshot Consistency:** `boot/run` wraps $R$ in a fresh per-boot memo table so repeated symbolic lookups during one boot return identical octets.
- **Concrete Bounds ($\mathcal{L}_{\text{Shimu}}$):**
  - Header line limit: $H_{\max} = 4096$ octets (`E_BAD_HEADER`).
  - Delegation depth limit: $D_{\max} = 32$ (`E_DEPTH`, monotonically bounded across `sub-boot`).
  - Browser Tier-1 (`shimu.wasm`): `64 MiB` linear memory ceiling, bounded 64-entry RAM `.wasm` LRU cache, zero-authority WASI stubs.
  - Interpreted VMs (`spell0`, `forth`, `basic`, `tiny-c`, `mini-lua`, `bf`): per-invocation step caps failing closed with `E_FUEL`.

---

## 7. Conformance Status (`SPELL/1` Level 1 — Verified)

[`ext/spell/boot.shimu`](../../ext/spell/boot.shimu) passes **all 14/14 normative test vectors** (`TV-01`..`TV-14`) via [`spec/conformance_test.shimu`](../conformance_test.shimu), including delegated binary bodies with `0x00` NUL bytes, reserved `/c/` rejection, path-traversal confinement, `sub-boot` re-entry `E_CYCLE`, monotonic `d_max` enforcement, `sea/driver-alias` `E_INTEGRITY`, and `#! interp` → `#! wasm-jit` OCap non-amplification.
