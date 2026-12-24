# Shimu-World/1 — Reference World Binding Profile for `SPELL/1`

| Field | Value |
|---|---|
| **Profile Identifier** | `Shimu-World/1` |
| **Implements** | [`SPELL/1`](../SPELL-1.md) (`1.0-rc.1`) |
| **Status** | Reference Binding Profile (7-Pin Local Cloud) |
| **Reference Bootloader** | [`ext/spell/boot.shimu`](../../ext/spell/boot.shimu) |

---

## 1. Purpose

This document binds the abstract Translucent Floor of [`SPELL/1`](../SPELL-1.md) onto the **Shimu** substrate (C99 native `shimu`, `wasm32` reactor `shimu.wasm` inside an isolated Web Worker, and Tier-0 `01_engine.js`), fulfilling Section 6.3 of `SPELL/1`.

---

## 2. Floor Substrate (`FLOOR_Shimu`) & Honest Containment Tiers

When a Tape $T$ is a `floor-tape` (does not begin with `0x23 0x21`):

- $T$ MUST be valid UTF-8 Shimu source text (no embedded `0x00` NUL bytes; raw binary floor tapes fail closed with `E_FLOOR`).
- `FLOOR_Shimu` parses $T$ with `(parse T)` and evaluates the resulting forms in a fresh lexical scope `(eval (concat (list 'let ()) forms))` on top of the active Shimu runtime.
- `boot.shimu` captures cryptographic `hash/sha256` / `hash/sha256-bytes` inside lexical closures at load time so guest redefinition of global `boot/true-name` cannot bypass `/c/<sha256>` `E_INTEGRITY` verification.
- Syntax or unclassified runtime errors inside `FLOOR_Shimu` or `apply_Shimu` map to `E_FLOOR`, while canonical `SPELL/1` errors (`E_NO_PIN`, `E_FUEL`, `E_CYCLE`, `E_DEPTH`, `E_INTEGRITY`, `E_NOT_FOUND`, `E_BAD_HEADER`, `E_NOT_MACHINE`) propagate intact without masking.

### Honest Execution Containment Tiers

| Tier | Runtime | Isolation & Metering Guarantee |
|---|---|---|
| **Tier A — Cooperative In-Process** | Native `boot/run` / cooperative `proc "spawn"` | Shared Shimu interpreter global namespace. Trusted/cooperative spells consume host authority via explicit OCap pins; failing child hooks are fault-isolated via `try/catch`, but adversarial floor tapes MUST use Tier B or C. |
| **Tier B — OS-Isolated Child** | Native `proc "spawn"` with `"isolate" true` | Spawns a separate OS process `shimu --allow "" --ipc-fds 3,4 ext/spell/iso_worker.shimu` with **0 ambient capabilities** and **0 pins** (`E_FLOOR` on any `(fs/read ...)` attempt; process killed & reaped on error or timeout). |
| **Tier C — Browser Worker Sandbox** | `host/worker_src.js` + `host/runtime_src.js` (`web/index.html`, `magic/index.html`) | Runs `shimu.wasm` (`64 MiB` linear memory cap, zero-authority WASI stubs) in an off-main-thread Blob **Web Worker** with a **fresh VM per cast**, per-cast CAS VFS isolation in `magic/` (`web/` shares its editable workspace VFS by design), rolling-MAC authenticated `__host_dispatch` (closure-captured `error`/`=`/`not`/`sha256`), sealed ambient `host/call`/`cc/compile`/`sys/*`/`fs/*`/`gfx/*`/`audio/*`/`vmsdk/*`, pre-instantiation child WASM memory & table validation (`<= 128` init / hard `<= 256` max pages & `<= 10,000` table entries injected), JS host-enforced `net` allowlist (`redirect: 'error'`), and a hard main-thread **`worker.terminate()` watchdog** (`3.5 s` boot / `450 ms` frame → `E_FUEL` + clean Worker respawn). Fails closed on `http:`/`https:` if Worker init fails; strict `file://` SOP permits an explicit in-process fallback (`isolatedWorker: false`). |

---

## 3. Octet Representation (`SPELL/1 §6.3.2`)

- **UTF-8 Text Tapes:** Represented natively as Shimu `str` values; `boot/parse-header` checks byte-length against $H_{\max}=4096$ *before* converting to byte lists and slices `body` verbatim via `(str/slice raw (+ lf 1))` without `\r\n` normalization or UTF-8 loss.
- **Binary Tapes / Binary Bodies (containing `0x00` or non-UTF-8 bytes):** Represented as Shimu `list` of integer octets `0..255` (read via `fs/read-bytes` natively and `arrayBuffer()` + `sha256U8` in browsers). Delegated tapes with binary bodies preserve exact `"body"` octets alongside `"binary" true`.

---

## 4. Machine Applicability (`apply_Shimu`)

A value $M$ returned by `FLOOR_Shimu` (or by a prior Machine) is an applicable **Machine** if either:
1. `(fn? M)` is true (`(M ctx)`), OR
2. `(map? M)` is true and `(fn? (get M "apply" nil))` is true (`((get M "apply") ctx)`).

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
| `"provenance"` | `list` | Host-recorded resolution chain hops |
| `"pins"` | `map<str, fn>` | Active OCap pin environment $P$ |
| `"resolve"` | `fn(ref) -> (name raw)` | Snapshot-consistent, Level-1 SHA-256-verified resolver $R$ |
| `"boot"` | `fn(raw name pins [opts])` | Recursive `(E-SUB-BOOT)` inheriting ancestry $S$, depth $d+1$, and monotonic `d_max` |

---

## 5. Converged 7-Pin Vocabulary ($P_0$)

Every host authority enters strictly through **7 orthogonal pins** (plus the pure-userland `cloud/surface->crt` adapter for legacy `crt`-based tongues):

| # | Pin | Commands | Purpose |
|---|---|---|---|
| 1 | `"surface"` | `info`, `title`, `draw`, `blit`, `filter`, `present`, `poll`, `sub`, `close` | Unified 640×400 display + input + post-filter + WASM blit + multi-window spawning |
| 2 | `"compute"` | `compile-c`, `has-exec?`, `compile`, `call`, `read`, `write-i32`, `drop` | Pure C99→WASM32 AOT compile & bounded WASM execution (zero graphics) |
| 3 | `"chan"` | `new`, `send`, `recv`, `sub`, `poll`, `size`, `close` | Bounded FIFO pipes, pub/sub buses, and topic-scoped cross-tab channels |
| 4 | `"cas"` | `put`, `get`, `has?`, `list` | Bounded SHA-256 verified Content-Addressed Store (`2 MiB` blob / `16 MiB` total) |
| 5 | `"net"` | `req` (`GET` / `POST` → `chan`) | Origin-allowlisted, RFC1918/IPv6/userinfo SSRF-blocking async HTTP |
| 6 | `"clock"` | `mono-ms` | Explicit monotonic clock capability (omitted for deterministic 0-clock boots) |
| 7 | `"proc"` | `spawn`, `step`, `event`, `stat`, `kill` | Multi-process Spell spawner (fault-isolated cooperative + OS `--allow ""` isolation) |

- **0-Pin Sealed Profile (`P_0 = (map)`):** Supported unconditionally; any pin request fails closed with `E_NO_PIN`.
- **Legacy `crt` Pin (with Audio `beep`):** Root browser and native `runner.shimu` mount `crt` directly on `vmsdk.shimu` hardware (providing `beep` audio on the root screen); child `#! sea` surfaces wrap `surface` with the pure-userland `cloud/surface->crt` adapter (`beep` is a no-op on child surfaces).

---

## 6. Resolver Policy ($R_0$) and Resource Bounds ($\mathcal{L}_{\text{Shimu}}$)

- **Confinement:** Rejects empty refs, leading `/` or `\`, `..`, NUL, and symlinks escaping root (`fs/realpath` resolved path returned directly, closing TOCTOU). Remote Sea drivers (`gh:`, `web:`, `ces:`) are **off by default** natively unless `--sea-remote` is explicitly passed.
- **Reserved `/c/` Namespace:** Must match `/c/<64-lowercase-hex>` (`E_BAD_HEADER`) and pass SHA-256 verification (`E_INTEGRITY`, including per-driver inside `sea/mount` and through `sea/driver-alias`).
- **Concrete Bounds:** $H_{\max} = 4096$ B, $D_{\max} = 32$, `machine.shimu` byte-metered parsing + `1 MiB` string cap + `use` `E_CYCLE`, `cas` `2 MiB` blob / `16 MiB` total, `chan` `128` channels / `64` subscribers / `256 KiB` msg, browser child WASM `<= 1 MiB` binary / `<= 128` init pages / `<= 16 MiB` live memory, browser `#play=` inflate `<= 512 KiB`, browser HTTP `<= 1 MiB` / `10 s` timeout.

---

## 7. Conformance Status & Honest Conformance Deltas

[`ext/spell/boot.shimu`](../../ext/spell/boot.shimu) passes **all 17 normative & security test vector groups** (`TV-01`..`TV-17`, **`64/64`** assertions) via [`spec/conformance_test.shimu`](../conformance_test.shimu), including delegated binary bodies with `0x00` NUL, global `boot/true-name` / `=` / `str/starts-with?` / `error` AND lexical `_sha256` / `_ef` tampering resistance (`TV-15`), `sub-boot` `E_DEPTH` + `boot/seal-closure` (`TV-16`), and `machine.shimu` unclosed syntax / byte-metered `E_FUEL` / circular `use` `E_CYCLE` (`TV-17`).

### Honest Conformance Deltas against `SPELL/1 §7` (Ambient Authority & Isolation)

| Execution Mode | Parser, Resolver & `/c/` Integrity (`§3–§6`) | `§7` Ambient-Authority Containment | Conformance Status & Known Limitations |
|---|---|---|---|
| **Tier A (Native in-process `boot/run`, `dev.sh machine/cloud`)** | **Passing** (`64/64` vectors) | **NOT Met** — shared Shimu global namespace (`fs/*`, `sys/*`, etc.) | **Trusted dev mode only** (does not meet `SPELL/1` Level 0 §7). Never run hostile floor tapes in Tier A. |
| **Tier B (Native OS-isolated `proc "spawn"` with `isolate: true`)** | **Passing** | **Met** — separate OS process launched with `shimu --allow ""` (0 ambient authority, 0 pins) | **Level-1 Conforming** for headless pure computation (cannot attach a native `surface` or pins). |
| **Tier C (Browser Web Worker `host/worker_src.js` + `host/runtime_src.js`)** | **Passing** | **Met at single-cast boundary** — fresh `shimu.wasm` VM per cast, per-cast CAS VFS isolation in `magic/` (`web/` shares workspace VFS), rolling-MAC `__host_dispatch` (closure-captured `error`/`=`/`not`/`sha256`), sealed ambient `host/call`/`cc/compile`/`sys/*`/`fs/*`/`gfx/*`/`audio/*`/`vmsdk/*`, JS-enforced `net` allowlist (`redirect: 'error'`), hard `worker.terminate()` wall-clock watchdog | **Level-1 Conforming at single-cast boundary.** Sibling `#! sea` windows inside a *single* cast share one interpreter namespace and one whole-cast Worker watchdog (true per-window isolation requires one Worker per window). On `file://`, falls back to in-process execution (`isolatedWorker: false`, no watchdog); `http:`/`https:` fails closed if Worker init fails. |
