# Audit 10A — Cold `SPELL/1` Specification & Kernel Soundness Audit

*Date: 2026-12-24 · Role: Quarantined PL Theorist, OCap Security & Specification Auditor · Target: `spec/SPELL-1.md`, `spec/worlds/SHIMU-1.md`, `ext/spell/boot.shimu`, `ext/spell/sea.shimu`, `ext/spell/runner.shimu`, `ext/spell/machine.shimu`, `ext/spell/spells/*.spell` · Resolution Commit: `bcf6e60` (`SPELL/1` `1.0-rc.1`)*

---

## 1. Spec vs. Implementation Drift & Bugs Found

### 1.1 Binary Safety Violations (`SPELL/1 §2.1, §3.2.5, §3.2.6`)
- **`boot/parse-header` (`ext/spell/boot.shimu:111`):** Previously coerced every delegated `body` via `(str/from-bytes ...)`, which throws on `0x00` NUL bytes in both C99 and JS Shimu. Delegated binary payloads (`#! wasm\n\x00asm\x01\x00\x00\x00`) crashed instead of preserving octets verbatim.
- **`boot/resolve-file` & `sea/driver-dir`:** Used `(fs/read fp)` instead of `(fs/read-bytes fp)`, silently truncating binary files at the first NUL octet in C99 (`strlen`).
- **`sea/driver-gh`:** Dropped valid 0-byte tapes (`(= (str/len body) 0)` → `E_NOT_FOUND`), violating `TV-01`.
- **Status:** **FIXED in `bcf6e60`** — fast O(1) `str/slice` for UTF-8 tapes, exact octet lists (`binary: true`) for NUL/non-UTF-8 payloads, `fs/read-bytes` file reads, and `TV-04b` normative test coverage.

### 1.2 OCap Non-Amplification & Ambient Authority Violations (`SPELL/1 §7.1–7.3`)
- **Pin Map Pollution & Direct Capability Amplification:** `interp.spell` put boolean `"no-aot" true` into `pins`, while `wasm-jit.spell` flipped `"no-aot" false` and set `"force-aot" true`. Any inner layer could override an outer `#! interp` and re-gain ambient `cc/compile`.
- **Ambient Authority in DNA Spells:** `profile.spell`, `crt-rt.spell`, `c-wasm.spell`, `lua-wasm.spell`, `bf-wasm.spell` called ambient `(sys/mono-ms)` and `(cc/compile ...)`; `boot.shimu` leaked `"spells_dir"` into `ctx`; `spell0.spell` discarded updated `pins` and `resolve` across higher layers.
- **`sub-boot` `d_max` Amplification:** `boot.shimu:167` trusted `(get so "d_max" d-max)` directly without `(min d-max ...)`, letting a child defeat `E_DEPTH`.
- **Shared-Global `FLOOR_Shimu` Containment Gap:** `boot.shimu` evaluates floor tapes via `(eval ...)` in the host Shimu interpreter rather than a per-process isolated VM.
- **Status:** **FIXED in `bcf6e60`** for `pin "cc"`, `pin "clock"`, pure `dissoc` revocation in `interp.spell`, fail-closed guard in `wasm-jit.spell`, monotonic `min(d-max, req)`, `spell0.spell` pin/resolve propagation, and `spells_dir` removal. **Shared-global `FLOOR_Shimu` isolation** is honestly disclosed in `spec/worlds/SHIMU-1.md §2` and solved structurally by `proc "spawn"` (see `docs/architecture/16-LOCAL-CLOUD-7PIN-ABI.md` and `docs/CURRENT.md`).

### 1.3 Resolver Confinement & Integrity Bypasses (`SPELL/1 §4.1–4.2`)
- **Arbitrary Absolute Path Read:** `boot/resolve-file` (`((fs/file? clean) clean)`) and `machine.shimu` accepted `/etc/passwd` and `../` escapes without `fs/realpath` symlink confinement.
- **`sea/driver-alias` `E_INTEGRITY` Bypass:** Aliases pointing to `/c/<sha256>` bypassed `boot/verified-resolve` because `boot` only inspected the outer symbolic name; cyclic aliases caused stack overflow.
- **Uppercase `/c/<HEX>` Silent Downgrade:** Non-canonical `/c/` refs fell through to unverified symbolic resolution.
- **Status:** **FIXED in `bcf6e60`** (`TV-12b`, `TV-13`, `TV-14` verified in `spec/conformance_test.shimu`).

### 1.4 Error Masking & Pre-`SPELL/1` Native Runner
- **`E-FLOOR` masked canonical `E_*` errors** (`E_NO_PIN`, `E_FUEL`, etc.) while **`apply_W` lacked `E_FLOOR` wrapping** for unclassified Machine runtime failures.
- **`crt-rt.spell` lacked `E_NO_PIN` check** and omitted `reg_list`.
- **`ext/spell/runner.shimu` bypassed `boot.shimu` entirely**, booting via `spell-machine/new` and crashing on every non-`spell0` language.
- **`amber-crt.spell`** intercepted dead commands `"put"` / `"sprite_def"` and missed real `vmsdk/pin` commands (`circle`, `sprite_px`, `tclear`, `tcell`, `tputs`, `#rgb`, `rgba()`).
- **Status:** **ALL FIXED in `bcf6e60`** (`50/50` conformance assertions + unified native `runner.shimu` verified across all 7 paradigms).

---

## 2. Formal `SPELL/1` Specification Fixes (`1.0-draft.1` → `1.0-rc.1`)

1. Passed `(P, R, boot_W)` consistently to `apply_W` and added explicit big-step rule **`(E-SUB-BOOT)`** with entry `E_CYCLE` and monotonic attenuation ($P' \preceq P$, $\mathcal{L}' \preceq \mathcal{L}$).
2. Extended **§7.1 No Ambient Authority** to `FLOOR_W` as well as delegated tapes, and brought resolver $R$ explicitly under §7's zero-authority sealing model.
3. **Reserved `/c/` namespace** (§4.1): malformed `/c/...` MUST fail closed with `E_BAD_HEADER`, never downgrade to symbolic lookup.
4. Reconciled §4.2 vs §8 path-traversal error class canonically as `E_NOT_FOUND` and upgraded per-boot symbolic snapshot consistency to `MUST`.
5. Replaced impossible exact `E_FUEL` step identity for Pre-JIT/AOT (§5.2.4) with **Fuel Soundness** (observational equivalence on halting runs + finite `E_FUEL` enforcement against non-termination).
6. Required World Binding Profiles (§6.3) to specify raw **Octet Representation**, and clarified Level-2 Lineage (§9.1) as a host-observability DAG that need not leak attenuator presence to untrusted guests.
7. Expanded normative vectors from `TV-01..TV-12` to **`TV-01..TV-14`** (`50/50` passing).

---

## 3. Justified Complexity Explicitly Kept

- Byte-level UTF-8 + C0/C1/DEL/CR validator in `boot.shimu` (portable fail-closed `E_BAD_HEADER` across C99, WASM, and JS).
- True-Name SHA-256 ancestry set $S$ (catches aliased cycles while allowing finite self-composition over distinct shrinking bodies).
- Dual `(fn? M)` + `map["apply"]` Machine applicability (supports stateful multi-layer Machine towers like `spell0`).
- Composable `sea/mount` driver stack (keeps `boot.shimu` transport-blind).
