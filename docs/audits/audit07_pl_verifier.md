# Cold Audit #7B — Hostile-Skeptic PL Theory & C99 Runtime Audit

*Auditor: Cold PL Verifier 7B (`f7e2edd2-2725-417c-82f9-f599c5f40e5e`)*
*Quarantine respected: `audits/` never accessed. Inspected `05`, `11`, `14`, `scratch_01_engine_v2.js`, `exp12`, `exp15`, `exp19`, and real `src/c/00_core.c`. All reproducers executed live via `node` and `gcc`.*

---

## 1. Overall PL Soundness Score & Verdict

- **Overall PL Soundness Score:** **`4.5 / 10`**
- **Verdict:** **`BLOCKED`**

While the generative record/union type system (`T_RECORD_TYPE`, `T_RECORD`, `T_UNION_TYPE`, `type/ref` cycle/depth guards) and `try/finally` hook bracketing are solid, `scratch_01_engine_v2.js` still suffers from **complete fuel-sandbox defeat** (1-line `NaN` fuel poisoning permanently disabling both `maxSteps` and `maxAllocBytes`, capability-free unmetered WASM execution, `try/finally` swallowing `E_FUEL_ALLOC`, and 10 single-call CPU hangs + uncharged map/CoW/pre-alloc OOM bypasses), **structural hygiene failures** in its `#\`` implementation, an unconditional `ReferenceError` in `sys/cap?`, widespread raw JS `TypeError`/`RangeError` escapes, and **real ABI/`Env` mismatches** between `Doc 11 §3` + `exp19` and real `src/c/00_core.c`.

---

## 2. Findings

### CRITICAL

- **C1 (`NaN` Fuel-Counter Poisoning):** `audio/synth` coerces `sample_rate`/`duration_ms` with `Number(...)` without `reqT(..., 'int')`. Passing `"poison"` calls `chargeAlloc(NaN)` / `chargeStep(NaN)`; `NaN <= 0` is `false`, poisoning `stepsUsed` and `allocBytesUsed` to `NaN` so `>` checks are `false` forever. Caught by Shimu `try`/`catch`, leaving BOTH limits disabled.
  - **Fix:** Validate `audio/synth` fields via `gi`/`reqT`; reject `!Number.isFinite(n) || n < 0` in `chargeStep`/`chargeAlloc`; fail CLOSED (`!(stepsUsed <= maxSteps)`, `!(allocBytesUsed <= maxAllocBytes)`).
- **C2 (Unmetered, Capability-Free Raw WebAssembly):** `wasi/run-bytes` and `wasm/*` (`2136-2254`) do not call `reqCap('wasm')`, do not charge linear memory pages or `fd_write` buffers, and do not meter WASM loops (allocated 16 MiB under `maxAllocBytes: 1024`; ran 50M WASM loop iterations under `maxSteps: 20`).
  - **Fix:** Gate `wasm/*` & `wasi/run-bytes` behind `reqCap('wasm')` (default-denied when omitted or when fuel limits are active), wrap `WebAssembly.*` errors in `ShimuError`, charge `fd_write` / memory bytes.
- **C3 (`try`/`finally` with `return`/`break` Swallows `E_FUEL_ALLOC`):** `finally` runs on fuel exhaustion and a non-allocating `(return 42)` / `(break 99)` throws `CtrlSignal`, replacing the fuel error.
  - **Fix:** Throw `FuelError extends ShimuError` and bypass BOTH `catch` and `finally` on `FuelError` (and do not catch raw internal JS `Error`s in user `catch`).
- **C4 (10 Live Single-Call `maxSteps` CPU-Hang Bypasses):** `gfx/loop` headless `while (win.open)` (infinite hang in 8 steps!), `math/comb`/`math/perm` unbounded BigInt loop, `gfx/ellipse` unclipped O(`rx*ry`), `str/distance` O(`m*n`), `glob/match?` O(`|pat|*|txt|`), `str/last-index-of`/`str/rsplit-once` O(`n*m`), exponential shared-DAG `deepEq`/`emitXmlNode`/`dom/render` (`dom/render` skips `mkStr`!), `audio/mix`, and O(N²) `list/unique`/`set/*` on non-scalars.
  - **Fix:** Charge `_noteStep()` / `_noteAlloc()` across all 10 paths; clip `gfx/ellipse` to `fb.h` using `Math.sqrt`.

### HIGH

- **H1 (Uncharged Map Builders, CoW Clones, and Pre-Allocation OOM Bombs):** `map/from-entries`, `zip-map`, `select-keys`, `jsToVal` (`json/parse`), `map/compact..rename-keys`, `list/frequencies-by`, `list/index-by`, `union/variants` mutate `m.v.set(...)` uncharged; `MapVal.get v()` / `ListVal.get v()` CoW clones uncharged (1M entries cloned under `150 KiB` cap); `str/template`, `str/indent`, `str`, `concat`, `list/flatten`, `list/flatten-deep` hit V8 `RangeError: Invalid string length` before `mkStr`/`mkList`.
  - **Fix:** Charge inside `MapVal.get v()` & `ListVal.get v()`, route map writes through charging helper `mapSet`, pre-check output sizes before `.join`/`.replace`/`.flatMap`.
- **H2 (Structural Bawden & Rees `` #` `` Hygiene Breakdowns):** Pre-pass special-form binder renaming fails on: (1) compositional user-defined binding macros (`my-let` -> `unbound hygienic symbol` / `999`), (2) implicit-`do` `def` inside `let`/`fn`/`defn`/`for`/`loop`/`when`/`unless`/`try`/`cond`, (3) macro-defining macros (`qd > 0` loses `+` hygiene and `a` renaming), (4) standalone recursive `defn`, mutual `let`, wrapped recursive `let`, nested `do`, forward `def` in `do`, and (5) existing `_gsId` captured by `localMap` and stripped by `syn-close`.
  - **Fix:** Replace brittle special-form pre-pass renaming with **per-expansion stamped syntactic closures** (`{ t: 'syn-closure', sym, env: defEnv, stamp: expId }`) whose key (`\0sc:<stamp>:<sym>`) is preserved through `symKeyOf` and looked up in current `env` BEFORE falling back to `sc.env` — solving ALL 5 cases uniformly!
- **H3 (`valScalarKey` Ignores `_gsId`):** `case 'sym': return 'Y:' + v.v;` causes `list/unique`, `set/subset?`, `set/disjoint?` to disagree with `=` on gensyms.
  - **Fix:** Include `_gsId` in `valScalarKey`.
- **H4 (C99 Parity Blueprint `Doc 11 §3` + `exp19` vs Real `src/c/00_core.c`):**
  1. Real `00_core.c` `T_SYM` shares `u.str` (`{ char *s; uz len, cap; u64 hash; }`), NOT a separate `u.sym` aliasing `len`/`cap` and dropping `u64 hash` -> use `struct { char *s; uz len, cap; u64 hash; u32 gs_id; } sym;` (40 B <= 48 B `u.map`, preserving `sizeof(Val) == 72` AND `SS`/`SL`/`hash` offsets!).
  2. Real `00_core.c` `Env` is multi-binding inline `ikeys` + heap `keys`/`vals`/`khashes`/`ht` (not a 1-binding linked list) -> needs parallel `ikey_gs_ids` / `key_gs_ids`, mixing `gs_id` into `khashes`/`ht`, freeing `key_gs_ids` in Pass 2, and `ext_b` accounting.
  3. Missing `span.file` storage design in 72 B `Val` (e.g. `u8 mod_id` table or side table).
  4. `exp19` omits Pass 1 `VF_MARK` filter, freelist recycling, full string `live` recount, and `T_TYPE_CONTRACT` GC test.

### MEDIUM

- **M1:** `sys/cap?` (`line 4441`) calls undefined `hasCap` -> raw `ReferenceError` (should be `capAllowed`).
- **M2:** Widespread raw JS `TypeError`/`RangeError`/`WebAssembly.CompileError` escapes on missing args (`not`, `type-of`, `macroexpand*`, `assoc-in`, `if`/`when`/`while`/`cond`/`->`, etc.), `audio/*` NaN-to-BigInt, `wasm/mem-read` bounds, and uncapped recursion depth in `parseForm`, `deepEq`, `valToBytesArr`, `valToJsonBytesArr`, `assocInRec`, `emitXmlNode`, `list/flatten-deep`.
- **M3:** `macroexpand-all` corrupts `cond` `else`, self-recursive `defn`, recursive `let`, sequential `do`/`def`, and `->`/`->>`.
- **M4:** C99 vs JS special-form parity (`if-let`/`when-let`/`case`/`KW_SYN_QUASIQUOTE`) and `import` using `evalNode` instead of `evalTopLevel`.

### LOW

- `fn/info` hardcodes `'gensym'` vs Doc 11 claim; dead `test-nested-sp` in `exp12`; `ast/span` dropped on reader shorthands; `deepEq` pointer equality on `type/ref`; `defined?` missing `SHADOW_SENTINEL` check.
