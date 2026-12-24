# 05 — Ring 3 (`shimu`): Serious Metaprogramming & First-Class Reflection (Hardened v5)

*Hardened v5 · Incorporates Cold Audits #3A, #3B, #5B, #6B, #7B, AND #8B · Verified live across 113 PL assertions in [`11-RING3-PL-IMPL-LAB.md`](./11-RING3-PL-IMPL-LAB.md), [`experiments/exp12_shimu_pl_lab.mjs`](../../lab/exp12_shimu_pl_lab.mjs), and [`experiments/exp19_c99_val_layout_and_gc_probe.c`](../../lab/exp19_c99_val_layout_and_gc_probe.c).*

---

## 1. Core Decision: One Unified `shimu` Language, Zero Forked Toy Lisps

We **never** ship a second ad-hoc browser Lisp and **never** split `src/web/01_engine.js` into "core" vs "full". We ship **ONE canonical `01_engine.js` CAS bundle** (`49.8 KiB` baseline → `61.5 KiB` gzip-9 with full Phase A + Phase B reflective PL, Layered-Mark Chain Syntactic Closures, and bulletproof `FuelError` dual fuel; `0` mutable module globals; `5.72 ms` cold V8 load) and evolve real `shimu` cleanly across C99 (`src/c/`) and JS (`src/web/01_engine.js`).

---

## 2. The Five Real PL Upgrades (Hardened Against All Audit #5B Reproducers)

### Upgrade 1 — Native Generative `T_RECORD_TYPE` & `T_RECORD`
- **`T_RECORD_TYPE` (`record/define`):** Mints a generative, lexically-bound type descriptor (`nextTypeId++`, zero global `*TYPES*`). Validates valid UTF-8 `str` field names, valid type contracts, and `default-thunk` (`nil` = absent; non-nil must be `fn?`) eagerly at `record/define` time.
- **`T_RECORD` (`record/make`):** Immutable `(td, slots[])` (stored as `Val **slots; uz len;` in C99 — zero `sizeof(Val)` growth!).
  - `(record? r)` is `true`, `(map? r)` is `false`, nominal equality `(= a b)` iff `a.td.id == b.td.id` and slots match pairwise (`Meters(5) != Seconds(5)`).
  - `get`, `has?`, `assoc`, `update`, `get-in`, `empty?`, `len`, `keys`, `vals` all work cleanly on records, requiring valid UTF-8 `str` keys (preventing non-string coercion and lossy `U+FFFD` collisions). `dissoc` errors cleanly (use `record->map`).
  - `(fields td-or-r)` returns ordered field descriptor maps (`name`, `type`, `has-default?`, `meta`).

### Upgrade 2 — Compositional Type Algebra & Bounded Recursive Unions (`defunion`)
- Primitives (`any`, `nil`, `bool`, `int`, `str`, `sym`, `list`, `map`, `fn` [matching both `fn` and `builtin`], `record`), nested `T_RECORD_TYPE`, `(type/list-of T)`, `(type/map-of "str"|"any" V)` (matching Shimu's string-keyed maps), `(type/maybe T)`, `(type/ref thunk)`, and tagged `T_UNION_TYPE` (`union/define`).
- **Hard cycle & depth guard:** `checkTypeContract` enforces `MAX_TYPE_DEPTH = 64`, active-`ref` cycle detection (`E_TYPE_CYCLE` — eliminating stack overflow / C99 SIGSEGV on `(def Self (type/ref (fn () Self)))`), and `chargeStep()` per recursive step.

### Upgrade 3 — Layered-Mark Chain Syntactic Closures (`#``) + Unforgeable Gensyms
- Plain `` ` `` stays 100% backwards-compatible.
- Hygienic **`` #` ``** (`syn-quasiquote`, Audit #7B-H2 & #8B-C3 architecture — full Kohlbecker/Dybvig/Flatt multi-level hygiene in ~55 LOC!):
  - Every `` #` `` evaluation allocates a fresh monotonic expansion `stamp = ++synStampCounter`. Plain symbols become `{ t: 'syn-closure', sym, _gsId: 0, marks: [stamp], env: defEnv, prev: null }`; existing `syn-closure`s re-entered by an inner generated macro append the new `stamp` onto `marks` and link `prev: node` (preserving every outer expansion's `defEnv` while giving each recursive invocation its own distinct binding key!).
  - **Binding & Lookup Semantics:** Binding a `syn-closure` in ANY form (`let`, `loop`, `fn`, `defn`, `defmacro`, `for`, `catch`, `do`, or userland `(my-let ...)`) binds `\0sc:<marks.join('.')>:<sym>` (or `\0gs:<id>`). Resolving checks current `env` FIRST, then checks `sc.env` using `sc.prev`'s key, then recurses down `sc.prev`!
  - **Clean quote/data preservation:** Tracks a `qqStack` (`'qq'` vs `'sqq'`) so plain `` ` `` inside `` #` `` keeps data symbols raw while `,v` pops back out to macro scope; honors `quote` (`inQuote = true`) at **ANY** `qd`; exposes ONLY `node.v[1]` on root `(def x rhs)` (never RHS!); assigns a fresh `marks: [++synStampCounter]` in `(syn-close 'x)`!
  - **Uniformly solves EVERY multi-level hygiene case:** recursive macro-defining macros (`def-nest` → `(1 (2 (3 0)))`), first-class macros escaping macro-generated `let` (`outer`/`inner` → `10`), `def-adder` (`15`), nested `quote` & plain `` ` `` inside `` #` ``, root `def-inc-x` (`11`), `syn-close` as binder (`(99 10)`), compositional `my-let`, implicit-`do` `def`, mutual `let`, nested `do`, forward `def`, zero top-level macro leak, and unforgeable `_gsId` auto-gensyms (`valScalarKey` honoring `_gsId`)!
  - **Unshadowable special forms (`kw_id != KW_NONE`):** Both `evalNode` and `evalTopLevel` keep special forms unshadowable, preserving 100% baseline & C99 (`src/c/30_eval_cli.c:404`) parity!
- **`(macro/resolve sym [not-found])`:** Strictly inspects `callSiteEnvStack[top]` with `SHADOW_SENTINEL` and optional `not-found` sentinel.
- **Scheme-`begin` top-level `do`-splicing:** Works uniformly in top-level `run` AND `import` (`evalTopLevel`).

### Upgrade 4 — Complete Reflection & Introspection Kit
- **`(to-sym s)`** rejects control chars (`<= 0x20`, `0x7F`), NUL, parens/quotes, numbers, and `nil`/`true`/`false`.
- **`(macroexpand-1)`**, **`(macroexpand)`** (limit 200), and **`(macroexpand-all)`** (shared `expandBodyForms` tracking implicit-`do` sequential `def`/`defn` shadowing across `do`/`let`/`loop`/`for`/`fn`/`defn`/`catch`/`cond` + `->`/`->>`, skips `quote`/`quasiquote`/`syn-quasiquote`/`defmacro`, cumulative step cap `2000` -> `E_MACRO_STEPS`, depth cap `maxEvalDepth`).
- **`(fn/info f)`** (`kind`, `name`, `params` preserving original `paramNames`, `variadic?`, `doc`, `span`, `body`).
- **`(ast/span form)`** (`{ file, line, col }` attached to lists, strings, AND reader shorthands `'`/`` ` ``/`,`; bit-packed 20-bit line / 12-bit col in C99 `u32 line` + `u8 mod_id` with `>= 255` guard keeping `sizeof(Val) == 72 B`!).

### Upgrade 5 — Fail-Closed Dual-Fuel Metering (`FuelError`) & Per-Island Confined Workers
1. **Zero mutable module state across VMs** (synchronous `_activeAllocHook` / `_activeStepHook` restored in `finally`).
2. **Unforgeable `FuelError extends ShimuError`:** `chargeStep` and `chargeAlloc` fail closed on non-finite/negative inputs; `FuelError` rethrows untouched through `json/parse`, `jwt/decode`, and `json/valid?`, and bypasses BOTH `catch` AND `finally` (including faults thrown *inside* `catch`, plus an explicit fuel-exhausted re-check before `finally` runs!).
3. **Capability-gated WASM:** `wasm/*` and `wasi/run-bytes` require `reqCap('wasm')`, denied by default whenever fuel metering is active (`allowWasmWithFuel: false`), wrapping native `WebAssembly` errors into `ShimuError`.
4. **Comprehensive Allocation & CPU Metering (All 113 PL Assertions Passing in `exp12` v5!):** Centralized `chargeAlloc` & `chargeStep` across core constructors, `ListVal`/`MapVal` CoW clone & delta-chain replay, `valToBytesArr` upfront `str`/`sym` charges, `str`/`str/join` incremental loops, all map builders (`map/from-entries`, `zip-map`, `select-keys`, `map/diff`, `map/filter`, `map/deep-merge`, `json/merge-patch`, `jsToVal`, `list/frequencies-by`, `list/index-by`, `union/variants`), `gfx/*` (`fb`, `fillRect`, safe-int `line` + thickness, `circle`, `ellipse`, `poly`, `blit`, `text`, `to-ansi`, `loop`), `audio/*` (validated `synth`, `mix`, MIDI range-checked `note->hz`), `list/window`, `set/*`, `list/unique`/`distinct-by`, `deepEq`, `emitXmlNode`/`dom/render`, `sha1`/`sha256`/`sha512`/`ed25519`/`pbkdf2-sha256` outer blocks, `parseProgram`, `json/valid?`, `suggestSymbol` (`<= 48` C99 cap), `checkTypeContract`, plus clean `ShimuError` arity/depth guards across all builtins!
5. **Sync `evalNode` + Non-Blocking Callbacks + Userland `(async/do ...)` CPS Macro:** Zero async VM tax; 100% C99 parity.
