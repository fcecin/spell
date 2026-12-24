# Cold Audit #6B — Independent PL Soundness Gate

*Auditor: Cold PL Verifier 6B (`a1cc7445-0612-4ee7-85e0-16dbfe6b812d`)*
*Scope inspected: Strictly `05-RING3-SHIMU-METAPROGRAMMING.md`, `11-RING3-PL-IMPL-LAB.md`, `experiments/exp12_shimu_pl_lab.mjs`, `experiments/scratch_01_engine_v2.js`, and `src/c/00_core.c` (lines 195–265 and 410–580). Quarantine respected. All reproducers executed live via `node`.*

---

## 1. Verdict & Score
- **PL Soundness Score:** **`5.5 / 10`** — **`BLOCKED`** on remaining concrete fuel/hygiene/C99-blueprint bugs (all surgical fixes, zero redesign needed).

---

## 2. Verified Findings

### CRITICAL
- **C1 (`maxAllocBytes` bypassed via `assoc` on `MapVal`, empty `mkMap()` builders, and `gfx/loop` `tick` outside `withFuelHook`):**
  - `(def m (map)) (for (i (range 20000)) (set! m (assoc m i i)))` → `allocBytesUsed: 512` (`maxAllocBytes: 10240`).
  - `map`, `map/merge`, `list/group-by`, `list/frequencies`, `map/from-entries` call `mkMap()` empty then mutate `m.v.set(...)` without charging.
  - Browser `gfx/loop` calls `callFn` inside `requestAnimationFrame` outside `withFuelHook` (`_activeAllocHook === null`).
  - **Fix:** Charge per-entry in `assoc` (`MapVal`), `map`/`map/merge`/`list/group-by`/`list/frequencies`/`map/from-entries`, and wrap `gfx/loop`'s `tick` in `withFuelHook(...)`.

### HIGH
- **H1 (`maxSteps` & pre-allocation bypassed across `gfx`/`audio`/`bytesIndexOf`):**
  - `(let ((fb (gfx/fb 1 1))) (gfx/circle fb 0 0 20000000 "red") 1)` hung V8 > 10 s; `gfx/line` 10M took 74 ms (`14` steps); `str/replace` $O(|s|\cdot|old|)$ via `bytesIndexOf` took 2.9 s (`28` steps); `audio/seq`/`audio/synth`/`gfx/to-bmp`/`gfx/to-ppm` allocated huge buffers before charging or skipped `chargeStep`.
  - **Fix:** Clip `gfx/circle`/`line`/`ellipse`/`poly` to fb bounds + charge step; charge step periodically in `bytesIndexOf`, `audio/synth`, `audio/seq`, `audio/mix`, `gfx/*`; pre-charge `audio/seq`, `audio/mix`, `audio/wav-*`, `gfx/to-bmp`, `gfx/to-ppm`, `gfx/to-ansi` before allocating JS arrays.
- **H2 (`evalSynQuasiquote` 6 edge cases + `for` range fast-path):**
  1. Header/clause unquote & splicing (`#`(let ,bs ,@body)`, `#`(let (,@bs) ,@body)`, `#`(fn ,ps ,@body)`, `#`(fn (,@ps) ,@body)`, `#`(for ,sp ,@body)`, `#`(cond ,@cs (else "d"))`, `#`(try ,e ,@cs)`).
  2. `#`(quote ,x)` / `#`'(a ,x)` returned literal `(unquote x)` instead of evaluating `,x` while keeping plain symbols raw (`inQuote` flag).
  3. `unquote-splicing` at `qd > 0` did not decrement `qd`.
  4. Recursive `let` inside `#`` (`(let ((f (fn (n) ... (f (- n 1))))) (f 5))`) captured outer `f` instead of local `f`.
  5. `do` eager pre-scan broke `(do (def old x) (def x 20) (list old x))` (must rename `def` sequentially on encounter; pre-scan only `defn`/`defmacro`).
  6. `for` range fast-path (`:5104`) called `envGet(env, seqExpr.v[0].v)` instead of `symEnvKey(seqExpr.v[0])` (ignored `_gsId` shadowed `range`).

### MEDIUM
- **M1:** `macroexpandAll` inserts `NIL` into `shadow` (conflating shadowed local with bound-`nil` in `macro/resolve`) AND has no recursion depth cap -> use private `SHADOW_SENTINEL = Object.freeze({})` and enforce `depth <= maxEvalDepth` + `chargeStep()`.
- **M2:** `macro/resolve` grants full dynamic read access to caller's lexical frame (`(macro/resolve 'secret)`) -> document explicitly as trusted-macro reflection (or restrict to passed arguments / top-level bindings).
- **M3:** `assoc-in` and `update-in` silently turn `T_RECORD` into a plain `map` -> add `record` branches calling `assocRecord` / `reqRecordKey`.
- **M4:** `import` exports internal `\0gs:<id>` keys and omits `resolved` `fileName` to `parseProgram` -> filter `!k.startsWith('\0gs:')` and pass `resolved`.
- **M5:** Five builtins (`type/check`, `record/define`, `record/name`, `fields`, `union/define`) throw raw JS `TypeError` on missing args -> check `xs.length` and throw `ShimuError`.
- **M6:** `11-RING3-PL-IMPL-LAB.md` §3 C99 blueprint omissions (header/72B/GC Pass 1/`g_gc_bytes` claims verified exact!):
  1. Pass 2 must also free `rtype.name`, `rtype.fields[i].name`, `utype.name`, `utype.vnames[i]`.
  2. Extra `g_gc_stress = 1` roots: `vm` & returned `val` in `record_make`, `rec`/`val` in `assoc_record`, `contract`/`val` in `checkTypeContract`, and `defEnv`/`evalEnv`/maps/partial `out[]` in `evalSynQuasiquote`.
  3. C99 `_gsId` representation: cannot prefix `\0gs:` in `strcmp`-based C strings; add explicit `u32 gs_id` or non-NUL tagged interned sentinel/length-prefixed `memcmp`.
  4. `sc.sym` ownership: `strdup` (owned & freed in Pass 2) vs borrowed interned pointer must be explicit.

### LOW
- `valToBytesArr` modulo-4096 check can be jumped over by multi-byte writes (use threshold counter); `escapeBytesToArr` in `valToJsonBytesArr` should charge `u8.length`; `suggestSymbol` should skip `\0gs:` keys; `deepEq` on `type-contract` should normalize `"int"` vs `'int`; `fn/info` should preserve gensym display name (`v`) instead of generic `gensym`; `try` line 5152 should accept `syn-closure` matching `symKeyOf`; `parse` optional `fileName`; note 20/12-bit line/col saturation in Doc 11 §3.
