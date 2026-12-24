# Cold Audit #5B — Pre-Implementation PL Soundness Gate (`shimu` Ring 3)

*Auditor: Cold PL Theorist & Compiler Engineer (`b671df53-b722-4798-8d7f-a7572688321e`)*
*Scope: `05-RING3-SHIMU-METAPROGRAMMING.md`, `11-RING3-PL-IMPL-LAB.md`, `experiments/exp12_shimu_pl_lab.mjs`, `experiments/scratch_01_engine_v2.js`, and cited C99 sites (`src/c/00_core.c:140-600`, `src/c/30_eval_cli.c:230-420`). Quarantine respected (`audits/` untouched). All reproducers were executed live in-memory against `scratch_01_engine_v2.js` via Node `vm`.*

---

## 1. Overall PL Soundness Verdict: **4.5 / 10 — BLOCKED (Critical & High blockers remain)**

The **architecture** (one unified `shimu`, generative `T_RECORD_TYPE`/`T_RECORD`, tagged `T_UNION_TYPE`, Bawden & Rees syntactic closures instead of a phase tower, dual soft fuel + Worker watchdog) is right.
The **patched prototype (`scratch_01_engine_v2.js`) and C99 parity blueprint (`11-RING3-PL-IMPL-LAB.md`) are NOT sound to freeze or port yet**:

- **3 CRITICAL blockers:**
  1. Dual-fuel metering (`maxAllocBytes` and `maxSteps`) is bypassed in 1 line across >10 builtins (`gfx/fb` 64 MiB, `str/pad-left` 16.8 MiB, `str/join` 10.2 MiB, `str/replace` 10 MiB, `json/encode` 10.3 MiB, `list/repeat` 2M items, `audio/synth` 2.65M items, `gfx/to-ppm` 3.15M items, `crypto/pbkdf2-sha256` 50k+ iters, empty `(for ...)`).
  2. `#\`` (`evalSynQuasiquote`) + `syn-closure` is structurally broken for non-auto-gensym binders, `set!`/`fn`/`defmacro`/`cond`/`try`/`defined?`/`quote`, nested quasiquotes (`qd`), and special-form shadowing (plus breaks JS↔C99 parity).
  3. Unbounded recursive `type/ref` cycles cause native stack overflow (`RangeError` in JS, **unrecoverable SIGSEGV in C99**).
- **6 HIGH blockers** covering `macroexpand-all`, auto-gensym collision, `macro/resolve` ambiguity/phase confusion, `record/define` validation + lossy UTF-8 key collisions, `do`-shadowing in `evalTopLevel`, and 4 factual errors/GC hazards in the C99 blueprint.

Do **not** port `scratch_01_engine_v2.js` verbatim into `src/web/01_engine.js` or `src/c/`.

---

## 2. Concrete Findings

### CRITICAL

#### C1. Massive `maxAllocBytes` & `maxSteps` Dual-Fuel Bypasses
Only `str`, `str/repeat`, `concat`, `record/make`, `assoc` (record only), `evalNode`, and `while` were wired (`scratch_01_engine_v2.js:1065,1277,1445,1544,4429,4710,4831`). Live reproducers with `maxAllocBytes = 1 MiB`:

| Reproducer | Actual Output / Work | Reported `allocBytesUsed` | `stepsUsed` | Site (`scratch_01_engine_v2.js`) |
|---|---|---:|---:|---|
| `(gfx/fb 4096 4096)` | **64 MiB** `Uint32Array` | `0` | `9` | `:2492` |
| `(let ((fb (gfx/fb 1024 1024))) (len (gfx/to-ppm fb)))` | **3,145,745** `Val` objects | `0` | `10` | `:2832` |
| `(str/len (str/pad-left "x" 16777216 "A"))` | **16.78 MiB** string | `0` | `7` | `:3489` |
| `(len (audio/synth (map "duration_ms" 120000 "sample_rate" 22050)))` | **2,646,000** `Val` objects | `0` | `10` | `:2210` |
| `(def s (str/repeat "A" 1024)) (def xs (list/repeat 10000 s)) (str/len (str/join "" xs))` | **10.24 MiB** string | `1024` | `18` | `:1344`, `:1586` |
| `(def a (str/repeat "a" 10000)) (def b (str/repeat "b" 1000)) (str/len (str/replace a "a" b))` | **10.00 MiB** string | `11000` | `17` | `:1393` |
| `(def xs (list/repeat 100000 (str/repeat "a" 100))) (str/len (json/encode xs))` | **10.30 MiB** JSON string | `100` | `13` | `:1710` |
| `(len (list/repeat 2000000 1))` | **2,000,000**-slot array | `0` | `8` | `:1586` |
| `(len (range 1000000))` | **1,000,000**-slot array | `0` | `5` | `:1550` |
| `(str/len (str (range 100000)))` | **588,891 B** string | `16` | `9` | `:1277` (flat `16` for non-str) |
| `(def s (str/repeat "😀" 400000))` | **1,600,000** UTF-8 B | `800000` | `15` | `str/repeat` uses UTF-16 `.length` |
| `(len (str/to-bytes (str/repeat "a" 500000)))` | **500,000** `Val`s | `500000` (from `str/repeat` only) | `10` | `:1454` (`u8ToVal`) |
| `(len (crypto/pbkdf2-sha256 "p" "s" 50000 32))` | 50k HMAC-SHA256 iters (cap 1M!) | `0` | `8` | `:1767` |
| `(for (i (range 1000000)))` | 1M loop iterations | `0` | `2` | `:4863` |
| `(type/check (type/list-of "int") (list/repeat 50000 1))` | 50k element checks (`maxSteps=100`) | `0` | `~6` | `:4343` |

Also uncharged: `list/flatten`, `list/flatten-deep` (also unbounded recursion), `list/reverse`, `list/slice`, `list/zip`, `list/transpose`, `list/chunk`, `list/window`, `str/split`, `str/chars`, `str/lines`, `str/template`, `str/shell-split`, `map`, `assoc` (map CoW clone), `map/merge`, `map/deep-merge`, `json/parse`, `json/merge-patch`, `xml/emit`, `dom/render`, `b64/decode-bytes`, `hex/decode-bytes`, `bytes/xor`, `wasm/mem-read`, `audio/seq`, `audio/mix`, `audio/wav-decode`, `gfx/to-bmp`, `gfx/to-ansi`, `record->map`, `fields`, `parse`.

**Fix:** Centralize `chargeAlloc` inside the core constructors (`mkList`/`mkListOwn` = `len*ptr`, `mkMap`/`new MapVal` = `size*entry`, `mkStr`/`mkStrFromBytes` = byte length, `u8ToVal` = `len*ptr`, `gfx/fb` = `w*h*4`, `audio/*` = `ns*ptr`, `json/encode`/`valToBytesArr` charge incrementally *inside* the loop so it fails before materializing 10 MiB!). Use UTF-8 byte length (not UTF-16 `.length`) for `str`/`str/repeat`. Call `chargeStep()` in `for` loop headers, `checkTypeContract` per element, `crypto/pbkdf2-sha256` per iteration, and `list/*`/`map/*`/`set/*` O(N)/O(NM) loops.

#### C2. `#\`` (`evalSynQuasiquote`) + `syn-closure` Breaks Core Forms, Binders, Nested `#\``, and JS↔C99 Parity
`evalSynQuasiquote` (`:4612-4634`) wraps every non-`#` symbol in `{ t: 'syn-closure', sym, env: defEnv }` regardless of syntactic position, while special forms handle `syn-closure` inconsistently (`def`/`defn`/`let` strip via `symNameOf`, everything else rejects or misbehaves):

- `#\`(let ((tmp ,x)) (+ tmp 1))` → `ShimuError: unbound hygienic symbol: tmp` (`:4619`).
- `(def a 999) (defmacro m (x) #\`(let ((a ,x)) a)) (m 7)` → **`999`** (silently ignores local `let` binder `a=7`, reads global `a=999`, because `symNameOf` strips the binder while body `a` stays closed over `defEnv`!).
- `#\`((fn (tmp) (+ tmp ,x)) 10)` → `fn param: expected sym, got syn-closure` (`:4745`).
- `#\`(do (defmacro m () 1) (m))` → `defmacro: expected sym, got syn-closure` (`:4756`).
- `#\`(set! val (+ val 1))` → `set!: expected sym, got syn-closure` (`:4739`).
- `#\`(cond ((= ,x 1) "one") (else "other"))` → `unbound hygienic symbol: else` (`:4788`).
- `#\`(try ,expr (catch e# e#))` → `try: expected (try expr [(catch sym handler...)] ...)` even **with** auto-gensym `e#` (`:4946`, checks `t === 'sym'`).
- `#\`(defined? +)` → `defined?: expected (defined? sym)` (`:4814`).
- `#\`(quote hello)` → returns a `syn-closure`, NOT a `sym`; `(= (m-sym) 'hello)` is **`false`**.
- **Missing quasiquote depth (`qd`) tracking** (unlike C99's `qq_expand_d`): `(defmacro def-adder (name n) #\`(defmacro ,name (x) #\`(+ ,x ,,n)))` fails with `unbound symbol: x`; `#\`\`(+ ,x ,,x)` fails with `unbound symbol: unquote`.
- **Special-form dispatch bug + C99 divergence (`:4725-4727`):**
  - If `defEnv` binds `let` (e.g. `(let ((let (fn (& xs) "HIJACKED"))) (defmacro m (x) #\`(let ((v# ,x)) v#)) (m 42))`), `envGet(head.env, head.sym) !== null` treats `let` as a function call → `unbound symbol: __v_1`.
  - Worse, `head.t === 'sym' ? (envGet(env, head.v) === null ? head.v : null)` silently changed baseline Shimu semantics so `(let ((if (fn (c a b) "CALLER-IF"))) (if true 1 2))` returns `"CALLER-IF"` — directly contradicting C99 `src/c/30_eval_cli.c:404` (`items[0]->kw_id != KW_NONE`, which ignores `env` shadowing!).

**Fix:** Keep special-form keywords (`kw_id != KW_NONE`) **unshadowable** in both JS and C99 (matching baseline Shimu & C99), track `qd` depth in `evalSynQuasiquote`, stop closing inside `quote` / `catch` / `finally` / `else`, auto-rename non-`#` local binders inside `let`/`fn`/`defn`/`for`/`loop`/`catch` consistently across binder + body, and use `syn-close` only for free references. Fix `05` §2 Upgrade 3 doc (`,expr` evaluates in macro body's `evalEnv`, not `caller.env`).

#### C3. Unbounded Recursive `type/ref` Cycle Crashes VM (SIGSEGV in C99)
`checkTypeContract` (`:4343-4383`) has zero recursion depth limit, zero cycle guard, and zero `chargeStep()`.
```shimu
(def Self nil)
(set! Self (type/ref (fn () Self)))
(type/check Self 42)
;; => RangeError: Maximum call stack size exceeded (native SIGSEGV in C99!)
```
Same for mutual recursion `A -> B -> A`.

**Fix:** Track `typeDepth <= 64` AND a visited `(contract, val)` pair set (or `contract` set while evaluating `ref` before inspecting a child value), plus `chargeStep()` on each recursive step.

---

### HIGH

#### H1. `macroexpandAll` Corrupts `for`/`loop`/`try`/`defmacro` and Has No Cumulative Step Cap (`:4666-4689`)
- `(macroexpand-all '(for (one (list 1)) one))` → `(for 1 one)` (destroys binding pair!).
- `(macroexpand-all '(loop ((m (m))) (m)))` → `(loop (999) 999)` (destroys binding syntax!).
- `(macroexpand-all '(try (m) (catch m (m))))` → `(try 999 (catch m 999))` (ignores `catch` shadowing!).
- `(macroexpand-all '(defmacro foo (x) (one)))` → `(defmacro foo (x) 1)` (expands macro body ahead of time!).
- `(macroexpand-all '(wrap-fn 5))` where `wrap-fn` uses `#\`(fn (inc1) (inc1 ,x))` misses `syn-closure` binders.
- Expands macros inside `quasiquote` / `syn-quasiquote` templates.
- No cumulative step budget (`(dup 25)` → $2^{25}$ expansions).

**Fix:** Handle `syn-closure` binders via `symNameOf`, add lexical scope tracking for `for`/`loop`/`try`/`catch`/`defmacro`, skip `quote`/`quasiquote`/`syn-quasiquote` (except `unquote`), and pass a shared cumulative step counter (`<= 2000` or `chargeStep()`).

#### H2. Auto-Gensym `x#` Uses Ordinary Interned Symbols (`__x_N`) — User Capture Bug (`:4614-4617`)
`(let ((__t_1 999) (y 42)) (swap __t_1 y) (list __t_1 y))` → `(999 42)` (captured caller's `__t_1`!).

**Fix:** Mint unforgeable fresh symbols (`gensym_id != 0` never matching parsed symbol names).

#### H3. `macro/resolve` Ambiguity, `syn-closure` Escape Hatch, and Runtime/AOT Phase Split (`:4502-4507`)
- Returns `NIL` for both "unbound" and "bound to `nil`".
- Passing a `syn-closure` resolves in `xs[0].env` instead of `callSiteEnvStack[top]` (cross-macro private `_var` read escape).
- `T7` local-`let` `macro/resolve` only works at runtime lazy expansion, NOT under ahead-of-time `macroexpand-all`.

**Fix:** Optional default arg `(macro/resolve sym [not-found])` (or `macro/bound?`), resolve strictly in `callSiteEnvStack[top]`, and document interpreter-phase vs AOT boundary clearly.

#### H4. `record/define` Missing Validation, `default-thunk: nil` Crash & Lossy UTF-8 Key Collisions (`:4396-4450`)
- `"default-thunk" nil` is JS-truthy (`NIL`) → crashes `callFn(NIL)`.
- Unvalidated `f.type` & `f.default_thunk` at `record/define` time.
- `valToStr` coerces non-string keys (`1`, `nil`, `'a`) on `get`/`has?`/`assoc`.
- Lossy `bytesToStr(rawKeyToBytes(rk))` collides invalid UTF-8 bytes `0xFF`/`0xFE` as `U+FFFD`.

**Fix:** Require valid UTF-8 `str` keys on records (rejecting non-strings cleanly), treat `NIL` `default-thunk` as absent, validate `fn?` on `default-thunk` and valid contract shape on `type` at `record/define` time.

#### H5. `evalTopLevel` Bypasses `do` Shadowing (`:5018-5030`)
Match `evalNode`'s special-form rule (`do` unshadowable in both `evalTopLevel` and `evalNode`).

#### H6. C99 Parity Blueprint (`11-RING3-PL-IMPL-LAB.md` §4) Contains 4 Real Memory-Safety / Correctness Errors
Verified directly against `src/c/00_core.c`:
1. **`u16 col` does NOT fit in `Val` padding** (`src/c/00_core.c:196-206`): header is 24 B with zero padding -> adding `u16 col` grows `Val` `72 B → 80 B` unless bit-packed into `u32 line` (20-bit line / 12-bit col).
2. **GC is NOT `gc_mark_val`/`gc_mark_env`:** `gc_collect_c` (`src/c/00_core.c:411-579`) uses iterative worklist (`GC_PUSH_V`/`GC_PUSH_E`) + **Pass 1 `val_release` (maintaining CoW `rc`!)** + Pass 2 `free()` + Pass 2 `live` recount.
3. **`g_gc_bytes` is LIVE bytes, NOT cumulative allocations** (`src/c/00_core.c:571` resets on sweep): add separate monotonic `g_fuel_alloc_bytes` counter (or redefine cap as live-heap cap across both runtimes).
4. **Missing GC root hazard:** `record_make` must root `td` + partially initialized `slots[0..i-1]` across `default_thunk`/`checkTypeContract` callbacks, and `call_site_env_stack` must be rooted in `gc_collect_c` (`g_gc_stress = 1`).

---

### MEDIUM & LOW
- **M1:** `type/map-of` wraps keys via `mkStrFromBytes` (broken for non-string keys; restrict to `"str"`/`"any"`).
- **M2:** `type/check "fn"` rejects builtins (`+`). Check `val.t === 'fn' || val.t === 'builtin'`.
- **M3:** `empty?`, `get-in`, `assoc-in`, `update`, `update-in` not updated for `T_RECORD`.
- **M4:** `parseProgram` multiline strings increment `line` without resetting `lineStart = i`, corrupting `col`; non-list/sym literals lack `_span`.
- **M5:** `to-sym` accepts control chars / NUL / `"123"` / `"nil"` / `"true"`.
- **M6:** Anonymous `(fn ...)` omits `_span: node._span`.
- **M7:** `json/encode` on tagged union records drops variant identity (caller/schema encodes `record/name`).
- **L1:** `deepEq` on `type-contract` uses reference equality (compare structurally except `ref`).
- **L2:** `opts.extraBuiltins` can overwrite core builtins (document clearly).
- **L3:** Align Doc 05 & Doc 11 C99 `T_RECORD` storage on `Val **slots; uz len;`.

---

## 3. Verdict: Ready for Slice 1 & Slice 5?
**Minimal?** Yes. **Ready?** Fix C1, C2, C3, and H1–H6 first (~120–180 LOC net in JS + doc edits) before writing `src/c/` or `src/web/01_engine.js`.
