# Audit 8B — Cold Adversarial PL, Macro Hygiene, Fuel Metering & C99 VM/GC Audit

## Verdict: **5.5 / 10 — BLOCKED**

Strong progress on core foundations (`chargeStep`/`chargeAlloc` NaN-immunity, default-deny WASM under fuel, generative records/unions/cycle-guarded type contracts, single-level `#`` hygiene, and 72 B `Val` union math), **but 3 Critical and 3 High empirically reproduced flaws remain** — including complete `FuelError` swallowing via `catch`+`finally` and `json/parse`/`jwt/decode`, a permanent 1-step infinite loop in `gfx/line`, multiple single-call CPU/OOM hangs, multi-level macro hygiene breakdowns in `evalSynQuasiquote`/`resolveSynClosure`/`syn-close`, raw JS `RangeError`/`TypeError` escapes, and `exp19` failing to actually implement or prove v4's `stamp` or match `src/c/00_core.c`'s `rc = 0` and `Env`/`KW_SET` invariants.

---

## CRITICAL

### C1. Complete `FuelError` Swallowing via `catch`-Thrown Faults and `json/parse` / `jwt/decode` Downgrading
- **Locations:**
  - `lab/scratch_01_engine_v2.js:5349-5364` (`try`/`catch`/`finally`)
  - `lab/scratch_01_engine_v2.js:1835-1840` (`json/parse`)
  - `lab/scratch_01_engine_v2.js:1864-1881` (`jwt/decode`)
- **Root Cause:**
  1. In `try`, `fuelFault` is only set inside the inner `catch (err)` wrapping `rest[0]`. If a `FuelError` is thrown *inside the `catch` body* (`cform.v[2..]`), `fuelFault` stays `false`, so the outer `finally` executes and `(return 42)` / `(break 99)` replaces and swallows the `FuelError`.
  2. `json/parse` (`catch (e) { throw new ShimuError('json/parse: ' + e.message); }`) and `jwt/decode` (`catch (_) { throw new ShimuError(...); }`) catch `FuelError` thrown by `jsToVal(...)` and rethrow a plain `ShimuError`. Inside `(try (json/parse j) (finally (return 42)))` (no `catch` even needed), `try` sees `!(err instanceof FuelError)`, leaves `fuelFault = false`, runs `finally`, and returns `42`!
- **Verified Reproducers:**
  ```lisp
  ;; Repro C1a (maxSteps: 500, maxAllocBytes: 1024) -> returns 42 with allocBytesUsed = 67,109,469!
  (defn f ()
    (try (error "trigger")
      (catch e (gfx/fb 4096 4096))
      (finally (return 42))))
  (f)

  ;; Repro C1b (maxSteps: 10000, maxAllocBytes: 60000) -> returns 42 with allocBytesUsed = 84,774!
  (defn f ()
    (def j (str "[" (str/repeat "1," 3000) "1]"))
    (try (json/parse j)
      (finally (return 42))))
  (f)

  ;; Repro C1c (maxSteps: 10000, maxAllocBytes: 70000) -> returns 42 with allocBytesUsed = 100,050!
  (defn f ()
    (def j (str "{\"a\":[" (str/repeat "1," 2000) "1]}"))
    (def seg (b64/url-encode j))
    (try (jwt/decode (str seg "." seg ".sig"))
      (finally (return 42))))
  (f)
  ```
- **Surgical Fix:**
  - In `json/parse` (`1839`) and `jwt/decode` (`1869, 1877`), rethrow `FuelError` untouched: `if (e instanceof FuelError) throw e;`.
  - In `try` (`5349-5364`), track `fuelFault` across *both* the `try` and `catch` bodies (or wrap the inner `try/catch` in a second `catch (e2) { if (e2 instanceof FuelError) fuelFault = true; throw e2; }` — or even simpler, check `const fuelExhausted = () => !(stepsUsed <= maxSteps) || !(allocBytesUsed <= maxAllocBytes);` in `finally` AND set `fuelFault` on any `FuelError` from either `try` or `catch`).

### C2. Permanent 1-Step Infinite Loop (`gfx/line`) & Single-Call CPU/OOM Fuel Bypasses
- **Locations:**
  - `scratch_01_engine_v2.js:2626-2640` (`gfxLine` float64 ULP infinite loop & thickness alpha-blend blowup)
  - `scratch_01_engine_v2.js:2752-2779` (`gfx/poly` scanline O(H·N log N))
  - `scratch_01_engine_v2.js:2871-2894` (`gfx/blit` scaled alpha-blend)
  - `scratch_01_engine_v2.js:1095-1109, 1181-1197` (`suggestSymbol` -> `levenshtein` quadratic hang)
  - `scratch_01_engine_v2.js:1359-1363, 1424-1443, 289` (`str` & `str/join` huge-symbol OOM bypass)
  - `scratch_01_engine_v2.js:694-740, 1898-1931` (`sha512Bytes` BigInt & `crypto/pbkdf2-sha256` `iters=1` hang)
- **Root Causes & Verified Reproducers:**
  1. **`gfx/line` permanent infinite loop (1 step!):** `2^53 = 9007199254740992` has IEEE-754 ULP = 2, so `dx = 9007199254740994 - 9007199254740992 = 2` -> `chargeStep(1)`, then `x0 += 1` remains `9007199254740992` forever!
     ```lisp
     ;; maxSteps: 50, maxAllocBytes: 4096 -> PERMANENT INFINITE LOOP (timed out 300ms+)
     (def fb (gfx/fb 1 1))
     (gfx/line fb 9007199254740992 0 9007199254740994 0 "red")
     ```
  2. **`gfx/line` thickness blowup:** `maxStepsLine` ignores `th`, so `th = 512` with semi-transparent `#ff000080` executes `512 * 512 * 512 = 134M` blends for 32 steps (`>500 ms` timeout under `maxSteps: 50`):
     ```lisp
     (def fb (gfx/fb 512 512)) (gfx/line fb 0 0 511 0 "#ff000080" 512)
     ```
  3. **`gfx/poly` scanline blowup (0 `chargeStep`):** `1x4096` fb (16 KB) + 20,000 alternating vertices runs `4096 * 20,000` iterations + 4096 sorts (`>500 ms` timeout under `maxSteps: 50`):
     ```lisp
     (def fb (gfx/fb 1 4096))
     (def pts (list/interleave (list/repeat 10000 (list 0 0)) (list/repeat 10000 (list 0 4095))))
     (gfx/poly fb pts "red" true)
     ```
  4. **`gfx/blit` scaled alpha blowup (0 `chargeStep`):** `50` blits of `128x128` at `scale=32` with alpha -> `>800 ms` timeout under `maxSteps: 500`:
     ```lisp
     (def dst (gfx/fb 512 512)) (def src (gfx/fb 128 128 "#ff000080"))
     (for (i (range 50)) (gfx/blit dst src 0 0 (map "scale" 32)))
     ```
  5. **`suggestSymbol` Levenshtein hang (0 `chargeStep`, missing C99 `<= 48` cap):** Unlike `src/c/30_eval_cli.c:364` (`nlen <= 48 && clen <= 48`), JS runs O(|a|·|b|) DP on arbitrary-length symbols! `>600 ms` timeout in 15 steps (`maxSteps: 50`):
     ```lisp
     (def s1 (to-sym (str/repeat "a" 25000)))
     (def s2 (to-sym (str/repeat "b" 25000)))
     (eval (list 'def s1 1))
     (eval s2)
     ```
  6. **`str/join` & `str` symbol OOM bypass:** `str/join` estimates only `16` bytes for non-`str` items (`1430`), `str` maps `valToBytes` before charging (`1359`), and `valToBytesArr` only checks `out.length - prev >= 1024` on entry (not inside `pushU8` for a single `sym`). Both allocate 100+ MB and time out `>500 ms` under `maxAllocBytes: 250000`:
     ```lisp
     (def sym (to-sym (str/repeat "a" 50000)))
     (def xs (list/repeat 2000 sym))
     (str/len (str/join "" xs))    ;; or (str/len (apply str xs))
     ```
  7. **`hash/sha512` & `crypto/pbkdf2-sha256` (`iters=1`) CPU hangs:** `sha512Bytes` has zero `chargeStep` (`10` calls on 200KB timed out `>800 ms` under `maxSteps: 100`). `pbkdf2-sha256` only charges inside `for (c = 1; c < iters; c++)`, so `iters = 1, dkLen = 8160` on a 200KB salt runs 255 unmetered HMAC-SHA256 passes + 51 MB typed-array churn (`458 ms` for only `13` steps!).
- **Surgical Fix:**
  - Clamp/validate `gfxLine` coords (reject or Cohen-Sutherland clip to `[-fb.w..2*fb.w]` / check `Number.isSafeInteger`), charge `gfxFillRect` (`chargeStep(Math.max(1, (area >> 8)))`), charge `gfx/poly` per scanline `chargeStep(Math.max(1, n >> 4))`, charge `gfx/blit` per row/area.
  - Cap `suggestSymbol` (`name.length <= 48 && c.length <= 48`, matching `src/c/30_eval_cli.c:364`) and skip when `cands.length` is large or charge steps.
  - Charge `valToBytesArr` *after* `pushU8` (or charge `v.v.length` for `sym`/`str` upfront) and charge `tot` incrementally inside `str`/`str/join` loops before allocating `concatU8`.
  - Charge `_noteStep(Math.max(1, total >> 7))` inside `sha256Bytes`/`sha1Bytes`/`sha512Bytes` (or per block), and charge `chargeStep(10)` + `chargeAlloc(salt.length)` on *every* PBKDF2 outer block (`while (written < dkLen)`).

### C3. Multi-Level Macro Hygiene Breakdowns in Per-Expansion Stamped Syntactic Closures & `syn-close`
- **Locations:** `scratch_01_engine_v2.js:4759, 4872-4965`
- **Five Empirically Proven Flaws:**
  1. **Same-stamp variable capture in macro-defining recursive macros (`4912, 4923`):** `evalSynQuasiquote` wraps plain symbols into `syn-closure` even when `qd > 0` (using the *outer* macro's `stamp` and `defEnv`), and `4912` (`if (node.t === 'syn-closure') return node;`) freezes them forever. Every recursive expansion of the generated macro therefore shares the exact same `stamp`!
     ```lisp
     (defmacro def-nest (nm)
       #`(defmacro ,nm (n acc)
           (if (= n 0) acc #`(let ((tmp ,n)) (,',nm ,(- n 1) (list tmp ,acc))))))
     (def-nest nest)
     (nest 3 0)
     ;; Expected: (1 (2 (3 0)))  |  Actual: (1 (1 (1 0)))  (Direct recursive macro gives (1 (2 (3 0))))
     ```
  2. **Nested `quote` and plain `` ` `` inside `` #` `` corrupt raw symbols into `syn-closure` (`4913-4923, 4944`):** At `qd > 0`, `if (qd === 0 && hName === 'quote')` is skipped and plain `` ` `` symbols are wrapped in `syn-closure`:
     ```lisp
     (defmacro mk-syms (v) #` `(foo bar ,v))
     (let ((r (mk-syms 42))) (list (sym? (first r)) (= (first r) 'foo) (type-of (first r))))
     ;; Actual: (false false "syn-closure")

     (defmacro def-quoter (nm) #`(defmacro ,nm () #`(quote foo)))
     (def-quoter q)
     (let ((r (q))) (list (sym? r) (= r 'foo) (type-of r)))
     ;; Actual: (false false "syn-closure")
     ```
  3. **First-class macro defined inside macro-generated `let` loses its lexically enclosing binding (`4886-4923`):**
     ```lisp
     (def a 999)
     (defmacro outer () #`(let ((a 10)) (defmacro inner () #`a) inner))
     (def m (outer))
     (m)
     ;; Expected: 10 (matches non-macro (let ((a 10)) (defmacro inner () #`a) inner) -> 10)
     ;; Actual: 999  (inner's `a` captured outer's defEnv=userEnv at qd=1 instead of letFrame!)
     ```
  4. **Root `def` `exposedRoots` leaks into the RHS, violating definition-site hygiene (`4948-4960`):** `nextExposed.add(node.v[1].v)` applies to *all* children of `(def x rhs)`, not just the target name `node.v[1]`:
     ```lisp
     (def x 10)
     (defmacro def-inc-x () #`(def x (+ x 1)))
     (let ((x 999)) (def-inc-x) x)
     ;; Expected: 11  |  Actual: 1000 (captured caller's x=999!)
     ```
  5. **`syn-close` (`stamp: 0`) breaks when used as a binder and captures plain caller names (`4759, 4872-4895`):** `symKeyOf` falls back to plain `v.sym` when `stamp === 0`, binding plain `'x'` in `let`, while `resolveSynClosure` skips `env` and reads `sc.env`:
     ```lisp
     (def x 10)
     (defmacro m ()
       (let ((sc (syn-close 'x)))
         (list 'let (list (list sc 99)) (list 'list sc 'x))))
     (m)
     ;; Expected: (99 10)  |  Actual: (10 99) (sc resolved to 10; caller's plain 'x captured 99!)
     ```
- **Surgical Fix:**
  - In `evalSynQuasiquote`, track whether the innermost enclosing quote at `qd > 0` is `quasiquote` (plain data — leave symbols raw!) vs `syn-quasiquote`, and do **NOT** freeze `syn-closure`s at `qd > 0` (`quote` must set `inQuote = true` regardless of `qd`!). Instead, at `qd > 0` inside nested `syn-quasiquote`, either leave symbols as plain `sym` so the inner `#`` stamps them with *its* own fresh `stamp` and `defEnv` (binding outer-macro-captured references only via unquote or layered marks/stamps, i.e., macro-expansion stamp stack `[s_outer, s_inner]` rather than a single frozen `stamp`).
  - For root `def`, keep ONLY `node.v[1]` unwrapped (`el === node.v[1]`), never the RHS! (For root `defn`/`defmacro`, only expose the self-name if not shadowed or expose `node.v[1]` + self-calls without capturing outer `def` RHS.)
  - In `syn-close`, assign a fresh `stamp: ++synStampCounter` (or have `resolveSynClosure` look up `env` consistently with `symKeyOf`).

---

## HIGH

### H1. Remaining Unmetered O(N²), Shared-DAG, CoW-Chain, and Bulk Builtin CPU/OOM Vectors
- **Locations & Verified Reproducers:**
  1. **`list/window` (`3490-3496`):** O(N·K) with zero `chargeStep`. Under `maxSteps: 500` (when `maxAllocBytes` is high/unbounded): `(def xs (range 20000)) (len (list/window xs 10000))` timed out `>500 ms`.
  2. **`map/deep-merge` (`4054-4066`) & `json/merge-patch` (`4450-4459`):** Zero `chargeStep` and zero depth cap. Shared-DAG blowup `(def m (map "a" 1)) (for (i (range 22)) (set! m (map "l" m "r" m))) (map/deep-merge m m)` timed out `>500 ms` under `maxSteps: 500` (same for `json/merge-patch`).
  3. **`set/union`, `set/intersect`, `set/diff`, `set/sym-diff`, `list/distinct-by` (`4134-4180, 3646-3657`):** Non-scalar dedupe `seenC.some((x) => deepEq(x, el))` has zero `chargeStep`, AND `deepEq` (`192-241`) only calls `_noteStep(1)` on `list`/`map`/`record` (NOT `fn`/`record-type`/`union-type`/`syn-closure`). `6000` closures in `(set/union fns fns)` took `459 ms` for only `6013` steps.
  4. **`ListVal.v` (`106-125`) & `MapVal.v` (`136-156`) CoW delta-chain O(N²) replay:** `get v()` charges `cur._a.length >> 6` / `cur._m.size >> 5`, ignoring `chain.length`! Keeping 6,000 versions of a 1-element list via `list/set` and reading each version replayed **18M deltas** (`196.6 ms`) while charging only `1` step per `get v()`.
  5. **Other unmetered bulk ops:** `parseProgram` (`918-1035`: 100x `(parse (str/repeat " " 500000))` scanned 50 MB in `407` steps, `132 ms`); `json/valid?` (`4419`: 100x 100KB JSON in `411` steps, `103 ms`); `gfx/text` (`2793`: 5000 chars @ `scale=16` alpha took `102 ms` in `19` steps); `gfx/to-ansi` (`3009`: builds entire multi-MB ANSI string in JS *before* `mkStr` charges — `105 ms` on `512x512` before hitting `maxAllocBytes`); `crypto/ed25519-verify?` (`877`: 40 verifications took `146 ms` in `373` steps); `map/diff` & `map/filter` (`4067-4083`) call raw `.v.set(...)` instead of `mapSetCharged`.
- **Surgical Fix:** Add `chargeStep` in `list/window`, `deepMergeMaps`/`jsonMergePatch` (plus `depth > 512` guard), `set/*`/`list/distinct-by` `seenC` loops, `ListVal.v`/`MapVal.v` (`(len + chain.length) >> 5` + charge inside `while` loop), `parseProgram` per-token/per-4KB-ws, `json/valid?` (`chargeStep(s.length >> 8)` + `chargeAlloc`), `gfx/text`/`gfx/to-ansi` (pre-charge + per-row step), `edKeypair`/`edSign`/`edVerify` (`chargeStep(256)`), and `mapSetCharged` in `map/diff`/`map/filter`.

### H2. Raw Uncaught JS `RangeError` / `TypeError` Escapes
- **Locations & Verified Reproducers:**
  - `scratch_01_engine_v2.js:2352-2361` (`audio/note->hz`): `(audio/note->hz 999999)` -> `Math.pow(2, ...)` = `Infinity` -> `BigInt(Infinity)` -> raw JS `RangeError: The number Infinity cannot be converted to a BigInt`.
  - `scratch_01_engine_v2.js:1378` (`error`): `(error)` -> raw JS `TypeError: Cannot read properties of undefined (reading 't')`.
  - `scratch_01_engine_v2.js:1374` (`assert`): `(assert)` -> raw JS `TypeError`.
  - `scratch_01_engine_v2.js:3284` (`assert-eq`): `(assert-eq 1)` -> raw JS `TypeError` (and `(assert-eq)` silently returns `true`!).
  - `scratch_01_engine_v2.js:3279` (`dbg`): `(dbg)` -> raw JS `TypeError`.
  - `scratch_01_engine_v2.js:4054, 4450, 4849` (`map/deep-merge`, `json/merge-patch`, `evalQuasiquote`): depth-15,000 nested map/list -> raw JS `RangeError: Maximum call stack size exceeded`.
  - `scratch_01_engine_v2.js:2292-2303` (`wasm/call`, when `allowWasmWithFuel: true` or unmetered): `fn(...callArgs)` and `Math.trunc(rv)` are unwrapped, letting `WebAssembly.RuntimeError` or `BigInt` `TypeError` escape raw.
- **Surgical Fix:** Range-check MIDI note in `audioNoteToMhz` (e.g. `-128..256` or `!Number.isFinite`), add `req1`/arity checks to `error`, `assert`, `assert-eq`, `dbg`, add `depth > 512` guards to `deepMergeMaps`, `jsonMergePatch`, and `evalQuasiquote`, and wrap `wasm/call` invocation + handle `typeof rv === 'bigint'`.

### H3. C99 ABI, `Env`, `rc`, and Porting Faithfulness Gaps (`exp19` & `11-RING3-PL-IMPL-LAB.md` vs Real `src/c/00_core.c` & `30_eval_cli.c`)
- **Locations:**
  - `lab/exp19_c99_val_layout_and_gc_probe.c:75, 88-102, 159, 202-211, 265, 295`
  - `docs/architecture/11-RING3-PL-IMPL-LAB.md:29, 33, 40, 42, 45`
  - Ground truth: `../shimu/src/c/00_core.c:201, 263-275, 474-525, 799-814, 1212-1385, 1654-1657` and `../shimu/src/c/30_eval_cli.c:131-138, 283, 428, 509, 525, 611, 667, 798, 926, 949, 976, 987, 1020`
- **Concrete Gaps:**
  1. **`stamp` is completely absent from `exp19` despite `11-RING3-PL-IMPL-LAB.md:29, 33, 42` claiming `exp19` v2 proved it:** `exp19:75` still defines `struct { char *sym; u32 gs_id; Env *env; } sc;` (no `u32 stamp`), and `exp19:88-102` has no `ikey_stamps[4]` or `key_stamps`. `stamp` is never hashed, stored, looked up, freed, or GC-tested in `exp19`.
  2. **Refcount baseline mismatch (`exp19:159` vs `src/c/00_core.c:799-814`):** Real `val_new` initializes `v->rc = 0` (`memset(v, 0, sizeof(Val))`), and `30_eval_cli.c:667` (`KW_SET` CoW fast path) depends on `old->rc == want_rc` (`2u`/`3u`). `exp19:159` initializes `v->rc = 1` *and* calls `val_retain` on insertion, breaking `00_core.c`'s ownership invariant if ported verbatim.
  3. **Three unaddressed C99 porting bugs in real `00_core.c` / `30_eval_cli.c`:**
     - `30_eval_cli.c:611` (`KW_SET` CoW fast path) tests `ritems[1]->u.str.s == xname` (interned `char *` only) without comparing `gs_id`/`stamp`: `(set! x# (push x 1))` shares the interned `"x"` pointer and would silently mutate `x#` using `x`'s slot!
     - `30_eval_cli.c:283, 428, 509, 525, 798, 926, 949, 976, 987, 1020` (`macroexpand_form`, `defined?`, `if-let`, `when-let`, `let`, `loop`, `defn`, `defmacro`, `try/catch`) call `env_def`/`env_get` with raw `SS(sym)` `cstr`, dropping `gs_id` and `stamp`. All must migrate to `env_*_sym_c` / key-tuple APIs.
     - `00_core.c:1654-1657` (`val_equal_d`) shares `T_SYM` with `T_STR`/`T_PRIM` (`memcmp` only); `T_SYM` must be split out to also compare `a->u.sym.gs_id == b->u.sym.gs_id`.
  4. **Internal bugs & doc inaccuracies in `exp19` and `11-RING3-PL-IMPL-LAB.md`:**
     - `exp19:202-211` (`env_def` heap grow `e->len >= e->cap`) omits `gc_note_alloc(...)` completely (bypassing `g_fuel_alloc_bytes`) and uses unchecked `realloc`.
     - `exp19:265, 295` (`mk_record_type`, `mk_union_type`) omit `fnames[i]`, `utype.name`, and `vnames[i]` bytes from `gc_note_alloc` even though Pass 2 (`exp19:386, 389-390`) counts them in `live`.
     - `exp19:94-101` models inline `Env` as `e->keys == NULL` + `strcmp` + immediate `ht` at 4, whereas real `00_core.c:1212-1310` keeps `e->keys == e->ikeys` (never NULL), uses interned pointer equality (`e->keys[idx] == ikey`), and delays `e->ht` until `len >= 16`.
     - `11-RING3-PL-IMPL-LAB.md:45` inverts Pass 1's rule ("Decrement refcounts on **dead** child `Val *` pointers..." — should be **surviving (`VF_MARK`)** children of dead containers, as in `00_core.c:474-499` and `exp19:357`), and line 40 inaccurately calls `u8 mod_id` "header padding" (it is `T_PRIM`'s live `BUILTIN_MODS[]` cache at `30_eval_cli.c:131-138`; safe on AST nodes only because `T_PRIM` has no span, and requires a `>= 255` overflow guard).
- **Surgical Fix:** Update `exp19` to add `u32 stamp` to `Val.u.sc` and `ikey_stamps`/`key_stamps` to `Env` (matching `e->keys == e->ikeys`, `v->rc = 0` on `val_new`, `gc_note_alloc` on grow and all heap strings, and `g_gc_stress = 1` tests covering `(sym, gs_id, stamp)` collisions), and document the `KW_SET` (`30_eval_cli.c:611`), `env_*` call-site, `val_equal_d` (`00_core.c:1654`), and `mod_id` 255-file saturation requirements in `11-RING3-PL-IMPL-LAB.md`.

---

## MEDIUM

### M1. `macroexpand-all` Misses Implicit-`do` `def`/`defn` Shadowing Inside `let`/`fn`/`defn`/`loop`/`for`/`catch`
- **Location:** `scratch_01_engine_v2.js:5029-5092`
- **Root Cause:** `macroexpandAll` tracks sequential `def`/`defn` shadowing in `shadow` only inside explicit `do` (`5029-5041`), not inside implicit-`do` bodies of `let`, `loop`, `for`, `fn`, `defn`, or `catch`.
- **Verified Reproducer:**
  ```lisp
  (defmacro m (x) 999)
  (list
    (let () (def m (fn (x) (+ x 1))) (m 5))
    (macroexpand-all '(let () (def m (fn (x) (+ x 1))) (m 5))))
  ;; Actual: (6 (let () (def m (fn (x) (+ x 1))) 999))  -- eval gives 6, macroexpand-all expands (m 5) to 999!
  ```
- **Surgical Fix:** Extract a shared `expandBody(forms, shadow, b, depth)` helper that updates `shadow` on encountered `(def name ...)` / `(defn name ...)` and use it for `do`, `let`, `loop`, `for`, `fn`, `defn`, and `catch`.

### M2. Record `update-in` Side-Effect Ordering, Unchecked Gfx/Audio Map Options, and Predicate Arity Inconsistency
- **Locations:**
  - `scratch_01_engine_v2.js:3241-3257` (`update-in`): On `(update-in rec '("bad-field") f)`, `update-in` passes `NIL` to `f` (executing side effects) *before* `assocInRec` rejects the undeclared field.
  - `scratch_01_engine_v2.js:2877-2879` (`gfx/blit`), `3013-3014` (`gfx/to-ansi`), `2980, 2983` (`gfx/open`), `2415` (`audio/wav-encode`): Read `.v` directly without `gi()`/`reqT()`, silently coercing `nil`/wrong types (`(gfx/open 2 2 (map "title" 123))` -> `"123"`, `(audio/wav-encode (list nil))` -> silent `0` sample).
  - `scratch_01_engine_v2.js:3159, 4710-4711, 4748, 4760`: `macro?`, `record?`, `record-type?`, `union?`, `syn-closure?` return `false` on 0 args instead of `req1` `ShimuError` like `nil?`/`int?`/`map?`/`fn?`.
- **Surgical Fix:** Fail fast on undeclared record fields inside `update-in`'s read loop; validate options/samples with `gi()`/`reqT()`; use `req1` consistently on type predicates.

---

## LOW

### L1. Minor `exp15` Macro Hygiene Quirk & `wasi/run-bytes` `fd_write` Output Metering
- **Locations:**
  - `lab/exp15_multihop_and_brainfuck.mjs:51`: `dsl/defrow` emits plain `'map` instead of `#`map` inside `specs`, so shadowing `map` in a downstream DSL would capture it.
  - `scratch_01_engine_v2.js:2215-2226`: `wasi/run-bytes` `fd_write` pushes `u8.slice(...)` into `outChunks`/`errChunks` with zero `chargeAlloc` (only reachable if host explicitly sets `allowWasmWithFuel: true`).

---

## Verified What DOES Hold
- **NaN / negative fuel-charge hardening (`scratch_01_engine_v2.js:1133-1146`):** `chargeStep` and `chargeAlloc` reject non-finite/negative charges with `FuelError` and use `!(used <= max)`.
- **WASM capability gate (`1152, 2201, 2261, 2293, 2306, 2320`):** `wasm/*` and `wasi/run-bytes` are denied by default whenever fuel metering is active (`sys/cap? "wasm"` matches `capAllowed`).
- **Direct `try`-body `FuelError` propagation (`5351-5362`):** Direct fuel faults in `rest[0]` bypass both `catch` and `finally` (only `catch`-body faults and `json/parse`/`jwt/decode` downgrades escape).
- **Generative records, unions, and type contracts (`4600-4757`):** Nominal identity (`nextTypeId++`), strict UTF-8 string keys, `E_TYPE_CYCLE` & `E_TYPE_DEPTH = 64` guards, `deepEq` contract normalization (`"int"` vs `'int`), `type/ref` equality, and `assoc`/`assoc-in`/`update`/`update-in` contract enforcement on valid fields all hold.
- **Single-level `#`` hygiene & reflection:** Compositional `my-let`, direct recursive macros (`(nest 3 0)` -> `(1 (2 (3 0)))`), implicit-`do` `def`, mutual `let`, `for`-range fast-path under shadowed `range`, `valScalarKey` `_gsId` isolation, `macro/resolve` call-site-only lookup + `SHADOW_SENTINEL`, `import` filtering `\0*` + `evalTopLevel`, `fn/info` `paramNames`, `ast/span` on shorthands + multiline strings, and `exp15`'s 4-hop `#!` + Brainfuck + `+[]` `E_FUEL_STEPS` demo all hold.
- **C99 `Val` 72-byte layout math (`src/c/00_core.c:196-214`):** `sizeof(Val) == 72`, `offsetof(Val, u) == 24`, `u.sym` prefix-matching `u.str` (`s, len, cap, hash` + `u32 gs_id` = 40 B <= 48 B `u.map`), and `u.sc` with `u32 stamp` (24 B <= 48 B) genuinely fit with zero `sizeof(Val)` growth.
