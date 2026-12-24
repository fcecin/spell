# Final Confirmation Audit 9B — Cold Adversarial PL, Hygiene, Fuel & C99 VM/GC Verification

*Auditor: Cold PL Verifier 9B (`18feb299-498f-47a5-b0ef-a46380bb6ab0`)*
*Quarantine verified: `audits/` never accessed.*

**Verdict: `6.8 / 10 — BLOCKED`**

The core architecture is substantially hardened (`FuelError` uncatchability, Layered-Mark Chain core resolution, 72-byte `Val` prefix ABI, Pass-1 `VF_MARK` `val_release`, and exact LOC/gzip metrics all hold cleanly). However, cold live probing exposed **2 CRITICAL** fuel/OOM bypasses and **3 HIGH** flaws (multi-level hygiene `quote`+`unquote` crash/capture, `macroexpand-all` `SHADOW_SENTINEL` fallthrough, and C99 `exp19` v3 failing to model the v5 Layered-Mark Chain + contradictory `xstrdup_c` vs pointer-equal `env_lookup`) that block sign-off. Every finding below was reproduced live against the current files.

---

## CRITICAL Findings

### C1. `list/flat-map` with builtin callback (`identity`) OOMs before `chargeAlloc` (512×+ budget overshoot)
- **Location:** `local/linux-lab/experiments/scratch_01_engine_v2.js:1729`, `scratch_01_engine_v2.js:4856`
- **Mechanism:** `list/flat-map` invokes JS `Array.prototype.flatMap(...)` and only calls `mkList(...)` (which runs `_noteAlloc`) *after* the entire flattened JS array is allocated. Meanwhile `callFn` (`:4856`) executes `fn.fn(evalArgs, env)` for builtins with zero `chargeStep()`.
- **Concrete Reproducer (verified live under `{ maxSteps: 100, maxAllocBytes: 500000 }`):**
  ```lisp
  (def inner (list/repeat 4000 1))
  (def xs (list/repeat 4000 inner))
  (len (list/flat-map identity xs))
  ```
  - **Observed:** Allocated **16,000,000 elements (`allocBytesUsed: 256,256,488 B` — 512× over the 500 KB budget)** in `498.1 ms` using only **`stepsUsed: 17`** before `mkList` finally threw `FuelError`. Scaling to `12000 x 12000` (~384 KB setup) attempts a 144M-element (~1.15 GB) allocation and OOM-crashes the isolate/worker before any fuel check fires.
- **Fix:** Replace `.flatMap(...)` with an explicit loop charging `chargeStep(1)` and incremental `chargeAlloc(sub.length * 16)` (plus a `4000000` cap like `concat`/`list/flatten`), and charge `chargeStep(1)` in `callFn` for builtins.

### C2. Unmetered `O(N × |s|)` live OOM & multi-second CPU/churn bypasses via `valStrBytes`, `bytesToRawKey`, `cmpStrBytes`, and `deepEq`
- **Locations:** `scratch_01_engine_v2.js:46, 50, 170, 193-205, 358, 518-525, 1257-1266, 1739-1752, 3299-3310, 3669-3690, 3895-3918, 4188-4230`
- **Mechanism:** In `< 20` steps and `< 350 KB` alloc, a script allocates one 20–50 KB string `s` and a 2,000–5,000-element list of references to `s`, then invokes builtins that re-encode/copy/compare `s` `N` or `N log N` times with zero `_noteStep` and zero `_noteAlloc`:
  1. **Live OOM in `str/common-prefix` (`:3895`) & `str/common-suffix` (`:3908`):** `arr.map((x) => valStrBytes(x))` allocates `N` simultaneous `Uint8Array`s in memory:
     ```lisp
     (def s (str/repeat "a" 50000))
     (def xs (list/repeat 5000 s))
     (str/len (str/common-prefix xs))
     ```
     - **Observed (`{ maxSteps: 100, maxAllocBytes: 1048576 }`):** Simultaneously allocates **250 MB of live `Uint8Array`s** and scans 250M bytes in `278.7 ms`, returning `50000` with **`stepsUsed: 16, allocBytesUsed: 360473`**. Scaling `xs` to `15000` (~680 KB charged) holds **750 MB live RAM** under a 1 MiB budget.
  2. **Unmetered `bytesToRawKey` (`:50`, `:358`, `:170`) in `select-keys` (`:3299`), `omit-keys` (`:3306`), `dissoc`, `set/*` (`:4188+`), `list/unique`:**
     ```lisp
     ;; Repro 2a (select-keys on empty map -> mapSetCharged never runs!):
     (def s (str/repeat "a" 50000))
     (def ks (list/repeat 3000 s))
     (len (select-keys (map) ks))
     ;; Observed ({ maxSteps: 100, maxAllocBytes: 1048576 }):
     ;; RETURNED 0 in 914.1 ms { stepsUsed: 18, allocBytesUsed: 246545 }!

     ;; Repro 2b (set/union on invalid-UTF-8 strings -> valScalarKey calls bytesToRawKey):
     (def b (str/from-bytes (list 255)))
     (def s1 (str/repeat b 20000))
     (def xs (list/repeat 2000 s1))
     (len (set/union xs xs))
     ;; Observed ({ maxSteps: 100, maxAllocBytes: 1000000 }):
     ;; RETURNED 1 in 496.7 ms { stepsUsed: 23, allocBytesUsed: 104737 }!
     ```
     Wrapping Repro 2a in a 10-iteration loop burns **~9 seconds** in ~60 steps.
  3. **Unmetered `cmpStrBytes` (`:518`) in `list/sort` (`:1739`), `list/sort-by` (`:1744`), `list/min-by` (`:3669`), `list/max-by` (`:3680`), `<`/`<=`/`>`/`>=` (`:1257`):** Every comparison calls `valStrBytes` (allocating two fresh `Uint8Array`s via `TextEncoder.encode`) and runs a JS byte loop with zero `_noteStep` and zero `_noteAlloc`:
     ```lisp
     (def base (str/repeat "a" 20000))
     (def s1 (str base "1"))
     (def s2 (str base "2"))
     (def xs (list/interleave (list/repeat 2500 s2) (list/repeat 2500 s1)))
     (len (list/sort xs))
     ;; Observed ({ maxSteps: 100, maxAllocBytes: 1048576 }):
     ;; RETURNED 5000 in 518.8 ms { stepsUsed: 32, allocBytesUsed: 501033 }!
     ;; Also (apply <= (list/repeat 3000 (str/repeat "a" 50000))): 240.6 ms, 15 steps!
     ;; Also (list/min-by identity (list/repeat 3000 (str/repeat "a" 50000))): 197.9 ms, 17 steps!
     ```
  4. **Unmetered `deepEq` on `'str'` (`:193-205`) in `list/contains?` (`:1752`), `list/index-of`, `list/dedupe`, `=`:**
     ```lisp
     (def b (str/from-bytes (list 255)))
     (def s1 (str (str/repeat b 20000) "a"))
     (def s2 (str (str/repeat b 20000) "b"))
     (def xs (list/repeat 2000 s1))
     (list/contains? xs s2)
     ;; Observed ({ maxSteps: 100, maxAllocBytes: 1000000 }):
     ;; RETURNED false in 33.7 ms (40M JS byte comps) for stepsUsed: 32; scales to billions in 100 steps.
     ```
- **Fix:** Charge `_noteStep(Math.max(1, len >> 7))` inside `bytesToRawKey`, `cmpStrBytes`, `deepEq` (`case 'str'`), and `valStrBytes` (plus `_noteAlloc(v.v.length)` or avoid allocating per-element arrays in `str/common-prefix`/`str/common-suffix` by streaming pairwise with `chargeStep`!).

---

## HIGH Findings

### H1. `evalSynQuasiquote` fails to clear `inQuote` across `unquote`/`unquote-splicing` at `qd > 0` — crashes & breaks hygiene in macro-defining macros
- **Location:** `scratch_01_engine_v2.js:4973-4995`
- **Mechanism:** At `:4991`, encountering `quote` recurses with `inQuote = true` at any `qd`. When a nested `unquote` (`:4973`) or `unquote-splicing` (`:4979`) pops `qqStack` at `qd > 0`, it passes the unchanged `inQuote = true` into the unquoted expression. Consequently, code inside `'(... ,expr)` or `'(... ,@expr)` inside a generated macro is left as raw unwrapped symbols instead of `syn-closure`s, breaking both parameter binding and operator hygiene!
- **Concrete Reproducers (all verified live):**
  ```lisp
  ;; 1. Parameter mismatch crash:
  (defmacro def-q (nm)
    #`(defmacro ,nm (x)
        #`'(a ,(+ x 1))))
  (def-q q)
  (q 10)
  ;; Observed: ShimuError: unbound symbol: x  (param x was syn-closed, body x stayed raw!)

  ;; 2. Operator hygiene capture:
  (defmacro def-q (nm)
    #`(defmacro ,nm ()
        #`'(a ,(+ 1 2))))
  (let ((+ (fn (a b) 999)))
    (def-q q)
    (q))
  ;; Observed: (a 999) instead of (a 3)!

  ;; 3. Unquote-splicing crash:
  (defmacro def-qs (nm)
    #`(defmacro ,nm (xs)
        #`'(a ,@(list/reverse xs))))
  (def-qs qs)
  (qs (list 1 2 3))
  ;; Observed: ShimuError: unbound symbol: xs!
  ```
- **Fix:** Track the `qd` level at which `quote` was entered (`quoteDepth = -1`, set to `qd` on entering `quote` if `< 0`), and pass `nextQd < quoteDepth ? -1 : quoteDepth` when `isUnquoteForm`/`isSpliceForm` pops `qqStack` from `qd` to `qd - 1` (clearing `inQuote` when unquoting out of a quote inside a nested `#\`` while preserving `inQuote` if `quote` encloses the outer `#\``).

### H2. `resolveSynClosure` ignores `SHADOW_SENTINEL` and falls through to `sc.env`, causing `macroexpand-all` to mis-expand locally shadowed hygienic bindings
- **Location:** `scratch_01_engine_v2.js:4921-4935`
- **Mechanism:** In `resolveSynClosure(sc, env)`:
  ```js
  const local = envGet(env, '\0sc:' + sc.marks.join('.') + ':' + sc.sym);
  if (local !== null && local !== SHADOW_SENTINEL) return local;
  ```
  When `macroexpandAll` binds a hygienic local variable/function to `SHADOW_SENTINEL` in `shadow`, `resolveSynClosure` does **not** stop on `local === SHADOW_SENTINEL` (nor `gLocal === SHADOW_SENTINEL` nor `defv === SHADOW_SENTINEL`). Instead it falls straight through to `envGet(sc.env, defKey)`, discovers the shadowed outer macro, and expands a local function call as a macro!
- **Concrete Reproducer (verified live):**
  ```lisp
  (defmacro foo (x) 999)
  (defmacro gen ()
    #`(let ((foo (fn (x) (+ x 1))))
        (foo 10)))
  ```
  - `(gen)` evaluates to **`11`**.
  - `(macroexpand-all '(gen))` returns `(let ((foo (fn (x) (+ x 1)))) 999)`.
  - `(eval (macroexpand-all '(gen)))` evaluates to **`999`**!
- **Fix:** Return `null` (or `SHADOW_SENTINEL`) immediately when `gLocal === SHADOW_SENTINEL`, `local === SHADOW_SENTINEL`, or `defv === SHADOW_SENTINEL`.

### H3. C99 `exp19` v3 & `11-RING3-PL-IMPL-LAB.md` omit the v5 Layered-Mark Chain (`Val *prev` + mark chain), contradict `env_lookup` pointer equality (`xstrdup_c` vs interned `keys`), and miss critical `30_eval_cli.c` porting sites
- **Locations:**
  - `local/linux-lab/experiments/exp19_c99_val_layout_and_gc_probe.c:78, 201-215, 277-284, 315-355, 487-492`
  - `local/linux-lab/11-RING3-PL-IMPL-LAB.md:37-56`
  - Ground truth: `src/c/00_core.c:1374-1401, 1650-1653`, `src/c/30_eval_cli.c:264, 283, 423, 490, 505, 588, 601, 633, 798, 968, 989, 1043, 1054, 1066-1140`
- **Concrete Flaws:**
  1. **Flat single `u32 stamp` cannot implement v5 Layered-Mark Chain hygiene:** `exp19:78` and `11-RING3:37` still define `struct { char *sym; u32 gs_id; u32 stamp; Env *env; } sc;` with **no `Val *prev` pointer and no mark-chain ID**. Without `Val *prev` (adding `Val *prev;` makes `u.sc` 32 B <= 48 B, preserving `sizeof(Val) == 72`), C99 cannot walk `sc.prev` during `resolveSynClosure` (breaking `8B-C3d` `outer`/`inner` first-class macros and `8B-C3a` `def-nest`), and `exp19`'s `gc_collect_c` never verifies marking `v->u.sc.prev`, Pass-1 `REL_IF_ALIVE(v->u.sc.prev)`, or rooting `prev` under `g_gc_stress = 1`.
  2. **`sc.sym` heap `xstrdup_c` breaks `env_lookup` pointer identity:** `exp19:280` sets `sc->u.sc.sym = xstrdup_c(sym)` (a freshly `malloc`'d pointer), while `env_def`/`env_lookup` (`exp19:205, 211`, matching `src/c/00_core.c:1374-1401`) compare `e->keys[idx] == interned_key` by pointer equality. `exp19:491` masks the failure by passing `K_TMP` instead of `sc->u.sc.sym`; calling `env_lookup(sc->u.sc.env, sc->u.sc.sym, 0, sc->u.sc.stamp)` returns **`NULL`**! `sc.sym` must be interned via `intern_sym_c` (removing the Pass-2 `free(v->u.sc.sym)` and `xstrdup_c` inconsistency).
  3. **Missing mandatory Slice-5 C99 porting items & drifted line numbers in `11-RING3-PL-IMPL-LAB.md:50-56`:**
     - **Missed:** `src/c/30_eval_cli.c:283` (`if (nt != T_LIST && nt != T_SYM) return node;`) will silently return raw `T_SYN_CLOSURE` values unevaluated unless `&& nt != T_SYN_CLOSURE` is added to the fast path!
     - **Missed:** `src/c/30_eval_cli.c:1066-1140` (`KW_TRY`) runs `finally` unconditionally on `g_err` and needs a `g_fuel_err` flag mirroring JS `FuelError`.
     - **Missed:** `src/c/30_eval_cli.c:352` (`rerr_unbound_c`) must skip `key_gs_ids[i] != 0 || key_stamps[i] != 0` just like JS `suggestSymbol`.
     - **Drifted line citations:** `KW_SET` CoW fast path is `30_eval_cli.c:588, 601, 633` (not `:611`); raw `SS(sym)` `env_get`/`env_def` sites are `30_eval_cli.c:264, 423, 490, 505, 798, 968, 989, 1043, 1054, 1083` (not `:283, 428, 509, 525, 798, 926, 949, 976, 987, 1020`); `val_equal_d` `T_SYM` is `00_core.c:1650-1653` (not `:1654-1657`).

---

## MEDIUM Findings

### M1. Raw uncaught JS exceptions (`TypeError` and `RangeError`) escape the VM boundary
- **Locations:** `scratch_01_engine_v2.js:1508, 1789, 1794, 4892, 5010`
- **Concrete Reproducers (all verified live):**
  - `(get (map "a" 1))` (`:1789`) -> raw **`TypeError: Cannot read properties of undefined (reading 't')`** (`xs.length < 2` unguarded before `valToMapKey(xs[1])`).
  - `(has? (map "a" 1))` (`:1794`) -> raw **`TypeError: Cannot read properties of undefined (reading 't')`**.
  - `(def xs (list/repeat 200000 1)) (len \`(,@xs))` (`:4892`) and `#\`(,@xs)` (`:5010`) -> raw **`RangeError: Maximum call stack size exceeded`** (`out.push(...spliced)` spreads onto JS call stack).
  - `(str/replace (str/repeat "a" 50000) "a" (str/repeat "b" 20000))` (`:1508`, unfueled `maxAllocBytes = Infinity`) -> raw **`RangeError: Invalid string length`** (missing the 64 MB cap present on `str`, `str/repeat`, `str/join`, `str/indent`, `str/template`).

### M2. Secondary unmetered allocations/CPU in `parseProgram` (`mkSym`), `utf8/len`, `utf8/slice`, `hash/crc32`, `bytesIndexOf` match-reset, and `audio/wav-decode`
- **Locations:** `scratch_01_engine_v2.js:99, 537-545, 936, 1501-1515, 1956, 3445-3454, 3808, 4497, 4512`
- **Reproducers (verified live):**
  - `parseProgram` on `"a ".repeat(100000)` allocates 100,000 `sym` + `_span` objects (~15 MB) with **`allocBytesUsed: 0`** (`mkSym` at `:99` never calls `_noteAlloc`).
  - `utf8/len` (`:4497`) / `utf8/slice` (`:4512`) materialize `Array.from(s)` (~32× string size) with zero alloc/step charge (`(def s (str/repeat "a" 100000)) (for (i (range 20)) (utf8/len s))` -> `18.2 ms`, `88` steps).
  - `hash/crc32` (`:1956`) has zero step charge (`100 KB × 20` -> `18.5 ms`, `88` steps).
  - `str/count` (`:3808`) and invalid-UTF-8 `str/replace` (`nb <= ob`, `:1511`) invoke `bytesIndexOf` per match; 1-byte matches exit at `ops = 1`, resetting `ops = 0` every call (`(def b (str/from-bytes (list 255))) (str/len (str/replace (str/repeat b 100000) b "a"))` -> 100k iterations, `31.0 ms`, `19` steps).
  - `audio/wav-decode` (`:3445`) allocates `new Array(ns)` + `200,000` `mkInt`s with zero `chargeStep` before `mkList` (`44.7 ms`, `62` steps under `{ maxSteps: 100 }` without `maxAllocBytes`).

### M3. `macroexpand-all` diverges from `evalNode` on nested `do`, local `defmacro`, and `when`/`unless`/`while` implicit-`do` bodies
- **Locations:** `scratch_01_engine_v2.js:5051-5064, 5098`
- **Reproducers (verified live):**
  - **Nested `do` (`:5098` wraps `do` in `makeEnv(env)`, whereas `evalNode` executes `do` in the enclosing `env`):**
    `(defmacro m (x) 999)` + `(do (do (def m (fn (x) (+ x 1)))) (m 5))` -> `eval` gives **`6`**, `macroexpand-all` expands `(m 5)` to **`999`**.
  - **Local `defmacro` (`:5058` only shadows `def`/`defn`, not `defmacro`):**
    `(defmacro m (x) 999)` + `(do (defmacro m (x) 777) (m 5))` -> `eval` gives **`777`**, `macroexpand-all` expands `(m 5)` to **`999`**.
  - **`when`/`unless`/`while` implicit-`do`:**
    `(defmacro m (x) 999)` + `(let () (when true (def m (fn (x) (+ x 1))) (m 5)))` -> `eval` gives **`6`**, `macroexpand-all` expands `(m 5)` to **`999`**.

---

## LOW Findings

### L1. `gfx/circle` & `gfx/ellipse` retain float64 ULP infinite loop when unfueled
- **Locations:** `scratch_01_engine_v2.js:2736-2740, 2769-2771`
- **Detail:** Unlike `gfx/line` (`Number.isSafeInteger` + `1e7` bound), `(gfx/circle (gfx/fb 1 1) 0 -9223372036854775808 9223372036854775807 "red" true)` yields `dyMin = dyMax = 2^63` where `dy++ === dy`. Fueled VMs cleanly abort with `E_FUEL_STEPS` (`chargeStep()` runs in the loop), so this is only an infinite hang when `maxSteps = Infinity`.

### L2. `#\`` inside plain `` ` `` pushes onto `qqStack`, and 2-level root `def` does not expose `syn-closure` name
- **Locations:** `scratch_01_engine_v2.js:4985-4989, 4996-5002`
- **Detail:**
  - `(defmacro m () #\` \`(a #\`(b c)))` wraps `b` and `c` in `syn-closure`s inside plain `` ` `` (`(sym? b)` is `false`) because `:4985` pushes `'sqq'` onto `qqStack` even when `inPlainQq` is already `true` (and `evalQuasiquote` does not recognize `syn-quasiquote`).
  - `(defmacro def-definer (nm) #\`(defmacro ,nm () #\`(def foo 42)))` fails to expose `foo` because `:4996` requires `node.v[1].t === 'sym'` while inner `foo` is already a `syn-closure`.

---

## Explicitly Verified Clean

- **`FuelError` uncatchability & hook hygiene:** Verified `FuelError` propagates untouched through `try`/`catch`/`finally` (including faults thrown inside `catch`, `finally` `(return ...)`/`(break ...)` attempts, `json/parse`, `jwt/decode`, `json/valid?`, `wasi/run-bytes`, and `wasm/call`), `chargeStep`/`chargeAlloc` reject `NaN`/negative/non-finite inputs fail-closed, `_activeAllocHook`/`_activeStepHook` restore in `finally` with `0` cross-VM state, `wasm/*`/`wasi/run-bytes` require `reqCap('wasm')` and default-deny under fuel metering, and `gfx/loop` wraps browser ticks in `withFuelHook` and step-charges headless ticks.
- **Previously hardened fuel bombs:** `gfx/line` ULP & thickness, `gfx/poly`, `gfx/blit`, `gfx/text`, `gfx/to-ansi`, `gfx/to-bmp`, `gfx/to-ppm`, `audio/synth`, `audio/seq`, `audio/mix`, `audio/note->hz`, `list/window`, `map/deep-merge`, `json/merge-patch`, `emitXmlNode`/`dom/render`, `sha1`/`sha256`/`sha512`/`pbkdf2-sha256`/`ed25519`, `suggestSymbol` (`<= 48`), `ListVal`/`MapVal` CoW delta-chain replay, `str`/`str/join` huge symbols, `checkTypeContract` (`MAX_TYPE_DEPTH = 64` + `activeRefs` cycle detection), and `exp15` multi-hop `#!` + Brainfuck fuel cutoff all hold cleanly.
- **Core Layered-Mark Chain multi-level hygiene:** Verified live across 3-level nested macros with outer/middle/inner shadowing (`10`, `20`), recursive macro-defining macros (`def-nest` -> `(1 (2 (3 0)))`, recursive closures `(4 3 2 1)`, recursive `set!` levels `(103 (102 (101 0)))`), multi-level `set!` (`((11 12 999) 0)`), first-class escaping macros (`outer`/`inner` -> `10`, `def-pair` -> `(100 101 101 999)`), `def-adder` (`15`), `def-inc-x` (`11`), `syn-close` binder (`(99 10)`), `import` `\0*` filtering, `for`-range fast-path under shadowed `range`, and unshadowable special forms.
- **C99 72-byte `Val` layout & real `00_core.c` mechanics:** Verified exact match with `src/c/00_core.c` for `sizeof(Val) == 72`, `offsetof(Val, u) == 24`, exact `u.sym`/`u.str` shared prefix (`s, len, cap, hash`), `v->rc = 0` on fresh `val_new`, `e->keys == e->ikeys` inline `Env` + delayed `ht` spill, Pass-1 `VF_MARK` surviving-child `val_release`, freelist recycling, `u8 mod_id` conflict warning (`30_eval_cli.c:131-138`), monotonic `g_fuel_alloc_bytes`, and exact LOC/gzip deltas (`4,638 -> 5,531 LOC`, `50,991 -> 62,302 B gzip-9`).
