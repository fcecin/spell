# Cold Audit #3A — Programming Language Theory & Metaprogramming Audit

*Raw unedited findings from cold isolated subagent (`PL & Metaprogramming Theorist`) on `docs/LANGUAGE.md`, `05-RING3-SHIMU-METAPROGRAMMING.md`, and `experiments/exp04_reflective_shimu.mjs`.*

---

### 1. The Mutable Global `*TYPES*` Trap (`exp04`)

`exp04`'s `(def *TYPES* (map))` keyed by bare string `tname` fails immediately along four axes:

- **Cross-module name collision (`Point`, `Record`):** `import` isolates module scopes (`LANGUAGE.md` §3). If `*TYPES*` is VM-global, module B's `(defstruct Point (x int) (y int) (z int))` silently overwrites module A's 2D `Point`. Because instances store only `"__type" "Point"`, A's `point?` returns `true` for B's 3D records (nominal unsoundness), and `(fields pA)` / `struct/encode-bin` reads B's 3D schema for A's 2D instance. Conversely, if `*TYPES*` is module-local, cross-module `derive-*` cannot see caller structs at all.
- **Local `(let ...)` / `fn` definitions:** Evaluating `(defstruct Temp ...)` inside a `fn` or `let` leaks a global mutation into `*TYPES*`, permanently destroying any shadowed outer `Temp` even after the `let` exits. It also breaks staging: if macro expansion runs ahead of `fn`/`let` execution, `Temp` is unregistered when a sibling `(derive-validator Temp ...)` expands.
- **Coexisting library versions (`lib@v1`, `lib@v2`):** `import` caches by canonical path, so two immutable versions coexist lexically—yet `*TYPES*` flattens both onto one unversioned key `"OrderItem"`. Import order silently decides which schema wins VM-wide, corrupting `v1` codecs/validators with `v2` layouts.
- **Cross-module macro reflection (`callee.env` vs. `caller.env`):** A macro in `meta.shimu` runs its transformer in `meta.shimu`'s `callee.env`, where the caller's lexically bound `OrderItem` (or prefix-imported `o/OrderItem`) does not exist.

**Fix:** Delete `*TYPES*`. Have `defstruct` mint a **generative, unforgeable type descriptor value** (monotonic VM-wide `id`, debug name, module provenance, ordered field specs) bound *lexically* to `Name` (Racket `make-struct-type` / R7RS `define-record-type`). Expose read-only call-site lexical lookup `(macro/resolve sym)` (or `&env`) to macros so `meta.shimu` resolves `o/OrderItem` or a local `let`-bound struct directly in `caller.env` to its exact descriptor value. Zero collisions, proper shadowing, version-safe, zero global mutation.

---

### 2. Option A (`with-meta` Map) vs. Option B (Native `T_RECORD`)

**Reject Option A; ship Option B (`T_RECORD` + `T_RECORD_TYPE`).**

Conflating metadata with nominal typing is a category error (Clojure itself separated `with-meta` from `defrecord`/`deftype`):
- **Equality contradiction:** If `=` ignores metadata, `Meters(5)` equals `Seconds(5)` and `(map "v" 5)`. If `=` compares metadata, attaching source spans or docstrings breaks structural map equality everywhere.
- **Invariant bypass & key-order drift:** Maps allow `(dissoc order "sku")`, `(assoc order "cents" "bad")`, and `(assoc order "extra" 1)`. Option A yields either corrupt records, silent tag-stripping on `assoc`, or schema checks polluting every hot `map` operation. Worse, `(assoc (dissoc r "sku") "sku" "x")` permutes insertion order, breaking positional codecs.
- **Forgery:** User-callable `with-meta` lets untrusted code stamp a schema tag onto an unchecked map.

**Option B costs ~30–40 LOC per runtime with clean C99 / POSIX `sh` / JS parity:**
- **Representation:** `T_RECORD_TYPE` (`{id, name, fields, name->idx}`) is minted solely by VM primitive `record/define`. `T_RECORD` pairs `(type_desc, slots[])`—an immutable positional array reusing existing `list` storage in C99/JS and tagged slot lists (`REC:<td_id>:<slots>`) in POSIX `sh`, eliminating per-instance key-string duplication.
- **Semantics:**
  - *Unforgeable:* Only `record/make` constructs `T_RECORD`; `(map? r)` is `false`, `(record? r)` is `true`, `(type r)` returns `"record"`, `(record/type r)` returns the descriptor.
  - *Equality:* `(= a b)` iff `a.td.id == b.td.id` and pairwise `(= a.slots[i] b.slots[i])`.
  - *Invariant-preserving updates:* `get` indexes `slots` in O(1) via `td.name->idx`; `assoc` rejects undeclared keys, validates field contracts, and returns a new `T_RECORD` in canonical slot order; `dissoc` errors (use explicit `(record->map r)` for open maps).
  - *Reflection:* Slot order *is* declaration order by construction.
- Keep `with-meta` strictly orthogonal (for AST spans, never nominal types).

---

### 3. Macro Hygiene Beyond `gensym`

`exp04`'s `derive-validator` leaks **every** free identifier (`defn`, `let`, `when`, `=`, `str/len`, `str/trim`, `get`, `push`, `map`, `len`, `set!`) into the caller's scope. Because `shimu` is a **Lisp-1**, `(let ((len 10) (get my-fetch)) (derive-validator OrderItem v))` silently hijacks or crashes the expansion. Worse, if `validators.shimu` emits a call to a private `_check-email` helper (unexported by `import`) or a dependency imported under an arbitrary caller prefix, expansion fails with `unbound symbol`.

**Fix (~50 LOC per runtime, zero Racket phase tower): Syntactic Closures (Bawden & Rees) + Syntax-Quote `` #` ``.**
Add one AST wrapper `(syn-close sym def-env)` pairing a symbol with `macro.env`:
- Plain `` ` `` stays raw quasiquote (backwards-compatible).
- Hygienic `` #` `` automatically (a) wraps free symbols with `macro.env` (resolving builtins, special forms, imported helpers, and private `_helpers` lexically at definition time—immune to caller shadowing and version-safe), and (b) auto-gensyms `x#` binders.
- Unquoted `,expr` forms evaluate in `caller.env`. Intentional anaphoric capture (`it`) requires explicit unclosed `(to-sym "it")`, keeping capture auditable. `macroexpand` prints `syn-close` cleanly as its symbol name.

---

### 4. Synchronous `01_engine.js` vs. Async Browser / CES Syscalls

- **Reject `async`/`await` in `evalNode`:** One Promise/microtask per AST node tanks speed ~10×, forces viral `async` across `list/map`/`sort-with`/`try`/`catch`, and breaks C99/`sh` parity.
- **Reject heap-allocated CEK/`call/cc` continuations:** Reifying stack frames across C99, POSIX `sh`, and JS destroys simplicity just for browser I/O; `SharedArrayBuffer`/`Atomics.wait` is unavailable without COOP/COEP.
- **Recommended architecture: Synchronous Worker Actor Loop + Userland CPS Macro.**
  - Run each Ring-3 cell in a `blob:` Worker whose `evalNode` remains 100% synchronous with a per-turn `maxSteps` fuel cap.
  - Keep pure/snapshot calls synchronous; expose async CES syscalls (`sys/read`, `sys/spawn`, `sys/request`, `sys/port`) as non-blocking message/callback primitives (`(sys/on "msg" cb)`, `(sys/read ref cb)`), matching existing `gfx/loop`. C99/`sh` implement the identical callback API (immediate local dispatch or `poll`), preserving triple-runtime parity.
  - Solve callback nesting in **userland** via a ~40-line `(async/do (a (sys/read r1)) (b (sys/read r2)) body)` CPS-desugaring macro—zero VM overhead on sync code.

---

### 5. The True Metaprogramming Litmus Test (Still Missing from `05`)

1. **Compositional Type Algebra & Sum Types:** First-class descriptors for nested records (by descriptor value, not string), `(list-of T)`, `(map-of K V)`, `(maybe T)`, and recursive tagged unions `(defunion Expr (Lit (v int)) (Add (l Expr) (r Expr)))`.
2. **Required vs. Default vs. `nil` + Default Thunks:** Distinguish missing required fields from `nil` defaults via explicit `has-default?` flags; evaluate defaults as thunks per instance.
3. **AST Source Spans:** Attach `(file, line, col)` to parsed forms (`(ast/span form)`) and propagate call-site blame across macro expansion.
4. **Full Callable Introspection (`fn/info`):** Expose `(fn/info f) -> {kind, name, params, variadic?, doc, span, body}` to auto-derive CLI parsers, RPC stubs, and tool schemas from `defn`.
5. **`macroexpand-all`:** Binding-aware recursive code-walker for static analysis and Ring-3-to-WASM32 compilation.
6. **Top-Level `do`-Splicing Staging Contract:** Guarantee Scheme-`begin` sequential expand-then-eval semantics for top-level `(do ...)` emitted by composite macros.
