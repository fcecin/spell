# 11 — Ring-3 Reflective `shimu` VM Implementation Lab & Byte-Cost Proof (Experiment 12, Hardened v5.1)

*Status: Hardened v5.1 Executed & Passed (`allPassed: true`, **135/135 assertions** closing EVERY Audit #5B, #6B, #7B, #8B, AND #9B finding — `FuelError` across `try`/`catch`/`finally`/`json/parse`/`jwt/decode`, `list/flat-map` + builtin `callFn` step, `valStrBytes`/`bytesToRawKey`/`cmpStrBytes`/`deepEq`/`str/common-prefix`/`str/common-suffix` metering, Layered-Mark Chain multi-level hygiene + `quoteDepth` unquote clearing + `SHADOW_SENTINEL` stop + nested-`do`/`when`/`unless`/`while` `macroexpand-all`, AND real `00_core.c` `u.sym` prefix ABI + `Val *prev` + interned `sc.sym` + `v->rc = 0` + `e->keys == e->ikeys` proven under GCC ASan+UBSan in `exp19` v4).*

Driver: [`experiments/exp12_shimu_pl_lab.mjs`](../../lab/exp12_shimu_pl_lab.mjs) · Patched Scratch Engine: [`experiments/scratch_01_engine_v2.js`](../../lab/scratch_01_engine_v2.js) · C99 ASan Probe: [`experiments/exp19_c99_val_layout_and_gc_probe.c`](../../lab/exp19_c99_val_layout_and_gc_probe.c).

---

## 1. Exact Byte-Cost & Load Latency Delta on Real `src/web/01_engine.js` (v5)

*(Consistent binary KiB units throughout: `1 KiB = 1,024 B`.)*

| Metric | Baseline `src/web/01_engine.js` | Hardened Phase A + B v5.1 (`scratch_01_engine_v2.js`) | Delta |
|---|---:|---:|---:|
| Lines of Code (LOC) | 4,638 | **5,595** | **+957 LOC** |
| Raw Uncompressed Bytes | 225,228 B (219.9 KiB) | **280,139 B (273.6 KiB)** | +54,911 B (+53.6 KiB) |
| **Gzip-9 Wire Bytes** | **50,991 B (49.8 KiB)** | **63,006 B (61.5 KiB)** | **+12,015 B (+11.7 KiB)** |
| V8 Cold Parse/Load Time | ~5.53 ms | **5.72 ms** *(cold `vm.runInContext`)* | +0.19 ms |
| Cross-VM Mutable Module State | **0** | **0** (`_activeAllocHook` & `_activeStepHook` bracketed in `finally`) | 0 |

---

## 2. Hardened PL Torture & Security Suite Results (`exp12` v5.1 — 135 Assertions Across Audits #5B–#9B)

| Suite | What It Proved Live on Hardened `scratch_01_engine_v2.js` v5.1 | Status |
|---|---|---|
| `C1_H1_all_23_fuel_and_hang_bombs` | ALL **23/23** live fuel/OOM/CPU-hang bombs halted cleanly. | **PASS (23/23)** |
| `H2_all_syn_quasiquote_and_for_range_reproducers` | ALL **13/13** `6B-H2` hygiene & `for`-range reproducers passed cleanly under Layered-Mark Chain Syntactic Closures. | **PASS (13/13)** |
| `Audit7B + Audit8B + Audit9B Reproducer Suite` | ALL **86/86** (`40` Audit #7B + `24` Audit #8B + `22` Audit #9B) reproducers closed & automated: `FuelError` across `try`/`catch`/`finally`/`json/parse`/`jwt/decode`, `list/flat-map` OOM & `callFn` builtin step, `valStrBytes`/`bytesToRawKey`/`cmpStrBytes`/`deepEq`/`str/common-prefix`/`str/common-suffix`/`utf8/len`/`hash/crc32`/`bytesIndexOf`/`audio/wav-decode` metering, `gfx/line` & `gfx/circle` ULP bounds, **Layered-Mark Chain Hygiene** + `quoteDepth` unquote tracking (`def-q`, `def-qs`) + `SHADOW_SENTINEL` stop in `resolveSynClosure` + nested-`do`/`defmacro`/`when`/`unless`/`while` `macroexpand-all` + `get`/`has?`/150k-splice/`str/replace` 64 MiB guards! | **PASS (86/86)** |
| `M1_M3_M4_M5_sentinel_records_import_errors` | ALL **13/13** `6B-M1/M3/M4/M5` checks (`SHADOW_SENTINEL`, `assoc-in`/`update-in` on `T_RECORD`, `import` `\0*` filter, missing-arg `ShimuError` guards, `deepEq` contract normalization). | **PASS (13/13)** |

---

## 3. Exact C99 Parity Blueprint (`src/c/00_core.c` + `src/c/30_eval_cli.c`, Hardened Post-Audit #9B-H3)

Verified line-by-line against [`src/c/00_core.c`](https://github.com/fcecin/shimu/blob/main/src/c/00_core.c#L196-L1660) and [`src/c/30_eval_cli.c`](https://github.com/fcecin/shimu/blob/main/src/c/30_eval_cli.c#L131-L1140) AND proven live under `gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined` in [`experiments/exp19_c99_val_layout_and_gc_probe.c`](../../lab/exp19_c99_val_layout_and_gc_probe.c) v4:

1. **Exact `T_SYM` / `T_STR` Shared-Prefix ABI & Layered-Mark Chain `Val` (`sizeof(Val) == 72` Preserved):**
   - `T_SYM` shares `u.str`'s `{ char *s; uz len, cap; u64 hash; }` prefix and appends `u32 gs_id` strictly AFTER `hash` (`_Static_assert(sizeof(Val) == 72)` AND `_Static_assert(offsetof(Val, u.sym.hash) == offsetof(Val, u.str.hash))`!), while `u.sc` stores `{ const char *sym; u32 gs_id; u32 mark_id; Env *env; Val *prev; }` (`32 B <= 48 B`, where `sc.sym` is **interned** via `intern_sym_c` for pointer-equal `Env` lookup, and `Val *prev` implements the full v5 Layered-Mark Chain!):
     ```c
     struct { char *s; uz len, cap; u64 hash; } str;
     struct { char *s; uz len, cap; u64 hash; u32 gs_id; } sym; /* 40 B <= 48 B union */
     struct { u32 id; char *name; RecordField *fields; uz len; Val *meta; } rtype;
     struct { Val *td; Val **slots; uz len; } rec;
     struct { u32 id; char *name; char **vnames; Val **vtds; uz len; } utype;
     struct { u8 kind; Val *a; Val *b; } tcon;
     struct { const char *sym; u32 gs_id; u32 mark_id; Env *env; Val *prev; } sc; /* 32 B <= 48 B; interned sc.sym! */
     ```
   - **Bit-packed `line`/`col` + `u8 mod_id` reuse note (`Audit #8B-H3`):** Pack 20-bit line / 12-bit col into existing `u32 line` (saturating at `0xFFFFF` / `0xFFF`). Existing `u8 mod_id` is `T_PRIM`'s live `BUILTIN_MODS[]` cache slot at `src/c/30_eval_cli.c:131-138` — safe to reuse as the AST file-table index ONLY on non-`T_PRIM` AST nodes, with an explicit `>= 255` saturation guard (`0 = "<eval>"`)!
   - **Real Multi-Binding `Env` & `v->rc = 0` Ownership Invariant (`Audit #8B-H3` & `#9B-H3`):** Matches `src/c/00_core.c:799-814, 1212-1310`: fresh `val_new` initializes **`v->rc = 0`**, `e->keys == e->ikeys` (never `NULL`), interned pointer equality (`e->keys[i] == sc->u.sc.sym`) alongside `(gs_id, mark_id)` tuple matching (`ikey_gs_ids`/`ikey_stamps` -> `key_gs_ids`/`key_stamps`), delayed open-addressed `e->ht` at `cap >= 16`, and full `gc_note_alloc` on every heap grow & string!
2. **Exact 2-Pass `gc_collect_c` Integration (`src/c/00_core.c:411-579`):**
   - **Mark worklist (`GC_PUSH_V` / `GC_PUSH_E`):** Push `rtype.meta` + `fields[i].*`, `rec.td` + `rec.slots[]`, `utype.vtds[]`, `tcon.{a,b}`, AND BOTH `GC_PUSH_E(v->u.sc.env)` + `GC_PUSH_V(v->u.sc.prev)`!
   - **Pass 1 `val_release` on SURVIVING (`VF_MARK`) children of dead containers (`src/c/00_core.c:474-499`):** Decrement `rc` ONLY on marked surviving children pointed to by unmarked dead containers (including `T_SYN_CLOSURE` `v->u.sc.prev`!) BEFORE Pass 2 sweep so CoW list/map `rc` stays exact!
   - **Pass 2 `free()` + `g_val_free`/`g_env_free` Freelists + Full `live` Recount:** Free ALL owned heap strings & sub-arrays (never `sc.sym`, which is interned!), recycle dead `Val`/`Env` nodes onto freelists (`0` LeakSanitizer bytes in `exp19` v4!), and include all live strings/arrays in `live`.
   - **Mandatory Slice-5 `src/c/00_core.c` & `30_eval_cli.c` Porting Checklist (Exact Verified Lines, Post-Audit #9B-H3):**
     - `30_eval_cli.c:283` (`eval_c` fast path): update `if (nt != T_LIST && nt != T_SYM) return node;` to `&& nt != T_SYN_CLOSURE` so `T_SYN_CLOSURE` is evaluated instead of returned raw!
     - `30_eval_cli.c:352` (`rerr_unbound_c`): skip `key_gs_ids[i] != 0 || key_stamps[i] != 0` when building "did you mean" hints!
     - `30_eval_cli.c:588, 601, 633` (`KW_SET` CoW fast path): compare `(gs_id, mark_id)` alongside `ritems[1]->u.str.s == xname` so `(set! x# (push x 1))` never mutates `x`'s slot!
     - `30_eval_cli.c:264, 423, 490, 505, 798, 968, 989, 1043, 1054, 1083`: migrate all raw `SS(sym)` `env_def`/`env_get` call sites (`macroexpand_form`, `defined?`, `if-let`, `when-let`, `let`, `loop`, `defn`, `defmacro`, `try/catch`) to `(interned_sym, gs_id, mark_id)` tuple APIs!
     - `30_eval_cli.c:1066-1140` (`KW_TRY`): add `g_fuel_err` flag bypassing BOTH `catch` and `finally` (mirroring JS `FuelError`)!
     - `00_core.c:1650-1653` (`val_equal_d`): split `T_SYM` from `T_STR`/`T_PRIM` to also compare `a->u.sym.gs_id == b->u.sym.gs_id`!
     - Full `g_gc_stress = 1` rooting across every `mk_*` + trailing `gc_note_alloc(...)` + separate monotonic `g_fuel_alloc_bytes`!
