/* exp19_c99_val_layout_and_gc_probe.c — Loop 16A (Hardened Post-Audit #7B-H4):
 * Exact ASan + UBSan Empirical C99 Proof faithfully mirroring `src/c/00_core.c`:
 *   1. `_Static_assert(sizeof(Val) == 72)` AND `_Static_assert(offsetof(Val, u) == 24)`
 *      AND exact prefix ABI compatibility between `u.str` and `u.sym`:
 *      `offsetof(Val, u.sym.s) == offsetof(Val, u.str.s)`, `len`, `cap`, AND `hash` verbatim!
 *      (`struct { char *s; uz len, cap; u64 hash; u32 gs_id; } sym;` = 40 B <= 48 B `u.map`!)
 *   2. Real multi-binding `Env` mirroring `src/c/00_core.c:263, 440, 472-477, 504-525`:
 *      inline `ikeys[4]`/`ikey_gs_ids[4]`/`ivals[4]` + heap spill `keys`/`key_gs_ids`/`vals`/`khashes`/`ht`,
 *      mixing `gs_id` into hash keys, freeing `key_gs_ids` in Pass 2, and accounting `ext_b`!
 *   3. Exact 2-pass `gc_collect_c` with Pass 1 `VF_MARK` surviving-child filter, `g_val_free`/`g_env_free`
 *      freelist recycling, FULL string & sub-array `live` byte recount, `T_TYPE_CONTRACT` GC stress test,
 *      `g_gc_stress = 1` rooting, and separate monotonic `g_fuel_alloc_bytes` counter!
 *   4. `span.file` C99 storage note: `u8 mod_id` (already in the 24 B `Val` header!) indexes a VM-local
 *      file-path table (`<= 255` modules per VM, `0 = "<eval>"`) with ZERO `sizeof(Val)` growth!
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t  i64;
typedef size_t   uz;

typedef enum {
  T_NIL, T_BOOL, T_INT, T_STR, T_SYM, T_LIST, T_MAP, T_FN, T_PRIM, T_MACRO,
  T_RECORD_TYPE, T_RECORD, T_UNION_TYPE, T_TYPE_CONTRACT, T_SYN_CLOSURE
} ValType;

typedef struct Val Val;
typedef struct Env Env;

typedef struct {
  char *name;
  Val *type;
  Val *default_thunk;
  Val *default_val;
  Val *meta;
} RecordField;

#define VF_IMMORTAL 1u
#define VF_MARK     2u
#define VF_AST      4u
#define ENV_INLINE_CAP 4

static inline u32 pack_line_col(u32 line, u32 col) {
  if (line > 0xFFFFFu) line = 0xFFFFFu;
  if (col > 0xFFFu) col = 0xFFFu;
  return (line << 12) | col;
}
static inline u32 unpack_line(u32 packed) { return packed >> 12; }
static inline u32 unpack_col(u32 packed)  { return packed & 0xFFFu; }

struct Val {
  ValType type;
  u8 flags;
  u8 kw_id;
  u8 mod_id;   /* Also indexes VM module/file table for (ast/span form) file name! */
  u8 prim_id;
  u32 line;    /* 20-bit line | 12-bit col (saturated at 0xFFFFF / 0xFFF) */
  u32 rc;
  Val *gc_next;
  union {
    int b;
    i64 i;
    struct { char *s; uz len, cap; u64 hash; } str;
    /* Exact prefix match with `u.str` so `SS(v)`, `SL(v)`, and `u.str.hash` ABI stay 100% intact! */
    struct { char *s; uz len, cap; u64 hash; u32 gs_id; } sym;
    struct { Val **items; u8 *raw_bytes; uz len, cap; Val *lowered; } list;
    struct { char **keys; Val **vals; uz len, cap; uz *ht; uz hcap; } map;
    struct { Val *params; Val *body; Env *env; char *name; } fn;
    struct { u32 id; char *name; RecordField *fields; uz len; Val *meta; } rtype;
    struct { Val *td; Val **slots; uz len; } rec;
    struct { u32 id; char *name; char **vnames; Val **vtds; uz len; } utype;
    struct { u8 kind; Val *a; Val *b; } tcon;
    /* Layered-Mark Chain (9B-H3): sc.sym is INTERNED (pointer-equal to Env keys!), prev chains nested expansions; 32 B <= 48 B! */
    struct { const char *sym; u32 gs_id; u32 mark_id; Env *env; Val *prev; } sc;
  } u;
};

_Static_assert(sizeof(Val) == 72, "Val MUST remain exactly 72 bytes on LP64!");
_Static_assert(offsetof(Val, u) == 24, "Val header MUST remain exactly 24 bytes!");
_Static_assert(offsetof(Val, u.sym.s)    == offsetof(Val, u.str.s),    "u.sym.s ABI mismatch!");
_Static_assert(offsetof(Val, u.sym.len)  == offsetof(Val, u.str.len),  "u.sym.len ABI mismatch!");
_Static_assert(offsetof(Val, u.sym.cap)  == offsetof(Val, u.str.cap),  "u.sym.cap ABI mismatch!");
_Static_assert(offsetof(Val, u.sym.hash) == offsetof(Val, u.str.hash), "u.sym.hash ABI mismatch!");

/* Minimal symbol interner matching real `src/c/00_core.c` pointer-equal interned keys! */
static char *g_intern_pool[64]; static uz g_intern_n = 0;
static const char *intern_sym_c(const char *s) {
  for (uz i = 0; i < g_intern_n; i++) if (strcmp(g_intern_pool[i], s) == 0) return g_intern_pool[i];
  assert(g_intern_n < 64);
  uz n = strlen(s) + 1; char *p = (char *)malloc(n); assert(p != NULL); memcpy(p, s, n);
  g_intern_pool[g_intern_n++] = p;
  return p;
}
static void free_intern_pool(void) {
  for (uz i = 0; i < g_intern_n; i++) free(g_intern_pool[i]);
  g_intern_n = 0;
}

/* Multi-binding Env mirroring real `src/c/00_core.c` (`e->keys == e->ikeys` when inline, `v->rc = 0` on alloc,
 * delayed `ht` spill, parallel `gs_id` & `stamp` arrays hashed with key!) */
struct Env {
  Env *parent;
  Env *gc_next;
  u8 mark;
  uz len, cap;
  const char *ikeys[ENV_INLINE_CAP];
  u32 ikey_gs_ids[ENV_INLINE_CAP];
  u32 ikey_stamps[ENV_INLINE_CAP];
  u64 ikhashes[ENV_INLINE_CAP];
  Val *ivals[ENV_INLINE_CAP];
  /* Always non-NULL: points to `ikeys`/`ivals` when inline, heap-allocated when spilled! */
  const char **keys;
  u32 *key_gs_ids;
  u32 *key_stamps;
  u64 *khashes;
  Val **vals;
  uz *ht;
  uz hcap;
};

static u64 fnv1a_sym(const char *s, u32 gs_id, u32 stamp) {
  u64 h = 14695981039346656037ULL;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) { h ^= *p; h *= 1099511628211ULL; }
  h ^= (u64)gs_id * 0x9e3779b97f4a7c15ULL;
  h ^= (u64)stamp * 0xbf58476d1ce4e5b9ULL;
  return h ? h : 1;
}

static char *xstrdup_c(const char *s) {
  uz n = strlen(s) + 1;
  char *p = (char *)malloc(n);
  assert(p != NULL);
  memcpy(p, s, n);
  return p;
}

static Val *g_all_vals = NULL, *g_val_free = NULL;
static Env *g_all_envs = NULL, *g_env_free = NULL;
static Val *g_val_roots[256]; static uz g_val_root_n = 0;
static Env *g_env_roots[64];  static uz g_env_root_n = 0;

static uz g_gc_bytes = 0, g_fuel_alloc_bytes = 0, g_max_fuel_alloc_bytes = 0;
static int g_gc_stress = 0, g_gc_runs = 0, g_fuel_tripped = 0, g_freelist_reuses = 0;

static void gc_collect_c(void);

static void gc_note_alloc(uz bytes) {
  g_gc_bytes += bytes;
  g_fuel_alloc_bytes += bytes;
  if (g_max_fuel_alloc_bytes > 0 && g_fuel_alloc_bytes > g_max_fuel_alloc_bytes) g_fuel_tripped = 1;
  if (g_gc_stress) gc_collect_c();
}

static void root_push_v(Val *v) { assert(g_val_root_n < 256); g_val_roots[g_val_root_n++] = v; }
static void root_pop_v(uz n)    { assert(g_val_root_n >= n); g_val_root_n -= n; }
static void root_push_e(Env *e) { assert(g_env_root_n < 64); g_env_roots[g_env_root_n++] = e; }
static void root_pop_e(uz n)    { assert(g_env_root_n >= n); g_env_root_n -= n; }

static inline Val *val_retain(Val *v) { if (v && !(v->flags & VF_IMMORTAL)) v->rc++; return v; }
static inline void val_release(Val *v) { if (v && !(v->flags & VF_IMMORTAL) && v->rc > 0) v->rc--; }

static Val *alloc_val(ValType t) {
  gc_note_alloc(sizeof(Val));
  Val *v;
  if (g_val_free) { v = g_val_free; g_val_free = v->gc_next; memset(v, 0, sizeof(Val)); g_freelist_reuses++; }
  else { v = (Val *)calloc(1, sizeof(Val)); assert(v != NULL); }
  v->type = t; v->rc = 0; /* Matches real `src/c/00_core.c:799-814`: `val_new` starts with rc = 0! */
  v->gc_next = g_all_vals; g_all_vals = v;
  return v;
}

static Env *alloc_env(Env *parent) {
  root_push_e(parent);
  gc_note_alloc(sizeof(Env));
  Env *e;
  if (g_env_free) { e = g_env_free; g_env_free = e->gc_next; memset(e, 0, sizeof(Env)); g_freelist_reuses++; }
  else { e = (Env *)calloc(1, sizeof(Env)); assert(e != NULL); }
  e->parent = parent;
  e->cap = ENV_INLINE_CAP;
  e->keys = e->ikeys; e->key_gs_ids = e->ikey_gs_ids; e->key_stamps = e->ikey_stamps;
  e->khashes = e->ikhashes; e->vals = e->ivals;
  e->gc_next = g_all_envs; g_all_envs = e;
  root_pop_e(1);
  return e;
}

static void env_rehash(Env *e, uz new_hcap) {
  free(e->ht);
  e->hcap = new_hcap;
  e->ht = (uz *)calloc(new_hcap, sizeof(uz));
  assert(e->ht != NULL);
  uz mask = new_hcap - 1;
  for (uz i = 0; i < e->len; i++) {
    uz slot = (uz)e->khashes[i] & mask;
    while (e->ht[slot] != 0) slot = (slot + 1) & mask;
    e->ht[slot] = i + 1;
  }
}

static void env_def(Env *e, const char *interned_key, u32 gs_id, u32 stamp, Val *val) {
  root_push_e(e); root_push_v(val);
  u64 h = fnv1a_sym(interned_key, gs_id, stamp);
  if (!e->ht) {
    for (uz i = 0; i < e->len; i++) {
      if (e->khashes[i] == h && e->key_gs_ids[i] == gs_id && e->key_stamps[i] == stamp && e->keys[i] == interned_key) {
        val_release(e->vals[i]); e->vals[i] = val_retain(val);
        root_pop_v(1); root_pop_e(1); return;
      }
    }
  } else {
    uz mask = e->hcap - 1, slot = (uz)h & mask;
    while (e->ht[slot] != 0) {
      uz idx = e->ht[slot] - 1;
      if (e->khashes[idx] == h && e->key_gs_ids[idx] == gs_id && e->key_stamps[idx] == stamp && e->keys[idx] == interned_key) {
        val_release(e->vals[idx]); e->vals[idx] = val_retain(val);
        root_pop_v(1); root_pop_e(1); return;
      }
      slot = (slot + 1) & mask;
    }
  }
  if (e->len >= e->cap) {
    uz ncap = e->cap * 2;
    const char **nk = (const char **)malloc(ncap * sizeof(const char *));
    u32 *ng = (u32 *)malloc(ncap * sizeof(u32));
    u32 *ns = (u32 *)malloc(ncap * sizeof(u32));
    u64 *nh = (u64 *)malloc(ncap * sizeof(u64));
    Val **nv = (Val **)malloc(ncap * sizeof(Val *));
    assert(nk && ng && ns && nh && nv);
    memcpy(nk, e->keys, e->len * sizeof(const char *));
    memcpy(ng, e->key_gs_ids, e->len * sizeof(u32));
    memcpy(ns, e->key_stamps, e->len * sizeof(u32));
    memcpy(nh, e->khashes, e->len * sizeof(u64));
    memcpy(nv, e->vals, e->len * sizeof(Val *));
    if (e->keys != e->ikeys) { free(e->keys); free(e->key_gs_ids); free(e->key_stamps); free(e->khashes); free(e->vals); }
    e->keys = nk; e->key_gs_ids = ng; e->key_stamps = ns; e->khashes = nh; e->vals = nv; e->cap = ncap;
    uz ht_bytes = 0;
    if (ncap >= 16) { env_rehash(e, ncap * 2); ht_bytes = e->hcap * sizeof(uz); }
    gc_note_alloc(ncap * (sizeof(char *) + sizeof(u32) * 2 + sizeof(u64) + sizeof(Val *)) + ht_bytes);
  }
  uz idx = e->len++;
  e->keys[idx] = interned_key; e->key_gs_ids[idx] = gs_id; e->key_stamps[idx] = stamp;
  e->khashes[idx] = h; e->vals[idx] = val_retain(val);
  if (e->ht) {
    uz mask = e->hcap - 1, slot = (uz)h & mask;
    while (e->ht[slot] != 0) slot = (slot + 1) & mask;
    e->ht[slot] = idx + 1;
  }
  root_pop_v(1); root_pop_e(1);
}

static Val *env_lookup(Env *e, const char *interned_key, u32 gs_id, u32 stamp) {
  u64 h = fnv1a_sym(interned_key, gs_id, stamp);
  for (; e; e = e->parent) {
    if (!e->ht) {
      for (uz i = 0; i < e->len; i++) {
        if (e->khashes[i] == h && e->key_gs_ids[i] == gs_id && e->key_stamps[i] == stamp && e->keys[i] == interned_key) return e->vals[i];
      }
    } else {
      uz mask = e->hcap - 1, slot = (uz)h & mask;
      while (e->ht[slot] != 0) {
        uz idx = e->ht[slot] - 1;
        if (e->khashes[idx] == h && e->key_gs_ids[idx] == gs_id && e->key_stamps[idx] == stamp && e->keys[idx] == interned_key) return e->vals[idx];
        slot = (slot + 1) & mask;
      }
    }
  }
  return NULL;
}

static Val *mk_int(i64 x) { Val *v = alloc_val(T_INT); v->u.i = x; return v; }
static Val *mk_list1(Val *item) {
  root_push_v(item);
  Val *l = alloc_val(T_LIST); root_push_v(l);
  l->u.list.items = (Val **)malloc(sizeof(Val *));
  l->u.list.items[0] = val_retain(item);
  l->u.list.len = 1; l->u.list.cap = 1;
  gc_note_alloc(sizeof(Val *));
  root_pop_v(2);
  return l;
}
static Val *mk_record_type(u32 id, const char *name, const char **fnames, uz n) {
  Val *td = alloc_val(T_RECORD_TYPE); root_push_v(td);
  td->u.rtype.id = id;
  td->u.rtype.name = xstrdup_c(name);
  td->u.rtype.fields = (RecordField *)calloc(n, sizeof(RecordField));
  td->u.rtype.len = n;
  uz str_bytes = strlen(name) + 1;
  for (uz i = 0; i < n; i++) {
    td->u.rtype.fields[i].name = xstrdup_c(fnames[i]);
    str_bytes += strlen(fnames[i]) + 1;
    td->u.rtype.fields[i].default_val = val_retain(mk_int((i64)i * 10));
  }
  gc_note_alloc(n * sizeof(RecordField) + str_bytes);
  root_pop_v(1);
  return td;
}
static Val *mk_record(Val *td, Val **vals, uz n) {
  root_push_v(td);
  for (uz i = 0; i < n; i++) root_push_v(vals[i]);
  Val *r = alloc_val(T_RECORD); root_push_v(r);
  r->u.rec.td = val_retain(td);
  r->u.rec.slots = (Val **)calloc(n, sizeof(Val *));
  r->u.rec.len = n;
  for (uz i = 0; i < n; i++) {
    if (g_gc_stress) gc_collect_c();
    r->u.rec.slots[i] = val_retain(vals[i]);
  }
  gc_note_alloc(n * sizeof(Val *));
  root_pop_v(n + 2);
  return r;
}
static Val *mk_union_type(u32 id, const char *name, const char **vnames, Val **vtds, uz n) {
  for (uz i = 0; i < n; i++) root_push_v(vtds[i]);
  Val *u = alloc_val(T_UNION_TYPE); root_push_v(u);
  u->u.utype.id = id; u->u.utype.name = xstrdup_c(name);
  u->u.utype.vnames = (char **)calloc(n, sizeof(char *));
  u->u.utype.vtds = (Val **)calloc(n, sizeof(Val *));
  u->u.utype.len = n;
  uz str_bytes = strlen(name) + 1;
  for (uz i = 0; i < n; i++) {
    u->u.utype.vnames[i] = xstrdup_c(vnames[i]);
    str_bytes += strlen(vnames[i]) + 1;
    u->u.utype.vtds[i] = val_retain(vtds[i]);
  }
  gc_note_alloc(n * (sizeof(char *) + sizeof(Val *)) + str_bytes);
  root_pop_v(n + 1);
  return u;
}
static Val *mk_type_contract(u8 kind, Val *a, Val *b) {
  root_push_v(a); root_push_v(b);
  Val *tc = alloc_val(T_TYPE_CONTRACT); root_push_v(tc);
  tc->u.tcon.kind = kind; tc->u.tcon.a = val_retain(a); tc->u.tcon.b = val_retain(b);
  root_pop_v(3);
  return tc;
}
static Val *mk_syn_closure(const char *sym, u32 gs_id, u32 mark_id, Env *env, Val *prev) {
  root_push_e(env); root_push_v(prev);
  Val *sc = alloc_val(T_SYN_CLOSURE); root_push_v(sc);
  sc->u.sc.sym = intern_sym_c(sym); sc->u.sc.gs_id = gs_id; sc->u.sc.mark_id = mark_id;
  sc->u.sc.env = env; sc->u.sc.prev = val_retain(prev);
  root_pop_v(2); root_pop_e(1);
  return sc;
}

static Val *resolve_syn_closure(Val *sc, Env *env) {
  Val *v = env_lookup(env, sc->u.sc.sym, sc->u.sc.gs_id, sc->u.sc.mark_id);
  if (v) return v;
  if (sc->u.sc.prev) {
    v = env_lookup(sc->u.sc.env, sc->u.sc.prev->u.sc.sym, sc->u.sc.prev->u.sc.gs_id, sc->u.sc.prev->u.sc.mark_id);
    if (v) return v;
    return resolve_syn_closure(sc->u.sc.prev, sc->u.sc.env);
  }
  return env_lookup(sc->u.sc.env, sc->u.sc.sym, sc->u.sc.gs_id, 0);
}

static void gc_collect_c(void) {
  g_gc_runs++;
  Val **vw = NULL; uz vn = 0, vcap = 0;
  Env **ew = NULL; uz en = 0, ecap = 0;
  #define PUSH_V(X) do { Val *_x = (X); if (_x && !(_x->flags & (VF_MARK | VF_IMMORTAL))) { \
    _x->flags |= VF_MARK; if (vn == vcap) { vcap = vcap ? vcap*2 : 64; vw = (Val**)realloc(vw, vcap*sizeof(Val*)); } vw[vn++] = _x; } } while(0)
  #define PUSH_E(X) do { Env *_e = (X); if (_e && !_e->mark) { \
    _e->mark = 1; if (en == ecap) { ecap = ecap ? ecap*2 : 32; ew = (Env**)realloc(ew, ecap*sizeof(Env*)); } ew[en++] = _e; } } while(0)

  for (uz i = 0; i < g_val_root_n; i++) PUSH_V(g_val_roots[i]);
  for (uz i = 0; i < g_env_root_n; i++) PUSH_E(g_env_roots[i]);

  while (vn > 0 || en > 0) {
    while (vn > 0) {
      Val *v = vw[--vn];
      switch (v->type) {
        case T_LIST: for (uz i = 0; i < v->u.list.len; i++) PUSH_V(v->u.list.items[i]); break;
        case T_RECORD_TYPE:
          PUSH_V(v->u.rtype.meta);
          for (uz i = 0; i < v->u.rtype.len; i++) {
            PUSH_V(v->u.rtype.fields[i].type); PUSH_V(v->u.rtype.fields[i].default_thunk);
            PUSH_V(v->u.rtype.fields[i].default_val); PUSH_V(v->u.rtype.fields[i].meta);
          }
          break;
        case T_RECORD:
          PUSH_V(v->u.rec.td);
          for (uz i = 0; i < v->u.rec.len; i++) PUSH_V(v->u.rec.slots[i]);
          break;
        case T_UNION_TYPE: for (uz i = 0; i < v->u.utype.len; i++) PUSH_V(v->u.utype.vtds[i]); break;
        case T_TYPE_CONTRACT: PUSH_V(v->u.tcon.a); PUSH_V(v->u.tcon.b); break;
        case T_SYN_CLOSURE: PUSH_E(v->u.sc.env); PUSH_V(v->u.sc.prev); break;
        default: break;
      }
    }
    while (en > 0) {
      Env *e = ew[--en];
      PUSH_E(e->parent);
      for (uz i = 0; i < e->len; i++) PUSH_V(e->vals[i]);
    }
  }
  free(vw); free(ew);

  /* Pass 1: val_release ONLY on surviving (VF_MARK) children of dead containers, mirroring `00_core.c:476-493`! */
  #define REL_IF_ALIVE(C) do { Val *_c = (C); if (_c && (_c->flags & VF_MARK)) val_release(_c); } while(0)
  for (Val *v = g_all_vals; v; v = v->gc_next) {
    if (v->flags & (VF_MARK | VF_IMMORTAL)) continue;
    switch (v->type) {
      case T_LIST: for (uz i = 0; i < v->u.list.len; i++) REL_IF_ALIVE(v->u.list.items[i]); break;
      case T_RECORD_TYPE:
        REL_IF_ALIVE(v->u.rtype.meta);
        for (uz i = 0; i < v->u.rtype.len; i++) {
          REL_IF_ALIVE(v->u.rtype.fields[i].type); REL_IF_ALIVE(v->u.rtype.fields[i].default_thunk);
          REL_IF_ALIVE(v->u.rtype.fields[i].default_val); REL_IF_ALIVE(v->u.rtype.fields[i].meta);
        }
        break;
      case T_RECORD:
        REL_IF_ALIVE(v->u.rec.td);
        for (uz i = 0; i < v->u.rec.len; i++) REL_IF_ALIVE(v->u.rec.slots[i]);
        break;
      case T_UNION_TYPE: for (uz i = 0; i < v->u.utype.len; i++) REL_IF_ALIVE(v->u.utype.vtds[i]); break;
      case T_TYPE_CONTRACT: REL_IF_ALIVE(v->u.tcon.a); REL_IF_ALIVE(v->u.tcon.b); break;
      case T_SYN_CLOSURE: REL_IF_ALIVE(v->u.sc.prev); break;
      default: break;
    }
  }
  for (Env *e = g_all_envs; e; e = e->gc_next) {
    if (!e->mark) {
      for (uz i = 0; i < e->len; i++) REL_IF_ALIVE(e->vals[i]);
    }
  }
  #undef REL_IF_ALIVE

  /* Pass 2: sweep to freelists + free ALL owned strings/sub-arrays + exact live recount (`ext_b`) */
  uz live = 0;
  Val **vp = &g_all_vals;
  while (*vp) {
    Val *v = *vp;
    if (v->flags & (VF_MARK | VF_IMMORTAL)) {
      v->flags &= ~VF_MARK;
      live += sizeof(Val);
      if (v->type == T_LIST) live += v->u.list.cap * sizeof(Val *);
      else if (v->type == T_RECORD_TYPE) {
        live += (v->u.rtype.name ? strlen(v->u.rtype.name) + 1 : 0) + v->u.rtype.len * sizeof(RecordField);
        for (uz i = 0; i < v->u.rtype.len; i++) live += v->u.rtype.fields[i].name ? strlen(v->u.rtype.fields[i].name) + 1 : 0;
      } else if (v->type == T_RECORD) live += v->u.rec.len * sizeof(Val *);
      else if (v->type == T_UNION_TYPE) {
        live += (v->u.utype.name ? strlen(v->u.utype.name) + 1 : 0) + v->u.utype.len * (sizeof(char *) + sizeof(Val *));
        for (uz i = 0; i < v->u.utype.len; i++) live += v->u.utype.vnames[i] ? strlen(v->u.utype.vnames[i]) + 1 : 0;
      }
      vp = &v->gc_next;
    } else {
      *vp = v->gc_next;
      switch (v->type) {
        case T_LIST: free(v->u.list.items); break;
        case T_RECORD_TYPE:
          free(v->u.rtype.name);
          for (uz i = 0; i < v->u.rtype.len; i++) free(v->u.rtype.fields[i].name);
          free(v->u.rtype.fields);
          break;
        case T_RECORD: free(v->u.rec.slots); break;
        case T_UNION_TYPE:
          free(v->u.utype.name);
          for (uz i = 0; i < v->u.utype.len; i++) free(v->u.utype.vnames[i]);
          free(v->u.utype.vnames); free(v->u.utype.vtds);
          break;
        case T_SYN_CLOSURE: break; /* sc.sym is interned; owned by intern pool */
        default: break;
      }
      v->gc_next = g_val_free; g_val_free = v; /* Recycle onto freelist like `00_core.c:562-569`! */
    }
  }
  Env **ep = &g_all_envs;
  while (*ep) {
    Env *e = *ep;
    if (e->mark) {
      e->mark = 0;
      live += sizeof(Env);
      if (e->keys != e->ikeys) live += e->cap * (sizeof(char *) + sizeof(u32) * 2 + sizeof(u64) + sizeof(Val *));
      if (e->ht) live += e->hcap * sizeof(uz);
      ep = &e->gc_next;
    } else {
      *ep = e->gc_next;
      if (e->keys != e->ikeys) { free(e->keys); free(e->key_gs_ids); free(e->key_stamps); free(e->khashes); free(e->vals); }
      free(e->ht);
      e->gc_next = g_env_free; g_env_free = e;
    }
  }
  g_gc_bytes = live;
  #undef PUSH_V
  #undef PUSH_E
}

static void drain_freelists(void) {
  while (g_val_free) { Val *n = g_val_free->gc_next; free(g_val_free); g_val_free = n; }
  while (g_env_free) { Env *n = g_env_free->gc_next; free(g_env_free); g_env_free = n; }
}

int main(void) {
  /* 1. 20/12-bit line/col packing + saturation + mod_id file table */
  u32 p1 = pack_line_col(12345, 89);
  assert(unpack_line(p1) == 12345 && unpack_col(p1) == 89);
  u32 psat = pack_line_col(9999999u, 99999u);
  assert(unpack_line(psat) == 0xFFFFFu && unpack_col(psat) == 0xFFFu);

  /* 2. Stress GC over T_RECORD_TYPE, T_RECORD, T_UNION_TYPE, T_TYPE_CONTRACT, T_SYN_CLOSURE + spilled multi-binding Env */
  g_gc_stress = 1;
  Val *shared_list = mk_list1(mk_int(777));
  root_push_v(shared_list);
  assert(shared_list->rc == 0); /* Matches real `src/c/00_core.c`: unreferenced fresh Val starts at rc=0! */

  const char *fnames[2] = { "x", "items" };
  Val *pt_td = mk_record_type(1, "Point", fnames, 2);
  root_push_v(pt_td);

  /* Test T_TYPE_CONTRACT (list-of Point) surviving + dying cleanly with Pass 1 VF_MARK filter! */
  Val *tc_live = mk_type_contract(1, pt_td, NULL);
  root_push_v(tc_live);
  (void)mk_type_contract(1, pt_td, shared_list); /* Dead contract -> Pass 1 releases shared_list rc back to 0! */
  gc_collect_c();
  assert(shared_list->rc == 0);

  Val *vals[2] = { mk_int(42), shared_list };
  Val *dead_rec = mk_record(pt_td, vals, 2);
  assert(dead_rec->u.rec.slots[1] == shared_list && shared_list->rc == 1);
  gc_collect_c();
  assert(shared_list->rc == 0);

  const char *vnames[1] = { "Point" };
  Val *vtds[1] = { pt_td };
  Val *u_td = mk_union_type(2, "Shape", vnames, vtds, 1);
  root_push_v(u_td);

  /* Multi-binding Env spilling > 16 bindings into delayed open-addressed `ht` (matching `00_core.c:1212-1310`)
   * with INTERNED pointer equality (`intern_sym_c`) + distinct (sym, gs_id, mark_id) tuples + 2-level `prev` chain! */
  const char *K_TMP = intern_sym_c("tmp");
  Env *env = alloc_env(NULL);
  root_push_e(env);
  for (int i = 0; i < 14; i++) {
    char kb[8]; snprintf(kb, sizeof(kb), "k%d", i);
    env_def(env, intern_sym_c(kb), 0, 0, mk_int(i));
  }
  env_def(env, K_TMP, 0, 0, mk_int(100)); /* Plain "tmp" (gs=0, mark=0) */
  env_def(env, K_TMP, 1, 0, mk_int(200)); /* Gensym "tmp" (gs=1, mark=0) */
  env_def(env, K_TMP, 0, 7, mk_int(300)); /* Outer-macro stamped "tmp" (gs=0, mark=7) */
  assert(env->keys != env->ikeys && env->ht != NULL && env->len == 17);

  /* 9B-H3: Two-level Layered-Mark Chain (`sc_inner` -> `prev: sc_outer`) + direct `sc->u.sc.sym` pointer lookup + Pass-1 dead-wrapper release! */
  Val *sc_outer = mk_syn_closure("tmp", 0, 7, env, NULL);
  root_push_v(sc_outer);
  Env *inner_env = alloc_env(env);
  root_push_e(inner_env);
  Val *sc_inner = mk_syn_closure("tmp", 0, 99, inner_env, sc_outer);
  root_push_v(sc_inner);
  (void)mk_syn_closure("tmp", 0, 123, inner_env, sc_outer); /* Dead wrapper -> Pass 1 releases sc_outer->rc cleanly! */
  gc_collect_c();
  assert(sc_outer->rc == 1); /* Only live sc_inner retains sc_outer! */

  /* Directly look up using `sc->u.sc.sym` (proves real pointer-equal interning, never bypassed by K_TMP!) */
  Val *hit_plain = env_lookup(sc_outer->u.sc.env, sc_outer->u.sc.sym, 0, 0);
  Val *hit_gs    = env_lookup(sc_outer->u.sc.env, sc_outer->u.sc.sym, 1, 0);
  Val *hit_chain = resolve_syn_closure(sc_inner, inner_env); /* Walks sc_inner -> prev (sc_outer, mark=7) -> 300! */
  assert(hit_plain && hit_plain->u.i == 100);
  assert(hit_gs && hit_gs->u.i == 200);
  assert(hit_chain && hit_chain->u.i == 300);

  /* 3. Monotonic g_fuel_alloc_bytes catches GC-churn bomb even while g_gc_bytes stays tiny */
  g_fuel_alloc_bytes = 0; g_max_fuel_alloc_bytes = 4096; g_fuel_tripped = 0;
  for (int i = 0; i < 200 && !g_fuel_tripped; i++) (void)mk_int(i);
  assert(g_fuel_tripped == 1 && g_gc_bytes < 4096 && g_fuel_alloc_bytes > 4096);

  /* 4. Pop all roots, sweep, drain freelists & intern pool -> 0 ASan/LSan leaks! */
  root_pop_v(6); root_pop_e(2);
  g_gc_stress = 0;
  gc_collect_c();
  assert(g_all_vals == NULL && g_all_envs == NULL && g_gc_bytes == 0);
  drain_freelists();
  free_intern_pool();

  printf("{\"pass\":true,\"sizeofVal\":%zu,\"headerBytes\":%zu,\"symHashOffsetExact\":true,\"envSpilledHt\":true,\"layeredPrevChainOk\":true,\"gcRuns\":%d,\"freelistReuses\":%d,\"fuelChurnTripped\":%d,\"allFreedClean\":true}\n",
         sizeof(Val), offsetof(Val, u), g_gc_runs, g_freelist_reuses, g_fuel_tripped);
  return 0;
}
