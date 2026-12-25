/*
 * wasm_vm.c — Hardened Pure-C99 WASM32 MVP Interpreter
 *
 * Pre-decodes WASM32 sections and function bodies once at load time into a
 * flat, jump-resolved instruction stream with strict bounds checks, zero-UB
 * integer/shift/memory semantics, hard 16 MiB memory cap, call-stack & value-
 * stack caps, exact call_indirect signature verification, and fuel metering.
 */

#include "wasm_vm.h"

#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WASM_MAX_TYPES        1024u
#define WASM_MAX_FUNCS        8192u
#define WASM_MAX_PARAMS       64u
#define WASM_MAX_RESULTS      16u
#define WASM_MAX_LOCALS       4096u
#define WASM_MAX_GLOBALS      2048u
#define WASM_MAX_EXPORTS      8192u
#define WASM_MAX_TABLE_LEN    65536u
#define WASM_MAX_CTRL_DEPTH   256u
#define WASM_MAX_BR_TABLE     4096u
#define WASM_MAX_FUNC_OPS     524288u
#define WASM_FUEL_STRIDE      512u

/* Internal synthetic opcodes in unused WASM opcode slots */
#define OP_JMP         0xF0u
#define OP_BR_IF_ZERO  0xF1u
#define OP_FUEL_TICK   0xF2u
#define OP_MEM_COPY    0xF3u
#define OP_MEM_FILL    0xF4u
#define OP_TRUNC_SAT_0 0xF5u /* i32.trunc_sat_f32_s */
#define OP_TRUNC_SAT_1 0xF6u /* i32.trunc_sat_f32_u */
#define OP_TRUNC_SAT_2 0xF7u /* i32.trunc_sat_f64_s */
#define OP_TRUNC_SAT_3 0xF8u /* i32.trunc_sat_f64_u */
#define OP_TRUNC_SAT_4 0xF9u /* i64.trunc_sat_f32_s */
#define OP_TRUNC_SAT_5 0xFAu /* i64.trunc_sat_f32_u */
#define OP_TRUNC_SAT_6 0xFBu /* i64.trunc_sat_f64_s */
#define OP_TRUNC_SAT_7 0xFDu /* i64.trunc_sat_f64_u */

enum {
    WT_I32 = 0x7F,
    WT_I64 = 0x7E,
    WT_F32 = 0x7D,
    WT_F64 = 0x7C
};

typedef struct {
    uint8_t  n_params;
    uint8_t  n_results;
    uint8_t  params[WASM_MAX_PARAMS];
    uint8_t  results[WASM_MAX_RESULTS];
} WasmType;

typedef struct {
    uint8_t  op;
    uint8_t  arity;
    uint16_t sp_slot;
    uint32_t a;
    uint64_t b;
} WasmOp;

typedef struct {
    uint32_t target_pc;
    uint16_t sp_slot;
    uint8_t  arity;
    uint8_t  pad;
} WasmBrTarget;

typedef enum {
    HOST_NONE = 0,
    HOST_WASI_NOOP_ZERO,
    HOST_WASI_PROC_EXIT
} HostKind;

typedef struct {
    uint32_t type_idx;
    uint16_t n_params;
    uint16_t n_results;
    uint16_t n_locals;   /* total locals = n_params + extra locals */
    uint16_t max_stack;
    uint8_t  is_import;
    HostKind host_kind;
    WasmOp  *ops;
    uint32_t n_ops;
    WasmBrTarget *br_targets;
    uint32_t n_br_targets;
} WasmFunc;

typedef struct {
    uint8_t  valtype;
    uint8_t  is_mut;
    uint64_t val;
} WasmGlobal;

typedef struct {
    char    *name;
    uint8_t  kind;
    uint32_t index;
} WasmExport;

typedef struct {
    const WasmFunc *func;
    uint32_t pc;
    uint32_t locals_base;
    uint32_t base_sp;
} WasmFrame;

struct WasmVM {
    WasmType   *types;
    uint32_t    n_types;

    WasmFunc   *funcs;
    uint32_t    n_imported_funcs;
    uint32_t    n_total_funcs;

    uint32_t   *table;
    uint32_t    table_len;
    uint32_t    table_max;
    int         has_table;

    uint8_t    *mem;
    uint32_t    mem_pages;
    uint32_t    mem_max_pages;
    int         has_mem;

    WasmGlobal *globals;
    uint32_t    n_globals;

    WasmExport *exports;
    uint32_t    n_exports;

    int32_t     start_func;

    uint64_t   *stack;
    WasmFrame  *frames;

    uint64_t    fuel;
    int32_t     proc_exit_code;
    char        err[256];
};

/* ---- Helpers ---- */

const char *wasm_status_name(WasmStatus st) {
    switch (st) {
        case WASM_OK:                        return "OK";
        case WASM_ERR_PARSE:                 return "ERR_PARSE";
        case WASM_ERR_VALIDATE:              return "ERR_VALIDATE";
        case WASM_ERR_LIMIT:                 return "ERR_LIMIT";
        case WASM_ERR_OOM:                   return "ERR_OOM";
        case WASM_ERR_EXPORT:                return "ERR_EXPORT";
        case WASM_TRAP_UNREACHABLE:          return "TRAP_UNREACHABLE";
        case WASM_TRAP_DIV_ZERO:             return "TRAP_DIV_ZERO";
        case WASM_TRAP_INT_OVERFLOW:         return "TRAP_INT_OVERFLOW";
        case WASM_TRAP_MEM_OOB:              return "TRAP_MEM_OOB";
        case WASM_TRAP_CALL_INDIRECT_OOB:    return "TRAP_CALL_INDIRECT_OOB";
        case WASM_TRAP_CALL_INDIRECT_UNINIT: return "TRAP_CALL_INDIRECT_UNINIT";
        case WASM_TRAP_CALL_INDIRECT_TYPE:   return "TRAP_CALL_INDIRECT_TYPE";
        case WASM_TRAP_STACK_OVERFLOW:       return "TRAP_STACK_OVERFLOW";
        case WASM_TRAP_CALL_DEPTH:           return "TRAP_CALL_DEPTH";
        case WASM_TRAP_FUEL:                 return "TRAP_FUEL";
        case WASM_TRAP_PROC_EXIT:            return "TRAP_PROC_EXIT";
        default:                             return "UNKNOWN";
    }
}

static void set_err(WasmVM *vm, const char *fmt, ...) {
    if (!vm) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(vm->err, sizeof(vm->err), fmt, ap);
    va_end(ap);
}

static int valid_valtype(uint8_t t) {
    return t == WT_I32 || t == WT_I64 || t == WT_F32 || t == WT_F64;
}

static int types_equal(const WasmVM *vm, uint32_t a, uint32_t b) {
    if (a == b) return 1;
    if (a >= vm->n_types || b >= vm->n_types) return 0;
    const WasmType *ta = &vm->types[a];
    const WasmType *tb = &vm->types[b];
    if (ta->n_params != tb->n_params || ta->n_results != tb->n_results) return 0;
    if (ta->n_params && memcmp(ta->params, tb->params, ta->n_params) != 0) return 0;
    if (ta->n_results && memcmp(ta->results, tb->results, ta->n_results) != 0) return 0;
    return 1;
}

/* ---- Safe Byte Reader & LEB128 Decoders ---- */

typedef struct {
    const uint8_t *buf;
    size_t         pos;
    size_t         end;
} Reader;

static int rd_u8(Reader *r, uint8_t *out) {
    if (r->pos >= r->end) return 0;
    *out = r->buf[r->pos++];
    return 1;
}

static int rd_bytes(Reader *r, void *dst, size_t n) {
    if (n > r->end - r->pos) return 0;
    if (n > 0) memcpy(dst, r->buf + r->pos, n);
    r->pos += n;
    return 1;
}

static int rd_uleb32(Reader *r, uint32_t *out) {
    uint32_t v = 0;
    uint32_t shift = 0;
    for (int i = 0; i < 5; i++) {
        uint8_t b;
        if (!rd_u8(r, &b)) return 0;
        if (i == 4 && (b & 0xF0u) != 0) return 0;
        v |= (uint32_t)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) {
            *out = v;
            return 1;
        }
        shift += 7;
    }
    return 0;
}

static int rd_sleb32(Reader *r, int32_t *out) {
    uint32_t v = 0;
    uint32_t shift = 0;
    for (int i = 0; i < 5; i++) {
        uint8_t b;
        if (!rd_u8(r, &b)) return 0;
        if (i == 4) {
            uint8_t hi = b & 0x70u;
            if ((b & 0x80u) != 0) return 0;
            if ((b & 0x08u) == 0) {
                if (hi != 0x00u) return 0;
            } else {
                if (hi != 0x70u) return 0;
            }
        }
        v |= (uint32_t)(b & 0x7Fu) << shift;
        shift += 7;
        if ((b & 0x80u) == 0) {
            if (shift < 32 && (b & 0x40u)) v |= (~0u) << shift;
            *out = (int32_t)v;
            return 1;
        }
    }
    return 0;
}

static int rd_sleb33(Reader *r, int64_t *out) {
    uint64_t v = 0;
    uint32_t shift = 0;
    for (int i = 0; i < 5; i++) {
        uint8_t b;
        if (!rd_u8(r, &b)) return 0;
        if (i == 4) {
            uint8_t hi = b & 0x60u;
            if ((b & 0x80u) != 0) return 0;
            if ((b & 0x10u) == 0) {
                if (hi != 0x00u) return 0;
            } else {
                if (hi != 0x60u) return 0;
            }
        }
        v |= (uint64_t)(b & 0x7Fu) << shift;
        shift += 7;
        if ((b & 0x80u) == 0) {
            if (shift < 64 && (b & 0x40u)) v |= (~0ULL) << shift;
            *out = (int64_t)v;
            return 1;
        }
    }
    return 0;
}

static int rd_sleb64(Reader *r, int64_t *out) {
    uint64_t v = 0;
    uint32_t shift = 0;
    for (int i = 0; i < 10; i++) {
        uint8_t b;
        if (!rd_u8(r, &b)) return 0;
        if (i == 9) {
            if (b != 0x00u && b != 0x7Fu) return 0;
        }
        v |= (uint64_t)(b & 0x7Fu) << shift;
        shift += 7;
        if ((b & 0x80u) == 0) {
            if (shift < 64 && (b & 0x40u)) v |= (~0ULL) << shift;
            *out = (int64_t)v;
            return 1;
        }
    }
    return 0;
}

static int rd_name(Reader *r, char **out) {
    uint32_t n;
    if (!rd_uleb32(r, &n)) return 0;
    if (n > 65536u || n > r->end - r->pos) return 0;
    char *s = (char *)malloc((size_t)n + 1u);
    if (!s) return 0;
    if (n > 0) memcpy(s, r->buf + r->pos, n);
    s[n] = '\0';
    r->pos += n;
    *out = s;
    return 1;
}

static int rd_limits(Reader *r, uint32_t *min_out, uint32_t *max_out, int *has_max_out) {
    uint8_t flags;
    if (!rd_u8(r, &flags)) return 0;
    if (flags != 0 && flags != 1) return 0;
    uint32_t mn = 0, mx = 0;
    if (!rd_uleb32(r, &mn)) return 0;
    if (flags == 1) {
        if (!rd_uleb32(r, &mx)) return 0;
        if (mx < mn) return 0;
    }
    *min_out = mn;
    *max_out = mx;
    *has_max_out = (flags == 1);
    return 1;
}

static int eval_init_expr(const WasmVM *vm, Reader *r, uint8_t expect_type, uint64_t *val_out) {
    uint8_t op;
    if (!rd_u8(r, &op)) return 0;
    uint64_t val = 0;
    uint8_t got_type = 0;
    if (op == 0x41) {
        int32_t v;
        if (!rd_sleb32(r, &v)) return 0;
        val = (uint32_t)v;
        got_type = WT_I32;
    } else if (op == 0x42) {
        int64_t v;
        if (!rd_sleb64(r, &v)) return 0;
        val = (uint64_t)v;
        got_type = WT_I64;
    } else if (op == 0x43) {
        uint32_t v;
        if (!rd_bytes(r, &v, 4)) return 0;
        val = v;
        got_type = WT_F32;
    } else if (op == 0x44) {
        uint64_t v;
        if (!rd_bytes(r, &v, 8)) return 0;
        val = v;
        got_type = WT_F64;
    } else if (op == 0x23) {
        uint32_t gidx;
        if (!rd_uleb32(r, &gidx)) return 0;
        if (gidx >= vm->n_globals || vm->globals[gidx].is_mut) return 0;
        val = vm->globals[gidx].val;
        got_type = vm->globals[gidx].valtype;
    } else {
        return 0;
    }
    uint8_t end_op;
    if (!rd_u8(r, &end_op) || end_op != 0x0B) return 0;
    if (got_type != expect_type) return 0;
    *val_out = val;
    return 1;
}

/* ---- Function Body Pre-Decoder & Structural Validator ---- */

enum {
    CTRL_FUNC  = 0,
    CTRL_BLOCK = 1,
    CTRL_LOOP  = 2,
    CTRL_IF    = 3
};

typedef struct {
    int32_t  next;
    uint32_t index;
    uint8_t  is_br_table;
} Fixup;

typedef struct {
    uint8_t  kind;
    uint8_t  param_arity;
    uint8_t  result_arity;
    uint8_t  unreachable;
    uint32_t entry_height;
    uint32_t start_pc;
    uint32_t if_op_idx;
    uint32_t else_jmp_idx;
    int32_t  fixup_head;
    uint32_t saved_fuel_linear;
} CtrlEntry;

typedef struct {
    WasmOp       *ops;
    uint32_t      n_ops;
    uint32_t      cap_ops;
    WasmBrTarget *brt;
    uint32_t      n_brt;
    uint32_t      cap_brt;
    Fixup        *fixups;
    uint32_t      n_fixups;
    uint32_t      cap_fixups;
} Builder;

static void builder_free(Builder *b) {
    free(b->ops);
    free(b->brt);
    free(b->fixups);
    memset(b, 0, sizeof(*b));
}

static int builder_emit(Builder *b, WasmOp op, uint32_t *idx_out) {
    if (b->n_ops >= WASM_MAX_FUNC_OPS) return 0;
    if (b->n_ops == b->cap_ops) {
        uint32_t nc = b->cap_ops ? b->cap_ops * 2u : 64u;
        if (nc > WASM_MAX_FUNC_OPS) nc = WASM_MAX_FUNC_OPS;
        WasmOp *np = (WasmOp *)realloc(b->ops, (size_t)nc * sizeof(WasmOp));
        if (!np) return 0;
        b->ops = np;
        b->cap_ops = nc;
    }
    if (idx_out) *idx_out = b->n_ops;
    b->ops[b->n_ops++] = op;
    return 1;
}

static int builder_add_brt(Builder *b, WasmBrTarget t, uint32_t *idx_out) {
    if (b->n_brt == b->cap_brt) {
        uint32_t nc = b->cap_brt ? b->cap_brt * 2u : 32u;
        if (nc > 65536u) return 0;
        WasmBrTarget *np = (WasmBrTarget *)realloc(b->brt, (size_t)nc * sizeof(WasmBrTarget));
        if (!np) return 0;
        b->brt = np;
        b->cap_brt = nc;
    }
    if (idx_out) *idx_out = b->n_brt;
    b->brt[b->n_brt++] = t;
    return 1;
}

static int builder_add_fixup(Builder *b, CtrlEntry *cf, uint32_t index, uint8_t is_br_table) {
    if (b->n_fixups == b->cap_fixups) {
        uint32_t nc = b->cap_fixups ? b->cap_fixups * 2u : 32u;
        if (nc > 262144u) return 0;
        Fixup *np = (Fixup *)realloc(b->fixups, (size_t)nc * sizeof(Fixup));
        if (!np) return 0;
        b->fixups = np;
        b->cap_fixups = nc;
    }
    int32_t id = (int32_t)b->n_fixups++;
    b->fixups[id].next = cf->fixup_head;
    b->fixups[id].index = index;
    b->fixups[id].is_br_table = is_br_table;
    cf->fixup_head = id;
    return 1;
}

static void builder_patch_fixups(Builder *b, CtrlEntry *cf, uint32_t target_pc) {
    int32_t id = cf->fixup_head;
    while (id >= 0) {
        Fixup *fx = &b->fixups[id];
        if (fx->is_br_table) {
            b->brt[fx->index].target_pc = target_pc;
        } else {
            b->ops[fx->index].a = target_pc;
        }
        id = fx->next;
    }
    cf->fixup_head = -1;
}

static int decode_block_type(const WasmVM *vm, Reader *r, uint8_t *p_arity, uint8_t *r_arity) {
    if (r->pos >= r->end) return 0;
    uint8_t b = r->buf[r->pos];
    if (b == 0x40) {
        r->pos++;
        *p_arity = 0;
        *r_arity = 0;
        return 1;
    }
    if (valid_valtype(b)) {
        r->pos++;
        *p_arity = 0;
        *r_arity = 1;
        return 1;
    }
    int64_t tidx;
    if (!rd_sleb33(r, &tidx)) return 0;
    if (tidx < 0 || (uint64_t)tidx >= vm->n_types) return 0;
    *p_arity = vm->types[tidx].n_params;
    *r_arity = vm->types[tidx].n_results;
    return 1;
}

static int mem_op_info(uint8_t op, uint32_t *max_align, int *is_store) {
    switch (op) {
        case 0x28: case 0x2A: *max_align = 2; *is_store = 0; return 1; /* i32/f32.load */
        case 0x29: case 0x2B: *max_align = 3; *is_store = 0; return 1; /* i64/f64.load */
        case 0x2C: case 0x2D: case 0x30: case 0x31: *max_align = 0; *is_store = 0; return 1; /* load8 */
        case 0x2E: case 0x2F: case 0x32: case 0x33: *max_align = 1; *is_store = 0; return 1; /* load16 */
        case 0x34: case 0x35: *max_align = 2; *is_store = 0; return 1; /* i64.load32 */
        case 0x36: case 0x38: *max_align = 2; *is_store = 1; return 1; /* i32/f32.store */
        case 0x37: case 0x39: *max_align = 3; *is_store = 1; return 1; /* i64/f64.store */
        case 0x3A: case 0x3C: *max_align = 0; *is_store = 1; return 1; /* store8 */
        case 0x3B: case 0x3D: *max_align = 1; *is_store = 1; return 1; /* store16 */
        case 0x3E:            *max_align = 2; *is_store = 1; return 1; /* i64.store32 */
        default: return 0;
    }
}

static WasmStatus compile_function_body(WasmVM *vm, WasmFunc *fn, Reader *r) {
    uint32_t n_local_groups;
    if (!rd_uleb32(r, &n_local_groups)) {
        set_err(vm, "corrupt local decl count");
        return WASM_ERR_PARSE;
    }
    uint32_t total_locals = fn->n_params;
    for (uint32_t g = 0; g < n_local_groups; g++) {
        uint32_t cnt;
        uint8_t vt;
        if (!rd_uleb32(r, &cnt) || !rd_u8(r, &vt) || !valid_valtype(vt)) {
            set_err(vm, "corrupt local decl");
            return WASM_ERR_PARSE;
        }
        if (cnt > WASM_MAX_LOCALS || total_locals + cnt > WASM_MAX_LOCALS) {
            set_err(vm, "too many locals");
            return WASM_ERR_LIMIT;
        }
        total_locals += cnt;
    }
    fn->n_locals = (uint16_t)total_locals;

    Builder b;
    memset(&b, 0, sizeof(b));

    CtrlEntry ctrl[WASM_MAX_CTRL_DEPTH];
    uint32_t ctrl_n = 1;
    memset(&ctrl[0], 0, sizeof(CtrlEntry));
    ctrl[0].kind = CTRL_FUNC;
    ctrl[0].param_arity = 0;
    ctrl[0].result_arity = (uint8_t)fn->n_results;
    ctrl[0].entry_height = 0;
    ctrl[0].start_pc = 0;
    ctrl[0].if_op_idx = UINT32_MAX;
    ctrl[0].else_jmp_idx = UINT32_MAX;
    ctrl[0].fixup_head = -1;

    uint32_t sp_h = 0;
    uint32_t max_h = 0;
    uint32_t linear_since_fuel = 0;

    #define POP_H(n) do { \
        CtrlEntry *_c = &ctrl[ctrl_n - 1]; \
        if (!_c->unreachable) { \
            if (sp_h < _c->entry_height + (uint32_t)(n)) { \
                set_err(vm, "operand stack underflow"); \
                builder_free(&b); \
                return WASM_ERR_VALIDATE; \
            } \
            sp_h -= (uint32_t)(n); \
        } \
    } while (0)

    #define PUSH_H(n) do { \
        CtrlEntry *_c = &ctrl[ctrl_n - 1]; \
        if (!_c->unreachable) { \
            sp_h += (uint32_t)(n); \
            if (sp_h > max_h) max_h = sp_h; \
            if (max_h > 4096u) { \
                set_err(vm, "function operand stack limit exceeded"); \
                builder_free(&b); \
                return WASM_ERR_LIMIT; \
            } \
        } \
    } while (0)

    #define EMIT_OP(ins_val, out_idx) do { \
        if (!builder_emit(&b, (ins_val), (out_idx))) { \
            set_err(vm, "function op limit or OOM"); \
            builder_free(&b); \
            return WASM_ERR_LIMIT; \
        } \
    } while (0)

    while (ctrl_n > 0) {
        uint8_t op;
        if (!rd_u8(r, &op)) {
            set_err(vm, "unexpected EOF in function body");
            builder_free(&b);
            return WASM_ERR_PARSE;
        }

        if (++linear_since_fuel >= WASM_FUEL_STRIDE) {
            WasmOp tick = { OP_FUEL_TICK, 0, 0, 0, 0 };
            EMIT_OP(tick, NULL);
            linear_since_fuel = 0;
        }

        if (op == 0x00) { /* unreachable */
            WasmOp ins = { 0x00, 0, 0, 0, 0 };
            EMIT_OP(ins, NULL);
            ctrl[ctrl_n - 1].unreachable = 1;
            sp_h = ctrl[ctrl_n - 1].entry_height;
        } else if (op == 0x01) { /* nop */
            /* elided */
        } else if (op == 0x02 || op == 0x03 || op == 0x04) { /* block, loop, if */
            uint8_t pa = 0, ra = 0;
            if (!decode_block_type(vm, r, &pa, &ra)) {
                set_err(vm, "invalid block type");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            if (ctrl_n >= WASM_MAX_CTRL_DEPTH) {
                set_err(vm, "control nesting too deep");
                builder_free(&b);
                return WASM_ERR_LIMIT;
            }
            if (op == 0x04) POP_H(1);
            POP_H(pa);
            uint32_t if_idx = UINT32_MAX;
            if (op == 0x04) {
                WasmOp ins = { OP_BR_IF_ZERO, 0, 0, 0, 0 };
                EMIT_OP(ins, &if_idx);
            }
            CtrlEntry *nc = &ctrl[ctrl_n++];
            memset(nc, 0, sizeof(*nc));
            nc->kind = (op == 0x02) ? CTRL_BLOCK : (op == 0x03 ? CTRL_LOOP : CTRL_IF);
            nc->param_arity = pa;
            nc->result_arity = ra;
            nc->unreachable = 0;
            nc->entry_height = sp_h;
            nc->start_pc = b.n_ops;
            nc->if_op_idx = if_idx;
            nc->else_jmp_idx = UINT32_MAX;
            nc->fixup_head = -1;
            nc->saved_fuel_linear = linear_since_fuel;
            PUSH_H(pa);
        } else if (op == 0x05) { /* else */
            CtrlEntry *cf = &ctrl[ctrl_n - 1];
            if (cf->kind != CTRL_IF || cf->else_jmp_idx != UINT32_MAX) {
                set_err(vm, "misplaced else");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            if (!cf->unreachable && sp_h != cf->entry_height + cf->result_arity) {
                set_err(vm, "stack height mismatch at else");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            WasmOp jmp = { OP_JMP, 0, 0, 0, 0 };
            EMIT_OP(jmp, &cf->else_jmp_idx);
            b.ops[cf->if_op_idx].a = b.n_ops;
            sp_h = cf->entry_height + cf->param_arity;
            cf->unreachable = 0;
            linear_since_fuel = cf->saved_fuel_linear;
        } else if (op == 0x0B) { /* end */
            CtrlEntry *cf = &ctrl[--ctrl_n];
            int had_bypass = (cf->kind == CTRL_IF && cf->else_jmp_idx == UINT32_MAX) ||
                             (cf->kind == CTRL_BLOCK && cf->fixup_head >= 0);
            if (cf->kind == CTRL_IF && cf->else_jmp_idx == UINT32_MAX) {
                if (cf->param_arity != cf->result_arity) {
                    set_err(vm, "if without else has mismatched arity");
                    builder_free(&b);
                    return WASM_ERR_VALIDATE;
                }
                b.ops[cf->if_op_idx].a = b.n_ops;
            }
            if (!cf->unreachable && sp_h != cf->entry_height + cf->result_arity) {
                set_err(vm, "stack height mismatch at end");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            if (cf->kind == CTRL_IF && cf->else_jmp_idx != UINT32_MAX) {
                b.ops[cf->else_jmp_idx].a = b.n_ops;
            }
            if (cf->kind == CTRL_FUNC) {
                uint32_t ret_pc;
                WasmOp ret = { 0x0F, 0, 0, 0, 0 };
                EMIT_OP(ret, &ret_pc);
                builder_patch_fixups(&b, cf, ret_pc);
            } else {
                builder_patch_fixups(&b, cf, b.n_ops);
            }
            sp_h = cf->entry_height + cf->result_arity;
            if (sp_h > max_h) max_h = sp_h;
            if (had_bypass && cf->saved_fuel_linear > linear_since_fuel) {
                linear_since_fuel = cf->saved_fuel_linear;
            }
        } else if (op == 0x0C || op == 0x0D) { /* br, br_if */
            uint32_t depth;
            if (!rd_uleb32(r, &depth) || depth >= ctrl_n) {
                set_err(vm, "invalid branch depth");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            if (op == 0x0D) POP_H(1);
            CtrlEntry *tf = &ctrl[ctrl_n - 1u - depth];
            uint8_t br_arity = (tf->kind == CTRL_LOOP) ? tf->param_arity : tf->result_arity;
            if (op == 0x0C) {
                POP_H(br_arity);
            } else {
                CtrlEntry *top = &ctrl[ctrl_n - 1];
                if (!top->unreachable && sp_h < top->entry_height + br_arity) {
                    set_err(vm, "br_if stack underflow");
                    builder_free(&b);
                    return WASM_ERR_VALIDATE;
                }
            }
            WasmOp ins = { op, br_arity, (uint16_t)tf->entry_height,
                           (tf->kind == CTRL_LOOP) ? tf->start_pc : 0u, 0 };
            uint32_t idx;
            EMIT_OP(ins, &idx);
            if (tf->kind != CTRL_LOOP) {
                if (!builder_add_fixup(&b, tf, idx, 0)) {
                    set_err(vm, "fixup OOM");
                    builder_free(&b);
                    return WASM_ERR_OOM;
                }
            }
            if (op == 0x0C) {
                ctrl[ctrl_n - 1].unreachable = 1;
                sp_h = ctrl[ctrl_n - 1].entry_height;
            }
        } else if (op == 0x0E) { /* br_table */
            uint32_t count;
            if (!rd_uleb32(r, &count) || count > WASM_MAX_BR_TABLE) {
                set_err(vm, "invalid br_table count");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            POP_H(1);
            uint32_t base_brt = b.n_brt;
            uint8_t expect_arity = 0;
            for (uint32_t i = 0; i <= count; i++) {
                uint32_t depth;
                if (!rd_uleb32(r, &depth) || depth >= ctrl_n) {
                    set_err(vm, "invalid br_table depth");
                    builder_free(&b);
                    return WASM_ERR_VALIDATE;
                }
                CtrlEntry *tf = &ctrl[ctrl_n - 1u - depth];
                uint8_t ar = (tf->kind == CTRL_LOOP) ? tf->param_arity : tf->result_arity;
                if (i == 0) expect_arity = ar;
                else if (ar != expect_arity) {
                    set_err(vm, "br_table arity mismatch");
                    builder_free(&b);
                    return WASM_ERR_VALIDATE;
                }
                WasmBrTarget bt;
                bt.target_pc = (tf->kind == CTRL_LOOP) ? tf->start_pc : 0u;
                bt.sp_slot = (uint16_t)tf->entry_height;
                bt.arity = ar;
                bt.pad = 0;
                uint32_t tidx;
                if (!builder_add_brt(&b, bt, &tidx)) {
                    set_err(vm, "br_table limit or OOM");
                    builder_free(&b);
                    return WASM_ERR_LIMIT;
                }
                if (tf->kind != CTRL_LOOP) {
                    if (!builder_add_fixup(&b, tf, tidx, 1)) {
                        set_err(vm, "fixup OOM");
                        builder_free(&b);
                        return WASM_ERR_OOM;
                    }
                }
            }
            POP_H(expect_arity);
            WasmOp ins = { 0x0E, expect_arity, (uint16_t)count, base_brt, 0 };
            EMIT_OP(ins, NULL);
            ctrl[ctrl_n - 1].unreachable = 1;
            sp_h = ctrl[ctrl_n - 1].entry_height;
        } else if (op == 0x0F) { /* return */
            POP_H(ctrl[0].result_arity);
            WasmOp ins = { 0x0F, 0, 0, 0, 0 };
            EMIT_OP(ins, NULL);
            ctrl[ctrl_n - 1].unreachable = 1;
            sp_h = ctrl[ctrl_n - 1].entry_height;
        } else if (op == 0x10) { /* call */
            uint32_t fidx;
            if (!rd_uleb32(r, &fidx) || fidx >= vm->n_total_funcs) {
                set_err(vm, "call target out of bounds");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            const WasmType *ft = &vm->types[vm->funcs[fidx].type_idx];
            POP_H(ft->n_params);
            PUSH_H(ft->n_results);
            WasmOp ins = { 0x10, 0, 0, fidx, 0 };
            EMIT_OP(ins, NULL);
            linear_since_fuel = 0;
        } else if (op == 0x11) { /* call_indirect */
            uint32_t tidx, tbl_idx;
            if (!rd_uleb32(r, &tidx) || !rd_uleb32(r, &tbl_idx) ||
                tidx >= vm->n_types || tbl_idx != 0 || !vm->has_table) {
                set_err(vm, "invalid call_indirect");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            const WasmType *ft = &vm->types[tidx];
            POP_H(1);
            POP_H(ft->n_params);
            PUSH_H(ft->n_results);
            WasmOp ins = { 0x11, 0, 0, tidx, 0 };
            EMIT_OP(ins, NULL);
            linear_since_fuel = 0;
        } else if (op == 0x1A) { /* drop */
            POP_H(1);
            WasmOp ins = { 0x1A, 0, 0, 0, 0 };
            EMIT_OP(ins, NULL);
        } else if (op == 0x1B) { /* select */
            POP_H(3);
            PUSH_H(1);
            WasmOp ins = { 0x1B, 0, 0, 0, 0 };
            EMIT_OP(ins, NULL);
        } else if (op == 0x20 || op == 0x21 || op == 0x22) { /* local.get/set/tee */
            uint32_t lidx;
            if (!rd_uleb32(r, &lidx) || lidx >= total_locals) {
                set_err(vm, "local index out of bounds");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            if (op == 0x20) { PUSH_H(1); }
            else if (op == 0x21) { POP_H(1); }
            else { POP_H(1); PUSH_H(1); }
            WasmOp ins = { op, 0, 0, lidx, 0 };
            EMIT_OP(ins, NULL);
        } else if (op == 0x23 || op == 0x24) { /* global.get/set */
            uint32_t gidx;
            if (!rd_uleb32(r, &gidx) || gidx >= vm->n_globals) {
                set_err(vm, "global index out of bounds");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            if (op == 0x24 && !vm->globals[gidx].is_mut) {
                set_err(vm, "cannot mutate immutable global");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            if (op == 0x23) { PUSH_H(1); } else { POP_H(1); }
            WasmOp ins = { op, 0, 0, gidx, 0 };
            EMIT_OP(ins, NULL);
        } else if (op >= 0x28 && op <= 0x3E) { /* linear memory load/store */
            uint32_t max_align = 0;
            int is_store = 0;
            if (!mem_op_info(op, &max_align, &is_store) || !vm->has_mem) {
                set_err(vm, "invalid memory op or no linear memory");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            uint32_t align, offset;
            if (!rd_uleb32(r, &align) || !rd_uleb32(r, &offset) || align > max_align) {
                set_err(vm, "invalid memarg");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            if (is_store) { POP_H(2); } else { POP_H(1); PUSH_H(1); }
            uint8_t norm_op = op;
            if (op == 0x2A) norm_op = 0x28;
            else if (op == 0x2B) norm_op = 0x29;
            else if (op == 0x38 || op == 0x3E) norm_op = 0x36;
            else if (op == 0x39) norm_op = 0x37;
            else if (op == 0x3C) norm_op = 0x3A;
            else if (op == 0x3D) norm_op = 0x3B;
            WasmOp ins = { norm_op, 0, 0, offset, 0 };
            EMIT_OP(ins, NULL);
        } else if (op == 0x3F || op == 0x40) { /* memory.size / memory.grow */
            uint8_t z;
            if (!rd_u8(r, &z) || z != 0 || !vm->has_mem) {
                set_err(vm, "invalid memory.size/grow");
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
            if (op == 0x3F) { PUSH_H(1); } else { POP_H(1); PUSH_H(1); }
            WasmOp ins = { op, 0, 0, 0, 0 };
            EMIT_OP(ins, NULL);
        } else if (op == 0x41) { /* i32.const */
            int32_t v;
            if (!rd_sleb32(r, &v)) {
                set_err(vm, "corrupt i32.const");
                builder_free(&b);
                return WASM_ERR_PARSE;
            }
            PUSH_H(1);
            WasmOp ins = { 0x41, 0, 0, (uint32_t)v, 0 };
            EMIT_OP(ins, NULL);
        } else if (op == 0x42) { /* i64.const */
            int64_t v;
            if (!rd_sleb64(r, &v)) {
                set_err(vm, "corrupt i64.const");
                builder_free(&b);
                return WASM_ERR_PARSE;
            }
            PUSH_H(1);
            WasmOp ins = { 0x42, 0, 0, 0, (uint64_t)v };
            EMIT_OP(ins, NULL);
        } else if (op == 0x43) { /* f32.const */
            uint32_t v;
            if (!rd_bytes(r, &v, 4)) {
                set_err(vm, "corrupt f32.const");
                builder_free(&b);
                return WASM_ERR_PARSE;
            }
            PUSH_H(1);
            WasmOp ins = { 0x41, 0, 0, v, 0 };
            EMIT_OP(ins, NULL);
        } else if (op == 0x44) { /* f64.const */
            uint64_t v;
            if (!rd_bytes(r, &v, 8)) {
                set_err(vm, "corrupt f64.const");
                builder_free(&b);
                return WASM_ERR_PARSE;
            }
            PUSH_H(1);
            WasmOp ins = { 0x42, 0, 0, 0, v };
            EMIT_OP(ins, NULL);
        } else if (op == 0x45 || op == 0x50 ||
                   (op >= 0x67 && op <= 0x69) || (op >= 0x79 && op <= 0x7B) ||
                   (op >= 0x8B && op <= 0x91) || (op >= 0x99 && op <= 0x9F) ||
                   (op >= 0xA7 && op <= 0xC4)) {
            /* All unary numeric/comparison/conversion/sign-ext ops */
            POP_H(1);
            PUSH_H(1);
            uint8_t norm_op = (op == 0xBE) ? 0xBC : ((op == 0xBF) ? 0xBD : op);
            WasmOp ins = { norm_op, 0, 0, 0, 0 };
            EMIT_OP(ins, NULL);
        } else if ((op >= 0x46 && op <= 0x4F) || (op >= 0x51 && op <= 0x66) ||
                   (op >= 0x6A && op <= 0x78) || (op >= 0x7C && op <= 0x8A) ||
                   (op >= 0x92 && op <= 0x98) || (op >= 0xA0 && op <= 0xA6)) {
            /* All binary numeric/comparison ops */
            POP_H(2);
            PUSH_H(1);
            WasmOp ins = { op, 0, 0, 0, 0 };
            EMIT_OP(ins, NULL);
        } else if (op == 0xFC) { /* saturating trunc & bulk memory */
            uint32_t sub;
            if (!rd_uleb32(r, &sub)) {
                set_err(vm, "corrupt 0xFC prefix");
                builder_free(&b);
                return WASM_ERR_PARSE;
            }
            if (sub <= 7u) {
                static const uint8_t sat_ops[8] = {
                    OP_TRUNC_SAT_0, OP_TRUNC_SAT_1, OP_TRUNC_SAT_2, OP_TRUNC_SAT_3,
                    OP_TRUNC_SAT_4, OP_TRUNC_SAT_5, OP_TRUNC_SAT_6, OP_TRUNC_SAT_7
                };
                POP_H(1);
                PUSH_H(1);
                WasmOp ins = { sat_ops[sub], 0, 0, 0, 0 };
                EMIT_OP(ins, NULL);
            } else if (sub == 10u) { /* memory.copy */
                uint8_t z1, z2;
                if (!rd_u8(r, &z1) || !rd_u8(r, &z2) || z1 != 0 || z2 != 0 || !vm->has_mem) {
                    set_err(vm, "invalid memory.copy");
                    builder_free(&b);
                    return WASM_ERR_VALIDATE;
                }
                POP_H(3);
                WasmOp ins = { OP_MEM_COPY, 0, 0, 0, 0 };
                EMIT_OP(ins, NULL);
            } else if (sub == 11u) { /* memory.fill */
                uint8_t z1;
                if (!rd_u8(r, &z1) || z1 != 0 || !vm->has_mem) {
                    set_err(vm, "invalid memory.fill");
                    builder_free(&b);
                    return WASM_ERR_VALIDATE;
                }
                POP_H(3);
                WasmOp ins = { OP_MEM_FILL, 0, 0, 0, 0 };
                EMIT_OP(ins, NULL);
            } else {
                set_err(vm, "unsupported 0xFC sub-opcode %u", sub);
                builder_free(&b);
                return WASM_ERR_VALIDATE;
            }
        } else {
            set_err(vm, "unsupported opcode 0x%02x", op);
            builder_free(&b);
            return WASM_ERR_VALIDATE;
        }
    }

    #undef POP_H
    #undef PUSH_H
    #undef EMIT_OP

    if (r->pos != r->end) {
        set_err(vm, "trailing bytes after function end");
        builder_free(&b);
        return WASM_ERR_PARSE;
    }

    fn->ops = b.ops;
    fn->n_ops = b.n_ops;
    fn->br_targets = b.brt;
    fn->n_br_targets = b.n_brt;
    fn->max_stack = (uint16_t)(max_h + 4u);
    free(b.fixups);
    return WASM_OK;
}

/* ---- Module Parser & Instantiator ---- */

WasmVM *wasm_vm_create_with_fuel(const uint8_t *bytes, size_t len, uint64_t initial_fuel,
                                 WasmStatus *status_out, char *err_buf, size_t err_cap) {
    WasmVM *vm = (WasmVM *)calloc(1, sizeof(WasmVM));
    if (!vm) {
        if (status_out) *status_out = WASM_ERR_OOM;
        if (err_buf && err_cap) snprintf(err_buf, err_cap, "out of memory");
        return NULL;
    }
    vm->start_func = -1;
    vm->fuel = initial_fuel;

    WasmStatus st = WASM_ERR_PARSE;
    if (!bytes || len < 8 ||
        bytes[0] != 0x00 || bytes[1] != 0x61 || bytes[2] != 0x73 || bytes[3] != 0x6D ||
        bytes[4] != 0x01 || bytes[5] != 0x00 || bytes[6] != 0x00 || bytes[7] != 0x00) {
        set_err(vm, "invalid WASM magic or version");
        goto fail;
    }

    vm->stack = (uint64_t *)calloc(WASM_STACK_CAP, sizeof(uint64_t));
    vm->frames = (WasmFrame *)calloc(WASM_CALL_DEPTH_MAX, sizeof(WasmFrame));
    if (!vm->stack || !vm->frames) {
        st = WASM_ERR_OOM;
        set_err(vm, "out of memory allocating VM stacks");
        goto fail;
    }

    Reader mod = { bytes, 8, len };
    uint8_t last_sec = 0;
    uint32_t n_defined_funcs = 0;
    uint32_t n_code_bodies = 0;
    int seen_code = 0;

    while (mod.pos < mod.end) {
        uint8_t sec_id;
        uint32_t sec_len;
        if (!rd_u8(&mod, &sec_id) || !rd_uleb32(&mod, &sec_len)) {
            set_err(vm, "truncated section header");
            st = WASM_ERR_PARSE;
            goto fail;
        }
        if (sec_len > mod.end - mod.pos) {
            set_err(vm, "section %u extends past EOF", sec_id);
            st = WASM_ERR_PARSE;
            goto fail;
        }
        Reader sec = { mod.buf, mod.pos, mod.pos + sec_len };
        mod.pos += sec_len;

        if (sec_id == 0) {
            /* Custom section: skip */
            continue;
        }
        if (sec_id > 12) {
            set_err(vm, "unknown section id %u", sec_id);
            st = WASM_ERR_PARSE;
            goto fail;
        }
        /* DataCount (12) may appear between 9 and 10 per bulk-memory spec */
        if (sec_id != 12) {
            if (sec_id <= last_sec) {
                set_err(vm, "out-of-order or duplicate section %u", sec_id);
                st = WASM_ERR_PARSE;
                goto fail;
            }
            last_sec = sec_id;
        }

        if (sec_id == 1) { /* Type section */
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt) || cnt > WASM_MAX_TYPES) {
                set_err(vm, "invalid type count");
                st = WASM_ERR_PARSE;
                goto fail;
            }
            if (cnt > 0) {
                vm->types = (WasmType *)calloc(cnt, sizeof(WasmType));
                if (!vm->types) { st = WASM_ERR_OOM; goto fail; }
                vm->n_types = cnt;
            }
            for (uint32_t i = 0; i < cnt; i++) {
                uint8_t tag;
                uint32_t np, nr;
                if (!rd_u8(&sec, &tag) || tag != 0x60 || !rd_uleb32(&sec, &np) || np > WASM_MAX_PARAMS) {
                    set_err(vm, "invalid func type %u", i);
                    st = WASM_ERR_PARSE;
                    goto fail;
                }
                vm->types[i].n_params = (uint8_t)np;
                for (uint32_t j = 0; j < np; j++) {
                    if (!rd_u8(&sec, &vm->types[i].params[j]) || !valid_valtype(vm->types[i].params[j])) {
                        set_err(vm, "invalid param valtype");
                        st = WASM_ERR_PARSE;
                        goto fail;
                    }
                }
                if (!rd_uleb32(&sec, &nr) || nr > WASM_MAX_RESULTS) {
                    set_err(vm, "invalid result count");
                    st = WASM_ERR_PARSE;
                    goto fail;
                }
                vm->types[i].n_results = (uint8_t)nr;
                for (uint32_t j = 0; j < nr; j++) {
                    if (!rd_u8(&sec, &vm->types[i].results[j]) || !valid_valtype(vm->types[i].results[j])) {
                        set_err(vm, "invalid result valtype");
                        st = WASM_ERR_PARSE;
                        goto fail;
                    }
                }
            }
        } else if (sec_id == 2) { /* Import section */
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt) || cnt > WASM_MAX_FUNCS) {
                set_err(vm, "invalid import count");
                st = WASM_ERR_PARSE;
                goto fail;
            }
            for (uint32_t i = 0; i < cnt; i++) {
                char *im = NULL, *in = NULL;
                uint8_t kind = 0;
                if (!rd_name(&sec, &im) || !rd_name(&sec, &in) || !rd_u8(&sec, &kind)) {
                    free(im); free(in);
                    set_err(vm, "corrupt import %u", i);
                    st = WASM_ERR_PARSE;
                    goto fail;
                }
                if (kind == 0) {
                    uint32_t tidx;
                    if (!rd_uleb32(&sec, &tidx) || tidx >= vm->n_types) {
                        free(im); free(in);
                        set_err(vm, "invalid imported func type");
                        st = WASM_ERR_VALIDATE;
                        goto fail;
                    }
                    HostKind hk = HOST_NONE;
                    if (strcmp(im, "wasi_snapshot_preview1") == 0) {
                        if (strcmp(in, "proc_exit") == 0) hk = HOST_WASI_PROC_EXIT;
                        else if (strcmp(in, "fd_write") == 0 || strcmp(in, "fd_read") == 0 ||
                                 strcmp(in, "fd_close") == 0 || strcmp(in, "fd_seek") == 0) {
                            hk = HOST_WASI_NOOP_ZERO;
                        }
                    }
                    if (hk == HOST_NONE) {
                        set_err(vm, "unsupported import %s.%s", im, in);
                        free(im); free(in);
                        st = WASM_ERR_VALIDATE;
                        goto fail;
                    }
                    free(im); free(in);
                    if (vm->n_total_funcs >= WASM_MAX_FUNCS) {
                        set_err(vm, "too many functions");
                        st = WASM_ERR_LIMIT;
                        goto fail;
                    }
                    WasmFunc *nf = (WasmFunc *)realloc(vm->funcs, (size_t)(vm->n_total_funcs + 1u) * sizeof(WasmFunc));
                    if (!nf) { st = WASM_ERR_OOM; goto fail; }
                    vm->funcs = nf;
                    WasmFunc *f = &vm->funcs[vm->n_total_funcs++];
                    memset(f, 0, sizeof(*f));
                    f->type_idx = tidx;
                    f->n_params = vm->types[tidx].n_params;
                    f->n_results = vm->types[tidx].n_results;
                    f->n_locals = f->n_params;
                    f->is_import = 1;
                    f->host_kind = hk;
                    vm->n_imported_funcs++;
                } else {
                    set_err(vm, "unsupported non-function import %s.%s (kind=%u)", im, in, kind);
                    free(im); free(in);
                    st = WASM_ERR_VALIDATE;
                    goto fail;
                }
            }
        } else if (sec_id == 3) { /* Function section */
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt) || cnt > WASM_MAX_FUNCS || vm->n_total_funcs + cnt > WASM_MAX_FUNCS) {
                set_err(vm, "invalid function count");
                st = WASM_ERR_LIMIT;
                goto fail;
            }
            n_defined_funcs = cnt;
            if (cnt > 0) {
                WasmFunc *nf = (WasmFunc *)realloc(vm->funcs, (size_t)(vm->n_total_funcs + cnt) * sizeof(WasmFunc));
                if (!nf) { st = WASM_ERR_OOM; goto fail; }
                vm->funcs = nf;
                for (uint32_t i = 0; i < cnt; i++) {
                    uint32_t tidx;
                    if (!rd_uleb32(&sec, &tidx) || tidx >= vm->n_types) {
                        set_err(vm, "function %u invalid type index", i);
                        st = WASM_ERR_VALIDATE;
                        goto fail;
                    }
                    WasmFunc *f = &vm->funcs[vm->n_total_funcs++];
                    memset(f, 0, sizeof(*f));
                    f->type_idx = tidx;
                    f->n_params = vm->types[tidx].n_params;
                    f->n_results = vm->types[tidx].n_results;
                    f->n_locals = f->n_params;
                }
            }
        } else if (sec_id == 4) { /* Table section */
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt) || cnt > 1u) {
                set_err(vm, "invalid table count");
                st = WASM_ERR_VALIDATE;
                goto fail;
            }
            if (cnt == 1u) {
                uint8_t et;
                uint32_t mn = 0, mx = 0;
                int has_max = 0;
                if (!rd_u8(&sec, &et) || et != 0x70 || !rd_limits(&sec, &mn, &mx, &has_max)) {
                    set_err(vm, "invalid table descriptor");
                    st = WASM_ERR_VALIDATE;
                    goto fail;
                }
                if (mn > WASM_MAX_TABLE_LEN) {
                    set_err(vm, "table size exceeds cap");
                    st = WASM_ERR_LIMIT;
                    goto fail;
                }
                vm->has_table = 1;
                vm->table_len = mn;
                vm->table_max = has_max ? mx : WASM_MAX_TABLE_LEN;
                if (mn > 0) {
                    vm->table = (uint32_t *)malloc((size_t)mn * sizeof(uint32_t));
                    if (!vm->table) { st = WASM_ERR_OOM; goto fail; }
                    for (uint32_t i = 0; i < mn; i++) vm->table[i] = UINT32_MAX;
                }
            }
        } else if (sec_id == 5) { /* Memory section */
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt) || cnt > 1u) {
                set_err(vm, "invalid memory count");
                st = WASM_ERR_VALIDATE;
                goto fail;
            }
            if (cnt == 1u) {
                uint32_t mn = 0, mx = 0;
                int has_max = 0;
                if (!rd_limits(&sec, &mn, &mx, &has_max)) {
                    set_err(vm, "invalid memory limits");
                    st = WASM_ERR_PARSE;
                    goto fail;
                }
                if (mn > WASM_MAX_MEM_PAGES) {
                    set_err(vm, "initial memory %u pages exceeds %u-page (16 MiB) cap", mn, WASM_MAX_MEM_PAGES);
                    st = WASM_ERR_LIMIT;
                    goto fail;
                }
                uint32_t eff_max = (has_max && mx < WASM_MAX_MEM_PAGES) ? mx : WASM_MAX_MEM_PAGES;
                vm->has_mem = 1;
                vm->mem_pages = mn;
                vm->mem_max_pages = eff_max;
                if (mn > 0) {
                    vm->mem = (uint8_t *)calloc((size_t)mn, WASM_PAGE_SIZE);
                    if (!vm->mem) { st = WASM_ERR_OOM; goto fail; }
                }
            }
        } else if (sec_id == 6) { /* Global section */
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt) || cnt > WASM_MAX_GLOBALS) {
                set_err(vm, "invalid global count");
                st = WASM_ERR_LIMIT;
                goto fail;
            }
            if (cnt > 0) {
                vm->globals = (WasmGlobal *)calloc(cnt, sizeof(WasmGlobal));
                if (!vm->globals) { st = WASM_ERR_OOM; goto fail; }
            }
            for (uint32_t i = 0; i < cnt; i++) {
                uint8_t vt, mut;
                uint64_t val = 0;
                if (!rd_u8(&sec, &vt) || !valid_valtype(vt) || !rd_u8(&sec, &mut) || mut > 1u ||
                    !eval_init_expr(vm, &sec, vt, &val)) {
                    set_err(vm, "invalid global %u", i);
                    st = WASM_ERR_VALIDATE;
                    goto fail;
                }
                vm->globals[i].valtype = vt;
                vm->globals[i].is_mut = mut;
                vm->globals[i].val = val;
                vm->n_globals++;
            }
        } else if (sec_id == 7) { /* Export section */
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt) || cnt > WASM_MAX_EXPORTS) {
                set_err(vm, "invalid export count");
                st = WASM_ERR_LIMIT;
                goto fail;
            }
            if (cnt > 0) {
                vm->exports = (WasmExport *)calloc(cnt, sizeof(WasmExport));
                if (!vm->exports) { st = WASM_ERR_OOM; goto fail; }
            }
            for (uint32_t i = 0; i < cnt; i++) {
                char *nm = NULL;
                uint8_t kind = 0;
                uint32_t idx = 0;
                if (!rd_name(&sec, &nm) || !rd_u8(&sec, &kind) || !rd_uleb32(&sec, &idx)) {
                    free(nm);
                    set_err(vm, "corrupt export %u", i);
                    st = WASM_ERR_PARSE;
                    goto fail;
                }
                int ok = 0;
                if (kind == 0) ok = (idx < vm->n_total_funcs);
                else if (kind == 1) ok = (vm->has_table && idx == 0);
                else if (kind == 2) ok = (vm->has_mem && idx == 0);
                else if (kind == 3) ok = (idx < vm->n_globals);
                if (!ok) {
                    set_err(vm, "export '%s' index out of bounds", nm);
                    free(nm);
                    st = WASM_ERR_VALIDATE;
                    goto fail;
                }
                vm->exports[vm->n_exports].name = nm;
                vm->exports[vm->n_exports].kind = kind;
                vm->exports[vm->n_exports].index = idx;
                vm->n_exports++;
            }
        } else if (sec_id == 8) { /* Start section */
            uint32_t fidx;
            if (!rd_uleb32(&sec, &fidx) || fidx >= vm->n_total_funcs) {
                set_err(vm, "invalid start function index");
                st = WASM_ERR_VALIDATE;
                goto fail;
            }
            if (vm->funcs[fidx].n_params != 0 || vm->funcs[fidx].n_results != 0) {
                set_err(vm, "start function must have ()->() signature");
                st = WASM_ERR_VALIDATE;
                goto fail;
            }
            vm->start_func = (int32_t)fidx;
        } else if (sec_id == 9) { /* Element section */
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt)) {
                set_err(vm, "corrupt element count");
                st = WASM_ERR_PARSE;
                goto fail;
            }
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t tbl_idx = 0, n_elems = 0;
                uint64_t off_v = 0;
                if (!rd_uleb32(&sec, &tbl_idx) || tbl_idx != 0 || !vm->has_table ||
                    !eval_init_expr(vm, &sec, WT_I32, &off_v) || !rd_uleb32(&sec, &n_elems)) {
                    set_err(vm, "corrupt element segment %u", i);
                    st = WASM_ERR_VALIDATE;
                    goto fail;
                }
                uint64_t off = (uint32_t)off_v;
                if (off + (uint64_t)n_elems > (uint64_t)vm->table_len) {
                    set_err(vm, "element segment %u out of table bounds", i);
                    st = WASM_ERR_VALIDATE;
                    goto fail;
                }
                for (uint32_t j = 0; j < n_elems; j++) {
                    uint32_t fidx;
                    if (!rd_uleb32(&sec, &fidx) || fidx >= vm->n_total_funcs) {
                        set_err(vm, "element func index out of bounds");
                        st = WASM_ERR_VALIDATE;
                        goto fail;
                    }
                    vm->table[off + j] = fidx;
                }
            }
        } else if (sec_id == 10) { /* Code section */
            seen_code = 1;
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt) || cnt != n_defined_funcs) {
                set_err(vm, "code body count %u != function count %u", cnt, n_defined_funcs);
                st = WASM_ERR_VALIDATE;
                goto fail;
            }
            n_code_bodies = cnt;
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t bsz;
                if (!rd_uleb32(&sec, &bsz) || bsz > sec.end - sec.pos) {
                    set_err(vm, "truncated code body %u", i);
                    st = WASM_ERR_PARSE;
                    goto fail;
                }
                Reader body = { sec.buf, sec.pos, sec.pos + bsz };
                sec.pos += bsz;
                st = compile_function_body(vm, &vm->funcs[vm->n_imported_funcs + i], &body);
                if (st != WASM_OK) goto fail;
            }
        } else if (sec_id == 11) { /* Data section */
            uint32_t cnt;
            if (!rd_uleb32(&sec, &cnt)) {
                set_err(vm, "corrupt data count");
                st = WASM_ERR_PARSE;
                goto fail;
            }
            uint64_t mem_sz = (uint64_t)vm->mem_pages * (uint64_t)WASM_PAGE_SIZE;
            for (uint32_t i = 0; i < cnt; i++) {
                uint32_t midx = 0, dlen = 0;
                uint64_t off_v = 0;
                if (!rd_uleb32(&sec, &midx) || midx != 0 || !vm->has_mem ||
                    !eval_init_expr(vm, &sec, WT_I32, &off_v) || !rd_uleb32(&sec, &dlen)) {
                    set_err(vm, "corrupt data segment %u", i);
                    st = WASM_ERR_VALIDATE;
                    goto fail;
                }
                if (dlen > sec.end - sec.pos) {
                    set_err(vm, "truncated data segment %u", i);
                    st = WASM_ERR_PARSE;
                    goto fail;
                }
                uint64_t off = (uint32_t)off_v;
                if (off + (uint64_t)dlen > mem_sz) {
                    set_err(vm, "data segment %u out of memory bounds", i);
                    st = WASM_ERR_VALIDATE;
                    goto fail;
                }
                if (dlen > 0) memcpy(vm->mem + off, sec.buf + sec.pos, dlen);
                sec.pos += dlen;
            }
        } else if (sec_id == 12) { /* DataCount */
            uint32_t dc;
            if (!rd_uleb32(&sec, &dc)) {
                set_err(vm, "corrupt data count section");
                st = WASM_ERR_PARSE;
                goto fail;
            }
        }

        if (sec.pos != sec.end) {
            set_err(vm, "trailing bytes in section %u", sec_id);
            st = WASM_ERR_PARSE;
            goto fail;
        }
    }

    if (n_defined_funcs > 0 && (!seen_code || n_code_bodies != n_defined_funcs)) {
        set_err(vm, "missing code section for declared functions");
        st = WASM_ERR_VALIDATE;
        goto fail;
    }

    if (vm->start_func >= 0) {
        st = wasm_vm_call(vm, vm->start_func, NULL, 0, NULL);
        if (st != WASM_OK) goto fail;
    }

    if (status_out) *status_out = WASM_OK;
    return vm;

fail:
    if (status_out) *status_out = st;
    if (err_buf && err_cap) snprintf(err_buf, err_cap, "%s", vm->err[0] ? vm->err : wasm_status_name(st));
    wasm_vm_destroy(vm);
    return NULL;
}

WasmVM *wasm_vm_create(const uint8_t *bytes, size_t len, WasmStatus *status_out,
                       char *err_buf, size_t err_cap) {
    return wasm_vm_create_with_fuel(bytes, len, WASM_DEFAULT_FUEL, status_out, err_buf, err_cap);
}

void wasm_vm_destroy(WasmVM *vm) {
    if (!vm) return;
    if (vm->funcs) {
        for (uint32_t i = 0; i < vm->n_total_funcs; i++) {
            free(vm->funcs[i].ops);
            free(vm->funcs[i].br_targets);
        }
        free(vm->funcs);
    }
    if (vm->exports) {
        for (uint32_t i = 0; i < vm->n_exports; i++) free(vm->exports[i].name);
        free(vm->exports);
    }
    free(vm->types);
    free(vm->table);
    free(vm->mem);
    free(vm->globals);
    free(vm->stack);
    free(vm->frames);
    free(vm);
}

void wasm_vm_set_fuel(WasmVM *vm, uint64_t fuel) {
    if (vm) vm->fuel = fuel;
}

uint64_t wasm_vm_get_fuel(const WasmVM *vm) {
    return vm ? vm->fuel : 0;
}

const char *wasm_vm_last_error(const WasmVM *vm) {
    return vm ? vm->err : "";
}

int32_t wasm_vm_find_func(const WasmVM *vm, const char *name) {
    if (!vm || !name) return -1;
    for (uint32_t i = 0; i < vm->n_exports; i++) {
        if (vm->exports[i].kind == 0 && strcmp(vm->exports[i].name, name) == 0) {
            return (int32_t)vm->exports[i].index;
        }
    }
    return -1;
}

int wasm_vm_func_sig(const WasmVM *vm, int32_t fidx, uint32_t *n_params, uint32_t *n_results) {
    if (!vm || fidx < 0 || (uint32_t)fidx >= vm->n_total_funcs) return 0;
    if (n_params) *n_params = vm->funcs[fidx].n_params;
    if (n_results) *n_results = vm->funcs[fidx].n_results;
    return 1;
}

/* ---- Zero-UB Bit, Float, and Memory Helpers ---- */

static inline uint32_t u32_clz(uint32_t x) {
    if (x == 0) return 32u;
    uint32_t n = 0;
    if ((x & 0xFFFF0000u) == 0) { n += 16; x <<= 16; }
    if ((x & 0xFF000000u) == 0) { n += 8;  x <<= 8;  }
    if ((x & 0xF0000000u) == 0) { n += 4;  x <<= 4;  }
    if ((x & 0xC0000000u) == 0) { n += 2;  x <<= 2;  }
    if ((x & 0x80000000u) == 0) { n += 1; }
    return n;
}

static inline uint32_t u32_ctz(uint32_t x) {
    if (x == 0) return 32u;
    uint32_t n = 0;
    if ((x & 0x0000FFFFu) == 0) { n += 16; x >>= 16; }
    if ((x & 0x000000FFu) == 0) { n += 8;  x >>= 8;  }
    if ((x & 0x0000000Fu) == 0) { n += 4;  x >>= 4;  }
    if ((x & 0x00000003u) == 0) { n += 2;  x >>= 2;  }
    if ((x & 0x00000001u) == 0) { n += 1; }
    return n;
}

static inline uint32_t u32_popcnt(uint32_t x) {
    x = x - ((x >> 1) & 0x55555555u);
    x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
    return (((x + (x >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24;
}

static inline uint64_t u64_clz(uint64_t x) {
    if (x == 0) return 64u;
    uint32_t hi = (uint32_t)(x >> 32);
    return hi ? (uint64_t)u32_clz(hi) : (32u + (uint64_t)u32_clz((uint32_t)x));
}

static inline uint64_t u64_ctz(uint64_t x) {
    if (x == 0) return 64u;
    uint32_t lo = (uint32_t)x;
    return lo ? (uint64_t)u32_ctz(lo) : (32u + (uint64_t)u32_ctz((uint32_t)(x >> 32)));
}

static inline uint64_t u64_popcnt(uint64_t x) {
    return (uint64_t)u32_popcnt((uint32_t)x) + (uint64_t)u32_popcnt((uint32_t)(x >> 32));
}

static inline uint32_t u32_shr_s(uint32_t a, uint32_t b) {
    uint32_t s = b & 31u;
    if (s == 0) return a;
    return (a >> s) | ((a & 0x80000000u) ? (~0u << (32u - s)) : 0u);
}

static inline uint64_t u64_shr_s(uint64_t a, uint64_t b) {
    uint32_t s = (uint32_t)(b & 63u);
    if (s == 0) return a;
    return (a >> s) | ((a & 0x8000000000000000ULL) ? (~0ULL << (64u - s)) : 0ULL);
}

static inline float u64_to_f32(uint64_t u) {
    uint32_t bits = (uint32_t)u;
    float f;
    memcpy(&f, &bits, 4);
    return f;
}

static inline uint64_t f32_to_u64(float f) {
    uint32_t bits;
    memcpy(&bits, &f, 4);
    return (uint64_t)bits;
}

static inline double u64_to_f64(uint64_t u) {
    double d;
    memcpy(&d, &u, 8);
    return d;
}

static inline uint64_t f64_to_u64(double d) {
    uint64_t bits;
    memcpy(&bits, &d, 8);
    return bits;
}

static inline int mem_ea(uint32_t addr, uint32_t offset, uint32_t width, uint64_t mem_sz, uint64_t *ea_out) {
    uint64_t ea = (uint64_t)addr + (uint64_t)offset;
    if (ea + (uint64_t)width > mem_sz) return 0;
    *ea_out = ea;
    return 1;
}

/* ---- Core Execution Loop ---- */

WasmStatus wasm_vm_call(WasmVM *vm, int32_t fidx, const uint64_t *args, uint32_t n_args,
                        uint64_t *ret_out) {
    if (!vm || fidx < 0 || (uint32_t)fidx >= vm->n_total_funcs) {
        if (vm) set_err(vm, "invalid function index %d", fidx);
        return WASM_ERR_EXPORT;
    }
    const WasmFunc *entry = &vm->funcs[fidx];
    if (n_args != entry->n_params) {
        set_err(vm, "arg count mismatch: got %u expected %u", n_args, entry->n_params);
        return WASM_ERR_VALIDATE;
    }

    uint64_t *stack = vm->stack;
    WasmFrame *frames = vm->frames;
    uint8_t *mem = vm->mem;
    uint64_t mem_sz = (uint64_t)vm->mem_pages * (uint64_t)WASM_PAGE_SIZE;
    WasmGlobal *globals = vm->globals;
    uint64_t fuel = vm->fuel;

    if (entry->is_import) {
        if (entry->host_kind == HOST_WASI_PROC_EXIT) {
            vm->proc_exit_code = n_args > 0 ? (int32_t)(uint32_t)args[0] : 0;
            set_err(vm, "wasi proc_exit(%d)", vm->proc_exit_code);
            return WASM_TRAP_PROC_EXIT;
        }
        if (ret_out && entry->n_results > 0) *ret_out = 0;
        return WASM_OK;
    }

    if ((uint32_t)entry->n_locals + (uint32_t)entry->max_stack > WASM_STACK_CAP) {
        set_err(vm, "operand stack overflow on entry");
        return WASM_TRAP_STACK_OVERFLOW;
    }

    for (uint32_t i = 0; i < n_args; i++) stack[i] = args[i];
    for (uint32_t i = n_args; i < entry->n_locals; i++) stack[i] = 0;

    uint32_t fp_depth = 1;
    frames[0].func = entry;
    frames[0].pc = 0;
    frames[0].locals_base = 0;
    frames[0].base_sp = entry->n_locals;

    const WasmFunc *fn = entry;
    const WasmOp *ops = fn->ops;
    const WasmOp *ip = ops;
    uint32_t locals_base = 0;
    uint64_t *locals = stack;
    uint64_t *base_sp_ptr = stack + entry->n_locals;
    uint64_t *sp = base_sp_ptr;

    WasmStatus trap = WASM_OK;

    #define DO_TRAP(code, msg) do { \
        trap = (code); \
        set_err(vm, "%s", (msg)); \
        goto done; \
    } while (0)

    #define CHARGE_FUEL() do { \
        if (fuel == 0) DO_TRAP(WASM_TRAP_FUEL, "instruction fuel exhausted"); \
        fuel--; \
    } while (0)

    const WasmOp *ins;

#if defined(__GNUC__) || defined(__clang__)
    __extension__ static const void * const jtab[256] = {
        /* 0x00 */ &&L_0x00, &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,
        /* 0x08 */ &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_0x0C, &&L_0x0D, &&L_0x0E, &&L_0x0F,
        /* 0x10 */ &&L_0x10, &&L_0x11, &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,
        /* 0x18 */ &&L_def,  &&L_def,  &&L_0x1A, &&L_0x1B, &&L_def,  &&L_def,  &&L_def,  &&L_def,
        /* 0x20 */ &&L_0x20, &&L_0x21, &&L_0x22, &&L_0x23, &&L_0x24, &&L_def,  &&L_def,  &&L_def,
        /* 0x28 */ &&L_0x28, &&L_0x29, &&L_0x28, &&L_0x29, &&L_0x2C, &&L_0x2D, &&L_0x2E, &&L_0x2F,
        /* 0x30 */ &&L_0x30, &&L_0x31, &&L_0x32, &&L_0x33, &&L_0x34, &&L_0x35, &&L_0x36, &&L_0x37,
        /* 0x38 */ &&L_0x36, &&L_0x37, &&L_0x3A, &&L_0x3B, &&L_0x3A, &&L_0x3B, &&L_0x36, &&L_0x3F,
        /* 0x40 */ &&L_0x40, &&L_0x41, &&L_0x42, &&L_0x41, &&L_0x42, &&L_0x45, &&L_0x46, &&L_0x47,
        /* 0x48 */ &&L_0x48, &&L_0x49, &&L_0x4A, &&L_0x4B, &&L_0x4C, &&L_0x4D, &&L_0x4E, &&L_0x4F,
        /* 0x50 */ &&L_0x50, &&L_0x51, &&L_0x52, &&L_0x53, &&L_0x54, &&L_0x55, &&L_0x56, &&L_0x57,
        /* 0x58 */ &&L_0x58, &&L_0x59, &&L_0x5A, &&L_0x5B, &&L_0x5C, &&L_0x5D, &&L_0x5E, &&L_0x5F,
        /* 0x60 */ &&L_0x60, &&L_0x61, &&L_0x62, &&L_0x63, &&L_0x64, &&L_0x65, &&L_0x66, &&L_0x67,
        /* 0x68 */ &&L_0x68, &&L_0x69, &&L_0x6A, &&L_0x6B, &&L_0x6C, &&L_0x6D, &&L_0x6E, &&L_0x6F,
        /* 0x70 */ &&L_0x70, &&L_0x71, &&L_0x72, &&L_0x73, &&L_0x74, &&L_0x75, &&L_0x76, &&L_0x77,
        /* 0x78 */ &&L_0x78, &&L_0x79, &&L_0x7A, &&L_0x7B, &&L_0x7C, &&L_0x7D, &&L_0x7E, &&L_0x7F,
        /* 0x80 */ &&L_0x80, &&L_0x81, &&L_0x82, &&L_0x83, &&L_0x84, &&L_0x85, &&L_0x86, &&L_0x87,
        /* 0x88 */ &&L_0x88, &&L_0x89, &&L_0x8A, &&L_0x8B, &&L_0x8C, &&L_0x8D, &&L_0x8E, &&L_0x8F,
        /* 0x90 */ &&L_0x90, &&L_0x91, &&L_0x92, &&L_0x93, &&L_0x94, &&L_0x95, &&L_0x96, &&L_0x97,
        /* 0x98 */ &&L_0x98, &&L_0x99, &&L_0x9A, &&L_0x9B, &&L_0x9C, &&L_0x9D, &&L_0x9E, &&L_0x9F,
        /* 0xA0 */ &&L_0xA0, &&L_0xA1, &&L_0xA2, &&L_0xA3, &&L_0xA4, &&L_0xA5, &&L_0xA6, &&L_0xA7,
        /* 0xA8 */ &&L_0xA8, &&L_0xA9, &&L_0xAA, &&L_0xAB, &&L_0xAC, &&L_0xAD, &&L_0xAE, &&L_0xAF,
        /* 0xB0 */ &&L_0xB0, &&L_0xB1, &&L_0xB2, &&L_0xB3, &&L_0xB4, &&L_0xB5, &&L_0xB6, &&L_0xB7,
        /* 0xB8 */ &&L_0xB8, &&L_0xB9, &&L_0xBA, &&L_0xBB, &&L_0xBC, &&L_0xBD, &&L_0xBC, &&L_0xBD,
        /* 0xC0 */ &&L_0xC0, &&L_0xC1, &&L_0xC2, &&L_0xC3, &&L_0xC4, &&L_def,  &&L_def,  &&L_def,
        /* 0xC8 */ &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,
        /* 0xD0 */ &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,
        /* 0xD8 */ &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,
        /* 0xE0 */ &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,
        /* 0xE8 */ &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,  &&L_def,
        /* 0xF0 */ &&L_0xF0, &&L_0xF1, &&L_0xF2, &&L_0xF3, &&L_0xF4, &&L_0xF5, &&L_0xF6, &&L_0xF7,
        /* 0xF8 */ &&L_0xF8, &&L_0xF9, &&L_0xFA, &&L_0xFB, &&L_def,  &&L_0xFD, &&L_def,  &&L_def
    };
    #define DISPATCH() do { ins = ip++; goto *jtab[ins->op]; } while (0)
    #define OP(hex) L_##hex
    #define OP_DEF  L_def
    DISPATCH();
#else
    #define DISPATCH() break
    #define OP(hex) case hex
    #define OP_DEF  default
    for (;;) {
        ins = ip++;
        switch (ins->op) {
#endif

        /* ---- Control Flow ---- */
        OP(0x00): /* unreachable */
            DO_TRAP(WASM_TRAP_UNREACHABLE, "unreachable executed");

        OP(0xF2): /* OP_FUEL_TICK */
            CHARGE_FUEL();
            DISPATCH();

        OP(0xF0): { /* OP_JMP */
            const WasmOp *target = ops + ins->a;
            if (target <= ip) CHARGE_FUEL();
            ip = target;
            DISPATCH();
        }

        OP(0xF1): { /* OP_BR_IF_ZERO */
            uint32_t c = (uint32_t)(*--sp);
            if (c == 0) ip = ops + ins->a;
            DISPATCH();
        }

        OP(0x0C): { /* br */
            uint64_t *dst = base_sp_ptr + ins->sp_slot;
            uint32_t ar = ins->arity;
            if (ar == 1u) {
                dst[0] = sp[-1];
                sp = dst + 1u;
            } else if (ar == 0u) {
                sp = dst;
            } else {
                uint64_t *src = sp - ar;
                for (uint32_t i = 0; i < ar; i++) dst[i] = src[i];
                sp = dst + ar;
            }
            const WasmOp *target = ops + ins->a;
            if (target <= ip) CHARGE_FUEL();
            ip = target;
            DISPATCH();
        }

        OP(0x0D): { /* br_if */
            uint32_t c = (uint32_t)(*--sp);
            if (c != 0) {
                uint64_t *dst = base_sp_ptr + ins->sp_slot;
                uint32_t ar = ins->arity;
                if (ar == 1u) {
                    dst[0] = sp[-1];
                    sp = dst + 1u;
                } else if (ar == 0u) {
                    sp = dst;
                } else {
                    uint64_t *src = sp - ar;
                    for (uint32_t i = 0; i < ar; i++) dst[i] = src[i];
                    sp = dst + ar;
                }
                const WasmOp *target = ops + ins->a;
                if (target <= ip) CHARGE_FUEL();
                ip = target;
            }
            DISPATCH();
        }

        OP(0x0E): { /* br_table */
            uint32_t idx = (uint32_t)(*--sp);
            uint32_t cnt = ins->sp_slot;
            if (idx > cnt) idx = cnt;
            const WasmBrTarget *bt = &fn->br_targets[ins->a + idx];
            uint64_t *dst = base_sp_ptr + bt->sp_slot;
            uint32_t ar = bt->arity;
            if (ar == 1u) {
                dst[0] = sp[-1];
                sp = dst + 1u;
            } else if (ar == 0u) {
                sp = dst;
            } else {
                uint64_t *src = sp - ar;
                for (uint32_t i = 0; i < ar; i++) dst[i] = src[i];
                sp = dst + ar;
            }
            const WasmOp *target = ops + bt->target_pc;
            if (target <= ip) CHARGE_FUEL();
            ip = target;
            DISPATCH();
        }

        OP(0x0F): { /* return */
            uint32_t nr = fn->n_results;
            if (nr == 1u) {
                locals[0] = sp[-1];
                sp = locals + 1u;
            } else if (nr == 0u) {
                sp = locals;
            } else {
                uint64_t *src = sp - nr;
                for (uint32_t i = 0; i < nr; i++) locals[i] = src[i];
                sp = locals + nr;
            }
            fp_depth--;
            if (fp_depth == 0) {
                if (ret_out && nr > 0) *ret_out = stack[0];
                goto done;
            }
            WasmFrame *pf = &frames[fp_depth - 1u];
            fn = pf->func;
            ops = fn->ops;
            ip = ops + pf->pc;
            locals_base = pf->locals_base;
            locals = stack + locals_base;
            base_sp_ptr = stack + pf->base_sp;
            DISPATCH();
        }

        OP(0x10): /* call */
        OP(0x11): { /* call_indirect */
            CHARGE_FUEL();
            uint32_t target_fidx;
            if (ins->op == 0x10) {
                target_fidx = ins->a;
            } else {
                uint32_t elem_idx = (uint32_t)(*--sp);
                if (elem_idx >= vm->table_len) {
                    DO_TRAP(WASM_TRAP_CALL_INDIRECT_OOB, "call_indirect table index out of bounds");
                }
                target_fidx = vm->table[elem_idx];
                if (target_fidx == UINT32_MAX || target_fidx >= vm->n_total_funcs) {
                    DO_TRAP(WASM_TRAP_CALL_INDIRECT_UNINIT, "call_indirect uninitialized table slot");
                }
                if (!types_equal(vm, vm->funcs[target_fidx].type_idx, ins->a)) {
                    DO_TRAP(WASM_TRAP_CALL_INDIRECT_TYPE, "call_indirect signature mismatch");
                }
            }
            const WasmFunc *callee = &vm->funcs[target_fidx];
            if (callee->is_import) {
                if (callee->host_kind == HOST_WASI_PROC_EXIT) {
                    vm->proc_exit_code = callee->n_params > 0 ? (int32_t)(uint32_t)sp[-1] : 0;
                    DO_TRAP(WASM_TRAP_PROC_EXIT, "wasi proc_exit");
                }
                sp -= callee->n_params;
                for (uint32_t i = 0; i < callee->n_results; i++) *sp++ = 0;
                DISPATCH();
            }
            if (fp_depth >= WASM_CALL_DEPTH_MAX) {
                DO_TRAP(WASM_TRAP_CALL_DEPTH, "call stack exhausted");
            }
            uint32_t new_lbase = (uint32_t)(sp - stack) - callee->n_params;
            uint32_t new_bsp = new_lbase + callee->n_locals;
            if (new_bsp + callee->max_stack > WASM_STACK_CAP) {
                DO_TRAP(WASM_TRAP_STACK_OVERFLOW, "value stack overflow");
            }
            for (uint32_t i = new_lbase + callee->n_params; i < new_bsp; i++) stack[i] = 0;
            frames[fp_depth - 1u].pc = (uint32_t)(ip - ops);
            frames[fp_depth].func = callee;
            frames[fp_depth].pc = 0;
            frames[fp_depth].locals_base = new_lbase;
            frames[fp_depth].base_sp = new_bsp;
            fp_depth++;
            fn = callee;
            ops = callee->ops;
            ip = ops;
            locals_base = new_lbase;
            locals = stack + new_lbase;
            base_sp_ptr = stack + new_bsp;
            sp = base_sp_ptr;
            DISPATCH();
        }

        /* ---- Parametric ---- */
        OP(0x1A): /* drop */
            sp--;
            DISPATCH();

        OP(0x1B): { /* select */
            uint32_t c = (uint32_t)(*--sp);
            uint64_t v2 = *--sp;
            if (!c) sp[-1] = v2;
            DISPATCH();
        }

        /* ---- Variables ---- */
        OP(0x20): /* local.get */
            *sp++ = locals[ins->a];
            DISPATCH();
        OP(0x21): /* local.set */
            locals[ins->a] = *--sp;
            DISPATCH();
        OP(0x22): /* local.tee */
            locals[ins->a] = sp[-1];
            DISPATCH();
        OP(0x23): /* global.get */
            *sp++ = globals[ins->a].val;
            DISPATCH();
        OP(0x24): /* global.set */
            globals[ins->a].val = *--sp;
            DISPATCH();

        /* ---- Linear Memory Loads (64-bit EA, zero wrap-around, zero aliasing UB) ---- */
        OP(0x28): { /* i32.load / f32.load */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 4u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory load32 out of bounds");
            uint32_t v;
            memcpy(&v, mem + ea, 4);
            sp[-1] = v;
            DISPATCH();
        }
        OP(0x29): { /* i64.load / f64.load */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 8u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory load64 out of bounds");
            uint64_t v;
            memcpy(&v, mem + ea, 8);
            sp[-1] = v;
            DISPATCH();
        }
        OP(0x2C): { /* i32.load8_s */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 1u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory load8_s out of bounds");
            sp[-1] = (uint32_t)(int32_t)(int8_t)mem[ea];
            DISPATCH();
        }
        OP(0x2D): { /* i32.load8_u */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 1u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory load8_u out of bounds");
            sp[-1] = (uint32_t)mem[ea];
            DISPATCH();
        }
        OP(0x2E): { /* i32.load16_s */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 2u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory load16_s out of bounds");
            int16_t v;
            memcpy(&v, mem + ea, 2);
            sp[-1] = (uint32_t)(int32_t)v;
            DISPATCH();
        }
        OP(0x2F): { /* i32.load16_u */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 2u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory load16_u out of bounds");
            uint16_t v;
            memcpy(&v, mem + ea, 2);
            sp[-1] = (uint32_t)v;
            DISPATCH();
        }
        OP(0x30): { /* i64.load8_s */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 1u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory i64.load8_s out of bounds");
            sp[-1] = (uint64_t)(int64_t)(int8_t)mem[ea];
            DISPATCH();
        }
        OP(0x31): { /* i64.load8_u */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 1u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory i64.load8_u out of bounds");
            sp[-1] = (uint64_t)mem[ea];
            DISPATCH();
        }
        OP(0x32): { /* i64.load16_s */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 2u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory i64.load16_s out of bounds");
            int16_t v;
            memcpy(&v, mem + ea, 2);
            sp[-1] = (uint64_t)(int64_t)v;
            DISPATCH();
        }
        OP(0x33): { /* i64.load16_u */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 2u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory i64.load16_u out of bounds");
            uint16_t v;
            memcpy(&v, mem + ea, 2);
            sp[-1] = (uint64_t)v;
            DISPATCH();
        }
        OP(0x34): { /* i64.load32_s */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 4u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory i64.load32_s out of bounds");
            int32_t v;
            memcpy(&v, mem + ea, 4);
            sp[-1] = (uint64_t)(int64_t)v;
            DISPATCH();
        }
        OP(0x35): { /* i64.load32_u */
            uint64_t ea;
            if (!mem_ea((uint32_t)sp[-1], ins->a, 4u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory i64.load32_u out of bounds");
            uint32_t v;
            memcpy(&v, mem + ea, 4);
            sp[-1] = (uint64_t)v;
            DISPATCH();
        }

        /* ---- Linear Memory Stores ---- */
        OP(0x36): { /* i32.store / f32.store / i64.store32 */
            uint32_t v = (uint32_t)(*--sp);
            uint32_t addr = (uint32_t)(*--sp);
            uint64_t ea;
            if (!mem_ea(addr, ins->a, 4u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory store32 out of bounds");
            memcpy(mem + ea, &v, 4);
            DISPATCH();
        }
        OP(0x37): { /* i64.store / f64.store */
            uint64_t v = *--sp;
            uint32_t addr = (uint32_t)(*--sp);
            uint64_t ea;
            if (!mem_ea(addr, ins->a, 8u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory store64 out of bounds");
            memcpy(mem + ea, &v, 8);
            DISPATCH();
        }
        OP(0x3A): { /* i32.store8 / i64.store8 */
            uint8_t v = (uint8_t)(*--sp);
            uint32_t addr = (uint32_t)(*--sp);
            uint64_t ea;
            if (!mem_ea(addr, ins->a, 1u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory store8 out of bounds");
            mem[ea] = v;
            DISPATCH();
        }
        OP(0x3B): { /* i32.store16 / i64.store16 */
            uint16_t v = (uint16_t)(*--sp);
            uint32_t addr = (uint32_t)(*--sp);
            uint64_t ea;
            if (!mem_ea(addr, ins->a, 2u, mem_sz, &ea))
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory store16 out of bounds");
            memcpy(mem + ea, &v, 2);
            DISPATCH();
        }

        OP(0x3F): /* memory.size */
            *sp++ = vm->mem_pages;
            DISPATCH();

        OP(0x40): { /* memory.grow (hard-capped at WASM_MAX_MEM_PAGES = 256 = 16 MiB) */
            uint32_t delta = (uint32_t)sp[-1];
            uint64_t new_pages = (uint64_t)vm->mem_pages + (uint64_t)delta;
            if (new_pages > (uint64_t)vm->mem_max_pages || new_pages > (uint64_t)WASM_MAX_MEM_PAGES) {
                sp[-1] = 0xFFFFFFFFu;
            } else if (delta == 0) {
                sp[-1] = vm->mem_pages;
            } else {
                size_t new_sz = (size_t)new_pages * (size_t)WASM_PAGE_SIZE;
                uint8_t *nm = (uint8_t *)realloc(vm->mem, new_sz);
                if (!nm) {
                    sp[-1] = 0xFFFFFFFFu;
                } else {
                    memset(nm + mem_sz, 0, new_sz - (size_t)mem_sz);
                    uint32_t old_pages = vm->mem_pages;
                    vm->mem = nm;
                    vm->mem_pages = (uint32_t)new_pages;
                    mem = nm;
                    mem_sz = (uint64_t)new_sz;
                    sp[-1] = old_pages;
                }
            }
            DISPATCH();
        }

        OP(0xF3): { /* OP_MEM_COPY */
            uint32_t n = (uint32_t)(*--sp);
            uint32_t s = (uint32_t)(*--sp);
            uint32_t d = (uint32_t)(*--sp);
            if ((uint64_t)s + (uint64_t)n > mem_sz || (uint64_t)d + (uint64_t)n > mem_sz)
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory.copy out of bounds");
            uint64_t cost = 1ULL + ((uint64_t)n >> 6);
            if (cost > fuel) {
                fuel = 0;
                DO_TRAP(WASM_TRAP_FUEL, "instruction fuel exhausted");
            }
            fuel -= cost;
            if (n > 0) memmove(mem + d, mem + s, n);
            DISPATCH();
        }

        OP(0xF4): { /* OP_MEM_FILL */
            uint32_t n = (uint32_t)(*--sp);
            uint8_t val = (uint8_t)(*--sp);
            uint32_t d = (uint32_t)(*--sp);
            if ((uint64_t)d + (uint64_t)n > mem_sz)
                DO_TRAP(WASM_TRAP_MEM_OOB, "memory.fill out of bounds");
            uint64_t cost = 1ULL + ((uint64_t)n >> 6);
            if (cost > fuel) {
                fuel = 0;
                DO_TRAP(WASM_TRAP_FUEL, "instruction fuel exhausted");
            }
            fuel -= cost;
            if (n > 0) memset(mem + d, val, n);
            DISPATCH();
        }

        /* ---- Constants ---- */
        OP(0x41): /* i32.const / f32.const */
            *sp++ = ins->a;
            DISPATCH();
        OP(0x42): /* i64.const / f64.const */
            *sp++ = ins->b;
            DISPATCH();

        /* ---- i32 Comparisons ---- */
        OP(0x45): sp[-1] = ((uint32_t)sp[-1] == 0u); DISPATCH();
        OP(0x46): { uint32_t b = (uint32_t)(*--sp); sp[-1] = ((uint32_t)sp[-1] == b); DISPATCH(); }
        OP(0x47): { uint32_t b = (uint32_t)(*--sp); sp[-1] = ((uint32_t)sp[-1] != b); DISPATCH(); }
        OP(0x48): { int32_t  b = (int32_t)(uint32_t)(*--sp); sp[-1] = ((int32_t)(uint32_t)sp[-1] <  b); DISPATCH(); }
        OP(0x49): { uint32_t b = (uint32_t)(*--sp); sp[-1] = ((uint32_t)sp[-1] <  b); DISPATCH(); }
        OP(0x4A): { int32_t  b = (int32_t)(uint32_t)(*--sp); sp[-1] = ((int32_t)(uint32_t)sp[-1] >  b); DISPATCH(); }
        OP(0x4B): { uint32_t b = (uint32_t)(*--sp); sp[-1] = ((uint32_t)sp[-1] >  b); DISPATCH(); }
        OP(0x4C): { int32_t  b = (int32_t)(uint32_t)(*--sp); sp[-1] = ((int32_t)(uint32_t)sp[-1] <= b); DISPATCH(); }
        OP(0x4D): { uint32_t b = (uint32_t)(*--sp); sp[-1] = ((uint32_t)sp[-1] <= b); DISPATCH(); }
        OP(0x4E): { int32_t  b = (int32_t)(uint32_t)(*--sp); sp[-1] = ((int32_t)(uint32_t)sp[-1] >= b); DISPATCH(); }
        OP(0x4F): { uint32_t b = (uint32_t)(*--sp); sp[-1] = ((uint32_t)sp[-1] >= b); DISPATCH(); }

        /* ---- i64 Comparisons ---- */
        OP(0x50): sp[-1] = (sp[-1] == 0ULL); DISPATCH();
        OP(0x51): { uint64_t b = *--sp; sp[-1] = (sp[-1] == b); DISPATCH(); }
        OP(0x52): { uint64_t b = *--sp; sp[-1] = (sp[-1] != b); DISPATCH(); }
        OP(0x53): { int64_t  b = (int64_t)(*--sp); sp[-1] = ((int64_t)sp[-1] <  b); DISPATCH(); }
        OP(0x54): { uint64_t b = *--sp; sp[-1] = (sp[-1] <  b); DISPATCH(); }
        OP(0x55): { int64_t  b = (int64_t)(*--sp); sp[-1] = ((int64_t)sp[-1] >  b); DISPATCH(); }
        OP(0x56): { uint64_t b = *--sp; sp[-1] = (sp[-1] >  b); DISPATCH(); }
        OP(0x57): { int64_t  b = (int64_t)(*--sp); sp[-1] = ((int64_t)sp[-1] <= b); DISPATCH(); }
        OP(0x58): { uint64_t b = *--sp; sp[-1] = (sp[-1] <= b); DISPATCH(); }
        OP(0x59): { int64_t  b = (int64_t)(*--sp); sp[-1] = ((int64_t)sp[-1] >= b); DISPATCH(); }
        OP(0x5A): { uint64_t b = *--sp; sp[-1] = (sp[-1] >= b); DISPATCH(); }

        /* ---- f32 / f64 Comparisons ---- */
        OP(0x5B): { float b = u64_to_f32(*--sp); sp[-1] = (u64_to_f32(sp[-1]) == b); DISPATCH(); }
        OP(0x5C): { float b = u64_to_f32(*--sp); sp[-1] = (u64_to_f32(sp[-1]) != b); DISPATCH(); }
        OP(0x5D): { float b = u64_to_f32(*--sp); sp[-1] = (u64_to_f32(sp[-1]) <  b); DISPATCH(); }
        OP(0x5E): { float b = u64_to_f32(*--sp); sp[-1] = (u64_to_f32(sp[-1]) >  b); DISPATCH(); }
        OP(0x5F): { float b = u64_to_f32(*--sp); sp[-1] = (u64_to_f32(sp[-1]) <= b); DISPATCH(); }
        OP(0x60): { float b = u64_to_f32(*--sp); sp[-1] = (u64_to_f32(sp[-1]) >= b); DISPATCH(); }
        OP(0x61): { double b = u64_to_f64(*--sp); sp[-1] = (u64_to_f64(sp[-1]) == b); DISPATCH(); }
        OP(0x62): { double b = u64_to_f64(*--sp); sp[-1] = (u64_to_f64(sp[-1]) != b); DISPATCH(); }
        OP(0x63): { double b = u64_to_f64(*--sp); sp[-1] = (u64_to_f64(sp[-1]) <  b); DISPATCH(); }
        OP(0x64): { double b = u64_to_f64(*--sp); sp[-1] = (u64_to_f64(sp[-1]) >  b); DISPATCH(); }
        OP(0x65): { double b = u64_to_f64(*--sp); sp[-1] = (u64_to_f64(sp[-1]) <= b); DISPATCH(); }
        OP(0x66): { double b = u64_to_f64(*--sp); sp[-1] = (u64_to_f64(sp[-1]) >= b); DISPATCH(); }

        /* ---- i32 Arithmetic & Bitwise (100% UB-free) ---- */
        OP(0x67): sp[-1] = u32_clz((uint32_t)sp[-1]); DISPATCH();
        OP(0x68): sp[-1] = u32_ctz((uint32_t)sp[-1]); DISPATCH();
        OP(0x69): sp[-1] = u32_popcnt((uint32_t)sp[-1]); DISPATCH();
        OP(0x6A): { uint32_t b = (uint32_t)(*--sp); sp[-1] = (uint32_t)((uint32_t)sp[-1] + b); DISPATCH(); }
        OP(0x6B): { uint32_t b = (uint32_t)(*--sp); sp[-1] = (uint32_t)((uint32_t)sp[-1] - b); DISPATCH(); }
        OP(0x6C): { uint32_t b = (uint32_t)(*--sp); sp[-1] = (uint32_t)((uint32_t)sp[-1] * b); DISPATCH(); }
        OP(0x6D): { /* i32.div_s */
            int32_t b = (int32_t)(uint32_t)(*--sp);
            int32_t a = (int32_t)(uint32_t)sp[-1];
            if (b == 0) DO_TRAP(WASM_TRAP_DIV_ZERO, "i32.div_s by zero");
            if (a == INT32_MIN && b == -1) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i32.div_s overflow");
            sp[-1] = (uint32_t)(a / b);
            DISPATCH();
        }
        OP(0x6E): { /* i32.div_u */
            uint32_t b = (uint32_t)(*--sp);
            if (b == 0u) DO_TRAP(WASM_TRAP_DIV_ZERO, "i32.div_u by zero");
            sp[-1] = (uint32_t)sp[-1] / b;
            DISPATCH();
        }
        OP(0x6F): { /* i32.rem_s */
            int32_t b = (int32_t)(uint32_t)(*--sp);
            int32_t a = (int32_t)(uint32_t)sp[-1];
            if (b == 0) DO_TRAP(WASM_TRAP_DIV_ZERO, "i32.rem_s by zero");
            sp[-1] = (a == INT32_MIN && b == -1) ? 0u : (uint32_t)(a % b);
            DISPATCH();
        }
        OP(0x70): { /* i32.rem_u */
            uint32_t b = (uint32_t)(*--sp);
            if (b == 0u) DO_TRAP(WASM_TRAP_DIV_ZERO, "i32.rem_u by zero");
            sp[-1] = (uint32_t)sp[-1] % b;
            DISPATCH();
        }
        OP(0x71): { uint32_t b = (uint32_t)(*--sp); sp[-1] = (uint32_t)sp[-1] & b; DISPATCH(); }
        OP(0x72): { uint32_t b = (uint32_t)(*--sp); sp[-1] = (uint32_t)sp[-1] | b; DISPATCH(); }
        OP(0x73): { uint32_t b = (uint32_t)(*--sp); sp[-1] = (uint32_t)sp[-1] ^ b; DISPATCH(); }
        OP(0x74): { uint32_t s = (uint32_t)(*--sp) & 31u; sp[-1] = (uint32_t)sp[-1] << s; DISPATCH(); }
        OP(0x75): { uint32_t b = (uint32_t)(*--sp); sp[-1] = u32_shr_s((uint32_t)sp[-1], b); DISPATCH(); }
        OP(0x76): { uint32_t s = (uint32_t)(*--sp) & 31u; sp[-1] = (uint32_t)sp[-1] >> s; DISPATCH(); }
        OP(0x77): {
            uint32_t s = (uint32_t)(*--sp) & 31u;
            uint32_t a = (uint32_t)sp[-1];
            sp[-1] = s ? ((a << s) | (a >> (32u - s))) : a;
            DISPATCH();
        }
        OP(0x78): {
            uint32_t s = (uint32_t)(*--sp) & 31u;
            uint32_t a = (uint32_t)sp[-1];
            sp[-1] = s ? ((a >> s) | (a << (32u - s))) : a;
            DISPATCH();
        }

        /* ---- i64 Arithmetic & Bitwise (100% UB-free) ---- */
        OP(0x79): sp[-1] = u64_clz(sp[-1]); DISPATCH();
        OP(0x7A): sp[-1] = u64_ctz(sp[-1]); DISPATCH();
        OP(0x7B): sp[-1] = u64_popcnt(sp[-1]); DISPATCH();
        OP(0x7C): { uint64_t b = *--sp; sp[-1] += b; DISPATCH(); }
        OP(0x7D): { uint64_t b = *--sp; sp[-1] -= b; DISPATCH(); }
        OP(0x7E): { uint64_t b = *--sp; sp[-1] *= b; DISPATCH(); }
        OP(0x7F): { /* i64.div_s */
            int64_t b = (int64_t)(*--sp);
            int64_t a = (int64_t)sp[-1];
            if (b == 0) DO_TRAP(WASM_TRAP_DIV_ZERO, "i64.div_s by zero");
            if (a == INT64_MIN && b == -1) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i64.div_s overflow");
            sp[-1] = (uint64_t)(a / b);
            DISPATCH();
        }
        OP(0x80): { /* i64.div_u */
            uint64_t b = *--sp;
            if (b == 0ULL) DO_TRAP(WASM_TRAP_DIV_ZERO, "i64.div_u by zero");
            sp[-1] /= b;
            DISPATCH();
        }
        OP(0x81): { /* i64.rem_s */
            int64_t b = (int64_t)(*--sp);
            int64_t a = (int64_t)sp[-1];
            if (b == 0) DO_TRAP(WASM_TRAP_DIV_ZERO, "i64.rem_s by zero");
            sp[-1] = (a == INT64_MIN && b == -1) ? 0ULL : (uint64_t)(a % b);
            DISPATCH();
        }
        OP(0x82): { /* i64.rem_u */
            uint64_t b = *--sp;
            if (b == 0ULL) DO_TRAP(WASM_TRAP_DIV_ZERO, "i64.rem_u by zero");
            sp[-1] %= b;
            DISPATCH();
        }
        OP(0x83): { uint64_t b = *--sp; sp[-1] &= b; DISPATCH(); }
        OP(0x84): { uint64_t b = *--sp; sp[-1] |= b; DISPATCH(); }
        OP(0x85): { uint64_t b = *--sp; sp[-1] ^= b; DISPATCH(); }
        OP(0x86): { uint32_t s = (uint32_t)((*--sp) & 63ULL); sp[-1] <<= s; DISPATCH(); }
        OP(0x87): { uint64_t b = *--sp; sp[-1] = u64_shr_s(sp[-1], b); DISPATCH(); }
        OP(0x88): { uint32_t s = (uint32_t)((*--sp) & 63ULL); sp[-1] >>= s; DISPATCH(); }
        OP(0x89): {
            uint32_t s = (uint32_t)((*--sp) & 63ULL);
            uint64_t a = sp[-1];
            sp[-1] = s ? ((a << s) | (a >> (64u - s))) : a;
            DISPATCH();
        }
        OP(0x8A): {
            uint32_t s = (uint32_t)((*--sp) & 63ULL);
            uint64_t a = sp[-1];
            sp[-1] = s ? ((a >> s) | (a << (64u - s))) : a;
            DISPATCH();
        }

        /* ---- f32 / f64 Arithmetic ---- */
        OP(0x8B): sp[-1] = f32_to_u64(fabsf(u64_to_f32(sp[-1]))); DISPATCH();
        OP(0x8C): sp[-1] = (uint32_t)sp[-1] ^ 0x80000000u; DISPATCH();
        OP(0x8D): sp[-1] = f32_to_u64(ceilf(u64_to_f32(sp[-1]))); DISPATCH();
        OP(0x8E): sp[-1] = f32_to_u64(floorf(u64_to_f32(sp[-1]))); DISPATCH();
        OP(0x8F): sp[-1] = f32_to_u64(truncf(u64_to_f32(sp[-1]))); DISPATCH();
        OP(0x90): sp[-1] = f32_to_u64(rintf(u64_to_f32(sp[-1]))); DISPATCH();
        OP(0x91): sp[-1] = f32_to_u64(sqrtf(u64_to_f32(sp[-1]))); DISPATCH();
        OP(0x92): { float b = u64_to_f32(*--sp); sp[-1] = f32_to_u64(u64_to_f32(sp[-1]) + b); DISPATCH(); }
        OP(0x93): { float b = u64_to_f32(*--sp); sp[-1] = f32_to_u64(u64_to_f32(sp[-1]) - b); DISPATCH(); }
        OP(0x94): { float b = u64_to_f32(*--sp); sp[-1] = f32_to_u64(u64_to_f32(sp[-1]) * b); DISPATCH(); }
        OP(0x95): { float b = u64_to_f32(*--sp); sp[-1] = f32_to_u64(u64_to_f32(sp[-1]) / b); DISPATCH(); }
        OP(0x96): {
            float b = u64_to_f32(*--sp), a = u64_to_f32(sp[-1]);
            sp[-1] = f32_to_u64((isnan(a) || isnan(b)) ? NAN : (a < b ? a : (b < a ? b : (signbit(a) ? a : b))));
            DISPATCH();
        }
        OP(0x97): {
            float b = u64_to_f32(*--sp), a = u64_to_f32(sp[-1]);
            sp[-1] = f32_to_u64((isnan(a) || isnan(b)) ? NAN : (a > b ? a : (b > a ? b : (signbit(a) ? b : a))));
            DISPATCH();
        }
        OP(0x98): { float b = u64_to_f32(*--sp); sp[-1] = f32_to_u64(copysignf(u64_to_f32(sp[-1]), b)); DISPATCH(); }

        OP(0x99): sp[-1] = f64_to_u64(fabs(u64_to_f64(sp[-1]))); DISPATCH();
        OP(0x9A): sp[-1] ^= 0x8000000000000000ULL; DISPATCH();
        OP(0x9B): sp[-1] = f64_to_u64(ceil(u64_to_f64(sp[-1]))); DISPATCH();
        OP(0x9C): sp[-1] = f64_to_u64(floor(u64_to_f64(sp[-1]))); DISPATCH();
        OP(0x9D): sp[-1] = f64_to_u64(trunc(u64_to_f64(sp[-1]))); DISPATCH();
        OP(0x9E): sp[-1] = f64_to_u64(rint(u64_to_f64(sp[-1]))); DISPATCH();
        OP(0x9F): sp[-1] = f64_to_u64(sqrt(u64_to_f64(sp[-1]))); DISPATCH();
        OP(0xA0): { double b = u64_to_f64(*--sp); sp[-1] = f64_to_u64(u64_to_f64(sp[-1]) + b); DISPATCH(); }
        OP(0xA1): { double b = u64_to_f64(*--sp); sp[-1] = f64_to_u64(u64_to_f64(sp[-1]) - b); DISPATCH(); }
        OP(0xA2): { double b = u64_to_f64(*--sp); sp[-1] = f64_to_u64(u64_to_f64(sp[-1]) * b); DISPATCH(); }
        OP(0xA3): { double b = u64_to_f64(*--sp); sp[-1] = f64_to_u64(u64_to_f64(sp[-1]) / b); DISPATCH(); }
        OP(0xA4): {
            double b = u64_to_f64(*--sp), a = u64_to_f64(sp[-1]);
            sp[-1] = f64_to_u64((isnan(a) || isnan(b)) ? (double)NAN : (a < b ? a : (b < a ? b : (signbit(a) ? a : b))));
            DISPATCH();
        }
        OP(0xA5): {
            double b = u64_to_f64(*--sp), a = u64_to_f64(sp[-1]);
            sp[-1] = f64_to_u64((isnan(a) || isnan(b)) ? (double)NAN : (a > b ? a : (b > a ? b : (signbit(a) ? b : a))));
            DISPATCH();
        }
        OP(0xA6): { double b = u64_to_f64(*--sp); sp[-1] = f64_to_u64(copysign(u64_to_f64(sp[-1]), b)); DISPATCH(); }

        /* ---- Conversions & Sign-Extensions ---- */
        OP(0xA7): sp[-1] = (uint32_t)sp[-1]; DISPATCH();
        OP(0xA8): {
            float f = u64_to_f32(sp[-1]);
            if (isnan(f) || f < -2147483648.0f || f >= 2147483648.0f) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i32.trunc_f32_s");
            sp[-1] = (uint32_t)(int32_t)f;
            DISPATCH();
        }
        OP(0xA9): {
            float f = u64_to_f32(sp[-1]);
            if (isnan(f) || f <= -1.0f || f >= 4294967296.0f) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i32.trunc_f32_u");
            sp[-1] = (uint32_t)f;
            DISPATCH();
        }
        OP(0xAA): {
            double d = u64_to_f64(sp[-1]);
            if (isnan(d) || d <= -2147483649.0 || d >= 2147483648.0) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i32.trunc_f64_s");
            sp[-1] = (uint32_t)(int32_t)d;
            DISPATCH();
        }
        OP(0xAB): {
            double d = u64_to_f64(sp[-1]);
            if (isnan(d) || d <= -1.0 || d >= 4294967296.0) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i32.trunc_f64_u");
            sp[-1] = (uint32_t)d;
            DISPATCH();
        }
        OP(0xAC): sp[-1] = (uint64_t)(int64_t)(int32_t)(uint32_t)sp[-1]; DISPATCH();
        OP(0xAD): sp[-1] = (uint64_t)(uint32_t)sp[-1]; DISPATCH();
        OP(0xAE): {
            float f = u64_to_f32(sp[-1]);
            if (isnan(f) || f < -9223372036854775808.0f || f >= 9223372036854775808.0f) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i64.trunc_f32_s");
            sp[-1] = (uint64_t)(int64_t)f;
            DISPATCH();
        }
        OP(0xAF): {
            float f = u64_to_f32(sp[-1]);
            if (isnan(f) || f <= -1.0f || f >= 18446744073709551616.0f) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i64.trunc_f32_u");
            sp[-1] = (uint64_t)f;
            DISPATCH();
        }
        OP(0xB0): {
            double d = u64_to_f64(sp[-1]);
            if (isnan(d) || d < -9223372036854775808.0 || d >= 9223372036854775808.0) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i64.trunc_f64_s");
            sp[-1] = (uint64_t)(int64_t)d;
            DISPATCH();
        }
        OP(0xB1): {
            double d = u64_to_f64(sp[-1]);
            if (isnan(d) || d <= -1.0 || d >= 18446744073709551616.0) DO_TRAP(WASM_TRAP_INT_OVERFLOW, "i64.trunc_f64_u");
            sp[-1] = (uint64_t)d;
            DISPATCH();
        }
        OP(0xB2): sp[-1] = f32_to_u64((float)(int32_t)(uint32_t)sp[-1]); DISPATCH();
        OP(0xB3): sp[-1] = f32_to_u64((float)(uint32_t)sp[-1]); DISPATCH();
        OP(0xB4): sp[-1] = f32_to_u64((float)(int64_t)sp[-1]); DISPATCH();
        OP(0xB5): sp[-1] = f32_to_u64((float)sp[-1]); DISPATCH();
        OP(0xB6): sp[-1] = f32_to_u64((float)u64_to_f64(sp[-1])); DISPATCH();
        OP(0xB7): sp[-1] = f64_to_u64((double)(int32_t)(uint32_t)sp[-1]); DISPATCH();
        OP(0xB8): sp[-1] = f64_to_u64((double)(uint32_t)sp[-1]); DISPATCH();
        OP(0xB9): sp[-1] = f64_to_u64((double)(int64_t)sp[-1]); DISPATCH();
        OP(0xBA): sp[-1] = f64_to_u64((double)sp[-1]); DISPATCH();
        OP(0xBB): sp[-1] = f64_to_u64((double)u64_to_f32(sp[-1])); DISPATCH();
        OP(0xBC): sp[-1] = (uint32_t)sp[-1]; DISPATCH();
        OP(0xBD): DISPATCH();
        OP(0xC0): sp[-1] = (uint32_t)(int32_t)(int8_t)(uint8_t)sp[-1]; DISPATCH();
        OP(0xC1): sp[-1] = (uint32_t)(int32_t)(int16_t)(uint16_t)sp[-1]; DISPATCH();
        OP(0xC2): sp[-1] = (uint64_t)(int64_t)(int8_t)(uint8_t)sp[-1]; DISPATCH();
        OP(0xC3): sp[-1] = (uint64_t)(int64_t)(int16_t)(uint16_t)sp[-1]; DISPATCH();
        OP(0xC4): sp[-1] = (uint64_t)(int64_t)(int32_t)(uint32_t)sp[-1]; DISPATCH();

        /* ---- Saturating Float-to-Int Truncations ---- */
        OP(0xF5): {
            float f = u64_to_f32(sp[-1]);
            sp[-1] = isnan(f) ? 0u : (f <= -2147483648.0f ? (uint32_t)INT32_MIN : (f >= 2147483648.0f ? (uint32_t)INT32_MAX : (uint32_t)(int32_t)f));
            DISPATCH();
        }
        OP(0xF6): {
            float f = u64_to_f32(sp[-1]);
            sp[-1] = (isnan(f) || f <= 0.0f) ? 0u : (f >= 4294967296.0f ? UINT32_MAX : (uint32_t)f);
            DISPATCH();
        }
        OP(0xF7): {
            double d = u64_to_f64(sp[-1]);
            sp[-1] = isnan(d) ? 0u : (d <= -2147483648.0 ? (uint32_t)INT32_MIN : (d >= 2147483647.0 ? (uint32_t)INT32_MAX : (uint32_t)(int32_t)d));
            DISPATCH();
        }
        OP(0xF8): {
            double d = u64_to_f64(sp[-1]);
            sp[-1] = (isnan(d) || d <= 0.0) ? 0u : (d >= 4294967295.0 ? UINT32_MAX : (uint32_t)d);
            DISPATCH();
        }
        OP(0xF9): {
            float f = u64_to_f32(sp[-1]);
            sp[-1] = isnan(f) ? 0ULL : (f <= -9223372036854775808.0f ? (uint64_t)INT64_MIN : (f >= 9223372036854775808.0f ? (uint64_t)INT64_MAX : (uint64_t)(int64_t)f));
            DISPATCH();
        }
        OP(0xFA): {
            float f = u64_to_f32(sp[-1]);
            sp[-1] = (isnan(f) || f <= 0.0f) ? 0ULL : (f >= 18446744073709551616.0f ? UINT64_MAX : (uint64_t)f);
            DISPATCH();
        }
        OP(0xFB): {
            double d = u64_to_f64(sp[-1]);
            sp[-1] = isnan(d) ? 0ULL : (d <= -9223372036854775808.0 ? (uint64_t)INT64_MIN : (d >= 9223372036854775808.0 ? (uint64_t)INT64_MAX : (uint64_t)(int64_t)d));
            DISPATCH();
        }
        OP(0xFD): {
            double d = u64_to_f64(sp[-1]);
            sp[-1] = (isnan(d) || d <= 0.0) ? 0ULL : (d >= 18446744073709551616.0 ? UINT64_MAX : (uint64_t)d);
            DISPATCH();
        }

        OP_DEF:
            DO_TRAP(WASM_TRAP_UNREACHABLE, "illegal runtime opcode");

#if !(defined(__GNUC__) || defined(__clang__))
        }
    }
#endif

    #undef OP
    #undef OP_DEF
    #undef DISPATCH
    #undef DO_TRAP
    #undef CHARGE_FUEL

done:
    vm->fuel = fuel;
    return trap;
}

/* ---- Convenience Call Wrappers ---- */

WasmStatus wasm_vm_call0(WasmVM *vm, int32_t fidx, int32_t *ret_out) {
    uint64_t r = 0;
    WasmStatus st = wasm_vm_call(vm, fidx, NULL, 0, &r);
    if (ret_out) *ret_out = (int32_t)(uint32_t)r;
    return st;
}

WasmStatus wasm_vm_call1(WasmVM *vm, int32_t fidx, int32_t a0, int32_t *ret_out) {
    uint64_t args[1] = { (uint32_t)a0 };
    uint64_t r = 0;
    WasmStatus st = wasm_vm_call(vm, fidx, args, 1, &r);
    if (ret_out) *ret_out = (int32_t)(uint32_t)r;
    return st;
}

WasmStatus wasm_vm_call2(WasmVM *vm, int32_t fidx, int32_t a0, int32_t a1, int32_t *ret_out) {
    uint64_t args[2] = { (uint32_t)a0, (uint32_t)a1 };
    uint64_t r = 0;
    WasmStatus st = wasm_vm_call(vm, fidx, args, 2, &r);
    if (ret_out) *ret_out = (int32_t)(uint32_t)r;
    return st;
}

WasmStatus wasm_vm_call3(WasmVM *vm, int32_t fidx, int32_t a0, int32_t a1, int32_t a2, int32_t *ret_out) {
    uint64_t args[3] = { (uint32_t)a0, (uint32_t)a1, (uint32_t)a2 };
    uint64_t r = 0;
    WasmStatus st = wasm_vm_call(vm, fidx, args, 3, &r);
    if (ret_out) *ret_out = (int32_t)(uint32_t)r;
    return st;
}

WasmStatus wasm_vm_call4(WasmVM *vm, int32_t fidx, int32_t a0, int32_t a1, int32_t a2, int32_t a3, int32_t *ret_out) {
    uint64_t args[4] = { (uint32_t)a0, (uint32_t)a1, (uint32_t)a2, (uint32_t)a3 };
    uint64_t r = 0;
    WasmStatus st = wasm_vm_call(vm, fidx, args, 4, &r);
    if (ret_out) *ret_out = (int32_t)(uint32_t)r;
    return st;
}

/* ---- Bounds-Checked Linear Memory Accessors ---- */

uint8_t *wasm_vm_mem_ptr(WasmVM *vm, size_t *size_out) {
    if (!vm || !vm->has_mem) {
        if (size_out) *size_out = 0;
        return NULL;
    }
    if (size_out) *size_out = (size_t)vm->mem_pages * (size_t)WASM_PAGE_SIZE;
    return vm->mem;
}

int wasm_vm_mem_read(const WasmVM *vm, uint32_t addr, void *dst, size_t len) {
    if (!vm || !vm->has_mem) return 0;
    uint64_t mem_sz = (uint64_t)vm->mem_pages * (uint64_t)WASM_PAGE_SIZE;
    if ((uint64_t)addr > mem_sz || (uint64_t)len > mem_sz - (uint64_t)addr) return 0;
    if (len > 0) memcpy(dst, vm->mem + addr, len);
    return 1;
}

int wasm_vm_mem_write(WasmVM *vm, uint32_t addr, const void *src, size_t len) {
    if (!vm || !vm->has_mem) return 0;
    uint64_t mem_sz = (uint64_t)vm->mem_pages * (uint64_t)WASM_PAGE_SIZE;
    if ((uint64_t)addr > mem_sz || (uint64_t)len > mem_sz - (uint64_t)addr) return 0;
    if (len > 0) memcpy(vm->mem + addr, src, len);
    return 1;
}

size_t wasm_vm_mem_read_cstr(const WasmVM *vm, uint32_t addr, char *dst, size_t cap) {
    if (!dst || cap == 0) return 0;
    dst[0] = '\0';
    if (!vm || !vm->has_mem) return 0;
    uint64_t mem_sz = (uint64_t)vm->mem_pages * (uint64_t)WASM_PAGE_SIZE;
    if ((uint64_t)addr >= mem_sz) return 0;
    size_t lim = cap - 1u;
    if ((uint64_t)lim > mem_sz - (uint64_t)addr) lim = (size_t)(mem_sz - (uint64_t)addr);
    size_t i = 0;
    while (i < lim && vm->mem[addr + i] != 0) {
        dst[i] = (char)vm->mem[addr + i];
        i++;
    }
    dst[i] = '\0';
    return i;
}
