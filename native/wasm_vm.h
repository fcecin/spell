#ifndef SPELL_WASM_VM_H
#define SPELL_WASM_VM_H

#include <stddef.h>
#include <stdint.h>

#define WASM_PAGE_SIZE      65536u
#define WASM_MAX_MEM_PAGES  256u       /* Hard cap: 16 MiB */
#define WASM_STACK_CAP      16384u
#define WASM_CALL_DEPTH_MAX 512u
#define WASM_DEFAULT_FUEL   50000000ULL

typedef enum {
    WASM_OK = 0,
    WASM_ERR_PARSE,
    WASM_ERR_VALIDATE,
    WASM_ERR_LIMIT,
    WASM_ERR_OOM,
    WASM_ERR_EXPORT,
    WASM_TRAP_UNREACHABLE,
    WASM_TRAP_DIV_ZERO,
    WASM_TRAP_INT_OVERFLOW,
    WASM_TRAP_MEM_OOB,
    WASM_TRAP_CALL_INDIRECT_OOB,
    WASM_TRAP_CALL_INDIRECT_UNINIT,
    WASM_TRAP_CALL_INDIRECT_TYPE,
    WASM_TRAP_STACK_OVERFLOW,
    WASM_TRAP_CALL_DEPTH,
    WASM_TRAP_FUEL,
    WASM_TRAP_PROC_EXIT
} WasmStatus;

typedef struct WasmVM WasmVM;

WasmVM *wasm_vm_create(const uint8_t *bytes, size_t len, WasmStatus *status_out,
                       char *err_buf, size_t err_cap);
WasmVM *wasm_vm_create_with_fuel(const uint8_t *bytes, size_t len, uint64_t initial_fuel,
                                 WasmStatus *status_out, char *err_buf, size_t err_cap);
void    wasm_vm_destroy(WasmVM *vm);

void        wasm_vm_set_fuel(WasmVM *vm, uint64_t fuel);
uint64_t    wasm_vm_get_fuel(const WasmVM *vm);
const char *wasm_vm_last_error(const WasmVM *vm);
const char *wasm_status_name(WasmStatus st);

/* Export lookup: returns function index >= 0, or -1 if not found */
int32_t wasm_vm_find_func(const WasmVM *vm, const char *name);
int     wasm_vm_func_sig(const WasmVM *vm, int32_t fidx, uint32_t *n_params, uint32_t *n_results);

/* Call exported function with up to 8 args; optional single result */
WasmStatus wasm_vm_call(WasmVM *vm, int32_t fidx, const uint64_t *args, uint32_t n_args,
                        uint64_t *ret_out);

/* Convenience helpers for c-wasm / c-kit ABI */
WasmStatus wasm_vm_call0(WasmVM *vm, int32_t fidx, int32_t *ret_out);
WasmStatus wasm_vm_call1(WasmVM *vm, int32_t fidx, int32_t a0, int32_t *ret_out);
WasmStatus wasm_vm_call2(WasmVM *vm, int32_t fidx, int32_t a0, int32_t a1, int32_t *ret_out);
WasmStatus wasm_vm_call3(WasmVM *vm, int32_t fidx, int32_t a0, int32_t a1, int32_t a2, int32_t *ret_out);
WasmStatus wasm_vm_call4(WasmVM *vm, int32_t fidx, int32_t a0, int32_t a1, int32_t a2, int32_t a3, int32_t *ret_out);

/* Bounds-checked linear memory accessors */
uint8_t *wasm_vm_mem_ptr(WasmVM *vm, size_t *size_out);
int      wasm_vm_mem_read(const WasmVM *vm, uint32_t addr, void *dst, size_t len);
int      wasm_vm_mem_write(WasmVM *vm, uint32_t addr, const void *src, size_t len);
size_t   wasm_vm_mem_read_cstr(const WasmVM *vm, uint32_t addr, char *dst, size_t cap);

#endif
