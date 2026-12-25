/* Minimal zero-import WASM32 EH-based setjmp/longjmp runtime for LLVM -wasm-enable-sjlj. */
#include <stdint.h>
#include <stdlib.h>

typedef struct {
  void *env;
  int val;
} M05LongjmpArg;

static uint32_t g_sjlj_temp_ret0 = 0;
static uint32_t g_sjlj_next_id = 1;
static M05LongjmpArg g_sjlj_arg;

uint32_t getTempRet0(void) {
  return g_sjlj_temp_ret0;
}

uint32_t *saveSetjmp(uint32_t *env, uint32_t label, uint32_t *table, uint32_t size) {
  uint32_t i = 0;
  uint32_t id = *env;
  if (id != 0) {
    for (i = 0; i < size && table[i * 2] != 0; i++) {
      if (table[i * 2] == id) {
        table[i * 2 + 1] = label;
        g_sjlj_temp_ret0 = size;
        return table;
      }
    }
  } else {
    while (i < size && table[i * 2] != 0) i++;
  }
  if (i >= size) {
    uint32_t new_size = size * 2;
    uint32_t *nt = (uint32_t *)realloc(table, (size_t)(new_size + 1) * 8);
    if (!nt) {
      g_sjlj_temp_ret0 = size;
      return table;
    }
    table = nt;
    size = new_size;
  }
  id = g_sjlj_next_id++;
  if (id == 0) id = g_sjlj_next_id++;
  *env = id;
  table[i * 2] = id;
  table[i * 2 + 1] = label;
  table[(i + 1) * 2] = 0;
  g_sjlj_temp_ret0 = size;
  return table;
}

uint32_t testSetjmp(uint32_t id, uint32_t *table, uint32_t size) {
  if (id == 0 || !table) return 0;
  for (uint32_t i = 0; i < size && table[i * 2] != 0; i++) {
    if (table[i * 2] == id) return table[i * 2 + 1];
  }
  return 0;
}

void __wasm_longjmp(void *env, int val) {
  g_sjlj_arg.env = env;
  g_sjlj_arg.val = (val == 0) ? 1 : val;
  __builtin_wasm_throw(1, &g_sjlj_arg);
}
