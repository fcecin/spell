#ifndef MACHINE05_WASM_SETJMP_H
#define MACHINE05_WASM_SETJMP_H

#include <stdint.h>

typedef struct {
  uint32_t id;
  uint32_t pad[3];
} jmp_buf[1];

int setjmp(jmp_buf env) __attribute__((returns_twice));
void longjmp(jmp_buf env, int val) __attribute__((noreturn));

#endif
