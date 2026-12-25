#!/bin/sh
# tools/machine05/build.sh — Reproducible zero-sudo build for machine05.wasm
#
# Builds the standalone sandboxed Lua 5.4.7 WASM32 reactor (`machine05.wasm`)
# using `zig cc -target wasm32-wasi -mexec-model=reactor` with LLVM EH SJLJ
# (zero host JS runtime imports; <= 16 MiB linear memory; < 400 KiB binary).
set -eu

HERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
CACHE_DIR="${MACHINE05_CACHE_DIR:-/tmp/machine05-build}"
LUA_VER="5.4.7"
LUA_URL="https://www.lua.org/ftp/lua-${LUA_VER}.tar.gz"
LUA_SHA256="9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30"
OUT_WASM="$HERE/machine05.wasm"

find_zig() {
  if [ -n "${ZIG_BIN:-}" ] && [ -x "$ZIG_BIN" ]; then
    printf '%s\n' "$ZIG_BIN"
  elif command -v zig >/dev/null 2>&1; then
    command -v zig
  elif [ -x "${HOME:-}/.shimu/ext/_data/zig/zig/zig" ]; then
    printf '%s\n' "${HOME}/.shimu/ext/_data/zig/zig/zig"
  elif [ -x "${HOME:-}/.local/share/shimu/ext/_data/zig/zig/zig" ]; then
    printf '%s\n' "${HOME}/.local/share/shimu/ext/_data/zig/zig/zig"
  else
    return 1
  fi
}

ZIG=$(find_zig) || {
  echo "build.sh: zig not found (set ZIG_BIN or install zig 0.13+)" >&2
  exit 1
}

mkdir -p "$CACHE_DIR/obj" "$CACHE_DIR/patched_src"

if [ -n "${LUA_SRC_DIR:-}" ] && [ -f "$LUA_SRC_DIR/lua.h" ]; then
  LUA_SRC="$LUA_SRC_DIR"
else
  TARBALL="$CACHE_DIR/lua-${LUA_VER}.tar.gz"
  LUA_SRC="$CACHE_DIR/lua-${LUA_VER}/src"
  if [ ! -f "$TARBALL" ]; then
    echo "Fetching official $LUA_URL..."
    curl -fsSL "$LUA_URL" -o "$TARBALL"
  fi
  ACTUAL_SHA=$(sha256sum "$TARBALL" | awk '{print $1}')
  if [ "$ACTUAL_SHA" != "$LUA_SHA256" ]; then
    echo "E_INTEGRITY: lua-${LUA_VER}.tar.gz sha256 mismatch (expected $LUA_SHA256, got $ACTUAL_SHA)" >&2
    exit 1
  fi
  if [ ! -f "$LUA_SRC/lua.h" ]; then
    tar -xzf "$TARBALL" -C "$CACHE_DIR"
  fi
fi

# Patch sandbox-hardened Lua 5.4.7 C sources into $CACHE_DIR/patched_src (pristine $LUA_SRC untouched):
#   1. lgc.c     : defense-in-depth — disable luaC_checkfinalizer & GCTM finalizer calls (blocks __gc E_FUEL bypass even on lua_close)
#   2. lstrlib.c : bounded pattern-matching step counter (M05_PAT_MAX_STEPS=100000) + fuel ticks in match/max_expand/matchbalance/bracket/lmemfind + O(1) empty string.rep
#   3. ltablib.c : fuel ticks inside C table loops (tinsert/tremove/tmove/tconcat)
PATCH_DIR="$CACHE_DIR/patched_src"
node - "$LUA_SRC" "$PATCH_DIR" <<'NODE'
const fs = require('node:fs');
const path = require('node:path');

const [luaSrc, patchDir] = process.argv.slice(2);

function replaceOnce(src, name, target, replacement) {
  const first = src.indexOf(target);
  if (first < 0) throw new Error(`build.sh patch failed (${name}): target not found:\n${target}`);
  if (src.indexOf(target, first + 1) >= 0) {
    throw new Error(`build.sh patch failed (${name}): target matched multiple times:\n${target}`);
  }
  return src.slice(0, first) + replacement + src.slice(first + target.length);
}

// ---- 1. lgc.c: hard-disable __gc finalizers at VM GC layer ----
let lgc = fs.readFileSync(path.join(luaSrc, 'lgc.c'), 'utf8');
lgc = replaceOnce(lgc, 'lgc.c:GCTM',
`static void dothecall (lua_State *L, void *ud) {
  UNUSED(ud);
  luaD_callnoyield(L, L->top.p - 2, 0);
}


static void GCTM (lua_State *L) {
  global_State *g = G(L);
  const TValue *tm;
  TValue v;
  lua_assert(!g->gcemergency);
  setgcovalue(L, &v, udata2finalize(g));
  tm = luaT_gettmbyobj(L, &v, TM_GC);
  if (!notm(tm)) {  /* is there a finalizer? */
    int status;
    lu_byte oldah = L->allowhook;
    int oldgcstp  = g->gcstp;
    g->gcstp |= GCSTPGC;  /* avoid GC steps */
    L->allowhook = 0;  /* stop debug hooks during GC metamethod */
    setobj2s(L, L->top.p++, tm);  /* push finalizer... */
    setobj2s(L, L->top.p++, &v);  /* ... and its argument */
    L->ci->callstatus |= CIST_FIN;  /* will run a finalizer */
    status = luaD_pcall(L, dothecall, NULL, savestack(L, L->top.p - 2), 0);
    L->ci->callstatus &= ~CIST_FIN;  /* not running a finalizer anymore */
    L->allowhook = oldah;  /* restore hooks */
    g->gcstp = oldgcstp;  /* restore state */
    if (l_unlikely(status != LUA_OK)) {  /* error while running __gc? */
      luaE_warnerror(L, "__gc");
      L->top.p--;  /* pops error object */
    }
  }
}`,
`static void GCTM (lua_State *L) {
  global_State *g = G(L);
  UNUSED(L);
  (void)udata2finalize(g);  /* M05 sandbox: __gc finalizers disabled */
}`);

lgc = replaceOnce(lgc, 'lgc.c:checkfinalizer',
`/*
** If pointer 'p' points to 'o', move it to the next element.
*/
static void checkpointer (GCObject **p, GCObject *o) {
  if (o == *p)
    *p = o->next;
}


/*
** Correct pointers to objects inside 'allgc' list when
** object 'o' is being removed from the list.
*/
static void correctpointers (global_State *g, GCObject *o) {
  checkpointer(&g->survival, o);
  checkpointer(&g->old1, o);
  checkpointer(&g->reallyold, o);
  checkpointer(&g->firstold1, o);
}


/*
** if object 'o' has a finalizer, remove it from 'allgc' list (must
** search the list to find it) and link it in 'finobj' list.
*/
void luaC_checkfinalizer (lua_State *L, GCObject *o, Table *mt) {
  global_State *g = G(L);
  if (tofinalize(o) ||                 /* obj. is already marked... */
      gfasttm(g, mt, TM_GC) == NULL ||    /* or has no finalizer... */
      (g->gcstp & GCSTPCLS))                   /* or closing state? */
    return;  /* nothing to be done */
  else {  /* move 'o' to 'finobj' list */
    GCObject **p;
    if (issweepphase(g)) {
      makewhite(g, o);  /* "sweep" object 'o' */
      if (g->sweepgc == &o->next)  /* should not remove 'sweepgc' object */
        g->sweepgc = sweeptolive(L, g->sweepgc);  /* change 'sweepgc' */
    }
    else
      correctpointers(g, o);
    /* search for pointer pointing to 'o' */
    for (p = &g->allgc; *p != o; p = &(*p)->next) { /* empty */ }
    *p = o->next;  /* remove 'o' from 'allgc' list */
    o->next = g->finobj;  /* link it in 'finobj' list */
    g->finobj = o;
    l_setbit(o->marked, FINALIZEDBIT);  /* mark it as such */
  }
}`,
`void luaC_checkfinalizer (lua_State *L, GCObject *o, Table *mt) {
  UNUSED(L); UNUSED(o); UNUSED(mt);  /* M05 sandbox: __gc finalizers disabled */
}`);
fs.writeFileSync(path.join(patchDir, 'lgc.c'), lgc);

// ---- 2. lstrlib.c: pattern-match ReDoS step cap + fuel ticks + empty str_rep guard ----
let lstr = fs.readFileSync(path.join(luaSrc, 'lstrlib.c'), 'utf8');
lstr = replaceOnce(lstr, 'lstrlib.c:decls',
`#include "lauxlib.h"
#include "lualib.h"`,
`#include "lauxlib.h"
#include "lualib.h"

extern void m05_fuel_trip(lua_State *L, const char *msg);
extern void m05_fuel_tick(lua_State *L, const char *msg);
#define M05_PAT_MAX_STEPS 100000u`);

lstr = replaceOnce(lstr, 'lstrlib.c:str_rep',
`  if (n <= 0)
    lua_pushliteral(L, "");`,
`  if (n <= 0 || (l == 0 && lsep == 0))
    lua_pushliteral(L, "");`);

lstr = replaceOnce(lstr, 'lstrlib.c:MatchState',
`typedef struct MatchState {
  const char *src_init;  /* init of source string */
  const char *src_end;  /* end ('\\0') of source string */
  const char *p_end;  /* end ('\\0') of pattern */
  lua_State *L;
  int matchdepth;  /* control for recursive depth (to avoid C stack overflow) */
  unsigned char level;  /* total number of captures (finished or unfinished) */`,
`typedef struct MatchState {
  const char *src_init;  /* init of source string */
  const char *src_end;  /* end ('\\0') of source string */
  const char *p_end;  /* end ('\\0') of pattern */
  lua_State *L;
  int matchdepth;  /* control for recursive depth (to avoid C stack overflow) */
  unsigned int steps;  /* M05 bounded pattern step counter */
  unsigned char level;  /* total number of captures (finished or unfinished) */`);

lstr = replaceOnce(lstr, 'lstrlib.c:match_proto',
`/* recursive function */
static const char *match (MatchState *ms, const char *s, const char *p);`,
`/* recursive function */
static const char *match (MatchState *ms, const char *s, const char *p);

static void m05_pat_step (MatchState *ms, unsigned int n) {
  unsigned int prev = ms->steps;
  if (n > M05_PAT_MAX_STEPS || prev > M05_PAT_MAX_STEPS - n)
    m05_fuel_trip(ms->L, "E_FUEL: pattern match step budget exceeded");
  ms->steps = prev + n;
  if ((prev >> 12) != (ms->steps >> 12))
    m05_fuel_tick(ms->L, "E_FUEL: pattern match step budget exceeded");
}`);

lstr = replaceOnce(lstr, 'lstrlib.c:singlematch',
`      case '[': return matchbracketclass(c, p, ep-1);`,
`      case '[':
        m05_pat_step(ms, (unsigned int)(ep - p));
        return matchbracketclass(c, p, ep-1);`);

lstr = replaceOnce(lstr, 'lstrlib.c:matchbalance',
`    while (++s < ms->src_end) {
      if (*s == e) {`,
`    while (++s < ms->src_end) {
      m05_pat_step(ms, 1);
      if (*s == e) {`);

lstr = replaceOnce(lstr, 'lstrlib.c:max_expand',
`  while (singlematch(ms, s + i, p, ep))
    i++;`,
`  while (singlematch(ms, s + i, p, ep)) {
    m05_pat_step(ms, 1);
    i++;
  }`);

lstr = replaceOnce(lstr, 'lstrlib.c:match_init',
`  init: /* using goto to optimize tail recursion */
  if (p != ms->p_end) {  /* end of pattern? */`,
`  init: /* using goto to optimize tail recursion */
  m05_pat_step(ms, 1);
  if (p != ms->p_end) {  /* end of pattern? */`);

lstr = replaceOnce(lstr, 'lstrlib.c:frontier',
`            ep = classend(ms, p);  /* points to what is next */
            previous = (s == ms->src_init) ? '\\0' : *(s - 1);`,
`            ep = classend(ms, p);  /* points to what is next */
            m05_pat_step(ms, (unsigned int)(ep - p));
            previous = (s == ms->src_init) ? '\\0' : *(s - 1);`);

lstr = replaceOnce(lstr, 'lstrlib.c:lmemfind_def',
`static const char *lmemfind (const char *s1, size_t l1,
                               const char *s2, size_t l2) {
  if (l2 == 0) return s1;  /* empty strings are everywhere */
  else if (l2 > l1) return NULL;  /* avoids a negative 'l1' */
  else {
    const char *init;  /* to search for a '*s2' inside 's1' */
    l2--;  /* 1st char will be checked by 'memchr' */
    l1 = l1-l2;  /* 's2' cannot be found after that */
    while (l1 > 0 && (init = (const char *)memchr(s1, *s2, l1)) != NULL) {
      init++;   /* 1st char is already checked */
      if (memcmp(init, s2+1, l2) == 0)
        return init-1;`,
`static const char *lmemfind (lua_State *L, const char *s1, size_t l1,
                               const char *s2, size_t l2) {
  if (l2 == 0) return s1;  /* empty strings are everywhere */
  else if (l2 > l1) return NULL;  /* avoids a negative 'l1' */
  else {
    const char *init;  /* to search for a '*s2' inside 's1' */
    size_t work = 0;
    l2--;  /* 1st char will be checked by 'memchr' */
    l1 = l1-l2;  /* 's2' cannot be found after that */
    while (l1 > 0 && (init = (const char *)memchr(s1, *s2, l1)) != NULL) {
      size_t step = l2 + 1;
      if (step > (size_t)(M05_PAT_MAX_STEPS * 10u) ||
          work > (size_t)(M05_PAT_MAX_STEPS * 10u) - step)
        m05_fuel_trip(L, "E_FUEL: pattern match step budget exceeded");
      work += step;
      if ((work & 65535u) < step)
        m05_fuel_tick(L, "E_FUEL: pattern match step budget exceeded");
      init++;   /* 1st char is already checked */
      if (memcmp(init, s2+1, l2) == 0)
        return init-1;`);

lstr = replaceOnce(lstr, 'lstrlib.c:prepstate',
`  ms->matchdepth = MAXCCALLS;
  ms->src_init = s;`,
`  ms->matchdepth = MAXCCALLS;
  ms->steps = 0;
  ms->src_init = s;`);

lstr = replaceOnce(lstr, 'lstrlib.c:lmemfind_call',
`    const char *s2 = lmemfind(s + init, ls - init, p, lp);`,
`    const char *s2 = lmemfind(L, s + init, ls - init, p, lp);`);

lstr = replaceOnce(lstr, 'lstrlib.c:gmatch_aux',
`  gm->ms.L = L;
  for (src = gm->src; src <= gm->ms.src_end; src++) {`,
`  gm->ms.L = L;
  gm->ms.steps = 0;
  for (src = gm->src; src <= gm->ms.src_end; src++) {`);

fs.writeFileSync(path.join(patchDir, 'lstrlib.c'), lstr);

// ---- 3. ltablib.c: fuel ticks inside C table loops ----
let ltab = fs.readFileSync(path.join(luaSrc, 'ltablib.c'), 'utf8');
ltab = replaceOnce(ltab, 'ltablib.c:decl',
`#include "lauxlib.h"
#include "lualib.h"`,
`#include "lauxlib.h"
#include "lualib.h"

extern void m05_fuel_tick(lua_State *L, const char *msg);`);

ltab = replaceOnce(ltab, 'ltablib.c:tinsert',
`      for (i = e; i > pos; i--) {  /* move up elements */
        lua_geti(L, 1, i - 1);
        lua_seti(L, 1, i);  /* t[i] = t[i - 1] */
      }`,
`      for (i = e; i > pos; i--) {  /* move up elements */
        if (((lua_Unsigned)(e - i) & 4095u) == 4095u)
          m05_fuel_tick(L, "E_FUEL: table operation step budget exceeded");
        lua_geti(L, 1, i - 1);
        lua_seti(L, 1, i);  /* t[i] = t[i - 1] */
      }`);

ltab = replaceOnce(ltab, 'ltablib.c:tremove',
`  for ( ; pos < size; pos++) {
    lua_geti(L, 1, pos + 1);
    lua_seti(L, 1, pos);  /* t[pos] = t[pos + 1] */
  }`,
`  for ( ; pos < size; pos++) {
    if (((lua_Unsigned)pos & 4095u) == 4095u)
      m05_fuel_tick(L, "E_FUEL: table operation step budget exceeded");
    lua_geti(L, 1, pos + 1);
    lua_seti(L, 1, pos);  /* t[pos] = t[pos + 1] */
  }`);

ltab = replaceOnce(ltab, 'ltablib.c:tmove',
`    if (t > e || t <= f || (tt != 1 && !lua_compare(L, 1, tt, LUA_OPEQ))) {
      for (i = 0; i < n; i++) {
        lua_geti(L, 1, f + i);
        lua_seti(L, tt, t + i);
      }
    }
    else {
      for (i = n - 1; i >= 0; i--) {
        lua_geti(L, 1, f + i);
        lua_seti(L, tt, t + i);
      }
    }`,
`    if (t > e || t <= f || (tt != 1 && !lua_compare(L, 1, tt, LUA_OPEQ))) {
      for (i = 0; i < n; i++) {
        if (((lua_Unsigned)i & 4095u) == 4095u)
          m05_fuel_tick(L, "E_FUEL: table operation step budget exceeded");
        lua_geti(L, 1, f + i);
        lua_seti(L, tt, t + i);
      }
    }
    else {
      for (i = n - 1; i >= 0; i--) {
        if (((lua_Unsigned)i & 4095u) == 4095u)
          m05_fuel_tick(L, "E_FUEL: table operation step budget exceeded");
        lua_geti(L, 1, f + i);
        lua_seti(L, tt, t + i);
      }
    }`);

ltab = replaceOnce(ltab, 'ltablib.c:tconcat',
`  for (; i < last; i++) {
    addfield(L, &b, i);
    luaL_addlstring(&b, sep, lsep);
  }`,
`  for (; i < last; i++) {
    if (((lua_Unsigned)i & 4095u) == 4095u)
      m05_fuel_tick(L, "E_FUEL: table operation step budget exceeded");
    addfield(L, &b, i);
    luaL_addlstring(&b, sep, lsep);
  }`);

fs.writeFileSync(path.join(patchDir, 'ltablib.c'), ltab);
NODE

# Strictly sandboxed Lua 5.4.7 object set (NO liolib, loslib, loadlib, ldblib, lcorolib, linit!)
LUA_SRCS="
  lapi.c lcode.c lctype.c ldebug.c ldo.c ldump.c lfunc.c lgc.c
  llex.c lmem.c lobject.c lopcodes.c lparser.c lstate.c lstring.c
  ltable.c ltm.c lundump.c lvm.c lzio.c
  lauxlib.c lbaselib.c lmathlib.c lstrlib.c ltablib.c lutf8lib.c
"

COMMON_CFLAGS="-target wasm32-wasi -c -I$HERE -I$LUA_SRC -DLUA_USE_C89 -Dl_randomizePivot()=0x1337u -mexception-handling -mllvm -wasm-enable-eh -mllvm -wasm-enable-sjlj -ffunction-sections -fdata-sections -ffile-prefix-map=$HERE=. -ffile-prefix-map=$CACHE_DIR=."

LUA_CFLAGS="$COMMON_CFLAGS -Dtime=m05_time"

OBJS=""
for src in $LUA_SRCS; do
  opt="-Oz"
  extra=""
  src_file="$LUA_SRC/$src"
  if [ -f "$PATCH_DIR/$src" ]; then
    src_file="$PATCH_DIR/$src"
  fi
  case "$src" in
    lvm.c|ltable.c|lgc.c|lapi.c) opt="-O2" ;;
    lauxlib.c) extra="-DluaL_loadfilex=m05_dead_loadfilex" ;;
  esac
  obj="$CACHE_DIR/obj/${src%.c}.o"
  "$ZIG" cc $LUA_CFLAGS $opt $extra \
    '-Dlua_writestring(s,l)=((void)0)' \
    '-Dlua_writeline()=((void)0)' \
    '-Dlua_writestringerror(s,p)=((void)0)' \
    "$src_file" -o "$obj"
  OBJS="$OBJS $obj"
done

"$ZIG" cc $COMMON_CFLAGS -Os "$HERE/wasm_sjlj.c" -o "$CACHE_DIR/obj/wasm_sjlj.o"
"$ZIG" cc $COMMON_CFLAGS -O2 "$HERE/machine05_shim.c" -o "$CACHE_DIR/obj/machine05_shim.o"
OBJS="$OBJS $CACHE_DIR/obj/wasm_sjlj.o $CACHE_DIR/obj/machine05_shim.o"

# Link standalone reactor binary (stripped, dead-section GC, compact 256 KiB stack -> << 128 init pages!)
"$ZIG" cc -target wasm32-wasi -mexec-model=reactor -Os -s -Wl,--gc-sections -Wl,-z,stack-size=262144 $OBJS -o "$OUT_WASM"

# Stamp explicit Section 5 max=256 pages (16 MiB) & validate against host/worker_src.js!
node - "$OUT_WASM" "$REPO_ROOT/host/sha256.js" "$REPO_ROOT/host/worker_src.js" <<'NODE'
const crypto = require('node:crypto');
const fs = require('node:fs');
const vm = require('node:vm');

const [wasmPath, shaPath, workerPath] = process.argv.slice(2);
const raw = new Uint8Array(fs.readFileSync(wasmPath));
const sb = {
  TextEncoder, TextDecoder, Uint8Array, Uint8ClampedArray, Uint32Array, DataView, ArrayBuffer,
  WebAssembly, atob: (s) => Buffer.from(s, 'base64').toString('binary'),
  btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  performance, crypto,
};
sb.globalThis = sb; sb.self = sb;
const ctx = vm.createContext(sb);
vm.runInContext(fs.readFileSync(shaPath, 'utf8'), ctx);
vm.runInContext(fs.readFileSync(workerPath, 'utf8'), ctx);

const patched = sb.__SPELL_WORKER_UTILS__.validateWasmBinary(raw);
fs.writeFileSync(wasmPath, patched);

const mod = new WebAssembly.Module(patched);
const imports = WebAssembly.Module.imports(mod);
const allowedWasi = new Set(['fd_write', 'fd_read', 'fd_close', 'fd_seek', 'proc_exit']);
for (const imp of imports) {
  if (imp.module !== 'wasi_snapshot_preview1' || !allowedWasi.has(imp.name)) {
    throw new Error(`Forbidden WASM import: ${imp.module}.${imp.name}`);
  }
}
const rawSha = crypto.createHash('sha256').update(patched).digest('hex');
const b64Str = Buffer.from(patched).toString('base64');
const b64Sha = crypto.createHash('sha256').update(b64Str, 'utf8').digest('hex');
console.log(`Built ${wasmPath}`);
console.log(`  WASM size   : ${patched.length} B (${(patched.length / 1024).toFixed(1)} KiB)`);
console.log(`  WASM sha256 : ${rawSha}`);
console.log(`  CAS  b64    : ${b64Str.length} B | /c/${b64Sha}`);
console.log(`  Imports (${imports.length}) : ${imports.map((i) => `${i.module}.${i.name}`).join(', ') || '(none)'}`);
NODE
