/* ============================================================================
 * tools/machine05/machine05_shim.c — Standalone Sandboxed Lua 5.4.7 Reactor
 *
 * Implements the 05 MACHINE cartridge host API inside a 16 MiB WASM32 reactor:
 *   - Strict Lua 5.4.7 sandbox: base (minus load/loadfile/dofile), math,
 *     string (minus dump), table, utf8. ZERO os/io/package/debug/coroutine.
 *   - Capped Lua allocator (<= 10 MiB) + instruction-count fuel hook.
 *   - RGBA8888 VRAM (default 320x180, up to 640x400), 8x8 bitmap font,
 *     alpha blending, clipping, inline userdata sprites (vram.image/grab/blit/blit_ex).
 *   - Queued 2A03/PSG audio tones (sfx.tone -> SPELL waveform enum).
 *   - Full keyboard + edge-triggered input & mouse callbacks (on_key/on_mouse).
 *   - Sandboxed in-memory SRAM (fs.*) synced with SPELL `store` pin (0 real FS).
 *   - Minimal C99 RFC 8259 JSON encode/decode (machine.json & json alias).
 * ============================================================================ */

#include <ctype.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

#define M05_EXPORT(name) __attribute__((export_name(name)))

#define M05_MAX_W          640
#define M05_MAX_H          400
#define M05_DEFAULT_W      320
#define M05_DEFAULT_H      180
#define M05_SRC_CAP        (256 * 1024)
#define M05_LUA_MEM_CAP    (10 * 1024 * 1024)
#define M05_FUEL_CHUNK     50000
#define M05_MAX_SFX        16
#define M05_SRAM_SLOTS     8
#define M05_SRAM_NAME_CAP  64
#define M05_SRAM_DATA_CAP  4095
#define M05_SRAM_XFER_CAP  4224
#define M05_TEXT_MAX_LEN   4096
#define M05_MAX_CIRCLE_RAD 1024
#define M05_SPRITE_MT      "m05_sprite_mt"

/* ---- Static Reactor State ---- */
static uint8_t  g_fb[M05_MAX_W * M05_MAX_H * 4];
static uint32_t g_fb_w = M05_DEFAULT_W;
static uint32_t g_fb_h = M05_DEFAULT_H;
static int      g_clip_on = 0;
static int      g_clip_x = 0, g_clip_y = 0, g_clip_w = 0, g_clip_h = 0;

static char     g_src_buf[M05_SRC_CAP];
static char     g_last_err[512];
static int      g_last_err_len = 0;

static lua_State *g_L = NULL;
static size_t     g_mem_used = 0;
static uint32_t   g_fuel_steps = 0;
static uint32_t   g_fuel_limit = 80;
static int        g_fuel_tripped = 0;
static const char *g_fuel_msg = "E_FUEL: lua instruction budget exceeded";
static uint32_t   g_ticks = 0;
static double     g_elapsed_s = 0.0;
static uint32_t   g_seed = 1337;

/* ---- Audio Queue (SPELL waveform enum: 0=sq, 1=sine, 2=tri, 3=saw, 4=noise) ---- */
typedef struct {
  int freq;
  int dur_ms;
  int wave;
  int vol;
} M05Tone;

static M05Tone g_sfx_q[M05_MAX_SFX];
static int     g_sfx_cnt = 0;

/* ---- Keyboard & Mouse Input ---- */
static uint8_t g_key_down[128];
static uint8_t g_key_pressed[128];
static uint8_t g_key_released[128];
static char    g_text_in[64];
static int     g_text_in_len = 0;

static int g_mouse_x = 0, g_mouse_y = 0, g_mouse_dx = 0, g_mouse_dy = 0;
static int g_mouse_left = 0, g_mouse_right = 0;
static int g_mouse_pressed = 0, g_mouse_released = 0, g_mouse_rpressed = 0;

/* ---- Virtual In-Memory SRAM (Zero Real Filesystem Access) ---- */
typedef struct {
  int  used;
  int  dirty;
  char name[M05_SRAM_NAME_CAP];
  char data[M05_SRAM_DATA_CAP + 1];
  int  len;
} M05SramFile;

static M05SramFile g_sram[M05_SRAM_SLOTS];
static char        g_sram_xfer[M05_SRAM_XFER_CAP];
static int         g_sram_pop_dlen = 0;

/* ---- Deterministic time() & disabled file loader (eliminates all WASI FS/clock imports) ---- */
time_t m05_time(time_t *t) {
  time_t v = (time_t)(1700000000u + g_seed + g_ticks);
  if (t) *t = v;
  return v;
}

int luaL_loadfilex(lua_State *L, const char *filename, const char *mode) {
  (void)filename;
  (void)mode;
  lua_pushliteral(L, "E_NO_PIN: file loading is disabled in sandbox");
  return LUA_ERRFILE;
}

/* ---- Classic 8x8 Monochrome Bitmap Font (ASCII 32..126, bit 0 = leftmost pixel) ---- */
static const uint8_t kFont8x8[95][8] = {
  {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, /* ' ' */
  {0x18,0x3C,0x3C,0x18,0x18,0x00,0x18,0x00}, /* '!' */
  {0x36,0x36,0x24,0x00,0x00,0x00,0x00,0x00}, /* '"' */
  {0x36,0x36,0x7F,0x36,0x7F,0x36,0x36,0x00}, /* '#' */
  {0x0C,0x3E,0x03,0x1E,0x30,0x1F,0x0C,0x00}, /* '$' */
  {0x00,0x63,0x33,0x18,0x0C,0x66,0x63,0x00}, /* '%' */
  {0x1C,0x36,0x1C,0x6E,0x3B,0x33,0x6E,0x00}, /* '&' */
  {0x06,0x06,0x04,0x00,0x00,0x00,0x00,0x00}, /* '\'' */
  {0x18,0x0C,0x06,0x06,0x06,0x0C,0x18,0x00}, /* '(' */
  {0x06,0x0C,0x18,0x18,0x18,0x0C,0x06,0x00}, /* ')' */
  {0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00}, /* '*' */
  {0x00,0x0C,0x0C,0x3F,0x0C,0x0C,0x00,0x00}, /* '+' */
  {0x00,0x00,0x00,0x00,0x00,0x0C,0x0C,0x06}, /* ',' */
  {0x00,0x00,0x00,0x3F,0x00,0x00,0x00,0x00}, /* '-' */
  {0x00,0x00,0x00,0x00,0x00,0x0C,0x0C,0x00}, /* '.' */
  {0x60,0x30,0x18,0x0C,0x06,0x03,0x01,0x00}, /* '/' */
  {0x3E,0x63,0x73,0x7B,0x6F,0x67,0x3E,0x00}, /* '0' */
  {0x0C,0x0E,0x0C,0x0C,0x0C,0x0C,0x3F,0x00}, /* '1' */
  {0x1E,0x33,0x30,0x1C,0x06,0x33,0x3F,0x00}, /* '2' */
  {0x1E,0x33,0x30,0x1C,0x30,0x33,0x1E,0x00}, /* '3' */
  {0x38,0x3C,0x36,0x33,0x7F,0x30,0x78,0x00}, /* '4' */
  {0x3F,0x03,0x1F,0x30,0x30,0x33,0x1E,0x00}, /* '5' */
  {0x1C,0x06,0x03,0x1F,0x33,0x33,0x1E,0x00}, /* '6' */
  {0x3F,0x33,0x30,0x18,0x0C,0x0C,0x0C,0x00}, /* '7' */
  {0x1E,0x33,0x33,0x1E,0x33,0x33,0x1E,0x00}, /* '8' */
  {0x1E,0x33,0x33,0x3E,0x30,0x18,0x0E,0x00}, /* '9' */
  {0x00,0x0C,0x0C,0x00,0x00,0x0C,0x0C,0x00}, /* ':' */
  {0x00,0x0C,0x0C,0x00,0x00,0x0C,0x0C,0x06}, /* ';' */
  {0x18,0x0C,0x06,0x03,0x06,0x0C,0x18,0x00}, /* '<' */
  {0x00,0x00,0x3F,0x00,0x00,0x3F,0x00,0x00}, /* '=' */
  {0x06,0x0C,0x18,0x30,0x18,0x0C,0x06,0x00}, /* '>' */
  {0x1E,0x33,0x30,0x18,0x0C,0x00,0x0C,0x00}, /* '?' */
  {0x3E,0x63,0x7B,0x7B,0x7B,0x03,0x1E,0x00}, /* '@' */
  {0x0C,0x1E,0x33,0x33,0x3F,0x33,0x33,0x00}, /* 'A' */
  {0x3F,0x66,0x66,0x3E,0x66,0x66,0x3F,0x00}, /* 'B' */
  {0x3C,0x66,0x03,0x03,0x03,0x66,0x3C,0x00}, /* 'C' */
  {0x1F,0x36,0x66,0x66,0x66,0x36,0x1F,0x00}, /* 'D' */
  {0x7F,0x46,0x16,0x1E,0x16,0x46,0x7F,0x00}, /* 'E' */
  {0x7F,0x46,0x16,0x1E,0x16,0x06,0x0F,0x00}, /* 'F' */
  {0x3C,0x66,0x03,0x03,0x73,0x66,0x7C,0x00}, /* 'G' */
  {0x33,0x33,0x33,0x3F,0x33,0x33,0x33,0x00}, /* 'H' */
  {0x1E,0x0C,0x0C,0x0C,0x0C,0x0C,0x1E,0x00}, /* 'I' */
  {0x78,0x30,0x30,0x30,0x33,0x33,0x1E,0x00}, /* 'J' */
  {0x67,0x66,0x36,0x1E,0x36,0x66,0x67,0x00}, /* 'K' */
  {0x0F,0x06,0x06,0x06,0x46,0x66,0x7F,0x00}, /* 'L' */
  {0x63,0x77,0x7F,0x7F,0x6B,0x63,0x63,0x00}, /* 'M' */
  {0x63,0x67,0x6F,0x7B,0x73,0x63,0x63,0x00}, /* 'N' */
  {0x1C,0x36,0x63,0x63,0x63,0x36,0x1C,0x00}, /* 'O' */
  {0x3F,0x66,0x66,0x3E,0x06,0x06,0x0F,0x00}, /* 'P' */
  {0x1E,0x33,0x33,0x33,0x3B,0x1E,0x38,0x00}, /* 'Q' */
  {0x3F,0x66,0x66,0x3E,0x36,0x66,0x67,0x00}, /* 'R' */
  {0x1E,0x33,0x07,0x0E,0x38,0x33,0x1E,0x00}, /* 'S' */
  {0x3F,0x2D,0x0C,0x0C,0x0C,0x0C,0x1E,0x00}, /* 'T' */
  {0x33,0x33,0x33,0x33,0x33,0x33,0x3F,0x00}, /* 'U' */
  {0x33,0x33,0x33,0x33,0x33,0x1E,0x0C,0x00}, /* 'V' */
  {0x63,0x63,0x63,0x6B,0x7F,0x77,0x63,0x00}, /* 'W' */
  {0x63,0x63,0x36,0x1C,0x1C,0x36,0x63,0x00}, /* 'X' */
  {0x33,0x33,0x33,0x1E,0x0C,0x0C,0x1E,0x00}, /* 'Y' */
  {0x7F,0x63,0x31,0x18,0x4C,0x66,0x7F,0x00}, /* 'Z' */
  {0x1E,0x06,0x06,0x06,0x06,0x06,0x1E,0x00}, /* '[' */
  {0x03,0x06,0x0C,0x18,0x30,0x60,0x40,0x00}, /* '\\' */
  {0x1E,0x18,0x18,0x18,0x18,0x18,0x1E,0x00}, /* ']' */
  {0x08,0x1C,0x36,0x63,0x00,0x00,0x00,0x00}, /* '^' */
  {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF}, /* '_' */
  {0x0C,0x0C,0x18,0x00,0x00,0x00,0x00,0x00}, /* '`' */
  {0x00,0x00,0x1E,0x30,0x3E,0x33,0x6E,0x00}, /* 'a' */
  {0x07,0x06,0x06,0x3E,0x66,0x66,0x3B,0x00}, /* 'b' */
  {0x00,0x00,0x1E,0x33,0x03,0x33,0x1E,0x00}, /* 'c' */
  {0x38,0x30,0x30,0x3E,0x33,0x33,0x6E,0x00}, /* 'd' */
  {0x00,0x00,0x1E,0x33,0x3F,0x03,0x1E,0x00}, /* 'e' */
  {0x1C,0x36,0x06,0x0F,0x06,0x06,0x0F,0x00}, /* 'f' */
  {0x00,0x00,0x6E,0x33,0x33,0x3E,0x30,0x1F}, /* 'g' */
  {0x07,0x06,0x36,0x6E,0x66,0x66,0x67,0x00}, /* 'h' */
  {0x0C,0x00,0x0E,0x0C,0x0C,0x0C,0x1E,0x00}, /* 'i' */
  {0x30,0x00,0x30,0x30,0x30,0x33,0x33,0x1E}, /* 'j' */
  {0x07,0x06,0x66,0x36,0x1E,0x36,0x67,0x00}, /* 'k' */
  {0x0E,0x0C,0x0C,0x0C,0x0C,0x0C,0x1E,0x00}, /* 'l' */
  {0x00,0x00,0x33,0x7F,0x7F,0x6B,0x63,0x00}, /* 'm' */
  {0x00,0x00,0x1F,0x33,0x33,0x33,0x33,0x00}, /* 'n' */
  {0x00,0x00,0x1E,0x33,0x33,0x33,0x1E,0x00}, /* 'o' */
  {0x00,0x00,0x3B,0x66,0x66,0x3E,0x06,0x0F}, /* 'p' */
  {0x00,0x00,0x6E,0x33,0x33,0x3E,0x30,0x78}, /* 'q' */
  {0x00,0x00,0x3B,0x6E,0x66,0x06,0x0F,0x00}, /* 'r' */
  {0x00,0x00,0x3E,0x03,0x1E,0x30,0x1F,0x00}, /* 's' */
  {0x08,0x0C,0x3E,0x0C,0x0C,0x2C,0x18,0x00}, /* 't' */
  {0x00,0x00,0x33,0x33,0x33,0x33,0x6E,0x00}, /* 'u' */
  {0x00,0x00,0x33,0x33,0x33,0x1E,0x0C,0x00}, /* 'v' */
  {0x00,0x00,0x63,0x6B,0x7F,0x7F,0x36,0x00}, /* 'w' */
  {0x00,0x00,0x63,0x36,0x1C,0x36,0x63,0x00}, /* 'x' */
  {0x00,0x00,0x33,0x33,0x33,0x3E,0x30,0x1F}, /* 'y' */
  {0x00,0x00,0x3F,0x19,0x0C,0x26,0x3F,0x00}, /* 'z' */
  {0x38,0x0C,0x0C,0x07,0x0C,0x0C,0x38,0x00}, /* '{' */
  {0x18,0x18,0x18,0x00,0x18,0x18,0x18,0x00}, /* '|' */
  {0x07,0x0C,0x0C,0x38,0x0C,0x0C,0x07,0x00}, /* '}' */
  {0x6E,0x3B,0x00,0x00,0x00,0x00,0x00,0x00}, /* '~' */
};

/* ---- Utility Helpers ---- */
static int clampi(int v, int lo, int hi) {
  return v < lo ? lo : (v > hi ? hi : v);
}
static int64_t clamp64(int64_t v, int64_t lo, int64_t hi) {
  return v < lo ? lo : (v > hi ? hi : v);
}
static int clamp_li(lua_Integer v, int lo, int hi) {
  if (v < (lua_Integer)lo) return lo;
  if (v > (lua_Integer)hi) return hi;
  return (int)v;
}
static int clamp_num_i(double v, int lo, int hi) {
  if (isnan(v) || v < (double)lo) return lo;
  if (v > (double)hi) return hi;
  return (int)v;
}
static double clampd(double v, double lo, double hi) {
  if (isnan(v)) return lo;
  return v < lo ? lo : (v > hi ? hi : v);
}
static int64_t double_to_coord(double v) {
  if (isnan(v)) return 0;
  v = floor(v);
  if (v < -1000000000000.0) return -1000000000000LL;
  if (v >  1000000000000.0) return  1000000000000LL;
  return (int64_t)v;
}
static void set_err(const char *msg) {
  if (!msg) msg = "unknown error";
  size_t n = strlen(msg);
  if (n >= sizeof(g_last_err)) n = sizeof(g_last_err) - 1;
  memcpy(g_last_err, msg, n);
  g_last_err[n] = '\0';
  g_last_err_len = (int)n;
}

/* ---- Capped Lua Allocator & Instruction-Count Fuel Hook ---- */
static void *m05_lua_alloc(void *ud, void *ptr, size_t osize, size_t nsize) {
  (void)ud;
  size_t old_sz = ptr ? osize : 0;
  if (nsize == 0) {
    if (ptr) {
      if (g_mem_used >= old_sz) g_mem_used -= old_sz;
      else g_mem_used = 0;
      free(ptr);
    }
    return NULL;
  }
  size_t base = (g_mem_used >= old_sz) ? (g_mem_used - old_sz) : 0;
  if (base > M05_LUA_MEM_CAP || nsize > M05_LUA_MEM_CAP || nsize > M05_LUA_MEM_CAP - base) return NULL;
  size_t next_used = base + nsize;
  void *np = realloc(ptr, nsize);
  if (!np) return NULL;
  g_mem_used = next_used;
  return np;
}

static void m05_fuel_hook(lua_State *L, lua_Debug *ar) {
  (void)ar;
  g_fuel_steps++;
  if (g_fuel_steps > g_fuel_limit || g_fuel_tripped) {
    if (!g_fuel_tripped) {
      g_fuel_tripped = 1;
      g_fuel_msg = "E_FUEL: lua instruction budget exceeded";
    }
    lua_sethook(L, m05_fuel_hook, LUA_MASKCOUNT, 1);
    luaL_error(L, "%s", g_fuel_msg);
  }
}

void m05_fuel_trip(lua_State *L, const char *msg) {
  g_fuel_tripped = 1;
  g_fuel_msg = msg ? msg : "E_FUEL: lua instruction budget exceeded";
  lua_sethook(L, m05_fuel_hook, LUA_MASKCOUNT, 1);
  luaL_error(L, "%s", g_fuel_msg);
}

void m05_fuel_tick(lua_State *L, const char *msg) {
  g_fuel_steps++;
  if (g_fuel_steps > g_fuel_limit || g_fuel_tripped) {
    m05_fuel_trip(L, g_fuel_tripped ? g_fuel_msg : msg);
  }
}

static int l_safe_pcall(lua_State *L) {
  luaL_checkany(L, 1);
  int st = lua_pcall(L, lua_gettop(L) - 1, LUA_MULTRET, 0);
  if (g_fuel_tripped) return luaL_error(L, "%s", g_fuel_msg);
  lua_pushboolean(L, st == LUA_OK);
  lua_insert(L, 1);
  return lua_gettop(L);
}

static int l_safe_xpcall(lua_State *L) {
  int n = lua_gettop(L);
  luaL_checktype(L, 2, LUA_TFUNCTION);
  lua_pushvalue(L, 1);
  lua_pushvalue(L, 2);
  lua_replace(L, 1);
  lua_replace(L, 2);
  int st = lua_pcall(L, n - 2, LUA_MULTRET, 1);
  if (g_fuel_tripped) return luaL_error(L, "%s", g_fuel_msg);
  lua_pushboolean(L, st == LUA_OK);
  lua_replace(L, 1);
  return lua_gettop(L);
}

static int l_safe_setmetatable(lua_State *L) {
  int t = lua_type(L, 2);
  luaL_checktype(L, 1, LUA_TTABLE);
  luaL_argexpected(L, t == LUA_TNIL || t == LUA_TTABLE, 2, "nil or table");
  if (luaL_getmetafield(L, 1, "__metatable") != LUA_TNIL) {
    return luaL_error(L, "cannot change a protected metatable");
  }
  if (t == LUA_TTABLE) {
    lua_pushliteral(L, "__gc");
    if (lua_rawget(L, 2) != LUA_TNIL) {
      return luaL_error(L, "E_SANDBOX: __gc finalizers are disabled");
    }
    lua_pop(L, 1);
  }
  lua_settop(L, 2);
  lua_setmetatable(L, 1);
  return 1;
}

static void reset_fuel(lua_State *L, uint32_t chunks) {
  g_fuel_steps = 0;
  g_fuel_limit = chunks;
  g_fuel_tripped = 0;
  g_fuel_msg = "E_FUEL: lua instruction budget exceeded";
  lua_sethook(L, m05_fuel_hook, LUA_MASKCOUNT, M05_FUEL_CHUNK);
}

static int run_pcall(lua_State *L, int nargs, int nres, uint32_t chunks) {
  reset_fuel(L, chunks);
  int st = lua_pcall(L, nargs, nres, 0);
  if (st != LUA_OK) {
    const char *msg = lua_tostring(L, -1);
    set_err(msg ? msg : "lua runtime error");
    lua_pop(L, 1);
    return g_fuel_tripped ? -2 : -1;
  }
  return 0;
}

/* ---- Color Parsing & Pixel Rasterizer ---- */
static int hex_nib(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static int parse_hex_color(const char *s, size_t len, uint8_t *r, uint8_t *g, uint8_t *b, uint8_t *a) {
  if (!s || len == 0) return 0;
  if (s[0] == '#') {
    size_t n = len - 1;
    if (n == 3 || n == 4) {
      int hr = hex_nib(s[1]), hg = hex_nib(s[2]), hb = hex_nib(s[3]);
      int ha = (n == 4) ? hex_nib(s[4]) : 15;
      if (hr < 0 || hg < 0 || hb < 0 || ha < 0) return 0;
      *r = (uint8_t)(hr * 17); *g = (uint8_t)(hg * 17);
      *b = (uint8_t)(hb * 17); *a = (uint8_t)(ha * 17);
      return 1;
    }
    if (n == 6 || n == 8) {
      int r1 = hex_nib(s[1]), r2 = hex_nib(s[2]);
      int g1 = hex_nib(s[3]), g2 = hex_nib(s[4]);
      int b1 = hex_nib(s[5]), b2 = hex_nib(s[6]);
      int a1 = (n == 8) ? hex_nib(s[7]) : 15;
      int a2 = (n == 8) ? hex_nib(s[8]) : 15;
      if (r1 < 0 || r2 < 0 || g1 < 0 || g2 < 0 || b1 < 0 || b2 < 0 || a1 < 0 || a2 < 0) return 0;
      *r = (uint8_t)((r1 << 4) | r2); *g = (uint8_t)((g1 << 4) | g2);
      *b = (uint8_t)((b1 << 4) | b2); *a = (uint8_t)((a1 << 4) | a2);
      return 1;
    }
    return 0;
  }
  *a = 255;
  if (strcmp(s, "black") == 0)    { *r = 0; *g = 0; *b = 0; return 1; }
  if (strcmp(s, "white") == 0)    { *r = 245; *g = 240; *b = 232; return 1; }
  if (strcmp(s, "amber") == 0)    { *r = 255; *g = 184; *b = 77; return 1; }
  if (strcmp(s, "mint") == 0)     { *r = 82; *g = 255; *b = 184; return 1; }
  if (strcmp(s, "red") == 0)      { *r = 255; *g = 59; *b = 78; return 1; }
  if (strcmp(s, "green") == 0)    { *r = 72; *g = 230; *b = 135; return 1; }
  if (strcmp(s, "blue") == 0)     { *r = 80; *g = 160; *b = 255; return 1; }
  if (strcmp(s, "cyan") == 0)     { *r = 80; *g = 235; *b = 255; return 1; }
  if (strcmp(s, "yellow") == 0)   { *r = 255; *g = 225; *b = 90; return 1; }
  if (strcmp(s, "magenta") == 0)  { *r = 245; *g = 90; *b = 220; return 1; }
  if (strcmp(s, "gray") == 0 || strcmp(s, "grey") == 0) { *r = 130; *g = 128; *b = 142; return 1; }
  if (strcmp(s, "obsidian") == 0) { *r = 11; *g = 10; *b = 15; return 1; }
  return 0;
}

static void parse_lua_color(lua_State *L, int idx, uint8_t *r, uint8_t *g, uint8_t *b, uint8_t *a) {
  *r = 255; *g = 255; *b = 255; *a = 255;
  if (idx > lua_gettop(L) || lua_isnoneornil(L, idx)) return;
  int t = lua_type(L, idx);
  if (t == LUA_TSTRING) {
    size_t len = 0;
    const char *s = lua_tolstring(L, idx, &len);
    parse_hex_color(s, len, r, g, b, a);
  } else if (t == LUA_TNUMBER) {
    uint32_t c = (uint32_t)lua_tointeger(L, idx);
    *r = (uint8_t)((c >> 24) & 0xFF);
    *g = (uint8_t)((c >> 16) & 0xFF);
    *b = (uint8_t)((c >> 8) & 0xFF);
    *a = (uint8_t)(c & 0xFF);
  } else if (t == LUA_TTABLE) {
    lua_rawgeti(L, idx, 1); *r = (uint8_t)clamp_li(lua_tointeger(L, -1), 0, 255); lua_pop(L, 1);
    lua_rawgeti(L, idx, 2); *g = (uint8_t)clamp_li(lua_tointeger(L, -1), 0, 255); lua_pop(L, 1);
    lua_rawgeti(L, idx, 3); *b = (uint8_t)clamp_li(lua_tointeger(L, -1), 0, 255); lua_pop(L, 1);
    lua_rawgeti(L, idx, 4); *a = lua_isnil(L, -1) ? 255 : (uint8_t)clamp_li(lua_tointeger(L, -1), 0, 255); lua_pop(L, 1);
  }
}

static inline void put_px(int64_t x, int64_t y, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  if (a == 0 || x < 0 || y < 0 || x >= (int64_t)g_fb_w || y >= (int64_t)g_fb_h) return;
  if (g_clip_on) {
    if (x < (int64_t)g_clip_x || y < (int64_t)g_clip_y ||
        x >= (int64_t)g_clip_x + (int64_t)g_clip_w ||
        y >= (int64_t)g_clip_y + (int64_t)g_clip_h) return;
  }
  uint8_t *p = g_fb + ((size_t)y * g_fb_w + (size_t)x) * 4;
  if (a == 255) {
    p[0] = r; p[1] = g; p[2] = b; p[3] = 255;
  } else {
    uint32_t ia = 255u - a;
    p[0] = (uint8_t)((r * a + p[0] * ia) / 255u);
    p[1] = (uint8_t)((g * a + p[1] * ia) / 255u);
    p[2] = (uint8_t)((b * a + p[2] * ia) / 255u);
    p[3] = 255;
  }
}

static void fill_rect(int64_t x, int64_t y, int64_t w, int64_t h, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  if (w <= 0 || h <= 0 || a == 0) return;
  int64_t min_x = 0, min_y = 0, max_x = (int64_t)g_fb_w, max_y = (int64_t)g_fb_h;
  if (g_clip_on) {
    min_x = (int64_t)g_clip_x;
    min_y = (int64_t)g_clip_y;
    max_x = (int64_t)g_clip_x + (int64_t)g_clip_w;
    max_y = (int64_t)g_clip_y + (int64_t)g_clip_h;
  }
  if (min_x >= max_x || min_y >= max_y) return;
  if (x >= max_x || y >= max_y) return;
  int64_t rx1 = x + w;
  int64_t ry1 = y + h;
  if (rx1 <= min_x || ry1 <= min_y) return;
  int x0 = (int)(x < min_x ? min_x : x);
  int y0 = (int)(y < min_y ? min_y : y);
  int x1 = (int)(rx1 > max_x ? max_x : rx1);
  int y1 = (int)(ry1 > max_y ? max_y : ry1);
  if (x0 >= x1 || y0 >= y1) return;
  if (a == 255) {
    uint32_t px = 0xFF000000u | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
    uint32_t *fb32 = (uint32_t *)g_fb;
    for (int yy = y0; yy < y1; yy++) {
      uint32_t *row = fb32 + (size_t)yy * g_fb_w;
      for (int xx = x0; xx < x1; xx++) row[xx] = px;
    }
  } else {
    uint32_t ia = 255u - a;
    for (int yy = y0; yy < y1; yy++) {
      uint8_t *row = g_fb + ((size_t)yy * g_fb_w + (size_t)x0) * 4;
      for (int xx = x0; xx < x1; xx++) {
        row[0] = (uint8_t)((r * a + row[0] * ia) / 255u);
        row[1] = (uint8_t)((g * a + row[1] * ia) / 255u);
        row[2] = (uint8_t)((b * a + row[2] * ia) / 255u);
        row[3] = 255;
        row += 4;
      }
    }
  }
}

static void stroke_rect(int64_t x, int64_t y, int64_t w, int64_t h, int lw, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  if (w <= 0 || h <= 0 || a == 0) return;
  lw = clampi(lw, 1, 64);
  fill_rect(x, y, w, lw, r, g, b, a);
  fill_rect(x, y + h - lw, w, lw, r, g, b, a);
  int64_t mh = h - 2LL * (int64_t)lw;
  if (mh > 0) {
    fill_rect(x, y + lw, lw, mh, r, g, b, a);
    fill_rect(x + w - lw, y + lw, lw, mh, r, g, b, a);
  }
}

static void fill_circle(int64_t cx, int64_t cy, int64_t rad, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  if (a == 0) return;
  if (rad <= 0) { put_px(cx, cy, r, g, b, a); return; }
  if (rad > M05_MAX_CIRCLE_RAD) rad = M05_MAX_CIRCLE_RAD;
  int64_t min_x = 0, min_y = 0, max_x = (int64_t)g_fb_w, max_y = (int64_t)g_fb_h;
  if (g_clip_on) {
    min_x = (int64_t)g_clip_x; min_y = (int64_t)g_clip_y;
    max_x = (int64_t)g_clip_x + (int64_t)g_clip_w;
    max_y = (int64_t)g_clip_y + (int64_t)g_clip_h;
  }
  if (min_x >= max_x || min_y >= max_y) return;
  if (cx + rad < min_x || cx - rad >= max_x || cy + rad < min_y || cy - rad >= max_y) return;
  int64_t dy0 = -rad;
  int64_t dy1 = rad;
  if (cy + dy0 < min_y) dy0 = min_y - cy;
  if (cy + dy1 >= max_y) dy1 = max_y - 1 - cy;
  int64_t r2 = rad * rad;
  for (int64_t dy = dy0; dy <= dy1; dy++) {
    int64_t rem = r2 - dy * dy;
    if (rem < 0) continue;
    int64_t dx = (int64_t)sqrt((double)rem);
    int64_t x0 = cx - dx;
    int64_t x1 = cx + dx;
    if (x0 < min_x) x0 = min_x;
    if (x1 >= max_x) x1 = max_x - 1;
    if (x0 <= x1) fill_rect(x0, cy + dy, x1 - x0 + 1, 1, r, g, b, a);
  }
}

static void stroke_circle(int64_t cx, int64_t cy, int64_t rad, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  if (a == 0) return;
  if (rad <= 0) { put_px(cx, cy, r, g, b, a); return; }
  if (rad > M05_MAX_CIRCLE_RAD) rad = M05_MAX_CIRCLE_RAD;
  int64_t min_x = 0, min_y = 0, max_x = (int64_t)g_fb_w, max_y = (int64_t)g_fb_h;
  if (g_clip_on) {
    min_x = (int64_t)g_clip_x; min_y = (int64_t)g_clip_y;
    max_x = (int64_t)g_clip_x + (int64_t)g_clip_w;
    max_y = (int64_t)g_clip_y + (int64_t)g_clip_h;
  }
  if (min_x >= max_x || min_y >= max_y) return;
  if (cx + rad < min_x || cx - rad >= max_x || cy + rad < min_y || cy - rad >= max_y) return;
  int64_t x = rad, y = 0, err = 1 - x;
  while (x >= y) {
    put_px(cx + x, cy + y, r, g, b, a); put_px(cx + y, cy + x, r, g, b, a);
    put_px(cx - y, cy + x, r, g, b, a); put_px(cx - x, cy + y, r, g, b, a);
    put_px(cx - x, cy - y, r, g, b, a); put_px(cx - y, cy - x, r, g, b, a);
    put_px(cx + y, cy - x, r, g, b, a); put_px(cx + x, cy - y, r, g, b, a);
    y++;
    if (err < 0) err += 2 * y + 1;
    else { x--; err += 2 * (y - x + 1); }
  }
}

static void draw_line(int64_t x0, int64_t y0, int64_t x1, int64_t y1, int lw, uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  if (a == 0) return;
  lw = clampi(lw, 1, 32);
  int64_t dx = x1 >= x0 ? (x1 - x0) : (x0 - x1);
  int64_t sx = x0 < x1 ? 1 : -1;
  int64_t dy = -(y1 >= y0 ? (y1 - y0) : (y0 - y1));
  int64_t sy = y0 < y1 ? 1 : -1;
  int64_t err = dx + dy;
  int steps = 0, max_steps = (int)(g_fb_w + g_fb_h) * 2 + 16;
  while (steps++ < max_steps) {
    if (lw == 1) put_px(x0, y0, r, g, b, a);
    else fill_circle(x0, y0, lw / 2, r, g, b, a);
    if (x0 == x1 && y0 == y1) break;
    int64_t e2 = 2 * err;
    if (e2 >= dy) { err += dy; x0 += sx; }
    if (e2 <= dx) { err += dx; y0 += sy; }
  }
}

static int64_t tri_interp(int64_t a, int64_t b, int64_t num, int64_t den) {
  int64_t diff = b - a;
  if (diff >= -1000000000LL && diff <= 1000000000LL && num >= -1000000000LL && num <= 1000000000LL) {
    return a + (diff * num) / den;
  }
  double v = (double)a + ((double)diff * (double)num) / (double)den;
  return double_to_coord(v);
}

static void fill_tri(int64_t x0, int64_t y0, int64_t x1, int64_t y1, int64_t x2, int64_t y2,
                     uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  if (a == 0) return;
  int64_t t;
  if (y0 > y1) { t = x0; x0 = x1; x1 = t; t = y0; y0 = y1; y1 = t; }
  if (y0 > y2) { t = x0; x0 = x2; x2 = t; t = y0; y0 = y2; y2 = t; }
  if (y1 > y2) { t = x1; x1 = x2; x2 = t; t = y1; y1 = y2; y2 = t; }
  if (y0 == y2) return;
  int64_t ymin = y0 < 0 ? 0 : y0;
  int64_t ymax = (y2 >= (int64_t)g_fb_h) ? ((int64_t)g_fb_h - 1) : y2;
  for (int64_t y = ymin; y <= ymax; y++) {
    int64_t xa = tri_interp(x0, x2, y - y0, y2 - y0);
    int64_t xb;
    if (y < y1) xb = (y0 == y1) ? x0 : tri_interp(x0, x1, y - y0, y1 - y0);
    else        xb = (y1 == y2) ? x1 : tri_interp(x1, x2, y - y1, y2 - y1);
    if (xa > xb) { t = xa; xa = xb; xb = t; }
    fill_rect(xa, y, xb - xa + 1, 1, r, g, b, a);
  }
}

static void draw_text(const char *s, size_t slen, int64_t x, int64_t y, int scale, int align,
                      uint8_t r, uint8_t g, uint8_t b, uint8_t a) {
  static const uint8_t kDot[8] = {0, 0, 0, 0x18, 0x18, 0, 0, 0};
  if (a == 0) return;
  if (slen > M05_TEXT_MAX_LEN) slen = M05_TEXT_MAX_LEN;
  scale = clampi(scale, 1, 12);
  int64_t min_x = 0, min_y = 0, max_x = (int64_t)g_fb_w, max_y = (int64_t)g_fb_h;
  if (g_clip_on) {
    min_x = (int64_t)g_clip_x; min_y = (int64_t)g_clip_y;
    max_x = (int64_t)g_clip_x + (int64_t)g_clip_w;
    max_y = (int64_t)g_clip_y + (int64_t)g_clip_h;
  }
  if (min_x >= max_x || min_y >= max_y) return;
  int64_t cw = 8LL * (int64_t)scale;
  int64_t lh = 9LL * (int64_t)scale;
  size_t pos = 0;
  int64_t cy = y;
  while (pos <= slen) {
    if (cy >= max_y) break;
    size_t nl = pos;
    while (nl < slen && s[nl] != '\n') nl++;
    size_t llen = nl - pos;
    if (cy + cw > min_y) {
      int64_t cx = x;
      int64_t lw = (int64_t)llen * cw;
      if (align == 1) cx -= lw / 2;
      else if (align == 2) cx -= lw;
      for (size_t i = 0; i < llen; i++) {
        if (cx >= max_x) break;
        uint8_t ch = (uint8_t)s[pos + i];
        const uint8_t *glyph;
        if (ch == 0xC2 && i + 1 < llen && (uint8_t)s[pos + i + 1] == 0xB7) {
          glyph = kDot; i++;
        } else if (ch == 0xE2 && i + 2 < llen) {
          uint8_t b1 = (uint8_t)s[pos + i + 1], b2 = (uint8_t)s[pos + i + 2];
          if (b1 == 0x80 && (b2 == 0x93 || b2 == 0x94)) glyph = kFont8x8['-' - 32];
          else if (b1 == 0x86 && b2 == 0x92) glyph = kFont8x8['>' - 32];
          else glyph = kFont8x8['?' - 32];
          i += 2;
        } else if ((ch & 0xE0) == 0xC0 && i + 1 < llen) {
          glyph = kFont8x8['?' - 32]; i++;
        } else if ((ch & 0xF8) == 0xF0 && i + 3 < llen) {
          glyph = kFont8x8['?' - 32]; i += 3;
        } else {
          if (ch < 32 || ch > 126) ch = '?';
          glyph = kFont8x8[ch - 32];
        }
        if (cx + cw > min_x) {
          for (int row = 0; row < 8; row++) {
            uint8_t bits = glyph[row];
            if (!bits) continue;
            for (int col = 0; col < 8; col++) {
              if ((bits >> col) & 1u) {
                if (scale == 1) put_px(cx + col, cy + row, r, g, b, a);
                else fill_rect(cx + (int64_t)col * scale, cy + (int64_t)row * scale, scale, scale, r, g, b, a);
              }
            }
          }
        }
        cx += cw;
      }
    }
    cy += lh;
    if (nl >= slen) break;
    pos = nl + 1;
  }
}

/* ---- Inline Userdata Sprites (GC-tracked inside Lua's 10 MiB cap) ---- */
typedef struct {
  uint32_t w;
  uint32_t h;
  uint8_t  rgba[];
} M05Sprite;

static M05Sprite *new_sprite(lua_State *L, uint32_t w, uint32_t h) {
  size_t bytes = sizeof(M05Sprite) + (size_t)w * (size_t)h * 4;
  M05Sprite *sp = (M05Sprite *)lua_newuserdatauv(L, bytes, 0);
  sp->w = w;
  sp->h = h;
  memset(sp->rgba, 0, (size_t)w * (size_t)h * 4);
  luaL_setmetatable(L, M05_SPRITE_MT);
  return sp;
}

static M05Sprite *check_sprite(lua_State *L, int idx) {
  return (M05Sprite *)luaL_checkudata(L, idx, M05_SPRITE_MT);
}

static int l_sp_clear(lua_State *L) {
  M05Sprite *sp = check_sprite(L, 1);
  uint8_t r = 0, g = 0, b = 0, a = 0;
  if (lua_gettop(L) >= 2 && !lua_isnil(L, 2)) parse_lua_color(L, 2, &r, &g, &b, &a);
  size_t n = (size_t)sp->w * sp->h;
  if ((r | g | b | a) == 0) {
    memset(sp->rgba, 0, n * 4);
  } else {
    uint32_t px = ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
    uint32_t *dst = (uint32_t *)sp->rgba;
    for (size_t i = 0; i < n; i++) dst[i] = px;
  }
  return 0;
}

static int l_sp_set(lua_State *L) {
  M05Sprite *sp = check_sprite(L, 1);
  int64_t x = double_to_coord(luaL_checknumber(L, 2));
  int64_t y = double_to_coord(luaL_checknumber(L, 3));
  if (x < 0 || y < 0 || x >= (int64_t)sp->w || y >= (int64_t)sp->h) return 0;
  uint8_t r, g, b, a;
  parse_lua_color(L, 4, &r, &g, &b, &a);
  uint8_t *p = sp->rgba + ((size_t)y * sp->w + (size_t)x) * 4;
  p[0] = r; p[1] = g; p[2] = b; p[3] = a;
  return 0;
}

static int l_sp_get(lua_State *L) {
  M05Sprite *sp = check_sprite(L, 1);
  int64_t x = double_to_coord(luaL_checknumber(L, 2));
  int64_t y = double_to_coord(luaL_checknumber(L, 3));
  if (x < 0 || y < 0 || x >= (int64_t)sp->w || y >= (int64_t)sp->h) {
    lua_pushinteger(L, 0); lua_pushinteger(L, 0); lua_pushinteger(L, 0); lua_pushinteger(L, 0);
    return 4;
  }
  const uint8_t *p = sp->rgba + ((size_t)y * sp->w + (size_t)x) * 4;
  lua_pushinteger(L, p[0]); lua_pushinteger(L, p[1]); lua_pushinteger(L, p[2]); lua_pushinteger(L, p[3]);
  return 4;
}

static int l_sp_rect(lua_State *L) {
  M05Sprite *sp = check_sprite(L, 1);
  int64_t x = double_to_coord(luaL_checknumber(L, 2));
  int64_t y = double_to_coord(luaL_checknumber(L, 3));
  int64_t w = double_to_coord(luaL_checknumber(L, 4));
  int64_t h = double_to_coord(luaL_checknumber(L, 5));
  uint8_t r, g, b, a;
  parse_lua_color(L, 6, &r, &g, &b, &a);
  if (w <= 0 || h <= 0) return 0;
  if (x >= (int64_t)sp->w || y >= (int64_t)sp->h) return 0;
  int64_t rx1 = x + w;
  int64_t ry1 = y + h;
  if (rx1 <= 0 || ry1 <= 0) return 0;
  int x0 = (int)(x < 0 ? 0 : x);
  int y0 = (int)(y < 0 ? 0 : y);
  int x1 = (int)(rx1 > (int64_t)sp->w ? (int64_t)sp->w : rx1);
  int y1 = (int)(ry1 > (int64_t)sp->h ? (int64_t)sp->h : ry1);
  for (int yy = y0; yy < y1; yy++) {
    for (int xx = x0; xx < x1; xx++) {
      uint8_t *p = sp->rgba + ((size_t)yy * sp->w + (size_t)xx) * 4;
      p[0] = r; p[1] = g; p[2] = b; p[3] = a;
    }
  }
  return 0;
}

static int l_sp_w(lua_State *L) { lua_pushinteger(L, check_sprite(L, 1)->w); return 1; }
static int l_sp_h(lua_State *L) { lua_pushinteger(L, check_sprite(L, 1)->h); return 1; }

/* ---- vram.* Lua Bindings ---- */
static int l_vram_size(lua_State *L) {
  if (lua_gettop(L) >= 2 && lua_isnumber(L, 1) && lua_isnumber(L, 2)) {
    uint32_t nw = (uint32_t)clamp_li(lua_tointeger(L, 1), 64, M05_MAX_W);
    uint32_t nh = (uint32_t)clamp_li(lua_tointeger(L, 2), 64, M05_MAX_H);
    if (nw != g_fb_w || nh != g_fb_h) {
      g_fb_w = nw; g_fb_h = nh;
      g_clip_on = 0;
      uint32_t bg = 0xFF0F0A0Bu;
      uint32_t *fb32 = (uint32_t *)g_fb;
      size_t n = (size_t)nw * nh;
      for (size_t i = 0; i < n; i++) fb32[i] = bg;
    }
  }
  lua_pushinteger(L, g_fb_w);
  lua_pushinteger(L, g_fb_h);
  return 2;
}

static int l_vram_clear(lua_State *L) {
  uint8_t r = 11, g = 10, b = 15, a = 255;
  if (lua_gettop(L) >= 1 && !lua_isnil(L, 1)) parse_lua_color(L, 1, &r, &g, &b, &a);
  fill_rect(0, 0, (int64_t)g_fb_w, (int64_t)g_fb_h, r, g, b, a);
  return 0;
}

static int l_vram_pixel(lua_State *L) {
  int64_t x = double_to_coord(luaL_checknumber(L, 1));
  int64_t y = double_to_coord(luaL_checknumber(L, 2));
  uint8_t r, g, b, a;
  parse_lua_color(L, 3, &r, &g, &b, &a);
  put_px(x, y, r, g, b, a);
  return 0;
}

static int l_vram_get(lua_State *L) {
  int64_t x = double_to_coord(luaL_checknumber(L, 1));
  int64_t y = double_to_coord(luaL_checknumber(L, 2));
  if (x < 0 || y < 0 || x >= (int64_t)g_fb_w || y >= (int64_t)g_fb_h) {
    lua_pushinteger(L, 0); lua_pushinteger(L, 0); lua_pushinteger(L, 0); lua_pushinteger(L, 0);
    return 4;
  }
  const uint8_t *p = g_fb + ((size_t)y * g_fb_w + (size_t)x) * 4;
  lua_pushinteger(L, p[0]); lua_pushinteger(L, p[1]); lua_pushinteger(L, p[2]); lua_pushinteger(L, p[3]);
  return 4;
}

static int l_vram_rect(lua_State *L) {
  int64_t x = double_to_coord(luaL_checknumber(L, 1)), y = double_to_coord(luaL_checknumber(L, 2));
  int64_t w = double_to_coord(luaL_checknumber(L, 3)), h = double_to_coord(luaL_checknumber(L, 4));
  uint8_t r, g, b, a; parse_lua_color(L, 5, &r, &g, &b, &a);
  fill_rect(x, y, w, h, r, g, b, a);
  return 0;
}

static int l_vram_rect_line(lua_State *L) {
  int64_t x = double_to_coord(luaL_checknumber(L, 1)), y = double_to_coord(luaL_checknumber(L, 2));
  int64_t w = double_to_coord(luaL_checknumber(L, 3)), h = double_to_coord(luaL_checknumber(L, 4));
  uint8_t r, g, b, a; parse_lua_color(L, 5, &r, &g, &b, &a);
  int lw = clamp_li(luaL_optinteger(L, 6, 1), 1, 64);
  stroke_rect(x, y, w, h, lw, r, g, b, a);
  return 0;
}

static int l_vram_circle(lua_State *L) {
  int64_t cx = double_to_coord(luaL_checknumber(L, 1)), cy = double_to_coord(luaL_checknumber(L, 2));
  int64_t rad = double_to_coord(luaL_checknumber(L, 3));
  uint8_t r, g, b, a; parse_lua_color(L, 4, &r, &g, &b, &a);
  fill_circle(cx, cy, rad, r, g, b, a);
  return 0;
}

static int l_vram_circle_line(lua_State *L) {
  int64_t cx = double_to_coord(luaL_checknumber(L, 1)), cy = double_to_coord(luaL_checknumber(L, 2));
  int64_t rad = double_to_coord(luaL_checknumber(L, 3));
  uint8_t r, g, b, a; parse_lua_color(L, 4, &r, &g, &b, &a);
  stroke_circle(cx, cy, rad, r, g, b, a);
  return 0;
}

static int l_vram_line(lua_State *L) {
  int64_t x0 = double_to_coord(luaL_checknumber(L, 1)), y0 = double_to_coord(luaL_checknumber(L, 2));
  int64_t x1 = double_to_coord(luaL_checknumber(L, 3)), y1 = double_to_coord(luaL_checknumber(L, 4));
  uint8_t r, g, b, a; parse_lua_color(L, 5, &r, &g, &b, &a);
  int lw = clamp_li(luaL_optinteger(L, 6, 1), 1, 32);
  draw_line(x0, y0, x1, y1, lw, r, g, b, a);
  return 0;
}

static int l_vram_tri(lua_State *L) {
  int64_t x0 = double_to_coord(luaL_checknumber(L, 1)), y0 = double_to_coord(luaL_checknumber(L, 2));
  int64_t x1 = double_to_coord(luaL_checknumber(L, 3)), y1 = double_to_coord(luaL_checknumber(L, 4));
  int64_t x2 = double_to_coord(luaL_checknumber(L, 5)), y2 = double_to_coord(luaL_checknumber(L, 6));
  uint8_t r, g, b, a; parse_lua_color(L, 7, &r, &g, &b, &a);
  fill_tri(x0, y0, x1, y1, x2, y2, r, g, b, a);
  return 0;
}

static int l_vram_poly(lua_State *L) {
  luaL_checktype(L, 1, LUA_TTABLE);
  uint8_t r, g, b, a; parse_lua_color(L, 2, &r, &g, &b, &a);
  lua_Integer n = (lua_Integer)lua_rawlen(L, 1);
  int64_t px[64], py[64];
  int cnt = 0;
  if (n >= 1) {
    lua_rawgeti(L, 1, 1);
    int nested = lua_istable(L, -1);
    lua_pop(L, 1);
    if (nested) {
      for (lua_Integer i = 1; i <= n && cnt < 64; i++) {
        lua_rawgeti(L, 1, i);
        if (lua_istable(L, -1)) {
          lua_rawgeti(L, -1, 1); px[cnt] = double_to_coord(lua_tonumber(L, -1)); lua_pop(L, 1);
          lua_rawgeti(L, -1, 2); py[cnt] = double_to_coord(lua_tonumber(L, -1)); lua_pop(L, 1);
          cnt++;
        }
        lua_pop(L, 1);
      }
    } else {
      for (lua_Integer i = 1; i + 1 <= n && cnt < 64; i += 2) {
        lua_rawgeti(L, 1, i);     px[cnt] = double_to_coord(lua_tonumber(L, -1)); lua_pop(L, 1);
        lua_rawgeti(L, 1, i + 1); py[cnt] = double_to_coord(lua_tonumber(L, -1)); lua_pop(L, 1);
        cnt++;
      }
    }
  }
  for (int i = 1; i + 1 < cnt; i++) fill_tri(px[0], py[0], px[i], py[i], px[i + 1], py[i + 1], r, g, b, a);
  return 0;
}

static int l_vram_text(lua_State *L) {
  size_t len = 0;
  const char *s = luaL_checklstring(L, 1, &len);
  int64_t x = double_to_coord(luaL_checknumber(L, 2)), y = double_to_coord(luaL_checknumber(L, 3));
  uint8_t r, g, b, a; parse_lua_color(L, 4, &r, &g, &b, &a);
  int scale = clamp_li(luaL_optinteger(L, 5, 1), 1, 12);
  int align = 0;
  if (lua_type(L, 6) == LUA_TSTRING) {
    const char *al = lua_tostring(L, 6);
    if (strcmp(al, "center") == 0) align = 1;
    else if (strcmp(al, "right") == 0) align = 2;
  }
  draw_text(s, len, x, y, scale, align, r, g, b, a);
  return 0;
}

static int l_vram_measure(lua_State *L) {
  size_t len = 0;
  const char *s = luaL_checklstring(L, 1, &len);
  if (len > M05_TEXT_MAX_LEN) len = M05_TEXT_MAX_LEN;
  int scale = clamp_li(luaL_optinteger(L, 2, 1), 1, 12);
  size_t max_c = 0, lines = 1, cur = 0;
  for (size_t i = 0; i < len; i++) {
    if (s[i] == '\n') { if (cur > max_c) max_c = cur; cur = 0; lines++; }
    else cur++;
  }
  if (cur > max_c) max_c = cur;
  lua_pushinteger(L, (lua_Integer)(max_c * 8 * (size_t)scale));
  lua_pushinteger(L, (lua_Integer)(lines * 9 * (size_t)scale));
  return 2;
}

static int l_vram_clip(lua_State *L) {
  int64_t x = double_to_coord(luaL_checknumber(L, 1));
  int64_t y = double_to_coord(luaL_checknumber(L, 2));
  int64_t w = double_to_coord(luaL_checknumber(L, 3));
  int64_t h = double_to_coord(luaL_checknumber(L, 4));
  int64_t x0 = clamp64(x, 0, (int64_t)g_fb_w);
  int64_t y0 = clamp64(y, 0, (int64_t)g_fb_h);
  int64_t x1 = (w <= 0) ? x0 : clamp64(x + w, x0, (int64_t)g_fb_w);
  int64_t y1 = (h <= 0) ? y0 : clamp64(y + h, y0, (int64_t)g_fb_h);
  g_clip_x = (int)x0;
  g_clip_y = (int)y0;
  g_clip_w = (int)(x1 - x0);
  g_clip_h = (int)(y1 - y0);
  g_clip_on = 1;
  return 0;
}

static int l_vram_unclip(lua_State *L) {
  (void)L;
  g_clip_on = 0;
  return 0;
}

static int l_vram_rgb(lua_State *L) {
  uint32_t r = (uint32_t)clamp_num_i(luaL_checknumber(L, 1), 0, 255);
  uint32_t g = (uint32_t)clamp_num_i(luaL_checknumber(L, 2), 0, 255);
  uint32_t b = (uint32_t)clamp_num_i(luaL_checknumber(L, 3), 0, 255);
  uint32_t a = (uint32_t)clamp_num_i(luaL_optnumber(L, 4, 255.0), 0, 255);
  lua_pushinteger(L, (lua_Integer)((r << 24) | (g << 16) | (b << 8) | a));
  return 1;
}

static int l_vram_hsv(lua_State *L) {
  double h_in = luaL_checknumber(L, 1);
  double h = isfinite(h_in) ? fmod(h_in, 360.0) : 0.0;
  if (h < 0.0) h += 360.0;
  double s = clampd(luaL_checknumber(L, 2), 0.0, 1.0);
  double v = clampd(luaL_checknumber(L, 3), 0.0, 1.0);
  uint32_t a = (uint32_t)clamp_num_i(luaL_optnumber(L, 4, 255.0), 0, 255);
  double c = v * s, x = c * (1.0 - fabs(fmod(h / 60.0, 2.0) - 1.0)), m = v - c;
  double rr = 0, gg = 0, bb = 0;
  if (h < 60)       { rr = c; gg = x; }
  else if (h < 120) { rr = x; gg = c; }
  else if (h < 180) { gg = c; bb = x; }
  else if (h < 240) { gg = x; bb = c; }
  else if (h < 300) { rr = x; bb = c; }
  else              { rr = c; bb = x; }
  uint32_t r = (uint32_t)clamp_num_i((rr + m) * 255.0, 0, 255);
  uint32_t g = (uint32_t)clamp_num_i((gg + m) * 255.0, 0, 255);
  uint32_t b = (uint32_t)clamp_num_i((bb + m) * 255.0, 0, 255);
  lua_pushinteger(L, (lua_Integer)((r << 24) | (g << 16) | (b << 8) | a));
  return 1;
}

static int l_vram_image(lua_State *L) {
  uint32_t w = (uint32_t)clamp_li(luaL_checkinteger(L, 1), 1, 512);
  uint32_t h = (uint32_t)clamp_li(luaL_checkinteger(L, 2), 1, 512);
  new_sprite(L, w, h);
  return 1;
}

static int l_vram_grab(lua_State *L) {
  int64_t x = double_to_coord(luaL_checknumber(L, 1));
  int64_t y = double_to_coord(luaL_checknumber(L, 2));
  uint32_t w = (uint32_t)clamp_li(luaL_checkinteger(L, 3), 1, M05_MAX_W);
  uint32_t h = (uint32_t)clamp_li(luaL_checkinteger(L, 4), 1, M05_MAX_H);
  M05Sprite *sp = new_sprite(L, w, h);
  for (uint32_t sy = 0; sy < h; sy++) {
    int64_t vy = y + (int64_t)sy;
    if (vy < 0 || vy >= (int64_t)g_fb_h) continue;
    for (uint32_t sx = 0; sx < w; sx++) {
      int64_t vx = x + (int64_t)sx;
      if (vx < 0 || vx >= (int64_t)g_fb_w) continue;
      memcpy(sp->rgba + ((size_t)sy * w + sx) * 4, g_fb + ((size_t)vy * g_fb_w + (size_t)vx) * 4, 4);
    }
  }
  return 1;
}

static int l_vram_blit(lua_State *L) {
  M05Sprite *sp = check_sprite(L, 1);
  if (sp->w == 0 || sp->h == 0) return 0;
  int64_t x = double_to_coord(luaL_checknumber(L, 2));
  int64_t y = double_to_coord(luaL_checknumber(L, 3));
  int scale = clamp_li(luaL_optinteger(L, 4, 1), 1, 16);
  int64_t min_x = 0, min_y = 0, max_x = (int64_t)g_fb_w, max_y = (int64_t)g_fb_h;
  if (g_clip_on) {
    min_x = (int64_t)g_clip_x;
    min_y = (int64_t)g_clip_y;
    max_x = (int64_t)g_clip_x + (int64_t)g_clip_w;
    max_y = (int64_t)g_clip_y + (int64_t)g_clip_h;
  }
  if (min_x >= max_x || min_y >= max_y) return 0;
  int64_t sw = (int64_t)sp->w;
  int64_t sh = (int64_t)sp->h;
  if (scale == 1) {
    if (x >= max_x || y >= max_y || x + sw <= min_x || y + sh <= min_y) return 0;
    int64_t sx0 = (x < min_x) ? (min_x - x) : 0;
    int64_t sy0 = (y < min_y) ? (min_y - y) : 0;
    int64_t sx1 = (x + sw > max_x) ? (max_x - x) : sw;
    int64_t sy1 = (y + sh > max_y) ? (max_y - y) : sh;
    sx0 = clamp64(sx0, 0, sw);
    sx1 = clamp64(sx1, 0, sw);
    sy0 = clamp64(sy0, 0, sh);
    sy1 = clamp64(sy1, 0, sh);
    if (sx0 >= sx1 || sy0 >= sy1) return 0;
    for (int64_t sy = sy0; sy < sy1; sy++) {
      int64_t dy = y + sy;
      int64_t dx0 = x + sx0;
      if (dy < 0 || dy >= (int64_t)g_fb_h || dx0 < 0 || dx0 + (sx1 - sx0) > (int64_t)g_fb_w) continue;
      const uint8_t *src = sp->rgba + ((size_t)sy * sp->w + (size_t)sx0) * 4;
      uint8_t *dst = g_fb + ((size_t)dy * g_fb_w + (size_t)dx0) * 4;
      for (int64_t sx = sx0; sx < sx1; sx++, src += 4, dst += 4) {
        uint8_t a = src[3];
        if (a == 0) continue;
        if (a == 255) {
          dst[0] = src[0]; dst[1] = src[1]; dst[2] = src[2]; dst[3] = 255;
        } else {
          uint32_t ia = 255u - a;
          dst[0] = (uint8_t)((src[0] * a + dst[0] * ia) / 255u);
          dst[1] = (uint8_t)((src[1] * a + dst[1] * ia) / 255u);
          dst[2] = (uint8_t)((src[2] * a + dst[2] * ia) / 255u);
          dst[3] = 255;
        }
      }
    }
    return 0;
  }
  int64_t scaled_w = sw * (int64_t)scale;
  int64_t scaled_h = sh * (int64_t)scale;
  if (x >= max_x || y >= max_y || x + scaled_w <= min_x || y + scaled_h <= min_y) return 0;
  int64_t sx0 = (x < min_x) ? ((min_x - x) / scale) : 0;
  int64_t sy0 = (y < min_y) ? ((min_y - y) / scale) : 0;
  int64_t sx1 = (x + scaled_w > max_x) ? (((max_x - x) + scale - 1) / scale) : sw;
  int64_t sy1 = (y + scaled_h > max_y) ? (((max_y - y) + scale - 1) / scale) : sh;
  sx0 = clamp64(sx0, 0, sw);
  sx1 = clamp64(sx1, 0, sw);
  sy0 = clamp64(sy0, 0, sh);
  sy1 = clamp64(sy1, 0, sh);
  for (int64_t sy = sy0; sy < sy1; sy++) {
    for (int64_t sx = sx0; sx < sx1; sx++) {
      const uint8_t *p = sp->rgba + ((size_t)sy * sp->w + (size_t)sx) * 4;
      if (p[3] == 0) continue;
      fill_rect(x + sx * (int64_t)scale, y + sy * (int64_t)scale, scale, scale, p[0], p[1], p[2], p[3]);
    }
  }
  return 0;
}

static int l_vram_blit_ex(lua_State *L) {
  M05Sprite *sp = check_sprite(L, 1);
  if (sp->w == 0 || sp->h == 0) return 0;
  double cx_d = luaL_checknumber(L, 2);
  double cy_d = luaL_checknumber(L, 3);
  double rot_d = luaL_optnumber(L, 6, 0.0);
  if (!isfinite(cx_d) || !isfinite(cy_d) || !isfinite(rot_d)) return 0;
  float cx = (float)cx_d;
  float cy = (float)cy_d;
  float sx = (float)clampd(luaL_optnumber(L, 4, 1.0), 0.05, 32.0);
  float sy = (float)clampd(luaL_optnumber(L, 5, (double)sx), 0.05, 32.0);
  float rot = (float)rot_d;
  int flip_x = lua_toboolean(L, 7) != 0;
  int flip_y = lua_toboolean(L, 8) != 0;
  float alpha = (float)clampd(luaL_optnumber(L, 9, 1.0), 0.0, 1.0);
  if (alpha <= 0.0f) return 0;

  float hw = (float)sp->w * 0.5f * sx, hh = (float)sp->h * 0.5f * sy;
  float cs = cosf(rot), sn = sinf(rot);
  float rx = hw * fabsf(cs) + hh * fabsf(sn);
  float ry = hw * fabsf(sn) + hh * fabsf(cs);

  int64_t clip_x0 = g_clip_on ? (int64_t)g_clip_x : 0;
  int64_t clip_y0 = g_clip_on ? (int64_t)g_clip_y : 0;
  int64_t clip_x1 = g_clip_on ? ((int64_t)g_clip_x + (int64_t)g_clip_w) : (int64_t)g_fb_w;
  int64_t clip_y1 = g_clip_on ? ((int64_t)g_clip_y + (int64_t)g_clip_h) : (int64_t)g_fb_h;
  if (clip_x0 >= clip_x1 || clip_y0 >= clip_y1) return 0;

  double fmin_x = floor(cx_d - (double)rx);
  double fmax_x = ceil(cx_d + (double)rx);
  double fmin_y = floor(cy_d - (double)ry);
  double fmax_y = ceil(cy_d + (double)ry);
  if (fmax_x < (double)clip_x0 || fmin_x >= (double)clip_x1 ||
      fmax_y < (double)clip_y0 || fmin_y >= (double)clip_y1) return 0;

  int min_x = (fmin_x < (double)clip_x0) ? (int)clip_x0 : (int)fmin_x;
  int max_x = (fmax_x >= (double)clip_x1) ? (int)(clip_x1 - 1) : (int)fmax_x;
  int min_y = (fmin_y < (double)clip_y0) ? (int)clip_y0 : (int)fmin_y;
  int max_y = (fmax_y >= (double)clip_y1) ? (int)(clip_y1 - 1) : (int)fmax_y;
  if (min_x > max_x || min_y > max_y) return 0;

  float inv_sx = 1.0f / sx, inv_sy = 1.0f / sy;
  float swh = (float)sp->w * 0.5f, shh = (float)sp->h * 0.5f;
  for (int y = min_y; y <= max_y; y++) {
    float dy = (float)y + 0.5f - cy;
    for (int x = min_x; x <= max_x; x++) {
      float dx = (float)x + 0.5f - cx;
      int tx = (int)floorf((dx * cs + dy * sn) * inv_sx + swh);
      int ty = (int)floorf((-dx * sn + dy * cs) * inv_sy + shh);
      if (tx < 0 || ty < 0 || tx >= (int)sp->w || ty >= (int)sp->h) continue;
      if (flip_x) tx = (int)sp->w - 1 - tx;
      if (flip_y) ty = (int)sp->h - 1 - ty;
      const uint8_t *tp = sp->rgba + ((size_t)ty * sp->w + (size_t)tx) * 4;
      uint8_t pa = (uint8_t)(tp[3] * alpha + 0.5f);
      if (pa == 0) continue;
      put_px(x, y, tp[0], tp[1], tp[2], pa);
    }
  }
  return 0;
}

/* ---- sfx.tone Binding ---- */
static int l_sfx_tone(lua_State *L) {
  if (g_sfx_cnt >= M05_MAX_SFX) return 0;
  double freq = clampd(luaL_checknumber(L, 1), 30.0, 8000.0);
  int dur = clamp_li(luaL_optinteger(L, 2, 100), 10, 1000);
  int wave = 1; /* default sine */
  if (lua_type(L, 3) == LUA_TSTRING) {
    const char *w = lua_tostring(L, 3);
    if (strcmp(w, "square") == 0) wave = 0;
    else if (strcmp(w, "sine") == 0) wave = 1;
    else if (strcmp(w, "tri") == 0 || strcmp(w, "triangle") == 0) wave = 2;
    else if (strcmp(w, "saw") == 0 || strcmp(w, "sawtooth") == 0) wave = 3;
    else if (strcmp(w, "noise") == 0) wave = 4;
  }
  double vol = clampd(luaL_optnumber(L, 4, 0.15), 0.0, 0.8);
  double slide = clampd(luaL_optnumber(L, 5, 0.0), -4000.0, 4000.0);
  int eff_freq = clampi((int)(freq + slide * 0.25 + 0.5), 30, 8000);
  int vol100 = clampi((int)(vol * 280.0 + 0.5), 1, 100);
  M05Tone *t = &g_sfx_q[g_sfx_cnt++];
  t->freq = eff_freq;
  t->dur_ms = dur;
  t->wave = wave;
  t->vol = vol100;
  return 0;
}

/* ---- input.* Key Mapping & Bindings ---- */
static int key_name_to_code(const char *name) {
  if (!name || !name[0]) return 0;
  if (name[1] == '\0') {
    unsigned char c = (unsigned char)name[0];
    if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + 32);
    return (c >= 32 && c < 127) ? (int)c : 0;
  }
  if (strcmp(name, "up") == 0)        return 1;
  if (strcmp(name, "down") == 0)      return 2;
  if (strcmp(name, "left") == 0)      return 3;
  if (strcmp(name, "right") == 0)     return 4;
  if (strcmp(name, "space") == 0)     return 5;
  if (strcmp(name, "enter") == 0)     return 6;
  if (strcmp(name, "escape") == 0)    return 7;
  if (strcmp(name, "backspace") == 0) return 8;
  if (strcmp(name, "tab") == 0)       return 9;
  if (strcmp(name, "shift") == 0)     return 10;
  if (strcmp(name, "ctrl") == 0)      return 11;
  if (strcmp(name, "alt") == 0)       return 12;
  return 0;
}

static const char *key_code_to_name(int code, char tmp[2]) {
  switch (code) {
    case 1:  return "up";
    case 2:  return "down";
    case 3:  return "left";
    case 4:  return "right";
    case 5:  return "space";
    case 6:  return "enter";
    case 7:  return "escape";
    case 8:  return "backspace";
    case 9:  return "tab";
    case 10: return "shift";
    case 11: return "ctrl";
    case 12: return "alt";
    default:
      if (code >= 33 && code < 127) {
        tmp[0] = (char)((code >= 'A' && code <= 'Z') ? (code + 32) : code);
        tmp[1] = '\0';
        return tmp;
      }
      return NULL;
  }
}

static int l_input_key_down(lua_State *L) {
  int c = key_name_to_code(luaL_checkstring(L, 1));
  lua_pushboolean(L, (c > 0 && c < 128 && g_key_down[c]) ? 1 : 0);
  return 1;
}
static int l_input_key_pressed(lua_State *L) {
  int c = key_name_to_code(luaL_checkstring(L, 1));
  lua_pushboolean(L, (c > 0 && c < 128 && g_key_pressed[c]) ? 1 : 0);
  return 1;
}
static int l_input_key_released(lua_State *L) {
  int c = key_name_to_code(luaL_checkstring(L, 1));
  lua_pushboolean(L, (c > 0 && c < 128 && g_key_released[c]) ? 1 : 0);
  return 1;
}
static int l_input_text(lua_State *L) {
  lua_pushlstring(L, g_text_in, (size_t)g_text_in_len);
  return 1;
}
static int l_input_mouse(lua_State *L) {
  lua_createtable(L, 0, 9);
  lua_pushinteger(L, g_mouse_x); lua_setfield(L, -2, "x");
  lua_pushinteger(L, g_mouse_y); lua_setfield(L, -2, "y");
  lua_pushinteger(L, g_mouse_dx); lua_setfield(L, -2, "dx");
  lua_pushinteger(L, g_mouse_dy); lua_setfield(L, -2, "dy");
  lua_pushboolean(L, g_mouse_left); lua_setfield(L, -2, "left");
  lua_pushboolean(L, g_mouse_right); lua_setfield(L, -2, "right");
  lua_pushboolean(L, g_mouse_pressed); lua_setfield(L, -2, "pressed");
  lua_pushboolean(L, g_mouse_released); lua_setfield(L, -2, "released");
  lua_pushboolean(L, g_mouse_rpressed); lua_setfield(L, -2, "right_pressed");
  return 1;
}

/* ---- Sandboxed In-Memory Virtual SRAM (`fs.*`) ---- */
static int sanitize_sram_name(const char *raw, char out[M05_SRAM_NAME_CAP]) {
  if (!raw || !raw[0]) return 0;
  size_t len = strlen(raw);
  if (len >= M05_SRAM_NAME_CAP) return 0;
  if (raw[0] == '/' || raw[0] == '\\' || strstr(raw, "..")) return 0;
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)raw[i];
    if (c < 32 || c == '\\' || c == ':') return 0;
  }
  memcpy(out, raw, len + 1);
  return 1;
}

static M05SramFile *sram_find(const char *name) {
  for (int i = 0; i < M05_SRAM_SLOTS; i++) {
    if (g_sram[i].used && strcmp(g_sram[i].name, name) == 0) return &g_sram[i];
  }
  return NULL;
}

static M05SramFile *sram_alloc(const char *name) {
  M05SramFile *f = sram_find(name);
  if (f) return f;
  for (int i = 0; i < M05_SRAM_SLOTS; i++) {
    if (!g_sram[i].used) {
      g_sram[i].used = 1;
      g_sram[i].dirty = 0;
      g_sram[i].len = 0;
      g_sram[i].data[0] = '\0';
      strncpy(g_sram[i].name, name, M05_SRAM_NAME_CAP - 1);
      g_sram[i].name[M05_SRAM_NAME_CAP - 1] = '\0';
      return &g_sram[i];
    }
  }
  return NULL;
}

static int l_fs_stat(lua_State *L) {
  char name[M05_SRAM_NAME_CAP];
  if (!sanitize_sram_name(luaL_checkstring(L, 1), name)) {
    lua_pushnil(L); lua_pushliteral(L, "invalid path"); return 2;
  }
  M05SramFile *f = sram_find(name);
  lua_createtable(L, 0, 4);
  lua_pushboolean(L, f ? 1 : 0); lua_setfield(L, -2, "exists");
  lua_pushstring(L, f ? "file" : "none"); lua_setfield(L, -2, "type");
  lua_pushinteger(L, f ? f->len : 0); lua_setfield(L, -2, "size");
  lua_pushnumber(L, 0.0); lua_setfield(L, -2, "mtime");
  return 1;
}

static int l_fs_read(lua_State *L) {
  char name[M05_SRAM_NAME_CAP];
  if (!sanitize_sram_name(luaL_checkstring(L, 1), name)) {
    lua_pushnil(L); lua_pushliteral(L, "invalid path"); return 2;
  }
  M05SramFile *f = sram_find(name);
  if (!f) { lua_pushnil(L); lua_pushliteral(L, "file not found"); return 2; }
  lua_pushlstring(L, f->data, (size_t)f->len);
  return 1;
}

static int l_fs_write(lua_State *L) {
  char name[M05_SRAM_NAME_CAP];
  if (!sanitize_sram_name(luaL_checkstring(L, 1), name)) {
    lua_pushnil(L); lua_pushliteral(L, "invalid path"); return 2;
  }
  size_t len = 0;
  const char *data = luaL_checklstring(L, 2, &len);
  if (len > M05_SRAM_DATA_CAP) {
    lua_pushnil(L); lua_pushliteral(L, "sram file cap exceeded"); return 2;
  }
  M05SramFile *f = sram_alloc(name);
  if (!f) { lua_pushnil(L); lua_pushliteral(L, "sram slots full"); return 2; }
  memcpy(f->data, data, len);
  f->data[len] = '\0';
  f->len = (int)len;
  f->dirty = 1;
  lua_pushboolean(L, 1);
  return 1;
}

static int l_fs_rm(lua_State *L) {
  char name[M05_SRAM_NAME_CAP];
  if (!sanitize_sram_name(luaL_checkstring(L, 1), name)) {
    lua_pushnil(L); lua_pushliteral(L, "invalid path"); return 2;
  }
  M05SramFile *f = sram_find(name);
  if (f) { f->used = 0; f->dirty = 0; f->len = 0; }
  lua_pushboolean(L, 1);
  return 1;
}

static int l_fs_list(lua_State *L) {
  lua_createtable(L, M05_SRAM_SLOTS, 0);
  int idx = 1;
  for (int i = 0; i < M05_SRAM_SLOTS; i++) {
    if (!g_sram[i].used) continue;
    lua_createtable(L, 0, 3);
    lua_pushstring(L, g_sram[i].name); lua_setfield(L, -2, "name");
    lua_pushliteral(L, "file"); lua_setfield(L, -2, "type");
    lua_pushinteger(L, g_sram[i].len); lua_setfield(L, -2, "size");
    lua_rawseti(L, -2, idx++);
  }
  return 1;
}

static int l_fs_quota(lua_State *L) {
  int used = 0;
  for (int i = 0; i < M05_SRAM_SLOTS; i++) if (g_sram[i].used) used += g_sram[i].len;
  lua_pushinteger(L, used);
  lua_pushinteger(L, M05_SRAM_SLOTS * M05_SRAM_DATA_CAP);
  return 2;
}

/* ---- Minimal Strict C99 JSON Encoder & Decoder ---- */
static void json_push_str(luaL_Buffer *B, const char *s, size_t len) {
  luaL_addchar(B, '"');
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c == '"')       luaL_addlstring(B, "\\\"", 2);
    else if (c == '\\') luaL_addlstring(B, "\\\\", 2);
    else if (c == '\b') luaL_addlstring(B, "\\b", 2);
    else if (c == '\f') luaL_addlstring(B, "\\f", 2);
    else if (c == '\n') luaL_addlstring(B, "\\n", 2);
    else if (c == '\r') luaL_addlstring(B, "\\r", 2);
    else if (c == '\t') luaL_addlstring(B, "\\t", 2);
    else if (c < 0x20) {
      char esc[8];
      snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)c);
      luaL_addlstring(B, esc, 6);
    } else {
      luaL_addchar(B, (char)c);
    }
  }
  luaL_addchar(B, '"');
}

static void json_enc_val(lua_State *L, int idx, luaL_Buffer *B, int depth, uint32_t *steps) {
  if (depth > 32) { luaL_addlstring(B, "null", 4); return; }
  if ((++(*steps) & 4095u) == 0) m05_fuel_tick(L, "E_FUEL: json encode step budget exceeded");
  idx = lua_absindex(L, idx);
  switch (lua_type(L, idx)) {
    case LUA_TNIL:
      luaL_addlstring(B, "null", 4);
      break;
    case LUA_TBOOLEAN:
      if (lua_toboolean(L, idx)) luaL_addlstring(B, "true", 4);
      else luaL_addlstring(B, "false", 5);
      break;
    case LUA_TNUMBER: {
      char num[48];
      if (lua_isinteger(L, idx)) {
        snprintf(num, sizeof(num), "%lld", (long long)lua_tointeger(L, idx));
        luaL_addstring(B, num);
      } else {
        double v = lua_tonumber(L, idx);
        if (isnan(v) || isinf(v)) luaL_addlstring(B, "null", 4);
        else { snprintf(num, sizeof(num), "%.15g", v); luaL_addstring(B, num); }
      }
      break;
    }
    case LUA_TSTRING: {
      size_t len = 0;
      const char *s = lua_tolstring(L, idx, &len);
      json_push_str(B, s, len);
      break;
    }
    case LUA_TTABLE: {
      if (!lua_checkstack(L, 6)) { luaL_addlstring(B, "null", 4); return; }
      int is_arr = 1;
      lua_Integer max_k = 0;
      size_t cnt = 0;
      lua_pushnil(L);
      while (lua_next(L, idx) != 0) {
        if (lua_type(L, -2) != LUA_TNUMBER || !lua_isinteger(L, -2)) {
          is_arr = 0;
        } else {
          lua_Integer k = lua_tointeger(L, -2);
          if (k < 1) is_arr = 0;
          else if (k > max_k) max_k = k;
        }
        cnt++;
        lua_pop(L, 1);
      }
      if (cnt == 0) {
        luaL_addlstring(B, "{}", 2);
      } else if (is_arr && (size_t)max_k == cnt) {
        luaL_addchar(B, '[');
        for (lua_Integer i = 1; i <= max_k; i++) {
          if (i > 1) luaL_addchar(B, ',');
          lua_rawgeti(L, idx, i);
          json_enc_val(L, -1, B, depth + 1, steps);
          lua_pop(L, 1);
        }
        luaL_addchar(B, ']');
      } else {
        luaL_addchar(B, '{');
        int first = 1;
        lua_pushnil(L);
        while (lua_next(L, idx) != 0) {
          char kbuf[48];
          const char *ks = NULL;
          size_t klen = 0;
          int kt = lua_type(L, -2);
          if (kt == LUA_TSTRING) {
            ks = lua_tolstring(L, -2, &klen);
          } else if (kt == LUA_TNUMBER) {
            if (lua_isinteger(L, -2)) klen = (size_t)snprintf(kbuf, sizeof(kbuf), "%lld", (long long)lua_tointeger(L, -2));
            else klen = (size_t)snprintf(kbuf, sizeof(kbuf), "%.15g", lua_tonumber(L, -2));
            ks = kbuf;
          }
          if (ks && klen > 0) {
            if (!first) luaL_addchar(B, ',');
            first = 0;
            json_push_str(B, ks, klen);
            luaL_addchar(B, ':');
            json_enc_val(L, -1, B, depth + 1, steps);
          }
          lua_pop(L, 1);
        }
        luaL_addchar(B, '}');
      }
      break;
    }
    default:
      luaL_addlstring(B, "null", 4);
      break;
  }
}

typedef struct {
  const char *s;
  size_t len;
  size_t pos;
  const char *err;
} JsonDec;

static void jdec_ws(JsonDec *d) {
  while (d->pos < d->len) {
    char c = d->s[d->pos];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') d->pos++;
    else break;
  }
}

static int jdec_parse_str(lua_State *L, JsonDec *d) {
  if (d->pos >= d->len || d->s[d->pos] != '"') { d->err = "expected string"; return 0; }
  d->pos++;
  luaL_Buffer B;
  luaL_buffinit(L, &B);
  while (d->pos < d->len) {
    char c = d->s[d->pos++];
    if (c == '"') { luaL_pushresult(&B); return 1; }
    if (c == '\\') {
      if (d->pos >= d->len) { d->err = "unterminated escape"; return 0; }
      char e = d->s[d->pos++];
      switch (e) {
        case '"':  luaL_addchar(&B, '"'); break;
        case '\\': luaL_addchar(&B, '\\'); break;
        case '/':  luaL_addchar(&B, '/'); break;
        case 'b':  luaL_addchar(&B, '\b'); break;
        case 'f':  luaL_addchar(&B, '\f'); break;
        case 'n':  luaL_addchar(&B, '\n'); break;
        case 'r':  luaL_addchar(&B, '\r'); break;
        case 't':  luaL_addchar(&B, '\t'); break;
        case 'u': {
          if (d->pos + 4 > d->len) { d->err = "bad \\u escape"; return 0; }
          unsigned cp = 0;
          for (int k = 0; k < 4; k++) {
            int h = hex_nib(d->s[d->pos++]);
            if (h < 0) { d->err = "bad \\u hex"; return 0; }
            cp = (cp << 4) | (unsigned)h;
          }
          if (cp < 0x80) {
            luaL_addchar(&B, (char)cp);
          } else if (cp < 0x800) {
            luaL_addchar(&B, (char)(0xC0 | (cp >> 6)));
            luaL_addchar(&B, (char)(0x80 | (cp & 0x3F)));
          } else {
            luaL_addchar(&B, (char)(0xE0 | (cp >> 12)));
            luaL_addchar(&B, (char)(0x80 | ((cp >> 6) & 0x3F)));
            luaL_addchar(&B, (char)(0x80 | (cp & 0x3F)));
          }
          break;
        }
        default: d->err = "bad escape"; return 0;
      }
    } else {
      luaL_addchar(&B, c);
    }
  }
  d->err = "unterminated string";
  return 0;
}

static int jdec_parse_val(lua_State *L, JsonDec *d, int depth) {
  if (depth > 32 || !lua_checkstack(L, 6)) { d->err = "json depth limit"; return 0; }
  jdec_ws(d);
  if (d->pos >= d->len) { d->err = "unexpected eof"; return 0; }
  char c = d->s[d->pos];
  if (c == '"') return jdec_parse_str(L, d);
  if (c == '{') {
    d->pos++;
    lua_newtable(L);
    jdec_ws(d);
    if (d->pos < d->len && d->s[d->pos] == '}') { d->pos++; return 1; }
    for (;;) {
      jdec_ws(d);
      if (!jdec_parse_str(L, d)) return 0;
      jdec_ws(d);
      if (d->pos >= d->len || d->s[d->pos] != ':') { d->err = "expected ':'"; return 0; }
      d->pos++;
      if (!jdec_parse_val(L, d, depth + 1)) return 0;
      lua_rawset(L, -3);
      jdec_ws(d);
      if (d->pos < d->len && d->s[d->pos] == ',') { d->pos++; continue; }
      if (d->pos < d->len && d->s[d->pos] == '}') { d->pos++; return 1; }
      d->err = "expected '}' or ','";
      return 0;
    }
  }
  if (c == '[') {
    d->pos++;
    lua_newtable(L);
    jdec_ws(d);
    if (d->pos < d->len && d->s[d->pos] == ']') { d->pos++; return 1; }
    lua_Integer idx = 1;
    for (;;) {
      if (!jdec_parse_val(L, d, depth + 1)) return 0;
      lua_rawseti(L, -2, idx++);
      jdec_ws(d);
      if (d->pos < d->len && d->s[d->pos] == ',') { d->pos++; continue; }
      if (d->pos < d->len && d->s[d->pos] == ']') { d->pos++; return 1; }
      d->err = "expected ']' or ','";
      return 0;
    }
  }
  if (d->pos + 4 <= d->len && memcmp(d->s + d->pos, "true", 4) == 0)  { d->pos += 4; lua_pushboolean(L, 1); return 1; }
  if (d->pos + 5 <= d->len && memcmp(d->s + d->pos, "false", 5) == 0) { d->pos += 5; lua_pushboolean(L, 0); return 1; }
  if (d->pos + 4 <= d->len && memcmp(d->s + d->pos, "null", 4) == 0)  { d->pos += 4; lua_pushnil(L); return 1; }
  if (c == '-' || (c >= '0' && c <= '9')) {
    size_t start = d->pos;
    int is_flt = 0;
    if (d->s[d->pos] == '-') d->pos++;
    while (d->pos < d->len && isdigit((unsigned char)d->s[d->pos])) d->pos++;
    if (d->pos < d->len && d->s[d->pos] == '.') {
      is_flt = 1; d->pos++;
      while (d->pos < d->len && isdigit((unsigned char)d->s[d->pos])) d->pos++;
    }
    if (d->pos < d->len && (d->s[d->pos] == 'e' || d->s[d->pos] == 'E')) {
      is_flt = 1; d->pos++;
      if (d->pos < d->len && (d->s[d->pos] == '+' || d->s[d->pos] == '-')) d->pos++;
      while (d->pos < d->len && isdigit((unsigned char)d->s[d->pos])) d->pos++;
    }
    size_t nlen = d->pos - start;
    if (nlen == 0 || nlen >= 63) { d->err = "bad number"; return 0; }
    char tmp[64];
    memcpy(tmp, d->s + start, nlen);
    tmp[nlen] = '\0';
    if (!is_flt) {
      char *ep = NULL;
      long long iv = strtoll(tmp, &ep, 10);
      if (ep && *ep == '\0') { lua_pushinteger(L, (lua_Integer)iv); return 1; }
    }
    char *ep = NULL;
    double dv = strtod(tmp, &ep);
    if (!ep || *ep != '\0') { d->err = "bad float"; return 0; }
    lua_pushnumber(L, dv);
    return 1;
  }
  d->err = "unexpected token";
  return 0;
}

static int l_json_encode(lua_State *L) {
  luaL_Buffer B;
  uint32_t steps = 0;
  luaL_buffinit(L, &B);
  json_enc_val(L, 1, &B, 0, &steps);
  luaL_pushresult(&B);
  return 1;
}

static int l_json_decode(lua_State *L) {
  size_t len = 0;
  const char *s = luaL_checklstring(L, 1, &len);
  JsonDec d = { s, len, 0, NULL };
  int top = lua_gettop(L);
  if (!jdec_parse_val(L, &d, 0)) {
    lua_settop(L, top);
    lua_pushnil(L);
    lua_pushstring(L, d.err ? d.err : "json parse error");
    return 2;
  }
  jdec_ws(&d);
  if (d.pos != d.len) {
    lua_settop(L, top);
    lua_pushnil(L);
    lua_pushliteral(L, "trailing json characters");
    return 2;
  }
  return 1;
}

/* ---- machine.* & Safe Base Overrides ---- */
static int l_noop_print(lua_State *L) { (void)L; return 0; }
static int l_safe_gc(lua_State *L) {
  const char *opt = luaL_optstring(L, 1, "collect");
  if (strcmp(opt, "collect") == 0) {
    m05_fuel_tick(L, "E_FUEL: gc budget exceeded");
    lua_gc(L, LUA_GCCOLLECT, 0);
    lua_pushinteger(L, 0);
    return 1;
  }
  if (strcmp(opt, "count") == 0)   { lua_pushnumber(L, (double)g_mem_used / 1024.0); return 1; }
  return luaL_error(L, "collectgarbage only supports 'collect' and 'count' in sandbox");
}
static int l_machine_ticks(lua_State *L) { lua_pushinteger(L, (lua_Integer)g_ticks); return 1; }
static int l_machine_time(lua_State *L)  { lua_pushnumber(L, g_elapsed_s); return 1; }
static int l_machine_ram(lua_State *L)   { lua_pushinteger(L, (lua_Integer)g_mem_used); lua_pushinteger(L, (lua_Integer)M05_LUA_MEM_CAP); return 2; }

static void register_sandbox_apis(lua_State *L) {
  /* Open strictly safe Lua standard libraries (NO os, io, package, debug, coroutine!) */
  luaL_requiref(L, "_G", luaopen_base, 1); lua_pop(L, 1);
  luaL_requiref(L, LUA_MATHLIBNAME, luaopen_math, 1); lua_pop(L, 1);
  luaL_requiref(L, LUA_STRLIBNAME, luaopen_string, 1); lua_pop(L, 1);
  luaL_requiref(L, LUA_TABLIBNAME, luaopen_table, 1); lua_pop(L, 1);
  luaL_requiref(L, LUA_UTF8LIBNAME, luaopen_utf8, 1); lua_pop(L, 1);

  /* Strip dynamic code/file loaders & bytecode dump */
  lua_pushnil(L); lua_setglobal(L, "dofile");
  lua_pushnil(L); lua_setglobal(L, "loadfile");
  lua_pushnil(L); lua_setglobal(L, "load");
  lua_pushnil(L); lua_setglobal(L, "os");
  lua_pushnil(L); lua_setglobal(L, "io");
  lua_pushnil(L); lua_setglobal(L, "package");
  lua_pushnil(L); lua_setglobal(L, "debug");
  lua_pushnil(L); lua_setglobal(L, "coroutine");
  lua_pushcfunction(L, l_noop_print); lua_setglobal(L, "print");
  lua_pushcfunction(L, l_safe_gc); lua_setglobal(L, "collectgarbage");
  lua_pushcfunction(L, l_safe_pcall); lua_setglobal(L, "pcall");
  lua_pushcfunction(L, l_safe_xpcall); lua_setglobal(L, "xpcall");
  lua_pushcfunction(L, l_safe_setmetatable); lua_setglobal(L, "setmetatable");

  lua_getglobal(L, "string");
  if (lua_istable(L, -1)) { lua_pushnil(L); lua_setfield(L, -2, "dump"); }
  lua_pop(L, 1);

  /* Sprite metatable */
  static const luaL_Reg sp_methods[] = {
    {"clear", l_sp_clear}, {"set", l_sp_set}, {"get", l_sp_get},
    {"rect", l_sp_rect}, {"width", l_sp_w}, {"height", l_sp_h}, {NULL, NULL}
  };
  luaL_newmetatable(L, M05_SPRITE_MT);
  luaL_newlib(L, sp_methods);
  lua_setfield(L, -2, "__index");
  lua_pushboolean(L, 0);
  lua_setfield(L, -2, "__metatable");
  lua_pop(L, 1);

  /* vram.* */
  static const luaL_Reg vram_lib[] = {
    {"size", l_vram_size}, {"clear", l_vram_clear}, {"pixel", l_vram_pixel}, {"get", l_vram_get},
    {"rect", l_vram_rect}, {"rect_line", l_vram_rect_line},
    {"circle", l_vram_circle}, {"circle_line", l_vram_circle_line},
    {"line", l_vram_line}, {"tri", l_vram_tri}, {"poly", l_vram_poly},
    {"text", l_vram_text}, {"measure", l_vram_measure},
    {"clip", l_vram_clip}, {"unclip", l_vram_unclip},
    {"rgb", l_vram_rgb}, {"hsv", l_vram_hsv},
    {"image", l_vram_image}, {"grab", l_vram_grab},
    {"blit", l_vram_blit}, {"blit_ex", l_vram_blit_ex},
    {NULL, NULL}
  };
  luaL_newlib(L, vram_lib); lua_setglobal(L, "vram");

  /* sfx.* */
  static const luaL_Reg sfx_lib[] = { {"tone", l_sfx_tone}, {NULL, NULL} };
  luaL_newlib(L, sfx_lib); lua_setglobal(L, "sfx");

  /* input.* */
  static const luaL_Reg input_lib[] = {
    {"key_down", l_input_key_down}, {"key_pressed", l_input_key_pressed},
    {"key_released", l_input_key_released}, {"text", l_input_text},
    {"mouse", l_input_mouse}, {NULL, NULL}
  };
  luaL_newlib(L, input_lib); lua_setglobal(L, "input");

  /* fs.* */
  static const luaL_Reg fs_lib[] = {
    {"stat", l_fs_stat}, {"read", l_fs_read}, {"write", l_fs_write},
    {"rm", l_fs_rm}, {"list", l_fs_list}, {"quota", l_fs_quota},
    {NULL, NULL}
  };
  luaL_newlib(L, fs_lib); lua_setglobal(L, "fs");

  /* json.* & machine.* */
  static const luaL_Reg json_lib[] = {
    {"encode", l_json_encode}, {"decode", l_json_decode}, {NULL, NULL}
  };
  luaL_newlib(L, json_lib);
  lua_pushvalue(L, -1);
  lua_setglobal(L, "json");

  static const luaL_Reg mach_lib[] = {
    {"ticks", l_machine_ticks}, {"time", l_machine_time}, {"clock", l_machine_time},
    {"ram", l_machine_ram}, {"log", l_noop_print}, {"checkpoint", l_noop_print},
    {NULL, NULL}
  };
  luaL_newlib(L, mach_lib);
  lua_pushvalue(L, -2);
  lua_setfield(L, -2, "json");
  lua_setglobal(L, "machine");
  lua_pop(L, 1);
}

/* ---- Exported WASM32 Reactor Interface ---- */
M05_EXPORT("m05_src_ptr")  int m05_src_ptr(void)  { return (int)(uintptr_t)g_src_buf; }
M05_EXPORT("m05_src_cap")  int m05_src_cap(void)  { return M05_SRC_CAP; }
M05_EXPORT("m05_fb_ptr")   int m05_fb_ptr(void)   { return (int)(uintptr_t)g_fb; }
M05_EXPORT("m05_fb_w")     int m05_fb_w(void)     { return (int)g_fb_w; }
M05_EXPORT("m05_fb_h")     int m05_fb_h(void)     { return (int)g_fb_h; }
M05_EXPORT("m05_err_ptr")  int m05_err_ptr(void)  { return (int)(uintptr_t)g_last_err; }
M05_EXPORT("m05_err_len")  int m05_err_len(void)  { return g_last_err_len; }
M05_EXPORT("m05_ticks")    int m05_ticks(void)    { return (int)g_ticks; }
M05_EXPORT("m05_ram_used") int m05_ram_used(void) { return (int)g_mem_used; }

M05_EXPORT("m05_seed")
void m05_seed(int seed) { g_seed = (uint32_t)(seed ? seed : 1337); }

M05_EXPORT("m05_sfx_count") int m05_sfx_count(void) { return g_sfx_cnt; }
M05_EXPORT("m05_sfx_clear") void m05_sfx_clear(void) { g_sfx_cnt = 0; }
M05_EXPORT("m05_sfx_get")
int m05_sfx_get(int idx, int field) {
  if (idx < 0 || idx >= g_sfx_cnt) return 0;
  switch (field) {
    case 0: return g_sfx_q[idx].freq;
    case 1: return g_sfx_q[idx].dur_ms;
    case 2: return g_sfx_q[idx].wave;
    case 3: return g_sfx_q[idx].vol;
    default: return 0;
  }
}

M05_EXPORT("m05_sram_buf_ptr") int m05_sram_buf_ptr(void) { return (int)(uintptr_t)g_sram_xfer; }
M05_EXPORT("m05_sram_buf_cap") int m05_sram_buf_cap(void) { return M05_SRAM_XFER_CAP; }

M05_EXPORT("m05_sram_clear")
void m05_sram_clear(void) {
  memset(g_sram, 0, sizeof(g_sram));
  g_sram_pop_dlen = 0;
}

M05_EXPORT("m05_sram_load")
int m05_sram_load(int name_len, int data_len) {
  if (name_len <= 0 || name_len >= M05_SRAM_NAME_CAP) return -1;
  if (data_len < 0 || data_len > M05_SRAM_DATA_CAP) return -1;
  if (name_len + data_len > M05_SRAM_XFER_CAP) return -1;
  char raw_name[M05_SRAM_NAME_CAP];
  char clean[M05_SRAM_NAME_CAP];
  memcpy(raw_name, g_sram_xfer, (size_t)name_len);
  raw_name[name_len] = '\0';
  if (!sanitize_sram_name(raw_name, clean)) return -1;
  M05SramFile *f = sram_alloc(clean);
  if (!f) return -1;
  memcpy(f->data, g_sram_xfer + name_len, (size_t)data_len);
  f->data[data_len] = '\0';
  f->len = data_len;
  f->dirty = 0;
  return 0;
}

M05_EXPORT("m05_sram_dirty_count")
int m05_sram_dirty_count(void) {
  int c = 0;
  for (int i = 0; i < M05_SRAM_SLOTS; i++) if (g_sram[i].used && g_sram[i].dirty) c++;
  return c;
}

M05_EXPORT("m05_sram_pop_dirty")
int m05_sram_pop_dirty(void) {
  g_sram_pop_dlen = 0;
  for (int i = 0; i < M05_SRAM_SLOTS; i++) {
    if (g_sram[i].used && g_sram[i].dirty) {
      int nlen = (int)strlen(g_sram[i].name);
      int dlen = g_sram[i].len;
      if (nlen + dlen > M05_SRAM_XFER_CAP) { g_sram[i].dirty = 0; continue; }
      memcpy(g_sram_xfer, g_sram[i].name, (size_t)nlen);
      memcpy(g_sram_xfer + nlen, g_sram[i].data, (size_t)dlen);
      g_sram_pop_dlen = dlen;
      g_sram[i].dirty = 0;
      return nlen;
    }
  }
  return 0;
}

M05_EXPORT("m05_sram_pop_data_len")
int m05_sram_pop_data_len(void) { return g_sram_pop_dlen; }

M05_EXPORT("m05_load")
int m05_load(int src_len) {
  if (g_L) { lua_close(g_L); g_L = NULL; }
  g_mem_used = 0;
  g_last_err[0] = '\0';
  g_last_err_len = 0;
  g_ticks = 0;
  g_elapsed_s = 0.0;
  g_sfx_cnt = 0;
  g_fb_w = M05_DEFAULT_W;
  g_fb_h = M05_DEFAULT_H;
  g_clip_on = 0;
  memset(g_key_down, 0, sizeof(g_key_down));
  memset(g_key_pressed, 0, sizeof(g_key_pressed));
  memset(g_key_released, 0, sizeof(g_key_released));
  g_text_in_len = 0;
  {
    uint32_t bg = 0xFF0F0A0Bu;
    uint32_t *fb32 = (uint32_t *)g_fb;
    size_t n = (size_t)g_fb_w * g_fb_h;
    for (size_t i = 0; i < n; i++) fb32[i] = bg;
  }

  if (src_len < 0 || src_len > M05_SRC_CAP) {
    set_err("E_FUEL: lua source exceeds 256 KiB cap");
    return -1;
  }

  g_L = lua_newstate(m05_lua_alloc, NULL);
  if (!g_L) {
    set_err("E_FUEL: failed to allocate lua state");
    return -1;
  }
  register_sandbox_apis(g_L);

  /* Text-only chunk loading ("t"): rejects precompiled binary bytecode! */
  int ls = luaL_loadbufferx(g_L, g_src_buf, (size_t)src_len, "=cartridge", "t");
  if (ls != LUA_OK) {
    set_err(lua_tostring(g_L, -1));
    lua_close(g_L); g_L = NULL;
    return -1;
  }
  int rc = run_pcall(g_L, 0, 0, 400);
  if (rc != 0) { lua_close(g_L); g_L = NULL; return rc; }

  lua_getglobal(g_L, "on_init");
  if (lua_isfunction(g_L, -1)) {
    rc = run_pcall(g_L, 0, 0, 400);
    if (rc != 0) { lua_close(g_L); g_L = NULL; return rc; }
  } else {
    lua_pop(g_L, 1);
  }
  return 0;
}

M05_EXPORT("m05_key")
int m05_key(int code, int down) {
  if (code <= 0 || code >= 128) return 0;
  if (down) {
    if (!g_key_down[code]) g_key_pressed[code] = 1;
    g_key_down[code] = 1;
    if (code >= 32 && code < 127 && g_text_in_len < (int)sizeof(g_text_in) - 1) {
      g_text_in[g_text_in_len++] = (char)code;
    }
  } else {
    g_key_down[code] = 0;
    g_key_released[code] = 1;
  }
  if (!g_L) return 0;
  char tmp[2];
  const char *name = key_code_to_name(code, tmp);
  if (!name) return 0;
  lua_getglobal(g_L, "on_key");
  if (lua_isfunction(g_L, -1)) {
    lua_pushstring(g_L, name);
    lua_pushboolean(g_L, down ? 1 : 0);
    if (code >= 32 && code < 127) {
      char ch[2] = { (char)code, '\0' };
      lua_pushlstring(g_L, ch, 1);
    } else if (code == 5) {
      lua_pushliteral(g_L, " ");
    } else {
      lua_pushliteral(g_L, "");
    }
    return run_pcall(g_L, 3, 0, 40);
  }
  lua_pop(g_L, 1);
  return 0;
}

M05_EXPORT("m05_mouse")
int m05_mouse(int act, int btn, int x, int y) {
  int vx = clampi(x, 0, (int)g_fb_w - 1);
  int vy = clampi(y, 0, (int)g_fb_h - 1);
  g_mouse_dx += vx - g_mouse_x;
  g_mouse_dy += vy - g_mouse_y;
  g_mouse_x = vx;
  g_mouse_y = vy;
  const char *ev = "move";
  if (act == 1) {
    ev = "down";
    if (btn == 1) { g_mouse_left = 1; g_mouse_pressed = 1; }
    else if (btn == 2 || btn == 3) { g_mouse_right = 1; g_mouse_rpressed = 1; }
  } else if (act == 3) {
    ev = "up";
    if (btn == 1) { g_mouse_left = 0; g_mouse_released = 1; }
    else if (btn == 2 || btn == 3) { g_mouse_right = 0; }
  }
  if (!g_L) return 0;
  lua_getglobal(g_L, "on_mouse");
  if (lua_isfunction(g_L, -1)) {
    lua_pushstring(g_L, ev);
    lua_pushinteger(g_L, vx);
    lua_pushinteger(g_L, vy);
    lua_pushinteger(g_L, btn);
    return run_pcall(g_L, 4, 0, 40);
  }
  lua_pop(g_L, 1);
  return 0;
}

M05_EXPORT("m05_step")
int m05_step(int dt_ms) {
  if (!g_L) return -1;
  double dt = clampd((double)dt_ms / 1000.0, 0.0, 0.05);
  g_ticks++;
  g_elapsed_s += dt;
  int rc = 0;

  lua_getglobal(g_L, "on_update");
  if (lua_isfunction(g_L, -1)) {
    lua_pushnumber(g_L, dt);
    rc = run_pcall(g_L, 1, 0, 80);
  } else {
    lua_pop(g_L, 1);
  }

  if (rc == 0) {
    lua_getglobal(g_L, "on_draw");
    if (lua_isfunction(g_L, -1)) {
      rc = run_pcall(g_L, 0, 0, 80);
    } else {
      lua_pop(g_L, 1);
    }
  }

  memset(g_key_pressed, 0, sizeof(g_key_pressed));
  memset(g_key_released, 0, sizeof(g_key_released));
  g_text_in_len = 0;
  g_mouse_dx = 0; g_mouse_dy = 0;
  g_mouse_pressed = 0; g_mouse_released = 0; g_mouse_rpressed = 0;
  return rc;
}
