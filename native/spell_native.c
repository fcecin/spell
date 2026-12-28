/*
 * spell_native.c — Zero-Chrome, Zero-Node, Zero-V8 Pure-C99 SPELL Runtime
 *
 * Runs `#! c-kit` / `#! c-wasm` (and raw `.wasm`) cartridges directly in C99:
 *   - Hardened WASM32 MVP interpreter (wasm_vm.c)
 *   - Native X11 32-bit BGRA window + keyboard/mouse events
 *   - Lossless zlib-compressed RGB24 PNG snapshots (--snap)
 *   - Atomic 0600 store.json persistence (app:<sha256>: isolated, read-only __id_pub)
 *   - Native OpenSSL HTTPS /blob/<sha256> fetcher with SHA-256 verification
 *   - Live RFC 6455 ws:// & wss:// P2P `chan` packet relay
 */

#include "wasm_vm.h"
#include "ws_client.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <zlib.h>

#define DEFAULT_REMOTE      "https://ces.pubcom.org/service/spell"
#define MAX_WASM_FILE_BYTES (16u * 1024u * 1024u)
#define MAX_SPELL_BYTES     (1024u * 1024u)
#define STORE_MAX_KEY       128u
#define STORE_MAX_VAL       4095u
#define STORE_MAX_NS_BYTES  65536u
#define STORE_MAX_NS_KEYS   256u
#define STORE_MAX_TOTAL     2048u

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void sleep_ns(uint64_t ns) {
    struct timespec req;
    req.tv_sec = (time_t)(ns / 1000000000ULL);
    req.tv_nsec = (long)(ns % 1000000000ULL);
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {}
}

static int is_hex64(const char *s) {
    if (!s || strlen(s) != 64) return 0;
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static int mkdir_p(const char *dir, mode_t mode) {
    char tmp[PATH_MAX];
    size_t len = strlen(dir);
    if (len == 0 || len >= sizeof(tmp)) return 0;
    memcpy(tmp, dir, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return 0;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return 0;
    return 1;
}

static int ensure_parent_dir(const char *filepath, mode_t mode) {
    const char *sl = strrchr(filepath, '/');
    if (!sl || sl == filepath) return 1;
    char dir[PATH_MAX];
    size_t n = (size_t)(sl - filepath);
    if (n >= sizeof(dir)) return 0;
    memcpy(dir, filepath, n);
    dir[n] = '\0';
    return mkdir_p(dir, mode);
}

static int verify_safe_dir(const char *dir) {
    struct stat st;
    if (!dir || !dir[0] || lstat(dir, &st) != 0) return 0;
    if (!S_ISDIR(st.st_mode)) return 0;
    if (st.st_uid != geteuid()) return 0;
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return 0;
    return 1;
}

static int get_spell_data_base(char out[PATH_MAX]) {
    const char *home = getenv("HOME");
    if (home && home[0]) {
        char hbuf[PATH_MAX];
        size_t hl = strlen(home);
        if (hl >= sizeof(hbuf)) return 0;
        memcpy(hbuf, home, hl + 1u);
        while (hl > 1u && hbuf[hl - 1u] == '/') hbuf[--hl] = '\0';
        int n = snprintf(out, PATH_MAX, "%s/.local/share/spell", hbuf);
        return n > 0 && (size_t)n < PATH_MAX;
    }
    static char g_tmp_home[PATH_MAX] = { 0 };
    if (!g_tmp_home[0]) {
        char tmpl[] = "/tmp/spell-XXXXXX";
        if (!mkdtemp(tmpl)) return 0;
        if (chmod(tmpl, 0700) != 0) return 0;
        snprintf(g_tmp_home, sizeof(g_tmp_home), "%s", tmpl);
    }
    int n = snprintf(out, PATH_MAX, "%s", g_tmp_home);
    return n > 0 && (size_t)n < PATH_MAX;
}

static int ensure_safe_data_dir(char out[PATH_MAX], const char *subdir) {
    char base[PATH_MAX];
    if (!get_spell_data_base(base)) return 0;
    if (!mkdir_p(base, 0700) || !verify_safe_dir(base)) return 0;
    if (!subdir || !subdir[0]) {
        snprintf(out, PATH_MAX, "%s", base);
        return 1;
    }
    int n = snprintf(out, PATH_MAX, "%s/%s", base, subdir);
    if (n <= 0 || (size_t)n >= PATH_MAX) return 0;
    if (mkdir(out, 0700) != 0 && errno != EEXIST) return 0;
    return verify_safe_dir(out);
}

static uint8_t *read_file_capped_nofollow(const char *path, size_t max_bytes, size_t *len_out) {
    if (len_out) *len_out = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(sz + 1u);
    if (!buf) { close(fd); return NULL; }
    size_t off = 0;
    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    close(fd);
    buf[off] = 0;
    if (len_out) *len_out = off;
    return buf;
}

static uint8_t *read_file_capped(const char *path, size_t max_bytes, size_t *len_out) {
    if (len_out) *len_out = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || (size_t)sz > max_bytes) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[sz] = 0;
    fclose(f);
    if (len_out) *len_out = (size_t)sz;
    return buf;
}

static int write_file_atomic(const char *path, const uint8_t *data, size_t len, mode_t mode) {
    if (!ensure_parent_dir(path, 0700)) return 0;
    char tmp[PATH_MAX];
    int fd = -1;
    for (int attempt = 0; attempt < 8; attempt++) {
        uint8_t rnd[8];
        if (!spell_rand_bytes(rnd, sizeof(rnd))) return 0;
        int n = snprintf(tmp, sizeof(tmp),
                         "%s.tmp.%02x%02x%02x%02x%02x%02x%02x%02x",
                         path, rnd[0], rnd[1], rnd[2], rnd[3],
                         rnd[4], rnd[5], rnd[6], rnd[7]);
        if (n <= 0 || (size_t)n >= sizeof(tmp)) return 0;
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
        if (fd >= 0) break;
        if (errno != EEXIST) return 0;
    }
    if (fd < 0) return 0;
    if (fchmod(fd, mode) != 0) {
        close(fd);
        unlink(tmp);
        return 0;
    }

    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp);
            return 0;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) {
        unlink(tmp);
        return 0;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return 0;
    }
    return 1;
}

/* ---- Lossless Zlib-Compressed RGB24 PNG Encoder ---- */

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static size_t append_png_chunk(uint8_t *dst, const char type[4], const uint8_t *data, uint32_t len) {
    put_be32(dst, len);
    memcpy(dst + 4, type, 4);
    if (len > 0) memcpy(dst + 8, data, len);
    uLong crc = crc32(0L, Z_NULL, 0);
    crc = crc32(crc, dst + 4, 4);
    if (len > 0) crc = crc32(crc, data, len);
    put_be32(dst + 8 + len, (uint32_t)crc);
    return (size_t)len + 12u;
}

static int save_png_rgba32(const char *path, const uint8_t *rgba, int w, int h) {
    if (!path || !rgba || w <= 0 || h <= 0) return 0;
    size_t row_bytes = (size_t)w * 3u + 1u;
    size_t raw_len = row_bytes * (size_t)h;
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    if (!raw) return 0;

    for (int y = 0; y < h; y++) {
        uint8_t *dst = raw + (size_t)y * row_bytes;
        const uint8_t *src = rgba + (size_t)y * (size_t)w * 4u;
        dst[0] = 0; /* PNG filter: None */
        uint8_t *p = dst + 1;
        for (int x = 0; x < w; x++) {
            p[0] = src[0];
            p[1] = src[1];
            p[2] = src[2];
            p += 3;
            src += 4;
        }
    }

    uLongf zcap = compressBound((uLong)raw_len);
    uint8_t *zbuf = (uint8_t *)malloc(zcap);
    if (!zbuf) { free(raw); return 0; }
    int zrc = compress2(zbuf, &zcap, raw, (uLong)raw_len, 6);
    free(raw);
    if (zrc != Z_OK) { free(zbuf); return 0; }

    size_t png_len = 8u + (13u + 12u) + ((size_t)zcap + 12u) + 12u;
    uint8_t *png = (uint8_t *)malloc(png_len);
    if (!png) { free(zbuf); return 0; }

    static const uint8_t sig[8] = { 137, 80, 78, 71, 13, 10, 26, 10 };
    uint8_t ihdr[13];
    put_be32(ihdr + 0, (uint32_t)w);
    put_be32(ihdr + 4, (uint32_t)h);
    ihdr[8] = 8;  /* 8-bit depth */
    ihdr[9] = 2;  /* Truecolor RGB */
    ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;

    size_t pos = 0;
    memcpy(png + pos, sig, 8); pos += 8u;
    pos += append_png_chunk(png + pos, "IHDR", ihdr, 13);
    pos += append_png_chunk(png + pos, "IDAT", zbuf, (uint32_t)zcap);
    pos += append_png_chunk(png + pos, "IEND", NULL, 0);
    free(zbuf);

    int ok = write_file_atomic(path, png, pos, 0644);
    free(png);
    return ok;
}

/* ---- Persistent Atomic 0600 store.json (Namespace Isolated) ---- */

typedef struct {
    char *key;
    char *val;
} KvEntry;

typedef struct {
    KvEntry *entries;
    size_t   count;
    size_t   cap;
    char     path[PATH_MAX];
    char     ns[80]; /* "app:<sha256>:" */
    char     id_pub[65];
    int      dirty;
} LocalStore;

static void store_free(LocalStore *st) {
    if (!st) return;
    for (size_t i = 0; i < st->count; i++) {
        free(st->entries[i].key);
        free(st->entries[i].val);
    }
    free(st->entries);
    memset(st, 0, sizeof(*st));
}

static int has_ctrl_byte(const char *s) {
    if (!s) return 1;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7F) return 1;
    }
    return 0;
}

static int is_forbidden_key(const char *k) {
    if (!k || !k[0]) return 1;
    return strcmp(k, "__proto__") == 0 ||
           strcmp(k, "constructor") == 0 ||
           strcmp(k, "prototype") == 0;
}

static int store_set_raw(LocalStore *st, const char *full_key, const char *val) {
    if (!full_key || !val) return 0;
    for (size_t i = 0; i < st->count; i++) {
        if (strcmp(st->entries[i].key, full_key) == 0) {
            if (strcmp(st->entries[i].val, val) == 0) return 1;
            char *nv = (char *)malloc(strlen(val) + 1u);
            if (!nv) return 0;
            memcpy(nv, val, strlen(val) + 1u);
            free(st->entries[i].val);
            st->entries[i].val = nv;
            return 1;
        }
    }
    if (st->count >= STORE_MAX_TOTAL) return 0;
    if (st->count == st->cap) {
        size_t nc = st->cap ? st->cap * 2u : 32u;
        KvEntry *ne = (KvEntry *)realloc(st->entries, nc * sizeof(KvEntry));
        if (!ne) return 0;
        st->entries = ne;
        st->cap = nc;
    }
    size_t kl = strlen(full_key), vl = strlen(val);
    char *nk = (char *)malloc(kl + 1u);
    char *nv = (char *)malloc(vl + 1u);
    if (!nk || !nv) { free(nk); free(nv); return 0; }
    memcpy(nk, full_key, kl + 1u);
    memcpy(nv, val, vl + 1u);
    st->entries[st->count].key = nk;
    st->entries[st->count].val = nv;
    st->count++;
    return 1;
}

static void store_ns_stats(const LocalStore *st, size_t *bytes_out, size_t *keys_out) {
    size_t nslen = strlen(st->ns);
    size_t total = 0, cnt = 0;
    for (size_t i = 0; i < st->count; i++) {
        if (strncmp(st->entries[i].key, st->ns, nslen) == 0) {
            total += strlen(st->entries[i].key + nslen) + strlen(st->entries[i].val);
            cnt++;
        }
    }
    *bytes_out = total;
    *keys_out = cnt;
}

static int store_app_put(LocalStore *st, const char *key, const char *val) {
    if (!st || !key || !val) return 0;
    if (is_forbidden_key(key) || strcmp(key, "__id_pub") == 0 || has_ctrl_byte(key)) return 0;
    size_t kl = strlen(key), vl = strlen(val);
    if (kl == 0 || kl > STORE_MAX_KEY || vl > STORE_MAX_VAL) return 0;

    char full[256];
    int n = snprintf(full, sizeof(full), "%s%s", st->ns, key);
    if (n <= 0 || (size_t)n >= sizeof(full)) return 0;

    size_t cur_bytes = 0, cur_keys = 0;
    store_ns_stats(st, &cur_bytes, &cur_keys);

    int existed = 0;
    size_t prev_bytes = 0;
    for (size_t i = 0; i < st->count; i++) {
        if (strcmp(st->entries[i].key, full) == 0) {
            if (strcmp(st->entries[i].val, val) == 0) return 1;
            existed = 1;
            prev_bytes = kl + strlen(st->entries[i].val);
            break;
        }
    }
    if (!existed && cur_keys >= STORE_MAX_NS_KEYS) return 0;
    if (cur_bytes - prev_bytes + kl + vl > STORE_MAX_NS_BYTES) return 0;

    if (store_set_raw(st, full, val)) {
        st->dirty = 1;
        return 1;
    }
    return 0;
}

static int store_app_del(LocalStore *st, const char *key) {
    if (!st || !key || is_forbidden_key(key) || strcmp(key, "__id_pub") == 0 || has_ctrl_byte(key)) return 0;
    char full[256];
    int n = snprintf(full, sizeof(full), "%s%s", st->ns, key);
    if (n <= 0 || (size_t)n >= sizeof(full)) return 0;
    for (size_t i = 0; i < st->count; i++) {
        if (strcmp(st->entries[i].key, full) == 0) {
            free(st->entries[i].key);
            free(st->entries[i].val);
            st->entries[i] = st->entries[st->count - 1u];
            st->count--;
            st->dirty = 1;
            return 1;
        }
    }
    return 1;
}

static int json_hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + c - 'a';
    if (c >= 'A' && c <= 'F') return 10 + c - 'A';
    return -1;
}

static int parse_jstr(const char *s, size_t len, size_t *pos, char *out, size_t cap) {
    size_t p = *pos;
    if (p >= len || s[p] != '"') return 0;
    p++;
    size_t o = 0;
    while (p < len) {
        char c = s[p++];
        if (c == '"') {
            if (out && cap) out[o < cap ? o : cap - 1u] = '\0';
            *pos = p;
            return 1;
        }
        if (c == '\\') {
            if (p >= len) return 0;
            char e = s[p++];
            char ch = e;
            if (e == 'n') ch = '\n';
            else if (e == 'r') ch = '\r';
            else if (e == 't') ch = '\t';
            else if (e == 'b') ch = '\b';
            else if (e == 'f') ch = '\f';
            else if (e == 'u' && p + 4 <= len) {
                int h0 = json_hex(s[p]), h1 = json_hex(s[p+1]), h2 = json_hex(s[p+2]), h3 = json_hex(s[p+3]);
                if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return 0;
                unsigned cp = (unsigned)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                p += 4;
                ch = (cp >= 0x20 && cp < 0x7F) ? (char)cp : '?';
            }
            if (out && o + 1 < cap) out[o++] = ch;
        } else {
            if (out && o + 1 < cap) out[o++] = c;
        }
    }
    return 0;
}

static int json_skip_value(const char *s, size_t len, size_t *pos, int depth) {
    if (depth > 32) return 0;
    while (*pos < len && isspace((unsigned char)s[*pos])) (*pos)++;
    if (*pos >= len) return 0;
    char c = s[*pos];
    if (c == '"') return parse_jstr(s, len, pos, NULL, 0);
    if (c == '{' || c == '[') {
        char close_c = (c == '{') ? '}' : ']';
        (*pos)++;
        while (*pos < len && isspace((unsigned char)s[*pos])) (*pos)++;
        if (*pos < len && s[*pos] == close_c) { (*pos)++; return 1; }
        while (*pos < len) {
            if (c == '{') {
                while (*pos < len && isspace((unsigned char)s[*pos])) (*pos)++;
                if (!parse_jstr(s, len, pos, NULL, 0)) return 0;
                while (*pos < len && isspace((unsigned char)s[*pos])) (*pos)++;
                if (*pos >= len || s[*pos] != ':') return 0;
                (*pos)++;
            }
            if (!json_skip_value(s, len, pos, depth + 1)) return 0;
            while (*pos < len && isspace((unsigned char)s[*pos])) (*pos)++;
            if (*pos < len && s[*pos] == ',') { (*pos)++; continue; }
            if (*pos < len && s[*pos] == close_c) { (*pos)++; return 1; }
            return 0;
        }
        return 0;
    }
    size_t start = *pos;
    while (*pos < len && s[*pos] != ',' && s[*pos] != '}' && s[*pos] != ']' &&
           !isspace((unsigned char)s[*pos])) {
        (*pos)++;
    }
    return *pos > start;
}

static void store_load(LocalStore *st, const char *path, const char *app_sha256) {
    memset(st, 0, sizeof(*st));
    snprintf(st->path, sizeof(st->path), "%s", path);
    snprintf(st->ns, sizeof(st->ns), "app:%s:", app_sha256);

    size_t flen = 0;
    uint8_t *raw = read_file_capped_nofollow(path, 2u * 1024u * 1024u, &flen);
    if (raw && flen >= 2) {
        const char *s = (const char *)raw;
        size_t pos = 0;
        while (pos < flen && isspace((unsigned char)s[pos])) pos++;
        if (pos < flen && s[pos] == '{') {
            pos++;
            char kbuf[256];
            char vbuf[STORE_MAX_VAL + 4u];
            for (;;) {
                while (pos < flen && isspace((unsigned char)s[pos])) pos++;
                if (pos >= flen || s[pos] == '}') break;
                if (!parse_jstr(s, flen, &pos, kbuf, sizeof(kbuf))) break;
                while (pos < flen && isspace((unsigned char)s[pos])) pos++;
                if (pos >= flen || s[pos] != ':') break;
                pos++;
                while (pos < flen && isspace((unsigned char)s[pos])) pos++;
                if (pos < flen && s[pos] == '"') {
                    if (!parse_jstr(s, flen, &pos, vbuf, sizeof(vbuf))) break;
                    if (!is_forbidden_key(kbuf) && !has_ctrl_byte(kbuf)) {
                        if (strcmp(kbuf, "__id_pub") == 0 && is_hex64(vbuf)) {
                            memcpy(st->id_pub, vbuf, 65);
                        }
                        (void)store_set_raw(st, kbuf, vbuf);
                    }
                } else {
                    if (!json_skip_value(s, flen, &pos, 0)) break;
                }
                while (pos < flen && isspace((unsigned char)s[pos])) pos++;
                if (pos < flen && s[pos] == ',') { pos++; continue; }
                break;
            }
        }
    }
    free(raw);

    if (!is_hex64(st->id_pub)) {
        uint8_t rb[32];
        (void)spell_rand_bytes(rb, sizeof(rb));
        static const char hex[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            st->id_pub[i * 2] = hex[(rb[i] >> 4) & 0x0F];
            st->id_pub[i * 2 + 1] = hex[rb[i] & 0x0F];
        }
        st->id_pub[64] = '\0';
        (void)store_set_raw(st, "__id_pub", st->id_pub);
        st->dirty = 1;
    }
}

static int store_flush(LocalStore *st) {
    if (!st || !st->path[0] || !st->dirty) return 1;
    /* Ensure __id_pub is always intact and read-only */
    (void)store_set_raw(st, "__id_pub", st->id_pub);

    size_t cap = 16384u;
    for (size_t i = 0; i < st->count; i++) {
        cap += strlen(st->entries[i].key) * 6u + strlen(st->entries[i].val) * 6u + 16u;
    }
    char *buf = (char *)malloc(cap);
    if (!buf) return 0;

    size_t p = 0;
    buf[p++] = '{';
    if (st->count > 0) buf[p++] = '\n';
    for (size_t i = 0; i < st->count; i++) {
        if (i > 0) { buf[p++] = ','; buf[p++] = '\n'; }
        buf[p++] = ' '; buf[p++] = ' '; buf[p++] = '"';
        for (const char *s = st->entries[i].key; *s; s++) {
            unsigned char c = (unsigned char)*s;
            if (c == '"' || c == '\\') { buf[p++] = '\\'; buf[p++] = (char)c; }
            else if (c == '\n') { buf[p++] = '\\'; buf[p++] = 'n'; }
            else if (c == '\r') { buf[p++] = '\\'; buf[p++] = 'r'; }
            else if (c == '\t') { buf[p++] = '\\'; buf[p++] = 't'; }
            else if (c < 0x20 || c == 0x7F) {
                int n = snprintf(buf + p, cap - p, "\\u%04x", (unsigned)c);
                if (n > 0) p += (size_t)n;
            } else {
                buf[p++] = (char)c;
            }
        }
        buf[p++] = '"'; buf[p++] = ':'; buf[p++] = ' '; buf[p++] = '"';
        for (const char *s = st->entries[i].val; *s; s++) {
            unsigned char c = (unsigned char)*s;
            if (c == '"' || c == '\\') { buf[p++] = '\\'; buf[p++] = (char)c; }
            else if (c == '\n') { buf[p++] = '\\'; buf[p++] = 'n'; }
            else if (c == '\r') { buf[p++] = '\\'; buf[p++] = 'r'; }
            else if (c == '\t') { buf[p++] = '\\'; buf[p++] = 't'; }
            else if (c < 0x20 || c == 0x7F) {
                int n = snprintf(buf + p, cap - p, "\\u%04x", (unsigned)c);
                if (n > 0) p += (size_t)n;
            } else {
                buf[p++] = (char)c;
            }
        }
        buf[p++] = '"';
    }
    if (st->count > 0) buf[p++] = '\n';
    buf[p++] = '}';
    buf[p++] = '\n';

    int ok = write_file_atomic(st->path, (const uint8_t *)buf, p, 0600);
    free(buf);
    if (ok) st->dirty = 0;
    return ok;
}

static int cmp_cstr_ptr(const void *a, const void *b) {
    const KvEntry *ea = *(const KvEntry *const *)a;
    const KvEntry *eb = *(const KvEntry *const *)b;
    return strcmp(ea->key, eb->key);
}

static size_t store_pack_ns(const LocalStore *st, uint8_t *out, size_t cap) {
    size_t nslen = strlen(st->ns);
    const KvEntry *list[STORE_MAX_NS_KEYS];
    size_t n = 0;
    for (size_t i = 0; i < st->count && n < STORE_MAX_NS_KEYS; i++) {
        if (strncmp(st->entries[i].key, st->ns, nslen) == 0) {
            const char *lk = st->entries[i].key + nslen;
            if (lk[0] && strcmp(lk, "__id_pub") != 0) list[n++] = &st->entries[i];
        }
    }
    if (n > 1) qsort(list, n, sizeof(list[0]), cmp_cstr_ptr);
    size_t pos = 0;
    for (size_t i = 0; i < n; i++) {
        const char *lk = list[i]->key + nslen;
        size_t kl = strlen(lk);
        size_t vl = strlen(list[i]->val);
        if (pos + kl + 1u + vl + 1u > cap) break;
        memcpy(out + pos, lk, kl + 1u);
        pos += kl + 1u;
        memcpy(out + pos, list[i]->val, vl + 1u);
        pos += vl + 1u;
    }
    return pos;
}

/* ---- One-Time Shimu Compiler Helper (Cache Miss Only) ---- */

static int file_exists_exec(const char *p) {
    return p && p[0] && access(p, X_OK) == 0;
}

static int dir_exists(const char *p) {
    struct stat st;
    return p && p[0] && stat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

/*
 * Find `ext/spell` from `$SPELL_ROOT`, then next to this executable.
 * The result also selects the `shimu` that runs. Never look in the current directory,
 * because an untrusted one could then run its own program.
 */
static int find_ext_spell_dir(char out[PATH_MAX]) {
    const char *env_root = getenv("SPELL_ROOT");
    if (env_root && env_root[0]) {
        snprintf(out, PATH_MAX, "%s/ext/spell", env_root);
        if (dir_exists(out)) return 1;
    }
    char exe[PATH_MAX];
    ssize_t elen = readlink("/proc/self/exe", exe, sizeof(exe) - 1u);
    if (elen > 0) {
        exe[elen] = '\0';
        char *sl = strrchr(exe, '/');
        if (sl) {
            *sl = '\0';
            char cand[PATH_MAX];
            if (snprintf(cand, sizeof(cand), "%s/../ext/spell", exe) < (int)sizeof(cand) &&
                dir_exists(cand) && realpath(cand, out)) return 1;
            if (snprintf(cand, sizeof(cand), "%s/ext/spell", exe) < (int)sizeof(cand) &&
                dir_exists(cand) && realpath(cand, out)) return 1;
        }
    }
    return 0;
}

/* ---- Guest C Validation ---- */

/* LF, CRLF and a bare CR each count as one newline. Returns its length, or 0 if there is none at `s[i]`. */
static size_t newline_len(const char *s, size_t i, size_t n) {
    if (i >= n) return 0;
    if (s[i] == '\n') return 1u;
    if (s[i] == '\r') return (i + 1u < n && s[i + 1u] == '\n') ? 2u : 1u;
    return 0;
}

/* A spell has one `#!` header. Returns 1 if a later source line starts with another one. */
static int has_nested_header(const char *s, size_t pos, size_t n) {
    while (pos < n) {
        size_t q = pos;
        while (q < n && (s[q] == ' ' || s[q] == '\t')) q++;
        if (q + 1u < n && s[q] == '#' && s[q + 1u] == '!') return 1;
        while (pos < n && newline_len(s, pos, n) == 0) pos++;
        pos += newline_len(s, pos, n);
    }
    return 0;
}

/* Read position in guest C. It never stops on a line splice. */
typedef struct {
    const char *s;
    size_t      i, n;
    size_t      held;  /* newlines taken out of the current logical line */
} GuestCursor;

static void guest_advance(GuestCursor *g, size_t step) {
    g->i += step;
    while (g->i < g->n && g->s[g->i] == '\\') {
        size_t nl = newline_len(g->s, g->i + 1u, g->n);
        if (nl == 0) break;
        g->i += 1u + nl;
        g->held++;
    }
}

/* Move to the newline that ends a line comment. */
static void skip_line_comment(GuestCursor *g) {
    while (g->i < g->n && newline_len(g->s, g->i, g->n) == 0) guest_advance(g, 1u);
}

/* Move past the end of a block comment. Returns 0 if the comment has no end. */
static int skip_block_comment(GuestCursor *g) {
    char prev = 0;
    while (g->i < g->n) {
        char c = g->s[g->i];
        size_t nl = newline_len(g->s, g->i, g->n);
        if (nl > 0) g->held++;
        guest_advance(g, nl > 0 ? nl : 1u);
        if (prev == '*' && c == '/') return 1;
        prev = c;
    }
    return 0;
}

/*
 * Write guest C in one canonical form. A comment becomes a space, a splice is removed,
 * and each newline is LF. The line count stays the same, so compiler messages name the right line.
 * `out` needs `n + 2` bytes. Returns 0 if a block comment has no end.
 */
static int canonicalize_guest_c(const char *src, size_t n, char *out, size_t *out_len) {
    GuestCursor g = { src, 0, n, 0 };
    size_t o = 0;
    char quote = 0;

    guest_advance(&g, 0);
    while (g.i < n) {
        char c = src[g.i];
        size_t nl = newline_len(src, g.i, n);
        if (nl > 0) {
            if (o > 0 && out[o - 1u] == '\\') out[o++] = ' ';  /* do not make a new splice */
            out[o++] = '\n';
            for (; g.held > 0; g.held--) out[o++] = '\n';
            quote = 0;
            guest_advance(&g, nl);
            continue;
        }
        guest_advance(&g, 1u);
        char next = g.i < n ? src[g.i] : '\0';
        if (quote) {
            out[o++] = c;
            if (c == quote) {
                quote = 0;
            } else if (c == '\\' && g.i < n && newline_len(src, g.i, n) == 0) {
                out[o++] = next;
                guest_advance(&g, 1u);
            }
        } else if (c == '/' && next == '/') {
            out[o++] = ' ';
            skip_line_comment(&g);
        } else if (c == '/' && next == '*') {
            out[o++] = ' ';
            guest_advance(&g, 1u);
            if (!skip_block_comment(&g)) return 0;
        } else {
            if (c == '"' || c == '\'') quote = c;
            out[o++] = c;
        }
    }
    if (o > 0 && out[o - 1u] == '\\') out[o++] = ' ';
    out[o] = '\0';
    *out_len = o;
    return 1;
}

static int is_c_blank(char c) {
    return c == ' ' || c == '\t' || c == '\f' || c == '\v';
}

/* Check each `#include` in canonical guest C. The compiler has these headers built in, so it reads no host file. */
static int guest_includes_allowed(const char *c, size_t n) {
    static const char *const ALLOWED[] = {
        "<stdint.h>", "<stddef.h>", "<stdbool.h>", "<stdarg.h>", "<limits.h>",
        "<inttypes.h>", "<string.h>", "<stdlib.h>", "<math.h>", NULL
    };
    size_t pos = 0;
    while (pos < n) {
        const char *nl = (const char *)memchr(c + pos, '\n', n - pos);
        size_t end = nl ? (size_t)(nl - c) : n;
        size_t p = pos;
        pos = end + 1u;

        while (p < end && is_c_blank(c[p])) p++;
        if (p >= end || c[p] != '#') continue;
        p++;
        while (p < end && is_c_blank(c[p])) p++;
        if (end - p < 7u || memcmp(c + p, "include", 7u) != 0) continue;
        p += 7u;
        while (p < end && is_c_blank(c[p])) p++;
        while (end > p && is_c_blank(c[end - 1u])) end--;

        int ok = 0;
        for (int i = 0; !ok && ALLOWED[i]; i++) {
            ok = strlen(ALLOWED[i]) == end - p && memcmp(c + p, ALLOWED[i], end - p) == 0;
        }
        if (!ok) return 0;
    }
    return 1;
}

/*
 * Check the tongue and the guest C of a spell before any `fork()`.
 * On success the caller owns `*guest_c_out`. This canonical text is the text that was checked,
 * so it is the only guest text that may go to the compiler.
 */
static int validate_spell_source(const uint8_t *raw, size_t slen, int *is_ckit_out,
                                 char **guest_c_out, size_t *guest_len_out,
                                 char *err_buf, size_t err_cap) {
    if (!raw || slen < 2 || memchr(raw, 0, slen) != NULL) {
        snprintf(err_buf, err_cap, "E_UNSUPPORTED_TONGUE: spell-native compiles only #! c-wasm and #! c-kit");
        return 0;
    }
    const char *s = (const char *)raw;
    if (s[0] != '#' || s[1] != '!') {
        snprintf(err_buf, err_cap, "E_UNSUPPORTED_TONGUE: spell-native compiles only #! c-wasm and #! c-kit");
        return 0;
    }

    const char *nl = (const char *)memchr(s, '\n', slen);
    size_t line0_len = nl ? (size_t)(nl - s) : slen;
    size_t body_off = nl ? (line0_len + 1u) : slen;
    size_t hdr_end = line0_len;
    if (hdr_end > 0 && s[hdr_end - 1u] == '\r') hdr_end--;

    for (size_t i = 0; i < hdr_end; i++) {
        unsigned char c = (unsigned char)s[i];
        if ((c < 0x20 && c != '\t') || c == 0x7F) {
            snprintf(err_buf, err_cap, "E_UNSUPPORTED_TONGUE: spell-native compiles only #! c-wasm and #! c-kit");
            return 0;
        }
    }

    size_t p = 2u;
    while (p < hdr_end && (s[p] == ' ' || s[p] == '\t')) p++;
    while (hdr_end > p && (s[hdr_end - 1u] == ' ' || s[hdr_end - 1u] == '\t')) hdr_end--;
    size_t tlen = hdr_end - p;

    int is_ckit = 0;
    if (tlen == 5u && memcmp(s + p, "c-kit", 5u) == 0) {
        is_ckit = 1;
    } else if (tlen == 6u && memcmp(s + p, "c-wasm", 6u) == 0) {
        is_ckit = 0;
    } else {
        snprintf(err_buf, err_cap, "E_UNSUPPORTED_TONGUE: spell-native compiles only #! c-wasm and #! c-kit");
        return 0;
    }

    if (has_nested_header(s, body_off, slen)) {
        snprintf(err_buf, err_cap, "E_UNSUPPORTED_TONGUE: spell-native compiles only #! c-wasm and #! c-kit");
        return 0;
    }

    size_t body_len = slen - body_off;
    size_t guest_len = 0;
    char *guest_c = (char *)malloc(body_len + 2u);
    if (!guest_c) {
        snprintf(err_buf, err_cap, "out of memory reading guest C");
        return 0;
    }
    const char *fault = NULL;
    if (!canonicalize_guest_c(s + body_off, body_len, guest_c, &guest_len)) {
        fault = "unterminated block comment";
    } else if (!guest_includes_allowed(guest_c, guest_len)) {
        fault = "#include directives are not permitted";
    }
    if (fault) {
        free(guest_c);
        snprintf(err_buf, err_cap, "E_FORBIDDEN_INCLUDE: %s", fault);
        return 0;
    }

    *is_ckit_out = is_ckit;
    *guest_c_out = guest_c;
    *guest_len_out = guest_len;
    return 1;
}

static int extract_shimu_str_block(const char *src, size_t len, const char *marker,
                                   char **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;
    const char *hit = strstr(src, marker);
    if (!hit) return 0;
    size_t pos = (size_t)(hit - src) + strlen(marker);
    size_t cap = 32768u;
    size_t out = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) return 0;

    for (;;) {
        while (pos < len && isspace((unsigned char)src[pos])) pos++;
        if (pos >= len || src[pos] != '"') break;
        pos++;
        while (pos < len && src[pos] != '"') {
            char ch = src[pos++];
            if (ch == '\\') {
                if (pos >= len) { free(buf); return 0; }
                char e = src[pos++];
                if (e == 'n') ch = '\n';
                else if (e == 'r') ch = '\r';
                else if (e == 't') ch = '\t';
                else if (e == '"' || e == '\\') ch = e;
                else ch = e;
            }
            if (out + 2u >= cap) {
                size_t nc = cap * 2u;
                if (nc > 262144u) { free(buf); return 0; }
                char *nb = (char *)realloc(buf, nc);
                if (!nb) { free(buf); return 0; }
                buf = nb;
                cap = nc;
            }
            buf[out++] = ch;
        }
        if (pos >= len || src[pos] != '"') { free(buf); return 0; }
        pos++;
    }
    if (out == 0) { free(buf); return 0; }
    buf[out] = '\0';
    *out_buf = buf;
    *out_len = out;
    return 1;
}

static int set_fd_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return 0;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0;
}

/*
 * Read the C text of a trusted tongue. The caller owns it.
 * `first` and `last` are text from its start and its end. A cut preamble can still compile, so check both.
 */
static char *load_tongue_c(const char *ext_dir, const char *file, const char *marker,
                           const char *first, const char *last, size_t *len_out) {
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/spells/%s", ext_dir, file) >= (int)sizeof(path)) return NULL;
    size_t flen = 0;
    uint8_t *raw = read_file_capped(path, 262144u, &flen);
    if (!raw) return NULL;
    char *text = NULL;
    int ok = extract_shimu_str_block((const char *)raw, flen, marker, &text, len_out) &&
             strstr(text, first) != NULL && strstr(text, last) != NULL;
    free(raw);
    if (!ok) {
        free(text);
        return NULL;
    }
    return text;
}

/* Join the trusted preambles and the canonical guest C in memory. The caller owns the result. */
static char *assemble_spell_c(const char *ext_dir, int is_ckit,
                              const char *guest_c, size_t guest_len, size_t *len_out,
                              char *err_buf, size_t err_cap) {
    static const char MAIN_STUB[] = "\nint main(void) { return 0; }\n";
    size_t wasm_len = 0, kit_len = 0;
    char *kit_c = NULL;
    char *wasm_c = load_tongue_c(ext_dir, "c-wasm.spell", "(full-c (str",
                                 "get_fb", "int se_mask(void)", &wasm_len);
    if (!wasm_c) {
        snprintf(err_buf, err_cap, "failed to extract trusted c-wasm preamble");
        return NULL;
    }
    if (is_ckit) {
        kit_c = load_tongue_c(ext_dir, "c-kit.spell", "(stdlib-c (str",
                              "ckit_set_dim", "end c-kit stdlib", &kit_len);
        if (!kit_c) {
            free(wasm_c);
            snprintf(err_buf, err_cap, "failed to extract trusted c-kit preamble");
            return NULL;
        }
    }

    size_t stub_len = strstr(guest_c, "int main(") ? 0u : sizeof(MAIN_STUB) - 1u;
    size_t total = wasm_len + kit_len + guest_len + stub_len;
    char *out = NULL;
    if (total > 512u * 1024u) {
        snprintf(err_buf, err_cap, "assembled C source exceeds 512 KiB compiler limit");
    } else if ((out = (char *)malloc(total + 1u)) == NULL) {
        snprintf(err_buf, err_cap, "out of memory assembling C source");
    } else {
        size_t pos = 0;
        memcpy(out + pos, wasm_c, wasm_len);
        pos += wasm_len;
        if (kit_c) {
            memcpy(out + pos, kit_c, kit_len);
            pos += kit_len;
        }
        memcpy(out + pos, guest_c, guest_len);
        pos += guest_len;
        memcpy(out + pos, MAIN_STUB, stub_len);
        pos += stub_len;
        out[pos] = '\0';
        *len_out = pos;
    }
    free(kit_c);
    free(wasm_c);
    return out;
}

/* ---- Shimu Child Process ---- */

static void resolve_shimu_bin(const char *ext_dir, char out[PATH_MAX]) {
    const char *env_shimu = getenv("SHIMU_BIN");
    if (file_exists_exec(env_shimu)) {
        snprintf(out, PATH_MAX, "%s", env_shimu);
        return;
    }
    if (snprintf(out, PATH_MAX, "%s/../../.deps/shimu/shimu", ext_dir) < PATH_MAX && file_exists_exec(out)) return;
    snprintf(out, PATH_MAX, "shimu");
}

typedef struct {
    uint8_t *out;        /* stdout of the child. NULL if it was too large or did not reach its end */
    size_t   out_len;
    int      status;     /* exit code, or -1 if the child did not exit by itself */
    int      timed_out;
    char     err[256];   /* start of stderr, in printable ASCII */
} ChildRun;

static void close_pipe(const int fds[2]) {
    if (fds[0] >= 0) close(fds[0]);
    if (fds[1] >= 0) close(fds[1]);
}

/*
 * Run `argv[0]` over pipes and wait for its end. The caller frees `run->out`.
 * Returns 0 if the child did not start.
 */
static int run_child(char *const argv[], const char *in, size_t in_len,
                     size_t out_max, uint64_t timeout_ns, ChildRun *run) {
    memset(run, 0, sizeof(*run));
    run->status = -1;

    int in_pipe[2] = { -1, -1 };
    int out_pipe[2] = { -1, -1 };
    int err_pipe[2] = { -1, -1 };
    pid_t pid = -1;
    if (pipe(in_pipe) == 0 && pipe(out_pipe) == 0 && pipe(err_pipe) == 0) pid = fork();
    if (pid < 0) {
        close_pipe(in_pipe);
        close_pipe(out_pipe);
        close_pipe(err_pipe);
        return 0;
    }
    if (pid == 0) {
        if (in_pipe[0] != STDIN_FILENO) (void)dup2(in_pipe[0], STDIN_FILENO);
        if (out_pipe[1] != STDOUT_FILENO) (void)dup2(out_pipe[1], STDOUT_FILENO);
        if (err_pipe[1] != STDERR_FILENO) (void)dup2(err_pipe[1], STDERR_FILENO);
        if (in_pipe[0] > 2) close(in_pipe[0]);
        if (in_pipe[1] > 2) close(in_pipe[1]);
        if (out_pipe[0] > 2) close(out_pipe[0]);
        if (out_pipe[1] > 2) close(out_pipe[1]);
        if (err_pipe[0] > 2) close(err_pipe[0]);
        if (err_pipe[1] > 2) close(err_pipe[1]);
        execvp(argv[0], argv);
        _exit(127);
    }

    close(in_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[1]);

    int in_fd = in_pipe[1];
    int out_fd = out_pipe[0];
    int err_fd = err_pipe[0];
    (void)set_fd_nonblock(in_fd);
    (void)set_fd_nonblock(out_fd);
    (void)set_fd_nonblock(err_fd);
    if (in_len == 0) { close(in_fd); in_fd = -1; }

    size_t in_off = 0;
    size_t cap = out_max < 65536u ? out_max : 65536u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    int overflow = 0;
    size_t err_len = 0;
    uint64_t deadline = mono_ns() + timeout_ns;

    while (buf && (in_fd >= 0 || out_fd >= 0 || err_fd >= 0)) {
        uint64_t now = mono_ns();
        if (now >= deadline) { run->timed_out = 1; break; }
        int rem_ms = (int)((deadline - now) / 1000000ULL);
        if (rem_ms < 1) rem_ms = 1;
        if (rem_ms > 500) rem_ms = 500;

        struct pollfd pfds[3];
        int nfds = 0;
        int idx_in = -1, idx_out = -1, idx_err = -1;
        if (in_fd >= 0) {
            idx_in = nfds;
            pfds[nfds].fd = in_fd;
            pfds[nfds].events = POLLOUT;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (out_fd >= 0) {
            idx_out = nfds;
            pfds[nfds].fd = out_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (err_fd >= 0) {
            idx_err = nfds;
            pfds[nfds].fd = err_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int pr = poll(pfds, (nfds_t)nfds, rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;

        if (idx_in >= 0 && (pfds[idx_in].revents & (POLLOUT | POLLERR | POLLHUP))) {
            ssize_t w = write(in_fd, in + in_off, in_len - in_off);
            if (w > 0) {
                in_off += (size_t)w;
                if (in_off >= in_len) { close(in_fd); in_fd = -1; }
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                /* retry */
            } else {
                close(in_fd);
                in_fd = -1;
            }
        }
        if (idx_out >= 0 && (pfds[idx_out].revents & (POLLIN | POLLHUP | POLLERR))) {
            uint8_t tmpb[16384];
            ssize_t r = read(out_fd, tmpb, sizeof(tmpb));
            if (r > 0) {
                if (run->out_len + (size_t)r > out_max) overflow = 1;
                while (!overflow && run->out_len + (size_t)r > cap) {
                    size_t nc = cap * 2u > out_max ? out_max : cap * 2u;
                    uint8_t *nb = (uint8_t *)realloc(buf, nc);
                    if (!nb) { overflow = 1; break; }
                    buf = nb;
                    cap = nc;
                }
                if (!overflow) {
                    memcpy(buf + run->out_len, tmpb, (size_t)r);
                    run->out_len += (size_t)r;
                }
            } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close(out_fd);
                out_fd = -1;
            }
        }
        if (idx_err >= 0 && (pfds[idx_err].revents & (POLLIN | POLLHUP | POLLERR))) {
            char eb[512];
            ssize_t r = read(err_fd, eb, sizeof(eb));
            if (r > 0) {
                for (ssize_t i = 0; i < r && err_len + 1u < sizeof(run->err); i++) {
                    unsigned char c = (unsigned char)eb[i];
                    run->err[err_len++] = (c == '\n' || c == '\r') ? ' ' : ((c >= 0x20 && c < 0x7F) ? (char)c : '?');
                }
                run->err[err_len] = '\0';
            } else if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                close(err_fd);
                err_fd = -1;
            }
        }
    }

    /* A pipe that is still open means that the loop stopped before the end of the output. */
    int cut_off = in_fd >= 0 || out_fd >= 0 || err_fd >= 0;
    if (cut_off) (void)kill(pid, SIGKILL);
    if (in_fd >= 0) close(in_fd);
    if (out_fd >= 0) close(out_fd);
    if (err_fd >= 0) close(err_fd);

    int wstatus = 0;
    pid_t waited;
    do { waited = waitpid(pid, &wstatus, 0); } while (waited < 0 && errno == EINTR);
    if (waited == pid && !cut_off && WIFEXITED(wstatus)) run->status = WEXITSTATUS(wstatus);

    if (cut_off || overflow) {
        free(buf);
        buf = NULL;
        run->out_len = 0;
    }
    run->out = buf;
    return 1;
}

/*
 * Build id of the compiler. It stays empty if `shimu` does not print exactly one clean line.
 * The cache is then off, because an old module could come from a different compiler.
 */
static void read_shimu_build_id(const char *shimu_bin, char id[65]) {
    id[0] = '\0';
    char *argv[] = { (char *)shimu_bin, (char *)"--build-id", NULL };
    ChildRun run;
    if (!run_child(argv, NULL, 0, 256u, 5000000000ULL, &run)) return;
    if (run.out && run.status == 0) {
        size_t n = 0;
        while (n < run.out_len && n < 64u &&
               (isalnum(run.out[n]) || run.out[n] == '-' || run.out[n] == '.' || run.out[n] == '_')) {
            id[n] = (char)run.out[n];
            n++;
        }
        if (n + 1u != run.out_len || run.out[n] != '\n') n = 0;
        id[n] = '\0';
    }
    free(run.out);
}

/* ---- Compile Cache ---- */

static int is_wasm_module(const uint8_t *b, size_t n) {
    return b && n >= 8u && memcmp(b, "\0asm\x01\0\0\0", 8) == 0;
}

/*
 * Cache file of one module. The name covers everything that sets its bytes. These are the full C source,
 * the compiler build and the `s2c99` tier. Returns 0 if the compiler has no build id.
 */
static int wasm_cache_path(const char *cache_dir, const char *shimu_bin,
                           const char *c_src, size_t c_len, char out[PATH_MAX]) {
    char build_id[65], c_sha[65], key[65], tag[160];
    read_shimu_build_id(shimu_bin, build_id);
    if (!build_id[0] || !spell_sha256_hex((const uint8_t *)c_src, c_len, c_sha)) return 0;
    int n = snprintf(tag, sizeof(tag), "s2c99:%s:%s", build_id, c_sha);
    if (n <= 0 || (size_t)n >= sizeof(tag) || !spell_sha256_hex((const uint8_t *)tag, (size_t)n, key)) return 0;
    n = snprintf(out, PATH_MAX, "%s/%s.s2c99.wasm", cache_dir, key);
    return n > 0 && n < PATH_MAX;
}

/* Compile C in a `shimu` child that has no host capability. The caller owns the module. */
static uint8_t *compile_c_via_shimu(const char *shimu_bin, const char *c_src, size_t c_len,
                                    int *is_stage2, size_t *wasm_len_out,
                                    char *err_buf, size_t err_cap) {
    /*
     * The exit code gives the compiler tier. 0 is Stage-2 and 3 is the older Stage-0.
     * Each Stage-2 message contains `stage2:`. Guest text in such a message, for example
     * from `#error unknown option`, must not select Stage-0.
     */
    static const char COMPILE_EXPR[] =
        "(let ((src (io/read-stdin)))"
        "  (let ((r (try (list 0 (cc/compile src (map \"target\" \"wasm32\" \"preamble\" false \"c99\" true \"long64\" true)))"
        "                (catch e (let ((em (to-str e)))"
        "                           (if (and (or (str/contains? em \"unknown option\") (str/contains? em \"requires native C99\"))"
        "                                    (not (str/contains? em \"stage2:\")))"
        "                             (list 3 (cc/compile src (map \"target\" \"wasm32\" \"preamble\" false)))"
        "                             (error e))))))"
        "        (bs (nth r 1)))"
        "    (if (and (list? bs) (>= (len bs) 8))"
        "      (do (io/write-stdout-bytes bs) (sys/exit (nth r 0)))"
        "      (do (eprintln \"spell-native: cc/compile did not emit wasm\") (sys/exit 1)))))";
    static const char DENY_ALL_CAPS[] =
        "fs-read,fs-write,exec,net,env,http,c-compiler,crypto-hash,base64";
    char *argv[] = {
        (char *)shimu_bin,
        (char *)"--allow", (char *)"",
        (char *)"--deny", (char *)DENY_ALL_CAPS,
        (char *)"-e", (char *)COMPILE_EXPR,
        NULL
    };

    ChildRun run;
    if (!run_child(argv, c_src, c_len, MAX_WASM_FILE_BYTES, 30000000000ULL /* 30 s */, &run)) {
        snprintf(err_buf, err_cap, "cannot start shimu compile");
        return NULL;
    }
    if ((run.status == 0 || run.status == 3) && is_wasm_module(run.out, run.out_len)) {
        *is_stage2 = run.status == 0;
        *wasm_len_out = run.out_len;
        return run.out;
    }
    free(run.out);
    if (run.timed_out) {
        snprintf(err_buf, err_cap, "shimu sandboxed compile timed out");
    } else if (run.err[0]) {
        snprintf(err_buf, err_cap, "shimu compile failed: %.180s", run.err);
    } else {
        snprintf(err_buf, err_cap, "shimu compile failed (exit %d)", run.status);
    }
    return NULL;
}

/*
 * Build the module of a spell that is already in memory, or get it from the cache.
 * No step reads the spell file again, so the hashed bytes, the checked bytes and the compiled bytes agree.
 */
static uint8_t *build_spell_wasm(const uint8_t *raw, size_t slen, size_t *wasm_len_out,
                                 char *err_buf, size_t err_cap) {
    if (slen > MAX_SPELL_BYTES) {
        snprintf(err_buf, err_cap, "spell file exceeds 1 MiB limit");
        return NULL;
    }
    int is_ckit = 0;
    char *guest_c = NULL;
    size_t guest_len = 0;
    if (!validate_spell_source(raw, slen, &is_ckit, &guest_c, &guest_len, err_buf, err_cap)) return NULL;

    char cache_dir[PATH_MAX] = { 0 }, ext_dir[PATH_MAX] = { 0 };
    char *c_src = NULL;
    size_t c_len = 0;
    if (!ensure_safe_data_dir(cache_dir, "wasm_cache")) {
        snprintf(err_buf, err_cap, "E_UNSAFE_DIR: unsafe or unwritable wasm_cache directory");
    } else if (!find_ext_spell_dir(ext_dir)) {
        snprintf(err_buf, err_cap, "cannot locate ext/spell directory for one-time shimu compile");
    } else {
        c_src = assemble_spell_c(ext_dir, is_ckit, guest_c, guest_len, &c_len, err_buf, err_cap);
    }
    free(guest_c);
    if (!c_src) return NULL;

    char shimu_bin[PATH_MAX] = { 0 }, cache_path[PATH_MAX] = { 0 };
    resolve_shimu_bin(ext_dir, shimu_bin);
    int cacheable = wasm_cache_path(cache_dir, shimu_bin, c_src, c_len, cache_path);
    uint8_t *wasm = NULL;
    if (cacheable) {
        wasm = read_file_capped_nofollow(cache_path, MAX_WASM_FILE_BYTES, wasm_len_out);
        if (wasm && !is_wasm_module(wasm, *wasm_len_out)) {
            free(wasm);
            wasm = NULL;
        }
    }
    if (!wasm) {
        int is_stage2 = 0;
        wasm = compile_c_via_shimu(shimu_bin, c_src, c_len, &is_stage2, wasm_len_out, err_buf, err_cap);
        /* The file name promises Stage-2 output, so a Stage-0 module never goes into the cache. */
        if (wasm && is_stage2 && cacheable && !write_file_atomic(cache_path, wasm, *wasm_len_out, 0600)) {
            fprintf(stderr, "spell-native: warning: cannot write the compile cache\n");
        }
    }
    free(c_src);
    return wasm;
}

/* ---- c-wasm / c-kit Runtime Host ABI ---- */

typedef struct {
    int32_t get_fb;
    int32_t fb_bytes;
    int32_t frame_w;
    int32_t frame_h;
    int32_t init;
    int32_t tick;
    int32_t render;
    int32_t on_key;
    int32_t on_key_up;
    int32_t on_key_mod;
    int32_t on_char;
    int32_t on_mouse;
    int32_t on_mouse_btn;
    int32_t on_resize;
    int32_t ckit_set_dim;
    int32_t ckit_seed;
    int32_t ckit_mouse;
    int32_t ckit_end_frame;
    int32_t se_mask;
    int32_t snd_drain_count;
    int32_t st_buf_ptr;
    int32_t st_set_len;
    int32_t st_q_count;
    int32_t st_q_op;
    int32_t st_q_key_ptr;
    int32_t st_q_val_ptr;
    int32_t ch_set_avail;
    int32_t ch_out_count;
    int32_t ch_out_ptr;
    int32_t ch_in_free;
    int32_t ch_in_ptr;
    int32_t ch_in_push;
    int32_t net_set_avail;
    int32_t net_out_count;
    int32_t net_out_rid;
    int32_t net_out_is_post;
    int32_t net_out_url_ptr;
    int32_t net_out_body_ptr;
    int32_t net_in_free;
    int32_t net_in_ptr;
    int32_t net_in_push;
    int32_t sys_boot_pending;
    int32_t sys_boot_ptr;
    int32_t sys_boot_src_pending;
    int32_t sys_back_pending;
    int32_t sys_copy_pending;
    int32_t sys_copy_ptr;
} CWasmAbi;

typedef struct {
    WasmVM    *vm;
    CWasmAbi   abi;
    LocalStore store;
    WsClient  *ws;
    char       remote[512];
    char       chan_topic[128];
    int        offline;
    int        chan_tx;
    int        chan_rx;
    uint32_t   fb_ptr;
    uint32_t   fb_cap;
    int        fw;
    int        fh;
    int        auto_vp;
    int        need_ckit_end;
    uint64_t   fuel_per_call;
} SpellApp;

static void resolve_abi(const WasmVM *vm, CWasmAbi *a) {
    a->get_fb               = wasm_vm_find_func(vm, "get_fb");
    a->fb_bytes             = wasm_vm_find_func(vm, "fb_bytes");
    a->frame_w              = wasm_vm_find_func(vm, "frame_w");
    a->frame_h              = wasm_vm_find_func(vm, "frame_h");
    a->init                 = wasm_vm_find_func(vm, "init");
    a->tick                 = wasm_vm_find_func(vm, "tick");
    a->render               = wasm_vm_find_func(vm, "render");
    a->on_key               = wasm_vm_find_func(vm, "on_key");
    a->on_key_up            = wasm_vm_find_func(vm, "on_key_up");
    a->on_key_mod           = wasm_vm_find_func(vm, "on_key_mod");
    a->on_char              = wasm_vm_find_func(vm, "on_char");
    a->on_mouse             = wasm_vm_find_func(vm, "on_mouse");
    a->on_mouse_btn         = wasm_vm_find_func(vm, "on_mouse_btn");
    a->on_resize            = wasm_vm_find_func(vm, "on_resize");
    a->ckit_set_dim         = wasm_vm_find_func(vm, "ckit_set_dim");
    a->ckit_seed            = wasm_vm_find_func(vm, "ckit_seed");
    a->ckit_mouse           = wasm_vm_find_func(vm, "ckit_mouse");
    a->ckit_end_frame       = wasm_vm_find_func(vm, "ckit_end_frame");
    a->se_mask              = wasm_vm_find_func(vm, "se_mask");
    a->snd_drain_count      = wasm_vm_find_func(vm, "snd_drain_count");
    a->st_buf_ptr           = wasm_vm_find_func(vm, "st_buf_ptr");
    a->st_set_len           = wasm_vm_find_func(vm, "st_set_len");
    a->st_q_count           = wasm_vm_find_func(vm, "st_q_count");
    a->st_q_op              = wasm_vm_find_func(vm, "st_q_op");
    a->st_q_key_ptr         = wasm_vm_find_func(vm, "st_q_key_ptr");
    a->st_q_val_ptr         = wasm_vm_find_func(vm, "st_q_val_ptr");
    a->ch_set_avail         = wasm_vm_find_func(vm, "ch_set_avail");
    a->ch_out_count         = wasm_vm_find_func(vm, "ch_out_count");
    a->ch_out_ptr           = wasm_vm_find_func(vm, "ch_out_ptr");
    a->ch_in_free           = wasm_vm_find_func(vm, "ch_in_free");
    a->ch_in_ptr            = wasm_vm_find_func(vm, "ch_in_ptr");
    a->ch_in_push           = wasm_vm_find_func(vm, "ch_in_push");
    a->net_set_avail        = wasm_vm_find_func(vm, "net_set_avail");
    a->net_out_count        = wasm_vm_find_func(vm, "net_out_count");
    a->net_out_rid          = wasm_vm_find_func(vm, "net_out_rid");
    a->net_out_is_post      = wasm_vm_find_func(vm, "net_out_is_post");
    a->net_out_url_ptr      = wasm_vm_find_func(vm, "net_out_url_ptr");
    a->net_out_body_ptr     = wasm_vm_find_func(vm, "net_out_body_ptr");
    a->net_in_free          = wasm_vm_find_func(vm, "net_in_free");
    a->net_in_ptr           = wasm_vm_find_func(vm, "net_in_ptr");
    a->net_in_push          = wasm_vm_find_func(vm, "net_in_push");
    a->sys_boot_pending     = wasm_vm_find_func(vm, "sys_boot_pending");
    a->sys_boot_ptr         = wasm_vm_find_func(vm, "sys_boot_ptr");
    a->sys_boot_src_pending = wasm_vm_find_func(vm, "sys_boot_src_pending");
    a->sys_back_pending     = wasm_vm_find_func(vm, "sys_back_pending");
    a->sys_copy_pending     = wasm_vm_find_func(vm, "sys_copy_pending");
    a->sys_copy_ptr         = wasm_vm_find_func(vm, "sys_copy_ptr");
}

static void fit_viewport(int vw, int vh, int *w_out, int *h_out) {
    int w = vw < 64 ? 64 : (vw > 2048 ? 2048 : vw);
    int h = vh < 64 ? 64 : (vh > 1600 ? 1600 : vh);
    while ((int64_t)w * (int64_t)h > 1048576) {
        w = (w * 98) / 100; if (w < 64) w = 64;
        h = (h * 98) / 100; if (h < 64) h = 64;
    }
    w -= (w & 1);
    h -= (h & 1);
    *w_out = w;
    *h_out = h;
}

static void on_ws_message(const char *text, size_t len, void *userdata) {
    SpellApp *app = (SpellApp *)userdata;
    if (!app || !app->vm) return;
    char topic[128], msg[512];
    if (!ws_parse_chan_json(text, len, topic, sizeof(topic), msg, sizeof(msg))) return;
    if (topic[0] && strcmp(topic, app->chan_topic) != 0) return;

    if (app->abi.ch_in_free >= 0 && app->abi.ch_in_ptr >= 0 && app->abi.ch_in_push >= 0) {
        int32_t avail = 0;
        wasm_vm_set_fuel(app->vm, app->fuel_per_call);
        if (wasm_vm_call0(app->vm, app->abi.ch_in_free, &avail) == WASM_OK && avail > 0) {
            int32_t ptr = 0;
            if (wasm_vm_call0(app->vm, app->abi.ch_in_ptr, &ptr) == WASM_OK) {
                size_t mlen = strlen(msg);
                if (mlen > 511u) mlen = 511u;
                if (mlen == 0 || wasm_vm_mem_write(app->vm, (uint32_t)ptr, msg, mlen)) {
                    (void)wasm_vm_call1(app->vm, app->abi.ch_in_push, (int32_t)mlen, NULL);
                    app->chan_rx++;
                }
            }
        }
    }
}

/* SSRF-safe URL filter for cartridge net_get/net_post */
static int resolve_cart_net_url(const SpellApp *app, const char *raw, int is_post, char out[1024]) {
    if (app->offline || !raw || !raw[0] || strstr(raw, "..") || strchr(raw, '\\')) return 0;
    if (strncmp(raw, "https://", 8) == 0 || strncmp(raw, "http://", 7) == 0) {
        size_t rlen = strlen(app->remote);
        if (rlen > 0 && strncmp(raw, app->remote, rlen) == 0 && raw[rlen] == '/') {
            const char *rel = raw + rlen + 1;
            if (!is_post && (strcmp(rel, "sea") == 0 || strcmp(rel, "atlas") == 0 ||
                             (strncmp(rel, "blob/", 5) == 0 && is_hex64(rel + 5)))) {
                snprintf(out, 1024, "%s", raw);
                return 1;
            }
        }
        return 0;
    }
    if (!is_post && app->remote[0] &&
        (strcmp(raw, "sea") == 0 || strcmp(raw, "atlas") == 0 ||
         (strncmp(raw, "blob/", 5) == 0 && is_hex64(raw + 5)))) {
        snprintf(out, 1024, "%s/%s", app->remote, raw);
        return 1;
    }
    return 0;
}

static WasmStatus drain_side_effects(SpellApp *app) {
    WasmVM *vm = app->vm;
    const CWasmAbi *a = &app->abi;
    int32_t mask = 255;
    if (a->se_mask >= 0) {
        wasm_vm_set_fuel(vm, app->fuel_per_call);
        WasmStatus st = wasm_vm_call0(vm, a->se_mask, &mask);
        if (st != WASM_OK) return st;
        if (mask == 0) return WASM_OK;
    }

    /* Bit 0: sound queue (drain so cartridge buffer never fills) */
    if ((mask & 1) && a->snd_drain_count >= 0) {
        (void)wasm_vm_call0(vm, a->snd_drain_count, NULL);
    }

    /* Bit 1: persistent local store */
    if ((mask & 2) && a->st_q_count >= 0 && a->st_q_op >= 0 && a->st_q_key_ptr >= 0 && a->st_q_val_ptr >= 0) {
        int32_t qn = 0;
        if (wasm_vm_call0(vm, a->st_q_count, &qn) == WASM_OK && qn > 0) {
            if (qn > 16) qn = 16;
            for (int32_t i = 0; i < qn; i++) {
                int32_t op = 0, kp = 0, vp = 0;
                (void)wasm_vm_call1(vm, a->st_q_op, i, &op);
                (void)wasm_vm_call1(vm, a->st_q_key_ptr, i, &kp);
                (void)wasm_vm_call1(vm, a->st_q_val_ptr, i, &vp);
                char key[STORE_MAX_KEY + 2u];
                if (wasm_vm_mem_read_cstr(vm, (uint32_t)kp, key, sizeof(key)) > 0) {
                    if (op == 2) {
                        (void)store_app_del(&app->store, key);
                    } else {
                        char val[STORE_MAX_VAL + 2u];
                        (void)wasm_vm_mem_read_cstr(vm, (uint32_t)vp, val, sizeof(val));
                        (void)store_app_put(&app->store, key, val);
                    }
                }
            }
            (void)store_flush(&app->store);
        }
    }

    /* Bit 2: live P2P chan_send */
    if ((mask & 4) && a->ch_out_count >= 0 && a->ch_out_ptr >= 0) {
        int32_t cn = 0;
        if (wasm_vm_call0(vm, a->ch_out_count, &cn) == WASM_OK && cn > 0) {
            if (cn > 32) cn = 32;
            for (int32_t i = 0; i < cn; i++) {
                int32_t mp = 0;
                if (wasm_vm_call1(vm, a->ch_out_ptr, i, &mp) == WASM_OK) {
                    char msg[512];
                    if (wasm_vm_mem_read_cstr(vm, (uint32_t)mp, msg, sizeof(msg)) > 0) {
                        if (ws_is_open(app->ws) && ws_send_chan_msg(app->ws, app->chan_topic, msg)) {
                            app->chan_tx++;
                        }
                    }
                }
            }
        }
    }

    /* Bits 3..6: sys_copy / sys_boot_src / sys_boot / sys_back */
    if ((mask & 8) && a->sys_copy_pending >= 0) (void)wasm_vm_call0(vm, a->sys_copy_pending, NULL);
    if ((mask & 16) && a->sys_boot_src_pending >= 0) (void)wasm_vm_call0(vm, a->sys_boot_src_pending, NULL);
    if ((mask & 32) && a->sys_boot_pending >= 0) (void)wasm_vm_call0(vm, a->sys_boot_pending, NULL);
    if ((mask & 64) && a->sys_back_pending >= 0) (void)wasm_vm_call0(vm, a->sys_back_pending, NULL);

    /* Bit 7: net_get / net_post */
    if ((mask & 128) && a->net_out_count >= 0 && a->net_out_rid >= 0 &&
        a->net_out_is_post >= 0 && a->net_out_url_ptr >= 0 &&
        a->net_in_free >= 0 && a->net_in_ptr >= 0 && a->net_in_push >= 0) {
        int32_t nn = 0;
        if (wasm_vm_call0(vm, a->net_out_count, &nn) == WASM_OK && nn > 0) {
            if (nn > 8) nn = 8;
            for (int32_t i = 0; i < nn; i++) {
                int32_t rid = 0, is_post = 0, up = 0;
                (void)wasm_vm_call1(vm, a->net_out_rid, i, &rid);
                (void)wasm_vm_call1(vm, a->net_out_is_post, i, &is_post);
                (void)wasm_vm_call1(vm, a->net_out_url_ptr, i, &up);
                char raw_url[512], resolved[1024];
                (void)wasm_vm_mem_read_cstr(vm, (uint32_t)up, raw_url, sizeof(raw_url));

                int status = 0;
                uint8_t *resp = NULL;
                size_t rlen = 0;
                char ebuf[128];
                if (resolve_cart_net_url(app, raw_url, is_post, resolved)) {
                    (void)ws_http_get(resolved, &resp, &rlen, HTTP_MAX_BODY_BYTES, &status, ebuf, sizeof(ebuf));
                }
                int32_t nfree = 0;
                if (wasm_vm_call0(vm, a->net_in_free, &nfree) == WASM_OK && nfree > 0) {
                    int32_t dst = 0;
                    if (wasm_vm_call0(vm, a->net_in_ptr, &dst) == WASM_OK) {
                        size_t clen = rlen > 32767u ? 32767u : rlen;
                        if (clen > 0 && resp) (void)wasm_vm_mem_write(vm, (uint32_t)dst, resp, clen);
                        (void)wasm_vm_call3(vm, a->net_in_push, rid, status, (int32_t)clen, NULL);
                    }
                }
                free(resp);
            }
        }
    }
    return WASM_OK;
}

static int char_to_cwasm_code(int ch) {
    switch (ch) {
        case ' ':  return 5;
        case 'r':  case 'R': return 6;
        case 'p':  case 'P': return 7;
        case 's':  case 'S': return 8;
        case 'g':  case 'G': return 9;
        case 'c':  case 'C': return 10;
        case 'w':  case 'W': return 11;
        case 'a':  case 'A': return 12;
        case 'd':  case 'D': return 13;
        case '\n': case '\r': return 14;
        case 8:    return 15;
        case '\t': return 16;
        case 27:   return 17;
        default:   return (ch >= 32 && ch <= 126) ? ch : 0;
    }
}

static WasmStatus dispatch_key_down(SpellApp *app, int code, int ch, int mods) {
    WasmVM *vm = app->vm;
    const CWasmAbi *a = &app->abi;
    WasmStatus st = WASM_OK;
    int is_mod_chord = (a->on_key_mod >= 0) && ((mods & 14) != 0);
    if (a->on_char >= 0 && !is_mod_chord && ch > 0) {
        wasm_vm_set_fuel(vm, app->fuel_per_call);
        st = wasm_vm_call1(vm, a->on_char, ch, NULL);
        if (st != WASM_OK) return st;
    }
    if (a->on_key_mod >= 0 && code > 0) {
        wasm_vm_set_fuel(vm, app->fuel_per_call);
        st = wasm_vm_call2(vm, a->on_key_mod, code, mods, NULL);
        if (st != WASM_OK) return st;
    }
    if (a->on_key >= 0 && code > 0) {
        wasm_vm_set_fuel(vm, app->fuel_per_call);
        st = wasm_vm_call1(vm, a->on_key, code, NULL);
        if (st != WASM_OK) return st;
    }
    return drain_side_effects(app);
}

static int keysym_to_code(KeySym ks, char ch) {
    switch (ks) {
        case XK_Up:        return 1;
        case XK_Down:      return 2;
        case XK_Left:      return 3;
        case XK_Right:     return 4;
        case XK_space:     return 5;
        case XK_Return:    return 14;
        case XK_BackSpace: return 15;
        case XK_Tab:       return 16;
        case XK_Escape:    return 17;
        case XK_Home:      return 18;
        case XK_End:       return 19;
        case XK_Page_Up:   return 20;
        case XK_Page_Down: return 21;
        case XK_Delete:    return 22;
        default:           return char_to_cwasm_code((unsigned char)ch);
    }
}

/* ---- Native X11 Display Wrapper ---- */

typedef struct {
    Display *dpy;
    Window   win;
    GC       gc;
    Atom     wm_delete;
    XImage  *ximg;
    uint8_t *xbuf;
    int      w;
    int      h;
    int      swap_rb;
} X11Win;

static int x11_alloc_image(X11Win *x, int w, int h) {
    if (w < 1 || w > 2048 || h < 1 || h > 1600) return 0;
    if (x->ximg) {
        x->ximg->data = NULL;
        XDestroyImage(x->ximg);
        x->ximg = NULL;
    }
    free(x->xbuf);
    x->xbuf = (uint8_t *)calloc((size_t)w * (size_t)h, 4u);
    if (!x->xbuf) return 0;
    int scr = DefaultScreen(x->dpy);
    Visual *vis = DefaultVisual(x->dpy, scr);
    int depth = DefaultDepth(x->dpy, scr);
    x->swap_rb = (vis->red_mask == 0x00FF0000UL);
    x->ximg = XCreateImage(x->dpy, vis, (unsigned)depth, ZPixmap, 0,
                           (char *)x->xbuf, (unsigned)w, (unsigned)h, 32, 0);
    if (!x->ximg) {
        free(x->xbuf);
        x->xbuf = NULL;
        return 0;
    }
    x->w = w;
    x->h = h;
    return 1;
}

static int x11_open(X11Win *x, int w, int h, const char *title) {
    memset(x, 0, sizeof(*x));
    if (w < 1 || w > 2048 || h < 1 || h > 1600) return 0;
    x->dpy = XOpenDisplay(NULL);
    if (!x->dpy) return 0;
    int scr = DefaultScreen(x->dpy);
    x->win = XCreateSimpleWindow(x->dpy, RootWindow(x->dpy, scr),
                                 0, 0, (unsigned)w, (unsigned)h, 0,
                                 BlackPixel(x->dpy, scr), BlackPixel(x->dpy, scr));
    XStoreName(x->dpy, x->win, title ? title : "SPELL");
    XSelectInput(x->dpy, x->win,
                 ExposureMask | KeyPressMask | KeyReleaseMask |
                 ButtonPressMask | ButtonReleaseMask | PointerMotionMask |
                 StructureNotifyMask);
    x->wm_delete = XInternAtom(x->dpy, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(x->dpy, x->win, &x->wm_delete, 1);
    x->gc = DefaultGC(x->dpy, scr);
    if (!x11_alloc_image(x, w, h)) {
        XDestroyWindow(x->dpy, x->win);
        XCloseDisplay(x->dpy);
        memset(x, 0, sizeof(*x));
        return 0;
    }
    XMapWindow(x->dpy, x->win);
    XFlush(x->dpy);
    return 1;
}

static void x11_close(X11Win *x) {
    if (!x || !x->dpy) return;
    if (x->ximg) {
        x->ximg->data = NULL;
        XDestroyImage(x->ximg);
    }
    free(x->xbuf);
    XDestroyWindow(x->dpy, x->win);
    XCloseDisplay(x->dpy);
    memset(x, 0, sizeof(*x));
}

static void x11_present(X11Win *x, const uint8_t *rgba, int fw, int fh) {
    if (!x || !x->dpy || !x->ximg || !x->xbuf || !rgba) return;
    if (fw != x->w || fh != x->h) {
        if (!x11_alloc_image(x, fw, fh)) return;
    }
    size_t npx = (size_t)fw * (size_t)fh;
    uint32_t *dst = (uint32_t *)x->xbuf;
    if (x->swap_rb) {
        for (size_t i = 0; i < npx; i++) {
            const uint8_t *p = rgba + i * 4u;
            dst[i] = 0xFF000000u | ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
        }
    } else {
        memcpy(x->xbuf, rgba, npx * 4u);
    }
    XPutImage(x->dpy, x->win, x->gc, x->ximg, 0, 0, 0, 0, (unsigned)fw, (unsigned)fh);
    XFlush(x->dpy);
}

/* ---- CLI Parsing & Main ---- */

typedef struct {
    const char *target;
    char        remote[512];
    char        ws_url[512];
    char        topic_override[128];
    char        store_path[PATH_MAX];
    char        snap_path[PATH_MAX];
    char        keys[256];
    char        chan_send[512];
    int         offline;
    int         headless;
    int         req_w;
    int         req_h;
    int         frames;
    uint64_t    fuel;
    int         help;
} CliOpts;

static void print_usage(void) {
    printf("Usage: spell-native <file.wasm|file.spell|/c/<sha256>> [options]\n"
           "  --remote <url>     CES remote base (default: %s)\n"
           "  --ws <url>         Explicit ws:// or wss:// endpoint override\n"
           "  --topic <topic>    Override P2P chan topic (default: app:<sha256>)\n"
           "  --offline          Disable remote HTTP fetches and WebSocket relay\n"
           "  --headless         Run without X11 window (default --frames 60)\n"
           "  --size <WxH>       Requested framebuffer size (default: 1280x684)\n"
           "  --snap <out.png>   Save final rendered framebuffer as lossless PNG\n"
           "  --frames <N>       Exit cleanly after N rendered frames\n"
           "  --store <path>     Persistent 0600 store.json path\n"
           "  --keys <str>       Inject ASCII key sequence across frames\n"
           "  --chan-send <msg>  Send a chan message after joining topic\n"
           "  --fuel <N>         Instruction fuel cap per WASM call\n",
           DEFAULT_REMOTE);
}

static int parse_size_arg(const char *s, int *w_out, int *h_out) {
    int w = 0, h = 0;
    if (sscanf(s, "%dx%d", &w, &h) != 2 && sscanf(s, "%dX%d", &w, &h) != 2) return 0;
    if (w < 64 || w > 2048 || h < 64 || h > 1600) return 0;
    *w_out = w;
    *h_out = h;
    return 1;
}

static int parse_cli(int argc, char **argv, CliOpts *o) {
    memset(o, 0, sizeof(*o));
    snprintf(o->remote, sizeof(o->remote), "%s", DEFAULT_REMOTE);
    o->req_w = 1280;
    o->req_h = 684;
    o->frames = -1;
    o->fuel = WASM_DEFAULT_FUEL;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            o->help = 1;
            return 1;
        } else if (strcmp(a, "--offline") == 0) {
            o->offline = 1;
        } else if (strcmp(a, "--headless") == 0) {
            o->headless = 1;
        } else if (strcmp(a, "--remote") == 0 && i + 1 < argc) {
            snprintf(o->remote, sizeof(o->remote), "%s", argv[++i]);
            size_t rl = strlen(o->remote);
            while (rl > 0 && o->remote[rl - 1] == '/') o->remote[--rl] = '\0';
        } else if (strcmp(a, "--ws") == 0 && i + 1 < argc) {
            snprintf(o->ws_url, sizeof(o->ws_url), "%s", argv[++i]);
        } else if (strcmp(a, "--topic") == 0 && i + 1 < argc) {
            snprintf(o->topic_override, sizeof(o->topic_override), "%s", argv[++i]);
        } else if (strcmp(a, "--store") == 0 && i + 1 < argc) {
            snprintf(o->store_path, sizeof(o->store_path), "%s", argv[++i]);
        } else if (strcmp(a, "--snap") == 0 && i + 1 < argc) {
            snprintf(o->snap_path, sizeof(o->snap_path), "%s", argv[++i]);
        } else if (strcmp(a, "--keys") == 0 && i + 1 < argc) {
            snprintf(o->keys, sizeof(o->keys), "%s", argv[++i]);
        } else if (strcmp(a, "--chan-send") == 0 && i + 1 < argc) {
            snprintf(o->chan_send, sizeof(o->chan_send), "%s", argv[++i]);
        } else if (strcmp(a, "--size") == 0 && i + 1 < argc) {
            if (!parse_size_arg(argv[++i], &o->req_w, &o->req_h)) {
                fprintf(stderr, "spell-native: invalid --size (expected WxH in 64..2048 x 64..1600)\n");
                return 0;
            }
        } else if (strcmp(a, "--frames") == 0 && i + 1 < argc) {
            o->frames = atoi(argv[++i]);
            if (o->frames < 1) o->frames = 1;
        } else if (strcmp(a, "--fuel") == 0 && i + 1 < argc) {
            o->fuel = strtoull(argv[++i], NULL, 10);
            if (o->fuel < 1) o->fuel = 1;
        } else if (a[0] != '-' && !o->target) {
            o->target = a;
        } else {
            fprintf(stderr, "spell-native: unknown option '%s'\n", a);
            return 0;
        }
    }
    if (!o->target) {
        fprintf(stderr, "spell-native: missing target (<file.wasm|file.spell|/c/<sha256>>)\n");
        return 0;
    }
    if (!o->headless && (!getenv("DISPLAY") || !getenv("DISPLAY")[0])) {
        o->headless = 1;
    }
    if (o->headless && o->frames < 0) o->frames = 60;
    return 1;
}

static uint8_t *load_target_wasm(const CliOpts *o, char app_sha256[65], size_t *wasm_len_out,
                                 char *err_buf, size_t err_cap) {
    *wasm_len_out = 0;
    app_sha256[0] = '\0';

    /* Case 1: /c/<sha256> or bare 64-hex hash */
    const char *hash_part = NULL;
    if (strncmp(o->target, "/c/", 3) == 0 && is_hex64(o->target + 3)) {
        hash_part = o->target + 3;
    } else if (is_hex64(o->target)) {
        hash_part = o->target;
    }

    if (hash_part) {
        snprintf(app_sha256, 65, "%s", hash_part);
        char cas_dir[PATH_MAX], cas_path[PATH_MAX];
        if (!ensure_safe_data_dir(cas_dir, "cas")) {
            snprintf(err_buf, err_cap, "E_UNSAFE_DIR: unsafe or unwritable cas directory");
            return NULL;
        }
        if (snprintf(cas_path, sizeof(cas_path), "%s/%s", cas_dir, hash_part) >= (int)sizeof(cas_path)) {
            snprintf(err_buf, err_cap, "cas path too long");
            return NULL;
        }

        size_t slen = 0;
        uint8_t *src = read_file_capped_nofollow(cas_path, HTTP_MAX_BODY_BYTES, &slen);
        if (src) {
            char got_sha[65];
            if (!spell_sha256_hex(src, slen, got_sha) || strcmp(got_sha, hash_part) != 0) {
                free(src);
                src = NULL;
                unlink(cas_path);
            }
        }
        if (!src) {
            if (o->offline) {
                snprintf(err_buf, err_cap, "E_OFFLINE: /c/%s not in local cache", hash_part);
                return NULL;
            }
            char url[1024];
            snprintf(url, sizeof(url), "%s/blob/%s", o->remote, hash_part);
            int status = 0;
            if (!ws_http_get(url, &src, &slen, HTTP_MAX_BODY_BYTES, &status, err_buf, err_cap)) {
                return NULL;
            }
            if (status != 200 || !src) {
                free(src);
                snprintf(err_buf, err_cap, "HTTP %d fetching %.180s", status, url);
                return NULL;
            }
            char got_sha[65];
            if (!spell_sha256_hex(src, slen, got_sha) || strcmp(got_sha, hash_part) != 0) {
                free(src);
                snprintf(err_buf, err_cap, "E_INTEGRITY: SHA-256 mismatch for /c/%s", hash_part);
                return NULL;
            }
            (void)write_file_atomic(cas_path, src, slen, 0600);
        }
        if (is_wasm_module(src, slen)) {
            *wasm_len_out = slen;
            return src;
        }
        uint8_t *built = build_spell_wasm(src, slen, wasm_len_out, err_buf, err_cap);
        free(src);
        return built;
    }

    /* Case 2: local file (.wasm direct OR .spell cached compile) */
    size_t flen = 0;
    uint8_t *raw = read_file_capped(o->target, MAX_WASM_FILE_BYTES, &flen);
    if (!raw) {
        snprintf(err_buf, err_cap, "cannot read target file '%s'", o->target);
        return NULL;
    }
    (void)spell_sha256_hex(raw, flen, app_sha256);

    /* Direct .wasm execution (or explicit .wasm filename even if malformed for fuzzing) */
    size_t tlen = strlen(o->target);
    int is_wasm_ext = (tlen >= 5 && strcmp(o->target + tlen - 5, ".wasm") == 0);
    if (is_wasm_ext || is_wasm_module(raw, flen)) {
        *wasm_len_out = flen;
        return raw;
    }

    uint8_t *built = build_spell_wasm(raw, flen, wasm_len_out, err_buf, err_cap);
    free(raw);
    return built;
}

int main(int argc, char **argv) {
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_DFL);  /* an inherited `SIG_IGN` hides the exit code of the compiler */

    CliOpts opts;
    if (!parse_cli(argc, argv, &opts)) return 1;
    if (opts.help) { print_usage(); return 0; }

    char err[256] = { 0 };
    char app_sha[65] = { 0 };
    size_t wasm_len = 0;
    uint8_t *wasm_bytes = load_target_wasm(&opts, app_sha, &wasm_len, err, sizeof(err));
    if (!wasm_bytes) {
        fprintf(stderr, "spell-native: %s\n", err[0] ? err : "failed to load target");
        return 1;
    }

    WasmStatus vst = WASM_OK;
    WasmVM *vm = wasm_vm_create_with_fuel(wasm_bytes, wasm_len, opts.fuel, &vst, err, sizeof(err));
    free(wasm_bytes);
    if (!vm) {
        fprintf(stderr, "spell-native: TRAP %s (%s)\n", wasm_status_name(vst), err);
        return 2;
    }
    wasm_vm_set_fuel(vm, opts.fuel);

    SpellApp app;
    memset(&app, 0, sizeof(app));
    app.vm = vm;
    app.offline = opts.offline;
    app.fuel_per_call = opts.fuel;
    snprintf(app.remote, sizeof(app.remote), "%s", opts.remote);
    if (opts.topic_override[0]) {
        snprintf(app.chan_topic, sizeof(app.chan_topic), "%s", opts.topic_override);
    } else {
        snprintf(app.chan_topic, sizeof(app.chan_topic), "app:%s", app_sha);
    }
    resolve_abi(vm, &app.abi);

    /* Non-c-wasm raw WASM execution mode (for unit/fuzz modules exporting main/test/_start) */
    if (app.abi.render < 0 || app.abi.get_fb < 0) {
        int32_t entry = wasm_vm_find_func(vm, "test");
        if (entry < 0) entry = wasm_vm_find_func(vm, "main");
        if (entry < 0) entry = wasm_vm_find_func(vm, "_start");
        if (entry < 0) {
            fprintf(stderr, "spell-native: module exports neither render/get_fb nor test/main/_start\n");
            wasm_vm_destroy(vm);
            return 2;
        }
        uint64_t ret = 0;
        vst = wasm_vm_call(vm, entry, NULL, 0, &ret);
        if (vst != WASM_OK) {
            fprintf(stderr, "spell-native: TRAP %s (%s)\n", wasm_status_name(vst), wasm_vm_last_error(vm));
            wasm_vm_destroy(vm);
            return 2;
        }
        printf("spell-native: raw-wasm ok ret=%lld\n", (long long)(int64_t)ret);
        wasm_vm_destroy(vm);
        return 0;
    }

    /* Setup framebuffer geometry matching c-wasm.spell */
    int32_t fb_ptr_i = 0, fb_cap_i = 4194304;
    if ((vst = wasm_vm_call0(vm, app.abi.get_fb, &fb_ptr_i)) != WASM_OK) goto trap_fail;
    if (app.abi.fb_bytes >= 0) {
        if ((vst = wasm_vm_call0(vm, app.abi.fb_bytes, &fb_cap_i)) != WASM_OK) goto trap_fail;
        app.fb_cap = fb_cap_i > 0 ? (uint32_t)fb_cap_i : 0u;
    } else {
        app.fb_cap = 4194304u;
    }
    app.fb_ptr = (uint32_t)fb_ptr_i;
    app.fw = 640;
    app.fh = 400;

    if (app.abi.frame_w >= 0) {
        int32_t rw = 0;
        if ((vst = wasm_vm_call0(vm, app.abi.frame_w, &rw)) != WASM_OK) goto trap_fail;
        if (rw <= 0) {
            app.auto_vp = 1;
            fit_viewport(opts.req_w, opts.req_h, &app.fw, &app.fh);
        } else {
            app.fw = rw;
            if (app.abi.frame_h >= 0) {
                int32_t rh = 400;
                if ((vst = wasm_vm_call0(vm, app.abi.frame_h, &rh)) != WASM_OK) goto trap_fail;
                app.fh = rh;
            }
        }
    } else if (app.abi.frame_h >= 0) {
        int32_t rh = 400;
        if ((vst = wasm_vm_call0(vm, app.abi.frame_h, &rh)) != WASM_OK) goto trap_fail;
        app.fh = rh;
    }

    if (app.fw < 1 || app.fw > 2048 || app.fh < 1 || app.fh > 1600) {
        fprintf(stderr, "spell-native: E_FRAME_DIM framebuffer %dx%d out of allowed 1..2048 x 1..1600 range\n",
                app.fw, app.fh);
        wasm_vm_destroy(vm);
        return 2;
    }
    size_t mem_sz = 0;
    (void)wasm_vm_mem_ptr(vm, &mem_sz);
    uint64_t fb_need = (uint64_t)app.fw * (uint64_t)app.fh * 4ULL;
    if (fb_need > (uint64_t)app.fb_cap ||
        (uint64_t)app.fb_ptr + fb_need > (uint64_t)mem_sz) {
        fprintf(stderr, "spell-native: E_WASM_OOB framebuffer %dx%d exceeds fb_bytes/memory\n", app.fw, app.fh);
        wasm_vm_destroy(vm);
        return 2;
    }

    /* Resolve default store path safely if --store not provided */
    if (!opts.store_path[0]) {
        char data_dir[PATH_MAX];
        if (!ensure_safe_data_dir(data_dir, NULL) ||
            snprintf(opts.store_path, sizeof(opts.store_path), "%s/store.json", data_dir) >= (int)sizeof(opts.store_path)) {
            fprintf(stderr, "spell-native: E_UNSAFE_DIR: unsafe or unwritable data directory for store.json\n");
            wasm_vm_destroy(vm);
            return 1;
        }
    }

    /* Load 0600 persistent local store into WASM `_st_buf` BEFORE init() */
    store_load(&app.store, opts.store_path, app_sha);
    if (app.abi.st_buf_ptr >= 0 && app.abi.st_set_len >= 0) {
        int32_t sptr = 0;
        if ((vst = wasm_vm_call0(vm, app.abi.st_buf_ptr, &sptr)) != WASM_OK) goto trap_fail;
        uint8_t *packed = (uint8_t *)malloc(STORE_MAX_NS_BYTES);
        if (packed) {
            size_t plen = store_pack_ns(&app.store, packed, 65534u);
            if (plen > 0 && wasm_vm_mem_write(vm, (uint32_t)sptr, packed, plen)) {
                (void)wasm_vm_call1(vm, app.abi.st_set_len, (int32_t)plen, NULL);
            } else {
                (void)wasm_vm_call1(vm, app.abi.st_set_len, 0, NULL);
            }
            free(packed);
        }
    }

    /* Connect live RFC 6455 WebSocket if online */
    char eff_ws[640] = { 0 };
    if (!opts.offline) {
        if (opts.ws_url[0]) {
            snprintf(eff_ws, sizeof(eff_ws), "%s", opts.ws_url);
        } else if (opts.remote[0]) {
            uint8_t mid[8];
            (void)spell_rand_bytes(mid, sizeof(mid));
            const char *scheme = (strncmp(opts.remote, "https://", 8) == 0) ? "wss://" : "ws://";
            const char *rest = (strncmp(opts.remote, "https://", 8) == 0) ? (opts.remote + 8) :
                               (strncmp(opts.remote, "http://", 7) == 0 ? (opts.remote + 7) : opts.remote);
            snprintf(eff_ws, sizeof(eff_ws), "%s%.512s/ws?m=%02x%02x%02x%02x%02x%02x%02x%02x",
                     scheme, rest, mid[0], mid[1], mid[2], mid[3], mid[4], mid[5], mid[6], mid[7]);
        }
    }
    if (eff_ws[0]) {
        char wserr[256] = { 0 };
        app.ws = ws_connect(eff_ws, 3000, wserr, sizeof(wserr));
        if (app.ws) {
            (void)ws_send_chan_join(app.ws, app.chan_topic);
            if (opts.chan_send[0]) {
                if (ws_send_chan_msg(app.ws, app.chan_topic, opts.chan_send)) app.chan_tx++;
            }
        } else if (opts.ws_url[0]) {
            fprintf(stderr, "spell-native: ws connect warning (%s): %s\n", eff_ws, wserr);
        }
    }

    if (app.abi.ch_set_avail >= 0) {
        (void)wasm_vm_call1(vm, app.abi.ch_set_avail, ws_is_open(app.ws) ? 1 : 0, NULL);
    }
    if (app.abi.net_set_avail >= 0) {
        (void)wasm_vm_call1(vm, app.abi.net_set_avail, opts.offline ? 0 : 1, NULL);
    }
    if (app.abi.ckit_set_dim >= 0) {
        if ((vst = wasm_vm_call2(vm, app.abi.ckit_set_dim, app.fw, app.fh, NULL)) != WASM_OK) goto trap_fail;
    }
    if (app.abi.ckit_seed >= 0) {
        uint32_t sd = 0;
        (void)spell_rand_bytes((uint8_t *)&sd, sizeof(sd));
        sd &= 0x7FFFFFFFu;
        if (sd == 0) sd = 246353424u;
        if ((vst = wasm_vm_call1(vm, app.abi.ckit_seed, (int32_t)sd, NULL)) != WASM_OK) goto trap_fail;
    }
    if (app.abi.init >= 0) {
        wasm_vm_set_fuel(vm, app.fuel_per_call);
        if ((vst = wasm_vm_call0(vm, app.abi.init, NULL)) != WASM_OK) goto trap_fail;
        if ((vst = drain_side_effects(&app)) != WASM_OK) goto trap_fail;
    }

    X11Win xwin;
    memset(&xwin, 0, sizeof(xwin));
    int windowed = 0;
    if (!opts.headless) {
        if (x11_open(&xwin, app.fw, app.fh, "SPELL")) {
            windowed = 1;
        } else {
            fprintf(stderr, "spell-native: XOpenDisplay failed, falling back to headless\n");
            opts.headless = 1;
            if (opts.frames < 0) opts.frames = 60;
        }
    }

    /* Schedule --keys injection cleanly across the first half of the run */
    size_t n_keys = strlen(opts.keys);
    size_t next_key = 0;
    int key_start = 4;
    int key_stride = 5;
    if (opts.frames > 0 && n_keys > 0) {
        int budget = (opts.frames * 6) / 10;
        if (budget < (int)n_keys) budget = (int)n_keys;
        key_start = opts.frames >= 16 ? 4 : 1;
        int span = budget - key_start;
        if (span < (int)n_keys) span = (int)n_keys;
        key_stride = span / (int)n_keys;
        if (key_stride < 1) key_stride = 1;
        if (key_stride > 6) key_stride = 6;
    }

    uint64_t total_wasm_ns = 0;
    int rendered_frames = 0;

    for (int frame = 0; !g_stop && (opts.frames < 0 || frame < opts.frames); frame++) {
        uint64_t ft0 = mono_ns();

        /* 1. Pump inbound RFC 6455 WebSocket frames */
        if (ws_is_open(app.ws)) {
            int wait_ms = (opts.headless && !windowed) ? 4 : 0;
            (void)ws_poll(app.ws, wait_ms, on_ws_message, &app);
        }

        /* 2. Pump native X11 window events */
        if (windowed) {
            while (XPending(xwin.dpy) > 0) {
                XEvent ev;
                XNextEvent(xwin.dpy, &ev);
                if (ev.type == ClientMessage && (Atom)ev.xclient.data.l[0] == xwin.wm_delete) {
                    g_stop = 1;
                    break;
                } else if (ev.type == KeyPress) {
                    char buf[8] = { 0 };
                    KeySym ks = NoSymbol;
                    int n = XLookupString(&ev.xkey, buf, (int)sizeof(buf) - 1, &ks, NULL);
                    int ch = (n > 0 && (unsigned char)buf[0] >= 32 && (unsigned char)buf[0] <= 126) ? (unsigned char)buf[0] : 0;
                    int code = keysym_to_code(ks, n > 0 ? buf[0] : 0);
                    int mods = ((ev.xkey.state & ShiftMask) ? 1 : 0) |
                               ((ev.xkey.state & ControlMask) ? 2 : 0) |
                               ((ev.xkey.state & Mod1Mask) ? 4 : 0);
                    if ((vst = dispatch_key_down(&app, code, ch, mods)) != WASM_OK) goto trap_fail_win;
                } else if (ev.type == KeyRelease && app.abi.on_key_up >= 0) {
                    char buf[8] = { 0 };
                    KeySym ks = NoSymbol;
                    int n = XLookupString(&ev.xkey, buf, (int)sizeof(buf) - 1, &ks, NULL);
                    int code = keysym_to_code(ks, n > 0 ? buf[0] : 0);
                    if (code > 0) {
                        wasm_vm_set_fuel(vm, app.fuel_per_call);
                        if ((vst = wasm_vm_call1(vm, app.abi.on_key_up, code, NULL)) != WASM_OK) goto trap_fail_win;
                    }
                } else if (ev.type == ButtonPress || ev.type == ButtonRelease || ev.type == MotionNotify) {
                    int ac = (ev.type == ButtonPress) ? 1 : (ev.type == MotionNotify ? 2 : 3);
                    int btn = 0, vx = 0, vy = 0;
                    if (ev.type == MotionNotify) {
                        vx = ev.xmotion.x; vy = ev.xmotion.y;
                        btn = (ev.xmotion.state & Button1Mask) ? 0 : ((ev.xmotion.state & Button3Mask) ? 2 : 0);
                    } else {
                        vx = ev.xbutton.x; vy = ev.xbutton.y;
                        btn = (ev.xbutton.button > 0) ? (int)(ev.xbutton.button - 1) : 0;
                    }
                    if (app.abi.ckit_mouse >= 0) {
                        wasm_vm_set_fuel(vm, app.fuel_per_call);
                        if ((vst = wasm_vm_call4(vm, app.abi.ckit_mouse, ac, btn, vx, vy, NULL)) != WASM_OK) goto trap_fail_win;
                        if (ac == 1 || ac == 3) app.need_ckit_end = 1;
                    }
                    if (app.abi.on_mouse_btn >= 0) {
                        wasm_vm_set_fuel(vm, app.fuel_per_call);
                        if ((vst = wasm_vm_call4(vm, app.abi.on_mouse_btn, ac, btn, vx, vy, NULL)) != WASM_OK) goto trap_fail_win;
                    }
                    if (app.abi.on_mouse >= 0) {
                        wasm_vm_set_fuel(vm, app.fuel_per_call);
                        if ((vst = wasm_vm_call3(vm, app.abi.on_mouse, ac, vx, vy, NULL)) != WASM_OK) goto trap_fail_win;
                    }
                    if (ac != 2 || app.abi.on_mouse >= 0 || app.abi.on_mouse_btn >= 0) {
                        if ((vst = drain_side_effects(&app)) != WASM_OK) goto trap_fail_win;
                    }
                } else if (ev.type == ConfigureNotify && app.auto_vp) {
                    int nw = 0, nh = 0;
                    fit_viewport(ev.xconfigure.width, ev.xconfigure.height, &nw, &nh);
                    if (nw != app.fw || nh != app.fh) {
                        uint64_t need = (uint64_t)nw * (uint64_t)nh * 4ULL;
                        (void)wasm_vm_mem_ptr(vm, &mem_sz);
                        if (need <= app.fb_cap && (uint64_t)app.fb_ptr + need <= (uint64_t)mem_sz) {
                            app.fw = nw;
                            app.fh = nh;
                            if (app.abi.ckit_set_dim >= 0) (void)wasm_vm_call2(vm, app.abi.ckit_set_dim, nw, nh, NULL);
                            if (app.abi.on_resize >= 0) (void)wasm_vm_call2(vm, app.abi.on_resize, nw, nh, NULL);
                            if ((vst = drain_side_effects(&app)) != WASM_OK) goto trap_fail_win;
                        }
                    }
                }
            }
            if (g_stop) break;
        }

        /* 3. Inject scheduled --keys input */
        if (next_key < n_keys && frame >= key_start && ((frame - key_start) % key_stride) == 0) {
            unsigned char ch = (unsigned char)opts.keys[next_key++];
            int code = char_to_cwasm_code(ch);
            if ((vst = dispatch_key_down(&app, code, (ch >= 32 && ch <= 126) ? (int)ch : 0, 0)) != WASM_OK) {
                goto trap_fail_win;
            }
        }

        /* 4. Execute tick() + render(frame) strictly timed in pure C */
        uint64_t wt0 = mono_ns();
        if (app.abi.tick >= 0) {
            wasm_vm_set_fuel(vm, app.fuel_per_call);
            if ((vst = wasm_vm_call0(vm, app.abi.tick, NULL)) != WASM_OK) goto trap_fail_win;
        }
        wasm_vm_set_fuel(vm, app.fuel_per_call);
        if ((vst = wasm_vm_call1(vm, app.abi.render, frame, NULL)) != WASM_OK) goto trap_fail_win;
        if (app.need_ckit_end && app.abi.ckit_end_frame >= 0) {
            app.need_ckit_end = 0;
            wasm_vm_set_fuel(vm, app.fuel_per_call);
            if ((vst = wasm_vm_call0(vm, app.abi.ckit_end_frame, NULL)) != WASM_OK) goto trap_fail_win;
        }
        if ((vst = drain_side_effects(&app)) != WASM_OK) goto trap_fail_win;
        total_wasm_ns += (mono_ns() - wt0);
        rendered_frames++;

        /* 5. Present framebuffer to X11 window at 60 Hz */
        if (windowed) {
            uint8_t *mptr = wasm_vm_mem_ptr(vm, &mem_sz);
            uint64_t need = (uint64_t)app.fw * (uint64_t)app.fh * 4ULL;
            if (mptr && (uint64_t)app.fb_ptr + need <= (uint64_t)mem_sz) {
                x11_present(&xwin, mptr + app.fb_ptr, app.fw, app.fh);
            }
            uint64_t elapsed = mono_ns() - ft0;
            if (elapsed < 16666667ULL) sleep_ns(16666667ULL - elapsed);
        }
    }

    /* Final snapshot if --snap specified */
    if (opts.snap_path[0]) {
        uint8_t *mptr = wasm_vm_mem_ptr(vm, &mem_sz);
        uint64_t need = (uint64_t)app.fw * (uint64_t)app.fh * 4ULL;
        if (!mptr || (uint64_t)app.fb_ptr + need > (uint64_t)mem_sz ||
            !save_png_rgba32(opts.snap_path, mptr + app.fb_ptr, app.fw, app.fh)) {
            fprintf(stderr, "spell-native: failed to save PNG snapshot '%s'\n", opts.snap_path);
            x11_close(&xwin);
            ws_close(app.ws);
            store_free(&app.store);
            wasm_vm_destroy(vm);
            return 1;
        }
    }

    (void)store_flush(&app.store);
    double ms_per_frame = rendered_frames > 0 ? ((double)total_wasm_ns / 1e6) / (double)rendered_frames : 0.0;
    printf("spell-native: %dx%d frames=%d wasm_ms_per_frame=%.3f ws=%s chan_tx=%d chan_rx=%d topic=%s\n",
           app.fw, app.fh, rendered_frames, ms_per_frame,
           ws_is_open(app.ws) ? "open" : "off", app.chan_tx, app.chan_rx, app.chan_topic);

    x11_close(&xwin);
    ws_close(app.ws);
    store_free(&app.store);
    wasm_vm_destroy(vm);
    return 0;

trap_fail_win:
    x11_close(&xwin);
trap_fail:
    fprintf(stderr, "spell-native: TRAP %s (%s)\n", wasm_status_name(vst), wasm_vm_last_error(vm));
    ws_close(app.ws);
    store_free(&app.store);
    wasm_vm_destroy(vm);
    return 2;
}
