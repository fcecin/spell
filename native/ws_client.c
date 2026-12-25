/*
 * ws_client.c — Pure-C99 POSIX + OpenSSL HTTPS & RFC 6455 WebSocket Client
 *
 * - IPv4-first getaddrinfo resolution with AF_INET6 fallback
 * - OpenSSL TLS 1.2+ with SNI (SSL_set_tlsext_host_name), SSL_VERIFY_PEER,
 *   system default CA paths, and strict hostname verification (SSL_set1_host)
 * - Capped HTTP/1.1 GET/POST (supports Content-Length, chunked, EOF; 256 KiB cap)
 * - Non-blocking RFC 6455 WebSocket (client masking, ping/pong, close, text frames <= 64 KiB)
 */

#include "ws_client.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define WS_RX_CAP     131072u
#define WS_FRAG_CAP   65536u
#define HTTP_HDR_CAP  16384u

typedef struct {
    int  is_tls;
    int  is_ws;
    char host[256];
    char port[16];
    char path[1024];
} ParsedUrl;

typedef struct {
    int      fd;
    SSL_CTX *ctx;
    SSL     *ssl;
} NetConn;

struct WsClient {
    NetConn  conn;
    int      open;
    int      want_write;
    uint8_t *rx;
    size_t   rx_len;
    size_t   rx_cap;
    uint8_t *frag;
    size_t   frag_len;
    int      frag_opcode;
};

static void set_ebuf(char *buf, size_t cap, const char *fmt, ...) {
    if (!buf || cap == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int spell_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    unsigned char digest[32];
    unsigned int dlen = 0;
    if (!EVP_Digest(data ? data : (const uint8_t *)"", len, digest, &dlen, EVP_sha256(), NULL) || dlen != 32u) {
        out_hex[0] = '\0';
        return 0;
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2]     = hex[(digest[i] >> 4) & 0x0F];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    out_hex[64] = '\0';
    return 1;
}

int spell_rand_bytes(uint8_t *out, size_t len) {
    if (!out || len == 0) return 1;
    return RAND_bytes(out, (int)len) == 1;
}

static size_t b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        if (o + 4 >= out_cap) break;
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < in_len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < in_len) v |= (uint32_t)in[i + 2];
        out[o++] = tab[(v >> 18) & 63u];
        out[o++] = tab[(v >> 12) & 63u];
        out[o++] = (i + 1 < in_len) ? tab[(v >> 6) & 63u] : '=';
        out[o++] = (i + 2 < in_len) ? tab[v & 63u] : '=';
    }
    if (o < out_cap) out[o] = '\0';
    return o;
}

static int has_crlf_or_ctrl(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F) return 1;
    }
    return 0;
}

static int has_bad_url_char(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c == 0x7F || c == '#') return 1;
    }
    return 0;
}

static int valid_http_method(const char *m) {
    if (!m || !m[0]) return 0;
    size_t len = strlen(m);
    if (len > 32u) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)m[i];
        if (c <= 0x20 || c == 0x7F) return 0;
        if (!(isalnum(c) || c == '-' || c == '_')) return 0;
    }
    return 1;
}

static int parse_url(const char *url, ParsedUrl *out, char *err_buf, size_t err_cap) {
    memset(out, 0, sizeof(*out));
    if (!url || !url[0]) {
        set_ebuf(err_buf, err_cap, "empty URL");
        return 0;
    }
    size_t url_len = strlen(url);
    if (has_bad_url_char(url, url_len)) {
        set_ebuf(err_buf, err_cap, "invalid control/space/fragment character in URL");
        return 0;
    }
    const char *p = NULL;
    if (strncmp(url, "https://", 8) == 0) {
        out->is_tls = 1; out->is_ws = 0; p = url + 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        out->is_tls = 0; out->is_ws = 0; p = url + 7;
    } else if (strncmp(url, "wss://", 6) == 0) {
        out->is_tls = 1; out->is_ws = 1; p = url + 6;
    } else if (strncmp(url, "ws://", 5) == 0) {
        out->is_tls = 0; out->is_ws = 1; p = url + 5;
    } else {
        set_ebuf(err_buf, err_cap, "unsupported URL scheme");
        return 0;
    }

    const char *slash = strchr(p, '/');
    const char *qmark = strchr(p, '?');
    const char *auth_end = p + strlen(p);
    if (slash && slash < auth_end) auth_end = slash;
    if (qmark && qmark < auth_end) auth_end = qmark;

    size_t auth_len = (size_t)(auth_end - p);
    if (auth_len == 0 || auth_len >= sizeof(out->host)) {
        set_ebuf(err_buf, err_cap, "invalid URL authority");
        return 0;
    }
    if (memchr(p, '@', auth_len) != NULL || has_crlf_or_ctrl(p, auth_len)) {
        set_ebuf(err_buf, err_cap, "invalid characters in URL authority");
        return 0;
    }

    const char *host_start = p;
    const char *host_end = auth_end;
    const char *port_start = NULL;

    if (*p == '[') {
        const char *rb = (const char *)memchr(p, ']', auth_len);
        if (!rb) { set_ebuf(err_buf, err_cap, "unclosed IPv6 literal"); return 0; }
        host_start = p + 1;
        host_end = rb;
        if (rb + 1 < auth_end) {
            if (rb[1] != ':') { set_ebuf(err_buf, err_cap, "invalid IPv6 port"); return 0; }
            port_start = rb + 2;
        }
    } else {
        const char *colon = (const char *)memchr(p, ':', auth_len);
        if (colon) {
            host_end = colon;
            port_start = colon + 1;
        }
    }

    size_t hlen = (size_t)(host_end - host_start);
    if (hlen == 0 || hlen >= sizeof(out->host)) {
        set_ebuf(err_buf, err_cap, "invalid host");
        return 0;
    }
    memcpy(out->host, host_start, hlen);
    out->host[hlen] = '\0';

    if (port_start) {
        size_t plen = (size_t)(auth_end - port_start);
        if (plen == 0 || plen >= sizeof(out->port)) {
            set_ebuf(err_buf, err_cap, "invalid port");
            return 0;
        }
        for (size_t i = 0; i < plen; i++) {
            if (!isdigit((unsigned char)port_start[i])) {
                set_ebuf(err_buf, err_cap, "non-numeric port");
                return 0;
            }
        }
        memcpy(out->port, port_start, plen);
        out->port[plen] = '\0';
    } else {
        snprintf(out->port, sizeof(out->port), "%s", out->is_tls ? "443" : "80");
    }

    if (*auth_end == '\0') {
        snprintf(out->path, sizeof(out->path), "/");
    } else {
        size_t path_len = strlen(auth_end);
        if (path_len + 2 >= sizeof(out->path) || has_crlf_or_ctrl(auth_end, path_len)) {
            set_ebuf(err_buf, err_cap, "invalid URL path");
            return 0;
        }
        if (*auth_end == '?') {
            out->path[0] = '/';
            memcpy(out->path + 1, auth_end, path_len + 1);
        } else {
            memcpy(out->path, auth_end, path_len + 1);
        }
    }
    return 1;
}

static int set_nonblock(int fd, int nb) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return 0;
    if (nb) fl |= O_NONBLOCK;
    else fl &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, fl) == 0;
}

static int connect_addr_timeout(const struct addrinfo *ai, int timeout_ms) {
    int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) return -1;
    set_nonblock(fd, 1);
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc < 0) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0) {
            close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0 || so_err != 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

static void net_close(NetConn *c) {
    if (!c) return;
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ctx) {
        SSL_CTX_free(c->ctx);
        c->ctx = NULL;
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

static int net_connect(const ParsedUrl *u, int timeout_ms, NetConn *c, char *err_buf, size_t err_cap) {
    c->fd = -1;
    c->ctx = NULL;
    c->ssl = NULL;
    if (timeout_ms <= 0) timeout_ms = 5000;

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(u->host, u->port, &hints, &res);
    if (gai != 0 || !res) {
        set_ebuf(err_buf, err_cap, "DNS failed for %s: %s", u->host, gai_strerror(gai));
        return 0;
    }

    int fd = -1;
    /* Pass 1: IPv4-first so hosts without IPv6 never stall */
    for (struct addrinfo *ai = res; ai && fd < 0; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET) fd = connect_addr_timeout(ai, timeout_ms);
    }
    /* Pass 2: IPv6 fallback */
    for (struct addrinfo *ai = res; ai && fd < 0; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET6) fd = connect_addr_timeout(ai, timeout_ms);
    }
    freeaddrinfo(res);

    if (fd < 0) {
        set_ebuf(err_buf, err_cap, "TCP connect failed to %s:%s", u->host, u->port);
        return 0;
    }
    c->fd = fd;

    if (u->is_tls) {
        c->ctx = SSL_CTX_new(TLS_client_method());
        if (!c->ctx) {
            set_ebuf(err_buf, err_cap, "SSL_CTX_new failed");
            net_close(c);
            return 0;
        }
        if (SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION) != 1) {
            set_ebuf(err_buf, err_cap, "SSL_CTX_set_min_proto_version failed");
            net_close(c);
            return 0;
        }
        if (SSL_CTX_set_default_verify_paths(c->ctx) != 1) {
            set_ebuf(err_buf, err_cap, "SSL_CTX_set_default_verify_paths failed");
            net_close(c);
            return 0;
        }
        SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);

        c->ssl = SSL_new(c->ctx);
        if (!c->ssl) {
            set_ebuf(err_buf, err_cap, "SSL_new failed");
            net_close(c);
            return 0;
        }
        struct in_addr ipv4;
        struct in6_addr ipv6;
        int is_ip = (inet_pton(AF_INET, u->host, &ipv4) == 1) ||
                    (inet_pton(AF_INET6, u->host, &ipv6) == 1);
        if (is_ip) {
            /* RFC 6066: skip SNI for IP literals; verify IP SAN strictly */
            X509_VERIFY_PARAM *vp = SSL_get0_param(c->ssl);
            if (!vp || X509_VERIFY_PARAM_set1_ip_asc(vp, u->host) != 1) {
                set_ebuf(err_buf, err_cap, "X509_VERIFY_PARAM_set1_ip_asc failed");
                net_close(c);
                return 0;
            }
        } else {
            if (SSL_set_tlsext_host_name(c->ssl, u->host) != 1) {
                set_ebuf(err_buf, err_cap, "SSL_set_tlsext_host_name failed");
                net_close(c);
                return 0;
            }
            if (SSL_set1_host(c->ssl, u->host) != 1) {
                set_ebuf(err_buf, err_cap, "SSL_set1_host failed");
                net_close(c);
                return 0;
            }
        }
        if (SSL_set_fd(c->ssl, c->fd) != 1) {
            set_ebuf(err_buf, err_cap, "SSL_set_fd failed");
            net_close(c);
            return 0;
        }

        uint64_t deadline = mono_ms() + (uint64_t)timeout_ms;
        for (;;) {
            int rc = SSL_connect(c->ssl);
            if (rc == 1) break;
            int serr = SSL_get_error(c->ssl, rc);
            if (serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) {
                uint64_t now = mono_ms();
                if (now >= deadline) {
                    set_ebuf(err_buf, err_cap, "TLS handshake timeout");
                    net_close(c);
                    return 0;
                }
                struct pollfd pfd;
                pfd.fd = c->fd;
                pfd.events = (serr == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
                pfd.revents = 0;
                if (poll(&pfd, 1, (int)(deadline - now)) <= 0) {
                    set_ebuf(err_buf, err_cap, "TLS handshake poll timeout");
                    net_close(c);
                    return 0;
                }
                continue;
            }
            unsigned long ecode = ERR_get_error();
            char ebuf[128];
            ERR_error_string_n(ecode, ebuf, sizeof(ebuf));
            set_ebuf(err_buf, err_cap, "TLS handshake failed: %s", ebuf);
            net_close(c);
            return 0;
        }
    }
    return 1;
}

static int net_write_all(NetConn *c, const uint8_t *data, size_t len, int timeout_ms) {
    size_t sent = 0;
    uint64_t deadline = mono_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 5000);
    while (sent < len) {
        int want = POLLOUT;
        ssize_t n;
        if (c->ssl) {
            int rc = SSL_write(c->ssl, data + sent, (int)(len - sent));
            if (rc > 0) { sent += (size_t)rc; continue; }
            int serr = SSL_get_error(c->ssl, rc);
            if (serr == SSL_ERROR_WANT_READ) want = POLLIN;
            else if (serr == SSL_ERROR_WANT_WRITE) want = POLLOUT;
            else return 0;
        } else {
            n = send(c->fd, data + sent, len - sent, MSG_NOSIGNAL);
            if (n > 0) { sent += (size_t)n; continue; }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) want = POLLOUT;
            else return 0;
        }
        uint64_t now = mono_ms();
        if (now >= deadline) return 0;
        struct pollfd pfd = { c->fd, (short)want, 0 };
        if (poll(&pfd, 1, (int)(deadline - now)) <= 0) return 0;
    }
    return 1;
}

/* Returns >0 bytes read, 0 on clean EOF, -1 on want-read/EAGAIN, -2 on want-write, -3 on fatal error */
static ssize_t net_read_nb(NetConn *c, uint8_t *buf, size_t cap) {
    if (c->ssl) {
        int icap = (cap > (size_t)INT_MAX) ? INT_MAX : (int)cap;
        int rc = SSL_read(c->ssl, buf, icap);
        if (rc > 0) return rc;
        int serr = SSL_get_error(c->ssl, rc);
        if (serr == SSL_ERROR_ZERO_RETURN) return 0;
        if (serr == SSL_ERROR_WANT_READ) return -1;
        if (serr == SSL_ERROR_WANT_WRITE) return -2;
        return -3;
    }
    ssize_t n = recv(c->fd, buf, cap, 0);
    if (n > 0) return n;
    if (n == 0) return 0;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return -1;
    return -3;
}

static ssize_t net_read_timeout(NetConn *c, uint8_t *buf, size_t cap, uint64_t deadline) {
    for (;;) {
        ssize_t n = net_read_nb(c, buf, cap);
        if (n >= 0) return n;
        if (n == -3) return -3;
        uint64_t now = mono_ms();
        if (now >= deadline) return -1;
        short ev = (n == -2) ? POLLOUT : POLLIN;
        struct pollfd pfd = { c->fd, ev, 0 };
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr <= 0) return -1;
    }
}

/* ---- Case-insensitive Header Lookup ---- */

static int strncasecmp_c99(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb || ca == 0) return ca - cb;
    }
    return 0;
}

static const char *find_header_value_from(const char *hdrs, size_t hdr_len, size_t start_pos,
                                          const char *name, size_t *val_len_out, size_t *next_pos_out) {
    size_t nlen = strlen(name);
    size_t pos = start_pos;
    while (pos < hdr_len) {
        const char *nl = (const char *)memchr(hdrs + pos, '\n', hdr_len - pos);
        size_t line_end = nl ? (size_t)(nl - hdrs) : hdr_len;
        size_t next_pos = nl ? (line_end + 1) : hdr_len;
        size_t line_len = line_end - pos;
        if (line_len > 0 && hdrs[pos + line_len - 1] == '\r') line_len--;
        if (line_len > nlen && strncasecmp_c99(hdrs + pos, name, nlen) == 0 && hdrs[pos + nlen] == ':') {
            size_t vp = pos + nlen + 1;
            while (vp < pos + line_len && (hdrs[vp] == ' ' || hdrs[vp] == '\t')) vp++;
            size_t ve = pos + line_len;
            while (ve > vp && (hdrs[ve - 1] == ' ' || hdrs[ve - 1] == '\t')) ve--;
            *val_len_out = ve - vp;
            if (next_pos_out) *next_pos_out = next_pos;
            return hdrs + vp;
        }
        pos = next_pos;
    }
    return NULL;
}

static const char *find_header_value(const char *hdrs, size_t hdr_len, const char *name, size_t *val_len_out) {
    return find_header_value_from(hdrs, hdr_len, 0, name, val_len_out, NULL);
}

static void format_host_header(const ParsedUrl *u, char out[300]) {
    int default_port = (u->is_tls && strcmp(u->port, "443") == 0) ||
                       (!u->is_tls && strcmp(u->port, "80") == 0);
    int is_ipv6 = (strchr(u->host, ':') != NULL);
    if (is_ipv6) {
        if (default_port) snprintf(out, 300, "[%s]", u->host);
        else snprintf(out, 300, "[%s]:%s", u->host, u->port);
    } else {
        if (default_port) snprintf(out, 300, "%s", u->host);
        else snprintf(out, 300, "%s:%s", u->host, u->port);
    }
}

static int decode_chunked(const uint8_t *in, size_t in_len, size_t max_bytes,
                          uint8_t **out_buf, size_t *out_len) {
    uint8_t *buf = (uint8_t *)malloc(max_bytes + 1u);
    if (!buf) return 0;
    size_t pos = 0, out = 0;
    while (pos < in_len) {
        size_t sz = 0;
        int got_hex = 0;
        while (pos < in_len) {
            unsigned char c = in[pos];
            if (c >= '0' && c <= '9') { sz = (sz << 4) | (size_t)(c - '0'); got_hex = 1; pos++; }
            else if (c >= 'a' && c <= 'f') { sz = (sz << 4) | (size_t)(10 + c - 'a'); got_hex = 1; pos++; }
            else if (c >= 'A' && c <= 'F') { sz = (sz << 4) | (size_t)(10 + c - 'A'); got_hex = 1; pos++; }
            else break;
            if (sz > max_bytes) { free(buf); return 0; }
        }
        if (!got_hex) { free(buf); return 0; }
        while (pos < in_len && in[pos] != '\n') pos++;
        if (pos >= in_len) { free(buf); return 0; }
        pos++; /* skip \n */
        if (sz == 0) {
            buf[out] = 0;
            *out_buf = buf;
            *out_len = out;
            return 1;
        }
        if (sz > in_len - pos || sz > max_bytes - out) { free(buf); return 0; }
        memcpy(buf + out, in + pos, sz);
        out += sz;
        pos += sz;
        if (pos + 2 <= in_len && in[pos] == '\r' && in[pos + 1] == '\n') pos += 2;
        else if (pos < in_len && in[pos] == '\n') pos += 1;
    }
    free(buf);
    return 0;
}

/* ---- HTTP / HTTPS Client ---- */

int ws_http_request(const char *method, const char *url,
                    const uint8_t *req_body, size_t req_body_len,
                    const char *content_type,
                    uint8_t **resp_out, size_t *resp_len_out,
                    size_t max_bytes, int timeout_ms,
                    int *http_status_out, char *err_buf, size_t err_cap) {
    if (resp_out) *resp_out = NULL;
    if (resp_len_out) *resp_len_out = 0;
    if (http_status_out) *http_status_out = 0;
    if (max_bytes == 0 || max_bytes > HTTP_MAX_BODY_BYTES) max_bytes = HTTP_MAX_BODY_BYTES;
    if (timeout_ms <= 0) timeout_ms = 10000;

    ParsedUrl u;
    if (!parse_url(url, &u, err_buf, err_cap) || u.is_ws) {
        if (!err_buf || !err_buf[0]) set_ebuf(err_buf, err_cap, "expected http:// or https:// URL");
        return 0;
    }
    const char *eff_method = method ? method : ((req_body && req_body_len > 0) ? "POST" : "GET");
    if (!valid_http_method(eff_method)) {
        set_ebuf(err_buf, err_cap, "invalid HTTP method");
        return 0;
    }
    const char *eff_ct = content_type ? content_type : "application/json";
    if (strlen(eff_ct) > 256u || has_crlf_or_ctrl(eff_ct, strlen(eff_ct))) {
        set_ebuf(err_buf, err_cap, "invalid Content-Type header");
        return 0;
    }

    NetConn conn;
    if (!net_connect(&u, timeout_ms, &conn, err_buf, err_cap)) return 0;

    char req_hdr[2048];
    char host_hdr[300];
    format_host_header(&u, host_hdr);

    int hlen;
    if (req_body && req_body_len > 0) {
        hlen = snprintf(req_hdr, sizeof(req_hdr),
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: spell-native/1\r\n"
            "Accept-Encoding: identity\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %zu\r\n"
            "Connection: close\r\n\r\n",
            eff_method, u.path, host_hdr,
            eff_ct, req_body_len);
    } else {
        hlen = snprintf(req_hdr, sizeof(req_hdr),
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: spell-native/1\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n",
            eff_method, u.path, host_hdr);
    }
    if (hlen <= 0 || (size_t)hlen >= sizeof(req_hdr)) {
        set_ebuf(err_buf, err_cap, "HTTP request header overflow");
        net_close(&conn);
        return 0;
    }

    if (!net_write_all(&conn, (const uint8_t *)req_hdr, (size_t)hlen, timeout_ms) ||
        (req_body && req_body_len > 0 && !net_write_all(&conn, req_body, req_body_len, timeout_ms))) {
        set_ebuf(err_buf, err_cap, "HTTP write failed");
        net_close(&conn);
        return 0;
    }

    size_t raw_cap = HTTP_HDR_CAP + max_bytes + 4096u;
    uint8_t *raw = (uint8_t *)malloc(raw_cap + 1u);
    if (!raw) {
        set_ebuf(err_buf, err_cap, "HTTP OOM");
        net_close(&conn);
        return 0;
    }

    uint64_t deadline = mono_ms() + (uint64_t)timeout_ms;
    size_t raw_len = 0;
    size_t hdr_end = 0;
    int has_cl = 0;
    size_t content_length = 0;
    int is_chunked = 0;
    int status = 0;

    for (;;) {
        if (raw_len >= raw_cap) {
            set_ebuf(err_buf, err_cap, "E_FUEL: HTTP response exceeds %zu-byte cap", max_bytes);
            free(raw);
            net_close(&conn);
            return 0;
        }
        ssize_t n = net_read_timeout(&conn, raw + raw_len, raw_cap - raw_len, deadline);
        if (n < 0) {
            set_ebuf(err_buf, err_cap, "HTTP read error or timeout");
            free(raw);
            net_close(&conn);
            return 0;
        }
        if (n == 0) break;
        raw_len += (size_t)n;

        if (hdr_end == 0) {
            for (size_t i = 0; i + 3 < raw_len; i++) {
                if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
                    hdr_end = i + 4;
                    break;
                }
            }
            if (hdr_end == 0 && raw_len > HTTP_HDR_CAP) {
                set_ebuf(err_buf, err_cap, "HTTP response headers too large");
                free(raw);
                net_close(&conn);
                return 0;
            }
            if (hdr_end > 0) {
                if (hdr_end < 12 || strncmp((const char *)raw, "HTTP/", 5) != 0) {
                    set_ebuf(err_buf, err_cap, "malformed HTTP status line");
                    free(raw);
                    net_close(&conn);
                    return 0;
                }
                const char *sp = (const char *)memchr(raw, ' ', hdr_end);
                if (sp) status = atoi(sp + 1);
                size_t te_len = 0, cl_len = 0, next_te = 0, next_cl = 0;
                const char *te = find_header_value_from((const char *)raw, hdr_end, 0, "Transfer-Encoding", &te_len, &next_te);
                const char *cl = find_header_value_from((const char *)raw, hdr_end, 0, "Content-Length", &cl_len, &next_cl);
                if (te && cl) {
                    set_ebuf(err_buf, err_cap, "ambiguous HTTP framing: both Transfer-Encoding and Content-Length");
                    free(raw);
                    net_close(&conn);
                    return 0;
                }
                if (te) {
                    size_t dup_te = 0;
                    if (find_header_value_from((const char *)raw, hdr_end, next_te, "Transfer-Encoding", &dup_te, NULL) != NULL ||
                        te_len != 7 || strncasecmp_c99(te, "chunked", 7) != 0) {
                        set_ebuf(err_buf, err_cap, "unsupported or duplicate Transfer-Encoding");
                        free(raw);
                        net_close(&conn);
                        return 0;
                    }
                    is_chunked = 1;
                } else if (cl) {
                    size_t dup_len = 0;
                    if (find_header_value_from((const char *)raw, hdr_end, next_cl, "Content-Length", &dup_len, NULL) != NULL) {
                        set_ebuf(err_buf, err_cap, "duplicate Content-Length header");
                        free(raw);
                        net_close(&conn);
                        return 0;
                    }
                    if (cl_len == 0 || cl_len >= 20) {
                        set_ebuf(err_buf, err_cap, "invalid Content-Length header");
                        free(raw);
                        net_close(&conn);
                        return 0;
                    }
                    char tmp[24];
                    memcpy(tmp, cl, cl_len);
                    tmp[cl_len] = '\0';
                    for (size_t ci = 0; ci < cl_len; ci++) {
                        if (tmp[ci] < '0' || tmp[ci] > '9') {
                            set_ebuf(err_buf, err_cap, "malformed Content-Length header");
                            free(raw);
                            net_close(&conn);
                            return 0;
                        }
                    }
                    errno = 0;
                    char *endp = NULL;
                    unsigned long long clv = strtoull(tmp, &endp, 10);
                    if (errno == ERANGE || !endp || *endp != '\0') {
                        set_ebuf(err_buf, err_cap, "Content-Length overflow");
                        free(raw);
                        net_close(&conn);
                        return 0;
                    }
                    if (clv > max_bytes) {
                        set_ebuf(err_buf, err_cap, "E_FUEL: Content-Length %llu exceeds cap %zu", clv, max_bytes);
                        free(raw);
                        net_close(&conn);
                        return 0;
                    }
                    has_cl = 1;
                    content_length = (size_t)clv;
                }
            }
        }
        if (hdr_end > 0 && has_cl && raw_len - hdr_end >= content_length) {
            break;
        }
        if (hdr_end > 0 && !is_chunked && raw_len - hdr_end > max_bytes) {
            set_ebuf(err_buf, err_cap, "E_FUEL: HTTP body exceeds %zu-byte cap", max_bytes);
            free(raw);
            net_close(&conn);
            return 0;
        }
    }

    net_close(&conn);
    if (hdr_end == 0) {
        set_ebuf(err_buf, err_cap, "incomplete HTTP response");
        free(raw);
        return 0;
    }

    if (http_status_out) *http_status_out = status;
    const uint8_t *body_raw = raw + hdr_end;
    size_t body_raw_len = raw_len - hdr_end;
    if (has_cl) {
        if (body_raw_len < content_length) {
            set_ebuf(err_buf, err_cap, "truncated HTTP body (got %zu, expected %zu)", body_raw_len, content_length);
            free(raw);
            return 0;
        }
        if (body_raw_len > content_length) body_raw_len = content_length;
    }

    uint8_t *out = NULL;
    size_t out_len = 0;
    if (is_chunked) {
        if (!decode_chunked(body_raw, body_raw_len, max_bytes, &out, &out_len)) {
            set_ebuf(err_buf, err_cap, "malformed or oversized chunked body");
            free(raw);
            return 0;
        }
    } else {
        if (body_raw_len > max_bytes) {
            set_ebuf(err_buf, err_cap, "E_FUEL: HTTP body exceeds %zu-byte cap", max_bytes);
            free(raw);
            return 0;
        }
        out = (uint8_t *)malloc(body_raw_len + 1u);
        if (!out) { free(raw); set_ebuf(err_buf, err_cap, "HTTP OOM"); return 0; }
        if (body_raw_len > 0) memcpy(out, body_raw, body_raw_len);
        out[body_raw_len] = '\0';
        out_len = body_raw_len;
    }
    free(raw);
    if (resp_out) *resp_out = out;
    else free(out);
    if (resp_len_out) *resp_len_out = out_len;
    return 1;
}

int ws_http_get(const char *url, uint8_t **resp_out, size_t *resp_len_out,
                size_t max_bytes, int *http_status_out, char *err_buf, size_t err_cap) {
    return ws_http_request("GET", url, NULL, 0, NULL, resp_out, resp_len_out,
                           max_bytes, 10000, http_status_out, err_buf, err_cap);
}

/* ---- RFC 6455 WebSocket Client ---- */

WsClient *ws_connect(const char *url, int timeout_ms, char *err_buf, size_t err_cap) {
    if (timeout_ms <= 0) timeout_ms = 5000;
    ParsedUrl u;
    if (!parse_url(url, &u, err_buf, err_cap) || !u.is_ws) {
        if (!err_buf || !err_buf[0]) set_ebuf(err_buf, err_cap, "expected ws:// or wss:// URL");
        return NULL;
    }

    WsClient *ws = (WsClient *)calloc(1, sizeof(WsClient));
    if (!ws) { set_ebuf(err_buf, err_cap, "WS OOM"); return NULL; }
    ws->conn.fd = -1;
    ws->rx = (uint8_t *)malloc(WS_RX_CAP);
    ws->frag = (uint8_t *)malloc(WS_FRAG_CAP + 1u);
    if (!ws->rx || !ws->frag) {
        set_ebuf(err_buf, err_cap, "WS buffer OOM");
        ws_close(ws);
        return NULL;
    }
    ws->rx_cap = WS_RX_CAP;

    if (!net_connect(&u, timeout_ms, &ws->conn, err_buf, err_cap)) {
        ws_close(ws);
        return NULL;
    }

    uint8_t key_raw[16];
    if (!spell_rand_bytes(key_raw, sizeof(key_raw))) {
        set_ebuf(err_buf, err_cap, "RAND_bytes failed");
        ws_close(ws);
        return NULL;
    }
    char key_b64[32];
    b64_encode(key_raw, sizeof(key_raw), key_b64, sizeof(key_b64));

    /* Expected Sec-WebSocket-Accept = Base64(SHA1(key_b64 + GUID)) */
    char accept_src[96];
    snprintf(accept_src, sizeof(accept_src), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key_b64);
    unsigned char sha1[20];
    unsigned int sha1_len = 0;
    if (!EVP_Digest(accept_src, strlen(accept_src), sha1, &sha1_len, EVP_sha1(), NULL) || sha1_len != 20u) {
        set_ebuf(err_buf, err_cap, "SHA1 failed");
        ws_close(ws);
        return NULL;
    }
    char expect_accept[40];
    b64_encode(sha1, 20, expect_accept, sizeof(expect_accept));

    char host_hdr[300];
    format_host_header(&u, host_hdr);

    char req[2048];
    int rlen = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "User-Agent: spell-native/1\r\n\r\n",
        u.path, host_hdr, key_b64);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req) ||
        !net_write_all(&ws->conn, (const uint8_t *)req, (size_t)rlen, timeout_ms)) {
        set_ebuf(err_buf, err_cap, "WS handshake write failed");
        ws_close(ws);
        return NULL;
    }

    uint64_t deadline = mono_ms() + (uint64_t)timeout_ms;
    size_t hdr_end = 0;
    while (hdr_end == 0) {
        if (ws->rx_len >= HTTP_HDR_CAP) {
            set_ebuf(err_buf, err_cap, "WS handshake headers too large");
            ws_close(ws);
            return NULL;
        }
        ssize_t n = net_read_timeout(&ws->conn, ws->rx + ws->rx_len, ws->rx_cap - ws->rx_len, deadline);
        if (n <= 0) {
            set_ebuf(err_buf, err_cap, "WS handshake read failed/timeout");
            ws_close(ws);
            return NULL;
        }
        ws->rx_len += (size_t)n;
        for (size_t i = 0; i + 3 < ws->rx_len; i++) {
            if (ws->rx[i] == '\r' && ws->rx[i + 1] == '\n' && ws->rx[i + 2] == '\r' && ws->rx[i + 3] == '\n') {
                hdr_end = i + 4;
                break;
            }
        }
    }

    if (hdr_end < 12 || strncmp((const char *)ws->rx, "HTTP/1.1 101", 12) != 0) {
        set_ebuf(err_buf, err_cap, "WS upgrade rejected (not HTTP 101)");
        ws_close(ws);
        return NULL;
    }
    size_t alen = 0;
    const char *acc = find_header_value((const char *)ws->rx, hdr_end, "Sec-WebSocket-Accept", &alen);
    if (!acc || alen != strlen(expect_accept) || memcmp(acc, expect_accept, alen) != 0) {
        set_ebuf(err_buf, err_cap, "WS Sec-WebSocket-Accept mismatch");
        ws_close(ws);
        return NULL;
    }

    /* Preserve any pipelined WebSocket frame bytes that arrived after \r\n\r\n */
    size_t rem = ws->rx_len - hdr_end;
    if (rem > 0) memmove(ws->rx, ws->rx + hdr_end, rem);
    ws->rx_len = rem;
    ws->open = 1;
    return ws;
}

static int ws_send_frame_timeout(WsClient *ws, uint8_t opcode, const uint8_t *payload, size_t len, int timeout_ms) {
    if (!ws || !ws->open || len > WS_MAX_FRAME_BYTES) return 0;
    uint8_t mask[4];
    if (!spell_rand_bytes(mask, 4)) return 0;

    uint8_t hdr[14];
    size_t hlen = 0;
    hdr[hlen++] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len < 126u) {
        hdr[hlen++] = (uint8_t)(0x80u | len);
    } else {
        hdr[hlen++] = (uint8_t)(0x80u | 126u);
        hdr[hlen++] = (uint8_t)((len >> 8) & 0xFFu);
        hdr[hlen++] = (uint8_t)(len & 0xFFu);
    }
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;

    uint8_t *frame = (uint8_t *)malloc(hlen + len);
    if (!frame) return 0;
    memcpy(frame, hdr, hlen);
    for (size_t i = 0; i < len; i++) {
        frame[hlen + i] = payload[i] ^ mask[i & 3u];
    }
    int ok = net_write_all(&ws->conn, frame, hlen + len, timeout_ms);
    free(frame);
    if (!ok) ws->open = 0;
    return ok;
}

static int ws_send_frame(WsClient *ws, uint8_t opcode, const uint8_t *payload, size_t len) {
    return ws_send_frame_timeout(ws, opcode, payload, len, 2000);
}

int ws_send_text(WsClient *ws, const char *text, size_t len) {
    if (!text) return 0;
    return ws_send_frame(ws, 0x01u, (const uint8_t *)text, len);
}

int ws_is_open(const WsClient *ws) {
    return ws && ws->open;
}

int ws_fd(const WsClient *ws) {
    return (ws && ws->open) ? ws->conn.fd : -1;
}

void ws_close(WsClient *ws) {
    if (!ws) return;
    if (ws->open) {
        uint8_t code[2] = { 0x03, 0xE8 }; /* 1000 normal closure */
        (void)ws_send_frame(ws, 0x08u, code, 2);
        ws->open = 0;
    }
    net_close(&ws->conn);
    free(ws->rx);
    free(ws->frag);
    free(ws);
}

int ws_poll(WsClient *ws, int wait_ms, WsOnMessageFn on_msg, void *userdata) {
    if (!ws || !ws->open) return 0;

    if (wait_ms > 0 && ws->rx_len == 0 && !(ws->conn.ssl && SSL_pending(ws->conn.ssl) > 0)) {
        struct pollfd pfd = { ws->conn.fd, ws->want_write ? POLLOUT : POLLIN, 0 };
        (void)poll(&pfd, 1, wait_ms);
    }

    for (int reads = 0; reads < 16 && ws->rx_len < ws->rx_cap; reads++) {
        ssize_t n = net_read_nb(&ws->conn, ws->rx + ws->rx_len, ws->rx_cap - ws->rx_len);
        if (n > 0) {
            ws->want_write = 0;
            ws->rx_len += (size_t)n;
        } else if (n == -1) {
            ws->want_write = 0;
            break;
        } else if (n == -2) {
            ws->want_write = 1;
            break;
        } else {
            ws->open = 0;
            break;
        }
    }

    int msgs = 0;
    int pongs_sent = 0;
    int frames = 0;
    size_t cursor = 0;
    for (; frames < 512; frames++) {
        size_t avail = ws->rx_len - cursor;
        if (avail < 2u) break;
        const uint8_t *fp = ws->rx + cursor;
        uint8_t b0 = fp[0];
        uint8_t b1 = fp[1];
        int fin = (b0 & 0x80u) != 0;
        uint8_t rsv = b0 & 0x70u;
        uint8_t opcode = b0 & 0x0Fu;
        int masked = (b1 & 0x80u) != 0;
        uint64_t plen = b1 & 0x7Fu;
        size_t off = 2u;

        if (rsv != 0) {
            ws->open = 0;
            break;
        }
        if (plen == 126u) {
            if (avail < 4u) break;
            plen = ((uint64_t)fp[2] << 8) | (uint64_t)fp[3];
            off = 4u;
        } else if (plen == 127u) {
            if (avail < 10u) break;
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | (uint64_t)fp[2 + i];
            off = 10u;
        }
        if ((opcode & 0x08u) != 0) {
            /* RFC 6455 §5.5: control frames MUST NOT be fragmented and MUST have payload <= 125 */
            if (!fin || plen > 125u) {
                ws->open = 0;
                break;
            }
        }
        if (plen > WS_MAX_FRAME_BYTES) {
            ws->open = 0;
            break;
        }
        uint8_t mask[4] = { 0, 0, 0, 0 };
        if (masked) {
            if (avail < off + 4u) break;
            memcpy(mask, fp + off, 4);
            off += 4u;
        }
        if (avail < off + (size_t)plen) break;

        uint8_t *pay = ws->rx + cursor + off;
        if (masked) {
            for (size_t i = 0; i < (size_t)plen; i++) pay[i] ^= mask[i & 3u];
        }

        if (opcode == 0x09u) { /* PING -> PONG (capped per ws_poll so PING floods cannot stall render loop) */
            if (pongs_sent < 4) {
                (void)ws_send_frame_timeout(ws, 0x0Au, pay, (size_t)plen, 20);
                pongs_sent++;
            }
        } else if (opcode == 0x0Au) { /* PONG */
            /* ignore */
        } else if (opcode == 0x08u) { /* CLOSE */
            (void)ws_send_frame_timeout(ws, 0x08u, pay, (size_t)plen, 50);
            ws->open = 0;
        } else if (opcode == 0x01u || opcode == 0x02u || opcode == 0x00u) {
            if (opcode != 0x00u) {
                ws->frag_opcode = (int)opcode;
                ws->frag_len = 0;
            }
            if (ws->frag_len + (size_t)plen <= WS_FRAG_CAP) {
                if (plen > 0) memcpy(ws->frag + ws->frag_len, pay, (size_t)plen);
                ws->frag_len += (size_t)plen;
            } else {
                ws->frag_len = 0;
                ws->open = 0;
            }
            if (fin && ws->open && ws->frag_opcode == 0x01) {
                ws->frag[ws->frag_len] = '\0';
                if (on_msg) on_msg((const char *)ws->frag, ws->frag_len, userdata);
                msgs++;
                ws->frag_len = 0;
                ws->frag_opcode = 0;
            }
        } else {
            ws->open = 0;
        }

        cursor += off + (size_t)plen;
        if (!ws->open) break;
    }

    if (cursor > 0) {
        size_t rem = ws->rx_len - cursor;
        if (rem > 0) memmove(ws->rx, ws->rx + cursor, rem);
        ws->rx_len = rem;
    }
    return msgs;
}

/* ---- Minimal Safe JSON Helpers for `chan` Wire Protocol ---- */

static size_t json_escape_append(char *dst, size_t pos, size_t cap, const char *src) {
    if (!src) return pos;
    for (size_t i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (pos + 2 >= cap) break;
            dst[pos++] = '\\';
            dst[pos++] = (char)c;
        } else if (c == '\n') {
            if (pos + 2 >= cap) break;
            dst[pos++] = '\\'; dst[pos++] = 'n';
        } else if (c == '\r') {
            if (pos + 2 >= cap) break;
            dst[pos++] = '\\'; dst[pos++] = 'r';
        } else if (c == '\t') {
            if (pos + 2 >= cap) break;
            dst[pos++] = '\\'; dst[pos++] = 't';
        } else if (c < 0x20) {
            if (pos + 6 >= cap) break;
            int n = snprintf(dst + pos, cap - pos, "\\u%04x", (unsigned)c);
            if (n > 0) pos += (size_t)n;
        } else {
            if (pos + 1 >= cap) break;
            dst[pos++] = (char)c;
        }
    }
    if (pos < cap) dst[pos] = '\0';
    return pos;
}

static size_t str_append(char *dst, size_t pos, size_t cap, const char *s) {
    size_t n = strlen(s);
    if (pos + n >= cap) n = (cap > pos + 1) ? (cap - pos - 1) : 0;
    if (n > 0) memcpy(dst + pos, s, n);
    pos += n;
    if (pos < cap) dst[pos] = '\0';
    return pos;
}

int ws_send_chan_join(WsClient *ws, const char *topic) {
    if (!ws || !ws->open || !topic || !topic[0]) return 0;
    char buf[512];
    size_t p = 0;
    p = str_append(buf, p, sizeof(buf), "{\"type\":\"chan_join\",\"topic\":\"");
    p = json_escape_append(buf, p, sizeof(buf), topic);
    p = str_append(buf, p, sizeof(buf), "\"}");
    return ws_send_text(ws, buf, p);
}

int ws_send_chan_msg(WsClient *ws, const char *topic, const char *msg) {
    if (!ws || !ws->open || !topic || !topic[0] || !msg) return 0;
    char buf[2048];
    size_t p = 0;
    p = str_append(buf, p, sizeof(buf), "{\"type\":\"chan\",\"topic\":\"");
    p = json_escape_append(buf, p, sizeof(buf), topic);
    p = str_append(buf, p, sizeof(buf), "\",\"msg\":\"");
    p = json_escape_append(buf, p, sizeof(buf), msg);
    p = str_append(buf, p, sizeof(buf), "\"}");
    return ws_send_text(ws, buf, p);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + c - 'a';
    if (c >= 'A' && c <= 'F') return 10 + c - 'A';
    return -1;
}

static int json_parse_string(const char *s, size_t len, size_t *pos, char *out, size_t cap) {
    size_t p = *pos;
    if (p >= len || s[p] != '"') return 0;
    p++;
    size_t o = 0;
    while (p < len) {
        char c = s[p++];
        if (c == '"') {
            if (out && cap > 0) out[o < cap ? o : cap - 1u] = '\0';
            *pos = p;
            return 1;
        }
        if (c == '\\') {
            if (p >= len) return 0;
            char e = s[p++];
            char outc = e;
            if (e == 'n') outc = '\n';
            else if (e == 'r') outc = '\r';
            else if (e == 't') outc = '\t';
            else if (e == 'b') outc = '\b';
            else if (e == 'f') outc = '\f';
            else if (e == 'u' && p + 4 <= len) {
                int h0 = hex_val(s[p]), h1 = hex_val(s[p+1]), h2 = hex_val(s[p+2]), h3 = hex_val(s[p+3]);
                if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return 0;
                unsigned cp = (unsigned)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                p += 4;
                outc = (cp >= 0x20 && cp < 0x7F) ? (char)cp : '?';
            }
            if (out && o + 1 < cap) out[o++] = outc;
        } else {
            if (out && o + 1 < cap) out[o++] = c;
        }
    }
    return 0;
}

static void json_skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && (s[*pos] == ' ' || s[*pos] == '\t' || s[*pos] == '\r' || s[*pos] == '\n')) (*pos)++;
}

static int json_skip_value(const char *s, size_t len, size_t *pos, int depth) {
    if (depth > 16) return 0;
    json_skip_ws(s, len, pos);
    if (*pos >= len) return 0;
    char c = s[*pos];
    if (c == '"') return json_parse_string(s, len, pos, NULL, 0);
    if (c == '{' || c == '[') {
        char close_c = (c == '{') ? '}' : ']';
        (*pos)++;
        json_skip_ws(s, len, pos);
        if (*pos < len && s[*pos] == close_c) { (*pos)++; return 1; }
        while (*pos < len) {
            if (c == '{') {
                json_skip_ws(s, len, pos);
                if (!json_parse_string(s, len, pos, NULL, 0)) return 0;
                json_skip_ws(s, len, pos);
                if (*pos >= len || s[*pos] != ':') return 0;
                (*pos)++;
            }
            if (!json_skip_value(s, len, pos, depth + 1)) return 0;
            json_skip_ws(s, len, pos);
            if (*pos < len && s[*pos] == ',') { (*pos)++; continue; }
            if (*pos < len && s[*pos] == close_c) { (*pos)++; return 1; }
            return 0;
        }
        return 0;
    }
    while (*pos < len && s[*pos] != ',' && s[*pos] != '}' && s[*pos] != ']' &&
           s[*pos] != ' ' && s[*pos] != '\t' && s[*pos] != '\r' && s[*pos] != '\n') {
        (*pos)++;
    }
    return 1;
}

int ws_parse_chan_json(const char *json, size_t len,
                       char *topic_out, size_t topic_cap,
                       char *msg_out, size_t msg_cap) {
    if (!json || len < 2) return 0;
    if (topic_out && topic_cap) topic_out[0] = '\0';
    if (msg_out && msg_cap) msg_out[0] = '\0';

    size_t pos = 0;
    json_skip_ws(json, len, &pos);
    if (pos >= len || json[pos] != '{') return 0;
    pos++;

    char type_buf[32] = { 0 };
    int has_msg = 0;

    for (;;) {
        json_skip_ws(json, len, &pos);
        if (pos >= len) return 0;
        if (json[pos] == '}') break;
        char key[64];
        if (!json_parse_string(json, len, &pos, key, sizeof(key))) return 0;
        json_skip_ws(json, len, &pos);
        if (pos >= len || json[pos] != ':') return 0;
        pos++;
        json_skip_ws(json, len, &pos);
        if (strcmp(key, "type") == 0 && pos < len && json[pos] == '"') {
            if (!json_parse_string(json, len, &pos, type_buf, sizeof(type_buf))) return 0;
        } else if (strcmp(key, "topic") == 0 && pos < len && json[pos] == '"') {
            if (!json_parse_string(json, len, &pos, topic_out, topic_cap)) return 0;
        } else if (strcmp(key, "msg") == 0 && pos < len && json[pos] == '"') {
            if (!json_parse_string(json, len, &pos, msg_out, msg_cap)) return 0;
            has_msg = 1;
        } else {
            if (!json_skip_value(json, len, &pos, 0)) return 0;
        }
        json_skip_ws(json, len, &pos);
        if (pos < len && json[pos] == ',') { pos++; continue; }
        if (pos < len && json[pos] == '}') break;
        return 0;
    }
    return (strcmp(type_buf, "chan") == 0 && has_msg) ? 1 : 0;
}
