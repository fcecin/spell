#ifndef SPELL_WS_CLIENT_H
#define SPELL_WS_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#define WS_MAX_FRAME_BYTES  65536u
#define HTTP_MAX_BODY_BYTES 262144u /* 256 KiB cap */

typedef struct WsClient WsClient;
typedef void (*WsOnMessageFn)(const char *text, size_t len, void *userdata);

/* OpenSSL SHA-256 hex digest (64 lowercase hex chars + NUL) */
int spell_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);

/* OpenSSL CSPRNG */
int spell_rand_bytes(uint8_t *out, size_t len);

/* HTTP/HTTPS GET or POST (IPv4-first, TLS SNI + SSL_VERIFY_PEER + hostname check, capped body) */
int ws_http_request(const char *method, const char *url,
                    const uint8_t *req_body, size_t req_body_len,
                    const char *content_type,
                    uint8_t **resp_out, size_t *resp_len_out,
                    size_t max_bytes, int timeout_ms,
                    int *http_status_out, char *err_buf, size_t err_cap);

int ws_http_get(const char *url, uint8_t **resp_out, size_t *resp_len_out,
                size_t max_bytes, int *http_status_out, char *err_buf, size_t err_cap);

/* Non-blocking RFC 6455 ws:// & wss:// client */
WsClient *ws_connect(const char *url, int timeout_ms, char *err_buf, size_t err_cap);
void      ws_close(WsClient *ws);
int       ws_is_open(const WsClient *ws);
int       ws_fd(const WsClient *ws);

int ws_send_text(WsClient *ws, const char *text, size_t len);
int ws_poll(WsClient *ws, int wait_ms, WsOnMessageFn on_msg, void *userdata);

/* SPELL chan JSON helpers */
int ws_send_chan_join(WsClient *ws, const char *topic);
int ws_send_chan_msg(WsClient *ws, const char *topic, const char *msg);
int ws_parse_chan_json(const char *json, size_t len,
                       char *topic_out, size_t topic_cap,
                       char *msg_out, size_t msg_cap);

#endif
