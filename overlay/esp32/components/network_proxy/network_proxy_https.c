#include "network_proxy_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_crt_bundle.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

struct relay {
    esp_tls_t *tls;
    int local;
    int remote;
    unsigned char to_proxy[4096];
    unsigned char from_proxy[4096];
};

static int64_t now_ms(void) {
    return esp_timer_get_time() / 1000;
}

static bool nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static bool tls_retry(ssize_t n) {
    return n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE;
}

static bool socket_retry(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static bool tls_transfer(void *ctx, void *buf, size_t len, bool write,
                         int64_t deadline) {
    struct relay *r = ctx;
    unsigned char *p = buf;
    while (len) {
        int64_t remaining = deadline - now_ms();
        if (remaining <= 0) return false;
        ssize_t n = write ? esp_tls_conn_write(r->tls, p, len)
                          : esp_tls_conn_read(r->tls, p, len);
        if (n > 0) {
            p += n;
            len -= n;
            continue;
        }
        if (!tls_retry(n)) return false;
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(r->remote, &ready);
        struct timeval tv = {remaining / 1000, (remaining % 1000) * 1000};
        bool writable = n == ESP_TLS_ERR_SSL_WANT_WRITE;
        int selected = select(r->remote + 1, writable ? NULL : &ready,
                              writable ? &ready : NULL, NULL, &tv);
        if (selected <= 0 && !(selected < 0 && errno == EINTR)) return false;
    }
    return true;
}

static void relay_close(struct relay *r) {
    if (r->local >= 0) close(r->local);
    if (r->tls) esp_tls_conn_destroy(r->tls);
    network_proxy_wipe(r, sizeof(*r));
    free(r);
}

// One task owns the outer TLS session. The caller's usual TLS and select()
// run on the other end of this loopback TCP pair.
static void relay_task(void *arg) {
    struct relay *r = arg;
    size_t send_len = 0, send_pos = 0, recv_len = 0, recv_pos = 0;
    bool remote_eof = false;

    for (;;) {
        bool progress = false;
        if (!remote_eof && send_pos == send_len) {
            ssize_t n = recv(r->local, r->to_proxy, sizeof(r->to_proxy), 0);
            if (n == 0 || (n < 0 && !socket_retry())) break;
            if (n > 0) {
                send_pos = 0;
                send_len = n;
                progress = true;
            }
        }
        if (!remote_eof && send_pos < send_len) {
            ssize_t n = esp_tls_conn_write(r->tls, r->to_proxy + send_pos,
                                           send_len - send_pos);
            if (n <= 0 && !tls_retry(n)) break;
            if (n > 0) { send_pos += n; progress = true; }
        }
        if (!remote_eof && recv_pos == recv_len) {
            ssize_t n = esp_tls_conn_read(r->tls, r->from_proxy, sizeof(r->from_proxy));
            if (n == 0) remote_eof = true;
            else if (n < 0 && !tls_retry(n)) break;
            else if (n > 0) {
                recv_pos = 0;
                recv_len = n;
                progress = true;
            }
        }
        if (recv_pos < recv_len) {
            ssize_t n = send(r->local, r->from_proxy + recv_pos, recv_len - recv_pos, 0);
            if (n <= 0 && !(n < 0 && socket_retry())) break;
            if (n > 0) { recv_pos += n; progress = true; }
        }
        if (remote_eof && recv_pos == recv_len) break;
        if (progress) continue;
        if (send_pos < send_len || recv_pos < recv_len) {
            vTaskDelay(1);
        } else {
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(r->local, &readable);
            FD_SET(r->remote, &readable);
            int max_fd = r->local > r->remote ? r->local : r->remote;
            struct timeval timeout = {0, 50000};
            if (select(max_fd + 1, &readable, NULL, NULL, &timeout) < 0 && errno != EINTR) break;
        }
    }
    relay_close(r);
    vTaskDelete(NULL);
}

static int loopback_pair(int *worker) {
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    int listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener < 0) return -1;
    int caller = -1;
    socklen_t len = sizeof(address);
    if (bind(listener, (const struct sockaddr *)&address, sizeof(address)) != 0
        || listen(listener, 1) != 0
        || getsockname(listener, (struct sockaddr *)&address, &len) != 0) goto done;
    caller = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (caller < 0) goto done;
    if (connect(caller, (const struct sockaddr *)&address, sizeof(address)) == 0) {
        *worker = accept(listener, NULL, NULL);
    }
    if (*worker < 0) {
        close(caller);
        caller = -1;
    } else {
        const int on = 1;
        setsockopt(caller, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
        setsockopt(*worker, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    }
done:
    close(listener);
    return caller;
}

int proxy_https_open(const network_proxy_config_t *p, const char *host,
                     int port, int timeout_ms) {
    const int64_t deadline = now_ms() + timeout_ms;
    struct relay *r = calloc(1, sizeof(*r));
    if (!r) return -1;
    r->local = -1;
    r->tls = esp_tls_init();
    int caller = -1;
    const esp_tls_cfg_t cfg = {
        .crt_bundle_attach = esp_crt_bundle_attach,
        .timeout_ms = timeout_ms,
    };
    if (!r->tls || esp_tls_conn_new_sync(p->host, strlen(p->host), p->port, &cfg, r->tls) != 1
        || esp_tls_get_conn_sockfd(r->tls, &r->remote) != ESP_OK
        || !nonblocking(r->remote) || !proxy_http_connect(tls_transfer, r, p, host, port, deadline)) {
        goto failed;
    }

    caller = loopback_pair(&r->local);
    if (caller < 0 || !nonblocking(r->local)) goto failed;
    struct timeval timeout = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    if (setsockopt(caller, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0
        || setsockopt(caller, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0
        || xTaskCreate(relay_task, "https_proxy", 4096, r, 5, NULL) != pdPASS) goto failed;
    return caller;

failed:
    if (caller >= 0) close(caller);
    relay_close(r);
    return -1;
}
