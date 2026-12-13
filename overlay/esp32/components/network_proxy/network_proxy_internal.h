#pragma once

#include "network_proxy.h"

#include <stddef.h>

typedef bool (*proxy_transfer_fn)(void *ctx, void *buf, size_t len, bool write,
                                  int64_t deadline);

bool proxy_http_connect(proxy_transfer_fn transfer, void *ctx,
                        const network_proxy_config_t *proxy,
                        const char *host, int port, int64_t deadline);

#ifdef ESP_PLATFORM
int proxy_https_open(const network_proxy_config_t *proxy, const char *host,
                     int port, int timeout_ms);
#endif
