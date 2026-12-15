#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    esp_err_t (*acquire)(const char **mount_point_out);
    void (*release)(void);
} muse_cjk_sd_ops_t;

typedef struct {
    bool file_open;
    bool sd_ready;
    uint32_t ui_hits;
    uint32_t cache_hits;
    uint32_t sd_reads;
    uint32_t sd_errors;
    uint32_t glyph_count;
} muse_cjk_sd_stats_t;

void muse_cjk_sd_set_ops(const muse_cjk_sd_ops_t *ops);
void muse_cjk_sd_idle_tick(void);
void muse_cjk_sd_invalidate(void);
void muse_cjk_sd_get_stats(muse_cjk_sd_stats_t *out);

#ifdef __cplusplus
}
#endif
