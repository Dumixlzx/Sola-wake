/*
 * microSD-backed 16px 1bpp CJK font driver for Sola Wake.
 *
 * Exposes the standard `muse_font_cjk_16` symbol while keeping only the tiny
 * (~15 KB) Simplified Chinese UI fallback table in Flash and loading the full
 * 33,024-glyph table on demand from /sola_sd/FONTS/CJK16.BIN into a 512-entry
 * PSRAM 4-way LRU cache (~28 KB).
 *
 * Self-healing on microSD pull/reinsert:
 * - Closes the file and releases the shared SD mount after 5s of idle.
 * - Immediately closes/releases on any read error with a 3s retry backoff.
 * - UI menus/status always hit the built-in Flash table (zero tofu boxes even
 *   with the card removed).
 */

#include "sdkconfig.h"

#if CONFIG_MUSE_CJK_FONT_SD

#include "muse_font_cjk_sd.h"
#include "muse_font_cjk_ui_16.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lvgl.h"

static const char *TAG = "muse.cjk_sd";

#define CJK_SD_REL_PATH     "/FONTS/CJK16.BIN"
#define CJK_SD_IDLE_US      (5LL * 1000000LL)
#define CJK_SD_RETRY_US     (3LL * 1000000LL)
#define CJK_SD_MAX_BMP      48u

#define CACHE_SETS          128u
#define CACHE_WAYS          4u
#define CACHE_ENTRIES       (CACHE_SETS * CACHE_WAYS)

typedef struct __attribute__((packed)) {
    char magic[4];          /* "SLF1" */
    uint16_t version;       /* 1 */
    uint16_t line_height;   /* 17 */
    uint16_t base_line;     /* 2 */
    uint16_t bpp;           /* 1 */
    uint32_t cmap_count;
    uint32_t glyph_count;
    uint32_t cmap_offset;
    uint32_t dsc_offset;
    uint32_t bitmap_offset;
    uint32_t bitmap_size;
    uint32_t body_crc;
} cjk_bin_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t range_start;
    uint16_t range_length;
    uint16_t pad;
    uint32_t glyph_id_start;
} cjk_bin_cmap_t;

typedef struct __attribute__((packed)) {
    uint32_t bitmap_index;
    uint16_t adv_w;
    uint8_t  box_w;
    uint8_t  box_h;
    int8_t   ofs_x;
    int8_t   ofs_y;
    uint16_t byte_len;
} cjk_bin_dsc_t;

typedef struct {
    uint32_t cp;
    uint32_t stamp;
    uint16_t adv_w;
    uint8_t  box_w;
    uint8_t  box_h;
    int8_t   ofs_x;
    int8_t   ofs_y;
    uint8_t  byte_len;
    uint8_t  valid;
    uint8_t  bmp[CJK_SD_MAX_BMP];
} cjk_cache_entry_t;

static portMUX_TYPE s_init_mux = portMUX_INITIALIZER_UNLOCKED;
static SemaphoreHandle_t s_lock;
static muse_cjk_sd_ops_t s_ops;

static FILE *s_fp;
static bool s_sd_held;
static atomic_bool s_file_open_flag;
static int64_t s_last_io_us;
static int64_t s_retry_after_us;

static cjk_bin_hdr_t s_hdr;
static cjk_bin_cmap_t *s_cmaps;
static cjk_cache_entry_t *s_cache;
static uint32_t s_lru_clock;

static atomic_uint s_stat_ui_hits;
static atomic_uint s_stat_cache_hits;
static atomic_uint s_stat_sd_reads;
static atomic_uint s_stat_sd_errors;

static bool ensure_lock(void)
{
    if (s_lock) return true;
    SemaphoreHandle_t m = xSemaphoreCreateMutex();
    if (!m) return false;
    portENTER_CRITICAL(&s_init_mux);
    if (!s_lock) {
        s_lock = m;
        m = NULL;
    }
    portEXIT_CRITICAL(&s_init_mux);
    if (m) vSemaphoreDelete(m);
    return true;
}

static void *psram_or_heap_calloc(size_t n, size_t sz)
{
    void *p = heap_caps_calloc(n, sz, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!p) p = calloc(n, sz);
    return p;
}

static const muse_cjk_ui_glyph_t *ui_lookup(uint32_t cp)
{
    size_t lo = 0;
    size_t hi = sizeof(s_cjk_ui_glyphs) / sizeof(s_cjk_ui_glyphs[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint32_t mcp = s_cjk_ui_glyphs[mid].cp;
        if (mcp == cp) return &s_cjk_ui_glyphs[mid];
        if (mcp < cp) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static uint32_t cmap_lookup_locked(uint32_t cp)
{
    if (!s_cmaps || s_hdr.cmap_count == 0) return 0;
    size_t lo = 0, hi = s_hdr.cmap_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint32_t rs = s_cmaps[mid].range_start;
        uint32_t re = rs + s_cmaps[mid].range_length;
        if (cp < rs) {
            hi = mid;
        } else if (cp >= re) {
            lo = mid + 1;
        } else {
            return s_cmaps[mid].glyph_id_start + (cp - rs);
        }
    }
    return 0;
}

static void close_file_locked(void)
{
    if (s_fp) {
        fclose(s_fp);
        s_fp = NULL;
    }
    if (s_sd_held) {
        s_sd_held = false;
        if (s_ops.release) s_ops.release();
    }
    atomic_store_explicit(&s_file_open_flag, false, memory_order_release);
}

static void handle_sd_error_locked(const char *why)
{
    atomic_fetch_add_explicit(&s_stat_sd_errors, 1, memory_order_relaxed);
    close_file_locked();
    if (s_cmaps) {
        free(s_cmaps);
        s_cmaps = NULL;
    }
    memset(&s_hdr, 0, sizeof(s_hdr));
    s_retry_after_us = esp_timer_get_time() + CJK_SD_RETRY_US;
    ESP_LOGW(TAG, "SD font unavailable (%s); UI fallback active, retry in 3s", why);
}

static bool ensure_open_locked(void)
{
    if (s_fp && s_cmaps) return true;
    if (!s_ops.acquire || !s_ops.release) return false;
    int64_t now = esp_timer_get_time();
    if (now < s_retry_after_us) return false;

    const char *mnt = NULL;
    if (s_ops.acquire(&mnt) != ESP_OK || !mnt) {
        s_retry_after_us = now + CJK_SD_RETRY_US;
        atomic_fetch_add_explicit(&s_stat_sd_errors, 1, memory_order_relaxed);
        return false;
    }
    s_sd_held = true;

    char path[64];
    snprintf(path, sizeof(path), "%s%s", mnt, CJK_SD_REL_PATH);
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        handle_sd_error_locked("open failed");
        return false;
    }

    if (!s_cmaps) {
        cjk_bin_hdr_t hdr;
        if (fread(&hdr, sizeof(hdr), 1, fp) != 1 ||
            memcmp(hdr.magic, "SLF1", 4) != 0 ||
            hdr.version != 1 || hdr.bpp != 1 ||
            hdr.cmap_count == 0 || hdr.cmap_count > 512 ||
            hdr.glyph_count == 0 || hdr.glyph_count > 65535) {
            fclose(fp);
            handle_sd_error_locked("bad header");
            return false;
        }
        cjk_bin_cmap_t *cm = psram_or_heap_calloc(hdr.cmap_count, sizeof(cjk_bin_cmap_t));
        if (!cm) {
            fclose(fp);
            handle_sd_error_locked("oom cmaps");
            return false;
        }
        if (fseek(fp, (long)hdr.cmap_offset, SEEK_SET) != 0 ||
            fread(cm, sizeof(cjk_bin_cmap_t), hdr.cmap_count, fp) != hdr.cmap_count) {
            free(cm);
            fclose(fp);
            handle_sd_error_locked("read cmaps");
            return false;
        }
        s_hdr = hdr;
        s_cmaps = cm;
        ESP_LOGI(TAG, "loaded %s (%u glyphs, %u ranges)",
                 path, (unsigned)hdr.glyph_count, (unsigned)hdr.cmap_count);
    }

    s_fp = fp;
    s_last_io_us = now;
    atomic_store_explicit(&s_file_open_flag, true, memory_order_release);
    return true;
}

static cjk_cache_entry_t *cache_find_locked(uint32_t cp)
{
    if (!s_cache) return NULL;
    uint32_t set = (cp ^ (cp >> 7)) & (CACHE_SETS - 1u);
    cjk_cache_entry_t *base = &s_cache[set * CACHE_WAYS];
    for (uint32_t w = 0; w < CACHE_WAYS; w++) {
        if (base[w].valid && base[w].cp == cp) {
            base[w].stamp = ++s_lru_clock;
            return &base[w];
        }
    }
    return NULL;
}

static cjk_cache_entry_t *cache_load_locked(uint32_t cp)
{
    cjk_cache_entry_t *hit = cache_find_locked(cp);
    if (hit) {
        atomic_fetch_add_explicit(&s_stat_cache_hits, 1, memory_order_relaxed);
        return hit;
    }

    if (!ensure_open_locked()) return NULL;

    uint32_t gid = cmap_lookup_locked(cp);
    if (gid == 0 || gid >= s_hdr.glyph_count) return NULL;

    cjk_bin_dsc_t dsc;
    long dsc_pos = (long)(s_hdr.dsc_offset + gid * sizeof(cjk_bin_dsc_t));
    if (fseek(s_fp, dsc_pos, SEEK_SET) != 0 ||
        fread(&dsc, sizeof(dsc), 1, s_fp) != 1) {
        handle_sd_error_locked("read dsc");
        return NULL;
    }
    if (dsc.byte_len > CJK_SD_MAX_BMP ||
        dsc.bitmap_index + dsc.byte_len > s_hdr.bitmap_size) {
        handle_sd_error_locked("bad glyph");
        return NULL;
    }

    uint8_t bmp[CJK_SD_MAX_BMP];
    if (dsc.byte_len > 0) {
        long bmp_pos = (long)(s_hdr.bitmap_offset + dsc.bitmap_index);
        if (fseek(s_fp, bmp_pos, SEEK_SET) != 0 ||
            fread(bmp, 1, dsc.byte_len, s_fp) != dsc.byte_len) {
            handle_sd_error_locked("read bmp");
            return NULL;
        }
    }

    s_last_io_us = esp_timer_get_time();
    atomic_fetch_add_explicit(&s_stat_sd_reads, 1, memory_order_relaxed);

    if (!s_cache) {
        s_cache = psram_or_heap_calloc(CACHE_ENTRIES, sizeof(cjk_cache_entry_t));
        if (!s_cache) return NULL;
    }

    uint32_t set = (cp ^ (cp >> 7)) & (CACHE_SETS - 1u);
    cjk_cache_entry_t *base = &s_cache[set * CACHE_WAYS];
    uint32_t victim = 0;
    for (uint32_t w = 0; w < CACHE_WAYS; w++) {
        if (!base[w].valid) {
            victim = w;
            break;
        }
        if (base[w].stamp < base[victim].stamp) {
            victim = w;
        }
    }

    cjk_cache_entry_t *e = &base[victim];
    e->cp = cp;
    e->stamp = ++s_lru_clock;
    e->adv_w = dsc.adv_w;
    e->box_w = dsc.box_w;
    e->box_h = dsc.box_h;
    e->ofs_x = dsc.ofs_x;
    e->ofs_y = dsc.ofs_y;
    e->byte_len = (uint8_t)dsc.byte_len;
    e->valid = 1;
    if (dsc.byte_len > 0) {
        memcpy(e->bmp, bmp, dsc.byte_len);
    }
    return e;
}

static bool cjk_sd_get_glyph_dsc(const lv_font_t *font, lv_font_glyph_dsc_t *dsc_out,
                                 uint32_t unicode_letter, uint32_t unicode_letter_next)
{
    (void)font;
    (void)unicode_letter_next;
    if (unicode_letter < 0x80u) return false;

    const muse_cjk_ui_glyph_t *ui = ui_lookup(unicode_letter);
    if (ui) {
        atomic_fetch_add_explicit(&s_stat_ui_hits, 1, memory_order_relaxed);
        dsc_out->adv_w = (uint16_t)((ui->adv_w + 8u) >> 4);
        dsc_out->box_w = ui->box_w;
        dsc_out->box_h = ui->box_h;
        dsc_out->ofs_x = ui->ofs_x;
        dsc_out->ofs_y = ui->ofs_y;
        dsc_out->stride = 0;
        dsc_out->format = LV_FONT_GLYPH_FORMAT_A1;
        dsc_out->is_placeholder = false;
        dsc_out->gid.index = unicode_letter;
        return true;
    }

    if (!ensure_lock()) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    cjk_cache_entry_t *e = cache_load_locked(unicode_letter);
    bool ok = false;
    if (e) {
        dsc_out->adv_w = (uint16_t)((e->adv_w + 8u) >> 4);
        dsc_out->box_w = e->box_w;
        dsc_out->box_h = e->box_h;
        dsc_out->ofs_x = e->ofs_x;
        dsc_out->ofs_y = e->ofs_y;
        dsc_out->stride = 0;
        dsc_out->format = LV_FONT_GLYPH_FORMAT_A1;
        dsc_out->is_placeholder = false;
        dsc_out->gid.index = unicode_letter;
        ok = true;
    }
    xSemaphoreGive(s_lock);
    return ok;
}

static const void *cjk_sd_get_glyph_bitmap(lv_font_glyph_dsc_t *g_dsc, lv_draw_buf_t *draw_buf)
{
    if (!g_dsc || !draw_buf) return NULL;
    uint32_t cp = g_dsc->gid.index;
    if (cp < 0x80u) return NULL;

    uint8_t raw[CJK_SD_MAX_BMP];
    uint16_t box_w = g_dsc->box_w;
    uint16_t box_h = g_dsc->box_h;
    if (box_w == 0 || box_h == 0) return NULL;

    uint32_t need_bytes = ((uint32_t)box_w * (uint32_t)box_h + 7u) >> 3;
    if (need_bytes > CJK_SD_MAX_BMP) return NULL;

    const uint8_t *src = NULL;
    const muse_cjk_ui_glyph_t *ui = ui_lookup(cp);
    if (ui) {
        src = &s_cjk_ui_bmp[ui->bmp_ofs];
    } else {
        if (!ensure_lock()) return NULL;
        xSemaphoreTake(s_lock, portMAX_DELAY);
        cjk_cache_entry_t *e = cache_load_locked(cp);
        if (e && e->byte_len >= need_bytes) {
            memcpy(raw, e->bmp, need_bytes);
            src = raw;
        }
        xSemaphoreGive(s_lock);
    }
    if (!src) return NULL;

    if (g_dsc->req_raw_bitmap) {
        if (src != raw) return src;
        return NULL;
    }

    uint8_t *out = draw_buf->data;
    uint32_t stride_out = lv_draw_buf_width_to_stride(box_w, LV_COLOR_FORMAT_A8);
    int32_t shift = 8;
    uint8_t cur = 0;
    const uint8_t *in = src;

    for (uint16_t y = 0; y < box_h; y++) {
        uint16_t x = 0;
        while (x < box_w) {
            if (shift >= 8) {
                cur = *in++;
                shift = 0;
            }
            int32_t n = 8 - shift;
            if (n > (int32_t)(box_w - x)) n = (int32_t)(box_w - x);
            while (n--) {
                uint32_t v = (cur >> (7 - shift)) & 1u;
                out[x++] = v ? 0xffu : 0x00u;
                shift++;
            }
        }
        out += stride_out;
    }

    lv_draw_buf_flush_cache(draw_buf, NULL);
    return draw_buf;
}

void muse_cjk_sd_set_ops(const muse_cjk_sd_ops_t *ops)
{
    if (!ensure_lock()) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (ops) s_ops = *ops;
    else memset(&s_ops, 0, sizeof(s_ops));
    s_retry_after_us = 0;
    xSemaphoreGive(s_lock);
}

void muse_cjk_sd_idle_tick(void)
{
    if (!atomic_load_explicit(&s_file_open_flag, memory_order_acquire)) return;
    if (!ensure_lock()) return;
    if (xSemaphoreTake(s_lock, 0) != pdTRUE) return;
    if (s_fp && (esp_timer_get_time() - s_last_io_us) >= CJK_SD_IDLE_US) {
        close_file_locked();
    }
    xSemaphoreGive(s_lock);
}

void muse_cjk_sd_invalidate(void)
{
    if (!ensure_lock()) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    close_file_locked();
    if (s_cmaps) {
        free(s_cmaps);
        s_cmaps = NULL;
    }
    if (s_cache) {
        memset(s_cache, 0, CACHE_ENTRIES * sizeof(cjk_cache_entry_t));
    }
    memset(&s_hdr, 0, sizeof(s_hdr));
    s_retry_after_us = 0;
    xSemaphoreGive(s_lock);
}

void muse_cjk_sd_get_stats(muse_cjk_sd_stats_t *out)
{
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->ui_hits = atomic_load_explicit(&s_stat_ui_hits, memory_order_relaxed);
    out->cache_hits = atomic_load_explicit(&s_stat_cache_hits, memory_order_relaxed);
    out->sd_reads = atomic_load_explicit(&s_stat_sd_reads, memory_order_relaxed);
    out->sd_errors = atomic_load_explicit(&s_stat_sd_errors, memory_order_relaxed);
    if (ensure_lock()) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        out->file_open = (s_fp != NULL);
        out->sd_ready = (s_cmaps != NULL);
        out->glyph_count = s_hdr.glyph_count;
        xSemaphoreGive(s_lock);
    }
}

const lv_font_t muse_font_cjk_16 = {
    .get_glyph_dsc = cjk_sd_get_glyph_dsc,
    .get_glyph_bitmap = cjk_sd_get_glyph_bitmap,
    .release_glyph = NULL,
    .line_height = 17,
    .base_line = 2,
    .subpx = LV_FONT_SUBPX_NONE,
    .underline_position = 0,
    .underline_thickness = 0,
    .dsc = NULL,
    .fallback = NULL,
    .user_data = NULL,
};

#endif /* CONFIG_MUSE_CJK_FONT_SD */
