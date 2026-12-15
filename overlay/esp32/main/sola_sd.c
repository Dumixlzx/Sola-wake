/*
 * Shared reference-counted microSD mount manager for Waveshare ESP32-S3-1.85C Rev2.0.
 */

#include "sdkconfig.h"

#if CONFIG_SOLA_BLE_PROBE

#include "sola_sd.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "esp_log.h"
#include "esp_rom_crc.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "mbedtls/base64.h"

#if CONFIG_MUSE_CJK_FONT_SD
#include "fonts/muse_font_cjk_sd.h"
#include "muse_state.h"
#endif

#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
#include "driver/gpio.h"
#include "driver/sdmmc_host.h"
#include "esp_vfs_fat.h"
#endif

static const char *TAG = "sola.sd";

static portMUX_TYPE s_init_mux = portMUX_INITIALIZER_UNLOCKED;
static SemaphoreHandle_t s_sd_lock;
static uint32_t s_mount_refs;
#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
static sdmmc_card_t *s_sd_card;
#endif

static bool ensure_lock(void) {
    if (s_sd_lock) return true;
    SemaphoreHandle_t m = xSemaphoreCreateMutex();
    if (!m) return false;
    portENTER_CRITICAL(&s_init_mux);
    if (!s_sd_lock) {
        s_sd_lock = m;
        m = NULL;
    }
    portEXIT_CRITICAL(&s_init_mux);
    if (m) vSemaphoreDelete(m);
    return true;
}

esp_err_t sola_sd_acquire(const char **mount_point_out) {
#if !CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
    (void)mount_point_out;
    return ESP_ERR_NOT_SUPPORTED;
#else
    if (!ensure_lock()) return ESP_ERR_NO_MEM;
    xSemaphoreTake(s_sd_lock, portMAX_DELAY);

    if (s_mount_refs == 0) {
        // Waveshare ESP32-S3-Touch-LCD-1.85C Rev2.0: 1-bit SDMMC on CLK=14, CMD=17, D0=16.
        sdmmc_host_t host = SDMMC_HOST_DEFAULT();
        sdmmc_slot_config_t slot = SDMMC_SLOT_CONFIG_DEFAULT();
        slot.width = 1;
        slot.clk = GPIO_NUM_14;
        slot.cmd = GPIO_NUM_17;
        slot.d0 = GPIO_NUM_16;
        slot.flags |= SDMMC_SLOT_FLAG_INTERNAL_PULLUP;
        const esp_vfs_fat_sdmmc_mount_config_t config = {
            .format_if_mount_failed = false,
            .max_files = 6,
            .allocation_unit_size = 0,
        };
        sdmmc_card_t *card = NULL;
        esp_err_t err = esp_vfs_fat_sdmmc_mount(SOLA_SD_MOUNT, &host, &slot, &config, &card);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "SD mount failed: %s", esp_err_to_name(err));
            xSemaphoreGive(s_sd_lock);
            return err;
        }
        s_sd_card = card;
        ESP_LOGI(TAG, "SD mounted at %s (max_files=6)", SOLA_SD_MOUNT);
    }

    s_mount_refs++;
    if (mount_point_out) *mount_point_out = SOLA_SD_MOUNT;
    xSemaphoreGive(s_sd_lock);
    return ESP_OK;
#endif
}

void sola_sd_release(void) {
#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
    if (!ensure_lock()) return;
    xSemaphoreTake(s_sd_lock, portMAX_DELAY);
    if (s_mount_refs > 0) {
        s_mount_refs--;
        if (s_mount_refs == 0 && s_sd_card) {
            esp_err_t err = esp_vfs_fat_sdcard_unmount(SOLA_SD_MOUNT, s_sd_card);
            if (err != ESP_OK) {
                ESP_LOGW(TAG, "SD unmount: %s", esp_err_to_name(err));
            } else {
                ESP_LOGI(TAG, "SD unmounted (%s)", SOLA_SD_MOUNT);
            }
            s_sd_card = NULL;
        }
    }
    xSemaphoreGive(s_sd_lock);
#endif
}

bool sola_sd_is_mounted(void) {
    if (!s_sd_lock) return false;
    xSemaphoreTake(s_sd_lock, portMAX_DELAY);
    bool m = s_mount_refs > 0;
    xSemaphoreGive(s_sd_lock);
    return m;
}

uint32_t sola_sd_refcount(void) {
    if (!s_sd_lock) return 0;
    xSemaphoreTake(s_sd_lock, portMAX_DELAY);
    uint32_t r = s_mount_refs;
    xSemaphoreGive(s_sd_lock);
    return r;
}

/* ---- Atomic CRC32-verified serial uploader (>sola.sd.put.*) --------------- */

static struct {
    FILE *fp;
    bool sd_held;
    char final_path[96];
    char tmp_path[104];
    uint32_t bytes;
    uint32_t crc;
} s_put;

static void sd_put_abort(void) {
    if (s_put.fp) {
        fclose(s_put.fp);
        s_put.fp = NULL;
    }
    if (s_put.tmp_path[0]) {
        unlink(s_put.tmp_path);
        s_put.tmp_path[0] = '\0';
    }
    s_put.final_path[0] = '\0';
    s_put.bytes = 0;
    s_put.crc = 0;
    if (s_put.sd_held) {
        s_put.sd_held = false;
        sola_sd_release();
    }
}

static bool valid_rel_path(const char *rel) {
    if (!rel || !rel[0] || rel[0] == '/' || strlen(rel) > 64) return false;
    if (strstr(rel, "..")) return false;
    for (const char *p = rel; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

static void ensure_parent_dirs(const char *full_path) {
    char buf[96];
    snprintf(buf, sizeof(buf), "%s", full_path);
    size_t root_len = strlen(SOLA_SD_MOUNT);
    for (char *p = buf + root_len + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0775);
            *p = '/';
        }
    }
}

bool sola_sd_console(const char *line) {
    if (!line) return false;
#if CONFIG_MUSE_CJK_FONT_SD
    if (!strcmp(line, "sola.font.status")) {
        muse_cjk_sd_stats_t st;
        muse_cjk_sd_get_stats(&st);
        printf("@sola.font.status open=%d ready=%d glyphs=%u ui_hits=%u cache_hits=%u sd_reads=%u sd_errors=%u sd_refs=%u\n",
               st.file_open ? 1 : 0, st.sd_ready ? 1 : 0, (unsigned)st.glyph_count,
               (unsigned)st.ui_hits, (unsigned)st.cache_hits, (unsigned)st.sd_reads,
               (unsigned)st.sd_errors, (unsigned)sola_sd_refcount());
        fflush(stdout);
        return true;
    }
    if (!strcmp(line, "sola.font.reload")) {
        muse_cjk_sd_invalidate();
        printf("@sola.font reloaded\n");
        fflush(stdout);
        return true;
    }
    if (!strncmp(line, "sola.font.test=", 15)) {
        muse_state_set_caption("%s", line + 15);
        printf("@sola.font.test shown\n");
        fflush(stdout);
        return true;
    }
#endif
    if (!strcmp(line, "sola.sd.put.abort")) {
        sd_put_abort();
        printf("@sola.sd.put aborted\n");
        fflush(stdout);
        return true;
    }
    if (!strncmp(line, "sola.sd.put.begin=", 18)) {
        const char *rel = line + 18;
        sd_put_abort();
        if (!valid_rel_path(rel)) {
            printf("@sola.sd.put err bad_path\n");
            fflush(stdout);
            return true;
        }
        const char *mnt = NULL;
        esp_err_t err = sola_sd_acquire(&mnt);
        if (err != ESP_OK || !mnt) {
            printf("@sola.sd.put err mount=%s\n", esp_err_to_name(err));
            fflush(stdout);
            return true;
        }
        s_put.sd_held = true;
        snprintf(s_put.final_path, sizeof(s_put.final_path), "%s/%s", mnt, rel);
        snprintf(s_put.tmp_path, sizeof(s_put.tmp_path), "%s.tmp", s_put.final_path);
        ensure_parent_dirs(s_put.final_path);
        s_put.fp = fopen(s_put.tmp_path, "wb");
        if (!s_put.fp) {
            int e = errno;
            sd_put_abort();
            printf("@sola.sd.put err open=%d\n", e);
            fflush(stdout);
            return true;
        }
        s_put.bytes = 0;
        s_put.crc = 0;
        printf("@sola.sd.put ready path=%s\n", s_put.final_path);
        fflush(stdout);
        return true;
    }
    if (!strncmp(line, "sola.sd.put.data=", 17)) {
        if (!s_put.fp) {
            printf("@sola.sd.put err not_open\n");
            fflush(stdout);
            return true;
        }
        const char *b64 = line + 17;
        size_t blen = strlen(b64);
        uint8_t raw[768];
        size_t olen = 0;
        int rc = mbedtls_base64_decode(raw, sizeof(raw), &olen, (const unsigned char *)b64, blen);
        if (rc != 0) {
            printf("@sola.sd.put err b64=%d\n", rc);
            fflush(stdout);
            return true;
        }
        if (olen > 0 && fwrite(raw, 1, olen, s_put.fp) != olen) {
            int e = errno;
            sd_put_abort();
            printf("@sola.sd.put err write=%d\n", e);
            fflush(stdout);
            return true;
        }
        s_put.bytes += (uint32_t)olen;
        s_put.crc = esp_rom_crc32_le(s_put.crc, raw, (uint32_t)olen);
        printf("@sola.sd.put ok %u\n", (unsigned)s_put.bytes);
        fflush(stdout);
        return true;
    }
    if (!strncmp(line, "sola.sd.put.end=", 16)) {
        if (!s_put.fp) {
            printf("@sola.sd.put err not_open\n");
            fflush(stdout);
            return true;
        }
        uint32_t expect = (uint32_t)strtoul(line + 16, NULL, 16);
        if (expect != s_put.crc) {
            uint32_t got = s_put.crc;
            sd_put_abort();
            printf("@sola.sd.put err crc got=0x%08x expect=0x%08x\n", (unsigned)got, (unsigned)expect);
            fflush(stdout);
            return true;
        }
        bool ok = (fflush(s_put.fp) == 0 && fsync(fileno(s_put.fp)) == 0);
        if (fclose(s_put.fp) != 0) ok = false;
        s_put.fp = NULL;
        if (!ok) {
            sd_put_abort();
            printf("@sola.sd.put err fsync\n");
            fflush(stdout);
            return true;
        }
        (void)unlink(s_put.final_path);
        if (rename(s_put.tmp_path, s_put.final_path) != 0) {
            int e = errno;
            sd_put_abort();
            printf("@sola.sd.put err rename=%d\n", e);
            fflush(stdout);
            return true;
        }
        uint32_t total = s_put.bytes;
        uint32_t crc = s_put.crc;
        char done_path[96];
        snprintf(done_path, sizeof(done_path), "%s", s_put.final_path);
        s_put.tmp_path[0] = '\0';
        s_put.final_path[0] = '\0';
        s_put.bytes = 0;
        s_put.crc = 0;
        if (s_put.sd_held) {
            s_put.sd_held = false;
            sola_sd_release();
        }
#if CONFIG_MUSE_CJK_FONT_SD
        if (strstr(done_path, "/FONTS/")) {
            muse_cjk_sd_invalidate();
        }
#endif
        printf("@sola.sd.put done path=%s bytes=%u crc=0x%08x\n",
               done_path, (unsigned)total, (unsigned)crc);
        fflush(stdout);
        return true;
    }
    return false;
}

#endif /* CONFIG_SOLA_BLE_PROBE */
