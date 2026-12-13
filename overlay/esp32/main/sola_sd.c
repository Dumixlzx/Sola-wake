/*
 * Shared reference-counted microSD mount manager for Waveshare ESP32-S3-1.85C Rev2.0.
 */

#include "sdkconfig.h"

#if CONFIG_SOLA_BLE_PROBE

#include "sola_sd.h"

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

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

#endif /* CONFIG_SOLA_BLE_PROBE */
