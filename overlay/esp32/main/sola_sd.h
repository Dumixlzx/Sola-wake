/*
 * Shared reference-counted microSD mount manager for Sola Wake
 * (Waveshare ESP32-S3-Touch-LCD-1.85C Rev2.0, 1-bit SDMMC).
 *
 * Allows concurrent users (SD audio playback + BLE sleep archive writer/reader)
 * to share a single FATFS mount at SOLA_SD_MOUNT without unmounting each other
 * or interrupting active audio playback.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SOLA_SD_MOUNT "/sola_sd"

/* Acquire a reference to the mounted microSD volume.
 * Mounts on the 0 -> 1 transition; subsequent callers share the existing mount.
 * Returns ESP_OK on success (and sets *mount_point_out to SOLA_SD_MOUNT if non-NULL). */
esp_err_t sola_sd_acquire(const char **mount_point_out);

/* Release one reference. Unmounts the card only when the refcount reaches 0. */
void sola_sd_release(void);

/* Diagnostic helpers. */
bool sola_sd_is_mounted(void);
uint32_t sola_sd_refcount(void);

/* Console commands (>sola.sd.put.*, >sola.font.status, >sola.font.reload). */
bool sola_sd_console(const char *line);

#ifdef __cplusplus
}
#endif
