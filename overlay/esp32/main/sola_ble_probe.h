/*
 * Sola Wake BLE Central discovery and standard Heart Rate Service (0x180D / 0x2A37)
 * verification module. Gated behind CONFIG_SOLA_BLE_PROBE (default n).
 *
 * Shares the NimBLE host initialized by ble_server_start() and runs all blocking
 * GAP/GATT procedures on a dedicated worker task.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Handle console lines prefixed with "sola.ble" (from muse_glue.c).
// Returns true if the line was recognized and handled.
bool sola_ble_probe_console(const char *line);

// Helpers shared with sola_mi_ble.c (reuses the latest scan cache & clock helpers).
bool sola_ble_probe_get_dev(int idx, uint8_t addr[6], uint8_t *addr_type, char name[32]);
int sola_ble_probe_find_mi_idx(void);
bool sola_ble_probe_stop_requested(void);
void sola_ble_probe_clear_stop(void);
int64_t sola_ble_probe_wall_unix_ms(void);
void sola_ble_probe_format_iso8601(int64_t unix_ms, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
