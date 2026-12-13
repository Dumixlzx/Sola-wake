/*
 * Sola Wake Xiaomi BLE V2 (0xFE95 / 005E / 005F) private protocol PoC.
 * Gated behind CONFIG_SOLA_BLE_PROBE (default n).
 *
 * Strictly read-only on activity files (never sends 8/5 ACK/delete).
 * Auth key is stored locally in NVS ("sola_mi"/"auth_key") and never printed.
 */

#pragma once

#include <stdbool.h>
#include "noise_control.h"

#ifdef __cplusplus
extern "C" {
#endif

// Called once at boot from app_main (internal-RAM stack) after NVS init:
// caches saved peer/auth key in RAM and registers the "mi_band" capability.
void sola_mi_ble_init(void);

// Returns true if (addr, addr_type) matches the saved paired Mi Band peer
// (RAM-cached, PSRAM-safe; used to preserve the band bond during phone re-setup).
bool sola_mi_ble_is_saved_peer(const uint8_t addr[6], uint8_t addr_type);

// Handle console lines prefixed with "sola.mi" (from muse_glue.c).
bool sola_mi_ble_console(const char *line);

// Register Muse cloud commands (band.read_heart_rate, band.status, band.notify, band.vibrate)
// into link.register commands_v2.
void sola_mi_ble_register_commands(cJSON *commands);

// Dispatch Muse cloud commands from on_ws_command (PSRAM-safe; never touches NVS).
bool sola_mi_ble_handles_command(const char *command);
cJSON *sola_mi_ble_ws_command(const char *command, cJSON *params,
                              const char *request_id,
                              noise_ctrl_session_generation_t session_generation);

#ifdef __cplusplus
}
#endif
