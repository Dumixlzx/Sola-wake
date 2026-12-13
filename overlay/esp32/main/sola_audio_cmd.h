/*
 * Sola Wake speaker & audio playback controls for Muse AI.
 * Gated behind CONFIG_SOLA_BLE_PROBE && CONFIG_MUSE_ENABLED.
 *
 * Exposes native Muse cloud commands:
 *   - audio.tone       (synthesized presets & custom melodies on built-in speaker)
 *   - audio.play_file  (stream MP3 or PCM WAV from the Muse VM via /fs/raw/)
 *   - audio.play_url   (stream MP3 or PCM WAV from an http(s):// URL via proxy)
 *   - audio.stop       (stop active playback immediately)
 *   - audio.volume     (inspect or set speaker volume 0..100 and mute switch)
 */

#pragma once

#include <stdbool.h>
#include "cJSON.h"
#include "noise_control.h"

#ifdef __cplusplus
extern "C" {
#endif

void sola_audio_init(void);
void sola_audio_stop(void);
bool sola_audio_console(const char *line);

void sola_audio_register_commands(cJSON *commands);
bool sola_audio_handles_command(const char *command);
cJSON *sola_audio_ws_command(const char *command, cJSON *params,
                             const char *request_id,
                             noise_ctrl_session_generation_t session_generation);

#ifdef __cplusplus
}
#endif
