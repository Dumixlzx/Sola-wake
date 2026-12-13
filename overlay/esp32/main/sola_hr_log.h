/*
 * Sola Wake local microSD live heart rate (HR) CSV logger.
 *
 * Design:
 * - Non-blocking bounded producer API called from BLE live HR handler.
 * - Dedicated background writer task sharing the ref-counted /sola_sd mount
 *   via sola_sd_acquire()/sola_sd_release().
 * - Writes UTF-8 CSV under /sola_sd/HR/YYYYMMDD.CSV (Beijing Time UTC+8)
 *   or /sola_sd/HR/UNSYNC.CSV when wall clock is not yet synced.
 * - Periodically flushes and fsyncs (<= 3 s) and drains/closes on session end.
 * - Repairs partial trailing lines left by abrupt power loss on file open.
 * - Never auto-formats SD, never deletes old files, never logs secrets or MACs.
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Initialize bounded queue and background writer task. Safe to call once at boot. */
bool sola_hr_log_init(void);

/* Start a new live HR acquisition session (generates a fresh collision-safe
 * 64-bit random session_id and resets seq to 0 so the first sample is seq=1).
 * Non-blocking. */
void sola_hr_log_begin_session(const char *source);

/* Enqueue one valid live HR sample (non-blocking, timeout 0).
 * Validates bpm (11..250), increments seq BEFORE enqueueing, and pushes to the
 * bounded queue. Returns true if enqueued, false if invalid or queue full.
 * Note: returning true means enqueued only, NOT confirmed persisted to SD. */
bool sola_hr_log_enqueue(const char *source, uint16_t bpm,
                         uint32_t uptime_ms, int64_t wall_unix_ms);

/* End the current live HR session: drain pending samples, fflush + fsync,
 * close the CSV file, and release the SD mount reference. Waits up to
 * drain_timeout_ms for the writer task to finish draining. */
void sola_hr_log_end_session(uint32_t drain_timeout_ms);

/* Handle '>sola.hr.*' console commands. Returns true if consumed. */
bool sola_hr_log_console(const char *line);

#ifdef __cplusplus
}
#endif
