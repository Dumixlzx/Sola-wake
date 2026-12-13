/*
 * Sola Wake local microSD live heart rate (HR) CSV logger implementation.
 *
 * Console commands (prefixed with '>' on USB serial):
 *   >sola.hr.status                 Show current session & boot totals, path, errors
 *   >sola.hr.ls                     List CSV files under /sola_sd/HR
 *   >sola.hr.cat=<FILE>             Read back /sola_sd/HR/<FILE> over serial
 *   >sola.hr.flush                  Force immediate flush + fsync of buffered rows
 *   >sola.hr.clock=real|unsync|set,<unix_s>  Test clock override (does not touch TLS/system clock)
 *   >sola.hr.sim_err=none|mount|enospc|eio|fsync  Test fault injection & recovery
 *   >sola.hr.sim_partial=<FILE>     Append an incomplete trailing line to test power-cut repair
 */

#include "sdkconfig.h"

#if CONFIG_SOLA_BLE_PROBE

#include "sola_hr_log.h"
#include "sola_sd.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

static const char *TAG = "sola.hr.log";

#define HR_DIR_PATH             SOLA_SD_MOUNT "/HR"
#define HR_CSV_HEADER           "session_id,seq,source,received_at,uptime_ms,bpm,time_valid\n"
#define HR_QUEUE_LEN            128
#define HR_TASK_STACK_BYTES     8192
#define HR_TASK_PRIO            3
#define HR_SYNC_INTERVAL_MS     3000U
#define HR_IDLE_CLOSE_MS        10000U
#define HR_ERR_LOG_MIN_MS       5000U
#define HR_BACKOFF_MIN_MS       1000U
#define HR_BACKOFF_MAX_MS       15000U
#define HR_WALL_VALID_MIN_MS    1700000000000LL /* 2023-11-14 UTC */
#define HR_BJT_OFFSET_SEC       (8LL * 3600LL)
#define HR_TAIL_SCAN_CHUNK      256

typedef enum {
    HR_MSG_BEGIN = 1,
    HR_MSG_SAMPLE = 2,
    HR_MSG_FLUSH = 3,
    HR_MSG_END = 4,
} hr_msg_type_t;

typedef enum {
    HR_CLK_REAL = 0,
    HR_CLK_UNSYNC = 1,
    HR_CLK_SET = 2,
} hr_clock_mode_t;

typedef enum {
    HR_SIM_NONE = 0,
    HR_SIM_MOUNT = 1,
    HR_SIM_ENOSPC = 2,
    HR_SIM_EIO = 3,
    HR_SIM_FSYNC = 4,
} hr_sim_err_t;

typedef struct {
    hr_msg_type_t type;
    char session_id[17];
    uint32_t seq;
    char source[12];
    uint16_t bpm;
    uint32_t uptime_ms;
    int64_t wall_unix_ms;
    SemaphoreHandle_t done_sem;
} hr_log_msg_t;

typedef struct {
    bool active;
    char session_id[17];
    char source[12];
    uint32_t prod_seq;

    /* Per-session accounting invariant:
     * session_valid == session_confirmed + session_inflight +
     *                  session_unconfirmed + session_pending +
     *                  session_dropped_qfull + session_dropped_io */
    uint32_t session_valid;
    uint32_t session_confirmed;
    uint32_t session_inflight;
    uint32_t session_unconfirmed;
    uint32_t session_pending;
    uint32_t session_dropped_qfull;
    uint32_t session_dropped_io;

    /* Cumulative since boot */
    uint32_t total_valid;
    uint32_t total_confirmed;
    uint32_t total_unconfirmed;
    uint32_t total_dropped_qfull;
    uint32_t total_dropped_io;
    uint32_t repaired_tails;

    /* Current/last file path & error diagnostics */
    char current_path[64];
    int last_err_code;
    int last_errno;
    char last_err_msg[64];

    /* Test clock override (no system clock mutation) */
    hr_clock_mode_t clock_mode;
    int64_t clock_base_unix_ms;
    int64_t clock_base_mono_ms;

    /* Test fault injection */
    hr_sim_err_t sim_err;
} hr_log_state_t;

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static hr_log_state_t s_st;
static QueueHandle_t s_q;
static TaskHandle_t s_task;
static SemaphoreHandle_t s_init_lock;
static SemaphoreHandle_t s_ctrl_lock;
static SemaphoreHandle_t s_ctrl_done;
static volatile bool s_force_end;
static volatile bool s_force_flush;

/* Writer-task-owned state (accessed only from writer task). */
typedef struct {
    bool sd_held;
    FILE *fp;
    char open_path[64];
    uint32_t inflight;
    int64_t first_inflight_ms;
    int64_t last_activity_ms;

    /* Backoff & rate-limited error logging */
    bool in_error;
    uint32_t backoff_ms;
    int64_t next_retry_ms;
    int64_t last_err_log_ms;
    int last_logged_err;
    uint32_t outage_dropped;
    uint32_t outage_unconfirmed;
} hr_writer_t;

static hr_writer_t s_w;

static inline int64_t mono_ms(void) {
    return esp_timer_get_time() / 1000LL;
}

static void generate_session_id(char out[17]) {
    uint64_t rnd = 0;
    do {
        esp_fill_random(&rnd, sizeof(rnd));
    } while (rnd == 0);
    snprintf(out, 17, "%016" PRIx64, rnd);
}

static void copy_source(char dst[12], const char *src) {
    if (!src || !src[0]) src = "mi_live";
    size_t i = 0;
    for (; i < 11 && src[i]; i++) {
        unsigned char c = (unsigned char)src[i];
        /* Keep CSV-safe ASCII identifier characters only. */
        if (isalnum(c) || c == '_' || c == '-') {
            dst[i] = (char)c;
        } else {
            dst[i] = '_';
        }
    }
    dst[i] = '\0';
    if (i == 0) strcpy(dst, "mi_live");
}

static const char *clock_mode_name(hr_clock_mode_t m) {
    switch (m) {
        case HR_CLK_UNSYNC: return "unsync";
        case HR_CLK_SET:    return "set";
        default:            return "real";
    }
}

static const char *sim_err_name(hr_sim_err_t e) {
    switch (e) {
        case HR_SIM_MOUNT:  return "mount";
        case HR_SIM_ENOSPC: return "enospc";
        case HR_SIM_EIO:    return "eio";
        case HR_SIM_FSYNC:  return "fsync";
        default:            return "none";
    }
}

static void record_error(hr_writer_t *w, int err_code, int err_no, const char *msg) {
    int64_t now = mono_ms();
    portENTER_CRITICAL(&s_mux);
    s_st.last_err_code = err_code;
    s_st.last_errno = err_no;
    snprintf(s_st.last_err_msg, sizeof(s_st.last_err_msg), "%s", msg ? msg : "io_error");
    portEXIT_CRITICAL(&s_mux);

    bool should_log = !w->in_error ||
                      w->last_logged_err != err_code ||
                      (now - w->last_err_log_ms) >= (int64_t)HR_ERR_LOG_MIN_MS;
    if (!w->in_error) {
        w->in_error = true;
        w->backoff_ms = HR_BACKOFF_MIN_MS;
    } else if (w->backoff_ms < HR_BACKOFF_MAX_MS) {
        uint32_t next = w->backoff_ms * 2U;
        w->backoff_ms = (next > HR_BACKOFF_MAX_MS) ? HR_BACKOFF_MAX_MS : next;
    }
    w->next_retry_ms = now + (int64_t)w->backoff_ms;

    if (should_log) {
        w->last_err_log_ms = now;
        w->last_logged_err = err_code;
        ESP_LOGW(TAG, "SD log error: %s (code=%d errno=%d backoff=%" PRIu32 "ms)",
                 msg ? msg : "io_error", err_code, err_no, w->backoff_ms);
        printf("@sola.hr.err msg=\"%s\" code=%d errno=%d backoff_ms=%" PRIu32 "\n",
               msg ? msg : "io_error", err_code, err_no, w->backoff_ms);
        fflush(stdout);
    }
}

static void mark_inflight_failed(hr_writer_t *w) {
    if (w->inflight == 0) return;
    uint32_t n = w->inflight;
    w->inflight = 0;
    w->first_inflight_ms = 0;
    w->outage_unconfirmed += n;
    portENTER_CRITICAL(&s_mux);
    if (s_st.session_inflight >= n) s_st.session_inflight -= n;
    else s_st.session_inflight = 0;
    s_st.session_unconfirmed += n;
    s_st.total_unconfirmed += n;
    portEXIT_CRITICAL(&s_mux);
}

static bool sync_open_file(hr_writer_t *w, bool force);

static void close_file_and_maybe_release(hr_writer_t *w, bool release_sd, bool sync_first) {
    if (w->fp) {
        if (sync_first && w->inflight > 0) {
            /* sync_open_file closes & releases SD if sync fails. */
            (void)sync_open_file(w, false);
        } else if (w->inflight > 0) {
            mark_inflight_failed(w);
        }

        if (w->fp) {
            if (fclose(w->fp) != 0) {
                int saved_errno = errno;
                record_error(w, ESP_FAIL, saved_errno, "fclose_failed");
            }
            w->fp = NULL;
            w->open_path[0] = '\0';
        }
    }
    if (release_sd && w->sd_held) {
        sola_sd_release();
        w->sd_held = false;
    }
}

static bool sync_open_file(hr_writer_t *w, bool force) {
    if (!w->fp) return true;
    if (!force && w->inflight == 0) return true;

    hr_sim_err_t sim;
    portENTER_CRITICAL(&s_mux);
    sim = s_st.sim_err;
    portEXIT_CRITICAL(&s_mux);

    int f_rc = 0;
    int s_rc = 0;
    int saved_errno = 0;

    if (sim == HR_SIM_FSYNC) {
        s_rc = -1;
        saved_errno = EIO;
    } else {
        f_rc = fflush(w->fp);
        if (f_rc != 0) saved_errno = errno;
        if (f_rc == 0) {
            s_rc = fsync(fileno(w->fp));
            if (s_rc != 0) saved_errno = errno;
        }
    }

    if (f_rc == 0 && s_rc == 0 && !ferror(w->fp)) {
        uint32_t n = w->inflight;
        w->inflight = 0;
        w->first_inflight_ms = 0;
        if (n > 0) {
            portENTER_CRITICAL(&s_mux);
            if (s_st.session_inflight >= n) s_st.session_inflight -= n;
            else s_st.session_inflight = 0;
            s_st.session_confirmed += n;
            s_st.total_confirmed += n;
            portEXIT_CRITICAL(&s_mux);
        }
        if (w->in_error && n > 0) {
            uint32_t dropped = w->outage_dropped;
            uint32_t unconf = w->outage_unconfirmed;
            w->in_error = false;
            w->backoff_ms = 0;
            w->next_retry_ms = 0;
            w->outage_dropped = 0;
            w->outage_unconfirmed = 0;
            ESP_LOGI(TAG, "SD log recovered (%s): dropped=%" PRIu32 " unconfirmed=%" PRIu32,
                     w->open_path, dropped, unconf);
            printf("@sola.hr.recovered path=\"%s\" dropped=%" PRIu32 " unconfirmed=%" PRIu32 "\n",
                   w->open_path, dropped, unconf);
            fflush(stdout);
        }
        return true;
    }

    mark_inflight_failed(w);
    record_error(w, ESP_FAIL, saved_errno,
                 (f_rc != 0) ? "fflush_failed" : "fsync_failed");
    /* Close and release SD so next retry remounts cleanly. */
    close_file_and_maybe_release(w, true, false);
    return false;
}

/* Inspect existing CSV file tail; if power cut left an incomplete trailing line
 * (missing trailing '\n' or containing NUL bytes), truncate cleanly back to the
 * last complete '\n' + 1 (or 0 if no complete line exists). */
static esp_err_t repair_partial_tail_if_needed(const char *path, bool *need_header_out) {
    *need_header_out = false;
    struct stat st;
    if (stat(path, &st) != 0) {
        if (errno == ENOENT) {
            *need_header_out = true;
            return ESP_OK;
        }
        return ESP_FAIL;
    }
    if (st.st_size == 0) {
        *need_header_out = true;
        return ESP_OK;
    }

    FILE *fp = fopen(path, "r+b");
    if (!fp) return ESP_FAIL;

    off_t size = st.st_size;
    uint8_t buf[HR_TAIL_SCAN_CHUNK];
    off_t clean_len = size;
    bool dirty = false;

    /* Read last byte first for fast clean path. */
    if (fseeko(fp, size - 1, SEEK_SET) != 0) {
        fclose(fp);
        return ESP_FAIL;
    }
    int last_ch = fgetc(fp);
    if (last_ch == EOF) {
        fclose(fp);
        return ESP_FAIL;
    }

    /* Walk backwards from EOF in chunks to inspect the final line for either
     * missing '\n' or embedded NUL bytes (FAT zero-filled tail). */
    off_t scan_end = size;
    if (last_ch != '\n') {
        dirty = true;
    } else {
        /* Last byte is '\n'; still check if the final line contains NULs. */
        scan_end = size - 1;
    }

    off_t last_good_nl = -1;
    bool found_nl = false;
    bool nul_in_last_line = false;

    while (scan_end > 0 && !found_nl) {
        off_t chunk_start = (scan_end > HR_TAIL_SCAN_CHUNK) ? (scan_end - HR_TAIL_SCAN_CHUNK) : 0;
        size_t chunk_len = (size_t)(scan_end - chunk_start);
        if (fseeko(fp, chunk_start, SEEK_SET) != 0 ||
            fread(buf, 1, chunk_len, fp) != chunk_len) {
            fclose(fp);
            return ESP_FAIL;
        }
        for (size_t i = chunk_len; i > 0; i--) {
            uint8_t b = buf[i - 1];
            if (b == '\n') {
                last_good_nl = chunk_start + (off_t)(i - 1);
                found_nl = true;
                break;
            }
            if (b == '\0') {
                nul_in_last_line = true;
            }
        }
        scan_end = chunk_start;
    }

    if (nul_in_last_line) {
        dirty = true;
    }

    if (dirty) {
        clean_len = found_nl ? (last_good_nl + 1) : 0;
        int tr_rc = ftruncate(fileno(fp), clean_len);
        int sy_rc = (tr_rc == 0) ? fsync(fileno(fp)) : -1;
        int cl_rc = fclose(fp);
        if (tr_rc != 0 || sy_rc != 0 || cl_rc != 0) {
            return ESP_FAIL;
        }
        portENTER_CRITICAL(&s_mux);
        s_st.repaired_tails++;
        portEXIT_CRITICAL(&s_mux);
        ESP_LOGW(TAG, "Repaired partial trailing line in %s: %ld -> %ld bytes",
                 path, (long)size, (long)clean_len);
        printf("@sola.hr.repaired path=\"%s\" old_bytes=%ld new_bytes=%ld\n",
               path, (long)size, (long)clean_len);
        fflush(stdout);
        if (clean_len == 0) {
            *need_header_out = true;
        }
        return ESP_OK;
    }

    if (fclose(fp) != 0) return ESP_FAIL;
    return ESP_OK;
}

static bool ensure_hr_dir(hr_writer_t *w) {
    struct stat st;
    if (stat(HR_DIR_PATH, &st) == 0) {
        if (S_ISDIR(st.st_mode)) return true;
        record_error(w, ESP_ERR_INVALID_STATE, ENOTDIR, "hr_path_not_dir");
        return false;
    }
    if (mkdir(HR_DIR_PATH, 0755) != 0 && errno != EEXIST) {
        record_error(w, ESP_FAIL, errno, "mkdir_hr_failed");
        return false;
    }
    return true;
}

static bool ensure_file_open(hr_writer_t *w, const char *target_path) {
    hr_sim_err_t sim;
    portENTER_CRITICAL(&s_mux);
    sim = s_st.sim_err;
    portEXIT_CRITICAL(&s_mux);

    if (sim == HR_SIM_MOUNT) {
        close_file_and_maybe_release(w, true, false);
        record_error(w, ESP_ERR_NOT_FOUND, ENODEV, "sd_mount_failed");
        return false;
    }

    if (w->fp && strcmp(w->open_path, target_path) == 0) {
        return true;
    }

    /* Switching files (e.g., UNSYNC -> YYYYMMDD or midnight rollover):
     * sync & close old file first, keep SD ref held. */
    if (w->fp) {
        close_file_and_maybe_release(w, false, true);
        if (w->in_error && !w->sd_held) {
            return false;
        }
    }

    if (!w->sd_held) {
        esp_err_t merr = sola_sd_acquire(NULL);
        if (merr != ESP_OK) {
            record_error(w, merr, EIO, "sd_mount_failed");
            return false;
        }
        w->sd_held = true;
    }

    if (!ensure_hr_dir(w)) {
        close_file_and_maybe_release(w, true, false);
        return false;
    }

    bool need_header = false;
    if (repair_partial_tail_if_needed(target_path, &need_header) != ESP_OK) {
        record_error(w, ESP_FAIL, errno, "tail_check_failed");
        close_file_and_maybe_release(w, true, false);
        return false;
    }

    FILE *fp = fopen(target_path, "ab");
    if (!fp) {
        record_error(w, ESP_FAIL, errno, "fopen_failed");
        close_file_and_maybe_release(w, true, false);
        return false;
    }

    if (need_header) {
        size_t hlen = strlen(HR_CSV_HEADER);
        bool hdr_ok = (fwrite(HR_CSV_HEADER, 1, hlen, fp) == hlen) &&
                      (fflush(fp) == 0) &&
                      (fsync(fileno(fp)) == 0) &&
                      !ferror(fp);
        if (!hdr_ok) {
            int saved_errno = errno;
            (void)fclose(fp);
            record_error(w, ESP_FAIL, saved_errno, "write_header_failed");
            close_file_and_maybe_release(w, true, false);
            return false;
        }
    }

    w->fp = fp;
    snprintf(w->open_path, sizeof(w->open_path), "%s", target_path);
    portENTER_CRITICAL(&s_mux);
    snprintf(s_st.current_path, sizeof(s_st.current_path), "%s", target_path);
    portEXIT_CRITICAL(&s_mux);
    return true;
}

static void build_target_and_ts(int64_t wall_unix_ms,
                                char path_out[64],
                                char ts_out[32],
                                int *time_valid_out) {
    if (wall_unix_ms != INT64_MIN && wall_unix_ms >= HR_WALL_VALID_MIN_MS) {
        time_t bjt_sec = (time_t)((wall_unix_ms / 1000LL) + HR_BJT_OFFSET_SEC);
        struct tm tm_bjt;
        if (gmtime_r(&bjt_sec, &tm_bjt)) {
            char date8[12] = {0};
            char dt19[24] = {0};
            if (strftime(date8, sizeof(date8), "%Y%m%d", &tm_bjt) == 8 &&
                strftime(dt19, sizeof(dt19), "%Y-%m-%dT%H:%M:%S", &tm_bjt) == 19) {
                snprintf(path_out, 64, "%s/%s.CSV", HR_DIR_PATH, date8);
                snprintf(ts_out, 32, "%s+08:00", dt19);
                *time_valid_out = 1;
                return;
            }
        }
    }
    snprintf(path_out, 64, "%s/UNSYNC.CSV", HR_DIR_PATH);
    ts_out[0] = '\0';
    *time_valid_out = 0;
}

static void drop_sample_io(hr_writer_t *w) {
    w->outage_dropped++;
    portENTER_CRITICAL(&s_mux);
    s_st.session_dropped_io++;
    s_st.total_dropped_io++;
    portEXIT_CRITICAL(&s_mux);
}

static void handle_sample(hr_writer_t *w, const hr_log_msg_t *m) {
    int64_t now = mono_ms();
    w->last_activity_ms = now;

    /* Respect exponential backoff window during SD outage. */
    if (w->in_error && now < w->next_retry_ms) {
        drop_sample_io(w);
        return;
    }

    char target_path[64];
    char ts_buf[32];
    int time_valid = 0;
    build_target_and_ts(m->wall_unix_ms, target_path, ts_buf, &time_valid);

    if (!ensure_file_open(w, target_path)) {
        drop_sample_io(w);
        return;
    }

    char line[128];
    int n = snprintf(line, sizeof(line), "%s,%" PRIu32 ",%s,%s,%" PRIu32 ",%u,%d\n",
                     m->session_id, m->seq, m->source, ts_buf,
                     m->uptime_ms, (unsigned)m->bpm, time_valid);
    if (n <= 0 || (size_t)n >= sizeof(line)) {
        drop_sample_io(w);
        return;
    }

    hr_sim_err_t sim;
    portENTER_CRITICAL(&s_mux);
    sim = s_st.sim_err;
    portEXIT_CRITICAL(&s_mux);

    size_t written = 0;
    int saved_errno = 0;
    if (sim == HR_SIM_ENOSPC) {
        written = 0;
        saved_errno = ENOSPC;
    } else if (sim == HR_SIM_EIO) {
        written = 0;
        saved_errno = EIO;
    } else {
        written = fwrite(line, 1, (size_t)n, w->fp);
        if (written != (size_t)n) saved_errno = errno;
    }

    if (written == (size_t)n && !ferror(w->fp)) {
        if (w->inflight == 0) {
            w->first_inflight_ms = now;
        }
        w->inflight++;
        portENTER_CRITICAL(&s_mux);
        s_st.session_inflight++;
        portEXIT_CRITICAL(&s_mux);

        /* If recovering from an error streak, immediately fsync the first
         * written record so recovery is confirmed right away. */
        if (w->in_error) {
            (void)sync_open_file(w, true);
        }
        return;
    }

    if (written == 0) {
        /* 0 bytes written for this record -> cleanly dropped_io; any prior
         * inflight records in stdio buffer become unconfirmed. */
        drop_sample_io(w);
    } else {
        /* Partial short write -> record state on disk is uncertain -> unconfirmed. */
        w->outage_unconfirmed++;
        portENTER_CRITICAL(&s_mux);
        s_st.session_unconfirmed++;
        s_st.total_unconfirmed++;
        portEXIT_CRITICAL(&s_mux);
    }

    mark_inflight_failed(w);
    record_error(w, (saved_errno == ENOSPC) ? ESP_ERR_NO_MEM : ESP_FAIL,
                 saved_errno, (saved_errno == ENOSPC) ? "sd_disk_full" : "fwrite_failed");
    close_file_and_maybe_release(w, true, false);
}

static void drain_queued_samples_on_end(hr_writer_t *w) {
    hr_log_msg_t m;
    while (xQueueReceive(s_q, &m, 0) == pdTRUE) {
        if (m.type == HR_MSG_SAMPLE) {
            portENTER_CRITICAL(&s_mux);
            if (s_st.session_pending > 0) s_st.session_pending--;
            portEXIT_CRITICAL(&s_mux);
            handle_sample(w, &m);
        } else if (m.done_sem) {
            xSemaphoreGive(m.done_sem);
        }
    }
}

static void hr_writer_task(void *arg) {
    (void)arg;
    hr_log_msg_t msg;

    for (;;) {
        TickType_t wait_ticks = pdMS_TO_TICKS(500);
        if (s_w.inflight > 0) {
            int64_t elapsed = mono_ms() - s_w.first_inflight_ms;
            int64_t rem = (int64_t)HR_SYNC_INTERVAL_MS - elapsed;
            if (rem <= 0) rem = 10;
            if (rem < 500) wait_ticks = pdMS_TO_TICKS((uint32_t)rem);
        }

        if (xQueueReceive(s_q, &msg, wait_ticks) == pdTRUE) {
            switch (msg.type) {
                case HR_MSG_BEGIN:
                    /* Allow immediate retry on a new session if previously in backoff. */
                    s_w.next_retry_ms = 0;
                    /* Ensure any previous unclosed file is synced & closed cleanly. */
                    if (s_w.fp) {
                        close_file_and_maybe_release(&s_w, false, true);
                    }
                    break;

                case HR_MSG_SAMPLE:
                    portENTER_CRITICAL(&s_mux);
                    if (s_st.session_pending > 0) s_st.session_pending--;
                    portEXIT_CRITICAL(&s_mux);
                    handle_sample(&s_w, &msg);
                    /* Batch: drain up to 15 immediately-ready samples before checking sync. */
                    for (int b = 0; b < 15; b++) {
                        hr_log_msg_t next;
                        if (xQueuePeek(s_q, &next, 0) != pdTRUE || next.type != HR_MSG_SAMPLE) {
                            break;
                        }
                        if (xQueueReceive(s_q, &next, 0) == pdTRUE) {
                            portENTER_CRITICAL(&s_mux);
                            if (s_st.session_pending > 0) s_st.session_pending--;
                            portEXIT_CRITICAL(&s_mux);
                            handle_sample(&s_w, &next);
                        }
                    }
                    break;

                case HR_MSG_FLUSH:
                    (void)sync_open_file(&s_w, true);
                    if (msg.done_sem) xSemaphoreGive(msg.done_sem);
                    break;

                case HR_MSG_END:
                    close_file_and_maybe_release(&s_w, true, true);
                    if (msg.done_sem) xSemaphoreGive(msg.done_sem);
                    break;
            }
        }

        /* Fallback control flags if queue was full during flush/end request. */
        if (s_force_flush) {
            s_force_flush = false;
            (void)sync_open_file(&s_w, true);
            if (s_ctrl_done) xSemaphoreGive(s_ctrl_done);
        }
        if (s_force_end) {
            s_force_end = false;
            drain_queued_samples_on_end(&s_w);
            close_file_and_maybe_release(&s_w, true, true);
            if (s_ctrl_done) xSemaphoreGive(s_ctrl_done);
        }

        /* Periodic sync within <= HR_SYNC_INTERVAL_MS (3 s <= 5 s requirement). */
        int64_t now = mono_ms();
        if (s_w.inflight > 0 &&
            (now - s_w.first_inflight_ms) >= (int64_t)HR_SYNC_INTERVAL_MS) {
            (void)sync_open_file(&s_w, false);
        }

        /* Safety idle close if a producer forgot to call end_session. */
        if (s_w.fp && (now - s_w.last_activity_ms) >= (int64_t)HR_IDLE_CLOSE_MS) {
            bool active_now;
            portENTER_CRITICAL(&s_mux);
            active_now = s_st.active;
            portEXIT_CRITICAL(&s_mux);
            if (!active_now) {
                close_file_and_maybe_release(&s_w, true, true);
            }
        }
    }
}

bool sola_hr_log_init(void) {
    if (s_task && s_q) return true;
    if (!s_init_lock) {
        SemaphoreHandle_t m = xSemaphoreCreateMutex();
        if (!m) return false;
        portENTER_CRITICAL(&s_mux);
        if (!s_init_lock) {
            s_init_lock = m;
            m = NULL;
        }
        portEXIT_CRITICAL(&s_mux);
        if (m) vSemaphoreDelete(m);
    }

    xSemaphoreTake(s_init_lock, portMAX_DELAY);
    if (!s_ctrl_lock) s_ctrl_lock = xSemaphoreCreateMutex();
    if (!s_ctrl_done) s_ctrl_done = xSemaphoreCreateBinary();
    if (!s_q) {
        s_q = xQueueCreateWithCaps(HR_QUEUE_LEN, sizeof(hr_log_msg_t),
                                   MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_q) {
            s_q = xQueueCreate(HR_QUEUE_LEN, sizeof(hr_log_msg_t));
        }
    }
    bool ok = (s_q != NULL && s_ctrl_lock != NULL && s_ctrl_done != NULL);
    if (ok && !s_task) {
        BaseType_t rc = xTaskCreateWithCaps(hr_writer_task, "sola_hr_log",
                                            HR_TASK_STACK_BYTES, NULL,
                                            HR_TASK_PRIO, &s_task,
                                            MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (rc != pdPASS) {
            rc = xTaskCreate(hr_writer_task, "sola_hr_log",
                             HR_TASK_STACK_BYTES, NULL, HR_TASK_PRIO, &s_task);
        }
        if (rc != pdPASS) ok = false;
    }
    xSemaphoreGive(s_init_lock);
    if (ok) {
        ESP_LOGI(TAG, "Live HR SD logger ready (queue=%d)", HR_QUEUE_LEN);
    } else {
        ESP_LOGE(TAG, "Failed to initialize live HR SD logger");
    }
    return ok;
}

void sola_hr_log_begin_session(const char *source) {
    if (!sola_hr_log_init()) return;

    char sid[17];
    char src[12];
    generate_session_id(sid);
    copy_source(src, source);

    portENTER_CRITICAL(&s_mux);
    s_st.active = true;
    memcpy(s_st.session_id, sid, sizeof(sid));
    memcpy(s_st.source, src, sizeof(src));
    s_st.prod_seq = 0;
    s_st.session_valid = 0;
    s_st.session_confirmed = 0;
    s_st.session_inflight = 0;
    s_st.session_unconfirmed = 0;
    s_st.session_pending = 0;
    s_st.session_dropped_qfull = 0;
    s_st.session_dropped_io = 0;
    portEXIT_CRITICAL(&s_mux);

    hr_log_msg_t msg = {0};
    msg.type = HR_MSG_BEGIN;
    memcpy(msg.session_id, sid, sizeof(sid));
    (void)xQueueSend(s_q, &msg, 0);
}

bool sola_hr_log_enqueue(const char *source, uint16_t bpm,
                         uint32_t uptime_ms, int64_t wall_unix_ms) {
    if (bpm <= 10 || bpm > 250) return false;
    if (!s_q && !sola_hr_log_init()) return false;

    char new_sid[17] = {0};
    bool need_sid = false;
    portENTER_CRITICAL(&s_mux);
    need_sid = !s_st.active || !s_st.session_id[0];
    portEXIT_CRITICAL(&s_mux);

    if (need_sid) {
        generate_session_id(new_sid);
    }

    hr_log_msg_t msg = {0};
    msg.type = HR_MSG_SAMPLE;
    copy_source(msg.source, source);
    msg.bpm = bpm;
    msg.uptime_ms = uptime_ms;

    int64_t eff_wall = wall_unix_ms;
    int64_t now = mono_ms();

    portENTER_CRITICAL(&s_mux);
    if (!s_st.active || !s_st.session_id[0]) {
        s_st.active = true;
        if (new_sid[0]) memcpy(s_st.session_id, new_sid, sizeof(s_st.session_id));
        memcpy(s_st.source, msg.source, sizeof(s_st.source));
        s_st.prod_seq = 0;
        s_st.session_valid = 0;
        s_st.session_confirmed = 0;
        s_st.session_inflight = 0;
        s_st.session_unconfirmed = 0;
        s_st.session_pending = 0;
        s_st.session_dropped_qfull = 0;
        s_st.session_dropped_io = 0;
    }
    /* Increment seq BEFORE enqueueing so sequence reflects arrival order even on drop. */
    s_st.prod_seq++;
    msg.seq = s_st.prod_seq;
    memcpy(msg.session_id, s_st.session_id, sizeof(msg.session_id));

    s_st.session_valid++;
    s_st.total_valid++;

    if (s_st.clock_mode == HR_CLK_UNSYNC) {
        eff_wall = INT64_MIN;
    } else if (s_st.clock_mode == HR_CLK_SET) {
        eff_wall = s_st.clock_base_unix_ms + (now - s_st.clock_base_mono_ms);
    }
    portEXIT_CRITICAL(&s_mux);

    msg.wall_unix_ms = eff_wall;

    if (xQueueSend(s_q, &msg, 0) != pdTRUE) {
        portENTER_CRITICAL(&s_mux);
        s_st.session_dropped_qfull++;
        s_st.total_dropped_qfull++;
        s_st.last_err_code = ESP_ERR_NO_MEM;
        s_st.last_errno = ENOBUFS;
        snprintf(s_st.last_err_msg, sizeof(s_st.last_err_msg), "queue_full");
        portEXIT_CRITICAL(&s_mux);
        return false;
    }

    portENTER_CRITICAL(&s_mux);
    s_st.session_pending++;
    portEXIT_CRITICAL(&s_mux);
    return true;
}

static bool send_sync_ctrl(hr_msg_type_t type, uint32_t timeout_ms) {
    if (!s_q || !s_ctrl_lock || !s_ctrl_done) return false;
    xSemaphoreTake(s_ctrl_lock, portMAX_DELAY);
    /* Clear any stale semaphore signal. */
    (void)xSemaphoreTake(s_ctrl_done, 0);

    hr_log_msg_t msg = {0};
    msg.type = type;
    msg.done_sem = s_ctrl_done;
    if (xQueueSend(s_q, &msg, pdMS_TO_TICKS(200)) != pdTRUE) {
        if (type == HR_MSG_END) s_force_end = true;
        else if (type == HR_MSG_FLUSH) s_force_flush = true;
    }
    bool ok = (xSemaphoreTake(s_ctrl_done, pdMS_TO_TICKS(timeout_ms)) == pdTRUE);
    xSemaphoreGive(s_ctrl_lock);
    return ok;
}

void sola_hr_log_end_session(uint32_t drain_timeout_ms) {
    if (!s_q) return;
    portENTER_CRITICAL(&s_mux);
    s_st.active = false;
    portEXIT_CRITICAL(&s_mux);

    if (drain_timeout_ms < 500) drain_timeout_ms = 500;
    bool ok = send_sync_ctrl(HR_MSG_END, drain_timeout_ms);

    hr_log_state_t snap;
    portENTER_CRITICAL(&s_mux);
    snap = s_st;
    portEXIT_CRITICAL(&s_mux);

    if (snap.session_valid > 0 || !ok) {
        printf("@sola.hr.session_end ok=%d session=%s valid=%" PRIu32
               " confirmed=%" PRIu32 " inflight=%" PRIu32 " unconfirmed=%" PRIu32
               " pending=%" PRIu32 " dropped=%" PRIu32 " path=\"%s\"\n",
               ok ? 1 : 0, snap.session_id,
               snap.session_valid, snap.session_confirmed, snap.session_inflight,
               snap.session_unconfirmed, snap.session_pending,
               snap.session_dropped_qfull + snap.session_dropped_io,
               snap.current_path);
        fflush(stdout);
    }
}

/* ---- Console diagnostic & test helpers ----------------------------------- */

static bool is_safe_filename(const char *name) {
    if (!name || !name[0] || strlen(name) > 32) return false;
    if (strstr(name, "..") != NULL) return false;
    for (const char *p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '/' || c == '\\' || c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

static void cmd_status(void) {
    hr_log_state_t snap;
    portENTER_CRITICAL(&s_mux);
    snap = s_st;
    portEXIT_CRITICAL(&s_mux);

    uint32_t s_drop = snap.session_dropped_qfull + snap.session_dropped_io;
    uint32_t t_drop = snap.total_dropped_qfull + snap.total_dropped_io;
    printf("@sola.hr.status active=%d session=%s valid=%" PRIu32
           " confirmed=%" PRIu32 " inflight=%" PRIu32 " unconfirmed=%" PRIu32
           " pending=%" PRIu32 " dropped=%" PRIu32 " qfull=%" PRIu32 " io_drop=%" PRIu32
           " total_valid=%" PRIu32 " total_confirmed=%" PRIu32
           " total_unconfirmed=%" PRIu32 " total_dropped=%" PRIu32
           " repaired_tails=%" PRIu32 " sd_mounted=%d sd_refs=%" PRIu32
           " path=\"%s\" last_err=%d errno=%d err_msg=\"%s\""
           " clock_mode=%s sim_err=%s\n",
           snap.active ? 1 : 0,
           snap.session_id[0] ? snap.session_id : "none",
           snap.session_valid, snap.session_confirmed, snap.session_inflight,
           snap.session_unconfirmed, snap.session_pending, s_drop,
           snap.session_dropped_qfull, snap.session_dropped_io,
           snap.total_valid, snap.total_confirmed, snap.total_unconfirmed, t_drop,
           snap.repaired_tails,
           sola_sd_is_mounted() ? 1 : 0, sola_sd_refcount(),
           snap.current_path, snap.last_err_code, snap.last_errno, snap.last_err_msg,
           clock_mode_name(snap.clock_mode), sim_err_name(snap.sim_err));
    fflush(stdout);
}

static void cmd_ls(void) {
    if (s_q) (void)send_sync_ctrl(HR_MSG_FLUSH, 2000);
    esp_err_t err = sola_sd_acquire(NULL);
    if (err != ESP_OK) {
        printf("@sola.hr.ls err=\"sd_mount_failed\" code=%d\n", (int)err);
        fflush(stdout);
        return;
    }
    DIR *d = opendir(HR_DIR_PATH);
    if (!d) {
        printf("@sola.hr.ls_done count=0 dir_exists=0 errno=%d\n", errno);
        fflush(stdout);
        sola_sd_release();
        return;
    }
    struct dirent *ent;
    uint32_t count = 0;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char full[300];
        snprintf(full, sizeof(full), "%s/%s", HR_DIR_PATH, ent->d_name);
        struct stat st;
        long sz = (stat(full, &st) == 0) ? (long)st.st_size : -1L;
        printf("@sola.hr.ls file=%s size=%ld\n", ent->d_name, sz);
        count++;
    }
    closedir(d);
    sola_sd_release();
    printf("@sola.hr.ls_done count=%" PRIu32 " dir_exists=1\n", count);
    fflush(stdout);
}

static void cmd_cat(const char *name) {
    if (!is_safe_filename(name)) {
        printf("@sola.hr.cat err=\"invalid_filename\"\n");
        fflush(stdout);
        return;
    }
    if (s_q) (void)send_sync_ctrl(HR_MSG_FLUSH, 2000);
    esp_err_t err = sola_sd_acquire(NULL);
    if (err != ESP_OK) {
        printf("@sola.hr.cat err=\"sd_mount_failed\" code=%d\n", (int)err);
        fflush(stdout);
        return;
    }
    char full[96];
    snprintf(full, sizeof(full), "%s/%s", HR_DIR_PATH, name);
    struct stat st;
    if (stat(full, &st) != 0) {
        printf("@sola.hr.cat err=\"not_found\" file=%s errno=%d\n", name, errno);
        fflush(stdout);
        sola_sd_release();
        return;
    }
    FILE *fp = fopen(full, "rb");
    if (!fp) {
        printf("@sola.hr.cat err=\"fopen_failed\" file=%s errno=%d\n", name, errno);
        fflush(stdout);
        sola_sd_release();
        return;
    }
    printf("@sola.hr.cat_begin file=%s size=%ld\n", name, (long)st.st_size);
    fflush(stdout);
    char line[160];
    uint32_t lines = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        bool has_nl = (len > 0 && line[len - 1] == '\n');
        printf("%s%s", line, has_nl ? "" : "\n");
        lines++;
        if ((lines & 15U) == 0) {
            fflush(stdout);
            vTaskDelay(pdMS_TO_TICKS(5));
        }
    }
    fclose(fp);
    sola_sd_release();
    printf("@sola.hr.cat_end file=%s lines=%" PRIu32 " size=%ld\n",
           name, lines, (long)st.st_size);
    fflush(stdout);
}

static void cmd_sim_partial(const char *name) {
    if (!is_safe_filename(name)) {
        printf("@sola.hr.sim_partial err=\"invalid_filename\"\n");
        fflush(stdout);
        return;
    }
    bool active_now;
    portENTER_CRITICAL(&s_mux);
    active_now = s_st.active;
    portEXIT_CRITICAL(&s_mux);
    if (active_now) {
        printf("@sola.hr.sim_partial err=\"session_active\"\n");
        fflush(stdout);
        return;
    }
    /* Ensure writer has closed any handle before mutating the file. */
    if (s_q) (void)send_sync_ctrl(HR_MSG_END, 2000);

    esp_err_t err = sola_sd_acquire(NULL);
    if (err != ESP_OK) {
        printf("@sola.hr.sim_partial err=\"sd_mount_failed\" code=%d\n", (int)err);
        fflush(stdout);
        return;
    }
    char full[96];
    snprintf(full, sizeof(full), "%s/%s", HR_DIR_PATH, name);
    struct stat st_before;
    if (stat(full, &st_before) != 0) {
        printf("@sola.hr.sim_partial err=\"not_found\" file=%s\n", name);
        fflush(stdout);
        sola_sd_release();
        return;
    }
    FILE *fp = fopen(full, "ab");
    if (!fp) {
        printf("@sola.hr.sim_partial err=\"fopen_failed\" file=%s errno=%d\n", name, errno);
        fflush(stdout);
        sola_sd_release();
        return;
    }
    static const char k_partial[] = "deadbeef00000001,99,mi_live,2026-12-13T";
    size_t plen = strlen(k_partial);
    bool ok = (fwrite(k_partial, 1, plen, fp) == plen) &&
              (fflush(fp) == 0) &&
              (fsync(fileno(fp)) == 0);
    (void)fclose(fp);
    struct stat st_after;
    long sz_after = (stat(full, &st_after) == 0) ? (long)st_after.st_size : -1L;
    sola_sd_release();
    printf("@sola.hr.sim_partial ok=%d file=%s old_size=%ld new_size=%ld\n",
           ok ? 1 : 0, name, (long)st_before.st_size, sz_after);
    fflush(stdout);
}

bool sola_hr_log_console(const char *line) {
    if (!line || strncmp(line, "sola.hr.", 8) != 0) return false;
    const char *sub = line + 8;

    if (strcmp(sub, "status") == 0) {
        cmd_status();
        return true;
    }
    if (strcmp(sub, "ls") == 0) {
        cmd_ls();
        return true;
    }
    if (strncmp(sub, "cat=", 4) == 0) {
        cmd_cat(sub + 4);
        return true;
    }
    if (strcmp(sub, "flush") == 0) {
        bool ok = send_sync_ctrl(HR_MSG_FLUSH, 3000);
        hr_log_state_t snap;
        portENTER_CRITICAL(&s_mux);
        snap = s_st;
        portEXIT_CRITICAL(&s_mux);
        printf("@sola.hr.flush ok=%d confirmed=%" PRIu32 " inflight=%" PRIu32
               " unconfirmed=%" PRIu32 "\n",
               ok ? 1 : 0, snap.session_confirmed, snap.session_inflight,
               snap.session_unconfirmed);
        fflush(stdout);
        return true;
    }
    if (strncmp(sub, "clock=", 6) == 0) {
        const char *arg = sub + 6;
        if (strcmp(arg, "real") == 0) {
            portENTER_CRITICAL(&s_mux);
            s_st.clock_mode = HR_CLK_REAL;
            portEXIT_CRITICAL(&s_mux);
            printf("@sola.hr.clock mode=real\n");
        } else if (strcmp(arg, "unsync") == 0) {
            portENTER_CRITICAL(&s_mux);
            s_st.clock_mode = HR_CLK_UNSYNC;
            portEXIT_CRITICAL(&s_mux);
            printf("@sola.hr.clock mode=unsync\n");
        } else if (strncmp(arg, "set,", 4) == 0) {
            char *end = NULL;
            long long unix_s = strtoll(arg + 4, &end, 10);
            if (unix_s >= 1700000000LL && end && *end == '\0') {
                int64_t now = mono_ms();
                portENTER_CRITICAL(&s_mux);
                s_st.clock_mode = HR_CLK_SET;
                s_st.clock_base_unix_ms = (int64_t)unix_s * 1000LL;
                s_st.clock_base_mono_ms = now;
                portEXIT_CRITICAL(&s_mux);
                printf("@sola.hr.clock mode=set unix_s=%lld\n", unix_s);
            } else {
                printf("@sola.hr.clock err=\"usage: sola.hr.clock=real|unsync|set,<unix_s>\"\n");
            }
        } else {
            printf("@sola.hr.clock err=\"usage: sola.hr.clock=real|unsync|set,<unix_s>\"\n");
        }
        fflush(stdout);
        return true;
    }
    if (strncmp(sub, "sim_err=", 8) == 0) {
        const char *arg = sub + 8;
        hr_sim_err_t next;
        if (strcmp(arg, "none") == 0) next = HR_SIM_NONE;
        else if (strcmp(arg, "mount") == 0) next = HR_SIM_MOUNT;
        else if (strcmp(arg, "enospc") == 0) next = HR_SIM_ENOSPC;
        else if (strcmp(arg, "eio") == 0) next = HR_SIM_EIO;
        else if (strcmp(arg, "fsync") == 0) next = HR_SIM_FSYNC;
        else {
            printf("@sola.hr.sim_err err=\"usage: sola.hr.sim_err=none|mount|enospc|eio|fsync\"\n");
            fflush(stdout);
            return true;
        }
        portENTER_CRITICAL(&s_mux);
        s_st.sim_err = next;
        portEXIT_CRITICAL(&s_mux);
        printf("@sola.hr.sim_err mode=%s\n", sim_err_name(next));
        fflush(stdout);
        return true;
    }
    if (strncmp(sub, "sim_partial=", 12) == 0) {
        cmd_sim_partial(sub + 12);
        return true;
    }

    printf("@sola.hr.err msg=\"unknown_cmd\" cmd=\"%s\"\n", line);
    fflush(stdout);
    return true;
}

#endif /* CONFIG_SOLA_BLE_PROBE */
