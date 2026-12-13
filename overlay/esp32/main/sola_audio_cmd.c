/*
 * Sola Wake speaker & audio playback controls for Muse AI.
 *
 * Streams synthesized tones/melodies, VM MP3/WAV files (/fs/raw/), and
 * HTTP(S) MP3/WAV URLs (honoring active Wi-Fi proxy) to the board's ES8311
 * speaker via muse_audio_write() (16 kHz 16-bit mono PCM).
 *
 * All large buffers (minimp3 decoder, 32 KB stream buffer, resample buffers,
 * and the worker task stack) live in PSRAM to keep internal RAM untouched.
 */

#include "sdkconfig.h"

#if CONFIG_SOLA_BLE_PROBE && CONFIG_MUSE_ENABLED

#include "sola_audio_cmd.h"

#include <ctype.h>
#include <inttypes.h>
#include <math.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "cJSON.h"
#if CONFIG_CAPABILITIES_REGISTRY
#include "capabilities_registry.h"
#endif
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_pm.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "minimp3.h"
#include "muse_audio.h"
#include "muse_settings.h"
#include "muse_state.h"
#include "muse_voice.h"
#include "network_proxy_tls.h"
#include "vm_file_path.h"

#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
#include "sola_sd.h"
#endif

static const char *TAG = "sola.audio";

#define AUDIO_IN_BUF_CAP     32768
#define AUDIO_RING_CAP       131072            /* 128 KB async PSRAM prefetch ring buffer */
#define AUDIO_RD_TMP_CAP     12288             /* Reader chunk staging buffer (PSRAM) */
#define AUDIO_OUT_CHUNK      MUSE_AUDIO_CHUNK  /* 320 samples = 20 ms @ 16 kHz */
#define AUDIO_MAX_NOTES      64
#define AUDIO_WORKER_STACK   32768             /* minimp3 mp3dec_scratch_t uses ~16 KB on stack */
#define AUDIO_READER_STACK   12288             /* Background VM/HTTP/SD reader stack (PSRAM) */
#define AUDIO_TARGET_MAX     512
#define AUDIO_NOTES_MAX      384

typedef enum {
    AUDIO_JOB_NONE = 0,
    AUDIO_JOB_TONE,
    AUDIO_JOB_FILE,
    AUDIO_JOB_URL,
    AUDIO_JOB_SD,
} audio_job_kind_t;

typedef struct {
    float hz;        /* 0 = rest */
    uint16_t ms;
} tone_note_t;

typedef struct {
    audio_job_kind_t kind;
    uint32_t gen;
    bool loop;
    int repeat;
    int gain_pct;
    char label[48];
    char target[AUDIO_TARGET_MAX];
    char notes_spec[AUDIO_NOTES_MAX];
    bool ws_reply;
    bool console_log;
    noise_ctrl_session_generation_t ws_gen;
    char ws_req_id[64];
} audio_job_t;

static SemaphoreHandle_t s_req_lock;
static SemaphoreHandle_t s_req_sem;
static TaskHandle_t s_worker;
static atomic_uint_fast32_t s_play_gen = 0;
static atomic_bool s_playing = false;
static bool s_has_pending = false;
static audio_job_t s_pending;
static char s_now_playing[64];

// ---- Helpers ---------------------------------------------------------------

static cJSON *audio_err_json(const char *code, const char *msg) {
    cJSON *res = cJSON_CreateObject();
    if (!res) return NULL;
    cJSON_AddBoolToObject(res, "ok", false);
    cJSON *err = cJSON_AddObjectToObject(res, "error");
    if (err) {
        cJSON_AddStringToObject(err, "code", code ? code : "audio_error");
        cJSON_AddStringToObject(err, "message", msg ? msg : "audio playback failed");
    }
    return res;
}

static bool should_stop(uint32_t my_gen) {
    if (atomic_load(&s_play_gen) != my_gen) return true;
    if (muse_voice_in_call() || muse_voice_in_client_capture()) return true;
    if (muse_state_mode(NULL) == MUSE_MODE_LISTENING) return true;
    return false;
}

static void reply_ws_err(const audio_job_t *job, bool *replied,
                         const char *code, const char *msg) {
    if (*replied) return;
    *replied = true;
    if (job->console_log) {
        printf("@sola.audio err %s: %s\n", code ? code : "err", msg ? msg : "");
        fflush(stdout);
    }
    if (job->ws_reply) {
        cJSON *res = audio_err_json(code, msg);
        if (res) noise_ctrl_send_command_result(job->ws_gen, job->ws_req_id, res);
    }
}

static void reply_ws_started(const audio_job_t *job, bool *replied,
                             const char *fmt, int sample_rate, int channels,
                             int bitrate_kbps) {
    if (*replied) return;
    *replied = true;
    if (job->console_log) {
        printf("@sola.audio playing fmt=%s sr=%d ch=%d kbps=%d loop=%d vol=%d spk=%d\n",
               fmt ? fmt : "?", sample_rate, channels, bitrate_kbps,
               job->loop ? 1 : 0, muse_settings_volume(),
               muse_settings_speaker_on() ? 1 : 0);
        fflush(stdout);
    }
    if (!job->ws_reply) return;
    cJSON *res = cJSON_CreateObject();
    cJSON *pay = cJSON_CreateObject();
    if (!res || !pay) { cJSON_Delete(res); cJSON_Delete(pay); return; }
    cJSON_AddBoolToObject(res, "ok", true);
    cJSON_AddBoolToObject(pay, "playing", true);
    cJSON_AddStringToObject(pay, "format", fmt ? fmt : "audio");
    if (sample_rate > 0) cJSON_AddNumberToObject(pay, "sample_rate", (double)sample_rate);
    if (channels > 0) cJSON_AddNumberToObject(pay, "channels", (double)channels);
    if (bitrate_kbps > 0) cJSON_AddNumberToObject(pay, "bitrate_kbps", (double)bitrate_kbps);
    cJSON_AddBoolToObject(pay, "loop", job->loop);
    cJSON_AddNumberToObject(pay, "volume", (double)muse_settings_volume());
    cJSON_AddBoolToObject(pay, "speaker", muse_settings_speaker_on());
    if (!muse_settings_speaker_on()) {
        cJSON_AddStringToObject(pay, "note", "speaker is muted; call audio.volume with speaker=true to unmute");
    }
    cJSON_AddItemToObject(res, "payload", pay);
    noise_ctrl_send_command_result(job->ws_gen, job->ws_req_id, res);
}

static void speaker_wake_for_play(void) {
    muse_state_poke();
    muse_audio_power(true);
}

static void speaker_finish_tail(void) {
    muse_audio_write_end();
    static const int16_t silence[AUDIO_OUT_CHUNK] = {0};
    (void)muse_audio_write(silence, AUDIO_OUT_CHUNK);
}

// ---- Tone & Melody Synthesizer ---------------------------------------------

static const char *preset_to_notes(const char *preset) {
    if (!preset || !preset[0] || strcasecmp(preset, "chime") == 0) {
        return "E5:140,B5:260";
    }
    if (strcasecmp(preset, "beep") == 0) {
        return "A5:140";
    }
    if (strcasecmp(preset, "notify") == 0) {
        return "E6:100,A6:180";
    }
    if (strcasecmp(preset, "wake") == 0) {
        return "C5:180,E5:180,G5:200,C6:360,R:120,E5:160,G5:160,C6:420";
    }
    if (strcasecmp(preset, "alarm") == 0) {
        return "A5:130,R:70,A5:130,R:70,A5:220,R:260";
    }
    if (strcasecmp(preset, "happy") == 0) {
        return "C5:110,E5:110,G5:110,C6:260";
    }
    if (strcasecmp(preset, "sad") == 0) {
        return "G5:190,E5:190,C5:360";
    }
    if (strcasecmp(preset, "tick") == 0) {
        return "1200:35";
    }
    return NULL;
}

static bool parse_note_hz(const char *tok, float *hz_out) {
    if (!tok || !tok[0]) return false;
    if ((tok[0] == 'R' || tok[0] == 'r') && tok[1] == '\0') {
        *hz_out = 0.0f;
        return true;
    }
    if (isdigit((unsigned char)tok[0])) {
        char *end = NULL;
        float f = strtof(tok, &end);
        if (!end || *end != '\0') return false;
        if (f <= 0.0f) { *hz_out = 0.0f; return true; }
        if (f < 80.0f) f = 80.0f;
        if (f > 6000.0f) f = 6000.0f;
        *hz_out = f;
        return true;
    }
    static const int semitones[7] = { 9, 11, 0, 2, 4, 5, 7 }; /* A B C D E F G */
    char letter = (char)toupper((unsigned char)tok[0]);
    if (letter < 'A' || letter > 'G') return false;
    int semi = semitones[letter - 'A'];
    const char *p = tok + 1;
    if (*p == '#') { semi++; p++; }
    else if (*p == 'b' || *p == 'B') { semi--; p++; }
    if (!isdigit((unsigned char)*p) || p[1] != '\0') return false;
    int oct = *p - '0';
    if (oct < 2 || oct > 7) return false;
    int midi = (oct + 1) * 12 + semi;
    *hz_out = 440.0f * powf(2.0f, (float)(midi - 69) / 12.0f);
    return true;
}

static size_t parse_melody(const char *spec, tone_note_t *out, size_t max_notes,
                           uint32_t *total_ms_out) {
    if (!spec || !out || max_notes == 0) return 0;
    size_t count = 0;
    uint32_t total_ms = 0;
    const char *p = spec;
    while (*p && count < max_notes) {
        while (*p == ',' || *p == ' ' || *p == '\t' || *p == ';') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t' && *p != ';') p++;
        size_t len = (size_t)(p - start);
        if (len == 0 || len >= 24) return 0;
        char tok[24];
        memcpy(tok, start, len);
        tok[len] = '\0';

        uint16_t ms = 180;
        char *colon = strchr(tok, ':');
        if (colon) {
            *colon = '\0';
            int v = atoi(colon + 1);
            if (v < 20) v = 20;
            if (v > 5000) v = 5000;
            ms = (uint16_t)v;
        }
        float hz = 0.0f;
        if (!parse_note_hz(tok, &hz)) return 0;
        out[count].hz = hz;
        out[count].ms = ms;
        count++;
        total_ms += ms;
    }
    if (total_ms_out) *total_ms_out = total_ms;
    return count;
}

static void play_tone_job(const audio_job_t *job) {
    tone_note_t notes[AUDIO_MAX_NOTES];
    uint32_t total_ms = 0;
    size_t n_notes = parse_melody(job->notes_spec, notes, AUDIO_MAX_NOTES, &total_ms);
    if (n_notes == 0) return;

    int repeat = job->repeat < 1 ? 1 : (job->repeat > 10 ? 10 : job->repeat);
    int gain = job->gain_pct < 10 ? 10 : (job->gain_pct > 100 ? 100 : job->gain_pct);
    float peak = 11000.0f * ((float)gain / 100.0f);

    speaker_wake_for_play();

    int16_t chunk[AUDIO_OUT_CHUNK];
    for (int r = 0; r < repeat && !should_stop(job->gen); r++) {
        for (size_t k = 0; k < n_notes && !should_stop(job->gen); k++) {
            float hz = notes[k].hz;
            size_t total_frames = (size_t)notes[k].ms * (MUSE_AUDIO_RATE / 1000U);
            if (total_frames == 0) continue;
            float phase = 0.0f;
            float dphase = (hz > 0.0f) ? (2.0f * (float)M_PI * hz / (float)MUSE_AUDIO_RATE) : 0.0f;
            size_t attack = MUSE_AUDIO_RATE / 200U;   /* 5 ms */
            size_t release = MUSE_AUDIO_RATE / 50U;   /* 20 ms */
            if (attack > total_frames / 4U) attack = total_frames / 4U;
            if (release > total_frames / 2U) release = total_frames / 2U;

            size_t pos = 0;
            while (pos < total_frames && !should_stop(job->gen)) {
                size_t n = total_frames - pos;
                if (n > AUDIO_OUT_CHUNK) n = AUDIO_OUT_CHUNK;
                if (hz <= 0.0f) {
                    memset(chunk, 0, n * sizeof(int16_t));
                } else {
                    for (size_t i = 0; i < n; i++) {
                        size_t idx = pos + i;
                        float env = 1.0f;
                        if (attack > 0 && idx < attack) {
                            env = (float)idx / (float)attack;
                        } else if (release > 0 && idx >= total_frames - release) {
                            env = (float)(total_frames - idx) / (float)release;
                        }
                        /* Gentle bell-like decay + warm 2nd harmonic */
                        float decay = expf(-2.2f * ((float)idx / (float)total_frames));
                        float s = sinf(phase) + 0.22f * sinf(2.0f * phase);
                        phase += dphase;
                        if (phase > 2.0f * (float)M_PI) phase -= 2.0f * (float)M_PI;
                        float val = s * env * (0.45f + 0.55f * decay) * peak;
                        if (val > 32767.0f) val = 32767.0f;
                        if (val < -32768.0f) val = -32768.0f;
                        chunk[i] = (int16_t)val;
                    }
                }
                if (muse_audio_write(chunk, n) != ESP_OK) break;
                pos += n;
            }
        }
    }
    speaker_finish_tail();
    if (job->console_log) {
        printf("@sola.audio tone_done label=\"%s\" notes=%u repeat=%d\n",
               job->label, (unsigned)n_notes, repeat);
        fflush(stdout);
    }
}

// ---- Linear Streaming Resampler (any rate 8..48 kHz -> 16 kHz mono) --------

typedef struct {
    int in_rate;
    int channels;
    double step;
    double phase;
    int16_t prev;
    bool has_prev;
    int16_t out_buf[AUDIO_OUT_CHUNK];
    size_t out_len;
    int64_t last_write_end_us;
    uint32_t out_chunks;
    uint32_t stall_count;
    uint32_t max_gap_ms;
} resamp_t;

static void resamp_init(resamp_t *r, int in_rate, int channels) {
    memset(r, 0, sizeof(*r));
    r->in_rate = in_rate > 0 ? in_rate : MUSE_AUDIO_RATE;
    r->channels = channels == 2 ? 2 : 1;
    r->step = (double)r->in_rate / (double)MUSE_AUDIO_RATE;
}

static bool resamp_flush_out(resamp_t *r, uint32_t gen) {
    if (r->out_len == 0) return true;
    if (should_stop(gen)) return false;
    if (r->out_chunks > 0) {
        int64_t gap_us = esp_timer_get_time() - r->last_write_end_us;
        uint32_t gap_ms = gap_us > 0 ? (uint32_t)(gap_us / 1000LL) : 0;
        if (gap_ms > r->max_gap_ms) r->max_gap_ms = gap_ms;
        if (gap_ms > 60U) r->stall_count++;
    }
    bool ok = muse_audio_write(r->out_buf, r->out_len) == ESP_OK;
    r->last_write_end_us = esp_timer_get_time();
    r->out_chunks++;
    r->out_len = 0;
    return ok;
}

static bool resamp_push(resamp_t *r, const int16_t *pcm, size_t frames,
                        int16_t *mono_scratch, uint32_t gen) {
    if (frames == 0) return true;
    if (should_stop(gen)) return false;

    const int16_t *in = pcm;
    if (r->channels == 2) {
        for (size_t i = 0; i < frames; i++) {
            int32_t m = ((int32_t)pcm[2 * i] + (int32_t)pcm[2 * i + 1]) / 2;
            mono_scratch[i] = (int16_t)m;
        }
        in = mono_scratch;
    }

    if (r->in_rate == MUSE_AUDIO_RATE) {
        size_t pos = 0;
        while (pos < frames) {
            if (should_stop(gen)) return false;
            size_t room = AUDIO_OUT_CHUNK - r->out_len;
            size_t take = (frames - pos) < room ? (frames - pos) : room;
            memcpy(r->out_buf + r->out_len, in + pos, take * sizeof(int16_t));
            r->out_len += take;
            pos += take;
            if (r->out_len == AUDIO_OUT_CHUNK) {
                if (!resamp_flush_out(r, gen)) return false;
            }
        }
        r->prev = in[frames - 1];
        r->has_prev = true;
        return true;
    }

    if (!r->has_prev) {
        r->prev = in[0];
        r->has_prev = true;
        r->phase = 0.0;
    }

    double limit = (double)(frames - 1);
    while (r->phase < limit) {
        int idx = (int)floor(r->phase);
        double frac = r->phase - (double)idx;
        int16_t s0 = (idx < 0) ? r->prev : in[idx];
        int16_t s1 = in[idx + 1];
        int32_t interp = (int32_t)lrint((double)s0 + ((double)s1 - (double)s0) * frac);
        if (interp > 32767) interp = 32767;
        if (interp < -32768) interp = -32768;
        r->out_buf[r->out_len++] = (int16_t)interp;
        r->phase += r->step;
        if (r->out_len == AUDIO_OUT_CHUNK) {
            if (!resamp_flush_out(r, gen)) return false;
        }
    }
    r->phase -= (double)frames;
    r->prev = in[frames - 1];
    return true;
}

// ---- Unified Stream Source (VM /fs/raw/ Range GETs OR HTTP(S) URL) ---------

typedef struct {
    bool is_vm;
    uint32_t gen;
    bool eof;
    int http_status;
    char err_code[32];
    char err_msg[96];

    // VM /fs/raw/ state
    char *vm_path;
    size_t vm_offset;
    size_t vm_chunk;

    // HTTP(S) URL state
    esp_http_client_handle_t http;
    esp_transport_handle_t transport;
    bool http_opened;
#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
    FILE *sd_file;
    bool sd_mounted;
#endif
} audio_src_t;

#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
static bool sd_name_valid(const char *name) {
    if (!name || !name[0] || name[0] == '.' || strlen(name) >= AUDIO_TARGET_MAX ||
        strpbrk(name, "/\\:")) return false;
    const char *ext = strrchr(name, '.');
    return ext && (strcasecmp(ext, ".wav") == 0 || strcasecmp(ext, ".mp3") == 0);
}

static bool src_open_sd(audio_src_t *src, const char *name, uint32_t gen) {
    memset(src, 0, sizeof(*src));
    src->gen = gen;
    if (!sd_name_valid(name)) {
        snprintf(src->err_code, sizeof(src->err_code), "invalid_sd_name");
        snprintf(src->err_msg, sizeof(src->err_msg), "Use a WAV or MP3 filename in the card root");
        return false;
    }

    const char *mnt = NULL;
    esp_err_t err = sola_sd_acquire(&mnt);
    if (err != ESP_OK) {
        snprintf(src->err_code, sizeof(src->err_code), "sd_mount_failed");
        snprintf(src->err_msg, sizeof(src->err_msg), "%s", esp_err_to_name(err));
        return false;
    }
    src->sd_mounted = true;

    char path[sizeof(SOLA_SD_MOUNT) + AUDIO_TARGET_MAX + 1];
    snprintf(path, sizeof(path), "%s/%s", mnt ? mnt : SOLA_SD_MOUNT, name);
    src->sd_file = fopen(path, "rb");
    if (!src->sd_file) {
        snprintf(src->err_code, sizeof(src->err_code), "sd_open_failed");
        snprintf(src->err_msg, sizeof(src->err_msg), "Audio file could not be opened on the card");
        return false;
    }
    return true;
}
#endif

static struct {
    SemaphoreHandle_t lock;
    SemaphoreHandle_t sem;
    uint32_t gen;
    uint8_t *buf;
    size_t cap;
    size_t len;
    int status;
    bool done;
    bool complete;
    bool too_large;
} s_vm_rx;

static void vm_audio_on_frame(void *ctx, int status, const uint8_t *data,
                              size_t len, bool end) {
    if (!s_vm_rx.lock) return;
    xSemaphoreTake(s_vm_rx.lock, portMAX_DELAY);
    if ((uint32_t)(uintptr_t)ctx == s_vm_rx.gen && !s_vm_rx.done) {
        if (status) s_vm_rx.status = status;
        bool ok = true;
        if (len && (s_vm_rx.status == 200 || s_vm_rx.status == 206)) {
            if (len > s_vm_rx.cap - s_vm_rx.len) {
                s_vm_rx.too_large = true;
                ok = false;
            } else {
                memcpy(s_vm_rx.buf + s_vm_rx.len, data, len);
                s_vm_rx.len += len;
            }
        }
        s_vm_rx.complete = end && status >= 0 && ok;
        s_vm_rx.done = end || status < 0 || !ok;
        if (s_vm_rx.done && s_vm_rx.sem) {
            xSemaphoreGive(s_vm_rx.sem);
        }
    }
    xSemaphoreGive(s_vm_rx.lock);
}

static bool src_open_vm(audio_src_t *src, const char *path, uint32_t gen) {
    memset(src, 0, sizeof(*src));
    src->is_vm = true;
    src->gen = gen;
    src->vm_path = vm_file_request_path(path);
    if (!src->vm_path) {
        snprintf(src->err_code, sizeof(src->err_code), "invalid_params");
        snprintf(src->err_msg, sizeof(src->err_msg), "invalid VM file path");
        return false;
    }
    size_t max_b = noise_ctrl_req_max_body();
    if (max_b < 2048) max_b = 2048;
    if (max_b > 12288) max_b = 12288;
    src->vm_chunk = max_b;
    return true;
}

static bool src_open_url(audio_src_t *src, const char *url, uint32_t gen) {
    memset(src, 0, sizeof(*src));
    src->is_vm = false;
    src->gen = gen;
    bool is_https = strncasecmp(url, "https://", 8) == 0;
    bool is_http = strncasecmp(url, "http://", 7) == 0;
    if (!is_https && !is_http) {
        snprintf(src->err_code, sizeof(src->err_code), "invalid_params");
        snprintf(src->err_msg, sizeof(src->err_msg), "url must start with http:// or https://");
        return false;
    }

    esp_http_client_config_t cfg = {
        .url = url,
        .method = HTTP_METHOD_GET,
        .timeout_ms = 12000,
        .buffer_size = 4096,
        .buffer_size_tx = 1024,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .disable_auto_redirect = true,
        .max_redirection_count = 6,
    };

    network_proxy_config_t proxy;
    network_proxy_get_active(&proxy);
    bool use_proxy = proxy.type != NETWORK_PROXY_OFF;
    network_proxy_wipe(&proxy, sizeof(proxy));
    esp_transport_handle_t tr = use_proxy ? network_proxy_http_transport(is_https) : NULL;
    if (use_proxy && !tr) {
        snprintf(src->err_code, sizeof(src->err_code), "proxy_error");
        snprintf(src->err_msg, sizeof(src->err_msg), "failed to create proxy transport");
        return false;
    }
#if CONFIG_ESP_HTTP_CLIENT_ENABLE_CUSTOM_TRANSPORT
    cfg.transport = tr;
#else
    if (tr) { esp_transport_destroy(tr); tr = NULL; }
#endif
    src->transport = tr;
    src->http = esp_http_client_init(&cfg);
    if (!src->http) {
        if (src->transport) { esp_transport_destroy(src->transport); src->transport = NULL; }
        snprintf(src->err_code, sizeof(src->err_code), "out_of_memory");
        snprintf(src->err_msg, sizeof(src->err_msg), "failed to init http client");
        return false;
    }

    for (int hops = 0; hops < 5; hops++) {
        if (should_stop(gen)) {
            snprintf(src->err_code, sizeof(src->err_code), "stopped");
            snprintf(src->err_msg, sizeof(src->err_msg), "stopped before connect");
            return false;
        }
        esp_err_t err = esp_http_client_open(src->http, 0);
        if (err != ESP_OK) {
            snprintf(src->err_code, sizeof(src->err_code), "http_connect_failed");
            snprintf(src->err_msg, sizeof(src->err_msg), "could not connect to audio URL");
            return false;
        }
        src->http_opened = true;
        int64_t hdr = esp_http_client_fetch_headers(src->http);
        int st = esp_http_client_get_status_code(src->http);
        src->http_status = st;
        if (hdr < 0) {
            snprintf(src->err_code, sizeof(src->err_code), "http_read_failed");
            snprintf(src->err_msg, sizeof(src->err_msg), "failed reading HTTP headers");
            return false;
        }
        if (st == 301 || st == 302 || st == 303 || st == 307 || st == 308) {
            esp_http_client_close(src->http);
            src->http_opened = false;
            if (esp_http_client_set_redirection(src->http) != ESP_OK) {
                snprintf(src->err_code, sizeof(src->err_code), "http_redirect_failed");
                snprintf(src->err_msg, sizeof(src->err_msg), "redirect failed");
                return false;
            }
            continue;
        }
        if (st != 200 && st != 206) {
            snprintf(src->err_code, sizeof(src->err_code), "http_status");
            snprintf(src->err_msg, sizeof(src->err_msg), "audio URL returned HTTP %d", st);
            return false;
        }
        return true;
    }
    snprintf(src->err_code, sizeof(src->err_code), "too_many_redirects");
    snprintf(src->err_msg, sizeof(src->err_msg), "too many HTTP redirects");
    return false;
}

static void src_close(audio_src_t *src) {
    if (!src) return;
#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
    if (src->sd_file) { fclose(src->sd_file); src->sd_file = NULL; }
    if (src->sd_mounted) {
        sola_sd_release();
        src->sd_mounted = false;
    }
#endif
    if (src->vm_path) { free(src->vm_path); src->vm_path = NULL; }
    if (src->http) {
        if (src->http_opened) esp_http_client_close(src->http);
        esp_http_client_cleanup(src->http);
        src->http = NULL;
        src->http_opened = false;
    }
    if (src->transport) {
        esp_transport_destroy(src->transport);
        src->transport = NULL;
    }
}

/* Returns bytes read (>0), 0 on clean EOF, or -1 on error / stop. */
static int src_read(audio_src_t *src, uint8_t *dst, size_t max_len) {
    if (src->eof) return 0;
    if (should_stop(src->gen)) return -1;

#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
    if (src->sd_file) {
        size_t req = max_len > 4096 ? 4096 : max_len;
        size_t len = fread(dst, 1, req, src->sd_file);
        if (ferror(src->sd_file)) {
            snprintf(src->err_code, sizeof(src->err_code), "sd_read_failed");
            snprintf(src->err_msg, sizeof(src->err_msg), "Card read interrupted");
            ESP_LOGW(TAG, "SD read interrupted during playback");
            return -1;
        }
        src->eof = feof(src->sd_file) != 0;
        return (int)len;
    }
#endif

    if (!src->is_vm) {
        size_t req = max_len > 4096 ? 4096 : max_len;
        int n = esp_http_client_read(src->http, (char *)dst, (int)req);
        if (n < 0) {
            snprintf(src->err_code, sizeof(src->err_code), "http_read_failed");
            snprintf(src->err_msg, sizeof(src->err_msg), "stream interrupted");
            return -1;
        }
        if (n == 0) {
            src->eof = true;
            return 0;
        }
        return n;
    }

    // VM /fs/raw/ Range GET
    size_t want = max_len < src->vm_chunk ? max_len : src->vm_chunk;
    if (want == 0) return 0;
    char range[48];
    snprintf(range, sizeof(range), "bytes=%u-%u",
             (unsigned)src->vm_offset, (unsigned)(src->vm_offset + want - 1));
    const char *headers[] = { "Range", range, NULL };

    xSemaphoreTake(s_vm_rx.lock, portMAX_DELAY);
    uint32_t token = ++s_vm_rx.gen;
    s_vm_rx.buf = dst;
    s_vm_rx.cap = want;
    s_vm_rx.len = 0;
    s_vm_rx.status = 0;
    s_vm_rx.done = s_vm_rx.complete = s_vm_rx.too_large = false;
    if (s_vm_rx.sem) xSemaphoreTake(s_vm_rx.sem, 0);
    xSemaphoreGive(s_vm_rx.lock);

    int64_t id = noise_ctrl_req_open("GET", src->vm_path, headers, true,
                                     vm_audio_on_frame, (void *)(uintptr_t)token);
    if (!id) {
        xSemaphoreTake(s_vm_rx.lock, portMAX_DELAY);
        s_vm_rx.gen++;
        s_vm_rx.buf = NULL;
        xSemaphoreGive(s_vm_rx.lock);
        snprintf(src->err_code, sizeof(src->err_code), "session_down");
        snprintf(src->err_msg, sizeof(src->err_msg), "VM session unavailable");
        return -1;
    }

    int64_t deadline = esp_timer_get_time() + 12000000LL;
    bool finished = false;
    while (!finished) {
        if (should_stop(src->gen) || esp_timer_get_time() >= deadline) break;
        if (xSemaphoreTake(s_vm_rx.sem, pdMS_TO_TICKS(50)) == pdTRUE) {
            finished = true;
        } else {
            xSemaphoreTake(s_vm_rx.lock, portMAX_DELAY);
            finished = s_vm_rx.done;
            xSemaphoreGive(s_vm_rx.lock);
        }
    }

    xSemaphoreTake(s_vm_rx.lock, portMAX_DELAY);
    s_vm_rx.gen++;
    s_vm_rx.buf = NULL;
    size_t got = s_vm_rx.len;
    int st = s_vm_rx.status;
    bool complete = s_vm_rx.complete;
    xSemaphoreGive(s_vm_rx.lock);

    if (!complete) {
        noise_ctrl_req_cancel(id);
        snprintf(src->err_code, sizeof(src->err_code), "vm_read_failed");
        snprintf(src->err_msg, sizeof(src->err_msg), "failed reading file from VM (status=%d)", st);
        return -1;
    }
    src->http_status = st;
    if (st == 416) {
        src->eof = true;
        return 0;
    }
    if (st == 404) {
        snprintf(src->err_code, sizeof(src->err_code), "file_not_found");
        snprintf(src->err_msg, sizeof(src->err_msg), "audio file not found on VM");
        return -1;
    }
    if (st != 206 && !(st == 200 && src->vm_offset == 0)) {
        snprintf(src->err_code, sizeof(src->err_code), "vm_http_status");
        snprintf(src->err_msg, sizeof(src->err_msg), "VM returned HTTP %d for audio file", st);
        return -1;
    }
    src->vm_offset += got;
    if (got == 0 || st == 200 || got < want) {
        src->eof = true;
    }
    return (int)got;
}

// ---- Async PSRAM Prefetch Ring Buffer (decouples I/O from decode/I2S) ------

typedef struct {
    const audio_job_t *job;
    uint8_t *ring;
    size_t cap;
    uint8_t *rd_tmp;
    size_t rd_tmp_cap;
    size_t head;
    size_t tail;
    size_t count;
    SemaphoreHandle_t lock;
    SemaphoreHandle_t data_sem;
    SemaphoreHandle_t space_sem;
    SemaphoreHandle_t done_sem;
    bool open_done;
    bool open_ok;
    bool eof;
    bool err;
    atomic_bool abort;
    char err_code[32];
    char err_msg[96];
    unsigned rd_hwm_bytes;
} audio_prefetch_t;

static void pf_copy_err(audio_prefetch_t *pf, const char *code, const char *msg) {
    if (!pf->err_code[0] && code && code[0]) {
        snprintf(pf->err_code, sizeof(pf->err_code), "%s", code);
    }
    if (!pf->err_msg[0] && msg && msg[0]) {
        snprintf(pf->err_msg, sizeof(pf->err_msg), "%s", msg);
    }
}

static size_t pf_buffered(audio_prefetch_t *pf) {
    xSemaphoreTake(pf->lock, portMAX_DELAY);
    size_t c = pf->count;
    xSemaphoreGive(pf->lock);
    return c;
}

static bool pf_eof(audio_prefetch_t *pf) {
    xSemaphoreTake(pf->lock, portMAX_DELAY);
    bool e = pf->eof;
    xSemaphoreGive(pf->lock);
    return e;
}

static void audio_reader_task(void *arg) {
    audio_prefetch_t *pf = (audio_prefetch_t *)arg;
    const audio_job_t *job = pf->job;
    audio_src_t src;
    bool opened = false;

#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
    if (job->kind == AUDIO_JOB_SD) {
        opened = src_open_sd(&src, job->target, job->gen);
    } else
#endif
    {
        opened = job->kind == AUDIO_JOB_FILE
                     ? src_open_vm(&src, job->target, job->gen)
                     : src_open_url(&src, job->target, job->gen);
    }

    xSemaphoreTake(pf->lock, portMAX_DELAY);
    pf->open_done = true;
    pf->open_ok = opened;
    if (!opened) {
        pf_copy_err(pf, src.err_code[0] ? src.err_code : "open_failed",
                    src.err_msg[0] ? src.err_msg : "could not open audio source");
        pf->err = true;
        pf->eof = true;
    }
    xSemaphoreGive(pf->lock);
    xSemaphoreGive(pf->data_sem);

    if (opened) {
        while (!atomic_load(&pf->abort) && !should_stop(job->gen)) {
            xSemaphoreTake(pf->lock, portMAX_DELAY);
            size_t free_sp = pf->cap - pf->count;
            xSemaphoreGive(pf->lock);

            if (free_sp < 4096) {
                xSemaphoreTake(pf->space_sem, pdMS_TO_TICKS(40));
                continue;
            }

            size_t want = free_sp < pf->rd_tmp_cap ? free_sp : pf->rd_tmp_cap;
            int n = src_read(&src, pf->rd_tmp, want);
            if (n > 0) {
                xSemaphoreTake(pf->lock, portMAX_DELAY);
                size_t first = pf->cap - pf->head;
                if (first > (size_t)n) first = (size_t)n;
                memcpy(pf->ring + pf->head, pf->rd_tmp, first);
                if ((size_t)n > first) {
                    memcpy(pf->ring, pf->rd_tmp + first, (size_t)n - first);
                }
                pf->head = (pf->head + (size_t)n) % pf->cap;
                pf->count += (size_t)n;
                xSemaphoreGive(pf->lock);
                xSemaphoreGive(pf->data_sem);
            } else if (n == 0) {
                xSemaphoreTake(pf->lock, portMAX_DELAY);
                pf->eof = true;
                xSemaphoreGive(pf->lock);
                xSemaphoreGive(pf->data_sem);
                break;
            } else {
                xSemaphoreTake(pf->lock, portMAX_DELAY);
                pf_copy_err(pf, src.err_code, src.err_msg);
                pf->err = true;
                pf->eof = true;
                xSemaphoreGive(pf->lock);
                xSemaphoreGive(pf->data_sem);
                break;
            }
        }
    }

    src_close(&src);
    xSemaphoreTake(pf->lock, portMAX_DELAY);
    pf->eof = true;
    pf->rd_hwm_bytes = (unsigned)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t));
    xSemaphoreGive(pf->lock);
    xSemaphoreGive(pf->data_sem);
    xSemaphoreGive(pf->done_sem);
    vTaskSuspend(NULL);
}

static bool pf_wait_open(audio_prefetch_t *pf) {
    while (!should_stop(pf->job->gen)) {
        xSemaphoreTake(pf->lock, portMAX_DELAY);
        bool done = pf->open_done;
        bool ok = pf->open_ok;
        xSemaphoreGive(pf->lock);
        if (done) return ok;
        xSemaphoreTake(pf->data_sem, pdMS_TO_TICKS(40));
    }
    return false;
}

static int pf_read(audio_prefetch_t *pf, uint8_t *dst, size_t max_len) {
    if (max_len == 0) return 0;
    while (!should_stop(pf->job->gen)) {
        xSemaphoreTake(pf->lock, portMAX_DELAY);
        if (pf->count > 0) {
            size_t take = pf->count < max_len ? pf->count : max_len;
            size_t first = pf->cap - pf->tail;
            if (first > take) first = take;
            memcpy(dst, pf->ring + pf->tail, first);
            if (take > first) {
                memcpy(dst + first, pf->ring, take - first);
            }
            pf->tail = (pf->tail + take) % pf->cap;
            pf->count -= take;
            xSemaphoreGive(pf->lock);
            xSemaphoreGive(pf->space_sem);
            return (int)take;
        }
        if (pf->eof) {
            bool was_err = pf->err;
            xSemaphoreGive(pf->lock);
            return was_err ? -1 : 0;
        }
        xSemaphoreGive(pf->lock);
        xSemaphoreTake(pf->data_sem, pdMS_TO_TICKS(40));
    }
    return -1;
}

// Buffered stream reader over PSRAM in_buf (fed from async 128 KB ring)
typedef struct {
    audio_prefetch_t *pf;
    uint8_t *buf;
    size_t cap;
    size_t pos;
    size_t len;
    bool eof;
} bstream_t;

static bool bs_refill(bstream_t *bs, size_t min_bytes) {
    while (bs->len - bs->pos < min_bytes && !bs->eof) {
        if (bs->pos > 0) {
            size_t rem = bs->len - bs->pos;
            if (rem > 0) memmove(bs->buf, bs->buf + bs->pos, rem);
            bs->len = rem;
            bs->pos = 0;
        }
        size_t space = bs->cap - bs->len;
        if (space == 0) break;
        int n = pf_read(bs->pf, bs->buf + bs->len, space);
        if (n < 0) return false;
        if (n == 0) {
            bs->eof = true;
            break;
        }
        bs->len += (size_t)n;
    }
    return true;
}

static bool bs_skip(bstream_t *bs, size_t bytes) {
    while (bytes > 0) {
        size_t avail = bs->len - bs->pos;
        if (avail > 0) {
            size_t take = avail < bytes ? avail : bytes;
            bs->pos += take;
            bytes -= take;
        } else {
            if (bs->eof) return false;
            if (!bs_refill(bs, 1)) return false;
            if (bs->len - bs->pos == 0) return false;
        }
    }
    return true;
}

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// ---- WAV & MP3 Streaming Playback ------------------------------------------

typedef struct {
    int64_t t_start_us;
    uint32_t start_ms;
    uint32_t wait_voice_ms;
    uint32_t prebuf_bytes;
    uint32_t out_chunks;
    uint32_t stalls;
    uint32_t max_gap_ms;
    unsigned rd_hwm;
    size_t total_bytes;
    char fmt[8];
    int sample_rate;
    int channels;
    int bitrate_kbps;
} stream_stats_t;

/*
 * Before writing the first PCM sample to the speaker:
 * 1) If triggered by Muse Cloud during an active voice turn, wait politely
 *    for muse_voice to finish speaking Sola's reply so we never fight over
 *    s_spk_lock; meanwhile sola_aud_rd fills the 128 KB PSRAM ring buffer.
 * 2) Wait until a healthy prebuffer cushion (or EOF) is in PSRAM so minor
 *    network/VM jitter causes zero I2S stalls.
 */
static bool wait_voice_and_prebuf(bstream_t *bs, const audio_job_t *job, stream_stats_t *st) {
    int64_t t_wait0 = esp_timer_get_time();

    if (job->ws_reply) {
        int64_t voice_deadline = t_wait0 + 25000000LL; /* cap 25 s */
        bool waited = false;
        while (!should_stop(job->gen) && esp_timer_get_time() < voice_deadline) {
            muse_mode_t m = muse_state_mode(NULL);
            bool voice_active = muse_voice_wifi_busy() ||
                                m == MUSE_MODE_THINKING ||
                                m == MUSE_MODE_SPEAKING;
            if (!voice_active) break;
            if (!waited) {
                waited = true;
                ESP_LOGI(TAG, "deferring playback until muse_voice reply finishes (prefetching in background)");
            }
            vTaskDelay(pdMS_TO_TICKS(40));
        }
        if (should_stop(job->gen)) return false;
        if (waited) {
            vTaskDelay(pdMS_TO_TICKS(150));
            if (should_stop(job->gen)) return false;
        }
    }

    if (st) {
        st->wait_voice_ms = (uint32_t)((esp_timer_get_time() - t_wait0) / 1000LL);
    }

    size_t target = 16384;
    if (job->kind == AUDIO_JOB_FILE) target = 24576;
    else if (job->kind == AUDIO_JOB_SD) target = 8192;

    int64_t pre_deadline = esp_timer_get_time() + 3000000LL; /* cap 3 s */
    while (!should_stop(job->gen) && esp_timer_get_time() < pre_deadline) {
        size_t total_avail = (bs->len - bs->pos) + pf_buffered(bs->pf);
        if (total_avail >= target || pf_eof(bs->pf) || bs->eof) break;
        xSemaphoreTake(bs->pf->data_sem, pdMS_TO_TICKS(40));
    }
    if (should_stop(job->gen)) return false;
    if (st) {
        st->prebuf_bytes = (uint32_t)((bs->len - bs->pos) + pf_buffered(bs->pf));
    }
    return true;
}

static bool stream_play_wav(bstream_t *bs, const audio_job_t *job, bool *replied,
                            int16_t *pcm_tmp, int16_t *mono_tmp, stream_stats_t *st) {
    // Consume 12-byte RIFF/WAVE header already checked by caller
    bs->pos += 12;

    bool have_fmt = false;
    uint16_t audio_fmt = 0, channels = 0, bits = 0;
    uint32_t sample_rate = 0;
    uint32_t data_rem = 0;
    bool have_data = false;

    while (!have_data && !should_stop(job->gen)) {
        if (!bs_refill(bs, 8)) return false;
        if (bs->len - bs->pos < 8) break;
        const uint8_t *h = bs->buf + bs->pos;
        uint32_t csz = rd_le32(h + 4);
        bool is_fmt = memcmp(h, "fmt ", 4) == 0;
        bool is_data = memcmp(h, "data", 4) == 0;
        bs->pos += 8;

        if (is_fmt) {
            if (csz < 16) {
                reply_ws_err(job, replied, "unsupported_format", "invalid WAV fmt chunk");
                return false;
            }
            if (!bs_refill(bs, 16) || bs->len - bs->pos < 16) return false;
            const uint8_t *f = bs->buf + bs->pos;
            audio_fmt = rd_le16(f + 0);
            channels = rd_le16(f + 2);
            sample_rate = rd_le32(f + 4);
            bits = rd_le16(f + 14);
            bs->pos += 16;
            if (csz > 16 && !bs_skip(bs, csz - 16)) return false;
            if (csz & 1U) (void)bs_skip(bs, 1);
            have_fmt = true;
        } else if (is_data) {
            data_rem = csz;
            have_data = true;
        } else {
            size_t skip = (size_t)csz + (csz & 1U);
            if (!bs_skip(bs, skip)) return false;
        }
    }

    if (!have_fmt || !have_data || audio_fmt != 1 ||
        (channels != 1 && channels != 2) || (bits != 8 && bits != 16) ||
        sample_rate < 8000 || sample_rate > 48000) {
        reply_ws_err(job, replied, "unsupported_format",
                     "WAV must be uncompressed PCM (8/16-bit, mono/stereo, 8-48 kHz)");
        return false;
    }

    // Acknowledge tool call immediately so Sola can finish speaking while we prefetch
    reply_ws_started(job, replied, "wav", (int)sample_rate, (int)channels, 0);
    if (!wait_voice_and_prebuf(bs, job, st)) return false;

    speaker_wake_for_play();
    if (st && st->start_ms == 0) {
        st->start_ms = (uint32_t)((esp_timer_get_time() - st->t_start_us) / 1000LL);
        snprintf(st->fmt, sizeof(st->fmt), "wav");
        st->sample_rate = (int)sample_rate;
        st->channels = (int)channels;
        st->bitrate_kbps = 0;
        ESP_LOGI(TAG, "stream start kind=%d fmt=wav sr=%" PRIu32 " ch=%u start_ms=%" PRIu32
                      " wait_voice_ms=%" PRIu32 " prebuf=%" PRIu32 " stack_hwm=%u",
                 (int)job->kind, sample_rate, channels, st->start_ms,
                 st->wait_voice_ms, st->prebuf_bytes,
                 (unsigned)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t)));
    }

    resamp_t rs;
    resamp_init(&rs, (int)sample_rate, (int)channels);
    size_t frame_bytes = (size_t)channels * (bits / 8U);
    bool unlimited = (data_rem == 0 || data_rem == 0xFFFFFFFFU);

    while (!should_stop(job->gen)) {
        if (!unlimited && data_rem < frame_bytes) break;
        if (bs->len - bs->pos < 2048 && !bs->eof) {
            if (!bs_refill(bs, 4096)) break;
        }
        size_t avail = bs->len - bs->pos;
        if (!unlimited && avail > data_rem) avail = data_rem;
        size_t frames = avail / frame_bytes;
        if (frames == 0) {
            if (bs->eof) break;
            if (!bs_refill(bs, frame_bytes)) break;
            continue;
        }
        if (frames > 1024) frames = 1024;
        const uint8_t *p = bs->buf + bs->pos;
        size_t n_samples = frames * channels;
        if (bits == 16) {
            for (size_t i = 0; i < n_samples; i++) {
                pcm_tmp[i] = (int16_t)rd_le16(p + i * 2);
            }
        } else {
            for (size_t i = 0; i < n_samples; i++) {
                pcm_tmp[i] = (int16_t)(((int)p[i] - 128) << 8);
            }
        }
        bs->pos += frames * frame_bytes;
        if (!unlimited) data_rem -= (uint32_t)(frames * frame_bytes);

        if (!resamp_push(&rs, pcm_tmp, frames, mono_tmp, job->gen)) break;
    }
    (void)resamp_flush_out(&rs, job->gen);
    if (st) {
        st->out_chunks += rs.out_chunks;
        st->stalls += rs.stall_count;
        if (rs.max_gap_ms > st->max_gap_ms) st->max_gap_ms = rs.max_gap_ms;
    }
    return true;
}

static bool stream_play_mp3(bstream_t *bs, const audio_job_t *job, bool *replied,
                            mp3dec_t *dec, int16_t *pcm_dec, int16_t *mono_tmp,
                            stream_stats_t *st) {
    // Skip optional ID3v2 header(s) of any size
    while (bs->len - bs->pos >= 10 &&
           bs->buf[bs->pos] == 'I' && bs->buf[bs->pos + 1] == 'D' && bs->buf[bs->pos + 2] == '3') {
        const uint8_t *h = bs->buf + bs->pos;
        size_t tag_sz = ((size_t)(h[6] & 0x7F) << 21) |
                        ((size_t)(h[7] & 0x7F) << 14) |
                        ((size_t)(h[8] & 0x7F) << 7)  |
                        ((size_t)(h[9] & 0x7F));
        size_t total = 10 + tag_sz + ((h[5] & 0x10) ? 10 : 0);
        if (!bs_skip(bs, total)) break;
        if (!bs_refill(bs, 4096)) break;
    }

    mp3dec_init(dec);
    resamp_t rs;
    bool rs_ready = false;
    uint32_t decoded_frames = 0;

    while (!should_stop(job->gen)) {
        size_t avail = bs->len - bs->pos;
        if (avail < 4096 && !bs->eof) {
            if (!bs_refill(bs, 8192)) break;
            avail = bs->len - bs->pos;
        }
        if (avail == 0) break;

        mp3dec_frame_info_t info;
        memset(&info, 0, sizeof(info));
        int samples = mp3dec_decode_frame(dec, bs->buf + bs->pos, (int)avail, pcm_dec, &info);
        if (info.frame_bytes > 0) {
            bs->pos += (size_t)info.frame_bytes;
        } else if (!bs->eof && avail < bs->cap) {
            if (!bs_refill(bs, bs->cap)) break;
            continue;
        } else {
            // No sync in remaining bytes
            if (bs->eof) break;
            bs->pos++;
            continue;
        }

        if (samples > 0 && info.hz >= 8000 && info.hz <= 48000 &&
            (info.channels == 1 || info.channels == 2)) {
            if (!rs_ready || rs.in_rate != info.hz || rs.channels != info.channels) {
                if (rs_ready) {
                    (void)resamp_flush_out(&rs, job->gen);
                    if (st) {
                        st->out_chunks += rs.out_chunks;
                        st->stalls += rs.stall_count;
                        if (rs.max_gap_ms > st->max_gap_ms) st->max_gap_ms = rs.max_gap_ms;
                    }
                }
                resamp_init(&rs, info.hz, info.channels);
                rs_ready = true;
            }
            if (decoded_frames == 0) {
                // Acknowledge tool call first so Sola can finish speaking while we prefetch
                reply_ws_started(job, replied, "mp3", info.hz, info.channels, info.bitrate_kbps);
                if (!wait_voice_and_prebuf(bs, job, st)) return false;
                speaker_wake_for_play();
                if (st && st->start_ms == 0) {
                    st->start_ms = (uint32_t)((esp_timer_get_time() - st->t_start_us) / 1000LL);
                    snprintf(st->fmt, sizeof(st->fmt), "mp3");
                    st->sample_rate = info.hz;
                    st->channels = info.channels;
                    st->bitrate_kbps = info.bitrate_kbps;
                    ESP_LOGI(TAG, "stream start kind=%d fmt=mp3 sr=%d ch=%d kbps=%d start_ms=%" PRIu32
                                  " wait_voice_ms=%" PRIu32 " prebuf=%" PRIu32 " stack_hwm=%u",
                             (int)job->kind, info.hz, info.channels, info.bitrate_kbps, st->start_ms,
                             st->wait_voice_ms, st->prebuf_bytes,
                             (unsigned)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t)));
                }
            }
            decoded_frames++;
            if (!resamp_push(&rs, pcm_dec, (size_t)samples, mono_tmp, job->gen)) break;
        }
    }

    if (rs_ready) {
        (void)resamp_flush_out(&rs, job->gen);
        if (st) {
            st->out_chunks += rs.out_chunks;
            st->stalls += rs.stall_count;
            if (rs.max_gap_ms > st->max_gap_ms) st->max_gap_ms = rs.max_gap_ms;
        }
    }
    if (decoded_frames == 0) {
        if (!*replied) {
            if (bs->pf->err_code[0]) {
                reply_ws_err(job, replied, bs->pf->err_code, bs->pf->err_msg);
            } else {
                reply_ws_err(job, replied, "unsupported_format",
                             "could not decode MP3 or WAV audio from source");
            }
        }
        return false;
    }
    return true;
}

static void play_stream_job(const audio_job_t *job) {
    bool replied = false;
    stream_stats_t st = { .t_start_us = esp_timer_get_time() };

    uint8_t *in_buf = heap_caps_malloc(AUDIO_IN_BUF_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    uint8_t *ring_buf = heap_caps_malloc(AUDIO_RING_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    uint8_t *rd_tmp = heap_caps_malloc(AUDIO_RD_TMP_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    mp3dec_t *mp3dec = heap_caps_malloc(sizeof(mp3dec_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    int16_t *pcm_dec = heap_caps_malloc(MINIMP3_MAX_SAMPLES_PER_FRAME * sizeof(int16_t),
                                        MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    int16_t *mono_tmp = heap_caps_malloc(MINIMP3_MAX_SAMPLES_PER_FRAME * sizeof(int16_t),
                                         MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    SemaphoreHandle_t pf_lock = xSemaphoreCreateMutex();
    SemaphoreHandle_t pf_data = xSemaphoreCreateBinary();
    SemaphoreHandle_t pf_space = xSemaphoreCreateBinary();
    SemaphoreHandle_t pf_done = xSemaphoreCreateBinary();

    if (!in_buf || !ring_buf || !rd_tmp || !mp3dec || !pcm_dec || !mono_tmp ||
        !pf_lock || !pf_data || !pf_space || !pf_done) {
        reply_ws_err(job, &replied, "out_of_memory", "failed to allocate PSRAM audio buffers");
        if (pf_lock) vSemaphoreDelete(pf_lock);
        if (pf_data) vSemaphoreDelete(pf_data);
        if (pf_space) vSemaphoreDelete(pf_space);
        if (pf_done) vSemaphoreDelete(pf_done);
        heap_caps_free(in_buf);
        heap_caps_free(ring_buf);
        heap_caps_free(rd_tmp);
        heap_caps_free(mp3dec);
        heap_caps_free(pcm_dec);
        heap_caps_free(mono_tmp);
        return;
    }

    do {
        xSemaphoreTake(pf_data, 0);
        xSemaphoreTake(pf_space, 0);
        xSemaphoreTake(pf_done, 0);

        audio_prefetch_t pf = {
            .job = job,
            .ring = ring_buf,
            .cap = AUDIO_RING_CAP,
            .rd_tmp = rd_tmp,
            .rd_tmp_cap = AUDIO_RD_TMP_CAP,
            .lock = pf_lock,
            .data_sem = pf_data,
            .space_sem = pf_space,
            .done_sem = pf_done,
        };
        atomic_init(&pf.abort, false);

        TaskHandle_t rd_task = NULL;
        if (xTaskCreateWithCaps(audio_reader_task, "sola_aud_rd", AUDIO_READER_STACK,
                                &pf, 3, &rd_task,
                                MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS) {
            reply_ws_err(job, &replied, "out_of_memory", "failed to start audio reader task");
            break;
        }

        bool ok = false;
        if (!pf_wait_open(&pf)) {
            if (!should_stop(job->gen)) {
                reply_ws_err(job, &replied,
                             pf.err_code[0] ? pf.err_code : "open_failed",
                             pf.err_msg[0] ? pf.err_msg : "could not open audio source");
            }
        } else {
            bstream_t bs = { .pf = &pf, .buf = in_buf, .cap = AUDIO_IN_BUF_CAP };
            if (!bs_refill(&bs, 4096) || bs.len < 12) {
                reply_ws_err(job, &replied,
                             pf.err_code[0] ? pf.err_code : "empty_audio",
                             pf.err_msg[0] ? pf.err_msg : "audio source returned no data");
            } else if (memcmp(bs.buf, "RIFF", 4) == 0 && memcmp(bs.buf + 8, "WAVE", 4) == 0) {
                ok = stream_play_wav(&bs, job, &replied, pcm_dec, mono_tmp, &st);
            } else {
                ok = stream_play_mp3(&bs, job, &replied, mp3dec, pcm_dec, mono_tmp, &st);
            }
        }

        atomic_store(&pf.abort, true);
        xSemaphoreGive(pf.space_sem);
        xSemaphoreTake(pf.done_sem, portMAX_DELAY);
        vTaskDeleteWithCaps(rd_task);
        if (pf.rd_hwm_bytes > 0 && (st.rd_hwm == 0 || pf.rd_hwm_bytes < st.rd_hwm)) {
            st.rd_hwm = pf.rd_hwm_bytes;
        }

        if (!ok) break;
    } while (job->loop && !should_stop(job->gen));

    speaker_finish_tail();
    uint32_t total_ms = (uint32_t)((esp_timer_get_time() - st.t_start_us) / 1000LL);
    unsigned hwm_bytes = (unsigned)(uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t));
    ESP_LOGI(TAG, "stream done kind=%d fmt=%s sr=%d ch=%d kbps=%d start_ms=%" PRIu32
                  " wait_voice_ms=%" PRIu32 " prebuf=%" PRIu32 " total_ms=%" PRIu32
                  " chunks=%" PRIu32 " stalls=%" PRIu32 " max_gap_ms=%" PRIu32
                  " stack_hwm=%u rd_hwm=%u stopped=%d",
             (int)job->kind, st.fmt[0] ? st.fmt : "none", st.sample_rate, st.channels, st.bitrate_kbps,
             st.start_ms, st.wait_voice_ms, st.prebuf_bytes, total_ms,
             st.out_chunks, st.stalls, st.max_gap_ms, hwm_bytes, st.rd_hwm,
             should_stop(job->gen) ? 1 : 0);
    if (job->console_log) {
        printf("@sola.audio stream_done kind=%d fmt=%s start_ms=%" PRIu32 " prebuf=%" PRIu32
               " total_ms=%" PRIu32 " chunks=%" PRIu32 " stalls=%" PRIu32
               " max_gap_ms=%" PRIu32 " stack_hwm=%u rd_hwm=%u stopped=%d\n",
               (int)job->kind, st.fmt[0] ? st.fmt : "none", st.start_ms, st.prebuf_bytes,
               total_ms, st.out_chunks, st.stalls, st.max_gap_ms, hwm_bytes, st.rd_hwm,
               should_stop(job->gen) ? 1 : 0);
        fflush(stdout);
    }

    vSemaphoreDelete(pf_lock);
    vSemaphoreDelete(pf_data);
    vSemaphoreDelete(pf_space);
    vSemaphoreDelete(pf_done);
    heap_caps_free(in_buf);
    heap_caps_free(ring_buf);
    heap_caps_free(rd_tmp);
    heap_caps_free(mp3dec);
    heap_caps_free(pcm_dec);
    heap_caps_free(mono_tmp);
}

// ---- Worker Task & Job Submission ------------------------------------------

static void audio_worker_task(void *arg) {
    (void)arg;
#if CONFIG_PM_ENABLE
    esp_pm_lock_handle_t pm_cpu = NULL, pm_sleep = NULL;
    (void)esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "sola_aud_cpu", &pm_cpu);
    (void)esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "sola_aud_ls", &pm_sleep);
#endif
    audio_job_t job;
    for (;;) {
        if (xSemaphoreTake(s_req_sem, portMAX_DELAY) != pdTRUE) continue;
        xSemaphoreTake(s_req_lock, portMAX_DELAY);
        if (!s_has_pending) {
            xSemaphoreGive(s_req_lock);
            continue;
        }
        job = s_pending;
        s_has_pending = false;
        snprintf(s_now_playing, sizeof(s_now_playing), "%s",
                 job.label[0] ? job.label : "audio");
        xSemaphoreGive(s_req_lock);

        if (should_stop(job.gen)) {
            bool rep = false;
            reply_ws_err(&job, &rep, "stopped", "playback cancelled before start");
            continue;
        }

        atomic_store(&s_playing, true);
#if CONFIG_PM_ENABLE
        if (pm_cpu) esp_pm_lock_acquire(pm_cpu);
        if (pm_sleep) esp_pm_lock_acquire(pm_sleep);
#endif
        if (job.kind == AUDIO_JOB_TONE) {
            play_tone_job(&job);
        } else if (job.kind == AUDIO_JOB_FILE || job.kind == AUDIO_JOB_URL || job.kind == AUDIO_JOB_SD) {
            play_stream_job(&job);
        }
#if CONFIG_PM_ENABLE
        if (pm_sleep) esp_pm_lock_release(pm_sleep);
        if (pm_cpu) esp_pm_lock_release(pm_cpu);
#endif
        xSemaphoreTake(s_req_lock, portMAX_DELAY);
        if (!s_has_pending) s_now_playing[0] = '\0';
        xSemaphoreGive(s_req_lock);
        atomic_store(&s_playing, false);
    }
}

static bool ensure_audio_worker(void) {
    if (s_worker && s_req_lock && s_req_sem && s_vm_rx.lock && s_vm_rx.sem) return true;
    if (!s_req_lock) s_req_lock = xSemaphoreCreateMutex();
    if (!s_req_sem) s_req_sem = xSemaphoreCreateBinary();
    if (!s_vm_rx.lock) s_vm_rx.lock = xSemaphoreCreateMutex();
    if (!s_vm_rx.sem) s_vm_rx.sem = xSemaphoreCreateBinary();
    if (!s_req_lock || !s_req_sem || !s_vm_rx.lock || !s_vm_rx.sem) return false;
    if (!s_worker) {
        if (xTaskCreateWithCaps(audio_worker_task, "sola_audio", AUDIO_WORKER_STACK,
                                NULL, 4, &s_worker,
                                MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS) {
            return false;
        }
    }
    return true;
}

static bool submit_audio_job(const audio_job_t *in) {
    if (!ensure_audio_worker()) return false;
    audio_job_t dropped = {0};
    bool had_dropped = false;

    xSemaphoreTake(s_req_lock, portMAX_DELAY);
    uint32_t g = atomic_fetch_add(&s_play_gen, 1) + 1;
    if (s_has_pending && s_pending.ws_reply) {
        dropped = s_pending;
        had_dropped = true;
    }
    s_pending = *in;
    s_pending.gen = g;
    s_has_pending = true;
    xSemaphoreGive(s_req_lock);

    if (had_dropped) {
        bool rep = false;
        reply_ws_err(&dropped, &rep, "preempted", "replaced by a newer audio request");
    }
    xSemaphoreGive(s_req_sem);
    return true;
}

// ---- Capabilities Registry (speaker) ---------------------------------------

#if CONFIG_CAPABILITIES_REGISTRY
static const capability_field_t s_spk_fields[] = {
    {"volume", "%", 0.0f, 100.0f},
    {"speaker_on", "", 0.0f, 1.0f},
    {"playing", "", 0.0f, 1.0f},
};

static const capability_action_t s_spk_actions[] = {
    {"tone", "Play preset ('chime','beep','wake','alarm','happy','sad','notify') or melody text",
     NULL, 0, true},
    {"stop", "Stop active speaker playback immediately", NULL, 0, false},
};

static int spk_cap_read(const capability_t *dev, float *values) {
    (void)dev;
    if (!values) return -1;
    values[0] = (float)muse_settings_volume();
    values[1] = muse_settings_speaker_on() ? 1.0f : 0.0f;
    values[2] = atomic_load(&s_playing) ? 1.0f : 0.0f;
    return 3;
}

static int spk_cap_call(const capability_t *dev, int action,
                        const float *params, int n_params, const char *text) {
    (void)dev; (void)params; (void)n_params;
    if (action == 1) {
        sola_audio_stop();
        return 0;
    }
    if (action == 0) {
        const char *spec = preset_to_notes(text);
        if (!spec && text && text[0]) spec = text;
        if (!spec) spec = preset_to_notes("chime");
        tone_note_t chk[AUDIO_MAX_NOTES];
        if (parse_melody(spec, chk, AUDIO_MAX_NOTES, NULL) == 0) return -1;
        audio_job_t job = { .kind = AUDIO_JOB_TONE, .repeat = 1, .gain_pct = 80 };
        snprintf(job.label, sizeof(job.label), "%s", (text && text[0]) ? text : "chime");
        snprintf(job.notes_spec, sizeof(job.notes_spec), "%s", spec);
        return submit_audio_job(&job) ? 0 : -1;
    }
    return -1;
}

static const capability_t s_spk_cap = {
    .name = "speaker",
    .desc = "Built-in ES8311 speaker (synthesized chimes/melodies, VM & URL MP3/WAV playback, volume)",
    .fields = s_spk_fields,
    .n_fields = 3,
    .rate = 0,
    .actions = s_spk_actions,
    .n_actions = 2,
    .events = NULL,
    .n_events = 0,
    .read = spk_cap_read,
    .start = NULL,
    .stop = NULL,
    .call = spk_cap_call,
    .ctx = NULL,
};
#endif

// ---- Public API & Muse Cloud Commands --------------------------------------

void sola_audio_init(void) {
    if (!s_req_lock) s_req_lock = xSemaphoreCreateMutex();
    if (!s_req_sem) s_req_sem = xSemaphoreCreateBinary();
    if (!s_vm_rx.lock) s_vm_rx.lock = xSemaphoreCreateMutex();
    if (!s_vm_rx.sem) s_vm_rx.sem = xSemaphoreCreateBinary();
    ESP_LOGI(TAG, "init: speaker ready (vol=%d, on=%d)",
             muse_settings_volume(), muse_settings_speaker_on() ? 1 : 0);
#if CONFIG_CAPABILITIES_REGISTRY
    (void)capabilities_registry_register(&s_spk_cap);
#endif
}

void sola_audio_stop(void) {
    audio_job_t dropped = {0};
    bool had_dropped = false;
    if (s_req_lock) {
        xSemaphoreTake(s_req_lock, portMAX_DELAY);
        atomic_fetch_add(&s_play_gen, 1);
        if (s_has_pending && s_pending.ws_reply) {
            dropped = s_pending;
            had_dropped = true;
        }
        s_has_pending = false;
        s_now_playing[0] = '\0';
        xSemaphoreGive(s_req_lock);
    } else {
        atomic_fetch_add(&s_play_gen, 1);
    }
    if (had_dropped) {
        bool rep = false;
        reply_ws_err(&dropped, &rep, "stopped", "stopped before playback started");
    }
}

static cJSON *aud_param(const char *type, const char *desc) {
    cJSON *p = cJSON_CreateObject();
    if (!p) return NULL;
    cJSON_AddStringToObject(p, "type", type);
    if (desc) cJSON_AddStringToObject(p, "description", desc);
    return p;
}

static void aud_add_cmd(cJSON *commands, const char *name, const char *desc,
                        cJSON *required, cJSON *optional, int timeout_ms) {
    cJSON *cmd = cJSON_CreateObject();
    if (!cmd) { cJSON_Delete(required); cJSON_Delete(optional); return; }
    cJSON_AddStringToObject(cmd, "description", desc);
    cJSON_AddItemToObject(cmd, "required", required ? required : cJSON_CreateObject());
    cJSON_AddItemToObject(cmd, "optional", optional ? optional : cJSON_CreateObject());
    if (timeout_ms > 0) cJSON_AddNumberToObject(cmd, "timeout_ms", (double)timeout_ms);
    cJSON_AddItemToObject(commands, name, cmd);
}

void sola_audio_register_commands(cJSON *commands) {
    if (!commands) return;
    {
        cJSON *opt = cJSON_CreateObject();
        cJSON_AddItemToObject(opt, "preset",
                              aud_param("string", "Built-in sound: chime (default), beep, notify, wake, alarm, happy, sad, tick."));
        cJSON_AddItemToObject(opt, "notes",
                              aud_param("string", "Custom melody 'NOTE:MS,...' e.g. 'C5:180,E5:180,G5:360,R:100,C6:400' or Hz '440:200'."));
        cJSON_AddItemToObject(opt, "repeat",
                              aud_param("integer", "Repeat count (1-10, default 1)."));
        cJSON_AddItemToObject(opt, "gain",
                              aud_param("integer", "Tone loudness percent (10-100, default 80)."));
        aud_add_cmd(commands, "audio.tone",
                    "Play a chime, alarm, or custom melody on this gadget's built-in speaker. "
                    "You can decide freely when to emit sound and choose any preset or melody.",
                    NULL, opt, 0);
    }
    {
        cJSON *req = cJSON_CreateObject();
        cJSON_AddItemToObject(req, "path",
                              aud_param("string", "MP3 or PCM WAV file path on this VM (relative to home, e.g. 'workspace/voice.mp3')."));
        cJSON *opt = cJSON_CreateObject();
        cJSON_AddItemToObject(opt, "loop",
                              aud_param("boolean", "Loop until audio.stop or user talks (default false)."));
        aud_add_cmd(commands, "audio.play_file",
                    "Stream and play an MP3 or WAV audio file from this VM on the gadget's speaker "
                    "(music, ambient audio, or TTS speech you generate on the VM). Runs in background.",
                    req, opt, 25000);
    }
    {
        cJSON *req = cJSON_CreateObject();
        cJSON_AddItemToObject(req, "url",
                              aud_param("string", "Direct http:// or https:// URL of an MP3 or PCM WAV file."));
        cJSON *opt = cJSON_CreateObject();
        cJSON_AddItemToObject(opt, "loop",
                              aud_param("boolean", "Loop until audio.stop or user talks (default false)."));
        aud_add_cmd(commands, "audio.play_url",
                    "Stream and play an MP3 or WAV audio file from a URL on the gadget's speaker "
                    "(uses the gadget's Wi-Fi proxy). Runs in background.",
                    req, opt, 25000);
    }
#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
    {
        cJSON *req = cJSON_CreateObject();
        cJSON_AddItemToObject(req, "path", aud_param("string", "Filename in the microSD root, e.g. 'test.wav'."));
        cJSON *opt = cJSON_CreateObject();
        cJSON_AddItemToObject(opt, "loop", aud_param("boolean", "Loop until stopped (default false)."));
        aud_add_cmd(commands, "audio.play_sd",
                    "Play a WAV or MP3 from the gadget's microSD card.", req, opt, 25000);
    }
#endif
    aud_add_cmd(commands, "audio.stop",
                "Stop any sound, speech, or music currently playing on the gadget's speaker.",
                NULL, NULL, 0);
    {
        cJSON *opt = cJSON_CreateObject();
        cJSON_AddItemToObject(opt, "volume",
                              aud_param("integer", "Speaker volume 0-100."));
        cJSON_AddItemToObject(opt, "speaker",
                              aud_param("boolean", "Turn speaker on (true) or mute (false)."));
        aud_add_cmd(commands, "audio.volume",
                    "Inspect or set the gadget's speaker volume (0-100) and mute switch, and report whether audio is playing.",
                    NULL, opt, 0);
    }
}

bool sola_audio_handles_command(const char *command) {
    if (!command) return false;
    return strcmp(command, "audio.tone") == 0 ||
           strcmp(command, "audio.play_file") == 0 ||
           strcmp(command, "audio.play_url") == 0 ||
#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
           strcmp(command, "audio.play_sd") == 0 ||
#endif
           strcmp(command, "audio.stop") == 0 ||
           strcmp(command, "audio.volume") == 0;
}

cJSON *sola_audio_ws_command(const char *command, cJSON *params,
                             const char *request_id,
                             noise_ctrl_session_generation_t session_generation) {
    if (!command) return audio_err_json("invalid_params", "missing command");

    if (strcmp(command, "audio.stop") == 0) {
        bool was = atomic_load(&s_playing);
        sola_audio_stop();
        cJSON *res = cJSON_CreateObject();
        cJSON *pay = cJSON_CreateObject();
        if (!res || !pay) { cJSON_Delete(res); cJSON_Delete(pay); return NULL; }
        cJSON_AddBoolToObject(res, "ok", true);
        cJSON_AddBoolToObject(pay, "stopped", true);
        cJSON_AddBoolToObject(pay, "was_playing", was);
        cJSON_AddItemToObject(res, "payload", pay);
        return res;
    }

    if (strcmp(command, "audio.volume") == 0) {
        if (params) {
            cJSON *vol = cJSON_GetObjectItem(params, "volume");
            if (cJSON_IsNumber(vol)) {
                int v = vol->valueint;
                if (v < 0) v = 0;
                if (v > 100) v = 100;
                muse_settings_set_volume_by(v, MUSE_VOL_BY_PHONE);
            }
            cJSON *spk = cJSON_GetObjectItem(params, "speaker");
            if (cJSON_IsBool(spk)) {
                muse_settings_set_speaker_on_by(cJSON_IsTrue(spk), MUSE_VOL_BY_PHONE);
            }
        }
        char cur[64] = {0};
        if (s_req_lock) {
            xSemaphoreTake(s_req_lock, portMAX_DELAY);
            snprintf(cur, sizeof(cur), "%s", s_now_playing);
            xSemaphoreGive(s_req_lock);
        }
        cJSON *res = cJSON_CreateObject();
        cJSON *pay = cJSON_CreateObject();
        if (!res || !pay) { cJSON_Delete(res); cJSON_Delete(pay); return NULL; }
        cJSON_AddBoolToObject(res, "ok", true);
        cJSON_AddNumberToObject(pay, "volume", (double)muse_settings_volume());
        cJSON_AddBoolToObject(pay, "speaker", muse_settings_speaker_on());
        cJSON_AddBoolToObject(pay, "playing", atomic_load(&s_playing));
        if (cur[0]) cJSON_AddStringToObject(pay, "now_playing", cur);
        cJSON_AddItemToObject(res, "payload", pay);
        return res;
    }

    if (strcmp(command, "audio.tone") == 0) {
        const char *preset = NULL;
        const char *notes_in = NULL;
        int repeat = 1;
        int gain = 80;
        if (params) {
            cJSON *p = cJSON_GetObjectItem(params, "preset");
            if (cJSON_IsString(p) && p->valuestring && p->valuestring[0]) preset = p->valuestring;
            cJSON *n = cJSON_GetObjectItem(params, "notes");
            if (cJSON_IsString(n) && n->valuestring && n->valuestring[0]) notes_in = n->valuestring;
            cJSON *r = cJSON_GetObjectItem(params, "repeat");
            if (cJSON_IsNumber(r)) repeat = r->valueint;
            cJSON *g = cJSON_GetObjectItem(params, "gain");
            if (cJSON_IsNumber(g)) gain = g->valueint;
        }
        const char *spec = notes_in;
        const char *label = notes_in ? "melody" : (preset ? preset : "chime");
        if (!spec) {
            spec = preset_to_notes(preset);
            if (!spec) {
                return audio_err_json("invalid_params",
                                      "unknown preset; use chime, beep, notify, wake, alarm, happy, sad, tick or pass notes");
            }
        }
        tone_note_t check[AUDIO_MAX_NOTES];
        uint32_t total_ms = 0;
        size_t n_notes = parse_melody(spec, check, AUDIO_MAX_NOTES, &total_ms);
        if (n_notes == 0) {
            return audio_err_json("invalid_params",
                                  "invalid notes format; use 'C5:180,E5:180,G5:360' or '440:200'");
        }
        if (repeat < 1) repeat = 1;
        if (repeat > 10) repeat = 10;
        if (gain < 10) gain = 10;
        if (gain > 100) gain = 100;

        audio_job_t job = {
            .kind = AUDIO_JOB_TONE,
            .repeat = repeat,
            .gain_pct = gain,
        };
        snprintf(job.label, sizeof(job.label), "%s", label);
        snprintf(job.notes_spec, sizeof(job.notes_spec), "%s", spec);
        if (!submit_audio_job(&job)) {
            return audio_err_json("out_of_memory", "failed to start audio player");
        }
        cJSON *res = cJSON_CreateObject();
        cJSON *pay = cJSON_CreateObject();
        if (!res || !pay) { cJSON_Delete(res); cJSON_Delete(pay); return NULL; }
        cJSON_AddBoolToObject(res, "ok", true);
        cJSON_AddBoolToObject(pay, "playing", true);
        cJSON_AddStringToObject(pay, "sound", label);
        cJSON_AddNumberToObject(pay, "notes_count", (double)n_notes);
        cJSON_AddNumberToObject(pay, "duration_ms", (double)(total_ms * (uint32_t)repeat));
        cJSON_AddNumberToObject(pay, "volume", (double)muse_settings_volume());
        cJSON_AddBoolToObject(pay, "speaker", muse_settings_speaker_on());
        cJSON_AddItemToObject(res, "payload", pay);
        return res;
    }

    audio_job_kind_t stream_kind = AUDIO_JOB_NONE;
    if (strcmp(command, "audio.play_file") == 0) stream_kind = AUDIO_JOB_FILE;
    if (strcmp(command, "audio.play_url") == 0) stream_kind = AUDIO_JOB_URL;
#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
    if (strcmp(command, "audio.play_sd") == 0) stream_kind = AUDIO_JOB_SD;
#endif
    if (stream_kind != AUDIO_JOB_NONE) {
        bool is_url = stream_kind == AUDIO_JOB_URL;
        cJSON *t = params ? cJSON_GetObjectItem(params, is_url ? "url" : "path") : NULL;
        if (!cJSON_IsString(t) || !t->valuestring || !t->valuestring[0]) {
            return audio_err_json("missing_param", is_url ? "url is required" : "path is required");
        }
        if (strlen(t->valuestring) >= AUDIO_TARGET_MAX) {
            return audio_err_json("invalid_params", "path or url too long");
        }
#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
        if (stream_kind == AUDIO_JOB_SD && !sd_name_valid(t->valuestring)) {
            return audio_err_json("invalid_sd_name", "Use a WAV or MP3 filename in the card root");
        }
#endif
        bool loop = false;
        cJSON *lp = cJSON_GetObjectItem(params, "loop");
        if (cJSON_IsBool(lp)) loop = cJSON_IsTrue(lp);

        audio_job_t job = {
            .kind = stream_kind,
            .loop = loop,
            .ws_reply = true,
            .ws_gen = session_generation,
        };
        if (request_id) strncpy(job.ws_req_id, request_id, sizeof(job.ws_req_id) - 1);
        snprintf(job.target, sizeof(job.target), "%s", t->valuestring);
        snprintf(job.label, sizeof(job.label), "%s",
                 is_url ? "url_audio" : stream_kind == AUDIO_JOB_SD ? "sd_audio" : "vm_audio");

        if (!submit_audio_job(&job)) {
            return audio_err_json("out_of_memory", "failed to start audio player");
        }
        cJSON *async = cJSON_CreateObject();
        if (!async) return audio_err_json("out_of_memory", "failed to allocate async marker");
        cJSON_AddBoolToObject(async, "_async", true);
        return async;
    }

    return audio_err_json("unsupported", "unsupported audio command");
}

// ---- USB Serial Console Commands -------------------------------------------

bool sola_audio_console(const char *line) {
    if (!line || strncmp(line, "sola.audio", 10) != 0) return false;

    if (strcmp(line, "sola.audio.stop") == 0) {
        sola_audio_stop();
        printf("@sola.audio stopped\n");
        fflush(stdout);
        return true;
    }

    if (strcmp(line, "sola.audio.status") == 0) {
        printf("@sola.audio status vol=%d spk=%d playing=%d\n",
               muse_settings_volume(), muse_settings_speaker_on() ? 1 : 0,
               atomic_load(&s_playing) ? 1 : 0);
        fflush(stdout);
        return true;
    }

    if (strncmp(line, "sola.audio.vol=", 15) == 0) {
        int v = atoi(line + 15);
        if (v < 0) v = 0;
        if (v > 100) v = 100;
        muse_settings_set_volume_by(v, MUSE_VOL_BY_PHONE);
        printf("@sola.audio vol=%d spk=%d\n",
               muse_settings_volume(), muse_settings_speaker_on() ? 1 : 0);
        fflush(stdout);
        return true;
    }

    if (strcmp(line, "sola.audio.tone") == 0 || strncmp(line, "sola.audio.tone=", 16) == 0) {
        const char *arg = (line[15] == '=') ? (line + 16) : "chime";
        const char *spec = preset_to_notes(arg);
        if (!spec) spec = arg;
        tone_note_t chk[AUDIO_MAX_NOTES];
        uint32_t total_ms = 0;
        if (parse_melody(spec, chk, AUDIO_MAX_NOTES, &total_ms) == 0) {
            printf("@sola.audio err invalid_tone\n");
            fflush(stdout);
            return true;
        }
        audio_job_t job = {
            .kind = AUDIO_JOB_TONE,
            .repeat = 1,
            .gain_pct = 85,
            .console_log = true,
        };
        snprintf(job.label, sizeof(job.label), "%s", arg);
        snprintf(job.notes_spec, sizeof(job.notes_spec), "%s", spec);
        if (submit_audio_job(&job)) {
            printf("@sola.audio tone_queued label=\"%s\" ms=%" PRIu32 "\n", arg, total_ms);
        } else {
            printf("@sola.audio err worker_failed\n");
        }
        fflush(stdout);
        return true;
    }

    if (strncmp(line, "sola.audio.file=", 16) == 0 && line[16]) {
        audio_job_t job = { .kind = AUDIO_JOB_FILE, .console_log = true };
        snprintf(job.target, sizeof(job.target), "%s", line + 16);
        snprintf(job.label, sizeof(job.label), "vm_audio");
        if (!submit_audio_job(&job)) printf("@sola.audio err worker_failed\n");
        fflush(stdout);
        return true;
    }

    if (strncmp(line, "sola.audio.url=", 15) == 0 && line[15]) {
        audio_job_t job = { .kind = AUDIO_JOB_URL, .console_log = true };
        snprintf(job.target, sizeof(job.target), "%s", line + 15);
        snprintf(job.label, sizeof(job.label), "url_audio");
        if (!submit_audio_job(&job)) printf("@sola.audio err worker_failed\n");
        fflush(stdout);
        return true;
    }

#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
    const char sd_prefix[] = "sola.audio.sd=";
    if (strncmp(line, sd_prefix, sizeof(sd_prefix) - 1) == 0) {
        const char *name = line + sizeof(sd_prefix) - 1;
        if (!sd_name_valid(name)) {
            printf("@sola.audio err invalid_sd_name\n");
        } else {
            audio_job_t job = { .kind = AUDIO_JOB_SD, .console_log = true };
            snprintf(job.target, sizeof(job.target), "%s", name);
            snprintf(job.label, sizeof(job.label), "sd_audio");
            if (!submit_audio_job(&job)) printf("@sola.audio err worker_failed\n");
        }
        fflush(stdout);
        return true;
    }
#endif
    printf("@sola.audio usage: sola.audio.tone[=preset|notes] | sola.audio.file=VM_PATH | sola.audio.url=URL"
#if CONFIG_MUSE_BOARD_WAVESHARE_S3_185C
           " | sola.audio.sd=FILENAME"
#endif
           " | sola.audio.stop | sola.audio.vol=0..100 | sola.audio.status\n");
    fflush(stdout);
    return true;
}

#endif /* CONFIG_SOLA_BLE_PROBE && CONFIG_MUSE_ENABLED */
