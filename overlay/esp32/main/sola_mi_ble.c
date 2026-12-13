/*
 * Sola Wake Xiaomi BLE V2 (0xFE95 / 005E / 005F) private protocol PoC.
 *
 * Console commands (prefixed with '>' on USB serial):
 *   >sola.mi.selftest              Run crypto/framing/protobuf vectors on ESP32 PSA Crypto
 *   >sola.mi.key?                  Check whether local 16B auth key is stored in NVS (prints SHA-256 fp only)
 *   >sola.mi.setkey=<32hex>        Store local 16B auth key in NVS (never echoed or logged)
 *   >sola.mi.clearkey              Erase local auth key from NVS
 *   >sola.mi.probe=IDX|auto        Read-only 0xFE95 V2 session + 1/26 handshake probe (no key required)
 *   >sola.mi.sync=IDX|auto[,SECS]  Full authenticated read-only sync: 2/2, 2/1, 2/78, 8/45-47, 8/1-3 (NO 8/5 ACK)
 *   >sola.mi.hold=IDX|auto[,SECS]  Authenticated quiet hold session to capture unsolicited 2/79 pushes
 */

#include "sdkconfig.h"

#if CONFIG_SOLA_BLE_PROBE

#include "sola_mi_ble.h"
#include "sola_mi_proto.h"
#include "sola_ble_probe.h"
#include "sola_sd.h"
#include "sola_hr_log.h"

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

#include "cJSON.h"
#if CONFIG_CAPABILITIES_REGISTRY
#include "capabilities_registry.h"
#endif
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_pm.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "host/ble_hs.h"
#include "host/ble_hs_mbuf.h"
#include "host/ble_store.h"
#include "host/ble_uuid.h"
#include "nvs.h"
#include "psa/crypto.h"

static const char *TAG = "sola.mi";

#define NVS_NS_MI      "sola_mi"
#define NVS_KEY_AUTH   "auth_key"
#define NVS_KEY_PEER   "peer_v1"

#define UUID16_FE95    0xFE95
#define UUID16_V2_RX   0x005E
#define UUID16_V2_TX   0x005F

#define RX_RING_CAP    16384
#define FRAME_PAY_CAP  8192
#define FILE_BUF_CAP   65536
#define MAX_FILE_IDS   64
#define NOTIFY_Q_LEN   32
#define NOTIFY_MAX_LEN 260

// ---- PSA Crypto adapter for sola_mi_proto ----------------------------------

static bool psa_hmac_sha256(const uint8_t *key, size_t key_len,
                            const uint8_t *msg, size_t msg_len,
                            uint8_t out32[32]) {
    if (psa_crypto_init() != PSA_SUCCESS) return false;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_key_id_t kid = 0;
    if (psa_import_key(&attr, key, key_len, &kid) != PSA_SUCCESS) return false;
    size_t out_len = 0;
    psa_status_t st = psa_mac_compute(kid, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                                      msg, msg_len, out32, 32, &out_len);
    psa_destroy_key(kid);
    return st == PSA_SUCCESS && out_len == 32;
}

static bool psa_aes128_ecb(const uint8_t key16[16],
                           const uint8_t in16[16],
                           uint8_t out16[16]) {
    if (psa_crypto_init() != PSA_SUCCESS) return false;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 128);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);
    psa_key_id_t kid = 0;
    if (psa_import_key(&attr, key16, 16, &kid) != PSA_SUCCESS) return false;
    size_t out_len = 0;
    psa_status_t st = psa_cipher_encrypt(kid, PSA_ALG_ECB_NO_PADDING,
                                         in16, 16, out16, 16, &out_len);
    psa_destroy_key(kid);
    return st == PSA_SUCCESS && out_len == 16;
}

static const sola_mi_crypto_ops_t s_crypto = {
    .hmac_sha256 = psa_hmac_sha256,
    .aes128_ecb = psa_aes128_ecb,
};

// ---- Helpers ---------------------------------------------------------------

static uint32_t now_ms(void) {
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void to_hex_lower(const uint8_t *in, size_t n, char *out, size_t cap) {
    static const char hx[] = "0123456789abcdef";
    size_t pos = 0;
    for (size_t i = 0; i < n && pos + 2 < cap; i++) {
        out[pos++] = hx[in[i] >> 4];
        out[pos++] = hx[in[i] & 0x0F];
    }
    out[pos] = '\0';
}

static bool parse_hex_bytes(const char *s, uint8_t *out, size_t want_bytes) {
    if (!s) return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    size_t slen = strlen(s);
    if (slen != want_bytes * 2) return false;
    for (size_t i = 0; i < want_bytes; i++) {
        int hi = isdigit((unsigned char)s[i * 2]) ? s[i * 2] - '0' :
                 (isxdigit((unsigned char)s[i * 2]) ? tolower((unsigned char)s[i * 2]) - 'a' + 10 : -1);
        int lo = isdigit((unsigned char)s[i * 2 + 1]) ? s[i * 2 + 1] - '0' :
                 (isxdigit((unsigned char)s[i * 2 + 1]) ? tolower((unsigned char)s[i * 2 + 1]) - 'a' + 10 : -1);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void key_fp_hex(const uint8_t key16[16], char out[17]) {
    uint8_t digest[32] = {0};
    size_t dlen = 0;
    if (psa_crypto_init() == PSA_SUCCESS &&
        psa_hash_compute(PSA_ALG_SHA_256, key16, 16, digest, sizeof(digest), &dlen) == PSA_SUCCESS &&
        dlen >= 4) {
        to_hex_lower(digest, 4, out, 17);
    } else {
        snprintf(out, 17, "err");
    }
}

static void format_masked_addr(const uint8_t addr[6], char out[20]) {
    snprintf(out, 20, "%02X:%02X:**:**:%02X:%02X",
             addr[5], addr[4], addr[1], addr[0]);
}

// ---- Local NVS key storage (called ONLY from serial_task, never PSRAM task) -

static bool nvs_load_key(uint8_t out_key[16]) {
    nvs_handle_t h = 0;
    if (nvs_open(NVS_NS_MI, NVS_READONLY, &h) != ESP_OK) return false;
    size_t len = 16;
    esp_err_t err = nvs_get_blob(h, NVS_KEY_AUTH, out_key, &len);
    nvs_close(h);
    return err == ESP_OK && len == 16;
}

static bool nvs_save_key(const uint8_t key[16]) {
    nvs_handle_t h = 0;
    if (nvs_open(NVS_NS_MI, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_blob(h, NVS_KEY_AUTH, key, 16);
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}

static bool nvs_clear_key(void) {
    nvs_handle_t h = 0;
    if (nvs_open(NVS_NS_MI, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_erase_key(h, NVS_KEY_AUTH);
    if (err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND) {
        (void)nvs_commit(h);
        err = ESP_OK;
    }
    nvs_close(h);
    return err == ESP_OK;
}

typedef struct {
    uint8_t addr[6];
    uint8_t addr_type;
    uint8_t reserved;
} mi_saved_peer_t;

static bool nvs_load_peer(mi_saved_peer_t *out) {
    nvs_handle_t h = 0;
    if (nvs_open(NVS_NS_MI, NVS_READONLY, &h) != ESP_OK) return false;
    size_t len = sizeof(*out);
    esp_err_t err = nvs_get_blob(h, NVS_KEY_PEER, out, &len);
    nvs_close(h);
    return err == ESP_OK && len == sizeof(*out);
}

static bool nvs_save_peer(const uint8_t addr[6], uint8_t addr_type) {
    mi_saved_peer_t p = {0};
    memcpy(p.addr, addr, 6);
    p.addr_type = addr_type;
    nvs_handle_t h = 0;
    if (nvs_open(NVS_NS_MI, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_set_blob(h, NVS_KEY_PEER, &p, sizeof(p));
    if (err == ESP_OK) err = nvs_commit(h);
    nvs_close(h);
    return err == ESP_OK;
}

static bool nvs_clear_peer(void) {
    nvs_handle_t h = 0;
    if (nvs_open(NVS_NS_MI, NVS_READWRITE, &h) != ESP_OK) return false;
    esp_err_t err = nvs_erase_key(h, NVS_KEY_PEER);
    if (err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND) {
        (void)nvs_commit(h);
        err = ESP_OK;
    }
    nvs_close(h);
    return err == ESP_OK;
}

// ---- Self-test against cobanov/freeband check_vectors.py -------------------

static void run_selftest(void) {
    typedef struct {
        uint8_t key[16], phone[16], watch[16], ccm_nonce[12];
        sola_mi_session_keys_t sk, sk2;
        uint8_t okm[64], ccm_short[32], ccm_long[64], ccm_aad[64];
        uint8_t ctr_in[40], ctr_out[40], nonce_cmd[64];
        uint8_t wp[32], watch_hmac[32], confirm_cmd[192], bad_key[16];
        uint8_t sframe[40], act_today[24], act_past[16], act_fetch[32];
        char h_okm[130], h_ccms[32], h_ccml[128], h_ccma[128], h_ctr[84];
        char h_ncmd[130], h_cfcmd[390], h_sf[84], h_at[52], h_ap[36], h_af[68];
    } st_buf_t;

    st_buf_t *b = heap_caps_calloc(1, sizeof(*b), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!b) {
        printf("@sola.mi err selftest_oom\n");
        fflush(stdout);
        return;
    }

    for (int i = 0; i < 16; i++) {
        b->key[i] = (uint8_t)i;
        b->phone[i] = (uint8_t)(16 + i);
        b->watch[i] = (uint8_t)(32 + i);
    }
    for (int i = 0; i < 12; i++) b->ccm_nonce[i] = (uint8_t)(48 + i);

    uint16_t crc = sola_mi_crc16_arc((const uint8_t *)"123456789", 9);
    uint32_t crc32 = sola_mi_crc32_ieee((const uint8_t *)"123456789", 9);

    bool okm_ok = sola_mi_derive_session_keys(&s_crypto, b->key, b->phone, b->watch, &b->sk, b->okm);

    size_t ccm_short_len = sola_mi_ccm_encrypt(&s_crypto, b->key, b->ccm_nonce, NULL, 0,
                                               (const uint8_t *)"hello", 5,
                                               b->ccm_short, sizeof(b->ccm_short));

    const char *long_msg = "BandProbe companion device test vector!";
    size_t ccm_long_len = sola_mi_ccm_encrypt(&s_crypto, b->key, b->ccm_nonce, NULL, 0,
                                              (const uint8_t *)long_msg, strlen(long_msg),
                                              b->ccm_long, sizeof(b->ccm_long));

    size_t ccm_aad_len = sola_mi_ccm_encrypt(&s_crypto, b->key, b->ccm_nonce,
                                             (const uint8_t *)"bind-data", 9,
                                             (const uint8_t *)long_msg, strlen(long_msg),
                                             b->ccm_aad, sizeof(b->ccm_aad));

    for (int i = 0; i < 40; i++) b->ctr_in[i] = (uint8_t)((i * 7) & 0xFF);
    bool ctr_ok = sola_mi_ctr_crypt(&s_crypto, b->key, b->ctr_in, sizeof(b->ctr_in), b->ctr_out);

    size_t nonce_cmd_len = sola_mi_build_auth_nonce(b->phone, NULL, b->nonce_cmd, sizeof(b->nonce_cmd));

    // Compute valid watch_hmac = HMAC(dec_key, watch || phone)
    memcpy(b->wp, b->watch, 16);
    memcpy(b->wp + 16, b->phone, 16);
    (void)psa_hmac_sha256(b->sk.dec_key, 16, b->wp, 32, b->watch_hmac);

    size_t confirm_len = sola_mi_build_auth_confirm(&s_crypto, b->key, b->phone, b->watch, b->watch_hmac,
                                                    "BandProbe", &b->sk2, b->confirm_cmd, sizeof(b->confirm_cmd));

    memcpy(b->bad_key, b->key, 16);
    b->bad_key[0] ^= 0xFF;
    bool wrong_key_rej = sola_mi_build_auth_confirm(&s_crypto, b->bad_key, b->phone, b->watch, b->watch_hmac,
                                                    "BandProbe", &b->sk2, b->confirm_cmd, sizeof(b->confirm_cmd)) == 0;

    size_t sframe_len = sola_mi_frame_encode(SOLA_MI_KIND_SESSION_CONFIG, 0,
                                             SOLA_MI_START_SESSION_PAYLOAD,
                                             sizeof(SOLA_MI_START_SESSION_PAYLOAD),
                                             b->sframe, sizeof(b->sframe));

    size_t act_today_len = sola_mi_build_activity_today(b->act_today, sizeof(b->act_today));
    size_t act_past_len = sola_mi_build_activity_past(b->act_past, sizeof(b->act_past));
    static const uint8_t sample_fid[7] = {0x00, 0xF1, 0x53, 0x65, 0x04, 0x00, 0x01};
    size_t act_fetch_len = sola_mi_build_activity_fetch(sample_fid, b->act_fetch, sizeof(b->act_fetch));

    to_hex_lower(b->okm, okm_ok ? 64 : 0, b->h_okm, sizeof(b->h_okm));
    to_hex_lower(b->ccm_short, ccm_short_len, b->h_ccms, sizeof(b->h_ccms));
    to_hex_lower(b->ccm_long, ccm_long_len, b->h_ccml, sizeof(b->h_ccml));
    to_hex_lower(b->ccm_aad, ccm_aad_len, b->h_ccma, sizeof(b->h_ccma));
    to_hex_lower(b->ctr_out, ctr_ok ? 40 : 0, b->h_ctr, sizeof(b->h_ctr));
    to_hex_lower(b->nonce_cmd, nonce_cmd_len, b->h_ncmd, sizeof(b->h_ncmd));
    to_hex_lower(b->confirm_cmd, confirm_len, b->h_cfcmd, sizeof(b->h_cfcmd));
    to_hex_lower(b->sframe, sframe_len, b->h_sf, sizeof(b->h_sf));
    to_hex_lower(b->act_today, act_today_len, b->h_at, sizeof(b->h_at));
    to_hex_lower(b->act_past, act_past_len, b->h_ap, sizeof(b->h_ap));
    to_hex_lower(b->act_fetch, act_fetch_len, b->h_af, sizeof(b->h_af));

    printf("@sola.mi selftest {\"crc_123456789\":\"%04x\",\"crc32_123456789\":\"%08" PRIx32 "\","
           "\"okm\":\"%s\",\"ccm_short\":\"%s\",\"ccm_long\":\"%s\",\"ccm_aad\":\"%s\","
           "\"ctr\":\"%s\",\"nonce_cmd\":\"%s\",\"confirm_cmd\":\"%s\","
           "\"wrong_key_rejected\":%s,\"session_frame\":\"%s\","
           "\"activity_today\":\"%s\",\"activity_past\":\"%s\",\"activity_fetch\":\"%s\"}\n",
           crc, crc32, b->h_okm, b->h_ccms, b->h_ccml, b->h_ccma, b->h_ctr, b->h_ncmd, b->h_cfcmd,
           wrong_key_rej ? "true" : "false", b->h_sf, b->h_at, b->h_ap, b->h_af);
    fflush(stdout);
    heap_caps_free(b);
}

// ---- BLE V2 Worker & GATT State Machine ------------------------------------

typedef enum {
    MI_CMD_NONE = 0,
    MI_CMD_PROBE,
    MI_CMD_SYNC,
    MI_CMD_HOLD,
    MI_CMD_HR,
    MI_CMD_BINDPROBE,
    MI_CMD_NOTIFY,
    MI_CMD_VIBRATE,
    MI_CMD_SLEEP,
} mi_cmd_type_t;

typedef struct {
    bool valid;
    uint32_t bpm;
    int64_t received_unix_ms;
    uint32_t uptime_ms;
    uint32_t steps;
    uint32_t calories;
    bool has_battery;
    uint32_t battery_pct;
    bool charging;
    bool has_history;
    uint8_t history_bpm;
    uint8_t history_min_bpm;
    uint8_t history_max_bpm;
    uint32_t history_measured_s;
    uint32_t history_valid_count;
    uint8_t history_ver;
} mi_last_reading_t;

static portMUX_TYPE s_cache_mux = portMUX_INITIALIZER_UNLOCKED;
static bool s_cached_has_key;
static uint8_t s_cached_key[16];
static bool s_cached_has_peer;
static mi_saved_peer_t s_cached_peer;
static mi_last_reading_t s_last_reading;

// Must only be called on internal-RAM stack (app_main or serial_task).
static void cache_refresh_from_nvs(void) {
    uint8_t k[16] = {0};
    mi_saved_peer_t p = {0};
    bool hk = nvs_load_key(k);
    bool hp = nvs_load_peer(&p);
    portENTER_CRITICAL(&s_cache_mux);
    s_cached_has_key = hk;
    if (hk) memcpy(s_cached_key, k, 16);
    else memset(s_cached_key, 0, 16);
    s_cached_has_peer = hp;
    if (hp) s_cached_peer = p;
    else memset(&s_cached_peer, 0, sizeof(s_cached_peer));
    portEXIT_CRITICAL(&s_cache_mux);
    memset(k, 0, sizeof(k));
}

typedef struct {
    mi_cmd_type_t type;
    uint8_t addr[6];
    uint8_t addr_type;
    char name[32];
    int secs;
    bool has_key;
    uint8_t auth_key[16];
    bool include_history;
    uint16_t test_abort_after_chunks;
    char notify_app[32];
    char notify_title[64];
    char notify_body[160];
    bool ws_reply;
    bool ws_print_only;
    noise_ctrl_session_generation_t ws_gen;
    char ws_req_id[64];
} mi_job_t;

typedef struct {
    uint16_t len;
    uint8_t data[NOTIFY_MAX_LEN];
} mi_notify_t;

static SemaphoreHandle_t s_op_mutex;
static SemaphoreHandle_t s_done;
static QueueHandle_t s_job_q;
static SemaphoreHandle_t s_rx_mutex;
static SemaphoreHandle_t s_rx_sem;
static mi_notify_t *s_rx_slots;
static uint16_t s_rx_head;
static uint16_t s_rx_tail;
static uint16_t s_rx_count;
static TaskHandle_t s_worker;
static uint32_t s_gen;
static volatile bool s_busy;

static void rxq_reset(void) {
    if (!s_rx_mutex) return;
    xSemaphoreTake(s_rx_mutex, portMAX_DELAY);
    s_rx_head = s_rx_tail = s_rx_count = 0;
    xSemaphoreGive(s_rx_mutex);
    if (s_rx_sem) xSemaphoreTake(s_rx_sem, 0);
}

static bool rxq_push(const uint8_t *data, uint16_t len) {
    if (!s_rx_mutex || !s_rx_slots || !s_rx_sem) return false;
    bool ok = false;
    xSemaphoreTake(s_rx_mutex, portMAX_DELAY);
    if (s_rx_count < NOTIFY_Q_LEN) {
        mi_notify_t *slot = &s_rx_slots[s_rx_tail];
        slot->len = len < NOTIFY_MAX_LEN ? len : NOTIFY_MAX_LEN;
        memcpy(slot->data, data, slot->len);
        s_rx_tail = (uint16_t)((s_rx_tail + 1U) % NOTIFY_Q_LEN);
        s_rx_count++;
        ok = true;
    }
    xSemaphoreGive(s_rx_mutex);
    if (ok) xSemaphoreGive(s_rx_sem);
    return ok;
}

static bool rxq_pop(mi_notify_t *out, uint32_t wait_ms) {
    if (!s_rx_mutex || !s_rx_slots || !s_rx_sem) return false;
    for (;;) {
        xSemaphoreTake(s_rx_mutex, portMAX_DELAY);
        if (s_rx_count > 0) {
            *out = s_rx_slots[s_rx_head];
            s_rx_head = (uint16_t)((s_rx_head + 1U) % NOTIFY_Q_LEN);
            s_rx_count--;
            xSemaphoreGive(s_rx_mutex);
            return true;
        }
        xSemaphoreGive(s_rx_mutex);
        if (wait_ms == 0) return false;
        if (xSemaphoreTake(s_rx_sem, pdMS_TO_TICKS(wait_ms)) != pdTRUE) return false;
        wait_ms = 0; // re-check once after wakeup
    }
}

static struct {
    int status;
    uint16_t conn;
    uint16_t mtu;
    bool connected;
    bool encrypted;
    bool wait_enc;
    uint16_t wait_disconnect;
    int disconnect_reason;
    // 0xFE95 discovery
    uint16_t fe95_start, fe95_end;
    uint16_t rx_val, rx_cccd;
    uint16_t tx_val;
    uint16_t watch_conn;
    uint16_t watch_handle;
} s_link;

static void *gen_arg(uint32_t g) { return (void *)(uintptr_t)g; }

static uint32_t op_begin(void) {
    xSemaphoreTake(s_op_mutex, portMAX_DELAY);
    if (++s_gen == 0) s_gen = 1;
    uint32_t g = s_gen;
    s_link.status = 0;
    s_link.wait_disconnect = BLE_HS_CONN_HANDLE_NONE;
    xSemaphoreTake(s_done, 0);
    xSemaphoreGive(s_op_mutex);
    return g;
}

static bool op_enter(void *arg) {
    xSemaphoreTake(s_op_mutex, portMAX_DELAY);
    if ((uint32_t)(uintptr_t)arg == s_gen) return true;
    xSemaphoreGive(s_op_mutex);
    return false;
}

static void op_complete_locked(int st) {
    s_link.status = st;
    xSemaphoreGive(s_done);
}

static void op_leave(void) { xSemaphoreGive(s_op_mutex); }

static int op_wait(int rc, uint32_t timeout_ms) {
    if (rc != 0) {
        xSemaphoreTake(s_op_mutex, portMAX_DELAY);
        if (++s_gen == 0) s_gen = 1;
        s_link.wait_disconnect = BLE_HS_CONN_HANDLE_NONE;
        xSemaphoreGive(s_op_mutex);
        return rc;
    }
    bool ok = xSemaphoreTake(s_done, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
    xSemaphoreTake(s_op_mutex, portMAX_DELAY);
    if (++s_gen == 0) s_gen = 1;
    s_link.wait_disconnect = BLE_HS_CONN_HANDLE_NONE;
    int st = s_link.status;
    xSemaphoreGive(s_op_mutex);
    return ok ? st : BLE_HS_ETIMEOUT;
}

static int mi_gap_cb(struct ble_gap_event *event, void *arg) {
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (op_enter(arg)) {
            if (event->connect.status == 0) {
                s_link.conn = event->connect.conn_handle;
                s_link.connected = true;
                s_link.mtu = 23;
            } else {
                s_link.conn = BLE_HS_CONN_HANDLE_NONE;
                s_link.connected = false;
            }
            op_complete_locked(event->connect.status);
            op_leave();
        } else if (event->connect.status == 0) {
            ble_gap_terminate(event->connect.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
        }
        return 0;

    case BLE_GAP_EVENT_DISCONNECT: {
        uint16_t ch = event->disconnect.conn.conn_handle;
        int reason = event->disconnect.reason;
        ESP_LOGI(TAG, "disconnected conn=%u reason=0x%x(%d)", ch, reason, reason);
        xSemaphoreTake(s_op_mutex, portMAX_DELAY);
        if (s_link.conn == ch) {
            s_link.connected = false;
            s_link.conn = BLE_HS_CONN_HANDLE_NONE;
            s_link.disconnect_reason = reason;
            s_link.watch_conn = BLE_HS_CONN_HANDLE_NONE;
        }
        if (s_link.wait_disconnect == ch) {
            op_complete_locked(0);
        } else {
            op_complete_locked(reason ? reason : BLE_HS_ENOTCONN);
        }
        xSemaphoreGive(s_op_mutex);
        return 0;
    }

    case BLE_GAP_EVENT_MTU:
        if (event->mtu.conn_handle == s_link.conn) s_link.mtu = event->mtu.value;
        return 0;

    case BLE_GAP_EVENT_NOTIFY_RX:
        if (event->notify_rx.conn_handle == s_link.watch_conn &&
            event->notify_rx.attr_handle == s_link.watch_handle &&
            s_rx_slots && event->notify_rx.om) {
            uint8_t flat[NOTIFY_MAX_LEN];
            uint16_t plen = OS_MBUF_PKTLEN(event->notify_rx.om);
            uint16_t clen = plen < NOTIFY_MAX_LEN ? plen : NOTIFY_MAX_LEN;
            ble_hs_mbuf_to_flat(event->notify_rx.om, flat, clen, NULL);
            (void)rxq_push(flat, clen);
        }
        return 0;

    case BLE_GAP_EVENT_ENC_CHANGE: {
        struct ble_gap_conn_desc d;
        int enc = -1, auth = -1, bond = -1;
        if (ble_gap_conn_find(event->enc_change.conn_handle, &d) == 0) {
            enc = d.sec_state.encrypted ? 1 : 0;
            auth = d.sec_state.authenticated ? 1 : 0;
            bond = d.sec_state.bonded ? 1 : 0;
        }
        xSemaphoreTake(s_op_mutex, portMAX_DELAY);
        if (event->enc_change.conn_handle == s_link.conn) {
            s_link.encrypted = (event->enc_change.status == 0 && enc == 1);
            if (s_link.wait_enc) {
                s_link.wait_enc = false;
                op_complete_locked(event->enc_change.status);
            }
        }
        xSemaphoreGive(s_op_mutex);
        printf("@sola.mi gap enc_change status=%d enc=%d auth=%d bond=%d\n",
               event->enc_change.status, enc, auth, bond);
        fflush(stdout);
        return 0;
    }

    case BLE_GAP_EVENT_PASSKEY_ACTION:
        printf("@sola.mi gap passkey_action action=%u numcmp=%" PRIu32 "\n",
               event->passkey.params.action, event->passkey.params.numcmp);
        fflush(stdout);
        return 0;

    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        struct ble_gap_conn_desc d;
        if (ble_gap_conn_find(event->repeat_pairing.conn_handle, &d) == 0) {
            ble_store_util_delete_peer(&d.peer_id_addr);
        }
        printf("@sola.mi gap repeat_pairing deleted_old_bond=1\n");
        fflush(stdout);
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }

    case BLE_GAP_EVENT_CONN_UPDATE:
        return 0;

    default:
        return 0;
    }
}

static int mi_mtu_cb(uint16_t conn, const struct ble_gatt_error *err, uint16_t mtu, void *arg) {
    (void)conn;
    if (!op_enter(arg)) return 0;
    if (err->status == 0) s_link.mtu = mtu;
    op_complete_locked(err->status);
    op_leave();
    return 0;
}

static int mi_svc_cb(uint16_t conn, const struct ble_gatt_error *err,
                     const struct ble_gatt_svc *svc, void *arg) {
    (void)conn;
    if (!op_enter(arg)) return 1;
    if (err->status == 0 && svc) {
        if (svc->uuid.u.type == BLE_UUID_TYPE_16 && svc->uuid.u16.value == UUID16_FE95) {
            s_link.fe95_start = svc->start_handle;
            s_link.fe95_end = svc->end_handle;
        }
    } else {
        op_complete_locked(err->status == BLE_HS_EDONE ? 0 : err->status);
    }
    op_leave();
    return 0;
}

static int mi_chr_cb(uint16_t conn, const struct ble_gatt_error *err,
                     const struct ble_gatt_chr *chr, void *arg) {
    (void)conn;
    if (!op_enter(arg)) return 1;
    if (err->status == 0 && chr) {
        if (chr->uuid.u.type == BLE_UUID_TYPE_16) {
            if (chr->uuid.u16.value == UUID16_V2_RX) s_link.rx_val = chr->val_handle;
            else if (chr->uuid.u16.value == UUID16_V2_TX) s_link.tx_val = chr->val_handle;
        }
    } else {
        op_complete_locked(err->status == BLE_HS_EDONE ? 0 : err->status);
    }
    op_leave();
    return 0;
}

static int mi_dsc_cb(uint16_t conn, const struct ble_gatt_error *err, uint16_t val_h,
                     const struct ble_gatt_dsc *dsc, void *arg) {
    (void)conn; (void)val_h;
    if (!op_enter(arg)) return 1;
    if (err->status == 0 && dsc) {
        if (dsc->uuid.u.type == BLE_UUID_TYPE_16 &&
            dsc->uuid.u16.value == BLE_GATT_DSC_CLT_CFG_UUID16) {
            s_link.rx_cccd = dsc->handle;
        }
    } else {
        op_complete_locked(err->status == BLE_HS_EDONE ? 0 : err->status);
    }
    op_leave();
    return 0;
}

static int mi_write_cb(uint16_t conn, const struct ble_gatt_error *err,
                       struct ble_gatt_attr *attr, void *arg) {
    (void)conn; (void)attr;
    if (!op_enter(arg)) return 0;
    op_complete_locked(err->status);
    op_leave();
    return 0;
}

static int mi_connect_and_discover(const uint8_t addr[6], uint8_t addr_type) {
    uint8_t own = 0;
    int rc = ble_hs_id_infer_auto(0, &own);
    if (rc != 0) return rc;

    memset(&s_link, 0, sizeof(s_link));
    s_link.conn = BLE_HS_CONN_HANDLE_NONE;
    s_link.watch_conn = BLE_HS_CONN_HANDLE_NONE;
    s_link.wait_disconnect = BLE_HS_CONN_HANDLE_NONE;

    ble_addr_t peer = {.type = addr_type};
    memcpy(peer.val, addr, 6);

    struct ble_gap_conn_params cp = {
        .scan_itvl = BLE_GAP_SCAN_ITVL_MS(60),
        .scan_window = BLE_GAP_SCAN_WIN_MS(30),
        .itvl_min = BLE_GAP_CONN_ITVL_MS(20),
        .itvl_max = BLE_GAP_CONN_ITVL_MS(45),
        .latency = 0,
        .supervision_timeout = 400,
        .min_ce_len = 0,
        .max_ce_len = 0,
    };

    uint32_t g = op_begin();
    rc = op_wait(ble_gap_connect(own, &peer, 10000, &cp, mi_gap_cb, gen_arg(g)), 12000);
    if (rc == BLE_HS_ETIMEOUT) {
        ble_gap_conn_cancel();
        if (s_link.connected && s_link.conn != BLE_HS_CONN_HANDLE_NONE) {
            ble_gap_terminate(s_link.conn, BLE_ERR_REM_USER_CONN_TERM);
        }
        return rc;
    }
    if (rc != 0) return rc;

    // If NimBLE already holds a persisted bond LTK for this peer, immediately
    // start Link Layer encryption (LL_ENC_REQ) just like iOS CoreBluetooth does
    // on reconnect, before touching 0xFE95 / 1/26.
    struct ble_store_key_sec sk = {0};
    struct ble_store_value_sec sv = {0};
    sk.peer_addr = peer;
    int sec_rc = ble_store_read_peer_sec(&sk, &sv);
    if (sec_rc == 0 && sv.ltk_present) {
        printf("@sola.mi link_sec_restore ltk=1 sc=%d auth=%d\n", sv.sc ? 1 : 0, sv.authenticated ? 1 : 0);
        fflush(stdout);
        (void)op_begin();
        xSemaphoreTake(s_op_mutex, portMAX_DELAY);
        s_link.wait_enc = true;
        xSemaphoreGive(s_op_mutex);
        int irc = ble_gap_security_initiate(s_link.conn);
        int erc = op_wait(irc, 5000);
        xSemaphoreTake(s_op_mutex, portMAX_DELAY);
        s_link.wait_enc = false;
        xSemaphoreGive(s_op_mutex);
        printf("@sola.mi link_sec_restore_done rc=%d enc=%d\n", erc, s_link.encrypted ? 1 : 0);
        fflush(stdout);
        if (!s_link.connected) return erc ? erc : BLE_HS_ENOTCONN;
    } else {
        printf("@sola.mi link_sec_restore ltk=0 rc=%d\n", sec_rc);
        fflush(stdout);
    }

    g = op_begin();
    (void)op_wait(ble_gattc_exchange_mtu(s_link.conn, mi_mtu_cb, gen_arg(g)), 4000);

    // Discover 0xFE95 service directly
    g = op_begin();
    rc = op_wait(ble_gattc_disc_svc_by_uuid(s_link.conn, BLE_UUID16_DECLARE(UUID16_FE95),
                                            mi_svc_cb, gen_arg(g)), 8000);
    if (rc != 0 || s_link.fe95_start == 0) return rc ? rc : BLE_HS_ENOENT;

    // Discover characteristics in 0xFE95
    g = op_begin();
    rc = op_wait(ble_gattc_disc_all_chrs(s_link.conn, s_link.fe95_start, s_link.fe95_end,
                                         mi_chr_cb, gen_arg(g)), 8000);
    if (rc != 0 || s_link.rx_val == 0 || s_link.tx_val == 0) return rc ? rc : BLE_HS_ENOENT;

    // Discover CCCD of 0x005E
    uint16_t dsc_end = (s_link.tx_val > s_link.rx_val + 1) ? (uint16_t)(s_link.tx_val - 2) : s_link.fe95_end;
    if (dsc_end > s_link.rx_val) {
        g = op_begin();
        (void)op_wait(ble_gattc_disc_all_dscs(s_link.conn, s_link.rx_val, dsc_end,
                                              mi_dsc_cb, gen_arg(g)), 5000);
    }
    if (s_link.rx_cccd == 0) s_link.rx_cccd = (uint16_t)(s_link.rx_val + 1);
    return 0;
}

static void mi_disconnect(bool unsub) {
    if (!s_link.connected || s_link.conn == BLE_HS_CONN_HANDLE_NONE) return;
    if (unsub && s_link.rx_cccd) {
        static const uint8_t off[2] = {0, 0};
        uint32_t g = op_begin();
        (void)op_wait(ble_gattc_write_flat(s_link.conn, s_link.rx_cccd, off, 2,
                                           mi_write_cb, gen_arg(g)), 2000);
    }
    uint16_t ch = s_link.conn;
    (void)op_begin();
    xSemaphoreTake(s_op_mutex, portMAX_DELAY);
    s_link.wait_disconnect = ch;
    xSemaphoreGive(s_op_mutex);
    int rc = ble_gap_terminate(ch, BLE_ERR_REM_USER_CONN_TERM);
    (void)op_wait(rc, 3000);
    s_link.connected = false;
    s_link.conn = BLE_HS_CONN_HANDLE_NONE;
    s_link.watch_conn = BLE_HS_CONN_HANDLE_NONE;
}

static int mi_write_v2_frame(const uint8_t *frame, size_t len) {
    if (!s_link.connected || s_link.conn == BLE_HS_CONN_HANDLE_NONE) return BLE_HS_ENOTCONN;
    size_t chunk = (s_link.mtu > 3) ? (size_t)(s_link.mtu - 3) : 20;
    if (chunk > 244) chunk = 244;
    for (size_t off = 0; off < len; off += chunk) {
        size_t n = (len - off) < chunk ? (len - off) : chunk;
        int rc = ble_gattc_write_no_rsp_flat(s_link.conn, s_link.tx_val, frame + off, (uint16_t)n);
        if (rc != 0) return rc;
        if (off + n < len) vTaskDelay(pdMS_TO_TICKS(15));
    }
    return 0;
}

// ---- V2 Session Context ----------------------------------------------------

typedef struct {
    uint8_t *rx_ring;
    size_t rx_len;
    uint8_t *frame_pay;
    uint8_t *dec_buf;
    uint8_t *tx_buf;
    uint8_t *file_buf;
    bool file_buf_allocated;
    size_t file_len;
    uint16_t file_total_chunks;
    uint16_t file_next_chunk;
    uint16_t file_chunks_written;
    bool file_complete;
    bool file_corrupt;
    bool file_io_err;
    bool file_aborted_for_test;

    // Streaming microSD sink (used by MI_CMD_SLEEP so 64 KiB file_buf is skipped)
    bool sd_stream_active;
    FILE *sd_fp;
    char sd_tmp_path[96];
    char sd_final_path[96];
    uint16_t test_abort_after_chunks;

    // Sleep result & memory watermarks during sleep download
    bool has_sleep_archive;
    bool sleep_dedup;
    sola_mi_sleep_summary_t sleep_sum;
    char sleep_err_code[32];
    char sleep_err_msg[128];
    size_t min_int_free;
    size_t min_int_largest;
    size_t min_psram_free;

    uint8_t tx_seq;
    bool session_open;
    bool has_keys;
    bool authed;
    bool auth_rejected;
    bool got_verify;
    bool got_bind_reply;
    bool suppress_raw_rx;
    sola_mi_bind_info_t bind_info;
    uint8_t phone_nonce[16];
    uint8_t watch_nonce[16];
    uint8_t watch_hmac[32];
    sola_mi_session_keys_t keys;

    bool got_device_info;
    bool got_battery;
    uint32_t battery_level;
    bool battery_charging;
    bool got_state_78;
    bool got_today_list;
    bool got_past_list;
    uint8_t file_ids[MAX_FILE_IDS][7];
    size_t num_file_ids;
    uint32_t live_hr_count;
    bool has_live_hr;
    uint32_t last_bpm;
    uint32_t last_steps;
    uint32_t last_cal;
    int64_t last_hr_unix_ms;
    uint32_t last_hr_uptime_ms;
    bool has_daily_summary;
    sola_mi_daily_summary_t daily;
    uint32_t push_79_count;
} mi_sess_t;

static void mem_watermark_init(mi_sess_t *s) {
    s->min_int_free = SIZE_MAX;
    s->min_int_largest = SIZE_MAX;
    s->min_psram_free = SIZE_MAX;
}

static void mem_watermark_sample(mi_sess_t *s) {
    if (!s) return;
    size_t inf = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    size_t inl = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    size_t psf = heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (inf < s->min_int_free) s->min_int_free = inf;
    if (inl < s->min_int_largest) s->min_int_largest = inl;
    if (psf < s->min_psram_free) s->min_psram_free = psf;
}

static bool sess_alloc(mi_sess_t *s, bool alloc_file_buf) {
    memset(s, 0, sizeof(*s));
    mem_watermark_init(s);
    s->rx_ring = heap_caps_malloc(RX_RING_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s->frame_pay = heap_caps_malloc(FRAME_PAY_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s->dec_buf = heap_caps_malloc(FRAME_PAY_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s->tx_buf = heap_caps_malloc(512, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (alloc_file_buf) {
        s->file_buf = heap_caps_malloc(FILE_BUF_CAP, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        s->file_buf_allocated = (s->file_buf != NULL);
    }
    mem_watermark_sample(s);
    return s->rx_ring && s->frame_pay && s->dec_buf && s->tx_buf &&
           (!alloc_file_buf || s->file_buf);
}

static void sess_free(mi_sess_t *s) {
    if (s->sd_fp) {
        fclose(s->sd_fp);
        s->sd_fp = NULL;
    }
    heap_caps_free(s->rx_ring);
    heap_caps_free(s->frame_pay);
    heap_caps_free(s->dec_buf);
    heap_caps_free(s->tx_buf);
    heap_caps_free(s->file_buf);
    memset(s, 0, sizeof(*s));
}

static int sess_send_cmd(mi_sess_t *s, const uint8_t *pb, size_t pb_len, bool encrypted) {
    if (pb_len + 16 > 512) return BLE_HS_ENOMEM;
    uint8_t payload[500];
    payload[0] = SOLA_MI_CH_PROTOBUF;
    payload[1] = encrypted ? SOLA_MI_OP_ENCRYPTED : SOLA_MI_OP_PLAIN;
    if (encrypted) {
        if (!sola_mi_ctr_crypt(&s_crypto, s->keys.enc_key, pb, pb_len, payload + 2)) {
            return BLE_HS_EUNKNOWN;
        }
    } else {
        memcpy(payload + 2, pb, pb_len);
    }
    size_t flen = sola_mi_frame_encode(SOLA_MI_KIND_DATA, s->tx_seq++,
                                       payload, (uint16_t)(pb_len + 2),
                                       s->tx_buf, 512);
    if (flen == 0) return BLE_HS_ENOMEM;
    return mi_write_v2_frame(s->tx_buf, flen);
}

static void sess_send_ack(mi_sess_t *s, uint8_t rx_seq) {
    uint8_t ack[16];
    size_t flen = sola_mi_frame_encode(SOLA_MI_KIND_ACK, rx_seq, NULL, 0, ack, sizeof(ack));
    if (flen > 0) (void)mi_write_v2_frame(ack, flen);
}

static void handle_activity_chunk(mi_sess_t *s, const uint8_t *chunk, size_t len) {
    if (len < 4) return;
    uint16_t total = (uint16_t)chunk[0] | ((uint16_t)chunk[1] << 8);
    uint16_t num = (uint16_t)chunk[2] | ((uint16_t)chunk[3] << 8);
    const uint8_t *data = chunk + 4;
    size_t dlen = len - 4;
    if (num == 1) {
        s->file_len = 0;
        s->file_total_chunks = total;
        s->file_next_chunk = 1;
        s->file_chunks_written = 0;
        s->file_complete = false;
        s->file_corrupt = false;
        s->file_io_err = false;
        if (s->sd_stream_active) {
            if (s->sd_fp) {
                fclose(s->sd_fp);
                s->sd_fp = NULL;
            }
            s->sd_fp = fopen(s->sd_tmp_path, "wb");
            if (!s->sd_fp) {
                s->file_io_err = true;
                s->file_corrupt = true;
                ESP_LOGW(TAG, "sleep sd open failed: %s errno=%d", s->sd_tmp_path, errno);
                return;
            }
        }
    }
    if (s->file_corrupt || num != s->file_next_chunk || total != s->file_total_chunks) {
        s->file_corrupt = true;
        return;
    }

    if (s->sd_stream_active) {
        if (!s->sd_fp) {
            s->file_io_err = true;
            s->file_corrupt = true;
            return;
        }
        if (dlen > 0 && fwrite(data, 1, dlen, s->sd_fp) != dlen) {
            ESP_LOGW(TAG, "sleep sd write failed at chunk %u/%u errno=%d", num, total, errno);
            fclose(s->sd_fp);
            s->sd_fp = NULL;
            (void)unlink(s->sd_tmp_path);
            s->file_io_err = true;
            s->file_corrupt = true;
            return;
        }
        s->file_len += dlen;
        s->file_next_chunk++;
        s->file_chunks_written++;
        mem_watermark_sample(s);
        if (s->test_abort_after_chunks > 0 && s->file_chunks_written >= s->test_abort_after_chunks &&
            num < total) {
            printf("@sola.mi sleep_test_abort chunks=%u/%u bytes=%u\n",
                   (unsigned)s->file_chunks_written, (unsigned)total, (unsigned)s->file_len);
            fflush(stdout);
            s->file_aborted_for_test = true;
            mi_disconnect(false);
            return;
        }
        if (num == total) {
            if (fflush(s->sd_fp) != 0) {
                s->file_io_err = true;
                s->file_corrupt = true;
            }
            if (fclose(s->sd_fp) != 0) {
                s->file_io_err = true;
                s->file_corrupt = true;
            }
            s->sd_fp = NULL;
            if (!s->file_corrupt) s->file_complete = true;
        }
        return;
    }

    if (!s->file_buf || s->file_len + dlen > FILE_BUF_CAP) {
        s->file_corrupt = true;
        return;
    }
    memcpy(s->file_buf + s->file_len, data, dlen);
    s->file_len += dlen;
    s->file_next_chunk++;
    s->file_chunks_written++;
    if (num == total) {
        s->file_complete = true;
    }
}

static void handle_pb_cmd(mi_sess_t *s, const uint8_t *pb, size_t pb_len) {
    sola_mi_cmd_hdr_t hdr;
    if (!sola_mi_parse_cmd_hdr(pb, pb_len, &hdr)) return;

    char hex[128];
    to_hex_lower(pb, pb_len < 48 ? pb_len : 48, hex, sizeof(hex));

    if (hdr.type == 1 && hdr.subtype == 17) {
        if (sola_mi_parse_bind_reply(pb, pb_len, &s->bind_info)) {
            s->got_bind_reply = true;
            printf("@sola.mi rx 1/17 bind_reply has_err=%d err=%" PRIu32
                   " has_info=%d verify_mode=%" PRIu32 " oob_mode=%" PRIu32 " model=\"%s\"\n",
                   s->bind_info.has_error ? 1 : 0, s->bind_info.error_code,
                   s->bind_info.has_info ? 1 : 0, s->bind_info.verify_mode,
                   s->bind_info.oob_mode, s->bind_info.model);
        } else {
            printf("@sola.mi rx 1/17 unparsed len=%u\n", (unsigned)pb_len);
        }
        fflush(stdout);
        return;
    }
    if (hdr.type == 1 && hdr.subtype == 26) {
        if (sola_mi_parse_device_verify(pb, pb_len, s->watch_nonce, s->watch_hmac)) {
            s->got_verify = true;
            printf("@sola.mi rx 1/26 device_verify nonce=16 hmac=32\n");
        } else {
            printf("@sola.mi rx 1/26 invalid_or_held hex=%s\n", hex);
        }
        fflush(stdout);
        return;
    }
    if (hdr.type == 1 && hdr.subtype == 27) {
        if (hdr.has_status && hdr.status != 0) {
            s->auth_rejected = true;
            printf("@sola.mi err auth_rejected status=%" PRIu32 " hex=%s\n", hdr.status, hex);
        } else {
            s->authed = true;
            printf("@sola.mi rx 1/27 auth_confirmed status=%" PRIu32 "\n",
                   hdr.has_status ? hdr.status : 0);
        }
        fflush(stdout);
        return;
    }
    if (hdr.type == 2 && hdr.subtype == 2) {
        sola_mi_device_info_t info;
        if (sola_mi_parse_device_info(pb, pb_len, &info)) {
            s->got_device_info = true;
            printf("@sola.mi device_info model=\"%s\" firmware=\"%s\" serial=\"%s\"\n",
                   info.model, info.firmware, info.serial_masked);
            fflush(stdout);
        }
        return;
    }
    if (hdr.type == 2 && hdr.subtype == 1) {
        sola_mi_battery_t bat;
        if (sola_mi_parse_battery(pb, pb_len, &bat)) {
            s->got_battery = true;
            s->battery_level = bat.level;
            s->battery_charging = (bat.has_state && bat.state == 1);
            printf("@sola.mi battery level=%" PRIu32 " state=%" PRIu32 " charging=%d\n",
                   bat.level, bat.state, s->battery_charging ? 1 : 0);
            fflush(stdout);
        }
        return;
    }
    if (hdr.type == 2 && hdr.subtype == 78) {
        sola_mi_state_msg_t st;
        sola_mi_parse_basic_state_78(pb, pb_len, &st);
        s->got_state_78 = true;
        printf("@sola.mi state_2_78 present=%d f1=%d:%" PRIu32 " f2=%d:%" PRIu32
               " f3=%d:%" PRIu32 " f4=%d:%" PRIu32 " f5=%d:%" PRIu32 "/%" PRIu32 " raw=%s\n",
               st.present ? 1 : 0,
               st.has_f1 ? 1 : 0, st.f1,
               st.has_f2 ? 1 : 0, st.f2,
               st.has_f3 ? 1 : 0, st.f3,
               st.has_f4 ? 1 : 0, st.f4,
               st.has_f5 ? 1 : 0, st.f5_type, st.f5_state, hex);
        fflush(stdout);
        return;
    }
    if (hdr.type == 2 && hdr.subtype == 79) {
        sola_mi_state_msg_t st;
        sola_mi_parse_pushed_state_79(pb, pb_len, &st);
        s->push_79_count++;
        char iso[40];
        sola_ble_probe_format_iso8601(sola_ble_probe_wall_unix_ms(), iso, sizeof(iso));
        printf("@sola.mi push_2_79 received_at=\"%s\" present=%d f1_chg=%d:%" PRIu32
               " f2_worn=%d:%" PRIu32 " f3_sleep=%d:%" PRIu32 " f4_warn=%d:%" PRIu32
               " raw=%s\n",
               iso, st.present ? 1 : 0,
               st.has_f1 ? 1 : 0, st.f1,
               st.has_f2 ? 1 : 0, st.f2,
               st.has_f3 ? 1 : 0, st.f3,
               st.has_f4 ? 1 : 0, st.f4, hex);
        fflush(stdout);
        return;
    }
    if (hdr.type == 8 && hdr.subtype == 47) {
        sola_mi_live_stats_t ls;
        if (sola_mi_parse_live_stats(pb, pb_len, &ls)) {
            int64_t ums = sola_ble_probe_wall_unix_ms();
            char iso[40], ubuf[24];
            sola_ble_probe_format_iso8601(ums, iso, sizeof(iso));
            if (ums != INT64_MIN) snprintf(ubuf, sizeof(ubuf), "%" PRId64, ums);
            else snprintf(ubuf, sizeof(ubuf), "null");

            if (ls.heart_rate > 10 && ls.heart_rate <= 250) {
                uint32_t up = now_ms();
                s->live_hr_count++;
                s->has_live_hr = true;
                s->last_bpm = ls.heart_rate;
                s->last_steps = ls.steps;
                s->last_cal = ls.calories;
                s->last_hr_unix_ms = ums;
                s->last_hr_uptime_ms = up;
                (void)sola_hr_log_enqueue("mi_live", (uint16_t)ls.heart_rate, up, ums);
                printf("@sola.hr {\"source\":\"ble_miwear_v2_8_47_notify\",\"kind\":\"realtime_notification\","
                       "\"seq\":%" PRIu32 ",\"bpm\":%" PRIu32 ",\"received_at\":\"%s\","
                       "\"received_at_unix_ms\":%s,\"uptime_ms\":%" PRIu32 ","
                       "\"measured_at_provided\":false,\"steps\":%" PRIu32 ","
                       "\"calories\":%" PRIu32 ",\"sleep_stage\":\"unknown\"}\n",
                       s->live_hr_count, ls.heart_rate, iso, ubuf, up,
                       ls.steps, ls.calories);
            } else {
                printf("@sola.mi live_stats_warmup hr=%" PRIu32 " steps=%" PRIu32 " cal=%" PRIu32 "\n",
                       ls.heart_rate, ls.steps, ls.calories);
            }
            fflush(stdout);
        }
        return;
    }
    if (hdr.type == 8 && (hdr.subtype == 1 || hdr.subtype == 2)) {
        uint8_t ids[MAX_FILE_IDS][7];
        size_t got = sola_mi_parse_file_ids(pb, pb_len, ids, MAX_FILE_IDS);
        for (size_t i = 0; i < got && s->num_file_ids < MAX_FILE_IDS; i++) {
            // Deduplicate
            bool dup = false;
            for (size_t k = 0; k < s->num_file_ids; k++) {
                if (memcmp(s->file_ids[k], ids[i], 7) == 0) { dup = true; break; }
            }
            if (!dup) memcpy(s->file_ids[s->num_file_ids++], ids[i], 7);
        }
        if (hdr.subtype == 1) s->got_today_list = true;
        else s->got_past_list = true;
        printf("@sola.mi file_list subtype=%" PRIu32 " added=%u total=%u\n",
               hdr.subtype, (unsigned)got, (unsigned)s->num_file_ids);
        fflush(stdout);
        return;
    }

    printf("@sola.mi rx_other type=%" PRIu32 " sub=%" PRIu32 " len=%u\n",
           hdr.type, hdr.subtype, (unsigned)pb_len);
    fflush(stdout);
}

static void pump_rx(mi_sess_t *s, uint32_t wait_ms) {
    mi_notify_t n;
    if (!rxq_pop(&n, wait_ms)) return;
    do {
        if (s->rx_len + n.len > RX_RING_CAP) {
            s->rx_len = 0; // overflow recovery
        }
        memcpy(s->rx_ring + s->rx_len, n.data, n.len);
        s->rx_len += n.len;

        uint8_t kind = 0, seq = 0;
        uint16_t plen = 0;
        while (sola_mi_frame_pop(s->rx_ring, &s->rx_len, &kind, &seq,
                                 s->frame_pay, FRAME_PAY_CAP, &plen)) {
            if (kind == SOLA_MI_KIND_SESSION_CONFIG) {
                s->session_open = true;
                printf("@sola.mi rx session_config seq=%u len=%u\n", seq, plen);
                fflush(stdout);
            } else if (kind == SOLA_MI_KIND_NACK) {
                printf("@sola.mi rx nack seq=%u\n", seq);
                fflush(stdout);
            } else if (kind == SOLA_MI_KIND_DATA) {
                sess_send_ack(s, seq);
                if (plen < 2) continue;
                if (plen > FRAME_PAY_CAP) {
                    printf("@sola.mi err frame_too_large plen=%u\n", plen);
                    fflush(stdout);
                    continue;
                }
                uint8_t ch = s->frame_pay[0] & 0x0FU;
                uint8_t op = s->frame_pay[1];
                const uint8_t *body = s->frame_pay + 2;
                size_t blen = (size_t)(plen - 2);
                if (op == SOLA_MI_OP_ENCRYPTED) {
                    if (!s->has_keys) continue;
                    if (!sola_mi_ctr_crypt(&s_crypto, s->keys.dec_key, body, blen, s->dec_buf)) {
                        continue;
                    }
                    body = s->dec_buf;
                }
                if (ch == SOLA_MI_CH_PROTOBUF) {
                    handle_pb_cmd(s, body, blen);
                } else if (ch == SOLA_MI_CH_ACTIVITY) {
                    handle_activity_chunk(s, body, blen);
                }
            }
        }
    } while (rxq_pop(&n, 0));
}

static bool open_v2_session(mi_sess_t *s) {
    rxq_reset();
    s_link.watch_handle = s_link.rx_val;
    s_link.watch_conn = s_link.conn;

    static const uint8_t on[2] = {0x01, 0x00};
    uint32_t g = op_begin();
    int rc = op_wait(ble_gattc_write_flat(s_link.conn, s_link.rx_cccd, on, 2,
                                          mi_write_cb, gen_arg(g)), 5000);
    if (rc != 0) {
        printf("@sola.mi err cccd_write rc=0x%x(%d)\n", rc, rc);
        fflush(stdout);
        return false;
    }

    // Send START_SESSION_REQUEST
    size_t flen = sola_mi_frame_encode(SOLA_MI_KIND_SESSION_CONFIG, 0,
                                       SOLA_MI_START_SESSION_PAYLOAD,
                                       sizeof(SOLA_MI_START_SESSION_PAYLOAD),
                                       s->tx_buf, 512);
    rc = mi_write_v2_frame(s->tx_buf, flen);
    if (rc != 0) {
        printf("@sola.mi err tx_session rc=%d\n", rc);
        fflush(stdout);
        return false;
    }

    uint32_t deadline = now_ms() + 6000;
    while (s_link.connected && !s->session_open && (int32_t)(deadline - now_ms()) > 0) {
        pump_rx(s, 100);
    }
    if (!s->session_open) {
        printf("@sola.mi err session_timeout\n");
        fflush(stdout);
        return false;
    }
    return true;
}

static bool open_v2_and_step1(mi_sess_t *s) {
    if (!open_v2_session(s)) return false;

    // Send Command{1, 26} phoneNonce (16 random bytes)
    esp_fill_random(s->phone_nonce, 16);
    uint8_t cmd[48];
    size_t clen = sola_mi_build_auth_nonce(s->phone_nonce, NULL, cmd, sizeof(cmd));
    printf("@sola.mi tx auth1_1_26 pb_len=%u seq=%u\n", (unsigned)clen, s->tx_seq);
    fflush(stdout);
    int rc = sess_send_cmd(s, cmd, clen, false);
    if (rc != 0) {
        printf("@sola.mi err tx_auth1 rc=%d\n", rc);
        fflush(stdout);
        return false;
    }

    uint32_t deadline = now_ms() + 20000;
    while (s_link.connected && !s->got_verify && (int32_t)(deadline - now_ms()) > 0) {
        pump_rx(s, 100);
    }
    if (!s->got_verify) {
        printf("@sola.mi err auth1_timeout conn=%d disc_reason=0x%x rx_rem=%u\n",
               s_link.connected ? 1 : 0, s_link.disconnect_reason, (unsigned)s->rx_len);
        fflush(stdout);
        return false;
    }
    return true;
}

static bool complete_auth_step2(mi_sess_t *s, const uint8_t auth_key[16]) {
    uint8_t cmd[200];
    size_t clen = sola_mi_build_auth_confirm(&s_crypto, auth_key,
                                             s->phone_nonce, s->watch_nonce, s->watch_hmac,
                                             "SolaWake", &s->keys, cmd, sizeof(cmd));
    if (clen == 0) {
        printf("@sola.mi err wrong_key_hmac_mismatch\n");
        fflush(stdout);
        return false;
    }
    s->has_keys = true;
    int rc = sess_send_cmd(s, cmd, clen, false);
    if (rc != 0) {
        printf("@sola.mi err tx_auth2 rc=%d\n", rc);
        fflush(stdout);
        return false;
    }
    uint32_t deadline = now_ms() + 6000;
    while (s_link.connected && !s->authed && !s->auth_rejected && (int32_t)(deadline - now_ms()) > 0) {
        pump_rx(s, 100);
    }
    if (!s->authed) {
        if (!s->auth_rejected) {
            printf("@sola.mi err auth2_timeout\n");
            fflush(stdout);
        }
        return false;
    }
    return true;
}

static void copy_utf8_trunc(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t slen = strlen(src);
    if (slen < cap) {
        memcpy(dst, src, slen + 1);
        return;
    }
    size_t n = cap - 1;
    while (n > 0 && ((unsigned char)src[n] & 0xC0) == 0x80) {
        n--;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static cJSON *mi_err_json(const char *code, const char *msg) {
    cJSON *res = cJSON_CreateObject();
    if (!res) return NULL;
    cJSON_AddBoolToObject(res, "ok", false);
    cJSON *err = cJSON_AddObjectToObject(res, "error");
    if (err) {
        cJSON_AddStringToObject(err, "code", code ? code : "band_error");
        cJSON_AddStringToObject(err, "message", msg ? msg : "band operation failed");
    }
    return res;
}

static void save_last_reading(const mi_sess_t *s) {
    if (!s || (!s->has_live_hr && !s->has_daily_summary && !s->got_battery)) return;
    mi_last_reading_t snap;
    portENTER_CRITICAL(&s_cache_mux);
    snap = s_last_reading;
    if (s->has_live_hr) {
        snap.valid = true;
        snap.bpm = s->last_bpm;
        snap.received_unix_ms = s->last_hr_unix_ms;
        snap.uptime_ms = s->last_hr_uptime_ms;
        snap.steps = s->last_steps;
        snap.calories = s->last_cal;
    }
    if (s->got_battery) {
        snap.has_battery = true;
        snap.battery_pct = s->battery_level;
        snap.charging = s->battery_charging;
    }
    if (s->has_daily_summary && s->daily.valid_hr_count > 0) {
        snap.has_history = true;
        snap.history_bpm = s->daily.last_valid.bpm;
        snap.history_min_bpm = s->daily.min_bpm;
        snap.history_max_bpm = s->daily.max_bpm;
        snap.history_measured_s = s->daily.last_valid.measured_at_s;
        snap.history_valid_count = s->daily.valid_hr_count;
        snap.history_ver = s->daily.id.version;
    }
    s_last_reading = snap;
    portEXIT_CRITICAL(&s_cache_mux);

#if CONFIG_CAPABILITIES_REGISTRY
    const capability_t *cap = capabilities_registry_find("mi_band");
    if (cap && snap.valid) {
        float vals[4] = {
            (float)snap.bpm,
            snap.has_battery ? (float)snap.battery_pct : -1.0f,
            (snap.has_battery && snap.charging) ? 1.0f : 0.0f,
            0.0f,
        };
        capabilities_registry_push(cap, vals, 4);
    }
#endif
}

static void format_iso8601_bjt(uint32_t unix_s, char *out, size_t cap) {
    if (!out || cap == 0) return;
    if (unix_s == 0) {
        snprintf(out, cap, "unknown");
        return;
    }
    time_t bjt = (time_t)((int64_t)unix_s + 8LL * 3600LL);
    struct tm tm_v;
    if (!gmtime_r(&bjt, &tm_v) ||
        strftime(out, cap, "%Y-%m-%dT%H:%M:%S+08:00", &tm_v) == 0) {
        snprintf(out, cap, "invalid");
    }
}

static void format_duration_cn(uint32_t mins, char *out, size_t cap) {
    if (!out || cap == 0) return;
    uint32_t h = mins / 60U;
    uint32_t m = mins % 60U;
    if (h > 0 && m > 0) snprintf(out, cap, "%" PRIu32 "小时%" PRIu32 "分钟", h, m);
    else if (h > 0) snprintf(out, cap, "%" PRIu32 "小时", h);
    else snprintf(out, cap, "%" PRIu32 "分钟", m);
}

static cJSON *build_ws_sleep_result(const mi_sess_t *s, const char *err_code, const char *err_msg) {
    if (err_code) return mi_err_json(err_code, err_msg);
    if (!s) return mi_err_json("sleep_error", "no sleep session result");

    if (s->sleep_err_code[0]) {
        cJSON *res = mi_err_json(s->sleep_err_code, s->sleep_err_msg);
        if (res && s->has_sleep_archive) {
            cJSON *pay = cJSON_AddObjectToObject(res, "payload");
            if (pay) {
                char fid_hex[16], fts_iso[36];
                to_hex_lower(s->sleep_sum.id.raw, 7, fid_hex, sizeof(fid_hex));
                format_iso8601_bjt(s->sleep_sum.id.ts, fts_iso, sizeof(fts_iso));
                cJSON_AddBoolToObject(pay, "raw_preserved", true);
                cJSON_AddStringToObject(pay, "file_id", fid_hex);
                cJSON_AddNumberToObject(pay, "version", (double)s->sleep_sum.id.version);
                cJSON_AddStringToObject(pay, "file_timestamp", fts_iso);
                cJSON_AddNumberToObject(pay, "file_timestamp_unix_s", (double)s->sleep_sum.id.ts);
                cJSON_AddStringToObject(pay, "timezone", "Asia/Shanghai");
                cJSON_AddStringToObject(pay, "utc_offset", "+08:00");
                cJSON_AddNumberToObject(pay, "tz_q15", (double)s->sleep_sum.id.tz_q15);
                cJSON_AddStringToObject(pay, "sd_path", s->sd_final_path);
                cJSON_AddNumberToObject(pay, "bytes", (double)s->sleep_sum.file_bytes);
                cJSON_AddBoolToObject(pay, "crc_ok", s->sleep_sum.crc_ok);
            }
        }
        return res;
    }

    const sola_mi_sleep_summary_t *sm = &s->sleep_sum;
    cJSON *res = cJSON_CreateObject();
    cJSON *pay = cJSON_CreateObject();
    if (!res || !pay) { cJSON_Delete(res); cJSON_Delete(pay); return NULL; }
    cJSON_AddBoolToObject(res, "ok", true);

    char fid_hex[16], fts_iso[36], bed_iso[36], wake_iso[36], dur_cn[32];
    to_hex_lower(sm->id.raw, 7, fid_hex, sizeof(fid_hex));
    format_iso8601_bjt(sm->id.ts, fts_iso, sizeof(fts_iso));
    format_iso8601_bjt(sm->bedtime_s, bed_iso, sizeof(bed_iso));
    format_iso8601_bjt(sm->wakeup_s, wake_iso, sizeof(wake_iso));

    uint32_t in_bed_min = (sm->wakeup_s > sm->bedtime_s)
                              ? (uint32_t)((sm->wakeup_s - sm->bedtime_s + 30U) / 60U)
                              : 0U;
    uint32_t total_sleep_min = in_bed_min;
    const char *dur_src = "header_wakeup_minus_bedtime";
    if (sm->has_type16 && sm->sleep_duration_min > 0) {
        total_sleep_min = sm->sleep_duration_min;
        dur_src = "type16_summary";
    } else if (sm->has_type17) {
        uint32_t st_sum = (uint32_t)sm->stage_deep_min + (uint32_t)sm->stage_light_min +
                          (uint32_t)sm->stage_rem_min;
        if (st_sum > 0) {
            total_sleep_min = st_sum;
            dur_src = "type17_stages";
        }
    }
    format_duration_cn(total_sleep_min, dur_cn, sizeof(dur_cn));

    cJSON_AddStringToObject(pay, "source", "ble_miwear_v2_sleep_details");
    cJSON_AddNumberToObject(pay, "version", (double)sm->id.version);
    cJSON_AddStringToObject(pay, "file_id", fid_hex);
    cJSON_AddStringToObject(pay, "timezone", "Asia/Shanghai");
    cJSON_AddStringToObject(pay, "utc_offset", "+08:00");
    cJSON_AddNumberToObject(pay, "tz_q15", (double)sm->id.tz_q15);

    cJSON_AddStringToObject(pay, "bedtime", bed_iso);
    cJSON_AddNumberToObject(pay, "bedtime_unix_s", (double)sm->bedtime_s);
    cJSON_AddStringToObject(pay, "wakeup_time", wake_iso);
    cJSON_AddNumberToObject(pay, "wakeup_time_unix_s", (double)sm->wakeup_s);
    cJSON_AddNumberToObject(pay, "total_sleep_minutes", (double)total_sleep_min);
    cJSON_AddStringToObject(pay, "total_sleep_text", dur_cn);
    cJSON_AddStringToObject(pay, "duration_source", dur_src);
    cJSON_AddNumberToObject(pay, "time_in_bed_minutes", (double)in_bed_min);

    cJSON_AddStringToObject(pay, "file_timestamp", fts_iso);
    cJSON_AddNumberToObject(pay, "file_timestamp_unix_s", (double)sm->id.ts);

    if (sm->has_quality) {
        cJSON_AddNumberToObject(pay, "sleep_quality", (double)sm->sleep_quality);
    }
    if (sm->has_type16) {
        cJSON *stg = cJSON_AddObjectToObject(pay, "stages");
        if (stg) {
            cJSON_AddNumberToObject(stg, "deep_minutes", (double)sm->deep_duration_min);
            cJSON_AddNumberToObject(stg, "light_minutes", (double)sm->light_duration_min);
            cJSON_AddNumberToObject(stg, "rem_minutes", (double)sm->rem_duration_min);
            cJSON_AddNumberToObject(stg, "awake_minutes", (double)sm->wake_duration_min);
            cJSON_AddNumberToObject(stg, "wake_count", (double)sm->wake_count);
        }
    }

    cJSON_AddStringToObject(pay, "sd_path", s->sd_final_path);
    cJSON_AddNumberToObject(pay, "bytes", (double)sm->file_bytes);
    cJSON_AddBoolToObject(pay, "crc_ok", sm->crc_ok);
    cJSON_AddBoolToObject(pay, "deduplicated", s->sleep_dedup);
    cJSON_AddBoolToObject(pay, "file_buf_skipped", !s->file_buf_allocated);
    if (s->min_int_free != SIZE_MAX) {
        cJSON_AddNumberToObject(pay, "min_int_free_bytes", (double)s->min_int_free);
        cJSON_AddNumberToObject(pay, "min_int_largest_bytes", (double)s->min_int_largest);
        cJSON_AddNumberToObject(pay, "min_psram_free_bytes", (double)s->min_psram_free);
    }

    cJSON_AddItemToObject(res, "payload", pay);
    return res;
}

static cJSON *build_ws_band_result(const mi_job_t *job, const mi_sess_t *s,
                                   const char *err_code, const char *err_msg) {
    if (job && job->type == MI_CMD_SLEEP) {
        return build_ws_sleep_result(s, err_code, err_msg);
    }
    if (err_code) return mi_err_json(err_code, err_msg);
    if (job && job->type == MI_CMD_NOTIFY) {
        cJSON *res = cJSON_CreateObject();
        cJSON *pay = cJSON_CreateObject();
        if (!res || !pay) { cJSON_Delete(res); cJSON_Delete(pay); return NULL; }
        cJSON_AddBoolToObject(res, "ok", true);
        cJSON_AddBoolToObject(pay, "sent", true);
        cJSON_AddStringToObject(pay, "app", job->notify_app[0] ? job->notify_app : "Muse");
        cJSON_AddStringToObject(pay, "title", job->notify_title[0] ? job->notify_title : "Muse");
        cJSON_AddStringToObject(pay, "message", job->notify_body);
        cJSON_AddItemToObject(res, "payload", pay);
        return res;
    }
    if (job && job->type == MI_CMD_VIBRATE) {
        int secs = job->secs <= 0 ? 3 : (job->secs > 15 ? 15 : job->secs);
        cJSON *res = cJSON_CreateObject();
        cJSON *pay = cJSON_CreateObject();
        if (!res || !pay) { cJSON_Delete(res); cJSON_Delete(pay); return NULL; }
        cJSON_AddBoolToObject(res, "ok", true);
        cJSON_AddBoolToObject(pay, "vibrated", true);
        cJSON_AddNumberToObject(pay, "duration_s", (double)secs);
        cJSON_AddItemToObject(res, "payload", pay);
        return res;
    }
    if (!s || (!s->has_live_hr && !(s->has_daily_summary && s->daily.valid_hr_count > 0))) {
        return mi_err_json("band_no_hr_reading",
                           "connected to band but no valid heart rate arrived (band may be off-wrist)");
    }
    cJSON *res = cJSON_CreateObject();
    cJSON *pay = cJSON_CreateObject();
    if (!res || !pay) {
        cJSON_Delete(res);
        cJSON_Delete(pay);
        return NULL;
    }
    cJSON_AddBoolToObject(res, "ok", true);
    if (s->has_live_hr) {
        char iso[40];
        sola_ble_probe_format_iso8601(s->last_hr_unix_ms, iso, sizeof(iso));
        cJSON_AddStringToObject(pay, "source", "ble_miwear_v2_8_47_notify");
        cJSON_AddStringToObject(pay, "kind", "realtime_notification");
        cJSON_AddNumberToObject(pay, "bpm", (double)s->last_bpm);
        cJSON_AddStringToObject(pay, "received_at", iso);
        if (s->last_hr_unix_ms != INT64_MIN) {
            cJSON_AddNumberToObject(pay, "received_at_unix_ms", (double)s->last_hr_unix_ms);
        }
        cJSON_AddBoolToObject(pay, "measured_at_provided", false);
        cJSON_AddNumberToObject(pay, "steps", (double)s->last_steps);
        cJSON_AddNumberToObject(pay, "calories", (double)s->last_cal);
    } else {
        cJSON_AddStringToObject(pay, "source", "ble_miwear_v2_daily_details");
        cJSON_AddStringToObject(pay, "kind", "history_sync");
        cJSON_AddNumberToObject(pay, "bpm", (double)s->daily.last_valid.bpm);
        cJSON_AddBoolToObject(pay, "measured_at_provided", true);
    }
    if (s->got_battery) {
        cJSON_AddNumberToObject(pay, "battery_pct", (double)s->battery_level);
        cJSON_AddBoolToObject(pay, "charging", s->battery_charging);
    }
    cJSON_AddStringToObject(pay, "sleep_stage", "unknown");

    if (s->has_daily_summary && s->daily.valid_hr_count > 0) {
        cJSON *hist = cJSON_AddObjectToObject(pay, "history");
        if (hist) {
            int64_t recv_ms = sola_ble_probe_wall_unix_ms();
            char meas_iso[40], recv_iso[40];
            sola_ble_probe_format_iso8601((int64_t)s->daily.last_valid.measured_at_s * 1000LL,
                                          meas_iso, sizeof(meas_iso));
            sola_ble_probe_format_iso8601(recv_ms, recv_iso, sizeof(recv_iso));
            cJSON_AddStringToObject(hist, "source", "ble_miwear_v2_daily_details");
            cJSON_AddNumberToObject(hist, "bpm", (double)s->daily.last_valid.bpm);
            cJSON_AddStringToObject(hist, "measured_at", meas_iso);
            cJSON_AddNumberToObject(hist, "measured_at_unix_s", (double)s->daily.last_valid.measured_at_s);
            cJSON_AddBoolToObject(hist, "measured_at_provided", true);
            cJSON_AddStringToObject(hist, "received_at", recv_iso);
            if (recv_ms != INT64_MIN) {
                cJSON_AddNumberToObject(hist, "age_seconds",
                                        (double)((recv_ms / 1000LL) - (int64_t)s->daily.last_valid.measured_at_s));
            }
            cJSON_AddNumberToObject(hist, "file_ver", (double)s->daily.id.version);
            cJSON_AddNumberToObject(hist, "valid_hr_count", (double)s->daily.valid_hr_count);
            cJSON_AddNumberToObject(hist, "min_bpm", (double)s->daily.min_bpm);
            cJSON_AddNumberToObject(hist, "max_bpm", (double)s->daily.max_bpm);
        }
    }
    cJSON_AddItemToObject(res, "payload", pay);
    return res;
}

static void finish_ws_job(const mi_job_t *job, const mi_sess_t *s,
                          const char *err_code, const char *err_msg) {
    if (!job->ws_reply && !job->ws_print_only) return;
    cJSON *res = build_ws_band_result(job, s, err_code, err_msg);
    if (!res) return;
    if (job->ws_print_only) {
        char *txt = cJSON_PrintUnformatted(res);
        if (txt) {
            printf("@sola.mi ws_payload %s\n", txt);
            fflush(stdout);
            free(txt);
        }
        cJSON_Delete(res);
        return;
    }
    noise_ctrl_send_command_result(job->ws_gen, job->ws_req_id, res);
}

#define SOLA_SLEEP_SUBDIR "sola_sleep"

static bool sd_stream_verify_and_parse(const char *path, size_t expected_len,
                                       sola_mi_sleep_summary_t *out_sum,
                                       mi_sess_t *mem_s) {
    struct stat st;
    if (stat(path, &st) != 0) return false;
    if (expected_len > 0 && (size_t)st.st_size != expected_len) return false;
    if (st.st_size < 12) return false;

    FILE *fp = fopen(path, "rb");
    if (!fp) return false;

    uint8_t *buf = heap_caps_malloc(512, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    sola_mi_sleep_parser_t *parser = heap_caps_malloc(sizeof(*parser), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!buf || !parser) {
        heap_caps_free(buf);
        heap_caps_free(parser);
        fclose(fp);
        return false;
    }

    sola_mi_sleep_init(parser);
    size_t total_read = 0;
    for (;;) {
        size_t n = fread(buf, 1, 512, fp);
        if (n > 0) {
            sola_mi_sleep_feed(parser, buf, n);
            total_read += n;
        }
        if (n < 512) break;
    }
    bool io_ok = (ferror(fp) == 0) && (total_read == (size_t)st.st_size);
    fclose(fp);
    if (mem_s) mem_watermark_sample(mem_s);

    sola_mi_sleep_summary_t sum;
    bool parsed = sola_mi_sleep_finish(parser, &sum);
    heap_caps_free(buf);
    heap_caps_free(parser);

    if (!io_ok) return false;
    if (out_sum) *out_sum = sum;
    (void)parsed;
    return sum.crc_ok && (expected_len == 0 || sum.file_bytes == expected_len);
}

static bool sd_existing_matches(const char *path, uint32_t want_bytes, uint32_t want_crc) {
    sola_mi_sleep_summary_t ex;
    if (!sd_stream_verify_and_parse(path, want_bytes, &ex, NULL)) return false;
    return ex.crc_ok && ex.file_bytes == want_bytes && ex.actual_crc == want_crc;
}

static void sd_write_latest_marker(const char *dir, const char *fid_hex) {
    char tmp_p[96], fin_p[96];
    snprintf(tmp_p, sizeof(tmp_p), "%s/latest.tmp", dir);
    snprintf(fin_p, sizeof(fin_p), "%s/latest.txt", dir);
    FILE *fp = fopen(tmp_p, "wb");
    if (!fp) return;
    size_t flen = strlen(fid_hex);
    bool ok = (fwrite(fid_hex, 1, flen, fp) == flen) &&
              (fwrite("\n", 1, 1, fp) == 1) &&
              (fflush(fp) == 0);
    if (fclose(fp) != 0) ok = false;
    if (ok) {
        (void)unlink(fin_p);
        if (rename(tmp_p, fin_p) != 0) (void)unlink(tmp_p);
    } else {
        (void)unlink(tmp_p);
    }
}

static void fetch_latest_sleep_to_sd(mi_sess_t *s, int timeout_s) {
    uint8_t cmd[48];
    size_t clen;
    mem_watermark_sample(s);

    // 1. Read-only file lists: 8/1 today, 8/2 past (NEVER send 8/5 ACK!)
    clen = sola_mi_build_activity_today(cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);
    uint32_t t_end = now_ms() + 5000;
    while (s_link.connected && !s->got_today_list && (int32_t)(t_end - now_ms()) > 0) {
        pump_rx(s, 100);
    }

    clen = sola_mi_build_activity_past(cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);
    t_end = now_ms() + 5000;
    while (s_link.connected && !s->got_past_list && (int32_t)(t_end - now_ms()) > 0) {
        pump_rx(s, 100);
    }
    mem_watermark_sample(s);

    int best_idx = -1;
    uint32_t best_ts = 0;
    uint8_t best_ver = 0;
    for (size_t i = 0; i < s->num_file_ids; i++) {
        sola_mi_file_id_t fid;
        sola_mi_decode_file_id(s->file_ids[i], &fid);
        char fid_hex[16], bjt_iso[36];
        to_hex_lower(fid.raw, 7, fid_hex, sizeof(fid_hex));
        format_iso8601_bjt(fid.ts, bjt_iso, sizeof(bjt_iso));
        printf("@sola.mi file idx=%u id=%s kind=%s ver=%u detail=%u ts_bjt=\"%s\" tz_q15=%d\n",
               (unsigned)i, fid_hex, sola_mi_file_kind_name(&fid),
               fid.version, fid.detail_type, bjt_iso, (int)fid.tz_q15);
        if (fid.type == 0 && fid.subtype == 0x08) {
            if (best_idx < 0 || fid.ts > best_ts ||
                (fid.ts == best_ts && fid.version > best_ver)) {
                best_idx = (int)i;
                best_ts = fid.ts;
                best_ver = fid.version;
            }
        }
    }
    fflush(stdout);

    if (!s_link.connected) {
        snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "band_disconnected");
        snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg), "band disconnected while listing sleep files");
        return;
    }
    if (best_idx < 0) {
        snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "band_no_sleep_file");
        snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg), "no sleep_details file reported by band");
        return;
    }

    char fid_hex[16];
    to_hex_lower(s->file_ids[best_idx], 7, fid_hex, sizeof(fid_hex));

    // 2. Acquire shared microSD mount (coexists with audio.play_sd)
    const char *mnt = NULL;
    esp_err_t sd_err = sola_sd_acquire(&mnt);
    if (sd_err != ESP_OK) {
        snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "sd_mount_failed");
        snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg),
                 "microSD mount failed: %s", esp_err_to_name(sd_err));
        return;
    }
    mem_watermark_sample(s);

    char sleep_dir[64];
    snprintf(sleep_dir, sizeof(sleep_dir), "%s/" SOLA_SLEEP_SUBDIR, mnt ? mnt : SOLA_SD_MOUNT);
    if (mkdir(sleep_dir, 0755) != 0 && errno != EEXIST) {
        sola_sd_release();
        snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "sd_mkdir_failed");
        snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg),
                 "could not create %s (errno=%d)", sleep_dir, errno);
        return;
    }

    snprintf(s->sd_tmp_path, sizeof(s->sd_tmp_path), "%s/%s.tmp", sleep_dir, fid_hex);
    snprintf(s->sd_final_path, sizeof(s->sd_final_path), "%s/%s.bin", sleep_dir, fid_hex);

    // 3. Stream-download directly to temp file (64 KiB file_buf is NOT allocated)
    s->sd_stream_active = true;
    s->file_complete = false;
    s->file_corrupt = false;
    s->file_io_err = false;
    s->file_aborted_for_test = false;
    s->file_len = 0;
    s->file_chunks_written = 0;

    printf("@sola.mi sleep_fetch_start id=%s ver=%u file_buf_alloc=%d sd_refs=%" PRIu32 " tmp=\"%s\"\n",
           fid_hex, best_ver, s->file_buf_allocated ? 1 : 0, sola_sd_refcount(), s->sd_tmp_path);
    fflush(stdout);

    clen = sola_mi_build_activity_fetch(s->file_ids[best_idx], cmd, sizeof(cmd));
    int tx_rc = sess_send_cmd(s, cmd, clen, true);
    if (tx_rc != 0) {
        s->sd_stream_active = false;
        sola_sd_release();
        snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "band_tx_failed");
        snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg), "failed requesting sleep file (rc=%d)", tx_rc);
        return;
    }

    int wait_ms = (timeout_s < 10 ? 30 : (timeout_s > 60 ? 60 : timeout_s)) * 1000;
    uint32_t last_rx_ms = now_ms();
    uint32_t dl_end = last_rx_ms + (uint32_t)wait_ms;
    size_t last_len = 0;
    while (s_link.connected && !s->file_complete && !s->file_corrupt &&
           !s->file_aborted_for_test && !sola_ble_probe_stop_requested() &&
           (int32_t)(dl_end - now_ms()) > 0) {
        pump_rx(s, 100);
        if (s->file_len != last_len) {
            last_len = s->file_len;
            last_rx_ms = now_ms();
        } else if (s->file_len > 0 && (now_ms() - last_rx_ms) > 6000U) {
            break; // 6s silence mid-transfer -> treat as stalled/interrupted
        }
    }

    s->sd_stream_active = false;
    if (s->sd_fp) {
        fclose(s->sd_fp);
        s->sd_fp = NULL;
    }

    if (!s->file_complete || s->file_corrupt || s->file_io_err || s->file_aborted_for_test) {
        (void)unlink(s->sd_tmp_path);
        sola_sd_release();
        if (s->file_io_err) {
            snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "sd_write_failed");
            snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg),
                     "microSD write failed or card full; previous archive preserved");
        } else {
            snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "sleep_download_interrupted");
            snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg),
                     "sleep download interrupted (%u/%u chunks, %u bytes); temp removed, previous archive preserved",
                     (unsigned)s->file_chunks_written, (unsigned)s->file_total_chunks,
                     (unsigned)s->file_len);
        }
        printf("@sola.mi err %s complete=%d corrupt=%d io_err=%d chunks=%u/%u bytes=%u\n",
               s->sleep_err_code, s->file_complete ? 1 : 0, s->file_corrupt ? 1 : 0,
               s->file_io_err ? 1 : 0, (unsigned)s->file_chunks_written,
               (unsigned)s->file_total_chunks, (unsigned)s->file_len);
        fflush(stdout);
        return;
    }

    // 4. Read-back length + CRC-32 verify + streaming v6 parse from temp file
    sola_mi_sleep_summary_t sum;
    memset(&sum, 0, sizeof(sum));
    bool crc_len_ok = sd_stream_verify_and_parse(s->sd_tmp_path, s->file_len, &sum, s);
    if (!crc_len_ok) {
        (void)unlink(s->sd_tmp_path);
        sola_sd_release();
        snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "sleep_crc_or_len_failed");
        snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg),
                 "temp file length/CRC verification failed (bytes=%u crc_ok=%d); temp removed",
                 (unsigned)s->file_len, sum.crc_ok ? 1 : 0);
        printf("@sola.mi err sleep_crc_or_len_failed bytes=%u crc_ok=%d exp=%08" PRIx32 " act=%08" PRIx32 "\n",
               (unsigned)s->file_len, sum.crc_ok ? 1 : 0, sum.expected_crc, sum.actual_crc);
        fflush(stdout);
        return;
    }

    // Use actual file header ID if band returned a different ID (defensive per ACTIVITY.md §10.5)
    char actual_hex[16];
    to_hex_lower(sum.id.raw, 7, actual_hex, sizeof(actual_hex));
    if (strcmp(actual_hex, fid_hex) != 0) {
        ESP_LOGW(TAG, "sleep file header id=%s differs from requested=%s", actual_hex, fid_hex);
        snprintf(s->sd_final_path, sizeof(s->sd_final_path), "%s/%s.bin", sleep_dir, actual_hex);
    }

    // 5. Deduplicate & atomic rename (preserving previous archive on failure)
    struct stat exist_st;
    bool archive_ok = false;
    if (stat(s->sd_final_path, &exist_st) == 0) {
        if (sd_existing_matches(s->sd_final_path, sum.file_bytes, sum.actual_crc)) {
            (void)unlink(s->sd_tmp_path);
            s->sleep_dedup = true;
            archive_ok = true;
        } else {
            char bak_path[96];
            snprintf(bak_path, sizeof(bak_path), "%s/%s.bak", sleep_dir, actual_hex);
            (void)unlink(bak_path);
            if (rename(s->sd_final_path, bak_path) == 0) {
                if (rename(s->sd_tmp_path, s->sd_final_path) == 0) {
                    (void)unlink(bak_path);
                    archive_ok = true;
                } else {
                    (void)rename(bak_path, s->sd_final_path);
                    (void)unlink(s->sd_tmp_path);
                }
            } else {
                (void)unlink(s->sd_tmp_path);
            }
        }
    } else {
        if (rename(s->sd_tmp_path, s->sd_final_path) == 0) {
            archive_ok = true;
        } else {
            (void)unlink(s->sd_tmp_path);
        }
    }

    if (!archive_ok) {
        sola_sd_release();
        snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "sd_archive_rename_failed");
        snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg),
                 "failed archiving verified sleep file (errno=%d); previous archive preserved", errno);
        return;
    }

    sd_write_latest_marker(sleep_dir, actual_hex);
    mem_watermark_sample(s);
    sola_sd_release();

    s->has_sleep_archive = true;
    s->sleep_sum = sum;

    if (!sum.supported_version) {
        snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "unsupported_sleep_version");
        snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg),
                 "sleep_details v%u is not supported yet (only v6); raw file archived on microSD",
                 sum.id.version);
    } else if (!sum.parsed_ok) {
        snprintf(s->sleep_err_code, sizeof(s->sleep_err_code), "sleep_parse_failed");
        snprintf(s->sleep_err_msg, sizeof(s->sleep_err_msg),
                 "could not parse sleep_details v%u bedtime/wakeup; raw file archived on microSD",
                 sum.id.version);
    }

    char bed_bjt[36], wake_bjt[36], fts_bjt[36];
    format_iso8601_bjt(sum.bedtime_s, bed_bjt, sizeof(bed_bjt));
    format_iso8601_bjt(sum.wakeup_s, wake_bjt, sizeof(wake_bjt));
    format_iso8601_bjt(sum.id.ts, fts_bjt, sizeof(fts_bjt));
    printf("@sola.mi sleep_archived id=%s ver=%u bytes=%" PRIu32 " crc_ok=%d parsed=%d dedup=%d"
           " file_ts=\"%s\" bed=\"%s\" wake=\"%s\" t16=%d dur_m=%u deep=%u light=%u rem=%u awake=%u wc=%u"
           " t17=%d s_deep=%u s_light=%u s_rem=%u s_awake=%u pkts=%" PRIu32
           " file_buf_alloc=%d min_int=%u min_int_lrg=%u min_psram=%u path=\"%s\"\n",
           actual_hex, sum.id.version, sum.file_bytes, sum.crc_ok ? 1 : 0,
           sum.parsed_ok ? 1 : 0, s->sleep_dedup ? 1 : 0,
           fts_bjt, bed_bjt, wake_bjt,
           sum.has_type16 ? 1 : 0, sum.sleep_duration_min,
           sum.deep_duration_min, sum.light_duration_min, sum.rem_duration_min,
           sum.wake_duration_min, sum.wake_count,
           sum.has_type17 ? 1 : 0, sum.stage_deep_min, sum.stage_light_min,
           sum.stage_rem_min, sum.stage_awake_min, sum.packet_count,
           s->file_buf_allocated ? 1 : 0,
           (unsigned)s->min_int_free, (unsigned)s->min_int_largest, (unsigned)s->min_psram_free,
           s->sd_final_path);
    fflush(stdout);
}

static void fetch_latest_daily(mi_sess_t *s) {
    uint8_t cmd[48];
    size_t clen;

    // Read-only file lists: 8/1 today, then 8/2 past (NEVER 8/5 ACK!)
    clen = sola_mi_build_activity_today(cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);
    uint32_t t_end = now_ms() + 5000;
    while (s_link.connected && !s->got_today_list && (int32_t)(t_end - now_ms()) > 0) {
        pump_rx(s, 100);
    }

    clen = sola_mi_build_activity_past(cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);
    t_end = now_ms() + 5000;
    while (s_link.connected && !s->got_past_list && (int32_t)(t_end - now_ms()) > 0) {
        pump_rx(s, 100);
    }

    int best_daily_idx = -1;
    uint32_t best_daily_ts = 0;
    for (size_t i = 0; i < s->num_file_ids; i++) {
        sola_mi_file_id_t fid;
        sola_mi_decode_file_id(s->file_ids[i], &fid);
        char fid_hex[16], iso[40];
        to_hex_lower(fid.raw, 7, fid_hex, sizeof(fid_hex));
        sola_ble_probe_format_iso8601((int64_t)fid.ts * 1000LL, iso, sizeof(iso));
        printf("@sola.mi file idx=%u id=%s kind=%s ver=%u ts=\"%s\" tz_q15=%d\n",
               (unsigned)i, fid_hex, sola_mi_file_kind_name(&fid),
               fid.version, iso, (int)fid.tz_q15);
        if (fid.type == 0 && fid.subtype == 0x00 && fid.detail_type == 0 &&
            fid.version >= 1 && fid.version <= 4 && fid.ts >= best_daily_ts) {
            best_daily_ts = fid.ts;
            best_daily_idx = (int)i;
        }
    }
    fflush(stdout);

    if (best_daily_idx < 0 || !s_link.connected) return;

    s->file_complete = false;
    s->file_corrupt = false;
    s->file_len = 0;
    clen = sola_mi_build_activity_fetch(s->file_ids[best_daily_idx], cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);

    t_end = now_ms() + 10000;
    while (s_link.connected && !s->file_complete && !s->file_corrupt &&
           (int32_t)(t_end - now_ms()) > 0) {
        pump_rx(s, 100);
    }

    if (s->file_complete && !s->file_corrupt) {
        sola_mi_daily_summary_t ds;
        if (sola_mi_parse_daily_details(s->file_buf, s->file_len, &ds)) {
            s->daily = ds;
            s->has_daily_summary = true;
            int64_t recv_ms = sola_ble_probe_wall_unix_ms();
            char recv_iso[40], meas_iso[40], age_buf[24];
            sola_ble_probe_format_iso8601(recv_ms, recv_iso, sizeof(recv_iso));
            if (ds.valid_hr_count > 0) {
                int64_t meas_ms = (int64_t)ds.last_valid.measured_at_s * 1000LL;
                sola_ble_probe_format_iso8601(meas_ms, meas_iso, sizeof(meas_iso));
                if (recv_ms != INT64_MIN) {
                    snprintf(age_buf, sizeof(age_buf), "%" PRId64,
                             (recv_ms / 1000LL) - (int64_t)ds.last_valid.measured_at_s);
                } else {
                    snprintf(age_buf, sizeof(age_buf), "null");
                }
                printf("@sola.hr {\"source\":\"ble_miwear_v2_daily_details\",\"kind\":\"history_sync\","
                       "\"bpm\":%u,\"measured_at\":\"%s\",\"measured_at_unix_s\":%" PRIu32 ","
                       "\"measured_at_provided\":true,\"received_at\":\"%s\","
                       "\"age_seconds\":%s,\"file_ver\":%u,\"file_minutes\":%" PRIu32 ","
                       "\"valid_hr_count\":%" PRIu32 ",\"min_bpm\":%u,\"max_bpm\":%u,"
                       "\"sleep_stage\":\"unknown\"}\n",
                       ds.last_valid.bpm, meas_iso, ds.last_valid.measured_at_s,
                       recv_iso, age_buf, ds.id.version, ds.total_minutes,
                       ds.valid_hr_count, ds.min_bpm, ds.max_bpm);
            } else {
                printf("@sola.mi daily_parsed bytes=%u crc_ok=1 minutes=%" PRIu32 " valid_hr=0\n",
                       (unsigned)s->file_len, ds.total_minutes);
            }
        } else {
            printf("@sola.mi err daily_parse_or_crc bytes=%u\n", (unsigned)s->file_len);
        }
    } else {
        printf("@sola.mi err daily_fetch complete=%d corrupt=%d bytes=%u\n",
               s->file_complete ? 1 : 0, s->file_corrupt ? 1 : 0, (unsigned)s->file_len);
    }
    fflush(stdout);
}

static void run_mi_job(const mi_job_t *job) {
    if (!ble_hs_synced()) {
        printf("@sola.mi err nimble_not_synced\n");
        fflush(stdout);
        finish_ws_job(job, NULL, "ble_not_ready", "BLE host not synced");
        return;
    }

    char maddr[20];
    format_masked_addr(job->addr, maddr);
    printf("@sola.mi start type=%d addr=%s name=\"%s\" has_key=%d\n",
           (int)job->type, maddr, job->name, job->has_key ? 1 : 0);
    fflush(stdout);

    int rc = mi_connect_and_discover(job->addr, job->addr_type);
    if (rc != 0) {
        printf("@sola.mi err connect_or_fe95 rc=0x%x(%d)\n", rc, rc);
        mi_disconnect(false);
        fflush(stdout);
        finish_ws_job(job, NULL, "band_connect_failed", "could not connect to band over BLE");
        return;
    }
    printf("@sola.mi fe95_ready conn=%u mtu=%u rx=%u cccd=%u tx=%u\n",
           s_link.conn, s_link.mtu, s_link.rx_val, s_link.rx_cccd, s_link.tx_val);
    fflush(stdout);

    bool need_file_buf = (job->type == MI_CMD_SYNC) ||
                         (job->type == MI_CMD_HR && job->include_history);
    mi_sess_t *s = heap_caps_calloc(1, sizeof(*s), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s || !sess_alloc(s, need_file_buf)) {
        if (s) { sess_free(s); heap_caps_free(s); }
        mi_disconnect(false);
        printf("@sola.mi err oom\n");
        fflush(stdout);
        finish_ws_job(job, NULL, "out_of_memory", "failed to allocate BLE V2 session buffers");
        return;
    }

    if (job->type == MI_CMD_BINDPROBE) {
        s->suppress_raw_rx = true;
        if (!open_v2_session(s)) {
            sess_free(s);
            heap_caps_free(s);
            mi_disconnect(true);
            return;
        }
        // Static MD5("sola-wake-probe") = 57b93212767b5e38c2b7b1f0974c77b2 (read-only query; never sends step 2)
        static const uint8_t probe_md5[16] = {
            0x57, 0xb9, 0x32, 0x12, 0x76, 0x7b, 0x5e, 0x38,
            0xc2, 0xb7, 0xb1, 0xf0, 0x97, 0x4c, 0x77, 0xb2
        };
        uint8_t bcmd[64];
        size_t bclen = sola_mi_build_bind_start(probe_md5, NULL, bcmd, sizeof(bcmd));
        rc = sess_send_cmd(s, bcmd, bclen, false);
        if (rc != 0) {
            printf("@sola.mi err tx_bindprobe rc=%d\n", rc);
            fflush(stdout);
        } else {
            uint32_t dl = now_ms() + 10000;
            while (s_link.connected && !s->got_bind_reply && (int32_t)(dl - now_ms()) > 0) {
                pump_rx(s, 100);
            }
            printf("@sola.mi bindprobe_done got=%d has_err=%d err=%" PRIu32
                   " verify_mode=%" PRIu32 " oob_mode=%" PRIu32 " model=\"%s\"\n",
                   s->got_bind_reply ? 1 : 0,
                   s->bind_info.has_error ? 1 : 0, s->bind_info.error_code,
                   s->bind_info.verify_mode, s->bind_info.oob_mode, s->bind_info.model);
            fflush(stdout);
        }
        sess_free(s);
        heap_caps_free(s);
        mi_disconnect(true);
        return;
    }

    if (!open_v2_and_step1(s)) {
        sess_free(s);
        heap_caps_free(s);
        mi_disconnect(true);
        finish_ws_job(job, NULL, "band_handshake_failed", "BLE V2 session or auth step 1 failed");
        return;
    }

    if (job->type == MI_CMD_PROBE) {
        int hmac_match = -1;
        if (job->has_key) {
            uint8_t tmp[200];
            sola_mi_session_keys_t sk = {0};
            hmac_match = sola_mi_build_auth_confirm(&s_crypto, job->auth_key,
                                                    s->phone_nonce, s->watch_nonce,
                                                    s->watch_hmac, "SolaWake",
                                                    &sk, tmp, sizeof(tmp)) > 0 ? 1 : 0;
        }
        printf("@sola.mi probe_done session_ok=1 auth1_ok=1 key_in_nvs=%d hmac_match=%d\n",
               job->has_key ? 1 : 0, hmac_match);
        fflush(stdout);
        sess_free(s);
        heap_caps_free(s);
        mi_disconnect(true);
        return;
    }

    if (!job->has_key) {
        printf("@sola.mi err no_key_in_nvs_use_sola_mi_setkey\n");
        fflush(stdout);
        sess_free(s);
        heap_caps_free(s);
        mi_disconnect(true);
        finish_ws_job(job, NULL, "not_configured", "band auth key not stored in NVS");
        return;
    }

    if (!complete_auth_step2(s, job->auth_key)) {
        sess_free(s);
        heap_caps_free(s);
        mi_disconnect(true);
        finish_ws_job(job, NULL, "band_auth_failed", "band mutual authentication failed");
        return;
    }

    uint8_t cmd[48];
    size_t clen;

    if (job->type == MI_CMD_SLEEP) {
        s->test_abort_after_chunks = job->test_abort_after_chunks;
        int wait_s = job->secs < 10 ? 30 : (job->secs > 60 ? 60 : job->secs);
        fetch_latest_sleep_to_sd(s, wait_s);
        mi_disconnect(true);
        mem_watermark_sample(s);
        finish_ws_job(job, s, NULL, NULL);
        sess_free(s);
        heap_caps_free(s);
        return;
    }

    if (job->type == MI_CMD_HR) {
        int wait_s = job->secs < 5 ? 25 : (job->secs > 45 ? 45 : job->secs);
        sola_hr_log_begin_session("mi_live");
        clen = sola_mi_build_simple_cmd(2, 1, cmd, sizeof(cmd));
        (void)sess_send_cmd(s, cmd, clen, true);
        vTaskDelay(pdMS_TO_TICKS(50));
        clen = sola_mi_build_simple_cmd(8, 45, cmd, sizeof(cmd));
        (void)sess_send_cmd(s, cmd, clen, true);
        uint32_t t_end = now_ms() + (uint32_t)wait_s * 1000U;
        while (s_link.connected && s->live_hr_count == 0 &&
               !sola_ble_probe_stop_requested() && (int32_t)(t_end - now_ms()) > 0) {
            pump_rx(s, 150);
        }
        clen = sola_mi_build_simple_cmd(8, 46, cmd, sizeof(cmd));
        (void)sess_send_cmd(s, cmd, clen, true);
        vTaskDelay(pdMS_TO_TICKS(150));
        if (!s->got_battery && s_link.connected) pump_rx(s, 250);
        if (job->include_history && s_link.connected) {
            fetch_latest_daily(s);
        }
        save_last_reading(s);
        sola_hr_log_end_session(3000);
        printf("@sola.mi hr_done live_hr=%" PRIu32 " battery=%d hist=%d disconnect_reason=%d\n",
               s->live_hr_count, s->got_battery ? (int)s->battery_level : -1,
               s->has_daily_summary ? 1 : 0, s_link.disconnect_reason);
        fflush(stdout);
        mi_disconnect(true);
        finish_ws_job(job, s, NULL, NULL);
        sess_free(s);
        heap_caps_free(s);
        return;
    }

    if (job->type == MI_CMD_NOTIFY) {
        static uint32_t s_notify_id = 1000;
        uint32_t nid = ++s_notify_id;
        char ts_compact[20] = "20261208T120000";
        int64_t ums = sola_ble_probe_wall_unix_ms();
        if (ums != INT64_MIN) {
            time_t sec = (time_t)(ums / 1000LL);
            struct tm tm_val;
            if (localtime_r(&sec, &tm_val)) {
                (void)strftime(ts_compact, sizeof(ts_compact), "%Y%m%dT%H%M%S", &tm_val);
            }
        }
        uint8_t *ncmd = heap_caps_malloc(460, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        int tx_rc = BLE_HS_ENOMEM;
        if (ncmd) {
            size_t nlen = sola_mi_build_notify(
                nid,
                job->notify_app[0] ? job->notify_app : "Muse",
                job->notify_title[0] ? job->notify_title : "Muse",
                job->notify_body,
                ts_compact, ncmd, 460);
            if (nlen > 0) {
                tx_rc = sess_send_cmd(s, ncmd, nlen, true);
            } else {
                tx_rc = BLE_HS_EINVAL;
            }
            heap_caps_free(ncmd);
        }
        if (tx_rc == 0) {
            uint32_t t_end = now_ms() + 1200;
            while (s_link.connected && (int32_t)(t_end - now_ms()) > 0) {
                pump_rx(s, 100);
            }
        }
        printf("@sola.mi notify_done ok=%d id=%" PRIu32 " rc=%d\n",
               tx_rc == 0 ? 1 : 0, nid, tx_rc);
        fflush(stdout);
        mi_disconnect(true);
        finish_ws_job(job, s,
                      tx_rc == 0 ? NULL : "band_tx_failed",
                      tx_rc == 0 ? NULL : "failed to send notification to band");
        sess_free(s);
        heap_caps_free(s);
        return;
    }

    if (job->type == MI_CMD_VIBRATE) {
        int secs = job->secs <= 0 ? 3 : (job->secs > 15 ? 15 : job->secs);
        clen = sola_mi_build_find_band(true, cmd, sizeof(cmd));
        int tx_rc = (clen > 0) ? sess_send_cmd(s, cmd, clen, true) : BLE_HS_EINVAL;
        if (tx_rc == 0) {
            uint32_t t_end = now_ms() + (uint32_t)secs * 1000U;
            while (s_link.connected && !sola_ble_probe_stop_requested() &&
                   (int32_t)(t_end - now_ms()) > 0) {
                pump_rx(s, 150);
            }
            if (s_link.connected) {
                clen = sola_mi_build_find_band(false, cmd, sizeof(cmd));
                if (clen > 0) (void)sess_send_cmd(s, cmd, clen, true);
                uint32_t t_stop = now_ms() + 450;
                while (s_link.connected && (int32_t)(t_stop - now_ms()) > 0) {
                    pump_rx(s, 100);
                }
            }
        }
        printf("@sola.mi vibrate_done ok=%d secs=%d rc=%d\n",
               tx_rc == 0 ? 1 : 0, secs, tx_rc);
        fflush(stdout);
        mi_disconnect(true);
        finish_ws_job(job, s,
                      tx_rc == 0 ? NULL : "band_tx_failed",
                      tx_rc == 0 ? NULL : "failed to send vibrate command to band");
        sess_free(s);
        heap_caps_free(s);
        return;
    }

    // Read deviceInfo (2/2), battery (2/1), basicDeviceState (2/78)
    clen = sola_mi_build_simple_cmd(2, 2, cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);
    vTaskDelay(pdMS_TO_TICKS(60));
    clen = sola_mi_build_simple_cmd(2, 1, cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);
    vTaskDelay(pdMS_TO_TICKS(60));
    clen = sola_mi_build_simple_cmd(2, 78, cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);

    if (job->type == MI_CMD_HOLD) {
        int hold_s = job->secs < 5 ? 45 : (job->secs > 300 ? 300 : job->secs);
        printf("@sola.mi hold_started secs=%d\n", hold_s);
        fflush(stdout);
        uint32_t t_end = now_ms() + (uint32_t)hold_s * 1000U;
        while (s_link.connected && !sola_ble_probe_stop_requested() && (int32_t)(t_end - now_ms()) > 0) {
            pump_rx(s, 250);
        }
        save_last_reading(s);
        printf("@sola.mi hold_done pushes_2_79=%" PRIu32 " disconnect_reason=%d\n",
               s->push_79_count, s_link.disconnect_reason);
        fflush(stdout);
        sess_free(s);
        heap_caps_free(s);
        mi_disconnect(true);
        return;
    }

    // MI_CMD_SYNC: start 8/45 live stats for secs, then list 8/1 + 8/2 and read latest DailyDetails (NO 8/5 ACK!)
    int live_s = job->secs < 5 ? 12 : (job->secs > 60 ? 60 : job->secs);
    sola_hr_log_begin_session("mi_live");
    vTaskDelay(pdMS_TO_TICKS(80));
    clen = sola_mi_build_simple_cmd(8, 45, cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);

    uint32_t t_end = now_ms() + (uint32_t)live_s * 1000U;
    while (s_link.connected && !sola_ble_probe_stop_requested() && (int32_t)(t_end - now_ms()) > 0) {
        pump_rx(s, 200);
    }

    // Stop live stats (8/46)
    clen = sola_mi_build_simple_cmd(8, 46, cmd, sizeof(cmd));
    (void)sess_send_cmd(s, cmd, clen, true);
    vTaskDelay(pdMS_TO_TICKS(150));

    if (s_link.connected) {
        fetch_latest_daily(s);
    }
    save_last_reading(s);
    sola_hr_log_end_session(3000);

    printf("@sola.mi sync_done files=%u live_hr=%" PRIu32 " pushes_2_79=%" PRIu32 " disconnect_reason=%d\n",
           (unsigned)s->num_file_ids, s->live_hr_count, s->push_79_count, s_link.disconnect_reason);
    fflush(stdout);

    sess_free(s);
    heap_caps_free(s);
    mi_disconnect(true);
}

static SemaphoreHandle_t s_init_mutex;

static void mi_worker_task(void *arg) {
    (void)arg;
#if CONFIG_PM_ENABLE
    esp_pm_lock_handle_t pm_cpu = NULL, pm_sleep = NULL;
    (void)esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "sola_mi_cpu", &pm_cpu);
    (void)esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "sola_mi_ls", &pm_sleep);
#endif
    mi_job_t job;
    for (;;) {
        if (xQueueReceive(s_job_q, &job, portMAX_DELAY) != pdTRUE) continue;
        s_busy = true;
        sola_ble_probe_clear_stop();
#if CONFIG_PM_ENABLE
        if (pm_cpu) esp_pm_lock_acquire(pm_cpu);
        if (pm_sleep) esp_pm_lock_acquire(pm_sleep);
#endif
        run_mi_job(&job);
        memset(&job, 0, sizeof(job)); // wipe key copy from RAM
#if CONFIG_PM_ENABLE
        if (pm_sleep) esp_pm_lock_release(pm_sleep);
        if (pm_cpu) esp_pm_lock_release(pm_cpu);
#endif
        s_busy = false;
    }
}

static bool ensure_mi_worker(void) {
    if (s_worker && s_rx_slots && s_job_q && s_op_mutex && s_done && s_rx_mutex && s_rx_sem) {
        return true;
    }
    if (s_init_mutex) xSemaphoreTake(s_init_mutex, portMAX_DELAY);
    if (!s_op_mutex) s_op_mutex = xSemaphoreCreateMutex();
    if (!s_done) s_done = xSemaphoreCreateBinary();
    if (!s_job_q) {
        s_job_q = xQueueCreateWithCaps(4, sizeof(mi_job_t),
                                       MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_job_q) s_job_q = xQueueCreate(4, sizeof(mi_job_t));
    }
    if (!s_rx_mutex) s_rx_mutex = xSemaphoreCreateMutex();
    if (!s_rx_sem) s_rx_sem = xSemaphoreCreateBinary();
    if (!s_rx_slots) {
        s_rx_slots = heap_caps_calloc(NOTIFY_Q_LEN, sizeof(mi_notify_t),
                                      MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    bool ok = s_op_mutex && s_done && s_job_q && s_rx_mutex && s_rx_sem && s_rx_slots;
    if (ok && !s_worker) {
        if (xTaskCreateWithCaps(mi_worker_task, "sola_mi", 12288, NULL, 4,
                                &s_worker, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) != pdPASS) {
            ok = false;
        }
    }
    if (s_init_mutex) xSemaphoreGive(s_init_mutex);
    return ok;
}

// PSRAM-safe: reads saved peer + auth key strictly from RAM cache (never NVS).
static bool queue_cached_mi_job(mi_job_t *job_in, const char **err_code_out,
                                const char **err_msg_out) {
    if (!job_in) return false;
    bool has_peer = false, has_key = false;
    mi_saved_peer_t peer = {0};
    uint8_t key[16] = {0};
    portENTER_CRITICAL(&s_cache_mux);
    has_peer = s_cached_has_peer;
    if (has_peer) peer = s_cached_peer;
    has_key = s_cached_has_key;
    if (has_key) memcpy(key, s_cached_key, 16);
    portEXIT_CRITICAL(&s_cache_mux);

    if (!has_peer) {
        memset(key, 0, sizeof(key));
        if (err_code_out) *err_code_out = "not_configured";
        if (err_msg_out) *err_msg_out = "no paired band saved; run sola.mi.savepeer first";
        return false;
    }
    if (!has_key) {
        memset(key, 0, sizeof(key));
        if (err_code_out) *err_code_out = "not_configured";
        if (err_msg_out) *err_msg_out = "band auth key not provisioned in NVS";
        return false;
    }

    memcpy(job_in->addr, peer.addr, 6);
    job_in->addr_type = peer.addr_type;
    snprintf(job_in->name, sizeof(job_in->name), "(saved)");
    job_in->has_key = true;
    memcpy(job_in->auth_key, key, 16);
    memset(key, 0, sizeof(key));

    if (!ensure_mi_worker()) {
        memset(job_in->auth_key, 0, sizeof(job_in->auth_key));
        if (err_code_out) *err_code_out = "out_of_memory";
        if (err_msg_out) *err_msg_out = "failed to start BLE band worker";
        return false;
    }
    if (xQueueSend(s_job_q, job_in, 0) != pdTRUE) {
        memset(job_in->auth_key, 0, sizeof(job_in->auth_key));
        if (err_code_out) *err_code_out = "busy";
        if (err_msg_out) *err_msg_out = "band command queue is full; try again shortly";
        return false;
    }
    memset(job_in->auth_key, 0, sizeof(job_in->auth_key));
    return true;
}

static bool queue_mi_job(mi_cmd_type_t type, const char *arg, int default_secs) {
    if (s_busy) {
        printf("@sola.mi err busy\n");
        fflush(stdout);
        return true;
    }
    int secs = default_secs;
    const char *comma = strchr(arg, ',');
    if (comma) secs = atoi(comma + 1);

    mi_job_t job = {.type = type, .secs = secs};
    if (strncmp(arg, "saved", 5) == 0 && (arg[5] == '\0' || arg[5] == ',')) {
        mi_saved_peer_t p = {0};
        if (!nvs_load_peer(&p)) {
            printf("@sola.mi err no_saved_peer_use_sola_mi_savepeer\n");
            fflush(stdout);
            return true;
        }
        memcpy(job.addr, p.addr, 6);
        job.addr_type = p.addr_type;
        snprintf(job.name, sizeof(job.name), "(saved)");
    } else {
        int idx = -1;
        if (strncmp(arg, "auto", 4) == 0 && (arg[4] == '\0' || arg[4] == ',')) {
            idx = sola_ble_probe_find_mi_idx();
        } else {
            idx = atoi(arg);
        }
        if (!sola_ble_probe_get_dev(idx, job.addr, &job.addr_type, job.name)) {
            printf("@sola.mi err no_target_run_sola_ble_scan_first idx=%d\n", idx);
            fflush(stdout);
            return true;
        }
    }
    // Load key on serial_task (internal stack) so PSRAM worker never touches NVS
    job.has_key = nvs_load_key(job.auth_key);

    if (!ensure_mi_worker()) {
        memset(&job, 0, sizeof(job));
        printf("@sola.mi err worker_init_failed\n");
        fflush(stdout);
        return true;
    }
    if (xQueueSend(s_job_q, &job, 0) != pdTRUE) {
        printf("@sola.mi err busy\n");
        fflush(stdout);
    }
    memset(&job, 0, sizeof(job));
    return true;
}

// ---- Capabilities Registry (mi_band) ---------------------------------------

#if CONFIG_CAPABILITIES_REGISTRY
static const capability_field_t s_mi_band_fields[] = {
    {"heart_rate", "bpm", 30.0f, 220.0f},
    {"battery", "%", 0.0f, 100.0f},
    {"charging", "", 0.0f, 1.0f},
    {"age_s", "s", 0.0f, 86400.0f},
};

static const capability_field_t s_mi_band_vib_params[] = {
    {"duration_s", "s", 1.0f, 15.0f},
};

static const capability_action_t s_mi_band_actions[] = {
    {"read_hr", "Silently connect to the paired band and refresh heart rate and battery",
     NULL, 0, false},
    {"vibrate", "Vibrate the paired band (duration_s 1-15, default 3)",
     s_mi_band_vib_params, 1, false},
    {"notify", "Push a notification card to the paired band (text is 'Title|Message' or message)",
     NULL, 0, true},
};

static int mi_band_cap_read(const capability_t *dev, float *values) {
    (void)dev;
    if (!values) return -1;
    mi_last_reading_t snap;
    portENTER_CRITICAL(&s_cache_mux);
    snap = s_last_reading;
    portEXIT_CRITICAL(&s_cache_mux);
    if (!snap.valid) return -1;
    uint32_t age_ms = now_ms() - snap.uptime_ms;
    values[0] = (float)snap.bpm;
    values[1] = snap.has_battery ? (float)snap.battery_pct : -1.0f;
    values[2] = (snap.has_battery && snap.charging) ? 1.0f : 0.0f;
    values[3] = (float)age_ms / 1000.0f;
    return 4;
}

static int mi_band_cap_call(const capability_t *dev, int action,
                            const float *params, int n_params, const char *text) {
    (void)dev;
    mi_job_t job = {0};
    if (action == 0) {
        job.type = MI_CMD_HR;
        job.secs = 25;
    } else if (action == 1) {
        job.type = MI_CMD_VIBRATE;
        int secs = (params && n_params >= 1 && params[0] >= 1.0f) ? (int)params[0] : 3;
        if (secs > 15) secs = 15;
        job.secs = secs;
    } else if (action == 2) {
        if (!text || !text[0]) return -1;
        job.type = MI_CMD_NOTIFY;
        copy_utf8_trunc(job.notify_app, sizeof(job.notify_app), "Muse");
        const char *sep = strchr(text, '|');
        if (sep) {
            size_t tlen = (size_t)(sep - text);
            char tbuf[64];
            if (tlen >= sizeof(tbuf)) tlen = sizeof(tbuf) - 1;
            memcpy(tbuf, text, tlen);
            tbuf[tlen] = '\0';
            copy_utf8_trunc(job.notify_title, sizeof(job.notify_title), tbuf[0] ? tbuf : "Muse");
            copy_utf8_trunc(job.notify_body, sizeof(job.notify_body), sep + 1);
        } else {
            copy_utf8_trunc(job.notify_title, sizeof(job.notify_title), "Muse");
            copy_utf8_trunc(job.notify_body, sizeof(job.notify_body), text);
        }
    } else {
        return -1;
    }
    return queue_cached_mi_job(&job, NULL, NULL) ? 0 : -1;
}

static const capability_t s_mi_band_cap = {
    .name = "mi_band",
    .desc = "Paired Xiaomi Smart Band over BLE V2 (silent live heart rate, battery, notifications, vibration)",
    .fields = s_mi_band_fields,
    .n_fields = 4,
    .rate = 0,
    .actions = s_mi_band_actions,
    .n_actions = 3,
    .events = NULL,
    .n_events = 0,
    .read = mi_band_cap_read,
    .start = NULL,
    .stop = NULL,
    .call = mi_band_cap_call,
    .ctx = NULL,
};
#endif

// ---- Public Boot Init & Muse Cloud Commands --------------------------------

bool sola_mi_ble_is_saved_peer(const uint8_t addr[6], uint8_t addr_type) {
    if (!addr) return false;
    bool match = false;
    portENTER_CRITICAL(&s_cache_mux);
    if (s_cached_has_peer && s_cached_peer.addr_type == addr_type &&
        memcmp(s_cached_peer.addr, addr, 6) == 0) {
        match = true;
    }
    portEXIT_CRITICAL(&s_cache_mux);
    return match;
}

void sola_mi_ble_init(void) {
    if (!s_init_mutex) s_init_mutex = xSemaphoreCreateMutex();
    if (!s_op_mutex) s_op_mutex = xSemaphoreCreateMutex();
    if (!s_done) s_done = xSemaphoreCreateBinary();
    if (!s_rx_mutex) s_rx_mutex = xSemaphoreCreateMutex();
    if (!s_rx_sem) s_rx_sem = xSemaphoreCreateBinary();
    if (!s_job_q) {
        s_job_q = xQueueCreateWithCaps(4, sizeof(mi_job_t),
                                       MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_job_q) s_job_q = xQueueCreate(4, sizeof(mi_job_t));
    }
    cache_refresh_from_nvs();
    bool hp = false, hk = false;
    portENTER_CRITICAL(&s_cache_mux);
    hp = s_cached_has_peer;
    hk = s_cached_has_key;
    portEXIT_CRITICAL(&s_cache_mux);
    ESP_LOGI(TAG, "init: peer=%d key=%d", hp ? 1 : 0, hk ? 1 : 0);
#if CONFIG_CAPABILITIES_REGISTRY
    (void)capabilities_registry_register(&s_mi_band_cap);
#endif
}

static cJSON *mi_param_obj(const char *type, const char *desc) {
    cJSON *p = cJSON_CreateObject();
    if (!p) return NULL;
    cJSON_AddStringToObject(p, "type", type);
    if (desc) cJSON_AddStringToObject(p, "description", desc);
    return p;
}

static void mi_add_cmd(cJSON *commands, const char *name, const char *desc,
                       cJSON *required, cJSON *optional, int timeout_ms) {
    cJSON *cmd = cJSON_CreateObject();
    if (!cmd) {
        cJSON_Delete(required);
        cJSON_Delete(optional);
        return;
    }
    cJSON_AddStringToObject(cmd, "description", desc);
    cJSON_AddItemToObject(cmd, "required", required ? required : cJSON_CreateObject());
    cJSON_AddItemToObject(cmd, "optional", optional ? optional : cJSON_CreateObject());
    if (timeout_ms > 0) cJSON_AddNumberToObject(cmd, "timeout_ms", (double)timeout_ms);
    cJSON_AddItemToObject(commands, name, cmd);
}

void sola_mi_ble_register_commands(cJSON *commands) {
    if (!commands) return;
    {
        cJSON *opt = cJSON_CreateObject();
        cJSON_AddItemToObject(opt, "timeout_s",
                              mi_param_obj("integer", "Wait seconds for live HR (5-45, default 25)."));
        cJSON_AddItemToObject(opt, "include_history",
                              mi_param_obj("boolean", "Also fetch read-only per-minute HR summary (default false)."));
        mi_add_cmd(commands, "band.read_heart_rate",
                   "Silently reconnect to the paired Xiaomi Smart Band (no watch popup), "
                   "read live heart rate and battery, and optionally read-only HR history.",
                   NULL, opt, 50000);
    }
    {
        cJSON *opt = cJSON_CreateObject();
        cJSON_AddItemToObject(opt, "timeout_s",
                              mi_param_obj("integer", "Download timeout in seconds (10-60, default 30)."));
        mi_add_cmd(commands, "band.read_sleep_history",
                   "Silently reconnect to the paired Xiaomi Smart Band (read-only, no ACK), "
                   "stream the latest sleep_details v6 record in chunks to microSD, verify length/CRC, "
                   "and return bedtime, wake-up time, total sleep duration (Beijing Time +08:00), stages, and file ID.",
                   NULL, opt, 60000);
    }
    mi_add_cmd(commands, "band.status",
               "Return paired Xiaomi Smart Band readiness and latest cached HR/battery without waking BLE.",
               NULL, NULL, 0);
    {
        cJSON *req = cJSON_CreateObject();
        cJSON_AddItemToObject(req, "message",
                              mi_param_obj("string", "Notification body text (UTF-8/Chinese supported)."));
        cJSON *opt = cJSON_CreateObject();
        cJSON_AddItemToObject(opt, "title",
                              mi_param_obj("string", "Notification heading (default 'Muse')."));
        cJSON_AddItemToObject(opt, "app",
                              mi_param_obj("string", "Sender label (default 'Muse')."));
        mi_add_cmd(commands, "band.notify",
                   "Silently reconnect to the paired Xiaomi Smart Band and push a notification card.",
                   req, opt, 30000);
    }
    {
        cJSON *opt = cJSON_CreateObject();
        cJSON_AddItemToObject(opt, "duration_s",
                              mi_param_obj("integer", "Vibration duration in seconds (1-15, default 3)."));
        mi_add_cmd(commands, "band.vibrate",
                   "Silently reconnect to the paired Xiaomi Smart Band and vibrate it to alert or wake the wearer.",
                   NULL, opt, 35000);
    }
}

bool sola_mi_ble_handles_command(const char *command) {
    if (!command) return false;
    return strcmp(command, "band.read_heart_rate") == 0 ||
           strcmp(command, "band.read_sleep_history") == 0 ||
           strcmp(command, "band.status") == 0 ||
           strcmp(command, "band.notify") == 0 ||
           strcmp(command, "band.vibrate") == 0;
}

cJSON *sola_mi_ble_ws_command(const char *command, cJSON *params,
                              const char *request_id,
                              noise_ctrl_session_generation_t session_generation) {
    if (!command) return mi_err_json("invalid_params", "missing command");

    if (strcmp(command, "band.status") == 0) {
        bool hp = false, hk = false;
        mi_saved_peer_t peer = {0};
        mi_last_reading_t snap = {0};
        portENTER_CRITICAL(&s_cache_mux);
        hp = s_cached_has_peer;
        if (hp) peer = s_cached_peer;
        hk = s_cached_has_key;
        snap = s_last_reading;
        portEXIT_CRITICAL(&s_cache_mux);

        cJSON *res = cJSON_CreateObject();
        cJSON *pay = cJSON_CreateObject();
        if (!res || !pay) { cJSON_Delete(res); cJSON_Delete(pay); return NULL; }
        cJSON_AddBoolToObject(res, "ok", true);
        cJSON_AddBoolToObject(pay, "configured", hp && hk);
        cJSON_AddBoolToObject(pay, "has_peer", hp);
        cJSON_AddBoolToObject(pay, "has_key", hk);
        cJSON_AddBoolToObject(pay, "busy", s_busy);
        if (hp) {
            char maddr[20];
            format_masked_addr(peer.addr, maddr);
            cJSON_AddStringToObject(pay, "peer_masked", maddr);
        }
        if (snap.valid) {
            cJSON *lr = cJSON_AddObjectToObject(pay, "last_reading");
            if (lr) {
                char iso[40];
                sola_ble_probe_format_iso8601(snap.received_unix_ms, iso, sizeof(iso));
                uint32_t age_s = (now_ms() - snap.uptime_ms) / 1000U;
                cJSON_AddNumberToObject(lr, "bpm", (double)snap.bpm);
                cJSON_AddStringToObject(lr, "received_at", iso);
                cJSON_AddNumberToObject(lr, "age_seconds", (double)age_s);
                cJSON_AddBoolToObject(lr, "measured_at_provided", false);
                cJSON_AddNumberToObject(lr, "steps", (double)snap.steps);
                cJSON_AddNumberToObject(lr, "calories", (double)snap.calories);
                if (snap.has_battery) {
                    cJSON_AddNumberToObject(lr, "battery_pct", (double)snap.battery_pct);
                    cJSON_AddBoolToObject(lr, "charging", snap.charging);
                }
                cJSON_AddStringToObject(lr, "sleep_stage", "unknown");
                if (snap.has_history) {
                    cJSON *hist = cJSON_AddObjectToObject(lr, "history");
                    if (hist) {
                        char miso[40];
                        sola_ble_probe_format_iso8601((int64_t)snap.history_measured_s * 1000LL,
                                                      miso, sizeof(miso));
                        cJSON_AddNumberToObject(hist, "bpm", (double)snap.history_bpm);
                        cJSON_AddStringToObject(hist, "measured_at", miso);
                        cJSON_AddBoolToObject(hist, "measured_at_provided", true);
                        cJSON_AddNumberToObject(hist, "min_bpm", (double)snap.history_min_bpm);
                        cJSON_AddNumberToObject(hist, "max_bpm", (double)snap.history_max_bpm);
                        cJSON_AddNumberToObject(hist, "valid_hr_count", (double)snap.history_valid_count);
                    }
                }
            }
        }
        cJSON_AddItemToObject(res, "payload", pay);
        return res;
    }

    mi_job_t job = {0};
    job.ws_reply = true;
    job.ws_gen = session_generation;
    if (request_id) {
        strncpy(job.ws_req_id, request_id, sizeof(job.ws_req_id) - 1);
    }

    if (strcmp(command, "band.read_heart_rate") == 0) {
        job.type = MI_CMD_HR;
        job.secs = 25;
        if (params) {
            cJSON *t = cJSON_GetObjectItem(params, "timeout_s");
            if (cJSON_IsNumber(t)) job.secs = t->valueint;
            cJSON *h = cJSON_GetObjectItem(params, "include_history");
            if (cJSON_IsBool(h)) job.include_history = cJSON_IsTrue(h);
        }
    } else if (strcmp(command, "band.read_sleep_history") == 0) {
        job.type = MI_CMD_SLEEP;
        job.secs = 30;
        if (params) {
            cJSON *t = cJSON_GetObjectItem(params, "timeout_s");
            if (cJSON_IsNumber(t)) job.secs = t->valueint;
        }
    } else if (strcmp(command, "band.notify") == 0) {
        cJSON *msg = params ? cJSON_GetObjectItem(params, "message") : NULL;
        if (!cJSON_IsString(msg) || !msg->valuestring || !msg->valuestring[0]) {
            return mi_err_json("missing_param", "message is required");
        }
        cJSON *title = cJSON_GetObjectItem(params, "title");
        cJSON *app = cJSON_GetObjectItem(params, "app");
        job.type = MI_CMD_NOTIFY;
        copy_utf8_trunc(job.notify_app, sizeof(job.notify_app),
                        (cJSON_IsString(app) && app->valuestring && app->valuestring[0])
                            ? app->valuestring : "Muse");
        copy_utf8_trunc(job.notify_title, sizeof(job.notify_title),
                        (cJSON_IsString(title) && title->valuestring && title->valuestring[0])
                            ? title->valuestring : "Muse");
        copy_utf8_trunc(job.notify_body, sizeof(job.notify_body), msg->valuestring);
    } else if (strcmp(command, "band.vibrate") == 0) {
        job.type = MI_CMD_VIBRATE;
        job.secs = 3;
        if (params) {
            cJSON *d = cJSON_GetObjectItem(params, "duration_s");
            if (cJSON_IsNumber(d)) job.secs = d->valueint;
        }
    } else {
        return mi_err_json("unsupported", "unsupported band command");
    }

    const char *ec = NULL, *em = NULL;
    if (!queue_cached_mi_job(&job, &ec, &em)) {
        return mi_err_json(ec ? ec : "band_error", em ? em : "failed to queue band command");
    }
    cJSON *async = cJSON_CreateObject();
    if (!async) return mi_err_json("out_of_memory", "failed to allocate async marker");
    cJSON_AddBoolToObject(async, "_async", true);
    return async;
}

bool sola_mi_ble_console(const char *line) {
    if (!line || strncmp(line, "sola.mi", 7) != 0) return false;

    if (strcmp(line, "sola.mi.selftest") == 0) {
        run_selftest();
        return true;
    }

    if (strcmp(line, "sola.mi.key?") == 0) {
        uint8_t key[16] = {0};
        bool ok = nvs_load_key(key);
        if (ok) {
            char fp[17];
            key_fp_hex(key, fp);
            memset(key, 0, sizeof(key));
            printf("@sola.mi key present=1 fp=%s\n", fp);
        } else {
            printf("@sola.mi key present=0\n");
        }
        fflush(stdout);
        return true;
    }

    if (strncmp(line, "sola.mi.setkey=", 15) == 0) {
        uint8_t key[16] = {0};
        if (!parse_hex_bytes(line + 15, key, 16)) {
            printf("@sola.mi err invalid_key_need_32_hex_chars\n");
            fflush(stdout);
            return true;
        }
        bool ok = nvs_save_key(key);
        char fp[17];
        key_fp_hex(key, fp);
        memset(key, 0, sizeof(key));
        if (ok) {
            cache_refresh_from_nvs();
            printf("@sola.mi key_saved fp=%s\n", fp);
        } else {
            printf("@sola.mi err nvs_save_failed\n");
        }
        fflush(stdout);
        return true;
    }

    if (strcmp(line, "sola.mi.clearkey") == 0) {
        bool ok = nvs_clear_key();
        if (ok) cache_refresh_from_nvs();
        printf("@sola.mi %s\n", ok ? "key_cleared" : "err nvs_clear_failed");
        fflush(stdout);
        return true;
    }

    if (strcmp(line, "sola.mi.peer?") == 0) {
        mi_saved_peer_t p = {0};
        if (nvs_load_peer(&p)) {
            char maddr[20];
            format_masked_addr(p.addr, maddr);
            struct ble_store_key_sec sk = {0};
            struct ble_store_value_sec sv = {0};
            sk.peer_addr.type = p.addr_type;
            memcpy(sk.peer_addr.val, p.addr, 6);
            int brc = ble_store_read_peer_sec(&sk, &sv);
            printf("@sola.mi peer present=1 addr=%s type=%u bonded=%d ltk=%d sc=%d auth=%d\n",
                   maddr, p.addr_type, brc == 0 ? 1 : 0,
                   (brc == 0 && sv.ltk_present) ? 1 : 0,
                   (brc == 0 && sv.sc) ? 1 : 0,
                   (brc == 0 && sv.authenticated) ? 1 : 0);
        } else {
            printf("@sola.mi peer present=0\n");
        }
        fflush(stdout);
        return true;
    }

    if (strncmp(line, "sola.mi.savepeer=", 17) == 0) {
        const char *arg = line + 17;
        int idx = (strcmp(arg, "auto") == 0) ? sola_ble_probe_find_mi_idx() : atoi(arg);
        uint8_t addr[6];
        uint8_t atype = 0;
        char name[32];
        if (!sola_ble_probe_get_dev(idx, addr, &atype, name)) {
            printf("@sola.mi err no_target_run_sola_ble_scan_first idx=%d\n", idx);
            fflush(stdout);
            return true;
        }
        if (nvs_save_peer(addr, atype)) {
            cache_refresh_from_nvs();
            char maddr[20];
            format_masked_addr(addr, maddr);
            printf("@sola.mi peer_saved addr=%s type=%u\n", maddr, atype);
        } else {
            printf("@sola.mi err nvs_peer_save_failed\n");
        }
        fflush(stdout);
        return true;
    }

    if (strcmp(line, "sola.mi.clearpeer") == 0) {
        bool ok = nvs_clear_peer();
        if (ok) cache_refresh_from_nvs();
        printf("@sola.mi %s\n", ok ? "peer_cleared" : "err nvs_peer_clear_failed");
        fflush(stdout);
        return true;
    }

    if (strcmp(line, "sola.mi.forgetbond") == 0) {
        mi_saved_peer_t p = {0};
        if (!nvs_load_peer(&p)) {
            printf("@sola.mi err no_saved_peer\n");
        } else {
            ble_addr_t ba = {.type = p.addr_type};
            memcpy(ba.val, p.addr, 6);
            int rc = ble_store_util_delete_peer(&ba);
            char maddr[20];
            format_masked_addr(p.addr, maddr);
            printf("@sola.mi bond_deleted addr=%s rc=%d\n", maddr, rc);
        }
        fflush(stdout);
        return true;
    }

    if (strncmp(line, "sola.mi.notify=", 15) == 0) {
        const char *arg = line + 15;
        if (!arg[0]) {
            printf("@sola.mi err notify_empty\n");
            fflush(stdout);
            return true;
        }
        mi_job_t job = {.type = MI_CMD_NOTIFY, .ws_print_only = true};
        copy_utf8_trunc(job.notify_app, sizeof(job.notify_app), "Muse");
        const char *sep = strchr(arg, '|');
        if (sep) {
            size_t tlen = (size_t)(sep - arg);
            char tbuf[64];
            if (tlen >= sizeof(tbuf)) tlen = sizeof(tbuf) - 1;
            memcpy(tbuf, arg, tlen);
            tbuf[tlen] = '\0';
            copy_utf8_trunc(job.notify_title, sizeof(job.notify_title), tbuf[0] ? tbuf : "Muse");
            copy_utf8_trunc(job.notify_body, sizeof(job.notify_body), sep + 1);
        } else {
            copy_utf8_trunc(job.notify_title, sizeof(job.notify_title), "Muse");
            copy_utf8_trunc(job.notify_body, sizeof(job.notify_body), arg);
        }
        const char *ec = NULL, *em = NULL;
        if (!queue_cached_mi_job(&job, &ec, &em)) {
            printf("@sola.mi err %s %s\n", ec ? ec : "notify_failed", em ? em : "");
            fflush(stdout);
        }
        return true;
    }

    if (strcmp(line, "sola.mi.vibrate") == 0 || strncmp(line, "sola.mi.vibrate=", 16) == 0) {
        int secs = 3;
        if (line[15] == '=') secs = atoi(line + 16);
        mi_job_t job = {.type = MI_CMD_VIBRATE, .secs = secs, .ws_print_only = true};
        const char *ec = NULL, *em = NULL;
        if (!queue_cached_mi_job(&job, &ec, &em)) {
            printf("@sola.mi err %s %s\n", ec ? ec : "vibrate_failed", em ? em : "");
            fflush(stdout);
        }
        return true;
    }

    if (strcmp(line, "sola.mi.wstest") == 0 || strncmp(line, "sola.mi.wstest=", 15) == 0) {
        bool inc_hist = (line[14] == '=' && atoi(line + 15) != 0);
        mi_job_t job = {
            .type = MI_CMD_HR,
            .secs = 25,
            .include_history = inc_hist,
            .ws_print_only = true,
        };
        const char *ec = NULL, *em = NULL;
        if (!queue_cached_mi_job(&job, &ec, &em)) {
            printf("@sola.mi err %s %s\n", ec ? ec : "wstest_failed", em ? em : "");
            fflush(stdout);
        }
        return true;
    }

    if (strcmp(line, "sola.mi.sleep") == 0 || strncmp(line, "sola.mi.sleep=", 14) == 0) {
        uint16_t abort_n = 0;
        if (line[13] == '=') {
            int v = atoi(line + 14);
            if (v > 0 && v < 65535) abort_n = (uint16_t)v;
        }
        mi_job_t job = {
            .type = MI_CMD_SLEEP,
            .secs = 30,
            .test_abort_after_chunks = abort_n,
            .ws_print_only = true,
        };
        const char *ec = NULL, *em = NULL;
        if (!queue_cached_mi_job(&job, &ec, &em)) {
            printf("@sola.mi err %s %s\n", ec ? ec : "sleep_failed", em ? em : "");
            fflush(stdout);
        }
        return true;
    }

    if (strcmp(line, "sola.mi.sleep.ls") == 0 || strcmp(line, "sola.mi.sd.ls") == 0) {
        bool root = (strcmp(line, "sola.mi.sd.ls") == 0);
        const char *mnt = NULL;
        esp_err_t err = sola_sd_acquire(&mnt);
        if (err != ESP_OK) {
            printf("@sola.mi sd_ls err=%s\n", esp_err_to_name(err));
            fflush(stdout);
            return true;
        }
        char dirp[64];
        if (root) snprintf(dirp, sizeof(dirp), "%s", mnt ? mnt : SOLA_SD_MOUNT);
        else snprintf(dirp, sizeof(dirp), "%s/" SOLA_SLEEP_SUBDIR, mnt ? mnt : SOLA_SD_MOUNT);
        DIR *d = opendir(dirp);
        if (!d) {
            printf("@sola.mi sd_ls dir=\"%s\" err=opendir_failed(%d)\n", dirp, errno);
        } else {
            int count = 0;
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                char full[320];
                snprintf(full, sizeof(full), "%s/%s", dirp, de->d_name);
                struct stat st;
                long sz = (stat(full, &st) == 0) ? (long)st.st_size : -1L;
                printf("@sola.mi sd_entry dir=\"%s\" name=\"%s\" bytes=%ld\n",
                       dirp, de->d_name, sz);
                count++;
            }
            closedir(d);
            printf("@sola.mi sd_ls_done dir=\"%s\" count=%d refs=%" PRIu32 "\n",
                   dirp, count, sola_sd_refcount());
        }
        sola_sd_release();
        fflush(stdout);
        return true;
    }

    if (strncmp(line, "sola.mi.sleep.dump=", 19) == 0) {
        const char *fid = line + 19;
        if (!fid[0] || strpbrk(fid, "/\\:")) {
            printf("@sola.mi err invalid_fid\n");
            fflush(stdout);
            return true;
        }
        const char *mnt = NULL;
        esp_err_t err = sola_sd_acquire(&mnt);
        if (err != ESP_OK) {
            printf("@sola.mi err sd_mount=%s\n", esp_err_to_name(err));
            fflush(stdout);
            return true;
        }
        char full[128];
        snprintf(full, sizeof(full), "%s/" SOLA_SLEEP_SUBDIR "/%s.bin",
                 mnt ? mnt : SOLA_SD_MOUNT, fid);
        FILE *fp = fopen(full, "rb");
        if (!fp) {
            printf("@sola.mi err open_failed path=\"%s\" errno=%d\n", full, errno);
        } else {
            uint8_t head[96];
            size_t n = fread(head, 1, sizeof(head), fp);
            fclose(fp);
            char hx[196];
            to_hex_lower(head, n, hx, sizeof(hx));
            sola_mi_sleep_summary_t sum;
            memset(&sum, 0, sizeof(sum));
            bool ok = sd_stream_verify_and_parse(full, 0, &sum, NULL);
            printf("@sola.mi sleep_dump id=%s ok=%d crc=%d ver=%u bytes=%" PRIu32
                   " bm=%02x%02x%02x awake=%u bed=%" PRIu32 " wake=%" PRIu32
                   " qual=%d:%u bed2=%" PRIu32 " wake2=%" PRIu32
                   " t16=%d dur=%u deep=%u light=%u rem=%u w=%u wc=%u fl=0x%02x unk=%u"
                   " t17=%d sd=%u sl=%u sr=%u sw=%u pkts=%" PRIu32 " head96=%s\n",
                   fid, ok ? 1 : 0, sum.crc_ok ? 1 : 0, sum.id.version, sum.file_bytes,
                   sum.bitmap[0], sum.bitmap[1], sum.bitmap[2], sum.is_awake,
                   sum.bedtime_s, sum.wakeup_s, sum.has_quality ? 1 : 0, sum.sleep_quality,
                   sum.bedtime2_s, sum.wakeup2_s,
                   sum.has_type16 ? 1 : 0, sum.sleep_duration_min, sum.deep_duration_min,
                   sum.light_duration_min, sum.rem_duration_min, sum.wake_duration_min,
                   sum.wake_count, sum.type16_flags, sum.unk_duration_min,
                   sum.has_type17 ? 1 : 0, sum.stage_deep_min, sum.stage_light_min,
                   sum.stage_rem_min, sum.stage_awake_min, sum.packet_count, hx);
        }
        sola_sd_release();
        fflush(stdout);
        return true;
    }

    if (strncmp(line, "sola.mi.probe=", 14) == 0) {
        return queue_mi_job(MI_CMD_PROBE, line + 14, 10);
    }

    if (strncmp(line, "sola.mi.sync=", 13) == 0) {
        return queue_mi_job(MI_CMD_SYNC, line + 13, 12);
    }

    if (strncmp(line, "sola.mi.hold=", 13) == 0) {
        return queue_mi_job(MI_CMD_HOLD, line + 13, 45);
    }

    if (strncmp(line, "sola.mi.hr=", 11) == 0) {
        return queue_mi_job(MI_CMD_HR, line + 11, 15);
    }

    if (strncmp(line, "sola.mi.bindprobe=", 18) == 0) {
        return queue_mi_job(MI_CMD_BINDPROBE, line + 18, 10);
    }

    printf("@sola.mi usage: sola.mi.selftest | sola.mi.key? | sola.mi.setkey=HEX32 | sola.mi.clearkey | sola.mi.peer? | sola.mi.savepeer=IDX|auto | sola.mi.clearpeer | sola.mi.forgetbond | sola.mi.hr=IDX|auto|saved[,SECS] | sola.mi.sync=IDX|auto|saved[,SECS] | sola.mi.hold=IDX|auto|saved[,SECS] | sola.mi.sleep[=ABORT_CHUNKS] | sola.mi.sleep.ls | sola.mi.sleep.dump=FID | sola.mi.sd.ls | sola.mi.notify=[TITLE|]MSG | sola.mi.vibrate[=SECS] | sola.mi.wstest[=1]\n");
    fflush(stdout);
    return true;
}

#endif  // CONFIG_SOLA_BLE_PROBE
