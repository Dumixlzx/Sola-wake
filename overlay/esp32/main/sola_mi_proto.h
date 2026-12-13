/*
 * Clean-room Xiaomi wearable BLE V2 protocol core (service 0xFE95, 005E RX / 005F TX).
 *
 * Implements:
 *  - A5 A5 framing + CRC-16/ARC
 *  - Minimal proto2 wire reader/writer
 *  - Crypto: HKDF-SHA256 ("miwear-auth"), AES-128-CCM (12B nonce, 4B tag),
 *            AES-128-CTR (IV = key, per-message counter reset)
 *  - Auth handshake (1/26, 1/27), System (2/1, 2/2, 2/78, 2/79),
 *    Health live stats (8/45, 8/46, 8/47), and strictly read-only
 *    activity file listing/fetching (8/1, 8/2, 8/3 + Channel 5 reassembly,
 *    CRC-32, DailyDetails v1-v4 per-minute HR decoder).
 *  - Explicitly omits 8/5 (ACK/delete) so read-only sync never erases band data.
 *
 * Portable C with pluggable HMAC-SHA256 / AES-128-ECB primitives so it can be
 * host-tested against reference vectors before running on ESP32-S3.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- Pluggable crypto primitives -------------------------------------------

typedef bool (*sola_mi_hmac_sha256_fn)(const uint8_t *key, size_t key_len,
                                       const uint8_t *msg, size_t msg_len,
                                       uint8_t out32[32]);

typedef bool (*sola_mi_aes128_ecb_fn)(const uint8_t key16[16],
                                      const uint8_t in16[16],
                                      uint8_t out16[16]);

typedef struct {
    sola_mi_hmac_sha256_fn hmac_sha256;
    sola_mi_aes128_ecb_fn aes128_ecb;
} sola_mi_crypto_ops_t;

// ---- Framing (A5 A5 | kind | seq | len_le | crc16_le | payload) ------------

#define SOLA_MI_KIND_NACK           0
#define SOLA_MI_KIND_ACK            1
#define SOLA_MI_KIND_SESSION_CONFIG 2
#define SOLA_MI_KIND_DATA           3

#define SOLA_MI_CH_PROTOBUF         1
#define SOLA_MI_CH_DATA             2
#define SOLA_MI_CH_ACTIVITY         5

#define SOLA_MI_OP_PLAIN            1
#define SOLA_MI_OP_ENCRYPTED        2

typedef struct {
    uint8_t kind;
    uint8_t seq;
    const uint8_t *payload;
    uint16_t payload_len;
} sola_mi_frame_t;

uint16_t sola_mi_crc16_arc(const uint8_t *data, size_t len);
uint32_t sola_mi_crc32_update(uint32_t state, const uint8_t *data, size_t len);
uint32_t sola_mi_crc32_ieee(const uint8_t *data, size_t len);

// Fixed START_SESSION_REQUEST payload (22 bytes).
extern const uint8_t SOLA_MI_START_SESSION_PAYLOAD[22];

// Encode a V2 frame into out[0..out_cap]. Returns encoded length, or 0 on overflow.
size_t sola_mi_frame_encode(uint8_t kind, uint8_t seq,
                            const uint8_t *payload, uint16_t payload_len,
                            uint8_t *out, size_t out_cap);

// Try to extract one complete valid frame from the front of buf[0..*buf_len].
// Shifts remaining bytes to the front of buf and updates *buf_len.
// Copies payload into payload_out[0..payload_cap].
// Returns true if a frame was extracted; false if more bytes are needed.
bool sola_mi_frame_pop(uint8_t *buf, size_t *buf_len,
                       uint8_t *kind_out, uint8_t *seq_out,
                       uint8_t *payload_out, size_t payload_cap,
                       uint16_t *payload_len_out);

// ---- Crypto ----------------------------------------------------------------

typedef struct {
    uint8_t dec_key[16];
    uint8_t enc_key[16];
    uint8_t dec_nonce[4];
    uint8_t enc_nonce[4];
} sola_mi_session_keys_t;

// HKDF-SHA256(salt = phone_nonce || watch_nonce, ikm = auth_key, info = "miwear-auth", L = 64).
bool sola_mi_derive_session_keys(const sola_mi_crypto_ops_t *ops,
                                 const uint8_t auth_key[16],
                                 const uint8_t phone_nonce[16],
                                 const uint8_t watch_nonce[16],
                                 sola_mi_session_keys_t *out_keys,
                                 uint8_t okm64_opt[64]);

// AES-128-CCM (12-byte nonce, 4-byte tag), returns pt_len + 4 on success, 0 on failure.
size_t sola_mi_ccm_encrypt(const sola_mi_crypto_ops_t *ops,
                           const uint8_t key[16], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t *out, size_t out_cap);

// AES-128-CTR with IV = key (128-bit big-endian counter, resets per message).
bool sola_mi_ctr_crypt(const sola_mi_crypto_ops_t *ops,
                       const uint8_t key[16],
                       const uint8_t *in, size_t len,
                       uint8_t *out);

// ---- Command builders (plaintext protobuf bodies) --------------------------

size_t sola_mi_build_auth_nonce(const uint8_t phone_nonce[16],
                                const char *app_device_id_opt,
                                uint8_t *out, size_t cap);

// Verifies watch_hmac against derived dec_key and builds Command{1, 27} confirm.
// Returns encoded command length, or 0 if HMAC mismatch / error.
size_t sola_mi_build_auth_confirm(const sola_mi_crypto_ops_t *ops,
                                  const uint8_t auth_key[16],
                                  const uint8_t phone_nonce[16],
                                  const uint8_t watch_nonce[16],
                                  const uint8_t watch_hmac[32],
                                  const char *device_name,
                                  sola_mi_session_keys_t *out_keys,
                                  uint8_t *out, size_t cap);

size_t sola_mi_build_simple_cmd(uint32_t type, uint32_t subtype, uint8_t *out, size_t cap);
size_t sola_mi_build_activity_today(uint8_t *out, size_t cap);
size_t sola_mi_build_activity_past(uint8_t *out, size_t cap);
size_t sola_mi_build_activity_fetch(const uint8_t file_id[7], uint8_t *out, size_t cap);

// Command{2, 18, system(4).findDevice(5)}: start=true vibrates band, false stops.
size_t sola_mi_build_find_band(bool start, uint8_t *out, size_t cap);

// Command{7, 0}: push a custom notification card (UTF-8 title & body) to the band.
// ts_compact must be "YYYYMMDDTHHMMSS" (15 ASCII chars).
size_t sola_mi_build_notify(uint32_t id, const char *app_name,
                            const char *title, const char *body,
                            const char *ts_compact,
                            uint8_t *out, size_t cap);

// Read-only Step 1 bind probe: Command{1, 17, Account{11: BindStartV2{1: false, 2: hash16}}}.
size_t sola_mi_build_bind_start(const uint8_t user_id_md5[16], const char *device_name_opt,
                                uint8_t *out, size_t cap);

typedef struct {
    bool has_error;
    uint32_t error_code;
    bool has_info;
    uint32_t verify_mode; // 1 = SERVER_PSK, 2 = APP_LOCAL
    uint32_t oob_mode;    // 0 = NO_OOB, 1 = NUMCMP, 2 = DYNAMIC_CODE, 3 = BUTTON_CONFIRM
    char model[40];
} sola_mi_bind_info_t;

// Parse Command{1, 17} reply (never exposes raw MAC, serial, or DID).
bool sola_mi_parse_bind_reply(const uint8_t *pb, size_t len, sola_mi_bind_info_t *out);

// ---- Command parsers -------------------------------------------------------

typedef struct {
    uint32_t type;
    uint32_t subtype;
    bool has_status;
    uint32_t status;
} sola_mi_cmd_hdr_t;

bool sola_mi_parse_cmd_hdr(const uint8_t *pb, size_t len, sola_mi_cmd_hdr_t *out);

// Parse Command{1, 26} deviceVerify -> watch_nonce(16) and watch_hmac(32).
bool sola_mi_parse_device_verify(const uint8_t *pb, size_t len,
                                 uint8_t watch_nonce[16], uint8_t watch_hmac[32]);

typedef struct {
    bool has_level;
    uint32_t level;
    bool has_state;
    uint32_t state;      // 1 = charging, 2/3 = not charging
} sola_mi_battery_t;

bool sola_mi_parse_battery(const uint8_t *pb, size_t len, sola_mi_battery_t *out);

typedef struct {
    char model[40];
    char firmware[40];
    char serial_masked[24];
} sola_mi_device_info_t;

bool sola_mi_parse_device_info(const uint8_t *pb, size_t len, sola_mi_device_info_t *out);

typedef struct {
    uint32_t steps;
    uint32_t calories;
    uint32_t distance;
    uint32_t heart_rate;
    uint32_t intensity;
    uint32_t standing_hours;
} sola_mi_live_stats_t;

bool sola_mi_parse_live_stats(const uint8_t *pb, size_t len, sola_mi_live_stats_t *out);

typedef struct {
    bool present;
    bool has_f1; uint32_t f1;
    bool has_f2; uint32_t f2;
    bool has_f3; uint32_t f3;
    bool has_f4; uint32_t f4;
    bool has_f5; uint32_t f5_type; uint32_t f5_state;
} sola_mi_state_msg_t;

// Parse Command{2, 78} system(4).basicDeviceState(48)
bool sola_mi_parse_basic_state_78(const uint8_t *pb, size_t len, sola_mi_state_msg_t *out);
// Parse Command{2, 79} system(4).deviceState(49)
bool sola_mi_parse_pushed_state_79(const uint8_t *pb, size_t len, sola_mi_state_msg_t *out);

// Parse Command{8, 1|2} health(10).activityRequestFileIds(2) -> returns count of 7-byte IDs.
size_t sola_mi_parse_file_ids(const uint8_t *pb, size_t len,
                              uint8_t (*out_ids)[7], size_t max_ids);

// ---- Activity File ID & DailyDetails (v1-v4) decoder -----------------------

typedef struct {
    uint8_t raw[7];
    uint32_t ts;
    int8_t tz_q15;       // 15-minute blocks
    uint8_t version;
    uint8_t type;        // 0 = ACTIVITY, 1 = SPORTS
    uint8_t subtype;     // 0x00 DAILY, 0x03 SLEEP_STAGES, 0x06 MANUAL, 0x08 SLEEP
    uint8_t detail_type; // 0 = DETAILS, 1 = SUMMARY, 2 = GPS
} sola_mi_file_id_t;

void sola_mi_decode_file_id(const uint8_t raw[7], sola_mi_file_id_t *out);
const char *sola_mi_file_kind_name(const sola_mi_file_id_t *id);

typedef struct {
    uint32_t measured_at_s;
    uint8_t bpm;
    uint16_t steps;
    uint8_t spo2;
    uint8_t stress;
} sola_mi_daily_hr_sample_t;

typedef struct {
    bool crc_ok;
    sola_mi_file_id_t id;
    uint32_t total_minutes;
    uint32_t valid_hr_count;
    uint8_t min_bpm;
    uint8_t max_bpm;
    sola_mi_daily_hr_sample_t first_valid;
    sola_mi_daily_hr_sample_t last_valid;
} sola_mi_daily_summary_t;

// Verify CRC-32 and parse DailyDetails (type=0, subtype=0, detail=0, v1..v4).
bool sola_mi_parse_daily_details(const uint8_t *file_data, size_t file_len,
                                 sola_mi_daily_summary_t *out);

// ---- Streaming SleepDetails v6 (type=0, subtype=0x08) parser ---------------

typedef struct {
    bool crc_ok;
    bool supported_version;
    bool parsed_ok;
    sola_mi_file_id_t id;
    uint32_t file_bytes;
    uint32_t expected_crc;
    uint32_t actual_crc;
    uint8_t pad_byte;
    uint8_t bitmap[3];

    // Fixed header fields (UTC Unix seconds)
    uint8_t is_awake;
    uint32_t bedtime_s;
    uint32_t wakeup_s;
    bool has_quality;
    uint8_t sleep_quality;
    bool has_times2;
    uint32_t bedtime2_s;
    uint32_t wakeup2_s;

    // Last type-16 summary packet (minutes, big-endian)
    bool has_type16;
    int64_t type16_ts;
    uint8_t sleep_index;
    uint8_t wake_count;
    uint16_t sleep_duration_min;
    uint16_t wake_duration_min;
    uint16_t light_duration_min;
    uint16_t rem_duration_min;
    uint16_t deep_duration_min;
    uint8_t type16_flags;
    uint8_t unk_duration_min;

    // Last type-17 stage breakdown (for cross-check with type-16)
    bool has_type17;
    int64_t type17_ts;
    uint16_t stage_entries;
    uint16_t stage_deep_min;
    uint16_t stage_light_min;
    uint16_t stage_rem_min;
    uint16_t stage_awake_min;

    uint32_t packet_count;
} sola_mi_sleep_summary_t;

typedef struct {
    uint32_t crc_state;
    uint32_t total_len;
    uint8_t tail4[4];
    uint8_t tail_len;
    uint8_t head[128];
    uint8_t head_len;

    // Streaming FB FA FC FF packet scanner over body bytes [8 .. total_len-5]
    uint32_t body_off;
    uint8_t scan_state;    // 0=sync, 1=hdr, 2=cap16, 3=cap17, 4=skip
    uint8_t magic[4];
    uint8_t pkt_hdr[17];
    uint8_t hdr_pos;
    uint8_t pkt_type;
    int64_t pkt_ts;
    uint32_t pay_rem;

    uint8_t t16_buf[16];
    uint8_t t16_pos;

    uint8_t t17_hi;
    bool t17_have_hi;
    uint16_t cur17_entries;
    uint16_t cur17_deep;
    uint16_t cur17_light;
    uint16_t cur17_rem;
    uint16_t cur17_awake;

    sola_mi_sleep_summary_t out;
} sola_mi_sleep_parser_t;

void sola_mi_sleep_init(sola_mi_sleep_parser_t *p);
void sola_mi_sleep_feed(sola_mi_sleep_parser_t *p, const uint8_t *data, size_t len);
// Finalizes CRC-32 and v6 header/summary parsing.
// Returns true iff CRC matches, version==6, and bedtime/wakeup are valid.
// Even on false, *out is populated with crc_ok, id, file_bytes, supported_version, etc.
bool sola_mi_sleep_finish(sola_mi_sleep_parser_t *p, sola_mi_sleep_summary_t *out);

#ifdef __cplusplus
}
#endif
