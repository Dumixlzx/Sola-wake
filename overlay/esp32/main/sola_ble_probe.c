/*
 * Sola Wake BLE Central discovery and standard HRS (0x180D / 0x2A37) verifier.
 *
 * Console commands (prefixed with '>' on USB serial):
 *   >sola.ble.status
 *   >sola.ble.scan[=SECS]         (default 8s, range 2..20)
 *   >sola.ble.probe=IDX           (connect, discover all GATT svcs/chrs, read DIS/GAP)
 *   >sola.ble.hrs=IDX|auto[,SECS] (connect, subscribe 0x2A37, log verifiable HR JSON)
 *   >sola.ble.stop                (abort active hrs wait / disconnect)
 */

#include "sdkconfig.h"

#if CONFIG_SOLA_BLE_PROBE

#include "sola_ble_probe.h"

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_pm.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "host/ble_hs.h"
#include "host/ble_hs_adv.h"
#include "host/ble_hs_mbuf.h"
#include "host/ble_uuid.h"

#include "ble_server.h"
#include "muse_clock.h"

static const char *TAG = "sola.ble";

#define SOLA_MAX_DEVS      32
#define SOLA_MAX_SVCS      24
#define SOLA_MAX_CHRS      64
#define SOLA_MAX_U16       8
#define SOLA_MAX_SVC16     4
#define SOLA_MAX_U128      4
#define SOLA_HR_QUEUE_LEN  16
#define SOLA_HR_MAX_RAW    32

#define UUID16_HRS_SVC     0x180D
#define UUID16_HRS_MEAS    0x2A37
#define UUID16_HRS_BSL     0x2A38
#define UUID16_GAP_NAME    0x2A00
#define UUID16_DIS_MODEL   0x2A24
#define UUID16_DIS_FW      0x2A26
#define UUID16_DIS_MFG     0x2A29

typedef struct {
    uint8_t addr[6];
    uint8_t addr_type;
    int8_t rssi;
    int8_t max_rssi;
    bool connectable;
    char name[32];
    uint16_t uuids16[SOLA_MAX_U16];
    uint8_t num_uuids16;
    uint16_t svc_data16[SOLA_MAX_SVC16];
    uint8_t num_svc_data16;
    uint8_t uuids128[SOLA_MAX_U128][16];
    uint8_t num_uuids128;
    bool has_mfg;
    uint16_t mfg_cid;
    uint8_t mfg_len;
    bool has_fe95_data;
    uint8_t fe95_len;
    uint16_t fe95_fc;
    uint16_t fe95_pid;
    uint8_t fe95_cnt;
    bool has_hrs;
    bool is_xiaomi_hint;
} sola_dev_t;

typedef struct {
    ble_uuid_any_t uuid;
    uint16_t start_handle;
    uint16_t end_handle;
} sola_svc_t;

typedef struct {
    ble_uuid_any_t uuid;
    uint16_t def_handle;
    uint16_t val_handle;
    uint16_t cccd_handle;
    uint8_t properties;
    uint8_t svc_idx;
} sola_chr_t;

typedef struct {
    sola_svc_t svcs[SOLA_MAX_SVCS];
    int num_svcs;
    sola_chr_t chrs[SOLA_MAX_CHRS];
    int num_chrs;
    bool truncated;
} sola_gatt_db_t;

typedef struct {
    int64_t unix_ms;
    uint32_t uptime_ms;
    uint16_t len;
    uint8_t data[SOLA_HR_MAX_RAW];
} sola_hr_pkt_t;

typedef enum {
    CMD_NONE = 0,
    CMD_SCAN,
    CMD_PROBE,
    CMD_HRS,
} sola_cmd_type_t;

typedef struct {
    sola_cmd_type_t type;
    int idx;       // -1 means auto for HRS
    int secs;
} sola_cmd_t;

static SemaphoreHandle_t s_op_mutex;
static SemaphoreHandle_t s_done;
static QueueHandle_t s_cmd_q;
static QueueHandle_t s_hr_q;
static TaskHandle_t s_worker;
static uint32_t s_gen;
static volatile bool s_stop_req;
static volatile bool s_busy;

static sola_dev_t *s_devs;
static int s_dev_count;
static uint32_t s_scan_reports;

static struct {
    int status;
    uint16_t conn_handle;
    uint16_t mtu;
    uint16_t wait_disconnect;
    int disconnect_reason;
    bool connected;
    uint16_t hr_watch_conn;
    uint16_t hr_watch_handle;
    sola_gatt_db_t *db;
    int cur_svc;
    int cur_chr;
    uint8_t *read_buf;
    size_t read_cap;
    size_t read_len;
} s_op;

static uint32_t now_ms(void) {
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static int64_t get_wall_unix_ms(void) {
    int64_t unix_ms = INT64_MIN;
    int16_t offset_min = 0;
    uint8_t flags = 0;
    muse_clock_get(&unix_ms, &offset_min, &flags);
    if (unix_ms != INT64_MIN && unix_ms > 1700000000000LL) {
        return unix_ms;
    }
    struct timeval tv = {0};
    if (gettimeofday(&tv, NULL) == 0 && tv.tv_sec > 1700000000L) {
        return (int64_t)tv.tv_sec * 1000LL + (tv.tv_usec / 1000);
    }
    return INT64_MIN;
}

static void format_iso8601_utc(int64_t unix_ms, char *out, size_t cap) {
    if (unix_ms == INT64_MIN) {
        snprintf(out, cap, "unsynced");
        return;
    }
    time_t sec = (time_t)(unix_ms / 1000LL);
    unsigned ms = (unsigned)((unix_ms % 1000LL + 1000LL) % 1000LL);
    struct tm tm_utc;
    gmtime_r(&sec, &tm_utc);
    size_t n = strftime(out, cap, "%Y-%m-%dT%H:%M:%S", &tm_utc);
    if (n > 0 && n + 6 <= cap) {
        snprintf(out + n, cap - n, ".%03uZ", ms);
    }
}

static void format_masked_addr(const uint8_t addr[6], char out[20]) {
    // NimBLE stores addr little-endian; print big-endian with middle 2 bytes masked.
    snprintf(out, 20, "%02X:%02X:**:**:%02X:%02X",
             addr[5], addr[4], addr[1], addr[0]);
}

static bool contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t hlen = strlen(hay), nlen = strlen(needle);
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == nlen) return true;
    }
    return false;
}

static void *gen_arg(uint32_t g) {
    return (void *)(uintptr_t)g;
}

static uint32_t op_begin(void) {
    xSemaphoreTake(s_op_mutex, portMAX_DELAY);
    if (++s_gen == 0) s_gen = 1;
    uint32_t g = s_gen;
    s_op.status = 0;
    s_op.wait_disconnect = BLE_HS_CONN_HANDLE_NONE;
    xSemaphoreTake(s_done, 0);
    xSemaphoreGive(s_op_mutex);
    return g;
}

static void op_invalidate(void) {
    xSemaphoreTake(s_op_mutex, portMAX_DELAY);
    if (++s_gen == 0) s_gen = 1;
    s_op.wait_disconnect = BLE_HS_CONN_HANDLE_NONE;
    xSemaphoreGive(s_op_mutex);
}

static bool op_enter(void *arg) {
    xSemaphoreTake(s_op_mutex, portMAX_DELAY);
    if ((uint32_t)(uintptr_t)arg == s_gen) return true;
    xSemaphoreGive(s_op_mutex);
    return false;
}

static void op_complete_locked(int status) {
    s_op.status = status;
    xSemaphoreGive(s_done);
}

static void op_leave(void) {
    xSemaphoreGive(s_op_mutex);
}

static int op_wait(int rc, uint32_t timeout_ms) {
    if (rc != 0) {
        op_invalidate();
        return rc;
    }
    bool ok = xSemaphoreTake(s_done, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
    xSemaphoreTake(s_op_mutex, portMAX_DELAY);
    if (++s_gen == 0) s_gen = 1;
    s_op.wait_disconnect = BLE_HS_CONN_HANDLE_NONE;
    int st = s_op.status;
    xSemaphoreGive(s_op_mutex);
    return ok ? st : BLE_HS_ETIMEOUT;
}

// ---- Scan ------------------------------------------------------------------

static void add_u16_unique(uint16_t *arr, uint8_t *count, uint8_t max, uint16_t val) {
    for (uint8_t i = 0; i < *count; i++) {
        if (arr[i] == val) return;
    }
    if (*count < max) arr[(*count)++] = val;
}

static void add_u128_unique(uint8_t arr[][16], uint8_t *count, uint8_t max, const uint8_t val[16]) {
    for (uint8_t i = 0; i < *count; i++) {
        if (memcmp(arr[i], val, 16) == 0) return;
    }
    if (*count < max) memcpy(arr[(*count)++], val, 16);
}

static bool is_xiaomi_uuid16(uint16_t u) {
    return u == 0xFE95 || u == 0xFEE0 || u == 0xFEE1 || u == 0xFDAB || u == 0xFEAA;
}

static void update_hints(sola_dev_t *d) {
    for (uint8_t i = 0; i < d->num_uuids16; i++) {
        if (d->uuids16[i] == UUID16_HRS_SVC) d->has_hrs = true;
        if (is_xiaomi_uuid16(d->uuids16[i])) d->is_xiaomi_hint = true;
    }
    for (uint8_t i = 0; i < d->num_svc_data16; i++) {
        if (d->svc_data16[i] == UUID16_HRS_SVC) d->has_hrs = true;
        if (is_xiaomi_uuid16(d->svc_data16[i])) d->is_xiaomi_hint = true;
    }
    if (d->has_mfg && (d->mfg_cid == 0x038F || d->mfg_cid == 0x0157)) {
        d->is_xiaomi_hint = true;
    }
    if (d->name[0] && (contains_ci(d->name, "xiaomi") || contains_ci(d->name, "band") ||
                       contains_ci(d->name, "miband") || contains_ci(d->name, "redmi") ||
                       contains_ci(d->name, "mi smart"))) {
        d->is_xiaomi_hint = true;
    }
}

static int scan_gap_cb(struct ble_gap_event *event, void *arg) {
    if (event->type != BLE_GAP_EVENT_DISC && event->type != BLE_GAP_EVENT_DISC_COMPLETE) {
        return 0;
    }
    if (!op_enter(arg)) return 0;
    if (event->type == BLE_GAP_EVENT_DISC_COMPLETE) {
        op_complete_locked(0);
        op_leave();
        return 0;
    }

    s_scan_reports++;
    struct ble_hs_adv_fields f;
    memset(&f, 0, sizeof(f));
    (void)ble_hs_adv_parse_fields(&f, event->disc.data, event->disc.length_data);

    int idx = -1;
    for (int i = 0; i < s_dev_count; i++) {
        if (memcmp(s_devs[i].addr, event->disc.addr.val, 6) == 0 &&
            s_devs[i].addr_type == event->disc.addr.type) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        if (s_dev_count < SOLA_MAX_DEVS) {
            idx = s_dev_count++;
            memset(&s_devs[idx], 0, sizeof(s_devs[idx]));
            memcpy(s_devs[idx].addr, event->disc.addr.val, 6);
            s_devs[idx].addr_type = event->disc.addr.type;
            s_devs[idx].rssi = event->disc.rssi;
            s_devs[idx].max_rssi = event->disc.rssi;
        } else {
            // Replace weakest non-HRS, non-Xiaomi entry if stronger
            int victim = -1;
            for (int i = 0; i < s_dev_count; i++) {
                if (s_devs[i].has_hrs || s_devs[i].is_xiaomi_hint) continue;
                if (victim < 0 || s_devs[i].max_rssi < s_devs[victim].max_rssi) victim = i;
            }
            if (victim >= 0 && event->disc.rssi > s_devs[victim].max_rssi) {
                idx = victim;
                memset(&s_devs[idx], 0, sizeof(s_devs[idx]));
                memcpy(s_devs[idx].addr, event->disc.addr.val, 6);
                s_devs[idx].addr_type = event->disc.addr.type;
                s_devs[idx].rssi = event->disc.rssi;
                s_devs[idx].max_rssi = event->disc.rssi;
            }
        }
    }

    if (idx >= 0) {
        sola_dev_t *d = &s_devs[idx];
        d->rssi = event->disc.rssi;
        if (event->disc.rssi > d->max_rssi) d->max_rssi = event->disc.rssi;
        if (event->disc.event_type == BLE_HCI_ADV_RPT_EVTYPE_ADV_IND ||
            event->disc.event_type == BLE_HCI_ADV_RPT_EVTYPE_DIR_IND) {
            d->connectable = true;
        }
        if (f.name && f.name_len > 0) {
            size_t n = f.name_len < sizeof(d->name) - 1 ? f.name_len : sizeof(d->name) - 1;
            if (n >= strlen(d->name)) {
                memcpy(d->name, f.name, n);
                d->name[n] = '\0';
            }
        }
        for (int i = 0; i < f.num_uuids16; i++) {
            add_u16_unique(d->uuids16, &d->num_uuids16, SOLA_MAX_U16, f.uuids16[i].value);
        }
        for (int i = 0; i < f.num_uuids128; i++) {
            add_u128_unique(d->uuids128, &d->num_uuids128, SOLA_MAX_U128, f.uuids128[i].value);
        }
        if (f.svc_data_uuid16 && f.svc_data_uuid16_len >= 2) {
            uint16_t su = (uint16_t)f.svc_data_uuid16[0] | ((uint16_t)f.svc_data_uuid16[1] << 8);
            add_u16_unique(d->svc_data16, &d->num_svc_data16, SOLA_MAX_SVC16, su);
            if (su == 0xFE95 && f.svc_data_uuid16_len >= 7) {
                const uint8_t *sd = f.svc_data_uuid16 + 2;
                d->has_fe95_data = true;
                d->fe95_len = (uint8_t)(f.svc_data_uuid16_len - 2);
                d->fe95_fc = (uint16_t)sd[0] | ((uint16_t)sd[1] << 8);
                d->fe95_pid = (uint16_t)sd[2] | ((uint16_t)sd[3] << 8);
                d->fe95_cnt = sd[4];
            }
        }
        if (f.mfg_data && f.mfg_data_len >= 2) {
            d->has_mfg = true;
            d->mfg_cid = (uint16_t)f.mfg_data[0] | ((uint16_t)f.mfg_data[1] << 8);
            d->mfg_len = f.mfg_data_len;
        }
        update_hints(d);
    }

    op_leave();
    return 0;
}

static int dev_cmp(const void *a, const void *b) {
    const sola_dev_t *da = (const sola_dev_t *)a;
    const sola_dev_t *db = (const sola_dev_t *)b;
    if (da->has_hrs != db->has_hrs) return db->has_hrs - da->has_hrs;
    if (da->is_xiaomi_hint != db->is_xiaomi_hint) return db->is_xiaomi_hint - da->is_xiaomi_hint;
    return (int)db->max_rssi - (int)da->max_rssi;
}

static void print_uuid128(const uint8_t u[16], char out[37]) {
    ble_uuid128_t bu = {.u = {.type = BLE_UUID_TYPE_128}};
    memcpy(bu.value, u, 16);
    ble_uuid_to_str(&bu.u, out);
}

static void do_scan(int secs) {
    if (!ble_hs_synced()) {
        printf("@sola.ble err nimble_not_synced\n");
        fflush(stdout);
        return;
    }
    if (secs < 2) secs = 2;
    if (secs > 20) secs = 20;

    uint8_t own_addr_type = 0;
    int rc = ble_hs_id_infer_auto(0, &own_addr_type);
    if (rc != 0) {
        printf("@sola.ble err infer_addr rc=%d\n", rc);
        fflush(stdout);
        return;
    }

    s_dev_count = 0;
    s_scan_reports = 0;
    memset(s_devs, 0, sizeof(sola_dev_t) * SOLA_MAX_DEVS);

    printf("@sola.ble scan_start secs=%d\n", secs);
    fflush(stdout);

    struct ble_gap_disc_params p = {
        .itvl = BLE_GAP_SCAN_ITVL_MS(60),
        .window = BLE_GAP_SCAN_WIN_MS(30),
        .filter_duplicates = 0,
        .passive = 0,
    };
    uint32_t g = op_begin();
    rc = op_wait(ble_gap_disc(own_addr_type, secs * 1000, &p, scan_gap_cb, gen_arg(g)),
                 (uint32_t)secs * 1000 + 2500);
    if (ble_gap_disc_active()) {
        ble_gap_disc_cancel();
    }
    if (rc != 0 && rc != BLE_HS_ETIMEOUT) {
        printf("@sola.ble err scan rc=%d\n", rc);
        fflush(stdout);
        return;
    }

    if (s_dev_count > 1) {
        qsort(s_devs, (size_t)s_dev_count, sizeof(s_devs[0]), dev_cmp);
    }

    for (int i = 0; i < s_dev_count; i++) {
        const sola_dev_t *d = &s_devs[i];
        char maddr[20];
        format_masked_addr(d->addr, maddr);

        char u16buf[80] = {0};
        size_t pos = 0;
        for (uint8_t k = 0; k < d->num_uuids16 && pos + 8 < sizeof(u16buf); k++) {
            pos += (size_t)snprintf(u16buf + pos, sizeof(u16buf) - pos, "%s0x%04X",
                                    k ? "," : "", d->uuids16[k]);
        }

        char s16buf[48] = {0};
        pos = 0;
        for (uint8_t k = 0; k < d->num_svc_data16 && pos + 8 < sizeof(s16buf); k++) {
            pos += (size_t)snprintf(s16buf + pos, sizeof(s16buf) - pos, "%s0x%04X",
                                    k ? "," : "", d->svc_data16[k]);
        }

        char u128buf[160] = {0};
        pos = 0;
        for (uint8_t k = 0; k < d->num_uuids128 && pos + 38 < sizeof(u128buf); k++) {
            char tmp[37];
            print_uuid128(d->uuids128[k], tmp);
            pos += (size_t)snprintf(u128buf + pos, sizeof(u128buf) - pos, "%s%s",
                                    k ? "," : "", tmp);
        }

        char mfgbuf[24] = "none";
        if (d->has_mfg) {
            snprintf(mfgbuf, sizeof(mfgbuf), "0x%04X(%u)", d->mfg_cid, d->mfg_len);
        }

        char fe95buf[40] = "none";
        if (d->has_fe95_data) {
            snprintf(fe95buf, sizeof(fe95buf), "len=%u,fc=0x%04X,pid=0x%04X,cnt=0x%02X",
                     d->fe95_len, d->fe95_fc, d->fe95_pid, d->fe95_cnt);
        }

        printf("@sola.ble dev idx=%d addr=%s type=%u rssi=%d conn=%d hrs=%d mi=%d name=\"%s\" u16=[%s] svc16=[%s] u128=[%s] mfg=%s fe95=%s\n",
               i, maddr, d->addr_type, d->max_rssi, d->connectable ? 1 : 0,
               d->has_hrs ? 1 : 0, d->is_xiaomi_hint ? 1 : 0,
               d->name, u16buf, s16buf, u128buf, mfgbuf, fe95buf);
    }
    printf("@sola.ble scan_done count=%d reports=%" PRIu32 "\n", s_dev_count, s_scan_reports);
    fflush(stdout);
}

// ---- Connection + Discovery + Read/Write -----------------------------------

static int central_gap_cb(struct ble_gap_event *event, void *arg) {
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (op_enter(arg)) {
            if (event->connect.status == 0) {
                s_op.conn_handle = event->connect.conn_handle;
                s_op.connected = true;
                s_op.mtu = 23;
            } else {
                s_op.conn_handle = BLE_HS_CONN_HANDLE_NONE;
                s_op.connected = false;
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
        if (s_op.conn_handle == ch) {
            s_op.connected = false;
            s_op.conn_handle = BLE_HS_CONN_HANDLE_NONE;
            s_op.disconnect_reason = reason;
            s_op.hr_watch_conn = BLE_HS_CONN_HANDLE_NONE;
        }
        if (s_op.wait_disconnect == ch) {
            op_complete_locked(0);
        } else {
            // Wake any in-flight connect/discover/read/write immediately on unexpected drop.
            op_complete_locked(reason ? reason : BLE_HS_ENOTCONN);
        }
        xSemaphoreGive(s_op_mutex);
        return 0;
    }

    case BLE_GAP_EVENT_MTU:
        if (event->mtu.conn_handle == s_op.conn_handle) {
            s_op.mtu = event->mtu.value;
        }
        return 0;

    case BLE_GAP_EVENT_NOTIFY_RX: {
        uint16_t ch = event->notify_rx.conn_handle;
        uint16_t ah = event->notify_rx.attr_handle;
        if (ch == s_op.hr_watch_conn && ah == s_op.hr_watch_handle && s_hr_q && event->notify_rx.om) {
            sola_hr_pkt_t pkt = {0};
            pkt.unix_ms = get_wall_unix_ms();
            pkt.uptime_ms = now_ms();
            uint16_t plen = OS_MBUF_PKTLEN(event->notify_rx.om);
            pkt.len = plen < SOLA_HR_MAX_RAW ? plen : SOLA_HR_MAX_RAW;
            ble_hs_mbuf_to_flat(event->notify_rx.om, pkt.data, pkt.len, NULL);
            (void)xQueueSend(s_hr_q, &pkt, 0);
        }
        return 0;
    }

    default:
        return 0;
    }
}

static int mtu_cb(uint16_t conn, const struct ble_gatt_error *err, uint16_t mtu, void *arg) {
    (void)conn;
    if (!op_enter(arg)) return 0;
    if (err->status == 0) s_op.mtu = mtu;
    op_complete_locked(err->status);
    op_leave();
    return 0;
}

static int svc_disc_cb(uint16_t conn, const struct ble_gatt_error *err,
                       const struct ble_gatt_svc *svc, void *arg) {
    (void)conn;
    if (!op_enter(arg)) return 1;
    if (err->status == 0 && svc && s_op.db) {
        if (s_op.db->num_svcs < SOLA_MAX_SVCS) {
            sola_svc_t *s = &s_op.db->svcs[s_op.db->num_svcs++];
            s->uuid = svc->uuid;
            s->start_handle = svc->start_handle;
            s->end_handle = svc->end_handle;
        } else {
            s_op.db->truncated = true;
        }
    } else {
        op_complete_locked(err->status == BLE_HS_EDONE ? 0 : err->status);
    }
    op_leave();
    return 0;
}

static int chr_disc_cb(uint16_t conn, const struct ble_gatt_error *err,
                       const struct ble_gatt_chr *chr, void *arg) {
    (void)conn;
    if (!op_enter(arg)) return 1;
    if (err->status == 0 && chr && s_op.db) {
        if (s_op.db->num_chrs < SOLA_MAX_CHRS) {
            sola_chr_t *c = &s_op.db->chrs[s_op.db->num_chrs++];
            memset(c, 0, sizeof(*c));
            c->uuid = chr->uuid;
            c->def_handle = chr->def_handle;
            c->val_handle = chr->val_handle;
            c->properties = chr->properties;
            c->svc_idx = (uint8_t)s_op.cur_svc;
        } else {
            s_op.db->truncated = true;
        }
    } else {
        op_complete_locked(err->status == BLE_HS_EDONE ? 0 : err->status);
    }
    op_leave();
    return 0;
}

static int dsc_disc_cb(uint16_t conn, const struct ble_gatt_error *err,
                       uint16_t chr_val_handle, const struct ble_gatt_dsc *dsc, void *arg) {
    (void)conn;
    (void)chr_val_handle;
    if (!op_enter(arg)) return 1;
    if (err->status == 0 && dsc && s_op.db) {
        if (dsc->uuid.u.type == BLE_UUID_TYPE_16 &&
            dsc->uuid.u16.value == BLE_GATT_DSC_CLT_CFG_UUID16) {
            s_op.db->chrs[s_op.cur_chr].cccd_handle = dsc->handle;
        }
    } else {
        op_complete_locked(err->status == BLE_HS_EDONE ? 0 : err->status);
    }
    op_leave();
    return 0;
}

static int read_cb(uint16_t conn, const struct ble_gatt_error *err,
                   struct ble_gatt_attr *attr, void *arg) {
    (void)conn;
    if (!op_enter(arg)) return 1;
    if (err->status == 0 && attr && attr->om && s_op.read_buf) {
        uint16_t len = OS_MBUF_PKTLEN(attr->om);
        if (len > s_op.read_cap) len = (uint16_t)s_op.read_cap;
        ble_hs_mbuf_to_flat(attr->om, s_op.read_buf, len, NULL);
        s_op.read_len = len;
        op_complete_locked(0);
    } else {
        op_complete_locked(err->status);
    }
    op_leave();
    return 0;
}

static int write_cb(uint16_t conn, const struct ble_gatt_error *err,
                    struct ble_gatt_attr *attr, void *arg) {
    (void)conn;
    (void)attr;
    if (!op_enter(arg)) return 0;
    op_complete_locked(err->status);
    op_leave();
    return 0;
}

static int connect_dev(const sola_dev_t *d, uint32_t timeout_ms) {
    uint8_t own_addr_type = 0;
    int rc = ble_hs_id_infer_auto(0, &own_addr_type);
    if (rc != 0) return rc;

    ble_addr_t peer = {.type = d->addr_type};
    memcpy(peer.val, d->addr, 6);

    s_op.conn_handle = BLE_HS_CONN_HANDLE_NONE;
    s_op.connected = false;
    s_op.disconnect_reason = 0;
    s_op.hr_watch_conn = BLE_HS_CONN_HANDLE_NONE;
    s_op.hr_watch_handle = 0;

    // Wi-Fi coexistence-friendly central connection parameters
    struct ble_gap_conn_params cp = {
        .scan_itvl = BLE_GAP_SCAN_ITVL_MS(60),
        .scan_window = BLE_GAP_SCAN_WIN_MS(30),
        .itvl_min = BLE_GAP_CONN_ITVL_MS(30),
        .itvl_max = BLE_GAP_CONN_ITVL_MS(60),
        .latency = 0,
        .supervision_timeout = 400, // 4000 ms (10ms units)
        .min_ce_len = 0,
        .max_ce_len = 0,
    };

    uint32_t g = op_begin();
    rc = op_wait(ble_gap_connect(own_addr_type, &peer, (int32_t)timeout_ms,
                                 &cp, central_gap_cb, gen_arg(g)),
                 timeout_ms + 2000);
    if (rc == BLE_HS_ETIMEOUT) {
        ble_gap_conn_cancel();
        if (s_op.connected && s_op.conn_handle != BLE_HS_CONN_HANDLE_NONE) {
            ble_gap_terminate(s_op.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
        }
        return rc;
    }
    if (rc != 0) return rc;

    // Best-effort MTU exchange
    g = op_begin();
    (void)op_wait(ble_gattc_exchange_mtu(s_op.conn_handle, mtu_cb, gen_arg(g)), 4000);
    return 0;
}

static void disconnect_cur(void) {
    if (!s_op.connected || s_op.conn_handle == BLE_HS_CONN_HANDLE_NONE) return;
    uint16_t ch = s_op.conn_handle;
    (void)op_begin();
    xSemaphoreTake(s_op_mutex, portMAX_DELAY);
    s_op.wait_disconnect = ch;
    xSemaphoreGive(s_op_mutex);
    int rc = ble_gap_terminate(ch, BLE_ERR_REM_USER_CONN_TERM);
    (void)op_wait(rc, 3000);
    s_op.connected = false;
    s_op.conn_handle = BLE_HS_CONN_HANDLE_NONE;
    s_op.hr_watch_conn = BLE_HS_CONN_HANDLE_NONE;
}

static int discover_gatt(uint16_t conn, sola_gatt_db_t *db) {
    memset(db, 0, sizeof(*db));
    uint32_t g = op_begin();
    s_op.db = db;
    int rc = op_wait(ble_gattc_disc_all_svcs(conn, svc_disc_cb, gen_arg(g)), 10000);
    for (int i = 0; rc == 0 && i < db->num_svcs; i++) {
        g = op_begin();
        s_op.db = db;
        s_op.cur_svc = i;
        rc = op_wait(ble_gattc_disc_all_chrs(conn, db->svcs[i].start_handle,
                                             db->svcs[i].end_handle, chr_disc_cb, gen_arg(g)),
                     10000);
    }
    for (int i = 0; rc == 0 && i < db->num_chrs; i++) {
        sola_chr_t *c = &db->chrs[i];
        if (!(c->properties & (BLE_GATT_CHR_PROP_NOTIFY | BLE_GATT_CHR_PROP_INDICATE))) continue;
        uint16_t end = db->svcs[c->svc_idx].end_handle;
        if (i + 1 < db->num_chrs && db->chrs[i + 1].svc_idx == c->svc_idx) {
            end = db->chrs[i + 1].def_handle - 1;
        }
        if (end <= c->val_handle) continue;
        g = op_begin();
        s_op.db = db;
        s_op.cur_chr = i;
        int drc = op_wait(ble_gattc_disc_all_dscs(conn, c->val_handle, end,
                                                  dsc_disc_cb, gen_arg(g)),
                          6000);
        if (drc == BLE_HS_ETIMEOUT || drc == BLE_HS_ENOTCONN) rc = drc;
    }
    s_op.db = NULL;
    return rc;
}

static int read_attr(uint16_t conn, uint16_t handle, uint8_t *buf, size_t cap, size_t *out_len) {
    uint32_t g = op_begin();
    s_op.read_buf = buf;
    s_op.read_cap = cap;
    s_op.read_len = 0;
    int rc = op_wait(ble_gattc_read(conn, handle, read_cb, gen_arg(g)), 5000);
    *out_len = s_op.read_len;
    s_op.read_buf = NULL;
    return rc;
}

static int write_attr(uint16_t conn, uint16_t handle, const uint8_t *data, size_t len) {
    uint32_t g = op_begin();
    return op_wait(ble_gattc_write_flat(conn, handle, data, len, write_cb, gen_arg(g)), 5000);
}

static bool uuid_is16(const ble_uuid_any_t *u, uint16_t val) {
    return u->u.type == BLE_UUID_TYPE_16 && u->u16.value == val;
}

static void fmt_props(uint8_t p, char out[20]) {
    size_t n = 0;
    if (p & BLE_GATT_CHR_PROP_READ)         out[n++] = 'R';
    if (p & BLE_GATT_CHR_PROP_WRITE_NO_RSP) { out[n++] = 'w'; }
    if (p & BLE_GATT_CHR_PROP_WRITE)        out[n++] = 'W';
    if (p & BLE_GATT_CHR_PROP_NOTIFY)       out[n++] = 'N';
    if (p & BLE_GATT_CHR_PROP_INDICATE)     out[n++] = 'I';
    out[n] = '\0';
}

static void read_and_print_str_chr(uint16_t conn, const sola_gatt_db_t *db,
                                   uint16_t uuid16, const char *label) {
    for (int i = 0; i < db->num_chrs; i++) {
        if (uuid_is16(&db->chrs[i].uuid, uuid16) &&
            (db->chrs[i].properties & BLE_GATT_CHR_PROP_READ)) {
            uint8_t buf[65] = {0};
            size_t len = 0;
            int rc = read_attr(conn, db->chrs[i].val_handle, buf, sizeof(buf) - 1, &len);
            if (rc == 0) {
                for (size_t k = 0; k < len; k++) {
                    if (buf[k] < 0x20 || buf[k] > 0x7E) buf[k] = '.';
                }
                buf[len] = '\0';
                printf("@sola.ble info %s=\"%s\"\n", label, (const char *)buf);
            } else {
                printf("@sola.ble info %s_err=%d\n", label, rc);
            }
            return;
        }
    }
}

static void do_probe(int idx) {
    if (!ble_hs_synced()) {
        printf("@sola.ble err nimble_not_synced\n");
        fflush(stdout);
        return;
    }
    if (idx < 0 || idx >= s_dev_count) {
        printf("@sola.ble err invalid_idx idx=%d count=%d\n", idx, s_dev_count);
        fflush(stdout);
        return;
    }

    const sola_dev_t *d = &s_devs[idx];
    char maddr[20];
    format_masked_addr(d->addr, maddr);
    printf("@sola.ble probe_start idx=%d addr=%s name=\"%s\"\n", idx, maddr, d->name);
    fflush(stdout);

    int rc = connect_dev(d, 10000);
    if (rc != 0) {
        printf("@sola.ble err connect rc=%d\n", rc);
        fflush(stdout);
        return;
    }
    printf("@sola.ble connected conn=%u mtu=%u\n", s_op.conn_handle, s_op.mtu);
    fflush(stdout);

    sola_gatt_db_t *db = heap_caps_calloc(1, sizeof(*db), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!db) db = calloc(1, sizeof(*db));
    if (!db) {
        disconnect_cur();
        printf("@sola.ble err oom\n");
        fflush(stdout);
        return;
    }

    rc = discover_gatt(s_op.conn_handle, db);
    if (rc != 0) {
        printf("@sola.ble err discover rc=%d\n", rc);
        free(db);
        disconnect_cur();
        fflush(stdout);
        return;
    }

    bool has_hrs_svc = false;
    uint16_t hrs_meas_val = 0, hrs_meas_cccd = 0;

    for (int s = 0; s < db->num_svcs; s++) {
        char ustr[BLE_UUID_STR_LEN];
        ble_uuid_to_str(&db->svcs[s].uuid.u, ustr);
        if (uuid_is16(&db->svcs[s].uuid, UUID16_HRS_SVC)) has_hrs_svc = true;
        printf("@sola.ble svc idx=%d uuid=%s range=%u..%u\n",
               s, ustr, db->svcs[s].start_handle, db->svcs[s].end_handle);
        for (int c = 0; c < db->num_chrs; c++) {
            if (db->chrs[c].svc_idx != s) continue;
            char cstr[BLE_UUID_STR_LEN];
            char props[20];
            ble_uuid_to_str(&db->chrs[c].uuid.u, cstr);
            fmt_props(db->chrs[c].properties, props);
            printf("@sola.ble chr svc=%d uuid=%s val=%u cccd=%u props=%s\n",
                   s, cstr, db->chrs[c].val_handle, db->chrs[c].cccd_handle, props);
            if (uuid_is16(&db->svcs[s].uuid, UUID16_HRS_SVC) &&
                uuid_is16(&db->chrs[c].uuid, UUID16_HRS_MEAS)) {
                hrs_meas_val = db->chrs[c].val_handle;
                hrs_meas_cccd = db->chrs[c].cccd_handle;
            }
        }
    }

    read_and_print_str_chr(s_op.conn_handle, db, UUID16_GAP_NAME, "gap_name");
    read_and_print_str_chr(s_op.conn_handle, db, UUID16_DIS_MFG, "mfg_name");
    read_and_print_str_chr(s_op.conn_handle, db, UUID16_DIS_MODEL, "model");
    read_and_print_str_chr(s_op.conn_handle, db, UUID16_DIS_FW, "fw_rev");

    printf("@sola.ble probe_done svcs=%d chrs=%d trunc=%d hrs_svc=%d hrs_val=%u hrs_cccd=%u\n",
           db->num_svcs, db->num_chrs, db->truncated ? 1 : 0,
           has_hrs_svc ? 1 : 0, hrs_meas_val, hrs_meas_cccd);
    fflush(stdout);

    free(db);
    disconnect_cur();
}

// ---- HRS 0x180D / 0x2A37 Verification -------------------------------------

static const char *contact_str(uint8_t flags) {
    uint8_t c = (flags >> 1) & 0x03;
    if (c == 3) return "contact";
    if (c == 2) return "no_contact";
    return "unsupported";
}

static bool parse_and_log_hr(const sola_hr_pkt_t *pkt, uint32_t seq, uint16_t *out_bpm) {
    if (pkt->len < 2) {
        ESP_LOGW(TAG, "hrs packet too short len=%u", pkt->len);
        return false;
    }
    uint8_t flags = pkt->data[0];
    bool hr16 = (flags & 0x01) != 0;
    size_t pos = 1;
    uint16_t bpm = 0;
    if (hr16) {
        if (pkt->len < 3) return false;
        bpm = (uint16_t)pkt->data[1] | ((uint16_t)pkt->data[2] << 8);
        pos = 3;
    } else {
        bpm = pkt->data[1];
        pos = 2;
    }

    bool has_energy = (flags & 0x08) != 0;
    uint16_t energy_kj = 0;
    if (has_energy && pos + 2 <= pkt->len) {
        energy_kj = (uint16_t)pkt->data[pos] | ((uint16_t)pkt->data[pos + 1] << 8);
        pos += 2;
    }

    bool has_rr = (flags & 0x10) != 0;
    uint16_t rr_ms[8];
    int rr_cnt = 0;
    if (has_rr) {
        while (pos + 2 <= pkt->len && rr_cnt < 8) {
            uint16_t raw_rr = (uint16_t)pkt->data[pos] | ((uint16_t)pkt->data[pos + 1] << 8);
            rr_ms[rr_cnt++] = (uint16_t)(((uint32_t)raw_rr * 1000U + 512U) / 1024U);
            pos += 2;
        }
    }

    char iso[32];
    format_iso8601_utc(pkt->unix_ms, iso, sizeof(iso));

    char raw_hex[SOLA_HR_MAX_RAW * 2 + 1];
    for (uint16_t i = 0; i < pkt->len; i++) {
        snprintf(raw_hex + i * 2, 3, "%02X", pkt->data[i]);
    }
    raw_hex[pkt->len * 2] = '\0';

    char rr_buf[64] = "";
    if (rr_cnt > 0) {
        size_t p = 0;
        for (int i = 0; i < rr_cnt && p + 8 < sizeof(rr_buf); i++) {
            p += (size_t)snprintf(rr_buf + p, sizeof(rr_buf) - p, "%s%u", i ? "," : "", rr_ms[i]);
        }
    }

    char unix_buf[24];
    if (pkt->unix_ms != INT64_MIN) {
        snprintf(unix_buf, sizeof(unix_buf), "%" PRId64, pkt->unix_ms);
    } else {
        snprintf(unix_buf, sizeof(unix_buf), "null");
    }

    char energy_buf[16];
    if (has_energy) {
        snprintf(energy_buf, sizeof(energy_buf), "%u", energy_kj);
    } else {
        snprintf(energy_buf, sizeof(energy_buf), "null");
    }

    // Standard BLE HRS 0x2A37 carries NO device measurement timestamp.
    // Never fabricate measured_at; omit it and record measured_at_provided=false.
    printf("@sola.hr {\"source\":\"ble_hrs_0x2a37_notify\",\"kind\":\"realtime_notification\","
           "\"seq\":%" PRIu32 ",\"bpm\":%u,\"received_at\":\"%s\",\"received_at_unix_ms\":%s,"
           "\"uptime_ms\":%" PRIu32 ",\"measured_at_provided\":false,\"sensor_contact\":\"%s\","
           "\"sleep_stage\":\"unknown\",\"rr_ms\":[%s],\"energy_kj\":%s,\"raw_hex\":\"%s\"}\n",
           seq, bpm, iso, unix_buf, pkt->uptime_ms, contact_str(flags), rr_buf,
           energy_buf, raw_hex);
    if (has_energy) {
        ESP_LOGI(TAG, "HR seq=%" PRIu32 " bpm=%u contact=%s energy=%ukJ received_at=%s",
                 seq, bpm, contact_str(flags), energy_kj, iso);
    } else {
        ESP_LOGI(TAG, "HR seq=%" PRIu32 " bpm=%u contact=%s received_at=%s",
                 seq, bpm, contact_str(flags), iso);
    }
    fflush(stdout);
    *out_bpm = bpm;
    return true;
}

static void do_hrs(int idx, int secs) {
    if (!ble_hs_synced()) {
        printf("@sola.ble err nimble_not_synced\n");
        fflush(stdout);
        return;
    }
    if (secs < 5) secs = 5;
    if (secs > 120) secs = 120;

    if (idx < 0) {
        for (int i = 0; i < s_dev_count; i++) {
            if (s_devs[i].has_hrs) {
                idx = i;
                break;
            }
        }
        if (idx < 0) {
            printf("@sola.ble err no_hrs_advertiser_run_scan_or_pass_idx\n");
            fflush(stdout);
            return;
        }
    }
    if (idx >= s_dev_count) {
        printf("@sola.ble err invalid_idx idx=%d count=%d\n", idx, s_dev_count);
        fflush(stdout);
        return;
    }

    const sola_dev_t *d = &s_devs[idx];
    char maddr[20];
    format_masked_addr(d->addr, maddr);
    printf("@sola.ble hrs_start idx=%d addr=%s name=\"%s\" secs=%d\n", idx, maddr, d->name, secs);
    fflush(stdout);

    int rc = connect_dev(d, 10000);
    if (rc != 0) {
        printf("@sola.ble err connect rc=%d\n", rc);
        fflush(stdout);
        return;
    }
    printf("@sola.ble connected conn=%u mtu=%u\n", s_op.conn_handle, s_op.mtu);

    sola_gatt_db_t *db = heap_caps_calloc(1, sizeof(*db), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!db) db = calloc(1, sizeof(*db));
    if (!db) {
        disconnect_cur();
        printf("@sola.ble err oom\n");
        fflush(stdout);
        return;
    }

    rc = discover_gatt(s_op.conn_handle, db);
    if (rc != 0) {
        printf("@sola.ble err discover rc=%d\n", rc);
        free(db);
        disconnect_cur();
        fflush(stdout);
        return;
    }

    const sola_chr_t *hrs_chr = NULL;
    for (int c = 0; c < db->num_chrs; c++) {
        if (uuid_is16(&db->svcs[db->chrs[c].svc_idx].uuid, UUID16_HRS_SVC) &&
            uuid_is16(&db->chrs[c].uuid, UUID16_HRS_MEAS)) {
            hrs_chr = &db->chrs[c];
            break;
        }
    }
    if (!hrs_chr) {
        printf("@sola.ble err hrs_0x2a37_not_found svcs=%d chrs=%d\n", db->num_svcs, db->num_chrs);
        free(db);
        disconnect_cur();
        fflush(stdout);
        return;
    }

    // Optional Body Sensor Location (0x2A38)
    for (int c = 0; c < db->num_chrs; c++) {
        if (uuid_is16(&db->svcs[db->chrs[c].svc_idx].uuid, UUID16_HRS_SVC) &&
            uuid_is16(&db->chrs[c].uuid, UUID16_HRS_BSL)) {
            uint8_t bsl = 0;
            size_t len = 0;
            if (read_attr(s_op.conn_handle, db->chrs[c].val_handle, &bsl, 1, &len) == 0 && len == 1) {
                printf("@sola.ble hrs_bsl value=%u\n", bsl);
            }
            break;
        }
    }

    uint16_t val_handle = hrs_chr->val_handle;
    uint16_t cccd = hrs_chr->cccd_handle ? hrs_chr->cccd_handle : (uint16_t)(val_handle + 1);
    uint8_t cccd_val[2] = {
        (hrs_chr->properties & BLE_GATT_CHR_PROP_NOTIFY) ? 0x01 : 0x02,
        0x00,
    };
    free(db);

    xQueueReset(s_hr_q);
    s_op.hr_watch_handle = val_handle;
    s_op.hr_watch_conn = s_op.conn_handle;

    rc = write_attr(s_op.conn_handle, cccd, cccd_val, sizeof(cccd_val));
    if (rc != 0) {
        printf("@sola.ble err hrs_cccd_write rc=0x%x(%d) cccd=%u\n", rc, rc, cccd);
        disconnect_cur();
        fflush(stdout);
        return;
    }
    printf("@sola.ble hrs_subscribed conn=%u val=%u cccd=%u mode=%s\n",
           s_op.conn_handle, val_handle, cccd, cccd_val[0] == 1 ? "notify" : "indicate");
    fflush(stdout);

    uint32_t t_end = now_ms() + (uint32_t)secs * 1000U;
    uint32_t seq = 0;
    uint16_t min_bpm = 0xFFFF, max_bpm = 0, last_bpm = 0;

    while (!s_stop_req && s_op.connected) {
        uint32_t now = now_ms();
        if ((int32_t)(t_end - now) <= 0) break;
        uint32_t wait_ms = t_end - now;
        if (wait_ms > 500) wait_ms = 500;
        sola_hr_pkt_t pkt;
        if (xQueueReceive(s_hr_q, &pkt, pdMS_TO_TICKS(wait_ms)) == pdTRUE) {
            uint16_t bpm = 0;
            if (parse_and_log_hr(&pkt, seq + 1, &bpm)) {
                seq++;
                last_bpm = bpm;
                if (bpm < min_bpm) min_bpm = bpm;
                if (bpm > max_bpm) max_bpm = bpm;
            }
        }
    }

    if (s_op.connected && s_op.conn_handle != BLE_HS_CONN_HANDLE_NONE) {
        static const uint8_t off[2] = {0x00, 0x00};
        (void)write_attr(s_op.conn_handle, cccd, off, sizeof(off));
    }
    disconnect_cur();

    printf("@sola.ble hrs_done count=%" PRIu32 " min_bpm=%u max_bpm=%u last_bpm=%u disconnect_reason=%d\n",
           seq, seq ? min_bpm : 0, max_bpm, last_bpm, s_op.disconnect_reason);
    fflush(stdout);
}

// ---- Worker task + Console dispatch ----------------------------------------

static void sola_worker_task(void *arg) {
    (void)arg;
#if CONFIG_PM_ENABLE
    esp_pm_lock_handle_t pm_cpu = NULL;
    esp_pm_lock_handle_t pm_sleep = NULL;
    (void)esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "sola_ble_cpu", &pm_cpu);
    (void)esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "sola_ble_ls", &pm_sleep);
#endif
    sola_cmd_t cmd;
    for (;;) {
        if (xQueueReceive(s_cmd_q, &cmd, portMAX_DELAY) != pdTRUE) continue;
        s_busy = true;
        s_stop_req = false;
#if CONFIG_PM_ENABLE
        if (pm_cpu) esp_pm_lock_acquire(pm_cpu);
        if (pm_sleep) esp_pm_lock_acquire(pm_sleep);
#endif
        switch (cmd.type) {
        case CMD_SCAN:
            do_scan(cmd.secs);
            break;
        case CMD_PROBE:
            do_probe(cmd.idx);
            break;
        case CMD_HRS:
            do_hrs(cmd.idx, cmd.secs);
            break;
        default:
            break;
        }
#if CONFIG_PM_ENABLE
        if (pm_sleep) esp_pm_lock_release(pm_sleep);
        if (pm_cpu) esp_pm_lock_release(pm_cpu);
#endif
        s_busy = false;
    }
}

static bool ensure_worker(void) {
    if (!s_devs) {
        s_devs = heap_caps_calloc(SOLA_MAX_DEVS, sizeof(sola_dev_t),
                                  MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_devs) s_devs = calloc(SOLA_MAX_DEVS, sizeof(sola_dev_t));
    }
    if (!s_op_mutex) s_op_mutex = xSemaphoreCreateMutex();
    if (!s_done) s_done = xSemaphoreCreateBinary();
    if (!s_cmd_q) s_cmd_q = xQueueCreate(4, sizeof(sola_cmd_t));
    if (!s_hr_q) s_hr_q = xQueueCreate(SOLA_HR_QUEUE_LEN, sizeof(sola_hr_pkt_t));
    if (!s_devs || !s_op_mutex || !s_done || !s_cmd_q || !s_hr_q) return false;
    if (!s_worker) {
        BaseType_t ok = xTaskCreateWithCaps(sola_worker_task, "sola_ble", 6144, NULL, 4,
                                            &s_worker, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (ok != pdPASS) {
            ok = xTaskCreate(sola_worker_task, "sola_ble", 4096, NULL, 4, &s_worker);
        }
        if (ok != pdPASS) return false;
    }
    return true;
}

static void print_status(void) {
    char iso[32];
    int64_t unix_ms = get_wall_unix_ms();
    format_iso8601_utc(unix_ms, iso, sizeof(iso));
    printf("@sola.ble status started=%d synced=%d periph_conn=%d adv=%d max_conns=%d "
           "busy=%d central_conn=%d cached_devs=%d clock=\"%s\" free_int=%u free_psram=%u\n",
           ble_server_is_started() ? 1 : 0,
           ble_server_is_synced() ? 1 : 0,
           ble_server_has_connection() ? 1 : 0,
           ble_server_is_advertising() ? 1 : 0,
           CONFIG_BT_NIMBLE_MAX_CONNECTIONS,
           s_busy ? 1 : 0,
           s_op.connected ? 1 : 0,
           s_dev_count,
           iso,
           (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
           (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    fflush(stdout);
}

bool sola_ble_probe_console(const char *line) {
    if (!line || strncmp(line, "sola.ble", 8) != 0) return false;

    if (strcmp(line, "sola.ble.status") == 0 || strcmp(line, "sola.ble") == 0) {
        print_status();
        return true;
    }

    if (strcmp(line, "sola.ble.stop") == 0) {
        s_stop_req = true;
        printf("@sola.ble stop_requested\n");
        fflush(stdout);
        return true;
    }

    if (!ensure_worker()) {
        printf("@sola.ble err worker_init_failed\n");
        fflush(stdout);
        return true;
    }

    if (strcmp(line, "sola.ble.scan") == 0 || strncmp(line, "sola.ble.scan=", 14) == 0) {
        if (s_busy) {
            printf("@sola.ble err busy\n");
            fflush(stdout);
            return true;
        }
        int secs = line[13] == '=' ? atoi(line + 14) : 8;
        sola_cmd_t cmd = {.type = CMD_SCAN, .secs = secs};
        xQueueSend(s_cmd_q, &cmd, 0);
        return true;
    }

    if (strncmp(line, "sola.ble.probe=", 15) == 0) {
        if (s_busy) {
            printf("@sola.ble err busy\n");
            fflush(stdout);
            return true;
        }
        sola_cmd_t cmd = {.type = CMD_PROBE, .idx = atoi(line + 15)};
        xQueueSend(s_cmd_q, &cmd, 0);
        return true;
    }

    if (strncmp(line, "sola.ble.hrs=", 13) == 0) {
        if (s_busy) {
            printf("@sola.ble err busy\n");
            fflush(stdout);
            return true;
        }
        const char *arg = line + 13;
        int idx = -1;
        int secs = 30;
        const char *comma = strchr(arg, ',');
        if (strncmp(arg, "auto", 4) == 0 && (arg[4] == '\0' || arg[4] == ',')) {
            idx = -1;
        } else {
            idx = atoi(arg);
        }
        if (comma) secs = atoi(comma + 1);
        sola_cmd_t cmd = {.type = CMD_HRS, .idx = idx, .secs = secs};
        xQueueSend(s_cmd_q, &cmd, 0);
        return true;
    }

    printf("@sola.ble usage: sola.ble.status | sola.ble.scan[=SECS] | sola.ble.probe=IDX | sola.ble.hrs=IDX|auto[,SECS] | sola.ble.stop\n");
    fflush(stdout);
    return true;
}

bool sola_ble_probe_get_dev(int idx, uint8_t addr[6], uint8_t *addr_type, char name[32]) {
    if (!s_devs || idx < 0 || idx >= s_dev_count) return false;
    memcpy(addr, s_devs[idx].addr, 6);
    if (addr_type) *addr_type = s_devs[idx].addr_type;
    if (name) {
        memcpy(name, s_devs[idx].name, 32);
        name[31] = '\0';
    }
    return true;
}

int sola_ble_probe_find_mi_idx(void) {
    if (!s_devs) return -1;
    for (int i = 0; i < s_dev_count; i++) {
        if (s_devs[i].has_hrs && s_devs[i].is_xiaomi_hint) return i;
    }
    for (int i = 0; i < s_dev_count; i++) {
        if (s_devs[i].is_xiaomi_hint) return i;
    }
    for (int i = 0; i < s_dev_count; i++) {
        if (s_devs[i].has_hrs) return i;
    }
    return -1;
}

bool sola_ble_probe_stop_requested(void) { return s_stop_req; }
void sola_ble_probe_clear_stop(void) { s_stop_req = false; }
int64_t sola_ble_probe_wall_unix_ms(void) { return get_wall_unix_ms(); }
void sola_ble_probe_format_iso8601(int64_t unix_ms, char *out, size_t cap) {
    format_iso8601_utc(unix_ms, out, cap);
}

#endif  // CONFIG_SOLA_BLE_PROBE
