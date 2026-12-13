/*
 * Clean-room Xiaomi wearable BLE V2 protocol core implementation.
 * Zero ESP-IDF / FreeRTOS / NimBLE dependencies; host-testable directly.
 */

#include "sola_mi_proto.h"

#include <stdio.h>
#include <string.h>

// ---- CRC-16/ARC & CRC-32 (IEEE 802.3) --------------------------------------

uint16_t sola_mi_crc16_arc(const uint8_t *data, size_t len) {
    uint16_t crc = 0;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1U) ? (uint16_t)((crc >> 1) ^ 0xA001U) : (uint16_t)(crc >> 1);
        }
    }
    return crc;
}

uint32_t sola_mi_crc32_update(uint32_t state, const uint8_t *data, size_t len) {
    uint32_t crc = state;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
        }
    }
    return crc;
}

uint32_t sola_mi_crc32_ieee(const uint8_t *data, size_t len) {
    return ~sola_mi_crc32_update(0xFFFFFFFFU, data, len);
}

// ---- Framing ---------------------------------------------------------------

const uint8_t SOLA_MI_START_SESSION_PAYLOAD[22] = {
    0x01,
    0x01, 0x03, 0x00, 0x01, 0x00, 0x00,
    0x02, 0x02, 0x00, 0x00, 0xFC,
    0x03, 0x02, 0x00, 0x20, 0x00,
    0x04, 0x02, 0x00, 0x10, 0x27,
};

size_t sola_mi_frame_encode(uint8_t kind, uint8_t seq,
                            const uint8_t *payload, uint16_t payload_len,
                            uint8_t *out, size_t out_cap) {
    size_t need = 8U + (size_t)payload_len;
    if (!out || out_cap < need) return 0;
    uint16_t crc = sola_mi_crc16_arc(payload, payload_len);
    out[0] = 0xA5;
    out[1] = 0xA5;
    out[2] = kind & 0x0FU;
    out[3] = seq;
    out[4] = (uint8_t)(payload_len & 0xFFU);
    out[5] = (uint8_t)(payload_len >> 8);
    out[6] = (uint8_t)(crc & 0xFFU);
    out[7] = (uint8_t)(crc >> 8);
    if (payload_len > 0 && payload) {
        memcpy(out + 8, payload, payload_len);
    }
    return need;
}

static void shift_left(uint8_t *buf, size_t *len, size_t drop) {
    if (drop >= *len) {
        *len = 0;
        return;
    }
    memmove(buf, buf + drop, *len - drop);
    *len -= drop;
}

bool sola_mi_frame_pop(uint8_t *buf, size_t *buf_len,
                       uint8_t *kind_out, uint8_t *seq_out,
                       uint8_t *payload_out, size_t payload_cap,
                       uint16_t *payload_len_out) {
    while (*buf_len >= 2) {
        if (buf[0] != 0xA5 || buf[1] != 0xA5) {
            size_t next = 1;
            while (next < *buf_len && buf[next] != 0xA5) next++;
            shift_left(buf, buf_len, next);
            continue;
        }
        if (*buf_len < 3) return false;
        uint8_t kind = buf[2] & 0x0FU;
        if (kind > SOLA_MI_KIND_DATA) {
            shift_left(buf, buf_len, 1);
            continue;
        }
        if (*buf_len < 8) return false;
        uint16_t plen = (uint16_t)buf[4] | ((uint16_t)buf[5] << 8);
        size_t total = 8U + (size_t)plen;
        if (*buf_len < total) return false;

        uint16_t crc = (uint16_t)buf[6] | ((uint16_t)buf[7] << 8);
        uint8_t seq = buf[3];
        uint16_t calc = sola_mi_crc16_arc(buf + 8, plen);

        if (calc == crc) {
            if (kind_out) *kind_out = kind;
            if (seq_out) *seq_out = seq;
            if (payload_len_out) *payload_len_out = plen;
            if (payload_out && payload_cap > 0) {
                size_t copy = plen < payload_cap ? plen : payload_cap;
                if (copy > 0) memcpy(payload_out, buf + 8, copy);
            }
            shift_left(buf, buf_len, total);
            return true;
        }
        // Bad CRC: discard this frame
        shift_left(buf, buf_len, total);
    }
    return false;
}

// ---- Minimal proto2 writer & reader ----------------------------------------

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    bool err;
} pb_w_t;

static void pb_put_byte(pb_w_t *w, uint8_t b) {
    if (w->err || w->len >= w->cap) {
        w->err = true;
        return;
    }
    w->buf[w->len++] = b;
}

static void pb_put_varint(pb_w_t *w, uint64_t v) {
    while (v >= 0x80U) {
        pb_put_byte(w, (uint8_t)((v & 0x7FU) | 0x80U));
        v >>= 7;
    }
    pb_put_byte(w, (uint8_t)v);
}

static void pb_f_varint(pb_w_t *w, uint32_t field, uint64_t v) {
    pb_put_varint(w, ((uint64_t)field << 3) | 0U);
    pb_put_varint(w, v);
}

static void pb_f_bytes(pb_w_t *w, uint32_t field, const uint8_t *data, size_t n) {
    pb_put_varint(w, ((uint64_t)field << 3) | 2U);
    pb_put_varint(w, (uint64_t)n);
    if (w->err || w->len + n > w->cap) {
        w->err = true;
        return;
    }
    if (n > 0 && data) memcpy(w->buf + w->len, data, n);
    w->len += n;
}

static void pb_f_str(pb_w_t *w, uint32_t field, const char *s) {
    pb_f_bytes(w, field, (const uint8_t *)s, strlen(s));
}

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t pos;
} pb_r_t;

static bool pb_read_varint(pb_r_t *r, uint64_t *out) {
    uint64_t res = 0;
    unsigned shift = 0;
    while (r->pos < r->len && shift < 64) {
        uint8_t b = r->data[r->pos++];
        res |= ((uint64_t)(b & 0x7FU)) << shift;
        if ((b & 0x80U) == 0) {
            *out = res;
            return true;
        }
        shift += 7;
    }
    return false;
}

typedef struct {
    uint32_t field;
    uint8_t wire;
    uint64_t varint;
    const uint8_t *blob;
    size_t blob_len;
} pb_tok_t;

static bool pb_next(pb_r_t *r, pb_tok_t *t) {
    if (r->pos >= r->len) return false;
    uint64_t key = 0;
    if (!pb_read_varint(r, &key) || (key >> 3) == 0) return false;
    t->field = (uint32_t)(key >> 3);
    t->wire = (uint8_t)(key & 7U);
    t->varint = 0;
    t->blob = NULL;
    t->blob_len = 0;
    switch (t->wire) {
    case 0:
        return pb_read_varint(r, &t->varint);
    case 1:
        if (r->len - r->pos < 8) return false;
        t->blob = r->data + r->pos;
        t->blob_len = 8;
        r->pos += 8;
        return true;
    case 2: {
        uint64_t n = 0;
        if (!pb_read_varint(r, &n) || n > (uint64_t)(r->len - r->pos)) return false;
        t->blob = r->data + r->pos;
        t->blob_len = (size_t)n;
        r->pos += (size_t)n;
        return true;
    }
    case 5:
        if (r->len - r->pos < 4) return false;
        t->blob = r->data + r->pos;
        t->blob_len = 4;
        r->pos += 4;
        return true;
    default:
        return false;
    }
}

static bool pb_find_blob(const uint8_t *pb, size_t len, uint32_t field,
                         const uint8_t **out_ptr, size_t *out_len) {
    pb_r_t r = {.data = pb, .len = len, .pos = 0};
    pb_tok_t t;
    bool found = false;
    while (pb_next(&r, &t)) {
        if (t.field == field && t.wire == 2) {
            *out_ptr = t.blob;
            *out_len = t.blob_len;
            found = true;
        }
    }
    return found;
}

static bool pb_find_varint(const uint8_t *pb, size_t len, uint32_t field, uint64_t *out) {
    pb_r_t r = {.data = pb, .len = len, .pos = 0};
    pb_tok_t t;
    bool found = false;
    while (pb_next(&r, &t)) {
        if (t.field == field && t.wire == 0) {
            *out = t.varint;
            found = true;
        }
    }
    return found;
}

// ---- Crypto: HKDF-SHA256, AES-128-CCM (4B tag), AES-128-CTR ----------------

bool sola_mi_derive_session_keys(const sola_mi_crypto_ops_t *ops,
                                 const uint8_t auth_key[16],
                                 const uint8_t phone_nonce[16],
                                 const uint8_t watch_nonce[16],
                                 sola_mi_session_keys_t *out_keys,
                                 uint8_t okm64_opt[64]) {
    if (!ops || !ops->hmac_sha256 || !auth_key || !phone_nonce || !watch_nonce) return false;
    uint8_t salt[32];
    memcpy(salt, phone_nonce, 16);
    memcpy(salt + 16, watch_nonce, 16);

    uint8_t prk[32];
    if (!ops->hmac_sha256(salt, 32, auth_key, 16, prk)) return false;

    static const uint8_t info[] = "miwear-auth";
    const size_t info_len = sizeof(info) - 1; // 11 bytes

    uint8_t okm[64];
    uint8_t t[32];
    uint8_t msg[32 + 16 + 1];

    // T(1) = HMAC(PRK, info || 0x01)
    memcpy(msg, info, info_len);
    msg[info_len] = 1;
    if (!ops->hmac_sha256(prk, 32, msg, info_len + 1, t)) return false;
    memcpy(okm, t, 32);

    // T(2) = HMAC(PRK, T(1) || info || 0x02)
    memcpy(msg, t, 32);
    memcpy(msg + 32, info, info_len);
    msg[32 + info_len] = 2;
    if (!ops->hmac_sha256(prk, 32, msg, 32 + info_len + 1, t)) return false;
    memcpy(okm + 32, t, 32);

    if (out_keys) {
        memcpy(out_keys->dec_key, okm, 16);
        memcpy(out_keys->enc_key, okm + 16, 16);
        memcpy(out_keys->dec_nonce, okm + 32, 4);
        memcpy(out_keys->enc_nonce, okm + 36, 4);
    }
    if (okm64_opt) {
        memcpy(okm64_opt, okm, 64);
    }
    memset(prk, 0, sizeof(prk));
    memset(t, 0, sizeof(t));
    memset(okm, 0, sizeof(okm));
    return true;
}

static void ccm_ctr_block(const uint8_t nonce[12], uint32_t ctr, uint8_t blk[16]) {
    blk[0] = 2; // L - 1 = 3 - 1 = 2 (12-byte nonce => 3-byte length/counter)
    memcpy(blk + 1, nonce, 12);
    blk[13] = (uint8_t)((ctr >> 16) & 0xFFU);
    blk[14] = (uint8_t)((ctr >> 8) & 0xFFU);
    blk[15] = (uint8_t)(ctr & 0xFFU);
}

size_t sola_mi_ccm_encrypt(const sola_mi_crypto_ops_t *ops,
                           const uint8_t key[16], const uint8_t nonce[12],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t *out, size_t out_cap) {
    const size_t tag_len = 4;
    if (!ops || !ops->aes128_ecb || !key || !nonce || !out) return 0;
    if (aad_len >= 0xFF00U || pt_len > 0xFFFFFFU || out_cap < pt_len + tag_len) return 0;

    // 1. CBC-MAC over B0, AAD (if non-empty), and plaintext
    uint8_t b0[16];
    b0[0] = (uint8_t)((aad_len > 0 ? 0x40U : 0x00U) | (((tag_len - 2U) / 2U) << 3) | 2U);
    memcpy(b0 + 1, nonce, 12);
    b0[13] = (uint8_t)((pt_len >> 16) & 0xFFU);
    b0[14] = (uint8_t)((pt_len >> 8) & 0xFFU);
    b0[15] = (uint8_t)(pt_len & 0xFFU);

    uint8_t mac[16];
    if (!ops->aes128_ecb(key, b0, mac)) return 0;

    if (aad_len > 0 && aad) {
        size_t pos = 0;
        uint8_t blk[16];
        // First AAD block starts with 2-byte big-endian length
        memset(blk, 0, 16);
        blk[0] = (uint8_t)(aad_len >> 8);
        blk[1] = (uint8_t)(aad_len & 0xFFU);
        size_t take = aad_len < 14 ? aad_len : 14;
        memcpy(blk + 2, aad, take);
        pos += take;
        for (int j = 0; j < 16; j++) blk[j] ^= mac[j];
        if (!ops->aes128_ecb(key, blk, mac)) return 0;

        while (pos < aad_len) {
            memset(blk, 0, 16);
            take = (aad_len - pos) < 16 ? (aad_len - pos) : 16;
            memcpy(blk, aad + pos, take);
            pos += take;
            for (int j = 0; j < 16; j++) blk[j] ^= mac[j];
            if (!ops->aes128_ecb(key, blk, mac)) return 0;
        }
    }

    for (size_t pos = 0; pos < pt_len; pos += 16) {
        uint8_t blk[16];
        memcpy(blk, mac, 16);
        size_t take = (pt_len - pos) < 16 ? (pt_len - pos) : 16;
        for (size_t j = 0; j < take; j++) blk[j] ^= pt[pos + j];
        if (!ops->aes128_ecb(key, blk, mac)) return 0;
    }

    // S0 masks the CBC-MAC tag
    uint8_t a0[16], s0[16];
    ccm_ctr_block(nonce, 0, a0);
    if (!ops->aes128_ecb(key, a0, s0)) return 0;
    uint8_t tag[4];
    for (size_t j = 0; j < tag_len; j++) tag[j] = (uint8_t)(mac[j] ^ s0[j]);

    // 2. CTR encrypt plaintext with counter 1, 2, ...
    uint32_t ctr = 1;
    for (size_t pos = 0; pos < pt_len; pos += 16, ctr++) {
        uint8_t ai[16], si[16];
        ccm_ctr_block(nonce, ctr, ai);
        if (!ops->aes128_ecb(key, ai, si)) return 0;
        size_t take = (pt_len - pos) < 16 ? (pt_len - pos) : 16;
        for (size_t j = 0; j < take; j++) out[pos + j] = (uint8_t)(pt[pos + j] ^ si[j]);
    }
    memcpy(out + pt_len, tag, tag_len);
    return pt_len + tag_len;
}

bool sola_mi_ctr_crypt(const sola_mi_crypto_ops_t *ops,
                       const uint8_t key[16],
                       const uint8_t *in, size_t len,
                       uint8_t *out) {
    if (!ops || !ops->aes128_ecb || !key || !in || !out) return false;
    uint8_t counter[16];
    memcpy(counter, key, 16); // V2 uses key itself as initial counter block (BE)

    for (size_t pos = 0; pos < len; pos += 16) {
        uint8_t ks[16];
        if (!ops->aes128_ecb(key, counter, ks)) return false;
        size_t take = (len - pos) < 16 ? (len - pos) : 16;
        for (size_t j = 0; j < take; j++) out[pos + j] = (uint8_t)(in[pos + j] ^ ks[j]);
        // Increment 128-bit big-endian counter
        for (int k = 15; k >= 0; k--) {
            if (++counter[k] != 0) break;
        }
    }
    return true;
}

// ---- Command builders ------------------------------------------------------

size_t sola_mi_build_auth_nonce(const uint8_t phone_nonce[16],
                                const char *app_device_id_opt,
                                uint8_t *out, size_t cap) {
    uint8_t vbuf[96], abuf[112];
    pb_w_t vw = {.buf = vbuf, .cap = sizeof(vbuf)};
    pb_f_bytes(&vw, 1, phone_nonce, 16);
    if (app_device_id_opt && app_device_id_opt[0]) {
        pb_f_str(&vw, 2, app_device_id_opt);
    }
    if (vw.err) return 0;

    pb_w_t aw = {.buf = abuf, .cap = sizeof(abuf)};
    pb_f_bytes(&aw, 30, vw.buf, vw.len);
    if (aw.err) return 0;

    pb_w_t cw = {.buf = out, .cap = cap};
    pb_f_varint(&cw, 1, 1);  // ACCOUNT
    pb_f_varint(&cw, 2, 26); // AUTH nonce
    pb_f_bytes(&cw, 3, aw.buf, aw.len);
    return cw.err ? 0 : cw.len;
}

size_t sola_mi_build_auth_confirm(const sola_mi_crypto_ops_t *ops,
                                  const uint8_t auth_key[16],
                                  const uint8_t phone_nonce[16],
                                  const uint8_t watch_nonce[16],
                                  const uint8_t watch_hmac[32],
                                  const char *device_name,
                                  sola_mi_session_keys_t *out_keys,
                                  uint8_t *out, size_t cap) {
    sola_mi_session_keys_t keys;
    if (!sola_mi_derive_session_keys(ops, auth_key, phone_nonce, watch_nonce, &keys, NULL)) {
        return 0;
    }

    // Verify watch HMAC: HMAC-SHA256(decKey, watchNonce || phoneNonce)
    uint8_t wp[32], calc_watch[32];
    memcpy(wp, watch_nonce, 16);
    memcpy(wp + 16, phone_nonce, 16);
    if (!ops->hmac_sha256(keys.dec_key, 16, wp, 32, calc_watch)) return 0;
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(calc_watch[i] ^ watch_hmac[i]);
    if (diff != 0) return 0;

    // Phone proof: HMAC-SHA256(encKey, phoneNonce || watchNonce)
    uint8_t pw[32], app_hmac[32];
    memcpy(pw, phone_nonce, 16);
    memcpy(pw + 16, watch_nonce, 16);
    if (!ops->hmac_sha256(keys.enc_key, 16, pw, 32, app_hmac)) return 0;

    // CompanionDevice{1: 1 (IOS), 3: device_name, 4: 0xFFFFFFFF}
    uint8_t comp_pt[96], comp_ct[104];
    pb_w_t comp = {.buf = comp_pt, .cap = sizeof(comp_pt)};
    pb_f_varint(&comp, 1, 1); // IOS over BLE V2
    pb_f_str(&comp, 3, (device_name && device_name[0]) ? device_name : "SolaWake");
    pb_f_varint(&comp, 4, 0xFFFFFFFFULL);
    if (comp.err) return 0;

    uint8_t ccm_nonce[12];
    memset(ccm_nonce, 0, sizeof(ccm_nonce));
    memcpy(ccm_nonce, keys.enc_nonce, 4);
    size_t ct_len = sola_mi_ccm_encrypt(ops, keys.enc_key, ccm_nonce, NULL, 0,
                                        comp.buf, comp.len, comp_ct, sizeof(comp_ct));
    if (ct_len == 0) return 0;

    // Auth.AppConfirm{1: app_hmac, 2: comp_ct} -> Account{32: confirm} -> Command{1: 1, 2: 27, 3: account}
    uint8_t cfbuf[160], abuf[180];
    pb_w_t cf = {.buf = cfbuf, .cap = sizeof(cfbuf)};
    pb_f_bytes(&cf, 1, app_hmac, 32);
    pb_f_bytes(&cf, 2, comp_ct, ct_len);
    if (cf.err) return 0;

    pb_w_t ac = {.buf = abuf, .cap = sizeof(abuf)};
    pb_f_bytes(&ac, 32, cf.buf, cf.len);
    if (ac.err) return 0;

    pb_w_t cw = {.buf = out, .cap = cap};
    pb_f_varint(&cw, 1, 1);
    pb_f_varint(&cw, 2, 27);
    pb_f_bytes(&cw, 3, ac.buf, ac.len);
    if (cw.err) return 0;

    if (out_keys) *out_keys = keys;
    return cw.len;
}

size_t sola_mi_build_simple_cmd(uint32_t type, uint32_t subtype, uint8_t *out, size_t cap) {
    pb_w_t cw = {.buf = out, .cap = cap};
    pb_f_varint(&cw, 1, type);
    pb_f_varint(&cw, 2, subtype);
    return cw.err ? 0 : cw.len;
}

size_t sola_mi_build_activity_today(uint8_t *out, size_t cap) {
    // Command{1: 8, 2: 1, 10: Health{5: SyncToday{1: 0}}}
    uint8_t rbuf[8], hbuf[16];
    pb_w_t rw = {.buf = rbuf, .cap = sizeof(rbuf)};
    pb_f_varint(&rw, 1, 0);
    pb_w_t hw = {.buf = hbuf, .cap = sizeof(hbuf)};
    pb_f_bytes(&hw, 5, rw.buf, rw.len);
    pb_w_t cw = {.buf = out, .cap = cap};
    pb_f_varint(&cw, 1, 8);
    pb_f_varint(&cw, 2, 1);
    pb_f_bytes(&cw, 10, hw.buf, hw.len);
    return (rw.err || hw.err || cw.err) ? 0 : cw.len;
}

size_t sola_mi_build_activity_past(uint8_t *out, size_t cap) {
    return sola_mi_build_simple_cmd(8, 2, out, cap);
}

size_t sola_mi_build_activity_fetch(const uint8_t file_id[7], uint8_t *out, size_t cap) {
    // Command{1: 8, 2: 3, 10: Health{2: file_id(7)}}
    uint8_t hbuf[16];
    pb_w_t hw = {.buf = hbuf, .cap = sizeof(hbuf)};
    pb_f_bytes(&hw, 2, file_id, 7);
    pb_w_t cw = {.buf = out, .cap = cap};
    pb_f_varint(&cw, 1, 8);
    pb_f_varint(&cw, 2, 3);
    pb_f_bytes(&cw, 10, hw.buf, hw.len);
    return (hw.err || cw.err) ? 0 : cw.len;
}

size_t sola_mi_build_find_band(bool start, uint8_t *out, size_t cap) {
    // Command{1: 2, 2: 18, 4: System{5: start ? 0 : 1}}
    uint8_t sbuf[8];
    pb_w_t sw = {.buf = sbuf, .cap = sizeof(sbuf)};
    pb_f_varint(&sw, 5, start ? 0 : 1);
    pb_w_t cw = {.buf = out, .cap = cap};
    pb_f_varint(&cw, 1, 2);
    pb_f_varint(&cw, 2, 18);
    pb_f_bytes(&cw, 4, sw.buf, sw.len);
    return (sw.err || cw.err) ? 0 : cw.len;
}

size_t sola_mi_build_notify(uint32_t id, const char *app_name,
                            const char *title, const char *body,
                            const char *ts_compact,
                            uint8_t *out, size_t cap) {
    // Command{1:7, 2:0, 9:Notification{3:N2{1:N3{1:pkg, 2:app, 3:title, 4:"", 5:body, 6:ts, 7:id}}}}
    uint8_t n3b[384], n2b[400], nb[416];
    pb_w_t n3 = {.buf = n3b, .cap = sizeof(n3b)};
    pb_f_str(&n3, 1, "com.sola.wake");
    pb_f_str(&n3, 2, (app_name && app_name[0]) ? app_name : "Muse");
    pb_f_str(&n3, 3, title ? title : "Muse");
    pb_f_str(&n3, 4, "");
    pb_f_str(&n3, 5, body ? body : "");
    pb_f_str(&n3, 6, (ts_compact && ts_compact[0]) ? ts_compact : "20261208T120000");
    pb_f_varint(&n3, 7, id);
    if (n3.err) return 0;

    pb_w_t n2 = {.buf = n2b, .cap = sizeof(n2b)};
    pb_f_bytes(&n2, 1, n3.buf, n3.len);
    if (n2.err) return 0;

    pb_w_t notif = {.buf = nb, .cap = sizeof(nb)};
    pb_f_bytes(&notif, 3, n2.buf, n2.len);
    if (notif.err) return 0;

    pb_w_t cw = {.buf = out, .cap = cap};
    pb_f_varint(&cw, 1, 7);
    pb_f_varint(&cw, 2, 0);
    pb_f_bytes(&cw, 9, notif.buf, notif.len);
    return cw.err ? 0 : cw.len;
}

size_t sola_mi_build_bind_start(const uint8_t user_id_md5[16], const char *device_name_opt,
                                uint8_t *out, size_t cap) {
    // Command{1: 1, 2: 17, 3: Account{11: BindStartV2{1: false, 2: md5(16), [3: device_name]}}}
    uint8_t sbuf[96], abuf[112];
    pb_w_t sw = {.buf = sbuf, .cap = sizeof(sbuf)};
    pb_f_varint(&sw, 1, 0); // check_dynamic_code = false
    pb_f_bytes(&sw, 2, user_id_md5, 16);
    if (device_name_opt && device_name_opt[0]) {
        pb_f_str(&sw, 3, device_name_opt);
    }
    if (sw.err) return 0;

    pb_w_t aw = {.buf = abuf, .cap = sizeof(abuf)};
    pb_f_bytes(&aw, 11, sw.buf, sw.len);
    if (aw.err) return 0;

    pb_w_t cw = {.buf = out, .cap = cap};
    pb_f_varint(&cw, 1, 1);
    pb_f_varint(&cw, 2, 17);
    pb_f_bytes(&cw, 3, aw.buf, aw.len);
    return cw.err ? 0 : cw.len;
}

// ---- Command parsers -------------------------------------------------------

bool sola_mi_parse_cmd_hdr(const uint8_t *pb, size_t len, sola_mi_cmd_hdr_t *out) {
    if (!pb || !out) return false;
    memset(out, 0, sizeof(*out));
    uint64_t t = 0, s = 0, st = 0;
    if (!pb_find_varint(pb, len, 1, &t)) return false;
    out->type = (uint32_t)t;
    if (pb_find_varint(pb, len, 2, &s)) out->subtype = (uint32_t)s;
    if (pb_find_varint(pb, len, 100, &st)) {
        out->has_status = true;
        out->status = (uint32_t)st;
    }
    return true;
}

bool sola_mi_parse_device_verify(const uint8_t *pb, size_t len,
                                 uint8_t watch_nonce[16], uint8_t watch_hmac[32]) {
    const uint8_t *acct = NULL, *dv = NULL, *wn = NULL, *wh = NULL;
    size_t acct_len = 0, dv_len = 0, wn_len = 0, wh_len = 0;
    if (!pb_find_blob(pb, len, 3, &acct, &acct_len)) return false;
    if (!pb_find_blob(acct, acct_len, 31, &dv, &dv_len)) return false;
    if (!pb_find_blob(dv, dv_len, 1, &wn, &wn_len) || wn_len != 16) return false;
    if (!pb_find_blob(dv, dv_len, 2, &wh, &wh_len) || wh_len != 32) return false;
    memcpy(watch_nonce, wn, 16);
    memcpy(watch_hmac, wh, 32);
    return true;
}

bool sola_mi_parse_battery(const uint8_t *pb, size_t len, sola_mi_battery_t *out) {
    memset(out, 0, sizeof(*out));
    const uint8_t *sys = NULL, *pwr = NULL, *bat = NULL;
    size_t sys_len = 0, pwr_len = 0, bat_len = 0;
    if (!pb_find_blob(pb, len, 4, &sys, &sys_len)) return false;
    if (!pb_find_blob(sys, sys_len, 2, &pwr, &pwr_len)) return false;
    if (!pb_find_blob(pwr, pwr_len, 1, &bat, &bat_len)) return false;
    uint64_t v = 0;
    if (pb_find_varint(bat, bat_len, 1, &v)) {
        out->has_level = true;
        out->level = (uint32_t)v;
    }
    if (pb_find_varint(bat, bat_len, 2, &v)) {
        out->has_state = true;
        out->state = (uint32_t)v;
    }
    return out->has_level || out->has_state;
}

static void copy_clean_str(const uint8_t *src, size_t n, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src || n == 0) { dst[0] = '\0'; return; }
    size_t take = n < cap - 1 ? n : cap - 1;
    for (size_t i = 0; i < take; i++) {
        dst[i] = (src[i] >= 0x20 && src[i] <= 0x7E) ? (char)src[i] : '.';
    }
    dst[take] = '\0';
}

bool sola_mi_parse_device_info(const uint8_t *pb, size_t len, sola_mi_device_info_t *out) {
    memset(out, 0, sizeof(*out));
    const uint8_t *sys = NULL, *di = NULL;
    size_t sys_len = 0, di_len = 0;
    if (!pb_find_blob(pb, len, 4, &sys, &sys_len)) return false;
    if (!pb_find_blob(sys, sys_len, 3, &di, &di_len)) return false;

    const uint8_t *p = NULL;
    size_t n = 0;
    if (pb_find_blob(di, di_len, 4, &p, &n)) copy_clean_str(p, n, out->model, sizeof(out->model));
    if (pb_find_blob(di, di_len, 2, &p, &n)) copy_clean_str(p, n, out->firmware, sizeof(out->firmware));
    if (pb_find_blob(di, di_len, 1, &p, &n) && n > 0) {
        char raw_sn[32];
        copy_clean_str(p, n, raw_sn, sizeof(raw_sn));
        size_t sl = strlen(raw_sn);
        if (sl <= 4) {
            snprintf(out->serial_masked, sizeof(out->serial_masked), "****");
        } else {
            snprintf(out->serial_masked, sizeof(out->serial_masked), "****%s", raw_sn + sl - 4);
        }
    }
    return out->model[0] || out->firmware[0];
}

bool sola_mi_parse_bind_reply(const uint8_t *pb, size_t len, sola_mi_bind_info_t *out) {
    if (!pb || !out) return false;
    memset(out, 0, sizeof(*out));
    const uint8_t *acct = NULL;
    size_t acct_len = 0;
    if (!pb_find_blob(pb, len, 3, &acct, &acct_len)) return false;

    uint64_t v = 0;
    if (pb_find_varint(acct, acct_len, 3, &v)) {
        out->has_error = true;
        out->error_code = (uint32_t)v;
    }
    const uint8_t *bi = NULL;
    size_t bi_len = 0;
    if (pb_find_blob(acct, acct_len, 12, &bi, &bi_len)) {
        out->has_info = true;
        if (pb_find_varint(bi, bi_len, 1, &v)) out->verify_mode = (uint32_t)v;
        if (pb_find_varint(bi, bi_len, 5, &v)) out->oob_mode = (uint32_t)v;
        const uint8_t *mp = NULL;
        size_t mlen = 0;
        if (pb_find_blob(bi, bi_len, 4, &mp, &mlen)) {
            copy_clean_str(mp, mlen, out->model, sizeof(out->model));
        }
    }
    return out->has_error || out->has_info;
}

bool sola_mi_parse_live_stats(const uint8_t *pb, size_t len, sola_mi_live_stats_t *out) {
    memset(out, 0, sizeof(*out));
    const uint8_t *hlth = NULL, *st = NULL;
    size_t hlth_len = 0, st_len = 0;
    if (!pb_find_blob(pb, len, 10, &hlth, &hlth_len)) return false;
    if (!pb_find_blob(hlth, hlth_len, 39, &st, &st_len)) return false;
    uint64_t v = 0;
    if (pb_find_varint(st, st_len, 1, &v)) out->steps = (uint32_t)v;
    if (pb_find_varint(st, st_len, 2, &v)) out->calories = (uint32_t)v;
    if (pb_find_varint(st, st_len, 3, &v)) out->distance = (uint32_t)v;
    if (pb_find_varint(st, st_len, 4, &v)) out->heart_rate = (uint32_t)v;
    if (pb_find_varint(st, st_len, 5, &v)) out->intensity = (uint32_t)v;
    if (pb_find_varint(st, st_len, 6, &v)) out->standing_hours = (uint32_t)v;
    return true;
}

static bool parse_state_sub(const uint8_t *pb, size_t len, uint32_t sys_field,
                            sola_mi_state_msg_t *out) {
    memset(out, 0, sizeof(*out));
    const uint8_t *sys = NULL, *st = NULL;
    size_t sys_len = 0, st_len = 0;
    if (!pb_find_blob(pb, len, 4, &sys, &sys_len)) return false;
    if (!pb_find_blob(sys, sys_len, sys_field, &st, &st_len)) return false;
    out->present = true;
    uint64_t v = 0;
    if (pb_find_varint(st, st_len, 1, &v)) { out->has_f1 = true; out->f1 = (uint32_t)v; }
    if (pb_find_varint(st, st_len, 2, &v)) { out->has_f2 = true; out->f2 = (uint32_t)v; }
    if (pb_find_varint(st, st_len, 3, &v)) { out->has_f3 = true; out->f3 = (uint32_t)v; }
    if (pb_find_varint(st, st_len, 4, &v)) { out->has_f4 = true; out->f4 = (uint32_t)v; }
    const uint8_t *act = NULL;
    size_t act_len = 0;
    if (pb_find_blob(st, st_len, 5, &act, &act_len)) {
        out->has_f5 = true;
        if (pb_find_varint(act, act_len, 1, &v)) out->f5_type = (uint32_t)v;
        if (pb_find_varint(act, act_len, 2, &v)) out->f5_state = (uint32_t)v;
    }
    return true;
}

bool sola_mi_parse_basic_state_78(const uint8_t *pb, size_t len, sola_mi_state_msg_t *out) {
    return parse_state_sub(pb, len, 48, out);
}

bool sola_mi_parse_pushed_state_79(const uint8_t *pb, size_t len, sola_mi_state_msg_t *out) {
    return parse_state_sub(pb, len, 49, out);
}

size_t sola_mi_parse_file_ids(const uint8_t *pb, size_t len,
                              uint8_t (*out_ids)[7], size_t max_ids) {
    const uint8_t *hlth = NULL, *blob = NULL;
    size_t hlth_len = 0, blob_len = 0;
    if (!pb_find_blob(pb, len, 10, &hlth, &hlth_len)) return 0;
    if (!pb_find_blob(hlth, hlth_len, 2, &blob, &blob_len)) return 0;
    if (blob_len == 0 || (blob_len % 7U) != 0) return 0;

    size_t count = 0;
    for (size_t off = 0; off + 7 <= blob_len && count < max_ids; off += 7) {
        sola_mi_file_id_t id;
        sola_mi_decode_file_id(blob + off, &id);
        if (id.ts == 0 && id.version == 0) continue; // placeholder
        memcpy(out_ids[count++], blob + off, 7);
    }
    return count;
}

// ---- Activity File ID & DailyDetails (v1-v4) decoder -----------------------

void sola_mi_decode_file_id(const uint8_t raw[7], sola_mi_file_id_t *out) {
    memcpy(out->raw, raw, 7);
    out->ts = (uint32_t)raw[0] | ((uint32_t)raw[1] << 8) |
              ((uint32_t)raw[2] << 16) | ((uint32_t)raw[3] << 24);
    out->tz_q15 = (int8_t)raw[4];
    out->version = raw[5];
    uint8_t flags = raw[6];
    out->type = (flags >> 7) & 1U;
    out->subtype = (flags & 0x7FU) >> 2;
    out->detail_type = flags & 0x03U;
}

const char *sola_mi_file_kind_name(const sola_mi_file_id_t *id) {
    if (id->type == 0) {
        if (id->subtype == 0x00 && id->detail_type == 0) return "daily_details";
        if (id->subtype == 0x00 && id->detail_type == 1) return "daily_summary";
        if (id->subtype == 0x03) return "sleep_stages";
        if (id->subtype == 0x06) return "manual_samples";
        if (id->subtype == 0x08) return "sleep_details";
        return "activity_other";
    }
    if (id->detail_type == 0) return "sport_details";
    if (id->detail_type == 1) return "sport_summary";
    if (id->detail_type == 2) return "sport_gps";
    return "sport_other";
}

static uint8_t get_nibble(const uint8_t *hdr, int group) {
    uint8_t b = hdr[group / 2];
    return (group & 1) ? (b & 0x0FU) : (uint8_t)(b >> 4);
}

static uint32_t read_u_le(const uint8_t *p, size_t w) {
    if (w == 1) return p[0];
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

bool sola_mi_parse_daily_details(const uint8_t *file_data, size_t file_len,
                                 sola_mi_daily_summary_t *out) {
    if (!file_data || !out || file_len < 12) return false;
    memset(out, 0, sizeof(*out));
    sola_mi_decode_file_id(file_data, &out->id);

    uint32_t expected_crc = (uint32_t)file_data[file_len - 4] |
                            ((uint32_t)file_data[file_len - 3] << 8) |
                            ((uint32_t)file_data[file_len - 2] << 16) |
                            ((uint32_t)file_data[file_len - 1] << 24);
    uint32_t actual_crc = sola_mi_crc32_ieee(file_data, file_len - 4);
    out->crc_ok = (expected_crc == actual_crc);
    if (!out->crc_ok) return false;

    if (out->id.type != 0 || out->id.subtype != 0x00 || out->id.detail_type != 0) {
        return false;
    }

    // Body starts at offset 8 (7-byte id + 1 pad byte), ends before 4-byte CRC
    const uint8_t *body = file_data + 8;
    size_t body_len = file_len - 12;

    size_t hdr_len = 0;
    int max_groups = 0;
    if (out->id.version == 1 || out->id.version == 2) { hdr_len = 4; max_groups = 7; }
    else if (out->id.version == 3) { hdr_len = 5; max_groups = 9; }
    else if (out->id.version == 4) { hdr_len = 6; max_groups = 11; }
    else return false;

    if (body_len < hdr_len) return false;
    const uint8_t *hdr = body;
    size_t pos = hdr_len;

    // Width in bytes per group g0..g10 (docs/ACTIVITY.md §6.1)
    static const uint8_t g_width[11] = {2, 1, 1, 2, 1, 1, 2, 1, 1, 2, 2};
    uint8_t nib[11] = {0};
    for (int g = 0; g < max_groups; g++) nib[g] = get_nibble(hdr, g);

    uint32_t minute_idx = 0;
    out->min_bpm = 0xFF;

    while (pos < body_len) {
        // Compute minimum bytes for this record before consuming
        size_t need = 0;
        for (int g = 0; g < max_groups; g++) {
            if (nib[g] & 0x08U) need += g_width[g];
        }
        if (pos + need > body_len) break;

        uint16_t steps = 0;
        bool has_extra = false;
        uint8_t bpm = 0;
        uint8_t spo2 = 0;
        uint8_t stress = 0;

        // Groups 0..6 (or 0..8 for v3/v4), then optional extra byte, then g9..g10 for v4
        int pre_extra_end = (out->id.version >= 3) ? 9 : 7;
        for (int g = 0; g < pre_extra_end && g < max_groups; g++) {
            if (!(nib[g] & 0x08U)) continue;
            uint32_t val = read_u_le(body + pos, g_width[g]);
            pos += g_width[g];
            if (g == 0) {
                if ((nib[0] & 0x02U) && ((val >> 14) & 1U)) has_extra = true;
                if (nib[0] & 0x01U) steps = (uint16_t)(val & 0x3FFFU);
            } else if (g == 4) {
                if (nib[4] & 0x04U) bpm = (uint8_t)val;
            } else if (g == 7) {
                if (nib[7] & 0x04U) spo2 = (uint8_t)val;
            } else if (g == 8) {
                if ((nib[8] & 0x04U) && val != 255U) stress = (uint8_t)val;
            }
        }
        if (has_extra) {
            if (pos + 1 > body_len) break;
            pos += 1;
        }
        for (int g = pre_extra_end; g < max_groups; g++) {
            if (!(nib[g] & 0x08U)) continue;
            if (pos + g_width[g] > body_len) { pos = body_len; break; }
            pos += g_width[g];
        }

        uint32_t ts = out->id.ts + minute_idx * 60U;
        if (bpm >= 10 && bpm <= 250) {
            sola_mi_daily_hr_sample_t s = {
                .measured_at_s = ts,
                .bpm = bpm,
                .steps = steps,
                .spo2 = spo2,
                .stress = stress,
            };
            if (out->valid_hr_count == 0) out->first_valid = s;
            out->last_valid = s;
            out->valid_hr_count++;
            if (bpm < out->min_bpm) out->min_bpm = bpm;
            if (bpm > out->max_bpm) out->max_bpm = bpm;
        }
        minute_idx++;
    }

    out->total_minutes = minute_idx;
    if (out->valid_hr_count == 0) out->min_bpm = 0;
    return true;
}

// ---- Streaming SleepDetails v6 (type=0, subtype=0x08) parser ---------------

static uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64_le(const uint8_t *p) {
    return (uint64_t)rd_u32_le(p) | ((uint64_t)rd_u32_le(p + 4) << 32);
}

static uint16_t rd_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static bool sleep_type_has_no_data(uint8_t t) {
    // Per Gadgetbridge SleepDetailsParser + freeband Band 10 Pro v6 measurements:
    // types 2,3,9,12,13,14,15,18,19 carry a flag in dataLen and 0 payload bytes.
    switch (t) {
    case 2: case 3: case 9: case 12: case 13:
    case 14: case 15: case 18: case 19:
        return true;
    default:
        return false;
    }
}

static void sleep_commit_t16(sola_mi_sleep_parser_t *p) {
    if (p->t16_pos < 13) return;
    const uint8_t *b = p->t16_buf;
    p->out.has_type16 = true;
    p->out.type16_ts = p->pkt_ts;
    p->out.sleep_index = (uint8_t)(b[0] >> 4);
    p->out.wake_count = (uint8_t)(b[0] & 0x0FU);
    p->out.sleep_duration_min = rd_u16_be(b + 1);
    p->out.wake_duration_min = rd_u16_be(b + 3);
    p->out.light_duration_min = rd_u16_be(b + 5);
    p->out.rem_duration_min = rd_u16_be(b + 7);
    p->out.deep_duration_min = rd_u16_be(b + 9);
    p->out.type16_flags = b[11];
    p->out.unk_duration_min = b[12];
}

static void sleep_commit_t17(sola_mi_sleep_parser_t *p) {
    p->out.has_type17 = true;
    p->out.type17_ts = p->pkt_ts;
    p->out.stage_entries = p->cur17_entries;
    p->out.stage_deep_min = p->cur17_deep;
    p->out.stage_light_min = p->cur17_light;
    p->out.stage_rem_min = p->cur17_rem;
    p->out.stage_awake_min = p->cur17_awake;
}

static void sleep_feed_body_byte(sola_mi_sleep_parser_t *p, uint8_t b) {
    uint32_t off = p->body_off++;
    // Skip file ID (7B) + pad (1B) + minimum fixed header (12B) before magic sync
    if (off < 20U) return;

    if (p->scan_state == 0) { // ST_SYNC
        p->magic[0] = p->magic[1];
        p->magic[1] = p->magic[2];
        p->magic[2] = p->magic[3];
        p->magic[3] = b;
        if (p->magic[0] == 0xFB && p->magic[1] == 0xFA &&
            p->magic[2] == 0xFC && p->magic[3] == 0xFF) {
            memcpy(p->pkt_hdr, p->magic, 4);
            p->hdr_pos = 4;
            p->scan_state = 1; // ST_HDR
        }
        return;
    }

    if (p->scan_state == 1) { // ST_HDR
        p->pkt_hdr[p->hdr_pos++] = b;
        if (p->hdr_pos < 17) return;

        if (p->pkt_hdr[4] != 17) {
            // False sync; resume scanning
            memset(p->magic, 0, sizeof(p->magic));
            p->scan_state = 0;
            return;
        }
        p->pkt_ts = (int64_t)rd_u64_le(p->pkt_hdr + 5);
        p->pkt_type = p->pkt_hdr[14];
        uint16_t dlen = rd_u16_be(p->pkt_hdr + 15);
        uint32_t pay_len = sleep_type_has_no_data(p->pkt_type) ? 0U : (uint32_t)dlen;
        p->out.packet_count++;
        memset(p->magic, 0, sizeof(p->magic));

        if (pay_len == 0U) {
            p->scan_state = 0;
        } else if (p->pkt_type == 16 && pay_len >= 13U) {
            p->pay_rem = pay_len;
            p->t16_pos = 0;
            p->scan_state = 2; // ST_CAP_16
        } else if (p->pkt_type == 17 && pay_len >= 2U && (pay_len & 1U) == 0U) {
            p->pay_rem = pay_len;
            p->t17_have_hi = false;
            p->cur17_entries = 0;
            p->cur17_deep = 0;
            p->cur17_light = 0;
            p->cur17_rem = 0;
            p->cur17_awake = 0;
            p->scan_state = 3; // ST_CAP_17
        } else {
            p->pay_rem = pay_len;
            p->scan_state = 4; // ST_SKIP
        }
        return;
    }

    if (p->scan_state == 2) { // ST_CAP_16
        if (p->t16_pos < sizeof(p->t16_buf)) {
            p->t16_buf[p->t16_pos++] = b;
        }
        if (--p->pay_rem == 0U) {
            sleep_commit_t16(p);
            p->scan_state = 0;
        }
        return;
    }

    if (p->scan_state == 3) { // ST_CAP_17
        if (!p->t17_have_hi) {
            p->t17_hi = b;
            p->t17_have_hi = true;
        } else {
            uint16_t w = (uint16_t)(((uint16_t)p->t17_hi << 8) | (uint16_t)b);
            uint8_t st = (uint8_t)(w >> 12);
            uint16_t mins = (uint16_t)(w & 0x0FFFU);
            p->cur17_entries++;
            if (st == 0) p->cur17_awake = (uint16_t)(p->cur17_awake + mins);
            else if (st == 1) p->cur17_light = (uint16_t)(p->cur17_light + mins);
            else if (st == 2) p->cur17_deep = (uint16_t)(p->cur17_deep + mins);
            else if (st == 3) p->cur17_rem = (uint16_t)(p->cur17_rem + mins);
            p->t17_have_hi = false;
        }
        if (--p->pay_rem == 0U) {
            sleep_commit_t17(p);
            p->scan_state = 0;
        }
        return;
    }

    if (p->scan_state == 4) { // ST_SKIP
        if (--p->pay_rem == 0U) {
            p->scan_state = 0;
        }
    }
}

void sola_mi_sleep_init(sola_mi_sleep_parser_t *p) {
    if (!p) return;
    memset(p, 0, sizeof(*p));
    p->crc_state = 0xFFFFFFFFU;
}

void sola_mi_sleep_feed(sola_mi_sleep_parser_t *p, const uint8_t *data, size_t len) {
    if (!p || !data || len == 0) return;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = data[i];
        if (p->head_len < sizeof(p->head)) {
            p->head[p->head_len++] = b;
        }
        p->total_len++;
        if (p->tail_len < 4) {
            p->tail4[p->tail_len++] = b;
        } else {
            uint8_t out_b = p->tail4[0];
            p->tail4[0] = p->tail4[1];
            p->tail4[1] = p->tail4[2];
            p->tail4[2] = p->tail4[3];
            p->tail4[3] = b;
            p->crc_state = sola_mi_crc32_update(p->crc_state, &out_b, 1);
            sleep_feed_body_byte(p, out_b);
        }
    }
}

static bool bitmap_msb_bit(const uint8_t *bm, int idx) {
    return ((bm[idx / 8] >> (7 - (idx % 8))) & 1U) != 0U;
}

bool sola_mi_sleep_finish(sola_mi_sleep_parser_t *p, sola_mi_sleep_summary_t *out) {
    if (!p || !out) return false;
    p->out.file_bytes = p->total_len;
    if (p->total_len < 12U || p->tail_len < 4) {
        *out = p->out;
        return false;
    }

    sola_mi_decode_file_id(p->head, &p->out.id);
    p->out.pad_byte = p->head[7];
    p->out.expected_crc = rd_u32_le(p->tail4);
    p->out.actual_crc = ~p->crc_state;
    p->out.crc_ok = (p->out.expected_crc == p->out.actual_crc);
    if (!p->out.crc_ok) {
        *out = p->out;
        return false;
    }

    if (p->out.id.type != 0 || p->out.id.subtype != 0x08) {
        *out = p->out;
        return false;
    }

    p->out.supported_version = (p->out.id.version == 6);
    if (!p->out.supported_version) {
        *out = p->out;
        return false;
    }

    size_t body_avail = p->head_len > 8 ? (size_t)(p->head_len - 8) : 0;
    size_t body_total = (size_t)(p->total_len - 12U);
    if (body_avail > body_total) body_avail = body_total;
    if (body_avail < 12U) {
        *out = p->out;
        return false;
    }

    const uint8_t *body = p->head + 8;
    p->out.bitmap[0] = body[0];
    p->out.bitmap[1] = body[1];
    p->out.bitmap[2] = body[2];

    size_t pos = 3;
    p->out.is_awake = body[pos++];
    p->out.bedtime_s = rd_u32_le(body + pos); pos += 4;
    p->out.wakeup_s = rd_u32_le(body + pos); pos += 4;
    if (bitmap_msb_bit(p->out.bitmap, 3) && pos < body_avail) {
        p->out.has_quality = true;
        p->out.sleep_quality = body[pos++];
    }
    if (pos + 9 + 8 <= body_avail) {
        pos += 9; // v5/v6 unknown 9 bytes
        p->out.has_times2 = true;
        p->out.bedtime2_s = rd_u32_le(body + pos); pos += 4;
        p->out.wakeup2_s = rd_u32_le(body + pos); pos += 4;
    }

    bool times_valid = (p->out.bedtime_s >= 1577836800U && // >= 2020-01-01
                        p->out.wakeup_s > p->out.bedtime_s &&
                        (p->out.wakeup_s - p->out.bedtime_s) <= 36U * 3600U);
    p->out.parsed_ok = times_valid;
    *out = p->out;
    return p->out.parsed_ok;
}
