#include "cpacket/tlv.h"

#include <string.h>

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8u) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24u) & 0xFFu);
    p[1] = (uint8_t)((v >> 16u) & 0xFFu);
    p[2] = (uint8_t)((v >> 8u) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

pkt_status_t pkt_tlv_writer_init(pkt_tlv_writer_t *w, uint8_t *buf, size_t cap) {
    if (w == NULL || (buf == NULL && cap > 0u)) {
        return PKT_ERR_NULL_PTR;
    }
    w->buf = buf;
    w->cap = cap;
    w->len = 0u;
    return PKT_OK;
}

pkt_status_t pkt_tlv_add(pkt_tlv_writer_t *w, uint8_t tag, const uint8_t *val, uint8_t len) {
    size_t needed;

    if (w == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (len > 0u && val == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (w->buf == NULL) {
        return PKT_ERR_NULL_PTR;
    }

    needed = 2u + (size_t)len;
    if (w->len > w->cap || (w->cap - w->len) < needed) {
        return PKT_ERR_TLV_OVERFLOW;
    }

    w->buf[w->len] = tag;
    w->buf[w->len + 1u] = len;
    if (len > 0u) {
        memcpy(&w->buf[w->len + 2u], val, (size_t)len);
    }
    w->len += needed;
    return PKT_OK;
}

pkt_status_t pkt_tlv_add_accel(pkt_tlv_writer_t *w, int16_t x_mg, int16_t y_mg, int16_t z_mg) {
    uint8_t buf[6];
    put_be16(&buf[0], (uint16_t)x_mg);
    put_be16(&buf[2], (uint16_t)y_mg);
    put_be16(&buf[4], (uint16_t)z_mg);
    return pkt_tlv_add(w, (uint8_t)PKT_TLV_ACCEL_XYZ, buf, 6u);
}

pkt_status_t pkt_tlv_add_gyro(pkt_tlv_writer_t *w, int16_t x_01dps, int16_t y_01dps, int16_t z_01dps) {
    uint8_t buf[6];
    put_be16(&buf[0], (uint16_t)x_01dps);
    put_be16(&buf[2], (uint16_t)y_01dps);
    put_be16(&buf[4], (uint16_t)z_01dps);
    return pkt_tlv_add(w, (uint8_t)PKT_TLV_GYRO_XYZ, buf, 6u);
}

pkt_status_t pkt_tlv_add_heart_rate(pkt_tlv_writer_t *w, uint8_t bpm) {
    return pkt_tlv_add(w, (uint8_t)PKT_TLV_HEART_RATE, &bpm, 1u);
}

pkt_status_t pkt_tlv_add_temp_c_x100(pkt_tlv_writer_t *w, int16_t temp_x100) {
    uint8_t buf[2];
    put_be16(&buf[0], (uint16_t)temp_x100);
    return pkt_tlv_add(w, (uint8_t)PKT_TLV_TEMP_C_X100, buf, 2u);
}

pkt_status_t pkt_tlv_add_battery(pkt_tlv_writer_t *w, uint8_t pct) {
    return pkt_tlv_add(w, (uint8_t)PKT_TLV_BATTERY_PCT, &pct, 1u);
}

pkt_status_t pkt_tlv_add_status_flags(pkt_tlv_writer_t *w, uint32_t flags) {
    uint8_t buf[4];
    put_be32(&buf[0], flags);
    return pkt_tlv_add(w, (uint8_t)PKT_TLV_STATUS_FLAGS, buf, 4u);
}

pkt_status_t pkt_tlv_iter_init(pkt_tlv_iter_t *it, const uint8_t *buf, size_t len) {
    if (it == NULL || (buf == NULL && len > 0u)) {
        return PKT_ERR_NULL_PTR;
    }
    it->buf = buf;
    it->len = len;
    it->offset = 0u;
    return PKT_OK;
}

pkt_status_t pkt_tlv_next(pkt_tlv_iter_t *it, pkt_tlv_record_t *out_rec) {
    uint8_t tag;
    uint8_t val_len;
    size_t rem;

    if (it == NULL || out_rec == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (it->offset >= it->len) {
        return PKT_ERR_NOT_FOUND;
    }

    rem = it->len - it->offset;
    if (rem < 2u) {
        return PKT_ERR_TLV_TRUNCATED;
    }

    tag = it->buf[it->offset];
    val_len = it->buf[it->offset + 1u];
    if ((rem - 2u) < (size_t)val_len) {
        return PKT_ERR_TLV_TRUNCATED;
    }

    out_rec->tag = tag;
    out_rec->length = val_len;
    out_rec->value = (val_len > 0u) ? &it->buf[it->offset + 2u] : NULL;
    it->offset += 2u + (size_t)val_len;
    return PKT_OK;
}
