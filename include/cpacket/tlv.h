#ifndef CPACKET_TLV_H
#define CPACKET_TLV_H

#include <stddef.h>
#include <stdint.h>

#include "cpacket/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum pkt_tlv_tag {
    PKT_TLV_ACCEL_XYZ    = 0x01u,
    PKT_TLV_GYRO_XYZ     = 0x02u,
    PKT_TLV_HEART_RATE   = 0x03u,
    PKT_TLV_TEMP_C_X100  = 0x04u,
    PKT_TLV_BATTERY_PCT  = 0x05u,
    PKT_TLV_STATUS_FLAGS = 0x06u
} pkt_tlv_tag_t;

typedef struct pkt_tlv_writer {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
} pkt_tlv_writer_t;

typedef struct pkt_tlv_iter {
    const uint8_t *buf;
    size_t         len;
    size_t         offset;
} pkt_tlv_iter_t;

typedef struct pkt_tlv_record {
    uint8_t        tag;
    uint8_t        length;
    const uint8_t *value;
} pkt_tlv_record_t;

pkt_status_t pkt_tlv_writer_init(pkt_tlv_writer_t *w, uint8_t *buf, size_t cap);
pkt_status_t pkt_tlv_add(pkt_tlv_writer_t *w, uint8_t tag, const uint8_t *val, uint8_t len);
pkt_status_t pkt_tlv_add_accel(pkt_tlv_writer_t *w, int16_t x_mg, int16_t y_mg, int16_t z_mg);
pkt_status_t pkt_tlv_add_gyro(pkt_tlv_writer_t *w, int16_t x_01dps, int16_t y_01dps, int16_t z_01dps);
pkt_status_t pkt_tlv_add_heart_rate(pkt_tlv_writer_t *w, uint8_t bpm);
pkt_status_t pkt_tlv_add_temp_c_x100(pkt_tlv_writer_t *w, int16_t temp_x100);
pkt_status_t pkt_tlv_add_battery(pkt_tlv_writer_t *w, uint8_t pct);
pkt_status_t pkt_tlv_add_status_flags(pkt_tlv_writer_t *w, uint32_t flags);

pkt_status_t pkt_tlv_iter_init(pkt_tlv_iter_t *it, const uint8_t *buf, size_t len);

/**
 * @brief Advance to the next TLV record.
 *
 * Returns PKT_OK with out_rec populated, PKT_ERR_NOT_FOUND at clean end-of-buffer,
 * or PKT_ERR_TLV_TRUNCATED if trailing bytes cannot form a complete TLV record.
 */
pkt_status_t pkt_tlv_next(pkt_tlv_iter_t *it, pkt_tlv_record_t *out_rec);

#ifdef __cplusplus
}
#endif

#endif /* CPACKET_TLV_H */
