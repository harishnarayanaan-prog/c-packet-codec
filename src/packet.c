#include "cpacket/packet.h"

#include <string.h>

#include "cpacket/crc32.h"

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8u) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24u) & 0xFFu);
    p[1] = (uint8_t)((v >> 16u) & 0xFFu);
    p[2] = (uint8_t)((v >> 8u) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8u) | (uint16_t)p[1]);
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24u)
         | ((uint32_t)p[1] << 16u)
         | ((uint32_t)p[2] << 8u)
         | (uint32_t)p[3];
}

pkt_status_t pkt_encode(
    const pkt_header_t *hdr,
    const uint8_t *payload,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
) {
    size_t total_len;
    uint32_t crc;

    if (hdr == NULL || out_buf == NULL || out_len == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (hdr->payload_len > 0u && payload == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (hdr->version != PKT_VERSION) {
        return PKT_ERR_BAD_VERSION;
    }
    if (hdr->payload_len > PKT_MAX_PAYLOAD) {
        return PKT_ERR_PAYLOAD_TOO_LARGE;
    }

    total_len = (size_t)PKT_OVERHEAD + (size_t)hdr->payload_len;
    if (out_cap < total_len) {
        return PKT_ERR_BUFFER_TOO_SMALL;
    }

    out_buf[0] = (uint8_t)PKT_MAGIC_0;
    out_buf[1] = (uint8_t)PKT_MAGIC_1;
    out_buf[2] = hdr->version;
    out_buf[3] = hdr->flags;
    write_be32(&out_buf[4], hdr->device_id);
    write_be16(&out_buf[8], hdr->sequence);
    write_be32(&out_buf[10], hdr->timestamp_ms);
    out_buf[14] = hdr->type;
    write_be16(&out_buf[15], hdr->payload_len);

    if (hdr->payload_len > 0u) {
        memcpy(&out_buf[PKT_HEADER_SIZE], payload, (size_t)hdr->payload_len);
    }

    crc = pkt_crc32_table(out_buf, (size_t)PKT_HEADER_SIZE + (size_t)hdr->payload_len);
    write_be32(&out_buf[(size_t)PKT_HEADER_SIZE + (size_t)hdr->payload_len], crc);

    *out_len = total_len;
    return PKT_OK;
}

pkt_status_t pkt_decode(
    const uint8_t *in_buf,
    size_t in_len,
    pkt_header_t *out_hdr,
    uint8_t *out_payload,
    size_t out_cap
) {
    uint16_t payload_len;
    size_t expected_len;
    uint32_t expected_crc;
    uint32_t actual_crc;

    if (in_buf == NULL || out_hdr == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (in_len < (size_t)PKT_OVERHEAD) {
        return PKT_ERR_TRUNCATED;
    }
    if (in_buf[0] != (uint8_t)PKT_MAGIC_0 || in_buf[1] != (uint8_t)PKT_MAGIC_1) {
        return PKT_ERR_BAD_MAGIC;
    }
    if (in_buf[2] != (uint8_t)PKT_VERSION) {
        return PKT_ERR_BAD_VERSION;
    }

    payload_len = read_be16(&in_buf[15]);
    if (payload_len > PKT_MAX_PAYLOAD) {
        return PKT_ERR_PAYLOAD_TOO_LARGE;
    }

    expected_len = (size_t)PKT_OVERHEAD + (size_t)payload_len;
    if (in_len < expected_len) {
        return PKT_ERR_TRUNCATED;
    }

    expected_crc = read_be32(&in_buf[(size_t)PKT_HEADER_SIZE + (size_t)payload_len]);
    actual_crc = pkt_crc32_table(in_buf, (size_t)PKT_HEADER_SIZE + (size_t)payload_len);
    if (actual_crc != expected_crc) {
        return PKT_ERR_BAD_CRC;
    }

    if (payload_len > 0u) {
        if (out_payload == NULL) {
            return PKT_ERR_NULL_PTR;
        }
        if (out_cap < (size_t)payload_len) {
            return PKT_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(out_payload, &in_buf[PKT_HEADER_SIZE], (size_t)payload_len);
    }

    out_hdr->version      = in_buf[2];
    out_hdr->flags        = in_buf[3];
    out_hdr->device_id    = read_be32(&in_buf[4]);
    out_hdr->sequence     = read_be16(&in_buf[8]);
    out_hdr->timestamp_ms = read_be32(&in_buf[10]);
    out_hdr->type         = in_buf[14];
    out_hdr->payload_len  = payload_len;

    return PKT_OK;
}
