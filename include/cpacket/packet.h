#ifndef CPACKET_PACKET_H
#define CPACKET_PACKET_H

#include <stddef.h>
#include <stdint.h>

#include "cpacket/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef PKT_MAX_PAYLOAD
#define PKT_MAX_PAYLOAD 1024u
#endif

#define PKT_MAGIC_0     0xA5u
#define PKT_MAGIC_1     0x5Au
#define PKT_VERSION     0x01u
#define PKT_HEADER_SIZE 17u
#define PKT_CRC_SIZE    4u
#define PKT_OVERHEAD    (PKT_HEADER_SIZE + PKT_CRC_SIZE)
#define PKT_MAX_FRAME   (PKT_OVERHEAD + PKT_MAX_PAYLOAD)

typedef struct pkt_header {
    uint8_t  version;
    uint8_t  flags;
    uint32_t device_id;
    uint16_t sequence;
    uint32_t timestamp_ms;
    uint8_t  type;
    uint16_t payload_len;
} pkt_header_t;

/**
 * @brief Encode a packet frame (header + payload + CRC-32) into out_buf.
 */
pkt_status_t pkt_encode(
    const pkt_header_t *hdr,
    const uint8_t *payload,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

/**
 * @brief Decode and verify a complete packet frame from in_buf.
 *
 * out_payload may be NULL if out_cap == 0 and the packet has payload_len == 0.
 */
pkt_status_t pkt_decode(
    const uint8_t *in_buf,
    size_t in_len,
    pkt_header_t *out_hdr,
    uint8_t *out_payload,
    size_t out_cap
);

#ifdef __cplusplus
}
#endif

#endif /* CPACKET_PACKET_H */
