#ifndef CPACKET_STATUS_H
#define CPACKET_STATUS_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Explicit return-code enum for all cpacket library operations.
 */
typedef enum pkt_status {
    PKT_OK = 0,
    PKT_ERR_NULL_PTR = 1,
    PKT_ERR_INVALID_ARG = 2,
    PKT_ERR_BUFFER_TOO_SMALL = 3,
    PKT_ERR_TRUNCATED = 4,
    PKT_ERR_BAD_MAGIC = 5,
    PKT_ERR_BAD_VERSION = 6,
    PKT_ERR_BAD_CRC = 7,
    PKT_ERR_PAYLOAD_TOO_LARGE = 8,
    PKT_ERR_TLV_TRUNCATED = 9,
    PKT_ERR_TLV_OVERFLOW = 10,
    PKT_ERR_FRAG_POOL_FULL = 11,
    PKT_ERR_FRAG_INVALID = 12,
    PKT_ERR_FRAG_DUPLICATE = 13,
    PKT_ERR_FRAG_INCOMPLETE = 14,
    PKT_ERR_RING_EMPTY = 15,
    PKT_ERR_RING_FULL = 16,
    PKT_ERR_NOT_FOUND = 17
} pkt_status_t;

/**
 * @brief Return a static human-readable name for a status code.
 */
const char *pkt_status_str(pkt_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* CPACKET_STATUS_H */
