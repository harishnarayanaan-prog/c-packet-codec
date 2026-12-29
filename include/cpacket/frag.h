#ifndef CPACKET_FRAG_H
#define CPACKET_FRAG_H

#include <stddef.h>
#include <stdint.h>

#include "cpacket/packet.h"
#include "cpacket/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PKT_FRAG_HDR_SIZE 4u
#define PKT_FRAG_MTU_20   20u
#define PKT_FRAG_MTU_185  185u
#define PKT_FRAG_MTU_244  244u
#define PKT_REASM_SLOTS   4u
#define PKT_MAX_FRAGS     64u

typedef struct pkt_reasm_slot {
    uint8_t  active;
    uint16_t frag_id;
    uint8_t  frag_count;
    uint8_t  received_count;
    uint32_t last_tick;
    size_t   chunk_stride;
    size_t   total_len;
    uint8_t  received_bitmap[PKT_MAX_FRAGS];
    uint8_t  data[PKT_MAX_FRAME];
} pkt_reasm_slot_t;

typedef struct pkt_reasm_pool {
    pkt_reasm_slot_t slots[PKT_REASM_SLOTS];
} pkt_reasm_pool_t;

/**
 * @brief Split a message into MTU-bounded fragments with 4-byte fragment headers.
 *
 * Writes fragments sequentially into out_buf (each fragment prefixed by nothing extra,
 * caller can iterate using out_frag_offsets / out_frag_lens).
 */
pkt_status_t pkt_frag_split(
    uint16_t frag_id,
    const uint8_t *msg,
    size_t msg_len,
    size_t mtu,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_frag_offsets,
    size_t *out_frag_lens,
    size_t max_frags,
    size_t *out_num_frags
);

pkt_status_t pkt_reasm_init(pkt_reasm_pool_t *pool);

/**
 * @brief Feed one fragment into the bounded static reassembly pool.
 *
 * Returns:
 * - PKT_OK when the full message is reassembled into out_buf (*out_len set).
 * - PKT_ERR_FRAG_INCOMPLETE when valid fragment stored, more fragments needed.
 * - PKT_ERR_FRAG_DUPLICATE when fragment index was already received.
 * - PKT_ERR_FRAG_POOL_FULL when all slots are active and non-expired.
 */
pkt_status_t pkt_reasm_feed(
    pkt_reasm_pool_t *pool,
    const uint8_t *frag,
    size_t frag_len,
    uint32_t now_tick,
    uint32_t timeout_ticks,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
);

#ifdef __cplusplus
}
#endif

#endif /* CPACKET_FRAG_H */
