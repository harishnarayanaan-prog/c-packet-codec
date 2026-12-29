#ifndef CPACKET_RINGBUF_H
#define CPACKET_RINGBUF_H

#include <stddef.h>
#include <stdint.h>

#include "cpacket/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum pkt_ring_policy {
    PKT_RING_REJECT_ON_FULL   = 0,
    PKT_RING_OVERWRITE_OLDEST = 1
} pkt_ring_policy_t;

/**
 * @brief Single-producer single-consumer (SPSC) byte ring buffer.
 *
 * Memory-ordering assumptions:
 * - Caller provides power-of-two capacity storage (>= 2).
 * - Designed for single-producer, single-consumer usage where producer updates
 *   only `head` and consumer updates only `tail`.
 * - On multi-core or interrupt-driven targets, callers must add architecture-specific
 *   memory barriers around head/tail updates; ISR safety is NOT verified by host tests.
 */
typedef struct pkt_ring {
    uint8_t          *storage;
    size_t            cap;
    size_t            mask;
    size_t            head;
    size_t            tail;
    pkt_ring_policy_t policy;
} pkt_ring_t;

pkt_status_t pkt_ring_init(pkt_ring_t *r, uint8_t *storage, size_t cap, pkt_ring_policy_t policy);
size_t pkt_ring_len(const pkt_ring_t *r);
size_t pkt_ring_free(const pkt_ring_t *r);
pkt_status_t pkt_ring_push(pkt_ring_t *r, uint8_t byte);
pkt_status_t pkt_ring_pop(pkt_ring_t *r, uint8_t *out_byte);

#ifdef __cplusplus
}
#endif

#endif /* CPACKET_RINGBUF_H */
