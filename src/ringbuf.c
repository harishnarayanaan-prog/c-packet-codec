#include "cpacket/ringbuf.h"

static int is_power_of_two(size_t n) {
    return (n >= 2u) && ((n & (n - 1u)) == 0u);
}

pkt_status_t pkt_ring_init(pkt_ring_t *r, uint8_t *storage, size_t cap, pkt_ring_policy_t policy) {
    if (r == NULL || storage == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (!is_power_of_two(cap)) {
        return PKT_ERR_INVALID_ARG;
    }
    r->storage = storage;
    r->cap = cap;
    r->mask = cap - 1u;
    r->head = 0u;
    r->tail = 0u;
    r->policy = policy;
    return PKT_OK;
}

size_t pkt_ring_len(const pkt_ring_t *r) {
    if (r == NULL) {
        return 0u;
    }
    return r->head - r->tail;
}

size_t pkt_ring_free(const pkt_ring_t *r) {
    if (r == NULL) {
        return 0u;
    }
    return r->cap - (r->head - r->tail);
}

pkt_status_t pkt_ring_push(pkt_ring_t *r, uint8_t byte) {
    size_t len;

    if (r == NULL || r->storage == NULL) {
        return PKT_ERR_NULL_PTR;
    }

    len = r->head - r->tail;
    if (len >= r->cap) {
        if (r->policy == PKT_RING_REJECT_ON_FULL) {
            return PKT_ERR_RING_FULL;
        }
        /* Overwrite oldest byte by advancing tail */
        r->tail += 1u;
    }

    r->storage[r->head & r->mask] = byte;
    r->head += 1u;
    return PKT_OK;
}

pkt_status_t pkt_ring_pop(pkt_ring_t *r, uint8_t *out_byte) {
    if (r == NULL || r->storage == NULL || out_byte == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (r->head == r->tail) {
        return PKT_ERR_RING_EMPTY;
    }

    *out_byte = r->storage[r->tail & r->mask];
    r->tail += 1u;
    return PKT_OK;
}
