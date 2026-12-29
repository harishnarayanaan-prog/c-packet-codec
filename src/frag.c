#include "cpacket/frag.h"

#include <string.h>

static void write_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8u) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8u) | (uint16_t)p[1]);
}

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
) {
    size_t max_chunk;
    size_t num_frags;
    size_t offset = 0u;
    size_t out_pos = 0u;
    size_t i;

    if (out_buf == NULL || out_frag_offsets == NULL || out_frag_lens == NULL || out_num_frags == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (msg_len > 0u && msg == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (mtu <= (size_t)PKT_FRAG_HDR_SIZE) {
        return PKT_ERR_INVALID_ARG;
    }
    if (msg_len > (size_t)PKT_MAX_FRAME) {
        return PKT_ERR_PAYLOAD_TOO_LARGE;
    }

    max_chunk = mtu - (size_t)PKT_FRAG_HDR_SIZE;
    if (msg_len == 0u) {
        num_frags = 1u;
    } else {
        num_frags = (msg_len + max_chunk - 1u) / max_chunk;
    }

    if (num_frags > (size_t)PKT_MAX_FRAGS || num_frags > max_frags) {
        return PKT_ERR_FRAG_INVALID;
    }

    for (i = 0u; i < num_frags; ++i) {
        size_t rem = msg_len - offset;
        size_t chunk_len = (rem > max_chunk) ? max_chunk : rem;
        size_t frag_len = (size_t)PKT_FRAG_HDR_SIZE + chunk_len;

        if (out_pos + frag_len > out_cap) {
            return PKT_ERR_BUFFER_TOO_SMALL;
        }

        out_frag_offsets[i] = out_pos;
        out_frag_lens[i] = frag_len;

        write_be16(&out_buf[out_pos], frag_id);
        out_buf[out_pos + 2u] = (uint8_t)i;
        out_buf[out_pos + 3u] = (uint8_t)num_frags;
        if (chunk_len > 0u) {
            memcpy(&out_buf[out_pos + (size_t)PKT_FRAG_HDR_SIZE], &msg[offset], chunk_len);
        }

        out_pos += frag_len;
        offset += chunk_len;
    }

    *out_num_frags = num_frags;
    return PKT_OK;
}

pkt_status_t pkt_reasm_init(pkt_reasm_pool_t *pool) {
    if (pool == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    memset(pool, 0, sizeof(*pool));
    return PKT_OK;
}

static void expire_slots(pkt_reasm_pool_t *pool, uint32_t now_tick, uint32_t timeout_ticks) {
    size_t i;
    if (timeout_ticks == 0u) {
        return;
    }
    for (i = 0u; i < (size_t)PKT_REASM_SLOTS; ++i) {
        if (pool->slots[i].active != 0u) {
            uint32_t elapsed = now_tick - pool->slots[i].last_tick;
            if (elapsed >= timeout_ticks) {
                memset(&pool->slots[i], 0, sizeof(pool->slots[i]));
            }
        }
    }
}

pkt_status_t pkt_reasm_feed(
    pkt_reasm_pool_t *pool,
    const uint8_t *frag,
    size_t frag_len,
    uint32_t now_tick,
    uint32_t timeout_ticks,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len
) {
    uint16_t frag_id;
    uint8_t frag_index;
    uint8_t frag_count;
    size_t chunk_len;
    pkt_reasm_slot_t *slot = NULL;
    size_t i;
    size_t write_offset;

    if (pool == NULL || frag == NULL || out_buf == NULL || out_len == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (frag_len < (size_t)PKT_FRAG_HDR_SIZE) {
        return PKT_ERR_FRAG_INVALID;
    }

    frag_id = read_be16(&frag[0]);
    frag_index = frag[2];
    frag_count = frag[3];
    chunk_len = frag_len - (size_t)PKT_FRAG_HDR_SIZE;

    if (frag_count == 0u || frag_count > (uint8_t)PKT_MAX_FRAGS || frag_index >= frag_count) {
        return PKT_ERR_FRAG_INVALID;
    }

    expire_slots(pool, now_tick, timeout_ticks);

    for (i = 0u; i < (size_t)PKT_REASM_SLOTS; ++i) {
        if (pool->slots[i].active != 0u && pool->slots[i].frag_id == frag_id) {
            slot = &pool->slots[i];
            break;
        }
    }

    if (slot == NULL) {
        for (i = 0u; i < (size_t)PKT_REASM_SLOTS; ++i) {
            if (pool->slots[i].active == 0u) {
                slot = &pool->slots[i];
                memset(slot, 0, sizeof(*slot));
                slot->active = 1u;
                slot->frag_id = frag_id;
                slot->frag_count = frag_count;
                slot->last_tick = now_tick;
                break;
            }
        }
    }

    if (slot == NULL) {
        return PKT_ERR_FRAG_POOL_FULL;
    }

    if (slot->frag_count != frag_count) {
        return PKT_ERR_FRAG_INVALID;
    }
    if (slot->received_bitmap[frag_index] != 0u) {
        return PKT_ERR_FRAG_DUPLICATE;
    }

    /*
     * Determine stride from non-final fragments (or single fragment). If a non-final
     * fragment arrives after the final fragment, chunk_stride is updated from it.
     */
    if (frag_index + 1u < frag_count) {
        if (chunk_len == 0u) {
            return PKT_ERR_FRAG_INVALID;
        }
        if (slot->chunk_stride == 0u) {
            slot->chunk_stride = chunk_len;
        } else if (slot->chunk_stride != chunk_len) {
            return PKT_ERR_FRAG_INVALID;
        }
        write_offset = (size_t)frag_index * slot->chunk_stride;
    } else {
        /* Final fragment: if chunk_stride not yet known and frag_count > 1, we cannot
         * know its offset until a non-final fragment arrives? Wait: if final fragment
         * arrives first (out-of-order), its offset depends on chunk_stride!
         * To support out-of-order final fragment cleanly, we require either:
         * - frag_count == 1 (offset 0), or
         * - we store final fragment temporarily or infer? Wait: if chunk_stride isn't
         *   known yet, we can store the final fragment at the end of data[] or
         *   wait? Even simpler: store final_chunk_len and if chunk_stride == 0 when
         *   frag_index == frag_count - 1 and frag_count > 1, place it at
         *   PKT_MAX_FRAME - chunk_len temporarily and relocate when stride is known!
         */
        if (frag_count == 1u) {
            write_offset = 0u;
        } else if (slot->chunk_stride != 0u) {
            write_offset = (size_t)frag_index * slot->chunk_stride;
        } else {
            /* Stash at end of slot->data temporarily */
            if (chunk_len > (size_t)PKT_MAX_FRAME) {
                return PKT_ERR_PAYLOAD_TOO_LARGE;
            }
            memcpy(&slot->data[(size_t)PKT_MAX_FRAME - chunk_len],
                   &frag[PKT_FRAG_HDR_SIZE],
                   chunk_len);
            slot->received_bitmap[frag_index] = 1u;
            slot->received_count += 1u;
            slot->total_len = chunk_len; /* temporarily holds final chunk len */
            slot->last_tick = now_tick;
            return PKT_ERR_FRAG_INCOMPLETE;
        }
    }

    if (write_offset + chunk_len > (size_t)PKT_MAX_FRAME) {
        return PKT_ERR_PAYLOAD_TOO_LARGE;
    }

    if (chunk_len > 0u) {
        memcpy(&slot->data[write_offset], &frag[PKT_FRAG_HDR_SIZE], chunk_len);
    }
    slot->received_bitmap[frag_index] = 1u;
    slot->received_count += 1u;
    slot->last_tick = now_tick;

    /* If final fragment was previously stashed, relocate it now that chunk_stride is known */
    if (frag_count > 1u && frag_index + 1u < frag_count &&
        slot->received_bitmap[frag_count - 1u] != 0u && slot->total_len > 0u &&
        slot->total_len <= chunk_len) {
        size_t final_len = slot->total_len;
        size_t final_off = (size_t)(frag_count - 1u) * slot->chunk_stride;
        if (final_off + final_len > (size_t)PKT_MAX_FRAME) {
            return PKT_ERR_PAYLOAD_TOO_LARGE;
        }
        memmove(&slot->data[final_off],
                &slot->data[(size_t)PKT_MAX_FRAME - final_len],
                final_len);
        slot->total_len = final_off + final_len;
    } else if (frag_index + 1u == frag_count) {
        slot->total_len = write_offset + chunk_len;
    }

    if (slot->received_count == slot->frag_count) {
        size_t total = slot->total_len;
        if (out_cap < total) {
            return PKT_ERR_BUFFER_TOO_SMALL;
        }
        if (total > 0u) {
            memcpy(out_buf, slot->data, total);
        }
        *out_len = total;
        memset(slot, 0, sizeof(*slot));
        return PKT_OK;
    }

    return PKT_ERR_FRAG_INCOMPLETE;
}
