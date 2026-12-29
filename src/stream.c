#include "cpacket/stream.h"

#include <string.h>

static void stream_resync(pkt_stream_t *st) {
    /*
     * st->buf[0..st->pos-1] currently starts with 0xA5 0x5A (pos >= 2) and failed
     * header validation or CRC. Search from index 1 for the next 0xA5 0x5A (or a
     * trailing 0xA5 at pos - 1).
     */
    size_t i;
    size_t keep = 0u;

    if (st->pos <= 1u) {
        st->stats.bytes_dropped += (uint32_t)st->pos;
        st->pos = 0u;
        st->state = PKT_STREAM_WAIT_MAGIC0;
        return;
    }

    for (i = 1u; i < st->pos; ++i) {
        if (st->buf[i] == (uint8_t)PKT_MAGIC_0) {
            if (i + 1u < st->pos) {
                if (st->buf[i + 1u] == (uint8_t)PKT_MAGIC_1) {
                    keep = st->pos - i;
                    if (keep >= (size_t)PKT_HEADER_SIZE) {
                        uint16_t plen = (uint16_t)(((uint16_t)st->buf[i + 15u] << 8u)
                                                 | (uint16_t)st->buf[i + 16u]);
                        if (st->buf[i + 2u] != (uint8_t)PKT_VERSION || plen > PKT_MAX_PAYLOAD) {
                            continue;
                        }
                        memmove(st->buf, &st->buf[i], keep);
                        st->stats.bytes_dropped += (uint32_t)i;
                        st->stats.resyncs += 1u;
                        st->pos = keep;
                        st->expected_len = (size_t)PKT_OVERHEAD + (size_t)plen;
                        st->state = PKT_STREAM_READ_BODY;
                        /* If keep >= expected_len (e.g. plen == 0 and keep == 21), reset */
                        if (st->pos >= st->expected_len) {
                            continue;
                        }
                    } else {
                        memmove(st->buf, &st->buf[i], keep);
                        st->stats.bytes_dropped += (uint32_t)i;
                        st->stats.resyncs += 1u;
                        st->pos = keep;
                        st->state = PKT_STREAM_READ_HEADER;
                    }
                    return;
                }
            } else {
                /* Trailing 0xA5 at the very end of the buffer */
                st->stats.bytes_dropped += (uint32_t)i;
                st->stats.resyncs += 1u;
                st->buf[0] = (uint8_t)PKT_MAGIC_0;
                st->pos = 1u;
                st->state = PKT_STREAM_WAIT_MAGIC1;
                return;
            }
        }
    }

    st->stats.bytes_dropped += (uint32_t)st->pos;
    st->stats.resyncs += 1u;
    st->pos = 0u;
    st->state = PKT_STREAM_WAIT_MAGIC0;
}

pkt_status_t pkt_stream_init(pkt_stream_t *st, uint8_t *buf, size_t buf_cap) {
    if (st == NULL || buf == NULL) {
        return PKT_ERR_NULL_PTR;
    }
    if (buf_cap < (size_t)PKT_MAX_FRAME) {
        return PKT_ERR_BUFFER_TOO_SMALL;
    }
    st->buf = buf;
    st->buf_cap = buf_cap;
    pkt_stream_reset(st);
    return PKT_OK;
}

void pkt_stream_reset(pkt_stream_t *st) {
    if (st == NULL) {
        return;
    }
    st->pos = 0u;
    st->expected_len = 0u;
    st->state = PKT_STREAM_WAIT_MAGIC0;
    memset(&st->stats, 0, sizeof(st->stats));
}

pkt_status_t pkt_stream_feed(
    pkt_stream_t *st,
    uint8_t byte,
    pkt_header_t *out_hdr,
    uint8_t *out_payload,
    size_t out_cap,
    uint8_t *out_ready
) {
    if (st == NULL || st->buf == NULL || out_hdr == NULL || out_ready == NULL) {
        return PKT_ERR_NULL_PTR;
    }

    *out_ready = 0u;

    switch (st->state) {
        case PKT_STREAM_WAIT_MAGIC0:
            if (byte == (uint8_t)PKT_MAGIC_0) {
                st->buf[0] = byte;
                st->pos = 1u;
                st->state = PKT_STREAM_WAIT_MAGIC1;
            } else {
                st->stats.bytes_dropped += 1u;
            }
            return PKT_OK;

        case PKT_STREAM_WAIT_MAGIC1:
            if (byte == (uint8_t)PKT_MAGIC_1) {
                st->buf[1] = byte;
                st->pos = 2u;
                st->state = PKT_STREAM_READ_HEADER;
            } else if (byte == (uint8_t)PKT_MAGIC_0) {
                st->stats.bytes_dropped += 1u;
                st->buf[0] = (uint8_t)PKT_MAGIC_0;
                st->pos = 1u;
            } else {
                st->stats.bytes_dropped += 2u;
                st->pos = 0u;
                st->state = PKT_STREAM_WAIT_MAGIC0;
            }
            return PKT_OK;

        case PKT_STREAM_READ_HEADER:
            st->buf[st->pos++] = byte;
            if (st->pos == (size_t)PKT_HEADER_SIZE) {
                uint16_t plen = (uint16_t)(((uint16_t)st->buf[15] << 8u) | (uint16_t)st->buf[16]);
                if (st->buf[2] != (uint8_t)PKT_VERSION || plen > PKT_MAX_PAYLOAD) {
                    stream_resync(st);
                    return PKT_OK;
                }
                st->expected_len = (size_t)PKT_OVERHEAD + (size_t)plen;
                st->state = PKT_STREAM_READ_BODY;
            }
            return PKT_OK;

        case PKT_STREAM_READ_BODY:
            if (st->pos >= st->buf_cap) {
                stream_resync(st);
                return PKT_ERR_BUFFER_TOO_SMALL;
            }
            st->buf[st->pos++] = byte;
            if (st->pos == st->expected_len) {
                pkt_status_t dec = pkt_decode(st->buf, st->pos, out_hdr, out_payload, out_cap);
                if (dec == PKT_OK) {
                    st->stats.packets_ok += 1u;
                    *out_ready = 1u;
                    st->pos = 0u;
                    st->expected_len = 0u;
                    st->state = PKT_STREAM_WAIT_MAGIC0;
                    return PKT_OK;
                }
                if (dec == PKT_ERR_BAD_CRC) {
                    st->stats.crc_failures += 1u;
                    stream_resync(st);
                    return PKT_OK;
                }
                if (dec == PKT_ERR_BUFFER_TOO_SMALL || dec == PKT_ERR_NULL_PTR) {
                    st->pos = 0u;
                    st->expected_len = 0u;
                    st->state = PKT_STREAM_WAIT_MAGIC0;
                    return dec;
                }
                stream_resync(st);
            }
            return PKT_OK;

        default:
            pkt_stream_reset(st);
            return PKT_ERR_INVALID_ARG;
    }
}
