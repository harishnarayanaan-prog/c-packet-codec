#ifndef CPACKET_STREAM_H
#define CPACKET_STREAM_H

#include <stddef.h>
#include <stdint.h>

#include "cpacket/packet.h"
#include "cpacket/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum pkt_stream_state {
    PKT_STREAM_WAIT_MAGIC0 = 0,
    PKT_STREAM_WAIT_MAGIC1 = 1,
    PKT_STREAM_READ_HEADER = 2,
    PKT_STREAM_READ_BODY   = 3
} pkt_stream_state_t;

typedef struct pkt_stream_stats {
    uint32_t packets_ok;
    uint32_t bytes_dropped;
    uint32_t crc_failures;
    uint32_t resyncs;
} pkt_stream_stats_t;

typedef struct pkt_stream {
    uint8_t           *buf;
    size_t             buf_cap;
    size_t             pos;
    size_t             expected_len;
    pkt_stream_state_t state;
    pkt_stream_stats_t stats;
} pkt_stream_t;

/**
 * @brief Initialize streaming decoder with a caller-supplied scratch buffer.
 *
 * buf_cap must be at least PKT_MAX_FRAME (PKT_OVERHEAD + PKT_MAX_PAYLOAD).
 */
pkt_status_t pkt_stream_init(pkt_stream_t *st, uint8_t *buf, size_t buf_cap);
void pkt_stream_reset(pkt_stream_t *st);

/**
 * @brief Feed one byte into the streaming decoder.
 *
 * Sets *out_ready = 1 when a valid packet has been decoded into out_hdr and out_payload,
 * and *out_ready = 0 otherwise. On corruption (bad version, oversized length, or CRC
 * failure), the decoder resynchronises by scanning buffered bytes for the next magic
 * sequence and updates stats.
 */
pkt_status_t pkt_stream_feed(
    pkt_stream_t *st,
    uint8_t byte,
    pkt_header_t *out_hdr,
    uint8_t *out_payload,
    size_t out_cap,
    uint8_t *out_ready
);

#ifdef __cplusplus
}
#endif

#endif /* CPACKET_STREAM_H */
