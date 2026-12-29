#ifndef CPACKET_CRC32_H
#define CPACKET_CRC32_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Compute ISO-HDLC CRC-32 without a lookup table (small ROM footprint).
 *
 * Returns 0 if data is NULL and len == 0; if data is NULL and len > 0, returns 0.
 */
uint32_t pkt_crc32_tablefree(const uint8_t *data, size_t len);

/**
 * @brief Compute ISO-HDLC CRC-32 using a 256-entry const lookup table.
 *
 * Returns 0 if data is NULL and len == 0; if data is NULL and len > 0, returns 0.
 */
uint32_t pkt_crc32_table(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* CPACKET_CRC32_H */
