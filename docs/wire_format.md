# Wire Format Specification (`c-packet-codec`)

All multi-byte integer fields are **big-endian** (network byte order).

## 1. Frame Layout

| Offset | Size (bytes) | Field | Type | Description |
| --- | --- | --- | --- | --- |
| `0` | `2` | `magic` | `uint8[2]` | Fixed sync bytes: `0xA5`, `0x5A` |
| `2` | `1` | `version` | `uint8` | Protocol version; current version is `0x01` |
| `3` | `1` | `flags` | `uint8` | Bitfield flags (caller-defined; `0x00` default) |
| `4` | `4` | `device_id` | `uint32` | Unique device identifier |
| `8` | `2` | `sequence` | `uint16` | Monotonic packet sequence number (wraps `65535 -> 0`) |
| `10` | `4` | `timestamp_ms` | `uint32` | Device timestamp in milliseconds |
| `14` | `1` | `type` | `uint8` | Packet type identifier |
| `15` | `2` | `payload_length` | `uint16` | Length of `payload` in bytes (`0 <= payload_length <= PKT_MAX_PAYLOAD`) |
| `17` | `N` | `payload` | `uint8[N]` | `N = payload_length` bytes (typically TLV records) |
| `17 + N` | `4` | `crc32` | `uint32` | ISO-HDLC CRC-32 over bytes `[0 .. 17 + N - 1]` |

- **Header size**: `17` bytes.
- **CRC size**: `4` bytes.
- **Total frame size**: `21 + payload_length` bytes.
- **Compile-time payload limit**: `PKT_MAX_PAYLOAD` (default `1024` bytes). Any frame with `payload_length > PKT_MAX_PAYLOAD` is rejected with `PKT_ERR_PAYLOAD_TOO_LARGE`.

## 2. CRC-32 (ISO-HDLC)

- Polynomial: `0x04C11DB7` (reflected `0xEDB88320`)
- Initial value: `0xFFFFFFFF`
- Input reflected: `true`
- Output reflected: `true`
- Final XOR: `0xFFFFFFFF`
- Standard test vector: ASCII `"123456789"` -> `0xCBF43926`
- Transmitted as 4-byte big-endian `uint32` at offset `17 + payload_length`.

## 3. TLV Payload Records

Payloads are composed of zero or more concatenated TLV (Tag-Length-Value) records:

| Offset | Size (bytes) | Field | Type | Description |
| --- | --- | --- | --- | --- |
| `0` | `1` | `tag` | `uint8` | Record type tag |
| `1` | `1` | `length` | `uint8` | Length `L` of `value` in bytes (`0..255`) |
| `2` | `L` | `value` | `uint8[L]` | Tag-specific big-endian payload |

### Defined Telemetry Tags

| Tag | Name | Length `L` | Encoding | Units / Scale |
| --- | --- | --- | --- | --- |
| `0x01` | `ACCEL_XYZ` | `6` | `int16 x, int16 y, int16 z` | `1 mg` (milli-g) |
| `0x02` | `GYRO_XYZ` | `6` | `int16 x, int16 y, int16 z` | `0.1 dps` (deci-degrees/sec) |
| `0x03` | `HEART_RATE` | `1` | `uint8` | `1 bpm` |
| `0x04` | `TEMP_C_X100` | `2` | `int16` | `0.01 °C` |
| `0x05` | `BATTERY_PCT` | `1` | `uint8` | `1 %` (`0..100`) |
| `0x06` | `STATUS_FLAGS` | `4` | `uint32` | Bitfield |

### TLV Edge-Case Semantics

- **Truncated records**: If fewer than `2` bytes remain when starting a record, or fewer than `length` bytes remain for `value`, the iterator returns `PKT_ERR_TLV_TRUNCATED` and stops.
- **Duplicate tags**: Multiple records with the same `tag` are permitted in a payload; the iterator yields each record in wire order (if a consumer reduces to a map, last-wins or list-accumulation is caller-defined).

## 4. Fragmentation Header

When a framed packet (or arbitrary byte buffer) exceeds a link MTU (`20`, `185`, or `244` bytes), it is split into fragments prefixed with a 4-byte big-endian header:

| Offset | Size (bytes) | Field | Type | Description |
| --- | --- | --- | --- | --- |
| `0` | `2` | `frag_id` | `uint16` | Message/fragmentation group identifier |
| `2` | `1` | `frag_index` | `uint8` | Zero-based fragment index (`0 <= frag_index < frag_count`) |
| `3` | `1` | `frag_count` | `uint8` | Total number of fragments (`1 <= frag_count <= PKT_MAX_FRAGS`) |
| `4` | `M` | `chunk` | `uint8[M]` | Fragment payload (`1 <= M <= MTU - 4`, except `M = 0` only if total length is `0` with `frag_count = 1`) |

- Supported target MTUs: `20` (BLE 4.0 default ATT MTU - 3), `185` (BLE 4.2 common), `244` (BLE 5.0 DLE ATT payload), or any `MTU >= 5`.
- Reassembly pool is statically bounded (`PKT_REASM_SLOTS = 4`, `PKT_MAX_FRAGS = 64`). When all slots are occupied by non-expired messages, new `frag_id`s fail with `PKT_ERR_FRAG_POOL_FULL`.
