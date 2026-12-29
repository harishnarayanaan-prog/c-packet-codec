# Design Decisions (`c-packet-codec`)

## 1. Static Allocation & Zero Global Mutable State
All library functions operate strictly on caller-supplied buffers and caller-owned state structs (`pkt_stream_t`, `pkt_reasm_pool_t`, `pkt_ring_t`, `pkt_q15_biquad_t`, `pkt_sched_t`). There are zero calls to `malloc`, `calloc`, `realloc`, or `free`, and no mutable global variables. This makes memory footprint deterministic at compile time and allows multiple independent codec instances to coexist.

## 2. Why TLV Payloads
Sensor telemetry payloads vary across firmware builds and packet types (e.g., IMU-only vs. full vitals). A 2-byte `(tag, length)` prefix per record lets decoders skip unknown tags without breaking backward compatibility, while keeping per-record overhead to 2 bytes.

## 3. Alternatives Considered

| Alternative | Pros | Cons / Why Not Chosen |
| --- | --- | --- |
| **Protobuf / nanopb** | Schema evolution, codegen, rich types | Requires `.proto` toolchain + generated C structs; higher code/RAM footprint for simple sensor frames |
| **CBOR** | Self-describing, compact variable-length ints | Recursive nesting complicates bounded-stack C99 parsing; overkill for flat telemetry |
| **COBS Framing** | Zero-overhead delimiter-free framing (`0x00` sentinel) | Requires escaping/unescaping the entire payload; magic + explicit length + CRC-32 resync avoids payload copy/scan on encode |
