# Verification Matrix (`c-packet-codec`)

| Feature / Requirement | Verification Method | Status Label |
| --- | --- | --- |
| C99 build (`-Wall -Wextra -Wpedantic -Wconversion -Werror`) | `python build.py` with MinGW-W64 GCC 16.1.0 | Build verified |
| Zero dynamic allocation (`malloc`/`calloc`/`realloc`/`free`) | Regex scan over `src/*.c` and `include/**/*.h` | Unit-test verified |
| CRC-32 (table-free & table-driven) | `123456789` -> `0xCBF43926` + Hypothesis vs `zlib.crc32` | Unit-test verified |
| Packet encode / decode & TLV helpers | `ctypes` unit tests, single-bit-flip sweep, lying lengths, wraparound | Unit-test verified |
| Cross-check vs independent Python reference | 100,000 random packets + 500 Hypothesis examples | Unit-test verified |
| Streaming decoder resync & 1M-byte fuzz | Garbage + CRC corruption + 1,000,000+ byte fuzz feed | Unit-test verified |
| Fragmentation & reassembly (MTU 20, 185, 244) | Out-of-order, duplicates, pool exhaustion, tick timeouts | Unit-test verified |
| SPSC ring buffer (reject & overwrite) | Wraparound, full/empty, capacity invariants | Unit-test verified |
| Q15 saturating biquad filter | Float64 reference comparison (max abs error <= 20 LSB) + saturation | Unit-test verified |
| Cooperative task scheduler | Deterministic tick simulation (`test_sched.py`) | Simulation verified |
| Target MCU execution / ISR safety / CMake | Not executed on MCU or with CMake | Not verified |
