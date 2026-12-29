# Limitations & Safety Checklist (`c-packet-codec`)

## 1. Host-Only Verification
- All builds and tests ran on a **Windows x86_64 host** using `gcc (MinGW-W64) 16.1.0` and Python `ctypes`.
- **Not hardware-verified**: No target-MCU execution, no real-time ISR latency measurement, and no target-MCU flash/RAM measurements were performed. Object sizes reported by `build.py` are **host build, indicative only**.
- **Sanitizers**: `gcc (MinGW-W64)` on this Windows host does not ship `libubsan` or `libasan` (`-fsanitize=undefined` and `-fsanitize=address` failed at link time), so sanitizers did not run.

## 2. Endianness & Concurrency Assumptions
- Wire fields are explicitly big-endian via byte-shift helpers; host endianness does not affect wire compatibility.
- The SPSC ring buffer (`pkt_ring_t`) assumes single-producer, single-consumer access. Multi-core or ISR-driven targets require architecture-specific memory barriers; **ISR-safety is not verified**.

## 3. MISRA-Style Rules Checklist (No Formal MISRA Compliance Claimed)
We do **not** claim formal MISRA-C:2012 compliance (no commercial static analyzer was run). The following MISRA-style practices were followed manually and enforced via `-std=c99 -Wall -Wextra -Wpedantic -Wconversion -Werror`:
- [x] No dynamic heap allocation (`malloc`/`calloc`/`realloc`/`free` forbidden and tested).
- [x] Fixed-width integer types (`uint8_t`, `uint16_t`, `uint32_t`, `int16_t`, `int32_t`, `int64_t`) for all protocol and DSP math.
- [x] Explicit narrowing casts and `-Wconversion -Werror` enabled.
- [x] All pointer parameters checked for `NULL` before dereference.
- [x] Explicit status enum (`pkt_status_t`) returned by all fallible functions.
- [x] Bounded loops and bounded static pools (`PKT_REASM_SLOTS`, `PKT_MAX_FRAGS`, `PKT_SCHED_MAX_TASKS`).
