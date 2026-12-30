# Limitations & Safety Checklist (`c-packet-codec`)

## 1. Host-Only Verification
- All builds and tests ran on a **Windows x86_64 host** using `gcc (MinGW-W64) 16.1.0` and Python `ctypes`.
- **Not hardware-verified**: No target-MCU execution, no real-time ISR latency measurement, and no target-MCU flash/RAM measurements were performed. Object sizes reported by `build.py` are **host build, indicative only**.
- **Static analyzer & sanitizers**:
  - `gcc (MinGW-W64) 16.1.0` on Windows does not ship `libubsan` or `libasan`, but `gcc -fanalyzer` ran with 0 warnings.
  - `ziglang==0.14.0` (`python -m ziglang cc -fsanitize=undefined`) on Windows did not complete (`AccessDenied` on default cache, timed out on workspace cache).
  - **WSL `Ubuntu-24.04` (`gcc 13.3.0`)**: built `libcpacket.so` with `-fsanitize=address,undefined -fno-sanitize-recover=all` and ran 21 non-Hypothesis unit tests + `100,000` encode/decode packets + `1,000,000` fuzz bytes with 0 ASan/UBSan errors (`ASAN_OPTIONS=detect_leaks=0`; Hypothesis tests did not run in WSL because `hypothesis` is absent there).
  - **Windows `VirtualAlloc` + `PAGE_NOACCESS` guard pages** (`tests/test_guard_pages.py`): ran overrun and underrun layouts in isolated subprocesses across lengths `0..1024`, truncated inputs, TLV/frag/ring/Q15, `100,000` cross-check packets, and `1,000,000` fuzz bytes with 0 access violations. **Alignment caveat**: catches out-of-bounds reads/writes beyond the end or before the start at byte granularity only for the exact buffer layouts tested.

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
