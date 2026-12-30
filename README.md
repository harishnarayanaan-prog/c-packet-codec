# c-packet-codec

Portable C99 library for embedded-style telemetry packets: big-endian framing with ISO-HDLC CRC-32, byte-by-byte streaming resynchronisation, MTU fragmentation and static reassembly, SPSC ring buffer, Q15 saturating biquad filter, and a cooperative software-timer scheduler.

All modules use **zero dynamic allocation** (`malloc`/`free` are never called) and **zero mutable global state**.

## Build & Test

```powershell
# Create and activate local venv
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Build shared library (gcc -std=c99 -Wall -Wextra -Wpedantic -Wconversion -Werror)
python build.py

# Run full test suite (builds shared library automatically)
python -m pytest -v

# Lint Python tests and scripts
ruff check .
```

## Verification Summary (Host-Only)

- **Cross-tests**: `100,000` random packets + `500` Hypothesis examples verified byte-for-byte against an independent Python reference ([tests/ref/codec_ref.py](tests/ref/codec_ref.py)).
- **Streaming fuzz**: `1,000,000` random bytes fed into `pkt_stream_feed` with no crashes, hangs, or out-of-bounds accesses.
- **Memory-safety checks (host-only)**:
  - `gcc (MinGW-W64) 16.1.0 -fanalyzer`: 0 warnings.
  - Windows `VirtualAlloc` + `PAGE_NOACCESS` guard-page harness ([tests/test_guard_pages.py](tests/test_guard_pages.py)): 0 access violations across `overrun` and `underrun` layouts for lengths `0..1024`, truncated inputs, TLV/frag/ring/Q15, `100,000` cross-check packets, and `1,000,000` fuzz bytes.
  - WSL `Ubuntu-24.04` (`gcc 13.3.0 -fsanitize=address,undefined -fno-sanitize-recover=all`): 21 non-Hypothesis unit tests + `100,000` packets + `1,000,000` fuzz bytes passed with 0 ASan/UBSan errors (`hypothesis` tests did not run in WSL).
  - `ziglang==0.14.0` (`ziglang cc -fsanitize=undefined` on Windows): did not complete (cache access denied / timed out).
- **Q15 biquad vs float64**: Maximum observed absolute error `2.2631 LSB` (documented bound `<= 20 LSB` for Q14 coefficients over 500 random samples).
- **What is NOT verified**: Target-MCU execution, real-time ISR safety, hardware timing/memory, and Hypothesis property tests under ASan/UBSan in WSL. `CMakeLists.txt` is untested.

## Documentation

- [Wire Format Specification](docs/wire_format.md)
- [Design Decisions & Alternatives](docs/design.md)
- [Limitations & MISRA-Style Checklist](docs/limitations.md)
- [Verification Matrix](docs/verification_matrix.md)
