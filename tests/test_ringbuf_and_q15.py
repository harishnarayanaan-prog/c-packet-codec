"""Tests for SPSC ring buffer and Q15 saturating biquad filter."""

from __future__ import annotations

import ctypes
import random

from tests.cpacket_lib import PktQ15Biquad, PktRing, PktStatus


def test_ring_reject_and_wraparound(lib: ctypes.CDLL) -> None:
    cap = 8
    storage = (ctypes.c_uint8 * cap)()
    r = PktRing()
    assert lib.pkt_ring_init(ctypes.byref(r), storage, 7, 0) == PktStatus.PKT_ERR_INVALID_ARG
    assert lib.pkt_ring_init(ctypes.byref(r), storage, cap, 0) == PktStatus.PKT_OK

    out = ctypes.c_uint8(0)
    assert lib.pkt_ring_pop(ctypes.byref(r), ctypes.byref(out)) == PktStatus.PKT_ERR_RING_EMPTY

    for i in range(cap):
        assert lib.pkt_ring_push(ctypes.byref(r), i) == PktStatus.PKT_OK
        assert lib.pkt_ring_len(ctypes.byref(r)) + lib.pkt_ring_free(ctypes.byref(r)) == cap

    assert lib.pkt_ring_push(ctypes.byref(r), 99) == PktStatus.PKT_ERR_RING_FULL

    for i in range(4):
        assert lib.pkt_ring_pop(ctypes.byref(r), ctypes.byref(out)) == PktStatus.PKT_OK
        assert out.value == i

    for i in range(10, 14):
        assert lib.pkt_ring_push(ctypes.byref(r), i) == PktStatus.PKT_OK

    popped = []
    while lib.pkt_ring_pop(ctypes.byref(r), ctypes.byref(out)) == PktStatus.PKT_OK:
        popped.append(out.value)
    assert popped == [4, 5, 6, 7, 10, 11, 12, 13]


def test_ring_overwrite_policy(lib: ctypes.CDLL) -> None:
    cap = 4
    storage = (ctypes.c_uint8 * cap)()
    r = PktRing()
    assert lib.pkt_ring_init(ctypes.byref(r), storage, cap, 1) == PktStatus.PKT_OK
    for i in range(6):
        assert lib.pkt_ring_push(ctypes.byref(r), i) == PktStatus.PKT_OK

    out = ctypes.c_uint8(0)
    popped = []
    while lib.pkt_ring_pop(ctypes.byref(r), ctypes.byref(out)) == PktStatus.PKT_OK:
        popped.append(out.value)
    assert popped == [2, 3, 4, 5]


def _float64_biquad_ref(
    samples: list[int],
    b0: float,
    b1: float,
    b2: float,
    a1: float,
    a2: float,
) -> list[float]:
    x1 = x2 = y1 = y2 = 0.0
    out: list[float] = []
    for x in samples:
        y = b0 * x + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2
        y = max(-32768.0, min(32767.0, y))
        x2, x1 = x1, float(x)
        y2, y1 = y1, y
        out.append(y)
    return out


def test_q15_biquad_vs_float64_and_saturation(lib: ctypes.CDLL) -> None:
    # Low-pass biquad coefficients scaled by 2^14 = 16384 (Q14)
    # Continuous/float64 normalized coeffs: b=[0.0675, 0.1349, 0.0675], a1=-1.1430, a2=0.4128
    b0_f, b1_f, b2_f, a1_f, a2_f = 0.067455, 0.134911, 0.067455, -1.142980, 0.412802
    scale = 1 << 14
    b0 = round(b0_f * scale)
    b1 = round(b1_f * scale)
    b2 = round(b2_f * scale)
    a1 = round(a1_f * scale)
    a2 = round(a2_f * scale)

    f = PktQ15Biquad()
    assert lib.pkt_q15_biquad_init(ctypes.byref(f), b0, b1, b2, a1, a2, 14) == PktStatus.PKT_OK

    rng = random.Random(20261229)
    samples = [rng.randint(-15000, 15000) for _ in range(500)]
    in_arr = (ctypes.c_int16 * len(samples))(*samples)
    out_arr = (ctypes.c_int16 * len(samples))()

    assert (
        lib.pkt_q15_biquad_process(ctypes.byref(f), in_arr, out_arr, len(samples))
        == PktStatus.PKT_OK
    )
    ref = _float64_biquad_ref(samples, b0_f, b1_f, b2_f, a1_f, a2_f)

    max_abs_err = max(abs(float(c) - r) for c, r in zip(out_arr, ref))
    # Documented bound: <= 20 LSBs for Q14 quantized coefficients with rounding over 500 samples
    print(f"Q15 biquad max_abs_err={max_abs_err:.4f} LSB")
    assert max_abs_err <= 20.0

    # Determinism check
    lib.pkt_q15_biquad_reset(ctypes.byref(f))
    out_arr2 = (ctypes.c_int16 * len(samples))()
    assert (
        lib.pkt_q15_biquad_process(ctypes.byref(f), in_arr, out_arr2, len(samples))
        == PktStatus.PKT_OK
    )
    assert list(out_arr) == list(out_arr2)

    # Saturation / overflow check with gain = 2.0 (Q14: 32767)
    f_sat = PktQ15Biquad()
    assert lib.pkt_q15_biquad_init(ctypes.byref(f_sat), 32767, 0, 0, 0, 0, 14) == PktStatus.PKT_OK
    assert lib.pkt_q15_biquad_step(ctypes.byref(f_sat), 25000) == 32767
    assert lib.pkt_q15_biquad_step(ctypes.byref(f_sat), -25000) == -32768
    assert (
        lib.pkt_q15_biquad_init(ctypes.byref(f_sat), 0, 0, 0, 0, 0, 16)
        == PktStatus.PKT_ERR_INVALID_ARG
    )
