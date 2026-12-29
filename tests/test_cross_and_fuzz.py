"""Cross-tests (C vs Python reference) and 1,000,000-byte streaming fuzz test."""

from __future__ import annotations

import ctypes
import random
import time

from hypothesis import given, settings
from hypothesis import strategies as st

from tests.cpacket_lib import (
    PKT_MAX_FRAME,
    PKT_MAX_PAYLOAD,
    PktHeader,
    PktStatus,
    PktStream,
    u8_buf,
)
from tests.ref.codec_ref import decode_packet, encode_packet


@settings(max_examples=500, derandomize=True)
@given(
    flags=st.integers(min_value=0, max_value=255),
    device_id=st.integers(min_value=0, max_value=0xFFFFFFFF),
    sequence=st.integers(min_value=0, max_value=0xFFFF),
    timestamp_ms=st.integers(min_value=0, max_value=0xFFFFFFFF),
    pkt_type=st.integers(min_value=0, max_value=255),
    payload=st.binary(min_size=0, max_size=PKT_MAX_PAYLOAD),
)
def test_hypothesis_cross_encode_decode(
    lib: ctypes.CDLL,
    flags: int,
    device_id: int,
    sequence: int,
    timestamp_ms: int,
    pkt_type: int,
    payload: bytes,
) -> None:
    py_frame = encode_packet(
        flags=flags,
        device_id=device_id,
        sequence=sequence,
        timestamp_ms=timestamp_ms,
        pkt_type=pkt_type,
        payload=payload,
    )

    hdr = PktHeader(1, flags, device_id, sequence, timestamp_ms, pkt_type, len(payload))
    c_out = (ctypes.c_uint8 * PKT_MAX_FRAME)()
    c_len = ctypes.c_size_t(0)
    p_buf = u8_buf(payload) if payload else ctypes.POINTER(ctypes.c_uint8)()
    assert (
        lib.pkt_encode(ctypes.byref(hdr), p_buf, c_out, PKT_MAX_FRAME, ctypes.byref(c_len))
        == PktStatus.PKT_OK
    )
    assert bytes(c_out[: c_len.value]) == py_frame

    dec_hdr = PktHeader()
    dec_payload = (ctypes.c_uint8 * PKT_MAX_PAYLOAD)()
    assert (
        lib.pkt_decode(
            u8_buf(py_frame), len(py_frame), ctypes.byref(dec_hdr), dec_payload, PKT_MAX_PAYLOAD
        )
        == PktStatus.PKT_OK
    )
    assert dec_hdr.device_id == device_id
    assert dec_hdr.sequence == sequence
    assert bytes(dec_payload[: dec_hdr.payload_len]) == payload


def test_100k_random_packets_cross_check(lib: ctypes.CDLL) -> None:
    rng = random.Random(20261229)
    c_out = (ctypes.c_uint8 * PKT_MAX_FRAME)()
    c_len = ctypes.c_size_t(0)
    dec_hdr = PktHeader()
    dec_payload = (ctypes.c_uint8 * PKT_MAX_PAYLOAD)()

    count = 100_000
    for i in range(count):
        flags = rng.getrandbits(8)
        device_id = rng.getrandbits(32)
        sequence = rng.getrandbits(16)
        timestamp_ms = rng.getrandbits(32)
        pkt_type = rng.getrandbits(8)
        plen = rng.randint(0, 64)
        payload = rng.randbytes(plen)

        py_frame = encode_packet(
            flags=flags,
            device_id=device_id,
            sequence=sequence,
            timestamp_ms=timestamp_ms,
            pkt_type=pkt_type,
            payload=payload,
        )

        hdr = PktHeader(1, flags, device_id, sequence, timestamp_ms, pkt_type, plen)
        p_buf = u8_buf(payload) if plen > 0 else ctypes.POINTER(ctypes.c_uint8)()
        assert (
            lib.pkt_encode(ctypes.byref(hdr), p_buf, c_out, PKT_MAX_FRAME, ctypes.byref(c_len))
            == PktStatus.PKT_OK
        )
        assert bytes(c_out[: c_len.value]) == py_frame

        assert (
            lib.pkt_decode(
                u8_buf(py_frame), len(py_frame), ctypes.byref(dec_hdr), dec_payload, PKT_MAX_PAYLOAD
            )
            == PktStatus.PKT_OK
        )
        assert dec_hdr.sequence == sequence
        assert bytes(dec_payload[: dec_hdr.payload_len]) == payload
        _, py_dec_payload = decode_packet(bytes(c_out[: c_len.value]))
        assert py_dec_payload == payload


def test_1m_byte_streaming_fuzz(lib: ctypes.CDLL) -> None:
    rng = random.Random(99887766)
    scratch = (ctypes.c_uint8 * PKT_MAX_FRAME)()
    st_dec = PktStream()
    assert lib.pkt_stream_init(ctypes.byref(st_dec), scratch, PKT_MAX_FRAME) == PktStatus.PKT_OK

    hdr = PktHeader()
    out_payload = (ctypes.c_uint8 * PKT_MAX_PAYLOAD)()
    ready = ctypes.c_uint8(0)

    # Mix random noise and mutated valid packets totaling >= 1,000,000 bytes
    chunks: list[bytes] = []
    total_bytes = 0
    while total_bytes < 1_000_000:
        if rng.random() < 0.25:
            pkt = bytearray(
                encode_packet(
                    flags=0,
                    device_id=1,
                    sequence=total_bytes & 0xFFFF,
                    timestamp_ms=total_bytes,
                    pkt_type=1,
                    payload=rng.randbytes(rng.randint(0, 32)),
                )
            )
            if rng.random() < 0.5:
                pkt[rng.randrange(len(pkt))] ^= 0xFF
            chunks.append(bytes(pkt))
            total_bytes += len(pkt)
        else:
            noise = rng.randbytes(256)
            chunks.append(noise)
            total_bytes += len(noise)

    blob = b"".join(chunks)
    assert len(blob) >= 1_000_000

    t0 = time.monotonic()
    for b in blob:
        rc = lib.pkt_stream_feed(
            ctypes.byref(st_dec),
            b,
            ctypes.byref(hdr),
            out_payload,
            PKT_MAX_PAYLOAD,
            ctypes.byref(ready),
        )
        assert rc == PktStatus.PKT_OK
    elapsed = time.monotonic() - t0
    assert elapsed < 30.0
    assert st_dec.stats.packets_ok >= 1
