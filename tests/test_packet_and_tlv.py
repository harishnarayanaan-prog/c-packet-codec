"""Unit tests for packet framing, TLV helpers, error codes, and static allocation."""

from __future__ import annotations

import ctypes
import re
import struct
from pathlib import Path

import pytest

from tests.cpacket_lib import (
    PKT_MAX_FRAME,
    PKT_MAX_PAYLOAD,
    PKT_OVERHEAD,
    PktHeader,
    PktStatus,
    PktTlvIter,
    PktTlvRecord,
    PktTlvWriter,
    u8_buf,
)

ROOT = Path(__file__).resolve().parent.parent


def test_no_dynamic_allocation_in_c_sources() -> None:
    """Verify library C sources and headers contain no malloc/calloc/realloc/free calls."""
    pattern = re.compile(r"\b(malloc|calloc|realloc|free)\s*\(")
    files = list((ROOT / "src").glob("*.c")) + list((ROOT / "include").rglob("*.h"))
    assert len(files) >= 10
    for path in files:
        text = path.read_text(encoding="utf-8")
        matches = pattern.findall(text)
        assert not matches, f"Forbidden dynamic allocation call {matches} in {path}"


def test_status_str_all_codes(lib: ctypes.CDLL) -> None:
    for code in PktStatus:
        name = lib.pkt_status_str(int(code)).decode("ascii")
        assert name == code.name
    assert lib.pkt_status_str(999).decode("ascii") == "PKT_ERR_UNKNOWN"


def test_encode_decode_roundtrip_and_seq_wraparound(lib: ctypes.CDLL) -> None:
    out_buf = (ctypes.c_uint8 * PKT_MAX_FRAME)()
    out_len = ctypes.c_size_t(0)
    dec_payload = (ctypes.c_uint8 * PKT_MAX_PAYLOAD)()

    for seq in (65534, 65535, 0, 1):
        payload = b"\x01\x02\x03"
        hdr = PktHeader(
            version=1,
            flags=0x05,
            device_id=0x12345678,
            sequence=seq,
            timestamp_ms=0xABCDEF01,
            type=0x02,
            payload_len=len(payload),
        )
        rc = lib.pkt_encode(
            ctypes.byref(hdr),
            u8_buf(payload),
            out_buf,
            PKT_MAX_FRAME,
            ctypes.byref(out_len),
        )
        assert rc == PktStatus.PKT_OK
        assert out_len.value == PKT_OVERHEAD + len(payload)

        dec_hdr = PktHeader()
        rc = lib.pkt_decode(
            out_buf, out_len.value, ctypes.byref(dec_hdr), dec_payload, PKT_MAX_PAYLOAD
        )
        assert rc == PktStatus.PKT_OK
        assert dec_hdr.sequence == seq
        assert dec_hdr.device_id == 0x12345678
        assert bytes(dec_payload[: dec_hdr.payload_len]) == payload


@pytest.mark.parametrize(
    "case_id,mutator,expected_err",
    [
        ("truncated-short", lambda b: b[:10], PktStatus.PKT_ERR_TRUNCATED),
        ("bad-magic", lambda b: b"\x00" + b[1:], PktStatus.PKT_ERR_BAD_MAGIC),
        ("bad-version", lambda b: b[:2] + b"\x02" + b[3:], PktStatus.PKT_ERR_BAD_VERSION),
        (
            "lying-length-oversized",
            lambda b: b[:15] + struct.pack(">H", PKT_MAX_PAYLOAD + 1) + b[17:],
            PktStatus.PKT_ERR_PAYLOAD_TOO_LARGE,
        ),
        (
            "lying-length-past-buffer",
            lambda b: b[:15] + struct.pack(">H", 500) + b[17:],
            PktStatus.PKT_ERR_TRUNCATED,
        ),
        ("bad-crc", lambda b: b[:-1] + bytes([b[-1] ^ 0x01]), PktStatus.PKT_ERR_BAD_CRC),
    ],
    ids=[
        "truncated-short",
        "bad-magic",
        "bad-version",
        "lying-length-oversized",
        "lying-length-past-buffer",
        "bad-crc",
    ],
)
def test_decode_error_cases(
    lib: ctypes.CDLL,
    case_id: str,
    mutator,
    expected_err: PktStatus,
) -> None:
    out_buf = (ctypes.c_uint8 * PKT_MAX_FRAME)()
    out_len = ctypes.c_size_t(0)
    payload = b"hello"
    hdr = PktHeader(1, 0, 1, 1, 100, 1, len(payload))
    assert (
        lib.pkt_encode(
            ctypes.byref(hdr), u8_buf(payload), out_buf, PKT_MAX_FRAME, ctypes.byref(out_len)
        )
        == PktStatus.PKT_OK
    )
    corrupted = mutator(bytes(out_buf[: out_len.value]))
    dec_hdr = PktHeader()
    dec_payload = (ctypes.c_uint8 * PKT_MAX_PAYLOAD)()
    rc = lib.pkt_decode(
        u8_buf(corrupted),
        len(corrupted),
        ctypes.byref(dec_hdr),
        dec_payload,
        PKT_MAX_PAYLOAD,
    )
    assert rc == expected_err


def test_encode_and_decode_null_and_capacity_errors(lib: ctypes.CDLL) -> None:
    hdr = PktHeader(1, 0, 1, 1, 1, 1, 4)
    small = (ctypes.c_uint8 * 10)()
    out_len = ctypes.c_size_t(0)
    null_u8 = ctypes.POINTER(ctypes.c_uint8)()

    assert (
        lib.pkt_encode(None, null_u8, small, 10, ctypes.byref(out_len))
        == PktStatus.PKT_ERR_NULL_PTR
    )
    assert (
        lib.pkt_encode(ctypes.byref(hdr), null_u8, small, 10, ctypes.byref(out_len))
        == PktStatus.PKT_ERR_NULL_PTR
    )
    assert (
        lib.pkt_encode(ctypes.byref(hdr), u8_buf(b"abcd"), small, 10, ctypes.byref(out_len))
        == PktStatus.PKT_ERR_BUFFER_TOO_SMALL
    )

    bad_ver = PktHeader(2, 0, 1, 1, 1, 1, 0)
    assert (
        lib.pkt_encode(ctypes.byref(bad_ver), null_u8, small, 10, ctypes.byref(out_len))
        == PktStatus.PKT_ERR_BAD_VERSION
    )

    too_big = PktHeader(1, 0, 1, 1, 1, 1, PKT_MAX_PAYLOAD + 1)
    assert (
        lib.pkt_encode(ctypes.byref(too_big), u8_buf(b"a"), small, 10, ctypes.byref(out_len))
        == PktStatus.PKT_ERR_PAYLOAD_TOO_LARGE
    )

    # Valid frame, output payload buffer too small
    full = (ctypes.c_uint8 * PKT_MAX_FRAME)()
    assert (
        lib.pkt_encode(
            ctypes.byref(hdr), u8_buf(b"abcd"), full, PKT_MAX_FRAME, ctypes.byref(out_len)
        )
        == PktStatus.PKT_OK
    )
    dec_hdr = PktHeader()
    tiny = (ctypes.c_uint8 * 2)()
    assert (
        lib.pkt_decode(full, out_len.value, ctypes.byref(dec_hdr), tiny, 2)
        == PktStatus.PKT_ERR_BUFFER_TOO_SMALL
    )


def test_single_bit_flip_detection(lib: ctypes.CDLL) -> None:
    payload = b"telemetry-sample-01"
    hdr = PktHeader(1, 0x11, 0xDEADBEEF, 42, 999999, 0x03, len(payload))
    frame_buf = (ctypes.c_uint8 * PKT_MAX_FRAME)()
    out_len = ctypes.c_size_t(0)
    assert (
        lib.pkt_encode(
            ctypes.byref(hdr), u8_buf(payload), frame_buf, PKT_MAX_FRAME, ctypes.byref(out_len)
        )
        == PktStatus.PKT_OK
    )

    raw = bytearray(bytes(frame_buf[: out_len.value]))
    dec_hdr = PktHeader()
    dec_payload = (ctypes.c_uint8 * PKT_MAX_PAYLOAD)()

    for byte_idx in range(len(raw)):
        for bit in range(8):
            mut = bytearray(raw)
            mut[byte_idx] ^= 1 << bit
            rc = lib.pkt_decode(
                u8_buf(bytes(mut)), len(mut), ctypes.byref(dec_hdr), dec_payload, PKT_MAX_PAYLOAD
            )
            assert rc != PktStatus.PKT_OK


def test_tlv_writer_and_iterator(lib: ctypes.CDLL) -> None:
    buf = (ctypes.c_uint8 * 64)()
    w = PktTlvWriter()
    assert lib.pkt_tlv_writer_init(ctypes.byref(w), buf, 64) == PktStatus.PKT_OK
    assert lib.pkt_tlv_add_accel(ctypes.byref(w), -100, 200, 1000) == PktStatus.PKT_OK
    assert lib.pkt_tlv_add_gyro(ctypes.byref(w), 10, -20, 30) == PktStatus.PKT_OK
    assert lib.pkt_tlv_add_heart_rate(ctypes.byref(w), 72) == PktStatus.PKT_OK
    assert lib.pkt_tlv_add_temp_c_x100(ctypes.byref(w), 3675) == PktStatus.PKT_OK
    assert lib.pkt_tlv_add_battery(ctypes.byref(w), 95) == PktStatus.PKT_OK
    assert lib.pkt_tlv_add_status_flags(ctypes.byref(w), 0xCAFEBABE) == PktStatus.PKT_OK
    # Duplicate tag allowed; yielded in order
    assert lib.pkt_tlv_add_heart_rate(ctypes.byref(w), 74) == PktStatus.PKT_OK

    it = PktTlvIter()
    assert lib.pkt_tlv_iter_init(ctypes.byref(it), buf, w.len) == PktStatus.PKT_OK
    rec = PktTlvRecord()
    tags: list[tuple[int, bytes]] = []
    while True:
        rc = lib.pkt_tlv_next(ctypes.byref(it), ctypes.byref(rec))
        if rc == PktStatus.PKT_ERR_NOT_FOUND:
            break
        assert rc == PktStatus.PKT_OK
        val = bytes(rec.value[: rec.length]) if rec.length > 0 else b""
        tags.append((rec.tag, val))

    assert [t for t, _ in tags] == [1, 2, 3, 4, 5, 6, 3]
    assert struct.unpack(">hhh", tags[0][1]) == (-100, 200, 1000)
    assert tags[2][1] == b"\x48"
    assert tags[6][1] == b"\x4a"

    # Overflow check
    small = (ctypes.c_uint8 * 3)()
    w2 = PktTlvWriter()
    assert lib.pkt_tlv_writer_init(ctypes.byref(w2), small, 3) == PktStatus.PKT_OK
    assert lib.pkt_tlv_add_temp_c_x100(ctypes.byref(w2), 3650) == PktStatus.PKT_ERR_TLV_OVERFLOW

    # Truncated TLV record check
    trunc = bytes([0x01, 0x06, 0x00, 0x01])
    it2 = PktTlvIter()
    assert lib.pkt_tlv_iter_init(ctypes.byref(it2), u8_buf(trunc), len(trunc)) == PktStatus.PKT_OK
    assert lib.pkt_tlv_next(ctypes.byref(it2), ctypes.byref(rec)) == PktStatus.PKT_ERR_TLV_TRUNCATED
