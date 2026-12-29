"""CRC-32 unit and property tests."""

from __future__ import annotations

import ctypes
import zlib

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tests.cpacket_lib import u8_buf


@pytest.mark.parametrize(
    "payload,expected",
    [
        (b"123456789", 0xCBF43926),
        (b"", 0x00000000),
        (b"\x00", 0xD202EF8D),
        (b"\xff\xff\xff\xff", 0xFFFFFFFF),
    ],
    ids=["standard-123456789", "empty", "single-zero", "four-ff"],
)
def test_crc32_known_vectors(lib: ctypes.CDLL, payload: bytes, expected: int) -> None:
    if payload:
        buf = u8_buf(payload)
        ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint8))
    else:
        ptr = ctypes.POINTER(ctypes.c_uint8)()

    assert lib.pkt_crc32_tablefree(ptr, len(payload)) == expected
    assert lib.pkt_crc32_table(ptr, len(payload)) == expected
    assert (zlib.crc32(payload) & 0xFFFFFFFF) == expected


def test_crc32_null_guard(lib: ctypes.CDLL) -> None:
    null_ptr = ctypes.POINTER(ctypes.c_uint8)()
    assert lib.pkt_crc32_tablefree(null_ptr, 0) == 0
    assert lib.pkt_crc32_table(null_ptr, 0) == 0
    assert lib.pkt_crc32_tablefree(null_ptr, 5) == 0
    assert lib.pkt_crc32_table(null_ptr, 5) == 0


@settings(max_examples=200, derandomize=True)
@given(st.binary(min_size=0, max_size=512))
def test_crc32_matches_zlib_hypothesis(lib: ctypes.CDLL, data: bytes) -> None:
    if data:
        buf = u8_buf(data)
        ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint8))
    else:
        ptr = ctypes.POINTER(ctypes.c_uint8)()
    expected = zlib.crc32(data) & 0xFFFFFFFF
    assert lib.pkt_crc32_tablefree(ptr, len(data)) == expected
    assert lib.pkt_crc32_table(ptr, len(data)) == expected
