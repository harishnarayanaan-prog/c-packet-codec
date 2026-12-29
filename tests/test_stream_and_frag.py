"""Tests for streaming decoder resynchronisation and MTU fragmentation/reassembly."""

from __future__ import annotations

import ctypes

import pytest

from tests.cpacket_lib import (
    PKT_MAX_FRAME,
    PKT_MAX_PAYLOAD,
    PktHeader,
    PktReasmPool,
    PktStatus,
    PktStream,
    u8_buf,
)
from tests.ref.codec_ref import encode_packet


def test_stream_decoder_resync_and_counters(lib: ctypes.CDLL) -> None:
    scratch = (ctypes.c_uint8 * PKT_MAX_FRAME)()
    st = PktStream()
    assert lib.pkt_stream_init(ctypes.byref(st), scratch, PKT_MAX_FRAME) == PktStatus.PKT_OK

    pkt1 = encode_packet(
        flags=1, device_id=10, sequence=1, timestamp_ms=100, pkt_type=1, payload=b"abc"
    )
    pkt2 = encode_packet(
        flags=2, device_id=20, sequence=2, timestamp_ms=200, pkt_type=2, payload=b"xyz123"
    )

    # Corrupted packet (bad CRC) with an embedded valid packet inside/afterward + leading garbage
    bad_pkt = bytearray(pkt1)
    bad_pkt[-1] ^= 0xFF
    stream_bytes = b"\x00\x11\x22\xa5\x00" + bytes(bad_pkt) + b"\x99\x88" + pkt2

    hdr = PktHeader()
    out_payload = (ctypes.c_uint8 * PKT_MAX_PAYLOAD)()
    ready = ctypes.c_uint8(0)
    decoded: list[tuple[int, bytes]] = []

    for b in stream_bytes:
        rc = lib.pkt_stream_feed(
            ctypes.byref(st),
            b,
            ctypes.byref(hdr),
            out_payload,
            PKT_MAX_PAYLOAD,
            ctypes.byref(ready),
        )
        assert rc == PktStatus.PKT_OK
        if ready.value:
            decoded.append((hdr.device_id, bytes(out_payload[: hdr.payload_len])))

    assert decoded == [(20, b"xyz123")]
    assert st.stats.packets_ok == 1
    assert st.stats.crc_failures >= 1
    assert st.stats.resyncs >= 1
    assert st.stats.bytes_dropped > 0


@pytest.mark.parametrize("mtu", [20, 185, 244], ids=["mtu-20", "mtu-185", "mtu-244"])
def test_fragmentation_mtu_boundaries_and_out_of_order(lib: ctypes.CDLL, mtu: int) -> None:
    chunk_cap = mtu - 4
    for msg_len in (chunk_cap, chunk_cap + 1, chunk_cap * 3 + 5):
        msg = bytes((i * 37) & 0xFF for i in range(msg_len))
        out_buf = (ctypes.c_uint8 * (PKT_MAX_FRAME * 2))()
        offsets = (ctypes.c_size_t * 64)()
        lens = (ctypes.c_size_t * 64)()
        num_frags = ctypes.c_size_t(0)

        rc = lib.pkt_frag_split(
            0x1234,
            u8_buf(msg),
            len(msg),
            mtu,
            out_buf,
            len(out_buf),
            offsets,
            lens,
            64,
            ctypes.byref(num_frags),
        )
        assert rc == PktStatus.PKT_OK
        n = num_frags.value
        assert n == (msg_len + chunk_cap - 1) // chunk_cap

        frags = [bytes(out_buf[offsets[i] : offsets[i] + lens[i]]) for i in range(n)]
        for f in frags:
            assert len(f) <= mtu

        # Reassemble in reverse order (final fragment first!)
        pool = PktReasmPool()
        assert lib.pkt_reasm_init(ctypes.byref(pool)) == PktStatus.PKT_OK
        reasm = (ctypes.c_uint8 * PKT_MAX_FRAME)()
        reasm_len = ctypes.c_size_t(0)

        for idx, f in enumerate(reversed(frags)):
            rc = lib.pkt_reasm_feed(
                ctypes.byref(pool),
                u8_buf(f),
                len(f),
                100 + idx,
                50,
                reasm,
                PKT_MAX_FRAME,
                ctypes.byref(reasm_len),
            )
            if idx + 1 < n:
                assert rc == PktStatus.PKT_ERR_FRAG_INCOMPLETE
            else:
                assert rc == PktStatus.PKT_OK
        assert bytes(reasm[: reasm_len.value]) == msg


def test_fragment_duplicate_pool_full_and_timeout(lib: ctypes.CDLL) -> None:
    pool = PktReasmPool()
    assert lib.pkt_reasm_init(ctypes.byref(pool)) == PktStatus.PKT_OK
    reasm = (ctypes.c_uint8 * PKT_MAX_FRAME)()
    reasm_len = ctypes.c_size_t(0)

    # Create 5 distinct frag_ids, each with 2 fragments
    def make_frag(fid: int, idx: int, count: int, data: bytes) -> bytes:
        return bytes([(fid >> 8) & 0xFF, fid & 0xFF, idx, count]) + data

    for fid in range(4):
        f0 = make_frag(fid + 1, 0, 2, b"AAAA")
        rc = lib.pkt_reasm_feed(
            ctypes.byref(pool),
            u8_buf(f0),
            len(f0),
            10,
            20,
            reasm,
            PKT_MAX_FRAME,
            ctypes.byref(reasm_len),
        )
        assert rc == PktStatus.PKT_ERR_FRAG_INCOMPLETE

    # Duplicate fragment on slot 1
    dup = make_frag(1, 0, 2, b"AAAA")
    assert (
        lib.pkt_reasm_feed(
            ctypes.byref(pool),
            u8_buf(dup),
            len(dup),
            11,
            20,
            reasm,
            PKT_MAX_FRAME,
            ctypes.byref(reasm_len),
        )
        == PktStatus.PKT_ERR_FRAG_DUPLICATE
    )

    # 5th frag_id at tick=15 (not expired yet, timeout=20) -> pool full
    f5 = make_frag(99, 0, 2, b"BBBB")
    assert (
        lib.pkt_reasm_feed(
            ctypes.byref(pool),
            u8_buf(f5),
            len(f5),
            15,
            20,
            reasm,
            PKT_MAX_FRAME,
            ctypes.byref(reasm_len),
        )
        == PktStatus.PKT_ERR_FRAG_POOL_FULL
    )

    # Advance tick to 35 (>= 10 + 20) -> old slots expire, 5th frag_id succeeds
    assert (
        lib.pkt_reasm_feed(
            ctypes.byref(pool),
            u8_buf(f5),
            len(f5),
            35,
            20,
            reasm,
            PKT_MAX_FRAME,
            ctypes.byref(reasm_len),
        )
        == PktStatus.PKT_ERR_FRAG_INCOMPLETE
    )
