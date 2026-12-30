"""Windows VirtualAlloc PAGE_NOACCESS guard-page memory-safety tests (test-only).

Alignment caveat: VirtualAlloc + PAGE_NOACCESS catches out-of-bounds reads/writes
beyond the end (overrun layout) or before the start (underrun layout) at byte
granularity only for the exact buffer layouts tested.
"""

from __future__ import annotations

import ctypes
import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.cpacket_lib import (  # noqa: E402
    PKT_MAX_FRAME,
    PKT_MAX_PAYLOAD,
    PKT_OVERHEAD,
    PktHeader,
    PktQ15Biquad,
    PktReasmPool,
    PktRing,
    PktStatus,
    PktTlvIter,
    PktTlvRecord,
    PktTlvWriter,
    load_lib,
)
from tests.ref.codec_ref import decode_packet, encode_packet  # noqa: E402

PAGE_SIZE = 4096
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
PAGE_NOACCESS = 0x01


class GuardedBuffer:
    """Two-page VirtualAlloc buffer with one PAGE_NOACCESS guard page."""

    def __init__(self, size: int, layout: str = "overrun") -> None:
        if size < 0 or size > PAGE_SIZE:
            raise ValueError(f"size must be in [0, {PAGE_SIZE}], got {size}")
        if layout not in ("overrun", "underrun"):
            raise ValueError(f"Unknown layout: {layout}")
        self.size = size
        self.layout = layout
        k32 = ctypes.windll.kernel32
        k32.VirtualAlloc.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_uint32,
        ]
        k32.VirtualAlloc.restype = ctypes.c_void_p
        k32.VirtualProtect.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        k32.VirtualProtect.restype = ctypes.c_int

        base = k32.VirtualAlloc(None, 2 * PAGE_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        if not base:
            raise OSError("VirtualAlloc failed")
        self.base = base
        old_prot = ctypes.c_uint32(0)
        if layout == "overrun":
            # Page 1 is RW, Page 2 is NOACCESS; buffer ends at base + PAGE_SIZE
            if not k32.VirtualProtect(
                base + PAGE_SIZE, PAGE_SIZE, PAGE_NOACCESS, ctypes.byref(old_prot)
            ):
                raise OSError("VirtualProtect failed")
            self.addr = base + PAGE_SIZE - size
        else:
            # Page 1 is NOACCESS, Page 2 is RW; buffer starts at base + PAGE_SIZE
            if not k32.VirtualProtect(base, PAGE_SIZE, PAGE_NOACCESS, ctypes.byref(old_prot)):
                raise OSError("VirtualProtect failed")
            self.addr = base + PAGE_SIZE

    def ptr(self) -> ctypes.POINTER(ctypes.c_uint8):
        return ctypes.cast(self.addr, ctypes.POINTER(ctypes.c_uint8))

    def write(self, data: bytes) -> None:
        if len(data) != self.size:
            raise ValueError("data length mismatch")
        if self.size > 0:
            ctypes.memmove(self.addr, data, self.size)

    def read(self) -> bytes:
        if self.size == 0:
            return b""
        return ctypes.string_at(self.addr, self.size)

    def close(self) -> None:
        if self.base:
            k32 = ctypes.windll.kernel32
            k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
            k32.VirtualFree.restype = ctypes.c_int
            k32.VirtualFree(self.base, 0, MEM_RELEASE)
            self.base = 0

    def __enter__(self) -> GuardedBuffer:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def _run_subprocess_case(case_name: str) -> dict[str, object]:
    """Run a guard-page worker case in an isolated subprocess so access violations fail cleanly."""
    root = Path(__file__).resolve().parent.parent
    env = os.environ.copy()
    dll_path = root / "build" / "cpacket.dll"
    if dll_path.is_file():
        env["CPACKET_LIB_PATH"] = str(dll_path)
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--worker", case_name],
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        pytest.fail(
            f"Guard-page case '{case_name}' crashed or failed (exit={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _worker_codec_lengths_and_truncated() -> dict[str, object]:
    lib = load_lib()
    checked_lengths = 0
    checked_truncated = 0
    for layout in ("overrun", "underrun"):
        # Every packet payload length from 0 to PKT_MAX_PAYLOAD (1024)
        for plen in range(0, PKT_MAX_PAYLOAD + 1):
            payload = bytes((i & 0xFF) for i in range(plen))
            hdr = PktHeader(1, 0x05, 0x12345678, plen & 0xFFFF, 999, 7, plen)
            out_len = PKT_OVERHEAD + plen
            with GuardedBuffer(plen, layout) as pbuf, GuardedBuffer(out_len, layout) as obuf:
                pbuf.write(payload)
                actual_len = ctypes.c_size_t(0)
                st = lib.pkt_encode(
                    ctypes.byref(hdr),
                    pbuf.ptr() if plen > 0 else ctypes.POINTER(ctypes.c_uint8)(),
                    obuf.ptr(),
                    out_len,
                    ctypes.byref(actual_len),
                )
                assert st == PktStatus.PKT_OK
                assert actual_len.value == out_len
                frame = obuf.read()

            # Exact-fit decode
            dec_hdr = PktHeader()
            with GuardedBuffer(out_len, layout) as fbuf, GuardedBuffer(plen, layout) as dbuf:
                fbuf.write(frame)
                st = lib.pkt_decode(fbuf.ptr(), out_len, ctypes.byref(dec_hdr), dbuf.ptr(), plen)
                assert st == PktStatus.PKT_OK
                assert dec_hdr.payload_len == plen
                assert dbuf.read() == payload
            checked_lengths += 1

        # Truncated inputs flush against guard page
        sample_frame = encode_packet(
            flags=1,
            device_id=42,
            sequence=1,
            timestamp_ms=100,
            pkt_type=2,
            payload=b"abcdefgh",
        )
        for tlen in range(0, len(sample_frame)):
            with (
                GuardedBuffer(tlen, layout) as tbuf,
                GuardedBuffer(PKT_MAX_PAYLOAD, layout) as dbuf,
            ):
                tbuf.write(sample_frame[:tlen])
                st = lib.pkt_decode(
                    tbuf.ptr(), tlen, ctypes.byref(dec_hdr), dbuf.ptr(), PKT_MAX_PAYLOAD
                )
                assert st != PktStatus.PKT_OK
            checked_truncated += 1

    return {"checked_lengths": checked_lengths, "checked_truncated": checked_truncated}


def _worker_tlv_frag_ring_q15() -> dict[str, object]:
    lib = load_lib()
    tlv_cases = 0
    frag_cases = 0
    ring_cases = 0
    q15_cases = 0

    for layout in ("overrun", "underrun"):
        # TLV exact-fit writer + iterator
        val = b"\xaa\xbb\xcc\xdd"
        # tag1: 2+4=6, heart_rate: 2+1=3, status_flags: 2+4=6 => 15 bytes
        exact_tlv_size = 6 + 3 + 6
        with GuardedBuffer(exact_tlv_size, layout) as tbuf, GuardedBuffer(len(val), layout) as vbuf:
            vbuf.write(val)
            w = PktTlvWriter()
            assert (
                lib.pkt_tlv_writer_init(ctypes.byref(w), tbuf.ptr(), exact_tlv_size)
                == PktStatus.PKT_OK
            )
            assert lib.pkt_tlv_add(ctypes.byref(w), 1, vbuf.ptr(), len(val)) == PktStatus.PKT_OK
            assert lib.pkt_tlv_add_heart_rate(ctypes.byref(w), 72) == PktStatus.PKT_OK
            assert lib.pkt_tlv_add_status_flags(ctypes.byref(w), 0x11223344) == PktStatus.PKT_OK
            assert w.len == exact_tlv_size

            it = PktTlvIter()
            rec = PktTlvRecord()
            assert (
                lib.pkt_tlv_iter_init(ctypes.byref(it), tbuf.ptr(), exact_tlv_size)
                == PktStatus.PKT_OK
            )
            count = 0
            while lib.pkt_tlv_next(ctypes.byref(it), ctypes.byref(rec)) == PktStatus.PKT_OK:
                count += 1
            assert count == 3
            tlv_cases += 1

        # Fragmentation across MTU boundaries
        frame = encode_packet(
            flags=0,
            device_id=9,
            sequence=5,
            timestamp_ms=123,
            pkt_type=1,
            payload=bytes(range(120)),
        )
        for mtu in (8, 20, 31, 32, 64, len(frame) + 4, len(frame) + 5):
            chunk_cap = mtu - 4
            n_frags = (len(frame) + chunk_cap - 1) // chunk_cap
            exact_out_cap = len(frame) + n_frags * 4
            with (
                GuardedBuffer(len(frame), layout) as in_buf,
                GuardedBuffer(exact_out_cap, layout) as out_frags,
            ):
                in_buf.write(frame)
                out_offsets = (ctypes.c_size_t * n_frags)()
                out_lens = (ctypes.c_size_t * n_frags)()
                out_count = ctypes.c_size_t(0)
                st = lib.pkt_frag_split(
                    42,
                    in_buf.ptr(),
                    len(frame),
                    mtu,
                    out_frags.ptr(),
                    exact_out_cap,
                    out_offsets,
                    out_lens,
                    n_frags,
                    ctypes.byref(out_count),
                )
                assert st == PktStatus.PKT_OK
                assert out_count.value == n_frags

                pool = PktReasmPool()
                lib.pkt_reasm_init(ctypes.byref(pool))
                raw_frags = out_frags.read()
                out_pkt = (ctypes.c_uint8 * PKT_MAX_FRAME)()
                out_len = ctypes.c_size_t(0)
                last_st = PktStatus.PKT_ERR_FRAG_INCOMPLETE
                for idx in range(n_frags):
                    off = out_offsets[idx]
                    flen = out_lens[idx]
                    chunk = raw_frags[off : off + flen]
                    with GuardedBuffer(flen, layout) as fchunk:
                        fchunk.write(chunk)
                        last_st = lib.pkt_reasm_feed(
                            ctypes.byref(pool),
                            fchunk.ptr(),
                            flen,
                            10,
                            1000,
                            out_pkt,
                            PKT_MAX_FRAME,
                            ctypes.byref(out_len),
                        )
                assert last_st == PktStatus.PKT_OK
                assert bytes(out_pkt[: out_len.value]) == frame
                frag_cases += 1

        # Ring buffer exact-fit storage (power-of-two capacity >= 2)
        for cap in (2, 16, 64):
            ring = PktRing()
            with GuardedBuffer(cap, layout) as rbuf:
                assert lib.pkt_ring_init(ctypes.byref(ring), rbuf.ptr(), cap, 0) == PktStatus.PKT_OK
                val_b = ctypes.c_uint8(0)
                for i in range(cap):
                    assert lib.pkt_ring_push(ctypes.byref(ring), i & 0xFF) == PktStatus.PKT_OK
                assert lib.pkt_ring_push(ctypes.byref(ring), 0x99) == PktStatus.PKT_ERR_RING_FULL
                for i in range(cap):
                    assert (
                        lib.pkt_ring_pop(ctypes.byref(ring), ctypes.byref(val_b))
                        == PktStatus.PKT_OK
                    )
                    assert val_b.value == (i & 0xFF)
                assert (
                    lib.pkt_ring_pop(ctypes.byref(ring), ctypes.byref(val_b))
                    == PktStatus.PKT_ERR_RING_EMPTY
                )
                ring_cases += 1

        # Q15 biquad exact-fit input/output buffers
        n_samp = 64
        bq = PktQ15Biquad()
        assert lib.pkt_q15_biquad_init(ctypes.byref(bq), 16384, 0, 0, 0, 0, 14) == PktStatus.PKT_OK
        with GuardedBuffer(n_samp * 2, layout) as ibuf, GuardedBuffer(n_samp * 2, layout) as obuf:
            ibuf.write(b"\x00\x10" * n_samp)
            i16_in = ctypes.cast(ibuf.addr, ctypes.POINTER(ctypes.c_int16))
            i16_out = ctypes.cast(obuf.addr, ctypes.POINTER(ctypes.c_int16))
            assert (
                lib.pkt_q15_biquad_process(ctypes.byref(bq), i16_in, i16_out, n_samp)
                == PktStatus.PKT_OK
            )
            q15_cases += 1

    return {
        "tlv_cases": tlv_cases,
        "frag_cases": frag_cases,
        "ring_cases": ring_cases,
        "q15_cases": q15_cases,
    }


def _worker_100k_cross_guarded() -> dict[str, object]:
    lib = load_lib()
    rng = random.Random(20261229)
    dec_hdr = PktHeader()
    c_len = ctypes.c_size_t(0)
    count = 100_000
    # Allocate exact-fit VirtualAlloc buffers for all 100k packets across overrun/underrun.
    for i in range(count):
        layout = "overrun" if (i & 1) == 0 else "underrun"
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
        out_len = PKT_OVERHEAD + plen
        with GuardedBuffer(plen, layout) as pbuf, GuardedBuffer(out_len, layout) as obuf:
            if plen > 0:
                pbuf.write(payload)
            st = lib.pkt_encode(
                ctypes.byref(hdr),
                pbuf.ptr() if plen > 0 else ctypes.POINTER(ctypes.c_uint8)(),
                obuf.ptr(),
                out_len,
                ctypes.byref(c_len),
            )
            assert st == PktStatus.PKT_OK
            frame = obuf.read()
            assert frame == py_frame

        with GuardedBuffer(out_len, layout) as fbuf, GuardedBuffer(plen, layout) as dbuf:
            fbuf.write(frame)
            st_d = lib.pkt_decode(fbuf.ptr(), out_len, ctypes.byref(dec_hdr), dbuf.ptr(), plen)
            assert st_d == PktStatus.PKT_OK
            assert dbuf.read() == payload
            _, py_dec = decode_packet(frame)
            assert py_dec == payload

    return {"cross_packets": count}


def _worker_1m_fuzz_guarded() -> dict[str, object]:
    from tests.cpacket_lib import PktStream

    lib = load_lib()
    rng = random.Random(99887766)
    total_bytes = 1_000_000
    chunk_size = 256
    processed = 0

    for layout in ("overrun", "underrun"):
        half = total_bytes // 2
        with (
            GuardedBuffer(PKT_MAX_FRAME, layout) as sbuf,
            GuardedBuffer(PKT_MAX_PAYLOAD, layout) as pbuf,
        ):
            stream = PktStream()
            assert (
                lib.pkt_stream_init(ctypes.byref(stream), sbuf.ptr(), PKT_MAX_FRAME)
                == PktStatus.PKT_OK
            )
            dec_hdr = PktHeader()
            ready = ctypes.c_uint8(0)
            for offset in range(0, half, chunk_size):
                n = min(chunk_size, half - offset)
                data = rng.randbytes(n)
                for b in data:
                    st = lib.pkt_stream_feed(
                        ctypes.byref(stream),
                        b,
                        ctypes.byref(dec_hdr),
                        pbuf.ptr(),
                        PKT_MAX_PAYLOAD,
                        ctypes.byref(ready),
                    )
                    assert st in (PktStatus.PKT_OK, PktStatus.PKT_ERR_BAD_CRC)
                processed += n

    return {"fuzz_bytes": processed}


@pytest.mark.skipif(sys.platform != "win32", reason="VirtualAlloc guard pages are Windows-only")
def test_guard_page_codec_lengths_and_truncated() -> None:
    res = _run_subprocess_case("codec_lengths_and_truncated")
    assert res["checked_lengths"] == (PKT_MAX_PAYLOAD + 1) * 2
    assert res["checked_truncated"] > 0


@pytest.mark.skipif(sys.platform != "win32", reason="VirtualAlloc guard pages are Windows-only")
def test_guard_page_tlv_frag_ring_q15() -> None:
    res = _run_subprocess_case("tlv_frag_ring_q15")
    assert res["tlv_cases"] == 2
    assert res["frag_cases"] == 14
    assert res["ring_cases"] == 6
    assert res["q15_cases"] == 2


@pytest.mark.skipif(sys.platform != "win32", reason="VirtualAlloc guard pages are Windows-only")
def test_guard_page_100k_cross_check() -> None:
    res = _run_subprocess_case("100k_cross_guarded")
    assert res["cross_packets"] == 100_000


@pytest.mark.skipif(sys.platform != "win32", reason="VirtualAlloc guard pages are Windows-only")
def test_guard_page_1m_fuzz() -> None:
    res = _run_subprocess_case("1m_fuzz_guarded")
    assert res["fuzz_bytes"] == 1_000_000


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--worker":
        name = sys.argv[2]
        dispatch = {
            "codec_lengths_and_truncated": _worker_codec_lengths_and_truncated,
            "tlv_frag_ring_q15": _worker_tlv_frag_ring_q15,
            "100k_cross_guarded": _worker_100k_cross_guarded,
            "1m_fuzz_guarded": _worker_1m_fuzz_guarded,
        }
        print(json.dumps(dispatch[name]()))
