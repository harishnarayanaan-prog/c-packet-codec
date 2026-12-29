"""Independent Python reference encoder/decoder written strictly from docs/wire_format.md."""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

MAGIC = b"\xa5\x5a"
VERSION = 0x01
HEADER_SIZE = 17
CRC_SIZE = 4
OVERHEAD = HEADER_SIZE + CRC_SIZE
PKT_MAX_PAYLOAD = 1024


@dataclass(frozen=True)
class RefHeader:
    version: int
    flags: int
    device_id: int
    sequence: int
    timestamp_ms: int
    pkt_type: int
    payload_len: int


def encode_packet(
    *,
    flags: int,
    device_id: int,
    sequence: int,
    timestamp_ms: int,
    pkt_type: int,
    payload: bytes,
    version: int = VERSION,
) -> bytes:
    if version != VERSION:
        raise ValueError(f"Unsupported version: {version}")
    if len(payload) > PKT_MAX_PAYLOAD:
        raise ValueError(f"Payload too large: {len(payload)}")
    header = struct.pack(
        ">2sBBIHIBH",
        MAGIC,
        version & 0xFF,
        flags & 0xFF,
        device_id & 0xFFFFFFFF,
        sequence & 0xFFFF,
        timestamp_ms & 0xFFFFFFFF,
        pkt_type & 0xFF,
        len(payload) & 0xFFFF,
    )
    body = header + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack(">I", crc)


def decode_packet(frame: bytes) -> tuple[RefHeader, bytes]:
    if len(frame) < OVERHEAD:
        raise ValueError("Truncated frame")
    if frame[0:2] != MAGIC:
        raise ValueError("Bad magic")
    magic, version, flags, device_id, sequence, timestamp_ms, pkt_type, payload_len = struct.unpack(
        ">2sBBIHIBH", frame[:HEADER_SIZE]
    )
    if version != VERSION:
        raise ValueError("Bad version")
    if payload_len > PKT_MAX_PAYLOAD:
        raise ValueError("Payload too large")
    expected_len = OVERHEAD + payload_len
    if len(frame) < expected_len:
        raise ValueError("Truncated frame")
    expected_crc = struct.unpack(">I", frame[HEADER_SIZE + payload_len : expected_len])[0]
    actual_crc = zlib.crc32(frame[: HEADER_SIZE + payload_len]) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise ValueError("Bad CRC")
    hdr = RefHeader(
        version=version,
        flags=flags,
        device_id=device_id,
        sequence=sequence,
        timestamp_ms=timestamp_ms,
        pkt_type=pkt_type,
        payload_len=payload_len,
    )
    return hdr, frame[HEADER_SIZE : HEADER_SIZE + payload_len]
