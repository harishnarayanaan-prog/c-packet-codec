"""ctypes bindings for c-packet-codec shared library."""

from __future__ import annotations

import ctypes
import os
from enum import IntEnum
from pathlib import Path

from build import build_shared

PKT_MAX_PAYLOAD = 1024
PKT_HEADER_SIZE = 17
PKT_CRC_SIZE = 4
PKT_OVERHEAD = PKT_HEADER_SIZE + PKT_CRC_SIZE
PKT_MAX_FRAME = PKT_OVERHEAD + PKT_MAX_PAYLOAD
PKT_REASM_SLOTS = 4
PKT_MAX_FRAGS = 64


class PktStatus(IntEnum):
    PKT_OK = 0
    PKT_ERR_NULL_PTR = 1
    PKT_ERR_INVALID_ARG = 2
    PKT_ERR_BUFFER_TOO_SMALL = 3
    PKT_ERR_TRUNCATED = 4
    PKT_ERR_BAD_MAGIC = 5
    PKT_ERR_BAD_VERSION = 6
    PKT_ERR_BAD_CRC = 7
    PKT_ERR_PAYLOAD_TOO_LARGE = 8
    PKT_ERR_TLV_TRUNCATED = 9
    PKT_ERR_TLV_OVERFLOW = 10
    PKT_ERR_FRAG_POOL_FULL = 11
    PKT_ERR_FRAG_INVALID = 12
    PKT_ERR_FRAG_DUPLICATE = 13
    PKT_ERR_FRAG_INCOMPLETE = 14
    PKT_ERR_RING_EMPTY = 15
    PKT_ERR_RING_FULL = 16
    PKT_ERR_NOT_FOUND = 17


class PktHeader(ctypes.Structure):
    _fields_ = [
        ("version", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("device_id", ctypes.c_uint32),
        ("sequence", ctypes.c_uint16),
        ("timestamp_ms", ctypes.c_uint32),
        ("type", ctypes.c_uint8),
        ("payload_len", ctypes.c_uint16),
    ]


class PktTlvWriter(ctypes.Structure):
    _fields_ = [
        ("buf", ctypes.POINTER(ctypes.c_uint8)),
        ("cap", ctypes.c_size_t),
        ("len", ctypes.c_size_t),
    ]


class PktTlvIter(ctypes.Structure):
    _fields_ = [
        ("buf", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("offset", ctypes.c_size_t),
    ]


class PktTlvRecord(ctypes.Structure):
    _fields_ = [
        ("tag", ctypes.c_uint8),
        ("length", ctypes.c_uint8),
        ("value", ctypes.POINTER(ctypes.c_uint8)),
    ]


class PktStreamStats(ctypes.Structure):
    _fields_ = [
        ("packets_ok", ctypes.c_uint32),
        ("bytes_dropped", ctypes.c_uint32),
        ("crc_failures", ctypes.c_uint32),
        ("resyncs", ctypes.c_uint32),
    ]


class PktStream(ctypes.Structure):
    _fields_ = [
        ("buf", ctypes.POINTER(ctypes.c_uint8)),
        ("buf_cap", ctypes.c_size_t),
        ("pos", ctypes.c_size_t),
        ("expected_len", ctypes.c_size_t),
        ("state", ctypes.c_int),
        ("stats", PktStreamStats),
    ]


class PktReasmSlot(ctypes.Structure):
    _fields_ = [
        ("active", ctypes.c_uint8),
        ("frag_id", ctypes.c_uint16),
        ("frag_count", ctypes.c_uint8),
        ("received_count", ctypes.c_uint8),
        ("last_tick", ctypes.c_uint32),
        ("chunk_stride", ctypes.c_size_t),
        ("total_len", ctypes.c_size_t),
        ("received_bitmap", ctypes.c_uint8 * PKT_MAX_FRAGS),
        ("data", ctypes.c_uint8 * PKT_MAX_FRAME),
    ]


class PktReasmPool(ctypes.Structure):
    _fields_ = [
        ("slots", PktReasmSlot * PKT_REASM_SLOTS),
    ]


class PktRing(ctypes.Structure):
    _fields_ = [
        ("storage", ctypes.POINTER(ctypes.c_uint8)),
        ("cap", ctypes.c_size_t),
        ("mask", ctypes.c_size_t),
        ("head", ctypes.c_size_t),
        ("tail", ctypes.c_size_t),
        ("policy", ctypes.c_int),
    ]


class PktQ15Biquad(ctypes.Structure):
    _fields_ = [
        ("b0", ctypes.c_int16),
        ("b1", ctypes.c_int16),
        ("b2", ctypes.c_int16),
        ("a1", ctypes.c_int16),
        ("a2", ctypes.c_int16),
        ("coeff_shift", ctypes.c_uint8),
        ("x1", ctypes.c_int16),
        ("x2", ctypes.c_int16),
        ("y1", ctypes.c_int16),
        ("y2", ctypes.c_int16),
    ]


PKT_SCHED_MAX_TASKS = 8
PKT_TASK_FN = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32)


class PktSchedTask(ctypes.Structure):
    _fields_ = [
        ("active", ctypes.c_uint8),
        ("periodic", ctypes.c_uint8),
        ("period_ticks", ctypes.c_uint32),
        ("next_tick", ctypes.c_uint32),
        ("fn", PKT_TASK_FN),
        ("ctx", ctypes.c_void_p),
    ]


class PktSched(ctypes.Structure):
    _fields_ = [
        ("tasks", PktSchedTask * PKT_SCHED_MAX_TASKS),
        ("now_tick", ctypes.c_uint32),
    ]


def load_lib() -> ctypes.CDLL:
    override = os.environ.get("CPACKET_LIB_PATH")
    lib_path: Path = Path(override) if override else build_shared()
    lib = ctypes.CDLL(str(lib_path))

    u8p = ctypes.POINTER(ctypes.c_uint8)
    sizep = ctypes.POINTER(ctypes.c_size_t)
    i16p = ctypes.POINTER(ctypes.c_int16)

    lib.pkt_status_str.argtypes = [ctypes.c_int]
    lib.pkt_status_str.restype = ctypes.c_char_p

    lib.pkt_crc32_tablefree.argtypes = [u8p, ctypes.c_size_t]
    lib.pkt_crc32_tablefree.restype = ctypes.c_uint32

    lib.pkt_crc32_table.argtypes = [u8p, ctypes.c_size_t]
    lib.pkt_crc32_table.restype = ctypes.c_uint32

    lib.pkt_encode.argtypes = [
        ctypes.POINTER(PktHeader),
        u8p,
        u8p,
        ctypes.c_size_t,
        sizep,
    ]
    lib.pkt_encode.restype = ctypes.c_int

    lib.pkt_decode.argtypes = [
        u8p,
        ctypes.c_size_t,
        ctypes.POINTER(PktHeader),
        u8p,
        ctypes.c_size_t,
    ]
    lib.pkt_decode.restype = ctypes.c_int

    lib.pkt_tlv_writer_init.argtypes = [ctypes.POINTER(PktTlvWriter), u8p, ctypes.c_size_t]
    lib.pkt_tlv_writer_init.restype = ctypes.c_int
    lib.pkt_tlv_add.argtypes = [ctypes.POINTER(PktTlvWriter), ctypes.c_uint8, u8p, ctypes.c_uint8]
    lib.pkt_tlv_add.restype = ctypes.c_int
    lib.pkt_tlv_add_accel.argtypes = [
        ctypes.POINTER(PktTlvWriter),
        ctypes.c_int16,
        ctypes.c_int16,
        ctypes.c_int16,
    ]
    lib.pkt_tlv_add_accel.restype = ctypes.c_int
    lib.pkt_tlv_add_gyro.argtypes = [
        ctypes.POINTER(PktTlvWriter),
        ctypes.c_int16,
        ctypes.c_int16,
        ctypes.c_int16,
    ]
    lib.pkt_tlv_add_gyro.restype = ctypes.c_int
    lib.pkt_tlv_add_heart_rate.argtypes = [ctypes.POINTER(PktTlvWriter), ctypes.c_uint8]
    lib.pkt_tlv_add_heart_rate.restype = ctypes.c_int
    lib.pkt_tlv_add_temp_c_x100.argtypes = [ctypes.POINTER(PktTlvWriter), ctypes.c_int16]
    lib.pkt_tlv_add_temp_c_x100.restype = ctypes.c_int
    lib.pkt_tlv_add_battery.argtypes = [ctypes.POINTER(PktTlvWriter), ctypes.c_uint8]
    lib.pkt_tlv_add_battery.restype = ctypes.c_int
    lib.pkt_tlv_add_status_flags.argtypes = [ctypes.POINTER(PktTlvWriter), ctypes.c_uint32]
    lib.pkt_tlv_add_status_flags.restype = ctypes.c_int

    lib.pkt_tlv_iter_init.argtypes = [ctypes.POINTER(PktTlvIter), u8p, ctypes.c_size_t]
    lib.pkt_tlv_iter_init.restype = ctypes.c_int
    lib.pkt_tlv_next.argtypes = [ctypes.POINTER(PktTlvIter), ctypes.POINTER(PktTlvRecord)]
    lib.pkt_tlv_next.restype = ctypes.c_int

    lib.pkt_stream_init.argtypes = [ctypes.POINTER(PktStream), u8p, ctypes.c_size_t]
    lib.pkt_stream_init.restype = ctypes.c_int
    lib.pkt_stream_reset.argtypes = [ctypes.POINTER(PktStream)]
    lib.pkt_stream_reset.restype = None
    lib.pkt_stream_feed.argtypes = [
        ctypes.POINTER(PktStream),
        ctypes.c_uint8,
        ctypes.POINTER(PktHeader),
        u8p,
        ctypes.c_size_t,
        u8p,
    ]
    lib.pkt_stream_feed.restype = ctypes.c_int

    lib.pkt_frag_split.argtypes = [
        ctypes.c_uint16,
        u8p,
        ctypes.c_size_t,
        ctypes.c_size_t,
        u8p,
        ctypes.c_size_t,
        sizep,
        sizep,
        ctypes.c_size_t,
        sizep,
    ]
    lib.pkt_frag_split.restype = ctypes.c_int
    lib.pkt_reasm_init.argtypes = [ctypes.POINTER(PktReasmPool)]
    lib.pkt_reasm_init.restype = ctypes.c_int
    lib.pkt_reasm_feed.argtypes = [
        ctypes.POINTER(PktReasmPool),
        u8p,
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.c_uint32,
        u8p,
        ctypes.c_size_t,
        sizep,
    ]
    lib.pkt_reasm_feed.restype = ctypes.c_int

    lib.pkt_ring_init.argtypes = [
        ctypes.POINTER(PktRing),
        u8p,
        ctypes.c_size_t,
        ctypes.c_int,
    ]
    lib.pkt_ring_init.restype = ctypes.c_int
    lib.pkt_ring_len.argtypes = [ctypes.POINTER(PktRing)]
    lib.pkt_ring_len.restype = ctypes.c_size_t
    lib.pkt_ring_free.argtypes = [ctypes.POINTER(PktRing)]
    lib.pkt_ring_free.restype = ctypes.c_size_t
    lib.pkt_ring_push.argtypes = [ctypes.POINTER(PktRing), ctypes.c_uint8]
    lib.pkt_ring_push.restype = ctypes.c_int
    lib.pkt_ring_pop.argtypes = [ctypes.POINTER(PktRing), u8p]
    lib.pkt_ring_pop.restype = ctypes.c_int

    lib.pkt_q15_biquad_init.argtypes = [
        ctypes.POINTER(PktQ15Biquad),
        ctypes.c_int16,
        ctypes.c_int16,
        ctypes.c_int16,
        ctypes.c_int16,
        ctypes.c_int16,
        ctypes.c_uint8,
    ]
    lib.pkt_q15_biquad_init.restype = ctypes.c_int
    lib.pkt_q15_biquad_reset.argtypes = [ctypes.POINTER(PktQ15Biquad)]
    lib.pkt_q15_biquad_reset.restype = None
    lib.pkt_q15_biquad_step.argtypes = [ctypes.POINTER(PktQ15Biquad), ctypes.c_int16]
    lib.pkt_q15_biquad_step.restype = ctypes.c_int16
    lib.pkt_q15_biquad_process.argtypes = [
        ctypes.POINTER(PktQ15Biquad),
        i16p,
        i16p,
        ctypes.c_size_t,
    ]
    lib.pkt_q15_biquad_process.restype = ctypes.c_int

    lib.pkt_sched_init.argtypes = [ctypes.POINTER(PktSched)]
    lib.pkt_sched_init.restype = ctypes.c_int
    lib.pkt_sched_add_timer.argtypes = [
        ctypes.POINTER(PktSched),
        PKT_TASK_FN,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint8,
        sizep,
    ]
    lib.pkt_sched_add_timer.restype = ctypes.c_int
    lib.pkt_sched_cancel.argtypes = [ctypes.POINTER(PktSched), ctypes.c_size_t]
    lib.pkt_sched_cancel.restype = ctypes.c_int
    lib.pkt_sched_tick.argtypes = [ctypes.POINTER(PktSched), ctypes.c_uint32, sizep]
    lib.pkt_sched_tick.restype = ctypes.c_int

    return lib


def u8_buf(data: bytes) -> ctypes.Array[ctypes.c_uint8]:
    return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
