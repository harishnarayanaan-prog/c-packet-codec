"""Tests for cooperative software-timer scheduler (host simulation, deterministic tick)."""

from __future__ import annotations

import ctypes

from tests.cpacket_lib import PKT_TASK_FN, PktSched, PktStatus


def test_cooperative_scheduler_deterministic_ticks(lib: ctypes.CDLL) -> None:
    sched = PktSched()
    assert lib.pkt_sched_init(ctypes.byref(sched)) == PktStatus.PKT_OK

    events: list[tuple[str, int]] = []

    @PKT_TASK_FN
    def on_oneshot(_ctx: ctypes.c_void_p, now: int) -> None:
        events.append(("oneshot", now))

    @PKT_TASK_FN
    def on_periodic(_ctx: ctypes.c_void_p, now: int) -> None:
        events.append(("periodic", now))

    id1 = ctypes.c_size_t(0)
    id2 = ctypes.c_size_t(0)
    assert (
        lib.pkt_sched_add_timer(ctypes.byref(sched), on_oneshot, None, 5, 0, 0, ctypes.byref(id1))
        == PktStatus.PKT_OK
    )
    assert (
        lib.pkt_sched_add_timer(
            ctypes.byref(sched), on_periodic, None, 10, 10, 1, ctypes.byref(id2)
        )
        == PktStatus.PKT_OK
    )

    ran = ctypes.c_size_t(0)
    for _ in range(25):
        assert lib.pkt_sched_tick(ctypes.byref(sched), 1, ctypes.byref(ran)) == PktStatus.PKT_OK

    assert events == [("oneshot", 5), ("periodic", 10), ("periodic", 20)]

    assert lib.pkt_sched_cancel(ctypes.byref(sched), id2.value) == PktStatus.PKT_OK
    assert lib.pkt_sched_tick(ctypes.byref(sched), 10, ctypes.byref(ran)) == PktStatus.PKT_OK
    assert ran.value == 0
