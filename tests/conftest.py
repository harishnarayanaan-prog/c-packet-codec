"""Shared pytest fixtures for c-packet-codec."""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.cpacket_lib import load_lib  # noqa: E402


@pytest.fixture(scope="session")
def lib() -> ctypes.CDLL:
    return load_lib()
