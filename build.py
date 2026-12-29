"""Build script for c-packet-codec (no make/cmake required)."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC_DIR = ROOT / "src"
INC_DIR = ROOT / "include"
BUILD_DIR = ROOT / "build"

CFLAGS = [
    "-std=c99",
    "-Wall",
    "-Wextra",
    "-Wpedantic",
    "-Wconversion",
    "-Werror",
    "-O2",
    f"-I{INC_DIR}",
]


def find_compiler() -> list[str]:
    for cc in ("gcc", "clang", "cl"):
        if shutil.which(cc):
            return [cc]
    # Fallback: python -m ziglang cc if installed
    try:
        res = subprocess.run(
            [sys.executable, "-m", "ziglang", "cc", "--version"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            return [sys.executable, "-m", "ziglang", "cc"]
    except OSError:
        pass
    raise RuntimeError("No C99 compiler found (gcc, clang, cl, or ziglang)")


def lib_filename() -> str:
    sys_name = platform.system().lower()
    if "windows" in sys_name:
        return "cpacket.dll"
    if "darwin" in sys_name:
        return "libcpacket.dylib"
    return "libcpacket.so"


def build_shared() -> Path:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    cc = find_compiler()
    c_files = sorted(SRC_DIR.glob("*.c"))
    if not c_files:
        raise RuntimeError(f"No .c files found in {SRC_DIR}")

    obj_files: list[Path] = []
    extra = ["-fPIC"] if platform.system().lower() != "windows" else []

    for c_file in c_files:
        obj = BUILD_DIR / f"{c_file.stem}.o"
        cmd = [*cc, *CFLAGS, *extra, "-c", str(c_file), "-o", str(obj)]
        subprocess.run(cmd, check=True)
        obj_files.append(obj)

    out_lib = BUILD_DIR / lib_filename()
    link_cmd = [*cc, "-shared", *[str(o) for o in obj_files], "-o", str(out_lib)]
    subprocess.run(link_cmd, check=True)
    return out_lib


def report_sizes() -> str:
    size_tool = shutil.which("size")
    objs = sorted(BUILD_DIR.glob("*.o"))
    if not size_tool or not objs:
        return "size tool or objects unavailable"
    res = subprocess.run([size_tool, *[str(o) for o in objs]], capture_output=True, text=True)
    return res.stdout


if __name__ == "__main__":
    lib = build_shared()
    print(f"Built {lib} (size={os.path.getsize(lib)} bytes)")
    print(report_sizes())
