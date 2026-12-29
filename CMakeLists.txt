# UNTESTED: CMake build definition provided for convenience; verified build uses build.py + gcc.
cmake_minimum_required(VERSION 3.16)
project(c_packet_codec C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(cpacket SHARED
    src/crc32.c
    src/frag.c
    src/packet.c
    src/q15_biquad.c
    src/ringbuf.c
    src/sched.c
    src/stream.c
    src/tlv.c
)

target_include_directories(cpacket PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(cpacket PRIVATE -Wall -Wextra -Wpedantic -Wconversion -Werror)
