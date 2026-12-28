# R27: the test suite of Zephyr for lib/os/mpsc_pbuf.c, built from the sources of the port tree, unmodified,
# plus one file (src/skip.c) that skips the tests named in SKIP_LIST (comma separated, set on the command line).
cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(suite_mpsc_R27)
file(GLOB app_sources $ENV{ZEPHYR_BASE}/tests/lib/mpsc_pbuf/src/*.c)
target_sources(app PRIVATE ${app_sources} src/skip.c)
target_compile_definitions(app PRIVATE "SKIP_TESTS=\"${SKIP_LIST}\"")
