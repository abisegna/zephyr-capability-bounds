# R28: the test suite of Zephyr for lib/os/spsc_pbuf.c as in suite_spsc_R27, with the stress framework of ztest
# (subsys/testsuite/ztest/src/ztress.c) compiled into the test program from the file named by ZTRESS_FILE: the file of the
# tree, unmodified, or a copy with one substitution (the runner prints the difference). CONFIG_ZTRESS is off in Kconfig, so
# the tree does not compile its own copy; the three values of its Kconfig menu are given here with their defaults.
cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(suite_spsc_R28)
file(GLOB app_sources $ENV{ZEPHYR_BASE}/tests/lib/spsc_pbuf/src/*.c)
target_sources(app PRIVATE ${app_sources} src/skip.c ${ZTRESS_FILE})
target_compile_definitions(app PRIVATE "SKIP_TESTS=\"${SKIP_LIST}\"" CONFIG_ZTRESS=1 CONFIG_ZTRESS_MAX_THREADS=3
  CONFIG_ZTRESS_STACK_SIZE=2048 CONFIG_ZTRESS_REPORT_PROGRESS_MS=1000)
