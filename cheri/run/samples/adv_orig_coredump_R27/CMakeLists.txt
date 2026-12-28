cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(adv_orig_coredump_R27)
# CONFIG_DEBUG_COREDUMP=y cannot be used on the pure-capability board: it also builds arch/riscv/core/coredump.c, which names
# members of struct arch_esf that do not exist there. The two generic source files of the port (the shell command with the
# function, and the core that calls the backend) are compiled into the test program, unmodified, with their configuration values.
target_include_directories(app PRIVATE ${ZEPHYR_BASE}/subsys/debug/coredump ${ZEPHYR_BASE}/kernel/include
  ${ZEPHYR_BASE}/arch/${ARCH}/include)
target_compile_definitions(app PRIVATE CONFIG_DEBUG_COREDUMP=1 CONFIG_DEBUG_COREDUMP_BACKEND_OTHER=1
  CONFIG_DEBUG_COREDUMP_SHELL=1)
target_sources(app PRIVATE src/main.c ${ZEPHYR_BASE}/subsys/debug/coredump/coredump_shell.c
  ${ZEPHYR_BASE}/subsys/debug/coredump/coredump_core.c)
