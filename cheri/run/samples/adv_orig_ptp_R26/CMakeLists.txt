cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(adv_orig_ptp_R26)
# The PTP subsystem needs an Ethernet driver with a PTP clock, which the board does not have: the two source files of the
# port that hold the function are compiled into the test program, unmodified, with the two configuration values they use.
target_include_directories(app PRIVATE ${ZEPHYR_BASE}/subsys/net/lib/ptp ${ZEPHYR_BASE}/subsys/net/ip)
target_compile_definitions(app PRIVATE CONFIG_PTP_LOG_LEVEL=0 CONFIG_PTP_MSG_POLL_SIZE=4)
target_sources(app PRIVATE src/main.c ${ZEPHYR_BASE}/subsys/net/lib/ptp/msg.c ${ZEPHYR_BASE}/subsys/net/lib/ptp/tlv.c)
