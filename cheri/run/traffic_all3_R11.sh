#!/bin/bash
# R11, third chain: TCP through BSD sockets with the stack of the server thread of the test enlarged. Run on the host: bash traffic_all3_R11.sh <path of the CHERI-Zephyr tree> > traffic3_R11.log
Z=$1; H=$(cd "$(dirname "$0")" && pwd)
R() { docker run --rm -v $Z:/home/user/zephyrproject/zephyr -v $H:/run_cheri:ro "$@" cheri-zephyr-west bash /run_cheri/traffic_R11c.sh; }
P="-e PATCH_TEST=tests/net/socket/tcp -e PATCH_ROOT=tests/net/socket -e PATCH_FILE=src/main.c"
echo "PART|10|TCP through BSD sockets on the loopback interface (tests/net/socket/tcp): work queue stack at 4096 bytes, minimal C library, floating-point unit, server thread stack of the test from 2048 to 8192 bytes in a copy"
R $P -e PATCH_SED='s/#define TCP_SERVER_STACK_SIZE 2048/#define TCP_SERVER_STACK_SIZE 8192/' -e TESTS="tests/net/socket/tcp" -e CFGS="purecap:asis purecap:bounds integer:asis" -e RUNS=2 -e T=400 -e CONF=/run_cheri/traffic_tcp_minlibc.conf -e EXTRA="-DCONFIG_FPU=y"
echo "PART|11|the same, routine count in the build with per-buffer bounds"
R $P -e PATCH_SED='s/#define TCP_SERVER_STACK_SIZE 2048/#define TCP_SERVER_STACK_SIZE 8192/' -e TESTS="tests/net/socket/tcp" -e CFGS="purecap:bounds" -e RUNS=0 -e T=400 -e COVER=1 -e COVER_T=1500 -e CONF=/run_cheri/traffic_tcp_minlibc.conf -e EXTRA="-DCONFIG_FPU=y"
echo ALLDONE
