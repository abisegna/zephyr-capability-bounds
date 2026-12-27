#!/bin/bash
# R11, second chain: TCP with a larger stack for its work queue thread, and the routine counts. Run on the host: bash traffic_all2_R11.sh <path of the CHERI-Zephyr tree> > traffic2_R11.log
Z=$1; H=$(cd "$(dirname "$0")" && pwd)
R() { docker run --rm -v $Z:/home/user/zephyrproject/zephyr -v $H:/run_cheri:ro "$@" cheri-zephyr-west bash /run_cheri/traffic_R11b.sh; }
ALL="purecap:asis purecap:bounds integer:asis"
echo "PART|6|TCP through the stack on a test interface (tests/net/tcp), work queue stack at 4096 bytes, three builds, two runs, routine count"
R -e TESTS="tests/net/tcp" -e CFGS="$ALL" -e RUNS=2 -e T=200 -e COVER=1 -e COVER_T=900 -e CONF=/run_cheri/traffic_tcp.conf
echo "PART|7|TCP through BSD sockets on the loopback interface (tests/net/socket/tcp), work queue stack at 4096 bytes: attempt with the floating-point unit enabled"
R -e TESTS="tests/net/socket/tcp" -e CFGS="purecap:asis" -e RUNS=1 -e T=300 -e TAIL=1 -e CONF=/run_cheri/traffic_tcp_minlibc.conf -e EXTRA="-DCONFIG_FPU=y"
echo "PART|8|routine count again for the UDP suites and the adapted packet suite, build with per-buffer bounds"
R -e TESTS="tests/net/socket/udp" -e CFGS="purecap:bounds" -e RUNS=1 -e T=300 -e COVER=1 -e COVER_T=900 -e CONF=/run_cheri/traffic_stacks_minlibc.conf
R -e TESTS="tests/net/udp" -e CFGS="purecap:bounds" -e RUNS=1 -e T=120 -e COVER=1 -e COVER_T=600
R -e TESTS="tests/net/net_pkt" -e CFGS="purecap:bounds" -e RUNS=1 -e T=120 -e COVER=1 -e COVER_T=600 -e POOL256=1 -e CONF=/run_cheri/net_pkt_stacks.conf
echo "PART|9|IPv6 suite, variant net.ipv6 (fixed-size buffers), socket service stack at 4096 bytes, three builds, two runs, routine count"
R -e TESTS="tests/net/ipv6" -e CFGS="$ALL" -e RUNS=2 -e T=200 -e COVER=1 -e COVER_T=900 -e CONF=/run_cheri/traffic_ipv6.conf -e EXTRA="-DCONFIG_NET_BUF_FIXED_DATA_SIZE=y -DCONFIG_NET_IPV6_PE=n"
echo ALLDONE
