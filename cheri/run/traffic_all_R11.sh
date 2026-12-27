#!/bin/bash
# R11: the runs of the traffic test, one after the other (one container at a time). Run on the host: bash traffic_all_R11.sh <path of the CHERI-Zephyr tree> > traffic_R11.log
# Each line calls traffic_R11b.sh in the container with its own suites, builds and configuration.
Z=$1; H=$(cd "$(dirname "$0")" && pwd)
R() { docker run --rm -v $Z:/home/user/zephyrproject/zephyr -v $H:/run_cheri:ro "$@" cheri-zephyr-west bash /run_cheri/traffic_R11b.sh; }
ALL="purecap:asis purecap:bounds integer:asis"
echo "PART|1|UDP through BSD sockets on the loopback interface (tests/net/socket/udp), minimal C library, three builds, two runs, routine count"
R -e TESTS="tests/net/socket/udp" -e CFGS="$ALL" -e RUNS=2 -e T=300 -e COVER=1 -e COVER_T=900 -e CONF=/run_cheri/traffic_stacks_minlibc.conf
echo "PART|2|UDP through the stack on a test interface (tests/net/udp), three builds, two runs, routine count"
R -e TESTS="tests/net/udp" -e CFGS="$ALL" -e RUNS=2 -e T=120 -e COVER=1 -e COVER_T=600
echo "PART|3|adapted packet suite of R10 (tests/net/net_pkt, pool of one test at 256 bytes): routine count in the build with per-buffer bounds"
R -e TESTS="tests/net/net_pkt" -e CFGS="purecap:bounds" -e RUNS=1 -e T=120 -e COVER=1 -e COVER_T=600 -e POOL256=1 -e CONF=/run_cheri/net_pkt_stacks.conf
echo "PART|4|TCP suites: first exception in the pure-capability build as is, and the integer-pointer control"
R -e TESTS="tests/net/tcp" -e CFGS="purecap:asis integer:asis" -e RUNS=1 -e T=150 -e TAIL=1
R -e TESTS="tests/net/socket/tcp" -e CFGS="purecap:asis integer:asis" -e RUNS=1 -e T=200 -e TAIL=1 -e CONF=/run_cheri/traffic_stacks_minlibc.conf
echo "PART|5|IPv6 suite, variant net.ipv6 of its testcase.yaml (fixed-size buffers), pure-capability as is and integer-pointer control"
R -e TESTS="tests/net/ipv6" -e CFGS="purecap:asis integer:asis" -e RUNS=1 -e T=200 -e TAIL=1 -e EXTRA="-DCONFIG_NET_BUF_FIXED_DATA_SIZE=y -DCONFIG_NET_IPV6_PE=n"
echo ALLDONE
