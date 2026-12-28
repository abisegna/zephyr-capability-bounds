#!/bin/bash
# Host side: the R26 runners one after the other (one container at a time). Usage: bash cheri/run/chain_R26_host.sh from the archive root.
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R"
D="docker run --rm -v $R/cheri/zephyr:/home/user/zephyrproject/zephyr -v $R/cheri/run:/run_cheri:ro"
$D -e PARTA= -e "SUITES=tests/lib/mpsc_pbuf tests/lib/spsc_pbuf tests/lib/mem_blocks tests/lib/net_buf/buf tests/subsys/logging/log_api" cheri-zephyr-west bash /run_cheri/objbounds_R26.sh > cheri/run/objbounds_R26b.log 2>&1
$D cheri-zephyr-west bash /run_cheri/orig_R26.sh > cheri/run/orig_R26.log 2>&1
$D cheri-zephyr-west bash /run_cheri/cost_R26.sh > cheri/run/cost_R26.log 2>&1
$D cheri-zephyr-west bash /run_cheri/rv32_R26.sh > cheri/run/rv32_R26.log 2>&1
echo done > cheri/run/chain_R26.done
