# R28: instructions executed by the protocol suites of R11 (same suites and settings), counted by the instruction-count plugin
# of the emulator from reset until the emulator is stopped, DELAY seconds after the suite prints its end. Builds: integer
# pointers as is, pure-capability as is, pure-capability with all changes (NETBUF_CHERI_BOUNDS and OBJ_CHERI_BOUNDS).
# RUNS runs per build. For the first suite, two more runs of each build with a delay of 4 s show what the idle interval adds.
# tests/net/socket/tcp is built from a copy with the stack of its server thread at 8192 bytes, as in R11 (the tree is unchanged).
source /run_cheri/cheri_env.sh
PLUG="/opt/cheri/qemu-codasip/build/tests/plugin/libinsn.so${PLUGARG-,inline=on}"; RUNS=${RUNS:-3}
pre() { awk -v p="$1" '{print p $0}'; }
runq() { # $1 time limit, $2 delay after the end of the suite
  rm -f /tmp/run.txt /tmp/run.raw /tmp/b/qemu.pid /tmp/plug.log; ( cd /tmp/b; timeout $(($1+30)) bash -c "$CMD -plugin $PLUG -d plugin -D /tmp/plug.log" < /dev/null > /tmp/run.raw 2>&1 ) &
  local i=0; while [ $i -lt $1 ]; do sleep 1; i=$((i+1)); grep -a -q 'PROJECT EXECUTION\|Halting system' /tmp/run.raw 2>/dev/null && break; done
  sleep $2; [ -f /tmp/b/qemu.pid ] && kill $(cat /tmp/b/qemu.pid) 2>/dev/null; wait 2>/dev/null; echo $i > /tmp/secs; tr -d '\r' < /tmp/run.raw > /tmp/run.txt
}
row() { echo "RUN|$t|$bd|$mode|$1|delay=$2|secs=$(cat /tmp/secs)|passed=$(grep -a '^ PASS - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|failed=$(grep -a '^ FAIL - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|skipped=$(grep -a '^ SKIP - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|fatal=$(grep -a -c 'ZEPHYR FATAL' /tmp/run.txt)|insns=$(grep -a -o 'insns: [0-9]*' /tmp/plug.log | head -1 | cut -d' ' -f2)|$(grep -a 'PROJECT EXECUTION' /tmp/run.txt | tail -1)"; }
echo "ENV|clang|$($LLVM_CHERI_TOOLCHAIN_PATH/bin/clang --version | head -1)"; echo "ENV|qemu|$($QEMU_BIN_PATH/qemu-system-riscv64cheri --version | head -1)"; echo "ENV|plugin|$PLUG"
first=1
while IFS='|' read -r t T CONF EXTRA; do [ -z "$t" ] && continue
  for cfg in integer:as_is purecap:as_is purecap:all_bounds; do
    bd=${cfg%%:*}; mode=${cfg##*:}; if [ $bd = purecap ]; then B=qemu_riscv64cheri_zcheripurecap; else B=qemu_riscv64cheri; fi
    SRC=zephyr/$t
    if [ "$t" = tests/net/socket/tcp ]; then rm -rf /tmp/root_p; cp -r zephyr/tests/net/socket /tmp/root_p; SRC=/tmp/root_p/tcp
      sed -i 's/#define TCP_SERVER_STACK_SIZE 2048/#define TCP_SERVER_STACK_SIZE 8192/' $SRC/src/main.c; diff -r zephyr/tests/net/socket /tmp/root_p | pre "PATCH|$t|"; fi
    rm -rf /tmp/b
    if [ $mode = all_bounds ]; then west build -p always -b $B -d /tmp/b $SRC -- -DEXTRA_CONF_FILE="$CONF" "-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1" $EXTRA > /tmp/build.log 2>&1
    else west build -p always -b $B -d /tmp/b $SRC -- -DEXTRA_CONF_FILE="$CONF" $EXTRA > /tmp/build.log 2>&1; fi
    echo "BUILD|$t|$bd|$mode|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)|flags=$(grep -c 'NETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1' /tmp/b/compile_commands.json 2>/dev/null)|$($LLVM_CHERI_TOOLCHAIN_PATH/bin/llvm-size /tmp/b/zephyr/zephyr.elf 2>/dev/null | tail -1 | awk '{print "text="$1"|data="$2"|bss="$3}')"
    [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -a -m12 -E 'error|Error|FAILED|undefined' /tmp/build.log | cut -c1-260 | pre "BUILDERR|$t|$bd|$mode|"; continue; }
    CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
    for r in $(seq 1 $RUNS); do runq $T 1; row $r 1; done
    grep -a ' FAIL - \| SKIP - ' /tmp/run.txt | cut -c1-120 | pre "NOTPASS|$t|$bd|$mode|"
    if [ $first = 1 ]; then for r in 4 5; do runq $T 4; row $r 4; done; fi
  done; first=0
done <<'LIST'
tests/net/udp|120|/run_cheri/traffic_stacks.conf|
tests/net/socket/udp|300|/run_cheri/traffic_stacks_minlibc.conf|
tests/net/tcp|200|/run_cheri/traffic_tcp.conf|
tests/net/ipv6|200|/run_cheri/traffic_ipv6.conf|-DCONFIG_NET_BUF_FIXED_DATA_SIZE=y -DCONFIG_NET_IPV6_PE=n
tests/net/socket/tcp|400|/run_cheri/traffic_tcp_minlibc.conf|-DCONFIG_FPU=y
LIST
echo "END|traffic_cost_R28"
