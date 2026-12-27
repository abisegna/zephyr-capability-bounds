# R11: protocol suites of the network stack that exchange packets (loopback or dummy interface) on the emulated boards.
# Usage (environment): TESTS="tests/net/socket/udp ..." CFGS="purecap:asis purecap:bounds integer:asis" RUNS=2 T=120 CONF=/run_cheri/traffic_stacks.conf COVER=1
# Per run: distinct test names that passed/failed/were skipped, the SUITE lines, the first fatal error, CHERI exceptions in the QEMU log.
# COVER=1: one more run with the QEMU execution trace, counting how many times fixed_data_alloc (the modified routine) is entered.
source /run_cheri/cheri_env.sh
NM=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-nm
pre() { awk -v p="$1" '{print p $0}'; }
RUNS=${RUNS:-2}; T=${T:-120}; CONF=${CONF:-/run_cheri/traffic_stacks.conf}
runq() { # $1 extra qemu args, output in /tmp/run.txt; stops when the suite ends, the system halts, or after T seconds
  rm -f /tmp/run.txt /tmp/b/qemu.pid; ( cd /tmp/b; timeout $((T+20)) bash -c "$CMD $1" < /dev/null 2>&1 | tr -d '\r' > /tmp/run.txt ) &
  local i=0; while [ $i -lt $T ]; do sleep 1; i=$((i+1)); grep -a -q 'PROJECT EXECUTION\|Halting system' /tmp/run.txt 2>/dev/null && break; done
  sleep 1; [ -f /tmp/b/qemu.pid ] && kill $(cat /tmp/b/qemu.pid) 2>/dev/null; wait 2>/dev/null; SECS=$i
}
for t in $TESTS; do for cfg in $CFGS; do
  bd=${cfg%%:*}; mode=${cfg##*:}; if [ $bd = purecap ]; then B=qemu_riscv64cheri_zcheripurecap; else B=qemu_riscv64cheri; fi
  X=""; [ $mode = bounds ] && X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b zephyr/$t -- -DEXTRA_CONF_FILE="$CONF" $X $EXTRA > /tmp/build.log 2>&1
  echo "BUILD|$t|$bd|$mode|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)|flag=$(grep -c 'NETBUF_CHERI_BOUNDS' /tmp/b/compile_commands.json 2>/dev/null)"
  [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -a -m12 -E 'error|Error|FAILED|undefined|warning: .*(aborting|unsatisfied)' /tmp/build.log | cut -c1-260 | pre "BUILDERR|$t|$bd|$mode|"; continue; }
  grep -E '^CONFIG_(NET_BUF_FIXED_DATA_SIZE|NET_BUF_VARIABLE_DATA_SIZE|NET_BUF_DATA_SIZE|NET_BUF_RX_COUNT|NET_BUF_TX_COUNT|USERSPACE|NET_LOOPBACK|NET_TCP|NET_UDP|HEAP_MEM_POOL_SIZE)=' /tmp/b/zephyr/.config | tr '\n' ' ' | pre "CFG|$t|$bd|$mode|"; echo
  CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
  for r in $(seq 1 $RUNS); do
    rm -f /tmp/q.log; ( ulimit -f 200000; runq "-d int -D /tmp/q.log" )
    echo "RUN|$t|$bd|$mode|$r|secs=$SECS|passed=$(grep -a ' PASS - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|failed=$(grep -a ' FAIL - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|skipped=$(grep -a ' SKIP - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|started=$(grep -a '^START - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|fatal=$(grep -a -c 'ZEPHYR FATAL' /tmp/run.txt)|cheri_faults=$(grep -a -c 'cheri_fault' /tmp/q.log 2>/dev/null)|$(grep -a 'PROJECT EXECUTION' /tmp/run.txt | tail -1)"
    grep -a 'SUITE ' /tmp/run.txt | cut -c1-200 | pre "SUITE|$t|$bd|$mode|$r|"
    grep -a ' FAIL - \| SKIP - ' /tmp/run.txt | cut -c1-120 | pre "NOTPASS|$t|$bd|$mode|$r|"
    grep -a -m1 -B12 -A4 'ZEPHYR FATAL' /tmp/run.txt | grep -a -E 'START|mcause|mtval2|mepcc|FATAL|Current thread|Assertion|E: [a-z_]+\(' | cut -c1-200 | pre "FATAL|$t|$bd|$mode|$r|"
    grep -a ' PASS - ' /tmp/run.txt | awk '{print $3}' | sort -u | tr '\n' ' ' | pre "NAMES|$t|$bd|$mode|$r|"; echo
    [ "$TAIL" = 1 ] && tail -25 /tmp/run.txt | cut -c1-200 | pre "TAIL|$t|$bd|$mode|$r|"
  done
  if [ "$COVER" = 1 ]; then
    A=$($NM --defined-only /tmp/b/zephyr/zephyr.elf | awk '$3=="fixed_data_alloc" {print $1}' | head -1)
    if [ -n "$A" ]; then
      rm -f /tmp/q.fifo; mkfifo /tmp/q.fifo; ( grep -a -c "/$A/" /tmp/q.fifo > /tmp/cover.txt ) & runq "-d exec,nochain -D /tmp/q.fifo"; wait 2>/dev/null
      echo "COVER|$t|$bd|$mode|fixed_data_alloc=0x$A|entries=$(cat /tmp/cover.txt)|passed=$(grep -a ' PASS - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|$(grep -a 'PROJECT EXECUTION' /tmp/run.txt | tail -1)"
    else echo "COVER|$t|$bd|$mode|fixed_data_alloc not in the symbol table"; fi
  fi
done; done
echo DONE
