# R10: packet test suite on the pure-capability board. Part A: where the default build faults (symbols around the reported address).
# Part B: same suite with larger thread stacks (net_pkt_stacks.conf), port as is and with per-buffer bounds, twice each.
source /run_cheri/cheri_env.sh
NM=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-nm; OD=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-objdump
B=qemu_riscv64cheri_zcheripurecap; T=tests/net/net_pkt
echo "################ A: default configuration, symbols ################"
rm -rf /tmp/b; west build -p always -b $B -d /tmp/b zephyr/$T > /tmp/build.log 2>&1; echo "BUILD|default|exit=$?"
$NM -n -S --defined-only /tmp/b/zephyr/zephyr.elf | awk '{a=strtonum("0x"$1); if (a>=0x80040000 && a<=0x80044000) print "SYM|" $0}'
$OD -d --no-show-raw-insn --disassemble-symbols=sys_clock_elapsed /tmp/b/zephyr/zephyr.elf | grep -E "^\s*[0-9a-f]+:" | head -8 | sed 's/^/DIS|/'
grep -E '^CONFIG_(MAIN|ISR|IDLE|ZTEST|SYSTEM_WORKQUEUE|NET_TX|NET_RX|TEST_EXTRA)_STACK_SIZE=' /tmp/b/zephyr/.config | sed 's/^/CFG|default|/'
for mode in asis bounds; do
  echo "################ B: $T ($B, $mode, larger stacks) ################"
  if [ $mode = bounds ]; then X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"; else X=""; fi
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b zephyr/$T -- -DEXTRA_CONF_FILE=/run_cheri/net_pkt_stacks.conf $X > /tmp/build.log 2>&1
  echo "BUILD|$mode|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)"; grep -a -m6 -E 'error|warning: .*undefined symbol' /tmp/build.log | cut -c1-250
  [ -f /tmp/b/zephyr/zephyr.elf ] || continue
  echo "FLAG|$mode|$(grep -c 'NETBUF_CHERI_BOUNDS' /tmp/b/compile_commands.json)"
  grep -E '^CONFIG_(MAIN|ISR|IDLE|ZTEST|SYSTEM_WORKQUEUE|NET_TX|NET_RX|TEST_EXTRA)_STACK_SIZE=' /tmp/b/zephyr/.config | sed "s/^/CFG|$mode|/"
  CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
  for r in 1 2; do
    rm -f /tmp/q.log; ( ulimit -f 100000; cd /tmp/b; timeout 150 bash -c "$CMD -d int -D /tmp/q.log" < /dev/null 2>&1 | tr -d '\r' > /tmp/run.txt )
    echo "RUN|$mode|$r|lines=$(wc -l < /tmp/run.txt)|pass=$(grep -a -c ' PASS - ' /tmp/run.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/run.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/run.txt)|fatal=$(grep -a -c -i 'FATAL' /tmp/run.txt)|$(grep -a 'PROJECT EXECUTION' /tmp/run.txt | tail -1)"
    grep -a -E "START - | PASS - | FAIL - | SKIP - |FATAL|mcause|mepc|mtval|E: |SUITE|PROJECT EXECUTION|Assertion|ASSERT" /tmp/run.txt | cut -c1-200 | sed "s/^/OUT|$mode|$r|/"
    [ -f /tmp/q.log ] && { echo "QLOG|$mode|$r|sync_exceptions=$(grep -a -c 'async:0' /tmp/q.log)"; grep -a 'async:0' /tmp/q.log | grep -v 'cause:000000000000000b\|cause:0000000000000008' | head -6 | cut -c1-200 | sed "s/^/EXC|$mode|$r|/"; }
  done
  $NM -n --defined-only /tmp/b/zephyr/zephyr.elf | awk -v b=$mode '$2 ~ /^[tT]$/ {print "NM|" b "|" $1 "|" $3}'
done
echo DONE
