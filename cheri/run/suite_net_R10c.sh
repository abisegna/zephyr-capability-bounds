# R10, cause of the failure of the tenth packet test (test_net_pkt_headroom_copy) on the pure-capability board.
# Part 1: probe program, two requests of sizeof(void *) + 2 and + 4 bytes on heaps and variable-size pools of growing size, both boards.
# Part 2: the packet suite with the data size of the test's pool changed from 128 to 256 bytes in a copy of the test
#         (the source tree is not modified), larger stacks as in suite_net_R10b: capability board as is and with bounds, integer board.
source /run_cheri/cheri_env.sh
PC=qemu_riscv64cheri_zcheripurecap; IN=qemu_riscv64cheri
for B in $PC $IN; do
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b /run_cheri/samples/heap_var_pool > /tmp/build.log 2>&1; echo "PROBE_BUILD|$B|exit=$?"
  [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -m5 -iE ' error' /tmp/build.log; continue; }
  grep -E '^CONFIG_SYS_HEAP_(RUNTIME_STATS|SMALL_ONLY|BIG_ONLY|ALLOC_LOOPS)|^# CONFIG_SYS_HEAP_RUNTIME_STATS' /tmp/b/zephyr/.config | sed "s/^/PROBE_CFG|$B|/"
  timeout 25 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^[A-Z]\|' | cut -c1-300 | sed "s/^/PROBE|$B|/"
done
rm -rf /tmp/net_pkt_p; cp -R zephyr/tests/net/net_pkt /tmp/net_pkt_p
sed -i 's/NET_BUF_POOL_VAR_DEFINE(test_net_pkt_headroom_copy_pool, 2, 128, 4, NULL);/NET_BUF_POOL_VAR_DEFINE(test_net_pkt_headroom_copy_pool, 2, 256, 4, NULL);/' /tmp/net_pkt_p/src/main.c
diff -r zephyr/tests/net/net_pkt /tmp/net_pkt_p | sed 's/^/PATCH|/'
for cfg in "$PC asis" "$PC bounds" "$IN asis"; do
  set -- $cfg; B=$1; mode=$2
  if [ $mode = bounds ]; then X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"; else X=""; fi
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b /tmp/net_pkt_p -- -DEXTRA_CONF_FILE=/run_cheri/net_pkt_stacks.conf $X > /tmp/build.log 2>&1
  echo "BUILD|$B|$mode|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)|flag=$(grep -c 'NETBUF_CHERI_BOUNDS' /tmp/b/compile_commands.json)"
  [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -a -m6 -E 'error' /tmp/build.log | cut -c1-250; continue; }
  grep -E '^CONFIG_SYS_HEAP_(RUNTIME_STATS|SMALL_ONLY|BIG_ONLY|ALLOC_LOOPS)|^# CONFIG_SYS_HEAP_RUNTIME_STATS' /tmp/b/zephyr/.config | sed "s/^/CFG|$B|$mode|/"
  CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
  for r in 1 2; do
    rm -f /tmp/q.log; ( ulimit -f 100000; cd /tmp/b; timeout 40 bash -c "$CMD -d int -D /tmp/q.log" < /dev/null 2>&1 | tr -d '\r' > /tmp/run.txt )
    echo "RUN|$B|$mode|$r|lines=$(wc -l < /tmp/run.txt)|pass=$(grep -a -c ' PASS - ' /tmp/run.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/run.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/run.txt)|fatal=$(grep -a -c -i 'FATAL' /tmp/run.txt)|$(grep -a 'PROJECT EXECUTION' /tmp/run.txt | tail -1)"
    grep -a -E "START - | PASS - | FAIL - | SKIP - |FATAL|mcause|mepc|mtval|E: |SUITE|PROJECT EXECUTION|Assertion|ASSERT|Booting" /tmp/run.txt | head -90 | cut -c1-200 | sed "s/^/OUT|$B|$mode|$r|/"
    [ -f /tmp/q.log ] && echo "QLOG|$B|$mode|$r|cheri_faults=$(grep -a -c 'cheri_fault' /tmp/q.log)"
  done
done
echo DONE
