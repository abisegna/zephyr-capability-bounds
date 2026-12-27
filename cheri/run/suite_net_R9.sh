# R9b: packet test suite (tests/net/net_pkt) on the pure-capability board, as is and with per-buffer bounds.
# Longer limit (300 s), QEMU log of exceptions and interrupts, and samples of the program counter through the QEMU monitor.
source /run_cheri/cheri_env.sh
NM=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-nm
B=${BOARD:-qemu_riscv64cheri_zcheripurecap}; T=${TEST:-tests/net/net_pkt}; LIM=${LIM:-300}
for mode in ${MODES:-asis bounds}; do
  echo "################ $T ($B, $mode) ################"
  if [ $mode = bounds ]; then X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"; else X=""; fi
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b zephyr/$T -- $X > /tmp/build.log 2>&1
  echo "BUILD|$mode|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)"
  [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -a -m8 'error' /tmp/build.log | cut -c1-250; continue; }
  echo "FLAG|$mode|$(grep -c 'NETBUF_CHERI_BOUNDS' /tmp/b/compile_commands.json)"
  grep -E '^CONFIG_(MAIN_STACK_SIZE|ZTEST_STACK_SIZE|NET_PKT_RX_COUNT|NET_PKT_TX_COUNT|NET_BUF_RX_COUNT|NET_BUF_TX_COUNT|NET_BUF_DATA_SIZE|NET_BUF_FIXED_DATA_SIZE|NET_BUF_VARIABLE_DATA_SIZE|LOG_MODE_[A-Z]*|ASSERT|HEAP_MEM_POOL_SIZE|SRAM_SIZE)=' /tmp/b/zephyr/.config | sed "s/^/CFG|$mode|/"
  CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
  echo "QEMU|$mode|$(echo "$CMD" | cut -c1-600)"
  rm -f /tmp/mon.sock /tmp/q.log /tmp/run.log /tmp/pc.log
  ( ulimit -f 400000; cd /tmp/b; timeout $LIM bash -c "$CMD -d int -D /tmp/q.log -monitor unix:/tmp/mon.sock,server,nowait" < /dev/null > /tmp/run.log 2>&1; echo "RUNEXIT|$mode|$?" >> /tmp/run.log ) &
  python3 - "$LIM" > /tmp/pc.log 2>&1 <<'PY'
import socket, sys, time, re
lim = int(sys.argv[1]); t0 = time.time()
for at in (10, 30, 60, 120, 200, lim - 15):
    time.sleep(max(0, at - (time.time() - t0)))
    try:
        s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect('/tmp/mon.sock'); time.sleep(0.3); s.recv(65536)
        s.sendall(b'info registers\n'); time.sleep(0.6); d = s.recv(262144).decode(errors='replace'); s.close()
        g = lambda k: (re.search(r'\b%s\s+([0-9a-fx]+)' % k, d) or [None, '?'])[1]
        print('PC|%d|pc=%s|mcause=%s|mepc=%s|mtval=%s|mstatus=%s' % (at, g('pc'), g('mcause'), g('mepc'), g('mtval'), g('mstatus')))
    except Exception as e:
        print('PC|%d|monitor: %s' % (at, e))
PY
  wait
  sed "s/^/$mode|/" /tmp/pc.log
  tr -d '\r' < /tmp/run.log > /tmp/run.txt
  echo "RUN|$mode|lines=$(wc -l < /tmp/run.txt)|pass=$(grep -a -c ' PASS - ' /tmp/run.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/run.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/run.txt)|$(grep -a 'RUNEXIT' /tmp/run.txt)|$(grep -a 'PROJECT EXECUTION' /tmp/run.txt | tail -1)"
  echo "--- console ($mode), first 60 and last 15 lines"; head -60 /tmp/run.txt | cut -c1-220 | sed "s/^/OUT|$mode|/"; tail -15 /tmp/run.txt | cut -c1-220 | sed "s/^/END|$mode|/"
  if [ -f /tmp/q.log ]; then
    echo "QLOG|$mode|bytes=$(wc -c < /tmp/q.log)|lines=$(wc -l < /tmp/q.log)|sync_exceptions=$(grep -a -c 'async:0' /tmp/q.log)|interrupts=$(grep -a -c 'async:1' /tmp/q.log)"
    grep -a 'async:0' /tmp/q.log | head -12 | cut -c1-260 | sed "s/^/EXC_FIRST|$mode|/"
    grep -a 'async:0' /tmp/q.log | tail -4 | cut -c1-260 | sed "s/^/EXC_LAST|$mode|/"
    grep -a 'async:0' /tmp/q.log | sed 's/.*cause:\([0-9a-fx]*\).*epc:\(0x[0-9a-f]*\).*/\1 \2/' | sort | uniq -c | sort -rn | head -8 | sed "s/^/EXC_COUNT|$mode|/"
    grep -a 'async:1' /tmp/q.log | tail -2 | cut -c1-200 | sed "s/^/IRQ_LAST|$mode|/"
  fi
  $NM -n --defined-only /tmp/b/zephyr/zephyr.elf | awk -v b=$mode '$2 ~ /^[tT]$/ {print "NM|" b "|" $1 "|" $3}'
done
echo DONE
