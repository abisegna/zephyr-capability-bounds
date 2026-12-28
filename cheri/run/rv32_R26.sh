# R26: the 32-bit pure-capability board of the port (qemu_riscv32cheri_zcheripurecap, 64-bit capabilities).
# Part A: allocator program and pool-geometry program of R25, port as is, with per-buffer bounds and with all bounds, twice each.
# Part B: test suites of the buffer libraries, port as is and with all bounds, twice each.
source /run_cheri/r25_lib.sh
B=qemu_riscv32cheri_zcheripurecap
NB="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"
ALL="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1"
run_once(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E '^(DONE|END)' /tmp/o && break; sleep 0.5; done; sleep 0.3
  pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o | grep -a -E '^[A-Z0-9]+\|' | cut -c1-400; }
echo "PART|A|$B"
for s in alloc_protect_R25 sens_R25; do
  for v in as_is per_buffer_bounds all_bounds; do
    case $v in as_is) build $s;; per_buffer_bounds) build $s "$NB";; all_bounds) build $s "$ALL";; esac
    if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$s|$v"; grep -m12 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
    echo "CAPSIZE|$s|$v|$(grep -E '^CONFIG_(64BIT|RISCV_ISA_RV32|CHERI)' /tmp/b/zephyr/.config | tr '\n' ' ')"
    for r in 1 2; do echo "PROGRAM|$s|$B|$v|run $r"; run_once 150; done
  done
done
echo "PART|B|$B"
for t in tests/lib/net_buf/buf tests/lib/ringbuffer tests/lib/mpsc_pbuf tests/lib/spsc_pbuf tests/lib/mem_blocks; do
  for v in as_is all_bounds; do
    rm -rf /tmp/b
    if [ $v = all_bounds ]; then west build -p always -b $B -d /tmp/b zephyr/$t -- "$ALL" > /tmp/build.log 2>&1
    else west build -p always -b $B -d /tmp/b zephyr/$t > /tmp/build.log 2>&1; fi
    echo "BUILD|$t|$v|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)"
    [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -a -m6 -E 'error' /tmp/build.log | cut -c1-250; continue; }
    CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
    for r in 1 2; do
      rm -f /tmp/q.log; : > /tmp/run.txt
      ( cd /tmp/b; ulimit -f 200000; timeout 240 bash -c "$CMD -d int -D /tmp/q.log" < /dev/null > /tmp/run.txt 2>&1 & )
      for k in $(seq 1 235); do grep -qa -E 'PROJECT EXECUTION|Halting system' /tmp/run.txt && break; sleep 1; done; sleep 0.5
      pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/run.txt > /tmp/run2.txt
      echo "RUN|$t|$v|$r|seconds=$k|pass=$(grep -a -c ' PASS - ' /tmp/run2.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/run2.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/run2.txt)|fatal=$(grep -a -c -i 'FATAL' /tmp/run2.txt)|cheri_faults=$([ -f /tmp/q.log ] && grep -a -c 'cheri_fault' /tmp/q.log)|$(grep -a 'PROJECT EXECUTION' /tmp/run2.txt | tail -1)"
      grep -a -E " PASS - | FAIL - | SKIP - |FATAL|mcause|mepc|mtval|SUITE (PASS|FAIL|SKIP)|Assertion|ASSERT" /tmp/run2.txt | head -150 | cut -c1-160 | sed "s|^|OUT\|$t\|$v\|$r\||"
    done
  done
done
echo "END|rv32_R26"
