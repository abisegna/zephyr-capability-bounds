# R28: the executed-cost program of R27 on the 32-bit pure-capability board again. In R27 run 2 of each build printed nothing:
# the runner of r25_lib.sh stops the emulator by the name of the 64-bit binary. Here both emulators are stopped after each run.
source /run_cheri/r25_lib.sh
run_once(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E '^(DONE|END)' /tmp/o && break; sleep 0.5; done; sleep 0.3
  pkill -f qemu-system-riscv 2>/dev/null; sleep 1; tr -d '\r' < /tmp/o | grep -a -E '^[A-Z0-9]+\|' | cut -c1-400; }
ALL="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1"
for B in qemu_riscv32cheri_zcheripurecap; do
  for v in as_is all_bounds; do
    if [ $v = all_bounds ]; then build objcost_R27 "$ALL"; else build objcost_R27; fi
    [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL|objcost_R27|$B|$v"; grep -m10 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; }
    echo "IMAGE|objcost_R27|$B|$v|$($BIN/llvm-size /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print "text="$1"|data="$2"|bss="$3}')"
    for r in 1 2 3; do echo "PROGRAM|objcost_R27|$B|$v|run $r"; run_once 90; done
  done
done
echo "END|cost_R28"
