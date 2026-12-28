# R29: memset of the C library of the port, both pure-capability boards and the two boards with integer
# pointers, size-optimised and speed-optimised, twice each.
source /run_cheri/r25_lib.sh
run_once(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E '^(DONE|END)' /tmp/o && break; sleep 0.5; done; sleep 0.3
  pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o | grep -a -E '^[A-Z0-9]+\|' | cut -c1-400; }
for B in qemu_riscv64cheri_zcheripurecap qemu_riscv32cheri_zcheripurecap qemu_riscv64cheri qemu_riscv32cheri; do
  for o in SIZE_OPTIMIZATIONS SPEED_OPTIMIZATIONS; do
    if ! build memset_probe_R29 -DCONFIG_$o=y; then echo "BUILD_FAIL|memset_probe_R29|$B|$o"; grep -m8 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
    for r in 1 2; do echo "PROGRAM|memset_probe_R29|$B|$o|run $r"; run_once 60; done
  done
done
echo "END|memset_probe_R29"
