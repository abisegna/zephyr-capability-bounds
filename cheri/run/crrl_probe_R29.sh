# R29: rounding rule of the capability format on the two pure-capability boards of the port, twice each.
source /run_cheri/r25_lib.sh
for B in qemu_riscv64cheri_zcheripurecap qemu_riscv32cheri_zcheripurecap; do
  run_once(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E '^(DONE|END)' /tmp/o && break; sleep 0.5; done; sleep 0.3
    pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o | grep -a -E '^[A-Z0-9]+\|' | cut -c1-400; }
  if ! build crrl_probe_R29; then echo "BUILD_FAIL|crrl_probe_R29|$B"; grep -m12 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
  for r in 1 2; do echo "PROGRAM|crrl_probe_R29|$B|run $r"; run_once 120; done
done
echo "END|crrl_probe_R29"
