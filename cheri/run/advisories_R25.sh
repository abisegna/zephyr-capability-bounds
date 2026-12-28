# R25: executed tests on the advisories, pure-capability board, port as is and with per-buffer bounds, twice each.
# Usage: docker run --rm -v <port>:/home/user/zephyrproject/zephyr -v <archive>/cheri/run:/run_cheri:ro cheri-zephyr-west bash /run_cheri/advisories_R25.sh [samples] > advisories_R25.log
source /run_cheri/cheri_env.sh
B=qemu_riscv64cheri_zcheripurecap
for s in ${@:-adv_fixed_R25 adv_dns_R25}; do
  for v in as_is per_buffer_bounds; do
    X=""; [ $v = per_buffer_bounds ] && X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"
    rm -rf /tmp/b; west build -b $B -d /tmp/b /run_cheri/samples/$s -- $X > /tmp/build.log 2>&1
    if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$s|$v"; grep -m12 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
    for r in 1 2; do
      echo "PROGRAM|$s|$B|$v|run $r"
      timeout 120 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^[A-Z0-9]+\|' | cut -c1-400
    done
  done
done
