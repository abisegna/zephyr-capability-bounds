# Census of the hand-out interfaces of the port (R25): the same program with the port as it is and with per-buffer bounds.
# Usage: docker run --rm -v <port>:/home/user/zephyrproject/zephyr -v <archive>/cheri/run:/run_cheri:ro cheri-zephyr-west bash /run_cheri/census_R25.sh > census_R25.log
source /run_cheri/cheri_env.sh
B=qemu_riscv64cheri_zcheripurecap
for v in as_is per_buffer_bounds; do
  X=""; [ $v = per_buffer_bounds ] && X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"
  rm -rf /tmp/b; west build -b $B -d /tmp/b /run_cheri/samples/alloc_census_R25 -- $X > /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$v"; grep -m12 -iE 'error|undefined' /tmp/build.log; continue; fi
  echo "PROGRAM|alloc_census_R25|$B|$v"
  timeout 30 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^[A-Z0-9]+\|' | cut -c1-320
done
