# R28: random sequences on the network buffers (samples/netbuf_fuzz_R28), fixed seed: integer pointers as is,
# pure-capability as is, pure-capability with all changes; three runs per build.
source /run_cheri/r25_lib.sh
run_once(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E '^(DONE|END)' /tmp/o && break; sleep 0.5; done; sleep 0.3
  pkill -f qemu-system-riscv 2>/dev/null; sleep 1; tr -d '\r' < /tmp/o | grep -a -E '^[A-Z0-9]+\|' | cut -c1-600; }
ALL="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1"
for cfg in qemu_riscv64cheri:as_is qemu_riscv64cheri_zcheripurecap:as_is qemu_riscv64cheri_zcheripurecap:all_bounds; do
  B=${cfg%%:*}; v=${cfg##*:}
  if [ $v = all_bounds ]; then build netbuf_fuzz_R28 "$ALL"; else build netbuf_fuzz_R28; fi
  [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL|netbuf_fuzz_R28|$B|$v"; grep -m14 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; }
  echo "IMAGE|netbuf_fuzz_R28|$B|$v|flags=$(grep -c 'NETBUF_CHERI_BOUNDS' /tmp/b/compile_commands.json)|$($BIN/llvm-nm -S --defined-only /tmp/b/zephyr/zephyr.elf | grep -E ' net_buf_data_fpool$| _net_buf_fpool$' | tr '\n' ' ')"
  for r in ${RUNS-1 2 3}; do echo "PROGRAM|netbuf_fuzz_R28|$B|$v|run $r"; run_once ${SECS-600} | tee /tmp/rows.txt
    for pc in $(grep -a -o 'mepc=[0-9a-f]*' /tmp/rows.txt | cut -d= -f2 | sort -u); do [ "$pc" = 0 ] && continue
      echo "SITE|$B|$v|run $r|mepc=$pc|function=$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions --no-inlines 0x$pc 2>/dev/null | head -1)"; done
  done
done
echo "END|fuzz_R28"
