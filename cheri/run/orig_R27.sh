# R27: vulnerable functions of the port, unmodified, in the integer and in the pure-capability build (class A).
# One build per program and crafted case (CRAFT) and board; each image runs twice. PROGS: "name:crafts" (crafts 0 = no CRAFT definition).
source /run_cheri/r25_lib.sh
run_once(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E '^(DONE|END)' /tmp/o && break; sleep 0.5; done; sleep 0.3
  pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o | grep -a -E '^[A-Z0-9]+\|' | cut -c1-400; }
sites(){ for pc in $(grep -a -o 'mepc=[0-9a-f]*' /tmp/rows.txt | cut -d= -f2 | sort -u); do [ "$pc" = 0 ] && continue
  echo "SITE|$1|$B|$2|mepc=$pc|function=$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions --no-inlines 0x$pc 2>/dev/null | head -1)|insn=$($BIN/llvm-objdump -d --no-show-raw-insn --start-address=0x$pc --stop-address=$((0x$pc + 4)) /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E '^ *[0-9a-f]+:' | head -1 | sed -E 's/^ *[0-9a-f]+:[ \t]*//' | tr '\t' ' ')"; done; }
for pc in ${PROGS-adv_orig_route_R27:0 adv_orig_settings_R27:1,2 adv_orig_echc_R27:1,2,3 adv_orig_coredump_R27:1,2,3}; do
  p=${pc%%:*}
  for c in $(echo ${pc##*:} | tr ',' ' '); do
    for B in qemu_riscv64cheri qemu_riscv64cheri_zcheripurecap; do
      if [ $c = 0 ]; then build $p; else build $p -DEXTRA_CFLAGS=-DCRAFT=$c; fi
      if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$p|$B|craft=$c"; grep -m14 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
      for r in 1 2; do echo "PROGRAM|$p|$B|craft=$c|run $r"; run_once ${SECS-90} | tee /tmp/rows.txt; sites $p "craft=$c run $r"; done
    done
  done
done
echo "END|${TAG-orig_R27}"
