# R26: original vulnerable functions of the port, unmodified, called with a crafted input (class A), for advisories that
# the inspection finds supported. Each program is built for the integer and for the pure-capability board and run twice.
source /run_cheri/r25_lib.sh
for s in ${@:-adv_orig_net_R26 adv_orig_kstack_R26 adv_orig_eeprom_R26 adv_orig_icmp_R26 adv_orig_ptp_R26}; do
  for B in qemu_riscv64cheri qemu_riscv64cheri_zcheripurecap; do
    if ! build $s; then echo "BUILD_FAIL|$s|$B"; grep -m14 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
    for r in 1 2; do
      echo "PROGRAM|$s|$B|run $r"; run_once 90 | tee /tmp/rows.txt
      for pc in $(grep -a -o 'mepc=[0-9a-f]*' /tmp/rows.txt | cut -d= -f2 | sort -u); do [ "$pc" = 0 ] && continue
        echo "SITE|$s|$B|run $r|mepc=$pc|function=$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions --no-inlines 0x$pc 2>/dev/null | head -1)|insn=$($BIN/llvm-objdump -d --no-show-raw-insn --start-address=0x$pc --stop-address=$((0x$pc + 4)) /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E '^ *[0-9a-f]+:' | head -1 | sed -E 's/^ *[0-9a-f]+:[ \t]*//' | tr '\t' ' ')"
      done
    done
  done
done
echo "END|orig_R26"
