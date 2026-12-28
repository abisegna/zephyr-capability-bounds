# R26, third runner: adv_orig_eeprom2_R26 (in orig2_R26.sh its CMakeLists.txt was empty by our mistake, so nothing was built)
# and adv_orig_ptp_R26 with the count of the last valid message type corrected (see its source). Both boards, twice each.
source /run_cheri/r25_lib.sh
sites(){ for pc in $(grep -a -o 'mepc=[0-9a-f]*' /tmp/rows.txt | cut -d= -f2 | sort -u); do [ "$pc" = 0 ] && continue
  echo "SITE|$1|$B|$2|mepc=$pc|function=$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions --no-inlines 0x$pc 2>/dev/null | head -1)|insn=$($BIN/llvm-objdump -d --no-show-raw-insn --start-address=0x$pc --stop-address=$((0x$pc + 4)) /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E '^ *[0-9a-f]+:' | head -1 | sed -E 's/^ *[0-9a-f]+:[ \t]*//' | tr '\t' ' ')"; done; }
for B in qemu_riscv64cheri qemu_riscv64cheri_zcheripurecap; do
  if ! build adv_orig_ptp_R26; then echo "BUILD_FAIL|adv_orig_ptp_R26|$B"; grep -m14 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
  for r in 1 2; do echo "PROGRAM|adv_orig_ptp_R26|$B|run $r"; run_once 90 | tee /tmp/rows.txt; sites adv_orig_ptp_R26 "run $r"; done
done
for c in 1 2 3; do
  for B in qemu_riscv64cheri qemu_riscv64cheri_zcheripurecap; do
    if ! build adv_orig_eeprom2_R26 -DEXTRA_CFLAGS=-DCRAFT=$c; then echo "BUILD_FAIL|adv_orig_eeprom2_R26|$B|craft=$c"; grep -m14 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
    for r in 1 2; do echo "PROGRAM|adv_orig_eeprom2_R26|$B|craft=$c|run $r"; run_once 60 | tee /tmp/rows.txt; sites adv_orig_eeprom2_R26 "craft=$c run $r"; done
  done
done
echo "END|orig3_R26"
