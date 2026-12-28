# R27: executed cost of the bounds added to ring buffer, packet buffers and block allocator.
# Same program, port as is and with both flags, on the two pure-capability boards; three runs per build.
source /run_cheri/r25_lib.sh
ALL="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1"
for B in qemu_riscv64cheri_zcheripurecap qemu_riscv32cheri_zcheripurecap; do
  for v in as_is all_bounds; do
    if [ $v = all_bounds ]; then build objcost_R27 "$ALL"; else build objcost_R27; fi
    [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL|objcost_R27|$B|$v"; grep -m10 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; }
    echo "IMAGE|objcost_R27|$B|$v|$($BIN/llvm-size /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print "text="$1"|data="$2"|bss="$3}')"
    for r in 1 2 3; do echo "PROGRAM|objcost_R27|$B|$v|run $r"; run_once 90; done
  done
done
echo "END|cost_R27"
