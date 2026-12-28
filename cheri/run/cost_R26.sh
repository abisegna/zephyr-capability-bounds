# R26: size of the changed routines and of the image, port as is and with both flags (no execution).
source /run_cheri/r25_lib.sh
ALL="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1"
for v in as_is all_bounds; do
  if [ $v = all_bounds ]; then build alloc_protect_R25 "$ALL"; else build alloc_protect_R25; fi
  [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL|$v"; continue; }
  echo "IMAGE|alloc_protect_R25|$v|$($BIN/llvm-size /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print "text="$1"|data="$2"|bss="$3}')"
  for fn in ring_buf_area_claim mpsc_pbuf_alloc spsc_pbuf_alloc sys_mem_blocks_alloc_contiguous sys_mem_blocks_alloc alloc_blocks fixed_data_alloc; do
    $BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=$fn /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E '^ *[0-9a-f]+:' | sed -E 's/^ *[0-9a-f]+:[ \t]*//' > /tmp/dis.txt
    echo "ROUTINE|$v|$fn|bytes=$((0x0$($BIN/llvm-nm --print-size --defined-only /tmp/b/zephyr/zephyr.elf | awk -v f=$fn '$4==f{print $2}' | head -1)))|instructions=$(wc -l < /tmp/dis.txt | tr -d ' ')|set_bounds_instructions=$(grep -c -i -E '^(scbnds|csetbounds)' /tmp/dis.txt)"
  done
done
echo "DONE|cost_R26"
