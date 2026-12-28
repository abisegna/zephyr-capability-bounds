# R25: size of the image and of the modified routine at 4 optimisation settings, both builds (no execution).
# Counts the instructions of fixed_data_alloc in the disassembly and lists the instructions that set bounds.
source /run_cheri/r25_lib.sh
for o in SIZE_OPTIMIZATIONS SPEED_OPTIMIZATIONS DEBUG_OPTIMIZATIONS NO_OPTIMIZATIONS; do
  for v in as_is per_buffer_bounds; do
    X=""; [ $v = per_buffer_bounds ] && X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"
    if ! build adv_fixed_R25 -DCONFIG_$o=y $X; then echo "BUILD_FAIL|adv_fixed_R25|$o|$v"; grep -m6 -iE 'error|undefined|fatal' /tmp/build.log | cut -c1-300; tail -4 /tmp/build.log | cut -c1-300; continue; fi
    $BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=fixed_data_alloc /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E '^ *[0-9a-f]+:' | sed -E 's/^ *[0-9a-f]+:[ \t]*//' > /tmp/dis.txt
    echo "IMAGE|adv_fixed_R25|$o|$v|flag=$(grep -o '"command": "[^"]*lib/net_buf/buf.c' /tmp/b/compile_commands.json | grep -o -E ' -O[0-9sgz]+' | sort -u | tr -d ' \n')|$($BIN/llvm-size /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print "text="$1"|data="$2"|bss="$3}')|routine_bytes=$((0x$($BIN/llvm-nm --print-size --defined-only /tmp/b/zephyr/zephyr.elf | awk '$4=="fixed_data_alloc"{print $2}')))|routine_instructions=$(wc -l < /tmp/dis.txt | tr -d ' ')|set_bounds_instructions=$(grep -c -i -E '^(scbnds|csetbounds)' /tmp/dis.txt)"
    sed "s/^/DIS|$o|$v|/" /tmp/dis.txt
  done
done
echo "DONE|overhead"
