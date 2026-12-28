# R25: sensitivity of per-buffer bounds and size of the image, 4 optimisation settings x 2 builds.
source /run_cheri/r25_lib.sh
for o in SIZE_OPTIMIZATIONS SPEED_OPTIMIZATIONS DEBUG_OPTIMIZATIONS NO_OPTIMIZATIONS; do
  for v in as_is per_buffer_bounds; do
    X=""; [ $v = per_buffer_bounds ] && X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"
    if ! build sens_R25 -DCONFIG_$o=y $X; then echo "BUILD_FAIL|sens_R25|$o|$v"; grep -m12 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
    echo "PROGRAM|sens_R25|$B|$o|$v"
    echo "OPTFLAG|$o|$v|$(grep -o '"command": "[^"]*lib/net_buf/buf.c' /tmp/b/compile_commands.json | grep -o -E ' -O[0-9sgz]+' | sort -u | tr -d '\n')"
    echo "SIZE|$o|$v|$($BIN/llvm-size /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print "text="$1"|data="$2"|bss="$3}')"
    echo "FUNC|$o|$v|fixed_data_alloc|bytes=$($BIN/llvm-nm --print-size --defined-only /tmp/b/zephyr/zephyr.elf | awk '$4=="fixed_data_alloc"{print $2}')|instructions=$($BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=fixed_data_alloc /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -c -E '^\s+[0-9a-f]+:')|bounds_instructions=$($BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=fixed_data_alloc /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -c -E 'scbnd|csetbounds')"
    run_once 150
  done
done
