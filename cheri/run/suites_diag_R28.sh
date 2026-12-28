# R28: why three tests of the packet-buffer suites halt on the pure-capability port as it is (suites_R27.log).
# Part 1: the two suites on the board with integer pointers, no test skipped.
# Part 2: spsc_pbuf on the pure-capability board as is, no test skipped, with the callee-saved registers in the exception dump
#         (CONFIG_EXTRA_EXCEPTION_INFO): the address read by progress_timeout() against the static arrays of the test.
# Part 3: the stress framework compiled into the test program (samples/suite_spsc_R28, CONFIG_ZTRESS=n in Kconfig):
#         3a from the file of the tree, unmodified (control: same halt expected); 3b from a copy with the index of
#         progress_timeout() corrected by one sed substitution (the tree is unchanged), as is and with all changes, 3 runs each.
source /run_cheri/r25_lib.sh
ALL="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1"
run_suite(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E 'PROJECT EXECUTION|Halting system' /tmp/o && break; sleep 0.5; done; sleep 0.5
  pkill -f qemu-system-riscv 2>/dev/null; sleep 1; tr -d '\r' < /tmp/o > /tmp/out.txt; }
counts(){ echo "pass=$(grep -a -c ' PASS - ' /tmp/out.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/out.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/out.txt)|ended=$(grep -a -c 'PROJECT EXECUTION' /tmp/out.txt)|result=$(grep -a -o 'PROJECT EXECUTION [A-Z]*' /tmp/out.txt | head -1 | cut -d' ' -f3)|fatal=$(grep -a -c 'ZEPHYR FATAL' /tmp/out.txt)"; }
halted(){ grep -a -E '^START - ' /tmp/out.txt | tail -1 | sed 's/^START - //'; }
site(){ pc=$(grep -a -o 'mepcc\?: [0-9a-f]*' /tmp/out.txt | head -1 | cut -d' ' -f2); [ -n "$pc" ] && echo "SITE|$1|mepc=$pc|$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions --no-inlines 0x$pc 2>/dev/null | head -2 | tr '\n' ' ')|insn=$($BIN/llvm-objdump -d --no-show-raw-insn --start-address=0x$pc --stop-address=$((0x$pc + 4)) /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E '^ *[0-9a-f]+:' | head -1 | sed -E 's/^ *[0-9a-f]+:[ \t]*//' | tr '\t' ' ')"; }
T=${SECONDS_PER_RUN-400}
echo "################ Part 1: integer pointers, no test skipped"
for s in mpsc spsc; do B=qemu_riscv64cheri
  build suite_${s}_R27 "-DSKIP_LIST="; [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL|1|$s"; grep -m10 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; }
  for r in 1 2; do run_suite $T; echo "RUN|1|$s|integer|as_is|run $r|$(counts)"
    grep -a -E '^ (PASS|FAIL|SKIP) - (test_benchmark_item_put_ext|test_utilization|test_stress) ' /tmp/out.txt | cut -c1-120 | sed "s/^/OUT|1|$s|integer|run $r|/"; done
done
echo "################ Part 2: spsc_pbuf, pure-capability as is, exception dump with callee-saved registers"
B=qemu_riscv64cheri_zcheripurecap
build suite_spsc_R27 "-DSKIP_LIST=" -DCONFIG_EXTRA_EXCEPTION_INFO=y
if [ -f /tmp/b/zephyr/zephyr.elf ]; then run_suite $T; echo "RUN|2|spsc|purecap|as_is|test=$(halted)|$(counts)"; site 2
  grep -a -E '^E: ' /tmp/out.txt | head -60 | cut -c1-160 | sed 's/^/DUMP|2|/'
  $BIN/llvm-nm -n -S --defined-only /tmp/b/zephyr/zephyr.elf | grep -E '_ctx_data|ZTRESS|ztress| exec_cnt| preempt_cnt' | sed 's/^/SYM|2|/'
  pc=$(grep -a -o 'mepcc\?: [0-9a-f]*' /tmp/out.txt | head -1 | cut -d' ' -f2)
  [ -n "$pc" ] && $BIN/llvm-objdump -d --no-show-raw-insn --start-address=$((0x$pc - 48)) --stop-address=$((0x$pc + 8)) /tmp/b/zephyr/zephyr.elf | grep -E '^ *[0-9a-f]+:' | sed 's/^/DIS|2|/'
  grep -E '^CONFIG_(ZTRESS[A-Z_]*|SYS_CLOCK_TICKS_PER_SEC)=' /tmp/b/zephyr/.config | tr '\n' ' ' | sed 's/^/CFG|2|/'; echo
else echo "BUILD_FAIL|2"; grep -m10 -iE 'error|undefined' /tmp/build.log | cut -c1-300; fi
echo "################ Part 3: stress framework compiled into the test program"
Z=$ZEPHYR_BASE/subsys/testsuite/ztest/src/ztress.c
cp $Z /tmp/ztress_fixed.c; sed -i '95,104s/thread_data\[i\]/thread_data[i - thread_data_start_index]/g' /tmp/ztress_fixed.c
echo "ZTRESS|tree file sha256=$(sha256sum $Z | cut -c1-64)"; diff $Z /tmp/ztress_fixed.c | sed 's/^/PATCH|3|/'
for f in tree:$Z fixed:/tmp/ztress_fixed.c; do name=${f%%:*}; file=${f##*:}
  for v in as_is all_bounds; do [ $name = tree ] && [ $v = all_bounds ] && continue
    if [ $v = all_bounds ]; then build suite_spsc_R28 "$ALL" "-DSKIP_LIST=" "-DZTRESS_FILE=$file"; else build suite_spsc_R28 "-DSKIP_LIST=" "-DZTRESS_FILE=$file"; fi
    [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL|3|$name|$v"; grep -m14 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; }
    for r in 1 2 3; do [ $name = tree ] && [ $r -gt 1 ] && continue
      run_suite $T; echo "RUN|3|spsc|purecap|$v|ztress=$name|run $r|test=$(halted)|$(counts)"; grep -qa 'PROJECT EXECUTION' /tmp/out.txt || { site "3|$name|$v"; grep -a -E '^E: .*(mcause|mtval2cause)' /tmp/out.txt | head -3 | sed "s/^/DUMP|3|$name|$v|/"; }
      grep -a -E '^ (PASS|FAIL|SKIP) - ' /tmp/out.txt | cut -c1-120 | sed "s/^/OUT|3|$name|$v|run $r|/"; done
  done
done
echo "END|suites_diag_R28"
