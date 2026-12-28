# R27: the Zephyr suites of the two packet buffers, test by test. A suite halts at the first CPU exception, so the
# runner adds the halted test to a skip list and builds again, until the suite ends; it prints every addition with
# the exception. First on the port as is; then, with the same list, on the build with both flags, where a test that
# halts only there would be added and printed in the same way. The final build of each variant runs twice more.
source /run_cheri/r25_lib.sh
ALL="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1"
run_suite(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E 'PROJECT EXECUTION|Halting system' /tmp/o && break; sleep 0.5; done; sleep 0.5
  pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o > /tmp/out.txt; }
counts(){ echo "pass=$(grep -a -c ' PASS - ' /tmp/out.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/out.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/out.txt)|ended=$(grep -a -c 'PROJECT EXECUTION' /tmp/out.txt)|result=$(grep -a -o 'PROJECT EXECUTION [A-Z]*' /tmp/out.txt | head -1 | cut -d' ' -f3)"; }
halted(){ grep -a -E '^START - ' /tmp/out.txt | tail -1 | sed 's/^START - //'; }
fault(){ pc=$(grep -a -o 'mepcc: [0-9a-f]*' /tmp/out.txt | head -1 | cut -d' ' -f2)
  echo "mcause=$(grep -a -o 'mcause: [^,]*, [A-Za-z/ ]*' /tmp/out.txt | head -1 | cut -d' ' -f2-)|mtval2cause=$(grep -a -o 'mtval2cause: [^,]*, [A-Za-z ]*' /tmp/out.txt | head -1 | cut -d' ' -f2-)|mepcc=$pc|function=$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions --no-inlines 0x$pc 2>/dev/null | head -2 | tr '\n' ' ')|insn=$($BIN/llvm-objdump -d --no-show-raw-insn --start-address=0x$pc --stop-address=$((0x$pc + 4)) /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E '^ *[0-9a-f]+:' | head -1 | sed -E 's/^ *[0-9a-f]+:[ \t]*//' | tr '\t' ' ')"; }
for s in ${SUITES-mpsc spsc}; do
  skip=""
  for v in as_is all_bounds; do
    for it in $(seq 1 30); do
      if [ $v = all_bounds ]; then build suite_${s}_R27 "$ALL" "-DSKIP_LIST=$skip"; else build suite_${s}_R27 "-DSKIP_LIST=$skip"; fi
      [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL|$s|$v|skip=$skip"; grep -m10 -iE 'error|undefined' /tmp/build.log | cut -c1-300; break; }
      run_suite ${SECONDS_PER_RUN-400}
      if grep -qa 'PROJECT EXECUTION' /tmp/out.txt; then break; fi
      h=$(halted); echo "HALT|$s|$v|build $it|test=$h|$(counts)|$(fault)"
      grep -a -E '^E: ' /tmp/out.txt | head -12 | cut -c1-200 | sed "s/^/HALTOUT|$s|$v|$h|/"
      [ -z "$h" ] && { echo "NOHALTTEST|$s|$v"; tail -5 /tmp/out.txt | cut -c1-200; break; }
      case ",$skip," in *",$h,"*) echo "REPEAT|$s|$v|$h halts although skipped"; break;; esac
      skip="${skip:+$skip,}$h"
    done
    echo "SKIPLIST|$s|$v|$skip"
    for r in 1 2 3; do [ $r -gt 1 ] && run_suite ${SECONDS_PER_RUN-400}
      echo "RUN|$s|$v|run $r|$(counts)"
      grep -a -E '^ (PASS|FAIL|SKIP) - ' /tmp/out.txt | cut -c1-120 | sed "s/^/OUT|$s|$v|run $r|/"
    done
  done
done
echo "END|suites_R27"
