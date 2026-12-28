# R29: memset of the minimal C library with the word fill corrected for pure-capability builds.
# The script runs on the tree mounted as the Zephyr tree; LABEL names it (fixed, unfixed) and TESTDIR is the
# directory of the C library suite (the suite with the new test is the one of the corrected tree).
# Part A: memset_probe_R29, four boards, size-optimised and speed-optimised, twice each.
# Part B: tests/lib/c_lib/common with the minimal C library, four boards, two settings, twice each.
# PARTS selects the parts (default: A B). A run of Part B ends at the summary of the suite or at a fatal error.
source /run_cheri/r25_lib.sh
LABEL=${LABEL:-fixed}
PARTS=${PARTS:-A B}
TESTDIR=${TESTDIR:-/home/user/zephyrproject/zephyr/tests/lib/c_lib/common}
S=/home/user/zephyrproject/zephyr/lib/libc/minimal/source/string/string.c
echo "TREE|$LABEL|lines_with_memset_word_t=$(grep -c memset_word_t $S)|suite_has_new_test=$(grep -c test_memset_words $TESTDIR/src/main.c)"
run_once(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E '^(DONE|END)' /tmp/o && break; sleep 0.5; done; sleep 0.3
  pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o | grep -a -E '^[A-Z0-9]+\|' | cut -c1-400; }
BOARDS="qemu_riscv64cheri_zcheripurecap qemu_riscv32cheri_zcheripurecap qemu_riscv64cheri qemu_riscv32cheri"
case "$PARTS" in *A*) echo "PART|A"
for B in $BOARDS; do
  for o in SIZE_OPTIMIZATIONS SPEED_OPTIMIZATIONS; do
    if ! build memset_probe_R29 -DCONFIG_$o=y; then echo "BUILD_FAIL|memset_probe_R29|$LABEL|$B|$o"; grep -a -m6 -iE 'error' /tmp/build.log | cut -c1-300; continue; fi
    echo "FUNC|$LABEL|$B|$o|memset|$($BIN/llvm-nm -S --size-sort /tmp/b/zephyr/zephyr.elf | awk '$4=="memset"{print "bytes_hex="$2}')"
    for r in 1 2; do echo "PROGRAM|memset_probe_R29|$LABEL|$B|$o|run $r"; run_once 60; done
  done
done
;; esac
case "$PARTS" in *B*) echo "PART|B"
cd /home/user/zephyrproject
for B in $BOARDS; do
  for o in SIZE_OPTIMIZATIONS SPEED_OPTIMIZATIONS; do
    rm -rf /tmp/b; west build -p always -b $B -d /tmp/b $TESTDIR -- -DCONFIG_MINIMAL_LIBC=y -DCONFIG_$o=y > /tmp/build.log 2>&1
    echo "BUILD|c_lib/common|$LABEL|$B|$o|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)"
    [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -a -m8 -E 'error|Error' /tmp/build.log | cut -c1-250; continue; }
    CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
    for r in 1 2; do
      : > /tmp/run.txt
      ( cd /tmp/b; ulimit -f 200000; timeout 180 bash -c "$CMD" < /dev/null > /tmp/run.txt 2>&1 & )
      for k in $(seq 1 175); do grep -qa -E 'PROJECT EXECUTION|Halting system|Fatal error was unexpected' /tmp/run.txt && break; sleep 1; done; sleep 0.5
      pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/run.txt > /tmp/run2.txt
      echo "RUN|c_lib/common|$LABEL|$B|$o|$r|tests_pass=$(grep -a -c ' PASS - test_' /tmp/run2.txt)|tests_fail=$(grep -a -c ' FAIL - test_' /tmp/run2.txt)|tests_skip=$(grep -a -c ' SKIP - test_' /tmp/run2.txt)|memset_words=$(grep -a -o -m1 -E '(PASS|FAIL|SKIP) - test_memset_words' /tmp/run2.txt | cut -d' ' -f1)|last_started=$(grep -a 'START - test_' /tmp/run2.txt | tail -1 | awk '{print $3}')|$(grep -a -o -m1 -E 'PROJECT EXECUTION (SUCCESSFUL|FAILED)|Fatal error was unexpected' /tmp/run2.txt)|$(grep -a -o -m1 -E 'mcause: [0-9]+, [A-Za-z ]+' /tmp/run2.txt)"
      grep -a -E ' (FAIL|SKIP) - test_|memset 0x|Assertion failed' /tmp/run2.txt | head -6 | cut -c1-220 | sed "s/^/OUT|$LABEL|$B|$o|$r|/"
    done
  done
done
;; esac
echo "END|memset_fix_R29"
