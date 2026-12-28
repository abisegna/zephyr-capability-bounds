# R25, second attempt for CVE-2026-19669: stack array of 3 sizes that exceed the stack, one build each, 2 runs each.
# The emulator records every exception it takes (-d int); the record is cut at 2 MB because a program that loops on
# exceptions writes without end. Lines EXC give the first exceptions of the run, with the function at their address.
source /run_cheri/r25_lib.sh
for big in 4096 8192 65536; do
  if ! build adv_stack_R25 "-DEXTRA_CFLAGS=-DBIG_BYTES=$big" "-DQEMU_EXTRA_FLAGS=-d;int;-D;/tmp/int.fifo"; then echo "BUILD_FAIL|adv_stack_R25|$big"; grep -m8 -iE 'error' /tmp/build.log | cut -c1-300; continue; fi
  for r in 1 2; do
    echo "PROGRAM|adv_stack_R25|$B|as_is|last array $big bytes|run $r"
    rm -f /tmp/int.fifo /tmp/int.log; mkfifo /tmp/int.fifo; (head -c 2000000 /tmp/int.fifo > /tmp/int.log &)
    run_once 15; sleep 1
    echo "EXCLOG|bytes=$(wc -c < /tmp/int.log | tr -d ' ')|lines=$(wc -l < /tmp/int.log | tr -d ' ')|synchronous=$(grep -a -c 'async:0' /tmp/int.log)|interrupts=$(grep -a -c 'async:1' /tmp/int.log)"
    grep -a 'async:0' /tmp/int.log | head -6 | while read -r l; do
      pc=$(echo "$l" | grep -o -E 'epc:0x[0-9a-f]+' | cut -d: -f2)
      echo "EXC|$(echo "$l" | tr -s ' ' | cut -c1-200)|function=$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions --no-inlines $pc 2>/dev/null | head -1)"
    done
    grep -a 'async:0' /tmp/int.log | grep -o -E 'cause:[0-9a-fx]+, epc:0x[0-9a-f]+' | sort | uniq -c | sort -rn | head -4 | sed 's/^ */EXCCOUNT|/'
  done
done
echo "DONE|stack_runner"
