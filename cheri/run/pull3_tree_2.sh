source /run_cheri/r25_lib.sh
run_suite(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E 'PROJECT EXECUTION|Halting system' /tmp/o && break; sleep 0.5; done; sleep 0.5
  pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o > /tmp/out.txt; }
counts(){ echo "pass=$(grep -a -c ' PASS - ' /tmp/out.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/out.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/out.txt)|ended=$(grep -a -c 'PROJECT EXECUTION' /tmp/out.txt)|result=$(grep -a -o 'PROJECT EXECUTION [A-Z]*' /tmp/out.txt | cut -d' ' -f3)|fatal=$(grep -a -c 'ZEPHYR FATAL' /tmp/out.txt)"; }
cd /home/user/zephyrproject/zephyr
if build alloc_census_R25; then run_once 60 | grep -a -E 'ring_buf|mpsc|spsc|mem_blocks|net_buf, fixed' | cut -c1-230; else echo "BUILD_FAIL|census"; grep -m8 -iE 'error' /tmp/build.log | cut -c1-250; fi
rm -rf /tmp/b; west build -b $B -d /tmp/b tests/lib/mem_blocks > /tmp/build.log 2>&1
if [ -f /tmp/b/zephyr/zephyr.elf ]; then for r in 1 2; do run_suite 400; echo "RUN|mem_blocks|run $r|$(counts)|tests=$(grep -a -c -E '^ PASS - ' /tmp/out.txt)"; done; else echo "BUILD_FAIL|mem_blocks"; grep -m8 -iE 'error' /tmp/build.log | cut -c1-250; fi
echo "END|pr2b"
