# Run on the branch cheri-ring-pbuf-bounds: the ring buffer suite of the tree and the two packet-buffer suites.
source /run_cheri/r25_lib.sh
run_suite(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E 'PROJECT EXECUTION|Halting system' /tmp/o && break; sleep 0.5; done; sleep 0.5
  pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o > /tmp/out.txt; }
counts(){ echo "pass=$(grep -a -c ' PASS - ' /tmp/out.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/out.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/out.txt)|ended=$(grep -a -c 'PROJECT EXECUTION' /tmp/out.txt)|result=$(grep -a -o 'PROJECT EXECUTION [A-Z]*' /tmp/out.txt | cut -d' ' -f3)|fatal=$(grep -a -c 'ZEPHYR FATAL' /tmp/out.txt)"; }
cd /home/user/zephyrproject/zephyr
for f in lib/utils/ring_buffer.c lib/os/mpsc_pbuf.c lib/os/spsc_pbuf.c; do echo "SRC|$f|bounds_set=$(grep -c '__builtin_cheri_bounds_set' $f)|flag=$(grep -c OBJ_CHERI_BOUNDS $f)"; done
rm -rf /tmp/b; west build -b $B -d /tmp/b tests/lib/ringbuffer > /tmp/build.log 2>&1
if [ -f /tmp/b/zephyr/zephyr.elf ]; then for r in 1 2; do run_suite 400; echo "RUN|ringbuffer|run $r|$(counts)"; done; grep -a -E '^ (PASS|FAIL|SKIP) - ' /tmp/out.txt | cut -c1-90 | sed 's/^/OUT|ringbuffer|/'
else echo "BUILD_FAIL|ringbuffer"; grep -m8 -iE 'error' /tmp/build.log | cut -c1-250; fi
for a in ring_buf_area_claim; do $BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=$a /tmp/b/zephyr/zephyr.elf | grep -c -i 'setbounds\|scbnd' | sed "s/^/ASM|$a|bounds instructions=/"; done
if build suite_mpsc_R27 "-DSKIP_LIST=test_benchmark_item_put_ext,test_utilization"; then for r in 1 2; do run_suite 400; echo "RUN|mpsc|run $r|$(counts)"; done; else echo "BUILD_FAIL|mpsc"; grep -m8 -iE 'error' /tmp/build.log | cut -c1-250; fi
$BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=mpsc_pbuf_alloc /tmp/b/zephyr/zephyr.elf | grep -c -i 'setbounds\|scbnd' | sed "s/^/ASM|mpsc_pbuf_alloc|bounds instructions=/"
if build suite_spsc_R27 "-DSKIP_LIST=test_stress"; then for r in 1 2; do run_suite 400; echo "RUN|spsc|run $r|$(counts)"; done; else echo "BUILD_FAIL|spsc"; grep -m8 -iE 'error' /tmp/build.log | cut -c1-250; fi
$BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=spsc_pbuf_alloc /tmp/b/zephyr/zephyr.elf | grep -c -i 'setbounds\|scbnd' | sed "s/^/ASM|spsc_pbuf_alloc|bounds instructions=/"
echo "END|pr2"
