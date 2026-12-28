# R28, Part 2 again: in suites_diag_R28.sh the build with CONFIG_EXTRA_EXCEPTION_INFO failed (arch/riscv/core/isr.S does not
# assemble with it on the pure-capability board). Here the default build: the exception dump of Zephyr gives mtval, the address
# of the faulting access; it is compared with the static arrays of the stress contexts of the test (symbols _ctx_data*).
source /run_cheri/r25_lib.sh
B=qemu_riscv64cheri_zcheripurecap
build suite_spsc_R27 "-DSKIP_LIST="; [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL|2b"; grep -m10 -iE 'error|undefined' /tmp/build.log | cut -c1-300; exit 0; }
for r in 1 2; do : > /tmp/o; (timeout 400 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 800); do grep -qa -E 'PROJECT EXECUTION|Halting system' /tmp/o && break; sleep 0.5; done; sleep 0.5
  pkill -f qemu-system-riscv 2>/dev/null; sleep 1; tr -d '\r' < /tmp/o > /tmp/out.txt
  echo "RUN|2b|run $r|test=$(grep -a -E '^START - ' /tmp/out.txt | tail -1 | sed 's/^START - //')|fatal=$(grep -a -c 'ZEPHYR FATAL' /tmp/out.txt)"
  grep -a -E '^E: ' /tmp/out.txt | grep -a -E 'mcause|mtval|mepc|cs0|ca0|ca1|FATAL|thread' | cut -c1-160 | sed "s/^/DUMP|2b|run $r|/"; done
$BIN/llvm-nm -n -S --defined-only /tmp/b/zephyr/zephyr.elf | grep -E '_ctx_data' | sed 's/^/SYM|2b|/'
echo "SIZEOF|2b|struct ztress_context_data = $($BIN/llvm-dwarfdump --name=ztress_context_data /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -m1 DW_AT_byte_size | tr -s ' ')"
pc=$(grep -a -o 'mepcc\?: [0-9a-f]*' /tmp/out.txt | head -1 | cut -d' ' -f2)
echo "SITE|2b|mepc=$pc|$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions --no-inlines 0x$pc 2>/dev/null | head -2 | tr '\n' ' ')"
$BIN/llvm-objdump -d --no-show-raw-insn --start-address=$((0x$pc - 40)) --stop-address=$((0x$pc + 6)) /tmp/b/zephyr/zephyr.elf | grep -E '^ *[0-9a-f]+:' | sed 's/^/DIS|2b|/'
echo "END|suites_diag2_R28"
