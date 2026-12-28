# R27: the TLS socket test program in the pure-capability build does not complete its benign case. This run records the
# exceptions that the emulator takes (-d int) and names the functions of the first ones.
source /run_cheri/r25_lib.sh
B=qemu_riscv64cheri_zcheripurecap
build adv_orig_tls_R27 -DEXTRA_CFLAGS=-DCRAFT=1 "-DQEMU_EXTRA_FLAGS=-d;int;-D;/tmp/q.log"
[ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL"; grep -m20 -iE 'error|undefined' /tmp/build.log | cut -c1-300; exit 0; }
(ulimit -f 400000; timeout 40 west build -d /tmp/b -t run > /tmp/o 2>&1 &); sleep 30; pkill -f qemu-system-riscv; sleep 1
tr -d '\r' < /tmp/o | grep -a -E '^[A-Z]+\|' | cut -c1-200
head -c 1500 /tmp/q.log; echo; awk "NR>2000000 && NR<2000012" /tmp/q.log | cut -c1-300; grep -a -o "epc:0x[0-9a-f]*\|mepc[^,]*\|cause[^,]*" /tmp/q.log | sort | uniq -c | sort -rn | head -12
echo "INTLOG|lines=$(wc -l < /tmp/q.log)|exceptions=$(grep -a -c 'riscv_cpu_do_interrupt.*async=0' /tmp/q.log)"
grep -a 'async=0' /tmp/q.log | sed -E 's/.*cause:([0-9a-f]+).*epc:0x([0-9a-f]+).*tval:([0-9a-fx]+).*/cause=\1 epc=\2 tval=\3/' | sort | uniq -c | sort -rn | head -8
grep -a -m3 'async=0' /tmp/q.log | cut -c1-260
for pc in $(grep -a 'async=0' /tmp/q.log | grep -v 'cause:0*[b8],' | sed -E 's/.*epc:0x([0-9a-f]+).*/\1/' | awk '!s[$0]++' | head -4); do echo "SITE|$pc|$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions 0x$pc 2>/dev/null | head -6 | tr '\n' ' ')|$($BIN/llvm-objdump -d --no-show-raw-insn --start-address=0x$pc --stop-address=$((0x$pc + 4)) /tmp/b/zephyr/zephyr.elf | grep -E '^ *[0-9a-f]+:' | head -1)"; done
echo "END|orig_tls_debug_R27"
