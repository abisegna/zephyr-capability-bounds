# R27: names the function and the stack of the first exception of the TLS test in the pure-capability build (see orig_tls_debug_R27.log).
source /run_cheri/r25_lib.sh
B=qemu_riscv64cheri_zcheripurecap
build adv_orig_tls_R27 -DEXTRA_CFLAGS=-DCRAFT=1
echo "SITE|800335e0|$($BIN/llvm-symbolizer --obj=/tmp/b/zephyr/zephyr.elf --functions 0x800335e0 | head -8 | tr '\n' ' ')"
$BIN/llvm-nm -n -S /tmp/b/zephyr/zephyr.elf | awk '{a=strtonum("0x"$1); if (a>=0x80078000 && a<=0x80079000) print}' | head -30
grep -E "STACK_SIZE|MBEDTLS.*(STACK|HEAP)" /tmp/b/zephyr/.config | head -40
echo "END|orig_tls_debug2_R27"
