# Bounds of the FreeRTOS-Plus-TCP network buffers on the pure-capability board (R25).
# Usage: docker run --rm -v <port>:/home/user/zephyrproject/zephyr -v <archive>/cheri/run:/run_cheri:ro -v <FreeRTOS sources>:/freertos:ro cheri-zephyr-west bash /run_cheri/freertos_R25.sh > freertos_R25.log
# <FreeRTOS sources> holds FreeRTOS-Kernel of github.com/CTSRD-CHERI, branch hmka2, commit 4f7fde3.
source /run_cheri/cheri_env.sh
B=qemu_riscv64cheri_zcheripurecap
echo "SOURCE|heap_4.c sha256 $(sha256sum /freertos/FreeRTOS-Kernel/portable/MemMang/heap_4.c | cut -c1-64)"
rm -rf /tmp/b; west build -b $B -d /tmp/b /run_cheri/samples/freertos_netbuf_R25 > /tmp/build.log 2>&1
if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL"; grep -m15 -iE 'error|undefined' /tmp/build.log; exit 0; fi
echo "PROGRAM|freertos_netbuf_R25|$B"
timeout 30 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^[A-Z0-9]+\|' | cut -c1-320
