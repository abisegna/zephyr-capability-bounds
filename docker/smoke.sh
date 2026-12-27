#!/bin/bash
cd /work
export ZEPHYR_BASE=/work/zephyr ZEPHYR_SDK_INSTALL_DIR=/opt/toolchains/zephyr-sdk-1.0.1
if [ ! -d /work/.west ]; then west init -l zephyr; fi
echo "=== west update cmsis cmsis_6 (shallow) ==="
west update --narrow -o=--depth=1 cmsis cmsis_6 2>&1 | grep -iE "updating|HEAD is now|error" | tail -8
flt(){ grep -v -E "^\s*/work/zephyr/(cmake|share)|CMakeLists.txt:2" ; }
echo; echo "############ 1) ASan su native_sim/native/64 ############"
rm -rf /work/b_asan
west build -b native_sim/native/64 -d /work/b_asan /work/demos/Asan_demo 2>&1 | flt | tail -12
echo "--- run (atteso: ASan intercetta un overflow) ---"
/work/b_asan/zephyr/zephyr.exe 2>&1 | head -40; echo "[exit code ${PIPESTATUS[0]}]"
echo; echo "############ 2) UBSan su mps2/an385 (QEMU Cortex-M3) ############"
rm -rf /work/b_ubsan
west build -b mps2/an385 -d /work/b_ubsan /work/demos/ubsan_demo 2>&1 | flt | tail -12
echo "--- run in QEMU (timeout 25s) ---"
timeout 25 west build -d /work/b_ubsan -t run 2>&1 | tail -30; echo "[fine run]"
echo; echo "############ FINE SMOKE ############"
