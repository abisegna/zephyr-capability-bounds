source /run_cheri/cheri_env.sh
B=${BOARD:-qemu_riscv64cheri_zcheripurecap}
for t in "$@"; do
  for mode in ${MODES:-asis bounds}; do
    echo "################ $t ($mode) ################"
    if [ $mode = bounds ]; then X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"; else X=""; fi
    west build -p always -b $B -d /tmp/b zephyr/$t -- $X > /tmp/build.log 2>&1
    echo "BUILD|$t|$mode|exit=$?|$(grep -a -c 'error:' /tmp/build.log) errors"
    grep -a -m3 "error:" /tmp/build.log | cut -c1-220
    if [ -f /tmp/b/zephyr/zephyr.elf ]; then
      timeout 75 west build -d /tmp/b -t run > /tmp/run.log 2>&1; echo "RUNEXIT|$?|lines=$(wc -l < /tmp/run.log)"
      echo "RUN|$t|$mode|pass=$(grep -a -c ' PASS - ' /tmp/run.log)|fail=$(grep -a -c ' FAIL - ' /tmp/run.log)|skip=$(grep -a -c ' SKIP - ' /tmp/run.log)|fatal=$(grep -a -c -i 'fatal\|ZEPHYR FATAL' /tmp/run.log)|$(grep -a 'PROJECT EXECUTION' /tmp/run.log | tail -1)"
      grep -a -E " FAIL - |FATAL|mcause|E: |SUITE|Running TESTSUITE|PROJECT EXECUTION" /tmp/run.log | head -14 | cut -c1-200; echo "--- last lines"; tail -4 /tmp/run.log | cut -c1-200
    fi
    rm -rf /tmp/b
  done
done
