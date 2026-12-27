source /run_cheri/cheri_env.sh
B=qemu_riscv64cheri_zcheripurecap
for t in tests/lib/net_buf/buf tests/lib/net_buf/buf_simple; do
  for mode in asis bounds; do
    echo "################ $t ($mode) ################"
    if [ $mode = bounds ]; then X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"; else X=""; fi
    west build -p always -b $B -d /tmp/b zephyr/$t -- $X 2>&1 | tail -3
    if [ -f /tmp/b/zephyr/zephyr.elf ]; then timeout 60 west build -d /tmp/b -t run 2>&1 | grep -a -E "SUITE|PASS|FAIL|SKIP|fatal|PROJECT EXECUTION|E:" | tail -40; fi
    rm -rf /tmp/b
  done
done
