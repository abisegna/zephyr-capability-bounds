source /run_cheri/cheri_env.sh
B=${BOARD:-qemu_riscv64cheri_zcheripurecap}
for s in "$@"; do
  rm -rf /tmp/b; west build -b $B -d /tmp/b /run_cheri/samples/$s > /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$s"; grep -m5 -iE ' error' /tmp/build.log; continue; fi
  echo "PROGRAM|$s|$B"
  timeout 25 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^[A-Z0-9]+\|' | cut -c1-300
done
