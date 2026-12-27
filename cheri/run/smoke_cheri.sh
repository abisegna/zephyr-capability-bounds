source /run_cheri/cheri_env.sh
B=${BOARD:-qemu_riscv64cheri_zcheripurecap}
for s in "$@"; do
  echo "################ $s ($B) ################"
  west build -p always -b $B -d /tmp/b $( [ -d "$s" ] && echo "$s" || echo "zephyr/$s" ) 2>&1 | grep -v -E "^\s*/home/user/zephyrproject/zephyr/(cmake|share)" | tail -${TAILN:-6}
  if [ -f /tmp/b/zephyr/zephyr.elf ]; then echo "--- run QEMU (timeout 20s) ---"; timeout 20 west build -d /tmp/b -t run 2>&1 | grep -v '^\[[0-9]' | tail -30; echo "[rc ${PIPESTATUS[0]}]"; fi
done
