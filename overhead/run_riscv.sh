source /run_cheri/cheri_env.sh
SZ=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-size
run_once(){ : > /tmp/o; (timeout 60 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 100); do grep -qE 'RESULT|FATAL|Fault|fault' /tmp/o && break; sleep 0.5; done; sleep 0.3; kill $(pidof qemu-system-riscv64cheri qemu-system-riscv32cheri) 2>/dev/null; sleep 0.5; grep -m1 -E 'RESULT|FATAL|Fault|fault' /tmp/o | tr -d '\r' | cut -c1-120; }
for b in "$@"; do
  rm -rf /tmp/b; west build -b $b -d /tmp/b /ovh/app -- -DEXTRA_CONF_FILE=/ovh/app/conf/riscv.conf > /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "ROW|$b|BUILD_FAIL|$(grep -m1 -iE ' error|Error' /tmp/build.log | cut -c1-160)"; continue; fi
  s=$($SZ /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print $1"|"$2"|"$3}')
  for i in 1 2 3; do r[$i]=$(run_once); done
  echo "ROW|$b|$s|${r[1]}|same=$([ "${r[1]}" = "${r[2]}" ] && [ "${r[2]}" = "${r[3]}" ] && echo yes || echo no)"
done
