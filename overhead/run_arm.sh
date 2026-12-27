cd /work; export ZEPHYR_BASE=/work/zephyr ZEPHYR_SDK_INSTALL_DIR=/opt/toolchains/zephyr-sdk-1.0.1
SZ=/opt/toolchains/zephyr-sdk-1.0.1/gnu/arm-zephyr-eabi/bin/arm-zephyr-eabi-size
run_once(){ : > /tmp/o; (timeout 60 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 100); do grep -qE 'RESULT|FATAL|Fault|fault' /tmp/o && break; sleep 0.5; done; sleep 0.3; kill $(pidof qemu-system-arm) 2>/dev/null; sleep 0.5; grep -m1 -E 'RESULT|FATAL|Fault|fault' /tmp/o | tr -d '\r' | cut -c1-120; }
for c in "$@"; do
  rm -rf /tmp/b; west build -b mps2/an385 -d /tmp/b /ovh/app -- -DEXTRA_CONF_FILE=/ovh/app/conf/$c.conf > /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "ROW|$c|BUILD_FAIL|$(grep -m1 -iE 'error|warning: .*(STACK_CAN|UBSAN|unsatisfied)' /tmp/build.log | cut -c1-140)"; continue; fi
  s=$($SZ /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print $1"|"$2"|"$3}')
  for i in 1 2 3; do r[$i]=$(run_once); done
  echo "ROW|$c|$s|${r[1]}|same=$([ "${r[1]}" = "${r[2]}" ] && [ "${r[2]}" = "${r[3]}" ] && echo yes || echo no)"
done
