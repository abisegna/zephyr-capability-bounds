# R29: CONFIG_NET_BUF_HARDENING on Cortex-M3 (mps2/an385), Zephyr main after 4.5.0 (commit in the log), built with the SDK of
# the workspace, called through cmake and ninja (the upstream tree is outside the west workspace; modules: cmsis and cmsis_6 of the workspace). /up is the upstream tree, mounted read-only. Cost and access programs, each without and with the option, each run 3 times.
cd /work; export ZEPHYR_BASE=/up ZEPHYR_SDK_INSTALL_DIR=/opt/toolchains/zephyr-sdk-1.0.1 PYTHONDONTWRITEBYTECODE=1
SZ=/opt/toolchains/zephyr-sdk-1.0.1/gnu/arm-zephyr-eabi/bin/arm-zephyr-eabi-size
echo "TREE|$(cat /up/VERSION | tr '\n' ' ')|$(cat /up_head 2>/dev/null)"
run_once(){ : > /tmp/o; (timeout 90 ninja -C /tmp/b run > /tmp/o 2>&1 &); for k in $(seq 1 160); do grep -qaE '^(RESULT|DONE)|FATAL|Fault' /tmp/o && break; sleep 0.5; done; sleep 0.3; kill $(pidof qemu-system-arm) 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o | grep -a -E '^(RESULT|CASE|DONE|==)|FATAL|Fault' | cut -c1-330; }
for app in cost access; do for h in off on; do
  x=""; [ $h = on ] && x="-DEXTRA_CONF_FILE=/hard/hardening.conf"
  rm -rf /tmp/b; cmake -GNinja -B /tmp/b -S /hard/$app -DBOARD=mps2/an385 "-DZEPHYR_MODULES=/work/modules/hal/cmsis;/work/modules/hal/cmsis_6" $x > /tmp/build.log 2>&1; ninja -C /tmp/b >> /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$app|$h"; grep -m8 -iE ' error|Error|not found' /tmp/build.log | cut -c1-240; continue; fi
  echo "IMAGE|$app|$h|$($SZ /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print $1"|"$2"|"$3}')|$(grep -c '^CONFIG_NET_BUF_HARDENING=y' /tmp/b/zephyr/.config)"
  for i in 1 2 3; do run_once > /tmp/r$i; done
  echo "RUNS|$app|$h|same=$(cmp -s /tmp/r1 /tmp/r2 && cmp -s /tmp/r2 /tmp/r3 && echo yes || echo no)"; cat /tmp/r1
done; done
