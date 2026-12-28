# R28 pilot: does the instruction-count plugin of the emulator print its total when the emulator is stopped with SIGTERM?
source /run_cheri/cheri_env.sh
P=/opt/cheri/qemu-codasip/build/tests/plugin/libinsn.so; B=qemu_riscv64cheri_zcheripurecap
rm -rf /tmp/b; west build -b $B -d /tmp/b zephyr/samples/hello_world > /tmp/build.log 2>&1; echo "BUILD|exit=$?"
CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//'); echo "CMD|$CMD" | cut -c1-900
for arg in "$P,inline=on" "$P,arg=inline" "$P"; do for d in 1 3; do
  rm -f /tmp/plug.log /tmp/run.raw /tmp/b/qemu.pid; ( cd /tmp/b; timeout 40 bash -c "$CMD -plugin $arg -d plugin -D /tmp/plug.log" < /dev/null > /tmp/run.raw 2>&1 ) &
  for i in $(seq 1 20); do sleep 1; grep -a -q 'Hello World' /tmp/run.raw 2>/dev/null && break; done; sleep $d
  [ -f /tmp/b/qemu.pid ] && kill $(cat /tmp/b/qemu.pid) 2>/dev/null; wait 2>/dev/null
  echo "PILOT|arg=${arg#$P}|delay=$d|hello=$(grep -a -c 'Hello World' /tmp/run.raw)|plugin_log=$(tr '\n' ' ' < /tmp/plug.log 2>/dev/null | cut -c1-200)|stderr=$(grep -a -i -m2 'plugin\|error' /tmp/run.raw | tr '\n' ' ' | cut -c1-200)"
done; done
echo "END|plugin_pilot_R28"
