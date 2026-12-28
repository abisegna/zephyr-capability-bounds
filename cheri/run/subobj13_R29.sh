# R29: the 13 sub-object advisories (26 cases) on the pure-capability board with each sub-object bounds mode of CHERI LLVM.
source /run_cheri/cheri_env.sh
B=qemu_riscv64cheri_zcheripurecap
for M in conservative subobject-safe aggressive very-aggressive; do
  echo "################ subobj13, -cheri-bounds=$M ################"
  rm -rf /tmp/b; SUBOBJ=$M west build -p always -b $B -d /tmp/b /run_cheri/samples/subobj13_R29 > /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$M"; grep -m12 -E 'error|Error' /tmp/build.log | cut -c1-300; continue; fi
  grep -c -- "-cheri-bounds=$M" /tmp/b/compile_commands.json | sed "s/^/FLAGGED_COMMANDS|$M|/"
  for r in 1 2; do echo "RUN|$M|$r"; timeout 60 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^(CASE|LAYOUT|DONE|==)'; done
done
