# R29: the 25 statement cases of cases_R9 on the pure-capability board with the sub-object bounds modes of CHERI LLVM.
# Part 1: the flag on the application only. Part 2: the flag on the whole image (kernel included), to see whether it boots.
source /run_cheri/cheri_env.sh
B=qemu_riscv64cheri_zcheripurecap
for M in conservative subobject-safe aggressive very-aggressive; do
  echo "################ app only, -cheri-bounds=$M ################"
  rm -rf /tmp/b; SUBOBJ=$M west build -p always -b $B -d /tmp/b /run_cheri/samples/cases_subobj_R29 > /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$M"; grep -m12 -E 'error|Error' /tmp/build.log | cut -c1-300; continue; fi
  grep -c -- "-cheri-bounds=$M" /tmp/b/compile_commands.json | sed "s/^/FLAGGED_COMMANDS|$M|/"
  for r in 1 2; do echo "RUN|$M|$r"; timeout 40 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^(CASE|INFO|LAYOUT|DONE|==)'; done
done
for M in subobject-safe aggressive; do
  echo "################ whole image, -cheri-bounds=$M ################"
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b /run_cheri/samples/cases_R9 -- "-DEXTRA_CFLAGS=-Xclang -cheri-bounds=$M" > /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$M"; grep -m12 -E 'error|Error' /tmp/build.log | cut -c1-300; continue; fi
  grep -c -- "-cheri-bounds=$M" /tmp/b/compile_commands.json | sed "s/^/FLAGGED_COMMANDS|$M|/"
  for r in 1 2; do echo "RUN|whole-$M|$r"; timeout 40 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^(CASE|INFO|LAYOUT|DONE|==|\*\*\*|.*FATAL|.*mcause|.*Halting)' | cut -c1-240 | head -60; done
done
