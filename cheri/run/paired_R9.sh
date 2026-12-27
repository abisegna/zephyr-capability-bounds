# R9: statement cases on the integer and the pure-capability board, twice each, with symbols and faulting instructions.
source /run_cheri/cheri_env.sh
NM=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-nm; OD=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-objdump
for B in qemu_riscv64cheri qemu_riscv64cheri_zcheripurecap; do
  echo "################ cases_R9 ($B) ################"
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b /run_cheri/samples/cases_R9 > /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$B"; grep -m12 -E 'error|Error' /tmp/build.log | cut -c1-300; continue; fi
  : > /tmp/o
  for r in 1 2; do echo "RUN|$B|$r" >> /tmp/o; timeout 40 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^(CASE|INFO|LAYOUT|DONE|==)' >> /tmp/o; done
  cat /tmp/o
  $NM -n --defined-only /tmp/b/zephyr/zephyr.elf | awk -v b=$B '$2 ~ /^[tT]$/ {print "NM|" b "|" $1 "|" $3}'
  for a in $(grep -a '^CASE|' /tmp/o | grep -o 'mepc=[0-9a-f]*' | cut -d= -f2 | sort -u); do [ "$a" = 0 ] && continue; $OD -d --no-show-raw-insn --start-address=0x$a --stop-address=$((0x$a + 4)) /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E "^\s*[0-9a-f]+:" | head -1 | sed "s/^/INSN|$B|/"; done
done
