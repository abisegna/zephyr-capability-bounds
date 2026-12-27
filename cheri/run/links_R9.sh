# R9: net_buf_add_mem on pools of 3 x 64 and 1 x 125, pure-capability board, as is and with per-buffer bounds, twice each.
source /run_cheri/cheri_env.sh
NM=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-nm; OD=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-objdump
B=qemu_riscv64cheri_zcheripurecap
for mode in asis bounds; do
  if [ $mode = bounds ]; then export NETBUF_BOUNDS=1; else unset NETBUF_BOUNDS; fi
  echo "################ netbuf_links_R9 ($B, $mode) ################"
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b /run_cheri/samples/netbuf_links_R9 > /tmp/build.log 2>&1
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$mode"; grep -m12 -E 'error|Error' /tmp/build.log | cut -c1-300; continue; fi
  echo "FLAG|$mode|$(grep -c 'NETBUF_CHERI_BOUNDS' /tmp/b/compile_commands.json 2>/dev/null)"
  : > /tmp/o
  for r in 1 2; do echo "RUN|$mode|$r" >> /tmp/o; timeout 40 west build -d /tmp/b -t run 2>&1 | tr -d '\r' | grep -a -E '^(CASE|DONE|==)' >> /tmp/o; done
  cat /tmp/o
  $NM -n --defined-only /tmp/b/zephyr/zephyr.elf | awk -v b=$mode '$2 ~ /^[tT]$/ {print "NM|" b "|" $1 "|" $3}'
  for a in $(grep -a '^CASE|' /tmp/o | grep -o 'mepc=[0-9a-f]*' | cut -d= -f2 | sort -u); do [ "$a" = 0 ] && continue; $OD -d --no-show-raw-insn --start-address=0x$a --stop-address=$((0x$a + 4)) /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E "^\s*[0-9a-f]+:" | head -1 | sed "s/^/INSN|$mode|/"; done
done
