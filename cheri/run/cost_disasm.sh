source /run_cheri/cheri_env.sh
BIN=/opt/cheri/llvm-cheri-codasip/build/bin
B=qemu_riscv64cheri_zcheripurecap
export SLOT=64
for mode in asis bounds; do
  if [ $mode = bounds ]; then export NETBUF_BOUNDS=1; else unset NETBUF_BOUNDS; fi
  rm -rf /tmp/b_$mode; west build -b $B -d /tmp/b_$mode /run_cheri/samples/netbuf_cost > /tmp/build_$mode.log 2>&1
  $BIN/llvm-nm --print-size --defined-only /tmp/b_$mode/zephyr/zephyr.elf | awk 'NF==4 && ($3=="t"||$3=="T"){print $4, $2}' | sort > /tmp/sym_$mode.txt
  echo "NSYM|$mode|$(wc -l < /tmp/sym_$mode.txt)"
done
join /tmp/sym_asis.txt /tmp/sym_bounds.txt | awk '$2!=$3{printf "SYMDIFF|%s|asis=0x%s|bounds=0x%s\n",$1,$2,$3}'
for s in $(join /tmp/sym_asis.txt /tmp/sym_bounds.txt | awk '$2!=$3{print $1}'); do
  for mode in asis bounds; do
    $BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=$s /tmp/b_$mode/zephyr/zephyr.elf | grep -E "^\s*[0-9a-f]+:" | sed -E "s/^\s*[0-9a-f]+:\s*//" | sed "s/^/DIS|$s|$mode|/"
  done
done
