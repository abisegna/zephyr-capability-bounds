# R29: the RISC-V comparison of run_riscv.sh repeated with the standard build closer to the pure-capability one:
#   base      the two builds as in run_riscv.sh (standard: rv..imac, byte-loop memcpy; pure-capability: no compressed instructions, capability-sized memcpy)
#   noc       standard build without compressed instructions (-march=rv..ima appended to C, assembler and linker flags)
#   noc_word  as noc, and memcpy with word-sized copies (CONFIG_MINIMAL_LIBC_OPTIMIZE_STRING_FOR_SIZE=n)
# Each image is run 3 times. Columns as in run_riscv.sh, plus the architecture flag in effect and the count of 16-bit instructions.
source /run_cheri/cheri_env.sh
B=/opt/cheri/llvm-cheri-codasip/build/bin
run_once(){ : > /tmp/o; (timeout 60 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 100); do grep -qE 'RESULT|FATAL|Fault|fault' /tmp/o && break; sleep 0.5; done; sleep 0.3; kill $(pidof qemu-system-riscv64cheri qemu-system-riscv32cheri) 2>/dev/null; sleep 0.5; grep -m1 -E 'RESULT|FATAL|Fault|fault' /tmp/o | tr -d '\r' | cut -c1-120; }
one(){ # board variant
  b=$1; v=$2; x="-DEXTRA_CONF_FILE=/ovh/app/conf/riscv.conf"; fl=""
  case $b in *64*) m=rv64ima;; *) m=rv32ima;; esac
  [ $v = noc_word ] && x="-DEXTRA_CONF_FILE=/ovh/app/conf/riscv.conf;/ovh/app/conf/wordcopy.conf"
  rm -rf /tmp/b
  if [ $v = base ]; then west build -b $b -d /tmp/b /ovh/app -- "$x" > /tmp/build.log 2>&1
  else west build -b $b -d /tmp/b /ovh/app -- "$x" -DEXTRA_CFLAGS=-march=$m -DEXTRA_AFLAGS=-march=$m -DEXTRA_LDFLAGS=-march=$m > /tmp/build.log 2>&1; fi
  if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "ROW|$b|$v|BUILD_FAIL|$(grep -m1 -iE ' error|Error' /tmp/build.log | cut -c1-200)"; return; fi
  s=$($B/llvm-size /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print $1"|"$2"|"$3}')
  n16=$($B/llvm-objdump -d --no-show-raw-insn /tmp/b/zephyr/zephyr.elf | grep -cE '^ *[0-9a-f]+: +c\.'); 
  ni=$($B/llvm-objdump -d --no-show-raw-insn /tmp/b/zephyr/zephyr.elf | grep -cE '^ *[0-9a-f]+: ')
  mc=$($B/llvm-nm -S /tmp/b/zephyr/zephyr.elf | awk '$4=="memcpy"{print $2}')
  for i in 1 2 3; do r[$i]=$(run_once); done
  echo "ROW|$b|$v|$s|${r[1]}|same=$([ "${r[1]}" = "${r[2]}" ] && [ "${r[2]}" = "${r[3]}" ] && echo yes || echo no)|insn=$ni|c_insn=$n16|memcpy=0x$mc|last_march=$(grep -m1 -o -- '-march=[^ "]*' /tmp/b/compile_commands.json | tr '\n' ' ')$(grep -m1 -o -- 'main.c.obj.*' /tmp/b/compile_commands.json >/dev/null; grep -o -- '-march=[a-z0-9_]*' /tmp/b/compile_commands.json | sort | uniq -c | tr '\n' ' ')"
}
for b in qemu_riscv64cheri qemu_riscv32cheri; do one $b base; one $b noc; one $b noc_word; one ${b}_zcheripurecap base; done
