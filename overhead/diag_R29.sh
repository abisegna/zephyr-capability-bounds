# R29: architecture flags and share of 16-bit instructions of the four CHERI RISC-V builds of the benchmark.
source /run_cheri/cheri_env.sh
B=/opt/cheri/llvm-cheri-codasip/build/bin
for b in "$@"; do
  rm -rf /tmp/b; west build -b $b -d /tmp/b /ovh/app -- -DEXTRA_CONF_FILE=/ovh/app/conf/riscv.conf > /tmp/build.log 2>&1
  [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "DIAG|$b|BUILD_FAIL"; continue; }
  f=$(grep -m1 -o -- '-march=[^ "]*' /tmp/b/compile_commands.json); a=$(grep -m1 -o -- '-mabi=[^ "]*' /tmp/b/compile_commands.json)
  $B/llvm-objdump -d /tmp/b/zephyr/zephyr.elf > /tmp/d.txt 2>/dev/null
  n16=$(grep -cE '^ *[0-9a-f]+: +[0-9a-f]{4} +[a-z]' /tmp/d.txt); n32=$(grep -cE '^ *[0-9a-f]+: +[0-9a-f]{8} +[a-z]' /tmp/d.txt)
  m=$($B/llvm-nm -S /tmp/b/zephyr/zephyr.elf | awk '$4=="memcpy"{print $2}')
  echo "DIAG|$b|$f|$a|insn16=$n16|insn32=$n32|memcpy_size=0x$m|$(grep -E '^CONFIG_RISCV_ISA_EXT_C=|^CONFIG_MINIMAL_LIBC=' /tmp/b/zephyr/.config | tr '\n' ' ')"
  grep -m3 -E '^ *[0-9a-f]+: ' /tmp/d.txt | cut -c1-80
done
