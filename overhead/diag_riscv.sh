source /run_cheri/cheri_env.sh
B=/opt/cheri/llvm-cheri-codasip/build/bin
for b in qemu_riscv64cheri qemu_riscv64cheri_zcheripurecap; do
  west build -b $b -d /tmp/$b /ovh/app -- -DEXTRA_CONF_FILE=/ovh/app/conf/riscv.conf > /tmp/$b.log 2>&1
  echo "== $b sections"; $B/llvm-size -A /tmp/$b/zephyr/zephyr.elf | awk '$2>300 && $1!~/debug|comment|symtab|strtab/ {printf "  %-24s %d\n",$1,$2}'
  echo "== $b top text symbols"; $B/llvm-nm --size-sort -S /tmp/$b/zephyr/zephyr.elf | grep -i ' t ' | tail -8 | awk '{printf "  %d %s\n", strtonum("0x"$2), $4}'
  echo "== $b work_once / memcpy"; $B/llvm-nm -S /tmp/$b/zephyr/zephyr.elf | grep -E ' (work_once|memcpy|w_compute|z_impl_k_sem_take|z_impl_k_sem_give)$' | awk '{printf "  %d %s\n", strtonum("0x"$2), $4}'
  grep -E "^CONFIG_(SIZE_OPT|SPEED_OPT|NO_OPT|DEBUG_OPT|COMPILER_OPT|MINIMAL_LIBC|PICOLIBC|ASSERT|STACK_SENTINEL|RISCV_PMP|LTO|THREAD_LOCAL|FPU|RISCV_ISA_EXT_[A-Z]+|COMPRESSED)" /tmp/$b/zephyr/.config | sort | tr '\n' ' '; echo
done
echo "== diff .config"; diff <(grep '^CONFIG' /tmp/qemu_riscv64cheri/zephyr/.config | sort) <(grep '^CONFIG' /tmp/qemu_riscv64cheri_zcheripurecap/zephyr/.config | sort) | grep '^[<>]' | head -50
echo "== flags"; for b in qemu_riscv64cheri qemu_riscv64cheri_zcheripurecap; do grep -m1 "main.c" /tmp/$b/compile_commands.json | tr ' ' '\n' | grep -E "^-(O|march|mabi|mcmodel|mno|mrelax|f(no-)?(inline|builtin|stack))" | sort -u | tr '\n' ' '; echo; done
