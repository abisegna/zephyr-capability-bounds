source /run_cheri/cheri_env.sh
B=/opt/cheri/llvm-cheri-codasip/build/bin
for b in qemu_riscv64cheri qemu_riscv64cheri_zcheripurecap; do
  west build -b $b -d /tmp/$b /ovh/app -- -DEXTRA_CONF_FILE=/ovh/app/conf/riscv.conf > /tmp/$b.log 2>&1
  $B/llvm-objdump -d --no-show-raw-insn /tmp/$b/zephyr/zephyr.elf > /tmp/$b.dis
  python3 - /tmp/$b.dis $b <<'PY'
import re, sys
d = open(sys.argv[1]).read(); print('==', sys.argv[2])
for fn in ('work_once', 'w_compute', 'memcpy', 'z_impl_k_sem_take', 'z_impl_k_sem_give', 'arch_swap', '__swap', 'z_riscv_switch'):
    m = re.search(r'^[0-9a-f]+ <%s>:\n(.*?)(?=^\s*$)' % re.escape(fn), d, re.S | re.M)
    if not m: print('  %-20s assente' % fn); continue
    ins = [l for l in m.group(1).split('\n') if l.strip()]
    calls = sorted(set(re.findall(r'<([A-Za-z_0-9]+)>', '\n'.join(i for i in ins if re.search(r'\b(jal|jalr|call|cjal|cjalr)\b', i)))))
    print('  %-20s %3d istruzioni, chiama: %s' % (fn, len(ins), ', '.join(calls) or '-'))
PY
done
