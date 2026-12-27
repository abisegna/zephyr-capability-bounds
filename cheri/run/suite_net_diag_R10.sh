# R10: where does tests/net/net_pkt fault at boot on the pure-capability board? Same build as part B (as is, larger stacks).
# Logs the executed blocks up to the first exception and resolves them to functions; prints the symbol that contains the reported address.
source /run_cheri/cheri_env.sh
NM=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-nm; OD=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-objdump
B=qemu_riscv64cheri_zcheripurecap; T=tests/net/net_pkt
rm -rf /tmp/b; west build -p always -b $B -d /tmp/b zephyr/$T -- -DEXTRA_CONF_FILE=/run_cheri/net_pkt_stacks.conf > /tmp/build.log 2>&1; echo "BUILD|exit=$?"
CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
( ulimit -f 600000; cd /tmp/b; timeout 60 bash -c "$CMD -d exec,nochain,int -D /tmp/q.log" < /dev/null > /tmp/run.txt 2>&1 )
echo "QLOG|bytes=$(wc -c < /tmp/q.log)|console_lines=$(wc -l < /tmp/run.txt)"
$NM -n -S --defined-only /tmp/b/zephyr/zephyr.elf > /tmp/nm.txt
python3 - <<'PY'
import re, bisect, collections
syms = []
for l in open('/tmp/nm.txt'):
    p = l.split()
    if len(p) == 4: syms.append((int(p[0], 16), int(p[1], 16), p[2], p[3]))
    elif len(p) == 3: syms.append((int(p[0], 16), 0, p[1], p[2]))
syms.sort(); addrs = [s[0] for s in syms]
def fn(a, text=True):
    i = bisect.bisect_right(addrs, a) - 1
    while i >= 0 and text and syms[i][2] not in 'tTwW': i -= 1
    return '%s+%#x' % (syms[i][3], a - syms[i][0]) if i >= 0 else hex(a)
trace = []; first = None
with open('/tmp/q.log', errors='replace') as f:
    for l in f:
        if 'cheri_fault' in l or 'riscv_cpu_do_interrupt' in l:
            first = l.strip(); break
        m = re.match(r'Trace \d+: \S+ \[[0-9a-f]+/([0-9a-f]+)/', l)
        if m: trace.append(int(m.group(1), 16))
print('FIRST|' + str(first)); print('BLOCKS_BEFORE_FIRST_EXCEPTION|%d' % len(trace))
m = re.search(r'epc:0x([0-9a-f]+), tval:0x([0-9a-f]+)', first or '')
if m:
    epc, tval = int(m.group(1), 16), int(m.group(2), 16); print('EPC|%#x|%s' % (epc, fn(epc)))
    i = bisect.bisect_right(addrs, tval) - 1
    for j in range(max(0, i - 3), min(len(syms), i + 4)): print('SYM%s|%#x|size=%d|%s|%s' % ('*' if j == i else ' ', syms[j][0], syms[j][1], syms[j][2], syms[j][3]))
    print('TVAL|%#x|offset in the symbol marked *: %d' % (tval, tval - syms[i][0]))
names = [fn(a).split('+')[0] for a in trace]; seq = [n for k, n in enumerate(names) if k == 0 or names[k - 1] != n]
print('FUNCTION_CHANGES|%d' % len(seq)); print('LAST|' + ' > '.join(seq[-70:]))
print('TOP_LAST_5000|' + ', '.join('%s x%d' % kv for kv in collections.Counter(seq[-5000:]).most_common(14)))
print('FIRST_FUNCTIONS|' + ' > '.join(seq[:40]))
for s in syms:
    if 'stack' in s[3].lower() and s[1] >= 512: print('STACK|%#x|size=%d|%s' % (s[0], s[1], s[3]))
PY
echo DONE
