# R11: protocol suites of the network stack that exchange packets (loopback or dummy interface) on the emulated boards.
# Usage (environment): TESTS="tests/net/socket/udp ..." CFGS="purecap:asis purecap:bounds integer:asis" RUNS=2 T=120 CONF=/run_cheri/traffic_stacks.conf COVER=1
# Per run: distinct test names that passed/failed/were skipped, the SUITE lines, the first fatal error, CHERI exceptions in the QEMU log.
# COVER=1: one more run with the QEMU execution trace (-d exec,nochain), counting the translation blocks executed in fixed_data_alloc, the modified routine
# (COVER_T: its time limit). The trace of this emulator names the function of each block and not its address. The routine has no branch
# (branches_in_function=0), so it is one block and each block executed is one call.
# PATCH_TEST, PATCH_FILE, PATCH_SED: the named suite is built from a copy with one sed substitution in one of its files (R11c).
# POOL256=1: tests/net/net_pkt is built from a copy with the pool of one test at 256 bytes (the adapted suite of R10).
source /run_cheri/cheri_env.sh
NM=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-nm
pre() { awk -v p="$1" '{print p $0}'; }
RUNS=${RUNS:-2}; T=${T:-120}; CONF=${CONF:-/run_cheri/traffic_stacks.conf}
runq() { # $1 extra qemu args, output in /tmp/run.txt; stops when the suite ends, the system halts, or after T seconds
  rm -f /tmp/run.txt /tmp/run.raw /tmp/b/qemu.pid; ( cd /tmp/b; timeout $((T+20)) bash -c "$CMD $1" < /dev/null > /tmp/run.raw 2>&1 ) &   # the emulator writes the console to the file directly: no pipe, no buffering
  local i=0; while [ $i -lt $T ]; do sleep 1; i=$((i+1)); grep -a -q 'PROJECT EXECUTION\|Halting system' /tmp/run.raw 2>/dev/null && break; done
  sleep 1; [ -f /tmp/b/qemu.pid ] && kill $(cat /tmp/b/qemu.pid) 2>/dev/null; wait 2>/dev/null; echo $i > /tmp/secs; tr -d '\r' < /tmp/run.raw > /tmp/run.txt
}
echo "ENV|clang|$($LLVM_CHERI_TOOLCHAIN_PATH/bin/clang --version | head -1)"; echo "ENV|qemu|$($QEMU_BIN_PATH/qemu-system-riscv64cheri --version | head -1)"; echo "ENV|zephyr|$(git -C zephyr rev-parse HEAD) $(git -C zephyr status --short | tr '\n' ' ')"
for t in $TESTS; do for cfg in $CFGS; do
  bd=${cfg%%:*}; mode=${cfg##*:}; if [ $bd = purecap ]; then B=qemu_riscv64cheri_zcheripurecap; else B=qemu_riscv64cheri; fi
  X=""; [ $mode = bounds ] && X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"
  SRC=zephyr/$t
  if [ "$POOL256" = 1 ] && [ "$t" = tests/net/net_pkt ]; then   # the adapted packet suite of R10: a copy of the test with the pool of one test at 256 bytes
    rm -rf /tmp/net_pkt_p; cp -r zephyr/tests/net/net_pkt /tmp/net_pkt_p
    sed -i 's/NET_BUF_POOL_VAR_DEFINE(test_net_pkt_headroom_copy_pool, 2, 128, 4, NULL);/NET_BUF_POOL_VAR_DEFINE(test_net_pkt_headroom_copy_pool, 2, 256, 4, NULL);/' /tmp/net_pkt_p/src/main.c
    diff -r zephyr/tests/net/net_pkt /tmp/net_pkt_p | pre "PATCH|$t|"; SRC=/tmp/net_pkt_p
  fi
  if [ -n "$PATCH_SED" ] && [ "$t" = "$PATCH_TEST" ]; then   # a copy of the test with one substitution in its source (the source tree is unchanged)
    PR=${PATCH_ROOT:-$t}; rm -rf /tmp/root_p; cp -r zephyr/$PR /tmp/root_p; SRC=/tmp/root_p${t#$PR}   # PATCH_ROOT: the folder to copy when the test includes files of its parent
    sed -i "$PATCH_SED" $SRC/$PATCH_FILE; diff -r zephyr/$PR /tmp/root_p | pre "PATCH|$t|"
  fi
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b $SRC -- -DEXTRA_CONF_FILE="$CONF" $X $EXTRA > /tmp/build.log 2>&1
  echo "BUILD|$t|$bd|$mode|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)|flag=$(grep -c 'NETBUF_CHERI_BOUNDS' /tmp/b/compile_commands.json 2>/dev/null)"
  [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -a -A3 -m6 '^warning: ' /tmp/build.log | cut -c1-260 | pre "KCONFIG|$t|$bd|$mode|"; grep -a -m12 -E 'error|Error|FAILED|undefined|warning: .*(aborting|unsatisfied)' /tmp/build.log | cut -c1-260 | pre "BUILDERR|$t|$bd|$mode|"; continue; }
  grep -E '^CONFIG_(NET_BUF_FIXED_DATA_SIZE|NET_BUF_VARIABLE_DATA_SIZE|NET_BUF_DATA_SIZE|NET_BUF_RX_COUNT|NET_BUF_TX_COUNT|USERSPACE|NET_LOOPBACK|NET_TCP|NET_UDP|HEAP_MEM_POOL_SIZE)=' /tmp/b/zephyr/.config | tr '\n' ' ' | pre "CFG|$t|$bd|$mode|"; echo
  CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
  for r in $(seq 1 $RUNS); do
    rm -f /tmp/q.log; ( ulimit -f 200000; runq "-d int -D /tmp/q.log" )
    echo "RUN|$t|$bd|$mode|$r|secs=$(cat /tmp/secs)|passed=$(grep -a '^ PASS - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|failed=$(grep -a '^ FAIL - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|skipped=$(grep -a '^ SKIP - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|started=$(grep -a '^START - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|fatal=$(grep -a -c 'ZEPHYR FATAL' /tmp/run.txt)|cheri_faults=$(grep -a -c 'cheri_fault' /tmp/q.log 2>/dev/null)|$(grep -a 'PROJECT EXECUTION' /tmp/run.txt | tail -1)"
    grep -a 'SUITE ' /tmp/run.txt | cut -c1-200 | pre "SUITE|$t|$bd|$mode|$r|"
    grep -a ' FAIL - \| SKIP - ' /tmp/run.txt | cut -c1-120 | pre "NOTPASS|$t|$bd|$mode|$r|"
    grep -a -m1 -B48 -A4 'ZEPHYR FATAL' /tmp/run.txt | grep -a -E 'START|mcause|mtval|mepc|FATAL|Current thread|Assertion|ASSERT|E: [a-z_]+\(' | cut -c1-200 | pre "FATAL|$t|$bd|$mode|$r|"
    PC=$(grep -a -m1 -E 'mepcc?: ' /tmp/run.txt | sed 's/.*mepcc*: *//' | tr -d ' \r'); if [ -n "$PC" ]; then $NM -n --defined-only /tmp/b/zephyr/zephyr.elf > /tmp/nm2.txt; python3 -c "import sys; pc=int(sys.argv[1],16); best=None
for l in open('/tmp/nm2.txt'):
    p=l.split()
    if len(p)==3 and p[1] in 'tTwW' and int(p[0],16)<=pc: best=(int(p[0],16),p[2])
print('mepc=%#x in %s+%#x' % (pc, best[1], pc-best[0]) if best else 'mepc=%#x: no symbol' % pc)" "$PC" | pre "FATALPC|$t|$bd|$mode|$r|"; fi
    grep -a '^ PASS - ' /tmp/run.txt | awk '{print $3}' | sort -u | tr '\n' ' ' | pre "NAMES|$t|$bd|$mode|$r|"; echo
    if grep -a -q -m1 'cheri_fault' /tmp/q.log 2>/dev/null; then   # where the first capability exception was raised: function of the program counter, object that contains the reported address
      $NM -n -S --defined-only /tmp/b/zephyr/zephyr.elf > /tmp/nm.txt; grep -a -m1 'cheri_fault' /tmp/q.log > /tmp/first.txt
      python3 - <<'PY' | pre "FIRSTEXC|$t|$bd|$mode|$r|"
import re, bisect
syms = []
for l in open('/tmp/nm.txt'):
    p = l.split()
    if len(p) == 4: syms.append((int(p[0], 16), int(p[1], 16), p[2], p[3]))
    elif len(p) == 3: syms.append((int(p[0], 16), 0, p[1], p[2]))
syms.sort(); addrs = [s[0] for s in syms]; f = open('/tmp/first.txt').read()
m = re.search(r'epc:0x([0-9a-f]+), tval:0x([0-9a-f]+)', f)
if m:
    epc, tval = int(m.group(1), 16), int(m.group(2), 16)
    i = bisect.bisect_right(addrs, epc) - 1
    while i >= 0 and syms[i][2] not in 'tTwW': i -= 1
    j = bisect.bisect_right(addrs, tval) - 1; k = min(j + 1, len(syms) - 1)
    print('epc=%#x in %s+%#x | tval=%#x | object below: %s (%#x, %d bytes) | next object: %s (%#x, %d bytes), %d bytes above the address' % (
        epc, syms[i][3], epc - syms[i][0], tval, syms[j][3], syms[j][0], syms[j][1], syms[k][3], syms[k][0], syms[k][1], syms[k][0] - tval))
PY
    fi
    [ "$TAIL" = 1 ] && tail -25 /tmp/run.txt | cut -c1-200 | pre "TAIL|$t|$bd|$mode|$r|"
  done
  if [ "$COVER" = 1 ]; then
    A=$($NM --defined-only /tmp/b/zephyr/zephyr.elf | awk '$3=="fixed_data_alloc" {print $1}' | head -1)
    if [ -n "$A" ]; then
      rm -f /tmp/q.fifo; mkfifo /tmp/q.fifo; ( grep -a -c '\] fixed_data_alloc$' /tmp/q.fifo > /tmp/cover.txt ) & T0=$T; T=${COVER_T:-$T}; runq "-d exec,nochain -D /tmp/q.fifo"; T=$T0; wait 2>/dev/null
      echo "COVER|$t|$bd|$mode|fixed_data_alloc=0x$A|blocks_executed_in_function=$(cat /tmp/cover.txt)|branches_in_function=$(/opt/cheri/llvm-cheri-codasip/build/bin/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=fixed_data_alloc /tmp/b/zephyr/zephyr.elf | grep -c -E "\s(c?j|c?jal|c?jalr|beq|bne|blt|bge|bltu|bgeu|beqz|bnez|call|tail)\s")|instructions=$(/opt/cheri/llvm-cheri-codasip/build/bin/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=fixed_data_alloc /tmp/b/zephyr/zephyr.elf | grep -c -E "^ *[0-9a-f]+:\s")|passed=$(grep -a '^ PASS - ' /tmp/run.txt | awk '{print $3}' | sort -u | wc -l)|$(grep -a 'PROJECT EXECUTION' /tmp/run.txt | tail -1)"
    else echo "COVER|$t|$bd|$mode|fixed_data_alloc not in the symbol table"; fi
  fi
done; done
echo DONE
