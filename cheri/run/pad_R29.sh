# R29: fixed pools padded to a representable length, against per-buffer bounds without padding.
# Part A: 64-bit board, three optimisation settings, two builds, twice each.
# Part B: 32-bit board, default setting, two builds, twice each.
# Part C: test suite of the buffer library with padded slots, both boards, twice each.
# Part D: cost program of the fixed allocator, per-buffer bounds and padded slots, 64-bit board, three runs each.
source /run_cheri/r25_lib.sh
NB="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"
PD="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DNETBUF_CHERI_PAD=1"
run_once(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E '^(DONE|END)' /tmp/o && break; sleep 0.5; done; sleep 0.3
  pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o | grep -a -E '^[A-Z0-9]+\|' | cut -c1-400; }
static_lines(){ # $1 = label
  echo "SIZE|$1|$($BIN/llvm-size /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print "text="$1"|data="$2"|bss="$3}')"
  $BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=fixed_data_alloc /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E '^ *[0-9a-f]+:' | sed -E 's/^ *[0-9a-f]+:[ \t]*//' > /tmp/dis.txt
  echo "FUNC|$1|fixed_data_alloc|bytes=$((0x0$($BIN/llvm-nm --print-size --defined-only /tmp/b/zephyr/zephyr.elf | awk '$4=="fixed_data_alloc"{print $2}' | head -1)))|instructions=$(wc -l < /tmp/dis.txt | tr -d ' ')|set_bounds_instructions=$(grep -c -i -E '^(scbnds|csetbounds)' /tmp/dis.txt)"
  sed "s/^/DIS|$1|/" /tmp/dis.txt | tr '\t' ' '
  $BIN/llvm-nm --print-size --defined-only /tmp/b/zephyr/zephyr.elf | awk -v l="$1" '$4 ~ /^net_buf_data_/ {printf "ARRAY|%s|%s|address=%s|bytes_hex=%s\n", l, $4, $1, $2}'
}
one(){ # $1 board, $2 setting or "default", $3 variant
  B=$1
  local X=(); [ "$2" != default ] && X+=("-DCONFIG_$2=y")
  if [ $3 = padded ]; then X+=("$PD"); else X+=("$NB"); fi
  if ! build pad_R29 "${X[@]}"; then echo "BUILD_FAIL|pad_R29|$1|$2|$3"; grep -m12 -iE 'error|undefined' /tmp/build.log | cut -c1-300; return; fi
  echo "FLAGS|$1|$2|$3|$(grep -o '"command": "[^"]*lib/net_buf/buf.c' /tmp/b/compile_commands.json | grep -o -E ' -O[0-9sgz]+| -DNETBUF_CHERI_[A-Z]+=1' | sort -u | tr -d '\n')"
  static_lines "$1|$2|$3"
  for r in 1 2; do echo "PROGRAM|pad_R29|$1|$2|$3|run $r"; run_once 240; done
}
echo "PART|A"
for o in SIZE_OPTIMIZATIONS SPEED_OPTIMIZATIONS DEBUG_OPTIMIZATIONS; do for v in per_buffer_bounds padded; do one qemu_riscv64cheri_zcheripurecap $o $v; done; done
echo "PART|B"
for v in per_buffer_bounds padded; do one qemu_riscv32cheri_zcheripurecap default $v; done
echo "PART|C"
for B in qemu_riscv64cheri_zcheripurecap qemu_riscv32cheri_zcheripurecap; do
  t=tests/lib/net_buf/buf
  rm -rf /tmp/b; west build -p always -b $B -d /tmp/b zephyr/$t -- "$PD" > /tmp/build.log 2>&1
  echo "BUILD|$t|$B|padded|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)"
  [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -a -m6 -E 'error' /tmp/build.log | cut -c1-250; continue; }
  CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
  for r in 1 2; do
    rm -f /tmp/q.log; : > /tmp/run.txt
    ( cd /tmp/b; ulimit -f 200000; timeout 240 bash -c "$CMD -d int -D /tmp/q.log" < /dev/null > /tmp/run.txt 2>&1 & )
    for k in $(seq 1 235); do grep -qa -E 'PROJECT EXECUTION|Halting system' /tmp/run.txt && break; sleep 1; done; sleep 0.5
    pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/run.txt > /tmp/run2.txt
    echo "RUN|$t|$B|padded|$r|pass=$(grep -a -c ' PASS - ' /tmp/run2.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/run2.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/run2.txt)|fatal=$(grep -a -c -i 'FATAL' /tmp/run2.txt)|cheri_faults=$([ -f /tmp/q.log ] && grep -a -c 'cheri_fault' /tmp/q.log)|$(grep -a 'PROJECT EXECUTION' /tmp/run2.txt | tail -1)"
    grep -a -E " PASS - | FAIL - | SKIP - " /tmp/run2.txt | cut -c1-120 | sed "s|^|OUT\|$B\|$r\||"
  done
done
echo "PART|D"
B=qemu_riscv64cheri_zcheripurecap
for slot in 64 1500; do
  for v in per_buffer_bounds padded; do
    export SLOT=$slot NETBUF_BOUNDS=1
    rm -rf /tmp/b
    if [ $v = padded ]; then west build -b $B -d /tmp/b /run_cheri/samples/netbuf_cost -- "$PD" > /tmp/build.log 2>&1; else west build -b $B -d /tmp/b /run_cheri/samples/netbuf_cost > /tmp/build.log 2>&1; fi
    [ -f /tmp/b/zephyr/zephyr.elf ] || { echo "BUILD_FAIL|netbuf_cost|$slot|$v"; grep -m6 -iE 'error' /tmp/build.log | cut -c1-250; continue; }
    static_lines "cost|$slot|$v" | grep -E '^(SIZE|FUNC)'
    for r in 1 2 3; do
      : > /tmp/o; (timeout 60 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 100); do grep -qaE 'CHECK|FATAL|Fault|fault' /tmp/o && break; sleep 0.5; done; sleep 0.3
      pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5
      tr -d '\r' < /tmp/o | grep -a -E '^(SLOT|RESULT|CHECK|PHASE|COST)|FATAL|ault' | cut -c1-300 | sed "s/^/COSTRUN|$slot|$v|$r|/"
    done
  done
done
echo "END|pad_R29"
