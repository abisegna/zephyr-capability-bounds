source /run_cheri/cheri_env.sh
SZ=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-size
B=qemu_riscv64cheri_zcheripurecap
run_once(){ : > /tmp/o; (timeout 60 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 100); do grep -qE 'CHECK|FATAL|Fault|fault' /tmp/o && break; sleep 0.5; done; sleep 0.3; kill $(pidof qemu-system-riscv64cheri) 2>/dev/null; sleep 0.5; grep -a -E '^SLOT|RESULT|CHECK|FATAL|Fault|fault|mcause' /tmp/o | tr -d '\r' | cut -c1-400; }
for slot in "$@"; do
  for mode in asis bounds; do
    if [ $mode = bounds ]; then export NETBUF_BOUNDS=1; else unset NETBUF_BOUNDS; fi
    export SLOT=$slot
    rm -rf /tmp/b; west build -b $B -d /tmp/b /run_cheri/samples/netbuf_cost > /tmp/build.log 2>&1
    if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "ROW|$slot|$mode|BUILD_FAIL|$(grep -m1 -iE ' error|Error' /tmp/build.log | cut -c1-200)"; continue; fi
    echo "SIZE|$slot|$mode|$($SZ /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print "text="$1"|data="$2"|bss="$3}')"
    echo "SECT|$slot|$mode|$($SZ -A /tmp/b/zephyr/zephyr.elf | awk '$1=="text"||$1=="rodata"||$1=="__cap_relocs"||$1=="noinit"{printf "%s=%s ",$1,$2}')"
    OD=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-objdump; $OD -d --no-show-raw-insn --disassemble-symbols=fixed_data_alloc /tmp/b/zephyr/zephyr.elf 2>&1 | grep -E "^\s+[0-9a-f]+:" | sed "s/^ *[0-9a-f]*:\s*//" | sed "s/^/DIS|$slot|$mode|/"
    r1=$(run_once); r2=$(run_once); r3=$(run_once)
    echo "$r1" | sed "s/^/RUN|$mode|/"
    echo "SAME|$slot|$mode|$([ "$r1" = "$r2" ] && [ "$r2" = "$r3" ] && echo yes || echo no)"
  done
done
