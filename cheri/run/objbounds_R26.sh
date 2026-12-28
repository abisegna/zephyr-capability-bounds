# R26: per-object bounds for the ring buffer, the two packet buffers and contiguous blocks (flag OBJ_CHERI_BOUNDS),
# together with the per-buffer bounds of net_buf (flag NETBUF_CHERI_BOUNDS). Part A: the allocator programs of R25
# in a build with both flags (PARTA, empty to skip). Part B (SUITES): test suites of Zephyr for the changed libraries, port as is and with both flags, twice each.
source /run_cheri/r25_lib.sh
ALL="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DOBJ_CHERI_BOUNDS=1"
PARTA=${PARTA-"alloc_protect_R25 alloc_census_R25"}
SUITES=${SUITES-"tests/lib/ringbuffer tests/lib/mpsc_pbuf tests/lib/spsc_pbuf tests/lib/mem_blocks tests/lib/net_buf/buf tests/subsys/logging/log_api"}
SRC="lib/utils/ring_buffer.c lib/os/mpsc_pbuf.c lib/os/spsc_pbuf.c lib/mem_blocks/mem_blocks.c lib/net_buf/buf.c"
funcs(){ for fn in ring_buf_area_claim mpsc_pbuf_alloc spsc_pbuf_alloc sys_mem_blocks_alloc_contiguous sys_mem_blocks_alloc fixed_data_alloc; do
  $BIN/llvm-objdump -d --no-show-raw-insn --disassemble-symbols=$fn /tmp/b/zephyr/zephyr.elf 2>/dev/null | grep -E '^\s+[0-9a-f]+:' > /tmp/dis.txt
  echo "FUNC|$1|$2|$fn|bytes=$((0x0$($BIN/llvm-nm --print-size --defined-only /tmp/b/zephyr/zephyr.elf | awk -v f=$fn '$4==f{print $2}' | head -1)))|instructions=$(wc -l < /tmp/dis.txt | tr -d ' ')|bounds_instructions=$(grep -c -i -E 'scbnds|csetbounds' /tmp/dis.txt)"; done
  echo "SIZE|$1|$2|$($BIN/llvm-size /tmp/b/zephyr/zephyr.elf | tail -1 | awk '{print "text="$1"|data="$2"|bss="$3}')"; }
flags(){ for f in $SRC; do echo "FLAG|$1|$2|$f|obj=$(grep -o "\"command\": \"[^\"]*$f" /tmp/b/compile_commands.json | grep -c OBJ_CHERI_BOUNDS)|netbuf=$(grep -o "\"command\": \"[^\"]*$f" /tmp/b/compile_commands.json | grep -c NETBUF_CHERI_BOUNDS)"; done; }
echo "PART|A"
for s in $PARTA; do
  for v in as_is all_bounds; do
    if [ $v = all_bounds ]; then build $s "$ALL" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON; else build $s -DCMAKE_EXPORT_COMPILE_COMMANDS=ON; fi
    if [ ! -f /tmp/b/zephyr/zephyr.elf ]; then echo "BUILD_FAIL|$s|$v"; grep -m12 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
    flags $s $v; funcs $s $v
    for r in 1 2; do echo "PROGRAM|$s|$B|$v|run $r"; run_once 90; done
  done
done
echo "PART|B"
for t in $SUITES; do
  for v in as_is all_bounds; do
    rm -rf /tmp/b
    if [ $v = all_bounds ]; then west build -p always -b $B -d /tmp/b zephyr/$t -- "$ALL" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON > /tmp/build.log 2>&1
    else west build -p always -b $B -d /tmp/b zephyr/$t -- -DCMAKE_EXPORT_COMPILE_COMMANDS=ON > /tmp/build.log 2>&1; fi
    echo "BUILD|$t|$v|exit=$?|errors=$(grep -a -c 'error:' /tmp/build.log)"
    [ -f /tmp/b/zephyr/zephyr.elf ] || { grep -a -m6 -E 'error' /tmp/build.log | cut -c1-250; continue; }
    flags $t $v
    CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
    for r in 1 2; do
      rm -f /tmp/q.log; : > /tmp/run.txt
      ( cd /tmp/b; ulimit -f 200000; timeout 240 bash -c "$CMD -d int -D /tmp/q.log" < /dev/null > /tmp/run.txt 2>&1 & )
      for k in $(seq 1 235); do grep -qa -E 'PROJECT EXECUTION|Halting system' /tmp/run.txt && break; sleep 1; done; sleep 0.5
      pkill -f qemu-system-riscv 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/run.txt > /tmp/run2.txt
      echo "RUN|$t|$v|$r|seconds=$k|pass=$(grep -a -c ' PASS - ' /tmp/run2.txt)|fail=$(grep -a -c ' FAIL - ' /tmp/run2.txt)|skip=$(grep -a -c ' SKIP - ' /tmp/run2.txt)|fatal=$(grep -a -c -i 'FATAL' /tmp/run2.txt)|cheri_faults=$([ -f /tmp/q.log ] && grep -a -c 'cheri_fault' /tmp/q.log)|$(grep -a 'PROJECT EXECUTION' /tmp/run2.txt | tail -1)"
      grep -a -E " PASS - | FAIL - | SKIP - |FATAL|mcause|mepc|mtval|SUITE (PASS|FAIL|SKIP)|Assertion|ASSERT" /tmp/run2.txt | head -150 | cut -c1-160 | sed "s|^|OUT\|$t\|$v\|$r\||"
    done
  done
done
echo "END|objbounds_R26"
