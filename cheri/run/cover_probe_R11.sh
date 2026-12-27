#!/bin/bash
# R11 diagnostic: format of the execution trace of the emulator, to count the entries of fixed_data_alloc.
source /run_cheri/cheri_env.sh
NM=/opt/cheri/llvm-cheri-codasip/build/bin/llvm-nm
rm -rf /tmp/b; west build -p always -b qemu_riscv64cheri_zcheripurecap -d /tmp/b zephyr/tests/net/udp -- -DEXTRA_CONF_FILE=/run_cheri/traffic_stacks.conf -DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 > /tmp/build.log 2>&1; echo "BUILD|$?"
A=$($NM --defined-only /tmp/b/zephyr/zephyr.elf | awk '$3=="fixed_data_alloc" {print $1}' | head -1); echo "ADDR|$A"
$NM --defined-only /tmp/b/zephyr/zephyr.elf | grep -i "fixed_data\|net_buf_alloc_len\|mem_pool_data_alloc\|net_pkt_alloc_buffer$" | head -8
CMD=$(ninja -C /tmp/b -t commands run | grep -a 'qemu-system' | tail -1 | sed 's/^.*&& *//')
cd /tmp/b; ( timeout 25 bash -c "$CMD -d exec,nochain -D /tmp/x.log" < /dev/null > /tmp/run.raw 2>&1 ) ; cd /
ls -la /tmp/x.log | awk '{print "TRACE_BYTES|" $5}'; wc -l < /tmp/x.log | awk '{print "TRACE_LINES|" $1}'
sed -n '1,4p;2000,2003p' /tmp/x.log | cut -c1-200 | awk '{print "SAMPLE|" $0}'
S=$(echo $A | sed 's/^0*//'); echo "SHORT|$S"
echo "COUNT_slashes|$(grep -a -c "/$A/" /tmp/x.log)"; echo "COUNT_short|$(grep -a -c -i "$S" /tmp/x.log)"; grep -a -i -m3 "$S" /tmp/x.log | cut -c1-200 | awk '{print "HIT|" $0}'
grep -a -c "PASS - " /tmp/run.raw | awk '{print "PASSLINES|" $1}'
