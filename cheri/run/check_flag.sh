source /run_cheri/cheri_env.sh
west build -p always -b qemu_riscv64cheri_zcheripurecap -d /tmp/b zephyr/tests/lib/net_buf/buf -- -DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1 -DCMAKE_EXPORT_COMPILE_COMMANDS=ON >/dev/null 2>&1
echo "FLAG_IN_BUF_C=$(grep -c 'NETBUF_CHERI_BOUNDS.*lib/net_buf/buf.c\|lib/net_buf/buf.c.*NETBUF_CHERI_BOUNDS' /tmp/b/compile_commands.json)"
grep -o '"command": "[^"]*lib/net_buf/buf.c[^"]*"' /tmp/b/compile_commands.json | grep -o "\-DNETBUF[A-Z_=0-9]*" | head -2
