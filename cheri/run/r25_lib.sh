# Helpers of the R25 runners. run_once <seconds>: run the image in /tmp/b in the emulator until it prints DONE or END, or for <seconds>.
source /run_cheri/cheri_env.sh
B=qemu_riscv64cheri_zcheripurecap
BIN=/opt/cheri/llvm-cheri-codasip/build/bin
run_once(){ : > /tmp/o; (timeout $1 west build -d /tmp/b -t run > /tmp/o 2>&1 &); for k in $(seq 1 $((2 * $1))); do grep -qa -E '^(DONE|END)' /tmp/o && break; sleep 0.5; done; sleep 0.3
  pkill -f qemu-system-riscv64cheri 2>/dev/null; sleep 0.5; tr -d '\r' < /tmp/o | grep -a -E '^[A-Z0-9]+\|' | cut -c1-400; }
build(){ rm -rf /tmp/b; west build -b $B -d /tmp/b /run_cheri/samples/$1 -- "${@:2}" > /tmp/build.log 2>&1; [ -f /tmp/b/zephyr/zephyr.elf ]; }
