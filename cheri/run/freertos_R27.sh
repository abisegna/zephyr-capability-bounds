# R27: runs the network buffer test on CHERI FreeRTOS (built by freertos_build_R27.sh) in the CTSRD emulator, twice, and records the environment.
# Inside the container of the image ctsrd/cheri-sdk (linux/amd64), as user cheri: bash /tmp/freertos_R27.sh
S=/opt/cheri/output/sdk; B=$S/baremetal/baremetal-newlib-riscv64-purecap/riscv64-unknown-elf/FreeRTOS/Demo/bin
echo "ENV|host=$(uname -m)|clang=$($S/bin/clang --version | head -1)"
echo "ENV|qemu=$($S/bin/qemu-system-riscv64cheri --version | head -1)"
for r in cheribuild freertos freertos/FreeRTOS/Source freertos/FreeRTOS/Demo/RISC-V-Generic freertos/FreeRTOS-Plus/Source/FreeRTOS-Plus-TCP freertos/FreeRTOS-Labs freertos/FreeRTOS-Labs/FreeRTOS-Labs/Source/FreeRTOS-libcheri freertos/FreeRTOS-Labs/FreeRTOS-Labs/Source/FreeRTOS-libvirtio newlib llvm-project; do
  echo "SRC|$r|$(git -C /work/$r rev-parse HEAD 2>/dev/null)|$(git -C /work/$r remote get-url origin 2>/dev/null)|changed=$(git -C /work/$r status --short 2>/dev/null | grep -v '^??' | tr '\n' ' ')"; done
echo "IMAGE|$(ls -la $B/RISC-V-Generic_main_netbuf.elf | awk '{print $5}') bytes|$(sha256sum $B/RISC-V-Generic_main_netbuf.elf | cut -c1-64)"
grep -n "BufferAllocation_\|heap_4" /work/freertos/FreeRTOS/Demo/RISC-V-Generic/wscript | sed 's/^/WSCRIPT|/' | cut -c1-160
for run in 1 2; do echo "RUN|$run"
  timeout 40 $S/bin/qemu-system-riscv64cheri -M virt -m 2048 -nographic -bios $B/RISC-V-Generic_main_netbuf.elf < /dev/null 2>&1 | tr -d '\r' | grep -a -E '^[A-Z]+\|' ; done
for pc in 800066f4 80006756 800067b2; do echo "SITE|$pc|$($S/bin/llvm-symbolizer --obj=$B/RISC-V-Generic_main_netbuf.elf --functions --no-inlines 0x$pc | head -1)|$($S/bin/llvm-objdump -d --no-show-raw-insn --start-address=0x$pc --stop-address=$((0x$pc + 4)) $B/RISC-V-Generic_main_netbuf.elf | grep -E '^ *[0-9a-f]+:' | head -1 | sed -E 's/^ *[0-9a-f]+:[ \t]*//' | tr '\t' ' ')"; done
echo "END|freertos_R27"
