# R28: runs the static-scheme test on CHERI FreeRTOS (built by freertos_build_R28.sh) in the CTSRD emulator, each build twice.
# Inside the container of the image ctsrd/cheri-sdk (linux/amd64), as user cheri: bash /tmp/fr28.sh
S=/opt/cheri/output/sdk
echo "ENV|host=$(uname -m)|clang=$($S/bin/clang --version | head -1)"
echo "ENV|qemu=$($S/bin/qemu-system-riscv64cheri --version | head -1)"
for r in cheribuild freertos freertos/FreeRTOS/Source freertos/FreeRTOS/Demo/RISC-V-Generic freertos/FreeRTOS-Plus/Source/FreeRTOS-Plus-TCP; do
  echo "SRC|$r|$(git -C /work/$r rev-parse HEAD 2>/dev/null)|changed=$(git -C /work/$r status --short 2>/dev/null | grep -v '^??' | tr '\n' ' ')"; done
for v in as_assigned bounds; do E=/work/build/r28_$v.elf
  [ -f $E ] || { echo "MISSING|$v"; continue; }
  echo "IMAGE|$v|$(ls -la $E | awk '{print $5}') bytes|$(sha256sum $E | cut -c1-64)|scheme1_array=$($S/bin/llvm-nm --defined-only $E | grep -c ' xNetworkBuffers$')|scheme1_functions=$($S/bin/llvm-nm --defined-only $E | grep -c '_scheme1$')|scheme2_array=$($S/bin/llvm-nm --defined-only $E | grep -c ' xNetworkBufferDescriptors$')"
  for run in 1 2; do echo "RUN|$v|$run"
    timeout 60 $S/bin/qemu-system-riscv64cheri -M virt -m 2048 -nographic -bios $E < /dev/null 2>&1 | tr -d '\r' | grep -a -E '^[A-Z]+\|' | tee /tmp/rows28.txt; done
  for pc in $(grep -a -o 'mepc=[0-9a-f]*' /tmp/rows28.txt | cut -d= -f2 | sort -u); do [ "$pc" = 0 ] && continue
    echo "SITE|$v|$pc|$($S/bin/llvm-symbolizer --obj=$E --functions --no-inlines 0x$pc | head -1)|$($S/bin/llvm-objdump -d --no-show-raw-insn --start-address=0x$pc --stop-address=$((0x$pc + 4)) $E | grep -E '^ *[0-9a-f]+:' | head -1 | sed -E 's/^ *[0-9a-f]+:[ \t]*//' | tr '\t' ' ')"; done
done
echo "END|freertos_static_R28"
