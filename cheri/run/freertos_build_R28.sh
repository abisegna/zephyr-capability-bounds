# R28: builds the static-scheme test (freertos_static_R28) into the CHERI FreeRTOS demo, in the container prepared for R27
# (see freertos_build_R27.sh: image ctsrd/cheri-sdk, sources under /work, sysroot already built). As user cheri:
#   bash /tmp/fb28.sh as_assigned | bounds      ; R28_RENAME=1 in the environment selects the fallback of the wscript.
set -o pipefail
SYS=/opt/cheri/output/sdk/baremetal/baremetal-newlib-riscv64-purecap/riscv64-unknown-elf
DEMO=/work/freertos/FreeRTOS/Demo/RISC-V-Generic; TCP=/work/freertos/FreeRTOS-Plus/Source/FreeRTOS-Plus-TCP
V=$1; D=$DEMO/demo/netbufstatic_R28
rm -rf $D; mkdir -p $D; cp /run_cheri/freertos_static_R28/wscript /run_cheri/freertos_static_R28/main_netbufstatic.c $D/
cp $TCP/portable/BufferManagement/BufferAllocation_1.c $D/
echo "COPY|BufferAllocation_1.c|tree=$(sha256sum $TCP/portable/BufferManagement/BufferAllocation_1.c | cut -c1-64)|copy=$(sha256sum $D/BufferAllocation_1.c | cut -c1-64)"
[ "$V" = bounds ] && export R28_BOUNDS=1
cd $DEMO && ./waf -t $DEMO -o /work/build/freertos-netbufstatic-build distclean configure --prefix $SYS/FreeRTOS/Demo/ --program main_netbufstatic --toolchain llvm --riscv-arch rv64imacxcheri --riscv-abi l64pc128 --riscv-platform qemu_virt --program-path ./demo/netbufstatic_R28 --sysroot $SYS --mem-start 2147483648 --ipaddr 10.0.2.15/24 --gateway 10.0.2.2 --purecap 2>&1 | tail -12
rm -f $SYS/FreeRTOS/Demo/bin/RISC-V-Generic_main_netbufstatic.elf
./waf -t $DEMO -o /work/build/freertos-netbufstatic-build install -j8 2>&1 | tail -45
if [ -f $SYS/FreeRTOS/Demo/bin/RISC-V-Generic_main_netbufstatic.elf ]; then cp $SYS/FreeRTOS/Demo/bin/RISC-V-Generic_main_netbufstatic.elf /work/build/r28_$V.elf; echo "BUILT|$V|rename=${R28_RENAME-0}|$(ls -la /work/build/r28_$V.elf | awk '{print $5}') bytes"; else echo "BUILD_FAIL|$V|rename=${R28_RENAME-0}"; fi
echo "END|freertos_build_R28|$V"
