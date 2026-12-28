# R27: builds newlib, compiler-rt builtins and the CHERI FreeRTOS demo (RISC-V-Generic, QEMU virt, pure-capability) with cheribuild
# (branch freertos-hmka2-merge), inside the image ctsrd/cheri-sdk (linux/amd64), as user cheri. Sources are under /work:
# cheribuild, freertos (CTSRD-CHERI/FreeRTOS, branch hmka2, demo at master), newlib (CTSRD-CHERI/newlib), llvm-project (compiler-rt of the SDK commit).
# Preparation that we did by hand, on the host and in the container (not repeated by this script):
#   host: git clone of the four repositories at the commits listed by freertos_R27.sh (SRC lines of freertos_R27.log); in freertos, submodules
#         FreeRTOS/Source, FreeRTOS/Demo/RISC-V-Generic (checked out at master), FreeRTOS-Plus/Source/FreeRTOS-Plus-TCP, FreeRTOS-Labs and, inside it,
#         FreeRTOS-Labs/Source/FreeRTOS-libcheri and FreeRTOS-libvirtio; patch cheri/patches/cheribuild_no_relax_R27.diff applied to cheribuild
#   container: docker run -d --name freertos_r27 --platform linux/amd64 -u root -v <sources>:/work ctsrd/cheri-sdk:latest sleep 86400
#         (image digest sha256:4d6b26c22bb182a886d40ecc6aea330d6171835e5ec74f3183acb25b0e1cd19b); apt-get install gcc g++ texinfo cmake file bsdmainutils;
#         ln -s /usr/bin/python3 /usr/bin/python (the waf script of the demo calls python); chown of /opt/cheri/output and /work/build to the user cheri;
#         this script copied to /tmp/fb.sh and the folder freertos_netbuf_R27 to /run_cheri/
#   The third-party sources and the build tree (about 650 MB) are not in the archive.
# Usage inside the container: bash /run_cheri/freertos_build_R27.sh <step> ; steps: newlib, rt, blinky, netbuf
set -o pipefail
CB="python3 /work/cheribuild/cheribuild.py --source-root /work --output-root /opt/cheri/output --build-root /work/build --skip-update"
SYS=/opt/cheri/output/sdk/baremetal/baremetal-newlib-riscv64-purecap/riscv64-unknown-elf
DEMO=/work/freertos/FreeRTOS/Demo/RISC-V-Generic
case "$1" in
newlib) $CB newlib-baremetal-riscv64-purecap 2>&1 | tail -40; ls -la $SYS/lib/libc.a ;;
rt) $CB compiler-rt-builtins-baremetal-newlib-riscv64-purecap 2>&1 | tail -40; ls -la $SYS/lib/libclang_rt.builtins-riscv64.a ;;
blinky) $CB freertos-baremetal-newlib-riscv64-purecap --freertos/prog main_blinky --freertos/platform qemu_virt 2>&1 | tail -60; ls -la $SYS/FreeRTOS/Demo/bin/ ;;
netbuf) rm -rf $DEMO/demo/netbuf_R27; mkdir -p $DEMO/demo/netbuf_R27; cp /run_cheri/freertos_netbuf_R27/wscript /run_cheri/freertos_netbuf_R27/main_netbuf.c $DEMO/demo/netbuf_R27/
  cd $DEMO && ./waf -t $DEMO -o /work/build/freertos-netbuf-build distclean configure --prefix $SYS/FreeRTOS/Demo/ --program main_netbuf --toolchain llvm --riscv-arch rv64imacxcheri --riscv-abi l64pc128 --riscv-platform qemu_virt --program-path ./demo/netbuf_R27 --sysroot $SYS --mem-start 2147483648 --ipaddr 10.0.2.15/24 --gateway 10.0.2.2 --purecap 2>&1 | tail -25
  ./waf -t $DEMO -o /work/build/freertos-netbuf-build install -j8 2>&1 | tail -60; ls -la $SYS/FreeRTOS/Demo/bin/ ;;
esac
echo "END|freertos_build_R27|$1"
