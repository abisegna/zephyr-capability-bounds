cd ~/zephyrproject
source .venv/bin/activate
export ZEPHYR_TOOLCHAIN_VARIANT=llvm-cheri LLVM_CHERI_TOOLCHAIN_PATH=/opt/cheri/llvm-cheri-codasip/build QEMU_BIN_PATH=/opt/cheri/qemu-codasip/build
[ -d .west ] || west init -l zephyr >/dev/null 2>&1
export ZEPHYR_BASE=~/zephyrproject/zephyr
