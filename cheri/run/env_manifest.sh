# R12: records the environment of the container used for the experiments on the port. It builds and runs nothing.
# Usage: docker run --rm -v <port>:/home/user/zephyrproject/zephyr -v <archive>/cheri/run:/run_cheri:ro cheri-zephyr-west bash /run_cheri/env_manifest.sh > env_manifest_R12.log
source /run_cheri/cheri_env.sh
echo "## system"; uname -srm; grep -E '^(NAME|VERSION)=' /etc/os-release
echo "## tools"; west --version; cmake --version | head -1; ninja --version; python3 --version
$LLVM_CHERI_TOOLCHAIN_PATH/bin/clang --version | head -2
$QEMU_BIN_PATH/qemu-system-riscv64cheri --version | head -1
echo "## source checkouts under /opt/cheri (commit, if the image kept the repository)"
for d in /opt/cheri/*; do [ -d "$d/.git" ] && echo "$d $(git -C $d rev-parse HEAD 2>/dev/null) $(git -C $d remote get-url origin 2>/dev/null)" || echo "$d (no repository kept)"; done
echo "## port mounted"; git -C zephyr rev-parse HEAD; git -C zephyr describe --tags 2>/dev/null; git -C zephyr status --short | head
echo "## west projects of the manifest of the port (name, path, pinned revision, cloned in the image or not)"
west list -f '{name} {path} {revision}' 2>/dev/null | while read n p r; do echo "$n $p $r $([ -d "$p/.git" ] && git -C $p rev-parse HEAD 2>/dev/null || echo not-cloned)"; done
echo "## python packages"; pip freeze 2>/dev/null
echo "## system packages"; dpkg-query -W -f='${Package} ${Version}\n' | wc -l; dpkg-query -W -f='${Package} ${Version}\n'
