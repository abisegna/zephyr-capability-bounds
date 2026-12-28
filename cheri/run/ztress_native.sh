# Build tests/lib/spsc_pbuf of the mounted Zephyr tree for native_sim with the address sanitizer and run it once.
cd /home/user/zephyrproject
source .venv/bin/activate
[ -d .west ] || west init -l zephyr >/dev/null 2>&1
export ZEPHYR_BASE=/home/user/zephyrproject/zephyr ZEPHYR_TOOLCHAIN_VARIANT=host
echo "TOOLS|gcc=$(gcc --version 2>/dev/null | head -1)|west=$(west --version 2>/dev/null)|arch=$(uname -m)"
rm -rf /tmp/bn
pip install -q -r zephyr/scripts/requirements-base.txt > /tmp/pip.log 2>&1; echo "PIP|exit=$?|$(tail -1 /tmp/pip.log | cut -c1-150)"
west build -b native_sim/native/64 -d /tmp/bn zephyr/tests/lib/spsc_pbuf -- -DCONFIG_ASAN=y -DZEPHYR_MODULES= > /tmp/build.log 2>&1
echo "BUILD|exit=$?|exe=$(ls /tmp/bn/zephyr/zephyr.exe 2>/dev/null | wc -l)"
if [ -f /tmp/bn/zephyr/zephyr.exe ]; then
  timeout 300 /tmp/bn/zephyr/zephyr.exe > /tmp/out.txt 2>&1; echo "RUN|exit=$?"
  tr '\r' '\n' < /tmp/out.txt > /tmp/o2.txt
  grep -a -E '^(START|PASS| PASS| FAIL| SKIP|SUITE|PROJECT)|ERROR: AddressSanitizer|SUMMARY|#[0-4] |is located|^(READ|WRITE) of size' /tmp/o2.txt | cut -c1-200 | head -60
else grep -iE 'error|fatal|No module|not found' /tmp/build.log | head -15 | cut -c1-250; tail -5 /tmp/build.log | cut -c1-250; fi
echo "END|native"
