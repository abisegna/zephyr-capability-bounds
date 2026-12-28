# R25: advisories outside the fixed pools that can be exercised on the board, twice each:
# adv_misc_R25 (log_filter_set of the port, CVE-2026-10682; stack array, CVE-2026-19669), adv_coap_R25 (CoAP of the port, CVE-2026-18416).
source /run_cheri/r25_lib.sh
for s in ${@:-adv_misc_R25 adv_coap_R25}; do
  if ! build $s; then echo "BUILD_FAIL|$s"; grep -m12 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
  for r in 1 2; do echo "PROGRAM|$s|$B|as_is|run $r"; run_once 60; done
done
