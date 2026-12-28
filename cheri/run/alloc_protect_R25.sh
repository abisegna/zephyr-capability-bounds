# R25: protection of the hand-out interfaces of the port, both builds, twice each.
source /run_cheri/r25_lib.sh
for v in as_is per_buffer_bounds; do
  X=""; [ $v = per_buffer_bounds ] && X="-DEXTRA_CFLAGS=-DNETBUF_CHERI_BOUNDS=1"
  if ! build alloc_protect_R25 $X; then echo "BUILD_FAIL|alloc_protect_R25|$v"; grep -m12 -iE 'error|undefined' /tmp/build.log | cut -c1-300; continue; fi
  for r in 1 2; do echo "PROGRAM|alloc_protect_R25|$B|$v|run $r"; run_once 90; done
done
