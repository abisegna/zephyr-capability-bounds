cd /work/repro
for cve in mdns osdp ocpp; do for v in vuln fix; do
  gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 ${cve}_${v}.c -o /tmp/${cve}_${v} 2>/tmp/cc.err || { echo "$cve $v COMPILE FAIL"; continue; }
  out=$(timeout 10 /tmp/${cve}_${v} 2>&1); rc=$?
  klass=$(echo "$out"|grep -oE 'heap-buffer-overflow|stack-buffer-overflow|global-buffer-overflow|READ of size|WRITE of size'|head -2|tr '\n' ' ')
  if echo "$out"|grep -q AddressSanitizer; then verdict="ASan ABORT [$klass]"; elif [ $rc -eq 124 ]; then verdict=TIMEOUT; else verdict="clean rc=$rc"; fi
  printf "%-5s %-5s -> %s\n" "$cve" "$v" "$verdict"
done; done
