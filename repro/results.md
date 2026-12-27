# Riproduzione CVE in emulazione (26 dic 2026)

Ambiente: Docker ubuntu:24.04 linux/arm64, Zephyr SDK 1.0.1 (arm-zephyr-eabi), west 1.5.0, QEMU. Immagine `zephyr-min:4.4` 3,2 GB.
Smoke test: ASan su native_sim/native/64 compila+linka; UBSan su mps2/an385 compila (QEMU Cortex-M3). OK.

Harness ASan fedeli alle righe v4.4.0, gcc -fsanitize=address -D_FORTIFY_SOURCE=0, timeout 10s.

| CVE | classe pilota | vulnerabile | fixed | combacia |
|---|---|---|---|---|
| 2026-10657 mDNS memcmp over-read | spaziale (read) | ASan heap-overflow READ | pulito | si |
| 2026-76788 OSDP memcpy | spaziale (write) | ASan stack-overflow WRITE | pulito | si |
| 2026-10848 OCPP strncpy+strchr | spaziale (read) | ASan heap-overflow READ | pulito | si |

Esito: 3/3 giudizi statici "spaziale" confermati dall'esecuzione; il fix azzera l'abort in tutti e 3.
Nota OSDP: con _FORTIFY_SOURCE attivo lo scarto lo prende prima __memcpy_chk, con stack canary il canary a fine funzione. Difesa in profondita' coerente con la tesi.
