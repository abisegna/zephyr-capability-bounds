# adv_orig_echc_R27: CVE-2026-110173 (EC host command, hexdump of the rx buffer)

## Code and object
- `subsys/mgmt/ec_host_cmd/ec_host_cmd_handler.c:371`: `LOG_HEXDUMP_DBG(rx_data, rx_header->data_len, ...)` in the static
  `ec_host_cmd_log_request()`, `rx_data = rx_buf + 8`. It is called at line 414 by the handler thread **before** the
  `rx_status` check at line 419, so requests rejected by `verify_rx()` are dumped too.
- Faulting access: the `memcpy` of `z_log_msg_finalize()` (`subsys/logging/log_msg.c`), source = rx buffer + 8, running in
  the handler thread `ec_host_cmd` (minimal libc `memcpy`, `lib/libc/minimal/source/string/string.c`).
- Length: `struct log_msg_desc.data_len` is 12 bits, so the number of bytes copied is `data_len & 0xFFF`.
- Second defect (line 227): `uint16_t rx_valid_data_size = data_len + 8` wraps to 0 for `data_len = 0xFFF8`, so
  `verify_rx()` accepts the request. `cal_checksum()` reads 0 bytes; it never reads outside the buffer in these cases.
- Object: `static uint8_t hc_rx_buffer[256]` (line 43, `__aligned(4)`), 256 bytes in both builds.

## Entry point
Public API only: `ec_host_cmd_init()` with a backend defined in `main.c` (the simulator backend of the port needs
`SOC_POSIX`), then `ec_host_cmd_rx_notify()`. No port source is compiled into the application; the subsystem is built by
Kconfig. `main.c` writes only inside the 256 bytes.

## Observation
The faulting thread is the handler thread of the port, not the harness thread. The fatal handler of `harness.h` records the
first exception of any thread; the case function waits 2 s after the notify (join limit 5 s). `run()` resets the flag per
case. An exception aborts the handler thread, so each boot runs the two benign cases and ONE crafted case:
build three times with `-DEXTRA_CFLAGS=-DCRAFT=1`, `2`, `3` (default 1). `return` = EC result code of the response
(1 invalid command, request accepted; 13 request truncated, rejected), -1 if no response was sent.
The log thread also prints hexdumps between the rows (about 260 lines for CRAFT=3 in the integer build).

## Cases
| case | data_len, rx->len | first offset past | bytes past end | access | integer | pure-capability |
|---|---|---|---|---|---|---|
| B1 | 8, 16 | inside (8..15) | 0 | read | no trap, return 1 | no trap, return 1 |
| B2 | 248, 256 | inside (8..255) | 0 | read | no trap, return 1 | no trap, return 1 |
| C1 (CRAFT=1) | 249, 8 | 256 | 1 | read | no trap, return 13 | trap |
| C2 (CRAFT=2) | 512, 8 | 256 | 264 | read | no trap, return 13 | trap |
| C3 (CRAFT=3) | 0xFFF8, 8 | 256 | 3840 (4088 copied, not 65528) | read | no trap, return 1 | trap |

Why: integer pointers have no check and the bytes after the buffer are ordinary RAM. In pure-capability the pointer comes
from `hc_rx_buffer` (bounds 256, printed in the `OBJ|` row) and `memcpy` loads through it; expected `mepc` in `memcpy`
called by `z_log_msg_finalize`, `return=-1`. With 16-byte capability copies the faulting load is expected at offset 256.
Check `mepc`: a trap elsewhere (for example in the log thread) is not this result.

## Non-default settings (prj.conf)
EC_HOST_CMD=y, INITIALIZE_AT_BOOT=n, DEDICATED_THREAD=y, HANDLER_STACK_SIZE=16384, RX/TX_BUFFER_SIZE=256,
LOG=y, LOG_MODE_DEFERRED=y (default, set explicitly), LOG_PRINTK=n, LOG_BUFFER_SIZE=32768,
LOG_PROCESS_THREAD_STACK_SIZE=8192, LOG_BACKEND_SHOW_COLOR=n, EC_HC_LOG_LEVEL_DBG=y,
EC_HOST_CMD_LOG_DBG_BUFFERS=y (the configuration the dump needs), ASSERT=n, larger main/ISR/idle stacks.
Deferred mode is required: in immediate mode `z_log_msg_runtime_vcreate()` does `alloca()` of the untruncated length
(about 64 KiB for C3) on the handler stack.

## Build risks (not built)
- Deferred logging with a `%s` argument and hexdump data in the pure-capability port is untested here; a fault there
  would show already in B1.
- `ec_host_cmd_handler` iterable section is empty (no command registered).
- Possible compiler warning on truncation of `data_len` into the 12-bit field.
