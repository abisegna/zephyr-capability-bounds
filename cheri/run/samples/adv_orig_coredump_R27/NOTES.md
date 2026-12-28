# CVE-2026-10684 (adv_orig_coredump_R27)

- Function: `print_coredump_hdr` (static), `subsys/debug/coredump/coredump_shell.c`. Faulting access: the read of
  `coredump_target_code2str[sys_le16_to_cpu(hdr->tgt_code)]`, lines 204-205. No bound check in the port.
- Object: `static const char * const coredump_target_code2str[]` (line 44), 7 elements: 56 bytes (integer), 112 (pure-capability).
- Entry: `shell_execute_cmd(dummy shell, "coredump print pretty")`, application-defined backend returning a 12-byte header.
- One crafted case per boot (`-DEXTRA_CFLAGS=-DCRAFT=1|2|3`): the command holds the shell mutex, which an aborted thread keeps.

| case | tgt_code | first offset int / purecap | past the end | access | integer | pure-capability |
|---|---|---|---|---|---|---|
| benign | 4 | 32 / 64 | inside | read | no trap, "Risc V" | no trap, "Risc V" |
| benign | 6 | 48 / 96 | inside (last) | read | no trap, "ARM64" | no trap, "ARM64" |
| CRAFT=1 | 7 | 56 / 112 | 8 / 16 bytes | read | no prediction | trap |
| CRAFT=2 | 64 | 512 / 1024 | 464 / 928 bytes | read | no prediction | trap |
| CRAFT=3 | 65535 | 524280 / 1048560 | 524232 / 1048464 bytes | read | no prediction | trap |

"past the end" = distance of the end of the read pointer from the end of the array.

Why: the index read itself stays in RAM with integer pointers, but the value read is then used as a `%s` string, so the
outcome there depends on what the linker put at that offset (a stray string, NULL or a fault in cbprintf). Pure-capability:
the address of the array is expected to carry the bounds of the array, so the load of element 7 or later traps at the load.
If it does not (access without object bounds), a trap could only come from the later use of an untagged value.

## Settings and sources
- prj.conf: ASSERT=n, SHELL=y, SHELL_BACKEND_SERIAL=n, SHELL_BACKEND_DUMMY=y, SHELL_BACKEND_DUMMY_BUF_SIZE=2048,
  SHELL_STACK_SIZE=8192, larger main/ISR/idle/workqueue stacks. No check of the port is disabled.
- Port files compiled into the application, unmodified: `coredump_shell.c`, `coredump_core.c` (both in subsys/debug/coredump),
  with `CONFIG_DEBUG_COREDUMP=1`, `..._BACKEND_OTHER=1`, `..._SHELL=1` as compile definitions of the application only.
- Reason: with `CONFIG_DEBUG_COREDUMP=y` the port also builds `arch/riscv/core/coredump.c`, which uses `esf->ra`, `t0`, `a0`,
  `mepc`, ...; in pure-capability `struct arch_esf` (include/zephyr/arch/riscv/exception.h) has `cra`, `ct0`, `ca0`, `mepcc`.
  By reading the source, that file does not compile there, so the coredump option is not usable as is on that board.
- main.c gives two stubs, `arch_coredump_info_dump` and `arch_coredump_tgt_code_get`, needed only to link; never called.

## Build risks (not built)
- The shell and `coredump_core.c` / `coredump_shell.c` have no CHERI adaptation; packed `coredump_mem_hdr_t` holds `uintptr_t`
  (a capability, unaligned): possible warnings or errors in pure-capability.
- The trap prediction depends on the toolchain giving bounds to a file-local const array.
