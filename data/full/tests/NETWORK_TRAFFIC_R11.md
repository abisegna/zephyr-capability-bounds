# Protocol test suites on the emulated board (R11, 27 December 2026)

Question: do protocol suites of the network stack run on the pure-capability board with per-buffer bounds in the fixed pools, as they do without?

Port: CHERI-Zephyr at tag collab-cheri-v0.5.0, commit 3910bda93c4215e2fea9a5941585b12f2e7fdb60, with `cheri/patches/net_buf_fixed_bounds.diff`. Emulator: QEMU 6.2.0 (v6.2.0-cheri-codasip-3-dirty). Compiler: clang 17.0.0 (CHERI-Alliance/llvm-project 1ca584e7). Three builds: pure-capability as is, pure-capability with `-DNETBUF_CHERI_BOUNDS=1`, integer pointers (`qemu_riscv64cheri`) as a control.

The numbers are in `traffic_summary.csv` and `traffic_runs.csv`, written by `scripts/traffic_register.py` from the logs; `scripts/verify_tables.py` compares Table 5 of the paper with them. This note gives the sequence of the attempts and the causes.

## Attempts, in order

| Log | Suite | Configuration | Outcome in the pure-capability build |
|---|---|---|---|
| `traffic_pilot_R11.log` | `tests/net/socket/udp`, `tests/net/socket/tcp` | larger thread stacks | do not build: the suites require a full C library (`CONFIG_REQUIRES_FULL_LIBC=y`) and the toolchain image has none (`string.h` not found) |
| `traffic_pilot2_R11.log` | `tests/net/tcp`, `tests/net/udp`, `tests/net/ipv6` | larger thread stacks (`traffic_stacks.conf`) | UDP passes; TCP starts its first test and then raises capability exceptions without end; IPv6 stops at configuration ("Aborting due to Kconfig warnings"; the pilot did not print the warning), and from the first chain on we build the variant `net.ipv6` of its `testcase.yaml` (`CONFIG_NET_BUF_FIXED_DATA_SIZE=y`, `CONFIG_NET_IPV6_PE=n`) |
| `traffic_pilot3_R11.log` | the two socket suites | `traffic_stacks_minlibc.conf`: the same stacks, `CONFIG_REQUIRES_FULL_LIBC=n`, a 4096-byte kernel heap | UDP sockets complete; TCP sockets halt at start-up |
| `traffic_R11_interrupted.log` | first chain | | stopped by us: the runner waited the whole time limit of each run because the console went through a buffered pipe; no result was taken from it |
| `traffic_R11.log` | first chain (parts 1 to 5) | as above | UDP and UDP sockets pass in the three builds. First exception of TCP: a store 16 bytes below the base of `work_q_stack`, the 1024-byte stack of the TCP work queue thread (`CONFIG_NET_TCP_WORKQ_STACK_SIZE`), in the prologue of `sys_clock_tick_get`. First exception of IPv6 (variant `net.ipv6`): a store 16 bytes below the base of the 1200-byte stack of the socket service thread (`CONFIG_NET_SOCKETS_SERVICE_STACK_SIZE`). TCP sockets: illegal instruction (mcause 2) in `loopback_send` in the main thread; the suite sets `CONFIG_NET_LOOPBACK_SIMULATE_PACKET_DROP`, whose code uses floating point, and the build had no floating-point unit enabled. The routine counts of this log are 0 because the filter looked for an address and the trace of this emulator prints the name of the function (`cover_probe_R11.log`) |
| `traffic2_R11.log` | second chain (parts 6 to 9) | `traffic_tcp.conf` (TCP work queue stack at 4096), `traffic_ipv6.conf` (socket service stack at 4096) | TCP 19 of 19 and IPv6 46 of 46 in the three builds, twice each; routine counts for UDP, UDP sockets, TCP, IPv6 and the adapted packet suite. TCP sockets with `CONFIG_FPU=y`: 25 tests pass, then capability exceptions without end; the first is a store 16 bytes below the base of `tcp_server_stack_area`, a 2048-byte stack defined in the source of the test (`TCP_SERVER_STACK_SIZE`) |
| `traffic3_R11_builderror.log` | third chain | copy of the test alone | does not build: the test includes a header of its parent folder. Our error; no result |
| `traffic3_R11.log` | third chain (parts 10 and 11) | copy of `tests/net/socket` with `TCP_SERVER_STACK_SIZE` from 2048 to 8192 in `tcp/src/main.c`; `traffic_tcp_minlibc.conf`; `CONFIG_FPU=y` | 44 pass and 1 is skipped in both pure-capability builds, twice each, with no capability exception; 45 of 45 with integer pointers, twice. The skipped test (`test_socket_permission`) needs `CONFIG_USERSPACE`. The modified routine runs 15,431 times in the build with bounds |

On the integer-pointer board the same suites pass with the configuration of the first chain: TCP 19 of 19, TCP sockets 45 of 45, IPv6 46 of 46 (one run each), UDP and UDP sockets (two runs each).

## What was changed, and what was not

- Changed: Kconfig values of the test builds (thread stack sizes, C library, kernel heap for the minimal C library, floating-point unit) and, for the TCP socket suite only, one constant in a copy of the test source. The files are `traffic_stacks.conf`, `traffic_stacks_minlibc.conf`, `traffic_tcp.conf`, `traffic_tcp_minlibc.conf`, `traffic_ipv6.conf`; the substitution is printed in the log (`PATCH|` lines).
- Not changed: the source tree of the port, apart from the five lines of the allocator, which are compiled in only in the build "bounds". None of the adaptations touches the fixed-pool allocator, and every failure listed above happens in the build as is.
- The suites were not run as distributed on the pure-capability board, except where the table says so.

## Translation blocks traced in the modified routine (reworded in R12)

One more run per build with the execution trace of the emulator (`-d exec,nochain`). The trace names the function of every translation block executed, and the runner counts the lines that name `fixed_data_alloc`. The logs keep this counter (`blocks_executed_in_function` in the `COVER|` lines) and not the trace.

`fixed_data_alloc` has no branch instruction in these builds (`branches_in_function=0`; the instruction count printed there includes the label line), so a block that starts at its entry runs through the instruction that sets the bounds. We did not check that one traced block is one call: that would need the entry address in the trace and the disassembly kept with it, which this emulator's trace does not give (it names the function, not the address). The comments of `traffic_R11b.sh` and `traffic_R11c.sh`, kept as they ran, say "each block executed is one call"; R11 reported the figures as calls. R12 reports them as traced blocks: they show that the modified routine runs in each suite, during start-up and tests, and are not an exact count of calls. They say nothing about callers, sizes or paths. One observation consistent with one block per call, and no proof of it: where the trace was taken in the three builds of a suite (TCP 233, IPv6 468), the counter is the same in each.

R12 also adds checks to `scripts/traffic_register.py`, which stop the script if they fail: for every group reported as pass, no fatal error, no failed test, passed + skipped = started in each run; and for each of the five suites the two pure-capability builds pass the same tests by name and skip the same tests by name. The only tests that pass with integer pointers and not with capabilities are `test_26_recvmsg_invalid` (UDP sockets) and `test_socket_permission` (TCP sockets), which the pure-capability builds skip.

## What this shows, and what it does not

Shows: with thread stacks sized for 16-byte pointers, and the further settings listed above, the UDP, TCP and IPv6 test suites complete on the port with per-buffer bounds in the fixed pools, with the same tests passed as without the change, in two runs each and with no capability exception in the log of the emulator.

Does not show: behaviour with a peer, with malformed or hostile input, on a hardware interface or in an application image; the cost of the change outside the library benchmark; that every path of the stack that takes a buffer was exercised. The tests generate well-formed traffic inside one emulated image. The out-of-bounds accesses that the bounds stop are those of the library operations in the paper (Table 3), not anything in these suites.
