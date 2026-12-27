# Packet test suite of the network stack on the pure-capability board (R10, 27 December 2026)

Suite: `tests/net/net_pkt` of CHERI-Zephyr at tag collab-cheri-v0.5.0, 16 tests. Board `qemu_riscv64cheri_zcheripurecap`. Two configurations of the fixed-pool allocator: port as is, and with per-buffer bounds (`-DNETBUF_CHERI_BOUNDS=1`, flag present in 129 compile commands).

| Attempt | Configuration | Log | Result |
|---|---|---|---|
| R8 | default, 75 s | `suite_net_pkt.log` | no output in either build |
| R8 control | integer pointers (`qemu_riscv64cheri`), default | `suite_net_control_R8.log` | 16 of 16 pass |
| R10, 1 | default, 300 s, QEMU `-d int` | `suite_net_R9.log` | no output; first exception: CHERI exception (mcause 28) in the prologue of `sys_clock_elapsed`, a store at 16 bytes below the base of `mgmt_stack` (768 bytes); then about 1.45 million exceptions in `_isr_wrapper`. Same in both builds |
| R10, 2 | larger stacks without the management thread | `suite_net_R10.log`, `suite_net_diag_R10.log` | same fault; the reported address is 16 bytes below `mgmt_stack`, whose size was still 768 |
| R10, 3 | `net_pkt_stacks.conf` including `CONFIG_NET_MGMT_EVENT_STACK_SIZE=4096` | `suite_net_R10b.log` | both builds, 2 runs each, identical: 9 tests pass; the tenth, `test_net_pkt_headroom_copy`, logs "Failed to allocate data" for `net_buf_alloc_len` on a variable-size pool (`NET_BUF_POOL_VAR_DEFINE(..., 2, 128, 4, NULL)`), then a CHERI exception with mtval2 0x10000 (data fault, tag violation) at address 0x40, and the system halts. 6 tests not run |

| R10, 4 | as attempt 3, with the pool of `test_net_pkt_headroom_copy` set from 128 to 256 bytes in a copy of the test (`suite_net_R10c.sh`; the source tree is unchanged) | `suite_net_R10c.log` | 16 of 16 pass in both pure-capability builds (as is; with bounds, flag in 129 compile commands) and on the integer-pointer board, 2 runs each, 0 CHERI exceptions in the QEMU log |

## Cause of the failure of the tenth test (attempt 3)

The test defines `NET_BUF_POOL_VAR_DEFINE(test_net_pkt_headroom_copy_pool, 2, 128, 4, NULL)`: a variable-size pool whose data come from a `k_heap` of 128 bytes. For each buffer the pool asks the heap for `sizeof(void *) + size` bytes (`lib/net_buf/buf.c`, `mem_pool_data_alloc`). The test allocates 2 and then 4 bytes.

Probe program `samples/heap_var_pool` (same two requests on heaps and pools of 128 to 256 bytes, both boards; log lines `PROBE|` of `suite_net_R10c.log`):

| Board | Pointer | Requests | 128-byte heap | Smallest size tried that holds both |
|---|---|---|---|---|
| pure capability | 16 bytes | 18 and 20 bytes | first at offset 48 with a 32-byte capability; second NULL | 136 (second at offset 96, 32 bytes) |
| integer pointers | 8 bytes | 10 and 12 bytes | offsets 40 and 64, both succeed | 128 |

The same holds for the pool: with 128 bytes the second `net_buf_alloc_len` returns NULL on the pure-capability board and succeeds with integer pointers; from 136 bytes it succeeds on both.

Reading of the source (not a measurement): on the pure-capability build `sys_heap_alloc` goes through `sys_heap_aligned_alloc` (`lib/heap/heap.c`), which rounds the size up to a multiple of the pointer size (18 to 32), aligns to 16 bytes and searches a free block large enough for the worst alignment. A 64-bit heap uses 8-byte chunk headers; of the 128 bytes, 8 are the end marker and 32 the heap metadata, so 88 are usable. The first buffer takes 48 of them (8 lost to alignment, 8 header, 32 data) and the search for the second needs 48 more.

The test does not check the result of the second allocation and passes the null pointer to `net_buf_reserve`, hence the tag violation at address 0x40. The pool of the test is sized for 8-byte pointers; neither the failure nor its cure involves the fixed-pool allocator.

What this shows: with larger thread stacks and a 256-byte pool in one test, the 16 packet tests pass with both allocators. What it does not show: any protocol stack under traffic; the suite as distributed does not start on the pure-capability board.
The port's own fatal message prints "instruction fetch fault" for mtval2 type 65536; see EXCEPTION_CODES.md for the decoding we use.
The stack sizes in `net_pkt_stacks.conf` are a change to the configuration of the suite; the pool size of attempt 4 is a one-line change to a copy of one test.
