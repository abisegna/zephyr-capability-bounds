# R28: expectations written before the runs (28 December 2026, fourth group)

## 1. Executed cost on the 32-bit board, repeated (cost_R28.sh)
- In R27, run 2 of each build on the 32-bit board printed nothing: the runner stopped only the 64-bit emulator, so the emulator of run 1 was still alive.
- The runner now stops both emulators. Expected: the three runs of each build print the same cycle counts, equal to runs 1 and 3 of R27.

## 2. CVE-2026-5067, websocket upgrade (orig_ws_R28.sh)
- R27 did not run a crafted case: with a key of 32 non-zero bytes, strlen() leaves key_accept (69 bytes, stack) only if the 37 bytes that the function does not write are all non-zero.
- Now the test sets that precondition and nothing else: before the call, another function of the test fills 2,048 bytes of its own stack frame with 0xA5 and returns; the vulnerable function then runs on that stale stack. The function and the key are those of R27; the key has 32 non-zero bytes and no terminator.
- Two benign cases as in R27 (24 and 31 characters), also after the fill.
- Expected, benign: no exception in both builds, SHA-1 input length 60 and 67.
- Expected, crafted, pure-capability: CHERI bounds violation at a load in strlen (first byte past the 69 bytes of key_accept).
- Expected, crafted, integer pointers: no exception at the access; strlen returns at least 69, the size computed at line 52 wraps and strncpy writes past key_accept. What follows (return value, later fault, no return) is not predicted and is reported as observed.
- If the compiler places key_accept so that the stale bytes are overwritten before strlen runs (a zero byte inside the 69), the access stays inside: reported as such, the case does not count as crafted.

## 3. The three halting tests of the packet-buffer suites (suites_diag_R28.sh)
- mpsc_pbuf, test_benchmark_item_put_ext and test_utilization: hypothesis from the R27 log and the source: mpsc_pbuf_put_word_ext() (lib/os/mpsc_pbuf.c:465) stores a pointer in the word that follows a 32-bit header inside an array of 32-bit words; the address is a multiple of 4 and not of 16, and a capability store needs 16. The cause is the layout of the interface, not the test and not the bounds.
  Expected: on the integer-pointer build of the same board the whole suite completes and the two tests pass. No adaptation is attempted: an aligned layout would change the interface.
- spsc_pbuf, test_stress: hypothesis from the source: progress_timeout() of the stress framework (subsys/testsuite/ztest/src/ztress.c:96) receives the array of the thread contexts without the timer context (&data[1]) and indexes it from 1 to the total number of contexts, so with a timer context it reads one element past the array. With one timer and one thread the array has 2 elements and the read is at element 2.
  Expected: the faulting address is at or past the end of the static array of the test (symbol _ctx_data), its capability covers that array, and the exception is a bounds violation at a load. On the integer-pointer build the test completes (the read past the array raises nothing).
  Expected: with the index corrected in a copy of ztress.c compiled into the test program (thread_data[i - thread_data_start_index]; the tree is unchanged), test_stress completes in the pure-capability build as is and with all changes, with the same result. If it halts or fails for another reason, reported with the exception.

## 4. Instructions executed by the protocol suites (traffic_cost_R28.sh)
- Suites and settings of R11: UDP and TCP through BSD sockets on the loopback interface, UDP and TCP through the stack on a test interface, IPv6. Builds: integer pointers as is, pure-capability as is, pure-capability with all changes (NETBUF_CHERI_BOUNDS and OBJ_CHERI_BOUNDS). Three runs per build.
- Measure: instructions executed by the emulator from reset until it is stopped after the end of the suite, counted by the instruction-count plugin of the emulator. The interval after the end of the suite (about 1 s, system idle) is part of the count; the spread of the three runs bounds it.
- Expected: same passed, failed and skipped tests as in R11 in every build.
- Expected: pure-capability with all changes against as is: the static count is +1 instruction per fixed-pool buffer allocation and +1 to +3 per operation of ring buffer, packet buffers and block allocator. Hypothesis: the difference is below 0.1% of the instructions of each suite. A larger or a negative difference (paths that depend on timing) is reported as observed.
- No hypothesis on the ratio between the pure-capability and the integer build.
- These are instruction counts of an emulator, not time or energy on hardware.

## 5. Random sequences on network buffers (fuzz_R28.sh)
- One program, three builds (integer as is, pure-capability as is, pure-capability with all changes), fixed seed, three runs each.
- Part A, legal sequences: 20,000 operations drawn by a fixed-seed generator on a fixed pool (8 buffers of 128 bytes) and on a variable-size pool: allocation, reserve, add, push, pull, remove, fragment chains, linearize, clone, reference and release. Each operation is chosen legal for the state of a model kept by the test. After each operation the visible state (lengths, headroom, tailroom, bytes) enters a running hash.
  Expected: no exception in any build; the same final hash and the same operation counts in the three builds.
- Part B, single accesses: 10,000 accesses (one byte, load and store of the same value) through the data pointer of a buffer of the fixed pool, at an offset drawn in [-256, 1280) from the start of that buffer. The model classifies each offset: inside the buffer, in another buffer of the pool, outside the array of the pool.
  Expected, integer pointers: no exception.
  Expected, pure-capability as is: exception if and only if the offset is outside the array of the pool.
  Expected, pure-capability with all changes: exception if and only if the offset is outside the buffer.
  Any access whose outcome differs from the model is listed.
- Part B measures the same mechanism as the statement tests on more offsets; it is not a search for new vulnerabilities.

## 6. FreeRTOS with CHERI, static buffer scheme (freertos_static_R28.sh), written before any build
- R27 ran the dynamic scheme of the demo (BufferAllocation_2.c). The static scheme (BufferAllocation_1.c) takes the buffers from memory that the network driver assigns in vNetworkInterfaceAllocateRAMToBuffers(). The virtio driver of the demo does not define that function.
- The test program compiles BufferAllocation_1.c of FreeRTOS-Plus-TCP, unmodified, into the demo image in place of scheme 2, and defines vNetworkInterfaceAllocateRAMToBuffers() with the assignment of the STM32Fxx driver of the same stack (one static array, one slice of 1,536 bytes per descriptor, pointer at slice + ipBUFFER_PADDING). The driver stores the back pointer to the descriptor as a 32-bit integer; the test stores it as a pointer. The IP task is not started.
- Expected as assigned by the driver: the capability of every buffer is the whole array (60 x 1,536 = 92,160 bytes, or that length rounded by the capability encoding); a write at the first byte of the next buffer completes; a write past the array raises a CHERI exception.
- Second build, one change in the function that the driver owns: the slice is passed through the bounds-setting builtin (1,536 bytes) before ipBUFFER_PADDING is added. Expected: capability of 1,536 bytes, 22 before the pointer and 1,514 after; the write at the first byte past the slice and at the first byte of the next buffer raise a CHERI length violation; the write at the last byte of the slice completes.
- Expected in both builds: three cycles in which all 60 descriptors are taken with pxGetNetworkBufferWithDescriptor() and released with vReleaseNetworkBufferAndDescriptor() leave 60 free buffers, with no exception.
- The build may fail (duplicate symbols with scheme 2 in the library of the demo, or code that assumes 32-bit pointers); a failure is reported with the error, and the fallback (symbols of scheme 1 renamed on the compiler command line) is declared if used.
- One demo configuration, no network traffic, no cost measured.
