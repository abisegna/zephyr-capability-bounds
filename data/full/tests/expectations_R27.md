# R27: expectations written before the runs (28 December 2026)

## Executed cost of the bounds in ring buffer, packet buffers and block allocator (cost_R27.sh)
- The static count gives +1 instruction in ring_buf_area_claim, +3 in mpsc_pbuf_alloc, +1 in spsc_pbuf_alloc, +3 in alloc_blocks.
- One instruction is 0.64 cycles of the emulated counter (10 MHz, icount shift 6), so one added instruction per iteration is +1,280 cycles per 2,000 iterations.
- Expected: per phase, the difference between the two builds is between 0 and the static count times the calls per iteration:
  ring (2 claims per iteration) 0 to +2,560 cycles; mpsc 0 to +3,840; spsc (alloc and claim) 0 to +2,560; blocks, single and contiguous, 0 to +3,840.
- A larger or a negative difference is reported as observed.
- The counts are instructions of the emulator, not time on hardware.

## Suites of the two packet buffers, test by test (suites_R27.sh)
- In R26 the suites halt on the unmodified port after 3 tests (mpsc_pbuf, misaligned store) and after 8 tests (spsc_pbuf, bounds violation at an instruction fetch).
- Hypothesis for mpsc_pbuf, from the source: the test packet `struct test_data_ext` is packed and holds a pointer after a 32-bit header, so storing it is a misaligned capability store. The tests that use this packet are expected to halt on the unmodified port.
- No hypothesis for spsc_pbuf (test_stress).
- Expected: every test that completes on the unmodified port gives the same result with the changes, and no test halts only with the changes. A test that halts or fails only with the changes is reported with its exception.

## Vulnerable functions of the six remaining eligible advisories (orig_R27.sh)
- The expected outcome of each input is in expectations_R27.csv (hash and time in expectations_R27.sha256), written from the reading of the source before any build.
- CVE-2026-5067 (websocket upgrade) is not run: on reading the function again, the access leaves the object only if 37 bytes of the stack that the function does not initialise are all non-zero, so no input gives a determined out-of-bounds access.
- CVE-2026-5066 (TLS socket) needs the mbedTLS module, which is not in the container; it is run only if the module of the manifest of the port can be added and builds.
- CVE-2026-10684 (coredump shell): CONFIG_DEBUG_COREDUMP does not build on the pure-capability board (arch/riscv/core/coredump.c names fields of the integer exception frame), so the two generic source files are compiled into the test program, unmodified.

## FreeRTOS with CHERI, built in full (freertos_R27.sh), written before any build
- Attempt, limited to about one hour: the CTSRD image of the CHERI toolchain and emulator (linux/amd64, run under emulation on this machine), cheribuild branch freertos-hmka2-merge, newlib and compiler-rt for bare-metal RISC-V 64 pure-capability, FreeRTOS of CTSRD-CHERI (branch hmka2: kernel 4f7fde3, FreeRTOS-Plus-TCP 9e81e3c, demo at its master branch). The build may fail (code of 2020, toolchain of 2026); a failure is reported as such, with the error.
- If it builds: a test task, added to the demo and not to the FreeRTOS sources, calls xNetworkBuffersInitialise() and pxGetNetworkBufferWithDescriptor(N, 0) of FreeRTOS-Plus-TCP (BufferAllocation_2.c, the only scheme of the demo) for N = 64, 256, 1500, and prints base, length and offset of the capability pucEthernetBuffer.
- Expected from reading the sources: the buffer comes from pvPortMalloc of heap_4.c, which sets the bounds to the requested size. The capability covers ipBUFFER_PADDING bytes before the pointer and N + 2 bytes rounded up to a multiple of sizeof(size_t) after it, not the heap and not the other buffers.
- Expected: a write at the last byte of that range completes; a write at the first byte past it raises a CHERI bounds exception. A write between N and the rounded end completes (no hypothesis on N = 1500, where the rounding of the capability encoding may add bytes).
- This is one demo configuration of another system on another CHERI instruction set and toolchain: it is not a comparison of performance and not a claim on FreeRTOS in general.
