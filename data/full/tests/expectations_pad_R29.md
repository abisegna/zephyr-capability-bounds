Expectations for the padded fixed pools (R29), written on 28 December 2026 after the probe of the rounding rule
(crrl_probe_R29.log) and before any build with NETBUF_CHERI_PAD.

Build with padded slots, every pool, position and setting:
- the capability of a buffer starts at its data address (offset 0), its length is expected_slot_bytes, and the
  distance to the adjacent buffer equals that length; the base is a multiple of the alignment of the format;
- the three legitimate sequences complete; after three releases and allocations the bounds are the same;
- V2 (push without headroom) raises an exception; V4 (write to the first byte of the next slot, after writing the
  padding) raises an exception at that byte (stage 1) and the next buffer, where there is one, is intact;
- V1 and V3 raise an exception where the padding is 0 and complete inside the padding where it is not;
- the padding macros agree with the two compiler builtins for every length from 1 to 2^20 (0 differences).
Build with per-buffer bounds and no padding (same program): the outcomes of the geometry runs of R25 and R26;
V4 completes and the next buffer is written wherever those runs found bytes of the next buffer reachable.
Suite of the buffer library with padded slots: 17 of 17 tests on both boards.
No expectation was written for the cost.
