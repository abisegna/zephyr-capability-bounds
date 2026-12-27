# Exception codes used in the test registers (R10)

Source of the meaning: CHERI-Zephyr at tag `collab-cheri-v0.5.0`, commit `3910bda93c4215e2fea9a5941585b12f2e7fdb60`.
- `arch/riscv/core/fatal.c`: `mcause` 28 (0x1c) is "CHERI exception"; functions `z_riscv_cap95_type_str` and `z_riscv_cap95_cause_str` ("0.9.5 spec") give the names below.
- `arch/riscv/include/cheri/cheri_riscv_asm_defines.h`: `CHERI_TYPE_MASK 0x0f0000`, `CHERI_CAUSE_MASK 0x0f`, applied to `mtval2`.
- Emulator: `qemu-system-riscv64cheri -cpu codasip-a730,Xcheri_purecap=on,cheri_v090=on`.

| Field | Value | Meaning |
|---|---|---|
| mcause | 28 (0x1c) | CHERI exception |
| mcause | 1 | instruction access fault (standard RISC-V) |
| mcause | 7 | store or AMO access fault (standard RISC-V) |
| mtval2, bits 19..16 (type) | 0 | instruction fetch fault |
| | 1 | data fault due to load, store or AMO |
| | 2 | jump or branch fault |
| mtval2, bits 3..0 (cause) | 0 | tag violation |
| | 1 | seal violation |
| | 2 | permission violation |
| | 3 | invalid address violation |
| | 4 | bounds violation |

So `mtval2 = 0x10004` is "data fault, bounds violation" and `0x10000` is "data fault, tag violation".

Notes.
- `scripts/tests_register.py` extracts the type as `(mtval2 >> 16) & 15`. The port's own `z_riscv_cap95_type_str` stores `mtval2 & CHERI_TYPE_MASK` in an 8-bit variable without the shift; we do not use that function.
- `mtval` is the address that the emulator reports for the exception. For the bounds violations of the statements it is the first byte past the object or the indexed address; the register gives it relative to the address and size that each case stores.
- The handler records the first exception of a case and its program counter. This is where the exception was raised, not necessarily the statement that first corrupted memory: in the build with integer pointers, 4 exceptions are instruction faults at a return that follows a completed overflow.
- Everything was observed on one emulated board.
