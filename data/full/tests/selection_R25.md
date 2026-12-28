# R25: selection criteria for the executed tests on the advisories

Written on 2026-12-28, before the programs of R25 were built or run.

## Candidates
1. All 19 fixed-pool advisories that the reading finds conditional (`data/full/fixed_pool_with_bounds.csv`, outcomes `leaves_slot`, `conditional_on_length`, `unchanged`). None is dropped by choice.
2. The 7 other conditional advisories and the 6 unresolved ones of `data/full/inspection.csv` are screened with rule 4.

## What is executed, and what it is called
Each test has one class, fixed before the run:
- class A, original function: the vulnerable function of the source tree of the port, unmodified, called with a crafted input;
- class B, access reproduction: the library operation, the pool geometry and the lengths that the register documents, on a pool defined in the test program; the vulnerable caller is not built;
- class C, mechanism test: an access with the shape of the advisory on an object of the same class, with no code of the advisory.
A class B or C result is not a reproduction of the vulnerability.

## Rules
3. Class B, for each of the 19: one case for the smallest and one for the largest documented length of each access that goes through the data capability of the buffer; each case runs at the first, the middle and the last buffer of the pool; both builds (port as is, per-buffer bounds); two runs.
   - Pool geometry: count and size from the register (`geometry=register`), else the defaults of the 4.4.0 Kconfig files (`kconfig_default`), else a value chosen here and flagged (`stand_in`).
   - Received length for an access "past the received data": 64 bytes, unless the register documents another offset.
   - An access that the register attributes to another object (a stack frame, a controller structure, a register array) is not executed and is listed as such.
4. Class A is attempted where the vulnerable function is present in the source tree of the port, is reachable through a public function, and builds on the emulated board without a device driver. Each attempt is recorded, also when it fails to build or to run.
5. Expectations are written before the run by a formula on the case table (`scripts/r25_cases.py`): an access traps if it leaves the bounds of the capability, which are the pool data array with the port as is and the buffer with per-buffer bounds. The outcome classes of R24 (`fixed_pool_with_bounds.csv`) are the predictions that the runs test.
6. Every case of the table is reported, with the observed outcome, also when it contradicts the expectation or cannot be evaluated.
