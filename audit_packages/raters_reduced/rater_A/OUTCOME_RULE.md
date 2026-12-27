# Outcome of a source reading: one rule for the 117 spatial advisories (R9, 27 December 2026)

This file joins the rule on variants (`VARIANT_RULE.md`, written for the 65 positive predictions) with the two outcomes that the reading of the other 52 added. It changes no recorded outcome: applied to the 11 advisories with two variants and to the 2 arbitrated ones it returns the outcomes already in the registers (check in `scripts/readings_sensitivity.py` and in the R9 verification report).

Two phases, kept apart in the registers:
- phase 1, the 65 that the baseline rules predict as stopped (`data/full/inspection.csv`): outcomes supported, conditional, unresolved;
- phase 2, the other 52 (`data/full/negatives_check/`): the same three and two more, no trap and no out-of-bounds access.
`data/full/reconciliation_117.csv` has one row per advisory with the outcome under the rule below.

## Variant
One combination of object, access path and configuration that the advisory or its fix covers. A variant is in scope when its code exists in the inspected release (Zephyr 4.4.0, or the code before the fix where 4.4.0 is fixed) under a configuration that the tree documents. A variant whose code is absent from the inspected tree is out of scope and the reason is recorded.

Outcome of a variant, one of five:
- L, leaves the bounds: the access leaves the bounds of the capability for every documented length;
- C, conditional: it leaves them only beyond a length, for some layouts or for some positions of the buffer;
- W, within the bounds: it stays inside the bounds for every documented length;
- N, no faulty access: the reading finds no out-of-bounds access on the path that the advisory describes;
- U, unresolved: the declaration, the allocation or the bounds could not be read.

## Outcome of the advisory
The first line that applies, in this order:
1. no variant is in scope (the code is in neither tree): **unresolved**;
2. at least one variant in scope is U: **unresolved**;
3. every variant in scope is L: **supported**;
4. every variant in scope is N: **no out-of-bounds access**;
5. every variant in scope is W or N, and at least one is W: **no trap**;
6. every other combination (at least one C, or L together with W or N): **conditional**.

The five outcomes are mutually exclusive and cover every combination. In the sheets the column `outcome` takes one of the five; `mixed` is a note on the variants and is rejected by the scoring (R11). "Supported" means that the reading finds an access that leaves the bounds. For an advisory that the baseline rules classify as not stopped it contradicts the rule; it confirms nothing.

## What a register row states
Three facts are recorded apart and none implies the next: the declaration is present in the port (`code_in_port`); the code is applicable, that is in scope under a documented configuration; a statement was executed (`data/full/tests/test_links.csv`).
