# Mapping between the labels of the study and the values of the audit sheets (R10, extended in R11 and R12)

The study labels are in Italian in `data/full/classification_224.csv`; the sheets use the English values below. `unknown` and `mixed` exist only in the sheets: the study assigned one value to every advisory, so a rater's `unknown` or `mixed` is counted as a disagreement with the study and is reported in its own row and column of the matrix. It is never merged with another value.

| Field | Study label | Sheet value |
|---|---|---|
| primary_class | spaziale | spatial |
| primary_class | temporale | temporal |
| primary_class | null | null_dereference |
| primary_class | puntatore_utente | user_pointer |
| primary_class | type_confusion | type_confusion |
| primary_class | non_inizializzata | uninitialised |
| primary_class | (none) | other, unknown, mixed |
| user_mode_only | si | yes |
| user_mode_only | no | no |
| user_mode_only | (none) | unknown |
| context | supervisor | supervisor |
| context | isr_dma | interrupt_or_peripheral |
| context | libreria | user_thread_candidate |
| context | (none) | unknown, mixed |
| vector | rete | ip |
| vector | radio | radio_or_bus |
| vector | thread_utente | user_thread |
| vector | periferica | peripheral |
| vector | locale | local |
| vector | (none) | unknown, mixed |
| outcome | supported | supported |
| outcome | conditional | conditional |
| outcome | no_trap | within_bounds |
| outcome | no_oob_access | no_faulty_access |
| outcome | unresolved | unresolved |
| outcome | (none) | none: `mixed` is not accepted as a final outcome (R11); it exists only in the `variants` column |
| object_category | stack | stack |
| object_category | heap | heap |
| object_category | slab | slab |
| object_category | netbuf, netbuf_fisso, netbuf_heap | net_buf |
| object_category | pool_altro | other_pool |
| object_category | globale | global |
| object_category | subobject | sub_object |
| object_category | hardware | hardware |
| object_category | indefinito | undetermined |
| object_category | (none) | mixed |
| net_buf_pool | netbuf, netbuf_fisso | fixed |
| net_buf_pool | netbuf_heap | variable_or_heap |
| net_buf_pool | every other object | not_applicable |
| net_buf_pool | (none) | unknown |

Outcome in the key: all the 117 spatial advisories, from `data/full/reconciliation_117.csv` (38 supported, 62 conditional, 7 within_bounds, 2 no_faulty_access, 8 unresolved). The non-spatial advisories have no outcome and are not in sheet 2.

## Object category and baseline rule (R11)

The 65 advisories that the baseline rules classify as stopped follow from the object label, so the sheets ask the object category as a field of its own, apart from `allocator` (free text) and from `outcome` (the reading of the bounds). The key takes the object label after the five refinements of 26 December 2026.

`rule_outcome` is not a column of the sheets. The scoring computes it from a rater's `object_category` and `net_buf_pool` with the baseline rule of the paper:

| object_category | net_buf_pool | rule_outcome |
|---|---|---|
| stack, heap, slab, global | any | stopped |
| sub_object, hardware | any | not_stopped |
| net_buf | fixed | not_stopped |
| net_buf | variable_or_heap | stopped |
| net_buf | unknown | undetermined |
| other_pool, undetermined, mixed | any | undetermined |

A rater's `undetermined` or `mixed` therefore never counts as stopped. A row with `net_buf` and an empty `net_buf_pool` is not rated for `rule_outcome`. Applied to the key, the rule returns the counts of the paper: 65 stopped, 40 not stopped, 12 undetermined (checked by an assertion in `scripts/audit_key.py`).

If a human rating changes an object category, the rule outcome of that advisory is recomputed with this table and recorded in an adjudicated register; the rows not examined keep the label of the study and are not reported as verified.

Primary class and user mode (R12). Sheet 1 asks both for every advisory in it. The key has 117 spatial, 52 temporal, 27 null dereferences, 15 user pointers, 8 type confusions and 5 uses of uninitialised memory, and 37 advisories with `user_mode_only` yes (checked by an assertion in `scripts/audit_key.py`). `user_mode_only` comes from the column `solo_userspace` of the study and not from `context`: none of the 6 advisories with the context `user_thread_candidate` is among the 37.

The four documentary questions of sheet 2 (`code_present_in_zephyr`, `declaration_present_in_port`, `code_in_scope`, `bounds_readable`) have no column in the key: the study did not record them per advisory.

What the audit does not cover: the selection of the corpus, the severity and the confidence field. The 4 class changes among the 30 excluded candidates and the 7 unclear ones are outside these sheets.
