# History of the audit protocol (versions 1 to 3)

This file is the protocol as it stood at R11 (version 3), kept unchanged below for the record. It is superseded by `PROTOCOL.md` (version 4, R12). Where the two differ, `PROTOCOL.md` applies. Known differences: `mixed` is not a final outcome of sheet 2; object category and kind of pool are rated; the four questions on presence and scope are asked in both designs; sheet 1 also asks the primary class and the user-mode-only field.

---

# Audit protocol (frozen on 27 December 2026, before any human rating)

Status: prepared, not executed. No human rating exists. Until two people complete the sheets, the validation of the labels and of the inspection remains open. A second language model does not replace the two people.

## Raters
Two people who did not produce the labels, working alone. No language model to decide a value. They do not open `key_do_not_open/`, the paper, `data/full/` or the other rater's file before both files are complete.

## Sheet 1: context and vector, 224 advisories
File `sheet1_context_vector_224_rater_<A|B>.csv`, one row per advisory, random order (seed 20261227 for A, 20261228 for B).
- `context`: `supervisor`, `interrupt_or_peripheral`, `user_thread_candidate`, `unknown`, `mixed`.
- `vector`: `ip`, `radio_or_bus`, `user_thread`, `peripheral`, `local`, `unknown`, `mixed`.
- `unknown`: the advisory and the linked fix do not allow a decision. Do not guess.
- `mixed`: the advisory documents two or more affected paths with different values. List them in `doubt`.
- Evidence: a quote of at most 25 words or a file and line of the fix, for each of the two fields.

## Sheet 2: object bounds, 117 spatial advisories
File `sheet2_bounds_117_spatial_rater_<A|B>.csv`. The sheet does not say which advisories the baseline rules classify as stopped (65) and which not (52), so the audit also checks the cases outside the positive group.
- `release_read`: 4.4.0, the port (tag collab-cheri-v0.5.0), or the parent of the fix commit.
- `allocator`: stack local, stack variable-length array, global or static, kernel heap, slab, fixed net_buf pool, heap-backed net_buf pool, other pool, other.
- `buffer_reported`, `container`: the buffer named by the advisory and the variable or allocation that contains it, with sizes.
- `outcome`:
  - `supported`: the documented access leaves the bounds of the variable or allocation for every documented length;
  - `conditional`: it leaves them only beyond a length that depends on layout or allocator rounding (give the number of bytes);
  - `within_bounds`: every documented access stays inside the bounds of the capability (for example a neighbouring buffer of the same fixed pool, or a member of the same structure);
  - `unresolved`: insufficient evidence (code absent from both trees, callers differ, bounds not readable);
  - `mixed`: variants with different outcomes; list each variant in `variants` with its own outcome.
- Several accesses in one advisory: rate the first out-of-bounds access in program order and list the others in `variants`.
- Insufficient evidence is `unresolved`, never a best guess.
- The predicted outcome must not be used to choose the allocator or the container.

## Scoring
`python3 -I scripts/score_audit.py <context|vector|outcome> <rater_A.csv> <rater_B.csv>` prints, before any discussion, the confusion matrix of the two raters, raw agreement and Cohen's kappa, then each rater against the study. Disagreements are then arbitrated with documentary evidence; cases without agreement stay `unresolved` and are reported.

## What the audit does not do
It does not execute code. It does not estimate exploitability. It does not validate the six-field codebook as a whole: class, object and severity are outside these sheets.

## R9 additions (27 December 2026, still before any human rating)
- Outcomes of sheet 2 follow `OUTCOME_RULE.md`: `supported`, `conditional`, `within_bounds` (no trap), `no_faulty_access`, `unresolved`; `mixed` only while the variants are being listed, then the rule gives one outcome.
- Sheet 2 of the reduced audit has two more columns, `declaration_present_in_port` and `code_in_scope`; whether a statement was executed is not asked of the raters.
- Reduced audit, if the full sheets (224 and 117) are not sustainable: `scripts/audit_sample.py` fixes a random group (seed 20261229; 50 of 224 for sheet 1 and 30 of 117 for sheet 2, inclusion probabilities 50/224 and 30/117) and a targeted group (the 6 user-mode candidates, the 5 recoded advisories, the 7 with a second reading, the 5 read as leaving the bounds outside the positive predictions, the 2 without a faulty access). Sheets in `audit/reduced/`; they show neither the group nor any label. Memberships in `key_do_not_open/sample_membership.csv`.
- Report per group and per field, before arbitration: confusion matrix, raw agreement, positive agreement on the rare value (`positive=user_thread_candidate` for context), rows not rated, and after arbitration the cases left unresolved and the change of each count of the paper. The random and the targeted group are never pooled or averaged.
- Scoring: `python3 -I scripts/score_audit.py context A.csv B.csv group=random positive=user_thread_candidate`.

## R10 additions (27 December 2026, still before any human rating)
- Two packages. Raters receive only their own sheets, `RATER_INSTRUCTIONS.md` and `OUTCOME_RULE.md`. The coordinator keeps `key_do_not_open/` (key, expected identifiers, sample memberships), the scripts, the tests and this protocol.
- Key: `scripts/audit_key.py` writes the outcome of all the 117 spatial advisories from the reconciliation register; the scoring has no fallback value. Mapping of the values: `MAPPING.md`.
- Input checks before any score: both files are compared with the list of expected identifiers; a duplicate, a missing or unexpected identifier or a value outside the protocol stops the run. Empty cells are counted per rater, group and field as not rated and are never imputed.
- Reduced design, frozen: seed 20261229; random group 50 of 224 (sheet 1) and 30 of 117 (sheet 2); targeted group of 20 advisories; 6 advisories of sheet 1 and 8 of sheet 2 are in both groups and are scored in each. With 6 advisories labelled as user-mode candidates, a random sample of 50 of 224 contains none of them with probability C(218,50)/C(224,50) = 0.2154: the targeted group is needed for the rare class, and the random group serves to find candidates that the study missed.
- Report: per field and per group, before arbitration: matrix, raw agreement, kappa when defined, positive agreement on the rare value, rows not rated; then the arbitration outcomes and the change of each count of the paper.
- Limits of the protocol: it does not validate the selection of the corpus or the primary class. The 4 class changes among the 30 excluded candidates and the 7 unclear ones need a separate targeted check by the authors, or a stated limitation.
- Software tests: `python3 -I scripts/test_score_audit.py` (12 tests on fictitious data in a temporary folder; no human rating is simulated in the registers).

## R11 additions (27 December 2026, protocol version 3, still before any human rating)
Seeds, groups and row order are those of R10 (full sheets 20261227 and 20261228; reduced design 20261229; order of the reduced sheets 20261230 and 20261231). The R10 packages are kept unchanged in `versions/R10/audit_packages/`.
- Sheet 2 has the same columns in the full and in the reduced design. Four separate questions replace the two of R9: `code_present_in_zephyr`, `declaration_present_in_port`, `code_in_scope`, `bounds_readable` (yes, no, unknown).
- New scored fields of sheet 2: `object_category` (taxonomy of the codebook, plus `mixed`) and `net_buf_pool`. `allocator` stays free text. The scoring also derives `rule_outcome` from the two with the baseline rule (`MAPPING.md`), because the 65 positive predictions follow from the object label.
- `outcome` takes one of five final values. `mixed` is rejected in `outcome`; it stays a value of context, vector and object category.
- Coverage: every report states, per field and group, `none`, `partial` or `complete` for each rater and for the pair, the number rated by both, and the rated rows that lack the evidence asked (`evidence_for_context`, `evidence_for_vector`; `file_and_line` and `evidence` for sheet 2). `complete_with_evidence` is true only with complete coverage of the pair and no missing evidence. One rated pair does not make a validation; neither does complete coverage before arbitration.
- Distribution: the coordinator chooses one design and gives each rater only the folder of that design (`raters_full/rater_X` or `raters_reduced/rater_X`): two sheets, the instructions and the outcome rule. No key, no result of the paper.
- Custody: when the two files of a rater come back, the coordinator runs `python3 -I scripts/freeze_ratings.py <files...> out=<folder>` before opening them together; it copies the files and writes their SHA-256 and the time. Arbitration works on copies.
- Limited validation: if the authors rate only some fields, the paper names the fields rated and the fields left out, and does not call it a validation of the labels as a whole.
- Software tests: 18 (the 12 of R10 and 6 on these changes), on fictitious data in a temporary folder.
