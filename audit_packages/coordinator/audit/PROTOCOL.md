# Audit protocol, version 4 (R12, frozen on 27 December 2026, before any human rating)

Status: prepared, not executed. No human rating exists. Until two people complete the sheets and the disagreements are arbitrated, the validation of the labels and of the readings is open. A second language model does not replace the two people. This file is the only protocol in force; `PROTOCOL_HISTORY.md` keeps versions 1 to 3 for the record.

## 1. Raters and custody
- Two people who did not produce the labels, working alone, without a language model to decide a value.
- Each receives one folder of the chosen design (`raters_full/rater_X` or `raters_reduced/rater_X`): the sheets, `RATER_INSTRUCTIONS.md` and `OUTCOME_RULE.md`. No key, no paper, no result of the study, no file of the other rater.
- The coordinator keeps `key_do_not_open/` (key, expected identifiers, sample memberships), the scripts and this protocol, and does not rate.
- When the files of a rater come back, the coordinator freezes them before opening them together: `python3 -I scripts/freeze_ratings.py <files...> out=<new folder>` (copies, SHA-256, time). Arbitration works on copies.
- Protocol, key and sheets are frozen before distribution; `audit_packages/coordinator/VERSIONS.md` has their SHA-256. A later change needs a new version number and is recorded here.

## 2. Designs
- Full: sheet 1 with the 224 advisories, sheet 2 with the 117 spatial advisories. Row orders: seeds 20261227 (rater A) and 20261228 (rater B).
- Reduced, if the full design is not sustainable:
  - sheet 1, 64 advisories: a random group of 50 of the 224 (seed 20261229, inclusion probability 50/224) and a targeted group of 20 (the 6 user-mode candidates, the 5 advisories recoded by the rule on variants, the 7 with a second reading, the 5 read as leaving the bounds outside the positive predictions, the 2 without a faulty access); 6 advisories are in both groups;
  - sheet 2, 42 advisories: a random group of 30 of the 117 (same seed, 30/117) and the 20 targeted ones; 8 are in both groups;
  - sheet 3, 74 advisories, added in version 4: the 37 that the study labels as existing only with user mode and 37 controls drawn at random among the other 187 (seed 20270101);
  - row orders: seeds 20261230 and 20261231 (sheets 1 and 2), 20270102 and 20270103 (sheet 3).
- The sheets show no group, label or expected value. Memberships are in `key_do_not_open/sample_membership.csv`.
- Samples, identifiers and row orders of sheets 1 and 2 are those of R10. They are not changed after a result is seen.
- With 6 advisories labelled as user-mode candidates, a random sample of 50 of 224 contains none of them with probability C(218,50)/C(224,50) = 0.2154: the targeted group is needed for the rare value, and the random group serves to find candidates that the study missed.

## 3. Sheet 1: class, user mode, context, vector
One row per advisory. Values and definitions are in `RATER_INSTRUCTIONS.md`; the mapping to the labels of the study is in `MAPPING.md`.
- `primary_class`: spatial, temporal, null_dereference, user_pointer, type_confusion, uninitialised; other, unknown, mixed.
- `user_mode_only`: yes, no, unknown. It is not the same question as `context`: the 37 advisories labelled yes are defects of the isolation boundary, and the 6 with the context `user_thread_candidate` are candidates for containment.
- `context`: supervisor, interrupt_or_peripheral, user_thread_candidate, unknown, mixed.
- `vector`: ip, radio_or_bus, user_thread, peripheral, local, unknown, mixed.
- Evidence: one column per field, a quote of at most 25 words or a file and line.

## 4. Sheet 2: object and bounds
One row per spatial advisory. The sheet does not say which advisories the baseline rules classify as stopped (65) and which not (52).
- Scored fields: `object_category`, `net_buf_pool`, `outcome` (five final values: supported, conditional, within_bounds, no_faulty_access, unresolved; `mixed` is refused and exists only in `variants`), and `rule_outcome`, which the scoring derives from the first two with the baseline rule (`MAPPING.md`).
- Four documentary questions, `code_present_in_zephyr`, `declaration_present_in_port`, `code_in_scope`, `bounds_readable` (yes, no, unknown): the study recorded no value per advisory for them, so only the agreement of the two raters is reported. They document why an outcome is `unresolved`. No count of the paper rests on them, and they are not reported as validated.
- `allocator`, `buffer_reported`, `container`, `bytes_between_buffer_end_and_container_end`, `access_direction`, `documented_range`, `variants`, `doubt`: free text that documents the rating; not scored.
- Every rated row needs `release_read`, `file_and_line` and `evidence`.
- `net_buf_pool` is `not_applicable` exactly when the object is not a net_buf. The scoring refuses a file with a net_buf object and `not_applicable`, or with another object and a kind of pool; `mixed` may name a pool.
- Several accesses: the first out-of-bounds access in program order is rated, the others go to `variants`; `OUTCOME_RULE.md` gives the one outcome of an advisory with several variants.

## 5. Sheet 3: user mode only (reduced design)
The random group of sheet 1 holds 12 of the 37 advisories labelled yes and cannot check the count as a whole. Sheet 3 asks the same field, `user_mode_only`, with its evidence, on the 37 and on 37 controls. Of its 74 advisories 25 are also in sheet 1; the rater answers in both sheets. It is a targeted sheet: its agreement is reported apart, by group (`labelled_yes`, `control`), and it says nothing about the 150 advisories labelled no that are outside it. In the full design sheet 1 already covers the 224 and sheet 3 is not used.

## 6. Rules fixed in advance
- `unknown`, `unresolved` and `undetermined` are ratings: the evidence does not allow a decision. They are never guesses and never empty cells. An empty cell means "not rated" and is counted as such, never imputed.
- A rater's `unknown` or `mixed` counts as a disagreement with a label of the study and is reported in its own row and column.
- Class and sheet 2. Sheet 2 was drawn from the 117 advisories that the study labels as spatial. If, after arbitration of sheet 1, an advisory outside the 117 has the primary class spatial, the coordinator records it in the adjudicated register and the two raters fill one row of sheet 2 for it, in a separate file with the same columns. These rows are reported apart as "added after sheet 1"; they are not part of the 117, of the random group of sheet 2 or of its agreement figures. If an advisory of the 117 is arbitrated as not spatial, its row of sheet 2 stays in the files and the adjudicated register records that it leaves the spatial counts.
- The random and the targeted groups overlap, are scored separately and are never pooled or averaged. Only the random groups support an estimate for the sampled population, with its uncertainty; the targeted groups and sheet 3 are not representative.
- If the raters rate only some fields, the paper names the fields rated and the fields left out and does not call the result a validation of the labels as a whole. A field that nobody rates stays exploratory: in particular the count of 37 if `user_mode_only` is not rated.

## 7. Scoring and report
`python3 -I scripts/score_audit.py <field> <rater_A.csv> <rater_B.csv> [design=...] [group=...] [positive=<value>]`; the options are in the header of the script and the commands in `COORDINATOR_README.md`.
- Input checks before any score: duplicate, missing or unexpected identifier, value outside the protocol, `mixed` as a final outcome, incoherent object and pool. Any of them stops the run with exit code 2 and nothing is scored.
- Per field and group, before arbitration: confusion matrix of the two raters, raw agreement, Cohen's kappa when defined, positive agreement on the rare value, each rater against the study (not for the four documentary questions), rows not rated, rows rated as unknown, coverage (`none`, `partial`, `complete`) per rater and for the pair, rated rows without the evidence asked.
- `complete_with_evidence` is true only with complete coverage of the pair and no missing evidence. It describes the files received. One rated pair does not make a validation; neither does complete coverage before arbitration.
- After arbitration: every disagreement with its reason and reference, the cases left unresolved, and the change of each count of the paper, in an adjudicated register (identifier, field, previous value, new value, reason, evidence). Rows that nobody examined keep the label of the study and are not reported as verified.

## 8. What the audit does not do
It executes no code and estimates no exploitability. It does not validate the selection of the corpus, the object label of non-spatial advisories, the severity or the confidence field. The 4 class changes among the 30 excluded candidates and the 7 unclear ones are outside the sheets: they need a separate targeted check by the authors, or a stated limitation. The correspondence between tests and advisories (`data/full/tests/`) is confirmed by the authors pair by pair, outside these sheets.

## 9. Software tests
`python3 -I scripts/test_score_audit.py`: 24 tests (12 of R10, 6 of R11, 6 of R12) on fictitious identifiers in a temporary folder. They check the software only; no human rating is simulated and nothing fictitious is stored with the data.

## 10. Changes from version 3
1. Sheet 1 asks `primary_class` and `user_mode_only`, with their evidence columns; the key has both.
2. Sheet 3 of the reduced design (section 5).
3. Evidence for the fields of sheet 2: release, file and line, and quote (version 3 checked the file and line only for object, pool and rule outcome).
4. Coherence of object and pool is checked.
5. The four documentary questions can be scored between the raters; their perimeter is stated (section 4).
6. The rule for advisories whose class changes (section 6).
7. One protocol file; the earlier text moved to `PROTOCOL_HISTORY.md`.
