# Coordinator package of the human audit (R12, protocol version 4)

Do not give this folder to the raters: `audit/key_do_not_open/` holds the labels of the study.
Choose one design and give each rater only their folder of that design: `raters_full/rater_A` and `raters_full/rater_B` (224 and 117 rows), or `raters_reduced/rater_A` and `raters_reduced/rater_B` (64, 42 and 74 rows; sheet 3 is the check of the user-mode-only field, `audit/PROTOCOL.md` section 5). Each holds its sheets, `RATER_INSTRUCTIONS.md` and `OUTCOME_RULE.md`. Do not edit a sheet, the instructions or the key after distribution; `VERSIONS.md` has their SHA-256.
No human rating exists yet. Nothing here simulates one.

Run from this folder, with Python 3 and no extra package:

    python3 -I scripts/test_score_audit.py
    python3 -I scripts/score_audit.py context audit/reduced/sheet1_context_vector_rater_A.csv audit/reduced/sheet1_context_vector_rater_B.csv group=random positive=user_thread_candidate

Expected now, with empty sheets: the tests end with "Ran 24 tests ... OK"; the second command prints 50 advisories in the group, 0 rated, coverage none, agreement "not defined" and "no validation has taken place", exit code 0.

When the files come back:
1. Freeze them before opening them together: `python3 -I scripts/freeze_ratings.py <A sheet1> <A sheet2> <B sheet1> <B sheet2> out=returned_YYYY-MM-DD`. Arbitrate on copies.
2. Score each field: `primary_class`, `user_mode_only`, `context`, `vector` (sheet 1); `object_category`, `net_buf_pool`, `rule_outcome`, `outcome` (sheet 2); and, between the raters only, `code_present_in_zephyr`, `declaration_present_in_port`, `code_in_scope`, `bounds_readable` (sheet 2).
   - full design: `python3 -I scripts/score_audit.py <field> <A.csv> <B.csv> positive=<rare value>`
   - reduced design: the same with `group=random`, then with `group=targeted`. Report the two groups apart; never pool or average them, and do not generalise the targeted group.
   - sheet 3: `python3 -I scripts/score_audit.py user_mode_only <A sheet3> <B sheet3> design=user_mode_check group=labelled_yes positive=yes`, then `group=control`. It is a targeted sheet.
3. Report, before arbitration, per field and group: matrix, raw agreement, kappa when defined, positive agreement on the rare value, coverage (none, partial, complete), rows rated by both, rows rated as unknown, rows without evidence. For the random groups add an interval for the agreement; never estimate from a targeted group.
4. Arbitrate with reasons and references. Write an adjudicated register (identifier, field, previous value, new value, reason, evidence), apply the rule on advisories whose class changes (`audit/PROTOCOL.md` section 6), then recompute the counts of the paper from that register. The numeric checks of `scripts/verify_tables.py` describe the labels before adjudication: after it they are updated to the adjudicated values, not used to constrain them.

A wrong input (duplicate, missing or unexpected identifier, value outside the protocol, `mixed` as a final outcome, a net_buf with the pool `not_applicable` or another object with a kind of pool) stops the run with exit code 2 and nothing is scored.
"Complete coverage" describes the files received. It certifies no validation.

The sheets and the key can be regenerated from `data/full/` with `current_labels.py`, `make_audit_sheets.py`, `audit_sample.py`, `audit_key.py` and `build_audit_packages.py`; `VERSIONS.md` has the seeds and the SHA-256 of every file.
