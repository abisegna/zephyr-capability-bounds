# Repetition of the corpus pass: design and expectations (written before the runs)

Written on 28 December 2026, before any repetition was started.

## Design
- Input: the same eight batches of the corpus pass (224 advisories; fields id, cve, cwe, severity, summary, text) and the same codebook, copied to `input/`. No label of any earlier pass is in that folder.
- Two repetitions, each by eight agents (one per batch) that read only the codebook and their batch:
  - R-same: Claude Sonnet 5.6, the model of the corpus pass (measures the stability of the same model);
  - R-other: Claude Opus 5.6, a different model of the same family.
- Default sampling settings, no fixed seed, as in the corpus pass.
- Compared with the raw output of the corpus pass (`data/full/out_*.json`), before the five label changes that followed the source inspection.

## Measures (fixed here)
- For each of the five label fields (classe, solo_userspace, contesto, oggetto, vettore): raw agreement and Cohen's kappa for each pair of passes, and Fleiss' kappa over the three.
- The rule outcome (computed by the function of `scripts/merge_full.py` from classe and oggetto): the same measures.
- The headline counts under each pass: advisories that the rules predict as stopped (65 in the corpus pass after inspection changes), user-mode only (37), containable by user mode (6), on communication links (109).
- The number of advisories on which the three passes give the same value in all five fields.

## Expectations
- Class and user-mode field: high agreement (kappa above 0.8), as in the pilot comparison.
- Object field: lower than class, because the codebook separates categories (global, subobject, other pool, undefined) that the text of an advisory often does not decide.
- Context field: few values other than supervisor; kappa may be low even with high raw agreement, because one category dominates.
- We have no prediction on the size of the change of the count of advisories predicted as stopped.

## Use of the result
- The labels of the corpus are not changed by the repetitions.
- Every result is reported, also if the agreement is low.
- A repetition by a model is not an independent human rating.
