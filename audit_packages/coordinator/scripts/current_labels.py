#!/usr/bin/env python3
"""R11: canonical current labels of the 224 advisories. Writes data/full/classification_224_current.csv.
data/full/classification_224.csv is the output of the labelling pass and is kept as history: its columns 'oggetto' and 'cheri'
predate the inspection of the pools. This script leaves them untouched and adds four columns:
  object_current        object label after the inspection of the pools (netbuf becomes netbuf_fisso) and the five refinements
                        of data/full/refinement_2026-12-26.csv
  rule_label_current    label of the baseline rule after the same steps, in the vocabulary of the history column 'cheri'
  rule_outcome_current  the same in the five groups of the paper: stopped, not_stopped, separate (null dereference, reported apart),
                        undetermined, scenario (unvalidated user pointer, a scenario of user mode)
  refined               yes for the five advisories whose label the refinement changed
Every other script reads the current columns from this file. Expected counts: 65 stopped, 97 not stopped, 27 separate, 20 undetermined, 15 scenario."""
import csv, os, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'); D = R + '/data/full/'
GROUP = {'fermata': 'stopped', 'non fermata': 'not_stopped', 'non fermata (pool)': 'not_stopped', 'trap, esito invariato': 'separate',
         'dipende': 'undetermined', 'fermata per costruzione': 'scenario'}
with open(D + 'classification_224.csv', newline='') as f: rows = list(csv.DictReader(f))
with open(D + 'refinement_2026-12-26.csv', newline='') as f: ref = {r['cve']: r for r in csv.DictReader(f)}
assert len(rows) == 224 and len(ref) == 5 and all(c in {o['cve'] for o in rows} for c in ref)
for o in rows:
    ob, ch = o['oggetto'], o['cheri']
    if ob == 'netbuf': ob = 'netbuf_fisso'
    if o['cve'] in ref: ob, ch = ref[o['cve']]['oggetto'], ref[o['cve']]['cheri']
    o['object_current'], o['rule_label_current'], o['rule_outcome_current'], o['refined'] = ob, ch, GROUP[ch], 'yes' if o['cve'] in ref else 'no'
n = collections.Counter(o['rule_outcome_current'] for o in rows)
assert n == {'stopped': 65, 'not_stopped': 97, 'separate': 27, 'undetermined': 20, 'scenario': 15}, n
with open(D + 'classification_224_current.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
print('classification_224_current.csv: 224 rows |', ', '.join('%s %d' % kv for kv in sorted(n.items())))
