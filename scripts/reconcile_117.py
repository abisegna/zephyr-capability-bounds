#!/usr/bin/env python3
"""Reconciliation of the 117 spatial advisories (R8, P0.2). One row per advisory, joined by GHSA identifier.
Rows of the matrix: outcome of the baseline rules (positive 65, negative 40, undetermined 12).
Columns: outcome of the source reading in one taxonomy for all 117:
  supported      the access leaves the bounds for every in-scope variant and every documented length
  conditional    it leaves them only beyond a length, or for some positions, layouts, drivers or configurations
  no_trap        it stays within the bounds for every documented length
  no_oob_access  no out-of-bounds access found on the path that the advisory describes
  unresolved     declaration or allocation not read
  disagree       two model readings give different outcomes; not arbitrated (none after arbitration_F.csv)
The type of evidence is a separate field. Executions are listed apart and never change the reading.
All readings are model-assisted; none is a human validation and the matrix is not a measure of accuracy.
Writes data/full/reconciliation_117.csv, reconciliation_matrix.csv and reconciliation_summary.json."""
import csv, json, os, glob, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
rd = lambda p: list(csv.DictReader(open(R + '/data/full/' + p)))
rows = rd('classification_224_current.csv'); ref = {r['cve']: r for r in rd('refinement_2026-12-26.csv')}
for o in rows: o['oggetto'], o['cheri'] = o['object_current'], o['rule_label_current']   # canonical current labels, from scripts/current_labels.py
sp = [o for o in rows if o['classe'] == 'spaziale']
assert len(sp) == 117 and len({o['id'] for o in sp}) == 117 and len({o['cve'] for o in sp}) == 117, 'identifiers not one to one'
insp = {r['cve']: r for r in rd('inspection.csv')}
first = {}
for f in sorted(glob.glob(R + '/data/full/negatives_check/verdict_[ABCD]_*.csv')):
    for r in csv.DictReader(open(f)):
        if r.get('part') == 'variant': continue
        assert r['cve'] not in first, r['cve']
        first[r['cve']] = (r['outcome_on_port'], os.path.basename(f))
second = {r['cve']: r['outcome_on_port'] for r in rd('negatives_check/verdict_E_second_reading.csv')}
arb = {r['cve']: r for r in rd('negatives_check/arbitration_F.csv')}
exe = collections.defaultdict(list)
for r in rd('executions.csv'): exe[r['cve']].append(r['test_id'])
MAP = {'trapped': 'supported', 'conditional': 'conditional', 'not_trapped': 'no_trap', 'no_oob_access': 'no_oob_access', 'unresolved': 'unresolved'}
# recodes inside the common taxonomy, with the reason
RECODE = {'CVE-2026-5589': ('no_oob_access', 'first reading: outcome not_trapped with the note that no out-of-bounds access was found on the described path; the second reading finds none'),
          'CVE-2026-10657': ('no_oob_access', 'first reading: the comparison stops at the first differing byte, inside the buffer; the executed statement (cases-12) performs no out-of-bounds access')}
BASE = {'fermata': 'positive', 'non fermata': 'negative', 'indeterminato': 'undetermined', 'dipende': 'undetermined'}
OBJ = {'globale': 'global', 'stack': 'stack', 'heap': 'heap', 'slab': 'slab', 'netbuf_heap': 'net_buf heap-backed pool', 'netbuf_fisso': 'net_buf fixed pool',
       'subobject': 'sub-object', 'hardware': 'peripheral access', 'pool_altro': 'other pool', 'indefinito': 'undetermined'}
out = []
for o in sp:
    c = o['cve']; ch = o['cheri']; base = 'positive' if ch == 'fermata' else 'negative' if ch.startswith('non fermata') else 'undetermined'
    if base == 'positive':
        oc = insp[c]['inspection_outcome']; ev = 'source reading, register of the 65' + ('; cited lines re-read' if insp[c]['lines_reread'] else ''); src = 'inspection.csv'; s2 = ''; note = ''
    else:
        f1, src = first[c]; oc = MAP[f1]; s2 = second.get(c, ''); note = ''
        ev = 'source reading, one pass'
        if c in RECODE: oc, note = RECODE[c]; 
        if s2:
            ev = 'two source readings, the second without access to the first'
            if MAP[s2] != oc: oc, note = 'disagree', 'first reading %s, second reading %s' % (MAP[f1], MAP[s2])
            if oc == 'disagree' and c in arb:
                oc = MAP[arb[c]['arbitrated_outcome']]; ev = 'two source readings and a third reading that applies the written rule'; note += '; arbitrated: ' + oc
    out.append(collections.OrderedDict(ghsa=o['id'], cve=c, vector=o['vettore'], baseline_object=OBJ[o['oggetto']], baseline_outcome=base, reading_outcome=oc,
                                       evidence_type=ev, second_reading=MAP.get(s2, ''), executed=' '.join(exe.get(c, [])), register=src, note=note))
assert len(out) == 117
w = csv.DictWriter(open(R + '/data/full/reconciliation_117.csv', 'w', newline=''), fieldnames=list(out[0].keys()), quoting=csv.QUOTE_ALL); w.writeheader(); w.writerows(out)
COLS = ['supported', 'conditional', 'no_trap', 'no_oob_access', 'unresolved', 'disagree']
m = collections.Counter((r['baseline_outcome'], r['reading_outcome']) for r in out)
mo = collections.Counter((r['baseline_outcome'], r['baseline_object'], r['reading_outcome']) for r in out)
w = csv.writer(open(R + '/data/full/reconciliation_matrix.csv', 'w', newline='')); w.writerow(['baseline_outcome', 'baseline_object', 'n'] + COLS)
tot = collections.Counter()
for b in ('positive', 'negative', 'undetermined'):
    objs = sorted({r['baseline_object'] for r in out if r['baseline_outcome'] == b})
    for ob in objs:
        v = [mo[(b, ob, k)] for k in COLS]; w.writerow([b, ob, sum(v)] + v)
    v = [m[(b, k)] for k in COLS]; w.writerow([b, 'all', sum(v)] + v); print(b, sum(v), dict(zip(COLS, v)))
    for k, x in zip(COLS, v): tot[k] += x
w.writerow(['all', 'all', sum(tot.values())] + [tot[k] for k in COLS]); print('all', sum(tot.values()), dict(tot))
assert sum(tot.values()) == 117 and sum(m[('positive', k)] for k in COLS) == 65 and sum(m[('negative', k)] for k in COLS) == 40 and sum(m[('undetermined', k)] for k in COLS) == 12
link = lambda r: r['vector'] in ('rete', 'radio')
S = dict(matrix={b: {k: m[(b, k)] for k in COLS} for b in ('positive', 'negative', 'undetermined')}, total=dict(tot),
         link={k: sum(1 for r in out if link(r) and r['reading_outcome'] == k) for k in COLS}, other={k: sum(1 for r in out if not link(r) and r['reading_outcome'] == k) for k in COLS},
         fixed_pool={k: sum(1 for r in out if r['baseline_object'] == 'net_buf fixed pool' and r['reading_outcome'] == k) for k in COLS},
         non_positive_read_as_supported=[r['cve'] for r in out if r['baseline_outcome'] != 'positive' and r['reading_outcome'] == 'supported'],
         not_arbitrated=[(r['cve'], r['note']) for r in out if r['reading_outcome'] == 'disagree'],
         arbitrated=[(r['cve'], r['note']) for r in out if 'arbitrated' in r['note']],
         second_readings=dict(n=sum(1 for r in out if r['second_reading']), agree=sum(1 for r in out if r['second_reading'] and 'arbitrated' not in r['note'])),
         evidence=dict(collections.Counter(r['evidence_type'] for r in out)),
         executed=dict(collections.Counter(r['baseline_outcome'] for r in out if r['executed'])))
json.dump(S, open(R + '/data/full/reconciliation_summary.json', 'w'), indent=1); print(json.dumps({k: S[k] for k in ('link', 'other', 'fixed_pool', 'non_positive_read_as_supported', 'not_arbitrated', 'arbitrated', 'second_readings', 'executed')}, indent=0))
