#!/usr/bin/env python3
"""R9: sensitivity that uses the source reading of all the spatial advisories (117 of the corpus, 128 with the 11 spatial ones of the 30 excluded).
S = reading 'supported' (the access leaves the bounds), C = 'conditional'. The other three outcomes stay in the denominators.
Gap = 100 * (share on the other vectors - share on communication links), with S only and with S and C. Exact fractions.
'turn' = number of conditional link readings that, added to S with everything else unchanged, make the gap negative.
The scenarios describe ways of counting; the conditions of the conditional readings need not hold together. No probability and no effect is estimated.
Writes data/full/readings_sensitivity.csv and .json."""
import csv, json, os
from fractions import Fraction as F
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'); D = R + '/data/full/'
rd = lambda p: list(csv.DictReader(open(p)))
rec = rd(D + 'reconciliation_117.csv'); x = [r for r in rd(D + 'excluded30/classification_excluded30.csv') if r['classe'] == 'spaziale']
rdg = {r['cve']: r for r in rd(D + 'excluded30/reading_spatial.csv')}
assert len(rec) == 117 and len({r['cve'] for r in rec}) == 117 and len(x) == 11
main = [(r['vector'] in ('rete', 'radio'), r['baseline_object'] == 'net_buf fixed pool', r['reading_outcome']) for r in rec]
nb = [r for r in x if r['oggetto'] == 'netbuf']; assert len(nb) == 4 and all(rdg[r['cve']]['object_category'] == 'netbuf_fixed' for r in nb), 'the four added net_buf are not all fixed pools'
extra = [(r['vettore'] in ('rete', 'radio'), r['oggetto'] == 'netbuf', r['reading_outcome']) for r in x]
rows = []
for name, s, drop in (('117 spatial', main, False), ('94 without fixed pools', main, True), ('128 spatial, extended', main + extra, False), ('101 without fixed pools, extended', main + extra, True)):
    g = lambda link, o: sum(1 for l, p, q in s if l == link and q == o and not (drop and p)); n = lambda link: sum(1 for l, p, q in s if l == link and not (drop and p))
    nl, na = n(True), n(False); sl, cl_, sa, ca = g(True, 'supported'), g(True, 'conditional'), g(False, 'supported'), g(False, 'conditional')
    gap = lambda l, a: 100 * (F(a, na) - F(l, nl)); turn = next((k for k in range(cl_ + 1) if gap(sl + k, sa) < 0), None)
    assert nl + na == int(name.split()[0])
    rows.append(dict(set=name, n_link=nl, S_link=sl, C_link=cl_, n_other=na, S_other=sa, C_other=ca, gap_S_pp=round(float(gap(sl, sa)), 2), gap_SC_pp=round(float(gap(sl + cl_, sa + ca)), 2), turn_link_conditional=turn))
w = csv.DictWriter(open(D + 'readings_sensitivity.csv', 'w', newline=''), fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
fx = [dict(cve=r['cve'], vector=r['vettore'], label=r['oggetto'], reading_object=rdg[r['cve']]['object_category'], reading_outcome=r['reading_outcome']) for r in nb]
json.dump(dict(rows=rows, added_fixed_pools=fx), open(D + 'readings_sensitivity.json', 'w'), indent=1)
for r in rows: print(r)
for f in fx: print(f)
