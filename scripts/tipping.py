#!/usr/bin/env python3
"""Tipping points (R8, task T9): minimum number of uncertain predictions that must change for the order of the two
groups to reverse strictly. Difference = 100 * (A/n_A - L/n_L), A = positives on other vectors, L = positives on links.
Exact fractions. Ranges for R7 are read from data/full/inspection.csv; the R6 ranges are those of the R6 text.
Writes data/full/tipping_points.csv. Ties do not count as reversals; cases are treated as free of mutual constraints."""
import csv, os
from fractions import Fraction as F
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
insp = list(csv.DictReader(open(R + '/data/full/inspection.csv')))
link = lambda r: r['vector'] in ('ip', 'radio_or_bus')
Ls = sum(1 for r in insp if link(r) and r['inspection_outcome'] == 'supported'); Lb = sum(1 for r in insp if link(r))
As = sum(1 for r in insp if not link(r) and r['inspection_outcome'] == 'supported'); Ab = sum(1 for r in insp if not link(r))
REV = {'R6': (13, 24, 21, 41), 'R7': (13, 24, 22, 41), 'current': (Ls, Lb, As, Ab)}
GROUPS = [('all 224', 109, 115), ('117 spatial', 60, 57), ('94 spatial without fixed pools', 40, 54)]
out = []
for rev, (L0, L1, A0, A1) in REV.items():
    for name, nL, nA in GROUPS:
        d = lambda L, A: 100 * (F(A, nA) - F(L, nL))
        grid = [(L, A) for L in range(L0, L1 + 1) for A in range(A0, A1 + 1)]
        for start, (l, a) in (('restrictive', (L0, A0)), ('baseline', (L1, A1))):
            d0 = d(l, a)
            opts = sorted((abs(L - l) + abs(A - a), L, A) for L, A in grid if d(L, A) * d0 < 0)
            k, L, A = opts[0] if opts else (None, None, None)
            out.append([rev, name, start, l, a, round(float(d0), 2), k, L, A, '' if k is None else round(float(d(L, A)), 2), len(grid)])
w = csv.writer(open(R + '/data/full/tipping_points.csv', 'w', newline=''))
w.writerow(['revision', 'group', 'start', 'L', 'A', 'initial_pp', 'min_changes', 'L_new', 'A_new', 'final_pp', 'combinations']); w.writerows(out)
for r in out: print(*r, sep=' | ')
