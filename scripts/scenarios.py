#!/usr/bin/env python3
"""Count combinations for the uncertain positive predictions (R7, task T1). Exact fractions.
L = positives on communication links (IP, radio, bus), A = positives on the other vectors.
Signed differences, other minus link, in percentage points:
  all  = 100*(A/n_other_all - L/n_link_all)     whole corpus
  D    = 100*(A/n_other_sp  - L/n_link_sp)      spatial advisories
  E    = 100*(A/(n_other_sp-f_other) - L/(n_link_sp-f_link))   spatial advisories without fixed pools
The numerators do not change when the fixed pools are excluded: the rule already classifies them as negative.
Three grids: full (every uncertain positive prediction varies: conditional and unresolved), conditional_only (the unresolved stay out of the
positives, only the conditional vary), globals_only (only the global objects that the inspection does not support vary).
Reads the labelled records and data/full/inspection.csv; writes data/full/scenarios_full.csv, scenarios_conditional_only.csv,
scenarios_globals_only.csv and scenarios_summary.json. Names and sizes are generated from the data.
The combinations carry no probability weights."""
import csv, json, os
from fractions import Fraction as F
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
rows = list(csv.DictReader(open(R + '/data/full/classification_224_current.csv')))
ref = {r['cve']: r for r in csv.DictReader(open(R + '/data/full/refinement_2026-12-26.csv'))}
for o in rows: o['oggetto'], o['cheri'] = o['object_current'], o['rule_label_current']   # canonical current labels, from scripts/current_labels.py
insp = {r['cve']: r for r in csv.DictReader(open(R + '/data/full/inspection.csv'))}
link = lambda o: o['vettore'] in ('rete', 'radio')
pos = [o for o in rows if o['cheri'] == 'fermata']
sup = lambda o: insp[o['cve']]['inspection_outcome'] == 'supported'
cond = lambda o: insp[o['cve']]['inspection_outcome'] == 'conditional'
glob_unc = lambda o: o['oggetto'] == 'globale' and not sup(o)
nl_all = sum(map(link, rows)); no_all = len(rows) - nl_all
sp = [o for o in rows if o['classe'] == 'spaziale']
nl = sum(map(link, sp)); no = len(sp) - nl
fl = sum(1 for o in sp if link(o) and o['oggetto'] == 'netbuf_fisso'); fo = sum(1 for o in sp if not link(o) and o['oggetto'] == 'netbuf_fisso')
Lmax = sum(map(link, pos)); Amax = len(pos) - Lmax
Lmin = sum(1 for o in pos if link(o) and sup(o)); Amin = sum(1 for o in pos if not link(o) and sup(o))
L64 = Lmax - sum(1 for o in pos if link(o) and glob_unc(o)); A64 = Amax - sum(1 for o in pos if not link(o) and glob_unc(o))
Lc = Lmin + sum(1 for o in pos if link(o) and cond(o)); Ac = Amin + sum(1 for o in pos if not link(o) and cond(o))
sign = lambda x: (x > 0) - (x < 0)
def grid(l0, a0, path, Lmax=Lmax, Amax=Amax):
    out = []
    for L in range(l0, Lmax + 1):
        for A in range(a0, Amax + 1):
            al = 100 * (F(A, no_all) - F(L, nl_all)); D = 100 * (F(A, no) - F(L, nl)); E = 100 * (F(A, no - fo) - F(L, nl - fl))
            out.append(dict(link=L, other=A, all_pp=al, spatial_pp=D, no_pool_pp=E, signed_decrease_pp=D - E, absolute_decrease_pp=abs(D) - abs(E),
                            sign_reversal=int(sign(D) * sign(E) < 0)))
    w = csv.writer(open(path, 'w', newline='')); w.writerow(out[0].keys())
    for r in out:
        w.writerow([r['link'], r['other']] + ['%.9f' % float(r[k]) for k in ('all_pp', 'spatial_pp', 'no_pool_pp', 'signed_decrease_pp', 'absolute_decrease_pp')] + [r['sign_reversal']])
    def summ(k):
        v = [r[k] for r in out]
        return dict(min=round(float(min(v)), 2), max=round(float(max(v)), 2), positive=sum(x > 0 for x in v), zero=sum(x == 0 for x in v), negative=sum(x < 0 for x in v))
    s = {k: summ(k) for k in ('all_pp', 'spatial_pp', 'no_pool_pp', 'signed_decrease_pp', 'absolute_decrease_pp')}
    s['n'] = len(out); s['strict_sign_reversals_D_E'] = sum(r['sign_reversal'] for r in out)
    base_all = sign(100 * (F(Amax, no_all) - F(Lmax, nl_all)))
    s['all_direction_reversed_vs_baseline'] = sum(1 for r in out if sign(r['all_pp']) * base_all < 0)
    return s
checks = [nl_all + no_all == len(rows), nl + no == len(sp), Lmin <= Lc <= Lmax, Amin <= Ac <= Amax, len(pos) == len(insp), fl <= nl, fo <= no]
assert all(checks), ('inconsistent denominators', checks)
S = dict(denominators=dict(link_all=nl_all, other_all=no_all, link_spatial=nl, other_spatial=no, link_fixed=fl, other_fixed=fo),
         ranges=dict(L=[Lmin, Lmax], A=[Amin, Amax], L_conditional_only=[Lmin, Lc], A_conditional_only=[Amin, Ac], L_globals_only=[L64, Lmax], A_globals_only=[A64, Amax]),
         grid_full=grid(Lmin, Amin, R + '/data/full/scenarios_full.csv'),
         grid_conditional_only=grid(Lmin, Amin, R + '/data/full/scenarios_conditional_only.csv', Lc, Ac),
         grid_globals_only=grid(L64, A64, R + '/data/full/scenarios_globals_only.csv'))
ex = lambda L, A: (round(float(100 * (F(A, no) - F(L, nl))), 2), round(float(100 * (F(A, no - fo) - F(L, nl - fl))), 2))
S['example_all_uncertain_link_none_other'] = dict(L=Lmax, A=Amin, spatial_pp_before_after=ex(Lmax, Amin)); S['baseline_rule'] = ex(Lmax, Amax); S['inspection_supported'] = ex(Lmin, Amin)
S['baseline_all_pp'] = round(float(100 * (F(Amax, no_all) - F(Lmax, nl_all))), 2); S['supported_all_pp'] = round(float(100 * (F(Amin, no_all) - F(Lmin, nl_all))), 2)
json.dump(S, open(R + '/data/full/scenarios_summary.json', 'w'), indent=1); print(json.dumps(S, indent=1))
