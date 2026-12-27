#!/usr/bin/env python3
"""Sensitivity analysis on the extended set of 254 (R8.2): the 224 advisories of the corpus plus the 30 excluded
candidates labelled in R8.1. Same definitions as scripts/scenarios.py and scripts/tipping.py, exact fractions:
  L = positives on communication links, A = positives on the other vectors; differences other minus link, in points,
  over the whole set, over the spatial advisories and over the spatial advisories without fixed pools.
Three grids: full (conditional and unresolved vary), conditional_only, globals_only.
Tipping points: minimum number of uncertain predictions that must change for the order of the two groups to reverse strictly.
For the 30, the outcome of a positive prediction is the source reading in data/full/excluded30/classification_excluded30.csv,
and a net_buf object counts as a fixed pool when that reading finds a fixed pool.
Check: the same code restricted to the 224 must reproduce data/full/scenarios_summary.json and the current rows of tipping_points.csv.
Writes data/full/excluded30/scenarios_254_full.csv, scenarios_254_conditional_only.csv, scenarios_254_globals_only.csv,
scenarios_254_summary.json and tipping_points_254.csv. The combinations carry no probability weights; labels and readings are model-assisted."""
import csv, json, os
from fractions import Fraction as F
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'); D = R + '/data/full/'; X = D + 'excluded30/'
rd = lambda p: list(csv.DictReader(open(p)))
# corpus of 224, as in scenarios.py
rows = rd(D + 'classification_224_current.csv'); ref = {r['cve']: r for r in rd(D + 'refinement_2026-12-26.csv')}
insp = {r['cve']: r for r in rd(D + 'inspection.csv')}
corpus = []
for o in rows:
    ob, ch = o['object_current'], o['rule_label_current']   # canonical current labels, from scripts/current_labels.py
    pos = ch == 'fermata'
    corpus.append(dict(cve=o['cve'], link=o['vettore'] in ('rete', 'radio'), spatial=o['classe'] == 'spaziale', fixed=ob == 'netbuf_fisso', glob=ob == 'globale',
                       pos=pos, out=insp[o['cve']]['inspection_outcome'] if pos else '', part='corpus'))
# the 30 excluded candidates
rdg = {r['cve']: r for r in rd(X + 'reading_spatial.csv')}
extra = []
for o in rd(X + 'classification_excluded30.csv'):
    pos = o['cheri'] == 'fermata'; sp = o['classe'] == 'spaziale'
    fixed = sp and o['oggetto'] == 'netbuf' and rdg[o['cve']]['object_category'] == 'netbuf_fixed'
    if sp and o['oggetto'] == 'netbuf': assert rdg[o['cve']]['object_category'] in ('netbuf_fixed', 'netbuf_heap'), o['cve']
    extra.append(dict(cve=o['cve'], link=o['vettore'] in ('rete', 'radio'), spatial=sp, fixed=fixed, glob=o['oggetto'] == 'globale',
                      pos=pos, out=o['reading_outcome'] if pos else '', part='excluded30'))
assert len(corpus) == 224 and len(extra) == 30 and len({r['cve'] for r in corpus + extra}) == 254, 'identifiers'
sign = lambda x: (x > 0) - (x < 0)
def analyse(S, tag, write):
    n = lambda f: sum(1 for r in S if f(r))
    nl_all = n(lambda r: r['link']); no_all = len(S) - nl_all
    nl = n(lambda r: r['spatial'] and r['link']); no = n(lambda r: r['spatial'] and not r['link'])
    fl = n(lambda r: r['fixed'] and r['link']); fo = n(lambda r: r['fixed'] and not r['link'])
    P = [r for r in S if r['pos']]; assert all(r['out'] in ('supported', 'conditional', 'unresolved') for r in P)
    c = lambda lk, f: sum(1 for r in P if r['link'] == lk and f(r))
    Lmax, Amax = c(True, lambda r: 1), c(False, lambda r: 1)
    Lmin, Amin = c(True, lambda r: r['out'] == 'supported'), c(False, lambda r: r['out'] == 'supported')
    Lc, Ac = Lmin + c(True, lambda r: r['out'] == 'conditional'), Amin + c(False, lambda r: r['out'] == 'conditional')
    Lg, Ag = Lmax - c(True, lambda r: r['glob'] and r['out'] != 'supported'), Amax - c(False, lambda r: r['glob'] and r['out'] != 'supported')
    assert nl_all + no_all == len(S) and fl <= nl and fo <= no and Lmin <= Lc <= Lmax and Amin <= Ac <= Amax, 'inconsistent denominators'
    dall = lambda L, A: 100 * (F(A, no_all) - F(L, nl_all)); dsp = lambda L, A: 100 * (F(A, no) - F(L, nl)); dnp = lambda L, A: 100 * (F(A, no - fo) - F(L, nl - fl))
    def grid(l0, l1, a0, a1, name):
        out = []
        for L in range(l0, l1 + 1):
            for A in range(a0, a1 + 1):
                al, Dv, E = dall(L, A), dsp(L, A), dnp(L, A)
                out.append(dict(link=L, other=A, all_pp=al, spatial_pp=Dv, no_pool_pp=E, signed_decrease_pp=Dv - E, absolute_decrease_pp=abs(Dv) - abs(E), sign_reversal=int(sign(Dv) * sign(E) < 0)))
        if write:
            w = csv.writer(open(X + 'scenarios_254_%s.csv' % name, 'w', newline='')); w.writerow(out[0].keys())
            for r in out: w.writerow([r['link'], r['other']] + ['%.9f' % float(r[k]) for k in ('all_pp', 'spatial_pp', 'no_pool_pp', 'signed_decrease_pp', 'absolute_decrease_pp')] + [r['sign_reversal']])
        def summ(k):
            v = [r[k] for r in out]
            return dict(min=round(float(min(v)), 2), max=round(float(max(v)), 2), min1=round(float(min(v)), 1), max1=round(float(max(v)), 1), positive=sum(x > 0 for x in v), zero=sum(x == 0 for x in v), negative=sum(x < 0 for x in v))
        s = {k: summ(k) for k in ('all_pp', 'spatial_pp', 'no_pool_pp', 'signed_decrease_pp', 'absolute_decrease_pp')}
        s['n'] = len(out); s['strict_sign_reversals_D_E'] = sum(r['sign_reversal'] for r in out)
        s['all_direction_reversed_vs_baseline'] = sum(1 for r in out if sign(r['all_pp']) * sign(dall(Lmax, Amax)) < 0)
        return s
    tip = []
    for name, d in (('all', dall), ('spatial', dsp), ('spatial without fixed pools', dnp)):
        g = [(L, A) for L in range(Lmin, Lmax + 1) for A in range(Amin, Amax + 1)]
        for start, (l, a) in (('restrictive', (Lmin, Amin)), ('baseline', (Lmax, Amax))):
            d0 = d(l, a); opts = sorted((abs(L - l) + abs(A - a), L, A) for L, A in g if d(L, A) * d0 < 0)
            k, L, A = opts[0] if opts else (None, None, None)
            tip.append([tag, name, start, l, a, round(float(d0), 2), k, L, A, '' if k is None else round(float(d(L, A)), 2), len(g)])
    r2 = lambda x: round(float(x), 2)
    return dict(n=len(S), denominators=dict(link_all=nl_all, other_all=no_all, link_spatial=nl, other_spatial=no, link_fixed=fl, other_fixed=fo),
                ranges=dict(L=[Lmin, Lmax], A=[Amin, Amax], L_conditional_only=[Lmin, Lc], A_conditional_only=[Amin, Ac], L_globals_only=[Lg, Lmax], A_globals_only=[Ag, Amax]),
                grid_full=grid(Lmin, Lmax, Amin, Amax, 'full'), grid_conditional_only=grid(Lmin, Lc, Amin, Ac, 'conditional_only'), grid_globals_only=grid(Lg, Lmax, Ag, Amax, 'globals_only'),
                baseline_rule=[r2(dsp(Lmax, Amax)), r2(dnp(Lmax, Amax))], inspection_supported=[r2(dsp(Lmin, Amin)), r2(dnp(Lmin, Amin))],
                baseline_all_pp=r2(dall(Lmax, Amax)), supported_all_pp=r2(dall(Lmin, Amin)),
                shares=dict(link_baseline=[Lmax, nl], other_baseline=[Amax, no], link_supported=[Lmin, nl], other_supported=[Amin, no],
                            link_baseline_no_pool=[Lmax, nl - fl], other_baseline_no_pool=[Amax, no - fo])), tip
# check: the 224 alone reproduce the published summary and tipping points
c224, t224 = analyse(corpus, '224', False)
pub = json.load(open(D + 'scenarios_summary.json'))
for k in ('denominators', 'ranges', 'grid_full', 'grid_conditional_only', 'grid_globals_only', 'baseline_all_pp', 'supported_all_pp'):
    got = c224[k]
    if k.startswith('grid'): got = {a: ({b: c for b, c in v.items() if b not in ('min1', 'max1')} if isinstance(v, dict) else v) for a, v in got.items()}
    assert got == pub[k], ('the 224 do not reproduce scenarios_summary.json', k)
assert c224['baseline_rule'] == list(pub['baseline_rule']) and c224['inspection_supported'] == list(pub['inspection_supported'])
cur = [r for r in rd(D + 'tipping_points.csv') if r['revision'] == 'current']
assert [str(t[6]) for t in t224] == [r['min_changes'] for r in cur], 'the 224 do not reproduce tipping_points.csv'
S, tip = analyse(corpus + extra, '254', True)
S['check_224_reproduced'] = True; S['tipping'] = {'%s, from %s' % (t[1], t[2]): dict(L=t[3], A=t[4], initial_pp=t[5], min_changes=t[6], L_new=t[7], A_new=t[8], final_pp=t[9]) for t in tip}
S['tipping_224'] = {'%s, from %s' % (t[1], t[2]): t[6] for t in t224}
w = csv.writer(open(X + 'tipping_points_254.csv', 'w', newline='')); w.writerow(['set', 'group', 'start', 'L', 'A', 'initial_pp', 'min_changes', 'L_new', 'A_new', 'final_pp', 'combinations']); w.writerows(t224 + tip)
json.dump(S, open(X + 'scenarios_254_summary.json', 'w'), indent=1); print(json.dumps(S, indent=1))
