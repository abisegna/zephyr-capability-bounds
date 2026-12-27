#!/usr/bin/env python3
"""Robustness subsets (R8): the main shares recomputed on subsets of the corpus defined from the advisory metadata,
and bounds for the 30 excluded advisories that state a memory-safety effect. Writes data/full/subsets.csv."""
import csv, json, re, os, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
adv = {a['ghsa_id']: a for a in json.load(open(R + '/data/advisories.json'))}
rows = list(csv.DictReader(open(R + '/data/full/classification_224_current.csv')))
ref = {r['cve']: r for r in csv.DictReader(open(R + '/data/full/refinement_2026-12-26.csv'))}
insp = {r['cve']: r['inspection_outcome'] for r in csv.DictReader(open(R + '/data/full/inspection.csv'))}
for o in rows: o['oggetto'], o['cheri'] = o['object_current'], o['rule_label_current']   # canonical current labels, from scripts/current_labels.py
grp = collections.defaultdict(list)
for r in csv.DictReader(open(R + '/data/full/common_cause_groups.csv')):
    key = r.get('group') or r.get('ref') or r.get('fix') or list(r.values())[0]
    for g in re.findall(r'GHSA-[0-9a-z-]+', ' '.join(r.values())): grp[key].append(g)
dup = set()
for k, l in grp.items():
    for g in sorted(set(l))[1:]: dup.add(g)
def cred(o): a = adv[o['id']]; return bool(a.get('credits_detailed') or a.get('credits'))
def poc(o): return bool(re.search(r'proof of concept|PoC', adv[o['id']].get('description') or ''))
SUB = [('all', lambda o: True), ('credited reporter', cred), ('no credited reporter', lambda o: not cred(o)), ('cites a proof of concept', poc),
       ('high or critical severity', lambda o: o['severity'].lower() in ('high', 'critical')), ('one advisory per shared fix', lambda o: o['id'] not in dup),
       ('high-confidence labels', lambda o: o['confidenza'] in ('alta', 'high'))]
out = []
for name, f in SUB:
    s = [o for o in rows if f(o)]; n = len(s)
    st = sum(o['cheri'] == 'fermata' for o in s); su = sum(insp.get(o['cve']) == 'supported' for o in s)
    fx = sum(o['oggetto'] == 'netbuf_fisso' and o['classe'] == 'spaziale' for o in s); te = sum(o['classe'] == 'temporale' for o in s)
    out.append([name, n, st, round(100 * st / n, 1), su, round(100 * su / n, 1), fx, round(100 * fx / n, 1), te, round(100 * te / n, 1)])
w = csv.writer(open(R + '/data/full/subsets.csv', 'w', newline=''))
w.writerow(['subset', 'n', 'baseline_stopped', 'pct', 'supported', 'pct', 'fixed_pool', 'pct', 'temporal', 'pct']); w.writerows(out)
for r in out: print(*r, sep=' | ')
# one advisory per shared fix: the representative is the first GHSA identifier in alphabetical order (an arbitrary, reproducible choice).
# Range over every choice of representative: per group, the minimum and the maximum of the indicator.
def rng(flag):
    solo = [o for o in rows if all(o['id'] not in l for l in grp.values())]
    lo = hi = sum(flag(o) for o in solo); byid = {o['id']: o for o in rows}
    for l in grp.values():
        v = [flag(byid[g]) for g in set(l) if g in byid]
        if v: lo += min(v); hi += max(v)
    return lo, hi, len(solo) + sum(1 for l in grp.values() if any(g in byid for g in l))
b = rng(lambda o: o['cheri'] == 'fermata'); u = rng(lambda o: insp.get(o['cve']) == 'supported')
print('one per shared fix, any representative: n=%d; baseline %d to %d (%.1f%% to %.1f%%); supported %d to %d (%.1f%% to %.1f%%)' % (b[2], b[0], b[1], 100*b[0]/b[2], 100*b[1]/b[2], u[0], u[1], 100*u[0]/u[2], 100*u[1]/u[2]))
# Excluded advisories: 30 of the 115 state a memory-safety effect according to a model-assisted reading; 10 of the 30 are spatial.
# With classes and rules fixed, the baseline rule classifies only spatial errors as stopped, so at most the 10 can be added.
ex = [r for r in csv.DictReader(open(R + '/data/full/excluded_reading.csv')) if r['verdict'] == 'yes']
nsp = sum(r['class'] == 'spatial' for r in ex); N = len(rows) + len(ex)
B = sum(o['cheri'] == 'fermata' for o in rows); S_ = sum(v == 'supported' for v in insp.values())
assert len(rows) == 224 and len(insp) == B, 'inconsistent denominators'
print('excluded with a stated effect: %d (%d spatial); corpus extended to %d' % (len(ex), nsp, N))
print('baseline: %d/%d = %.1f%% to %d/%d = %.1f%%' % (B, N, 100*B/N, B+nsp, N, 100*(B+nsp)/N))
print('supported, hypothetical (every new spatial case inspected and supported): %d/%d = %.1f%% to %d/%d = %.1f%%' % (S_, N, 100*S_/N, S_+nsp, N, 100*(S_+nsp)/N))
json.dump(dict(n_extended=N, excluded_with_effect=len(ex), excluded_spatial=nsp, baseline=[B, B+nsp], supported_hypothetical=[S_, S_+nsp],
               one_per_fix=dict(n=b[2], baseline=[b[0], b[1]], supported=[u[0], u[1]])), open(R + '/data/full/subsets_bounds.json', 'w'), indent=1)
