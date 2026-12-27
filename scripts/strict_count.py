#!/usr/bin/env python3
"""Uniform strict count of the 65 'stopped' predictions: for how many does the source inspection show
that the prediction holds for any out-of-bounds access. Reads the labelled records and the inspection register (data/full/inspection.csv, built by scripts/build_inspection.py).
Usage: python3 scripts/strict_count.py   (prints the counts, writes data/full/strict_count.json)"""
import csv, json, os, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
rows = list(csv.DictReader(open(R + '/data/full/classification_224_current.csv')))
ref = {r['cve']: r for r in csv.DictReader(open(R + '/data/full/refinement_2026-12-26.csv'))}
for o in rows: o['oggetto'], o['cheri'] = o['object_current'], o['rule_label_current']   # canonical current labels, from scripts/current_labels.py
link = lambda o: o['vettore'] in ('rete', 'radio')
pos = [o for o in rows if o['cheri'] == 'fermata']
V = {r['cve']: {'supported': 'holds', 'conditional': 'depends', 'unresolved': 'unresolved'}[r['inspection_outcome']]
     for r in csv.DictReader(open(R + '/data/full/inspection.csv'))}
assert len(pos) == 65 and all(o['cve'] in V for o in pos)
tab = collections.OrderedDict()
for o in pos:
    t = tab.setdefault(o['oggetto'], dict(n=0, holds=0, depends=0, unresolved=0, n_link=0, holds_link=0))
    t['n'] += 1; t[V[o['cve']]] += 1; t['n_link'] += link(o); t['holds_link'] += link(o) and V[o['cve']] == 'holds'
H = sum(t['holds'] for t in tab.values()); HL = sum(t['holds_link'] for t in tab.values())
sp = [o for o in rows if o['classe'] == 'spaziale']
nl = sum(link(o) for o in sp); no = len(sp) - nl
fl = sum(1 for o in sp if link(o) and o['oggetto'] == 'netbuf_fisso'); fo = sum(1 for o in sp if not link(o) and o['oggetto'] == 'netbuf_fisso')
sl = sum(1 for o in pos if link(o)); so = len(pos) - sl
gap = lambda L, A: (100 * (A / no - L / nl), 100 * (A / (no - fo) - L / (nl - fl)))
S = [gap(L, A) for L in range(HL, sl + 1) for A in range(H - HL, so + 1)]
out = dict(by_object=tab, holds=H, holds_link=HL, depends=sum(t['depends'] for t in tab.values()),
           unresolved=sum(t['unresolved'] for t in tab.values()), share_all=round(100 * H / 224, 1), share_link=round(100 * HL / 109, 1),
           holds_by_vector=dict(collections.Counter(o['vettore'] for o in pos if V[o['cve']] == 'holds')),
           spatial=dict(link_n=nl, other_n=no, link_fixed=fl, other_fixed=fo, link_stopped=sl, other_stopped=so, link_holds=HL, other_holds=H - HL,
                        gap_rule=gap(sl, so), gap_strict=gap(HL, H - HL)),
           scenarios=dict(n=len(S), link_lower_in_all=all(a > 0 and b > 0 for a, b in S), gap=(min(a for a, b in S), max(a for a, b in S)),
                          gap_excl_fixed=(min(b for a, b in S), max(b for a, b in S)), narrowing=(min(a - b for a, b in S), max(a - b for a, b in S)),
                          sign_excl=sum(1 for a, b in S if b <= 0)))
json.dump(out, open(R + '/data/full/strict_count.json', 'w'), indent=1)
print(json.dumps(out, indent=1))
