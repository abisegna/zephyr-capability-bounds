#!/usr/bin/env python3
"""R25: compare cheri/run/advisories_R25.log with data/full/tests/expectations_R25.csv and summarise by advisory.
Writes data/full/tests/executions_R25.csv (one row per case and build) and data/full/tests/advisories_R25.csv (one row per advisory)."""
import csv, os, json, collections
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
exp = {r['case']: r for r in csv.DictReader(open(os.path.join(root, 'data/full/tests/expectations_R25.csv')))}
cases = {r['id']: r for r in csv.DictReader(open(os.path.join(root, 'data/full/tests/cases_R25.csv')))}
pred = {r['cve']: r['outcome_with_per_buffer_bounds'] for r in csv.DictReader(open(os.path.join(root, 'data/full/fixed_pool_with_bounds.csv')))}
obs = collections.defaultdict(list); mode = run = None
for line in open(os.path.join(root, 'cheri/run/advisories_R25.log'), errors='replace'):
    f = line.rstrip('\n').split('|')
    if f[0] == 'PROGRAM': mode, run = f[3], f[4]
    if f[0] == 'CASE':
        d = dict(x.split('=', 1) for x in f[3:] if '=' in x)
        obs[(f[1], mode)].append((run, d))
rows = []; mismatch = []; unstable = []
for case, e in exp.items():
    for mode, col in (('as_is', 'expected_as_is'), ('per_buffer_bounds', 'expected_per_buffer_bounds')):
        o = obs.get((case, mode), [])
        outs = sorted({d['outcome'] for _, d in o})
        if len(outs) != 1: unstable.append((case, mode, outs))
        d = o[0][1] if o else {}
        ok = (outs == [e[col]])
        if not ok: mismatch.append((case, mode, e[col], outs))
        rows.append(dict(case=case, cve=e['cve'], pool=f"{e['count']}x{e['size']}", slot=e['slot'], kind=e['kind'], offset=e['offset'], length=e['length'],
                         build=mode, runs=len(o), expected=e[col], observed='/'.join(outs), agrees='yes' if ok else 'no',
                         cap_len=d.get('cap_len', ''), neighbour_written=d.get('neighbour_written', ''), mcause=d.get('mcause', ''), mtval2=d.get('mtval2', '')))
with open(os.path.join(root, 'data/full/tests/executions_R25.csv'), 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
# one row per advisory: observed class with per-buffer bounds, from the executed cases only
adv = []
for cve in sorted({e['cve'] for e in exp.values()}, key=lambda c: int(c.split('-')[2])):
    r = [x for x in rows if x['cve'] == cve]
    ids = sorted({x['case'].rsplit('-', 1)[0] for x in r})
    def trapped_everywhere(i, b): return all(x['observed'] == 'trap' for x in r if x['case'].startswith(i + '-') and x['build'] == b)
    def trapped_somewhere(i, b): return any(x['observed'] == 'trap' for x in r if x['case'].startswith(i + '-') and x['build'] == b)
    b_all = [trapped_everywhere(i, 'per_buffer_bounds') for i in ids]
    a_all = [trapped_everywhere(i, 'as_is') for i in ids]
    a_some = [trapped_somewhere(i, 'as_is') for i in ids]
    if all(b_all): c = 'trap at every documented length and position'
    elif any(b_all): c = 'trap only beyond a length'
    else: c = 'no trap' if not any(trapped_somewhere(i, 'per_buffer_bounds') for i in ids) else 'trap only at one position'
    as_is = 'trap at every position' if all(a_all) else ('trap at some positions or lengths' if any(a_some) else 'no trap')
    geo = sorted({cases[i]['geometry'] for i in ids})
    agree = {'leaves_slot': 'trap at every documented length and position', 'conditional_on_length': 'trap only beyond a length', 'unchanged': None}[pred[cve]]
    if pred[cve] == 'unchanged': ok = all(x['observed'] == dict(as_is=x['expected']).get('as_is', x['expected']) for x in r) and not any(b and not a for a, b in zip(a_all, b_all))
    else: ok = (c == agree)
    # CVE-2026-77685: the read of 255 bytes leaves a buffer only if the buffer is shorter, and the reading did not compute
    # the size of that pool (the test uses a size chosen here): the advisory is not counted as stopped at every length.
    second = any('not executed' in cases[i]['note'] for i in ids) or cve == 'CVE-2026-77685'
    cls = {'trap at every documented length and position': 'buffer write stopped, another access not executed or dependent on a size not computed' if second else 'stopped at every documented length',
           'trap only beyond a length': 'stopped only beyond a length'}.get(c, 'unchanged')
    adv.append(dict(cve=cve, cases=len(ids), executions=len(r) * 2, geometry='/'.join(geo), predicted_R24=pred[cve], observed_as_is=as_is, observed_per_buffer_bounds=c,
                    class_R25=cls, prediction_confirmed='yes' if ok else 'no'))
with open(os.path.join(root, 'data/full/tests/advisories_R25.csv'), 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(adv[0].keys())); w.writeheader(); w.writerows(adv)
causes = collections.Counter((x['mcause'], x['mtval2']) for x in rows if x['observed'] == 'trap')
s = dict(cases=len(exp), rows=len(rows), agree=sum(x['agrees'] == 'yes' for x in rows), mismatch=len(mismatch), unstable=len(unstable),
         advisories=len(adv), by_observed=dict(collections.Counter(a['observed_per_buffer_bounds'] for a in adv)), by_class=dict(collections.Counter(a['class_R25'] for a in adv)),
         predictions_confirmed=sum(a['prediction_confirmed'] == 'yes' for a in adv), trap_causes={f'{k[0]}:{k[1]}': v for k, v in causes.items()},
         geometry=dict(collections.Counter(a['geometry'] for a in adv)))
json.dump(s, open(os.path.join(root, 'data/full/tests/summary_R25.json'), 'w'), indent=1)
print(json.dumps(s))
for m in mismatch: print('MISMATCH', m)
for a in adv: print(a['cve'], '|', a['predicted_R24'], '|', a['observed_as_is'], '|', a['observed_per_buffer_bounds'], '|', a['prediction_confirmed'], '|', a['geometry'])
