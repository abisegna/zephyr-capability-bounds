#!/usr/bin/env python3
"""Evidence coverage of the 65 positive baseline predictions (R8, T10). Disjoint columns: cited lines re-read in a second pass of the
model-assisted session only, statement executed only, both, neither. Also: presence of the code in the port, by outcome.
Writes data/full/evidence_coverage.csv and prints Table 6."""
import csv, os, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
insp = list(csv.DictReader(open(R + '/data/full/inspection.csv')))
assert len(insp) == 65
def cov(r):
    a, b = bool(r['lines_reread']), bool(r['execution_ref'])
    return 'both' if a and b else 'reread_only' if a else 'executed_only' if b else 'neither'
C = ['reread_only', 'executed_only', 'both', 'neither']
w = csv.writer(open(R + '/data/full/evidence_coverage.csv', 'w', newline='')); w.writerow(['inspection_outcome', 'n'] + C + ['port_same', 'port_file_absent', 'port_decl_absent', 'port_differs'])
for oc in ('supported', 'conditional', 'unresolved', 'all'):
    s = [r for r in insp if oc == 'all' or r['inspection_outcome'] == oc]
    k = collections.Counter(cov(r) for r in s); p = collections.Counter(r['code_in_port'].split(' / ')[1].split(':')[0] for r in s)
    row = [oc, len(s)] + [k[c] for c in C] + [p['same'], p['file_absent'], p['absent'], p['differs']]; w.writerow(row); print(*row, sep=' | ')
print('--- Table 6: n, supported, conditional, unresolved, re-read, executed')
VEC = [('ip', 'IP network'), ('radio_or_bus', 'Radio or bus link'), ('user_thread', 'User-mode thread'), ('peripheral', 'Peripheral'), ('local', 'Local')]
def line(name, s):
    k = collections.Counter(r['inspection_outcome'] for r in s)
    print(name, len(s), k['supported'], k['conditional'], k['unresolved'], sum(1 for r in s if r['lines_reread']), sum(1 for r in s if r['execution_ref']), sep=' & ')
for ob in ('global', 'stack', 'heap', 'slab', 'net_buf, heap-backed pool'): line(ob, [r for r in insp if r['baseline_object'] == ob])
for v, n in VEC: line(n, [r for r in insp if r['vector'] == v])
line('All', insp)
ex = [r for r in insp if r['execution_ref']]; print('executed', collections.Counter(r['inspection_outcome'] for r in ex))
print('reread', collections.Counter(r['inspection_outcome'] for r in insp if r['lines_reread']))
