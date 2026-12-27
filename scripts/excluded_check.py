#!/usr/bin/env python3
"""Check of the corpus filter (R7, task T6). Reads data/advisories.json (downloaded 26 December 2026).
1. Rebuilds the corpus: published in 2026 and at least one of the 40 memory-safety CWE identifiers.
2. Screens the text (summary and description) of the excluded advisories of 2026 with a fixed list of terms.
3. Groups the advisories of the corpus that cite the same fix (commit or pull request).
Writes data/full/excluded_screen.csv, data/full/common_cause_groups.csv and prints the counts."""
import json, re, csv, os, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
CWE = set(list(range(119, 128)) + [129, 131, 170, 190, 191, 193, 415, 416, 457, 466, 468, 476, 562, 587, 590, 680, 761, 762, 763,
                                  786, 787, 788, 805, 806, 822, 823, 824, 825, 843, 908, 909])
assert len(CWE) == 40
adv = json.load(open(R + '/data/advisories.json'))
y26 = [a for a in adv if (a.get('published_at') or '').startswith('2026')]
ids = lambda a: {int(c.split('-')[1]) for c in (a.get('cwe_ids') or []) if c.startswith('CWE-')}
corpus = [a for a in y26 if ids(a) & CWE]; excl = [a for a in y26 if not (ids(a) & CWE)]
TERMS = [r'out[- ]of[- ]bounds?', r'\boob\b', r'buffer over(flow|run|read)', r'over-?read', r'over-?write', r'overflow', r'underflow', r'use[- ]after[- ]free',
         r'double[- ]free', r'dangling', r'null[- ]pointer', r'null dereference', r'memory corruption', r'uninitiali[sz]ed', r'stack (smash|corrupt)',
         r'heap (corrupt|overflow)', r'type confusion', r'memcpy|strcpy|memmove', r'invalid (pointer|memory|free)', r'wild pointer', r'arbitrary (read|write)']
rx = [re.compile(t, re.I) for t in TERMS]
rows = []
for a in excl:
    txt = (a.get('summary') or '') + '\n' + (a.get('description') or '')
    hits = sorted({t for t, r in zip(TERMS, rx) if r.search(txt)})
    rows.append([a['ghsa_id'], a.get('cve_id') or '', ' '.join(a.get('cwe_ids') or []) or 'none', a.get('severity') or '', len(hits), '; '.join(hits), (a.get('summary') or '').replace('\n', ' ')[:160]])
rows.sort(key=lambda r: -r[4])
w = csv.writer(open(R + '/data/full/excluded_screen.csv', 'w', newline=''), quoting=csv.QUOTE_ALL)
w.writerow(['ghsa', 'cve', 'cwe_ids', 'severity', 'n_terms', 'terms_matched', 'summary']); w.writerows(rows)
print('2026:', len(y26), 'corpus:', len(corpus), 'excluded:', len(excl), 'excluded with >=1 term:', sum(1 for r in rows if r[4]), 'with none:', sum(1 for r in rows if not r[4]))
print('CWE of excluded:', collections.Counter(c for a in excl for c in (a.get('cwe_ids') or ['none'])).most_common(12))
# common cause: same commit or pull request cited
key = re.compile(r'github\.com/zephyrproject-rtos/zephyr/(?:commit/([0-9a-f]{7,40})|pull/(\d+))')
g = collections.defaultdict(set)
for a in corpus:
    for c, p in key.findall(a.get('description') or ''):
        g[('commit:' + c[:10]) if c else ('pull:' + p)].add(a['ghsa_id'])
multi = {k: v for k, v in g.items() if len(v) > 1}
# merge overlapping sets into components
comp = []
for v in multi.values():
    v = set(v)
    for c in [c for c in comp if c & v]:
        v |= c; comp.remove(c)
    comp.append(v)
w = csv.writer(open(R + '/data/full/common_cause_groups.csv', 'w', newline='')); w.writerow(['group', 'size', 'ghsa_ids', 'shared_references'])
for i, c in enumerate(sorted(comp, key=len, reverse=True), 1):
    w.writerow([i, len(c), ' '.join(sorted(c)), ' '.join(sorted(k for k, v in multi.items() if v & c))])
print('advisories citing a commit or pull request:', len({x for v in g.values() for x in v}), 'groups sharing one:', len(comp), 'advisories in such groups:', sum(len(c) for c in comp),
      'sizes:', collections.Counter(len(c) for c in comp))
