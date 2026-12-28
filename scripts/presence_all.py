#!/usr/bin/env python3
"""Presence of the vulnerable code in the port, over the whole corpus (extends scripts/presence.py, which uses a sample of 40).
Usage:  python3 -I scripts/presence_all.py                      offline summary from data/presence_all.json, writes data/presence_all.csv
        python3 scripts/presence_all.py download <new folder>   repeats the comparison over the network, into a folder that must not exist
Input: data/source/vulnerabilities_2026-12-26.rst, data/full/classification_224_current.csv, data/full/inspection.csv.

Frame: the advisories of the corpus of 224 whose entry in the list names the pull request that fixes the main branch.
For each, the lines that the fix removes and adds are searched in the files of CHERI-Zephyr (branch collab-cheri-v0.5.0),
Zephyr 4.4.0 and Zephyr 4.5.0, with the thresholds of scripts/presence.py: "fixed" if at least 70% of the added lines are present,
"vulnerable" if at most 30% are and at least half of the removed lines are, "file-missing" if none of the files exists in the tree,
otherwise "unclear". Unlike presence.py, a file counts as missing only on HTTP 404; any other failure is retried and, if it
persists, the advisory is recorded as "error" and not classified.
The comparison is automatic and textual: it shows whether the lines that the fix removes are in the port, not that the defect
can be triggered there. Run on 28 December 2026."""
import re, sys, os, json, csv, collections
P = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')); SRC = P + '/data/source/vulnerabilities_2026-12-26.rst'
if not os.path.exists(SRC) or os.path.getsize(SRC) == 0: print('input missing or empty: %s; nothing written' % SRC); sys.exit(2)
rows = {r['cve']: r for r in csv.DictReader(open(P + '/data/full/classification_224_current.csv', encoding='utf-8'))}
txt = open(SRC, encoding='utf-8', errors='replace').read()
parts = re.split(r"^:cve:`(\d{4}-\d+)`\s*\n[-=~^]+\s*$", txt, flags=re.M)
items = []
for i in range(1, len(parts), 2):
    cve, body = 'CVE-' + parts[i], parts[i + 1]
    m = re.search(r"PR (\d+) fix for main", body)
    if cve in rows and m: items.append((cve, int(m.group(1))))
items.sort()
print('corpus:', len(rows), '| advisories that name the fix of the main branch:', len(items), '| distinct pull requests:', len({p for _, p in items}))
TREES = ('cheri41', 'v4.4.0', 'v4.5.0')

def head(v): return v.split('(')[0]

if len(sys.argv) == 1:
    D = P + '/data/presence_all.json'
    if not os.path.exists(D): print('data/presence_all.json missing: run the download mode first'); sys.exit(2)
    old = json.load(open(D))
    if [(o['cve'], o['pr']) for o in old] != items: print('MISMATCH between the frame and data/presence_all.json; nothing written'); sys.exit(1)
    insp = {r['cve']: r for r in csv.DictReader(open(P + '/data/full/inspection.csv', encoding='utf-8'))}
    with open(P + '/data/presence_all.csv', 'w', newline='') as f:
        w = csv.writer(f); w.writerow(['cve', 'pull_request', 'port', 'zephyr_4.4.0', 'zephyr_4.5.0', 'rule_outcome', 'inspection_outcome', 'files'])
        for o in old:
            w.writerow([o['cve'], o['pr']] + [o['res'].get(t, o.get('err', '')) for t in TREES] + [rows[o['cve']]['rule_outcome_current'], insp.get(o['cve'], {}).get('inspection_outcome', ''), ' '.join(o['files'])])
    for t in TREES: print(t, dict(collections.Counter(head(o['res'].get(t, o.get('err', '?'))) for o in old)))
    print('port verdict by rule outcome:')
    tab = collections.Counter((head(o['res'].get('cheri41', o.get('err', '?'))), rows[o['cve']]['rule_outcome_current']) for o in old)
    for k in sorted(tab): print('  %-14s %-14s %d' % (k[0], k[1], tab[k]))
    print('port verdict by inspection outcome (the 65):')
    tab = collections.Counter((head(o['res'].get('cheri41', o.get('err', '?'))), insp[o['cve']]['inspection_outcome']) for o in old if o['cve'] in insp)
    for k in sorted(tab): print('  %-14s %-14s %d' % (k[0], k[1], tab[k]))
    sys.exit(0)

if len(sys.argv) != 3 or sys.argv[1] != 'download': print(__doc__); sys.exit(2)
OUT = os.path.abspath(sys.argv[2])
if os.path.exists(OUT): print('refused: %s exists' % OUT); sys.exit(2)
os.makedirs(OUT + '/diff')
import time, urllib.request, urllib.error

def get(url, tries=5):
    """text, or None on 404, or False when the failure persists"""
    for k in range(tries):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'curl/8'})
            with urllib.request.urlopen(req, timeout=30) as r: return r.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as e:
            if e.code == 404: return None
            time.sleep(15 * (k + 1))
        except Exception:
            time.sleep(5 * (k + 1))
    return False

TARGETS = {'cheri41': 'https://raw.githubusercontent.com/CHERI-Alliance/CHERI-zephyr/collab-cheri-v0.5.0/',
           'v4.4.0': 'https://raw.githubusercontent.com/zephyrproject-rtos/zephyr/v4.4.0/',
           'v4.5.0': 'https://raw.githubusercontent.com/zephyrproject-rtos/zephyr/v4.5.0/'}
def norm(s): return ' '.join(s.split())
cache = {}
def tree_file(t, f):
    if (t, f) not in cache:
        body = get(TARGETS[t] + f); cache[(t, f)] = body if body in (None, False) else norm(body); time.sleep(0.1)
    return cache[(t, f)]
diffs = {}
out = []
for n, (cve, pr) in enumerate(items):
    if pr not in diffs:
        diffs[pr] = get('https://github.com/zephyrproject-rtos/zephyr/pull/%d.diff' % pr); time.sleep(1.0)
        if diffs[pr]: open('%s/diff/%d.diff' % (OUT, pr), 'w', encoding='utf-8').write(diffs[pr])
    diff = diffs[pr]
    rec = dict(cve=cve, pr=pr, files=[], res={})
    if not diff: rec['err'] = 'nodiff'; out.append(rec); continue
    files = {}; cur = None
    for line in diff.split('\n'):
        if line.startswith('diff --git'):
            cur = line.split(' b/')[-1]; files[cur] = dict(rem=[], add=[])
        elif cur and line.startswith('-') and not line.startswith('---'):
            s = norm(line[1:])
            if len(s) > 14: files[cur]['rem'].append(s)
        elif cur and line.startswith('+') and not line.startswith('+++'):
            s = norm(line[1:])
            if len(s) > 14 and not s.startswith(('/*', '*', '//')): files[cur]['add'].append(s)
    src = {f: v for f, v in files.items() if not f.startswith(('tests/', 'doc/', 'samples/')) and f.endswith(('.c', '.h'))}
    rec['files'] = list(src)[:4]
    for t in TARGETS:
        exist = 0; failed = False; rem_tot = rem_hit = add_tot = add_hit = 0
        for f, v in list(src.items())[:3]:
            nb = tree_file(t, f)
            if nb is False: failed = True; break
            if nb is None: continue
            exist += 1
            rem_tot += len(v['rem']); rem_hit += sum(1 for s in v['rem'] if s in nb)
            add_tot += len(v['add']); add_hit += sum(1 for s in v['add'] if s in nb)
        if failed: verdict = 'error'
        elif not src: verdict = 'no-source-file'
        elif exist == 0: verdict = 'file-missing'
        else:
            addfrac = add_hit / add_tot if add_tot else 0
            remfrac = rem_hit / rem_tot if rem_tot else None
            if addfrac >= 0.7: verdict = 'fixed'
            elif addfrac <= 0.3 and (remfrac is None or remfrac >= 0.5): verdict = 'vulnerable'
            else: verdict = 'unclear(add %.1f rem %s)' % (addfrac, '-' if remfrac is None else '%.1f' % remfrac)
        rec['res'][t] = verdict
    out.append(rec)
    if n % 20 == 0: print(n, cve, rec['res'], flush=True)
json.dump(out, open(os.path.join(OUT, 'presence_all.json'), 'w'), indent=1)
for t in TARGETS: print(t, dict(collections.Counter(head(r['res'].get(t, r.get('err', '?'))) for r in out)))
