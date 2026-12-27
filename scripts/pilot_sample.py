#!/usr/bin/env python3
"""Pilot sample: the 30 advisories drawn among the 129 of the corpus that were fixed in release 4.5 and have a known pull request.
Usage:  python3 -I scripts/pilot_sample.py                       offline check (default), no network, changes no delivered input
        python3 scripts/pilot_sample.py download <new folder>    downloads the patches again, into a folder that must not exist
Inputs: data/advisories.json and data/source/vulnerabilities_2026-12-26.rst (provenance in data/source/README.md).
The offline check rebuilds the frame and the selection (random.seed(2026), shuffle, first 30), stops with exit code 1 if they
differ from data/pilot/pilot.json, and writes data/pilot/candidates_129.csv (frame, with a column for the 30 selected).
R12: until R11 the script read the list from a temporary folder; with the file missing the frame was empty and the script
would have overwritten data/pilot/pilot.json. A missing input now ends with exit code 2 and nothing is written; the
delivered pilot.json and patches are never overwritten."""
import json, re, random, os, sys, csv
P = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
SRC = P + '/data/source/vulnerabilities_2026-12-26.rst'; ADV = P + '/data/advisories.json'
for f in (SRC, ADV):
    if not os.path.exists(f) or os.path.getsize(f) == 0: print('input missing or empty: %s; nothing written' % f); sys.exit(2)
adv = json.load(open(ADV))
MEMCWE = {119,120,121,122,123,124,125,126,127,129,131,170,190,191,193,415,416,457,466,468,476,562,587,590,680,761,762,763,786,787,788,805,806,822,823,824,825,843,908,909}
def cwes(r): return sorted({int(c.split('-')[1]) for c in (r.get('cwe_ids') or []) if c.startswith('CWE-')})
r26 = [r for r in adv if (r.get('published_at') or '').startswith('2026')]
mem = [r for r in r26 if set(cwes(r)) & MEMCWE]
txt = open(SRC, encoding='utf-8', errors='replace').read()
parts = re.split(r"^:cve:`(\d{4}-\d+)`\s*\n[-=~^]+\s*$", txt, flags=re.M)
rst = {}
for i in range(1, len(parts), 2):
    b = parts[i+1]; m = re.search(r"PR (\d+) fix for main", b); fx = re.search(r"fixed in main for v(\d+\.\d+)", b)
    rst['CVE-' + parts[i]] = (int(m.group(1)) if m else None, fx.group(1) if fx else None)
cand = []
for r in mem:
    cve = r.get('cve_id'); pr, fx = rst.get(cve, (None, None))
    if cve and pr and fx == '4.5': cand.append((cve, pr, r))
frame = sorted(cand, key=lambda x: x[0])
random.seed(2026); random.shuffle(cand); pilot = sorted(cand[:30], key=lambda x: x[0])
print('advisories of 2026:', len(r26), '| corpus:', len(mem), '| entries of the list:', len(rst), '| frame (corpus, fixed in 4.5, pull request known):', len(frame), '| selected:', len(pilot))
if len(sys.argv) == 1:
    old = json.load(open(P + '/data/pilot/pilot.json')); sel = {c for c, _, _ in pilot}
    if len(mem) != 224 or len(frame) != 129 or sorted(sel) != sorted(o['cve'] for o in old) or any(o['pr'] != dict((c, p) for c, p, _ in pilot)[o['cve']] for o in old):
        print('MISMATCH with data/pilot/pilot.json; nothing written'); sys.exit(1)
    with open(P + '/data/pilot/candidates_129.csv', 'w', newline='') as f:
        w = csv.writer(f); w.writerow(['cve', 'ghsa', 'pull_request', 'fixed_in', 'selected'])
        for c, pr, r in frame: w.writerow([c, r['ghsa_id'], pr, '4.5', int(c in sel)])
    empty = sorted(o['cve'] for o in old if os.path.getsize(P + '/data/pilot/%s.diff' % o['cve']) == 0)
    print('the frame of 129 and the 30 selected are those of data/pilot/pilot.json; patches delivered empty:', len(empty), ' '.join(empty))
    sys.exit(0)
if len(sys.argv) != 3 or sys.argv[1] != 'download': print(__doc__); sys.exit(2)
OUT = os.path.abspath(sys.argv[2])
if os.path.exists(OUT): print('refused: %s exists' % OUT); sys.exit(2)
import time, urllib.request
def get(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "curl/8"}), timeout=30) as r: return r.read().decode('utf-8', 'replace')
    except Exception as e: return None
os.makedirs(OUT); out = []
for cve, pr, r in pilot:
    diff = get("https://github.com/zephyrproject-rtos/zephyr/pull/%d.diff" % pr)
    if diff is None: print('download failed, no file written:', cve, pr)
    else: open(OUT + '/%s.diff' % cve, 'w').write(diff)
    files = re.findall(r"^diff --git a/(\S+)", diff or '', flags=re.M)
    out.append(dict(cve=cve, pr=pr, ghsa=r['ghsa_id'], cwe=cwes(r), severity=r.get('severity'), published=r.get('published_at', '')[:10],
                    summary=r.get('summary'), description=r.get('description'), files=files, patch_downloaded=diff is not None,
                    credits=[(c.get('user') or {}).get('login') for c in (r.get('credits_detailed') or [])]))
    time.sleep(0.2)
json.dump(out, open(OUT + '/pilot.json', 'w'), indent=1)
print('written to', OUT, '| patches downloaded:', sum(o['patch_downloaded'] for o in out), 'of', len(out))
