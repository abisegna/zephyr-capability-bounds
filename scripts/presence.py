#!/usr/bin/env python3
"""Presence of the vulnerable code in the port: automatic comparison of a fix with the source of three trees.
Usage:  python3 -I scripts/presence.py                      offline check (default), no network, changes no delivered input
        python3 scripts/presence.py download <new folder>   repeats the comparison over the network, into a folder that must not exist
Input: data/source/vulnerabilities_2026-12-26.rst (provenance in data/source/README.md).

Procedure, as it was run on 26 December 2026. Frame: the entries of the list, of any year and not restricted to the corpus,
that name the pull request of a fix and the release that contains it and whose text matches the keyword pattern MEM below
(239 entries). Sample: 40 of them, random.seed(11), random.sample. For each, the lines that the fix removes and adds are searched
in the files of CHERI-Zephyr (branch collab-cheri-v0.5.0), Zephyr 4.4.0 and Zephyr 4.5.0: "fixed" if at least 70% of the added lines
are present, "vulnerable" if at most 30% are and at least half of the removed lines are, "file-missing" if none of the files exists,
otherwise "unclear". Results: data/presence.json (40 rows).

The paper reports the 29 of the 40 that are in the corpus of 224. The offline check rebuilds the frame and the sample, stops with
exit code 1 if the sample differs from data/presence.json, and writes data/presence_frame.csv (the 239, with the 40 selected) and
data/presence_in_corpus.csv (the 29, with the verdict on the port and whether the advisory is also in the pilot).
R12: a missing input ends with exit code 2; the delivered presence.json is never overwritten."""
import re, sys, os, json, random, csv, collections
P = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')); SRC = P + '/data/source/vulnerabilities_2026-12-26.rst'
if not os.path.exists(SRC) or os.path.getsize(SRC) == 0: print('input missing or empty: %s; nothing written' % SRC); sys.exit(2)
MEM = re.compile(r"overflow|out[- ]of[- ]bounds|use[- ]after[- ]free|double[- ]free|null[- ]pointer|null[- ]deref|memory corruption|memory[- ]safety|over-?read|underflow|uninitiali|off[- ]by[- ]one|dangling", re.I)
items = []
txt = open(SRC, encoding="utf-8", errors="replace").read()
parts = re.split(r"^:cve:`(\d{4}-\d+)`\s*\n[-=~^]+\s*$", txt, flags=re.M)
for i in range(1, len(parts), 2):
    cve, body = parts[i], parts[i+1]
    m = re.search(r"PR (\d+) fix for main", body)
    fx = re.search(r"fixed in main for v(\d+\.\d+)", body)
    if m and fx and MEM.search(body):
        items.append((cve, int(m.group(1)), fx.group(1), " ".join(body.strip().split("\n\n")[0].split())[:90]))
random.seed(11); sample = random.sample(items, min(40, len(items)))
print('entries of the list:', len(parts) // 2, '| frame:', len(items), '| sample:', len(sample))
if len(sys.argv) == 1:
    old = json.load(open(P + '/data/presence.json'))
    if len(items) != 239 or [(c, pr) for c, pr, _, _ in sample] != [(o['cve'], o['pr']) for o in old]: print('MISMATCH with data/presence.json; nothing written'); sys.exit(1)
    sel = {c for c, _, _, _ in sample}
    with open(P + '/data/presence_frame.csv', 'w', newline='') as f:
        w = csv.writer(f); w.writerow(['cve', 'pull_request', 'fixed_in', 'selected'])
        for c, pr, fx, _ in sorted(items): w.writerow(['CVE-' + c, pr, fx, int(c in sel)])
    corpus = {r['cve'] for r in csv.DictReader(open(P + '/data/full/classification_224_current.csv'))}; pilot = {o['cve'] for o in json.load(open(P + '/data/pilot/pilot.json'))}
    inc = [o for o in old if 'CVE-' + o['cve'] in corpus]; n = collections.Counter(o['res'].get('cheri41', o.get('err', '?')).split('(')[0] for o in inc)
    with open(P + '/data/presence_in_corpus.csv', 'w', newline='') as f:
        w = csv.writer(f); w.writerow(['cve', 'pull_request', 'port', 'zephyr_4.4.0', 'zephyr_4.5.0', 'also_in_pilot'])
        for o in sorted(inc, key=lambda o: o['cve']): w.writerow(['CVE-' + o['cve'], o['pr']] + [o['res'].get(t, o.get('err', '')) for t in ('cheri41', 'v4.4.0', 'v4.5.0')] + [int('CVE-' + o['cve'] in pilot)])
    shared = sum('CVE-' + o['cve'] in pilot for o in inc)
    print('sample of 40 as in data/presence.json | in the corpus:', len(inc), '| on the port:', dict(n), '| also in the pilot:', shared)
    if (len(inc), n['vulnerable'], n['file-missing'], n['unclear'], shared) != (29, 17, 3, 9, 3): print('MISMATCH with the figures of the paper (29: 17, 3, 9; 3 shared)'); sys.exit(1)
    sys.exit(0)
if len(sys.argv) != 3 or sys.argv[1] != 'download': print(__doc__); sys.exit(2)
OUT = os.path.abspath(sys.argv[2])
if os.path.exists(OUT): print('refused: %s exists' % OUT); sys.exit(2)
import time, urllib.request
def get(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
        with urllib.request.urlopen(req, timeout=25) as r: return r.read().decode("utf-8", "replace")
    except Exception as e: return None
TARGETS = {"cheri41": "https://raw.githubusercontent.com/CHERI-Alliance/CHERI-zephyr/collab-cheri-v0.5.0/",
           "v4.4.0": "https://raw.githubusercontent.com/zephyrproject-rtos/zephyr/v4.4.0/",
           "v4.5.0": "https://raw.githubusercontent.com/zephyrproject-rtos/zephyr/v4.5.0/"}
def norm(s): return " ".join(s.split())
out = []
for cve, pr, fx, first in sample:
    diff = get("https://github.com/zephyrproject-rtos/zephyr/pull/%d.diff" % pr)
    rec = dict(cve=cve, pr=pr, fixed=fx, first=first, files=[], res={})
    if not diff: rec["err"] = "nodiff"; out.append(rec); continue
    files = {}; cur = None
    for line in diff.split("\n"):
        if line.startswith("diff --git"):
            cur = line.split(" b/")[-1]; files[cur] = dict(rem=[], add=[])
        elif cur and line.startswith("-") and not line.startswith("---"):
            s = norm(line[1:])
            if len(s) > 14: files[cur]["rem"].append(s)
        elif cur and line.startswith("+") and not line.startswith("+++"):
            s = norm(line[1:])
            if len(s) > 14 and not s.startswith(("/*", "*", "//")): files[cur]["add"].append(s)
    src = {f: v for f, v in files.items() if not f.startswith(("tests/", "doc/", "samples/")) and f.endswith((".c", ".h"))}
    rec["files"] = list(src)[:4]
    for t, base in TARGETS.items():
        exist = 0; rem_tot = rem_hit = add_tot = add_hit = 0
        for f, v in list(src.items())[:3]:
            body = get(base + f)
            if body is None: continue
            exist += 1; nb = norm(body)
            rem_tot += len(v["rem"]); rem_hit += sum(1 for s in v["rem"] if s in nb)
            add_tot += len(v["add"]); add_hit += sum(1 for s in v["add"] if s in nb)
        if exist == 0: verdict = "file-missing"
        else:
            addfrac = add_hit / add_tot if add_tot else 0
            remfrac = rem_hit / rem_tot if rem_tot else None
            if addfrac >= 0.7: verdict = "fixed"
            elif addfrac <= 0.3 and (remfrac is None or remfrac >= 0.5): verdict = "vulnerable"
            else: verdict = "unclear(add %.1f rem %s)" % (addfrac, "-" if remfrac is None else "%.1f" % remfrac)
        rec["res"][t] = verdict
    out.append(rec); time.sleep(0.2)
os.makedirs(OUT); json.dump(out, open(os.path.join(OUT, "presence.json"), "w"), indent=1)
for t in TARGETS: print(t, dict(collections.Counter(r["res"].get(t, r.get("err", "?")).split("(")[0] for r in out)))
