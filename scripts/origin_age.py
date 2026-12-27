import json, re, collections, statistics, datetime, os
P = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
adv = json.load(open(P + '/data/advisories.json'))
tags = {}
for l in open(P + '/data/tags_all.txt'):
    p = l.split()
    if len(p) == 2: tags[p[0].lstrip('v')] = p[1]
MEMCWE = {119,120,121,122,123,124,125,126,127,129,131,170,190,191,193,415,416,457,466,468,476,562,587,590,680,761,762,763,786,787,788,805,806,822,823,824,825,843,908,909}
def cw(r): return {int(c.split('-')[1]) for c in (r.get('cwe_ids') or []) if c.startswith('CWE-')}
r26 = [r for r in adv if (r.get('published_at') or '').startswith('2026')]
mem = [r for r in r26 if cw(r) & MEMCWE]
def marks(rs, label):
    n = len(rs); c = collections.Counter()
    for r in rs:
        d = r.get('description') or ''
        if 'agentic_v1' in d: c['cita analysis/agentic_v1'] += 1
        if re.search(r'silently', d, re.I): c['"silently" fixed'] += 1
        if '### Evidence' in d: c['sezione ### Evidence'] += 1
        if '### Affected components' in d: c['sezione ### Affected components'] += 1
        if re.search(r'Introduced by', d): c['campo Introduced by'] += 1
        if re.search(r'Reported by @|reported by', d, re.I): c['"reported by" nel testo'] += 1
        if re.search(r'proof of concept|PoC', d): c['cita un PoC'] += 1
        if r.get('credits_detailed') or r.get('credits'): c['ha crediti GitHub'] += 1
    print(label, n)
    for k, v in c.most_common(): print("   %-34s %4d  %3.0f%%" % (k, v, 100.0 * v / n))
marks(r26, "TUTTI 2026:"); marks(mem, "MEMORY SAFETY 2026:")
tmpl = [r for r in mem if '### Evidence' in (r.get('description') or '') or 'agentic_v1' in (r.get('description') or '')]
ext = [r for r in mem if r not in tmpl]
print("template-generati:", len(tmpl), "| altri:", len(ext), "| altri con crediti:", sum(1 for r in ext if r.get('credits_detailed')))
# age: first affected version
def first_ver(d):
    m = re.search(r"### Affected versions\s*\n(.*?)(?:\n###|\Z)", d, re.S)
    txt = m.group(1) if m else d
    vs = re.findall(r">=\s*v?(\d+\.\d+)(?:\.\d+)?", txt)
    if not vs:
        vs = re.findall(r"(?:since|Since|from|introduced in|shipped in|first released(?: in)?)\s+v?(\d+\.\d+)(?:\.\d+)?", d)
    vs = [v for v in vs if v + '.0' in tags]
    return min(vs, key=lambda v: tuple(map(int, v.split('.')))) if vs else None
ages, vers, miss = [], collections.Counter(), 0
for r in mem:
    v = first_ver(r.get('description') or '')
    if not v: miss += 1; continue
    d0 = datetime.date.fromisoformat(tags[v + '.0']); d1 = datetime.date.fromisoformat(r['published_at'][:10])
    ages.append((d1 - d0).days / 365.25); vers[v] += 1
ages.sort(); n = len(ages)
print("eta' (anni tra rilascio della prima versione affetta e advisory): n=%d, senza dato=%d" % (n, miss))
print("  mediana %.1f | media %.1f | Q1 %.1f | Q3 %.1f | max %.1f" % (statistics.median(ages), statistics.mean(ages), ages[n//4], ages[3*n//4], ages[-1]))
for lo, hi in [(0, 1), (1, 2), (2, 4), (4, 6), (6, 20)]: print("  %d-%d anni: %d (%.0f%%)" % (lo, hi, sum(1 for a in ages if lo <= a < hi), 100.0 * sum(1 for a in ages if lo <= a < hi) / n))
print("  prime versioni affette piu' frequenti:", vers.most_common(8))
# pilot: tests touched by fix PR
pil = json.load(open(P + '/data/pilot/pilot.json'))
t = sum(1 for o in pil if any(f.startswith('tests/') for f in o['files'])); print("pilota: PR di fix che toccano tests/: %d/30" % t)
print("pilota: PR con piu' di 5 file (PR aggregati):", [(o['cve'], len(o['files'])) for o in pil if len(o['files']) > 5])
