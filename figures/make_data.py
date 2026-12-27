"""Extract the numbers behind the figures and the paper tables from the raw data. Writes figures/src/data.json."""
import json, re, collections, statistics, datetime, csv, os
H = os.path.dirname(os.path.abspath(__file__)); P = H
while not os.path.isdir(os.path.join(P, 'data')) and P != os.path.dirname(P): P = os.path.dirname(P)      # root: the folder that holds data/
adv = json.load(open(P + '/data/advisories.json'))
tags = {}
for l in open(P + '/data/tags_all.txt'):
    p = l.split()
    if len(p) == 2: tags[p[0].lstrip('v')] = p[1]
MEMCWE = {119,120,121,122,123,124,125,126,127,129,131,170,190,191,193,415,416,457,466,468,476,562,587,590,680,761,762,763,786,787,788,805,806,822,823,824,825,843,908,909}
def cw(r): return {int(c.split('-')[1]) for c in (r.get('cwe_ids') or []) if c.startswith('CWE-')}
out = {}
years = collections.OrderedDict()
for y in range(2021, 2027):
    rs = [r for r in adv if (r.get('published_at') or '').startswith(str(y))]
    years[y] = dict(all=len(rs), mem=sum(1 for r in rs if cw(r) & MEMCWE))
out['years'] = years
r26 = [r for r in adv if (r.get('published_at') or '').startswith('2026')]
mem = [r for r in r26 if cw(r) & MEMCWE]
out['months_2026'] = dict(collections.Counter(r['published_at'][5:7] for r in r26)); out['months_2026_mem'] = dict(collections.Counter(r['published_at'][5:7] for r in mem))
out['sev_mem'] = dict(collections.Counter(r.get('severity') for r in mem))
cwe = collections.Counter(); [cwe.update(cw(r) & MEMCWE) for r in mem]; out['cwe_top'] = cwe.most_common(8)
def first_ver(d):
    m = re.search(r"### Affected versions\s*\n(.*?)(?:\n###|\Z)", d, re.S)
    txt = m.group(1) if m else d
    vs = re.findall(r">=\s*v?(\d+\.\d+)(?:\.\d+)?", txt)
    if not vs: vs = re.findall(r"(?:since|Since|from|introduced in|shipped in|first released(?: in)?)\s+v?(\d+\.\d+)(?:\.\d+)?", d)
    vs = [v for v in vs if v + '.0' in tags]
    return min(vs, key=lambda v: tuple(map(int, v.split('.')))) if vs else None
ages = []
for r in mem:
    v = first_ver(r.get('description') or '')
    if not v: continue
    ages.append(round((datetime.date.fromisoformat(r['published_at'][:10]) - datetime.date.fromisoformat(tags[v + '.0'])).days / 365.25, 3))
ages.sort(); n = len(ages)
out['ages'] = ages; out['age_stats'] = dict(n=n, median=round(statistics.median(ages), 2), q1=round(ages[n // 4], 2), q3=round(ages[3 * n // 4], 2), max=round(ages[-1], 2), over6=sum(1 for a in ages if a >= 6), under1=sum(1 for a in ages if a < 1))
rows = list(csv.DictReader(open(P + '/data/full/classification_224_current.csv')))
# refinement after the review of 2026-12-26: pool type of the net_buf advisories and the three other pools
ref = {r['cve']: r for r in csv.DictReader(open(P + '/data/full/refinement_2026-12-26.csv'))}
for o in rows: o['oggetto'], o['cheri'] = o['object_current'], o['rule_label_current']   # canonical current labels, from scripts/current_labels.py
grp = lambda c: 'stopped' if c.startswith('fermata') else ('not stopped' if c.startswith('non fermata') else ('null trap' if c.startswith('trap') else 'depends'))
out['cheri_by_vector'] = {v: dict(collections.Counter(grp(o['cheri']) for o in rows if o['vettore'] == v)) for v in ('rete', 'radio', 'thread_utente', 'periferica', 'locale')}
grp5 = lambda c: 'scenario' if c == 'fermata per costruzione' else grp(c)
out['cheri5_by_vector'] = {v: dict(collections.Counter(grp5(o['cheri']) for o in rows if o['vettore'] == v)) for v in ('rete', 'radio', 'thread_utente', 'periferica', 'locale')}
out['cheri5_all'] = dict(collections.Counter(grp5(o['cheri']) for o in rows))
out['cheri5_high'] = dict(collections.Counter(grp5(o['cheri']) for o in rows if o['severity'] in ('high', 'critical')))
out['cheri5_high_conf'] = dict(collections.Counter(grp5(o['cheri']) for o in rows if o['confidenza'] == 'alta'))
out['cheri5_not_usermode_only'] = dict(collections.Counter(grp5(o['cheri']) for o in rows if o['solo_userspace'] != 'si'))
out['cheri5_usermode_only'] = dict(collections.Counter(grp5(o['cheri']) for o in rows if o['solo_userspace'] == 'si'))
WR = {787, 120, 121, 122, 123, 124}
out['stack_write'] = sum(1 for o in rows if o['oggetto'] == 'stack' and (set(json.loads(o['cwe'])) & WR)); out['stack_n'] = sum(1 for o in rows if o['oggetto'] == 'stack')
out['cwe476_by_class'] = dict(collections.Counter(o['classe'] for o in rows if 476 in json.loads(o['cwe'])))
def bgroup(o): return 'only_usermode' if o['solo_userspace'] == 'si' else ('other_boundary' if o['vettore'] == 'thread_utente' else 'rest')
out['boundary_by_vector'] = {g: dict(collections.Counter(o['vettore'] for o in rows if bgroup(o) == g)) for g in ('only_usermode', 'other_boundary', 'rest')}
out['boundary_sev'] = {g: dict(collections.Counter(o['severity'] for o in rows if bgroup(o) == g)) for g in ('only_usermode', 'other_boundary', 'rest')}
out['excluded_2026'] = len(r26) - len(mem)
gc = list(csv.DictReader(open(P + '/data/full/globals_check_2026-12-27.csv'))); vec = {o['cve']: o['vettore'] for o in rows}
holds = lambda r: r['verdict'] == 'LEAVES_GLOBAL' or r['cve'] == 'CVE-2026-13215'
obj = {o['cve']: o['oggetto'] for o in rows}
gg = [r for r in gc if obj[r['cve']] == 'globale']  # the check covered the 31 first labelled global; one was then reclassified
out['globals_check'] = dict(checked=len(gc), n=len(gg), reclassified=[r['cve'] for r in gc if obj[r['cve']] != 'globale'], verdicts=dict(collections.Counter(r['verdict'] for r in gg)), holds=sum(1 for r in gg if holds(r)), not_holds=sum(1 for r in gg if not holds(r)), not_holds_link=sum(1 for r in gg if not holds(r) and vec[r['cve']] in ('rete', 'radio')))
link = lambda o: o['vettore'] in ('rete', 'radio'); stp = lambda o: grp5(o['cheri']) == 'stopped'
sp = [o for o in rows if o['classe'] == 'spaziale']
out['spatial_link_gap'] = {k: dict(n=len(g), stopped=sum(map(stp, g)), fixed_pool=sum(1 for o in g if o['oggetto'] == 'netbuf_fisso'), stopped_excl_fixed=sum(1 for o in g if stp(o) and o['oggetto'] != 'netbuf_fisso'), n_excl_fixed=sum(1 for o in g if o['oggetto'] != 'netbuf_fisso')) for k, g in (('link', [o for o in sp if link(o)]), ('other', [o for o in sp if not link(o)]))}
out['stopped_classes'] = dict(collections.Counter(o['classe'] for o in rows if stp(o)))
out['cheri5_not_high_conf'] = dict(collections.Counter(grp5(o['cheri']) for o in rows if o['confidenza'] != 'alta'))
out['cheri5_link'] = dict(collections.Counter(grp5(o['cheri']) for o in rows if link(o)))
out['cheri5_high_conf_link'] = dict(collections.Counter(grp5(o['cheri']) for o in rows if link(o) and o['confidenza'] == 'alta'))
out['objects'] = dict(collections.Counter(o['oggetto'] for o in sp)); out['objects_link'] = dict(collections.Counter(o['oggetto'] for o in sp if link(o)))
out['conf_by_class'] = {c: dict(collections.Counter(o['classe'] for o in rows if (o['confidenza'] == 'alta') == (c == 'high'))) for c in ('high', 'other')}
out['cheri_all'] = dict(collections.Counter(grp(o['cheri']) for o in rows)); out['cheri_detail'] = dict(collections.Counter(o['cheri'] for o in rows))
out['classe'] = dict(collections.Counter(o['classe'] for o in rows)); out['vettore'] = dict(collections.Counter(o['vettore'] for o in rows)); out['contesto'] = dict(collections.Counter(o['contesto'] for o in rows))
out['oggetto_spaziale'] = dict(collections.Counter(o['oggetto'] for o in rows if o['classe'] == 'spaziale'))
us = [o for o in rows if o['solo_userspace'] == 'si']
out['userspace_only'] = dict(n=len(us), sev=dict(collections.Counter(o['severity'] for o in us)), classe=dict(collections.Counter(o['classe'] for o in us)))
out['sev_all_rows'] = dict(collections.Counter(o['severity'] for o in rows))
hi = [o for o in rows if o['severity'] in ('high', 'critical')]; out['cheri_high'] = dict(n=len(hi), **collections.Counter(grp(o['cheri']) for o in hi))
rem = [o for o in rows if o['vettore'] in ('rete', 'radio')]; out['cheri_remote'] = dict(n=len(rem), **collections.Counter(grp(o['cheri']) for o in rem))
out['remote_spatial_obj'] = dict(collections.Counter(o['oggetto'] for o in rem if o['classe'] == 'spaziale'))
out['class_by_cheri'] = {c: dict(collections.Counter(grp(o['cheri']) for o in rows if o['classe'] == c)) for c in out['classe']}
out['conf'] = dict(collections.Counter(o['confidenza'] for o in rows))
ns = [o for o in rows if grp(o['cheri']) == 'not stopped']
def cause(o):
    if o['classe'] == 'temporale': return 'temporal'
    if o['classe'] == 'non_inizializzata': return 'uninit'
    if o['oggetto'] == 'netbuf_fisso': return 'netbuf_fixed'
    if o['oggetto'] == 'subobject': return 'subobject'
    if o['oggetto'] == 'hardware': return 'hardware'
    return 'other:' + o['classe'] + '/' + o['oggetto']
out['not_stopped_cause'] = dict(collections.Counter(cause(o) for o in ns))
out['not_stopped_cause_remote'] = dict(collections.Counter(cause(o) for o in ns if o['vettore'] in ('rete', 'radio')))
out['stopped_by'] = dict(collections.Counter(o['cheri'] for o in rows if grp(o['cheri']) == 'stopped'))
nu = [o for o in rows if o['solo_userspace'] != 'si']; out['cheri_without_usermode_only'] = dict(n=len(nu), **collections.Counter(grp(o['cheri']) for o in nu))
hc = [o for o in rows if o['confidenza'] == 'alta']; out['cheri_high_conf'] = dict(n=len(hc), **collections.Counter(grp(o['cheri']) for o in hc))
hcr = [o for o in hc if o['vettore'] in ('rete', 'radio')]; out['cheri_high_conf_remote'] = dict(n=len(hcr), **collections.Counter(grp(o['cheri']) for o in hcr))
def rowkey(o):
    return o['classe'] + ('/' + o['oggetto'] if o['classe'] == 'spaziale' else '')
out['rule_rows'] = {k: dict(n=sum(1 for o in rows if rowkey(o) == k), remote=sum(1 for o in rem if rowkey(o) == k), outcome=dict(collections.Counter(grp(o['cheri']) for o in rows if rowkey(o) == k))) for k in sorted({rowkey(o) for o in rows})}
out['usermode_only_by_vector'] = dict(collections.Counter(o['vettore'] for o in us))
out['context_by_vector'] = {c: dict(collections.Counter(o['vettore'] for o in rows if o['contesto'] == c)) for c in out['contesto']}
out['usermode_only_cheri'] = dict(collections.Counter(grp(o['cheri']) for o in us))
out['sev_not_usermode'] = dict(collections.Counter(o['severity'] for o in nu))
json.dump(out, open(os.path.join(H, 'data.json'), 'w'), indent=1)
for k, v in out.items():
    if k != 'ages': print(k, json.dumps(v))
