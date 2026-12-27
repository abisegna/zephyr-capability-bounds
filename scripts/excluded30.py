#!/usr/bin/env python3
"""The 30 advisories of 2026 outside the CWE filter that a reading marks as memory-safety candidates (R8.1).
They are labelled with the codebook of the corpus (same six fields, same model family, text only) and the baseline
rules of scripts/merge_full.py are applied unchanged. The spatial ones are read in the source with the questions of
the other spatial advisories. The 30 stay outside the corpus of 224: this script gives the counts of the extended
set of 254 as a robustness check. Labels and readings are model-assisted; none is a human validation.
Reads  data/full/excluded30/labels_excluded30.json, out_excluded30.json, out_excluded30_pass2.json, batch_excluded30.json, reading_spatial.csv, data/full/excluded_reading.csv
Writes data/full/excluded30/classification_excluded30.csv and extended_254.json."""
import json, csv, os, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'); D = R + '/data/full/excluded30/'
ALLOWED = dict(classe={'spaziale','temporale','null','puntatore_utente','type_confusion','non_inizializzata','altro'},
               solo_userspace={'si','no'}, contesto={'supervisor','isr_dma','libreria'},
               oggetto={'stack','heap','slab','netbuf','pool_altro','globale','subobject','hardware','indefinito','na'},
               vettore={'rete','radio','thread_utente','periferica','locale'}, confidenza={'alta','media','bassa'})
def cheri(o):  # identical to scripts/merge_full.py
    c, ob = o['classe'], o['oggetto']
    if c == 'temporale' or c == 'non_inizializzata': return 'non fermata'
    if c == 'null': return 'trap, esito invariato'
    if c == 'puntatore_utente': return 'fermata per costruzione'
    if c == 'type_confusion': return 'dipende'
    if c == 'spaziale':
        if ob in ('stack', 'heap', 'slab', 'globale'): return 'fermata'
        if ob in ('netbuf', 'pool_altro'): return 'non fermata (pool)'
        if ob in ('subobject', 'hardware'): return 'non fermata'
        return 'dipende'
    return 'n.a.'
inp = {x['id']: x for x in json.load(open(D + 'batch_excluded30.json'))}
out = json.load(open(D + 'labels_excluded30.json'))  # pass 1, with the 2 differences from pass 2 settled in label_differences.csv
p1 = json.load(open(D + 'out_excluded30.json')); p2 = json.load(open(D + 'out_excluded30_pass2.json'))
FIELDS = ['classe', 'solo_userspace', 'contesto', 'oggetto', 'vettore']
AGREE = {f: sum(x[f] == y[f] for x, y in zip(p1, p2)) for f in FIELDS}
first = {r['ghsa']: r for r in csv.DictReader(open(R + '/data/full/excluded_reading.csv'))}
assert len(inp) == 30 and len(out) == 30 and {o['id'] for o in out} == set(inp), 'identifiers'
for o in out:
    for k, v in ALLOWED.items(): assert o[k] in v, (o['id'], k, o[k])
    assert (o['oggetto'] == 'na') == (o['classe'] != 'spaziale'), (o['id'], 'oggetto', o['classe'], o['oggetto'])
    s = inp[o['id']]; o['cwe'] = ' '.join(str(c) for c in s['cwe']) or 'none'; o['severity'] = s['severity']; o['summary'] = s['summary']
    o['cheri'] = cheri(o); o['screening_class'] = first[o['id']]['class']
MAPR = {'trapped': 'supported', 'conditional': 'conditional', 'not_trapped': 'no_trap', 'no_oob_access': 'no_oob_access', 'unresolved': 'unresolved'}
rd = {r['cve']: r for r in csv.DictReader(open(D + 'reading_spatial.csv'))}
for o in out:
    r = rd.get(o['cve']); o['reading_outcome'] = MAPR[r['outcome_on_port']] if r else ''; o['reading_object'] = r['object_category'] if r else ''
    if o['classe'] == 'spaziale': assert r, ('spatial without a source reading', o['cve'])
f = ['id','cve','cwe','severity','screening_class','classe','solo_userspace','contesto','oggetto','vettore','confidenza','cheri','reading_object','reading_outcome','nota','summary']
w = csv.DictWriter(open(D + 'classification_excluded30.csv', 'w', newline=''), fieldnames=f, extrasaction='ignore', quoting=csv.QUOTE_ALL); w.writeheader(); w.writerows(out)
C = collections.Counter
link = lambda o: o['vettore'] in ('rete', 'radio')
sp = [o for o in out if o['classe'] == 'spaziale']; pos = [o for o in sp if o['cheri'] == 'fermata']
sup = [o for o in pos if o['reading_outcome'] == 'supported']
S = dict(n=30, agreement_of_two_passes=AGREE, classe=dict(C(o['classe'] for o in out)), vettore=dict(C(o['vettore'] for o in out)), contesto=dict(C(o['contesto'] for o in out)),
         solo_userspace=dict(C(o['solo_userspace'] for o in out)), severity=dict(C(o['severity'] for o in out)),
         class_changed_from_screening=[(o['cve'], o['screening_class'], o['classe']) for o in out if {'spatial':'spaziale','temporal':'temporale','null':'null','uninitialised':'non_inizializzata','user_pointer':'puntatore_utente'}[o['screening_class']] != o['classe']],
         spatial=dict(n=len(sp), oggetto=dict(C(o['oggetto'] for o in sp)), rule=dict(C(o['cheri'] for o in sp)), reading=dict(C(o['reading_outcome'] for o in sp)),
                      rule_by_reading={k: dict(C(o['reading_outcome'] for o in sp if o['cheri'] == k)) for k in sorted({o['cheri'] for o in sp})}),
         rule_all=dict(C(o['cheri'] for o in out)),
         stopped=dict(n=len(pos), link=sum(map(link, pos)), supported=len(sup), supported_link=sum(map(link, sup)), ids=[(o['cve'], o['oggetto'], o['vettore'], o['reading_outcome']) for o in pos]),
         link_n=sum(map(link, out)), candidates_user_mode=[o['cve'] for o in out if o['contesto'] == 'libreria' and o['solo_userspace'] == 'no'])
B = dict(n=224, stopped=65, supported=33, link_n=109, link_stopped=24, link_supported=12, null=27)
E = dict(n=254, stopped=B['stopped'] + len(pos), supported=B['supported'] + len(sup), link_n=B['link_n'] + S['link_n'],
         link_stopped=B['link_stopped'] + S['stopped']['link'], link_supported=B['link_supported'] + S['stopped']['supported_link'])
pc = lambda a, b: round(100.0 * a / b, 1)
E.update(stopped_pct=pc(E['stopped'], 254), supported_pct=pc(E['supported'], 254), link_stopped_pct=pc(E['link_stopped'], E['link_n']), link_supported_pct=pc(E['link_supported'], E['link_n']),
         other_n=254 - E['link_n'], other_stopped=E['stopped'] - E['link_stopped'], other_supported=E['supported'] - E['link_supported'])
S['extended_254'] = E; S['corpus_224'] = dict(B, stopped_pct=pc(65, 224), supported_pct=pc(33, 224))
json.dump(S, open(D + 'extended_254.json', 'w'), indent=1); print(json.dumps(S, indent=1))
