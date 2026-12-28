#!/usr/bin/env python3
"""Agreement between the corpus pass and its two repetitions (data/full/relabel/).
Reads the raw output of the corpus pass (data/full/out_*.json) and of the repetitions with Claude Sonnet 5.6
(relabel/sonnet) and Claude Opus 5.6 (relabel/opus), on the same batches and codebook.
Writes relabel/agreement.csv (per field and pair: raw agreement and Cohen's kappa; Fleiss' kappa over the three),
relabel/counts.csv (headline counts under each pass), relabel/disagreements.csv and relabel/summary.json."""
import json, csv, os, collections, itertools
P = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
D = P + '/data/full/'
ALLOWED = dict(classe={'spaziale','temporale','null','puntatore_utente','type_confusion','non_inizializzata','altro'},
               solo_userspace={'si','no'}, contesto={'supervisor','isr_dma','libreria'},
               oggetto={'stack','heap','slab','netbuf','pool_altro','globale','subobject','hardware','indefinito','na'},
               vettore={'rete','radio','thread_utente','periferica','locale'})
FIELDS = ['classe', 'solo_userspace', 'contesto', 'oggetto', 'vettore']
def cheri(o):                                   # the rule of merge_full.py
    c, ob = o['classe'], o['oggetto']
    if c in ('temporale', 'non_inizializzata'): return 'non fermata'
    if c == 'null': return 'trap, esito invariato'
    if c == 'puntatore_utente': return 'fermata per costruzione'
    if c == 'type_confusion': return 'dipende'
    if c == 'spaziale':
        if ob in ('stack', 'heap', 'slab', 'globale'): return 'fermata'
        if ob in ('netbuf', 'pool_altro'): return 'non fermata (pool)'
        if ob in ('subobject', 'hardware'): return 'non fermata'
        return 'dipende'
    return 'n.a.'
def load(sub):
    o, order = {}, []
    for i in range(8):
        inp = json.load(open(D + 'batch_%d.json' % i)); out = json.load(open(D + sub + 'out_%d.json' % i))
        assert sorted(x['id'] for x in out) == sorted(x['id'] for x in inp), (sub, i)
        for x in out:
            for k, v in ALLOWED.items(): assert x[k] in v, (sub, i, x['id'], k, x[k])
            x['esito'] = cheri(x); o[x['id']] = x
        order += [x['id'] for x in inp]
    return o, order
PASS = [('corpus', ''), ('sonnet', 'relabel/sonnet/'), ('opus', 'relabel/opus/')]
L = {}; ORDER = None
for name, sub in PASS: L[name], ORDER = load(sub)
N = len(ORDER); assert N == 224
def cohen(a, b, f):
    po = sum(L[a][k][f] == L[b][k][f] for k in ORDER) / N
    ca = collections.Counter(L[a][k][f] for k in ORDER); cb = collections.Counter(L[b][k][f] for k in ORDER)
    pe = sum(ca[v] * cb.get(v, 0) for v in ca) / (N * N)
    return po, ((po - pe) / (1 - pe) if pe < 1 else 1.0)
def fleiss(f):
    names = [p[0] for p in PASS]; n = len(names); cats = sorted({L[p][k][f] for p in names for k in ORDER})
    tot = collections.Counter(); Pi = []
    for k in ORDER:
        c = collections.Counter(L[p][k][f] for p in names); tot.update(c)
        Pi.append((sum(v * v for v in c.values()) - n) / (n * (n - 1)))
    Pbar = sum(Pi) / N; Pe = sum((tot[c] / (N * n)) ** 2 for c in cats)
    return (Pbar - Pe) / (1 - Pe) if Pe < 1 else 1.0
rows = []; summ = {'n': N, 'fields': {}}
for f in FIELDS + ['esito']:
    r = {'field': f, 'values_used': len({L[p][k][f] for p, _ in PASS for k in ORDER})}
    for a, b in itertools.combinations([p[0] for p in PASS], 2):
        po, ka = cohen(a, b, f); r['agree_%s_%s' % (a, b)] = round(po * N); r['kappa_%s_%s' % (a, b)] = '%.3f' % ka
    r['same_in_all_three'] = sum(len({L[p][k][f] for p, _ in PASS}) == 1 for k in ORDER); r['fleiss_kappa'] = '%.3f' % fleiss(f)
    rows.append(r); summ['fields'][f] = r
w = csv.DictWriter(open(D + 'relabel/agreement.csv', 'w', newline=''), fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
summ['all_five_fields_same_in_all_three'] = sum(all(len({L[p][k][f] for p, _ in PASS}) == 1 for f in FIELDS) for k in ORDER)
summ['all_five_fields_same'] = {'%s_%s' % (a, b): sum(all(L[a][k][f] == L[b][k][f] for f in FIELDS) for k in ORDER) for a, b in itertools.combinations([p[0] for p in PASS], 2)}
cnt = []
for p, _ in PASS:
    v = list(L[p].values()); sp = [x for x in v if x['classe'] == 'spaziale']
    c = {'pass': p, 'spatial': len(sp), 'rule_stopped': sum(x['esito'] == 'fermata' for x in v), 'rule_not_stopped_pool': sum(x['esito'] == 'non fermata (pool)' for x in v),
         'rule_not_stopped': sum(x['esito'] in ('non fermata', 'non fermata (pool)') for x in v), 'rule_undetermined': sum(x['esito'] == 'dipende' for x in v),
         'user_mode_only': sum(x['solo_userspace'] == 'si' for x in v), 'containable_by_user_mode': sum(x['contesto'] == 'libreria' and x['solo_userspace'] == 'no' for x in v),
         'on_links': sum(x['vettore'] in ('rete', 'radio') for x in v), 'netbuf': sum(x['oggetto'] == 'netbuf' for x in v)}
    cnt.append(c)
w = csv.DictWriter(open(D + 'relabel/counts.csv', 'w', newline=''), fieldnames=list(cnt[0])); w.writeheader(); w.writerows(cnt); summ['counts'] = cnt
dis = []
for k in ORDER:
    for f in FIELDS:
        vals = [L[p][k][f] for p, _ in PASS]
        if len(set(vals)) > 1: dis.append({'id': k, 'cve': L['corpus'][k]['cve'], 'field': f, 'corpus': vals[0], 'sonnet': vals[1], 'opus': vals[2], 'outcome_changes': int(len({L[p][k]['esito'] for p, _ in PASS}) > 1)})
w = csv.DictWriter(open(D + 'relabel/disagreements.csv', 'w', newline=''), fieldnames=list(dis[0])); w.writeheader(); w.writerows(dis)
summ['disagreement_rows'] = len(dis); summ['advisories_with_a_disagreement'] = len({d['id'] for d in dis})
st = [{k for k in ORDER if L[p][k]['esito'] == 'fermata'} for p, _ in PASS]
summ['stopped_in_all_three'] = len(st[0] & st[1] & st[2]); summ['stopped_in_at_least_one'] = len(st[0] | st[1] | st[2])
summ['stopped_not_unanimous'] = sorted(L['corpus'][k]['cve'] for k in st[0] - (st[0] & st[1] & st[2]))
summ['stopped_not_unanimous_labels'] = {L['corpus'][k]['cve']: [L[p][k]['oggetto'] for p, _ in PASS] for k in st[0] - (st[0] & st[1] & st[2])}
summ['identical_notes'] = {'corpus_sonnet': sum(L['corpus'][k]['nota'] == L['sonnet'][k]['nota'] for k in ORDER), 'corpus_opus': sum(L['corpus'][k]['nota'] == L['opus'][k]['nota'] for k in ORDER)}
json.dump(summ, open(D + 'relabel/summary.json', 'w'), indent=1)
for r in rows: print(r)
for c in cnt: print(c)
print({k: v for k, v in summ.items() if k not in ('fields', 'counts')})
