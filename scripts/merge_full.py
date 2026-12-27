import json, csv, glob, collections, sys, os
P = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
ALLOWED = dict(classe={'spaziale','temporale','null','puntatore_utente','type_confusion','non_inizializzata','altro'},
               solo_userspace={'si','no'}, contesto={'supervisor','isr_dma','libreria'},
               oggetto={'stack','heap','slab','netbuf','pool_altro','globale','subobject','hardware','indefinito','na'},
               vettore={'rete','radio','thread_utente','periferica','locale'}, confidenza={'alta','media','bassa'})
rows, bad = [], []
for i in range(8):
    try: out = json.load(open(P + f'/data/full/out_{i}.json'))
    except Exception as e: print('MISSING', i, e); continue
    inp = json.load(open(P + f'/data/full/batch_{i}.json'))
    ids = {x['id']: x for x in inp}
    if len(out) != len(inp): print('COUNT MISMATCH', i, len(out), len(inp))
    for o in out:
        if o.get('id') not in ids: bad.append((i, o.get('id'), 'id')); continue
        for k, vals in ALLOWED.items():
            if o.get(k) not in vals: bad.append((i, o.get('id'), k, o.get(k)))
        s = ids[o['id']]; o['cwe'] = s['cwe']; o['severity'] = s['severity']; o['summary'] = s['summary']; rows.append(o)
print('righe:', len(rows), '| valori non ammessi:', len(bad)); [print('  ', b) for b in bad[:15]]
def cheri(o):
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
for o in rows: o['cheri'] = cheri(o)
f = ['id','cve','cwe','severity','classe','solo_userspace','contesto','oggetto','vettore','confidenza','cheri','nota','summary']
w = csv.DictWriter(open(P + '/data/full/classification_224.csv', 'w', newline=''), fieldnames=f, extrasaction='ignore'); w.writeheader(); w.writerows(rows)
N = len(rows); pct = lambda n: '%d (%.0f%%)' % (n, 100.0 * n / N)
def tab(k, title):
    print('\n' + title); [print('  %-26s %s' % (a, pct(b))) for a, b in collections.Counter(o[k] for o in rows).most_common()]
tab('classe', 'CLASSE'); tab('solo_userspace', 'SOLO USERSPACE'); tab('contesto', 'CONTESTO'); tab('vettore', 'VETTORE'); tab('confidenza', 'CONFIDENZA'); tab('cheri', 'ESITO CHERI (derivato per regola)')
sp = [o for o in rows if o['classe'] == 'spaziale']; print('\nOGGETTO (solo spaziali, n=%d)' % len(sp)); [print('  %-12s %d (%.0f%%)' % (a, b, 100.0 * b / len(sp))) for a, b in collections.Counter(o['oggetto'] for o in sp).most_common()]
us = [o for o in rows if o['solo_userspace'] == 'si']; print('\nsolo-userspace per severita:', dict(collections.Counter(o['severity'] for o in us)), '| resto:', dict(collections.Counter(o['severity'] for o in rows if o['solo_userspace'] == 'no')))
print('contenibili da userspace (contesto=libreria e non solo-userspace):', sum(1 for o in rows if o['contesto'] == 'libreria' and o['solo_userspace'] == 'no'))
# agreement with pilot
pil = {r['cve']: r for r in csv.DictReader(open(P + '/data/pilot/classification.csv'))}
mapc = {'temporale': 'temporale', 'spaziale': 'spaziale', 'NULL': 'null', 'puntatore utente': 'puntatore_utente', 'type confusion': 'type_confusion'}
myobj = {'CVE-2026-10644': 'hardware', 'CVE-2026-10680': 'netbuf', 'CVE-2026-10848': 'stack', 'CVE-2026-13480': 'subobject', 'CVE-2026-17054': 'stack', 'CVE-2026-18415': 'netbuf',
         'CVE-2026-19576': 'stack', 'CVE-2026-76788': 'stack', 'CVE-2026-79978': 'pool_altro', 'CVE-2026-79982': 'netbuf', 'CVE-2026-9263': 'pool_altro'}
def kappa(pairs):
    n = len(pairs); 
    if not n: return None
    po = sum(a == b for a, b in pairs) / n; ca = collections.Counter(a for a, _ in pairs); cb = collections.Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb.get(k, 0) for k in ca) / (n * n); return po, (po - pe) / (1 - pe) if pe < 1 else 1.0
pc, pu, po_ = [], [], []; dis = []
for o in rows:
    m = pil.get(o['cve'])
    if not m: continue
    a = mapc[m['classe']]; pc.append((a, o['classe'])); pu.append((m['solo_userspace'], o['solo_userspace']))
    if a != o['classe']: dis.append((o['cve'], 'classe', a, o['classe'], o['nota']))
    if m['solo_userspace'] != o['solo_userspace']: dis.append((o['cve'], 'solo_us', m['solo_userspace'], o['solo_userspace'], o['nota']))
    if o['cve'] in myobj:
        po_.append((myobj[o['cve']], o['oggetto']))
        if myobj[o['cve']] != o['oggetto']: dis.append((o['cve'], 'oggetto', myobj[o['cve']], o['oggetto'], o['nota']))
print('\nACCORDO CON IL PILOTA (io vs agente)')
for name, pr in [('classe', pc), ('solo_userspace', pu), ('oggetto', po_)]:
    k = kappa(pr); print('  %-15s n=%d accordo=%.0f%% kappa=%.2f' % (name, len(pr), 100 * k[0], k[1]))
print('  disaccordi:'); [print('   ', d) for d in dis]
