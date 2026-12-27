#!/usr/bin/env python3
"""R10, extended in R11: key of the study for the human audit, for the coordinator only. Never give it to the raters.
Writes audit/key_do_not_open/key.csv (224 rows) and audit/key_do_not_open/expected_ids.csv.
The outcome column is filled for all the 117 spatial advisories from data/full/reconciliation_117.csv; no fallback value is used.
Mappings between the labels of the study and the values of the sheets are in MAP_* below and in audit/MAPPING.md."""
import csv, os, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'); D = R + '/data/full/'; K = R + '/audit/key_do_not_open/'
rd = lambda p: list(csv.DictReader(open(p)))
MAP_CONTEXT = {'supervisor': 'supervisor', 'isr_dma': 'interrupt_or_peripheral', 'libreria': 'user_thread_candidate'}
MAP_VECTOR = {'rete': 'ip', 'radio': 'radio_or_bus', 'thread_utente': 'user_thread', 'periferica': 'peripheral', 'locale': 'local'}
# R12: primary class and the user-mode-only field of the codebook (Table 2 of the paper), asked in sheet 1
MAP_CLASS = {'spaziale': 'spatial', 'temporale': 'temporal', 'null': 'null_dereference', 'puntatore_utente': 'user_pointer', 'type_confusion': 'type_confusion', 'non_inizializzata': 'uninitialised'}
MAP_USER = {'si': 'yes', 'no': 'no'}
# R11: object category in the taxonomy of the codebook (Table 2 of the paper); the kind of net_buf pool is a field of its own
MAP_OBJECT = {'stack': 'stack', 'heap': 'heap', 'slab': 'slab', 'netbuf': 'net_buf', 'netbuf_fisso': 'net_buf', 'netbuf_heap': 'net_buf', 'pool_altro': 'other_pool',
              'globale': 'global', 'subobject': 'sub_object', 'hardware': 'hardware', 'indefinito': 'undetermined'}
MAP_POOL = {'netbuf': 'fixed', 'netbuf_fisso': 'fixed', 'netbuf_heap': 'variable_or_heap'}
MAP_RULE = {'fermata': 'stopped', 'non fermata': 'not_stopped', 'non fermata (pool)': 'not_stopped', 'dipende': 'undetermined',
            'trap, esito invariato': 'separate', 'fermata per costruzione': 'scenario'}
def rule_outcome(obj, pool):
    """Baseline rule of the paper for a spatial advisory, from the object category and, for net_buf, the kind of pool."""
    if obj in ('stack', 'heap', 'slab', 'global'): return 'stopped'
    if obj in ('sub_object', 'hardware'): return 'not_stopped'
    if obj == 'net_buf': return {'fixed': 'not_stopped', 'variable_or_heap': 'stopped'}.get(pool, 'undetermined')
    return 'undetermined'      # other_pool, undetermined, mixed
MAP_OUTCOME = {'supported': 'supported', 'conditional': 'conditional', 'no_trap': 'within_bounds', 'no_oob_access': 'no_faulty_access', 'unresolved': 'unresolved'}
if __name__ == '__main__':
    rows = rd(D + 'classification_224_current.csv'); rec = {r['ghsa']: r for r in rd(D + 'reconciliation_117.csv')}
    ref = {r['cve']: r for r in rd(D + 'refinement_2026-12-26.csv')}
    assert len(rows) == 224 and len({r['id'] for r in rows}) == 224 and len(rec) == 117
    sp = {r['id'] for r in rows if r['classe'] == 'spaziale'}; assert sp == set(rec), 'spatial advisories and reconciliation register differ'
    os.makedirs(K, exist_ok=True); n = {}
    w = csv.writer(open(K + 'key.csv', 'w', newline='')); w.writerow(['ghsa', 'cve', 'context', 'vector', 'class', 'baseline_outcome', 'outcome', 'object_category', 'net_buf_pool', 'rule_outcome', 'primary_class', 'user_mode_only'])
    for o in rows:
        r = rec.get(o['id']); obj, cheri = o['object_current'], o['rule_label_current']      # canonical current labels (the five refinements applied)
        cat = MAP_OBJECT[obj] if r else ''; pool = (MAP_POOL.get(obj, 'not_applicable')) if r else ''; ro = MAP_RULE[cheri] if r else ''
        if r: assert rule_outcome(cat, pool) == ro, (o['cve'], obj, cheri); n[ro] = n.get(ro, 0) + 1
        w.writerow([o['id'], o['cve'], MAP_CONTEXT[o['contesto']], MAP_VECTOR[o['vettore']], o['classe'], r['baseline_outcome'] if r else '', MAP_OUTCOME[r['reading_outcome']] if r else '', cat, pool, ro, MAP_CLASS[o['classe']], MAP_USER[o['solo_userspace']]])
    assert n == {'stopped': 65, 'not_stopped': 40, 'undetermined': 12}, n
    assert sum(1 for o in rows if o['solo_userspace'] == 'si') == 37 and sum(1 for o in rows if o['classe'] == 'spaziale') == 117
    w = csv.writer(open(K + 'expected_ids.csv', 'w', newline='')); w.writerow(['ghsa', 'sheet1_full', 'sheet2_full'])
    for o in sorted(rows, key=lambda o: o['id']): w.writerow([o['id'], 1, int(o['id'] in sp)])
    print('key rows', len(rows), '| outcome filled', len(rec), '| empty outcome among spatial', 0, '| rule outcome from object category and pool kind:', n)
