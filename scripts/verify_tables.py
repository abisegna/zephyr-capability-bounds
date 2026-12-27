#!/usr/bin/env python3
"""Recompute the numeric cells of Tables 3, 4 and 5 from the labelled records and
compare them with the rows written in draft/05-results.tex. Exit code 1 on any mismatch.
Usage: python3 scripts/verify_tables.py   (from the project folder, no dependencies)"""
import csv, re, sys, os
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
rows = list(csv.DictReader(open(os.path.join(R, 'data/full/classification_224_current.csv'))))
ref = {r['cve']: r for r in csv.DictReader(open(os.path.join(R, 'data/full/refinement_2026-12-26.csv')))}
for o in rows: o['oggetto'], o['cheri'] = o['object_current'], o['rule_label_current']   # canonical current labels, from scripts/current_labels.py
link = lambda o: o['vettore'] in ('rete', 'radio')
high = lambda o: o['severity'] in ('high', 'critical')
um = lambda o: o['solo_userspace'] == 'si'
ut = lambda o: o['vettore'] == 'thread_utente'
n = lambda f: sum(1 for o in rows if f(o))
exp = {}
# Table 3
g = [('Specific to user mode', um), ('Other defects reached from a user thread', lambda o: not um(o) and ut(o)),
     ('Rest of the corpus', lambda o: not um(o) and not ut(o))]
for name, f in g:
    exp[name] = [n(f), n(lambda o: f(o) and ut(o)), n(lambda o: f(o) and not ut(o)), n(lambda o: f(o) and high(o))]
# Table 4
sp = lambda obj: (lambda o: o['classe'] == 'spaziale' and o['oggetto'] == obj)
cl = lambda c: (lambda o: o['classe'] == c)
t4 = [('Spatial & Stack', sp('stack')), (' & Global', sp('globale')), (' & Heap', sp('heap')), (' & Slab', sp('slab')),
      (r' & \code{net\_buf}, heap-backed pool', sp('netbuf_heap')), (r' & \code{net\_buf}, fixed pool', sp('netbuf_fisso')),
      (' & Sub-object', sp('subobject')), (' & Peripheral access', sp('hardware')), (' & Other pool', sp('pool_altro')),
      (' & Undetermined', sp('indefinito')), ('Temporal & ', cl('temporale')), ('Uninitialised & ', cl('non_inizializzata')),
      ('Null dereference & ', cl('null')), ('User pointer & ', cl('puntatore_utente')), ('Type confusion & ', cl('type_confusion'))]
for name, f in t4:
    exp[name] = [n(f), n(lambda o: f(o) and link(o))]
# Table 5
OUT = {'fermata': 0, 'fermata per costruzione': 1, 'non fermata': 2, 'non fermata (pool)': 2, 'trap, esito invariato': 3, 'dipende': 4}
t5 = [('IP network', 'rete'), ('Radio or bus link', 'radio'), ('User-mode thread', 'thread_utente'), ('Peripheral', 'periferica'),
      ('Local', 'locale'), ('All', None)]
for name, v in t5:
    sel = [o for o in rows if v is None or o['vettore'] == v]
    c = [0] * 5
    for o in sel:
        c[OUT[o['cheri']]] += 1
    exp[name + ' & '] = [len(sel)] + c
tex = open(os.path.join(R, 'draft/05-results.tex')).read().splitlines()
bad = 0
for name, want in exp.items():
    hit = [l for l in tex if l.startswith(name) and l.rstrip().endswith('\\\\')]
    got = None
    for l in hit:
        nums = [int(x) for x in re.findall(r'(?<![\w.])\d+(?![\w.])', l[len(name):])]
        if nums[:len(want)] == want:
            got = nums[:len(want)]
    ok = got == want
    bad += not ok
    print(('OK  ' if ok else 'DIFF'), name.strip(' &'), want, '' if ok else '<- tex: ' + ' | '.join(hit))
print('rows checked:', len(exp), 'mismatches:', bad)


# Table 6 (inspection of the 65): regenerated from data/full/inspection.csv
import csv as _csv, collections as _c, re as _re
_r = list(_csv.DictReader(open(R + '/data/full/inspection.csv')))
def _row(sel):
    c = _c.Counter(x['inspection_outcome'] for x in sel)
    return [len(sel), c['supported'], c['conditional'], c['unresolved'], sum(1 for x in sel if x['lines_reread']), sum(1 for x in sel if x['execution_ref'])]
_exp = {'Global': _row([x for x in _r if x['baseline_object'] == 'global']), 'Stack': _row([x for x in _r if x['baseline_object'] == 'stack']),
        'Heap': _row([x for x in _r if x['baseline_object'] == 'heap']), 'Slab': _row([x for x in _r if x['baseline_object'] == 'slab']),
        r'\code{net\_buf}, heap-backed pool': _row([x for x in _r if x['baseline_object'].startswith('net_buf')]),
        'IP network': _row([x for x in _r if x['vector'] == 'ip']), 'Radio or bus link': _row([x for x in _r if x['vector'] == 'radio_or_bus']),
        'User-mode thread': _row([x for x in _r if x['vector'] == 'user_thread']), 'Peripheral': _row([x for x in _r if x['vector'] == 'peripheral']),
        'Local': _row([x for x in _r if x['vector'] == 'local']), 'All': _row(_r)}
_tex = open(R + '/draft/05-results.tex').read()
_t = _tex[_tex.index(r'\label{tab:strict}'):]; _t = _t[:_t.index(r'\end{table}')]
_bad = 0
for k, v in _exp.items():
    line = [l for l in _t.split('\n') if l.startswith(k + ' &')]
    got = [int(x) for x in _re.findall(r'& (\d+)', line[0])] if line else None
    ok = got == v; _bad += (not ok)
    print('OK  ' if ok else 'DIFF', 'Table 6', k, v, '' if ok else got)
print('Table 6 rows checked:', len(_exp), 'mismatches:', _bad)
# Reconciliation table (117 spatial): regenerated from data/full/reconciliation_matrix.csv
_m = {(x['baseline_outcome'], x['baseline_object']): [int(x[k]) for k in ('n', 'supported', 'conditional', 'no_trap', 'no_oob_access', 'unresolved')]
      for x in _csv.DictReader(open(R + '/data/full/reconciliation_matrix.csv'))}
_expR = {r'Stopped (Table~\ref{tab:strict})': _m[('positive', 'all')], 'Not stopped, fixed pool': _m[('negative', 'net_buf fixed pool')],
         'Not stopped, sub-object': _m[('negative', 'sub-object')], 'Not stopped, peripheral access': _m[('negative', 'peripheral access')],
         'Undetermined, other pool': _m[('undetermined', 'other pool')], 'Undetermined, object': _m[('undetermined', 'undetermined')], 'All spatial': _m[('all', 'all')]}
_t = _tex[_tex.index(r'\caption{Outcome of the baseline rules against the source reading'):]; _t = _t[:_t.index(r'\end{table}')]
_badR = 0
for k, v in _expR.items():
    line = [l for l in _t.split('\n') if l.startswith(k + ' &')]
    got = [int(x) for x in _re.findall(r'& (\d+)', line[0])] if line else None
    ok = got == v; _badR += (not ok)
    print('OK  ' if ok else 'DIFF', 'Reconciliation', k, v, '' if ok else got)
print('Reconciliation rows checked:', len(_expR), 'mismatches:', _badR)
# Appendix table of the grids: regenerated from data/full/scenarios_summary.json
import json as _json
_S = _json.load(open(R + '/data/full/scenarios_summary.json')); _a = open(R + '/draft/09-appendix.tex').read(); _badG = 0
f1 = lambda x: ('$-%.1f$' % -x) if round(x, 1) < 0 else ('%.1f' % x)
for key in ('grid_full', 'grid_conditional_only', 'grid_globals_only'):
    g = _S[key]
    cells = ' & '.join('%s to %s (%d)' % (f1(g[m]['min']), f1(g[m]['max']), g[m]['negative']) for m in ('all_pp', 'spatial_pp', 'no_pool_pp'))
    want = '& %d & %s \\\\' % (g['n'], cells); ok = want in _a; _badG += (not ok)
    print('OK  ' if ok else 'DIFF', 'Grid', key, '' if ok else want)
print('Grid rows checked: 3 mismatches:', _badG)
# Extended set, sensitivity (R8.2): appendix rows and sentences regenerated from data/full/excluded30/scenarios_254_summary.json
_S2 = _json.load(open(R + '/data/full/excluded30/scenarios_254_summary.json')); _badG2 = 0
f1x = lambda x: ('$-%.1f$' % -x) if x < 0 else ('%.1f' % x)
for key in ('grid_full', 'grid_conditional_only', 'grid_globals_only'):
    g = _S2[key]
    want = '& %d & %s \\\\' % (g['n'], ' & '.join('%s to %s (%d)' % (f1x(g[m]['min1']), f1x(g[m]['max1']), g[m]['negative']) for m in ('all_pp', 'spatial_pp', 'no_pool_pp')))
    ok = want in _a; _badG2 += (not ok); print('OK  ' if ok else 'DIFF', 'Grid 254', key, '' if ok else want)
_d = _S2['denominators']; _t2 = _S2['tipping']; _gf = _S2['grid_full']; _gc = _S2['grid_conditional_only']
_need2 = ['%d on communication links and %d on the other vectors, %d and %d of them on fixed pools' % (_d['link_spatial'], _d['other_spatial'], _d['link_fixed'], _d['other_fixed']),
          'is %.1f points over the spatial advisories and %.1f points without the fixed pools' % tuple(_S2['baseline_rule']),
          'the differences are %.1f and %.1f points' % tuple(_S2['inspection_supported']),
          'when %d link predictions are counted as stopped over the spatial advisories, %d without the fixed pools and %d over the whole set' % (_t2['spatial, from restrictive']['min_changes'], _t2['spatial without fixed pools, from restrictive']['min_changes'], _t2['all, from restrictive']['min_changes']),
          'when %d, %d and %d predictions on the other vectors are removed' % (_t2['spatial, from baseline']['min_changes'], _t2['spatial without fixed pools, from baseline']['min_changes'], _t2['all, from baseline']['min_changes'])]
assert _gc['spatial_pp']['negative'] == 0
for n in _need2:
    ok = n in _tex; _badG2 += (not ok); print('OK  ' if ok else 'DIFF', 'Sensitivity 254:', n)
print('Extended-set sensitivity checked:', 3 + len(_need2), 'mismatches:', _badG2)
# Extended set of 254 (R8.1): sentences regenerated from data/full/excluded30/extended_254.json
_x = _json.load(open(R + '/data/full/excluded30/extended_254.json'))
_e = _x['extended_254']; _s = _x['spatial']; _st = _x['stopped']
_need = ['classify as stopped %d advisories (%.1f\\%%) and the reading supports %d (%.1f\\%%)' % (_e['stopped'], _e['stopped_pct'], _e['supported'], _e['supported_pct']),
         '%d and %d of %d (%.1f\\%% and %.1f\\%%)' % (_e['link_stopped'], _e['link_supported'], _e['link_n'], _e['link_stopped_pct'], _e['link_supported_pct']),
         'labels %d of them as spatial' % _s['n'], 'classify %d as stopped' % _st['n'], 'The source reading supports %d ' % _st['supported']]
_badX = sum(1 for n in _need if n not in _tex)
for n in _need: print('OK  ' if n in _tex else 'DIFF', 'Extended set:', n)
print('Extended-set sentences checked:', len(_need), 'mismatches:', _badX)
# R9: sensitivity on all the readings (Table readsens) and the counts of the tests, regenerated from the registers
_rs = _json.load(open(R + '/data/full/readings_sensitivity.json'))['rows']; _ts = _json.load(open(R + '/data/full/tests/tests_summary.json')); _bad9 = 0
for r in _rs:
    want = '(%d+%d)/%d & (%d+%d)/%d & %s & %s & %d \\\\' % (r['S_link'], r['C_link'], r['n_link'], r['S_other'], r['C_other'], r['n_other'], f1x(round(r['gap_S_pp'], 1)), f1x(round(r['gap_SC_pp'], 1)), r['turn_link_conditional'])
    ok = want in _tex; _bad9 += (not ok); print('OK  ' if ok else 'DIFF', 'Readings', r['set'], '' if ok else want)
_m8, _m9, _st9 = _ts['statements']['R8'], _ts['statements']['R9'], _ts['statements']
_ar = _ts['as_register']['matrix']; _lg = _ts['links']['rows_by_group']; _lb = _ts['links']['by_best_correspondence']; _rg = _ts['register']
_NU = 'not usable for a comparison'
_need9 = ['Of the %d evaluable pairs, %d raise an exception only in the pure-capability build, %d in both builds, %d in neither and %d only in the build with integer pointers' % (_m9['evaluable'], _m9['capability_only'], _m9['both'], _m9['neither'], _m9['integer_only']),
          'among the %d evaluable pairs of the earlier run the counts were %d, %d, %d and %d' % (_m8['evaluable'], _m8['capability_only'], _m8['both'], _m8['neither'], _m8['integer_only']),
          'Fifteen of the %d are statements whose object and access follow the inspection register: %d raise an exception only in the pure-capability build, %d in both builds, %d in neither and %d only with integer pointers' % (_m9['evaluable'], _ar['capability_only'], _ar['both'], _ar['neither'], _ar['integer_only']),
          'The %d are linked to %d advisories' % (_ts['as_register']['differential']['pairs'], _ts['as_register']['differential']['advisories']),
          'Only in the pure-capability build & %d & %d \\\\' % (_m9['capability_only'], _ar['capability_only']), 'In both builds & %d & %d \\\\' % (_m9['both'], _ar['both']),
          'In neither build & %d & %d \\\\' % (_m9['neither'], _ar['neither']), 'Only with integer pointers & %d & %d \\\\' % (_m9['integer_only'], _ar['integer_only']), 'Total & %d & %d \\\\' % (_m9['evaluable'], _ar['evaluable']),
          'The register of the links has %d rows for %d advisories' % (_ts['links']['rows'], _ts['links']['advisories']),
          'The register of the tests has %d rows, %d statements and %d rows of library operations' % (_rg['rows'], _rg['statements'], _rg['library_rows']),
          '%d library rows come from the first run' % _rg['legacy_library_rows'], '%d of the 7 later library rows are legal fills' % _rg['controls_without_link'],
          'In %d links the object and the access follow the inspection register' % _lg['as register'], 'In %d the pool has the shape that the reading estimates' % _lg['as reading, estimated'],
          'Nine support no comparison with the advisory' if _lg[_NU] == 9 else 'MISSING', 'Six are patterns' if _lg['pattern'] == 6 else 'MISSING',
          'the 19 are %d, %d, %d and %d' % (_lb['as register'], _lb['as reading, estimated'], _lb['pattern'], _lb[_NU]),
          'Five advisories have links in two groups' if len(_ts['links']['advisories_with_links_in_two_groups']) == 5 else 'MISSING',
          '%d of the %d exceptions of the evaluable pairs are capability bounds violations' % (_st9['capability_exceptions']['CHERI exception, data fault, bounds violation'], sum(_st9['capability_exceptions'].values())),
          'the first byte past its end in %d and the indexed address in %d' % (_st9['bounds_at_object_end'], _st9['bounds_at_indexed_address']),
          '%d of the %d exceptions are instruction faults' % (_st9['integer_exceptions']['instruction access fault'], sum(_st9['integer_exceptions'].values())),
          'Of %d author-selected evaluable statement pairs whose object and access follow the inspection register, %d raise an exception only in the pure-capability build' % (_ar['evaluable'], _ar['capability_only']),
          'The third program runs %d statements' % _m9['n'], '%d could be evaluated and all %d match' % (21, 21),
          '%d of the 10 leave the outcome with integer pointers unspecified' % len(_ts['expectations_R9']['integer_outcome_unspecified']),
          'The %d read as supported raise an exception in every variant we ran. The %d read as conditional have mixed outcomes' % (len(_ts['among_the_65']['exception_in_every_variant']), len(_ts['among_the_65']['mixed']))]
_tex9 = _tex + open(R + '/draft/main.tex').read() + open(R + '/draft/04-methodology.tex').read()
for n in _need9:
    ok = n in _tex9; _bad9 += (not ok); print('OK  ' if ok else 'DIFF', 'Tests:', n)
assert all(_ts['among_the_65']['reading'][c] == 'supported' for c in _ts['among_the_65']['exception_in_every_variant']) and all(_ts['among_the_65']['reading'][c] == 'conditional' for c in _ts['among_the_65']['mixed'])
# R10: packet suite on the capability board, from the log of the run with larger stacks
import re as _re
_sl = [l.strip().split('|') for l in open(R + '/cheri/run/suite_net_R10b.log', errors='replace') if l.startswith('RUN|')]
_sp = {(x[1], x[2]): (int(x[4].split('=')[1]), int(x[7].split('=')[1])) for x in _sl}
assert len(_sp) == 4 and len(set(_sp.values())) == 1, _sp
_pass, _fatal = next(iter(_sp.values()))
_c8 = [l for l in open(R + '/cheri/run/suite_net_control_R8.log', errors='replace') if 'SUITE PASS' in l and 'net_pkt_test_suite' in l]; _tot = int(_re.search(r'total = (\d+)', _c8[0]).group(1)); assert 'pass = %d' % _tot in _c8[0]
# R10c: probe of the two heap requests and the suite with the pool of one test enlarged
_pr = {}
for l in open(R + '/cheri/run/suite_net_R10c.log', errors='replace'):
    x = l.strip().split('|')
    if x[0] == 'PROBE' and x[2] == 'H': _pr[(x[1], int(x[3].split('=')[1]))] = dict(y.split('=') for y in x[4:])
_pc, _in = 'qemu_riscv64cheri_zcheripurecap', 'qemu_riscv64cheri'
_a, _b = _pr[(_pc, 128)], _pr[(_in, 128)]
_min = min(n for (bd, n), v in _pr.items() if bd == _pc and v['second'] == 'ok')
assert _a['second'] == 'NULL' and _b['second'] == 'ok' and all(v['second'] == 'ok' for (bd, n), v in _pr.items() if bd == _pc and n >= _min)
_sc = [l for l in open(R + '/cheri/run/suite_net_R10c.log', errors='replace') if 'SUITE PASS' in l and 'pass = %d, fail = 0, skip = 0, total = %d' % (_tot, _tot) in l]
assert len(_sc) == 6 and sum(_pc + '|asis' in l for l in _sc) == 2 and sum(_pc + '|bounds' in l for l in _sc) == 2 and sum(_in + '|asis' in l for l in _sc) == 2
_needS = ['both builds pass %d tests and halt in the tenth' % _pass, 'variable-size pool of 128 bytes',
          'A pool of %d bytes is the smallest we tried that holds both' % _min, 'all %d tests pass in both pure-capability builds and with integer pointers, twice each' % _tot,
          'As distributed & no result & no result & %d of %d' % (_tot, _tot), 'Larger thread stacks & %d, halts in the tenth & %d, halts in the tenth & not run' % (_pass, _pass),
          'Larger stacks, one pool at 256 bytes & %d of %d & %d of %d & %d of %d' % ((_tot,) * 6), '\\code{tests/net/net\\_pkt}, %d tests' % _tot]
# the probe numbers are no longer in the text of the paper (R11): they are checked against the note of the artifact
_note = open(R + '/data/full/tests/NETWORK_SUITE_R10.md').read()
assert '| pure capability | 16 bytes | %s and %s bytes | first at offset %s with a %s-byte capability; second NULL | %d ' % (_a['req1'], _a['req2'], _a['off1'], _a['len1'], _min) in _note
assert '| integer pointers | 8 bytes | %s and %s bytes | offsets %s and %s, both succeed |' % (_b['req1'], _b['req2'], _b['off1'], _b['off2']) in _note
assert _fatal == 1 and _pass == 9
for n in _needS:
    ok = n in _tex; _bad9 += (not ok); print('OK  ' if ok else 'DIFF', 'Packet suite:', n)
# R11: protocol suites, from data/full/tests/traffic_summary.csv (scripts/traffic_register.py)
_tr = list(csv.DictReader(open(R + '/data/full/tests/traffic_summary.csv')))
_final = {'tests/net/udp': ('UDP (\\code{tests/net/udp})', 'thread stacks enlarged'),
          'tests/net/socket/udp': ('UDP sockets (\\code{tests/net/socket/udp})$^{a}$', 'thread stacks enlarged; minimal C library'),
          'tests/net/tcp': ('TCP (\\code{tests/net/tcp})$^{b}$', 'thread stacks enlarged, TCP work queue stack included'),
          'tests/net/ipv6': ('IPv6 (\\code{tests/net/ipv6})$^{c}$', 'thread stacks enlarged, socket service stack included; variant net.ipv6'),
          'tests/net/socket/tcp': ('TCP sockets (\\code{tests/net/socket/tcp})$^{a,b,d}$', 'thread stacks enlarged, TCP work queue stack included; minimal C library; floating-point unit enabled; server thread stack of the test at 8192 bytes')}
_needT = []; _calls = {}
for _s, (_lab, _conf) in _final.items():
    _g = {(r['build'], r['allocator']): r for r in _tr if r['suite'] == _s and r['suite_configuration'] == _conf}
    assert set(_g) == {('purecap', 'asis'), ('purecap', 'bounds'), ('integer', 'asis')} and all(r['outcome'] == 'pass' and r['runs'] == '2' and r['capability_exceptions'] == '0' for r in _g.values()), _s
    _cell = lambda r: r['passed'] + (' (%s)' % r['skipped'] if r['skipped'] != '0' else '')
    _calls[_s] = '{:,}'.format(int(_g[('purecap', 'bounds')]['traced_blocks_of_routine']))
    assert _g[('purecap', 'asis')]['same_tests_as_other_allocator'] == 'yes' and _g[('purecap', 'bounds')]['same_tests_as_other_allocator'] == 'yes', _s   # R12: same tests passed and skipped, by name
    _needT.append('%s & %s & %s & %s & %s & %s \\\\' % (_lab, _g[('purecap', 'asis')]['started'], _cell(_g[('purecap', 'asis')]), _cell(_g[('purecap', 'bounds')]), _cell(_g[('integer', 'asis')]), _calls[_s]))
_pk = [r for r in _tr if r['suite'] == 'tests/net/net_pkt' and r['allocator'] == 'bounds']; assert len(_pk) == 1 and _pk[0]['outcome'] == 'pass' and _pk[0]['passed'] == '16'
_cv = sorted(int(c.replace(',', '')) for c in _calls.values())
_needT.append('between %d and %s translation blocks in the five suites (Table~\\ref{tab:traffic}) and %s in the adapted packet suite' % (_cv[0], '{:,}'.format(_cv[-1]), _pk[0]['traced_blocks_of_routine']))
_needT.append('the two builds pass the same tests by name and skip the same ones')     # R12: asserted above for the five suites
_st = {(r['build'], r['allocator']): r for r in _tr if r['suite'] == 'tests/net/socket/tcp' and r['suite_configuration'].endswith('8192 bytes')}
_needT.append('the TCP socket suite skips %s of its %s there and none with integer pointers' % (_st[('purecap', 'bounds')]['skipped'], _st[('purecap', 'bounds')]['started'])); assert _st[('integer', 'asis')]['skipped'] == '0'
_su = {(r['build'], r['allocator']): r for r in _tr if r['suite'] == 'tests/net/socket/udp'}
_needT.append('skips %s of its %s tests there and %s with integer pointers' % (_su[('purecap', 'bounds')]['skipped'], _su[('purecap', 'bounds')]['started'], _su[('integer', 'asis')]['skipped']))
for n in _needT:
    ok = n in _tex; _bad9 += (not ok); print('OK  ' if ok else 'DIFF', 'Protocol suites:', n)
print('R9 to R12 items checked:', len(_rs) + len(_need9) + len(_needS) + len(_needT), 'mismatches:', _bad9)
sys.exit(1 if (bad or _bad or _badR or _badG or _badG2 or _badX or _bad9) else 0)
