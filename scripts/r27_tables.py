#!/usr/bin/env python3
"""R27: tables of the third group of experiments of 28 December 2026, from the logs of cheri/run and the label repetitions.
Writes data/full/tests/*_R27.csv and r27_summary.json. Usage: python3 -I scripts/r27_tables.py"""
import csv, json, os, re, collections
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); T = os.path.join(R, 'data', 'full', 'tests'); RUN = os.path.join(R, 'cheri', 'run')
def log(n): return [l.rstrip('\n').replace('\r', '') for l in open(os.path.join(RUN, n), errors='replace')]
def wr(n, head, rows):
    w = csv.writer(open(os.path.join(T, n), 'w', newline='')); w.writerow(head); w.writerows(rows); return rows
S = {}

# ---- vulnerable functions of the port, unmodified, integer and pure-capability build
CASE = {  # program -> ordered (text in the row, case of expectations_R27.csv)
 'adv_orig_route_R27': [('B1 ', 'B1'), ('B2 ', 'B2'), ('C1 ', 'C1')],
 'adv_orig_settings_R27': [('of 3 bytes', 'B1'), ('of 73 bytes', 'B2'), ('of 74 bytes', 'C1'), ('of 100 bytes', 'C2')],
 'adv_orig_echc_R27': [('data_len=8 ', 'B1'), ('data_len=248 ', 'B2'), ('data_len=249 ', 'C1'), ('data_len=512 ', 'C2'), ('data_len=65528 ', 'C3')],
 'adv_orig_coredump_R27': [('tgt_code=4;', 'B1'), ('tgt_code=6;', 'B2'), ('tgt_code=7;', 'C1'), ('tgt_code=64;', 'C2'), ('tgt_code=65535;', 'C3')],
 'adv_orig_tls_R27': [('addrlen=8;', 'B1'), ('addrlen=9;', 'C1'), ('addrlen=16;', 'C2'), ('addrlen=64;', 'C3')],
}
exp = {(r['program'], r['case']): r for r in csv.DictReader(open(os.path.join(T, 'expectations_R27.csv')))}
rows, sites = [], []
for f in ('orig_R27.log', 'orig_tls_R27.log'):
    prog = None
    for l in log(f):
        p = l.split('|')
        if p[0] == 'PROGRAM': prog = p
        elif p[0] == 'ORIG':
            d = dict(x.split('=', 1) for x in p[4:])
            case = next(c for t, c in CASE[prog[1]] if t in p[3] + ' ')
            rows.append([p[1], p[2], prog[1], case, prog[2], prog[3], prog[4], p[3], d['abi'], d['return'], d['outcome'], d['mcause'], d['mtval2'], d['mepc']])
        elif p[0] == 'SITE':
            sites.append([p[1], p[2], p[3], p[4].split('=')[1], p[5].split('=', 1)[1], p[6].split('=', 1)[1]])
        assert not l.startswith('BUILD_FAIL'), l
wr('original_results_R27.csv', ['cve', 'function', 'program', 'case', 'board', 'craft', 'run', 'input', 'abi', 'return', 'outcome', 'mcause', 'mtval2', 'mepc'], rows)
wr('original_sites_R27.csv', ['program', 'board', 'mepc', 'function', 'instruction'], sorted(set(tuple(s[:2] + s[3:]) for s in sites)))
# one outcome per (program, case, abi): all repetitions must agree
res = collections.defaultdict(set)
for r in rows: res[(r[2], r[3], r[8])].add((r[10], r[11], r[12]))
assert all(len(v) == 1 for v in res.values()), [k for k, v in res.items() if len(v) > 1]
fun = []
for (prog, case), e in sorted(exp.items()):
    pc, it = res.get((prog, case, 'purecap')), res.get((prog, case, 'integer'))
    if pc is None: continue
    (po, pm, pt), (io, im, _) = next(iter(pc)), next(iter(it))
    cheri = {'10004': 'bounds violation', '10000': 'tag violation', '0': ''}[pt]
    fun.append([e['cve'], e['function'], prog, case, e['kind'], e['input'], e['object'], e['expected_purecap'], po, cheri, 'yes' if po == e['expected_purecap'] else 'no',
                e['expected_integer'], io, im if io == 'trap' else '', 'n/a' if e['expected_integer'] == 'no prediction' else ('yes' if io == e['expected_integer'] else 'no'),
                len([r for r in rows if r[2] == prog and r[3] == case and r[8] == 'purecap']), len([r for r in rows if r[2] == prog and r[3] == case and r[8] == 'integer'])])
wr('original_functions_R27.csv', ['cve', 'function', 'program', 'case', 'kind', 'input', 'object', 'expected_purecap', 'observed_purecap', 'cheri_cause', 'purecap_as_expected',
                                  'expected_integer', 'observed_integer', 'integer_mcause', 'integer_as_expected', 'runs_purecap', 'runs_integer'], fun)
cr = [f for f in fun if f[4] == 'crafted']; be = [f for f in fun if f[4] == 'benign']
S['functions'] = {'advisories': len(set(f[0] for f in fun)), 'inputs': len(fun), 'inside': len(be), 'crafted': len(cr),
                  'purecap_as_expected': sum(f[10] == 'yes' for f in fun), 'crafted_trap_purecap': sum(f[8] == 'trap' for f in cr),
                  'crafted_bounds': sum(f[9] == 'bounds violation' for f in cr), 'crafted_tag': sum(f[9] == 'tag violation' for f in cr),
                  'inside_no_trap_both': sum(f[8] == 'no trap' and f[12] == 'no trap' for f in be),
                  'crafted_integer_no_trap': sum(f[12] == 'no trap' for f in cr), 'crafted_integer_trap': [[f[0], f[3], f[13]] for f in cr if f[12] == 'trap'],
                  'integer_with_prediction': sum(f[14] != 'n/a' for f in fun), 'integer_as_expected': sum(f[14] == 'yes' for f in fun),
                  'per_advisory': {c: [sum(1 for f in be if f[0] == c), sum(1 for f in cr if f[0] == c)] for c in sorted(set(f[0] for f in fun))},
                  'not_run': {'CVE-2026-5067': 'the access leaves the object only if 37 uninitialised bytes of the stack are all non-zero: no input gives a determined out-of-bounds access'}}

# ---- executed cost of the three changes
runs = collections.defaultdict(list); cur = None; empty = []; text = {}
for l in log('cost_R27.log'):
    p = l.split('|')
    if p[0] == 'PROGRAM':
        if cur and not cur[2]: empty.append(cur[:2] + [cur[3]])
        cur = [p[2], p[3], False, p[4]]
    elif p[0] == 'COST': runs[(cur[0], cur[1])].append(dict(x.split('=') for x in p[1:])); cur[2] = True
    elif p[0] == 'CHECK': runs[(cur[0], cur[1])][-1].update({'check': '|'.join(p[1:])})
    elif p[0] == 'IMAGE': text[(p[2], p[3])] = dict(x.split('=') for x in p[4:])
PH = [('ring', 'ring buffer, claim and finish, put and get, 16 bytes', 2), ('mpsc', 'packet buffer (multiple producers), alloc, commit, claim, free', 3),
      ('spsc', 'packet buffer (single producer), alloc, commit, claim, free', 1), ('blocks1', 'block allocator, 1 block', 3), ('blocks3', 'block allocator, 3 contiguous blocks', 3)]
cost = []
for b in ('qemu_riscv64cheri_zcheripurecap', 'qemu_riscv32cheri_zcheripurecap'):
    a, c = runs[(b, 'as_is')], runs[(b, 'all_bounds')]
    assert all(x == a[0] for x in a) and all(x == c[0] for x in c) and a[0]['sum'] == c[0]['sum'] and a[0]['n'] == '2000'
    for ph, desc, static in PH:
        d = int(c[0][ph]) - int(a[0][ph]); assert d % 1280 == 0
        cost.append([b, ph, desc, a[0][ph], c[0][ph], d, d // 1280, static, len(a), len(c)])
wr('cost_exec_R27.csv', ['board', 'phase', 'sequence', 'cycles_as_is', 'cycles_all_bounds', 'difference_cycles', 'instructions_per_iteration', 'static_instructions_added_to_the_routine', 'runs_as_is', 'runs_all_bounds'], cost)
S['cost'] = {'iterations': 2000, 'runs_without_output': empty, 'per_board': {b: {r[1]: [int(r[3]), int(r[4]), r[5], r[6]] for r in cost if r[0] == b} for b in set(r[0] for r in cost)},
             'check': {k[0] + ' ' + k[1]: v[0].get('check') for k, v in runs.items()},
             'text': {k[0] + ' ' + k[1]: int(v['text']) for k, v in text.items()}, 'data_bss_equal': all(text[(b, 'as_is')][x] == text[(b, 'all_bounds')][x] for b in set(k[0] for k in text) for x in ('data', 'bss'))}

# ---- the two packet-buffer suites, test by test
halts, per, skl = [], collections.defaultdict(dict), {}
for l in log('suites_R27.log'):
    p = l.split('|')
    if p[0] == 'HALT': halts.append([p[1], p[2], p[3], p[4].split('=')[1], p[5].split('=')[1], p[10].split('=', 1)[1], p[11].split('=', 1)[1], p[12].split('=')[1], p[13].split('=', 1)[1].strip().replace('/home/user/zephyrproject/zephyr/', ''), p[14].split('=', 1)[1]])
    elif p[0] == 'SKIPLIST': skl[(p[1], p[2])] = p[3].split(',')
    elif p[0] == 'OUT':
        m = re.match(r' (PASS|FAIL|SKIP) - (\S+)', p[4]); per[(p[1], p[2], p[3])][m.group(2)] = m.group(1)
wr('suites_halts_R27.csv', ['suite', 'build', 'attempt', 'test', 'passed_before', 'mcause', 'cheri_cause', 'mepcc', 'function', 'instruction'], halts)
st = []
for s, total in (('mpsc', 25), ('spsc', 11)):
    a = per[(s, 'as_is', 'run 1')]; assert len(a) == total
    for v in ('as_is', 'all_bounds'):
        for r in ('run 1', 'run 2', 'run 3'): assert per[(s, v, r)] == a, (s, v, r)
    assert skl[(s, 'as_is')] == skl[(s, 'all_bounds')] and not [h for h in halts if h[0] == s and h[1] == 'all_bounds']
    for t in sorted(a): st.append([s, t, a[t], per[(s, 'all_bounds', 'run 1')][t], 'excluded: halts the suite' if t in skl[(s, 'as_is')] else ('skipped by the suite itself' if a[t] == 'SKIP' else '')])
    S.setdefault('suites', {})[s] = {'tests': total, 'pass': sum(v == 'PASS' for v in a.values()), 'fail': sum(v == 'FAIL' for v in a.values()), 'excluded': skl[(s, 'as_is')],
                                     'skipped_by_suite': sorted(t for t in a if a[t] == 'SKIP' and t not in skl[(s, 'as_is')]), 'same_with_changes': True, 'runs_per_build': 3,
                                     'halts': [[h[3], h[5], h[6], h[8]] for h in halts if h[0] == s]}
wr('suites_R27.csv', ['suite', 'test', 'as_is', 'all_bounds', 'note'], st)

# ---- label repetitions (scripts/relabel_agreement.py)
S['labels'] = json.load(open(os.path.join(R, 'data', 'full', 'relabel', 'summary.json')))

# ---- FreeRTOS with CHERI (CTSRD), full build, network buffers of FreeRTOS-Plus-TCP
runs, cur, env = [], None, []
for l in log('freertos_R27.log'):
    p = l.split('|')
    if p[0] == 'RUN': cur = {'buf': [], 'acc': [], 'start': None, 'done': None}; runs.append(cur)
    elif p[0] in ('ENV', 'SRC', 'IMAGE', 'WSCRIPT', 'SITE'): env.append(p)
    elif cur is not None and p[0] == 'START': cur['start'] = dict(x.split('=') for x in p[2:])
    elif cur is not None and p[0] == 'BUF': cur['buf'].append(dict(x.split('=') for x in p[1:]))
    elif cur is not None and p[0] == 'ACCESS':
        d = dict(x.split('=') for x in p[1:] if '=' in x); d['what'] = p[2]; cur['acc'].append(d)
    elif cur is not None and p[0] == 'DONE': cur['done'] = p[2]
assert len(runs) == 2 and runs[0] == runs[1] and runs[0]['done'] == 'traps=9', 'the two runs differ'
buf, acc = runs[0]['buf'], runs[0]['acc']
wr('freertos_R27.csv', ['requested', 'capability_length', 'bytes_before_pointer', 'bytes_after_pointer', 'next_buffer_at', 'access', 'offset', 'outcome', 'mcause', 'cheri_cause', 'mepc'],
   [[b['n'], b['length'], b['before_pointer'], b['after_pointer'], b['next_buffer_at'], a['what'], a['offset'], a['outcome'], a['mcause'], a['cheri_cause'], a['mepc']] for b in buf for a in acc if a['n'] == b['n']])
wr('freertos_env_R27.csv', ['kind', 'a', 'b', 'c', 'd'], [(e + ['', '', '', ''])[:5] for e in env])
S['freertos'] = {'runs': 2, 'padding': int(runs[0]['start']['ipBUFFER_PADDING']), 'buffers': [[int(b['n']), int(b['length']), int(b['before_pointer']), int(b['after_pointer']), int(b['next_buffer_at'])] for b in buf],
                 'accesses': {b['n']: [[a['what'], int(a['offset']), a['outcome'], a['mcause'], a['cheri_cause']] for a in acc if a['n'] == b['n']] for b in buf},
                 'sources': {e[1]: e[2][:7] for e in env if e[0] == 'SRC'}, 'clang': next(e[2] for e in env if e[0] == 'ENV' and e[2].startswith('clang=')),
                 'sites': sorted(set(e[2] for e in env if e[0] == 'SITE'))}
json.dump(S, open(os.path.join(T, 'r27_summary.json'), 'w'), indent=1, sort_keys=True)
print(json.dumps({k: v for k, v in S.items() if k != 'labels'}, indent=1, sort_keys=True)[:3500])
