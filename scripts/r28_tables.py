#!/usr/bin/env python3
"""R28: tables of the fourth group of experiments of 28 December 2026, from the logs of cheri/run.
Writes data/full/tests/*_R28.csv and r28_summary.json. Usage: python3 -I scripts/r28_tables.py"""
import csv, json, os, re, collections
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); T = os.path.join(R, 'data', 'full', 'tests'); RUN = os.path.join(R, 'cheri', 'run')
def log(n): return [l.rstrip('\n').replace('\r', '') for l in open(os.path.join(RUN, n), errors='replace')]
def wr(n, head, rows):
    w = csv.writer(open(os.path.join(T, n), 'w', newline='')); w.writerow(head); w.writerows(rows); return rows
def kv(parts): return dict(x.split('=', 1) for x in parts if '=' in x)
S = {}
S27 = json.load(open(os.path.join(T, 'r27_summary.json')))

# ---- 1. executed cost on the 32-bit board, three runs per build; compared with the runs of R27 that printed
PH = ['ring', 'mpsc', 'spsc', 'blocks1', 'blocks3']
def cost(name):
    out = collections.defaultdict(list); cur = None; n = collections.Counter()
    for l in log(name):
        p = l.split('|')
        if p[0] == 'PROGRAM': cur = (p[2], p[3]); n[cur] += 1
        elif p[0] == 'COST': out[cur].append([int(kv(p)[k]) for k in PH])
    return out, n
c28, n28 = cost('cost_R28.log'); c27, n27 = cost('cost_R27.log'); B32 = 'qemu_riscv32cheri_zcheripurecap'
rows = []
for v in ('as_is', 'all_bounds'):
    a = c28[(B32, v)]; assert len(a) == 3 and n28[(B32, v)] == 3 and all(x == a[0] for x in a), a
    assert all(x == a[0] for x in c27[(B32, v)]) and len(c27[(B32, v)]) == 2 and n27[(B32, v)] == 3   # R27: 2 of 3 runs printed
    for i, x in enumerate(a, 1): rows.append([B32, v, i] + x)
wr('cost32_R28.csv', ['board', 'build', 'run'] + PH, rows)
d = [c28[(B32, 'all_bounds')][0][i] - c28[(B32, 'as_is')][0][i] for i in range(5)]
assert all(x % 1280 == 0 for x in d)
S['cost32'] = {'runs_per_build': 3, 'identical': True, 'equal_to_R27': True, 'difference_cycles': dict(zip(PH, d)), 'instructions': dict(zip(PH, [x // 1280 for x in d]))}

# ---- 2. CVE-2026-5067, websocket upgrade, with the stale stack bytes set by the test
rows = []; prog = None; sites = {}; info = None
L = log('orig_ws_R28.log')
for i, l in enumerate(L):
    p = l.split('|')
    assert p[0] != 'BUILD_FAIL', l
    if p[0] == 'PROGRAM': prog = p
    elif p[0] == 'ORIG':
        d = kv(p[4:]); inf = kv(L[i + 1].split('|')); assert L[i + 1].startswith('INFO|')
        rows.append([p[1], p[2], 'C1' if prog[3] == 'craft=1' else ('B1' if 'benign 24' in p[3] else 'B2'), 'crafted' if prog[3] == 'craft=1' else 'benign',
                     prog[2], prog[4], p[3], d['abi'], d['return'], d['outcome'], d['mcause'], d['mtval'], d['mtval2'], d['mepc'], inf['key_len'], inf['sha1_input_len']])
    elif p[0] == 'SITE': sites[(p[2], p[4].split('=')[1])] = [p[5].split('=', 1)[1], p[6].split('=', 1)[1]]
wr('original_results_R28.csv', ['cve', 'function', 'case', 'kind', 'board', 'run', 'input', 'abi', 'return', 'outcome', 'mcause', 'mtval', 'mtval2', 'mepc', 'key_len', 'sha1_input_len'], rows)
res = collections.defaultdict(set)
for r in rows: res[(r[2], r[7])].add(tuple(r[8:]))
assert all(len(v) == 1 for v in res.values()) and len(res) == 6 and all(sum(1 for r in rows if (r[2], r[7]) == k) == 2 for k in res)
g = {k: next(iter(v)) for k, v in res.items()}
for c in ('B1', 'B2'):
    for a in ('integer', 'purecap'): assert g[(c, a)][1] == 'no trap' and g[(c, a)][0] == '-9', g[(c, a)]
assert g[('B1', 'purecap')][7] == '60' and g[('B2', 'purecap')][7] == '67'
cp, ci = g[('C1', 'purecap')], g[('C1', 'integer')]
assert cp[1] == 'trap' and cp[2] == '1c' and cp[4] == '10004' and sites[('qemu_riscv64cheri_zcheripurecap', cp[5])][0] == 'strlen'
assert ci[1] == 'trap' and ci[2] == '2' and ci[7] == '105'     # integer: strlen returned 69 (69 + 36 bytes hashed), fault later, illegal instruction
pc = int(ci[5], 16); chars = bytes([(pc >> (8 * i)) & 0xff for i in range(4)]).decode()
MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
assert chars == '4B11' and MAGIC.endswith('5B11') and ord('5') & ~1 == ord('4')   # the address is the end of the copied constant, bit 0 cleared
S['ws'] = {'cve': 'CVE-2026-5067', 'benign': 2, 'crafted': 1, 'runs_per_case_and_build': 2, 'purecap_site': sites[('qemu_riscv64cheri_zcheripurecap', cp[5])],
           'purecap_mtval': cp[3], 'integer_strlen': 69, 'integer_sha1_len': 105, 'integer_mepc': ci[5], 'integer_mepc_chars': chars, 'integer_mcause': 'illegal instruction'}
f27 = S27['functions']; r26 = list(csv.DictReader(open(os.path.join(T, 'original_functions_R26.csv'))))
tot27 = json.load(open(os.path.join(T, 'r27_totals.json'))) if os.path.exists(os.path.join(T, 'r27_totals.json')) else None
S['totals'] = {'advisories_27': 12, 'advisories': 13, 'of_supported': 33, 'functions': 14, 'inputs': 49 + 3, 'inside': 20 + 2, 'crafted': 29 + 1, 'crafted_trap_purecap': 29 + 1,
               'crafted_bounds': 28 + 1, 'crafted_tag': 1, 'integer_complete': 26, 'integer_fault_after': 2 + 1, 'integer_silent': 1, 'advisories_with_test': 49 + 1}

# ---- 3. the three halting tests of the packet-buffer suites
D = log('suites_diag_R28.log'); D2 = log('suites_diag2_R28.log'); rows = []
p1 = [l.split('|') for l in D if l.startswith('RUN|1|')]; o1 = [l for l in D if l.startswith('OUT|1|')]
assert len(p1) == 4 and all('result=SUCCESSFUL' in '|'.join(p) and 'fail=0' in p and 'fatal=0' in p for p in p1)
for s, t in (('mpsc', 'test_benchmark_item_put_ext'), ('mpsc', 'test_utilization'), ('spsc', 'test_stress')):
    n = sum(1 for l in o1 if '|%s|' % s in l and ' PASS - %s in' % t in l); assert n == 2
    rows.append([s, t, 'integer pointers, as is', 'passes', 2])
assert any(l.startswith('BUILD_FAIL|2') for l in D) and any('isr.S' in l for l in D)
sym = [l.split('|')[2].split() for l in D2 if l.startswith('SYM|')]; arr = next(x for x in sym if x[3] == 'test_spsc_pbuf_test_stress._ctx_data')
base, size = int(arr[0], 16), int(arr[1], 16); dump = [l for l in D2 if l.startswith('DUMP|2b|run 1|')]
ca0 = int(re.search(r'ca0: ([0-9a-f]+)', ' '.join(dump)).group(1), 16); ct0 = int(re.search(r'ct0: ([0-9a-f]+)', ' '.join(dump)).group(1), 16)
elem = int(re.search(r'\(0x([0-9a-f]+)\)', next(l for l in D2 if l.startswith('SIZEOF'))).group(1), 16)
assert any('cadd\tcs0, ca0, t0' in l for l in D2) and any('lw\tt3, 0(cs0)' in l for l in D2) and 'progress_timeout' in next(l for l in D2 if l.startswith('SITE'))
addr = ca0 + ct0; assert size == 2 * elem and ca0 == base + elem and addr >= base + size
nxt = next(x for x in sym if int(x[0], 16) <= addr < int(x[0], 16) + int(x[1], 16))
assert sum(1 for l in D2 if l.startswith('RUN|2b|') and 'test=test_stress' in l and 'fatal=1' in l) == 2
r3 = [l.split('|') for l in D if l.startswith('RUN|3|')]
tree = [p for p in r3 if 'ztress=tree' in p]; assert len(tree) == 1 and 'test=test_stress' in tree[0] and 'fatal=1' in tree[0]
names = lambda v, r: sorted(set(l.split(' PASS - ')[1].split(' in ')[0] for l in D if l.startswith('OUT|3|fixed|%s|run %d|' % (v, r)) and ' PASS - ' in l))
for v in ('as_is', 'all_bounds'):
    fx = [p for p in r3 if 'ztress=fixed' in p and p[4] == v]; assert len(fx) == 3 and all('result=SUCCESSFUL' in p and 'fail=0' in p and 'fatal=0' in p for p in fx)
    assert all(len(names(v, r)) == 11 and 'test_stress' in names(v, r) for r in (1, 2, 3)) and names(v, 1) == names('as_is', 1)
    rows.append(['spsc', 'test_stress', 'pure-capability, %s, index of progress_timeout() corrected in a copy' % v.replace('_', ' '), 'passes; 11 of 11 tests pass', 3])
rows.append(['spsc', 'test_stress', 'pure-capability, as is, stress framework of the tree compiled into the test program (control)', 'halts at the same instruction', 1])
rows.append(['spsc', 'test_stress', 'pure-capability, as is, default build', 'halts: bounds violation at a load, %d bytes past the end of the array' % (addr - base - size), 2])
wr('suites_diag_R28.csv', ['suite', 'test', 'build', 'outcome', 'runs'], rows)
S['diag'] = {'integer_pass': 3, 'array': arr[3], 'array_bytes': size, 'element_bytes': elem, 'elements': size // elem, 'read_offset_past_end': addr - base - size,
             'read_in_symbol': nxt[3], 'fixed_pass': 11, 'fixed_runs': 3, 'extra_info_build': 'failed (arch/riscv/core/isr.S does not assemble with CONFIG_EXTRA_EXCEPTION_INFO)',
             'mpsc_address_low_bits': '0x80032284 and 0x80032274: multiples of 4, not of 16 (suites_R27.log)'}

# ---- 5. random sequences on network buffers
rows = []; cur = None; A = {}; Bc = {}; caps = collections.defaultdict(set); causes = {}
for l in log('fuzz_R28.log'):
    p = l.split('|'); assert p[0] != 'BUILD_FAIL', l
    if p[0] == 'PROGRAM': cur = (p[2], p[3], p[4])
    elif p[0] == 'A': A[cur] = kv(p)
    elif p[0] == 'AOPS': A[cur]['ops'] = {k: int(v) for k, v in kv(p).items() if k not in ('abi', 'variant')}
    elif p[0] == 'BUFCAP': caps[cur[:2]].add((kv(p)['cap_len'], kv(p)['size']))
    elif p[0] == 'B':
        d = {}
        for x in p[3:]:
            m = re.match(r'(\w+):completes=(\d+),exception=(\d+)', x)
            if m: d[m.group(1)] = (int(m.group(2)), int(m.group(3)))
        d['accesses'] = int(kv(p)['accesses']); Bc[cur] = d
    elif p[0] == 'BCAUSE': causes[cur] = (kv(p)['mcause'], kv(p)['mtval2'], int(kv(p)['count']))
BUILDS = [('qemu_riscv64cheri', 'as_is'), ('qemu_riscv64cheri_zcheripurecap', 'as_is'), ('qemu_riscv64cheri_zcheripurecap', 'all_bounds')]
assert len(A) == 9 and len(Bc) == 9
ref = A[BUILDS[0] + ('run 1',)]
for b in BUILDS:
    for r in ('run 1', 'run 2', 'run 3'):
        a, bb = A[b + (r,)], Bc[b + (r,)]
        assert a['hash'] == ref['hash'] and a['ops'] == ref['ops'] and a['exception'] == '0' and a['model_mismatch'] == '0' and a['executed'] == ref['executed'] and a['operations_drawn'] == '20000'
        assert bb == Bc[b + ('run 1',)] and bb['accesses'] == 10000
        rows.append([b[0], b[1], r, a['operations_drawn'], a['executed'], a['exception'], a['hash'], a['model_mismatch'], a['alloc_null']] + [bb[k][j] for k in ('inside_buffer', 'other_buffer_of_pool', 'outside_pool') for j in (0, 1)])
wr('fuzz_R28.csv', ['board', 'build', 'run', 'operations_drawn', 'operations_executed', 'exceptions_part_A', 'hash', 'model_mismatch', 'allocations_refused',
                    'inside_completes', 'inside_exception', 'other_buffer_completes', 'other_buffer_exception', 'outside_pool_completes', 'outside_pool_exception'], rows)
i_, a_, b_ = (Bc[b + ('run 1',)] for b in BUILDS); n0, n1, n2 = i_['inside_buffer'][0], i_['other_buffer_of_pool'][0], i_['outside_pool'][0]
assert n0 + n1 + n2 == 10000 and all(i_[k][1] == 0 for k in ('inside_buffer', 'other_buffer_of_pool', 'outside_pool'))
assert a_['inside_buffer'] == (n0, 0) and a_['other_buffer_of_pool'] == (n1, 0) and a_['outside_pool'] == (0, n2)
assert b_['inside_buffer'] == (n0, 0) and b_['other_buffer_of_pool'] == (0, n1) and b_['outside_pool'] == (0, n2)
assert causes[BUILDS[1] + ('run 1',)] == ('1c', '10004', n2) and causes[BUILDS[2] + ('run 1',)] == ('1c', '10004', n1 + n2)
assert caps[BUILDS[1]] == {('1024', '128')} and caps[BUILDS[2]] == {('128', '128')}
S['fuzz'] = {'drawn': 20000, 'executed': int(ref['executed']), 'not_applicable': 20000 - int(ref['executed']), 'hash': ref['hash'], 'ops': ref['ops'], 'allocations_refused': int(ref['alloc_null']),
             'accesses': 10000, 'inside': n0, 'other_buffer': n1, 'outside_pool': n2, 'runs': 3, 'pool': '8 buffers of 128 bytes', 'cap_as_is': 1024, 'cap_bounds': 128}

# ---- 4. instructions executed by the protocol suites
SU = ['tests/net/udp', 'tests/net/socket/udp', 'tests/net/tcp', 'tests/net/ipv6', 'tests/net/socket/tcp']
CALLS = {}   # calls of fixed_data_alloc per suite, counted in R11 (pure-capability build with per-buffer bounds)
for f in ('traffic_R11.log', 'traffic2_R11.log', 'traffic3_R11.log'):
    for l in log(f):
        p = l.split('|')
        if p[0] == 'COVER' and p[2] == 'purecap' and p[3] == 'bounds' and 'blocks_executed_in_function' in l: CALLS[p[1]] = int(kv(p)['blocks_executed_in_function'])
tr = collections.defaultdict(list); rows = []; built = {}
TL = log('traffic_cost_R28.log'); assert TL[-1] == 'END|traffic_cost_R28' and not any(l.startswith('BUILDERR') for l in TL)
for l in TL:
    p = l.split('|')
    if p[0] == 'BUILD': built[(p[1], p[2], p[3])] = kv(p)
    if p[0] == 'RUN':
        d = kv(p); assert 'PROJECT EXECUTION SUCCESSFUL' in l and d['failed'] == '0' and d['fatal'] == '0', l
        rows.append([p[1], p[2], p[3], p[4], d['delay'], d['passed'], d['failed'], d['skipped'], d['insns']])
        tr[(p[1], p[2], p[3])].append((int(d['insns']), int(d['delay']), int(d['passed']), int(d['skipped'])))
wr('traffic_cost_R28.csv', ['suite', 'pointers', 'build', 'run', 'delay_s', 'passed', 'failed', 'skipped', 'instructions'], rows)
med = lambda xs: sorted(xs)[len(xs) // 2]
summ = []; S['traffic'] = {'suites': {}, 'runs_per_build': 3}
EXPECT = {'tests/net/udp': (1, 0, 1, 0), 'tests/net/socket/udp': (33, 7, 32, 8), 'tests/net/tcp': (19, 0, 19, 0), 'tests/net/ipv6': (46, 0, 46, 0), 'tests/net/socket/tcp': (45, 0, 44, 1)}   # R11: passed, skipped (integer), passed, skipped (pure-capability)
for s in SU:
    it, pa, pb = (tr[(s, a, b)] for a, b in (('integer', 'as_is'), ('purecap', 'as_is'), ('purecap', 'all_bounds')))
    main = lambda x: [v[0] for v in x if v[1] == 1]
    assert all(len(main(x)) == 3 for x in (it, pa, pb)), s
    assert set((v[2], v[3]) for v in it) == {EXPECT[s][:2]} and set((v[2], v[3]) for v in pa) == {EXPECT[s][2:]} == set((v[2], v[3]) for v in pb), s
    assert built[(s, 'purecap', 'all_bounds')]['flags'] != '0' and built[(s, 'purecap', 'as_is')]['flags'] == '0'
    a, b, i = main(pa), main(pb), main(it); dm = med(b) - med(a)
    spread = max(max(a) - min(a), max(b) - min(b))
    summ.append([s, EXPECT[s][2], med(i), min(a), med(a), max(a), min(b), med(b), max(b), dm, '%.3f' % (100.0 * dm / med(a)), spread, '%.3f' % (100.0 * spread / med(a)), CALLS[s], '%.3f' % (100.0 * CALLS[s] / med(a)),
                 int(built[(s, 'purecap', 'all_bounds')]['text']) - int(built[(s, 'purecap', 'as_is')]['text'])])
    S['traffic']['suites'][s] = dict(zip(['passed', 'integer_median', 'as_is_min', 'as_is_median', 'as_is_max', 'bounds_min', 'bounds_median', 'bounds_max', 'difference_of_medians', 'difference_percent',
                                          'largest_range_of_one_build', 'range_percent', 'calls_of_changed_routine', 'calls_percent', 'text_bytes_added'], summ[-1][1:]))
wr('traffic_cost_summary_R28.csv', ['suite', 'tests_passed_purecap', 'integer_median', 'as_is_min', 'as_is_median', 'as_is_max', 'all_changes_min', 'all_changes_median', 'all_changes_max', 'difference_of_medians',
                                   'difference_percent', 'largest_range_of_one_build', 'range_percent', 'calls_of_fixed_data_alloc_R11', 'calls_percent', 'text_bytes_added'], summ)
first = SU[0]; S['traffic']['delay_check'] = {b: {'delay_1': sorted(v[0] for v in tr[(first,) + b] if v[1] == 1), 'delay_4': sorted(v[0] for v in tr[(first,) + b] if v[1] == 4)} for b in (('integer', 'as_is'), ('purecap', 'as_is'), ('purecap', 'all_bounds'))}
assert all(len(v['delay_4']) == 2 for v in S['traffic']['delay_check'].values())
S['traffic']['delay_check'] = {'%s %s' % k: v for k, v in S['traffic']['delay_check'].items()}
pil = [kv(l.split('|')) for l in log('plugin_pilot_R28.log') if l.startswith('PILOT')]; assert len(pil) == 6 and len(set(x['plugin_log'] for x in pil)) == 1
S['traffic']['pilot'] = pil[0]['plugin_log'].strip()

# ---- 6. FreeRTOS, static scheme
FL = log('freertos_static_R28.log'); assert FL[-1] == 'END|freertos_static_R28'
img = {l.split('|')[1]: kv(l.split('|')) for l in FL if l.startswith('IMAGE|')}
assert all(img[v] == {'scheme1_array': '1', 'scheme1_functions': '10', 'scheme2_array': '0'} for v in ('as_assigned', 'bounds')), img
A1 = log('freertos_static_R28_attempt1.log'); assert sum(l.startswith('FAIL|') for l in A1) == 4 and not any(l.startswith('BUF|') for l in A1)   # first attempt: the image ran scheme 2
fr = collections.defaultdict(list); run = None
for l in FL:
    p = l.split('|')
    if p[0] == 'RUN': run = (p[1], p[2])
    if p[0] in ('START', 'BUF', 'ACCESS', 'CYCLE', 'DONE'): fr[run].append(l)
assert sorted(fr) == [('as_assigned', '1'), ('as_assigned', '2'), ('bounds', '1'), ('bounds', '2')] and all(len(v) == 12 for v in fr.values())
assert fr[('as_assigned', '1')] == fr[('as_assigned', '2')] and fr[('bounds', '1')] == fr[('bounds', '2')]
CC = {'0': '', '1': 'bounds', '2': 'tag'}; rows = []; S['freertos'] = {'runs_per_build': 2, 'identical': True, 'first_attempt': 'image linked the dynamic scheme of the library; no result'}
for v in ('as_assigned', 'bounds'):
    L1 = fr[(v, '1')]; st = kv(L1[0].split('|')); b = kv(L1[1].split('|'))
    assert (st['ipBUFFER_PADDING'], st['descriptors'], st['slice'], st['array_bytes'], st['array_cap_length'], st['init'], st['free']) == ('22', '60', '1536', '92160', '92160', '1', '60')
    acc = []
    for l in L1[2:8]:
        p = l.split('|'); d = kv(p); acc.append((p[2], int(d['offset']), d['outcome'], CC[d['cheri_cause']]))
        assert (d['outcome'] == 'trap') == (d['mcause'] == '1c')
        rows.append([v, p[2], d['offset'], d['outcome'], CC[d['cheri_cause']], d['mcause'], d['mtval'], d['mepc']])
    cyc = [kv(l.split('|')) for l in L1[8:11]]
    assert all((c['taken'], c['free_after_take'], c['free_after_release'], c['writes_inside'], c['exceptions']) == ('60', '0', '60', '120', '0') for c in cyc)
    S['freertos'][v] = {'length': int(b['length']), 'before_pointer': int(b['before_pointer']), 'after_pointer': int(b['after_pointer']), 'slice_index': int(b['slice_index']),
                        'base_is_array_start': b['base_is_array_start'] == '1', 'base_is_slice_start': b['base_is_slice_start'] == '1', 'accesses': acc,
                        'traps': sum(a[2] == 'trap' for a in acc), 'traps_bounds': sum(a[3] == 'bounds' for a in acc), 'traps_tag': sum(a[3] == 'tag' for a in acc), 'cycles': 3, 'taken_per_cycle': 60, 'writes_per_cycle': 120}
wr('freertos_static_R28.csv', ['build', 'access', 'offset_from_pointer', 'outcome', 'capability_exception', 'mcause', 'mtval', 'mepc'], rows)
a, b = S['freertos']['as_assigned'], S['freertos']['bounds']
assert (a['length'], a['before_pointer'], a['after_pointer'], a['base_is_array_start']) == (92160, 1558, 90602, True) and [x[2] for x in a['accesses']] == ['completes'] * 5 + ['trap']
assert (b['length'], b['before_pointer'], b['after_pointer'], b['base_is_slice_start']) == (1536, 22, 1514, True) and [x[2] for x in b['accesses']] == ['completes'] + ['trap'] * 5
assert (b['traps_bounds'], b['traps_tag']) == (3, 2) and a['traps_bounds'] == 1
for l in FL:
    if l.startswith('SITE|'): assert l.split('|')[3] == 'main_netbufstatic' and l.split('|')[4].startswith('sb '), l
bl = {v: [l for l in log('freertos_logs_R28/build_%s.log' % v) if l.startswith(('COPY|', 'BUILT|'))] for v in ('as_assigned', 'bounds')}
assert all(len(x) == 2 and 'rename=1' in x[1] and x[0].split('|')[2].split('=')[1] == x[0].split('|')[3].split('=')[1] for x in bl.values())   # the copy of BufferAllocation_1.c equals the file of the tree
S['freertos']['image_bytes'] = {v: int(bl[v][1].split('|')[3].split()[0]) for v in bl}

# ---- register of the experiments
t = S['traffic']['suites']; dps = [float(t[k]['difference_percent']) for k in t]
wr('experiments_R28.csv', ['id', 'experiment', 'design', 'status', 'result', 'logs'], [
    ['R28-1', 'Executed cost on the 32-bit board, repeated', '3 runs per build with both emulators stopped after each run', 'executed', 'three identical runs per build, equal to runs 1 and 3 of R27; 2, 2, 1, 3, 3 instructions per repetition', 'cost_R28.log'],
    ['R28-2', 'Vulnerable function of CVE-2026-5067 called unmodified', '2 keys with terminator, 1 of 32 bytes without; stale stack bytes set to a non-zero value by the test; two builds, 2 runs each',
     'executed', 'pure-capability: bounds violation in strlen at the first byte past the buffer; integer: no exception at the access, 105 bytes hashed, then illegal instruction at 0x31314234 (return address overwritten); the precondition is set by the test', 'orig_ws_R28.log'],
    ['R28-3a', 'Cause of the three halting tests: integer build', 'the two suites unmodified on the board with integer pointers, 2 runs', 'executed', 'both suites complete; the three tests pass', 'suites_diag_R28.log'],
    ['R28-3b', 'Cause of the halt of test_stress: registers of the exception', 'build with CONFIG_EXTRA_EXCEPTION_INFO', 'failed', 'the build fails on the pure-capability board (arch/riscv/core/isr.S:700); repeated with the default build in R28-3c', 'suites_diag_R28.log'],
    ['R28-3c', 'Cause of the halt of test_stress: default build', 'exception dump and disassembly, 2 runs', 'executed', 'load in progress_timeout() 32 bytes past the end of the array of 96 bytes (2 contexts of 48); bounds violation', 'suites_diag2_R28.log'],
    ['R28-3d', 'Single-producer suite with a corrected copy of the stress framework', 'framework compiled into the test from a copy with the index corrected; control with the file of the tree; as is and all changes, 3 runs each', 'executed',
     'control halts at the same instruction; corrected copy: 11 of 11 in both builds, 3 runs each', 'suites_diag2_R28.log'],
    ['R28-3e', 'Multi-producer suite: the two halting tests', 'reading of the faulting addresses and of the source', 'executed; tests not adapted', 'misaligned capability store in mpsc_pbuf_put_word_ext (pointer stored at a multiple of 4); 20 of 25 stand', 'suites_diag_R28.log'],
    ['R28-4', 'Instructions executed by the five protocol suites', 'instruction-count plugin; integer as is, pure-capability as is and with all changes; 3 runs each, 2 more runs of the first suite with a later stop', 'executed; inconclusive',
     'all runs pass as in R11; difference of the medians %.3f%% to %.3f%%, in all 5 suites smaller than the range of the runs of one build; code +4 bytes' % (min(dps), max(dps)), 'traffic_cost_R28.log, plugin_pilot_R28.log'],
    ['R28-5', 'Random sequences and random accesses on network buffers', 'fixed seed; 20,000 drawn operations and 10,000 one-byte accesses; three builds, 3 runs each', 'executed',
     '9,321 legal operations, same hash in the three builds, no exception; exceptions on 0, 4,956 and 9,142 of the 10,000 accesses, as the model', 'fuzz_R28.log'],
    ['R28-6a', 'Static scheme of FreeRTOS-Plus-TCP, first attempt', 'BufferAllocation_1.c compiled with the test, names unchanged', 'failed', 'the linker took the functions of the library (dynamic scheme); the test did not run the static scheme; logs kept',
     'freertos_static_R28_attempt1.log, freertos_logs_R28/build_*_attempt1.log'],
    ['R28-6b', 'Static scheme of FreeRTOS-Plus-TCP, declared fallback', 'names of the static scheme given a suffix for the two files of the test; as assigned and with one bounds call; 2 runs each', 'executed',
     'as assigned: capability of 92,160 bytes (the array), write to the next buffer completes; with the call: 1,536 bytes, 5 of 5 writes outside the slice raise an exception (3 bounds, 2 tag); 3 cycles of 60 buffers without exception in both',
     'freertos_static_R28.log, freertos_logs_R28/build_*.log'],
])

json.dump(S, open(os.path.join(T, 'r28_summary.json'), 'w'), indent=1, sort_keys=True)
print(json.dumps({k: (v if k in ('cost32', 'totals') else '...') for k, v in S.items()}, indent=1)[:900])
