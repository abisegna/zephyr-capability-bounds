#!/usr/bin/env python3
"""R29, padded fixed pools and the memset of the port: logs -> tables.

Reads cheri/run/crrl_probe_R29.log, pad_R29.log and memset_probe_R29.log and writes, in data/full/tests:
  capability_rounding_R29.csv   alignment that the capability format needs, by range of lengths
  padding_R29.csv               one row per board, setting, build, pool and buffer position
  padding_summary_R29.csv       counts per board, setting and build
  padding_memory_R29.csv        bytes of each pool array without and with padding
  padding_cost_R29.csv          size of the allocation routine and cycles of the cost program
  padding_suite_R29.csv         test suite of the buffer library with padded slots
  memset_R29.csv                bytes that memset leaves in the buffer
  memset_fix_R29.csv            the same check and the C library suite with the corrected memset
It compares the padded build with expectations_pad_R29.csv, written before the runs, and prints a summary.
"""
import collections
import csv
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN = os.path.join(ROOT, 'cheri', 'run')
T = os.path.join(ROOT, 'data', 'full', 'tests')
B64, B32 = 'qemu_riscv64cheri_zcheripurecap', 'qemu_riscv32cheri_zcheripurecap'


def lines(name):
    with open(os.path.join(RUN, name), errors='replace') as f:
        return [l.rstrip('\n').replace('\r', '') for l in f]


def kv(fields):
    return dict(x.split('=', 1) for x in fields if '=' in x)


def out(name, head, rows):
    with open(os.path.join(T, name), 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(head)
        w.writerows(rows)


# ---- rounding rule
runs = collections.defaultdict(list)
cur = None
for l in lines('crrl_probe_R29.log'):
    f = l.split('|')
    if f[0] == 'PROGRAM':
        cur = (f[2], f[3])
    elif f[0] in ('RANGE', 'CHECK') and cur:
        runs[cur].append(l)
rows = []
for b in (B64, B32):
    assert runs[(b, 'run 1')] == runs[(b, 'run 2')], b
    for l in runs[(b, 'run 1')]:
        f = l.split('|')
        if f[0] == 'RANGE':
            d = kv(f[1:])
            rows.append([b, d['from'], d['to'], d['alignment'], 'yes'])
        else:
            assert kv(f[2:])['mismatches'] == '0'
out('capability_rounding_R29.csv', ['board', 'length_from', 'length_to', 'alignment_bytes', 'two_runs_equal'], rows)
print('rounding rule:', {b[11:17]: [(r[1], r[3]) for r in rows if r[0] == b][:3] for b in (B64, B32)})

# ---- padded pools
P = collections.defaultdict(list)
rule = {}
func = {}
size = {}
arr = collections.defaultdict(dict)
suite = []
cost = collections.defaultdict(list)
cur = None
for l in lines('pad_R29.log'):
    f = l.split('|')
    if f[0] == 'PROGRAM':
        cur = tuple(f[2:6])
    elif f[0] == 'PAD' and cur:
        P[cur].append(kv(f[1:]))
    elif f[0] == 'RULE' and cur:
        rule[cur] = kv(f[1:])
    elif f[0] == 'FUNC':
        func[tuple(f[1:4])] = kv(f[5:])
    elif f[0] == 'SIZE':
        size[tuple(f[1:4])] = kv(f[4:])
    elif f[0] == 'ARRAY':
        d = kv(f[5:])
        arr[tuple(f[1:4])][f[4]] = (int(d['address'], 16), int(d['bytes_hex'], 16))
    elif f[0] == 'RUN':
        d = kv(f[5:])
        suite.append([f[1], f[2], f[3], f[4], d['pass'], d['fail'], d['skip'], d['fatal'], d['cheri_faults'], f[-1]])
    elif f[0] == 'COSTRUN' and f[4] == 'RESULT':
        cost[(f[1], f[2])].append(kv(f[5:]))

exp = {(r['board'], int(r['buffer_bytes'])): r for r in csv.DictReader(open(os.path.join(T, 'expectations_pad_R29.csv')))}
VALID = 65535      # the size field of a buffer has 16 bits: the pool of 100000 bytes is not a valid pool
rows, summ = [], []
tot = collections.Counter()
for b, settings in ((B64, ['SIZE_OPTIMIZATIONS', 'SPEED_OPTIMIZATIONS', 'DEBUG_OPTIMIZATIONS']), (B32, ['default'])):
    for o in settings:
        for v in ('per_buffer_bounds', 'padded'):
            r1, r2 = P[(b, o, v, 'run 1')], P[(b, o, v, 'run 2')]
            assert len(r1) == 79 and r1 == r2, (b, o, v, len(r1))
            c = collections.Counter()
            for d in r1:
                n, cl, gap = int(d['size']), int(d['cap_len']), int(d['gap'])
                valid = n <= VALID
                legit = d['L1'] == d['L2'] == d['L3'] == 'ok'
                own_slot = d['data_off_in_cap'] == '0' and (gap == -1 or gap == cl) and d['base_mod_alignment'] == '0'
                as_exp = ''
                if v == 'padded':
                    e = exp[(b, n)]
                    as_exp = 'yes' if (cl == int(e['expected_slot_bytes']) and d['data_off_in_cap'] == '0' and (gap in (-1, cl))
                                       and d['V1'] == e['V1_append_one_byte_more'] and d['V2'] == 'trap'
                                       and d['V3'] == e['V3_read_byte_past_buffer'] and d['V4'] == 'trap' and d['v4_stage'] == '1'
                                       and d['next_buffer'] in ('intact', 'none') and d['reuse_same'] == '3 of 3'
                                       and (legit or not valid)) else 'no'
                rows.append([b, o, v, d['count'], n, d['slot'], 'yes' if valid else 'no', cl, d['data_off_in_cap'], gap, cl - n,
                             d['L1'], d['L2'], d['L3'], d['V1'], d['V2'], d['V3'], d['V4'], d['v4_stage'], d['next_buffer'],
                             d['reuse_same'], 'yes' if own_slot else 'no', as_exp, 'yes'])
                if not valid:
                    continue
                c['n'] += 1
                c['legit'] += legit
                c['own'] += own_slot
                c['exact_size'] += (own_slot and cl == n)
                c['v2'] += d['V2'] == 'trap'
                c['v4'] += d['V4'] == 'trap'
                c['written'] += d['next_buffer'] == 'written'
                c['intact'] += d['next_buffer'] == 'intact'
                c['none'] += d['next_buffer'] == 'none'
                c['padpos'] += (v == 'padded' and cl > n)
                c['exp'] += as_exp == 'yes'
            assert c['n'] == 76
            if v == 'padded':
                assert c['exp'] == 76 and c['own'] == 76 and c['v4'] == 76 and c['written'] == 0, (b, o, c)
                rr = rule[(b, o, v, 'run 1')]
                assert rr['slot_differs_from_compiler'] == '0' and rr['alignment_differs_from_compiler'] == '0'
            summ.append([b, o, v, c['n'], c['legit'], c['own'], c['exact_size'], c['v2'], c['v4'], c['written'], c['intact'], c['none'],
                         c['padpos'] if v == 'padded' else '', c['exp'] if v == 'padded' else ''])
            for k in c:
                tot[(b, v, k)] += c[k]
out('padding_R29.csv', ['board', 'setting', 'build', 'buffers', 'buffer_bytes', 'position', 'valid_size', 'capability_bytes',
                        'data_offset_in_capability', 'distance_to_adjacent_buffer', 'capability_minus_buffer', 'L1', 'L2', 'L3',
                        'V1_append_one_more', 'V2_push_no_headroom', 'V3_read_past', 'V4_write_next_slot', 'V4_stage', 'next_buffer',
                        'bounds_after_reuse', 'capability_is_own_slot', 'as_expected_before_run', 'two_runs_equal'], rows)
out('padding_summary_R29.csv', ['board', 'setting', 'build', 'combinations', 'legitimate_complete', 'capability_is_own_slot',
                                'capability_equals_buffer', 'V2_trap', 'V4_trap', 'next_buffer_written', 'next_buffer_intact',
                                'no_next_buffer', 'positions_with_padding', 'as_expected_before_run'], summ)
print('padded pools:')
for s in summ:
    print('  ', s[0][11:17], s[1][:5], s[2][:10], 'comb', s[3], 'legit', s[4], 'own slot', s[5], 'equals buffer', s[6], 'V4 trap', s[8],
          'next written', s[9], 'expected', s[13])

# ---- memory
rows = []
for b, o in ((B64, 'SIZE_OPTIMIZATIONS'), (B32, 'default')):
    a, p = arr[(b, o, 'per_buffer_bounds')], arr[(b, o, 'padded')]
    assert set(a) == set(p)
    for name in sorted(a, key=lambda n: (a[n][1], n)):
        m = re.search(r'sp_(\d+)_(\d+)$', name)
        if not m:
            continue
        cnt, n = int(m.group(1)), int(m.group(2))
        if n > VALID:
            continue
        assert a[name][1] == cnt * n and (p[name][1] - a[name][1]) % cnt == 0
        per = (p[name][1] - a[name][1]) // cnt
        assert per == int(exp[(b, n)]['expected_padding_bytes'])
        al = int(exp[(b, n)]['expected_array_alignment'])
        assert p[name][0] % al == 0
        rows.append([b, cnt, n, a[name][1], p[name][1], per, '%.2f' % (100.0 * per / n), al])
out('padding_memory_R29.csv', ['board', 'buffers', 'buffer_bytes', 'array_bytes', 'array_bytes_padded', 'padding_per_buffer',
                               'padding_percent', 'array_alignment'], rows)
mem = {(r[0], r[2]): r for r in rows if r[1] == 3}
print('memory, padding per buffer:', {b[11:17]: {n: mem[(b, n)][5] for n in (1000, 1500, 2047, 2048, 4096, 4097, 5000, 16385)} for b in (B64, B32)})

# ---- cost
rows = []
for b, settings in ((B64, ['SIZE_OPTIMIZATIONS', 'SPEED_OPTIMIZATIONS', 'DEBUG_OPTIMIZATIONS']), (B32, ['default'])):
    for o in settings:
        a, p = func[(b, o, 'per_buffer_bounds')], func[(b, o, 'padded')]
        rows.append(['routine', b, o, '', a['bytes'], p['bytes'], a['instructions'], p['instructions'], '', '', '', ''])
for slot in ('64', '1500'):
    a, p = cost[(slot, 'per_buffer_bounds')], cost[(slot, 'padded')]
    assert len(a) == len(p) == 3 and all(x == a[0] for x in a) and all(x == p[0] for x in p)
    da = int(p[0]['alloc']) - int(a[0]['alloc'])
    rows.append(['cycles', B64, 'default', slot, '', '', '', '', a[0]['alloc'], p[0]['alloc'], da,
                 '%.2f' % (da * 100.0 / 64.0 / int(a[0]['n']))])
    rows.append(['cycles, phase without allocation', B64, 'default', slot, '', '', '', '', a[0]['data'], p[0]['data'],
                 int(p[0]['data']) - int(a[0]['data']), ''])
out('padding_cost_R29.csv', ['measure', 'board', 'setting', 'buffer_bytes', 'routine_bytes', 'routine_bytes_padded',
                             'routine_instructions', 'routine_instructions_padded', 'cycles', 'cycles_padded', 'difference',
                             'instructions_per_allocation'], rows)
print('cost:', [r for r in rows if r[0] == 'routine'][0][4:8], [r[8:] for r in rows if r[0] == 'cycles'])

# ---- suite
assert len(suite) == 4 and all(s[4] == '35' and s[5] == '0' and s[8] == '0' for s in suite)
tests = collections.Counter()
for l in lines('pad_R29.log'):
    f = l.split('|')
    if f[0] == 'OUT' and ' PASS - test_' in l:
        tests[(f[1], f[2])] += 1
assert set(tests.values()) == {17}
out('padding_suite_R29.csv', ['suite', 'board', 'build', 'run', 'pass_lines', 'fail_lines', 'skip_lines', 'fatal', 'capability_faults',
                              'result', 'tests_passed'], [s + [17] for s in suite])
print('suite: 17 of 17 tests, both boards, twice')

# ---- memset
M = collections.defaultdict(list)
conf = {}
cur = None
for l in lines('memset_probe_R29.log'):
    f = l.split('|')
    if f[0] == 'PROGRAM':
        cur = tuple(f[2:5])
    elif f[0] == 'CONFIG' and cur:
        conf[cur] = kv(f[1:])
    elif f[0] in ('MEMSET', 'BYTES') and cur:
        M[cur].append(l)
rows, msum = [], []
for b in (B64, B32, 'qemu_riscv64cheri', 'qemu_riscv32cheri'):
    for o in ('SIZE_OPTIMIZATIONS', 'SPEED_OPTIMIZATIONS'):
        r1, r2 = M[(b, o, 'run 1')], M[(b, o, 'run 2')]
        assert r1 and r1 == r2, (b, o)
        wrong = collections.Counter()
        cases = collections.Counter()
        first = {}
        sample = {}
        for l in r1:
            f = l.split('|')
            if f[0] == 'BYTES':
                sample[f[1].split('=')[1]] = f[2]
                continue
            d = kv(f[1:])
            rows.append([b, o, conf[(b, o, 'run 1')]['pointer_bytes'], conf[(b, o, 'run 1')]['size_optimised_string'], d['value'], d['offset'],
                         d['bytes'], d['wrong_in_range'], d['changed_outside'], 'yes'])
            assert d['changed_outside'] == '0'
            cases[d['value']] += 1
            if d['wrong_in_range'] != '0':
                wrong[d['value']] += 1
                first.setdefault(d['value'], int(d['bytes']))
                first[d['value']] = min(first[d['value']], int(d['bytes']))
        msum.append((b, o, dict(wrong), dict(cases), first, sample.get('a5')))
out('memset_R29.csv', ['board', 'setting', 'pointer_bytes', 'size_optimised_string_functions', 'value', 'start_offset', 'bytes',
                       'wrong_bytes_in_range', 'bytes_changed_outside', 'two_runs_equal'], rows)
print('memset:')
for m in msum:
    print('  ', m[0][5:], m[1][:5], 'cases with wrong bytes by value', m[2], 'of', m[3], 'shortest', m[4], m[5][:34] if m[5] else '')

# ---- corrected memset (cheri/patches/memset_word_fill_R29.diff)
rows = []
for label, name in (('fixed', 'memset_fix_R29_fixed.log'), ('unfixed', 'memset_fix_R29_unfixed.log')):
    cur = None
    pr = collections.defaultdict(list)
    su = collections.defaultdict(list)
    for l in lines(name):
        f = l.split('|')
        if f[0] == 'TREE':
            d = kv(f[2:])
            assert (d['lines_with_memset_word_t'] != '0') == (label == 'fixed') and d['suite_has_new_test'] == '1'
        elif f[0] == 'PROGRAM':
            cur = (f[3], f[4], f[5])
        elif f[0] == 'MEMSET' and cur:
            pr[cur].append(kv(f[1:]))
        elif f[0] == 'RUN':
            d = kv(f[6:])
            su[(f[3], f[4])].append((d['tests_pass'], d['tests_fail'], d['memset_words'], d['last_started'],
                                     'complete' if 'PROJECT EXECUTION SUCCESSFUL' in l else 'fatal error in ' + d['last_started']))
    for b in (B64, B32, 'qemu_riscv64cheri', 'qemu_riscv32cheri'):
        for o in ('SIZE_OPTIMIZATIONS', 'SPEED_OPTIMIZATIONS'):
            a = su[(b, o)]
            assert len(a) == 2 and a[0] == a[1], (label, b, o)
            wrong = ''
            if label == 'fixed':
                r1, r2 = pr[(b, o, 'run 1')], pr[(b, o, 'run 2')]
                assert len(r1) == 78 and r1 == r2
                wrong = sum(1 for d in r1 if d['wrong_in_range'] != '0' or d['changed_outside'] != '0')
                assert wrong == 0
            purecap = b in (B64, B32)
            expect_fail = label == 'unfixed' and purecap and o == 'SPEED_OPTIMIZATIONS'
            assert a[0][2] == ('FAIL' if expect_fail else 'PASS'), (label, b, o, a[0])
            assert a[0][4] == ('fatal error in test_sqrt' if purecap else 'complete')
            assert (a[0][0], a[0][1]) == (('16', '1') if expect_fail else ('17', '0') if purecap else ('41', '0'))
            rows.append([label, b, o, wrong, a[0][0], a[0][1], a[0][2], a[0][4], 'yes'])
out('memset_fix_R29.csv', ['tree', 'board', 'setting', 'fills_with_wrong_bytes_of_78', 'tests_passed', 'tests_failed', 'test_memset_words',
                           'end_of_suite', 'two_runs_equal'], rows)
print('corrected memset: fills with wrong bytes 0 in 8 builds; new test fails only without the correction, pure-capability boards, speed setting')
