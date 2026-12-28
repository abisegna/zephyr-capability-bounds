#!/usr/bin/env python3
"""R26: tables from the logs of the runs of 28 December 2026 (objbounds_R26, objbounds_R26b, cost_R26, rv32_R26, orig_R26,
orig2_R26). Writes data/full/tests/*_R26.csv and r26_summary.json. Usage: python3 -I scripts/r26_tables.py"""
import csv, json, os, re, collections
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN = os.path.join(ROOT, 'cheri', 'run'); T = os.path.join(ROOT, 'data', 'full', 'tests')
B64 = 'qemu_riscv64cheri_zcheripurecap'; B32 = 'qemu_riscv32cheri_zcheripurecap'; BINT = 'qemu_riscv64cheri'
S = {}

def lines(name):
    p = os.path.join(RUN, name)
    if not os.path.exists(p): return
    for l in open(p, errors='replace'):
        l = l.rstrip('\n')
        if '|' in l: yield l.split('|')

def kv(fs): return dict(x.split('=', 1) for x in fs if '=' in x)

def write(name, rows):
    if not rows: return
    cols = []
    for r in rows:
        for k in r:
            if k not in cols: cols.append(k)
    with open(os.path.join(T, name), 'w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=cols); w.writeheader(); w.writerows(rows)

# 1. allocation interfaces: bounds and probes, per board and build
rows = {}; cens = []
for name, board in (('objbounds_R26.log', B64), ('rv32_R26.log', B32)):
    prog = build = run = None
    for f in lines(name):
        if f[0] == 'PROGRAM':
            prog = f[1]; build, run = (f[3], f[4])
        elif prog == 'alloc_protect_R25' and f[0] == 'ALLOC':
            rows[(board, build, run, f[1])] = dict(board=board, build=build, run=run, interface=f[1], **kv(f[2:]))
        elif prog == 'alloc_protect_R25' and f[0] == 'PROBE' and f[2] in ('inside', 'past_req', 'other'):
            rows[(board, build, run, f[1])]['write_' + f[2]] = f[5]
        elif prog == 'alloc_protect_R25' and f[0] == 'REUSE' and 'byte_of_new_object_changed' in f[2]:
            rows[(board, build, run, f[1])]['stale_write_changes_new_object'] = f[2].split('=')[1]
        elif prog == 'alloc_census_R25' and f[0] in ('CENSUS', 'LEGAL') and 'contiguous' in f[1]:
            cens.append(dict(board=board, build=build, run=run, line='|'.join(f)))
al = list(rows.values())
for r in al: r['bounds'] = 'object' if r.get('write_other') == 'trap' else 'whole area'
write('allocators_R26.csv', al); write('contiguous_R26.csv', cens)
A = {}
for board in (B64, B32):
    for build in sorted({r['build'] for r in al if r['board'] == board}):
        x = [r for r in al if r['board'] == board and r['build'] == build]
        r1 = {r['interface']: (r['cap_len'], r.get('write_past_req'), r.get('write_other')) for r in x if r['run'] == 'run 1'}
        r2 = {r['interface']: (r['cap_len'], r.get('write_past_req'), r.get('write_other')) for r in x if r['run'] == 'run 2'}
        A[board + ' ' + build] = dict(interfaces=len(r1), object_bounds=sum(v[2] == 'trap' for v in r1.values()), inside_ok=sum(r.get('write_inside') == 'no trap' for r in x if r['run'] == 'run 1'),
                                      whole_area=sorted(k for k, v in r1.items() if v[2] != 'trap'), runs_identical=(r1 == r2),
                                      cap_len={k: int(v[0]) for k, v in r1.items()})
S['allocators'] = A
S['contiguous'] = sorted({(c['board'][-20:], c['build'], re.sub(r'.*cap_len=(\d+).*', r'\1', c['line']) if 'cap_len' in c['line'] else c['line'][-9:]) for c in cens})

# 2. test suites of Zephyr
su = []; 
for name, board in (('objbounds_R26.log', B64), ('objbounds_R26b.log', B64), ('rv32_R26.log', B32)):
    cur = {}
    for f in lines(name):
        if f[0] == 'RUN':
            d = kv(f[4:]); cur[(f[1], f[2], f[3])] = dict(board=board, suite=f[1], build=f[2], run=f[3], ended='completed' if 'PROJECT EXECUTION' in f[-1] else ('not ended in 235 s' if d.get('seconds') == '235' else 'halted'),
                                                           cheri_faults=d.get('cheri_faults', ''), passed=set(), failed=set(), skipped=set(), fault='')
        elif f[0] == 'OUT':
            k = (f[1], f[2], f[3]); rest = '|'.join(f[4:])
            if k not in cur: continue
            m = re.match(r'\s*(PASS|FAIL|SKIP) - (test\w+) in', rest)
            if m: cur[k][{'PASS': 'passed', 'FAIL': 'failed', 'SKIP': 'skipped'}[m.group(1)]].add(m.group(2))
            m = re.search(r'mcause: (\d+), ([\w/ ]+)', rest)
            if m and cur[k]['ended'] != 'completed' and not cur[k]['fault']: cur[k]['fault'] = m.group(2).strip()
            m = re.search(r'mtval2cause: \d+, ([\w ]+)', rest)
            if m and cur[k]['ended'] != 'completed' and 'CHERI exception' in cur[k]['fault'] and '(' not in cur[k]['fault']: cur[k]['fault'] += ' (' + m.group(1).strip() + ')'
    su += cur.values()
keyed = {(r['board'], r['suite'], r['build'], r['run']): r for r in su}
SU = {}
for (board, suite) in sorted({(r['board'], r['suite']) for r in su}):
    a1 = keyed.get((board, suite, 'as_is', '1')); a2 = keyed.get((board, suite, 'as_is', '2')); b1 = keyed.get((board, suite, 'all_bounds', '1')); b2 = keyed.get((board, suite, 'all_bounds', '2'))
    def sig(r): return None if r is None else (sorted(r['passed']), sorted(r['failed']), sorted(r['skipped']), r['ended'], r['fault'])
    SU[board[-20:] + ' ' + suite] = dict(as_is=None if a1 is None else (len(a1['passed']), len(a1['failed']), len(a1['skipped']), a1['ended'], a1['fault']),
                                         all_bounds=None if b1 is None else (len(b1['passed']), len(b1['failed']), len(b1['skipped']), b1['ended'], b1['fault']),
                                         same_in_both_builds=(b1 is not None and sig(a1) == sig(b1)), runs_identical=(sig(a1) == sig(a2) and sig(b1) == sig(b2)))
for r in su:
    for k in ('passed', 'failed', 'skipped'): r[k] = len(r[k])
write('suites_R26.csv', su); S['suites'] = SU

# 3. size of the changed routines
co = []
for f in lines('cost_R26.log'):
    if f[0] == 'IMAGE': co.append(dict(build=f[2], routine='(image)', **kv(f[3:])))
    elif f[0] == 'ROUTINE': co.append(dict(build=f[1], routine=f[2], **kv(f[3:])))
write('cost_R26.csv', co)
S['cost'] = {r['routine']: [(x['build'], x.get('bytes', x.get('text')), x.get('instructions', '')) for x in co if x['routine'] == r['routine']] for r in co if r.get('bytes') != '0'}

# 4. pool geometry on the 32-bit board
se = []; rep = []; prog = build = run = None
for f in lines('rv32_R26.log'):
    if f[0] == 'PROGRAM': prog, build, run = f[1], f[3], f[4]
    elif f[0] == 'SENS' and prog == 'sens_R25':
        d = kv(f[1:]); s = int(d['size']); cl, off = int(d['cap_len']), int(d['data_off_in_cap'])
        d['valid_size'] = 'yes' if s <= 65535 else 'no (the length field of a buffer has 16 bits)'
        d['bytes_reachable_past_buffer'] = cl - off - s
        se.append(dict(board=B32, build=build, run=run, **d, exact_bounds='yes' if (cl == s and off == 0) else 'no', legitimate_ok='yes' if all(d[x] == 'ok' for x in ('L1', 'L2', 'L3')) else 'no',
                       all_three_violations_trap='yes' if all(d[x] == 'trap' for x in ('V1', 'V2', 'V3')) else 'no'))
    elif f[0] == 'REPR' and prog == 'alloc_protect_R25' and run == 'run 1' and build == 'as_is': rep.append(dict(board=B32, interface=f[1], **kv(f[2:])))
write('sensitivity_rv32_R26.csv', se); write('representability_rv32_R26.csv', rep)
SE = {}
for build in sorted({r['build'] for r in se}):
    x = [r for r in se if r['build'] == build and r['run'] == 'run 1' and r['valid_size'] == 'yes']; y = [r for r in se if r['build'] == build and r['run'] == 'run 2' and r['valid_size'] == 'yes']
    key = lambda r: tuple(r[k] for k in ('count', 'size', 'slot', 'cap_len', 'L1', 'L2', 'L3', 'V1', 'V2', 'V3'))
    SE[build] = dict(rows=len(x), pools=len({(r['count'], r['size']) for r in x}), legitimate_ok=sum(r['legitimate_ok'] == 'yes' for r in x), exact=sum(r['exact_bounds'] == 'yes' for r in x),
                     exact_and_all_trap=sum(r['exact_bounds'] == 'yes' and r['all_three_violations_trap'] == 'yes' for r in x),
                     not_exact_sizes={int(s): sorted({int(r['cap_len']) for r in x if r['size'] == s}) for s in sorted({r['size'] for r in x if r['exact_bounds'] == 'no'}, key=int)} if build != 'as_is' else 'n/a',
                     max_reachable_past=max(int(r['bytes_reachable_past_buffer']) for r in x) if build != 'as_is' else 'n/a', v1_trap=sum(r['V1'] == 'trap' for r in x),
                     runs_identical=sorted(map(key, x)) == sorted(map(key, y)))
S['sensitivity_rv32'] = SE
S['representability_rv32'] = [(r['interface'], r['requested'], r['cap_len']) for r in rep]

# 5. original functions: every attempt is kept; for each case the last log that holds it is the valid one
og = []; sites = []
LOGS = ('orig_R26.log', 'orig2_R26.log', 'orig3_R26.log')
def case_key(cve, fn, what):
    m = re.search(r'(digits|msg_type|index|pushes so far|offset|pointer|type)=?\s*(-?\d+)', what)
    return (cve, fn.split(' ')[0], m.group(2) if m else what)
for name in LOGS:
    prog = board = run = None
    for f in lines(name):
        if f[0] == 'PROGRAM': prog, board, run = f[1], f[2], f[-1]
        elif f[0] == 'ORIG':
            d = kv(f[4:]); og.append(dict(log=name, program=prog, board=board, run=run, cve=f[1], function=f[2], input=f[3], case='|'.join(case_key(f[1], f[2], f[3])), **d))
        elif f[0] == 'SITE': sites.append(dict(log=name, program=f[1], board=f[2], run=f[3], **kv(f[4:])))
        elif f[0] == 'BUILD_FAIL': og.append(dict(log=name, program=f[1], board=f[2], run='', cve='', function='', input='BUILD_FAIL', case='', outcome='build failed'))
        elif f[0] in ('OBJ', 'MARK', 'SETUP'): og.append(dict(log=name, program=prog, board=board, run=run, cve='', function=f[0], input='|'.join(f[1:]), case='', outcome=''))
last = {}
for r in og:
    if r['cve']: last[(r['case'], r['board'])] = r['log'] if LOGS.index(r['log']) >= LOGS.index(last.get((r['case'], r['board']), LOGS[0])) else last[(r['case'], r['board'])]
# the first EEPROM program is valid only for its first crafted call (see adv_orig_eeprom2_R26/src/main.c)
for r in og: r['valid_attempt'] = 'yes' if (r['cve'] and last[(r['case'], r['board'])] == r['log']) else ('' if not r['cve'] else 'no (repeated in a later log)')
write('original_functions_R26.csv', og); write('original_sites_R26.csv', sites)
exp = list(csv.DictReader(open(os.path.join(T, 'expectations_R26.csv'))))
def exp_key(e):
    i = e['input']; c = e['cve']
    if c.endswith('114591'): n = {'4 pushes on 4 entries': '4', 'fifth push': '5', '4 more pushes': '9'}[i]
    else: n = re.search(r'(-?\d+)(?: digits)?$', i.replace('192.0.2.1: followed by ', '')).group(1)
    return '|'.join((c, e['function'], n))
res = []
for e in exp:
    k = exp_key(e); row = dict(cve=e['cve'], function=e['function'], input=e['input'], object=e['object'])
    for board, col in ((BINT, 'integer'), (B64, 'pure_capability')):
        v = [r for r in og if r['case'] == k and r['board'] == board and r['valid_attempt'] == 'yes']
        outs = sorted({r['outcome'] for r in v}); o = outs[0] if len(outs) == 1 and len(v) >= 2 else ('not printed (the program stopped before this case)' if not v else '/'.join(outs) + ' (%d runs)' % len(v))
        row['expected_' + col] = e['expected_%s_build' % col]; row['observed_' + col] = o
        row['match_' + col] = 'n/a' if e['expected_%s_build' % col] == 'not predicted' else ('yes' if o == e['expected_%s_build' % col] else 'no')
        if col == 'pure_capability' and o == 'trap':
            row['exception'] = '/'.join(sorted({r['mcause'] + ':' + r['mtval2'] for r in v}))
            st = [x for x in sites if x['log'] == v[0]['log'] and x['board'] == board and x['mepc'] in {r['mepc'] for r in v}]
            row['faulting_function'] = '/'.join(sorted({x['function'] for x in st})); row['faulting_instruction'] = '/'.join(sorted({x['insn'].split(' ')[0] for x in st}))
    res.append(row)
write('original_results_R26.csv', res)
per = {}
for r in res:
    d = per.setdefault(r['cve'], dict(cases=0, benign_ok=0, benign=0, crafted=0, crafted_trap_only_purecap=0, mismatch=[]))
    d['cases'] += 1
    if r['expected_pure_capability'] == 'no trap':
        d['benign'] += 1; d['benign_ok'] += (r['observed_pure_capability'] == 'no trap' and r['observed_integer'] == 'no trap')
    else:
        d['crafted'] += 1; d['crafted_trap_only_purecap'] += (r['observed_pure_capability'] == 'trap' and r['observed_integer'] == 'no trap')
    for c in ('integer', 'pure_capability'):
        if r['match_' + c] == 'no': d['mismatch'].append((r['input'], c, r['observed_' + c]))
S['original'] = per
S['original_totals'] = dict(advisories=len(per), cases=len(res), purecap_as_expected=sum(r['match_pure_capability'] == 'yes' for r in res), integer_as_expected=sum(r['match_integer'] == 'yes' for r in res),
                            integer_not_predicted=sum(r['match_integer'] == 'n/a' for r in res), crafted=sum(d['crafted'] for d in per.values()),
                            crafted_trap_purecap=sum(r['expected_pure_capability'] == 'trap' and r['observed_pure_capability'] == 'trap' for r in res),
                            faulting=sorted({(r['cve'][9:], r.get('faulting_function', ''), r.get('faulting_instruction', ''), r.get('exception', '')) for r in res if r.get('exception')}))
json.dump(S, open(os.path.join(T, 'r26_summary.json'), 'w'), indent=1, default=str)
print(json.dumps(S, indent=1, default=str)[:7000])
