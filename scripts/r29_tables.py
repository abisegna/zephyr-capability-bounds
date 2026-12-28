#!/usr/bin/env python3
"""R29: turns the logs of the four optional experiments into the tables of data/full/tests.
Reads cheri/run/subobj_R29.log, cheri/run/subobj13_R29.log, overhead/hardening_R29.log, overhead/riscv_rows_R29.txt
and data/full/tests/expectations_*R29.csv. Writes subobject_statements_R29.csv, subobject_R29.csv,
subobject_advisories_R29.csv, hardening_R29.csv, hardening_advisories_R29.csv, hardening_cost_R29.csv, riscv_R29.csv."""
import csv, collections, os, sys
P = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + '/'
T = P + 'data/full/tests/'
MODES = ['conservative', 'subobject-safe', 'aggressive', 'very-aggressive']

def runs(path):
    mode = None; d = collections.OrderedDict()
    for l in open(path, encoding='utf-8', errors='replace'):
        l = l.strip()
        if l.startswith('RUN|'):
            mode = l.split('|')[1]
        elif l.startswith('CASE|') and mode:
            f = l.split('|'); d.setdefault(f[1], collections.OrderedDict()).setdefault(mode, []).append(f)
    return d

def out(name, head, rows):
    with open(T + name, 'w', newline='') as o:
        w = csv.writer(o); w.writerow(head); w.writerows(rows)
    print(name, len(rows))

# 1. the 25 statements with the option on the application only
d = runs(P + 'cheri/run/subobj_R29.log'); rows = []
for cid, m in d.items():
    r = [cid, m[MODES[0]][0][2]]
    for mo in MODES:
        o = [('TRAP' if [x for x in f if x.startswith('esito=')][0][6:] == 'TRAP' else 'no trap') for f in m.get(mo, [])]
        r += [o[0] if o else 'not run', 'yes' if len(o) == 2 and o[0] == o[1] else 'no']
    rows.append(r)
head = ['id', 'cve']
for mo in MODES: head += [mo, mo + '_two_runs_equal']
out('subobject_statements_R29.csv', head, rows)
print('  traps per mode:', {mo: sum(1 for r in rows if r[2 + 2 * i] == 'TRAP') for i, mo in enumerate(MODES)})
print('  changed by subobject-safe:', [r[0] for r in rows if r[2] != r[4]])

# 2. the 26 cases of the 13 advisories
exp = {r['id']: r for r in csv.DictReader(open(T + 'expectations_R29.csv', encoding='utf-8'))}
d = runs(P + 'cheri/run/subobj13_R29.log'); rows = []; adv = collections.OrderedDict()
for cid, m in d.items():
    e = exp[cid]; r = [cid, e['cve'], e['access'], e['expected_default_bounds'], e['expected_subobject_bounds']]
    for mo in MODES:
        fs = m.get(mo, []); kv = [dict(x.split('=', 1) for x in f if '=' in x) for f in fs]
        o = [k['outcome'] for k in kv]
        r += [o[0] if o else 'not run', kv[0]['neighbour_bytes_changed'] if kv else '', kv[0]['bytes_read_past'] if kv else '',
              'yes' if len(o) == 2 and o[0] == o[1] else 'no']
    rows.append(r)
    adv.setdefault(e['cve'], []).append(r)
head = ['id', 'cve', 'access', 'expected_default', 'expected_subobject']
for mo in MODES: head += [mo, mo + '_neighbour_bytes_changed', mo + '_bytes_read_past', mo + '_two_runs_equal']
out('subobject_R29.csv', head, rows)
arows = []
for cve, (a, c) in adv.items():   # a: access outside the member, c: control inside it
    arows.append([cve, a[0], c[0], a[5], a[9], a[13], a[17], c[5], c[9], c[13], c[17]])
out('subobject_advisories_R29.csv', ['cve', 'case_outside', 'case_control', 'outside_default', 'outside_subobject_safe', 'outside_aggressive',
    'outside_very_aggressive', 'control_default', 'control_subobject_safe', 'control_aggressive', 'control_very_aggressive'], arows)
for i, mo in enumerate(MODES):
    print('  %s: outside trapped %d of 13, control trapped %d of 13' % (mo, sum(1 for r in arows if r[3 + i] == 'TRAP'), sum(1 for r in arows if r[7 + i] == 'TRAP')))
def match(e, o): return e == '?' or (e == 'trap') == (o == 'TRAP')
print('  expectations met:', sum(1 for r in rows if match(r[3], r[5]) and match(r[4], r[9])), 'of', len(rows),
      '| not met:', [r[0] for r in rows if not (match(r[3], r[5]) and match(r[4], r[9]))], '| open (?):', [r[0] for r in rows if r[4] == '?'])

# 3. hardening
mode = None; H = collections.OrderedDict(); cost = []; img = {}
for l in open(P + 'overhead/hardening_R29.log', encoding='utf-8', errors='replace'):
    l = l.strip()
    if l.startswith('== hardening_access'): mode = l.split('HARDENING=')[1][0]
    elif l.startswith('IMAGE|'): f = l.split('|'); img[(f[1], f[2])] = f[3:6]
    elif l.startswith('RESULT|'): cost.append(dict(x.split('=') for x in l.split('|')[1:]))
    elif l.startswith('CASE|'):
        f = l.split('|'); H.setdefault(f[1], {'cve': f[2], 'form': f[3]})[mode] = dict(x.split('=') for x in f[4:])
K = ['rejected', 'written_outside', 'written_at_null', 'read_past_data', 'read_outside', 'read_at_null', 'header_outside']
OOB = ['written_outside', 'read_past_data', 'read_outside', 'header_outside']
hexp = {r['id']: r for r in csv.DictReader(open(T + 'expectations_hardening_R29.csv', encoding='utf-8'))}
rows = []; per = collections.OrderedDict()
for cid, v in H.items():
    a, b = v['0'], v['1']
    oa = sum(int(a[k]) for k in OOB); ob = sum(int(b[k]) for k in OOB); nb = int(b['written_at_null']) + int(b['read_at_null'])
    if ob == 0 and nb == 0: res = 'stopped'
    elif ob == 0: res = 'moved to address zero'
    elif ob < oa and nb == 0: res = 'reduced'
    else: res = 'not stopped'
    e = hexp[cid]['expected_with_hardening']
    if e == 'rejected': m = res == 'stopped'
    elif e.startswith('rejected, then access through'): m = nb > 0 and ob == 0
    elif e.startswith('rejected, 1 byte'): m = int(b['written_outside']) == 1
    else: m = ob == oa and nb == 0          # not covered
    rows.append([cid, v['cve'], v['form'], a['size'], a['off'], a['len']] + [a[k] for k in K] + [b[k] for k in K] + [res, hexp[cid]['reading_class'], e, 'yes' if m else 'no'])
    per.setdefault(v['cve'], []).append(res)
out('hardening_R29.csv', ['id', 'cve', 'form', 'buffer_size', 'offset', 'length'] + ['off_' + k for k in K] + ['on_' + k for k in K] + ['result_with_hardening', 'reading_class', 'expected_with_hardening', 'as_expected'], rows)
print('  as expected:', sum(1 for r in rows if r[-1] == 'yes'), 'of', len(rows), '| not:', [r[0] for r in rows if r[-1] == 'no'])
bounds = {r['cve']: r['class_R25'] for r in csv.DictReader(open(T + 'advisories_R25.csv', encoding='utf-8'))}
arows = []
for cve, rs in per.items():
    s = set(rs)
    if s == {'stopped'}: c = 'stopped'
    elif 'not stopped' in s and 'stopped' in s: c = 'one of two accesses stopped'
    elif 'not stopped' in s: c = 'not stopped'
    elif s == {'moved to address zero'}: c = 'moved to address zero'
    else: c = 'reduced'
    arows.append([cve, len(rs), ' / '.join(rs), c, bounds[cve]])
out('hardening_advisories_R29.csv', ['cve', 'cases', 'case_results', 'with_hardening', 'with_per_buffer_bounds_R25'], arows)
print('  with hardening:', dict(collections.Counter(r[3] for r in arows)))
print('  cross:', dict(collections.Counter((r[3], r[4]) for r in arows)))
print('  case results:', dict(collections.Counter(r[-4] for r in rows)))
crow = []
for c in cost:
    h = 'on' if c['hardening'] == '1' else 'off'; i = img[('cost', h)]
    crow.append([h, i[0], i[1], i[2], c['n'], c['alloc'], c['seq'], c['data'], c['sum'], c['hz'], c['shift']])
out('hardening_cost_R29.csv', ['hardening', 'text', 'data', 'bss', 'iterations', 'alloc_cycles', 'sequence_cycles', 'data_path_cycles', 'checksum', 'hz', 'icount_shift'], crow)
if len(crow) == 2:
    a, b = crow
    for j, nm in ((5, 'alloc'), (6, 'sequence'), (7, 'data path')):
        da = int(b[j]) - int(a[j]); ns = 1e9 / int(a[9]); per_ins = (1 << int(a[10]))
        print('  %s: %+.1f%%, %+.1f instructions per iteration' % (nm, 100.0 * da / int(a[j]), da * ns / per_ins / int(a[4])))
    print('  text: %+d bytes' % (int(b[1]) - int(a[1])))

# 4. RISC-V
rp = P + 'overhead/riscv_rows_R29.txt'; rows = []
if os.path.exists(rp):
    for l in open(rp, encoding='utf-8', errors='replace'):
        if not l.startswith('ROW|') or 'BUILD_FAIL' in l: continue
        f = l.strip().split('|'); kv = dict(x.split('=', 1) for x in f if '=' in x)
        rows.append([f[1], f[2], f[3], f[4], f[5], kv['compute'], kv['loop'], kv['list'], kv['kobj'], kv['ping'], kv['same'], kv['insn'], '%.2f' % (int(f[3]) / float(kv['insn'])), kv['memcpy']])
    out('riscv_R29.csv', ['board', 'variant', 'text', 'data', 'bss', 'c_library', 'loops', 'list', 'kernel_objects', 'switches', 'three_runs_equal', 'instructions', 'text_bytes_per_instruction', 'memcpy_size'], rows)
    by = {(r[0], r[1]): r for r in rows}
    for w in ('64', '32'):
        cap = by.get(('qemu_riscv%scheri_zcheripurecap' % w, 'base'))
        for v in ('base', 'noc', 'noc_word'):
            s = by.get(('qemu_riscv%scheri' % w, v))
            if not (cap and s): continue
            img_c = int(cap[2]) + int(cap[3]); img_s = int(s[2]) + int(s[3]); ram_c = int(cap[3]) + int(cap[4]); ram_s = int(s[3]) + int(s[4])
            print('  RV%s %s: image %+.0f%% (text %+.0f%%), RAM %+.0f%%, C library %.2fx, loops %.2fx, list %.2fx, kernel obj %.2fx, switches %.2fx' % (
                w, v, 100.0 * (img_c - img_s) / img_s, 100.0 * (int(cap[2]) - int(s[2])) / int(s[2]), 100.0 * (ram_c - ram_s) / ram_s,
                *[int(cap[j]) / float(s[j]) for j in (5, 6, 7, 8, 9)]))
