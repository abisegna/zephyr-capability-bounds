#!/usr/bin/env python3
"""R25: turn the logs of the allocator, sensitivity, overhead and FreeRTOS runs into tables.
Reads cheri/run/{census,alloc_protect,sens,freertos,advisories,advisories2}_R25.log; writes data/full/tests/*_R25.csv and r25_summary.json."""
import csv, os, json, collections, re
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = os.path.join(root, 'data/full/tests')
def lines(name):
    p = os.path.join(root, 'cheri/run', name)
    return [l.rstrip('\n').split('|') for l in open(p, errors='replace')] if os.path.exists(p) else []
def kv(f): return dict(x.split('=', 1) for x in f if '=' in x)
def write(name, rows):
    if not rows: return
    keys = []
    for r in rows:
        for k in r:
            if k not in keys: keys.append(k)
    with open(os.path.join(T, name), 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(rows)
S = {}

# 1. allocators: one row per interface, port as is; the per-buffer-bounds build is compared row by row
runs = collections.defaultdict(lambda: collections.defaultdict(dict)); key = None
for f in lines('alloc_protect_R25.log'):
    if f[0] == 'PROGRAM': key = (f[3], f[4])
    elif f[0] == 'ALLOC': runs[key][f[1]].update(kv(f[2:]))
    elif f[0] == 'PROBE': runs[key][f[1]][f[2]] = f[5]; runs[key][f[1]][f[2] + '_cause'] = f'{kv(f)["mcause"]}:{kv(f)["mtval2"]}' if f[5] == 'trap' else ''
    elif f[0] == 'OTHER': runs[key][f[1]]['other_changed'] = kv(f)['byte_of_other_changed']
    elif f[0] == 'REUSE':
        d = kv(f)
        if 'same_address' in d: runs[key][f[1]]['reuse_same_address'] = d['same_address']; runs[key][f[1]]['stale_tag'] = d['stale_tag']
        if 'byte_of_new_object_changed' in d: runs[key][f[1]]['stale_new_changed'] = d['byte_of_new_object_changed']
    elif f[0] == 'REPR': runs[key].setdefault('REPR', {})[f[1] + ' ' + kv(f).get('requested', '')] = '|'.join(f[2:])
rows = []; ref = runs.get(('as_is', 'run 1'), {})
for iface, d in ref.items():
    if iface == 'REPR': continue
    same_runs = all(runs[k].get(iface) == d for k in runs if k[0] == 'as_is')
    b = runs.get(('per_buffer_bounds', 'run 1'), {}).get(iface, {})
    slack = int(d['slack_after'])
    cls = 'object' if d.get('other') == 'trap' and slack < 32 else ('whole area' if d.get('other') == 'no trap' else 'other')
    rows.append(dict(interface=iface, requested=d['requested'], capability_length=d['cap_len'], bytes_before_object=d['head'], bytes_after_object=slack,
                     inside=d.get('inside'), past_requested=d.get('past_req'), past_capability=d.get('past_cap'), before=d.get('before'),
                     neighbour=d.get('other'), neighbour_byte_changed=d.get('other_changed'), stale_read_after_free=d.get('stale_read', 'n.a.'),
                     reuse_same_address=d.get('reuse_same_address', 'n.a.'), stale_write_after_reuse=d.get('stale_new', 'n.a.'),
                     new_object_changed=d.get('stale_new_changed', 'n.a.'), trap_cause=d.get('past_cap_cause'), bounds_cover=cls,
                     runs_identical='yes' if same_runs else 'no', with_per_buffer_bounds=('same' if {k: v for k, v in b.items()} == d else
                     f"capability_length={b.get('cap_len')} past_requested={b.get('past_req')} neighbour={b.get('other')} before={b.get('before')}")))
write('allocators_R25.csv', rows)
write('representability_R25.csv', [dict(case=k, values=v) for k, v in ref.get('REPR', {}).items()])
S['allocators'] = dict(interfaces=len(rows), by_cover=dict(collections.Counter(r['bounds_cover'] for r in rows)),
                       positive_control_ok=sum(r['inside'] == 'no trap' for r in rows), negative_control_ok=sum(r['past_capability'] == 'trap' for r in rows),
                       stale_read_no_trap=sum(r['stale_read_after_free'] == 'no trap' for r in rows), stale_read_tested=sum(r['stale_read_after_free'] in ('trap', 'no trap') for r in rows),
                       stale_write_reaches_new=sum(r['new_object_changed'] == '1' for r in rows), runs_identical=sum(r['runs_identical'] == 'yes' for r in rows),
                       changed_by_per_buffer_bounds=[r['interface'] for r in rows if r['with_per_buffer_bounds'] != 'same'])

# 2. census (first run of R25): kept as a table
rows = []; var = None
for f in lines('census_R25.log'):
    if f[0] == 'PROGRAM': var = f[3]
    elif f[0] == 'CENSUS': rows.append(dict(build=var, interface=f[1], **kv(f[2:])))
    elif f[0] in ('LEGAL', 'FATAL', 'PAST'): rows.append(dict(build=var, interface=f[1] if len(f) > 1 else '', note='|'.join(f)))
write('census_R25.csv', rows)

# 3. sensitivity and overhead
rows = []; size = []; opt = var = None; frag = []; path = []
for f in lines('sens_R25.log'):
    if f[0] == 'PROGRAM': opt, var = f[3], f[4]
    elif f[0] == 'BUILD_FAIL': size.append(dict(optimisation=f[2], build=f[3], note='build failed'))
    elif f[0] == 'OPTFLAG': size.append(dict(optimisation=opt, build=var, flag=f[3].strip()))
    elif f[0] == 'SIZE': size[-1].update(kv(f[3:]))
    elif f[0] == 'FUNC': size[-1].update({'fixed_data_alloc_' + k: v for k, v in kv(f[4:]).items()})
    elif f[0] == 'SENS':
        d = kv(f[1:]); s = int(d['size']); n = int(d['count']); k = int(d['slot']); exact = (int(d['cap_len']) == s and d['data_off_in_cap'] == '0')
        # a violation is expected to trap when it leaves the measured capability (length cap_len, address at data_off_in_cap)
        cl, off = int(d['cap_len']), int(d['data_off_in_cap'])
        e = dict(V1='trap' if off + s + 1 > cl else 'no trap', V2='trap' if off == 0 else 'no trap', V3='trap' if off + s + 1 > cl else 'no trap')
        d['valid_size'] = 'yes' if s <= 65535 else 'no (the length field of a buffer has 16 bits)'
        d['bytes_reachable_past_buffer'] = cl - off - s
        legit = all(d[x] == 'ok' for x in ('L1', 'L2', 'L3'))
        viol = all(d[x] == e[x] for x in e)
        rows.append(dict(optimisation=opt, build=var, **d, exact_bounds='yes' if exact else 'no', legitimate_ok='yes' if legit else 'no',
                         violations_as_expected='yes' if viol else 'no'))
    elif f[0] == 'FRAG': frag.append(dict(optimisation=opt, build=var, test=f[2], outcome='no trap' if (f[3] == 'FAIL' and 'past the tailroom' in f[2]) else f[3]))
    elif f[0] == 'PATH': path.append(dict(optimisation=opt, build=var, path=f[1], **kv(f[2:])))
for f in lines('overhead_R25.log'):
    if f[0] == 'IMAGE': size.append(dict(image=f[1], optimisation=f[2], build=f[3], **kv(f[4:])))
    elif f[0] == 'BUILD_FAIL': size.append(dict(image=f[1], optimisation=f[2], build=f[3], note='build failed'))
for r in size: r.setdefault('image', 'sens_R25'); r.pop('fixed_data_alloc_instructions', None)
write('sensitivity_R25.csv', rows); write('overhead_R25.csv', size); write('fragments_R25.csv', frag); write('alloc_paths_R25.csv', path)
if rows:
    S['sensitivity_invalid_rows'] = sum(r['valid_size'] != 'yes' for r in rows); rows = [r for r in rows if r['valid_size'] == 'yes']
    bb = [r for r in rows if r['build'] == 'per_buffer_bounds']; aa = [r for r in rows if r['build'] == 'as_is']
    S['sensitivity'] = dict(builds=len({(r['optimisation'], r['build']) for r in rows}), rows_per_build=len(rows) // max(1, len({(r['optimisation'], r['build']) for r in rows})),
                            pools=len({(r['count'], r['size']) for r in rows}),
                            bounds_rows=len(bb), bounds_exact=sum(r['exact_bounds'] == 'yes' for r in bb), bounds_legit_ok=sum(r['legitimate_ok'] == 'yes' for r in bb),
                            bounds_violations_trap=sum(r['violations_as_expected'] == 'yes' for r in bb), bounds_reuse_exact=sum(r['reuse_exact'] == '3 of 3' for r in bb),
                            not_exact_sizes=sorted({int(r['size']) for r in bb if r['exact_bounds'] == 'no'}),
                            as_is_rows=len(aa), as_is_legit_ok=sum(r['legitimate_ok'] == 'yes' for r in aa), as_is_as_expected=sum(r['violations_as_expected'] == 'yes' for r in aa),
                            causes=dict(collections.Counter(r['cause'] for r in rows if r['cause'] != '0:0')), fragments=dict(collections.Counter((x['build'], x['test'][:28], x['outcome']) .__str__() for x in frag)))
    S['overhead'] = size

# 4. FreeRTOS
rows = [dict(scheme=f[1], **kv(f[2:])) for f in lines('freertos_R25.log') if f[0] == 'FREERTOS']
write('freertos_R25.csv', rows); S['freertos'] = [(r['scheme'][:14], r['requested'], r['cap_len'], r['second_same_base']) for r in rows]

# 5. advisories outside the fixed pools and the DNS function
rows = []; var = run = None
for name in ('advisories_R25.log', 'advisories2_R25.log', 'advisories2b_R25.log'):
    for f in lines(name):
        if f[0] == 'PROGRAM': var, run = f[3], f[4]
        elif f[0] in ('DNS', 'LOG', 'VLA', 'COAP', 'SECTION', 'LAYOUT'): rows.append(dict(build=var, run=run, test=f[0], cve=f[1], detail='|'.join(f[2:])))
        elif f[0] == 'BUILD_FAIL': rows.append(dict(build='', run='', test='BUILD_FAIL', cve='', detail='|'.join(f[1:])))
write('original_functions_R25.csv', rows)
json.dump(S, open(os.path.join(T, 'r25_summary.json'), 'w'), indent=1)
print(json.dumps(S, indent=1)[:6000])
