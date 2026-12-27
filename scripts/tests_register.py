#!/usr/bin/env python3
"""R9 register of the executed tests. Two tables, kept apart:
  data/full/tests/test_variants.csv  one row per test (a statement in two builds, or a library operation in two allocator configurations)
  data/full/tests/test_links.csv     one row per link between a test and an advisory (many to many), with the correspondence
Raw outcomes come from the logs: cheri/run/paired_abi_R8.log (R8, 15 statements), cheri/run/paired_R9.log (R9, the same 15 and 10 variants,
with cause and address of each exception), cheri/run/netbuf_pools.log (library, pool of 4 x 64) and cheri/run/links_R9.log (pools of 3 x 64 and 1 x 125).
The correspondence of a link is a judgement recorded here with its reason; it is not derived from a log."""
import csv, json, os, re, bisect, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'); D = R + '/data/full/'; T = D + 'tests/'; L = R + '/cheri/run/'
rd = lambda p: list(csv.DictReader(open(p)))
def parse(path):
    out, nm, cur, run = [], collections.defaultdict(list), None, None
    for l in open(path, errors='replace'):
        l = l.rstrip('\n'); m = re.match(r'#+ \S+ \((\S+?)(?:, (\w+))?\) #+', l)
        if m: cur = m.group(2) or m.group(1); continue
        if l.startswith('RUN|'): run = l.split('|')[2]
        elif l.startswith('NM|'): _, b, a, n = l.split('|'); nm[b].append((int(a, 16), n))
        elif l.startswith('CASE|'):
            f = l.split('|'); kv = dict(x.split('=', 1) for x in f if '=' in x)
            out.append(dict(build=cur, run=run, id=f[1], kv=kv, raw=l))
    for b in nm: nm[b].sort()
    return out, nm
def sym(nm, b, a):
    t = nm.get(b, []); i = bisect.bisect_right(t, (a, '~')) - 1
    return t[i][1] if 0 <= i < len(t) and a - t[i][0] < 0x400 else 'outside the image'
MC = {0x1c: 'CHERI exception', 1: 'instruction access fault', 5: 'load access fault', 7: 'store access fault'}
CC = {0: 'tag violation', 1: 'seal violation', 2: 'permission violation', 3: 'invalid address violation', 4: 'bounds violation'}
def cause(c, nm):
    k = c['kv']
    if k['esito'] != 'TRAP': return dict(exc='none', cause='', where='', offset='')
    mc, mt, m2, pc, ob = (int(k[x], 16) for x in ('mcause', 'mtval', 'mtval2', 'mepc', 'obj')); sz = int(k['size'])
    txt = MC.get(mc, 'mcause %d' % mc)
    if mc == 0x1c: txt += ', ' + ('data fault, ' if (m2 >> 16) & 15 == 1 else 'type %d, ' % ((m2 >> 16) & 15)) + CC.get(m2 & 15, 'cause %d' % (m2 & 15))
    off = ''
    if ob and mc == 0x1c: off = 'object end' if mt - ob == sz else ('object start + %d, object of %d bytes' % (mt - ob, sz))
    elif mc == 1: off = 'program counter %#x, not an address of the image' % pc
    else: off = 'address %#x' % mt
    return dict(exc='exception', cause=txt, where=sym(nm, c['build'], pc), offset=off)
INT, CAP = 'qemu_riscv64cheri', 'qemu_riscv64cheri_zcheripurecap'
r9, nm9 = parse(L + 'paired_R9.log'); lk, nml = parse(L + 'links_R9.log')
def pair(cases, a, b):
    by = collections.defaultdict(dict)
    for c in cases: by[c['id']].setdefault(c['build'], []).append(c)
    return by
p9 = pair(r9, INT, CAP); pl = pair(lk, 'asis', 'bounds')
# R8 log: integer build first, then pure-capability; names only
r8 = [l.rstrip('\n').split('|') for l in open(L + 'paired_abi_R8.log', errors='replace') if l.startswith('CASE|')]; assert len(r8) == 30
NAME2ID = {c['raw'].split('|')[2]: c['id'] for c in r9}
r8o = {NAME2ID[u[1]]: (u[-1].split('=')[1], v[-1].split('=')[1]) for u, v in zip(r8[:15], r8[15:])}
ex = {(r['test_id'], r['cve']): r for r in rd(D + 'executions.csv')}; exp9 = {r['test_id']: r for r in rd(T + 'expectations_R9.csv')}
E8 = {}
for (t, c), r in ex.items(): E8[t] = r['expectation_before_run'] or 'not stated'
# statement, object in the test, access, advisories
META = [
 ('cases-01', 'copy into keypress.data[64] of a stack structure, 136 bytes past the member', 'struct osdp_event transcribed from osdp_cp.c: 112 bytes in the pure-capability build, 96 with integer pointers; the member ends 20 and 12 bytes before the end', 'memcpy, forward write', ['CVE-2026-76788']),
 ('cases-02', 'same copy, 6 bytes past the member, inside the union', 'same', 'memcpy, forward write', ['CVE-2026-76788']),
 ('cases-03', 'string search past char uid[128] on the stack', 'char[128] local', 'strchr, forward read until a quote', ['CVE-2026-10848']),
 ('cases-04', 'read of 65535 bytes from data_value of a 3188-byte stack object', 'struct with hdr[26] and data_value[3162], local', 'byte loop, forward read', ['CVE-2026-17054']),
 ('cases-05', '10 points into a one-point stack array', 'uint8_t[1][8] local', 'memset of 8 bytes per point, forward write', ['CVE-2026-19576']),
 ('cases-06', 'index 40 of a static const uint8_t[13]', 'static const uint8_t[13]', 'read at index 40', ['CVE-2026-12630', 'CVE-2026-10773']),
 ('cases-07', 'copy of 100 bytes into a static uint8_t[64]', 'static uint8_t[64]', 'memcpy, forward write', ['CVE-2026-95826']),
 ('cases-08', 'integer stored as a pointer and dereferenced', 'no object: the pointer is the integer 115', 'store through the pointer', ['CVE-2026-18417']),
 ('cases-09', 'store through a null pointer', 'no object', 'store at address 0', ['CVE-2026-10659']),
 ('cases-10', 'read and write of a slab block after its release and reallocation', 'block of a slab of our own (4 blocks)', 'stale read and write', ['CVE-2026-10637', 'CVE-2026-10639']),
 ('cases-11', 'write to a heap block after k_free and reallocation', 'k_malloc(48)', 'stale write', ['CVE-2026-12366']),
 ('cases-12', 'write through a pointer to a returned stack frame', 'local int of a returned function', 'stale write', ['CVE-2026-10646']),
 ('cases-13', 'read of 60 bytes from offset 250 of RxPayload[255], member of a static structure', 'stand-in structure: RxPayload[255], keys[64], state[32] (448 bytes); the library of the advisory is not in the tree', 'memcpy, forward read of 55 bytes past the member', ['CVE-2026-13480']),
 ('cases-14', 'memcmp of 7 bytes on an 8-byte heap copy of a host name', 'k_malloc(8)', 'memcmp, stops at the first differing byte', ['CVE-2026-10657']),
 ('cases-15', 'read past a block of the Bluetooth controller pool (util/mem.c of the tree)', 'pool of 4 blocks of 64 bytes managed by mem_init and mem_acquire', 'memcpy, forward read', ['CVE-2026-9263']),
 ('r9-01', 'index 13 of a static const uint8_t[13]', 'static const uint8_t[13]', 'read at index 13', ['CVE-2026-12630']),
 ('r9-02', 'index 15 of a static const uint8_t[13]', 'static const uint8_t[13]', 'read at index 15', ['CVE-2026-12630']),
 ('r9-03', 'entry 8 of a static table of 8 string pointers', 'static const char *const[8]: 128 bytes in the pure-capability build, 64 with integer pointers', 'load of the entry', ['CVE-2026-10773']),
 ('r9-04', 'entry 31 of a static table of 8 string pointers', 'same', 'load of the entry', ['CVE-2026-10773']),
 ('r9-05', 'copy of 1515 bytes into a static uint8_t[1514]', 'function-local static uint8_t[1514]', 'memcpy, forward write of 1 byte past the end', ['CVE-2026-95826']),
 ('r9-06', 'read of 2000 bytes from data_value of the 3188-byte stack object', 'struct with hdr[26] and data_value[3162], local', 'byte loop, read inside the object', ['CVE-2026-17054']),
 ('r9-07', 'read of 3163 bytes from data_value of the 3188-byte stack object', 'same', 'byte loop, read 1 byte past the object', ['CVE-2026-17054']),
 ('r9-08', 'copy of 84 bytes into keypress.data[64], 20 past the member', 'struct osdp_event as in cases-01', 'memcpy: ends at the end of the variable in the pure-capability layout, 8 bytes past it with integer pointers', ['CVE-2026-76788']),
 ('r9-09', 'copy of 85 bytes into keypress.data[64], 21 past the member', 'same', 'memcpy: 1 byte past the variable in the pure-capability layout, 9 with integer pointers', ['CVE-2026-76788']),
 ('r9-10', '2 points into a one-point stack array', 'uint8_t[1][8] local', 'memset, forward write of 8 bytes past the array', ['CVE-2026-19576']),
]
LIB = [  # library operations on fixed pools, pure-capability build, port as is / with per-buffer bounds
 ('pool-append', 'net_buf_add_mem of 70 bytes into a buffer of a fixed pool of 4 x 64', 'NET_BUF_POOL_FIXED_DEFINE 4 x 64; first buffer', 'forward write of 6 bytes past the buffer', ['CVE-2026-79982', 'CVE-2026-18415'], 'netbuf_pools.log', ('fixed', 'add_mem', '70')),
 ('pool-pull', 'net_buf_pull_mem of 64 bytes past the data of a buffer of the same pool, then a read', 'same pool', 'forward read past the buffer', ['CVE-2026-10680'], 'netbuf_pools.log', ('fixed', 'pull_mem+read', '64')),
 ('r9-11', 'net_buf_add_mem of 70 bytes into buffer 0 of a fixed pool of 3 x 64', 'NET_BUF_POOL_FIXED_DEFINE 3 x 64', 'forward write of 6 bytes past the buffer', ['CVE-2026-79982'], 'links_R9.log', None),
 ('r9-12', 'same operation on buffer 1', 'same', 'forward write of 6 bytes past the buffer', ['CVE-2026-79982'], 'links_R9.log', None),
 ('r9-13', 'same operation on buffer 2, the last', 'same', 'forward write of 6 bytes past the buffer and the pool', ['CVE-2026-79982'], 'links_R9.log', None),
 ('r9-14', 'net_buf_add_mem of 126 bytes into the buffer of a fixed pool of 1 x 125', 'NET_BUF_POOL_DEFINE 1 x 125 with 8 bytes of user data', 'forward write of 1 byte past the buffer', ['CVE-2026-18415'], 'links_R9.log', None),
 ('r9-15', 'net_buf_add_mem of 128 bytes into the same buffer', 'same', 'forward write of 3 bytes past the buffer', ['CVE-2026-18415'], 'links_R9.log', None),
 ('r9-16', 'control: net_buf_add_mem of 64 bytes into buffer 2 of the pool of 3 x 64', 'same pool as r9-11', 'legal fill', [], 'links_R9.log', None),
 ('r9-17', 'control: net_buf_add_mem of 125 bytes into the buffer of the pool of 1 x 125', 'same pool as r9-14', 'legal fill', [], 'links_R9.log', None),
]
CORR = {  # (test, cve) -> (correspondence, reason)
 ('cases-01', 'CVE-2026-76788'): ('as register', 'members and sizes of the structure follow osdp_cp.c; the length is chosen by the peer'),
 ('cases-02', 'CVE-2026-76788'): ('as register', 'same'), ('r9-08', 'CVE-2026-76788'): ('as register', 'same'), ('r9-09', 'CVE-2026-76788'): ('as register', 'same'),
 ('cases-03', 'CVE-2026-10848'): ('as register', 'uid is char[128] at ocpp.c:318'),
 ('cases-04', 'CVE-2026-17054'): ('as register', 'object of 3188 bytes; 65535 is the maximum of the documented range'),
 ('r9-06', 'CVE-2026-17054'): ('as register', 'same object; length inside the documented range'), ('r9-07', 'CVE-2026-17054'): ('as register', 'same object; length inside the documented range'),
 ('cases-05', 'CVE-2026-19576'): ('as register', 'one-point array of the default configuration; 10 points is inside the documented range of 15'),
 ('r9-10', 'CVE-2026-19576'): ('as register', 'same array; first step of the documented range'),
 ('cases-06', 'CVE-2026-12630'): ('access outside the documented range', 'the table has the 13 entries of 6lo.c:59, but the documented indexes are 13 to 15 and the test used 40'),
 ('cases-06', 'CVE-2026-10773'): ('other object', 'the object of the advisory is a table of 8 pointers (dhcpv4.c:1792), the test used a table of 13 bytes'),
 ('r9-01', 'CVE-2026-12630'): ('as register', 'table of 13 entries; index inside the documented range'), ('r9-02', 'CVE-2026-12630'): ('as register', 'table of 13 entries; index inside the documented range'),
 ('r9-03', 'CVE-2026-10773'): ('as register', 'table of 8 pointers; first index past the table'), ('r9-04', 'CVE-2026-10773'): ('as register', 'table of 8 pointers; index 31, the bound of the defective check on a 32-bit target'),
 ('cases-07', 'CVE-2026-95826'): ('other object', 'tx_buf has 1514 bytes in eth_smsc911x.c:478, the test used 64'),
 ('r9-05', 'CVE-2026-95826'): ('as register', 'static array of 1514 bytes, configuration without VLAN'),
 ('cases-08', 'CVE-2026-18417'): ('pattern', 'no object bound is involved: an error code is stored as a pointer and used'),
 ('cases-09', 'CVE-2026-10659'): ('pattern', 'no object bound is involved'),
 ('cases-10', 'CVE-2026-10637'): ('pattern', 'temporal pattern on a slab of our own, not on net_pkt'), ('cases-10', 'CVE-2026-10639'): ('pattern', 'temporal pattern on a slab of our own, not on net_pkt'),
 ('cases-11', 'CVE-2026-12366'): ('pattern', 'temporal pattern on a heap block of our own'), ('cases-12', 'CVE-2026-10646'): ('pattern', 'temporal pattern on a stack frame of our own'),
 ('cases-13', 'CVE-2026-13480'): ('stand-in container', 'RxPayload has the documented 255 bytes; the enclosing structure is a stand-in because the library is not in the tree, and 55 bytes are read of the documented maximum of about 239'),
 ('cases-14', 'CVE-2026-10657'): ('no faulty access exercised', 'the comparison of the C library of the port stops at the first differing byte, inside the buffer'),
 ('cases-15', 'CVE-2026-9263'): ('not evaluable', 'pure-capability build: the pool returns a pointer without a valid capability and the exception is a tag violation in the memset that precedes the tested read'),
 ('pool-append', 'CVE-2026-79982'): ('pool of another shape', 'buffer size and overrun as documented (64 and 6 bytes), 4 buffers where the reading gives 3; holds for a buffer that is not the last'),
 ('pool-append', 'CVE-2026-18415'): ('not representative', 'the pool of the advisory has one buffer of 125 bytes, so its bounds are those of the buffer; the test used 4 buffers of 64'),
 ('pool-pull', 'CVE-2026-10680'): ('pool of the advisory not sized', 'the reading did not compute the count and the size of the receive pool, which depend on the configuration'),
 ('r9-11', 'CVE-2026-79982'): ('as reading, estimated', 'count 3 and size 64 as the reading gives them for a full-speed build; plain fixed pool and not the UDC macro'),
 ('r9-12', 'CVE-2026-79982'): ('as reading, estimated', 'same'), ('r9-13', 'CVE-2026-79982'): ('as reading, estimated', 'same'),
 ('r9-14', 'CVE-2026-18415'): ('as register', 'pool of 1 x 125 with 8 bytes of user data as at ieee802154.c:48; overrun inside the documented range'),
 ('r9-15', 'CVE-2026-18415'): ('as register', 'same'),
}
USABLE = {'as register', 'as reading, estimated', 'pattern'}
GROUP = lambda c: c if c in USABLE else 'not usable for a comparison'
cl = {r['cve']: r for r in rd(D + 'classification_224.csv')}; rec = {r['cve']: r for r in rd(D + 'reconciliation_117.csv')}
RULE = {'fermata': 'stopped', 'non fermata': 'not stopped', 'non fermata (pool)': 'not stopped', 'dipende': 'undetermined', 'trap, esito invariato': 'reported separately (null)', 'fermata per costruzione': 'scenario'}
def rule(c):
    if c in rec: return {'positive': 'stopped', 'negative': 'not stopped', 'undetermined': 'undetermined'}[rec[c]['baseline_outcome']]
    return RULE[cl[c]['cheri']]
V, K = [], []
for t, st, ob, ac, advs in META:
    i, c = p9[t][INT], p9[t][CAP]; assert len(i) == 2 and len(c) == 2 and i[0]['kv']['esito'] == i[1]['kv']['esito'] and c[0]['kv']['esito'] == c[1]['kv']['esito'], t
    ci, cc = cause(i[0], nm9), cause(c[0], nm9); ev = t != 'cases-15'
    if t.startswith('cases'):
        e_cap, e_int, when = E8[t], 'not stated', 'before the R8 run' if E8[t] != 'not stated' else ''
        assert r8o[t] == (i[0]['kv']['esito'], c[0]['kv']['esito']), ('R9 does not reproduce R8', t)
    else: e_cap, e_int, when = exp9[t]['expected_purecap'], exp9[t]['expected_integer'], 'before the R9 run'
    match = '' if e_cap == 'not stated' else ('yes' if e_cap == cc['exc'] else 'no')
    V.append(dict(test_id=t, kind='statement, two builds', program='cases_R9 (the 15 cases-* also in pilot_cases_paired, R8)', statement=st, object_in_test=ob, access_in_test=ac,
                  expectation_a=e_cap, expectation_b=e_int, expectation_written=when, config_a='pure-capability', raw_a=cc['exc'], cause_a=cc['cause'], function_a=cc['where'], address_a=cc['offset'],
                  config_b='integer pointers', raw_b=ci['exc'], cause_b=ci['cause'], function_b=ci['where'], address_b=ci['offset'], repeated='2 runs per build, identical',
                  same_as_R8='yes' if t.startswith('cases') else 'new in R9', executions=4, row_stands_for='one statement: 2 builds x 2 runs', evaluable='yes' if ev else 'no',
                  exclusion_reason='' if ev else 'pure-capability build: tag violation in the memset that precedes the tested read; the pool stores pointers in 32-bit integers and returns no valid capability',
                  expectation_met=match, log='cheri/run/paired_R9.log' + ('; cheri/run/paired_abi_R8.log' if t.startswith('cases') else ''), advisories=' '.join(advs)))
np_ = [l.rstrip('\n').split('|') for l in open(L + 'netbuf_pools.log', errors='replace') if l.startswith('CASE|')]; h = len(np_) // 2
def old(key, part): return ['exception' if r[-1] == 'TRAP' else 'none' for r in part if (r[1], r[2], r[3].split('=')[1]) == key][0]
def group(key, part):
    o = [(r[3].split('=')[1], 'exception' if r[-1] == 'TRAP' else 'none') for r in part if (r[1], r[2]) == key[:2]]
    assert len({x[1] for x in o}) == 1, ('legacy row groups operations with different outcomes', key)
    return [x[0] for x in o]
for t, st, ob, ac, advs, log, key in LIB:
    if key:
        a, b = old(key, np_[:h]), old(key, np_[h:]); ca = cb = dict(cause='not recorded', where='', offset=''); e = 'not stated'; when = ''; rep = '1 run'
        ln = group(key, np_[:h]); assert ln == group(key, np_[h:]); nex = 2 * len(ln)
        stands = 'legacy row of the first library run: stands for %d operations with the same outcome (lengths %s), 2 configurations x 1 run' % (len(ln), ', '.join(ln))
    else:
        A, B = pl[t]['asis'], pl[t]['bounds']; assert A[0]['kv']['esito'] == A[1]['kv']['esito'] and B[0]['kv']['esito'] == B[1]['kv']['esito']
        ca, cb = cause(A[0], nml), cause(B[0], nml); a, b = ca['exc'], cb['exc']; e = exp9[t]['expected_purecap']; when = 'before the R9 run'; rep = '2 runs per configuration, identical'
        ca['offset'] += '; capability of %s bytes; next buffer overwritten: %s' % (A[0]['kv']['cap_len'], {'1': 'yes', '0': 'no', '-1': 'not applicable'}[A[0]['kv']['next_buffer_overwritten']])
        cb['offset'] += '; capability of %s bytes; next buffer overwritten: %s' % (B[0]['kv']['cap_len'], {'1': 'yes', '0': 'no', '-1': 'not applicable'}[B[0]['kv']['next_buffer_overwritten']])
        assert e == 'as is: %s; with per-buffer bounds: %s' % (a, b), ('expectation', t, e, a, b)
        nex = 4; stands = 'one operation: 2 configurations x 2 runs' + ('' if advs else '; legal fill used as a control, no link')
    V.append(dict(test_id=t, kind='library operation, two allocators', program='netbuf_pools' if key else 'netbuf_links_R9', statement=st, object_in_test=ob, access_in_test=ac,
                  expectation_a=e, expectation_b='', expectation_written=when, config_a='port as is', raw_a=a, cause_a=ca['cause'], function_a=ca['where'], address_a=ca['offset'],
                  config_b='with per-buffer bounds', raw_b=b, cause_b=cb['cause'], function_b=cb['where'], address_b=cb['offset'], repeated=rep, same_as_R8='earlier run' if key else 'new in R9', executions=nex, row_stands_for=stands,
                  evaluable='yes', exclusion_reason='', expectation_met='' if key else 'yes', log='cheri/run/' + log, advisories=' '.join(advs)))
w = csv.DictWriter(open(T + 'test_variants.csv', 'w', newline=''), fieldnames=list(V[0].keys())); w.writeheader(); w.writerows(V)
vt = {v['test_id']: v for v in V}
for v in V:
    for c in v['advisories'].split():
        corr, why = CORR[(v['test_id'], c)]; r = rec.get(c)
        K.append(dict(cve=c, ghsa=cl[c]['id'], test_id=v['test_id'], kind=v['kind'], correspondence=corr, link_group=GROUP(corr), usable_for_comparison='yes' if corr in USABLE else 'no', reason=why,
                      class_label=cl[c]['classe'], baseline_rule=rule(c), among_the_65='yes' if r and r['baseline_outcome'] == 'positive' else 'no', reading_outcome=r['reading_outcome'] if r else 'not read (not spatial)',
                      raw_a=v['config_a'] + ': ' + v['raw_a'], raw_b=v['config_b'] + ': ' + v['raw_b'], run='R9' if v['same_as_R8'] == 'new in R9' else 'R8 and earlier'))
assert set(CORR) == {(k['test_id'], k['cve']) for k in K}
w = csv.DictWriter(open(T + 'test_links.csv', 'w', newline=''), fieldnames=list(K[0].keys())); w.writeheader(); w.writerows(K)
# summaries
st = [v for v in V if v['kind'].startswith('statement')]
def matrix(rows):
    m = collections.Counter((r['raw_a'], r['raw_b']) for r in rows if r['evaluable'] == 'yes')
    return dict(n=len(rows), evaluable=sum(r['evaluable'] == 'yes' for r in rows), capability_only=m['exception', 'none'], both=m['exception', 'exception'], neither=m['none', 'none'], integer_only=m['none', 'exception'])
ids = lambda rows: sorted({c for r in rows for c in r['advisories'].split()})
m8, m9 = matrix([v for v in st if v['test_id'].startswith('cases')]), matrix(st)
diff8 = [v for v in st if v['test_id'].startswith('cases') and v['evaluable'] == 'yes' and (v['raw_a'], v['raw_b']) == ('exception', 'none')]
diff9 = [v for v in st if v['evaluable'] == 'yes' and (v['raw_a'], v['raw_b']) == ('exception', 'none')]
capx = [v for v in st if v['raw_a'] == 'exception' and v['evaluable'] == 'yes']; intx = [v for v in st if v['raw_b'] == 'exception' and v['evaluable'] == 'yes']
per = {}
for c in sorted({k['cve'] for k in K}):
    ks = [k for k in K if k['cve'] == c]; us = [k for k in ks if k['usable_for_comparison'] == 'yes' and k['correspondence'] != 'pattern']
    obs = sorted({vt[k['test_id']]['raw_a'] for k in us})
    ORD = ['as register', 'as reading, estimated', 'pattern', 'not usable for a comparison']
    per[c] = dict(links=len(ks), best=min((k['link_group'] for k in ks), key=ORD.index), groups=sorted({k['link_group'] for k in ks}, key=ORD.index), baseline_rule=ks[0]['baseline_rule'], among_the_65=ks[0]['among_the_65'], reading=ks[0]['reading_outcome'],
                  outcomes_of_tests_as_register=('mixed' if len(obs) == 2 else (obs[0] if obs else '')), tests=' '.join(k['test_id'] for k in ks))
p65 = {c: p for c, p in per.items() if p['among_the_65'] == 'yes'}
ar_ids = {k['test_id'] for k in K if k['correspondence'] == 'as register'}
st_ar = [v for v in st if v['test_id'] in ar_ids]; m_ar = matrix(st_ar)
diff_ar = [v for v in st_ar if v['evaluable'] == 'yes' and (v['raw_a'], v['raw_b']) == ('exception', 'none')]
diff_out = [v for v in diff9 if v['test_id'] not in ar_ids]
assert all('bounds violation' in v['cause_a'] for v in diff_ar) and all('bounds violation' in v['cause_a'] for v in diff9)
expu = [r['test_id'] for r in rd(T + 'expectations_R9.csv') if 'unknown' in r['expected_integer']]
S = dict(statements=dict(R8=m8, R9=m9, R8_outcomes_reproduced_in_R9=True, ids_R8=len(ids([v for v in st if v['test_id'].startswith('cases')])), ids_R8_evaluable=len(ids([v for v in st if v['test_id'].startswith('cases') and v['evaluable'] == 'yes'])),
                         differential_R8=dict(pairs=len(diff8), advisories=len(ids(diff8))), differential_R9=dict(pairs=len(diff9), advisories=len(ids(diff9))),
                         capability_exceptions=dict(collections.Counter(v['cause_a'] for v in capx)), bounds_at_object_end=sum(v['address_a'] == 'object end' for v in capx if 'bounds' in v['cause_a']),
                         bounds_at_indexed_address=sum(v['address_a'] != 'object end' for v in capx if 'bounds' in v['cause_a']),
                         integer_exceptions=dict(collections.Counter(v['cause_b'] for v in intx)), new_expectations=dict(n=sum(1 for v in st if v['same_as_R8'] == 'new in R9'), met=sum(1 for v in st if v['same_as_R8'] == 'new in R9' and v['expectation_met'] == 'yes'))),
         library=dict(operations=len(V) - len(st), new_in_R9=sum(1 for v in V if v['program'] == 'netbuf_links_R9'), new_expectations_met=sum(1 for v in V if v['program'] == 'netbuf_links_R9' and v['expectation_met'] == 'yes')),
         links=dict(rows=len(K), advisories=len(per), by_best_correspondence=dict(collections.Counter(p['best'] for p in per.values())), rows_by_group=dict(collections.Counter(k['link_group'] for k in K)),
                    advisories_with_links_in_two_groups=sorted(c for c, p in per.items() if len(p['groups']) > 1), R8_nominal=dict(links=sum(1 for k in K if k['run'] != 'R9'), advisories=len({k['cve'] for k in K if k['run'] != 'R9'}))),
         as_register=dict(matrix=m_ar, differential=dict(pairs=len(diff_ar), advisories=len(ids(diff_ar)), tests=[v['test_id'] for v in diff_ar]), differential_outside=[v['test_id'] for v in diff_out]),
         register=dict(rows=len(V), statements=len(st), library_rows=len(V) - len(st), legacy_library_rows=sum(1 for v in V if v['program'] == 'netbuf_pools'), controls_without_link=sum(1 for v in V if not v['advisories']),
                       executions=sum(int(v['executions']) for v in V), statement_executions=sum(int(v['executions']) for v in st)),
         expectations_R9=dict(rows=len(exp9), integer_outcome_unspecified=expu),
         among_the_65=dict(n=len(p65), as_register=sum(p['best'] == 'as register' for p in p65.values()), exception_in_every_variant=sorted(c for c, p in p65.items() if p['outcomes_of_tests_as_register'] == 'exception'),
                           mixed=sorted(c for c, p in p65.items() if p['outcomes_of_tests_as_register'] == 'mixed'), reading={c: p['reading'] for c, p in p65.items()}), per_advisory=per)
json.dump(S, open(T + 'tests_summary.json', 'w'), indent=1)
print(json.dumps({k: v for k, v in S.items() if k != 'per_advisory'}, indent=1)); [print(c, p) for c, p in per.items()]
