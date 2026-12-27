#!/usr/bin/env python3
"""R11: register of the protocol test suites run on the emulated board, from the logs of cheri/run/traffic_all_R11.sh and
traffic_all2_R11.sh and traffic_all3_R11.sh (traffic_R11.log, traffic2_R11.log, traffic3_R11.log). Writes data/full/tests/traffic_runs.csv (one row per run) and
data/full/tests/traffic_summary.csv (one row per suite, configuration of the suite and build).
A row of the summary is 'pass' only if every run of that build completed the suite ("PROJECT EXECUTION SUCCESSFUL"), no test failed,
the runs agree on the names of the tests passed, and the log of the emulator has no capability exception.
traced_blocks_of_routine: translation blocks that the execution trace of the emulator (-d exec,nochain) attributes to
fixed_data_alloc in one more run. The logs keep this counter and not the trace. The routine has no branch instruction, so a block
that starts at its entry runs through the instruction that sets the bounds; that one block is one call was not checked, so the
figure shows that the routine runs in the suite and is not an exact count of calls. Empty where it was not measured.

R12 checks (the run stops if one fails), on every group reported as 'pass': no fatal error; no failed test; passed + skipped = started
in every run; and, for each suite and configuration, the two pure-capability builds (as is, bounds) pass the same tests by name and
skip the same tests by name. same_tests_as_other_allocator records the last check."""
import csv, os, re, collections
R = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')); L = R + '/cheri/run/'; T = R + '/data/full/tests/'
SUITE_CONF = {  # part of the chain -> configuration of the suite, in words
    '1': 'thread stacks enlarged; minimal C library', '2': 'thread stacks enlarged', '3': 'thread stacks enlarged; pool of one test at 256 bytes',
    '4': 'thread stacks enlarged (TCP work queue stack at its default); socket suite with the minimal C library', '5': 'thread stacks enlarged (socket service stack at its default); variant net.ipv6',
    '6': 'thread stacks enlarged, TCP work queue stack included', '7': 'thread stacks enlarged, TCP work queue stack included; minimal C library; floating-point unit enabled',
    '8': None, '9': 'thread stacks enlarged, socket service stack included; variant net.ipv6',
    '10': 'thread stacks enlarged, TCP work queue stack included; minimal C library; floating-point unit enabled; server thread stack of the test at 8192 bytes', '11': None}
PART8 = {'tests/net/socket/udp': '1', 'tests/net/udp': '2', 'tests/net/net_pkt': '3', 'tests/net/socket/tcp': '10'}   # parts 8 and 11 repeat the count of the routine for these suites, same configuration
runs, cover, first, names, fatalpc, skips = [], {}, {}, collections.defaultdict(list), {}, collections.defaultdict(set)
for log in ('traffic_R11.log', 'traffic2_R11.log', 'traffic3_R11.log'):
    part = None
    for l in open(L + log, errors='replace'):
        x = l.rstrip('\n').split('|')
        if x[0] == 'PART': part = x[1]
        elif x[0] == 'RUN':
            d = dict(y.split('=', 1) for y in x[5:11]); key = (part, x[1], x[2], x[3])
            runs.append(dict(log=log, part=part, suite=x[1], build=x[2], allocator=x[3], run=x[4], seconds=d['secs'], passed=d['passed'], failed=d['failed'], skipped=d['skipped'],
                             started=d['started'], fatal=d['fatal'], capability_exceptions=x[11].split('=')[1], completed='yes' if 'PROJECT EXECUTION SUCCESSFUL' in x[12] else 'no'))
        elif x[0] == 'NAMES': names[(part, x[1], x[2], x[3])].append(x[5].strip())
        elif x[0] == 'NOTPASS' and x[5].startswith(' SKIP - '): skips[(part, x[1], x[2], x[3], x[4])].add(x[5].split()[2])
        elif x[0] == 'COVER' and 'blocks_executed_in_function' in l:
            d = dict(y.split('=', 1) for y in x[4:] if '=' in y); assert d['branches_in_function'] == '0', l
            cover[(PART8.get(x[1], part) if part in ('8', '11') else part, x[1], x[2], x[3])] = d['blocks_executed_in_function']
        elif x[0] == 'FIRSTEXC': first[(part, x[1], x[2], x[3])] = '|'.join(x[5:])
        elif x[0] == 'FATALPC': fatalpc[(part, x[1], x[2], x[3])] = x[5]
os.makedirs(T, exist_ok=True)
with open(T + 'traffic_runs.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(runs[0].keys())); w.writeheader(); w.writerows(runs)
groups = collections.OrderedDict()
for r in runs: groups.setdefault((r['part'], r['suite'], r['build'], r['allocator']), []).append(r)
rows = []
for (part, suite, build, alloc), g in groups.items():
    if SUITE_CONF[part] is None: continue          # part 8 only repeats the count of the routine for suites already run
    ok = all(r['completed'] == 'yes' and r['failed'] == '0' and r['capability_exceptions'] == '0' for r in g) and len(set(names[(part, suite, build, alloc)])) == 1
    if ok:
        for r in g:
            assert r['fatal'] == '0' and r['failed'] == '0', (part, suite, build, alloc, r)
            assert int(r['passed']) + int(r['skipped']) == int(r['started']), (part, suite, build, alloc, r)
            assert len(skips[(part, suite, build, alloc, r['run'])]) == int(r['skipped']), (part, suite, build, alloc, r)
    same = ''
    if ok and build == 'purecap':
        other = (part, suite, build, 'bounds' if alloc == 'asis' else 'asis')
        if other in groups:
            assert set(names[(part, suite, build, alloc)]) == set(names[other]), ('tests passed differ between the allocators', part, suite)
            assert {frozenset(skips[(part, suite, build, alloc, r['run'])]) for r in g} == {frozenset(skips[other + (r['run'],)]) for r in groups[other]}, ('tests skipped differ between the allocators', part, suite)
            same = 'yes'
    exc = first.get((part, suite, build, alloc), '') or fatalpc.get((part, suite, build, alloc), '')
    rows.append(dict(suite=suite, suite_configuration=SUITE_CONF[part], build=build, allocator=alloc, runs=len(g), outcome='pass' if ok else 'no pass',
                     passed=g[0]['passed'], skipped=g[0]['skipped'], started=g[0]['started'], capability_exceptions=max(int(r['capability_exceptions']) for r in g),
                     same_tests_as_other_allocator=same, traced_blocks_of_routine=cover.get((part, suite, build, alloc), '') if ok else '', first_exception_or_fatal=exc))
with open(T + 'traffic_summary.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
for r in rows:      # every pure-capability group that passes was compared with the other allocator of the same suite and configuration
    if r['outcome'] == 'pass' and r['build'] == 'purecap' and any(q is not r and q['outcome'] == 'pass' and (q['suite'], q['suite_configuration'], q['build']) == (r['suite'], r['suite_configuration'], r['build']) for q in rows):
        assert r['same_tests_as_other_allocator'] == 'yes', r
for r in rows: print('%-22s %-8s %-6s runs %s  %-7s passed %-3s skipped %-2s same %-3s traced blocks %-5s %s' % (r['suite'], r['build'], r['allocator'], r['runs'], r['outcome'], r['passed'], r['skipped'], r['same_tests_as_other_allocator'], r['traced_blocks_of_routine'], r['suite_configuration'][:60]))
