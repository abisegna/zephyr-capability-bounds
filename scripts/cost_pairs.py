#!/usr/bin/env python3
"""Paired comparison of the two builds of the buffer benchmark (R7, task T5). Reads cheri/run/netbuf_cost_R7.log.
For each slot size and phase: count as is, count with per-buffer bounds, delta, percent, and the estimate of additional
instructions per iteration = delta * 100 ns / (64 ns * 2000), valid under QEMU icount (shift 6: 64 ns of virtual time per
instruction; cycle counter at 10 MHz: 100 ns per cycle). Not a hardware latency. Writes data/full/cost_pairs.csv."""
import re, csv, os, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
log = open(R + '/cheri/run/netbuf_cost_R7.log', errors='replace').read()
res = {}; chk = {}; size = {}; same = {}
for m in re.finditer(r'RUN\|(asis|bounds)\|RESULT\|size=(\d+)\|n=(\d+)\|alloc=(\d+)\|seq=(\d+)\|data=(\d+)\|sum=(\d+)\|hz=(\d+)\|shift=(-?\d+)', log):
    res[(int(m[2]), m[1])] = dict(n=int(m[3]), allocation=int(m[4]), sequence=int(m[5]), one_buffer=int(m[6]), sum=int(m[7]), hz=int(m[8]), shift=int(m[9]))
for m in re.finditer(r'RUN\|(asis|bounds)\|CHECK\|size=(\d+)\|(.*)', log):
    chk[(int(m[2]), m[1])] = m[3].strip()
for m in re.finditer(r'SIZE\|(\d+)\|(asis|bounds)\|text=(\d+)\|data=(\d+)\|bss=(\d+)', log):
    size[(int(m[1]), m[2])] = (int(m[3]), int(m[4]), int(m[5]))
for m in re.finditer(r'SAME\|(\d+)\|(asis|bounds)\|(\w+)', log):
    same[(int(m[1]), m[2])] = m[3]
rows = []
for s in sorted({k[0] for k in res}):
    a, b = res[(s, 'asis')], res[(s, 'bounds')]
    assert a['n'] == b['n'] == 2000 and a['hz'] == b['hz'] == 10_000_000 and a['shift'] == b['shift'] == 6 and a['sum'] == b['sum']
    assert chk[(s, 'asis')] == chk[(s, 'bounds')] and same[(s, 'asis')] == same[(s, 'bounds')] == 'yes'
    for ph in ('allocation', 'sequence', 'one_buffer'):
        d = b[ph] - a[ph]
        rows.append([s, ph, a[ph], b[ph], d, '%.4f' % (100 * d / a[ph]), '%.4f' % (d * 100 / (64 * a['n']))])
    ta, tb = size[(s, 'asis')], size[(s, 'bounds')]
    print('size', s, 'text', ta[0], '->', tb[0], 'delta', tb[0] - ta[0], '| data', ta[1], tb[1], '| bss', ta[2], tb[2], '| checksum', a['sum'], '| counters:', chk[(s, 'asis')][:150])
w = csv.writer(open(R + '/data/full/cost_pairs.csv', 'w', newline='')); w.writerow(['slot_bytes', 'phase', 'as_is', 'with_bounds', 'delta', 'percent', 'estimated_extra_instructions_per_iteration']); w.writerows(rows)
for r in rows:
    print(' & '.join([str(r[0]), r[1].replace('_', ' '), f'{r[2]:,}', f'{r[3]:,}', f'{r[4]:+,}' if r[4] else '0', ('%+.2f' % float(r[5])) + r'\%', '%.4f' % float(r[6])]) + r' \\')
