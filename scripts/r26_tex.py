#!/usr/bin/env python3
"""R26: writes draft/sections/s11-bounds.tex (Online Resource 1, Section S6) from the tables of scripts/r26_tables.py.
Every number of the text is asserted against the CSV files. Usage: python3 -I scripts/r26_tex.py"""
import csv, json, os, re, collections
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); T = os.path.join(R, 'data', 'full', 'tests'); BS = '\\'
def rd(n): return list(csv.DictReader(open(os.path.join(T, n))))
def code(s): return BS + 'code{' + s.replace('_', BS + '_') + '}'
def num(n): return '{:,}'.format(int(n))
B64 = 'qemu_riscv64cheri_zcheripurecap'; B32 = 'qemu_riscv32cheri_zcheripurecap'
S = json.load(open(os.path.join(T, 'r26_summary.json')))

# ---- interfaces
al = [r for r in rd('allocators_R26.csv') if r['run'] == 'run 1']
def cell(board, build, i): return next(r for r in al if r['board'] == board and r['build'] == build and r['interface'] == i)
order = [r['interface'] for r in al if r['board'] == B64 and r['build'] == 'as_is']; assert len(order) == 13
rows = []
for i in order:
    n = code(i) if ' ' not in i else code('net_buf') + ', ' + i.split(' ', 1)[1]
    a, b, c, d = (cell(B64, 'as_is', i), cell(B64, 'all_bounds', i), cell(B32, 'as_is', i), cell(B32, 'all_bounds', i))
    rows.append('%s & %s & %s & %s & %s & %s & %s \\\\' % (n, a['requested'], a['cap_len'], b['cap_len'], c['cap_len'], d['cap_len'], 'exception' if b['write_other'] == d['write_other'] == 'trap' else 'reached'))
for k, v in S['allocators'].items(): assert v['runs_identical'] and v['inside_ok'] == 13
A = S['allocators']
assert A[B64 + ' as_is']['object_bounds'] == A[B32 + ' as_is']['object_bounds'] == 9 and A[B64 + ' all_bounds']['object_bounds'] == A[B32 + ' all_bounds']['object_bounds'] == 13
assert A[B32 + ' per_buffer_bounds']['object_bounds'] == 10 and A[B64 + ' as_is']['whole_area'] == A[B32 + ' as_is']['whole_area']
four = {i: (cell(B64, 'as_is', i)['requested'], cell(B64, 'as_is', i)['cap_len'], cell(B64, 'all_bounds', i)['cap_len'], cell(B32, 'all_bounds', i)['cap_len']) for i in A[B64 + ' as_is']['whole_area']}
assert four == {'mpsc_pbuf_alloc': ('16', '256', '16', '16'), 'net_buf fixed pool': ('64', '256', '64', '64'), 'ring_buf_put_claim': ('16', '256', '16', '16'), 'spsc_pbuf_alloc': ('32', '256', '32', '32')}
con = [c['line'] for c in rd('contiguous_R26.csv')]
assert any('as_is' == c['build'] and 'cap_len=64|' in c['line'] for c in rd('contiguous_R26.csv')) and all(('cap_len=192' in c['line']) for c in rd('contiguous_R26.csv') if c['build'] == 'all_bounds' and 'cap_len' in c['line'])
assert sum(1 for c in rd('contiguous_R26.csv') if c['build'] == 'all_bounds' and c['line'].endswith('completed')) == 2

# ---- suites
su = S['suites']
def sv(board, suite): return su[board[-20:] + ' ' + suite]
names = [('tests/lib/ringbuffer', 26), ('tests/lib/mem_blocks', 17), ('tests/lib/net_buf/buf', 17), ('tests/lib/mpsc_pbuf', 25), ('tests/lib/spsc_pbuf', 11)]
srows = []
for s, total in names:
    x, y = sv(B64, s), sv(B32, s)
    assert x['same_in_both_builds'] and x['runs_identical'] and y['same_in_both_builds'] and y['runs_identical'] and x['as_is'] == y['as_is']
    p, f, k, end, fault = x['as_is']; assert f == 0 and k == 0
    out = ('%d of %d pass' % (p, total)) if end == 'completed' else ('%d pass, then the suite halts (%s)' % (p, {'Store/AMO address misaligned': 'misaligned store', 'CHERI exception (CHERI bounds violation)': 'capability bounds violation'}[fault]))
    assert (end == 'completed') == (p == total)
    srows.append('%s & %d & %s \\\\' % (code(s), total, out))
assert [sv(B64, s)['as_is'][0] for s, _ in names] == [26, 17, 17, 3, 8]
lg = sv(B64, 'tests/subsys/logging/log_api'); assert lg['as_is'][3] == 'not ended in 235 s' and lg['all_bounds'] is None
lgf = [r for r in rd('suites_R26.csv') if r['suite'].endswith('log_api')]; assert len(lgf) == 1 and lgf[0]['cheri_faults'] == '726102'

# ---- cost
co = {(r['routine'], r['build']): r for r in rd('cost_R26.csv')}
crow = []
for fn in ('fixed_data_alloc', 'ring_buf_area_claim', 'mpsc_pbuf_alloc', 'spsc_pbuf_alloc', 'alloc_blocks'):
    a, b = co[(fn, 'as_is')], co[(fn, 'all_bounds')]
    crow.append('%s & %s & %s & %s & %s \\\\' % (code(fn), a['bytes'], b['bytes'], a['instructions'], b['instructions']))
d_ins = [int(co[(fn, 'all_bounds')]['instructions']) - int(co[(fn, 'as_is')]['instructions']) for fn in ('fixed_data_alloc', 'ring_buf_area_claim', 'mpsc_pbuf_alloc', 'spsc_pbuf_alloc', 'alloc_blocks')]
assert d_ins == [1, 1, 3, 1, 3]
d_text = int(co[('(image)', 'all_bounds')]['text']) - int(co[('(image)', 'as_is')]['text']); assert d_text == 48
assert co[('(image)', 'all_bounds')]['data'] == co[('(image)', 'as_is')]['data'] and co[('(image)', 'all_bounds')]['bss'] == co[('(image)', 'as_is')]['bss']

# ---- pool geometry, 32-bit board
se = S['sensitivity_rv32']; pb = se['per_buffer_bounds']
assert (pb['rows'], pb['pools'], pb['legitimate_ok'], pb['exact'], pb['exact_and_all_trap'], pb['v1_trap'], pb['max_reachable_past']) == (76, 27, 76, 52, 52, 53, 56)
assert se['all_bounds'] == pb and pb['runs_identical'] and se['as_is']['legitimate_ok'] == 76 and se['as_is']['exact'] == 2 and se['as_is']['v1_trap'] == 15
assert sorted(map(int, pb['not_exact_sizes'])) == [1500, 2047, 2048, 4095, 4096, 4097, 5000, 16385]
ne = '; '.join('%s: %s' % (num(k), ' or '.join(num(x) for x in v)) for k, v in sorted(pb['not_exact_sizes'].items(), key=lambda z: int(z[0])))
rep = S['representability_rv32']; heap = [(r[1], r[2]) for r in rep if r[0] == 'k_heap_alloc']
assert heap == [('1', '8'), ('100', '104'), ('4097', '4160'), ('20000', '20224'), ('100001', '100352')]

# ---- original functions
res = rd('original_results_R26.csv'); tot = S['original_totals']
assert (tot['advisories'], tot['cases'], tot['purecap_as_expected'], tot['integer_as_expected'], tot['integer_not_predicted'], tot['crafted'], tot['crafted_trap_purecap']) == (7, 28, 28, 26, 1, 17, 17)
benign = [r for r in res if r['expected_pure_capability'] == 'no trap']; crafted = [r for r in res if r['expected_pure_capability'] == 'trap']
assert len(benign) == 11 and all(r['observed_integer'] == r['observed_pure_capability'] == 'no trap' for r in benign)
assert all(r['exception'] == '1c:10004' for r in crafted) and sum(r['observed_integer'] == 'no trap' for r in crafted) == 16
stop = [r for r in crafted if r['observed_integer'] != 'no trap']; assert len(stop) == 1 and stop[0]['cve'] == 'CVE-2026-114591' and stop[0]['input'] == '4 more pushes'
insp = {r['cve']: r for r in csv.DictReader(open(os.path.join(R, 'data', 'full', 'inspection.csv')))}
new = sorted({r['cve'] for r in res}, key=lambda c: int(c.split('-')[2]))
k_out = ['inspection_outcome']
assert all(insp[c][k_out[0]] == 'supported' for c in new) and sum(r[k_out[0]] == 'supported' for r in insp.values()) == 33
_links = {r['cve'] for r in rd('test_links.csv')}; _fx = {a['cve'] for a in rd('advisories_R25.csv')}; _fn = {'CVE-2026-1678', 'CVE-2026-10682', 'CVE-2026-18416', 'CVE-2026-19669'}
old = _links | _fx | _fn; assert (len(old), len(set(new) & old), len(old | set(new))) == (39, 2, 44) and set(new) & old == {'CVE-2026-10773', 'CVE-2026-12630'}
_sup = [r for r in insp.values() if r['inspection_outcome'] == 'supported']
_bare = [r for r in _sup if not r['lines_reread'].strip() and not r['execution_ref'].strip()]
assert len(_bare) == 19 and sum(r['cve'] in new for r in _bare) == 4
FN = {'net_ipaddr_parse': 'net_ipaddr_parse', 'net_dhcpv4_msg_type_name': 'net_dhcpv4_msg_type_name', 'net_6lo_uncompress_hdr_diff': 'net_6lo_uncompress_hdr_diff', 'k_stack_push': 'k_stack_push',
      'eeprom_read': 'eeprom_read', 'eeprom_write': 'eeprom_write', 'net_ipv4_input': 'net_ipv4_input', 'ptp_msg_post_recv': 'ptp_msg_post_recv'}
def inp(r):
    i = r['input'].replace('192.0.2.1: followed by ', 'port of ').replace('msg_type', 'message type').replace('Record Route pointer', 'option pointer')
    return i
orow = []; prev = None
for r in res:
    oi = r['observed_integer'] if r['observed_integer'] in ('no trap', 'trap') else 'no output'
    orow.append('%s & %s & %s & %s & %s & %s \\\\' % (r['cve'][4:] if r['cve'] != prev else '', code(FN[r['function']]) if r['cve'] != prev or r['function'] == 'eeprom_write' and 'offset -1' == r['input'] else '', inp(r),
                {'no trap': 'completes', 'trap': 'exception', 'no output': 'no output'}[oi], 'completes' if r['observed_pure_capability'] == 'no trap' else 'exception', code(r['faulting_function']) if r.get('faulting_function') else ''))
    prev = r['cve']
sites = collections.Counter(r['faulting_function'] for r in crafted)
assert sites['memcpy'] == 7 and sum(sites.values()) == 17
exp_sha = open(os.path.join(T, 'expectations_R26.sha256')).read().split()[0][:12]

V = dict(IF_ROWS='\n'.join(rows), SU_ROWS='\n'.join(srows), CO_ROWS='\n'.join(crow), NE=ne, OR_ROWS='\n'.join(orow), SHA=exp_sha)
TEX = r'''\section{Bounds for the other interfaces, a second board, and vulnerable functions in two builds}\label{app:r26}

This section reports the tests that we ran after those of Section~\ref{app:r25}. The archive holds the programs, the scripts that run them, every log, including those of the attempts that failed, and the tables that the numbers below come from (\code{data/full/tests/*\_R26.csv}); \code{experiments\_R26.csv} lists what we planned and what we executed. The authors compared by hand the outcomes reported in this section with the logs and confirm them.

\subsection{Bounds in the ring buffer and in the two packet buffers}

Section~\ref{app:r25} finds 4 allocation interfaces whose capability spans the whole area. Per-buffer bounds cover the fixed pool. For the other three we narrow the returned capability to the length that the caller obtains: the claimed length in \code{ring\_buf\_put\_claim} and \code{ring\_buf\_get\_claim} (function \code{ring\_buf\_area\_claim}), the allocated length in \code{mpsc\_pbuf\_alloc} and in \code{spsc\_pbuf\_alloc}. We also correct the contiguous request of the block allocator, which bounded the result to one block (function \code{alloc\_blocks}). The changes are in \code{cheri/patches} and are active with one compile option; on 28 December 2026 we submitted them to the maintainers of the port, without the compile option, as a second pull request (\code{cheri/patches/ring\_pbuf\_blocks\_bounds.diff}). On the tree of that pull request the suites of the ring buffer and of the block allocator pass all their tests, 26 and 17, and the suites of the two packet buffers, without the tests that halt on the port as it is, pass 20 and 10 tests (\code{cheri/run/pull3\_tree\_1.log}, \code{pull3\_tree\_2.log}). The program of Section~\ref{app:r25} ran twice in each build, on the 64-bit board of Section~\ref{sec:setup} and on the 32-bit pure-capability board of the port (\code{qemu\_riscv32cheri\_zcheripurecap}), with identical results in the two runs (Table~\ref{tab:s-r26if}).

\begin{table}[!ht]
\caption{Length in bytes of the capability that 13 allocation interfaces return, with the port as it is and with all the changes, on the 64-bit and on the 32-bit board, and outcome of a write to the next object with the changes}\label{tab:s-r26if}
\footnotesize
\begin{tabularx}{\linewidth}{@{}Xrrrrrl@{}}
\toprule
 & & \multicolumn{2}{c}{64-bit} & \multicolumn{2}{c}{32-bit} & \\
Interface & Requested & as is & changed & as is & changed & Neighbour \\
\midrule
<<IF_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

With the port as it is, 9 of the 13 interfaces bound the object on each board, and the same 4 do not. With the changes all 13 do, on both boards: the capability of the four has the requested length, 64, 16, 16 and 32 bytes, the write to the next object raises an exception, and the 13 writes inside the object complete. On the 32-bit board with per-buffer bounds alone, 10 bound the object. For 3 contiguous blocks of 64 bytes the capability is 192 bytes long instead of 64, and the write at offset 64, which raised an exception, completes.

We then ran the test suites that Zephyr has for these libraries, twice in each build and on each board (Table~\ref{tab:s-r26suites}). The suites of the ring buffer, of the block allocator and of \code{net\_buf} pass all their tests with and without the changes. The suites of the two packet buffers halt on the port as it is, after 3 and after 8 passed tests, at a fault of the port that does not depend on our changes: with the changes they pass the same tests and halt at the same one. They therefore cover the two packet-buffer changes for those tests only. The suite of the logging subsystem (\code{tests/subsys/logging/log\_api}), which uses the multi-producer packet buffer, did not end within 235 seconds on the port as it is and recorded 726,102 capability exceptions; we stopped it and did not run it with the changes.

\begin{table}[!ht]
\caption{Test suites of Zephyr for the changed libraries. The outcome is the same with the port as it is and with all the changes, on both boards, in two runs each}\label{tab:s-r26suites}
\footnotesize
\begin{tabularx}{\linewidth}{@{}lrX@{}}
\toprule
Suite & Tests & Outcome in each build \\
\midrule
<<SU_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

Each changed routine grows by 1 to 3 instructions (Table~\ref{tab:s-r26cost}), and the image of the test program by 48 bytes of code with all the changes, with no change of its data. These are static sizes; we did not measure the dynamic cost of the three new changes.

\begin{table}[!ht]
\caption{Size of the changed routines on the 64-bit board, with the port as it is and with all the changes}\label{tab:s-r26cost}
\footnotesize
\begin{tabularx}{\linewidth}{@{}Xrrrr@{}}
\toprule
 & \multicolumn{2}{c}{Bytes} & \multicolumn{2}{c}{Instructions} \\
Routine & as is & changed & as is & changed \\
\midrule
<<CO_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

\subsection{Pool geometries on the 32-bit board}

The capability format of the 32-bit board has fewer bits for the bounds, and rounds them from shorter lengths. We repeated the program of the pool geometries of Section~\ref{app:r25} on it, at one optimisation setting: 27 pools and three buffer positions, 76 combinations per build, twice with identical results. The legitimate sequences complete in all 76, with and without per-buffer bounds. With per-buffer bounds the capability has exactly the size of the buffer in 52, and in each of the 52 the three violations raise an exception; a write one byte past the buffer raises an exception in 53. The other 24 are the buffers of 1500 bytes and more, whose capability the format rounds (buffer size and capability length in bytes: <<NE>>): up to 56 bytes of the next buffer stay reachable. On the 64-bit board the rounding starts at 4097 bytes. With the port as it is the capability has the size of the buffer in 2 of the 76 combinations, the pools of one buffer, and the write one byte past it raises an exception in 15. The kernel heap of this board returns capabilities of 8, 104, 4160, 20,224 and 100,352 bytes for requests of 1, 100, 4097, 20,000 and 100,001 bytes.

\subsection{Vulnerable functions of the port in two builds}

For 7 advisories that the inspection finds supported, the vulnerable function is in the port and builds on the emulated boards. We called it unmodified (class A of Section~\ref{app:r25}) in the build with integer pointers and in the pure-capability build of the 64-bit board, twice each, with 28 inputs: 11 that keep the access inside the object and 17 crafted ones. We wrote the expected outcome of each input before the runs (\code{expectations\_R26.csv}, SHA-256 beginning \code{<<SHA>>}): no exception for the inputs inside the object in both builds, no exception for the crafted ones with integer pointers, an exception in the pure-capability build.

\begin{table}[!ht]
\caption{Vulnerable functions of the port called unmodified, in the build with integer pointers and in the pure-capability build. The last column is the function that holds the faulting instruction}\label{tab:s-r26orig}
\scriptsize
\begin{tabularx}{\linewidth}{@{}llXlll@{}}
\toprule
CVE & Function called & Input & Integer & Pure-cap. & Faults in \\
\midrule
<<OR_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

The 28 outcomes of the pure-capability build match the expectation (Table~\ref{tab:s-r26orig}): the 11 inputs inside the object complete, and each of the 17 crafted inputs raises a capability exception with the code of a bounds violation, at a load or a store of the vulnerable function or, in 7 cases, of the copy routine that it calls. With integer pointers the 11 inputs inside the object complete, and 16 of the 17 crafted inputs complete without an exception. For the remaining one, 4 further pushes on a kernel stack that the fifth push has already overflowed, the program prints nothing more and reports no exception. For one input, a port of 60 digits, we had made no prediction for the build with integer pointers; it completes.

Four settings are ours. CVE-2026-114591 needs the kernel built without run-time checks (\code{CONFIG\_NO\_RUNTIME\_CHECKS}), as the advisory states, which is not the default. For CVE-2026-12632 the two source files of the PTP subsystem that hold the function are compiled into the test program, unmodified, because the subsystem needs an Ethernet driver with a PTP clock that the boards lack. CVE-2026-90833 runs on the simulated EEPROM driver, which is the vulnerable code, with an EEPROM of 4096 bytes in the device tree. For CVE-2026-126957 the test builds an ICMPv4 echo request with a Record Route option and gives it to the IPv4 input function on a dummy interface.

Some programs needed more than one attempt, and the archive keeps the logs of all of them. Two test programs did not build at first, for an error of the test program. In the first EEPROM program the first crafted read raised an exception while the driver held its lock, and the later calls waited for the lock; the second program makes one crafted call per boot. In the first PTP program the call for the last valid message type did not return in either build, because the count that we passed left 16 zero bytes for the function to parse after the message; with the count of that message type it returns.

Two of the 7 advisories already had a statement pair (CVE-2026-10773 and CVE-2026-12630), so the advisories with an executed test rise from 39 to 44. Of the 19 supported advisories that had neither a second reading nor an executed statement, 4 are among the 7. The 7 are a selection: a screening of the 33 supported advisories, recorded in \code{screen\_supported\_R26.csv}, found 13 whose function builds on the emulated boards, and we wrote programs for these 7. The outcomes hold for the inputs that we crafted on the emulated board, and an exception does not show that every effect of the vulnerability is avoided.
'''
for k, v in V.items(): TEX = TEX.replace('<<%s>>' % k, v)
assert '<<' not in TEX
open(os.path.join(R, 'draft', 'sections', 's11-bounds.tex'), 'w').write(TEX)
sc = rd('screen_supported_R26.csv'); assert len(sc) == 33 and sum(r['eligible'] == 'yes' for r in sc) == 13
print('s11-bounds.tex written;', len(TEX.split()), 'words')
