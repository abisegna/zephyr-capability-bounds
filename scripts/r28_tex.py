#!/usr/bin/env python3
"""R28: writes draft/sections/s13-further.tex (Online Resource 1, Section S8) from the tables of scripts/r28_tables.py.
Every number of the text is asserted against the files. Usage: python3 -I scripts/r28_tex.py"""
import csv, json, os
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); T = os.path.join(R, 'data', 'full', 'tests'); BS = '\\'
def rd(n): return list(csv.DictReader(open(os.path.join(T, n))))
def code(s): return BS + 'code{' + s.replace('_', BS + '_') + '}'
def num(n): return '{:,}'.format(int(n))
S = json.load(open(os.path.join(T, 'r28_summary.json'))); V = {}

# ---- open runs of Section S7
c = S['cost32']; assert c['runs_per_build'] == 3 and c['identical'] and c['equal_to_R27'] and c['instructions'] == {'ring': 2, 'mpsc': 2, 'spsc': 1, 'blocks1': 3, 'blocks3': 3}
w = S['ws']; assert (w['benign'], w['crafted'], w['runs_per_case_and_build']) == (2, 1, 2) and w['purecap_site'][0] == 'strlen' and w['integer_strlen'] == 69 and w['integer_sha1_len'] == 105
assert w['integer_mepc'] == '31314234' and w['integer_mepc_chars'] == '4B11'
t = S['totals']
assert (t['advisories'], t['of_supported'], t['functions'], t['inputs'], t['inside'], t['crafted']) == (13, 33, 14, 52, 22, 30)
assert (t['crafted_trap_purecap'], t['crafted_bounds'], t['crafted_tag'], t['integer_complete'], t['integer_fault_after'], t['integer_silent'], t['advisories_with_test']) == (30, 29, 1, 26, 3, 1, 50)

# ---- halting tests
d = S['diag']; assert (d['integer_pass'], d['array_bytes'], d['element_bytes'], d['elements'], d['read_offset_past_end'], d['fixed_pass'], d['fixed_runs']) == (3, 96, 48, 2, 32, 11, 3)

# ---- random sequences
f = S['fuzz']; o = f['ops']
assert (f['drawn'], f['executed'], f['not_applicable'], f['accesses'], f['inside'], f['other_buffer'], f['outside_pool'], f['runs']) == (20000, 9321, 10679, 10000, 858, 4186, 4956, 3)
assert f['allocations_refused'] == 163 and (f['cap_as_is'], f['cap_bounds']) == (1024, 128) and sum(o.values()) == 9321
assert o['alloc_fixed'] + o['alloc_var'] == 1093 and o['clone'] == 311 and o['frag_add'] == 352 and o['linearize'] == 905
V['FZ_ROWS'] = '\n'.join('%s & %s & %s & %s \\\\' % r for r in [
    ('Inside the buffer (%s)' % num(f['inside']), 'completes', 'completes', 'completes'),
    ('In another buffer of the pool (%s)' % num(f['other_buffer']), 'completes', 'completes', 'exception'),
    ('Outside the array of the pool (%s)' % num(f['outside_pool']), 'completes', 'exception', 'exception')])

# ---- protocol suites
tf = S['traffic']; SN = [('tests/net/udp', 'UDP on a test interface'), ('tests/net/socket/udp', 'UDP through sockets, loopback'), ('tests/net/tcp', 'TCP on a test interface'),
                         ('tests/net/ipv6', 'IPv6'), ('tests/net/socket/tcp', 'TCP through sockets, loopback')]
q = tf['suites']; assert tf['runs_per_build'] == 3 and len(q) == 5 and sum(q[k]['passed'] for k, _ in SN) == 142
V['TR_ROWS'] = '\n'.join('%s & %d & %s & %s & %s & %s & %s & %s \\\\' % (n, q[k]['passed'], num(q[k]['integer_median']), num(q[k]['as_is_median']), num(q[k]['bounds_median']),
                         ('+' if q[k]['difference_of_medians'] >= 0 else '$-$') + num(abs(q[k]['difference_of_medians'])), num(q[k]['largest_range_of_one_build']), num(q[k]['calls_of_changed_routine'])) for k, n in SN)
dp = [float(q[k]['difference_percent']) for k, _ in SN]; rp = [float(q[k]['range_percent']) for k, _ in SN]; cp = [float(q[k]['calls_percent']) for k, _ in SN]
V['TR_DMIN'], V['TR_DMAX'] = ('%.2f' % min(dp)).replace('-', '$-$'), '%.2f' % max(dp); V['TR_RMAX'] = '%.2f' % max(rp); V['TR_CMAX'] = '%.3f' % max(cp)
V['TR_NWITHIN'] = str(sum(abs(q[k]['difference_of_medians']) <= q[k]['largest_range_of_one_build'] for k, _ in SN))
V['TR_NBELOW'] = str(sum(abs(x) < 0.1 for x in dp)); assert V['TR_NWITHIN'] == '5' and V['TR_NBELOW'] == '4'
dc = tf['delay_check']['purecap as_is']; V['TR_D1'] = ', '.join(num(x) for x in dc['delay_1']); V['TR_D4'] = ' and '.join(num(x) for x in dc['delay_4']); assert len(dc['delay_1']) == 3 and len(dc['delay_4']) == 2
V['TR_NNEG'] = str(sum(q[k]['difference_of_medians'] < 0 for k, _ in SN))
assert all(q[k]['text_bytes_added'] == 4 for k, _ in SN), [q[k]['text_bytes_added'] for k, _ in SN]
assert [q[k]['calls_of_changed_routine'] for k, _ in SN] == [68, 164, 233, 468, 15431]
V['TRAFFIC'] = r"""\subsection{Instructions executed by the protocol suites}

The cost figures of the article and of Section~\ref{app:r27} are per operation. Here we counted the instructions that the emulator executes for each of the five protocol suites of Section~\ref{sec:res-pool}, from reset to the end of the suite, with the instruction-count plugin of the emulator. The builds are three: integer pointers, pure-capability as distributed, and pure-capability with all our changes; each ran three times, with the settings of the earlier runs. Every build passes the same tests as before, 142 in the pure-capability builds (Table~\ref{tab:s-r28traffic}).

\begin{table}[!ht]
\caption{Instructions executed by the emulator for each protocol suite: median of three runs per build, difference of the medians of the two pure-capability builds, largest range of the three runs of one of them, and calls of the changed allocation routine}\label{tab:s-r28traffic}
\scriptsize
\begin{tabularx}{\linewidth}{@{}Xrrrrrrr@{}}
\toprule
Suite & Passed & Integer pointers & As distributed & With changes & Difference & Range & Calls \\
\midrule
<<TR_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

The count of one image is not the same in every run: the three runs of a build differ by up to <<TR_RMAX>>\% of the count. We did not find the source of this variation. A pilot with a program that prints one line gave the same count in six runs, and two more runs of the first suite, stopped three seconds later, give counts as scattered as the others (<<TR_D1>> against <<TR_D4>> in the build as distributed), which suggests that the instant at which the emulator is stopped is not the source. The medians of the build with the changes differ from those of the build as distributed by between <<TR_DMIN>>\% and <<TR_DMAX>>\%, in <<TR_NNEG>> suites with a negative sign, and in all 5 suites the difference is smaller than the range of the runs of one build. The measurement therefore does not resolve the cost of the bounds on these suites. The static count bounds it: the changed allocation routine has one more instruction, and the execution trace of Section~\ref{sec:res-pool} attributes to it between 68 and 15,431 translation blocks per suite. The calls are not more than the blocks, so the added instruction is at most <<TR_CMAX>>\% of the instructions of a suite. We had expected a difference below 0.1\%: <<TR_NBELOW>> of the 5 observed differences are below it and the largest is <<TR_DMAX>>\%, but the variation between runs is of the same size or larger, so the measurement neither confirms nor rejects the hypothesis. The code of each image grows by 4 bytes, the size of the instruction that the fixed-pool change adds, so the other three changes add no code to these images.

The columns of the two kinds of pointers are not a comparison of cost: the two builds differ in settings and in one skipped test, and the counts are instructions of an emulator, not time or energy on hardware."""


# ---- all functions run in the two builds, per advisory (tables of Sections S6, S7 and of this section)
import collections as _c
_F = _c.OrderedDict()
def _add(cve, fn, inside, integer, pure):
    t = _F.setdefault(cve, {'fn': [], 'in': 0, 'cr': 0, 'trap': 0, 'done': 0})
    if fn not in t['fn']: t['fn'].append(fn)
    if inside: t['in'] += 1; assert integer == 'no trap' and pure == 'no trap', (cve, integer, pure)
    else: t['cr'] += 1; t['trap'] += pure == 'trap'; t['done'] += integer == 'no trap'
for x in rd('original_results_R26.csv'):
    _add(x['cve'], x['function'], x['expected_pure_capability'] == 'no trap', x['observed_integer'], x['observed_pure_capability'])
_s = _c.OrderedDict()
for x in rd('original_results_R27.csv'):
    if x['run'] != 'run 1': continue
    k = (x['cve'], x['case']) if x['case'][0] == 'B' else (x['cve'], x['craft'], x['case'])
    _s.setdefault(k, {'cve': x['cve'], 'fn': x['function'].split(' (')[0], 'in': x['case'][0] == 'B'})[x['abi']] = x['outcome']
for x in rd('original_results_R28.csv'):
    if x['run'] != 'run 1': continue
    _s.setdefault((x['cve'], x['case']), {'cve': x['cve'], 'fn': x['function'], 'in': x['kind'] == 'benign'})[x['abi']] = x['outcome']
for v in _s.values(): _add(v['cve'], v['fn'], v['in'], v['integer'], v['purecap'])
assert len(_F) == t['advisories'] and sum(len(v['fn']) for v in _F.values()) == t['functions']
assert (sum(v['in'] for v in _F.values()), sum(v['cr'] for v in _F.values()), sum(v['trap'] for v in _F.values()), sum(v['done'] for v in _F.values())) == (t['inside'], t['crafted'], t['crafted_trap_purecap'], t['integer_complete'])
_cd = lambda f: BS + 'code{' + f.replace('_', BS + '_') + '}'
V['ALL_ROWS'] = '\n'.join('%s & %s & %d & %d & %d \\\\' % (c, ', '.join(_cd(f) for f in v['fn']), v['in'], v['cr'], v['done']) for c, v in _F.items())
V['ALL_ROWS'] += '\n' + BS + 'midrule\nAll & & %d & %d & %d \\\\' % (t['inside'], t['crafted'], t['integer_complete'])

TEX = r'''\section{Open runs of Section~S7, halting tests, protocol suites, random sequences and the static scheme of FreeRTOS}\label{app:r28}

This section reports a fourth group of tests, run after those of Section~\ref{app:r27}. It closes two runs that Section~\ref{app:r27} left open, explains the three tests that halt on the port, and adds three measurements. The archive holds the programs, the scripts, every log, including those of the attempts that failed, and the tables that the numbers below come from (\code{data/full/tests/*\_R28.csv}); \code{experiments\_R28.csv} lists what we planned and what we executed. The expected outcomes were written before the runs (\code{expectations\_R28.md}). The authors compared by hand the outcomes reported in this section with the logs and confirm them.

\subsection{Runs that Section~S7 left open}

On the 32-bit board the second run of the executed-cost program had printed nothing, because the script stopped only the emulator of the 64-bit board. With both emulators stopped after each run, the three runs of each build print the same cycle counts, equal to those of the two runs of Table~\ref{tab:s-r27cost}: the differences are again 2, 2, 1, 3 and 3 instructions per repetition.

The sixth eligible function, the WebSocket upgrade of the HTTP server (CVE-2026-5067), was not run in Section~\ref{app:r27}. It copies a key of at most 32 bytes into a stack buffer of 69 bytes and then calls \code{strlen} on the buffer; with 32 key bytes and no terminator, \code{strlen} leaves the buffer only if the 37 bytes that the function does not write are all non-zero. No input decides those bytes. We set that precondition in the test and changed nothing else: before the call, another function of the test fills 2,048 bytes of its own stack frame with a non-zero value and returns, so the vulnerable function, unmodified, runs on a stack whose stale bytes are non-zero. Each case ran twice in each build, with the same outcome.

With two terminated keys of 24 and 31 characters both builds complete and hash 60 and 67 bytes, as expected. With 32 key bytes and no terminator the pure-capability build raises a CHERI bounds violation at a load in \code{strlen}, at the first byte past the buffer, as expected. With integer pointers no exception is raised at the access: the hash receives 105 bytes, that is 69 plus the 36 of the constant that the function appends, so \code{strlen} returned 69 and the constant was written past the buffer. The thread then faults on an illegal instruction with the program counter at \code{0x31314234}. These four bytes are the characters \code{4B11}: the last four characters of the appended constant are \code{5B11}, and a return jump clears the lowest bit of its target. The copied constant therefore overwrote the saved return address, and the function returned to an address made of its bytes. We had predicted no exception at the access and had made no prediction on what follows.

The test shows what the access does once the stale bytes are non-zero. It does not show that a remote peer can bring the stack to that state. By our reading of the source, which we did not test, the default length limit of the header values of the HTTP server (32) also keeps a terminator in the key field, so the case needs a larger limit.

With this function, the supported advisories whose original function ran in the two builds are 13 of the 33, with 14 functions and 52 inputs: 22 inside the object and 30 crafted. In the pure-capability build the 30 crafted inputs all raise a capability exception, 29 for a bounds violation and 1 for a tag violation. With integer pointers 26 complete, 3 fault only after the access and 1 prints nothing more. Table~\ref{tab:s-r28all} lists the 13 advisories with their functions and inputs. The advisories with an executed test rise from 49 to 50. The limits stated in Section~\ref{app:r27} for this selection hold unchanged.

\begin{table}[t]
\caption{Vulnerable functions of 13 supported advisories, called unmodified: inputs inside the object, crafted inputs, and crafted inputs that complete with integer pointers. Every crafted input raises a capability exception in the pure-capability build}\label{tab:s-r28all}
\begin{tabularx}{\linewidth}{@{}lXrrr@{}}
\toprule
Advisory & Function & Inside & Crafted & Complete \\
\midrule
<<ALL_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

\subsection{The three tests that halt on the port as distributed}

Section~\ref{app:r27} excluded three tests of the packet-buffer suites because they halt on the pure-capability port before any of our changes. We looked for the cause of each. On the board with integer pointers the two suites complete and the three tests pass, in two runs, so the halts belong to the pure-capability build.

In the buffer with multiple producers the two tests halt at one instruction, a capability store with a misaligned address in the function \code{mpsc\_pbuf\_put\_word\_ext()}. This function stores a pointer in the word that follows a 32-bit header, inside an array of 32-bit words: the address is a multiple of 4, and a capability can be stored only at a multiple of 16. The cause is the layout that this interface gives to its packets, not the test and not the bounds. We did not adapt it, since an aligned layout would change the interface.

The third test, \code{test\_stress} of the buffer with a single producer, halts for a bounds violation at a load in \code{progress\_timeout()} of the stress framework of the Zephyr tests (\code{ztress.c}, line 96). The framework hands this routine the array of the thread contexts without the timer context, that is from its second element, and the routine indexes it from 1 up to the total number of contexts. With one timer and one thread the array has 2 elements of 48 bytes, and the routine reads the third. The registers of the exception give an address 32 bytes past the end of that array of 96 bytes, inside the array of the second stress run of the same test, which the linker places next. This is an out-of-bounds read of the test framework: the pure-capability build detects it, and the build with integer pointers executes it without notice and reads the contexts of the other run. An attempt to print more registers with \code{CONFIG\_EXTRA\_EXCEPTION\_INFO} did not build on this board.

To check the reading we compiled the framework into the test program from a copy in which the index of that routine is reduced by the starting index (six occurrences in five lines; the tree is unchanged, and the difference is in the log). As a control, the same program with the file of the tree halts at the same instruction. With the corrected copy \code{test\_stress} passes and the suite ends with 11 of 11 tests passed, with the port as it is and with all our changes, in three runs each. The suite of the single-producer buffer therefore runs in full with the added bounds; for the other suite the 20 of 25 of Section~\ref{app:r27} stand. On 28 December 2026 we reported the index to the Zephyr project with this correction (\url{https://github.com/zephyrproject-rtos/zephyr/pull/131077}). On the code of Zephyr of that day, built for its native simulator with the address sanitizer, the unmodified routine makes the same read past the array, and with the correction the 11 tests pass (\code{cheri/run/ztress\_native\_before.log}, \code{ztress\_native\_after.log}).

<<TRAFFIC>>

\subsection{Random sequences of operations on network buffers}

The tests of the article and of Sections~\ref{app:r25} to~\ref{app:r27} use chosen inputs. Here one program draws its inputs with a generator of fixed seed and runs in three builds: integer pointers, pure-capability as distributed, pure-capability with all changes. Each build ran three times with identical output.

The first part draws 20,000 operations on a fixed pool of 8 buffers of 128 bytes and on a variable-size pool: allocation, reserve, add, push, pull, remove, fragment chains, linearization, clone, reference and release. The program keeps a model of each buffer and executes an operation only when the model allows it, so every executed operation is legal: 9,321 were executed and 10,679 were not applicable to the buffer drawn. After each operation the lengths and the bytes of the buffer enter a running hash. No build raises an exception; the final hash, the count of each operation and the 163 allocations that the pools refused are the same in the three builds, and the lengths that the library reports never differ from the model. The bounds added to the fixed pool therefore reject none of these legal sequences, which include 311 clones and 352 fragment chains.

The second part performs 10,000 accesses of one byte through the data pointer of a buffer of the fixed pool, at an offset drawn between 256 bytes before the buffer and 1,152 bytes past its end. The model classifies each offset before the access (Table~\ref{tab:s-r28fuzz}).

\begin{table}[!ht]
\caption{Outcome of 10,000 accesses at random offsets from a buffer of a fixed pool, by position of the accessed byte}\label{tab:s-r28fuzz}
\small
\begin{tabularx}{\linewidth}{@{}Xlll@{}}
\toprule
Accessed byte (number of accesses) & Integer pointers & Pure-capability, as distributed & Pure-capability, with bounds \\
\midrule
<<FZ_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

Every outcome is the one that the model gives, in every run. As distributed, the capability of each buffer covers the 1,024 bytes of the pool, and the 4,186 accesses that land in another buffer complete; with the bounds it covers 128 bytes and all 4,186 raise a bounds violation, with no exception among the 858 accesses inside the buffer. This part repeats on more offsets the mechanism that the statement tests show; it is not a search for new vulnerabilities, and its offsets do not come from an attacker model.

<<FREERTOS>>
'''
# ---- FreeRTOS, static scheme
fq = S['freertos']; fa, fb = fq['as_assigned'], fq['bounds']
assert fq['runs_per_build'] == 2 and fq['identical'] and (fa['length'], fa['before_pointer'], fa['after_pointer']) == (92160, 1558, 90602) and (fb['length'], fb['before_pointer'], fb['after_pointer']) == (1536, 22, 1514)
assert (fa['traps'], fb['traps'], fb['traps_bounds'], fb['traps_tag']) == (1, 5, 3, 2) and fa['cycles'] == fb['cycles'] == 3 and fa['taken_per_cycle'] == fb['taken_per_cycle'] == 60
def _o(x): return 'completes' if x[2] == 'completes' else 'exception (%s)' % x[3]
NAMES = {'last byte of the slice': 'Last byte of the slice', 'first byte past the slice': 'First byte past the slice', 'first byte of the next buffer': 'First byte of the next buffer',
         'one byte before the slice': 'One byte before the slice', 'last byte of the array': 'Last byte of the array', 'first byte past the array': 'First byte past the array'}
assert [x[0] for x in fa['accesses']] == list(NAMES) == [x[0] for x in fb['accesses']] and [x[1] for x in fa['accesses']] == [x[1] for x in fb['accesses']] == [1513, 1514, 1536, -23, 90601, 90602]
V['FR_ROWS'] = '\n'.join('%s & %s & %s & %s \\\\' % (NAMES[x[0]], ('$-$' if x[1] < 0 else '') + num(abs(x[1])), _o(x), _o(y)) for x, y in zip(fa['accesses'], fb['accesses']))
V['FREERTOS'] = r"""\subsection{The static buffer scheme of FreeRTOS-Plus-TCP, built in full}

Section~\ref{app:r27} ran the dynamic buffer scheme of the TCP stack of FreeRTOS, which takes each buffer from the heap. The stack has a second scheme (\code{BufferAllocation\_1.c}), in which the network driver assigns to each buffer descriptor a slice of one static array. Section~\ref{app:r25} repeated that assignment in a small program. Here we built the scheme into the CHERI FreeRTOS image of Section~\ref{app:r27}: its file is compiled unmodified, and the test supplies the assignment function, repeated from the STM32Fxx driver of the stack, with 60 descriptors, slices of 1,536 bytes in one array of 92,160 bytes, and the data pointer 22 bytes after the start of the slice. It differs from the driver in two points: the array is at file scope, so that the test can print its address, and the pointer back to the descriptor is stored as a pointer, where the driver stores a 32-bit integer. A second build differs in one call, which narrows the capability of the slice to 1,536 bytes before the function stores it. Each build ran twice with identical output.

The first attempt gave no result. The library of the demo contains the dynamic scheme under the same function names; the linker took those, and the image ran the dynamic scheme. As declared before the runs, we then gave a suffix to the names of the static scheme, in the two files of the test only. The two images of the second attempt contain the descriptor array of the static scheme and not that of the dynamic one.

\begin{table}[!ht]
\caption{Static buffer scheme of FreeRTOS-Plus-TCP on CHERI FreeRTOS: outcome of a one-byte write through the data pointer of a buffer, at an offset in bytes from the pointer}\label{tab:s-r28freertos}
\small
\begin{tabularx}{\linewidth}{@{}Xrll@{}}
\toprule
Written byte & Offset & As assigned & With the bounds call \\
\midrule
<<FR_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

As assigned, the capability of a buffer covers the whole array: 92,160 bytes, 1,558 before the data pointer and 90,602 after it. A write completes on every tested byte of the array, including the first byte of the next buffer, and only the write past the array raises an exception (Table~\ref{tab:s-r28freertos}). With the call the capability has 1,536 bytes, 22 before the pointer and 1,514 after it, and the five writes outside the slice raise a capability exception: three for a bounds violation and the two at the end of the array for a tag violation. By our reading, a pointer moved that far from its bounds is not representable and loses its tag. In both builds three cycles that take the 60 buffers, write the first and the last byte of each slice and release them complete without an exception and leave 60 free buffers. The outcomes are those written before the runs.

The static scheme of this stack therefore has the gap of the fixed pool of Zephyr, at the point where the driver assigns the memory, and one call closes it for the tested accesses. The assignment function belongs to each network driver, so the remedy is per driver. The test does not run the stack: no packet is sent or received, and the functions that recover a descriptor from a data pointer were not exercised. The demo image itself uses the dynamic scheme, and we changed no file of FreeRTOS."""

for _ in (1, 2):
    for k, v in V.items(): TEX = TEX.replace('<<%s>>' % k, v)
assert '<<' not in TEX
open(os.path.join(R, 'draft', 'sections', 's13-further.tex'), 'w').write(TEX)
print('s13-further.tex written;', len(TEX.split()), 'words')
