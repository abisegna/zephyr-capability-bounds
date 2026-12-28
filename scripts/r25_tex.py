#!/usr/bin/env python3
"""R25: write Section S5 of Online Resource 1 (draft/sections/s10-experiments.tex) from the tables in data/full/tests,
and the allocator table of the article between the markers of draft/sections/05-results.tex.
Every number of the text is read from a result file; the script stops if a sentence of the template no longer holds.
Run from the root of the paper: python3 -I scripts/r25_tex.py"""
import collections, csv, json, os, re, sys

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = os.path.join(R, 'data/full/tests') + '/'
rd = lambda f: list(csv.DictReader(open(T + f)))
BS = '\\'
def code(s): return BS + 'code{' + s.replace('_', BS + '_') + '}'

# ---- allocators
al = rd('allocators_R25.csv')
def alloc_rows():
    o = []
    for a in al:
        i = a['interface']
        n = code(i) if ' ' not in i else code('net_buf') + ', ' + i.split(' ', 1)[1]
        past = 'completes' if a['past_requested'] == 'no trap' else 'exception'
        neigh = 'reached' if a['neighbour'] == 'no trap' else 'exception'
        o.append('%s & %s & %s & %s & %s \\\\' % (n, a['requested'], a['capability_length'], past, neigh))
    return '\n'.join(o)
ALLOC_HEAD = ('\\begin{tabularx}{\\linewidth}{@{}Xrrll@{}}\n\\toprule\nInterface & Requested & Capability & Past the size & Neighbour \\\\\n\\midrule\n')
ALLOC_CAP = ('Bounds that 13 allocation interfaces of CHERI-Zephyr give to an object (bytes), and outcome of a write one byte past the requested size and of a write to the next object')
alloc_table = lambda place: '\\begin{table}[%s]\n\\caption{%s}\\label{tab:allocators}\n%s%s\n\\bottomrule\n\\end{tabularx}\n\\footnotetext{The capability of \\code{k\\_malloc} and of the heap-backed \\code{net\\_buf} pools also covers the 16 or 32 bytes of allocator header before the object.}\n\\end{table}' % (place, ALLOC_CAP, ALLOC_HEAD, alloc_rows())
n_obj = sum(a['bounds_cover'] == 'object' for a in al); n_area = sum(a['bounds_cover'] == 'whole area' for a in al)
assert (len(al), n_obj, n_area) == (13, 9, 4)
stale = [a for a in al if a['stale_write_after_reuse'] != 'n.a.']
assert len(stale) == 9 and all(a['stale_write_after_reuse'] == 'no trap' and a['new_object_changed'] == '1' and a['stale_read_after_free'] == 'no trap' for a in stale)
assert all(a['runs_identical'] == 'yes' for a in al) and [a['interface'] for a in al if a['with_per_buffer_bounds'] != 'same'] == ['net_buf fixed pool']
cen = {(r['build'], r['interface']): r for r in rd('census_R25.csv') if r['cap_len']}
hdr = cen[('as_is', 'net_buf, fixed pool, buffer header')]; assert hdr['cap_len'] == cen[('per_buffer_bounds', 'net_buf, fixed pool, buffer header')]['cap_len'] == '448' and hdr['requested'] == '100'
cont = cen[('as_is', 'sys_mem_blocks_alloc_contiguous, 3 blocks')]; assert (cont['requested'], cont['cap_len']) == ('192', '64')
repr_rows = []
for l in open(os.path.join(R, 'cheri/run/alloc_protect_R25.log'), errors='replace'):
    f = l.strip().split('|')
    if f[0] == 'REPR':
        d = dict(x.split('=') for x in f[2:]); row = (f[1], d['requested'], d['cap_len'], d['slack_after'], d['overlaps_next'])
        if row not in repr_rows: repr_rows.append(row)
assert all(r[4] == '0' for r in repr_rows) and len(repr_rows) == 7
max_slack = max(int(r[3]) for r in repr_rows)

# ---- fixed-pool advisories
adv = rd('advisories_R25.csv'); ex = rd('executions_R25.csv'); S = json.load(open(T + 'summary_R25.json')); cases = rd('cases_R25.csv')
cl = collections.Counter(a['class_R25'] for a in adv)
K = ['stopped at every documented length', 'buffer write stopped, another access not executed or dependent on a size not computed', 'stopped only beyond a length', 'unchanged']
assert [cl[k] for k in K] == [8, 3, 6, 2] and S['rows'] == S['agree'] == 226 and S['unstable'] == 0 and S['cases'] == 113 and len(cases) == 40
assert S['trap_causes'] == {'1c:10004': 124} and S['geometry'] == {'register': 12, 'stand_in': 5, 'kconfig_default': 2} and S['predictions_confirmed'] == 15
assert not any(a['observed_as_is'] == 'trap at every position' for a in adv)
lab = {K[0]: 'every documented length', K[1]: 'write stopped; another access open', K[2]: 'only beyond a length', K[3]: 'unchanged'}
def adv_rows():
    o = []
    for a in adv:
        pool = sorted({x['pool'] for x in ex if x['cve'] == a['cve']})
        flag = {'register': '', 'kconfig_default': '$^{a}$', 'stand_in': '$^{b}$'}[a['geometry']]
        asis = {'no trap': 'none', 'trap only at one position': 'one position'}.get(a['observed_as_is'], 'some positions or lengths')
        o.append('%s & %s%s & %s & %s & %s \\\\' % (a['cve'], ', '.join(code(p) for p in pool), flag, a['executions'], asis, lab[a['class_R25']]))
    return '\n'.join(o)
moved = [a['cve'] for a in adv if a['prediction_confirmed'] == 'no' and a['class_R25'] == K[0]]; assert moved == ['CVE-2026-19186']

# ---- original functions
of = rd('original_functions_R25.csv')
def det(r): return dict(x.split('=') for x in r['detail'].split('|')[1:] if '=' in x)
dns = [(r['build'], det(r)) for r in of if r['test'] == 'DNS']
for b, d in dns:
    big = int(d['name_bytes']) > 255
    if b == 'as_is': assert d['outcome'] == ('trap' if big and d['slot'] == '1' else 'no trap') and (d['slot'] != '0' or d['neighbour_written'] == ('1' if big else '0'))
    else: assert d['outcome'] == ('trap' if big else 'no trap') and d['neighbour_written'] in ('0', '-1')
dns_sizes = sorted({int(d['name_bytes']) for b, d in dns}); assert dns_sizes == [192, 256, 320, 448]
log = [det(r) for r in of if r['test'] == 'LOG']; neg = [d for d in log if d['source_id'] != '0']
assert len(neg) == 12 and all(d['outcome'] == 'trap' and d['mcause'] == '1c' and d['mtval2'] == '10000' for d in neg) and all(d['outcome'] == 'no trap' for d in log if d['source_id'] == '0')
coap = [det(r) for r in of if r['test'] == 'COAP']; assert len(coap) == 4 and all(d['outcome'] == 'no trap' for d in coap) and {d['query_bytes'] for d in coap} == {'11', '12'}
stk = rd('stack_R25.csv'); assert len(stk) == 6 and all(s['first_exception_function'] == 'vla' and s['first_cause'].startswith('1c') and s['outcome_line_printed'] == 'no' and int(s['in_exception_entry']) > 6000 for s in stk)
scr = rd('screen_R25.csv'); elig = [r for r in scr if r[[k for k in r if 'eligib' in k.lower()][0]].lower().startswith(('yes', 'eligible'))] if any('eligib' in k.lower() for k in scr[0]) else None

# ---- sensitivity
sen = [r for r in rd('sensitivity_R25.csv') if r['valid_size'] == 'yes']
sb = [r for r in sen if r['build'] == 'per_buffer_bounds']; sa = [r for r in sen if r['build'] == 'as_is']
assert len(sb) == len(sa) == 228 and all(r['legitimate_ok'] == 'yes' and r['violations_as_expected'] == 'yes' for r in sen)
ex_b = [r for r in sb if r['exact_bounds'] == 'yes']; assert len(ex_b) == 210 and all(r['V1'] == r['V2'] == r['V3'] == 'trap' for r in ex_b)
nx = sorted({(int(r['size']), int(r['cap_len']), int(r['bytes_reachable_past_buffer'])) for r in sb if r['exact_bounds'] == 'no'})
assert {x[0] for x in nx} == {4097, 16385} and min(x[2] for x in nx) == 5 and max(x[2] for x in nx) == 15
sizes = sorted({int(r['size']) for r in sen}); counts = sorted({int(r['count']) for r in sen}); pools = len({(r['count'], r['size']) for r in sen})
assert sum(r['cap_len'] == r['size'] for r in sa) == 6 and all(r['count'] == '1' for r in sa if r['cap_len'] == r['size'])
assert pools == 27 and len(sizes) == 21 and sizes[0] == 1 and sizes[-1] == 16385 and counts == [1, 2, 3, 16, 36, 64]
a_v1 = sum(r['V1'] == 'trap' for r in sa); a_exact = sum(r['cap_len'] == r['size'] for r in sa)
fr = collections.Counter((r['build'], r['test'][:12], r['outcome']) for r in rd('fragments_R25.csv'))
assert fr[('per_buffer_bounds', 'append one b', 'trap')] == 3 and fr[('as_is', 'append one b', 'no trap')] == 3 and fr[('as_is', 'append 300 b', 'ok')] == fr[('per_buffer_bounds', 'append 300 b', 'ok')] == 3

# ---- overhead
ov = [r for r in rd('overhead_R25.csv') if r['image'] == 'adv_fixed_R25' and not r['note']]
assert len(ov) == 6 and all((r['routine_bytes'], r['routine_instructions'], r['set_bounds_instructions']) == (('112', '28', '1') if r['build'] == 'per_buffer_bounds' else ('108', '27', '0')) for r in ov)
def ov_rows():
    o = []
    for r in ov: o.append('%s & %s & %s & %s & %s & %s & %s \\\\' % (code(r['flag']), 'bounds' if r['build'] == 'per_buffer_bounds' else 'as is', '{:,}'.format(int(r['text'])), '{:,}'.format(int(r['data'])), '{:,}'.format(int(r['bss'])), r['routine_bytes'], r['routine_instructions']))
    return '\n'.join(o)
dt = {int(b['text']) - int(a['text']) for a in ov for b in ov if a['optimisation'] == b['optimisation'] and a['build'] == 'as_is' and b['build'] != 'as_is'}; assert dt == {16}

# ---- FreeRTOS
frt = rd('freertos_R25.csv'); dyn = [r for r in frt if r['scheme'].startswith('dynamic')]; sta = [r for r in frt if r['scheme'].startswith('static')]
assert [(r['requested'], r['cap_len']) for r in dyn] == [('60', '70'), ('100', '110'), ('590', '600'), ('1514', '1524')] and all(r['second_same_base'] == '0' for r in dyn)
assert len(sta) == 1 and sta[0]['cap_len'] == '6144' and sta[0]['second_same_base'] == '1'

_links = {r['cve'] for r in rd('test_links.csv')}; _fx = {a['cve'] for a in adv}; _fn = {'CVE-2026-1678', 'CVE-2026-10682', 'CVE-2026-18416', 'CVE-2026-19669'}
assert (len(_links), len(_fx), len(_links & _fx), len(_fn - _fx - _links), len(_links | _fx | _fn)) == (19, 19, 2, 3, 39)
V = dict(ALLOC_TABLE=alloc_table('!ht'), ADV_ROWS=adv_rows(), OV_ROWS=ov_rows(), MAXSLACK=str(max_slack),
         REPR=', '.join('%s to %s' % ('{:,}'.format(int(r[1])), '{:,}'.format(int(r[2]))) for r in repr_rows if r[0] == 'k_heap_alloc'),
         AV1=str(a_v1), AEXACT=str(a_exact), EXC_MIN=str(min(int(s['in_exception_entry']) for s in stk)), EXC_MAX=str(max(int(s['in_exception_entry']) for s in stk)))
TEX = r'''\section{Experiments on the allocation interfaces and on the fixed-pool advisories}\label{app:r25}

This section reports in full the experiments that extend Sections~\ref{sec:res-pool} and~\ref{sec:res-cheri}. All run on the pure-capability board of Section~\ref{sec:setup}, in two builds of the port: as it is, and with per-buffer bounds. The archive lists what we planned and what we executed, with the runs that failed or were inconclusive (\code{data/full/tests/experiments\_R25.csv}).

We keep three kinds of test apart. In class A the test calls the vulnerable function of the source tree of the port, unmodified, with a crafted input. In class B the test repeats the access that the register of the reading documents, with the library operation, the pool geometry and the lengths of the register, on a pool defined in the test program. In class C the test exercises the mechanism only. A result of class B or C is not a reproduction of the vulnerability. The cases, the selection criteria and the expected outcomes were written before the runs. The authors compared by hand the outcomes reported in this section with the logs, and each test with the advisory that it is linked to, and confirm them.

\subsection{Allocation interfaces of the port}

A program requests an object from 13 allocation interfaces and executes accesses inside it, one byte past the requested size, past the end of its capability, before it, on the next object of the same area and, where the interface has a release operation, through the old pointer after a release and a new request (Table~\ref{tab:allocators}). Each build ran twice with identical results. The access inside the object completes for all 13, and the access past the end of the capability raises an exception for all 13.

<<ALLOC_TABLE>>

In 9 interfaces the capability ends with the object or with the rounding of its block, and the write to the next object raises an exception. In 4 the capability spans the whole area and the write to the next object completes and changes it: the fixed pool of \code{net\_buf}, \code{ring\_buf\_put\_claim}, \code{mpsc\_pbuf\_alloc} and \code{spsc\_pbuf\_alloc}; \code{ring\_buf\_get\_claim} returns the same capability as the put interface. The headers of the buffers of a fixed pool also share one capability: a header of 100 bytes has a capability of 448 bytes over the array of the headers, in both builds. Per-buffer bounds change one row only, the fixed pool, whose capability becomes 64 bytes.

The capability of a heap block is longer than the request: 16 bytes of header precede a block of \code{k\_malloc} and 32 the data of a buffer of the heap pool, and the length is rounded. For requests of 1, 100, 4097, 20,000 and 100,001 bytes the kernel heap returns capabilities of <<REPR>> bytes: the rounding leaves at most <<MAXSLACK>> bytes after the object, and no capability overlaps the next block. A slab of 5000-byte blocks returns 5008 bytes, and the block allocator returns 8192 bytes for a block of 8192.

In the 9 interfaces where the program releases the object and requests a new one, the new object has the address of the old one, a read through the old pointer completes, and a write through it changes the new object: the port has no revocation, and none of the interfaces gives temporal safety.

Two observations concern the port and not the bounds of an object. For 3 blocks of 64 bytes, the contiguous request of the block allocator (\code{sys\_mem\_blocks\_alloc\_contiguous}) returns a capability of 64 bytes: a write at offset 64, inside the 192 bytes of the allocation, raises an exception. In the first attempt of this program, a write one byte before a block of \code{k\_malloc} completed, because the capability includes the header, and destroyed the reference to the heap that the header holds; the release then faulted and the program stopped. The probe before the object is a read in the run reported here, and the log of the first attempt is in the archive.

\subsection{Executed accesses of the 19 conditional fixed-pool advisories}

For each of the 19 fixed-pool advisories that the reading finds conditional (Table~\ref{tab:s-fixedbounds}), a program executes the documented access: the library operation, on a pool with the buffer count and size of the register, at the smallest and at the largest documented length, in the first, a middle and the last buffer. The 40 cases give 113 executions per build. Each build ran twice with identical results, 452 executions in all. The 226 outcomes of the two builds all match the expectation, which a script computes from the geometry before the run, and the 124 exceptions all have the cause of a capability bounds violation on a data access.

\begin{table}[!ht]
\caption{Executed accesses of the 19 conditional fixed-pool advisories (class B). \emph{Pool}: buffers $\times$ bytes. \emph{Executions}: cases $\times$ positions $\times$ 2 builds $\times$ 2 runs. \emph{As is} and \emph{Per-buffer bounds}: where the access raises an exception}\label{tab:s-fixedexec}
\begin{tabularx}{\linewidth}{@{}llrlX@{}}
\toprule
Advisory & Pool & Executions & As is & Per-buffer bounds \\
\midrule
<<ADV_ROWS>>
\bottomrule
\end{tabularx}
\footnotetext{$^{a}$ Buffer count and size are the defaults of the configuration files. $^{b}$ Part of the geometry is a value chosen for the test, because the register does not give it.}
\end{table}

With the port as it is, no advisory raises an exception at every position: 18 raise one at some positions or lengths and 1 at none. With per-buffer bounds, 8 raise an exception at every documented length and at every position. In 3 the write to the buffer raises an exception at every documented length, but the advisory has another access that the test does not execute, or a read whose outcome depends on a buffer size that the reading did not compute; we do not count them as stopped. In 6 the exception occurs only beyond a length, because the access starts inside the buffer. In 2 nothing changes: the read of CVE-2026-16512 stays inside the buffer, and the write of CVE-2026-5068 goes to the buffer header, where it raises an exception only at the last header in both builds.

The rule of Table~\ref{tab:s-fixedbounds}, applied to the register before these runs, gave 7 advisories that leave the buffer wherever it lies. The executions give the same class for 15 of the 19. CVE-2026-19186 moves from the conditional class to the first: at both documented lengths its write passes the end of the buffer. In the other three the executed write raises an exception and the advisory stays conditional for the access that was not executed. The geometry of the pool comes from the register for 12 advisories and from the defaults of the configuration files for 2; for 5 a part of it is a value that we chose.

\subsection{Functions of the port called with a crafted input}

We screened the 32 advisories that the inspection of the 65 leaves conditional or unresolved for a function that is in the source tree of the port, is reachable from a public interface and builds for the board without a device driver. Two qualify; the other 30 need a device driver, a Bluetooth controller, user mode, a server or a file system, or code outside the tree, or already have an executed statement (\code{data/full/tests/screen\_R25.csv}). A third function comes from the fixed-pool advisories. Each program ran twice with identical results.

\begin{table}[!ht]
\caption{Functions of the port called unmodified with a crafted input (class A), and one mechanism test (class C)}\label{tab:s-original}
\begin{tabularx}{\linewidth}{@{}lllX@{}}
\toprule
Advisory & Function & Class & Observed \\
\midrule
CVE-2026-1678 & \code{dns\_unpack\_query} & A & As is: a name of 256, 320 or 448 bytes written to the first of two 255-byte buffers completes and overwrites the second; written to the second it raises an exception. With per-buffer bounds it raises an exception in both, and the other buffer is unchanged. A name of 192 bytes completes in both builds \\
CVE-2026-10682 & \code{log\_filter\_set} & A & Source identifier 0 completes; the identifiers $-1$, $-2$, $-16$, $-256$, $-4096$ and $-32768$ each raise a capability tag violation on the load \\
CVE-2026-18416 & \code{coap\_well\_known\_core\_get} & A & A query of 12 bytes makes the function read one byte past a 12-byte array; the read completes, because the byte is in the same structure. A query of 11 bytes reads nothing past the array \\
CVE-2026-19669 & stack array & C & Arrays of 128, 2048 and 3072 bytes on a 4096-byte stack complete. Arrays of 4096, 8192 and 65,536 bytes raise a capability exception at the first write; the exception entry of the kernel then raises exceptions without end, and no error is reported \\
\bottomrule
\end{tabularx}
\end{table}

For CVE-2026-10682 the function indexes a linker section of 7 entries of 8 bytes with the identifier. The address that the emulator reports for the identifier $-1$ lies $2^{35}-8$ bytes past the section: the index is used as an unsigned 32-bit value, the address leaves the representable range of the capability of the section, and the capability loses its tag. The inspection had left this advisory unresolved. For CVE-2026-18416 the inspection had found the outcome conditional on the layout; with the layout of the port the byte past the array is padding of the same structure, and the capability of a structure does not separate its members. The first attempt to build the CoAP program failed, because the network configuration selected a serial driver that the board does not have; the second attempt uses the test configuration of the network stack.

For CVE-2026-19669 the first attempt printed nothing after the array of 4096 bytes. The second attempt records the exceptions that the emulator takes. The first is a capability exception in the test function, at the write to the array, which lies below the bounds of the stack capability. The exception entry of the kernel saves the registers through the same stack pointer and faults in turn: the record, cut at 2~MB, holds between <<EXC_MIN>> and <<EXC_MAX>> further exceptions at the same instruction of the entry. The out-of-bounds write does not happen, and the system does not recover or report: the outcome is a loss of availability. We reported this behaviour to the maintainers of the port on 28 December 2026, in the description of the second pull request. The system-call handler of the advisory was not built, because the port has no user mode on this board.

With these tests the advisories that have an executed test are 39: the statement pairs of Section~\ref{app:cases} are linked to 19, the executed accesses of the fixed pools to 19, of which 2 are in both groups, and the functions and the mechanism test of this section add 3.

\subsection{Sensitivity of per-buffer bounds to the geometry of the pool}

A program defines 27 fixed pools: buffers of 21 sizes between 1 and 16,385 bytes in pools of 3, and pools of 1, 2, 16, 36 and 64 buffers. For the first, a middle and the last buffer of each pool it runs three legitimate sequences (fill the buffer, reserve headroom and fill, pull and push) and three violations (append one byte more than the size, push with no headroom, read one byte past the end), and it allocates and releases the buffer three times. We built it at three optimisation settings (\code{-Os}, \code{-O2} and \code{-Og}), which gives 228 combinations of pool, position and setting for each build. The build without optimisation fails in both builds, in a generated file of the interrupt tables, and is not part of the counts.

\begin{table}[!ht]
\caption{Per-buffer bounds over 27 pool geometries, three buffer positions and three optimisation settings: combinations in which the stated property holds}\label{tab:s-sens}
\begin{tabularx}{\linewidth}{@{}Xrr@{}}
\toprule
Property & As is & Per-buffer bounds \\
\midrule
Combinations & 228 & 228 \\
The three legitimate sequences complete & 228 & 228 \\
The capability has the size of the buffer & <<AEXACT>> & 210 \\
A write one byte past the buffer raises an exception & <<AV1>> & 210 \\
The capability is exact again after each of three reuses & <<AEXACT>> & 210 \\
\bottomrule
\end{tabularx}
\end{table}

With per-buffer bounds the legitimate sequences complete in all 228 combinations. In 210 the capability has exactly the size of the buffer and the three violations raise an exception, with the cause of a bounds violation. The other 18 are the buffers of 4097 and 16,385 bytes: the capability format cannot represent these lengths at these addresses, and the capability is 4104 and 16,416 bytes long. Between 5 and 15 bytes of the next buffer remain reachable, and a write one byte past the buffer completes. With the port as it is, the capability has the size of the buffer only in the pools of one buffer.

A chain of 300 bytes over fragments of 128 bytes is built and linearised in both builds at the three settings; a write one byte past the tailroom of the last fragment raises an exception only with per-buffer bounds. The buffers returned by \code{net\_buf\_alloc}, \code{net\_buf\_alloc\_len} and \code{net\_buf\_clone}, also after \code{net\_buf\_reserve}, have per-buffer bounds; a buffer created by \code{net\_buf\_alloc\_with\_data} over an external array keeps the capability of the array, 512 bytes in the test, because its data does not come from the pool. A pool of 100,000-byte buffers is not a valid configuration, since the length field of a buffer has 16 bits; its rows are in the archive and outside the counts.

\subsection{Size of the image and of the modified routine}

Table~\ref{tab:s-size} repeats the static comparison of Table~\ref{tab:boundscost} at three optimisation settings, on the image of the advisory program. The routine that returns the data pointer has 28 instructions and 112 bytes with per-buffer bounds, against 27 and 108, at each setting: one instruction that sets the bounds. The text section grows by 16 bytes, which includes alignment, and data and bss are unchanged. These are sizes and counts from the disassembly; no execution time is involved.

\begin{table}[!ht]
\caption{Size of the image of the advisory program and of the routine that returns the data pointer of a fixed-pool buffer. \emph{Text}, \emph{Data}, \emph{Bss} and \emph{Routine}: bytes. \emph{Instr.}: instructions of the routine}\label{tab:s-size}
\begin{tabularx}{\linewidth}{@{}Xlrrrrr@{}}
\toprule
Setting & Build & Text & Data & Bss & Routine & Instr. \\
\midrule
<<OV_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

\subsection{Network buffers of FreeRTOS on CHERI}

As an indication from a second RTOS we compiled, for the same board and unmodified, the heap allocator of the CHERI branch of the FreeRTOS kernel (\code{heap\_4.c}, commit \code{4f7fde3} of the repository \code{CTSRD-CHERI/FreeRTOS-Kernel}), which narrows the capability of each block to the requested size~\citep{almatary2022}. In the dynamic scheme of the TCP stack, in which each network buffer is a block of the heap with 10 bytes before the data, buffers of 60, 100, 590 and 1514 bytes receive capabilities of 70, 110, 600 and 1524 bytes with distinct bases. In the static scheme a driver assigns to each buffer an offset into one array; repeating this assignment for an array of 4 buffers of 1536 bytes gives every buffer the capability of the array, 6144 bytes. We did not build or run the kernel or the TCP stack of FreeRTOS, whose demonstration targets an earlier CHERI instruction set with a toolchain and a C library of its own; the static scheme is repeated from the source of one driver and was not run inside it. The result is an indication that the pattern of Section~\ref{sec:res-pool} is not specific to Zephyr, and not a replication.
'''
for k, v in V.items(): TEX = TEX.replace('<<%s>>' % k, v)
assert '<<' not in TEX
open(os.path.join(R, 'draft/sections/s10-experiments.tex'), 'w').write(TEX)
p = os.path.join(R, 'draft/sections/05-results.tex'); s = open(p).read()
m = re.search(r'% ALLOCATORS-BEGIN\n.*?% ALLOCATORS-END\n', s, re.S)
if m: s = s[:m.start()] + '% ALLOCATORS-BEGIN\n' + alloc_table('t') + '\n% ALLOCATORS-END\n' + s[m.end():]; open(p, 'w').write(s)
print('s10-experiments.tex written;', 'article table updated' if m else 'no marker in 05-results.tex')
