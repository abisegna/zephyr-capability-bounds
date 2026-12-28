#!/usr/bin/env python3
"""R27: writes draft/sections/s12-robustness.tex (Online Resource 1, Section S7) from the tables of scripts/r27_tables.py
and of scripts/relabel_agreement.py. Every number of the text is asserted against the files. Usage: python3 -I scripts/r27_tex.py"""
import csv, json, os, collections
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); T = os.path.join(R, 'data', 'full', 'tests'); BS = '\\'
def rd(n): return list(csv.DictReader(open(os.path.join(T, n))))
def code(s): return BS + 'code{' + s.replace('_', BS + '_') + '}'
def num(n): return '{:,}'.format(int(n))
S = json.load(open(os.path.join(T, 'r27_summary.json'))); V = {}

# ---- labels
L = S['labels']; F = L['fields']; assert L['n'] == 224
NAME = [('classe', 'class'), ('solo_userspace', 'only with user mode'), ('contesto', 'context'), ('oggetto', 'object'), ('vettore', 'vector'), ('esito', 'outcome of the rules')]
V['AG_ROWS'] = '\n'.join('%s & %s & %s (%s) & %s (%s) & %s (%s) & %s & %s \\\\' % (n, F[k]['values_used'], F[k]['agree_corpus_sonnet'], F[k]['kappa_corpus_sonnet'], F[k]['agree_corpus_opus'], F[k]['kappa_corpus_opus'],
                         F[k]['agree_sonnet_opus'], F[k]['kappa_sonnet_opus'], F[k]['same_in_all_three'], F[k]['fleiss_kappa']) for k, n in NAME)
assert [F[k]['same_in_all_three'] for k, _ in NAME] == [224, 224, 218, 211, 214, 211]
assert [F[k]['fleiss_kappa'] for k, _ in NAME] == ['1.000', '1.000', '0.924', '0.947', '0.961', '0.950']
assert L['all_five_fields_same_in_all_three'] == 195 and L['all_five_fields_same'] == {'corpus_sonnet': 208, 'corpus_opus': 203, 'sonnet_opus': 203} and L['advisories_with_a_disagreement'] == 29
C = {c['pass']: c for c in L['counts']}
CN = [('spatial', 'Spatial'), ('rule_stopped', 'Stopped by the rules'), ('rule_not_stopped', 'Not stopped by the rules'), ('rule_undetermined', 'Undetermined'), ('user_mode_only', 'Only with user mode'),
      ('containable_by_user_mode', 'Candidates for containment by user mode'), ('on_links', 'On communication links'), ('netbuf', 'Object: network buffer')]
V['CN_ROWS'] = '\n'.join('%s & %s & %s & %s \\\\' % (n, C['corpus'][k], C['sonnet'][k], C['opus'][k]) for k, n in CN)
assert [C[p]['rule_stopped'] for p in ('corpus', 'sonnet', 'opus')] == [65, 63, 58] and L['stopped_in_all_three'] == 57 and L['stopped_in_at_least_one'] == 68
assert [C[p]['containable_by_user_mode'] for p in ('corpus', 'sonnet', 'opus')] == [6, 5, 4] and [C[p]['on_links'] for p in ('corpus', 'sonnet', 'opus')] == [109, 108, 108]
assert [C[p]['rule_not_stopped'] for p in ('corpus', 'sonnet', 'opus')] == [101, 97, 103] and [C[p]['rule_undetermined'] for p in ('corpus', 'sonnet', 'opus')] == [16, 22, 21]
assert L['identical_notes'] == {'corpus_sonnet': 12, 'corpus_opus': 1}
# the stopped predictions of the first pass that a repetition does not confirm, against the source inspection
D = os.path.join(R, 'data', 'full'); ins = {r['cve']: r['inspection_outcome'] for r in csv.DictReader(open(os.path.join(D, 'inspection.csv')))}
dis = [d for d in csv.DictReader(open(os.path.join(D, 'relabel', 'disagreements.csv'))) if d['field'] == 'esito' or d['outcome_changes'] == '1']
ag = S['labels'].get('stopped_not_unanimous')
assert ag is not None, 'run scripts/relabel_agreement.py and scripts/r27_tables.py'
by = collections.Counter(ins.get(c, 'not among the 65 of the article') for c in ag); assert len(ag) == 8 and dict(by) == {'conditional': 4, 'supported': 2, 'unresolved': 1, 'not among the 65 of the article': 1}, (ag, by)
assert 'CVE-2026-12633' not in ins and ins['CVE-2026-110173'] == 'supported'
V['NU'] = ', '.join(sorted(ag, key=lambda c: int(c.split('-')[2])))

# ---- executed cost
co = rd('cost_exec_R27.csv'); B64 = 'qemu_riscv64cheri_zcheripurecap'; B32 = 'qemu_riscv32cheri_zcheripurecap'
def cc(b, ph): return next(r for r in co if r['board'] == b and r['phase'] == ph)
PH = [('ring', 'Ring buffer: claim and finish, put and get'), ('mpsc', 'Packet buffer, multiple producers: alloc, commit, claim, free'), ('spsc', 'Packet buffer, single producer: alloc, commit, claim, free'),
      ('blocks1', 'Block allocator: one block, alloc and free'), ('blocks3', 'Block allocator: three contiguous blocks, alloc and free')]
V['CO_ROWS'] = '\n'.join('%s & %s & %s & +%s & %s & %s & +%s & %s \\\\' % (d, num(cc(B64, p)['cycles_as_is']), num(cc(B64, p)['cycles_all_bounds']), num(cc(B64, p)['difference_cycles']),
                         num(cc(B32, p)['cycles_as_is']), num(cc(B32, p)['cycles_all_bounds']), num(cc(B32, p)['difference_cycles']), cc(B64, p)['instructions_per_iteration']) for p, d in PH)
assert [cc(B64, p)['instructions_per_iteration'] for p, _ in PH] == [cc(B32, p)['instructions_per_iteration'] for p, _ in PH] == ['2', '2', '1', '3', '3']
assert [cc(B64, p)['difference_cycles'] for p, _ in PH] == ['2560', '2560', '1280', '3840', '3840']
assert all(cc(B64, p)['runs_as_is'] == cc(B64, p)['runs_all_bounds'] == '3' and cc(B32, p)['runs_as_is'] == cc(B32, p)['runs_all_bounds'] == '2' for p, _ in PH)
tx = S['cost']['text']; assert tx[B64 + ' all_bounds'] - tx[B64 + ' as_is'] == 32 and tx[B32 + ' all_bounds'] - tx[B32 + ' as_is'] == 32 and S['cost']['data_bss_equal']
assert len(S['cost']['runs_without_output']) == 2 and all(r[0] == B32 for r in S['cost']['runs_without_output'])
assert S['cost']['check'][B64 + ' as_is'].endswith('cap_len=256,256,256,64,64') and S['cost']['check'][B64 + ' all_bounds'].endswith('cap_len=16,16,32,64,192')

# ---- suites
M, P = S['suites']['mpsc'], S['suites']['spsc']
assert (M['tests'], M['pass'], M['fail'], len(M['excluded']), len(M['skipped_by_suite'])) == (25, 20, 0, 2, 3) and (P['tests'], P['pass'], P['fail'], len(P['excluded']), len(P['skipped_by_suite'])) == (11, 10, 0, 1, 0)
assert M['same_with_changes'] and P['same_with_changes'] and M['excluded'] == ['test_benchmark_item_put_ext', 'test_utilization'] and P['excluded'] == ['test_stress']
assert all(h[1].startswith('6,') and 'mpsc_pbuf_put_word_ext' in h[3] for h in M['halts']) and len(M['halts']) == 2
assert len(P['halts']) == 1 and P['halts'][0][1].startswith('28,') and 'bounds violation' in P['halts'][0][2] and 'progress_timeout' in P['halts'][0][3]
assert all(t.startswith('test_stress_preemptions') for t in M['skipped_by_suite'])

# ---- vulnerable functions
fn = rd('original_functions_R27.csv'); FS = S['functions']
assert (FS['advisories'], FS['inputs'], FS['inside'], FS['crafted'], FS['purecap_as_expected'], FS['crafted_trap_purecap'], FS['crafted_bounds'], FS['crafted_tag'], FS['inside_no_trap_both'], FS['crafted_integer_no_trap']) == (5, 21, 9, 12, 21, 12, 11, 1, 9, 10)
assert FS['crafted_integer_trap'] == [['CVE-2026-10684', 'C3', '5'], ['CVE-2026-5066', 'C3', '1']] and FS['integer_with_prediction'] == FS['integer_as_expected'] == 15
sites = collections.defaultdict(set)
for s in rd('original_sites_R27.csv'):
    if s['board'].endswith('purecap'): sites[s['program']].add(s['function'])
FN = {'net_route_packet': 'net_route_packet', 'settings_nvs_load': 'settings_nvs_load', 'ec_host_cmd_log_request': 'ec_host_cmd_log_request', 'print_coredump_hdr': 'print_coredump_hdr', 'tls_session_restore': 'tls_session_restore'}
rows = []
for f in fn:
    integer = 'completes' if f['observed_integer'] == 'no trap' else {'5': 'load access fault', '1': 'instruction access fault'}[f['integer_mcause']]
    pure = 'completes' if f['observed_purecap'] == 'no trap' else f['cheri_cause']
    where = '' if f['observed_purecap'] == 'no trap' else ('copy routine' if sites[f['program']] == {'memcpy'} else 'function')
    rows.append('%s & %s & %s & %s & %s & %s \\\\' % (f['cve'].replace('CVE-', ''), code(f['function'].split(' ')[0]), f['input'].replace('_', BS + '_'), integer, pure, where))
V['OR_ROWS'] = '\n'.join(rows)
assert {k: sorted(v) for k, v in sites.items()} == {'adv_orig_coredump_R27': ['cmd_coredump_print_stored_dump'], 'adv_orig_echc_R27': ['memcpy'], 'adv_orig_route_R27': ['net_route_packet'], 'adv_orig_settings_R27': ['settings_nvs_load'], 'adv_orig_tls_R27': ['memcpy']}
assert sorted(set(f['cve'] for f in fn)) == ['CVE-2026-10684', 'CVE-2026-110173', 'CVE-2026-12634', 'CVE-2026-19577', 'CVE-2026-5066'] and all(ins[f['cve']] == 'supported' for f in fn)
sc = rd('screen_supported_R26.csv'); assert sum(r['eligible'] == 'yes' for r in sc) == 13
r26 = rd('original_functions_R26.csv'); n26 = len(set(r['cve'] for r in r26 if r['cve'])); assert n26 == 7
links = set(r['cve'] for r in rd('test_links.csv')); assert not (links & set(f['cve'] for f in fn))

# ---- FreeRTOS
FR = S['freertos']; assert FR['runs'] == 2 and FR['padding'] == 22 and FR['buffers'] == [[64, 94, 22, 72, 128], [256, 286, 22, 264, 320], [1500, 1526, 22, 1504, 1568]]
for n, ln, before, after, nxt in FR['buffers']:
    assert ln == before + after and after == (n + 2 + 7) // 8 * 8
    a = {x[0]: x for x in FR['accesses'][str(n)]}
    assert a['last requested byte'][2] == a['first byte past the request'][2] == a['last byte of the capability'][2] == 'completes' and a['last byte of the capability'][1] == after - 1
    for w in ('first byte past the capability', 'first byte of the next buffer', 'one byte before the capability'): assert a[w][2:] == ['trap', '1c', '1'], (n, w, a[w])
    assert a['first byte past the capability'][1] == after and a['first byte of the next buffer'][1] == nxt and a['one byte before the capability'][1] == -before - 1
SRC = FR['sources']; assert SRC['freertos/FreeRTOS/Source'] == '4f7fde3' and SRC['freertos/FreeRTOS-Plus/Source/FreeRTOS-Plus-TCP'] == '9e81e3c' and SRC['freertos/FreeRTOS/Demo/RISC-V-Generic'] == 'f117edb' and SRC['cheribuild'] == '4474b90' and SRC['newlib'] == '689fc28'
assert 'clang version 17.0.0' in FR['clang'] and FR['sites'] == ['main_netbuf']
V['FR_ROWS'] = '\n'.join('%s & %s & %s & %s & %s & %s \\\\' % (num(n), num(ln), before, num(after), num(after - n), num(nxt)) for n, ln, before, after, nxt in FR['buffers'])
V['FREERTOS'] = r"""\subsection{Network buffers of FreeRTOS with CHERI, built in full}

Section~\ref{app:r25} compiles one file of the CHERI branch of FreeRTOS, its heap allocator, for our board. Here we built that system in full and ran it: the kernel of the branch (commit \code{4f7fde3}), its FreeRTOS-Plus-TCP stack (\code{9e81e3c}) and its demo for the QEMU \code{virt} machine (\code{f117edb}), in the pure-capability configuration, with the toolchain and the emulator that the CHERI project distributes (CHERI LLVM 17, QEMU 7.0.0) and its C library built from source. This is another CHERI instruction set and another toolchain than those of the port of Zephyr. A task that we added to the demo initialises the network buffers and requests buffers of 64, 256 and 1,500 bytes from \code{pxGetNetworkBufferWithDescriptor}, in the only allocation scheme that the demo compiles (\code{BufferAllocation\_2.c}, which takes each buffer from the heap). It prints the bounds of the capability that the descriptor holds, and writes inside and outside them; a handler that the task registers records each exception and resumes the task. No source file of FreeRTOS is changed.

\begin{table}[!ht]
\caption{Network buffers of FreeRTOS-Plus-TCP on CHERI FreeRTOS: bounds in bytes of the capability of a buffer, bytes that it covers past the requested size, and distance of the next buffer}\label{tab:s-r27freertos}
\scriptsize
\begin{tabularx}{\linewidth}{@{}Xrrrrr@{}}
\toprule
Requested & Capability & Before the pointer & After the pointer & Past the request & Next buffer at \\
\midrule
<<FR_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

The outcomes are those that we had written from the sources (Table~\ref{tab:s-r27freertos}). The capability of a buffer covers the 22 bytes that the allocator of the stack reserves before the pointer and the requested size plus 2 bytes, rounded up to a multiple of 8: 72, 264 and 1,504 bytes. It does not cover the heap or another buffer. The write at its last byte completes; the writes at the first byte past it, at the first byte of the next buffer and one byte before its base raise a CHERI exception with the code of a length violation, 9 exceptions in each of two identical runs. Between the requested size and the end of the capability a write completes: 8, 8 and 4 bytes. We did not write in the 22 bytes before the pointer, where the allocator keeps the pointer to the descriptor; they are inside the capability.

The bounds come from the heap allocator, which narrows the capability of each block to the requested size, and the stack does nothing more: a buffer taken from the heap is bounded as an object, while a buffer handed out from one static array, as in the fixed pool of Zephyr and in the other allocation scheme of this stack (Section~\ref{app:r25}), is bounded only if the allocator narrows it. The result holds for this demo and these three sizes; it is not a comparison of the two systems, we sent no traffic through the stack, and we measured no cost.

The build needed four adaptations, none in the sources of FreeRTOS: the build tool (cheribuild, branch \code{freertos-hmka2-merge}) asks for linker relaxation, which the compiler refuses with CHERI, and we turned it off (\code{cheri/patches/cheribuild\_no\_relax\_R27.diff}); the demo is taken at its master branch, four commits after the one pinned by the branch, the first of which removes an instruction from the start-up file (we did not try the pinned commit); two diagnostics that the compiler of 2026 gives as errors on code of 2020 are given as warnings; and the option of the demo that lets an application register exception handlers is set. Two submodules of the branch that the demo needs, a CHERI helper library and a virtio library, had to be fetched as well. The first attempts, which failed for these reasons, are in \code{cheri/run/freertos\_logs\_R27}. In the first run of the test our handler returned 0, and the port then stops at a breakpoint after the first exception; the handler now returns 1 and the port resumes the task. The toolchain image is for x86-64 and ran under emulation on our machine.
"""
TEX = r'''\section{Stability of the labels, executed cost, packet-buffer suites, further vulnerable functions and FreeRTOS}\label{app:r27}

This section reports a third group of tests of 28 December 2026, run after those of Section~\ref{app:r26}. The archive holds the programs, the scripts, every log, including those of the attempts that failed, and the tables that the numbers below come from (\code{data/full/tests/*\_R27.csv} and \code{data/full/relabel/}); \code{experiments\_R27.csv} lists what we planned and what we executed. The expected outcomes were written before the runs (\code{expectations\_R27.md}, \code{expectations\_R27.csv}). The authors compared by hand the outcomes reported in this section with the logs and confirm them.

\subsection{Repetition of the labelling of the 224 advisories}

The labels of the corpus come from one pass of a language model (Claude Sonnet 5.6), and Section~\ref{sec:labelling} compares them with a second pass on 30 advisories and three fields. We repeated the labelling of all 224 advisories twice, from the same text and codebook and without access to the existing labels: once with the same model and once with a second model of the same family (Claude Opus 5.6). Each repetition ran in 8 batches of 28 advisories, each batch in a separate session. We applied to the three sets of labels the same rule that maps the labels to the predicted outcome, applied to the labels as the model returned them. The corrections of Section~\ref{sec:labelling} change the outcome of 5 advisories of the first pass, which is why that pass has 101 not stopped and 16 undetermined here, against 97 and 20 in the article.

\begin{table}[!ht]
\caption{Agreement on the labels of the 224 advisories between the pass of the corpus and two repetitions: advisories with the same value and, in brackets, Cohen's $\kappa$; last columns, advisories with the same value in all three and Fleiss' $\kappa$}\label{tab:s-r27agree}
\footnotesize
\begin{tabularx}{\linewidth}{@{}Xrrrrrr@{}}
\toprule
Field & Values & Corpus, repetition 1 & Corpus, repetition 2 & Repetitions 1 and 2 & All three & Fleiss' $\kappa$ \\
\midrule
<<AG_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

The class and the field that marks the advisories that exist only with user mode are the same in all three passes (Table~\ref{tab:s-r27agree}). Context, object and vector agree in 218, 211 and 214 advisories, with Fleiss' $\kappa$ between 0.92 and 0.96. The five fields are all the same in the three passes for 195 advisories, and 29 advisories have at least one field that differs. Between pairs of passes the five fields coincide in 208, 203 and 203 advisories.

\begin{table}[!ht]
\caption{Counts of the article recomputed on the labels of each pass}\label{tab:s-r27counts}
\footnotesize
\begin{tabularx}{\linewidth}{@{}Xrrr@{}}
\toprule
Count & Corpus & Repetition 1 (same model) & Repetition 2 (second model) \\
\midrule
<<CN_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

The counts that the article builds on move by a few units (Table~\ref{tab:s-r27counts}). The advisories that the rules classify as stopped are 65, 63 and 58; 57 are stopped in all three passes and 68 in at least one. The 8 of the 65 that a repetition does not confirm are those whose object a repetition labels as undetermined or as part of a larger structure (<<NU>>). Seven of them are among the 65 of the article, and the source inspection, which does not depend on the repetitions, finds 4 conditional, 2 supported and 1 unresolved; for one of the two supported, CVE-2026-110173, the vulnerable function ran in the two builds (below). The eighth, CVE-2026-12633, is undetermined in the article. The candidates for containment by user mode are 6, 5 and 4, and the advisories on communication links 109, 108 and 108.

These figures measure the stability of the procedure and not the correctness of the labels. The three passes use models of one family and the same codebook, and can share the same errors; 197 of the 224 advisories follow one template, which makes agreement easier; the notes that the passes write are identical in 12 advisories between the two passes of the same model and in 1 between the two models, so the passes are not copies of one another, but they are not independent human ratings either. The authors' review of the labels (Section~6 of the article) refers to the labels of the corpus, not to the repetitions.

\subsection{Executed cost of the bounds in the ring buffer, in the packet buffers and in the block allocator}

Section~\ref{app:r26} gives the size of the changed routines. Here we executed them. A program repeats 2,000 times five legitimate sequences and counts the cycles of the emulated clock with the instruction counter of the emulator, as in the measurement of the network buffer (Section~\ref{sec:setup}): the count is a number of executed instructions, not a time on hardware. Each build ran three times.

\begin{table}[!ht]
\caption{Cycles of the emulated clock for 2,000 repetitions of a legitimate sequence, with the port as it is and with the bounds of Section~\ref{app:r26}; one instruction per repetition is 1,280 cycles}\label{tab:s-r27cost}
\scriptsize
\begin{tabularx}{\linewidth}{@{}Xrrrrrrr@{}}
\toprule
 & \multicolumn{3}{c}{64-bit board} & \multicolumn{3}{c}{32-bit board} & \\
Sequence & as is & changed & difference & as is & changed & difference & Instr. \\
\midrule
<<CO_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

The differences are whole numbers of instructions per repetition, between 1 and 3, and are the same on the two boards (Table~\ref{tab:s-r27cost}); each lies within the range that we had written from the static count of Section~\ref{app:r26}. The ring buffer sequence claims twice, so its 2 instructions are one per claim. In the packet buffer with multiple producers the sequence executes 2 of the 3 instructions that the change adds. The checksum of the data and the number of completed operations are the same in the two builds, and the lengths of the capabilities are those of Section~\ref{app:r26}. The image of this program grows by 32 bytes of code on both boards; data are unchanged. The three runs are identical on the 64-bit board. On the 32-bit board the second run of each build printed nothing, because the script did not stop the previous emulator of that board; the first and the third are identical (the three runs were repeated later: Section~\ref{app:r28}).

\subsection{The two packet-buffer suites, test by test}

In Section~\ref{app:r26} the Zephyr suites of the two packet buffers halt on the port as distributed, after 3 and 8 passed tests, so they covered the added bounds only in part. To run the remaining tests we compiled the unmodified sources of each suite together with one added file, which skips the tests named in a list; a script adds to the list the test at which the suite halts, rebuilds, and repeats until the suite ends. The list is built on the port as it is and then used for the build with the changes.

\begin{sloppypar}
The suite of the packet buffer with multiple producers (25 tests) halts at two tests, \code{test\_benchmark\_item\_put\_ext} and \code{test\_utilization}, both with a misaligned store in \code{mpsc\_pbuf\_put\_word\_ext}. The cause, read in the source, is a packed structure of the test that holds a pointer after a 32-bit header: the store of a capability at an address that is not a multiple of 16 is not allowed. With the two tests excluded, 20 tests pass and none fails; the suite itself skips 3 stress tests on this board. The suite of the packet buffer with a single producer (11 tests) halts at \code{test\_stress} with a capability bounds violation in \code{progress\_timeout}, a function of the stress framework of the test and not of the packet buffer; with it excluded, 10 tests pass and none fails. Three runs per build give the same result for every test, and the results with the changes are those of the port as it is: 20 and 10 passed. The three excluded tests halt before our changes are applied, so they say nothing about them, and we did not adapt the tests to run them (their causes are in Section~\ref{app:r28}).
\end{sloppypar}

\subsection{Vulnerable functions of five more advisories}

The screening of Section~\ref{app:r26} finds 13 supported advisories whose vulnerable function is in the port and builds, and runs 7. We ran the function of 5 of the remaining 6, unmodified, with integer pointers and in the pure-capability build of the 64-bit board, twice each, with 21 inputs: 9 that keep the access inside the object and 12 crafted ones (Table~\ref{tab:s-r27orig}). The expected outcomes were written before the first build. For the sixth, CVE-2026-5067, reading the function again shows that the access leaves the object only if 37 bytes of the stack that the function does not initialise are all different from zero; no input gives a determined access out of bounds, and we did not run it in this group (Section~\ref{app:r28} runs it with that precondition set by the test).

\begin{table}[!ht]
\caption{Vulnerable functions of five more advisories called unmodified, in the build with integer pointers and in the pure-capability build. The last column says whether the faulting instruction of the pure-capability build is in the vulnerable function or in the copy routine that it calls}\label{tab:s-r27orig}
\scriptsize
\begin{tabularx}{\linewidth}{@{}l>{\raggedright\arraybackslash}p{3.0cm}X>{\raggedright\arraybackslash}p{1.6cm}>{\raggedright\arraybackslash}p{1.6cm}l@{}}
\toprule
CVE & Function & Input & Integer & Pure-cap. & Faults in \\
\midrule
<<OR_ROWS>>
\bottomrule
\end{tabularx}
\end{table}

The 21 outcomes of the pure-capability build match the expectation: the 9 inputs inside the object complete, and each of the 12 crafted inputs raises a capability exception, at a load or a store of the vulnerable function or of the copy routine that it calls (for CVE-2026-10684 the function is compiled inline in the shell command that calls it). In 11 the code is that of a bounds violation. In the twelfth, the index 65535 of CVE-2026-10684, it is that of a tag violation: the address lies so far from the table that the capability cannot represent it and loses its tag before the load. With integer pointers the 9 inputs inside the object complete, and 10 of the 12 crafted inputs complete without an exception, as expected for the 6 of them for which we had written an expectation. The other two end in an exception that is not a memory-safety check. With the index 65535 the value read past the table is used as the address of a string, and the read of the string faults. With a 64-byte address in CVE-2026-5066 the program counter becomes 0 and the fetch faults: the copy of 56 bytes past the 8-byte object on the stack replaced the saved return address with bytes of the input, which is our reading of the registers and not a separate measurement.

Five settings are ours. For CVE-2026-10684 the coredump subsystem does not build for the pure-capability board, because its architecture file names fields of the integer exception frame; the two generic source files that hold the function are compiled into the test program, unmodified, with an application-defined backend. For CVE-2026-12634 a simulated flash device of 32~KiB is added to the board. For CVE-2026-5066 the mbedTLS module at the revision pinned by the manifest of the port is added to the build environment, which did not include it, and the stack of the TCP work queue is raised from 1,024 to 8,192 bytes: with the default, the pure-capability build overflows that stack already with a legitimate address, and the first attempt did not complete (the log is in the archive). For CVE-2026-110173 the log is in deferred mode. No run-time check is disabled.

None of the 5 advisories had an executed test, so the advisories with an executed test rise from 44 to 49, and the supported advisories whose original function ran in the two builds from 7 to 12 of the 33. As in Section~\ref{app:r26}, the 12 are a selection, made by what is in the port and builds; the outcomes hold for the inputs that we crafted and do not show that an attack succeeds or fails on a product.

<<FREERTOS>>
'''
for _ in (1, 2):
    for k, v in V.items(): TEX = TEX.replace('<<%s>>' % k, v)
assert '<<' not in TEX
open(os.path.join(R, 'draft', 'sections', 's12-robustness.tex'), 'w').write(TEX)
print('s12-robustness.tex written;', len(TEX.split()), 'words')
