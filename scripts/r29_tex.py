#!/usr/bin/env python3
"""R29: writes draft/sections/s14-baselines.tex (extended report, Section S9) from the tables of scripts/r29_tables.py
and from data/presence_all.json. Run scripts/r29_tables.py first."""
import csv, json, os, collections
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T = R + '/data/full/tests/'
def rd(n): return list(csv.DictReader(open(T + n, encoding='utf-8')))
def esc(s): return s.replace('_', '\\_').replace('%', '\\%').replace('&', '\\&')
h = lambda v: v.split('(')[0]

# ---- presence
P = json.load(open(R + '/data/presence_all.json'))
cls = {r['cve']: r for r in csv.DictReader(open(R + '/data/full/classification_224_current.csv', encoding='utf-8'))}
V = ['vulnerable', 'fixed', 'file-missing', 'unclear']
VN = {'vulnerable': 'Vulnerable lines present', 'fixed': 'Fix present', 'file-missing': 'File absent', 'unclear': 'No verdict'}
cnt = {t: collections.Counter(h(o['res'].get(t, '?')) for o in P) for t in ('cheri41', 'v4.4.0', 'v4.5.0')}
assert all(sum(cnt[t][v] for v in V) == len(P) for t in cnt), cnt
prs = len(set(o['pr'] for o in P)) if 'pr' in P[0] else None
by = collections.Counter((h(o['res']['cheri41']), cls[o['cve']]['rule_outcome_current']) for o in P)
RO = ['stopped', 'not_stopped', 'undetermined', 'separate', 'scenario']
tot_rule = collections.Counter(r['rule_outcome_current'] for r in cls.values())
pres_rows = ''.join('%s & %d & %d & %d \\\\\n' % (VN[v], cnt['cheri41'][v], cnt['v4.4.0'][v], cnt['v4.5.0'][v]) for v in V)
rule_rows = ''.join('%s & %s & %d \\\\\n' % (VN[v], ' & '.join(str(by[(v, r)]) for r in RO), sum(by[(v, r)] for r in RO)) for v in V)
rule_rows += '\\midrule\nAdvisories with a named fix & %s & %d \\\\\nCorpus & %s & %d \\\\\n' % (
    ' & '.join(str(sum(by[(v, r)] for v in V)) for r in RO), len(P), ' & '.join(str(tot_rule[r]) for r in RO), len(cls))
vs, vt = by[('vulnerable', 'stopped')], cnt['cheri41']['vulnerable']
insp = {r['cve']: r for r in csv.DictReader(open(R + '/data/full/inspection.csv', encoding='utf-8'))}
ik = [k for k in list(insp.values())[0].keys()]
okey = [k for k in ik if k in ('outcome', 'inspection_outcome', 'esito', 'verdict')]

# ---- sub-object
SA = rd('subobject_advisories_R29.csv'); SC = {r['id']: r for r in rd('subobject_R29.csv')}
ST = rd('subobject_statements_R29.csv')
def t(v): return 'trap' if v == 'TRAP' else 'no'
so_rows = ''
for r in SA:
    a = SC[r['case_outside']]
    so_rows += '%s & %s & %s & %s & %s & %s \\\\\n' % (r['cve'], esc(a['access']), t(r['outside_default']), t(r['outside_subobject_safe']),
                                                     t(r['control_subobject_safe']), t(r['control_aggressive']))
n_def = sum(1 for r in SA if r['outside_default'] == 'TRAP'); n_safe = sum(1 for r in SA if r['outside_subobject_safe'] == 'TRAP')
c_safe = sum(1 for r in SA if r['control_subobject_safe'] == 'TRAP'); c_agg = sum(1 for r in SA if r['control_aggressive'] == 'TRAP')
st_def = sum(1 for r in ST if r['conservative'] == 'TRAP'); st_safe = sum(1 for r in ST if r['subobject-safe'] == 'TRAP')
assert (n_def, n_safe, c_safe, c_agg, st_def, st_safe) == (1, 12, 1, 3, 17, 20)

# ---- hardening
HA = rd('hardening_advisories_R29.csv'); HC = rd('hardening_R29.csv'); CO = {r['hardening']: r for r in rd('hardening_cost_R29.csv')}
hc = collections.Counter(r['with_hardening'] for r in HA)
assert sum(1 for c in HC if c['as_expected'] == 'yes') == 37 and [c['id'] for c in HC if c['as_expected'] == 'no'] == ['r25-26', 'r25-27', 'r25-28']
assert hc == {'stopped': 5, 'moved to address zero': 2, 'reduced': 1, 'one of two accesses stopped': 1, 'not stopped': 10}, hc
SHORT = {'stopped at every documented length': 'every length', 'stopped only beyond a length': 'beyond a length', 'unchanged': 'unchanged',
         'buffer write stopped, another access not executed or dependent on a size not computed': 'buffer write'}
def cells(c):
    f = lambda k: '%s/%s' % (c['off_' + k], c['on_' + k])
    return f
ha_rows = ''
for r in HA:
    cs = [c for c in HC if c['cve'] == r['cve']]
    wo = ', '.join('%s\\,$\\to$\\,%s' % (int(c['off_written_outside']) + int(c['off_read_past_data']) + int(c['off_read_outside']) + int(c['off_header_outside']),
                                       int(c['on_written_outside']) + int(c['on_read_past_data']) + int(c['on_read_outside']) + int(c['on_header_outside'])) for c in cs)
    nz = ', '.join(str(int(c['on_written_at_null']) + int(c['on_read_at_null'])) for c in cs)
    ha_rows += '%s & %s & %s & %s & %s & %s \\\\\n' % (r['cve'], esc(', '.join(sorted(set(c['form'] for c in cs)))), wo, nz, r['with_hardening'], SHORT[r['with_per_buffer_bounds_R25']])
a, b = CO['off'], CO['on']
pc = lambda k: '%.1f' % (100.0 * (int(b[k]) - int(a[k])) / int(a[k]))
ins = lambda k: '%.0f' % ((int(b[k]) - int(a[k])) * (1e9 / int(a['hz'])) / (1 << int(a['icount_shift'])) / int(a['iterations']))
fmt = lambda s: '{:,}'.format(int(s))

# ---- RISC-V
RV = {(r['board'], r['variant']): r for r in rd('riscv_R29.csv')}
rv_rows = ''
for w in ('64', '32'):
    cap = RV[('qemu_riscv%scheri_zcheripurecap' % w, 'base')]
    for v, nm in (('base', 'as in the article'), ('noc', 'no compressed instructions'), ('noc_word', 'no compressed instructions, word-sized \\code{memcpy}')):
        s = RV[('qemu_riscv%scheri' % w, v)]
        ic, isd = int(cap['text']) + int(cap['data']), int(s['text']) + int(s['data'])
        rc, rs = int(cap['data']) + int(cap['bss']), int(s['data']) + int(s['bss'])
        rv_rows += '%s-bit, %s & %s & +%.0f\\%% & +%.0f\\%% & %s \\\\\n' % (w, nm, fmt(s['text']), 100.0 * (ic - isd) / isd, 100.0 * (rc - rs) / rs,
            ' & '.join('%.2f\\x' % (int(cap[k]) / float(s[k])) for k in ('c_library', 'loops', 'list', 'kernel_objects', 'switches')))
    if w == '64': rv_rows += '\\midrule\n'

TEX = r"""\section{Presence of the vulnerable code in the port, sub-object bounds, the software hardening of the buffer library and the RISC-V comparison without compressed instructions}\label{app:r29}

This section reports a fifth group of runs, made on 28 December 2026 after those of Section~\ref{app:r28}. They answer four questions that the earlier sections left open: how much of the vulnerable code of the corpus is in the tree of the port; what the sub-object bounds of the compiler change; what the software hardening of the buffer library that Zephyr added after release 4.5.0 stops and costs; and how much of the RISC-V comparison of the article is due to compressed instructions and to the copy routine. The archive holds the programs, the scripts, the logs and the tables (\code{data/full/tests/*\_R29.csv}); \code{experiments\_R29.csv} lists what we planned and what we executed. The expected outcomes of the two test programs were written before their first run (\code{expectations\_R29.csv}, \code{expectations\_hardening\_R29.csv}, with their SHA-256 digests). The authors compared by hand the outcomes reported in this section with the logs and confirm them.

\subsection{Presence of the vulnerable code in three trees}

Section~\ref{sec:rules} compares a sample of 40 advisories with the tree of the port. Here the comparison covers every advisory of the corpus that names the pull request of its fix on the main branch: """ + str(len(P)) + r""" of the 224. For each we download the diff of the pull request and compare its lines with the files of three trees: the port (tag \code{collab-cheri-v0.5.0}), release 4.4.0 and release 4.5.0. The verdict is automatic and textual, with the thresholds of that sample: the fix is present if at least 70\% of the added lines occur in the file; the vulnerable lines are present if at most 30\% of the added lines and at least half of the removed lines occur; the file is absent if the tree has none of the files of the diff; otherwise there is no verdict. A fix that only adds lines gives no removed line to look for, and a short added line can occur elsewhere in a file, so a verdict is not a proof that the defect can be reached.

\begin{table}[!ht]
\caption{Automatic comparison of the fix of """ + str(len(P)) + r""" advisories with three source trees}\label{tab:s-r29presence}
\small
\begin{tabularx}{\linewidth}{@{}Xrrr@{}}
\toprule
Verdict & Port & Release 4.4.0 & Release 4.5.0 \\
\midrule
""" + pres_rows + r"""\bottomrule
\end{tabularx}
\end{table}

\begin{table}[!ht]
\caption{Verdict for the tree of the port by outcome of the rules}\label{tab:s-r29presrule}
\small
\begin{tabularx}{\linewidth}{@{}Xrrrrrr@{}}
\toprule
Verdict for the port & Stopped & Not stopped & Undetermined & Separate & Scenario & Total \\
\midrule
""" + rule_rows + r"""\bottomrule
\end{tabularx}
\end{table}

The vulnerable lines are in the port for """ + str(vt) + r""" advisories, and the rules predict that the access is stopped for """ + str(vs) + r""" of them (""" + '%.0f' % (100.0 * vs / vt) + r"""\%); over the whole corpus the share is 65 of 224 (29\%). The estimate of the article therefore does not depend on which advisories the port contains. The 29 advisories of the earlier sample that belong to the corpus receive the same verdict as before, as expected, since the method is the same. In release 4.5.0 the fix is present for """ + str(cnt['v4.5.0']['fixed']) + r""" advisories.

\subsection{Sub-object bounds}

The CHERI compiler can narrow the capability that the address of a member of a structure produces to the member itself, with the option \code{-cheri-bounds}; its values are \code{conservative} (the default, which the port uses), \code{subobject-safe}, \code{aggressive} and \code{very-aggressive}. We ran three tests on the pure-capability 64-bit board, each image twice.

First, the 25 statements of Section~\ref{app:cases}, with the option on the application only: """ + str(st_def) + r""" raise a capability exception with the default and """ + str(st_safe) + r""" with each of the other three values. The three statements that change are two accesses inside a union (CVE-2026-76788) and a read past a member (CVE-2026-13480).

Second, a program with 26 cases for the 13 advisories whose object is a member of a structure (Table~\ref{tab:s-r29sub}). Each structure is declared in the program with the overflowed member and its neighbours as in release 4.4.0 and stand-in members elsewhere; the vulnerable functions are not built. Each advisory has the documented access and a control that stays inside the member. For CVE-2026-13480 and CVE-2026-12363 the source of the affected library is not in our workspace and the geometry comes from the advisory; the model of CVE-2026-10641 has three one-byte members before the table where release 4.4.0 has five; CVE-2026-1679 is already fixed in release 4.4.0 on the path we model, and the case reproduces the copy before the fix. With the default bounds the access outside the member raises an exception for """ + str(n_def) + r""" advisory of 13, where the member is the last of its object; with \code{subobject-safe} for """ + str(n_safe) + r""". The one that still completes is the timestamp of a PTP message (CVE-2026-13481): the message is a union of the headers with a buffer of 1,500 bytes, the access goes through a flexible array member of one header, and the compiler leaves that pointer with the bounds of the whole message. The 24 expectations that were definite are met; the other two cases had been left open.

\begin{table}[!ht]
\caption{The 13 advisories whose object is a member of a structure, on the pure-capability 64-bit board: outcome of the documented access with the default bounds and with \code{subobject-safe}, and of the control inside the member with \code{subobject-safe} and \code{aggressive}}\label{tab:s-r29sub}
\scriptsize
\begin{tabularx}{\linewidth}{@{}lXrrrr@{}}
\toprule
 & & \multicolumn{2}{c}{Documented access} & \multicolumn{2}{c}{Control} \\
Advisory & Access & default & safe & safe & aggr. \\
\midrule
""" + so_rows + r"""\bottomrule
\end{tabularx}
\end{table}

The controls show the price. With \code{subobject-safe} """ + str(c_safe) + r""" control of 13 raises an exception: the Bluetooth hands-free parser receives a pointer to one member and reaches the enclosing structure with \code{CONTAINER\_OF}, which the narrowed capability no longer allows, so the correct store at index 19 traps as the store at index 20 does. With \code{aggressive} and \code{very-aggressive} """ + str(c_agg) + r""" controls trap: the address of an array element is narrowed to the element, and a correct copy that starts at that address fails. In three cases the counters of the default build read zero although the access completes: the bytes past the PTP buffer are written back with the value they had, and the bytes past the buffers of CVE-2026-1679 and CVE-2026-10641 fall in padding.

Third, the statement program with the option on every file of the image, kernel included (96 compile commands), for \code{subobject-safe} and for \code{aggressive}: both images build, and neither prints a line in two runs of 40 seconds. We did not diagnose where they stop. Sub-object bounds therefore cannot be switched on for the port as it is: the kernel and the hands-free parser use \code{CONTAINER\_OF}, and each use needs an annotation or a change.

\subsection{The software hardening of the buffer library}

Release 4.5.0 of Zephyr adds the option \code{CONFIG\_NET\_BUF\_HARDENING}, off by default. With it, the helpers of the buffer library that add, push, pull or remove bytes check the request against the space of the buffer in every build, not only when assertions are on. A rejected helper returns a null pointer, or zero, and leaves the buffer unchanged; it does not stop the system, and the documentation of the option notes that the caller cannot always tell. The checks are in the helpers: an access through the data pointer of a buffer does not pass through them.

We built two programs on the main branch of Zephyr at commit \code{2639447b} (version 4.5.99, 28 December 2026), for a Cortex-M3 board in emulation (\code{mps2/an385}), without and with the option, and ran each image three times with identical output. The tree is outside our west workspace, so the builds call \code{cmake} and \code{ninja} with the two CMSIS modules of the workspace of release 4.4.0.

The first program repeats the 40 accesses of the 19 conditional fixed-pool advisories of Section~\ref{app:r25}, with the same buffer sizes and lengths. Nothing traps on this board, so each case counts the bytes written or read outside the buffer, the bytes read past the received data, and the bytes written or read in the first 512 bytes of memory. The operation of each case has the form of the statement that a reading of the source of release 4.4.0 cites for the advisory, including whether the caller uses the value that the helper returns (\code{hardening\_reading\_R29.md}; the reading was model-assisted, and we checked that each of its 41 quoted statements occurs in the cited file). Three forms are models of a loop; the vulnerable callers are not built. Table~\ref{tab:s-r29hard} gives the result by advisory.

\begin{table}[!ht]
\caption{The 19 conditional fixed-pool advisories on a Cortex-M3 build with \code{CONFIG\_NET\_BUF\_HARDENING}: bytes accessed out of bounds without and with the option in each case, bytes accessed near address zero with the option, result, and result of per-buffer bounds on the port (Section~\ref{app:r25})}\label{tab:s-r29hard}
\scriptsize
\begin{tabularx}{\linewidth}{@{}llXrll@{}}
\toprule
Advisory & Form & Out of bounds, off\,$\to$\,on & Near zero & With hardening & Per-buffer bounds \\
\midrule
""" + ha_rows + r"""\bottomrule
\end{tabularx}
\end{table}

The option removes the out-of-bounds access of """ + str(hc['stopped']) + r""" advisories: the helper rejects the request and nothing else is accessed. In """ + str(hc['moved to address zero']) + r""" the helper rejects the request and the caller writes through the null result, so the bytes that went past the buffer now go to address zero, which on this board is writable and holds the vector table. In one (CVE-2026-1678) a terminator of one byte is still written past a full buffer, and in one (CVE-2026-19673) one of the two accesses is direct. The other """ + str(hc['not stopped']) + r""" are not stopped: in eight the access does not go through a request that a helper checks, and in two (CVE-2026-10680, CVE-2026-18747) the rejected helper leaves a length that the following reads still use. Of the 40 results, 37 are those of the classification written before the runs. The other three differ in detail and not in the conclusion: in one case of CVE-2026-10680 the reads through the null result are followed by reads past the received data, and in two cases of CVE-2026-18747 the rejected helper shortens the read by one byte. Per-buffer bounds on the port stop eight of the 19 at every documented length; four advisories are stopped by both mechanisms. The two act at different points: the hardening also rejects a request that stays inside the slot but exceeds the space left, which the bounds allow, and the bounds also stop a direct access that leaves the slot, which the hardening does not see. The hardening rejects silently, while a capability exception is visible.

The second program has the three phases of the cost comparison of Table~\ref{tab:boundscost}, on the same Cortex-M3 board: 2,000 allocations and releases; 2,000 sequences of reserve, append of 32 bytes, push, pull and read on a fresh buffer; 2,000 appends on one buffer. The option adds """ + str(int(b['text']) - int(a['text'])) + r""" bytes of code (""" + fmt(a['text']) + r""" to """ + fmt(b['text']) + r"""). The allocation phase executes the same number of instructions; the sequence executes """ + pc('sequence_cycles') + r"""\% more (""" + ins('sequence_cycles') + r""" instructions per sequence) and the appends """ + pc('data_path_cycles') + r"""\% more (""" + ins('data_path_cycles') + r""" per append). These are instructions counted by the emulator on a program that does nothing but buffer operations; they are not time on hardware and not the cost for an application.

\subsection{The RISC-V comparison without compressed instructions}

The standard build of Table~\ref{tab:riscv} is compiled for \code{rv64imac} or \code{rv32imac}, with compressed instructions, and its \code{memcpy} is the size-optimised byte loop of the minimal C library (26 bytes). The pure-capability build is compiled without compressed instructions and its \code{memcpy} copies capability-sized units (184 bytes). We rebuilt the standard image twice more: without compressed instructions (\code{-march=rv64ima} or \code{rv32ima} appended to the compiler, assembler and linker flags), and also with the word-sized \code{memcpy} of the library (\code{CONFIG\_MINIMAL\_LIBC\_OPTIMIZE\_STRING\_FOR\_SIZE=n}). Each image ran three times with identical output; the first row of each width repeats Table~\ref{tab:riscv}.

\begin{table}[!ht]
\caption{Cost of the pure-capability build relative to three variants of the standard build; columns as in Table~\ref{tab:riscv}, plus the code and read-only bytes of the standard image}\label{tab:s-r29riscv}
\scriptsize
\begin{tabularx}{\linewidth}{@{}Xrrrrrrrr@{}}
\toprule
Standard build & Text & Image & RAM & C library & Loops & List & Kernel obj. & Switches \\
\midrule
""" + rv_rows + r"""\bottomrule
\end{tabularx}
\end{table}

Compressed instructions account for 44 of the 241 points of image overhead on the 64-bit board and for 49 of the 179 on the 32-bit board; they do not change the instruction counts. The copy routine accounts for the C-library column: with a word-sized copy in the standard build the ratio moves from 0.68 to 0.97 and from 0.71 to 0.94. The pure-capability target also enables the floating-point extensions F and D, which we did not change; the benchmark has no floating-point code.
"""
open(os.path.join(R, 'draft', 'sections', 's14-baselines.tex'), 'w').write(TEX)
print('s14-baselines.tex written;', len(TEX.split()), 'words')
