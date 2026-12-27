#!/usr/bin/env python3
"""Builds the inspection register of the 65 positive baseline predictions (R7, task T3).
Inputs: labelled records, free-text inspections (globals_check, objects_check), structured fields and port comparison
(objects_check/registry_*.csv), executions.csv. Output: data/full/inspection.csv and data/full/inspection_variants.csv.
The outcome column has three values: supported, conditional, unresolved."""
import csv, os, collections
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
rd = lambda p: list(csv.DictReader(open(R + '/data/full/' + p)))
rows = rd('classification_224_current.csv'); ref = {r['cve']: r for r in rd('refinement_2026-12-26.csv')}
for o in rows: o['oggetto'], o['cheri'] = o['object_current'], o['rule_label_current']   # canonical current labels, from scripts/current_labels.py
pos = [o for o in rows if o['cheri'] == 'fermata']
free = {}
for r in rd('globals_check_2026-12-27.csv'):
    free[r['cve']] = dict(src_verdict=r['verdict'], object=r['object'], access=r['access'], evidence=r['evidence'], note='')
for r in rd('objects_check_2026-12-27.csv'):
    free[r['cve']] = dict(src_verdict=r['source_verdict'], object=r['object'], access=r['access'], evidence=r['evidence'], note=r['note_on_strict_verdict'], strict=r['strict_verdict'])
st = {r['cve']: r for r in rd('objects_check/registry_globals.csv') + rd('objects_check/registry_stack_heap.csv')}
ex = collections.defaultdict(list)
for r in rd('executions.csv'):
    ex[r['cve']].append(r['test_id'])
OBJ = {'globale': 'global', 'stack': 'stack', 'heap': 'heap', 'slab': 'slab', 'netbuf_heap': 'net_buf, heap-backed pool'}
VEC = {'rete': 'ip', 'radio': 'radio_or_bus', 'thread_utente': 'user_thread', 'periferica': 'peripheral', 'locale': 'local'}
G = {'LEAVES_GLOBAL': 'supported', 'BOTH': 'conditional', 'STAYS_INSIDE': 'conditional', 'UNCLEAR': 'unresolved', 'POOL': 'supported'}
S = {'holds': 'supported', 'depends': 'conditional', 'unresolved': 'unresolved'}
# lines re-read in a second pass, after the model-assisted inspection (R2 round: 4 globals of the final 65; R5 round: 14; R7 round: 5)
REREAD = {'CVE-2026-17051': 'R2', 'CVE-2026-6688': 'R2', 'CVE-2026-108512': 'R2', 'CVE-2026-104377': 'R2',
          'CVE-2026-17054': 'R5', 'CVE-2026-15894': 'R5', 'CVE-2026-12634': 'R5', 'CVE-2026-10666': 'R5', 'CVE-2026-13214': 'R5', 'CVE-2026-18418': 'R5',
          'CVE-2026-10849': 'R5', 'CVE-2026-11809': 'R5', 'CVE-2026-10643': 'R5', 'CVE-2026-112927': 'R5', 'CVE-2026-8718': 'R5', 'CVE-2026-13212': 'R5',
          'CVE-2026-114484': 'R5', 'CVE-2026-12052': 'R5',
          'CVE-2026-5066': 'R7', 'CVE-2026-13478': 'R7', 'CVE-2026-10645': 'R7', 'CVE-2026-13215': 'R7'}
# changes of outcome with respect to R6, with the reason
RECODE = {'CVE-2026-5066': ('supported', 'R6 unresolved: the code of release 4.4.0 is already fixed. In the source of the port (subsys/net/lib/sockets/sockets_tls.c:670-677 and 700-707) '
                            'the pre-fix code is present: peer_addr is a whole local variable of type struct sockaddr and memcpy copies addrlen bytes into it.')}
# R8: outcomes that change under the written rule for variants (audit/VARIANT_RULE.md), after the variants left uninspected in R7 were read
# (data/full/negatives_check/verdict_D_remaining.csv). Value: (outcome, reason).
RECODE_R8 = {
 'CVE-2026-12520': ('conditional', 'R7 supported with one variant not inspected. Variant b (IMSI handler, drivers/modem/hl7800.c:1895-1902) is in scope and has no out-of-bounds access in 4.4.0: '
                    'the length is clamped to 15 before the copy into a 16-byte member. Rule: not every in-scope variant traps.'),
 'CVE-2026-12522': ('conditional', 'R7 supported with one variant not inspected. Variant b (dns_v4_string, 16-byte member of the static iface_ctx) is in scope: an overrun shorter than 64 bytes '
                    'stays inside iface_ctx and does not trap; 64 bytes or more overflow the local temp_addr_str first (variant a).'),
 'CVE-2026-19736': ('conditional', 'R7 unresolved with one variant not inspected. Variant b (callers that pass a member of a larger object, or the system-call path) is in scope for the i.MX RT5xx/RT6xx '
                    'driver: the outcome depends on how much of the enclosing object follows the destination. Variant a (scalar on the stack) traps.'),
 'CVE-2026-95822': ('conditional', 'R7 unresolved although both variants were inspected: on the system-call path the 12-byte over-read stays inside the 24-byte kernel copy, with a kernel-mode caller '
                    'and a standalone 8-byte address it leaves the object. Rule: mixed outcomes of in-scope variants give conditional.'),
 'CVE-2026-18418': ('unresolved', 'R7 conditional with one variant not inspected. Variant b (rpmsg backends, frame in shared memory) is in scope and unresolved: the bounds that the port gives to a '
                    'pointer into the shared-memory region were not read. Rule: an unresolved in-scope variant leaves the advisory unresolved.')}
LIMIT = {
 'stack': 'bounds_probe.log: on the port, local arrays of the sizes tested (1 to 5000 bytes) have a capability of exactly their size. Assumption: the buffer of the advisory is bounded in the same way.',
 'global': 'bounds_probe.log: on the port, static arrays of the sizes tested (1 to 5000 bytes) have a capability of exactly their size. Assumption: the object of the advisory is bounded in the same way; a pointer to a member keeps the bounds of the whole variable.',
 'heap': 'heap_slack.log: on the port the capability of a kernel-heap block has a length rounded up to a multiple of 16 bytes (0 to 15 bytes past the requested size) and with k_malloc starts 16 bytes before the block.',
 'slab': 'heap_slack.log and bounds_probe.log: on the port each slab block has its own capability; blocks of 1024, 2048 and 4096 bytes initialised at run time were measured.',
 'net_buf, heap-backed pool': 'pool program: the data capability of a 64-byte buffer of the heap-backed pool is 96 bytes long; capacity rounded up by the USB buffer allocator.'}
out = []
for o in pos:
    c = o['cve']; f = free[c]; s = st[c]
    outcome = S[f['strict']] if 'strict' in f else ('supported' if c == 'CVE-2026-13215' else G[f['src_verdict']])
    r6 = outcome; reason = f['note']
    if c in RECODE:
        outcome, reason = RECODE[c]
    r7 = outcome
    if c in RECODE_R8:
        outcome, reason = RECODE_R8[c]
    obj = OBJ[o['oggetto']]
    if not reason:
        reason = {'supported': 'the buffer is the whole variable or allocation, or the access is longer than any rounding',
                  'conditional': 'the buffer is part of a larger variable or allocation: an access that leaves the buffer stays within the bounds up to slack_after bytes',
                  'unresolved': 'the declaration or the allocation could not be read, or the outcome depends on bounds that were not inspected'}[outcome]
    port = s['port_file'] + ' / ' + s['port_decl']
    out.append(collections.OrderedDict(
        ghsa=o.get('ghsa') or o.get('id') or '', cve=c, vector=VEC[o['vettore']], baseline_object=obj, baseline_outcome='positive',
        inspected_release='port (4.1 based)' if c in RECODE else '4.4.0', file=s['file_a'], line=s['decl_line_a'], code_in_port=port,
        allocator=s['allocator'], logical_object=s['logical_object'], logical_size=s['logical_size'], container=s['container'], container_size=s['container_size'],
        requested_size=s.get('requested_size', ''), slack_after=s['slack_after'], access_kind=s['access_kind'], access_direction=s['access_direction'],
        documented_range=s['documented_range'], effective_limit_evidence=LIMIT[obj], inspection_outcome=outcome, reason=reason,
        source_note=f['object'][:600], access_note=f['access'][:600], cited_statement=f['evidence'][:400],
        lines_reread=REREAD.get(c, ''), execution_ref=' '.join(ex.get(c, [])), outcome_R6=r6, outcome_R7=r7, flag_structuring_pass=s['flag']))
assert len(out) == 65
w = csv.DictWriter(open(R + '/data/full/inspection.csv', 'w', newline=''), fieldnames=list(out[0].keys()), quoting=csv.QUOTE_ALL); w.writeheader(); w.writerows(out)
VAR = [
 ('CVE-2026-76788', 'a', 'keypad reply: copy into a member of a union, 8 bytes of the union follow', 'conditional'),
 ('CVE-2026-76788', 'b', 'raw reply: the buffer is the last member; tail padding of about 12 bytes with 16-byte capabilities (computed)', 'conditional'),
 ('CVE-2026-12520', 'a', 'response buffers: whole local variables', 'supported'),
 ('CVE-2026-12520', 'b', 'IMSI handler: 16-byte member of the static iface_ctx; length clamped to 15 before the copy (read in R8)', 'no out-of-bounds access'),
 ('CVE-2026-12522', 'a', 'temp_addr_str[64]: whole local variable', 'supported'),
 ('CVE-2026-12522', 'b', 'dns_v4_string: 16-byte member of the static iface_ctx; an overrun below 64 bytes stays inside the variable (read in R8)', 'access stays within the bounds'),
 ('CVE-2026-95822', 'a', 'system-call path: 12-byte over-read stays inside the 24-byte kernel copy', 'access stays within the bounds'),
 ('CVE-2026-95822', 'b', 'kernel-mode caller with a standalone 8-byte address: the read leaves it', 'supported'),
 ('CVE-2026-19736', 'a', 'in-tree callers with a scalar on the stack', 'supported'),
 ('CVE-2026-19736', 'b', 'callers that pass a member of a larger object, and the system-call path (read in R8)', 'conditional'),
 ('CVE-2026-82961', 'a', 'STM32 driver: callback array is the sole member of the variable', 'conditional'),
 ('CVE-2026-82961', 'b', 'ITE driver: array inside a configuration structure', 'conditional'),
 ('CVE-2026-114484', 'a', 'index past i_block[15], member of the inode structure stored in the slab block', 'conditional'),
 ('CVE-2026-114484', 'b', 'inode-bitmap over-read on a whole slab block', 'supported'),
 ('CVE-2026-10678', 'a', 'write past the packet buffer of libmctp (library not in the tree)', 'unresolved'),
 ('CVE-2026-10678', 'b', 'write through a NULL packet pointer', 'not a dynamic object'),
 ('CVE-2026-18418', 'a', 'icmsg backend: frame inside a 128-byte local read buffer, 84 bytes follow in the sample configuration', 'conditional'),
 ('CVE-2026-18418', 'b', 'rpmsg backends: frame in shared memory; bounds of the shared-memory pointer on the port not read (read in R8)', 'unresolved'),
 ('CVE-2026-14368', 'a', 'default configuration, one security instance: no bytes follow the buffer', 'supported'),
 ('CVE-2026-14368', 'b', 'two or more instances: 255 bytes of the next instance follow the first', 'conditional'),
 ('CVE-2026-6688', 'a', 'long file names enabled: the copy leaves the buffer', 'supported'),
 ('CVE-2026-6688', 'b', 'MAX_FILE_NAME of 12 (FAT without long names): no overflow', 'no out-of-bounds access'),
]
w = csv.writer(open(R + '/data/full/inspection_variants.csv', 'w', newline=''), quoting=csv.QUOTE_ALL)
w.writerow(['cve', 'variant', 'description', 'outcome_of_variant', 'outcome_recorded_for_the_advisory'])
rec = {r['cve']: r['inspection_outcome'] for r in out}
for c, v, d, oc in VAR:
    w.writerow([c, v, d, oc, rec[c]])
def rule(vs):
    vs = [v for v in vs if v != 'not a dynamic object']
    if any(v in ('unresolved', 'not inspected') for v in vs): return 'unresolved'
    return 'supported' if all(v == 'supported' for v in vs) else 'conditional'
byc = collections.defaultdict(list)
for c, v, d, oc in VAR: byc[c].append(oc)
bad = [(c, vs, rec[c]) for c, vs in byc.items() if rule(vs) != rec[c]]
assert not bad, ('variant rule violated', bad)
cnt = collections.Counter((r['baseline_object'], r['inspection_outcome']) for r in out)
print(sorted(cnt.items())); print(collections.Counter(r['inspection_outcome'] for r in out))
print('reread', sum(1 for r in out if r['lines_reread']), collections.Counter(r['inspection_outcome'] for r in out if r['lines_reread']))
print('executed', [(r['cve'], r['inspection_outcome'], r['execution_ref']) for r in out if r['execution_ref']])
print('reread and executed', [r['cve'] for r in out if r['lines_reread'] and r['execution_ref']])
print('port', collections.Counter(r['code_in_port'].split(' / ')[1].split(':')[0] for r in out))
print('transitions R6->R7', [(r['cve'], r['outcome_R6'], r['outcome_R7']) for r in out if r['outcome_R6'] != r['outcome_R7']])
print('transitions R7->R8', [(r['cve'], r['vector'], r['baseline_object'], r['outcome_R7'], r['inspection_outcome']) for r in out if r['outcome_R7'] != r['inspection_outcome']])
print('flags', [(r['cve'], r['flag_structuring_pass'][:90]) for r in out if r['flag_structuring_pass']])
