#!/usr/bin/env python3
"""Scoring of the human audit (R10, revised in R11 and R12). For the coordinator; needs the key, which the raters must not see.

Usage:  python3 -I scripts/score_audit.py <field> <rater_A.csv> <rater_B.csv> [option=value ...]
  field      sheet 1: primary_class | user_mode_only | context | vector
             sheet 2: outcome | object_category | net_buf_pool | rule_outcome
             sheet 2, documentary questions: code_present_in_zephyr | declaration_present_in_port | code_in_scope | bounds_readable
             (the study recorded no value per advisory for these four: only the agreement of the two raters is reported)
             rule_outcome is not a column of the sheet: it is the baseline rule of the paper applied to the rater's
             object_category and net_buf_pool (stopped, not_stopped, undetermined); see audit/MAPPING.md
  design=    full (default: 224 advisories for sheet 1, 117 for sheet 2) | reduced (sheets 1 and 2 of audit/reduced/)
             | user_mode_check (sheet 3 of audit/reduced/, field user_mode_only only; group= all | labelled_yes | control)
  group=     all (default) | random | targeted     only with the reduced design; giving group= selects the reduced design.
             The two groups overlap and are reported apart; they are never pooled or averaged.
  positive=  a value of the field: prints the positive agreement 2a/(2a+b+c) on it (for a rare value)
  key=, membership=   paths; default audit/key_do_not_open/ next to scripts/
  json=      also write the report to this file

Before any score the two files are checked against the list of expected identifiers: a duplicate, a missing or an
unexpected identifier, or a value that the protocol does not allow stops the run with exit code 2. An empty cell is
"not rated": it is counted and reported per rater, never replaced by a value. With no rated pair the agreement is
not defined. It never fills in a rating.

R11. The final outcome of sheet 2 is one of five values; "mixed" is accepted for context, vector and object category only.
Every report states the coverage of the group for the field: none, partial or complete, per rater and for the pair, and
how many rated rows lack the documentary evidence that the protocol asks for. "complete" describes the files received;
it certifies no validation, which is the authors' statement after arbitration.

R12. Sheet 1 also asks the primary class and whether the defect exists only with user mode. A rated row of sheet 2 needs the
release read, the file and line and the quoted evidence, whatever field is scored. A sheet 2 file in which a row has a
net_buf object with the pool "not_applicable", or another object with a kind of pool, is refused (exit code 2). The values
unknown, unresolved and undetermined are ratings, not empty cells; the report counts them per rater."""
import csv, json, os, sys, collections
HERE = os.path.dirname(os.path.abspath(__file__)); AUD = os.path.join(HERE, '..', 'audit', 'key_do_not_open')
YNU = ['yes', 'no', 'unknown']
ALLOWED = {'primary_class': ['spatial', 'temporal', 'null_dereference', 'user_pointer', 'type_confusion', 'uninitialised', 'other', 'unknown', 'mixed'],
           'user_mode_only': YNU,
           'code_present_in_zephyr': YNU, 'declaration_present_in_port': YNU, 'code_in_scope': YNU, 'bounds_readable': YNU,
           'context': ['supervisor', 'interrupt_or_peripheral', 'user_thread_candidate', 'unknown', 'mixed'],
           'vector': ['ip', 'radio_or_bus', 'user_thread', 'peripheral', 'local', 'unknown', 'mixed'],
           'outcome': ['supported', 'conditional', 'within_bounds', 'no_faulty_access', 'unresolved'],
           'object_category': ['stack', 'heap', 'slab', 'net_buf', 'other_pool', 'global', 'sub_object', 'hardware', 'undetermined', 'mixed'],
           'net_buf_pool': ['fixed', 'variable_or_heap', 'not_applicable', 'unknown'],
           'rule_outcome': ['stopped', 'not_stopped', 'undetermined']}
DOC_FIELDS = ('code_present_in_zephyr', 'declaration_present_in_port', 'code_in_scope', 'bounds_readable')   # no value of the study: raters only
SHEET2_FIELDS = ('outcome', 'object_category', 'net_buf_pool', 'rule_outcome') + DOC_FIELDS
UNKNOWN_VALUES = ('unknown', 'unresolved', 'undetermined')     # ratings that document missing evidence; never treated as empty cells
# columns that must carry documentary evidence when the field is rated (RATER_INSTRUCTIONS.md)
SHEET2_EVIDENCE = ['release_read', 'file_and_line', 'evidence']
EVIDENCE = {'primary_class': ['evidence_for_class'], 'user_mode_only': ['evidence_for_user_mode_only'],
            'context': ['evidence_for_context'], 'vector': ['evidence_for_vector']}
EVIDENCE.update({f: SHEET2_EVIDENCE for f in SHEET2_FIELDS})
def rule_outcome(obj, pool):
    """Baseline rule of the paper from the object category and, for net_buf, the kind of pool. '' if not rated."""
    if not obj or (obj == 'net_buf' and not pool): return ''
    if obj in ('stack', 'heap', 'slab', 'global'): return 'stopped'
    if obj in ('sub_object', 'hardware'): return 'not_stopped'
    if obj == 'net_buf': return {'fixed': 'not_stopped', 'variable_or_heap': 'stopped'}.get(pool, 'undetermined')
    return 'undetermined'      # other_pool, undetermined, mixed
class AuditError(Exception): pass
def read_rows(path):
    with open(path, newline='') as f: return list(csv.DictReader(f))
def expected_ids(field, design, group, key, membership):
    """Identifiers that the two sheets must contain, and the subset to score for the group."""
    if design == 'full':
        ids = [r['ghsa'] for r in key if field not in SHEET2_FIELDS or r['outcome']]; return ids, ids
    if design == 'user_mode_check':
        ids = [r['ghsa'] for r in membership if r.get('in_sheet3') == '1']
        return ids, (ids if group == 'all' else [r['ghsa'] for r in membership if r.get('in_sheet3') == '1' and r['sheet3_group'] == group])
    sheet = 'in_sheet2' if field in SHEET2_FIELDS else 'in_sheet1'; rnd = 'random_sheet2' if field in SHEET2_FIELDS else 'random_sheet1'
    ids = [r['ghsa'] for r in membership if r[sheet] == '1']
    sub = ids if group == 'all' else [r['ghsa'] for r in membership if r[sheet] == '1' and r[rnd if group == 'random' else 'targeted'] == '1']
    return ids, sub
def load_sheet(path, field, expected, name):
    """Returns ({id: value or ''}, {id: True if a rated row lacks evidence}, [evidence columns absent from the file]).
    Raises AuditError with every problem found."""
    rows = read_rows(path); problems = []; cols = ['object_category', 'net_buf_pool'] if field == 'rule_outcome' else [field]
    if not rows or 'ghsa' not in rows[0] or any(c not in rows[0] for c in cols): raise AuditError('%s: column ghsa or %s is missing' % (name, ', '.join(cols)))
    seen = collections.Counter(r['ghsa'] for r in rows)
    dup = sorted(i for i, n in seen.items() if n > 1); miss = sorted(set(expected) - set(seen)); extra = sorted(set(seen) - set(expected))
    if dup: problems.append('%s: duplicated identifiers: %s' % (name, ', '.join(dup)))
    if miss: problems.append('%s: missing identifiers (%d): %s' % (name, len(miss), ', '.join(miss[:10])))
    if extra: problems.append('%s: unexpected identifiers (%d): %s' % (name, len(extra), ', '.join(extra[:10])))
    ev_cols = [c for c in EVIDENCE[field] if c in rows[0]]; ev_absent = [c for c in EVIDENCE[field] if c not in rows[0]]
    out = {}; noev = {}; pair = 'object_category' in rows[0] and 'net_buf_pool' in rows[0]
    for r in rows:
        vals = {c: r[c].strip().lower() for c in cols}
        if pair:     # R12: object and kind of pool must be coherent in every row of a sheet 2, whatever field is scored
            o, q = r['object_category'].strip().lower(), r['net_buf_pool'].strip().lower()
            if o == 'net_buf' and q == 'not_applicable': problems.append('%s: %s has a net_buf object and the pool "not_applicable"' % (name, r['ghsa']))
            elif o and o not in ('net_buf', 'mixed') and q and q != 'not_applicable': problems.append('%s: %s has the object "%s", which is not a net_buf, and the pool "%s"' % (name, r['ghsa'], o, q))
        for c, v in vals.items():
            if v == 'mixed' and c == 'outcome': problems.append('%s: %s has the outcome "mixed", which is not a final outcome: apply OUTCOME_RULE.md to the variants' % (name, r['ghsa']))
            elif v and v not in ALLOWED[c]: problems.append('%s: %s has the value "%s", not allowed for %s' % (name, r['ghsa'], v, c))
        v = rule_outcome(vals['object_category'], vals['net_buf_pool']) if field == 'rule_outcome' else vals[field]
        out[r['ghsa']] = v
        if v and any(not r[c].strip() for c in ev_cols): noev[r['ghsa']] = True
    if problems: raise AuditError('\n'.join(problems))
    return out, noev, ev_absent
def coverage(n_rated, n_group): return 'none' if n_rated == 0 else ('complete' if n_rated == n_group else 'partial')
def agreement(x, y, ids, positive=None):
    """Agreement of two ratings over the identifiers that both rated. Nothing is imputed."""
    both = [i for i in ids if x.get(i) and y.get(i)]; n = len(both); m = collections.Counter((x[i], y[i]) for i in both)
    res = dict(n=n, matrix={'%s|%s' % k: v for k, v in sorted(m.items())}, raw_agreement=None, kappa=None)
    if n:
        cats = sorted({a for a, _ in m} | {b for _, b in m}); po = sum(m[(c, c)] for c in cats) / n
        pe = sum((sum(m[(c, d)] for d in cats) / n) * (sum(m[(d, c)] for d in cats) / n) for c in cats)
        res['raw_agreement'] = po; res['kappa'] = (po - pe) / (1 - pe) if pe < 1 else None
    if positive is not None:
        a = m.get((positive, positive), 0); b = sum(v for (p, q), v in m.items() if (p == positive) != (q == positive))
        res['positive_value'] = positive; res['positive_pairs'] = [2 * a, 2 * a + b]; res['positive_agreement'] = (2 * a / (2 * a + b)) if (2 * a + b) else None
    return res
def score(field, file_a, file_b, design='full', group='all', positive=None, key_path=None, membership_path=None):
    if field not in ALLOWED: raise AuditError('field must be one of ' + ', '.join(ALLOWED))
    if positive is not None and positive not in ALLOWED[field]: raise AuditError('positive=%s is not a value of %s' % (positive, field))
    key = read_rows(key_path or os.path.join(AUD, 'key.csv'))
    membership = read_rows(membership_path or os.path.join(AUD, 'sample_membership.csv')) if design != 'full' else []
    expected, sub = expected_ids(field, design, group, key, membership)
    errs = []; sheets = {}
    for name, path in (('A', file_a), ('B', file_b)):
        try: sheets[name] = load_sheet(path, field, expected, 'rater ' + name)
        except AuditError as e: errs.append(str(e))
    if errs: raise AuditError('\n'.join(errs))
    (A, noevA, absA), (B, noevB, absB) = sheets['A'], sheets['B']
    study = None if field in DOC_FIELDS else {r['ghsa']: r.get(field, '') for r in key}
    if study is not None and any(not study.get(i) for i in sub): raise AuditError('the key has no %s for some expected identifiers' % field)
    nA = sum(1 for i in sub if A[i]); nB = sum(1 for i in sub if B[i]); both = sum(1 for i in sub if A[i] and B[i])
    rep = dict(field=field, design=design, group=group, expected_in_sheet=len(expected), in_group=len(sub),
               rated_by_A=nA, rated_by_B=nB, not_rated_by_A=len(sub) - nA, not_rated_by_B=len(sub) - nB, rated_by_both=both,
               coverage_A=coverage(nA, len(sub)), coverage_B=coverage(nB, len(sub)), coverage_pair=coverage(both, len(sub)),
               rated_without_evidence_A=sorted(i for i in sub if noevA.get(i)), rated_without_evidence_B=sorted(i for i in sub if noevB.get(i)),
               evidence_columns_absent=sorted(set(absA) | set(absB)),
               rated_unknown_A=sum(1 for i in sub if A[i] in UNKNOWN_VALUES), rated_unknown_B=sum(1 for i in sub if B[i] in UNKNOWN_VALUES),
               A_vs_B=agreement(A, B, sub, positive),
               A_vs_study=agreement(A, study, sub, positive) if study is not None else None, B_vs_study=agreement(B, study, sub, positive) if study is not None else None)
    rep['any_rated_pair'] = both > 0
    rep['complete_with_evidence'] = (rep['coverage_pair'] == 'complete' and not rep['rated_without_evidence_A'] and not rep['rated_without_evidence_B']
                                     and not rep['evidence_columns_absent'])
    return rep
def fmt(x): return 'not defined' if x is None else ('%.3f' % x)
def show(rep):
    print('field %s | design %s | group %s | expected in the sheet %d | in the group %d' % (rep['field'], rep['design'], rep['group'], rep['expected_in_sheet'], rep['in_group']))
    print('rated by A: %d, not rated: %d | rated by B: %d, not rated: %d' % (rep['rated_by_A'], rep['not_rated_by_A'], rep['rated_by_B'], rep['not_rated_by_B']))
    for name in ('A_vs_B', 'A_vs_study', 'B_vs_study'):
        r = rep[name]
        if r is None: print('%s: not defined, the study recorded no value of this field per advisory' % name.replace('_', ' ')); continue
        print('%s: rated pairs %d | raw agreement %s | kappa %s' % (name.replace('_', ' '), r['n'], fmt(r['raw_agreement']), fmt(r['kappa'])))
        if 'positive_value' in r: print('  positive agreement on %s: %d/%d = %s' % (r['positive_value'], r['positive_pairs'][0], r['positive_pairs'][1], fmt(r['positive_agreement'])))
        if name == 'A_vs_B':
            for k, v in r['matrix'].items(): print('  A=%-26s B=%-26s %d' % (k.split('|')[0], k.split('|')[1], v))
    print('coverage of the group: rater A %s, rater B %s, pair %s (%d of %d rated by both)' % (rep['coverage_A'], rep['coverage_B'], rep['coverage_pair'], rep['rated_by_both'], rep['in_group']))
    print('rated as unknown, unresolved or undetermined (ratings, not empty cells): A %d, B %d' % (rep['rated_unknown_A'], rep['rated_unknown_B']))
    print('rated rows without the evidence asked by the protocol: A %d, B %d%s' % (len(rep['rated_without_evidence_A']), len(rep['rated_without_evidence_B']),
          (' | evidence columns absent from the files: ' + ', '.join(rep['evidence_columns_absent'])) if rep['evidence_columns_absent'] else ''))
    if not rep['any_rated_pair']: print('No rated pair: agreement is not defined and no validation has taken place.')
    elif rep['complete_with_evidence']: print('Complete coverage with evidence for this field and group. This describes the files; it certifies no validation.')
    else: print('Incomplete: the figures above cover only the rows rated by both and must not be reported as a validation of the field.')
def main(argv):
    if len(argv) < 4: print(__doc__); return 2
    field, fa, fb = argv[1:4]; opt = dict(a.lstrip('-').split('=', 1) for a in argv[4:])
    design = opt.get('design', 'reduced' if 'group' in opt else 'full'); group = opt.get('group', 'all')
    if design not in ('full', 'reduced', 'user_mode_check'): print('design must be full, reduced or user_mode_check'); return 2
    if design == 'full' and group != 'all': print('group= needs the reduced design'); return 2
    if design == 'user_mode_check' and (field != 'user_mode_only' or group not in ('all', 'labelled_yes', 'control')): print('design=user_mode_check scores user_mode_only, with group= all, labelled_yes or control'); return 2
    if design == 'reduced' and group not in ('all', 'random', 'targeted'): print('group must be all, random or targeted'); return 2
    try: rep = score(field, fa, fb, design, group, opt.get('positive'), opt.get('key'), opt.get('membership'))
    except AuditError as e: print('INPUT ERROR, nothing scored:\n' + str(e)); return 2
    show(rep)
    if 'json' in opt:
        with open(opt['json'], 'w') as f: json.dump(rep, f, indent=1)
    return 0
if __name__ == '__main__': sys.exit(main(sys.argv))
