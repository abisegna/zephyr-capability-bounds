#!/usr/bin/env python3
"""R11, extended in R12: builds the audit packages from audit/, scripts/ and data/full/. Run after make_audit_sheets.py, audit_sample.py and audit_key.py.
  audit_packages/raters_full/rater_A|B      two sheets of the full design, instructions, outcome rule
  audit_packages/raters_reduced/rater_A|B   two sheets of the reduced design, instructions, outcome rule
  audit_packages/coordinator                key, scripts, tests, protocol, inputs, README, VERSIONS with SHA-256
The coordinator gives each rater one folder of the chosen design. Checks: no rater folder contains a key file or a filled cell;
the full and the reduced sheet 2 have the same columns."""
import csv, glob, hashlib, os, shutil
R = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')); P = R + '/audit_packages'
shutil.rmtree(P, ignore_errors=True)
def cp(src, dst): os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copyfile(R + '/' + src, dst)
FULL = ['sheet1_context_vector_224_rater_%s.csv', 'sheet2_bounds_117_spatial_rater_%s.csv']; RED = ['reduced/sheet1_context_vector_rater_%s.csv', 'reduced/sheet2_bounds_rater_%s.csv', 'reduced/sheet3_user_mode_only_rater_%s.csv']
for x in 'AB':
    for design, sheets in (('raters_full', FULL), ('raters_reduced', RED)):
        d = '%s/%s/rater_%s/' % (P, design, x)
        for s in sheets: cp('audit/' + s % x, d + os.path.basename(s % x))
        for m in ('RATER_INSTRUCTIONS.md', 'OUTCOME_RULE.md'): cp('audit/' + m, d + m)
C = P + '/coordinator/'
SCRIPTS = ['current_labels.py', 'score_audit.py', 'test_score_audit.py', 'make_audit_sheets.py', 'audit_sample.py', 'audit_key.py', 'freeze_ratings.py', 'build_audit_packages.py']
DATA = ['classification_224.csv', 'classification_224_current.csv', 'reconciliation_117.csv', 'inspection.csv', 'refinement_2026-12-26.csv']
for s in SCRIPTS: cp('scripts/' + s, C + 'scripts/' + s)
for s in DATA: cp('data/full/' + s, C + 'data/full/' + s)
for s in ['MAPPING.md', 'OUTCOME_RULE.md', 'VARIANT_RULE.md', 'PROTOCOL.md', 'PROTOCOL_HISTORY.md', 'RATER_INSTRUCTIONS.md', 'key_do_not_open/key.csv', 'key_do_not_open/expected_ids.csv', 'key_do_not_open/sample_membership.csv'] + [s % x for s in FULL + RED for x in 'AB']:
    cp('audit/' + s, C + 'audit/' + s)
cp('audit/COORDINATOR_README.md', C + 'README.md')
# checks
h = {tuple(next(csv.reader(open(f)))) for f in glob.glob(P + '/raters_*/rater_*/sheet2_*.csv')}; assert len(h) == 1, 'sheet 2 columns differ between designs'
h = {tuple(next(csv.reader(open(f)))) for f in glob.glob(P + '/raters_*/rater_*/sheet1_*.csv')}; assert len(h) == 1, 'sheet 1 columns differ between designs'
for f in glob.glob(P + '/raters_*/**/*', recursive=True):
    assert 'key' not in os.path.basename(f) and 'membership' not in f and 'expected_ids' not in f, f
    if f.endswith('.csv'):
        for r in csv.DictReader(open(f)): assert all(not v for k, v in r.items() if k not in ('n', 'ghsa', 'cve', 'url')), (f, r['ghsa'])
lines = ['# Versions (R12, protocol version 4)', '', 'Seeds: full sheets 20261227 (rater A) and 20261228 (rater B); reduced design 20261229; order of the reduced sheets 20261230 (A) and 20261231 (B). Unchanged from R10. Sheet 3 (R12): controls 20270101; order 20270102 (A) and 20270103 (B).', '', '```']
for f in sorted(glob.glob(C + '**/*', recursive=True)):
    if os.path.isfile(f) and not f.endswith('VERSIONS.md'): lines.append('%s  %s' % (hashlib.sha256(open(f, 'rb').read()).hexdigest(), os.path.relpath(f, C)))
open(C + 'VERSIONS.md', 'w').write('\n'.join(lines + ['```', '']))
print('packages written:', len(glob.glob(P + '/raters_*/rater_*')), 'rater folders,', sum(os.path.isfile(f) for f in glob.glob(C + '**/*', recursive=True)), 'coordinator files; checks passed')
