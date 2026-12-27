#!/usr/bin/env python3
"""R9: design of a reduced human audit, for the case in which the two raters cannot rate the full sheets (224 and 117).
Fixed before any rating. Two groups, never averaged together:
  random: simple random sample without replacement, seed 20261229; 50 of the 224 for context and vector (inclusion probability 50/224)
          and 30 of the 117 spatial advisories for object bounds and outcome (30/117);
  targeted: the 6 candidates for user-mode containment, the 5 advisories recoded by the rule on variants, the 7 with a second reading
          (2 of them arbitrated), the 5 read as leaving the bounds outside the positive predictions and the 2 read as having no faulty access.
An advisory in both groups is rated once and keeps both memberships. The sheets list the union in random order and carry no group,
label or expected value; the memberships go to audit/key_do_not_open/.

R12, still before any rating. Sheet 1 also asks the primary class and the user-mode-only field: same identifiers, seeds and order.
A third sheet checks the count of 37 advisories labelled as existing only with user mode, which the random group of 50 cannot
check as a whole: the 37 labelled yes and 37 controls drawn at random (seed 20270101) among the 187 labelled no, in random order
(seeds 20270102 and 20270103), with no group and no label. It is a targeted sheet: its agreement is never pooled with the
random group and says nothing about the 150 advisories labelled no that are not in it."""
import csv, os, random
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'); D = R + '/data/full/'; A = R + '/audit/'
rd = lambda p: list(csv.DictReader(open(p)))
rows = rd(D + 'classification_224_current.csv'); rec = rd(D + 'reconciliation_117.csv'); insp = rd(D + 'inspection.csv')
url = lambda g: 'https://github.com/zephyrproject-rtos/zephyr/security/advisories/' + g
rnd = random.Random(20261229)
all_ = sorted(r['id'] for r in rows); sp = sorted(r['ghsa'] for r in rec); cve = {r['id']: r['cve'] for r in rows}
r1 = set(rnd.sample(all_, 50)); r2 = set(rnd.sample(sp, 30))
T = {}
def add(ids, why):
    for i in ids: T.setdefault(i, []).append(why)
add([r['id'] for r in rows if r['contesto'] == 'libreria'], 'user-mode candidate')
add([r['ghsa'] for r in insp if r['outcome_R7'] and r['outcome_R7'] != r['inspection_outcome']], 'recoded by the rule on variants')
add([r['ghsa'] for r in rec if r['second_reading']], 'second reading')
add([r['ghsa'] for r in rec if r['baseline_outcome'] != 'positive' and r['reading_outcome'] == 'supported'], 'leaves the bounds outside the positive predictions')
add([r['ghsa'] for r in rec if r['reading_outcome'] == 'no_oob_access'], 'no faulty access')
s1 = sorted(r1 | set(T)); s2 = sorted((r2 | set(T)) & set(sp))
os.makedirs(A + 'reduced', exist_ok=True)
# R11: the same columns as the full sheet 2 (scripts/make_audit_sheets.py); seeds, groups and row order unchanged
SHEET2 = ['n', 'ghsa', 'cve', 'url', 'release_read', 'file_and_line', 'object_category', 'net_buf_pool', 'allocator', 'buffer_reported', 'container', 'bytes_between_buffer_end_and_container_end',
                'access_direction', 'documented_range', 'code_present_in_zephyr', 'declaration_present_in_port', 'code_in_scope', 'bounds_readable', 'outcome', 'variants', 'evidence', 'doubt']
SHEET1 = ['n', 'ghsa', 'cve', 'url', 'primary_class', 'user_mode_only', 'context', 'vector', 'evidence_for_class', 'evidence_for_user_mode_only', 'evidence_for_context', 'evidence_for_vector', 'doubt']
# R12: sheet 3, user-mode-only check. Its random generators are new, so the samples and orders above do not change.
yes = sorted(r['id'] for r in rows if r['solo_userspace'] == 'si'); no = sorted(r['id'] for r in rows if r['solo_userspace'] == 'no')
assert len(yes) == 37 and len(no) == 187
ctrl = set(random.Random(20270101).sample(no, 37)); s3 = sorted(set(yes) | ctrl)
for rater, seed in (('A', 20270102), ('B', 20270103)):
    c = s3[:]; random.Random(seed).shuffle(c)
    w = csv.writer(open(A + f'reduced/sheet3_user_mode_only_rater_{rater}.csv', 'w', newline='')); w.writerow(['n', 'ghsa', 'cve', 'url', 'user_mode_only', 'evidence_for_user_mode_only', 'doubt'])
    for i, g in enumerate(c, 1): w.writerow([i, g, cve[g], url(g), '', '', ''])
for rater, seed in (('A', 20261230), ('B', 20261231)):
    q = random.Random(seed); a = s1[:]; q.shuffle(a)
    w = csv.writer(open(A + f'reduced/sheet1_context_vector_rater_{rater}.csv', 'w', newline='')); w.writerow(SHEET1)
    for i, g in enumerate(a, 1): w.writerow([i, g, cve[g], url(g)] + [''] * (len(SHEET1) - 4))
    b = s2[:]; q.shuffle(b)
    w = csv.writer(open(A + f'reduced/sheet2_bounds_rater_{rater}.csv', 'w', newline=''))
    w.writerow(SHEET2)
    for i, g in enumerate(b, 1): w.writerow([i, g, cve[g], url(g)] + [''] * (len(SHEET2) - 4))
k = csv.writer(open(A + 'key_do_not_open/sample_membership.csv', 'w', newline='')); k.writerow(['ghsa', 'cve', 'in_sheet1', 'in_sheet2', 'random_sheet1', 'p_sheet1', 'random_sheet2', 'p_sheet2', 'targeted', 'targeted_reasons', 'in_sheet3', 'sheet3_group'])
for g in sorted(set(s1) | set(s2) | set(s3)): k.writerow([g, cve[g], int(g in s1), int(g in s2), int(g in r1), '50/224' if g in r1 else '', int(g in r2), '30/117' if g in r2 else '', int(g in T), '; '.join(T.get(g, [])),
                                               int(g in s3), ('labelled_yes' if g in yes else 'control') if g in s3 else ''])
print('sheet 3:', len(s3), 'advisories (37 labelled yes, 37 controls of 187; also in sheet 1:', len(set(s3) & set(s1)), '; labelled yes in the random group of sheet 1:', len(set(yes) & r1), ')')
print('sheet 1:', len(s1), 'advisories (random 50, targeted', len(T), ', in both', len(r1 & set(T)), ') | sheet 2:', len(s2), '(random 30, targeted spatial', len(set(T) & set(sp)), ', in both', len(r2 & set(T)), ')')
