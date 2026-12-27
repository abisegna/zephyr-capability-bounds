#!/usr/bin/env python3
"""Unit tests of scripts/score_audit.py (R10; tests of the R11 and R12 changes at the end). Run: python3 -I scripts/test_score_audit.py
Every rating here is FICTITIOUS: identifiers start with FAKE-, the files are written to a temporary folder that is deleted
at the end, and nothing is read from or written to the registers of the study. These tests check the software only.
They are no human validation."""
import csv, importlib.util, os, shutil, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('score_audit', os.path.join(HERE, 'score_audit.py')); sa = importlib.util.module_from_spec(spec); spec.loader.exec_module(sa)
IDS = ['FAKE-%04d' % i for i in range(1, 11)]
STUDY = ['supervisor'] * 7 + ['interrupt_or_peripheral'] * 2 + ['user_thread_candidate']
# fictitious object labels of FAKE-0001..0006 and the rule outcome that follows from them
OBJ = ['stack', 'global', 'net_buf', 'net_buf', 'sub_object', 'other_pool']; POOL = ['not_applicable', 'not_applicable', 'fixed', 'variable_or_heap', 'not_applicable', 'not_applicable']
RULE = ['stopped', 'stopped', 'not_stopped', 'stopped', 'not_stopped', 'undetermined']
# R12: fictitious primary class and user-mode-only label of FAKE-0001..0010
CLS = ['spatial'] * 6 + ['temporal'] * 2 + ['null_dereference', 'user_pointer']; USR = ['no'] * 7 + ['yes'] * 3
class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='FAKE_audit_test_')
        self.key = self.w('key.csv', ['ghsa', 'cve', 'context', 'vector', 'class', 'baseline_outcome', 'outcome', 'object_category', 'net_buf_pool', 'rule_outcome', 'primary_class', 'user_mode_only'],
                          [[i, 'FAKE', c, 'ip', 'spaziale', 'positive', 'supported' if n < 6 else '', OBJ[n] if n < 6 else '', POOL[n] if n < 6 else '', RULE[n] if n < 6 else '', CLS[n], USR[n]] for n, (i, c) in enumerate(zip(IDS, STUDY))])
        # reduced design: FAKE-0001..0006 in sheet 1; random = 1..4, targeted = 3..6 (3 and 4 in both groups)
        self.mem = self.w('membership.csv', ['ghsa', 'cve', 'in_sheet1', 'in_sheet2', 'random_sheet1', 'p_sheet1', 'random_sheet2', 'p_sheet2', 'targeted', 'targeted_reasons', 'in_sheet3', 'sheet3_group'],
                          [[i, 'FAKE', int(n < 6), int(n < 4), int(n < 4), '', int(n < 2), '', int(2 <= n < 6), 'FAKE', int(n >= 4), ('labelled_yes' if n >= 7 else 'control') if n >= 4 else ''] for n, i in enumerate(IDS)])
    def tearDown(self): shutil.rmtree(self.d)
    def w(self, name, header, rows):
        p = os.path.join(self.d, name)
        with open(p, 'w', newline='') as h: f = csv.writer(h); f.writerow(header); f.writerows(rows)
        return p
    def sheet(self, name, values, ids=IDS, field='context'): return self.w(name, ['n', 'ghsa', field], [[n, i, v] for n, (i, v) in enumerate(zip(ids, values), 1)])
    def run_(self, a, b, **k): return sa.score(k.pop('field', 'context'), a, b, key_path=self.key, membership_path=self.mem, **k)
    def test_perfect_agreement(self):
        r = self.run_(self.sheet('a.csv', STUDY), self.sheet('b.csv', STUDY), positive='user_thread_candidate')
        self.assertEqual(r['A_vs_B']['n'], 10); self.assertEqual(r['A_vs_B']['raw_agreement'], 1.0); self.assertAlmostEqual(r['A_vs_B']['kappa'], 1.0)
        self.assertEqual(r['A_vs_B']['positive_agreement'], 1.0); self.assertEqual(r['A_vs_study']['raw_agreement'], 1.0)
    def test_divergence(self):
        b = ['supervisor'] * 5 + ['interrupt_or_peripheral'] * 5
        r = self.run_(self.sheet('a.csv', ['supervisor'] * 10), self.sheet('b.csv', b))
        self.assertEqual(r['A_vs_B']['raw_agreement'], 0.5); self.assertAlmostEqual(r['A_vs_B']['kappa'], 0.0)
    def test_rare_class_absent(self):
        v = ['supervisor'] * 10; r = self.run_(self.sheet('a.csv', v), self.sheet('b.csv', v), positive='user_thread_candidate')
        self.assertIsNone(r['A_vs_B']['positive_agreement']); self.assertEqual(r['A_vs_B']['positive_pairs'], [0, 0])
        self.assertIsNone(r['A_vs_B']['kappa'])                      # one category only: kappa is not defined
        self.assertEqual(r['A_vs_study']['positive_agreement'], 0.0)  # the study has the rare value, the rater never uses it
    def test_missing_row(self):
        with self.assertRaises(sa.AuditError) as e: self.run_(self.sheet('a.csv', STUDY[:9], IDS[:9]), self.sheet('b.csv', STUDY))
        self.assertIn('missing identifiers', str(e.exception))
    def test_duplicate(self):
        with self.assertRaises(sa.AuditError) as e: self.run_(self.sheet('a.csv', STUDY + ['supervisor'], IDS + [IDS[0]]), self.sheet('b.csv', STUDY))
        self.assertIn('duplicated', str(e.exception))
    def test_unexpected_identifier(self):
        with self.assertRaises(sa.AuditError) as e: self.run_(self.sheet('a.csv', STUDY + ['supervisor'], IDS + ['FAKE-9999']), self.sheet('b.csv', STUDY))
        self.assertIn('unexpected', str(e.exception))
    def test_invalid_value(self):
        with self.assertRaises(sa.AuditError) as e: self.run_(self.sheet('a.csv', ['kernel'] + STUDY[1:]), self.sheet('b.csv', STUDY))
        self.assertIn('not allowed', str(e.exception))
    def test_different_classifications_unknown_and_mixed(self):
        a = ['unknown', 'mixed'] + STUDY[2:]; r = self.run_(self.sheet('a.csv', a), self.sheet('b.csv', STUDY))
        self.assertEqual(r['A_vs_B']['matrix']['unknown|supervisor'], 1); self.assertEqual(r['A_vs_B']['matrix']['mixed|supervisor'], 1)
        self.assertEqual(r['A_vs_B']['raw_agreement'], 0.8)
    def test_empty_cell_is_not_imputed(self):
        a = [''] + STUDY[1:]; r = self.run_(self.sheet('a.csv', a), self.sheet('b.csv', STUDY))
        self.assertEqual(r['not_rated_by_A'], 1); self.assertEqual(r['A_vs_B']['n'], 9); self.assertEqual(r['A_vs_B']['raw_agreement'], 1.0)
    def test_overlap_between_groups(self):
        ids = IDS[:6]; a = ['supervisor'] * 6; b = ['supervisor'] * 2 + ['interrupt_or_peripheral'] * 2 + ['supervisor'] * 2
        fa, fb = self.sheet('a.csv', a, ids), self.sheet('b.csv', b, ids)
        rnd = self.run_(fa, fb, design='reduced', group='random'); tgt = self.run_(fa, fb, design='reduced', group='targeted')
        self.assertEqual((rnd['in_group'], tgt['in_group']), (4, 4))            # FAKE-0003 and FAKE-0004 are counted in each group
        self.assertEqual((rnd['A_vs_B']['raw_agreement'], tgt['A_vs_B']['raw_agreement']), (0.5, 0.5))
        self.assertEqual(self.run_(fa, fb, design='reduced', group='all')['in_group'], 6)   # the union, never 4 + 4
    def test_outcome_uses_only_advisories_with_a_key(self):
        ids = IDS[:6]; v = ['supported'] * 6
        r = self.run_(self.sheet('a.csv', v, ids, 'outcome'), self.sheet('b.csv', v, ids, 'outcome'), field='outcome')
        self.assertEqual(r['expected_in_sheet'], 6); self.assertEqual(r['A_vs_study']['raw_agreement'], 1.0)
    def test_empty_sheets(self):
        r = self.run_(self.sheet('a.csv', [''] * 10), self.sheet('b.csv', [''] * 10), positive='user_thread_candidate')
        self.assertEqual(r['A_vs_B']['n'], 0); self.assertIsNone(r['A_vs_B']['raw_agreement']); self.assertIsNone(r['A_vs_B']['kappa'])
        self.assertIsNone(r['A_vs_B']['positive_agreement']); self.assertFalse(r['any_rated_pair']); self.assertEqual(r['not_rated_by_A'], 10)
        self.assertEqual((r['coverage_A'], r['coverage_B'], r['coverage_pair']), ('none', 'none', 'none')); self.assertFalse(r['complete_with_evidence'])
    # ---- R11 ----
    def sheet2(self, name, rows, ids=IDS[:6]):
        """rows: (object_category, net_buf_pool, outcome, file_and_line, evidence) per identifier"""
        return self.w(name, ['n', 'ghsa', 'release_read', 'file_and_line', 'object_category', 'net_buf_pool', 'outcome', 'evidence'] + list(sa.DOC_FIELDS),
                      [[n, i, 'FAKE-release' if r[3] else '', r[3], r[0], r[1], r[2], r[4]] + list(r[5:9] if len(r) > 5 else [''] * 4) for n, (i, r) in enumerate(zip(ids, rows), 1)])
    FULL2 = [(o, p, 'supported', 'FAKE.c:1', 'FAKE quote') for o, p in zip(OBJ, POOL)]
    def test_outcome_mixed_is_not_final(self):
        ids = IDS[:6]; a = ['mixed'] + ['supported'] * 5
        with self.assertRaises(sa.AuditError) as e: self.run_(self.sheet('a.csv', a, ids, 'outcome'), self.sheet('b.csv', ['supported'] * 6, ids, 'outcome'), field='outcome')
        self.assertIn('not a final outcome', str(e.exception))
    def test_object_category_and_rule_outcome(self):
        a = self.sheet2('a.csv', self.FULL2)
        b = self.sheet2('b.csv', [('heap', 'not_applicable', 'supported', 'FAKE.c:1', 'q')] + self.FULL2[1:3] + [('net_buf', 'fixed', 'supported', 'FAKE.c:1', 'q')] + self.FULL2[4:])
        o = self.run_(a, b, field='object_category'); self.assertEqual(o['A_vs_B']['n'], 6); self.assertAlmostEqual(o['A_vs_B']['raw_agreement'], 5 / 6)   # stack against heap
        self.assertEqual(o['A_vs_study']['raw_agreement'], 1.0)
        r = self.run_(a, b, field='rule_outcome')       # stack and heap give the same rule outcome; the kind of pool of FAKE-0004 does not
        self.assertEqual(r['A_vs_B']['matrix'], {'not_stopped|not_stopped': 2, 'stopped|not_stopped': 1, 'stopped|stopped': 2, 'undetermined|undetermined': 1})
        self.assertEqual(r['A_vs_study']['raw_agreement'], 1.0); self.assertAlmostEqual(r['B_vs_study']['raw_agreement'], 5 / 6)
        p = self.run_(a, b, field='net_buf_pool'); self.assertEqual(p['A_vs_B']['matrix']['variable_or_heap|fixed'], 1)
    def test_rule_outcome_of_mixed_unknown_and_unrated_pool(self):
        self.assertEqual(sa.rule_outcome('mixed', 'not_applicable'), 'undetermined'); self.assertEqual(sa.rule_outcome('undetermined', ''), 'undetermined')
        self.assertEqual(sa.rule_outcome('net_buf', 'unknown'), 'undetermined'); self.assertEqual(sa.rule_outcome('net_buf', ''), ''); self.assertEqual(sa.rule_outcome('', 'fixed'), '')
        a = self.sheet2('a.csv', self.FULL2[:2] + [('net_buf', '', 'supported', 'FAKE.c:1', 'q')] + self.FULL2[3:])
        r = self.run_(a, self.sheet2('b.csv', self.FULL2), field='rule_outcome'); self.assertEqual((r['rated_by_A'], r['coverage_A'], r['coverage_pair']), (5, 'partial', 'partial'))
    def test_coverage_none_partial_complete(self):
        one = ['supervisor'] + [''] * 9
        r = self.run_(self.sheet('a.csv', one), self.sheet('b.csv', STUDY)); self.assertTrue(r['any_rated_pair'])
        self.assertEqual((r['coverage_A'], r['coverage_B'], r['coverage_pair'], r['rated_by_both']), ('partial', 'complete', 'partial', 1)); self.assertFalse(r['complete_with_evidence'])
        r = self.run_(self.sheet('a.csv', STUDY), self.sheet('b.csv', STUDY)); self.assertEqual(r['coverage_pair'], 'complete')
        self.assertEqual(r['evidence_columns_absent'], ['evidence_for_context']); self.assertFalse(r['complete_with_evidence'])   # a sheet without its evidence column is never complete
    def test_evidence_required_where_a_field_is_rated(self):
        ok = self.sheet2('a.csv', self.FULL2); bad = self.sheet2('b.csv', self.FULL2[:5] + [('other_pool', 'not_applicable', 'supported', '', '')])
        r = self.run_(ok, ok, field='outcome'); self.assertTrue(r['complete_with_evidence']); self.assertEqual(r['rated_without_evidence_A'], [])
        r = self.run_(ok, bad, field='outcome'); self.assertEqual(r['rated_without_evidence_B'], ['FAKE-0006']); self.assertEqual(r['coverage_pair'], 'complete'); self.assertFalse(r['complete_with_evidence'])
        empty = self.sheet2('c.csv', [('', '', '', '', '')] * 6)      # an unrated row needs no evidence
        r = self.run_(empty, empty, field='outcome'); self.assertEqual((r['rated_without_evidence_A'], r['coverage_pair']), ([], 'none'))
    def test_reduced_groups_for_sheet2_fields(self):
        a = self.sheet2('a.csv', self.FULL2[:4], IDS[:4])       # sheet 2 of the reduced design: FAKE-0001..0004; random = 1..2, targeted = 3..4
        r = self.run_(a, a, field='object_category', design='reduced', group='random'); t = self.run_(a, a, field='object_category', design='reduced', group='targeted')
        self.assertEqual((r['in_group'], t['in_group'], r['coverage_pair'], t['coverage_pair']), (2, 2, 'complete', 'complete'))
    # ---- R12 ----
    def sheet1(self, name, cls, usr, ev=True, ids=IDS):
        return self.w(name, ['n', 'ghsa', 'primary_class', 'user_mode_only', 'evidence_for_class', 'evidence_for_user_mode_only'],
                      [[n, i, c, u, 'FAKE quote' if ev and c else '', 'FAKE quote' if ev and u else ''] for n, (i, c, u) in enumerate(zip(ids, cls, usr), 1)])
    def test_primary_class_and_user_mode_only(self):
        a = self.sheet1('a.csv', CLS, USR); b = self.sheet1('b.csv', ['temporal'] + CLS[1:], USR[:9] + ['no'])
        c = self.run_(a, b, field='primary_class', positive='spatial'); self.assertAlmostEqual(c['A_vs_B']['raw_agreement'], 0.9); self.assertEqual(c['A_vs_study']['raw_agreement'], 1.0)
        self.assertEqual(c['A_vs_B']['positive_pairs'], [10, 11]); self.assertTrue(c['complete_with_evidence'])
        u = self.run_(a, b, field='user_mode_only', positive='yes'); self.assertEqual(u['A_vs_B']['matrix'], {'no|no': 7, 'yes|no': 1, 'yes|yes': 2}); self.assertEqual(u['A_vs_B']['positive_pairs'], [4, 5])
        with self.assertRaises(sa.AuditError): self.run_(self.sheet1('c.csv', CLS, ['mixed'] + USR[1:]), b, field='user_mode_only')      # user_mode_only takes yes, no, unknown
    def test_unknown_is_a_rating_and_an_empty_cell_is_not(self):
        a = self.sheet1('a.csv', CLS, ['unknown', ''] + USR[2:]); r = self.run_(a, self.sheet1('b.csv', CLS, USR), field='user_mode_only')
        self.assertEqual((r['rated_by_A'], r['not_rated_by_A'], r['rated_unknown_A'], r['rated_unknown_B']), (9, 1, 1, 0))
        self.assertEqual(r['A_vs_B']['matrix']['unknown|no'], 1); self.assertEqual(r['A_vs_B']['n'], 9)
        o = self.sheet2('o.csv', [('undetermined', 'not_applicable', 'unresolved', 'FAKE.c:1', 'q')] + self.FULL2[1:])
        self.assertEqual(self.run_(o, o, field='outcome')['rated_unknown_A'], 1); self.assertEqual(self.run_(o, o, field='object_category')['coverage_pair'], 'complete')
    def test_user_mode_check_sheet(self):
        ids = IDS[4:]; a = self.sheet1('a.csv', [''] * 6, USR[4:], ids=ids); b = self.sheet1('b.csv', [''] * 6, ['no'] * 6, ids=ids)
        r = self.run_(a, b, field='user_mode_only', design='user_mode_check', group='labelled_yes'); self.assertEqual((r['in_group'], r['A_vs_B']['raw_agreement'], r['A_vs_study']['raw_agreement']), (3, 0.0, 1.0))
        r = self.run_(a, b, field='user_mode_only', design='user_mode_check', group='control'); self.assertEqual((r['in_group'], r['A_vs_B']['raw_agreement']), (3, 1.0))
        self.assertEqual(self.run_(a, b, field='user_mode_only', design='user_mode_check')['in_group'], 6)
        with self.assertRaises(sa.AuditError): self.run_(self.sheet1('c.csv', [''] * 10, USR), b, field='user_mode_only', design='user_mode_check')   # the sheet of another design is refused
    def test_object_and_pool_must_be_coherent(self):
        ok = self.sheet2('a.csv', self.FULL2)
        for bad, word in ((('net_buf', 'not_applicable', 'supported', 'FAKE.c:1', 'q'), 'not_applicable'), (('stack', 'fixed', 'supported', 'FAKE.c:1', 'q'), 'not a net_buf'), (('heap', 'unknown', 'supported', 'FAKE.c:1', 'q'), 'not a net_buf')):
            for field in ('object_category', 'net_buf_pool', 'rule_outcome', 'outcome'):
                with self.assertRaises(sa.AuditError) as e: self.run_(ok, self.sheet2('b.csv', [bad] + self.FULL2[1:]), field=field)
                self.assertIn(word, str(e.exception))
        fine = self.sheet2('c.csv', [('mixed', 'fixed', 'supported', 'FAKE.c:1', 'q'), ('stack', '', 'supported', 'FAKE.c:1', 'q')] + self.FULL2[2:])     # mixed may name a pool; an empty pool is "not rated"
        r = self.run_(ok, fine, field='net_buf_pool'); self.assertEqual(r['not_rated_by_B'], 1)
    def test_sheet2_evidence_needs_release_line_and_quote(self):
        ok = self.sheet2('a.csv', self.FULL2)
        for field in ('object_category', 'net_buf_pool', 'rule_outcome', 'outcome'):
            self.assertTrue(self.run_(ok, ok, field=field)['complete_with_evidence'])
            noq = self.sheet2('b.csv', self.FULL2[:5] + [('other_pool', 'not_applicable', 'supported', 'FAKE.c:1', '')])        # file and line given, quote missing
            self.assertEqual(self.run_(ok, noq, field=field)['rated_without_evidence_B'], ['FAKE-0006'])
        p = self.w('norel.csv', ['n', 'ghsa', 'file_and_line', 'object_category', 'net_buf_pool', 'outcome', 'evidence'], [[n, i, 'FAKE.c:1', o, q, 'supported', 'q'] for n, (i, o, q) in enumerate(zip(IDS[:6], OBJ, POOL), 1)])
        r = self.run_(p, p, field='object_category'); self.assertEqual(r['evidence_columns_absent'], ['release_read']); self.assertFalse(r['complete_with_evidence'])
    def test_documentary_questions_have_no_study_value(self):
        a = self.sheet2('a.csv', [x + ('yes', 'yes', 'yes', 'yes') for x in self.FULL2]); b = self.sheet2('b.csv', [x + ('yes', 'no', 'unknown', 'yes') for x in self.FULL2])
        r = self.run_(a, b, field='declaration_present_in_port'); self.assertEqual(r['A_vs_B']['raw_agreement'], 0.0); self.assertIsNone(r['A_vs_study']); self.assertIsNone(r['B_vs_study'])
        self.assertEqual(self.run_(a, b, field='code_in_scope')['rated_unknown_B'], 6); self.assertEqual(self.run_(a, b, field='bounds_readable')['A_vs_B']['raw_agreement'], 1.0)
        with self.assertRaises(sa.AuditError): self.run_(a, self.sheet2('c.csv', [x + ('maybe', 'yes', 'yes', 'yes') for x in self.FULL2]), field='code_present_in_zephyr')
if __name__ == '__main__': unittest.main(verbosity=1)
