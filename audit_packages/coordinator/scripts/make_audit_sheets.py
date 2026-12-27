#!/usr/bin/env python3
"""Blank sheets for the independent human audit (R7, task T4). No previous result is written in the sheets.
Sheet 1: context and vector for the 224 advisories. Sheet 2: object bounds for the 117 spatial advisories (65 that the
baseline rules classify as stopped and 52 that they do not). The order is random with a fixed seed and differs per rater.
The key with the labels of the study is written by audit_key.py to audit/key_do_not_open/ and is used only by score_audit.py."""
import csv, os, random
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
rows = list(csv.DictReader(open(R + '/data/full/classification_224_current.csv')))
ref = {r['cve']: r for r in csv.DictReader(open(R + '/data/full/refinement_2026-12-26.csv'))}
insp = {r['cve']: r['inspection_outcome'] for r in csv.DictReader(open(R + '/data/full/inspection.csv'))}
for o in rows: o['oggetto'], o['cheri'] = o['object_current'], o['rule_label_current']   # canonical current labels, from scripts/current_labels.py
url = lambda o: 'https://github.com/zephyrproject-rtos/zephyr/security/advisories/' + o['id']
CTX = {'supervisor': 'supervisor', 'isr_dma': 'interrupt_or_peripheral', 'libreria': 'user_thread_candidate'}
VEC = {'rete': 'ip', 'radio': 'radio_or_bus', 'thread_utente': 'user_thread', 'periferica': 'peripheral', 'locale': 'local'}
# R11: the same columns as the reduced sheet 2 (scripts/audit_sample.py); seeds and row order unchanged
SHEET2 = ['n', 'ghsa', 'cve', 'url', 'release_read', 'file_and_line', 'object_category', 'net_buf_pool', 'allocator', 'buffer_reported', 'container', 'bytes_between_buffer_end_and_container_end',
                'access_direction', 'documented_range', 'code_present_in_zephyr', 'declaration_present_in_port', 'code_in_scope', 'bounds_readable', 'outcome', 'variants', 'evidence', 'doubt']
# R12: sheet 1 also asks the primary class and the user-mode-only field; identifiers, seeds and row order unchanged
SHEET1 = ['n', 'ghsa', 'cve', 'url', 'primary_class', 'user_mode_only', 'context', 'vector', 'evidence_for_class', 'evidence_for_user_mode_only', 'evidence_for_context', 'evidence_for_vector', 'doubt']
for rater, seed in (('A', 20261227), ('B', 20261228)):
    rnd = random.Random(seed); a = rows[:]; rnd.shuffle(a)
    w = csv.writer(open(R + f'/audit/sheet1_context_vector_224_rater_{rater}.csv', 'w', newline=''))
    w.writerow(SHEET1)
    for i, o in enumerate(a, 1): w.writerow([i, o['id'], o['cve'], url(o)] + [''] * (len(SHEET1) - 4))
    s = [o for o in rows if o['classe'] == 'spaziale']; rnd.shuffle(s)
    w = csv.writer(open(R + f'/audit/sheet2_bounds_117_spatial_rater_{rater}.csv', 'w', newline=''))
    w.writerow(SHEET2)
    for i, o in enumerate(s, 1): w.writerow([i, o['id'], o['cve'], url(o)] + [''] * (len(SHEET2) - 4))
# The key is written by scripts/audit_key.py (R10), with the outcome of all the 117 spatial advisories.
print('sheet 1 rows', len(rows), '| sheet 2 rows', sum(1 for o in rows if o['classe'] == 'spaziale'), '| of which baseline positive', sum(1 for o in rows if o['classe'] == 'spaziale' and o['cheri'] == 'fermata'))
