#!/usr/bin/env python3
"""The 23 advisories on fixed net_buf pools under per-buffer bounds (R24).
Input: data/full/fixed_pool_with_bounds.csv, one row per advisory, derived from the access and the documented range
that the register of the source reading records (negatives_check/verdict_A_fixed_pools.csv, verdict_D_remaining.csv).
No new source reading and no execution: one written rule applied to the register. Model-assisted, like the readings.

Rule. With per-buffer bounds the data capability of a fixed-pool buffer covers its slot only.
  already_leaves_bounds  the reading finds an access that leaves the bounds with the port as it is
  no_oob_access          the reading finds no out-of-bounds access on the described path
  leaves_slot            a write that passes the end of the slot, or starts before it, for every documented length:
                         it leaves the capability wherever the buffer lies in the pool
  conditional_on_length  an access past the received data, which starts inside the slot and leaves it only beyond a
                         length; or an advisory with a second access that the slot bounds do not decide
  unchanged              the access stays inside the slot for every documented length, or does not use the data capability
Checks the file against reconciliation_117.csv and prints the counts."""
import csv, os, collections, json
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data', 'full')
rec = {r['cve']: r for r in csv.DictReader(open(os.path.join(R, 'reconciliation_117.csv')))}
fp = {c: r for c, r in rec.items() if r['baseline_object'] == 'net_buf fixed pool'}
rows = list(csv.DictReader(open(os.path.join(R, 'fixed_pool_with_bounds.csv'))))
assert len(rows) == 23 and {r['cve'] for r in rows} == set(fp), 'the file must cover the 23 fixed-pool advisories'
ASIS = {'already_leaves_bounds': 'supported', 'no_oob_access': 'no_oob_access'}
for r in rows:
    want = ASIS.get(r['outcome_with_per_buffer_bounds'], 'conditional')
    assert fp[r['cve']]['reading_outcome'] == want, (r['cve'], fp[r['cve']]['reading_outcome'], want)
n = collections.Counter(r['outcome_with_per_buffer_bounds'] for r in rows)
cond = n['leaves_slot'] + n['conditional_on_length'] + n['unchanged']
out = collections.OrderedDict(fixed_pool_advisories=23, conditional_as_is=cond, leaves_slot=n['leaves_slot'],
                              conditional_on_length=n['conditional_on_length'], unchanged=n['unchanged'],
                              already_leaves_bounds=n['already_leaves_bounds'], no_oob_access=n['no_oob_access'])
json.dump(out, open(os.path.join(R, 'fixed_pool_with_bounds.json'), 'w'), indent=1)
print(json.dumps(out))
