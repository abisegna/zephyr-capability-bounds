#!/usr/bin/env python3
"""Figure for R25: outcome of the executed accesses of the 19 fixed-pool advisories, port as is and with per-buffer bounds.
Data: data/full/tests/advisories_R25.csv (written by scripts/r25_compare.py from the run logs)."""
import csv, os, sys
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
adv = list(csv.DictReader(open(os.path.join(root, 'data/full/tests/advisories_R25.csv'))))
cats = ['Exception at every buffer\nand documented length', 'Write stopped,\nanother access open', 'Exception only at some\nlengths or buffers', 'No exception']
order = ['stopped at every documented length', 'buffer write stopped, another access not executed or dependent on a size not computed', 'stopped only beyond a length', 'unchanged']
def cat_bounds(a):
    if a['cve'] == 'CVE-2026-5068': return 2  # exception only at the last buffer header, in both builds
    return order.index(a['class_R25'])
def cat_asis(a):
    o = a['observed_as_is']
    return 0 if o == 'trap at every position' else (3 if o == 'no trap' else 2)
rows = [('Port as is', [sum(cat_asis(a) == i for a in adv) for i in range(4)]), ('Per-buffer bounds', [sum(cat_bounds(a) == i for a in adv) for i in range(4)])]
fills = ['#1f1f1f', '#6e6e6e', '#bdbdbd', '#ffffff']; hatch = ['', '//', '', '..']
plt.rcParams.update({'font.size': 9, 'font.family': 'serif'})
fig, ax = plt.subplots(figsize=(5.6, 1.9))
for y, (name, v) in enumerate(rows):
    left = 0
    for i, n in enumerate(v):
        if n == 0: continue
        ax.barh(y, n, left=left, height=0.55, color=fills[i], edgecolor='black', linewidth=0.6, hatch=hatch[i])
        ax.text(left + n / 2, y, str(n), ha='center', va='center', fontsize=8, color='white' if i == 0 else 'black',
                bbox=dict(boxstyle='round,pad=0.12', fc='white', ec='none') if i in (1, 3) else None)
        left += n
ax.set_yticks(range(len(rows))); ax.set_yticklabels([r[0] for r in rows]); ax.invert_yaxis()
ax.set_xlim(0, len(adv)); ax.set_xticks(range(0, len(adv) + 1, 2)); ax.set_xlabel('Fixed-pool advisories (of %d)' % len(adv))
for s in ('top', 'right'): ax.spines[s].set_visible(False)
from matplotlib.patches import Patch
proxies = [Patch(facecolor=fills[i], edgecolor='black', linewidth=0.6, hatch=hatch[i], label=cats[i]) for i in range(4)]
ax.legend(handles=proxies, loc='upper center', bbox_to_anchor=(0.45, -0.42), ncol=4, frameon=False, fontsize=7.5, handlelength=1.4, columnspacing=1.0)
out = os.path.join(root, 'draft/figures/fig_fixed_exec.pdf')
fig.savefig(out, bbox_inches='tight'); fig.savefig(out.replace('.pdf', '.png'), dpi=200, bbox_inches='tight')
print(rows)
