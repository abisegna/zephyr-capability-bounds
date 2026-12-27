"""Figures of the paper, drawn from figures/src/data.json (produced by make_data.py). Output: vector PDF in figures/."""
import json, os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
H = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.dirname(os.path.dirname(H)) if os.path.basename(H) == 'src' else H
d = json.load(open(os.path.join(H, 'data.json')))
INK, MUTED, GRID = '#191919', '#666666', '#dddddd'
BLUE, ORANGE, AQUA, YELLOW, LIGHT = '#257de0', '#f47230', '#00b894', '#f2a600', '#b6d5f8'
plt.rcParams.update({'font.size': 9, 'font.family': 'sans-serif', 'axes.edgecolor': MUTED, 'axes.labelcolor': INK, 'xtick.color': INK, 'ytick.color': INK,
                     'axes.spines.top': False, 'axes.spines.right': False, 'pdf.fonttype': 42, 'hatch.linewidth': 0.6, 'legend.frameon': False})

# Figure 1: advisories per year
ys = [str(y) for y in range(2021, 2027)]
mem = [d['years'][y]['mem'] for y in ys]; oth = [d['years'][y]['all'] - d['years'][y]['mem'] for y in ys]
fig, ax = plt.subplots(figsize=(4.8, 2.5))
ax.bar(ys, mem, width=0.6, color=BLUE, edgecolor='white', linewidth=1.2, label='Memory safety')
ax.bar(ys, oth, width=0.6, bottom=mem, color=LIGHT, edgecolor='white', linewidth=1.2, hatch='///', label='Other')
for i, y in enumerate(ys):
    ax.text(i, mem[i] + oth[i] + 6, '%d (%d)' % (mem[i] + oth[i], mem[i]), ha='center', va='bottom', color=INK)
ax.set_ylabel('Published advisories'); ax.set_ylim(0, 390); ax.yaxis.grid(True, color=GRID, linewidth=0.6); ax.set_axisbelow(True)
ax.legend(loc='upper left')
fig.tight_layout(); fig.savefig(os.path.join(OUT, 'fig_years.pdf')); plt.close(fig)

# Figure: CHERI outcome by attack vector
vec = [('rete', 'IP network'), ('radio', 'Radio or bus link'), ('thread_utente', 'User-mode thread'), ('periferica', 'Peripheral'), ('locale', 'Local')]
outs = [('stopped', 'Stopped', BLUE, ''), ('scenario', 'Scenario (system-call interface)', LIGHT, '\\\\\\'), ('not stopped', 'Not stopped', ORANGE, '///'), ('null trap', 'Null trap, same outcome', AQUA, '...'), ('depends', 'Undetermined', YELLOW, 'xxx')]
fig, ax = plt.subplots(figsize=(4.8, 2.7))
labels = ['%s (n=%d)' % (lab, sum(d['cheri5_by_vector'][k].values())) for k, lab in vec]
left = [0] * len(vec)
for key, lab, col, hatch in outs:
    vals = [d['cheri5_by_vector'][k].get(key, 0) for k, _ in vec]
    ax.barh(labels, vals, left=left, height=0.62, color=col, edgecolor='white', linewidth=1.2, hatch=hatch, label=lab)
    for i, v in enumerate(vals):
        if v >= 3: ax.text(left[i] + v / 2, i, str(v), ha='center', va='center', color=INK, bbox=dict(facecolor='white', edgecolor='none', pad=0.8, alpha=0.85))
    left = [l + v for l, v in zip(left, vals)]
ax.invert_yaxis(); ax.set_xlabel('Advisories'); ax.xaxis.grid(True, color=GRID, linewidth=0.6); ax.set_axisbelow(True); ax.set_xlim(0, 62)
ax.legend(loc='lower center', bbox_to_anchor=(0.45, 1.0), ncol=2, handlelength=1.6, fontsize=8, columnspacing=1.5)
fig.tight_layout(); fig.savefig(os.path.join(OUT, 'fig_cheri_vector.pdf'), bbox_inches='tight'); plt.close(fig)

# Figure: age of the defects
ages = d['ages']; st = d['age_stats']
fig, ax = plt.subplots(figsize=(4.8, 2.4))
n, bins, _ = ax.hist(ages, bins=range(0, 11), color=BLUE, edgecolor='white', linewidth=1.2)
for i, v in enumerate(n): ax.text(i + 0.5, v + 0.8, '%d' % v, ha='center', va='bottom', color=INK)
ax.axvline(st['median'], color=INK, linewidth=1.2, linestyle='--'); ax.text(st['median'] + 0.12, max(n) * 1.08, 'median %.1f years' % (int(st['median'] * 10) / 10.0), color=INK, va='center')
ax.set_xlabel('Years from first affected release to advisory'); ax.set_ylabel('Advisories'); ax.set_xticks(range(0, 11)); ax.set_ylim(0, max(n) * 1.2)
ax.yaxis.grid(True, color=GRID, linewidth=0.6); ax.set_axisbelow(True)
fig.tight_layout(); fig.savefig(os.path.join(OUT, 'fig_age.pdf')); plt.close(fig)
print('hist', [int(v) for v in n], 'n', len(ages))
