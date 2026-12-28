#!/usr/bin/env python3
"""R11, R12: builds the portable research archive from the development folder.
Usage: python3 -I scripts/build_artifact.py <output folder> <label>     label: R12 (before human adjudication) or R12-adjudicated
The archive keeps the folder layout of the development tree, so every script finds its inputs by a path relative to its own file.
Copied: the figures with their scripts and data (in figures/), the raw corpus and every derived table, the scripts, the audit material,
the scripts, configurations, sample programs and logs of the experiments on the port, the patch of the allocator, the benchmark
of the other defences, the container recipes. Not copied: the Zephyr trees and the container images (third-party, fetched by
tag or commit as README.md says), build products, notes and reviews, the manuscript and the script that compares its tables with the data.
Writes MANIFEST.sha256 (hash, size, path of every file) and VERSION.txt. It publishes nothing."""
import hashlib, os, shutil, sys, glob
R = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
if len(sys.argv) != 3: print(__doc__); sys.exit(2)
OUT, LABEL = os.path.abspath(sys.argv[1]), sys.argv[2]
if os.path.exists(OUT): print('refused: %s exists' % OUT); sys.exit(2)
SKIP_EXT = ('.aux', '.bbl', '.blg', '.fdb_latexmk', '.fls', '.log.tmp', '.out', '.pyc', '.zip', '.DS_Store', '.synctex.gz')
def want(rel):
    b = os.path.basename(rel)
    if rel == 'artifact_docs/.gitignore': return True      # for the repository
    if b.startswith('.') or b.endswith(SKIP_EXT) or '__pycache__' in rel: return False
    if rel == 'scripts/verify_tables.py': return False      # needs the manuscript, which is not in the archive
    if rel == 'scripts/short_supplement.py': return False   # needs the LaTeX sources of the report, which are not in the archive
    return True
TREES = ['data', 'scripts', 'audit', 'audit_packages', 'cheri/run', 'cheri/patches', 'overhead', 'repro', 'docker', 'artifact_docs']
n = 0
for t in TREES:
    for d, _, fs in os.walk(os.path.join(R, t)):
        for f in fs:
            src = os.path.join(d, f); rel = os.path.relpath(src, R)
            if not want(rel) or os.path.islink(src): continue
            if rel.startswith('artifact_docs/'): rel = rel[len('artifact_docs/'):]      # README, reproduce.sh, licences: at the root of the archive
            dst = os.path.join(OUT, rel); os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copyfile(src, dst); n += 1
            if rel.endswith('.sh'): os.chmod(dst, 0o755)
for src in sorted(glob.glob(os.path.join(R, 'draft/figures/src/*')) + glob.glob(os.path.join(R, 'draft/figures/fig_*.pdf'))):
    if os.path.isfile(src) and want(os.path.relpath(src, R)):
        dst = os.path.join(OUT, 'figures', os.path.basename(src)); os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copyfile(src, dst); n += 1
# extended report (methodology and results in full) and Online Resource 1 of the article (an excerpt of it)
for src_pdf, dst_pdf in (('draft/report.pdf', 'extended_report.pdf'), ('draft/supplement.pdf', 'online_resource_1.pdf')):
    sp = os.path.join(R, src_pdf)
    assert os.path.isfile(sp), sp
    os.makedirs(os.path.join(OUT, 'supplement'), exist_ok=True); shutil.copyfile(sp, os.path.join(OUT, 'supplement', dst_pdf)); n += 1
open(os.path.join(OUT, 'VERSION.txt'), 'w').write('%s\n' % LABEL)
lines = []
for d, _, fs in os.walk(OUT):
    for f in sorted(fs):
        p = os.path.join(d, f); rel = os.path.relpath(p, OUT)
        if rel != 'MANIFEST.sha256': b = open(p, 'rb').read(); lines.append('%s  %9d  %s' % (hashlib.sha256(b).hexdigest(), len(b), rel))
open(os.path.join(OUT, 'MANIFEST.sha256'), 'w').write('\n'.join(sorted(lines, key=lambda l: l.split()[2])) + '\n')
print('archive %s: %d files, %.1f MB, label %s' % (OUT, len(lines), sum(int(l.split()[1]) for l in lines) / 1e6, LABEL))
