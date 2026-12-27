#!/usr/bin/env python3
"""R11: compares the files of the archive with MANIFEST.sha256. Run from anywhere: python3 -I scripts/check_manifest.py [prefix ...]
With prefixes, only the paths that start with one of them are compared (for example data/ audit/). Exit code 1 if a listed file
is missing or differs. Files that the manifest does not list are reported and do not fail the check."""
import hashlib, os, sys
R = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')); pre = tuple(sys.argv[1:])
man = {}
for l in open(os.path.join(R, 'MANIFEST.sha256')):
    h, _, p = l.split(None, 2); man[p.strip()] = h
sel = {p: h for p, h in man.items() if not pre or p.startswith(pre)}; bad = []
for p, h in sorted(sel.items()):
    f = os.path.join(R, p)
    if not os.path.exists(f): bad.append('missing   ' + p)
    elif hashlib.sha256(open(f, 'rb').read()).hexdigest() != h: bad.append('differs   ' + p)
new = []
for d, _, fs in os.walk(R):
    for f in fs:
        rel = os.path.relpath(os.path.join(d, f), R)
        if rel not in man and (not pre or rel.startswith(pre)) and rel != 'MANIFEST.sha256' and '__pycache__' not in rel: new.append(rel)
print('compared %d files: %d identical, %d missing or different; %d files not in the manifest' % (len(sel), len(sel) - len(bad), len(bad), len(new)))
for b in bad: print('  ' + b)
for x in sorted(new)[:20]: print('  new       ' + x)
sys.exit(1 if bad else 0)
