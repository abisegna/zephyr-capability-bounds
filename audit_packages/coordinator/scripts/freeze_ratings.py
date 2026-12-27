#!/usr/bin/env python3
"""R11: custody of the returned rating files, before arbitration. For the coordinator.
Usage: python3 -I scripts/freeze_ratings.py <file> [<file> ...] out=<new folder>
Copies each file to the folder and writes MANIFEST.txt with the SHA-256, the size and the time of the freeze (UTC).
It refuses to write into an existing folder, so a frozen set is never overwritten. It reads no key and scores nothing."""
import hashlib, os, shutil, sys, datetime
def main(argv):
    files = [a for a in argv[1:] if not a.startswith('out=')]; out = [a[4:] for a in argv[1:] if a.startswith('out=')]
    if not files or len(out) != 1: print(__doc__); return 2
    if os.path.exists(out[0]): print('refused: %s exists' % out[0]); return 2
    if len({os.path.basename(f) for f in files}) != len(files): print('refused: two files have the same name'); return 2
    os.makedirs(out[0]); lines = ['frozen %s UTC' % datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')]
    for f in files:
        d = open(f, 'rb').read(); shutil.copyfile(f, os.path.join(out[0], os.path.basename(f)))
        lines.append('%s  %d bytes  %s' % (hashlib.sha256(d).hexdigest(), len(d), os.path.basename(f)))
    open(os.path.join(out[0], 'MANIFEST.txt'), 'w').write('\n'.join(lines) + '\n'); print('\n'.join(lines)); return 0
if __name__ == '__main__': sys.exit(main(sys.argv))
