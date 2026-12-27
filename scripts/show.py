import json, sys, re, os
P = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
d = json.load(open(P + '/data/pilot/pilot.json')); a, b = int(sys.argv[1]), int(sys.argv[2]); L = int(sys.argv[3]) if len(sys.argv) > 3 else 2400
for o in d[a:b]:
    print("=" * 100); print(o['cve'], 'CWE', o['cwe'], o['severity'], '|', o['summary']); print("files:", [f for f in o['files'] if not f.startswith(('tests/', 'doc/', 'samples/'))][:5])
    desc = re.sub(r"\n{2,}", "\n", (o['description'] or '').replace('\r', ''))
    print(desc[:L])
