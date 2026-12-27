"""Build overhead tables from ROW lines. Usage: table.py <rows file> <baseline name> [<rows file> <baseline> ...]"""
import re, sys

def load(path):
    out = {}
    for line in open(path):
        f = line.strip().split('|')
        if len(f) < 6 or f[0] != 'ROW' or f[2] == 'BUILD_FAIL' or 'RESULT' not in f:
            if f[0] == 'ROW': print('  ! riga non usabile:', line.strip()[:150])
            continue
        kv = dict(x.split('=') for x in f[6:] if '=' in x)
        out[f[1]] = dict(text=int(f[2]), data=int(f[3]), bss=int(f[4]), compute=int(kv['compute']), kobj=int(kv['kobj']), ping=int(kv['ping']), loop=int(kv['loop']), lst=int(kv['list']), same=kv.get('same'))
    return out

def pct(a, b): return '%+.1f%%' % (100.0 * (a - b) / b)
def rat(a, b): return ('%.2f' % (a / b)).replace('.', ',') + 'x'

args = sys.argv[1:]
for path, base in zip(args[0::2], args[1::2]):
    r = load(path); b = r[base]
    print('\n%s (baseline %s: flash %d B, RAM %d B, compute %d, loop %d, list %d, kobj %d, ping %d cicli)' % (path.split('/')[-1], base, b['text'] + b['data'], b['data'] + b['bss'], b['compute'], b['loop'], b['lst'], b['kobj'], b['ping']))
    print('| Config | Flash B | Flash | RAM B | RAM | Calcolo+libc | Ciclo array | Lista | Oggetti kernel | Cambi contesto | 3 run uguali |\n|---|---|---|---|---|---|---|---|---|---|---|')
    for k, v in r.items():
        if k == base: continue
        fl, ram = v['text'] + v['data'], v['data'] + v['bss']
        print('| %s | %d | %s | %d | %s | %s | %s | %s | %s | %s | %s |' % (k, fl, pct(fl, b['text'] + b['data']), ram, pct(ram, b['data'] + b['bss']), rat(v['compute'], b['compute']), rat(v['loop'], b['loop']), rat(v['lst'], b['lst']), rat(v['kobj'], b['kobj']), rat(v['ping'], b['ping']), v['same']))
