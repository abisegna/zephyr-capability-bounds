import re, sys, glob, json, os
d = sys.argv[1]
MEM = re.compile(r"overflow|out[- ]of[- ]bounds|out of bound|oob|use[- ]after[- ]free|double[- ]free|null pointer|null[- ]deref|memory corruption|memory[- ]safety|buffer over|over-?read|over-?write|underflow|uninitiali|off[- ]by[- ]one|dangling|CWE-(119|120|121|122|125|126|127|129|131|170|190|191|415|416|476|787|788|805|822|823|824|825|843)", re.I)
SUB = [("bluetooth", r"bluetooth|\bbt\b|\bble\b|hci|l2cap|gatt|\bsmp\b|mesh|\bll\b|controller"),
       ("net-ip", r"\bipv?[46]\b|\btcp\b|\budp\b|icmp|dhcp|\bdns\b|mdns|llmnr|6lowpan|ieee ?802\.15\.4|\bnet\b|socket|ethernet|ppp|\barp\b"),
       ("net-app", r"mqtt|coap|lwm2m|http|websocket|tls|mbedtls|sntp|telnet"),
       ("usb", r"\busb\b|dfu|mass storage|cdc|rndis|hid"),
       ("shell", r"shell|console|uart"),
       ("fs", r"littlefs|fatfs|file ?system|\bfs\b|ext2|settings|nvs"),
       ("kernel/syscall", r"syscall|system call|userspace|user mode|kernel|k_object|thread"),
       ("can", r"\bcan\b|canbus|isotp|iso-tp"),
       ("mgmt", r"mcumgr|\bsmp server\b|updatehub|hawkbit|mcuboot|\bimg\b"),
       ("wifi/driver", r"wifi|wi-fi|eswifi|driver|modem|esp32|nrf"),
       ]
rows = []
for f in sorted(glob.glob(os.path.join(d, "vuln_*.rst"))):
    txt = open(f, encoding="utf-8", errors="replace").read()
    parts = re.split(r"^:cve:`(\d{4}-\d+)`\s*\n[-=~^]+\s*$", txt, flags=re.M)
    for i in range(1, len(parts), 2):
        cve, body = parts[i], parts[i+1]
        if re.search(r"under embargo|embargo until", body, re.I) and len(body) < 200:
            rows.append(dict(cve=cve, embargo=True)); continue
        mem = bool(MEM.search(body))
        subs = [n for n, p in SUB if re.search(p, body[:900], re.I)]
        fixed = re.findall(r"fixed in main for v(\d+\.\d+(?:\.\d+)?)", body)
        first = " ".join(body.strip().split("\n\n")[0].split())[:150]
        rows.append(dict(cve=cve, mem=mem, subs=subs, fixed=fixed[:1], first=first, embargo=False))
json.dump(rows, open(os.path.join(d, "cves.json"), "w"), indent=1)
from collections import Counter
tot = len(rows); emb = sum(r.get("embargo") for r in rows)
pub = [r for r in rows if not r.get("embargo")]
mem = [r for r in pub if r["mem"]]
print("total entries", tot, "embargoed", emb, "public", len(pub), "memory-safety (keyword)", len(mem))
print("by year (all/mem):")
cy = Counter(r["cve"][:4] for r in pub); cm = Counter(r["cve"][:4] for r in mem)
for y in sorted(cy): print(" ", y, cy[y], cm[y])
cs = Counter(s for r in mem for s in (r["subs"] or ["other"]))
print("memory-safety by subsystem (multi-label):"); 
for s, n in cs.most_common(): print(" ", s, n)
