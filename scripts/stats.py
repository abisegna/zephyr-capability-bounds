import json, sys, re, random
from collections import Counter
rows = [r for r in json.load(open(sys.argv[1])) if not r.get("embargo")]
mem = [r for r in rows if r["mem"]]
print("fixed-in version, memory-safety CVEs:")
c = Counter((r["fixed"][0] if r["fixed"] else "n/a") for r in mem)
for v, n in sorted(c.items(), key=lambda x: -x[1])[:14]: print("  v%s: %d" % (v, n))
def sub(r):
    t = r["first"].lower()
    for n, p in [("dns/mdns/llmnr", r"\bdns|mdns|llmnr"), ("ipv6/6lo/icmp", r"ipv6|6lo|icmpv6|\bnd\b|rpl"), ("ipv4/tcp/udp/dhcp", r"ipv4|\btcp|\budp|dhcp|icmp|\barp"),
                 ("coap/lwm2m", r"coap|lwm2m"), ("mqtt/http/ws/tls", r"mqtt|http|websocket|tls|sntp"), ("bluetooth", r"bluetooth|\bbt[ _:]|ble\b|hci|l2cap|gatt|mesh|att\b|iso\b|audio|bap|csip|ots"),
                 ("usb", r"\busb|dfu|cdc|hid\b|rndis|msc"), ("canbus", r"canbus|isotp|iso-tp|can:|\bcan bus|socketcan"), ("wifi/modem/drivers", r"wifi|wi-fi|eswifi|modem|driver|esp|\bnrf|uart|spi|i2c"),
                 ("fs/settings", r"littlefs|fatfs|\bfs\b|ext2|settings|nvs|zms"), ("shell", r"shell"), ("mgmt/mcumgr", r"mcumgr|updatehub|hawkbit|img_mgmt"), ("kernel/syscall", r"syscall|userspace|kernel|k_")]:
        if re.search(p, t): return n
    return "other"
m26 = [r for r in mem if r["cve"].startswith("2026")]
print("\n2026 memory-safety CVEs by subsystem (first paragraph, single label):")
for s, n in Counter(sub(r) for r in m26).most_common(): print("  %-22s %d" % (s, n))
random.seed(7)
print("\nsample:")
for r in random.sample(m26, 14): print(" ", r["cve"], "|", (r["fixed"] or ["?"])[0], "|", r["first"][:120])
