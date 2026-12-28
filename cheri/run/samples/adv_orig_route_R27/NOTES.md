# CVE-2026-19577, net_route_packet (port tree, unmodified)

- Faulting access: `subsys/net/ip/route.c:1068-1069` (`memcmp(..., lladdr->addr, lladdr->len)`; the load of `lladdr->len` comes first).
  The pointer is obtained at `route.c:1050` from `net_nbr_get_lladdr(nbr->idx)` (`subsys/net/ip/nbr.c`), whose only check is
  `NET_ASSERT` (a no-op with CONFIG_ASSERT=n). No check of `nbr->idx == 0xff` in the port: not fixed.
- Object: `struct net_nbr_lladdr net_neighbor_lladdr[CONFIG_NET_IPV6_MAX_NEIGHBORS];` (`nbr.c`, NET_NBR_LLADDR_INIT).
  Element = net_linkaddr {type, len, addr[6]} + ref = 9 bytes; 8 elements = 72 bytes, the same in both builds (no pointers).
- Entry point: `net_route_packet()` (`route.h`), fake Ethernet interface as in `tests/net/ipv6`.

| case | input | first offset accessed | bytes past end | r/w |
|------|-------|-----------------------|----------------|-----|
| B1 | next hop with lladdr, idx 0 | inside | 0 | read |
| B2 | next hop with lladdr, idx 1 | inside (element 1) | 0 | read |
| C1 | next hop added with lladdr NULL, idx 0xff | 2296 (element 255 starts at 2295) | 2224 (offset - 72) | read |

Only one crafted case: the index of an unlinked neighbour is always 0xff and linked ones are 0..7, so the offset is fixed.
C1 is last and the only crafted case, so no CRAFT definition is needed (a trap leaves `nbr_lock` taken; nothing uses it afterwards).

## Expectations
- B1, B2: no trap in both builds; return 0, frames_sent=1.
- C1, pure-capability: trap. The capability of the table is 72 bytes long (element bounds, if narrower, are still inside it)
  and the load is 2224 bytes past its end.
- C1, integer pointers: no trap (the address is about 2.3 KB above a .bss object, in RAM). Return value: no prediction, it
  depends on the bytes there. If they are zero (len 0), memcmp returns 0 and the function returns -22 (-EINVAL, "Src ll and
  Dst ll are same"); otherwise it may go on, copy up to 6 of those bytes into the destination lladdr (`route.c:1087`) and send.

## What lies 2295 bytes past the start
Fixed only at link time (other .bss/.data objects); not known without a build. The program prints the table address and the
address of element 255 (`SETUP|table=...|element255=...`); look that address up in `build/zephyr/zephyr.map`. main.c does not
read it.

## Settings and sources
- Non-default: NET_L2_ETHERNET=y, NET_L2_DUMMY=n, NET_IPV4=n, NET_IPV6=y, NET_IPV6_DAD=n, NET_IPV6_MLD=n, NET_TEST=y,
  ASSERT=n, packet/buffer counts, stack sizes, test random generator. NET_IPV6_MAX_NEIGHBORS default 8; NET_ROUTE default y.
- No port source file is compiled into the application (the kernel build supplies route.c, nbr.c, ipv6_nbr.c);
  `subsys/net/ip` is only added to the include path.
- CONFIG_NET_ROUTING has no prompt and nothing selects it, so `net_pkt_orig_iface()` returns `pkt->iface`; setting the
  original interface is a no-op. All three L2 tests of `route.c` still see Ethernet.

## Build risks (not built)
- `-Werror`-free compile of main.c against the internal headers (net_private.h, ipv6.h, nbr.h, route.h) not verified.
- Run-time: if the interface does not come up, benign cases return -5 (-EIO) with frames_sent=0; C1 is unaffected, since
  the access precedes the send.
- The neighbour of C1 is INCOMPLETE, so net_ipv6_nbr_add sends one Neighbor Solicitation through the fake interface.
