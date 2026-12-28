# adv_orig_tls_R27: CVE-2026-5066

## Blocker: the program cannot build in the present environment
The mbedTLS library is not available. `zephyr/west.yml:302` pins module `mbedtls` (modules/crypto/mbedtls,
5f889934359deccf421554c7045a8381ef75298f); `cheri/run/env_manifest_R12.log:67` records it as `not-cloned` in the container,
and no copy was found next to the port (`zephyr/modules/mbedtls` holds only the Zephyr glue). `sockets_tls.c` needs the
mbedTLS headers and sources. Nothing was stubbed or replaced. With the module at that revision the program is ready to try.

## Target
- File: `zephyr/subsys/net/lib/sockets/sockets_tls.c`. Faulting access: line 707, `memcpy(&peer_addr, addr, addrlen)` in
  `tls_session_restore` (may be inlined into `ztls_connect_ctx`). Write.
- Object: `struct sockaddr peer_addr = { 0 };` (line 700), on the stack. 8 bytes in both builds with IPv4 only
  (`NET_SOCKADDR_MAX_SIZE` = `sizeof(struct sockaddr_in)`, net_ip.h:360-364).
- The copy in `tls_session_store` (line 677) is not reached: it runs only after a successful handshake.
- Path: zsock_connect -> ztls_connect_ctx -> zsock_connect (inner TCP) -> net_context_connect -> tls_session_restore.
- Length checks on addrlen: only lower bounds (`net_context_connect`, IPv4 branch: `addrlen < sizeof(struct sockaddr_in)`
  gives -EINVAL). `ztls_connect_ctx`, `zsock_connect_ctx`, `net_tcp_connect` have no upper bound. The only upper bound is in
  `z_vrfy_zsock_connect` (sockets.c, `addrlen <= sizeof(struct sockaddr_storage)`), compiled only with CONFIG_USERSPACE
  (not set here). No fix present at line 707.

## Cases (one boot per CRAFT value; each boot runs the benign case and one crafted case)
| case | addrlen | first offset | bytes past end | access | integer | pure-capability |
|---|---|---|---|---|---|---|
| benign | 8 | inside | 0 | write | no trap | no trap |
| CRAFT=1 | 9 | 8 | 1 | write | no trap | trap |
| CRAFT=2 | 16 | 8 | 8 | write | no prediction | trap |
| CRAFT=3 | 64 | 8 | 56 | write | no prediction | trap |

- Pure-capability: the stack object's capability has length 8, so the first byte at offset 8 faults in memcpy.
- Integer: 1 byte (value 0) past the object should fall in padding or a neighbouring local; 8 and 56 bytes can reach other
  locals, saved registers or the return address of the thread's own stack, depending on the frame layout.
- Expected `return` of a call that does not fault: -ETIMEDOUT (or another negative errno from the failed handshake). The
  copy happens before the handshake, so that value still shows the path was taken. -EINVAL or -ECONNREFUSED would mean it
  was not reached.
- One crafted case per boot because a thread aborted inside connect keeps the descriptor mutex, a TLS context, a TCP
  context and mbedTLS heap.

## Non-default settings
prj.conf: networking with loopback, IPv4 only, TCP, sockets, SOCKOPT_TLS, TLS_MAX_CONTEXTS=4, CONNECT_TIMEOUT=500,
ZVFS_OPEN_MAX=20, context/connection/packet counts, mbedTLS with its own heap (60000) and PSK key exchange, test random
generator, larger stacks, ASSERT=n, NET_TEST=y. The session cache is enabled by setsockopt (off by default; the advisory
path needs it). No check of the port is disabled.

## Port sources compiled into the application
None; the port's own libraries are used.

## Build risks not ruled out
- mbedTLS module missing (certain, see above); it may also need purecap porting that the upstream module does not have.
- The minimal libc may be insufficient for mbedTLS (tests/net/socket/tls sets CONFIG_REQUIRES_FULL_LIBC=y, not set here).
- Kconfig dependencies or warnings that only a configure step shows; mbedTLS heap size in the pure-capability build.
