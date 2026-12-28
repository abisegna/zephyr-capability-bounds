# adv_orig_ws_R28 (copy of adv_orig_ws_R27 with the stale stack bytes set by the test): CVE-2026-5067 (GHSA-wgr4-9pwq-94vj)

Function: `handle_http1_to_websocket_upgrade()`, `subsys/net/lib/http/http_server_ws.c:34` of the port.
Object: `char key_accept[HTTP_SERVER_WS_MAX_SEC_KEY_LEN + sizeof(WS_MAGIC)]` (line 41), stack, 32 + 37 = 69 bytes, both builds.
Faulting access: line 50, `strlen(key_accept)` (read); then line 53, `strncpy(key_accept + key_len, ...)` (write) if key_len >= 69.

## Result: no input gives a determined out-of-bounds access (depends on uninitialised bytes)

- Lines 48-49: `key_len = MIN(68, 32) = 32`; `strncpy` reads at most the 32 bytes of `ws_sec_key` (inside the client structure, never past it) and writes `key_accept[0..31]`.
- Key with a NUL in the 32 bytes (length L <= 31): `strlen` = L; line 53 writes `[L, L+36)`, at most byte 66; SHA-1 reads L+36 <= 67 bytes. Inside.
- Key of 32 non-zero bytes: `key_accept` has no terminator from the input; `strlen` goes on into `key_accept[32..68]`, which nothing has written.
  It leaves the object only if all those 37 stack bytes are non-zero. The key does not decide this. No such case is run.
- If `strlen` returns > 68, `sizeof(key_accept) - 1 - key_len` (line 52) wraps, `olen` = 36, and line 53 writes past the object.
- `data/full` of the study describes the access as "over-read via strlen, then write; length depends on stack content": consistent with this.

Reachability over the network (read, not run): `http_server_http1.c:807-808` copies with `strncpy(..., MIN(32, offset))`, no terminator added.
With the default `HTTP_SERVER_MAX_HEADER_LEN=32`, `on_header_value` (line 776) drops values longer than 31, so byte 31 of a zeroed
`ws_sec_key` is never written and the field stays terminated. A field without terminator needs `HTTP_SERVER_MAX_HEADER_LEN >= 33`.
The port does not contain the later upstream length check.

## Cases (one boot, no CRAFT)

| case | input | first offset accessed past `key_accept` | bytes past end | access | integer | pure-capability |
|---|---|---|---|---|---|---|
| B1 | 24-char key, terminated | inside (bytes 0..59) | 0 | read/write | no trap | no trap |
| B2 | 31-char key, terminated | inside (bytes 0..66) | 0 | read/write | no trap | no trap |
| (not run) | 32 non-zero bytes, no terminator | depends on uninitialised bytes | undetermined | read, maybe write | no prediction | no prediction |

Expected: `return=-9` (-EBADF from the send stand-in), `sha1_input_len` 60 and 67.

## Settings and sources

- Port source compiled into the application: `subsys/net/lib/http/http_server_ws.c` (unmodified). `lib/utils/base64.c` through `CONFIG_BASE64=y`.
- `HTTP_SERVER` / `HTTP_SERVER_WEBSOCKET` are not enabled in Kconfig: they select mbedTLS, listed as `not-cloned` in `run/env_manifest_R12.log`.
  `CONFIG_WEBSOCKET`, `CONFIG_HTTP_SERVER` and the header sizes (Kconfig defaults) are compile definitions of the application.
- Stand-ins in `main.c`: `mbedtls_sha1` (records the length, does not read the input), `http_server_sendall` (returns -EBADF),
  `websocket_register`, `websocket_unregister`, `http_server_release_client`, `populate_request_ctx` (not reached).
- Non-default in `prj.conf`: networking test set (loopback, IPv4, sockets), BASE64, test random generator, larger stacks, ASSERT=n, LOG=n.

## Build risks (not built)

- Application-level `CONFIG_*` definitions may miss a value that a header of the port needs.
- `NET_DBG` and the socket headers are assumed to resolve as in the real build of `http_server_ws.c`.
- `char *` passed to `unsigned char *` in `mbedtls_sha1` gives a pointer-sign warning, as with the real header.

## R28: crafted case with the precondition set by the test

- `paint()` of the test fills 2,048 bytes of its own frame with 0xA5 and returns before each call of the function.
- Case C1 (CRAFT=1, own boot): 32 non-zero key bytes, no terminator. `strlen(key_accept)` then reads past byte 68 if the
  37 unwritten bytes of `key_accept` still hold 0xA5.
- The precondition is content of the stack left by an earlier call. The test does not show that a remote peer can set it.
