/*
 * R28. CVE-2026-5067: handle_http1_to_websocket_upgrade() of the port, unmodified, is called with a client context whose
 * ws_sec_key holds the key. R27 ran only keys with a terminator. With 32 non-zero bytes the length that strlen() finds
 * depends on the 37 bytes of key_accept that the function does not initialise (see NOTES.md). Here the test sets that
 * precondition: before each call, paint() fills 2,048 bytes of its own stack frame with 0xA5 and returns, so the function
 * runs on a stack whose stale bytes are non-zero. The function and the keys are not changed.
 * The socket descriptor is invalid: the first send fails and the function returns after the hashing.
 */
#include "harness.h"
#include <errno.h>
#include <mbedtls/sha1.h>
#include <zephyr/net/websocket.h>
#include "headers/server_internal.h"

static struct http_client_ctx client;
static volatile long sha_len;

/* Stand-ins for what http_server_ws.c calls. SHA-1 does not read its input: only the length is recorded. */
int mbedtls_sha1(const unsigned char *input, size_t ilen, unsigned char output[20])
{
	ARG_UNUSED(input);
	sha_len = (long)ilen;
	memset(output, 0, 20);
	return 0;
}
int http_server_sendall(struct http_client_ctx *c, const void *buf, size_t len)
{
	ARG_UNUSED(c); ARG_UNUSED(buf); ARG_UNUSED(len);
	return -EBADF;
}
/* Not reached: the first send fails. */
int websocket_register(int s, uint8_t *b, size_t n) { ARG_UNUSED(s); ARG_UNUSED(b); ARG_UNUSED(n); return -ENOTSUP; }
int websocket_unregister(int s) { ARG_UNUSED(s); return -ENOTSUP; }
void http_server_release_client(struct http_client_ctx *c) { ARG_UNUSED(c); }
void populate_request_ctx(struct http_request_ctx *r, uint8_t *d, size_t n, struct http_header_capture_ctx *h)
{
	ARG_UNUSED(r); ARG_UNUSED(d); ARG_UNUSED(n); ARG_UNUSED(h);
}

static __noinline void paint(void)
{
	volatile uint8_t fill[2048];

	for (size_t i = 0; i < sizeof(fill); i++) {
		fill[i] = 0xA5;
	}
}

static void t_ws(void)
{
	/* arg = number of key bytes copied: 24 or 31 leave a terminator in the 32-byte field, 32 leaves none */
	static const char key[] = "dGhlIHNhbXBsZSBub25jZQ==ABCDEFGH";

	memset(&client, 0, sizeof(client));
	memcpy(client.ws_sec_key, key, (size_t)arg);
	client.fd = -1;
	paint();
	res = handle_http1_to_websocket_upgrade(&client);
}

static void one(long n, const char *what)
{
	const char *o;

	sha_len = -1;
	o = run(t_ws, n);
	ROW("CVE-2026-5067", "handle_http1_to_websocket_upgrade", what, o);
	printk("INFO|key_len=%ld|sha1_input_len=%ld|key_accept_size=69\n", n, (long)sha_len);
}

int main(void)
{
	BUILD_ASSERT(HTTP_SERVER_WS_MAX_SEC_KEY_LEN == 32);
	BUILD_ASSERT(sizeof(client.ws_sec_key) == 32);
#ifndef CRAFT
	one(24, "key_accept 69 B, stale stack bytes 0xA5; benign 24-char key with terminator; inside");
	one(31, "key_accept 69 B, stale stack bytes 0xA5; benign 31-char key with terminator; inside");
#else
	one(32, "key_accept 69 B, stale stack bytes 0xA5; 32 non-zero key bytes, no terminator; strlen reads past byte 68");
#endif
	printk("DONE|adv_orig_ws_R28\n");
	return 0;
}
