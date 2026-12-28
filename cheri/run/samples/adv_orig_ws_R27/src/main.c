/*
 * R27. CVE-2026-5067: handle_http1_to_websocket_upgrade() of the port, unmodified, is called with a client context whose
 * ws_sec_key holds the key. Only keys with a terminator are run: with 32 non-zero bytes the length that strlen() finds
 * depends on bytes of key_accept that the function does not initialise (see NOTES.md), so no input determines an access
 * outside the object. The socket descriptor is invalid: the first send fails and the function returns after the hashing.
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

static void t_ws(void)
{
	/* arg = key length, at most HTTP_SERVER_WS_MAX_SEC_KEY_LEN - 1, so the terminator is in the field */
	static const char key[] = "dGhlIHNhbXBsZSBub25jZQ==ABCDEFG";

	memset(&client, 0, sizeof(client));
	memcpy(client.ws_sec_key, key, (size_t)arg);
	client.fd = -1;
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
	one(24, "key_accept 69 B; benign 24-char key with terminator; inside");
	one(31, "key_accept 69 B; benign 31-char key with terminator (longest terminated); inside");
	printk("DONE|adv_orig_ws_R27\n");
	return 0;
}
