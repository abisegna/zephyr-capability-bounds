/*
 * R26, class A (original function of the port, unmodified, called with a crafted input). Three advisories that the
 * inspection finds supported:
 * CVE-2026-10666  net_ipaddr_parse(): the port digits after the colon are copied into char ipaddr[17] on the stack.
 * CVE-2026-10773  net_dhcpv4_msg_type_name(): the index is checked against sizeof(name), not against its 8 elements.
 * CVE-2026-12630  net_6lo_uncompress_hdr_diff(): a 4-bit field indexes a table of 13 bytes.
 */
#include "harness.h"
#include <zephyr/net/net_ip.h>
#include <zephyr/net/dhcpv4.h>
#include <zephyr/net/net_pkt.h>
#include "6lo.h"

static char str[80];
static void t_parse(void)
{
	struct sockaddr addr;
	int digits = (int)arg;

	strcpy(str, "192.0.2.1:");
	for (int i = 0; i < digits; i++) { str[10 + i] = '1'; }
	str[10 + digits] = '\0';
	res = net_ipaddr_parse(str, strlen(str), &addr);
}
static volatile const char *sink;
static void t_dhcp(void) { sink = net_dhcpv4_msg_type_name((enum net_dhcpv4_msg_type)arg); res = (sink != NULL); }
static void t_6lo(void)
{
	struct net_pkt *pkt = net_pkt_alloc_with_buffer(NULL, 8, AF_UNSPEC, 0, K_NO_WAIT);
	static const uint8_t pad[6];
	uint8_t hdr[2] = { 0x7B, (uint8_t)arg };

	if (pkt == NULL) { res = -7777; return; }
	net_pkt_write(pkt, hdr, 2); net_pkt_write(pkt, pad, sizeof(pad));
	res = net_6lo_uncompress_hdr_diff(pkt);
	net_pkt_unref(pkt);
}

int main(void)
{
	static const int digits[] = { 2, 16, 17, 30, 60 };
	static const int types[] = { 8, 9, 16, 64 };
	static const int da[] = { 0x0C, 0x0D, 0x0F };
	char what[64];

	k_sleep(K_MSEC(200));
	for (size_t i = 0; i < ARRAY_SIZE(digits); i++) {
		const char *o = run(t_parse, digits[i]);

		snprintk(what, sizeof(what), "ipaddr[17] on stack; port digits=%d; last byte written at offset %d", digits[i], digits[i]);
		ROW("CVE-2026-10666", "net_ipaddr_parse", what, o);
	}
	for (size_t i = 0; i < ARRAY_SIZE(types); i++) {
		const char *o = run(t_dhcp, types[i]);

		snprintk(what, sizeof(what), "name[8] pointers; msg_type=%d; element read=%d", types[i], types[i] - 1);
		ROW("CVE-2026-10773", "net_dhcpv4_msg_type_name", what, o);
	}
	for (size_t i = 0; i < ARRAY_SIZE(da); i++) {
		const char *o = run(t_6lo, da[i]);

		snprintk(what, sizeof(what), "da_inline_size_table[13]; index=%d", da[i]);
		ROW("CVE-2026-12630", "net_6lo_uncompress_hdr_diff", what, o);
	}
	printk("DONE|orig_net\n");
	return 0;
}
