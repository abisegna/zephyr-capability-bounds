/*
 * R27. CVE-2026-19577: net_route_packet() of the port, unmodified, is given a next hop whose neighbour entry has no
 * link-layer address (nbr->idx == NET_NBR_LLADDR_UNKNOWN, 0xff). net_nbr_get_lladdr(0xff) then returns a pointer to
 * element 255 of net_neighbor_lladdr[8], which net_route_packet() reads. Fake Ethernet interface as in tests/net/ipv6.
 */
#include <zephyr/logging/log.h>
LOG_MODULE_REGISTER(orig_route, LOG_LEVEL_NONE); /* net_private.h needs a log module */
#include "harness.h"
#include <zephyr/net/net_if.h>
#include <zephyr/net/net_pkt.h>
#include <zephyr/net/ethernet.h>
#include "net_private.h"
#include "ipv6.h"
#include "nbr.h"
#include "route.h"

extern struct net_nbr_lladdr net_neighbor_lladdr[CONFIG_NET_IPV6_MAX_NEIGHBORS]; /* defined in nbr.c of the port */

static struct in6_addr my_addr = { { { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 } } };
static struct in6_addr hop[3] = {
	{ { { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11 } } }, /* with link-layer address */
	{ { { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12 } } }, /* with link-layer address */
	{ { { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x13 } } }, /* without */
};
static struct net_if *iface;
static volatile int tx_count, nbr_idx;

struct ctx { struct ethernet_context eth; };
static struct ctx ctx_data;
static int dev_init(const struct device *dev) { ARG_UNUSED(dev); return 0; }
static void if_init(struct net_if *i)
{
	static uint8_t mac[6] = { 0x00, 0x00, 0x5E, 0x00, 0x53, 0x01 };

	net_if_set_link_addr(i, mac, 6, NET_LINK_ETHERNET);
	ethernet_init(i);
}
static int tester_send(const struct device *dev, struct net_pkt *pkt) { ARG_UNUSED(dev); ARG_UNUSED(pkt); tx_count++; return 0; }
static const struct ethernet_api if_api = { .iface_api.init = if_init, .send = tester_send };
NET_DEVICE_INIT(orig_route, "orig_route", dev_init, NULL, &ctx_data, NULL, CONFIG_KERNEL_INIT_PRIORITY_DEFAULT, &if_api,
		ETHERNET_L2, NET_L2_GET_CTX_TYPE(ETHERNET_L2), NET_ETH_MTU);

/* A forwarded IPv6 packet: 2001:db8::2 to 2001:db8::99, 8 bytes of payload, link-layer source of 6 bytes. */
static struct net_pkt *build(void)
{
	static const uint8_t src_mac[6] = { 0x00, 0x00, 0x5E, 0x00, 0x53, 0x02 };
	static const uint8_t ip[48] = {
		0x60, 0, 0, 0, 0, 8, 59 /* no next header */, 64,
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
		0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99,
	};
	struct net_pkt *pkt = net_pkt_alloc_with_buffer(iface, sizeof(ip), AF_INET6, 0, K_MSEC(200));

	if (pkt == NULL) { return NULL; }
	net_pkt_write(pkt, ip, sizeof(ip)); net_pkt_set_overwrite(pkt, true); net_pkt_cursor_init(pkt);
	net_pkt_set_orig_iface(pkt, iface);
	net_pkt_set_ll_proto_type(pkt, NET_ETH_PTYPE_IPV6);
	net_linkaddr_create(net_pkt_lladdr_src(pkt), src_mac, sizeof(src_mac), NET_LINK_ETHERNET);
	return pkt;
}
static void t_route(void)
{
	struct net_pkt *pkt = build();

	if (pkt == NULL) { res = -7777; return; }
	res = net_route_packet(pkt, &hop[arg]);
	if (res < 0) { net_pkt_unref(pkt); }
	k_sleep(K_MSEC(100));
}
static void add(int n, const uint8_t last)
{
	uint8_t mac[6] = { 0x00, 0x00, 0x5E, 0x00, 0x53, last };
	struct net_linkaddr ll;
	struct net_nbr *nbr;

	net_linkaddr_create(&ll, mac, sizeof(mac), NET_LINK_ETHERNET);
	nbr = net_ipv6_nbr_add(iface, &hop[n], last ? &ll : NULL, false,
			       last ? NET_IPV6_NBR_STATE_STATIC : NET_IPV6_NBR_STATE_INCOMPLETE);
	printk("SETUP|nbr=%d|added=%d|idx=%d\n", n, nbr != NULL, nbr != NULL ? nbr->idx : -1);
}

int main(void)
{
	static const struct { int hop; const char *in; } c[] = {
		{ 0, "B1 next hop with link-layer address, idx 0; inside" },
		{ 1, "B2 next hop with link-layer address, idx 1; inside" },
		{ 2, "C1 next hop without link-layer address, idx 255; first byte at offset 2296 (2224 past end), read" },
	};
	char what[220];

	k_sleep(K_MSEC(200));
	iface = net_if_get_first_by_type(&NET_L2_GET_NAME(ETHERNET));
	printk("SETUP|iface=%d|addr_added=%d\n", iface != NULL,
	       iface != NULL && net_if_ipv6_addr_add(iface, &my_addr, NET_ADDR_MANUAL, 0) != NULL);
	add(0, 0x11);
	add(1, 0x12);
	add(2, 0);
	printk("SETUP|table=0x%lx|sizeof=%u|elem=%u|bounds_len=%lu|element255=0x%lx\n",
	       (unsigned long)(uintptr_t)net_neighbor_lladdr, (unsigned int)sizeof(net_neighbor_lladdr),
	       (unsigned int)sizeof(net_neighbor_lladdr[0]), LEN(net_neighbor_lladdr),
	       (unsigned long)(uintptr_t)net_neighbor_lladdr + 255UL * sizeof(net_neighbor_lladdr[0]));
	k_sleep(K_MSEC(300));
	/* The crafted case stays last: a trap inside net_route_packet() leaves the neighbour mutex taken. */
	for (size_t i = 0; i < ARRAY_SIZE(c); i++) {
		const char *o;
		int before = tx_count;

		o = run(t_route, c[i].hop);
		snprintk(what, sizeof(what), "net_neighbor_lladdr[%d] (%u bytes); %s; frames_sent=%d", CONFIG_NET_IPV6_MAX_NEIGHBORS,
			 (unsigned int)sizeof(net_neighbor_lladdr), c[i].in, tx_count - before);
		ROW("CVE-2026-19577", "net_route_packet", what, o);
	}
	printk("DONE|adv_orig_route_R27\n");
	return 0;
}
