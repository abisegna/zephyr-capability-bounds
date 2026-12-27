/*
 * net_buf fixed-pool overflow under CHERI purecap.
 * Models the vulnerable statement of CVE-2026-79982 and CVE-2026-18415
 * (net_buf_add_mem() of an oversized source into a fixed-pool buffer, CONFIG_ASSERT=n)
 * and of CVE-2026-10680 (net_buf_pull_mem() walking past the buffer).
 * Control: the same overflow on a k_malloc() buffer.
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <string.h>

#define SLOT 64   /* bt_hci_ep_pool slot on full-speed USB */
#define EVT  70   /* Read Supported Commands command-complete event */

NET_BUF_POOL_FIXED_DEFINE(pool, 4, SLOT, 0, NULL);

void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	printk(">>> fatal: reason=%u -> CHERI TRAP\nDONE\n", reason);
	for (;;) {
		k_busy_wait(1000000);
	}
}

static void show(const char *n, void *p)
{
	printk("%s: addr=%p cap_base=0x%lx cap_len=%lu\n", n, p,
	       (unsigned long)__builtin_cheri_base_get(p),
	       (unsigned long)__builtin_cheri_length_get(p));
}

int main(void)
{
	static uint8_t evt[EVT];
	struct net_buf *b0, *b1;

	printk("\n== netbuf_overflow on %s ==\n", CONFIG_BOARD_TARGET);
	memset(evt, 0xEE, sizeof(evt));

	b0 = net_buf_alloc(&pool, K_NO_WAIT);
	b1 = net_buf_alloc(&pool, K_NO_WAIT);
	net_buf_add_mem(b1, "SECRET-IN-NEIGHBOUR", 20);
	show("b0->data", b0->data);
	show("b1->data", b1->data);
	printk("slot size=%d, b1 - b0 = %ld\n", SLOT, (long)(b1->data - b0->data));

	printk("\n[A] net_buf_add_mem(b0, evt, %d) into a %d-byte slot (CVE-2026-79982/18415)\n", EVT, SLOT);
	net_buf_add_mem(b0, evt, EVT);
	printk("[A] no trap. b1 first bytes now: %02x %02x %02x %02x %02x %02x (was 'SECRET')\n",
	       b1->data[0], b1->data[1], b1->data[2], b1->data[3], b1->data[4], b1->data[5]);
	printk("[A] RESULT: %s\n", b1->data[0] == 0xEE ? "NEIGHBOUR CORRUPTED, NOT STOPPED" : "neighbour intact");

	printk("\n[B] net_buf_pull_mem() past the buffer (CVE-2026-10680)\n");
	net_buf_reset(b0);
	net_buf_add_mem(b0, "12345678", 8);
	memcpy(b1->data, "SECRET-IN-NEIGHBOUR", 20);
	(void)net_buf_pull_mem(b0, SLOT);          /* len underflow, data walks to next slot */
	printk("[B] no trap. read through b0: %c%c%c%c%c%c\n",
	       b0->data[0], b0->data[1], b0->data[2], b0->data[3], b0->data[4], b0->data[5]);
	printk("[B] RESULT: %s\n", b0->data[0] == 'S' ? "NEIGHBOUR LEAKED, NOT STOPPED" : "no leak");

	printk("\n[C] control: same %d-byte copy into k_malloc(%d)\n", EVT, SLOT);
	uint8_t *h = k_malloc(SLOT);
	show("heap buf", h);
	memcpy(h, evt, EVT);
	printk("[C] RESULT: no trap (unexpected)\nDONE\n");
	return 0;
}
