/*
 * R29: cost of CONFIG_NET_BUF_HARDENING on Cortex-M3. The three phases of legal use of cheri/run/samples/netbuf_cost
 * (allocation and release; a sequence on a fresh buffer; the data path on one buffer), delimited by reads of the
 * cycle counter (QEMU icount: fixed virtual time per instruction). Built without the option and with it.
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <string.h>

#define COUNT 4
#define N 2000
#ifndef CONFIG_QEMU_ICOUNT_SHIFT
#define CONFIG_QEMU_ICOUNT_SHIFT -1
#endif
NET_BUF_POOL_FIXED_DEFINE(fpool, COUNT, 64, 0, NULL);
static uint8_t src[32];

int main(void)
{
	struct net_buf *x; uint32_t c0, c1, c2, c3, sum = 0;

	for (int i = 0; i < 32; i++) { src[i] = (uint8_t)(i * 7 + 1); }
	c0 = k_cycle_get_32();
	for (int i = 0; i < N; i++) { x = net_buf_alloc(&fpool, K_NO_WAIT); sum += x->size; net_buf_unref(x); }
	c1 = k_cycle_get_32();
	for (int i = 0; i < N; i++) {
		x = net_buf_alloc(&fpool, K_NO_WAIT);
		net_buf_reserve(x, 8);
		net_buf_add_mem(x, src, 32);
		net_buf_push_u8(x, (uint8_t)i);
		sum += net_buf_pull_u8(x);
		sum += x->data[i & 31];
		net_buf_unref(x);
	}
	c2 = k_cycle_get_32();
	x = net_buf_alloc(&fpool, K_NO_WAIT);
	for (int i = 0; i < N; i++) {
		net_buf_add_mem(x, src, 32);
		sum += x->data[i & 31];
		net_buf_reset(x);
	}
	net_buf_unref(x);
	c3 = k_cycle_get_32();
	printk("RESULT|hardening=%d|n=%d|alloc=%u|seq=%u|data=%u|sum=%u|hz=%u|shift=%d\n", IS_ENABLED(CONFIG_NET_BUF_HARDENING), N, c1 - c0, c2 - c1, c3 - c2,
	       sum, (unsigned int)sys_clock_hw_cycles_per_sec(), CONFIG_QEMU_ICOUNT_SHIFT);
	return 0;
}
