/*
 * Marginal cost of per-buffer bounds in the fixed allocator of lib/net_buf on CHERI purecap.
 * Built twice from the same source and configuration: as is, and with NETBUF_CHERI_BOUNDS.
 * Prints the bounds of the data capability of every slot, then three phases of legal use
 * delimited by reads of the cycle counter (QEMU icount: fixed virtual time per instruction).
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <string.h>

#ifndef COST_SLOT
#define COST_SLOT 64
#endif
#define COUNT 4
#define N 2000
#ifndef CONFIG_QEMU_ICOUNT_SHIFT
#define CONFIG_QEMU_ICOUNT_SHIFT -1
#endif

NET_BUF_POOL_FIXED_DEFINE(fpool, COUNT, COST_SLOT, 0, NULL);

#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get(p))

static uint8_t src[32];

int main(void)
{
	struct net_buf *b[COUNT];
	struct net_buf *x;
	uint32_t c0, c1, c2, c3, sum = 0;
	unsigned long a0;

	for (int i = 0; i < 32; i++) { src[i] = (uint8_t)(i * 7 + 1); }
	for (int i = 0; i < COUNT; i++) { b[i] = net_buf_alloc(&fpool, K_NO_WAIT); }
	a0 = ADDR(b[0]->data);
	for (int i = 0; i < COUNT; i++) {
		/* offsets are relative to the address of slot 0 */
		printk("SLOT|size=%d|i=%d|addr_off=%ld|base_off=%ld|len=%lu|exact=%d\n", COST_SLOT, i,
		       (long)(ADDR(b[i]->data) - a0), (long)(BASE(b[i]->data) - a0), LEN(b[i]->data),
		       (BASE(b[i]->data) == ADDR(b[i]->data) && LEN(b[i]->data) == COST_SLOT) ? 1 : 0);
	}
	for (int i = 0; i < COUNT; i++) { net_buf_unref(b[i]); }

	/* phase 1: allocation and release, the path that the change touches */
	c0 = k_cycle_get_32();
	for (int i = 0; i < N; i++) { x = net_buf_alloc(&fpool, K_NO_WAIT); sum += x->size; net_buf_unref(x); }
	c1 = k_cycle_get_32();
	/* phase 2: legal sequence on a fresh buffer: reserve, append, push, pull, read, release */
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
	/* phase 3: data path on one buffer, no allocation */
	x = net_buf_alloc(&fpool, K_NO_WAIT);
	for (int i = 0; i < N; i++) {
		net_buf_add_mem(x, src, 32);
		sum += x->data[i & 31];
		net_buf_reset(x);
	}
	net_buf_unref(x);
	c3 = k_cycle_get_32();
	printk("RESULT|size=%d|n=%d|alloc=%u|seq=%u|data=%u|sum=%u|hz=%u|shift=%d\n", COST_SLOT, N, c1 - c0, c2 - c1, c3 - c2,
	       sum, (unsigned int)sys_clock_hw_cycles_per_sec(), CONFIG_QEMU_ICOUNT_SHIFT);
	/* untimed replay with explicit counters (added for R7): operations completed, return values, addresses */
	{
		unsigned int ok1 = 0, ok2 = 0, ok3 = 0, bytes2 = 0, bytes3 = 0, pulls = 0, sum1 = 0, sum2 = 0, sum3 = 0, hr = 0, len2 = 0, len3 = 0;
		unsigned long d2 = 0, d3 = 0;

		for (int i = 0; i < N; i++) { x = net_buf_alloc(&fpool, K_NO_WAIT); if (x) { ok1++; sum1 += x->size; net_buf_unref(x); } }
		for (int i = 0; i < N; i++) {
			x = net_buf_alloc(&fpool, K_NO_WAIT);
			if (!x) { continue; }
			ok2++; net_buf_reserve(x, 8); hr += net_buf_headroom(x);
			if (net_buf_add_mem(x, src, 32)) { bytes2 += 32; }
			net_buf_push_u8(x, (uint8_t)i);
			len2 += x->len; d2 = ADDR(x->data);
			sum2 += net_buf_pull_u8(x); pulls++;
			sum2 += x->data[i & 31];
			net_buf_unref(x);
		}
		x = net_buf_alloc(&fpool, K_NO_WAIT);
		for (int i = 0; i < N; i++) {
			if (net_buf_add_mem(x, src, 32)) { bytes3 += 32; }
			len3 += x->len; d3 = ADDR(x->data); ok3++;
			sum3 += x->data[i & 31];
			net_buf_reset(x);
		}
		net_buf_unref(x);
		printk("CHECK|size=%d|allocs=%u,%u|iters3=%u|bytes=%u,%u|len=%u,%u|headroom=%u|pulls=%u|sums=%u,%u,%u|src_mod16=%lu|dst2_mod16=%lu|dst3_mod16=%lu|slot2=%ld|slot3=%ld\n",
		       COST_SLOT, ok1, ok2, ok3, bytes2, bytes3, len2, len3, hr, pulls, sum1, sum2, sum3, ADDR(src) % 16, d2 % 16, d3 % 16,
		       (long)(d2 - a0), (long)(d3 - a0));
	}
	return 0;
}
