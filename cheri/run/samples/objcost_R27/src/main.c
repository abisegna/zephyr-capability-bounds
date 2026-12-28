/*
 * R27: executed cost of the bounds added to the ring buffer, to the two packet buffers and to the
 * block allocator (OBJ_CHERI_BOUNDS). Built twice from the same source and configuration: port as is,
 * and with the changes. Each phase repeats N times a legal sequence on one interface, between two
 * reads of the cycle counter (QEMU icount: fixed virtual time per instruction). The accesses stay
 * inside the requested object and inside the first block, so they are legal in both builds.
 */
#include <zephyr/kernel.h>
#include <zephyr/sys/ring_buffer.h>
#include <zephyr/sys/mpsc_pbuf.h>
#include <zephyr/sys/spsc_pbuf.h>
#include <zephyr/sys/mem_blocks.h>
#include <string.h>

#define N 2000
#ifndef CONFIG_QEMU_ICOUNT_SHIFT
#define CONFIG_QEMU_ICOUNT_SHIFT -1
#endif
#define LEN(p) ((unsigned long)__builtin_cheri_length_get(p))

RING_BUF_DECLARE(my_ring, 256);
SYS_MEM_BLOCKS_DEFINE(my_blocks, 64, 16, 16);
static uint32_t mp_mem[64];
static struct mpsc_pbuf_buffer mp;
static uint32_t mp_wlen(const union mpsc_pbuf_generic *packet) { ARG_UNUSED(packet); return 4; }
static void mp_drop(const struct mpsc_pbuf_buffer *buffer, const union mpsc_pbuf_generic *packet) { ARG_UNUSED(buffer); ARG_UNUSED(packet); }
static uint8_t __aligned(16) sp_mem[256];

int main(void)
{
	const struct mpsc_pbuf_buffer_config cfg = { .buf = mp_mem, .size = ARRAY_SIZE(mp_mem), .notify_drop = mp_drop, .get_wlen = mp_wlen, .flags = 0 };
	struct spsc_pbuf *sp;
	uint32_t c0, c1, c2, c3, c4, c5;
	unsigned int ok_ring = 0, ok_mpsc = 0, ok_spsc = 0, ok_blk1 = 0, ok_blk3 = 0, sum = 0;
	unsigned long l_ring = 0, l_mpsc = 0, l_spsc = 0, l_blk1 = 0, l_blk3 = 0;
	uint8_t *d;
	char *c;
	void *blk;
	union mpsc_pbuf_generic *m;
	const union mpsc_pbuf_generic *mc;

	mpsc_pbuf_init(&mp, &cfg);
	sp = spsc_pbuf_init(sp_mem, sizeof(sp_mem), 0);

	c0 = k_cycle_get_32();
	for (int i = 0; i < N; i++) {
		if (ring_buf_put_claim(&my_ring, &d, 16) == 16) { l_ring = LEN(d); d[0] = (uint8_t)i; d[15] = 1; ring_buf_put_finish(&my_ring, 16); }
		if (ring_buf_get_claim(&my_ring, &d, 16) == 16) { sum += d[0] + d[15]; ring_buf_get_finish(&my_ring, 16); ok_ring++; }
	}
	c1 = k_cycle_get_32();
	for (int i = 0; i < N; i++) {
		m = mpsc_pbuf_alloc(&mp, 4, K_NO_WAIT);
		if (m) { l_mpsc = LEN(m); ((uint32_t *)m)[1] = i; ((uint32_t *)m)[3] = 1; mpsc_pbuf_commit(&mp, m); }
		mc = mpsc_pbuf_claim(&mp);
		if (mc) { sum += ((const uint32_t *)mc)[1] + ((const uint32_t *)mc)[3]; mpsc_pbuf_free(&mp, mc); ok_mpsc++; }
	}
	c2 = k_cycle_get_32();
	for (int i = 0; i < N; i++) {
		if (spsc_pbuf_alloc(sp, 32, &c) == 32) { l_spsc = LEN(c); c[0] = (char)i; c[31] = 1; spsc_pbuf_commit(sp, 32); }
		if (spsc_pbuf_claim(sp, &c) == 32) { sum += (uint8_t)c[0] + c[31]; spsc_pbuf_free(sp, 32); ok_spsc++; }
	}
	c3 = k_cycle_get_32();
	for (int i = 0; i < N; i++) {
		blk = NULL;
		if (sys_mem_blocks_alloc(&my_blocks, 1, &blk) == 0) { l_blk1 = LEN(blk); ((uint8_t *)blk)[0] = (uint8_t)i; ((uint8_t *)blk)[63] = 1;
			sum += ((uint8_t *)blk)[0] + ((uint8_t *)blk)[63]; sys_mem_blocks_free(&my_blocks, 1, &blk); ok_blk1++; }
	}
	c4 = k_cycle_get_32();
	for (int i = 0; i < N; i++) {
		blk = NULL;
		if (sys_mem_blocks_alloc_contiguous(&my_blocks, 3, &blk) == 0) { l_blk3 = LEN(blk); ((uint8_t *)blk)[0] = (uint8_t)i; ((uint8_t *)blk)[63] = 1;
			sum += ((uint8_t *)blk)[0] + ((uint8_t *)blk)[63]; sys_mem_blocks_free_contiguous(&my_blocks, blk, 3); ok_blk3++; }
	}
	c5 = k_cycle_get_32();
	printk("COST|n=%d|ring=%u|mpsc=%u|spsc=%u|blocks1=%u|blocks3=%u|sum=%u|hz=%u|shift=%d\n", N, c1 - c0, c2 - c1, c3 - c2, c4 - c3, c5 - c4,
	       sum, (unsigned int)sys_clock_hw_cycles_per_sec(), CONFIG_QEMU_ICOUNT_SHIFT);
	printk("CHECK|ok=%u,%u,%u,%u,%u|cap_len=%lu,%lu,%lu,%lu,%lu\n", ok_ring, ok_mpsc, ok_spsc, ok_blk1, ok_blk3, l_ring, l_mpsc, l_spsc, l_blk1, l_blk3);
	printk("DONE|objcost_R27\n");
	return 0;
}
