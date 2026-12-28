/*
 * R25: protection that each hand-out interface of the port gives to an object, by executed accesses.
 * For two objects p and q of the same interface:
 *   inside     write of the last byte of p (positive control: must complete)
 *   past_req   write of the first byte past the requested size
 *   past_cap   write of the first byte past the capability (negative control: must trap)
 *   before     read of the byte before p (a read: in the first run of R25 a write there, which does not trap for
 *              k_malloc, destroyed the reference to the heap that k_malloc keeps before the block, and k_free then faulted)
 *   other      write, through p, of the first byte of q
 *   stale_read read through p after p was freed (temporal)
 *   stale_new  write through p after the same memory was handed out again (temporal)
 * Each access runs in its own thread; a trap ends the thread and is recorded.
 */
#include <zephyr/kernel.h>
#include <zephyr/sys/ring_buffer.h>
#include <zephyr/sys/mpsc_pbuf.h>
#include <zephyr/sys/spsc_pbuf.h>
#include <zephyr/sys/mem_blocks.h>
#include <zephyr/sys/sys_heap.h>
#include <zephyr/net_buf.h>

#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get(p))

static volatile int trapped;
static volatile unsigned long t_mcause, t_mtval2;
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	unsigned long v;

	ARG_UNUSED(reason); ARG_UNUSED(esf);
	if (!trapped) {
		__asm__ volatile("csrr %0, mcause" : "=r"(v)); t_mcause = v;
		__asm__ volatile("csrr %0, mtval2" : "=r"(v)); t_mtval2 = v;
	}
	trapped = 1;
}
static uint8_t *volatile w_p; static volatile long w_off; static volatile int w_read; static volatile unsigned long sink;
K_THREAD_STACK_DEFINE(stk, 8192); static struct k_thread th;
static void entry(void *a, void *b, void *c)
{
	volatile uint8_t *p = w_p;

	ARG_UNUSED(a); ARG_UNUSED(b); ARG_UNUSED(c);
	if (w_read) { sink += p[w_off]; } else { p[w_off] = 0xA5; }
}
static void probe(const char *iface, const char *test, void *p, long off, int rd)
{
	trapped = 0; t_mcause = t_mtval2 = 0; w_p = p; w_off = off; w_read = rd;
	k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, NULL, NULL, NULL, 5, 0, K_NO_WAIT);
	k_thread_join(&th, K_SECONDS(5));
	printk("PROBE|%s|%s|offset=%ld|%s|%s|mcause=%lx|mtval2=%lx\n", iface, test, off, rd ? "read" : "write",
	       trapped ? "trap" : "no trap", t_mcause, t_mtval2);
}
static void rows(const char *iface, unsigned long req, void *p, void *q)
{
	unsigned long head = ADDR(p) - BASE(p);

	printk("ALLOC|%s|requested=%lu|cap_len=%lu|head=%lu|slack_after=%ld|tag=%d\n", iface, req, LEN(p), head,
	       (long)(LEN(p) - head - req), (int)__builtin_cheri_tag_get(p));
	probe(iface, "inside", p, req - 1, 0);
	probe(iface, "past_req", p, req, 0);
	probe(iface, "past_cap", p, LEN(p) - head, 0);
	probe(iface, "before", p, -1, 1); /* a read: the bytes before a heap block hold the reference to its heap */
	if (q != NULL) {
		*(volatile uint8_t *)q = 0x11;
		probe(iface, "other", p, (long)(ADDR(q) - ADDR(p)), 0);
		printk("OTHER|%s|distance=%ld|byte_of_other_changed=%d\n", iface, (long)(ADDR(q) - ADDR(p)), *(volatile uint8_t *)q == 0xA5);
	}
}
static void temporal(const char *iface, void *stale, void *fresh)
{
	if (fresh == NULL) { printk("REUSE|%s|no second allocation\n", iface); return; }
	*(volatile uint8_t *)fresh = 0x22;
	printk("REUSE|%s|same_address=%d|stale_tag=%d\n", iface, ADDR(stale) == ADDR(fresh), (int)__builtin_cheri_tag_get(stale));
	if (ADDR(stale) == ADDR(fresh)) {
		probe(iface, "stale_new", stale, 0, 0);
		printk("REUSE|%s|byte_of_new_object_changed=%d\n", iface, *(volatile uint8_t *)fresh == 0xA5);
	}
}

K_HEAP_DEFINE(my_heap, 8192);
K_HEAP_DEFINE(big_heap, 600000);
static uint8_t __aligned(16) sh_mem[8192];
static struct sys_heap sh;
K_MEM_SLAB_DEFINE(my_slab, 128, 8, 16);
K_MEM_SLAB_DEFINE(odd_slab, 5000, 4, 16);
SYS_MEM_BLOCKS_DEFINE(my_blocks, 64, 16, 16);
SYS_MEM_BLOCKS_DEFINE(big_blocks, 8192, 4, 16);
NET_BUF_POOL_FIXED_DEFINE(fixed_pool, 4, 64, 0, NULL);
NET_BUF_POOL_VAR_DEFINE(var_pool, 4, 1024, 0, NULL);
NET_BUF_POOL_HEAP_DEFINE(heap_pool, 4, 0, NULL);
RING_BUF_DECLARE(my_ring, 256);
static uint32_t mp_mem[64];
static struct mpsc_pbuf_buffer mp;
static uint32_t mp_wlen(const union mpsc_pbuf_generic *packet) { ARG_UNUSED(packet); return 4; }
static void mp_drop(const struct mpsc_pbuf_buffer *buffer, const union mpsc_pbuf_generic *packet) { ARG_UNUSED(buffer); ARG_UNUSED(packet); }
static uint8_t __aligned(16) sp_mem[256];

int main(void)
{
	void *p, *q, *r;
	uint8_t *d, *e;
	char *c1, *c2;
	struct net_buf *b1, *b2, *b3;
	void *blk[2];
	const struct mpsc_pbuf_buffer_config cfg = { .buf = mp_mem, .size = ARRAY_SIZE(mp_mem), .notify_drop = mp_drop, .get_wlen = mp_wlen, .flags = 0 };
	struct spsc_pbuf *sp;
	k_thread_stack_t *s1, *s2, *s3;
	static const size_t big[] = { 1, 100, 4097, 20000, 100001 };

#ifdef NETBUF_CHERI_BOUNDS
	printk("MODE|per_buffer_bounds\n");
#else
	printk("MODE|as_is\n");
#endif
	p = k_malloc(100); q = k_malloc(100); rows("k_malloc", 100, p, q);
	k_free(p); probe("k_malloc", "stale_read", p, 50, 1); r = k_malloc(100); temporal("k_malloc", p, r);

	p = k_heap_alloc(&my_heap, 100, K_NO_WAIT); q = k_heap_alloc(&my_heap, 100, K_NO_WAIT); rows("k_heap_alloc", 100, p, q);
	k_heap_free(&my_heap, p); probe("k_heap_alloc", "stale_read", p, 50, 1); r = k_heap_alloc(&my_heap, 100, K_NO_WAIT); temporal("k_heap_alloc", p, r);

	p = k_heap_aligned_alloc(&my_heap, 64, 100, K_NO_WAIT); q = k_heap_aligned_alloc(&my_heap, 64, 100, K_NO_WAIT); rows("k_heap_aligned_alloc", 100, p, q);

	sys_heap_init(&sh, sh_mem, sizeof(sh_mem));
	p = sys_heap_alloc(&sh, 100); q = sys_heap_alloc(&sh, 100); rows("sys_heap_alloc", 100, p, q);
	sys_heap_free(&sh, p); probe("sys_heap_alloc", "stale_read", p, 50, 1); r = sys_heap_alloc(&sh, 100); temporal("sys_heap_alloc", p, r);

	p = q = r = NULL; k_mem_slab_alloc(&my_slab, &p, K_NO_WAIT); k_mem_slab_alloc(&my_slab, &q, K_NO_WAIT); rows("k_mem_slab_alloc", 128, p, q);
	k_mem_slab_free(&my_slab, p); probe("k_mem_slab_alloc", "stale_read", p, 50, 1); k_mem_slab_alloc(&my_slab, &r, K_NO_WAIT); temporal("k_mem_slab_alloc", p, r);

	blk[0] = blk[1] = NULL; sys_mem_blocks_alloc(&my_blocks, 2, blk); rows("sys_mem_blocks_alloc", 64, blk[0], blk[1]);
	p = blk[0]; sys_mem_blocks_free(&my_blocks, 1, &blk[0]); probe("sys_mem_blocks_alloc", "stale_read", p, 50, 1);
	r = NULL; sys_mem_blocks_alloc(&my_blocks, 1, &r); temporal("sys_mem_blocks_alloc", p, r);

	b1 = net_buf_alloc(&fixed_pool, K_NO_WAIT); b2 = net_buf_alloc(&fixed_pool, K_NO_WAIT); rows("net_buf fixed pool", 64, b1->data, b2->data);
	p = b1->data; net_buf_unref(b1); probe("net_buf fixed pool", "stale_read", p, 50, 1); b3 = net_buf_alloc(&fixed_pool, K_NO_WAIT); temporal("net_buf fixed pool", p, b3->data);

	b1 = net_buf_alloc_len(&var_pool, 64, K_NO_WAIT); b2 = net_buf_alloc_len(&var_pool, 64, K_NO_WAIT); rows("net_buf variable pool", 64, b1->data, b2->data);
	p = b1->data; net_buf_unref(b1); probe("net_buf variable pool", "stale_read", p, 50, 1); b3 = net_buf_alloc_len(&var_pool, 64, K_NO_WAIT); temporal("net_buf variable pool", p, b3->data);

	b1 = net_buf_alloc_len(&heap_pool, 64, K_NO_WAIT); b2 = net_buf_alloc_len(&heap_pool, 64, K_NO_WAIT); rows("net_buf heap pool", 64, b1->data, b2->data);
	p = b1->data; net_buf_unref(b1); probe("net_buf heap pool", "stale_read", p, 50, 1); b3 = net_buf_alloc_len(&heap_pool, 64, K_NO_WAIT); temporal("net_buf heap pool", p, b3->data);

	d = e = NULL;
	ring_buf_put_claim(&my_ring, &d, 16); ring_buf_put_finish(&my_ring, 16);
	ring_buf_put_claim(&my_ring, &e, 16); ring_buf_put_finish(&my_ring, 16);
	rows("ring_buf_put_claim", 16, d, e);

	mpsc_pbuf_init(&mp, &cfg);
	p = mpsc_pbuf_alloc(&mp, 4, K_NO_WAIT); mpsc_pbuf_commit(&mp, p);
	q = mpsc_pbuf_alloc(&mp, 4, K_NO_WAIT); mpsc_pbuf_commit(&mp, q);
	rows("mpsc_pbuf_alloc", 16, p, q);

	sp = spsc_pbuf_init(sp_mem, sizeof(sp_mem), 0);
	c1 = c2 = NULL;
	spsc_pbuf_alloc(sp, 32, &c1); spsc_pbuf_commit(sp, 32);
	spsc_pbuf_alloc(sp, 32, &c2); spsc_pbuf_commit(sp, 32);
	rows("spsc_pbuf_alloc", 32, c1, c2);

	s1 = k_thread_stack_alloc(2048, 0); s2 = k_thread_stack_alloc(2048, 0); rows("k_thread_stack_alloc", 2048, s1, s2);
	k_thread_stack_free(s1); probe("k_thread_stack_alloc", "stale_read", s1, 50, 1); s3 = k_thread_stack_alloc(2048, 0); temporal("k_thread_stack_alloc", s1, s3);

	/* Sizes that the capability format may not represent exactly: bounds of two successive objects. */
	for (size_t i = 0; i < ARRAY_SIZE(big); i++) {
		p = k_heap_alloc(&big_heap, big[i], K_NO_WAIT); q = k_heap_alloc(&big_heap, big[i], K_NO_WAIT);
		if (p == NULL || q == NULL) { printk("REPR|k_heap_alloc|requested=%lu|allocation failed\n", (unsigned long)big[i]); continue; }
		printk("REPR|k_heap_alloc|requested=%lu|cap_len=%lu|head=%lu|slack_after=%ld|base_mod_16=%lu|overlaps_next=%d\n", (unsigned long)big[i], LEN(p),
		       ADDR(p) - BASE(p), (long)(LEN(p) - (ADDR(p) - BASE(p)) - big[i]), BASE(p) % 16,
		       (BASE(p) < BASE(q)) ? (BASE(p) + LEN(p) > BASE(q)) : (BASE(q) + LEN(q) > BASE(p)));
		k_heap_free(&big_heap, q); k_heap_free(&big_heap, p);
	}
	p = q = NULL; k_mem_slab_alloc(&odd_slab, &p, K_NO_WAIT); k_mem_slab_alloc(&odd_slab, &q, K_NO_WAIT);
	printk("REPR|k_mem_slab_alloc|requested=5000|cap_len=%lu|head=%lu|slack_after=%ld|overlaps_next=%d\n", LEN(p), ADDR(p) - BASE(p),
	       (long)(LEN(p) - (ADDR(p) - BASE(p)) - 5000), (BASE(p) < BASE(q)) ? (BASE(p) + LEN(p) > BASE(q)) : (BASE(q) + LEN(q) > BASE(p)));
	blk[0] = blk[1] = NULL; sys_mem_blocks_alloc(&big_blocks, 2, blk);
	printk("REPR|sys_mem_blocks_alloc|requested=8192|cap_len=%lu|head=%lu|slack_after=%ld|overlaps_next=%d\n", LEN(blk[0]), ADDR(blk[0]) - BASE(blk[0]),
	       (long)(LEN(blk[0]) - 8192), BASE(blk[0]) + LEN(blk[0]) > BASE(blk[1]) && BASE(blk[1]) + LEN(blk[1]) > BASE(blk[0]));
	printk("DONE|alloc_protect\n");
	return 0;
}
