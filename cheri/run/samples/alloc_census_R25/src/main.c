/*
 * Census of the interfaces of CHERI-Zephyr that hand out a piece of a larger memory area (R25).
 * For each interface the program asks for two objects and prints, for the first, the requested size,
 * the length of the returned capability and the offset of its address from its base, and for the pair
 * whether the two capabilities have the same base. No access outside an object is made, except one
 * write of a single byte just past the object where the capability extends at least 32 bytes beyond it;
 * that byte is inside the memory area of this program.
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
#define TAG(p)  ((int)__builtin_cheri_tag_get(p))

void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	ARG_UNUSED(esf); printk("FATAL|exception, reason=%u\n", reason); for (;;) { }
}

static __noinline void row(const char *iface, unsigned long area, unsigned long req, void *p, void *q)
{
	volatile uint8_t *b = p;
	unsigned long head = ADDR(p) - BASE(p), after = LEN(p) - head;

	printk("CENSUS|%s|area=%lu|requested=%lu|cap_len=%lu|head=%lu|after_address=%lu|tag=%d|second_same_base=%d|second_len=%lu\n",
	       iface, area, req, LEN(p), head, after, TAG(p), q ? (BASE(q) == BASE(p)) : -1, q ? LEN(q) : 0UL);
	if (TAG(p) && after >= req + 32) {
		b[req] = 0x5a;
		printk("PAST|%s|write of 1 byte at offset %lu, just past the object|completed\n", iface, req);
	}
}

K_HEAP_DEFINE(my_heap, 4096);
static uint8_t __aligned(16) sh_mem[4096];
static struct sys_heap sh;
K_MEM_SLAB_DEFINE(my_slab, 128, 8, 16);
SYS_MEM_BLOCKS_DEFINE(my_blocks, 64, 16, 16);
NET_BUF_POOL_FIXED_DEFINE(fixed_pool, 4, 64, 4, NULL);
NET_BUF_POOL_VAR_DEFINE(var_pool, 4, 1024, 4, NULL);
NET_BUF_POOL_HEAP_DEFINE(heap_pool, 4, 4, NULL);
RING_BUF_DECLARE(my_ring, 256);
static uint32_t mp_mem[64];
static struct mpsc_pbuf_buffer mp;
static uint32_t mp_wlen(const union mpsc_pbuf_generic *packet) { ARG_UNUSED(packet); return 4; }
static void mp_drop(const struct mpsc_pbuf_buffer *buffer, const union mpsc_pbuf_generic *packet) { ARG_UNUSED(buffer); ARG_UNUSED(packet); }
static uint8_t __aligned(16) sp_mem[256];
K_THREAD_STACK_ARRAY_DEFINE(my_stacks, 2, 2048);
static struct k_thread my_thread;
static K_SEM_DEFINE(done, 0, 1);

static void thread_fn(void *a, void *b, void *c)
{
	void *sp = __builtin_cheri_stack_get();

	ARG_UNUSED(a); ARG_UNUSED(b); ARG_UNUSED(c);
	printk("CENSUS|stack pointer of a thread on one stack of an array of 2|area=%lu|requested=%lu|cap_len=%lu|head=%lu|after_address=%lu|tag=%d|second_same_base=-1|second_len=0\n",
	       (unsigned long)sizeof(my_stacks), 2048UL, LEN(sp), ADDR(sp) - BASE(sp), LEN(sp) - (ADDR(sp) - BASE(sp)), TAG(sp));
	k_sem_give(&done);
}

int main(void)
{
	void *p, *q;
	uint8_t *d, *e;
	char *c1, *c2;
	struct net_buf *b1, *b2;
	void *blk[2];
	const struct mpsc_pbuf_buffer_config cfg = { .buf = mp_mem, .size = ARRAY_SIZE(mp_mem), .notify_drop = mp_drop, .get_wlen = mp_wlen, .flags = 0 };
	struct spsc_pbuf *sp;
	k_thread_stack_t *s1, *s2;

	printk("BUILD|per_buffer_bounds=%d\n", IS_ENABLED(NETBUF_CHERI_BOUNDS) ? 1 :
#ifdef NETBUF_CHERI_BOUNDS
	       1
#else
	       0
#endif
	       );

	p = k_malloc(100); q = k_malloc(100);
	row("k_malloc, kernel heap", CONFIG_HEAP_MEM_POOL_SIZE, 100, p, q);
	p = k_heap_alloc(&my_heap, 100, K_NO_WAIT); q = k_heap_alloc(&my_heap, 100, K_NO_WAIT);
	row("k_heap_alloc", 4096, 100, p, q);
	p = k_heap_aligned_alloc(&my_heap, 64, 100, K_NO_WAIT); q = k_heap_aligned_alloc(&my_heap, 64, 100, K_NO_WAIT);
	row("k_heap_aligned_alloc, alignment 64", 4096, 100, p, q);
	sys_heap_init(&sh, sh_mem, sizeof(sh_mem));
	p = sys_heap_alloc(&sh, 100); q = sys_heap_alloc(&sh, 100);
	row("sys_heap_alloc", sizeof(sh_mem), 100, p, q);

	p = q = NULL; k_mem_slab_alloc(&my_slab, &p, K_NO_WAIT); k_mem_slab_alloc(&my_slab, &q, K_NO_WAIT);
	row("k_mem_slab_alloc", 8 * 128, 128, p, q);

	blk[0] = blk[1] = NULL; sys_mem_blocks_alloc(&my_blocks, 2, blk);
	row("sys_mem_blocks_alloc", 16 * 64, 64, blk[0], blk[1]);
	p = q = NULL; sys_mem_blocks_alloc_contiguous(&my_blocks, 3, &p); sys_mem_blocks_alloc_contiguous(&my_blocks, 3, &q);
	row("sys_mem_blocks_alloc_contiguous, 3 blocks", 16 * 64, 3 * 64, p, q);

	b1 = net_buf_alloc(&fixed_pool, K_NO_WAIT); b2 = net_buf_alloc(&fixed_pool, K_NO_WAIT);
	row("net_buf, fixed pool, data", 4 * 64, 64, b1->data, b2->data);
	row("net_buf, fixed pool, buffer header", 4 * (sizeof(struct net_buf) + 4), sizeof(struct net_buf) + 4, b1, b2);
	b1 = net_buf_alloc_len(&var_pool, 64, K_NO_WAIT); b2 = net_buf_alloc_len(&var_pool, 64, K_NO_WAIT);
	row("net_buf, variable pool, data", 1024, 64, b1->data, b2->data);
	b1 = net_buf_alloc_len(&heap_pool, 64, K_NO_WAIT); b2 = net_buf_alloc_len(&heap_pool, 64, K_NO_WAIT);
	row("net_buf, heap pool, data", CONFIG_HEAP_MEM_POOL_SIZE, 64, b1->data, b2->data);

	d = e = NULL;
	ring_buf_put_claim(&my_ring, &d, 16); ring_buf_put_finish(&my_ring, 16);
	ring_buf_put_claim(&my_ring, &e, 16); ring_buf_put_finish(&my_ring, 16);
	row("ring_buf_put_claim", 256, 16, d, e);
	d = NULL; ring_buf_get_claim(&my_ring, &d, 16);
	row("ring_buf_get_claim", 256, 16, d, NULL);

	mpsc_pbuf_init(&mp, &cfg);
	p = mpsc_pbuf_alloc(&mp, 4, K_NO_WAIT); mpsc_pbuf_commit(&mp, p);
	q = mpsc_pbuf_alloc(&mp, 4, K_NO_WAIT); mpsc_pbuf_commit(&mp, q);
	row("mpsc_pbuf_alloc, 4 words", sizeof(mp_mem), 16, p, q);

	sp = spsc_pbuf_init(sp_mem, sizeof(sp_mem), 0);
	c1 = c2 = NULL;
	spsc_pbuf_alloc(sp, 32, &c1); spsc_pbuf_commit(sp, 32);
	spsc_pbuf_alloc(sp, 32, &c2); spsc_pbuf_commit(sp, 32);
	row("spsc_pbuf_alloc", sizeof(sp_mem), 32, c1, c2);

	s1 = k_thread_stack_alloc(2048, 0); s2 = k_thread_stack_alloc(2048, 0);
	row("k_thread_stack_alloc, pool of 2 stacks", 0, 2048, s1, s2);

	k_thread_create(&my_thread, my_stacks[1], 2048, thread_fn, NULL, NULL, NULL, 5, 0, K_NO_WAIT);
	k_sem_take(&done, K_SECONDS(2));
	printk("END|census complete\n");

	/* Legal use of a contiguous allocation of 3 blocks of 64 bytes: a write to the first byte of the second block. Last, because it may trap. */
	d = NULL; sys_mem_blocks_alloc_contiguous(&my_blocks, 3, (void **)&d);
	printk("LEGAL|sys_mem_blocks_alloc_contiguous, 3 blocks|cap_len=%lu|write at offset 64, inside the allocation|start\n", LEN(d));
	((volatile uint8_t *)d)[64] = 1;
	printk("LEGAL|sys_mem_blocks_alloc_contiguous, 3 blocks|completed\n");
	return 0;
}
