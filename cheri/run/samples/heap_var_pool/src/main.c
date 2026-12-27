/* R10: why the second allocation of test_net_pkt_headroom_copy fails on the pure-capability board.
 * A variable-size buffer pool takes its data from a k_heap and asks for sizeof(void *) + size bytes.
 * Part H: the same two requests on k_heaps of growing size. Part P: the same two buffers on pools of growing size. */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <zephyr/sys/printk.h>

#define SIZES(X) X(128) X(136) X(144) X(152) X(160) X(168) X(176) X(192) X(256)

#define DEF(n) K_HEAP_DEFINE(h##n, n); NET_BUF_POOL_VAR_DEFINE(p##n, 2, n, 4, NULL);
SIZES(DEF)

static unsigned long addr(const void *p) { return (unsigned long)(uintptr_t)p; }
static unsigned long len(const void *p)
{
#ifdef __CHERI_PURE_CAPABILITY__
	return p ? (unsigned long)__builtin_cheri_length_get(p) : 0;
#else
	ARG_UNUSED(p);
	return 0;
#endif
}

static void heap_case(struct k_heap *h, int n)
{
	unsigned long base = addr(h->heap.init_mem);
	void *a = k_heap_alloc(h, sizeof(void *) + 2, K_NO_WAIT);
	void *b = k_heap_alloc(h, sizeof(void *) + 4, K_NO_WAIT);

	printk("H|heap=%d|init_bytes=%lu|req1=%lu|off1=%ld|len1=%lu|req2=%lu|second=%s|off2=%ld|len2=%lu\n", n,
	       (unsigned long)h->heap.init_bytes, (unsigned long)(sizeof(void *) + 2), a ? (long)(addr(a) - base) : -1L, len(a),
	       (unsigned long)(sizeof(void *) + 4), b ? "ok" : "NULL", b ? (long)(addr(b) - base) : -1L, len(b));
}

static void pool_case(struct net_buf_pool *p, int n)
{
	struct net_buf *a = net_buf_alloc_len(p, 2, K_NO_WAIT);
	struct net_buf *b = net_buf_alloc_len(p, 4, K_NO_WAIT);

	printk("P|pool=%d|first=%s|size1=%d|second=%s|size2=%d\n", n, a ? "ok" : "NULL", a ? (int)a->size : -1,
	       b ? "ok" : "NULL", b ? (int)b->size : -1);
}

int main(void)
{
	printk("S|sizeof_ptr=%lu|chunk_unit=8\n", (unsigned long)sizeof(void *));
#define RUN(n) heap_case(&h##n, n);
	SIZES(RUN)
#define RUNP(n) pool_case(&p##n, n);
	SIZES(RUNP)
	printk("E|done\n");
	return 0;
}
