/*
 * net_buf overflow under CHERI purecap for the three data allocators of lib/net_buf:
 * fixed pool (static array), variable pool (k_heap) and heap pool (k_malloc).
 * One thread per case; a CHERI trap aborts only that thread.
 * Built twice: as is, and with NETBUF_CHERI_BOUNDS (fixed allocator narrows the capability).
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <string.h>

#define SLOT 64

NET_BUF_POOL_FIXED_DEFINE(fpool, 4, SLOT, 0, NULL);
NET_BUF_POOL_VAR_DEFINE(vpool, 4, 1024, 0, NULL);
NET_BUF_POOL_HEAP_DEFINE(hpool, 4, 0, NULL);

static volatile int trapped;
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	ARG_UNUSED(esf); ARG_UNUSED(reason);
	trapped = 1;
}
#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))

static uint8_t src[256];
static struct net_buf_pool *cur_pool;
static int cur_n;
static volatile int info_tail, info_len, info_off, leak;
static struct net_buf *volatile held[2];

/* overflow by append: net_buf_add_mem() of cur_n bytes into a 64-byte buffer */
static void c_add(void)
{
	struct net_buf *b = net_buf_alloc_len(cur_pool, SLOT, K_NO_WAIT);

	held[0] = b;
	info_len = LEN(b->data); info_off = (unsigned long)b->data - BASE(b->data);
	info_tail = net_buf_tailroom(b);
	net_buf_add_mem(b, src, cur_n);
}
/* over-read by pull: net_buf_pull_mem() past the buffer, then read (CVE-2026-10680) */
static void c_pull(void)
{
	struct net_buf *b0 = net_buf_alloc_len(cur_pool, SLOT, K_NO_WAIT);
	struct net_buf *b1 = net_buf_alloc_len(cur_pool, SLOT, K_NO_WAIT);

	held[0] = b0; held[1] = b1;
	net_buf_add_mem(b1, "SECRET", 6);
	net_buf_add_mem(b0, "12345678", 8);
	(void)net_buf_pull_mem(b0, cur_n);
	leak = b0->data[0];
}
/* legal use: fill the buffer exactly, push into headroom, pull, clone, free */
static volatile int legal_ok;
static void c_legal(void)
{
	struct net_buf *b = net_buf_alloc_len(cur_pool, SLOT, K_NO_WAIT);
	struct net_buf *c;

	net_buf_reserve(b, 8);
	net_buf_add_mem(b, src, SLOT - 8);
	net_buf_push_u8(b, 1); net_buf_push_le32(b, 2);
	(void)net_buf_pull_u8(b); (void)net_buf_pull_le16(b);
	(void)net_buf_remove_u8(b);
	c = net_buf_clone(b, K_NO_WAIT);
	if (c != NULL) { net_buf_add_u8(c, 3); net_buf_unref(c); }
	net_buf_unref(b);
	b = net_buf_alloc_len(cur_pool, SLOT, K_NO_WAIT);
	net_buf_add_mem(b, src, SLOT);
	net_buf_unref(b);
	legal_ok = 1;
}

K_THREAD_STACK_DEFINE(stk, 16384); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ((void (*)(void))a)(); }
static void run(const char *pool_name, struct net_buf_pool *p, const char *what, void (*fn)(void), int n)
{
	trapped = 0; cur_pool = p; cur_n = n; info_len = info_off = info_tail = -1; leak = -1; legal_ok = 0;
	k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, (void *)fn, NULL, NULL, 5, 0, K_NO_WAIT);
	k_thread_join(&th, K_SECONDS(5));
	for (int i = 0; i < 2; i++) { if (held[i] != NULL) { net_buf_unref(held[i]); held[i] = NULL; } }
	printk("CASE|%s|%s|n=%d|cap_len=%d|data_off_in_cap=%d|tailroom=%d|leak=%d|legal_ok=%d|%s\n",
	       pool_name, what, n, info_len, info_off, info_tail, leak, legal_ok, trapped ? "TRAP" : "no trap");
}

int main(void)
{
	static const struct { const char *n; struct net_buf_pool *p; } pools[] = {
		{ "fixed", &fpool }, { "variable", &vpool }, { "heap", &hpool } };
	static const int sizes[] = { 65, 70, 80, 96, 128 };

	memset(src, 0xEE, sizeof(src));
#ifdef NETBUF_CHERI_BOUNDS
	printk("\n== netbuf_pools on %s, fixed allocator WITH per-buffer bounds ==\n", CONFIG_BOARD_TARGET);
#else
	printk("\n== netbuf_pools on %s, port as is ==\n", CONFIG_BOARD_TARGET);
#endif
	for (int i = 0; i < ARRAY_SIZE(pools); i++) {
		run(pools[i].n, pools[i].p, "legal", c_legal, 0);
		for (int j = 0; j < ARRAY_SIZE(sizes); j++) {
			run(pools[i].n, pools[i].p, "add_mem", c_add, sizes[j]);
		}
		run(pools[i].n, pools[i].p, "pull_mem+read", c_pull, SLOT);
		run(pools[i].n, pools[i].p, "pull_mem+read", c_pull, 2 * SLOT);
	}
	printk("DONE\n");
	return 0;
}
