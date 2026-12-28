/*
 * R29: fixed pools whose buffers are padded to a length that the capability format represents exactly.
 * The program is the pool-geometry program of R25 with three additions: the distance between two buffers
 * of a pool (gap), a write to the first byte of the next slot (V4) after a write over the padding, with a
 * check that the next buffer is intact, and a comparison of the padding macros of the library with the two
 * compiler builtins for every length up to 2^20. Built with per-buffer bounds (NETBUF_CHERI_BOUNDS) and
 * with padded slots (NETBUF_CHERI_PAD). The text below is that of R25.
 *
 * R25: sensitivity of per-buffer bounds in the fixed-pool allocator.
 * Pools of 1 to 100000 bytes per buffer and of 1 to 64 buffers; first, middle and last buffer of each pool.
 * Legitimate uses (must complete): L1 fill the buffer; L2 reserve headroom, fill the rest, push the headroom;
 * L3 fill, pull half, push it back. Violations: V1 append one byte more than the buffer; V2 push one byte with no
 * headroom; V3 read the byte past the buffer. R: the buffer is released and allocated 3 more times and its bounds reread.
 * Then: fragment chains, and the allocation paths of the buffer library.
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <string.h>

#define POOLS(X) X(3, 1) X(3, 7) X(3, 8) X(3, 9) X(3, 16) X(3, 63) X(3, 64) X(3, 65) X(3, 127) X(3, 128) X(3, 255) X(3, 256) \
	X(3, 1000) X(3, 1500) X(3, 2047) X(3, 2048) X(3, 4095) X(3, 4096) X(3, 4097) X(3, 5000) X(3, 16385) X(3, 100000) \
	X(1, 64) X(2, 64) X(16, 64) X(64, 64) X(1, 128) X(36, 128)
#define X(n, s) NET_BUF_POOL_FIXED_DEFINE(sp_##n##_##s, n, s, 0, NULL);
POOLS(X)
#undef X
struct spool { struct net_buf_pool *pool; int count; long size; };
#define X(n, s) { &sp_##n##_##s, n, s },
static const struct spool sp[] = { POOLS(X) };
#undef X
NET_BUF_POOL_FIXED_DEFINE(frag_pool, 8, 128, 0, NULL);
NET_BUF_POOL_FIXED_DEFINE(ud_pool, 3, 100, 12, NULL);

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
#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get((void *)(p)))
#define MAXB 64
enum { T_B, T_L1, T_L2, T_L3, T_V1, T_V2, T_V3, T_V4, T_R, T_F1, T_F2, T_N };

static uint8_t src[100008], dst[512];
static struct net_buf *volatile held[MAXB];
static const struct spool *volatile cur;
static volatile int slot, test, ok, reuse_exact;
static volatile long i_len, i_off, i_gap, i_base_mod;
static struct net_buf *volatile nbr;
static volatile int stage;
static volatile unsigned long sink, cause1, cause2;
static struct net_buf *volatile chain;

static struct net_buf *pick(void)
{
	struct net_buf *t = NULL;

	for (int i = 0; i < cur->count; i++) { held[i] = net_buf_alloc(cur->pool, K_NO_WAIT); }
	for (int i = 0; i < cur->count; i++) { if (held[i] != NULL && net_buf_id(held[i]) == slot) { t = held[i]; } }
	return t;
}
static void body(void)
{
	long s = cur->size, h = MIN(8, s / 2);
	struct net_buf *t, *last;
	volatile uint8_t *d;

	if (test == T_F1 || test == T_F2) {
		chain = net_buf_alloc(&frag_pool, K_NO_WAIT);
		if (net_buf_append_bytes(chain, 300, src, K_NO_WAIT, NULL, NULL) != 300) { return; }
		if (test == T_F1) {
			ok = (net_buf_frags_len(chain) == 300) && (net_buf_linearize(dst, sizeof(dst), chain, 0, 300) == 300) && (memcmp(dst, src, 300) == 0);
		} else {
			last = net_buf_frag_last(chain);
			net_buf_add_mem(last, src, net_buf_tailroom(last) + 1);
		}
		return;
	}
	t = pick();
	if (t == NULL) { return; }
	d = t->data;
	switch (test) {
	case T_B:
		i_len = LEN(t->data); i_off = ADDR(t->data) - BASE(t->data);
		i_base_mod = BASE(t->data) % (~__builtin_cheri_representable_alignment_mask(LEN(t->data)) + 1);
		/* distance to the adjacent buffer of the pool; a pool of one buffer has none */
		i_gap = -1;
		for (int i = 0; i < cur->count; i++) {
			if (held[i] != NULL && net_buf_id(held[i]) == slot + 1) { i_gap = ADDR(held[i]->data) - ADDR(t->data); }
			if (held[i] != NULL && i_gap < 0 && net_buf_id(held[i]) == slot - 1) { i_gap = ADDR(t->data) - ADDR(held[i]->data); }
		}
		ok = 1; break;
	case T_L1: net_buf_add_mem(t, src, s); ok = (t->len == s) && (memcmp(t->data, src, s) == 0); break;
	case T_L2: net_buf_reserve(t, h); net_buf_add_mem(t, src, s - h); memcpy(net_buf_push(t, h), src, h); ok = (t->len == s) && (net_buf_headroom(t) == 0); break;
	case T_L3: net_buf_add_mem(t, src, s); net_buf_pull(t, s / 2); memcpy(net_buf_push(t, s / 2), src, s / 2); ok = (t->len == s); break;
	case T_V1: net_buf_add_mem(t, src, s + 1); break;
	case T_V2: memcpy(net_buf_push(t, 1), src, 1); break;
	case T_V3: sink += d[s]; break;
	case T_V4: {
		/* the bytes between the end of the buffer and the next slot, then the first byte of the next slot */
		long g = (i_gap > 0) ? i_gap : i_len - i_off;

		nbr = NULL;
		for (int i = 0; i < cur->count; i++) { if (held[i] != NULL && net_buf_id(held[i]) == slot + 1) { nbr = held[i]; } }
		/* byte loop and not memset: the word-wise memset of the port writes other bytes (see memset_probe_R29) */
		if (nbr != NULL) { volatile uint8_t *q = nbr->data; for (long k = 0; k < s; k++) { q[k] = 0xA5; } }
		stage = 0;
		for (long k = s; k < g; k++) { d[k] = 0xEE; }
		stage = 1;
		d[g] = 0xEE;
		stage = 2;
		break;
	}
	case T_R:
		reuse_exact = 0;
		for (int k = 0; k < 3; k++) {
			for (int i = 0; i < cur->count; i++) { if (held[i] != NULL) { net_buf_unref(held[i]); held[i] = NULL; } }
			t = pick();
			if (t != NULL && LEN(t->data) == (unsigned long)i_len && (long)(ADDR(t->data) - BASE(t->data)) == i_off) { reuse_exact++; }
		}
		ok = 1;
		break;
	}
}
K_THREAD_STACK_DEFINE(stk, 16384); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ARG_UNUSED(a); ARG_UNUSED(b); ARG_UNUSED(c); body(); }
static volatile int nbr_state;	/* -1 no next buffer, 1 intact, 0 written */
static const char *run(int t)
{
	trapped = 0; t_mcause = t_mtval2 = 0; ok = 0; test = t; chain = NULL; nbr = NULL;
	k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, NULL, NULL, NULL, 5, 0, K_NO_WAIT);
	k_thread_join(&th, K_SECONDS(10));
	if (t == T_V4) {
		nbr_state = -1;
		if (nbr != NULL) {
			nbr_state = 1;
			for (long k = 0; k < cur->size; k++) { if (nbr->data[k] != 0xA5) { nbr_state = 0; break; } }
		}
	}
	for (int i = 0; i < MAXB; i++) { if (held[i] != NULL) { net_buf_unref(held[i]); held[i] = NULL; } }
	if (chain != NULL) { net_buf_unref(chain); }
	if (trapped) { cause1 = t_mcause; cause2 = t_mtval2; }
	return trapped ? "trap" : (ok ? "ok" : (t >= T_V1 && t <= T_V4 ? "no trap" : "FAIL"));
}

int main(void)
{
	struct net_buf *a, *b;

	memset(src, 0x5A, sizeof(src));
	for (int i = 0; i < 300; i++) { src[i] = (uint8_t)(i * 7 + 1); }
#if defined(NETBUF_CHERI_PAD)
	printk("MODE|padded\n");
	{
		/* the padding macros of the library against the compiler, for every length up to 2^20 */
		volatile unsigned long vn;
		unsigned long bad_len = 0, bad_al = 0, first = 0;

		for (unsigned long n = 1; n <= (1UL << 20); n++) {
			unsigned long al;

			unsigned long m;

			vn = n; m = vn;
			al = ~__builtin_cheri_representable_alignment_mask(m) + 1;
			if (Z_NET_BUF_SLOT(m) != __builtin_cheri_round_representable_length(m)) { if (!first) { first = n; } bad_len++; }
			if (Z_NET_BUF_CAP_GRAIN(Z_NET_BUF_SLOT(m)) != al) { if (!first) { first = n; } bad_al++; }
		}
		printk("RULE|lengths=1..1048576|pointer_bytes=%d|slot_differs_from_compiler=%lu|alignment_differs_from_compiler=%lu|first=%lu\n",
		       (int)sizeof(void *), bad_len, bad_al, first);
	}
#elif defined(NETBUF_CHERI_BOUNDS)
	printk("MODE|per_buffer_bounds\n");
#else
	printk("MODE|as_is\n");
#endif
	for (size_t p = 0; p < ARRAY_SIZE(sp); p++) {
		int slots[3] = { 0, sp[p].count / 2, sp[p].count - 1 };

		cur = &sp[p];
		for (int k = 0; k < 3; k++) {
			const char *r[T_R + 1];
			int v4_stage, v4_nbr;

			if ((k == 1 && slots[1] == slots[0]) || (k == 2 && (slots[2] == slots[1] || slots[2] == slots[0]))) { continue; }
			slot = slots[k]; cause1 = cause2 = 0;
			v4_stage = v4_nbr = -1;
			for (int t = T_B; t <= T_R; t++) { r[t] = run(t); if (t == T_V4) { v4_stage = stage; v4_nbr = nbr_state; } }
			printk("PAD|count=%d|size=%ld|slot=%d|cap_len=%ld|data_off_in_cap=%ld|gap=%ld|base_mod_alignment=%ld|L1=%s|L2=%s|L3=%s|V1=%s|V2=%s|V3=%s|V4=%s|v4_stage=%d|next_buffer=%s|reuse_same=%d of 3\n",
			       sp[p].count, sp[p].size, slot, i_len, i_off, i_gap, i_base_mod, r[T_L1], r[T_L2], r[T_L3], r[T_V1], r[T_V2], r[T_V3], r[T_V4],
			       v4_stage, v4_nbr < 0 ? "none" : (v4_nbr ? "intact" : "written"), reuse_exact);
		}
	}
	cur = &sp[0]; slot = 0;
	printk("FRAG|pool=8x128|append 300 bytes over a chain, linearize, compare|%s\n", run(T_F1));
	printk("FRAG|pool=8x128|append one byte past the tailroom of the last fragment|%s\n", run(T_F2));
	/* allocation paths of the buffer library, pool of 3 buffers of 100 bytes with 12 bytes of user data */
	a = net_buf_alloc(&ud_pool, K_NO_WAIT);
	printk("PATH|net_buf_alloc|size=100|cap_len=%lu|data_off_in_cap=%lu\n", LEN(a->data), ADDR(a->data) - BASE(a->data));
	net_buf_reserve(a, 20);
	printk("PATH|net_buf_reserve 20|size=100|cap_len=%lu|data_off_in_cap=%lu\n", LEN(a->data), ADDR(a->data) - BASE(a->data));
	net_buf_add_mem(a, src, 30);
	b = net_buf_clone(a, K_NO_WAIT);
	printk("PATH|net_buf_clone|size=100|cap_len=%lu|data_off_in_cap=%lu|same_bytes=%d\n", LEN(b->data), ADDR(b->data) - BASE(b->data), memcmp(a->data, b->data, 30) == 0);
	net_buf_unref(b); net_buf_unref(a);
	a = net_buf_alloc_len(&ud_pool, 10, K_NO_WAIT);
	printk("PATH|net_buf_alloc_len 10|size=100|cap_len=%lu|data_off_in_cap=%lu|buf_size=%u\n", LEN(a->data), ADDR(a->data) - BASE(a->data), (unsigned int)a->size);
	net_buf_unref(a);
	a = net_buf_alloc_with_data(&ud_pool, dst, 64, K_NO_WAIT);
	printk("PATH|net_buf_alloc_with_data, external array of 512|size=64|cap_len=%lu|data_off_in_cap=%lu\n", LEN(a->data), ADDR(a->data) - BASE(a->data));
	net_buf_unref(a);
	printk("DONE|pad\n");
	return 0;
}
