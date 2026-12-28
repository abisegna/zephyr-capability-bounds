/*
 * R25: access reproduction (class B) for the 19 fixed-pool advisories that the reading finds conditional.
 * Each case runs one access, with the operation, the pool geometry and the lengths of data/full/tests/cases_R25.csv,
 * on the first, the middle and the last buffer of a fixed pool. The vulnerable callers are not built.
 * Criteria: data/full/tests/selection_R25.md. Expectations, written before the run: data/full/tests/expectations_R25.csv.
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <string.h>

enum kind { W_ADD, W_STORE, W_PUSH, R_FWD, W_HDR };
struct tcase { const char *id; const char *cve; int pool, count, size, slot; enum kind kind; long offset, length; };
#include "cases_gen.h"

static volatile int trapped;
static volatile unsigned long t_mcause, t_mtval, t_mtval2;
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	unsigned long v;

	ARG_UNUSED(reason); ARG_UNUSED(esf);
	if (!trapped) {
		__asm__ volatile("csrr %0, mcause" : "=r"(v)); t_mcause = v;
		__asm__ volatile("csrr %0, mtval" : "=r"(v)); t_mtval = v;
		__asm__ volatile("csrr %0, mtval2" : "=r"(v)); t_mtval2 = v;
	}
	trapped = 1;
}
#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get((void *)(p)))
#define MAXB 36

static uint8_t src[512];
static struct net_buf *volatile held[MAXB];
static const struct tcase *volatile cur;
static volatile long i_len, i_off;
static volatile unsigned long sink;

static void body(void)
{
	const struct tcase *c = cur;
	struct net_buf *t = NULL;
	volatile uint8_t *d;

	for (int i = 0; i < c->count; i++) { held[i] = net_buf_alloc(pools[c->pool], K_NO_WAIT); }
	for (int i = 0; i < c->count; i++) {
		if (held[i] == NULL) { continue; }
		memset(held[i]->data, 0x11, c->size);
		if (net_buf_id(held[i]) == c->slot) { t = held[i]; }
	}
	if (t == NULL) { return; }
	i_len = LEN(t->data); i_off = ADDR(t->data) - BASE(t->data);
	d = t->data;
	switch (c->kind) {
	case W_ADD:   net_buf_add(t, c->offset); net_buf_add_mem(t, src, c->length); break;
	case W_STORE: for (long i = c->offset; i < c->offset + c->length; i++) { d[i] = 0xEE; } break;
	case W_PUSH:  memcpy(net_buf_push(t, c->length), src, c->length); break;
	case R_FWD:   for (long i = c->offset; i < c->offset + c->length; i++) { sink += d[i]; } break;
	case W_HDR:   memcpy(net_buf_user_data(t), src, c->length); break;
	}
}

K_THREAD_STACK_DEFINE(stk, 16384); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ARG_UNUSED(a); ARG_UNUSED(b); ARG_UNUSED(c); body(); }

int main(void)
{
	static const char *const kn[] = { "W_ADD", "W_STORE", "W_PUSH", "R_FWD", "W_HDR" };

	memset(src, 0xEE, sizeof(src));
#ifdef NETBUF_CHERI_BOUNDS
	printk("MODE|per_buffer_bounds\n");
#else
	printk("MODE|as_is\n");
#endif
	for (size_t n = 0; n < ARRAY_SIZE(cases); n++) {
		const struct tcase *c = &cases[n];
		int neigh = -1;

		trapped = 0; t_mcause = t_mtval = t_mtval2 = 0; i_len = i_off = -1; cur = c;
		k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, NULL, NULL, NULL, 5, 0, K_NO_WAIT);
		k_thread_join(&th, K_SECONDS(10));
		for (int i = 0; i < c->count; i++) { /* did a write reach the neighbouring buffer? */
			if (held[i] == NULL) { continue; }
			if ((c->kind == W_ADD || c->kind == W_STORE) && net_buf_id(held[i]) == c->slot + 1) { neigh = (held[i]->__buf[0] == 0xEE); }
			if (c->kind == W_PUSH && net_buf_id(held[i]) == c->slot - 1) { neigh = (held[i]->__buf[c->size - 1] == 0xEE); }
		}
		for (int i = 0; i < MAXB; i++) { if (held[i] != NULL) { net_buf_unref(held[i]); held[i] = NULL; } }
		printk("CASE|%s|%s|pool=%dx%d|slot=%d|%s|offset=%ld|length=%ld|cap_len=%ld|data_off_in_cap=%ld|neighbour_written=%d|outcome=%s|mcause=%lx|mtval=%lx|mtval2=%lx\n",
		       c->id, c->cve, c->count, c->size, c->slot, kn[c->kind], c->offset, c->length, i_len, i_off, neigh,
		       trapped ? "trap" : "no trap", t_mcause, t_mtval, t_mtval2);
	}
	printk("DONE|%d cases\n", (int)ARRAY_SIZE(cases));
	return 0;
}
