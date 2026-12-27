/*
 * R9: net_buf_add_mem on fixed pools with the buffer count and size that the source reading gives for two advisories.
 * pool3: 3 buffers of 64 bytes (CVE-2026-79982, bt_hci_ep_pool in a full-speed build; plain fixed pool, not the UDC macro).
 * pool1: 1 buffer of 125 bytes with 8 bytes of user data (CVE-2026-18415, tx_frame_buf_pool).
 * Pure-capability build only, as is and with NETBUF_CHERI_BOUNDS. Expectations: data/full/tests/expectations_R9.csv.
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <string.h>

NET_BUF_POOL_FIXED_DEFINE(pool3, 3, 64, 0, NULL);
NET_BUF_POOL_DEFINE(pool1, 1, 125, 8, NULL);

static volatile int trapped;
static volatile unsigned long t_reason, t_mcause, t_mtval, t_mtval2, t_mepc;
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	unsigned long v;

	if (!trapped) {
		t_reason = reason;
		__asm__ volatile("csrr %0, mcause" : "=r"(v)); t_mcause = v;
		__asm__ volatile("csrr %0, mtval" : "=r"(v)); t_mtval = v;
#if defined(CONFIG_RISCV_ISA_ZCHERIPURECAP_ABI)
		__asm__ volatile("csrr %0, mtval2" : "=r"(v)); t_mtval2 = v;
#endif
		if (esf != NULL) { t_mepc = (unsigned long)__builtin_cheri_address_get((void *)esf->mepcc); }
	}
	trapped = 1;
}
#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get((void *)(p)))

static uint8_t src[256];
static struct net_buf *volatile held[3];
static volatile int target, nbytes;
static volatile long i_id, i_len, i_off;
static volatile unsigned long i_data;

static void c_add3(void)
{
	struct net_buf *b[3], *t = NULL;

	for (int i = 0; i < 3; i++) { b[i] = net_buf_alloc(&pool3, K_NO_WAIT); held[i] = b[i]; }
	for (int i = 0; i < 3; i++) { if (b[i] != NULL) { memset(b[i]->data, 0x11, 64); if (net_buf_id(b[i]) == target) { t = b[i]; } } }
	if (t == NULL) { return; }
	i_id = net_buf_id(t); i_len = LEN(t->data); i_off = ADDR(t->data) - BASE(t->data); i_data = ADDR(t->data);
	net_buf_add_mem(t, src, nbytes);
}
static void c_add1(void)
{
	struct net_buf *b = net_buf_alloc(&pool1, K_NO_WAIT);

	held[0] = b;
	if (b == NULL) { return; }
	i_id = net_buf_id(b); i_len = LEN(b->data); i_off = ADDR(b->data) - BASE(b->data); i_data = ADDR(b->data);
	net_buf_add_mem(b, src, nbytes);
}

K_THREAD_STACK_DEFINE(stk, 16384); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ((void (*)(void))a)(); }
static void run(const char *id, const char *pool, void (*fn)(void), int slot, int n, int size)
{
	int landed = -1;

	trapped = 0; t_reason = t_mcause = t_mtval = t_mtval2 = t_mepc = 0; target = slot; nbytes = n; i_id = i_len = i_off = -1; i_data = 0;
	k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, (void *)fn, NULL, NULL, 5, 0, K_NO_WAIT);
	k_thread_join(&th, K_SECONDS(5));
	for (int i = 0; i < 3; i++) { /* did the bytes past the buffer land in the next buffer of the pool? */
		if (held[i] != NULL && fn == c_add3 && net_buf_id(held[i]) == slot + 1) { landed = (held[i]->__buf[0] == 0xEE); }
	}
	for (int i = 0; i < 3; i++) { if (held[i] != NULL) { net_buf_unref(held[i]); held[i] = NULL; } }
	printk("CASE|%s|%s|slot=%ld|n=%d|buf_size=%d|cap_len=%ld|data_off_in_cap=%ld|next_buffer_overwritten=%d|esito=%s|reason=%lu|mcause=%lx|mtval=%lx|mtval2=%lx|mepc=%lx|obj=%lx|size=%d\n",
	       id, pool, i_id, n, size, i_len, i_off, landed, trapped ? "TRAP" : "nessun trap", t_reason, t_mcause, t_mtval, t_mtval2, t_mepc, i_data, size);
}

int main(void)
{
	memset(src, 0xEE, sizeof(src));
#ifdef NETBUF_CHERI_BOUNDS
	printk("\n== netbuf_links_R9 on %s, fixed allocator WITH per-buffer bounds ==\n", CONFIG_BOARD_TARGET);
#else
	printk("\n== netbuf_links_R9 on %s, port as is ==\n", CONFIG_BOARD_TARGET);
#endif
	run("r9-16", "pool3 3x64", c_add3, 2, 64, 64);
	run("r9-11", "pool3 3x64", c_add3, 0, 70, 64);
	run("r9-12", "pool3 3x64", c_add3, 1, 70, 64);
	run("r9-13", "pool3 3x64", c_add3, 2, 70, 64);
	run("r9-17", "pool1 1x125", c_add1, 0, 125, 125);
	run("r9-14", "pool1 1x125", c_add1, 0, 126, 125);
	run("r9-15", "pool1 1x125", c_add1, 0, 128, 125);
	printk("DONE\n");
	return 0;
}
