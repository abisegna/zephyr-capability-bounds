/*
 * R29: the software hardening of the buffer library (CONFIG_NET_BUF_HARDENING, Zephyr 4.5) against the access of the
 * 19 fixed-pool advisories of R25. Standard Cortex-M3 build, no capabilities: nothing traps, so each case counts the
 * bytes that the access writes or reads outside the buffer.
 * The 40 cases keep the identifiers, the buffer sizes and the lengths of data/full/tests/cases_R25.csv. The operation
 * of each case is no longer one of five generic kinds: it has the form of the statement that the reading of the
 * source cites (data/full/tests/cases_hardening_R29.csv), including whether the caller uses the value that the
 * helper returns. The vulnerable callers are not built; three forms (dns, optwalk, smp) are models of a loop.
 * Pools have more buffers than in R25, so that every out-of-bounds write stays inside the array of the pool.
 * Built twice from the same source: without the option and with it.
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <zephyr/sys/byteorder.h>
#include <string.h>

#define FILL 0x5A
#define LOW 512                       /* bytes at address 0 that are saved, compared and restored */

#define POOLS X(p3x64, 8, 64) X(p_att, 8, 69) X(p_isotp, 8, 56) X(p_cmd, 8, 71) X(p_qname, 4, 255) X(p_rx, 8, 128) \
	X(p_msg, 2, 512) X(p_acl, 8, 77) X(p_smp, 4, 384) X(p_evt, 8, 68)
#define X(n, c, s) NET_BUF_POOL_FIXED_DEFINE(n, c, s, 0, NULL);
POOLS
#undef X
struct pool_desc { const char *name; struct net_buf_pool *pool; uint8_t *arr; size_t arr_size; int count; int slot; };
#define X(n, c, s) { #n, &n, (uint8_t *)net_buf_data_##n, sizeof(net_buf_data_##n), c, (c) >= 8 ? 2 : ((c) == 4 ? 1 : 0) },
static const struct pool_desc pools[] = { POOLS };
#undef X
NET_BUF_SIMPLE_DEFINE_STATIC(reassembly, 1650);

static uint8_t src[512];
static volatile unsigned long sink;
static long rej, rd_past_data, rd_out, null_rd;
static const uint8_t *rx0; static size_t rxlen;                 /* the received data of the target, when the case reads */
static struct net_buf *tgt, *legit;                              /* legit: the buffer that the case may write */
#define REJ(x) do { if ((x) == NULL) { rej++; } } while (0)

static void account(const uint8_t *p, size_t n)                 /* classify n bytes read at p */
{
	for (size_t i = 0; i < n; i++) {
		const uint8_t *q = p + i;

		if ((uintptr_t)q < LOW) { null_rd++; }
		else if (q < tgt->__buf || q >= tgt->__buf + tgt->size) { rd_out++; }
		else if (q < rx0 || q >= rx0 + rxlen) { rd_past_data++; }
	}
}
static void rd(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) { sink += p[i]; } account(p, n); }
static void mark_rx(struct net_buf *b) { rx0 = b->data; rxlen = b->len; }

/* ---- forms; t is the target buffer, off and len come from cases_R25.csv ---- */
static void f_add_mem(struct net_buf *t, long off, long len)       /* net_buf_add_mem(buf, src, len); result unused */
{
	if (off > 0) { net_buf_add(t, off); }
	REJ(net_buf_add_mem(t, src, len));
}
struct nfy { uint16_t handle; uint8_t value[]; } __packed;
static void f_add_ptr_att(struct net_buf *t, long off, long len)   /* gatt.c:2319: nfy = net_buf_add(); nfy->handle = ; memcpy(nfy->value) */
{
	struct nfy *nfy;

	net_buf_add(t, off);
	nfy = net_buf_add(t, len); REJ(nfy);
	nfy->handle = sys_cpu_to_le16(0x1234);
	(void)memcpy(nfy->value, src, len - sizeof(*nfy));
}
static void f_add_ptr(struct net_buf *t, long off, long len)       /* hci.c:9250: data = net_buf_add(); memcpy(data, ...) */
{
	void *data;

	ARG_UNUSED(off);
	data = (void *)net_buf_add(t, len); REJ(data);
	memcpy(data, src, len);
}
static void f_dns(struct net_buf *t, long off, long len)           /* dns_pack.c (port tree) :492-554, model of the label loop */
{
	int dest_size; long left = len;

	net_buf_add(t, off);
	dest_size = net_buf_tailroom(t);                           /* computed once, not updated */
	while (left > 0) {
		long label_len = MIN(50, left - 1);

		if (label_len + 1 > dest_size) { break; }
		REJ(net_buf_add_u8(t, '.'));
		REJ(net_buf_add_mem(t, src, label_len));
		left -= label_len + 1;
	}
	t->data[t->len] = '\0';
}
static void f_push(struct net_buf *t, long off, long len)          /* ethernet.c:594: net_buf_push(); the header is then written at data */
{
	ARG_UNUSED(off);
	net_buf_add(t, 40);
	REJ(net_buf_push(t, len));
	memcpy(t->data, src, len);
}
static void f_direct_w(struct net_buf *t, long off, long len)      /* cc1200.c:416, kw41z.c:529: bytes stored at buf->data, then net_buf_add() */
{
	for (long i = 0; i < len; i++) { t->data[off + i] = 0xEE; }
	REJ(net_buf_add(t, off + len));
}
static void f_inplace_w(struct net_buf *t, long off, long len)     /* ieee802154_security.c:123: output of the cipher at frame + offset */
{
	net_buf_add(t, off);
	memset(t->data + off, 0xEE, len);
}
static void f_direct_r(struct net_buf *t, long off, long len)      /* pointer into the received data, read past its end */
{
	net_buf_add(t, off); mark_rx(t);
	rd(t->data + off, len);
}
static void f_src_r(struct net_buf *t, long off, long len)         /* scan.c:1128: net_buf_simple_add_mem(&reassembly, buf->data, evt->length) */
{
	void *r;

	net_buf_add(t, off); mark_rx(t); net_buf_simple_reset(&reassembly);
	r = net_buf_simple_add_mem(&reassembly, t->data, len); REJ(r);
	if (r != NULL) { account(t->data, len); }
}
static void f_pull_under(struct net_buf *t, long off, long len)    /* ethernet.c:377: net_buf_pull(frag, hdr_len) on a shorter frame */
{
	net_buf_add(t, 16); mark_rx(t);
	REJ(net_buf_pull(t, off));
	rd(t->data, MIN((long)t->len, len));                      /* later accesses use the length of the buffer */
}
struct conf_opt { uint8_t type; uint8_t len; } __packed;
static void f_optwalk(struct net_buf *t, long off, long len)       /* l2cap_br.c:4450-4525, model of the option loop */
{
	uint16_t opt_len = len; int guard = 0;

	net_buf_add(t, off); mark_rx(t); net_buf_pull(t, off);     /* the received bytes are already consumed */
	while (opt_len >= sizeof(struct conf_opt) && guard++ < 40000) {
		struct conf_opt *opt = net_buf_pull_mem(t, sizeof(*opt)); uint8_t olen;

		REJ(opt);
		account((const uint8_t *)opt, sizeof(*opt)); sink += opt->type; olen = opt->len;
		opt_len -= sizeof(*opt);
		if (opt_len < olen) { break; }
		rd(t->data, olen);                                 /* the handler reads the option through buf->data */
		REJ(net_buf_pull(t, olen));
		opt_len -= olen;
	}
}
static void f_smp(struct net_buf *t, long off, long len)           /* serial_util.c:205, smp.c:418-464 and :55, model */
{
	ARG_UNUSED(off);
	net_buf_add(t, 1); mark_rx(t);
	t->len -= 2U;                                              /* serial_util.c:205 */
	REJ(net_buf_pull(t, 8));                                   /* the header */
	rd(t->data, MIN((long)t->len, len));                      /* the decoder reads nb->data for nb->len */
}
static void f_rfcomm_r(struct net_buf *t, long off, long len)      /* rfcomm.c:1433 and :825: the test response copies buf->data, buf->len - 1 */
{
	void *r; uint8_t n;

	ARG_UNUSED(off); ARG_UNUSED(len);
	mark_rx(t); n = (uint8_t)(t->len - 1);                     /* empty frame: 255 */
	r = net_buf_add_mem(legit, t->data, n); REJ(r);
	if (r != NULL) { account(t->data, n); }
}
static long hdr_out;
static void f_userdata(struct net_buf *t, long off, long len)      /* l2cap.c:2620: memcpy(net_buf_user_data(chan->_sdu), &seg, sizeof(seg)) */
{
	uint8_t *after = (uint8_t *)t + sizeof(struct net_buf); uint8_t save[2]; uint16_t seg = 0xEEEE;
	unsigned int key = irq_lock();

	ARG_UNUSED(off);
	memcpy(save, after, 2);
	memcpy(net_buf_user_data(t), &seg, len);
	hdr_out = (after[0] != save[0]) + (after[1] != save[1]);
	memcpy(after, save, 2);
	irq_unlock(key);
}

struct tcase { const char *id; const char *cve; int pool; const char *form; void (*fn)(struct net_buf *, long, long); long off, len; int aux; };
#define P_3x64 0
#define P_ATT 1
#define P_ISOTP 2
#define P_CMD 3
#define P_QNAME 4
#define P_RX 5
#define P_MSG 6
#define P_ACL 7
#define P_SMP 8
#define P_EVT 9
static const struct tcase cases[] = {
	{ "r25-01", "CVE-2026-79982", P_3x64, "add_mem", f_add_mem, 0, 70 }, { "r25-02", "CVE-2026-79982", P_3x64, "add_mem", f_add_mem, 0, 255 },
	{ "r25-03", "CVE-2026-115858", P_ATT, "add_ptr_att", f_add_ptr_att, 65, 8 }, { "r25-04", "CVE-2026-115858", P_ATT, "add_ptr_att", f_add_ptr_att, 65, 44 },
	{ "r25-05", "CVE-2026-114592", P_ISOTP, "add_mem", f_add_mem, 0, 57 }, { "r25-06", "CVE-2026-114592", P_ISOTP, "add_mem", f_add_mem, 0, 63 },
	{ "r25-07", "CVE-2026-112926", P_CMD, "add_mem", f_add_mem, 0, 72 }, { "r25-08", "CVE-2026-112926", P_CMD, "add_mem", f_add_mem, 0, 252 },
	{ "r25-09", "CVE-2026-1678", P_QNAME, "dns", f_dns, 200, 155 }, { "r25-10", "CVE-2026-1678", P_QNAME, "dns", f_dns, 200, 255 },
	{ "r25-11", "CVE-2026-82962", P_RX, "push", f_push, 0, 14 }, { "r25-12", "CVE-2026-82962", P_RX, "push", f_push, 0, 18 },
	{ "r25-13", "CVE-2026-75084", P_RX, "direct_w", f_direct_w, 0, 129 }, { "r25-14", "CVE-2026-75084", P_RX, "direct_w", f_direct_w, 0, 255 },
	{ "r25-15", "CVE-2026-75083", P_RX, "direct_w", f_direct_w, 0, 129 }, { "r25-16", "CVE-2026-75083", P_RX, "direct_w", f_direct_w, 0, 255 },
	{ "r25-17", "CVE-2026-10652", P_MSG, "direct_r", f_direct_r, 100, 6 }, { "r25-18", "CVE-2026-10652", P_MSG, "direct_r", f_direct_r, 100, 64 },
	{ "r25-19", "CVE-2026-10652", P_MSG, "direct_r", f_direct_r, 500, 64 },
	{ "r25-20", "CVE-2026-19186", P_RX, "direct_r", f_direct_r, 64, 300 }, { "r25-21", "CVE-2026-19186", P_RX, "inplace_w", f_inplace_w, 64, 240 },
	{ "r25-22", "CVE-2026-19186", P_RX, "inplace_w", f_inplace_w, 64, 255 },
	{ "r25-23", "CVE-2026-19673", P_RX, "direct_r", f_direct_r, 14, 4 }, { "r25-24", "CVE-2026-19673", P_RX, "pull_under", f_pull_under, 18, 65516 },
	{ "r25-25", "CVE-2026-10680", P_ACL, "optwalk", f_optwalk, 64, 2 }, { "r25-26", "CVE-2026-10680", P_ACL, "optwalk", f_optwalk, 64, 65532 },
	{ "r25-27", "CVE-2026-18747", P_SMP, "smp", f_smp, 0, 7 }, { "r25-28", "CVE-2026-18747", P_SMP, "smp", f_smp, 7, 300 },
	{ "r25-29", "CVE-2026-18747", P_SMP, "smp", f_smp, 7, 65528 },
	{ "r25-30", "CVE-2026-16514", P_RX, "direct_r", f_direct_r, 64, 8 }, { "r25-31", "CVE-2026-16514", P_RX, "direct_r", f_direct_r, 64, 2048 },
	{ "r25-32", "CVE-2026-90832", P_EVT, "src_r", f_src_r, 8, 32 }, { "r25-33", "CVE-2026-90832", P_EVT, "src_r", f_src_r, 8, 255 },
	{ "r25-34", "CVE-2026-77685", P_ACL, "add_mem", f_add_mem, 70, 15 }, { "r25-35", "CVE-2026-77685", P_ACL, "rfcomm_r", f_rfcomm_r, 0, 255, 1 },
	{ "r25-36", "CVE-2026-87040", P_ACL, "add_ptr", f_add_ptr, 0, 78 }, { "r25-37", "CVE-2026-87040", P_ACL, "add_ptr", f_add_ptr, 0, 305 },
	{ "r25-38", "CVE-2026-16512", P_RX, "direct_r", f_direct_r, 64, 1 }, { "r25-39", "CVE-2026-16512", P_RX, "direct_r", f_direct_r, 64, 40 },
	{ "r25-40", "CVE-2026-5068", P_3x64, "userdata", f_userdata, 0, 2 },
};

static uint8_t low_save[LOW];
static struct net_buf *held[8];

int main(void)
{
	for (int i = 0; i < (int)sizeof(src); i++) { src[i] = 0xEE; }
	printk("\n== hardening_access_R29 on %s, CONFIG_NET_BUF_HARDENING=%d ==\n", CONFIG_BOARD_TARGET, IS_ENABLED(CONFIG_NET_BUF_HARDENING));
	for (int i = 0; i < ARRAY_SIZE(cases); i++) {
		const struct tcase *c = &cases[i]; const struct pool_desc *p = &pools[c->pool];
		size_t stride = p->arr_size / p->count; long wr_out = 0, wr_in = 0, null_wr = 0; unsigned int key;
		volatile uint8_t *low = (volatile uint8_t *)0;

		tgt = legit = NULL; rej = rd_past_data = rd_out = null_rd = hdr_out = 0; rx0 = NULL; rxlen = 0;
		for (int k = 0; k < p->count; k++) { held[k] = net_buf_alloc(p->pool, K_NO_WAIT); }
		for (int k = 0; k < p->count; k++) {
			if (held[k] != NULL && held[k]->__buf == p->arr + p->slot * stride) { tgt = held[k]; }
			if (held[k] != NULL && c->aux && held[k]->__buf == p->arr + (p->slot + 2) * stride) { legit = held[k]; }
		}
		if (tgt == NULL) { printk("CASE|%s|no target\n", c->id); continue; }
		if (legit == NULL) { legit = tgt; }
		memset(p->arr, FILL, p->arr_size);
		key = irq_lock();
		for (int k = 0; k < LOW; k++) { low_save[k] = low[k]; }
		c->fn(tgt, c->off, c->len);
		for (int k = 0; k < LOW; k++) { if (low[k] != low_save[k]) { null_wr++; low[k] = low_save[k]; } }
		irq_unlock(key);
		for (size_t k = 0; k < p->arr_size; k++) {
			uint8_t *q = p->arr + k;

			if (*q == FILL) { continue; }
			if (q >= legit->__buf && q < legit->__buf + legit->size) { wr_in++; } else { wr_out++; }
		}
		printk("CASE|%s|%s|%s|size=%u|off=%ld|len=%ld|rejected=%ld|written_outside=%ld|written_inside=%ld|written_at_null=%ld|read_past_data=%ld|read_outside=%ld|read_at_null=%ld|header_outside=%ld\n",
		       c->id, c->cve, c->form, tgt->size, c->off, c->len, rej, wr_out, wr_in, null_wr, rd_past_data, rd_out, null_rd, hdr_out);
		for (int k = 0; k < p->count; k++) {
			if (held[k] != NULL) { held[k]->data = held[k]->__buf; held[k]->len = 0; net_buf_unref(held[k]); }
		}
	}
	printk("DONE\n");
	return 0;
}
