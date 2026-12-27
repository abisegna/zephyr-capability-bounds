/* Pilot CVE statements under CHERI purecap. One thread per case; a CHERI trap aborts only that thread. */
#include <zephyr/kernel.h>
#include <string.h>
#include <errno.h>
#include "util/mem.h"

static volatile int trapped;
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	ARG_UNUSED(esf); ARG_UNUSED(reason);
	trapped = 1;            /* return: kernel aborts the faulting thread */
}
#ifdef __CHERI_PURE_CAPABILITY__
#define LEN(p) ((unsigned long)__builtin_cheri_length_get(p))
#else
#define LEN(p) 0 /* integer-pointer build: no capability length */
#endif
static volatile uint8_t sink;

/* 1/2 CVE-2026-76788 OSDP: memcpy into event.keypress.data[64], struct on stack */
struct ev_key { int reader_no; int length; uint8_t data[64]; };
struct ev_card { int reader_no; int format; int direction; int length; uint8_t data[64]; };
struct osdp_event { sys_snode_t node; int type; union { struct ev_key keypress; struct ev_card cardread; }; };
static uint8_t wire[260];
static void osdp(int n) { struct osdp_event event; int pos = 0;
	event.keypress.reader_no = wire[pos++]; event.keypress.length = n;
	memcpy(event.keypress.data, wire + pos, event.keypress.length); sink = event.keypress.data[0]; }
static void c_osdp70(void) { osdp(70); }
static void c_osdp200(void) { osdp(200); }

/* 3 CVE-2026-10848 OCPP: strncpy without NUL then strchr past uid[128] */
static char token[300];
static void c_ocpp(void) { char uid[128]; char *end; memset(uid, 'A', sizeof(uid));
	strncpy(uid, token + 1, sizeof(uid) - 1); end = strchr(uid, '"'); if (end) { *end = '\0'; } sink = uid[0]; }

/* 4 CVE-2026-17054 esp_hosted: decoder reads data_length bytes from a field of a 3188-byte stack object */
struct frame { uint8_t hdr[26]; uint8_t data_value[3162]; };
static void c_esp(void) { struct frame f; uint16_t data_length = 0xFFFF; uint8_t acc = 0; memset(&f, 1, sizeof(f));
	for (uint32_t i = 0; i < data_length; i++) { acc ^= f.data_value[i]; } sink = acc; }

/* 5 CVE-2026-19576 GT911: point count 0..15 from the device, array sized for 1 point */
static uint8_t dev_points = 10;
static void i2c_read(uint8_t *dst, size_t n) { memset(dst, 0x5a, n); }
static void c_gt911(void) { uint8_t point_reg[1][8]; uint8_t points = dev_points & 0x0F;
	for (int i = 0; i < points; i++) { i2c_read(point_reg[i], 8); } sink = point_reg[0][0]; }

/* 6 CVE-2026-18417 sockets: errno stored as pointer in user_data, later used as struct pointer */
struct ctx { int a; void *user_data; int err; };
static void c_intptr(void) { struct ctx c; c.user_data = INT_TO_POINTER(ENETDOWN);
	struct ctx *parent = c.user_data; parent->err = 1; }

/* 7 CVE-2026-10659 FTL: *err = code with err == NULL */
static int *volatile nullp;
static void c_null(void) { *nullp = 5; }

/* 8 CVE-2026-10637/10639: read of a net_pkt field after the packet went back to its slab */
struct pkt { void *iface; int refcount; uint8_t pad[40]; };
K_MEM_SLAB_DEFINE(pkt_slab, sizeof(struct pkt), 4, 16);
static int uaf_slab_stale;
static void c_uaf_slab(void) { struct pkt *p, *q; k_mem_slab_alloc(&pkt_slab, (void **)&p, K_NO_WAIT);
	p->iface = (void *)&pkt_slab; k_mem_slab_free(&pkt_slab, p);
	k_mem_slab_alloc(&pkt_slab, (void **)&q, K_NO_WAIT); q->iface = NULL; q->refcount = 7;
	uaf_slab_stale = (p->refcount == 7); p->refcount = 99; uaf_slab_stale += (q->refcount == 99); }

/* 9 CVE-2026-12366: object freed with k_free(), still written through the stale pointer */
static int uaf_heap_hit;
static void c_uaf_heap(void) { int *t = k_malloc(48); k_free(t); int *n = k_malloc(48); n[0] = 1;
	t[0] = 0x41; uaf_heap_hit = (n == t) && (n[0] == 0x41); k_free(n); }

/* 10 CVE-2026-10646: callback writes into a stack frame that has returned */
static int *stale; static int uar_hit;
static void __noinline arm(void) { int state = 0; stale = &state; sink = state; }
static void __noinline reuse(void) { volatile int other[4] = {0}; *stale = 0x77;
	uar_hit = (other[0] == 0x77) + (other[1] == 0x77) + (other[2] == 0x77) + (other[3] == 0x77) + 1; }
static void c_uar(void) { arm(); reuse(); }

/* 11 CVE-2026-13480 LoRaWAN: read frag_size bytes near the end of RxPayload[255], a member of a larger struct */
static struct { uint8_t RxPayload[255]; uint8_t keys[64]; uint32_t state[32]; } MacCtx;
static int sub_leak;
static void c_subobj(void) { uint8_t dec[232]; uint8_t *rx_buf = MacCtx.RxPayload; memset(MacCtx.keys, 'K', sizeof(MacCtx.keys));
	memcpy(dec, &rx_buf[250], 60); sub_leak = (dec[10] == 'K'); }

/* 12 CVE-2026-10657 mDNS: memcmp(ptr, ".local", 7) on a tight heap copy of the host name */
static void c_mdns(void) { char *q = k_malloc(8); memcpy(q, "host.io", 8); const char *ptr = strrchr(q, '.');
	sink = !memcmp(ptr, (const void *){ ".local" }, 7); k_free(q); }

/* 13 CVE-2026-9263 ISOAL: read up to 255 bytes past a PDU taken from the controller pool (real util/mem.c) */
static uint8_t ctl_pool[4 * 64] __aligned(16); static void *ctl_free; static unsigned long ctl_len; static int ctl_leak; static volatile int ctl_step;
static void c_ctlpool(void) { ctl_step = 1; mem_init(ctl_pool, 64, 4, &ctl_free); ctl_step = 2; uint8_t *a = mem_acquire(&ctl_free); ctl_step = 3; uint8_t *b = mem_acquire(&ctl_free); ctl_step = 4;
	uint8_t *lo = a < b ? a : b, *hi = a < b ? b : a; memset(hi, 'P', 64); ctl_len = LEN(lo);
	uint8_t sdu[255]; memcpy(sdu, lo + 8, 255 - 8 > 150 ? 150 : 0); ctl_leak = (sdu[64 - 8] == 'P'); }

/* 14 CVE-2026-12630/10773: index past a static table */
static const uint8_t size_table[13] = {1,2,3,4,5,6,7,8,9,10,11,12,13}; static volatile int gidx = 40;
static void c_glob_idx(void) { sink = size_table[gidx]; }
/* 15 CVE-2026-95826: copy of an oversized frame into a static tx_buf */
static uint8_t tx_buf[64]; static uint8_t after_tx[64]; static volatile size_t glen = 100;
static void c_glob_cpy(void) { memcpy(tx_buf, wire, glen); sink = after_tx[0]; }
struct tc { const char *name; void (*fn)(void); const char *expect; };
static const struct tc cases[] = {
	{ "76788 OSDP +6 byte (dentro la union)", c_osdp70, "?" }, { "76788 OSDP +136 byte", c_osdp200, "trap" },
	{ "10848 OCPP strchr oltre uid[128]", c_ocpp, "trap" }, { "17054 esp_hosted lettura oltre oggetto stack", c_esp, "trap" },
	{ "19576 GT911 indice oltre array stack", c_gt911, "trap" }, { "18417 intero usato come puntatore", c_intptr, "trap" },
	{ "10659 NULL deref", c_null, "trap" }, { "10637/10639 use-after-free slab", c_uaf_slab, "no" },
	{ "12366 use-after-free heap", c_uaf_heap, "no" }, { "10646 use-after-return", c_uar, "no" },
	{ "13480 sub-object (membro di struct)", c_subobj, "?" }, { "10657 mDNS memcmp", c_mdns, "?" },
	{ "9263 pool controller BT (mem.c reale)", c_ctlpool, "no" },
	{ "12630/10773 indice oltre tabella statica", c_glob_idx, "trap" }, { "95826 copia oltre buffer statico", c_glob_cpy, "trap" },
};
K_THREAD_STACK_DEFINE(stk, 16384); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ((void (*)(void))a)(); }

int main(void)
{
	memset(wire, 0x41, sizeof(wire)); token[0] = '"'; memset(token + 1, 'A', 298);
	printk("\n== pilot_cases on %s ==\n", CONFIG_BOARD_TARGET);
	for (int i = 0; i < ARRAY_SIZE(cases); i++) {
		trapped = 0;
		k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, (void *)cases[i].fn, NULL, NULL, 5, 0, K_NO_WAIT);
		k_thread_join(&th, K_SECONDS(5));
		printk("CASE|%s|atteso=%s|esito=%s\n", cases[i].name, cases[i].expect, trapped ? "TRAP" : "nessun trap");
	}
	printk("INFO|uaf_slab stale-read+write visti=%d|uaf_heap stesso blocco corrotto=%d|use-after-return celle colpite+1=%d|sub-object chiavi lette=%d|pool BT step=%d cap_len=%lu vicino letto=%d\n",
	       uaf_slab_stale, uaf_heap_hit, uar_hit, sub_leak, ctl_step, ctl_len, ctl_leak);
	printk("DONE\n");
	return 0;
}
