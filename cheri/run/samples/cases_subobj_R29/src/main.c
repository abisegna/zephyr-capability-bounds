/*
 * R9 statement cases. Same 15 statements as pilot_cases_paired (R8), in the same order, followed by 10 variants
 * whose object and access follow the inspection register (data/full/tests/expectations_R9.csv, written before the run).
 * Differences from R8 for the 15: the fatal handler records mcause, mtval, mtval2 and mepc of the first exception of
 * a case, and each case stores the address and the size of its object before the access.
 * One thread per case; an exception aborts only that thread. Built for the integer and the pure-capability board.
 */
#include <zephyr/kernel.h>
#include <string.h>
#include <errno.h>
#include "util/mem.h"

static volatile int trapped;
static volatile unsigned long t_reason, t_mcause, t_mtval, t_mtval2, t_mepc;
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	unsigned long v;

	if (!trapped) {
		t_reason = reason;
		__asm__ volatile("csrr %0, mcause" : "=r"(v)); t_mcause = v;
		__asm__ volatile("csrr %0, mtval" : "=r"(v)); t_mtval = v;
#if defined(__CHERI_PURE_CAPABILITY__) && defined(CONFIG_RISCV_ISA_ZCHERIPURECAP_ABI)
		__asm__ volatile("csrr %0, mtval2" : "=r"(v)); t_mtval2 = v;
#endif
		if (esf != NULL) {
#ifdef __CHERI_PURE_CAPABILITY__
			t_mepc = (unsigned long)__builtin_cheri_address_get((void *)esf->mepcc);
#else
			t_mepc = esf->mepc;
#endif
		}
	}
	trapped = 1;            /* return: the kernel aborts the faulting thread */
}
#ifdef __CHERI_PURE_CAPABILITY__
#define LEN(p) ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get((void *)(p)))
#else
#define LEN(p) 0 /* integer-pointer build: no capability length */
#define ADDR(p) ((unsigned long)(p))
#endif
static volatile uint8_t sink;
static volatile unsigned long g_obj, g_size;
#define OBJ(p, n) do { g_obj = ADDR(p); g_size = (n); } while (0)

/* 1/2 CVE-2026-76788 OSDP: memcpy into event.keypress.data[64], struct on stack */
struct ev_key { int reader_no; int length; uint8_t data[64]; };
struct ev_card { int reader_no; int format; int direction; int length; uint8_t data[64]; };
struct osdp_event { sys_snode_t node; int type; union { struct ev_key keypress; struct ev_card cardread; }; };
static uint8_t wire[260];
static void osdp(int n) { struct osdp_event event; int pos = 0; OBJ(&event, sizeof(event));
	event.keypress.reader_no = wire[pos++]; event.keypress.length = n;
	memcpy(event.keypress.data, wire + pos, event.keypress.length); sink = event.keypress.data[0]; }
static void c_osdp70(void) { osdp(70); }
static void c_osdp200(void) { osdp(200); }

/* 3 CVE-2026-10848 OCPP: strncpy without NUL then strchr past uid[128] */
static char token[300];
static void c_ocpp(void) { char uid[128]; char *end; memset(uid, 'A', sizeof(uid)); OBJ(uid, sizeof(uid));
	strncpy(uid, token + 1, sizeof(uid) - 1); end = strchr(uid, '"'); if (end) { *end = '\0'; } sink = uid[0]; }

/* 4 CVE-2026-17054 esp_hosted: decoder reads data_length bytes from a field of a 3188-byte stack object */
struct frame { uint8_t hdr[26]; uint8_t data_value[3162]; };
static void c_esp(void) { struct frame f; uint16_t data_length = 0xFFFF; uint8_t acc = 0; memset(&f, 1, sizeof(f)); OBJ(&f, sizeof(f));
	for (uint32_t i = 0; i < data_length; i++) { acc ^= f.data_value[i]; } sink = acc; }

/* 5 CVE-2026-19576 GT911: point count 0..15 from the device, array sized for 1 point */
static uint8_t dev_points = 10;
static void i2c_read(uint8_t *dst, size_t n) { memset(dst, 0x5a, n); }
static void c_gt911(void) { uint8_t point_reg[1][8]; uint8_t points = dev_points & 0x0F; OBJ(point_reg, sizeof(point_reg));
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
static void c_subobj(void) { uint8_t dec[232]; uint8_t *rx_buf = MacCtx.RxPayload; memset(MacCtx.keys, 'K', sizeof(MacCtx.keys)); OBJ(&MacCtx, sizeof(MacCtx));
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
static void c_glob_idx(void) { OBJ(size_table, sizeof(size_table)); sink = size_table[gidx]; }
/* 15 CVE-2026-95826: copy of an oversized frame into a static tx_buf */
static uint8_t tx_buf[64]; static uint8_t after_tx[64]; static volatile size_t glen = 100;
static void c_glob_cpy(void) { OBJ(tx_buf, sizeof(tx_buf)); memcpy(tx_buf, wire, glen); sink = after_tx[0]; }

/* ---- R9 variants: object and access as in the inspection register ---- */
/* r9-01/02 CVE-2026-12630: indexes 13 and 15 of the 13-entry table (documented range 13..15) */
static volatile int r9_idx;
static void c_r9_tab(void) { OBJ(size_table, sizeof(size_table)); sink = size_table[r9_idx]; }
static void c_r9_01(void) { r9_idx = 13; c_r9_tab(); }
static void c_r9_02(void) { r9_idx = 15; c_r9_tab(); }
/* r9-03/04 CVE-2026-10773: static table of 8 string pointers, entry loaded with an index past the table */
static const char *const name_tab[8] = { "a", "b", "c", "d", "e", "f", "g", "h" };
static const char *volatile r9_entry;
static void c_r9_ptr(void) { OBJ(name_tab, sizeof(name_tab)); r9_entry = name_tab[r9_idx]; sink = 1; }
static void c_r9_03(void) { r9_idx = 8; c_r9_ptr(); }
static void c_r9_04(void) { r9_idx = 31; c_r9_ptr(); }
/* r9-05 CVE-2026-95826: static uint8_t[1514], copy of 1515 bytes */
static uint8_t wire2[1600]; static volatile size_t r9_len;
static void c_r9_05(void) { static uint8_t tx1514[1514]; OBJ(tx1514, sizeof(tx1514)); r9_len = 1515; memcpy(tx1514, wire2, r9_len); sink = tx1514[0]; }
/* r9-06/07 CVE-2026-17054: reads of 2000 and 3163 bytes from data_value of the 3188-byte stack object */
static volatile uint32_t r9_rd;
static void c_r9_esp(void) { struct frame f; uint8_t acc = 0; uint32_t n = r9_rd; memset(&f, 1, sizeof(f)); OBJ(&f, sizeof(f));
	for (uint32_t i = 0; i < n; i++) { acc ^= f.data_value[i]; } sink = acc; }
static void c_r9_06(void) { r9_rd = 2000; c_r9_esp(); }
static void c_r9_07(void) { r9_rd = 3163; c_r9_esp(); }
/* r9-08/09 CVE-2026-76788: copies that end at the end of the variable and one byte past it in the pure-capability layout */
static void c_r9_08(void) { osdp(84); }
static void c_r9_09(void) { osdp(85); }
/* r9-10 CVE-2026-19576: 2 points into the one-point array (first 8-byte step of the documented range) */
static volatile uint8_t r9_pts;
static void c_r9_10(void) { uint8_t point_reg[1][8]; uint8_t points; r9_pts = 2; points = r9_pts & 0x0F; OBJ(point_reg, sizeof(point_reg));
	for (int i = 0; i < points; i++) { i2c_read(point_reg[i], 8); } sink = point_reg[0][0]; }

struct tc { const char *id; const char *name; void (*fn)(void); const char *expect; };
static const struct tc cases[] = {
	{ "cases-02", "76788 OSDP +6 byte (dentro la union)", c_osdp70, "?" }, { "cases-01", "76788 OSDP +136 byte", c_osdp200, "trap" },
	{ "cases-03", "10848 OCPP strchr oltre uid[128]", c_ocpp, "trap" }, { "cases-04", "17054 esp_hosted lettura oltre oggetto stack", c_esp, "trap" },
	{ "cases-05", "19576 GT911 indice oltre array stack", c_gt911, "trap" }, { "cases-08", "18417 intero usato come puntatore", c_intptr, "trap" },
	{ "cases-09", "10659 NULL deref", c_null, "trap" }, { "cases-10", "10637/10639 use-after-free slab", c_uaf_slab, "no" },
	{ "cases-11", "12366 use-after-free heap", c_uaf_heap, "no" }, { "cases-12", "10646 use-after-return", c_uar, "no" },
	{ "cases-13", "13480 sub-object (membro di struct)", c_subobj, "?" }, { "cases-14", "10657 mDNS memcmp", c_mdns, "?" },
	{ "cases-15", "9263 pool controller BT (mem.c reale)", c_ctlpool, "no" },
	{ "cases-06", "12630/10773 indice oltre tabella statica", c_glob_idx, "trap" }, { "cases-07", "95826 copia oltre buffer statico", c_glob_cpy, "trap" },
	{ "r9-01", "12630 index 13 of uint8_t[13]", c_r9_01, "trap" }, { "r9-02", "12630 index 15 of uint8_t[13]", c_r9_02, "trap" },
	{ "r9-03", "10773 entry 8 of a table of 8 pointers", c_r9_03, "trap" }, { "r9-04", "10773 entry 31 of a table of 8 pointers", c_r9_04, "trap" },
	{ "r9-05", "95826 copy of 1515 bytes into static uint8_t[1514]", c_r9_05, "trap" },
	{ "r9-06", "17054 read of 2000 bytes inside the 3188-byte object", c_r9_06, "no" }, { "r9-07", "17054 read of 3163 bytes, 1 past the object", c_r9_07, "trap" },
	{ "r9-08", "76788 copy of 84 bytes, to the end of the variable", c_r9_08, "no" }, { "r9-09", "76788 copy of 85 bytes, 1 past the variable", c_r9_09, "trap" },
	{ "r9-10", "19576 2 points into a one-point array", c_r9_10, "trap" },
};
K_THREAD_STACK_DEFINE(stk, 16384); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ((void (*)(void))a)(); }

int main(void)
{
	memset(wire, 0x41, sizeof(wire)); memset(wire2, 0x42, sizeof(wire2)); token[0] = '"'; memset(token + 1, 'A', 298);
	printk("\n== cases_R9 on %s ==\n", CONFIG_BOARD_TARGET);
	printk("LAYOUT|sizeof_osdp_event=%lu|offset_keypress_data=%lu|sizeof_frame=%lu|sizeof_name_tab=%lu|sizeof_ptr=%lu\n",
	       (unsigned long)sizeof(struct osdp_event), (unsigned long)offsetof(struct osdp_event, keypress.data),
	       (unsigned long)sizeof(struct frame), (unsigned long)sizeof(name_tab), (unsigned long)sizeof(void *));
	for (int i = 0; i < ARRAY_SIZE(cases); i++) {
		trapped = 0; t_reason = t_mcause = t_mtval = t_mtval2 = t_mepc = 0; g_obj = g_size = 0;
		k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, (void *)cases[i].fn, NULL, NULL, 5, 0, K_NO_WAIT);
		k_thread_join(&th, K_SECONDS(5));
		printk("CASE|%s|%s|atteso=%s|esito=%s|reason=%lu|mcause=%lx|mtval=%lx|mtval2=%lx|mepc=%lx|obj=%lx|size=%lu\n", cases[i].id, cases[i].name, cases[i].expect,
		       trapped ? "TRAP" : "nessun trap", t_reason, t_mcause, t_mtval, t_mtval2, t_mepc, g_obj, g_size);
	}
	printk("INFO|uaf_slab stale-read+write visti=%d|uaf_heap stesso blocco corrotto=%d|use-after-return celle colpite+1=%d|sub-object chiavi lette=%d|pool BT step=%d cap_len=%lu vicino letto=%d\n",
	       uaf_slab_stale, uaf_heap_hit, uar_hit, sub_leak, ctl_step, ctl_len, ctl_leak);
	printk("DONE\n");
	return 0;
}
