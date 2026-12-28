/*
 * R28. Random sequences on the network buffers of the port (lib/net_buf, unmodified), fixed seed. Built for the board with
 * integer pointers and for the pure-capability board, as is and with the changes.
 * Part A: NA legal operations on a fixed pool and on a variable-size pool. The test keeps a model of each buffer (size,
 * headroom, length) and draws only operations that the model allows; after each one the state enters a running hash.
 * Part B: NB accesses of one byte (load, then store of the same value, interrupts locked) through the data pointer of a
 * buffer of the fixed pool, at a random offset. The model classifies the offset: 0 inside the buffer, 1 in another buffer
 * of the pool, 2 outside the array of the pool. An exception aborts the worker thread; main records it and restarts the
 * worker at the next access.
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <string.h>

#define NA 20000
#define NB 10000
#define K 8
#define SZ 128
#define SLOTS 12
#define SEED 0x20261228u

NET_BUF_POOL_FIXED_DEFINE(fpool, K, SZ, 0, NULL);
NET_BUF_POOL_VAR_DEFINE(vpool, K, 2048, 0, NULL);

#ifdef __CHERI_PURE_CAPABILITY__
#define ABI "purecap"
#define CLEN(p) ((unsigned long)__builtin_cheri_length_get((void *)(p)))
#define CHEAD(p) ((unsigned long)(__builtin_cheri_address_get((void *)(p)) - __builtin_cheri_base_get((void *)(p))))
#else
#define ABI "integer"
#define CLEN(p) 0UL
#define CHEAD(p) 0UL
#endif
#if defined(NETBUF_CHERI_BOUNDS) && defined(OBJ_CHERI_BOUNDS)
#define VAR "all_bounds"
#else
#define VAR "as_is"
#endif

static volatile int trapped;
static volatile unsigned long t_mcause, t_mtval2, t_mepc;
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	unsigned long v;

	ARG_UNUSED(reason);
	if (esf != NULL) {
#ifdef __CHERI_PURE_CAPABILITY__
		t_mepc = (unsigned long)__builtin_cheri_address_get((void *)esf->mepcc);
#else
		t_mepc = esf->mepc;
#endif
	}
	__asm__ volatile("csrr %0, mcause" : "=r"(v)); t_mcause = v;
#if defined(__CHERI_PURE_CAPABILITY__) && defined(CONFIG_RISCV_ISA_ZCHERIPURECAP_ABI)
	__asm__ volatile("csrr %0, mtval2" : "=r"(v)); t_mtval2 = v;
#endif
	trapped = 1; /* return: the kernel aborts the faulting thread */
}

static uint32_t mix(uint32_t x)
{
	x ^= x >> 16; x *= 0x7feb352dU; x ^= x >> 15; x *= 0x846ca68bU; x ^= x >> 16;
	return x;
}
static uint32_t rs;
static uint32_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5; return rs; }

/* ---------------- Part A ---------------- */
struct slot { struct net_buf *b; uint16_t cap, h, l; uint8_t frags; };
static struct slot sl[SLOTS];
static uint32_t hash = 2166136261u;
static volatile uint32_t a_done;
static uint32_t opc[14], a_null, a_mismatch, a_skipped;
static void hb(uint32_t v) { for (int i = 0; i < 4; i++) { hash ^= (v >> (8 * i)) & 0xff; hash *= 16777619u; } }

static void fold(int op, struct slot *s)
{
	hb(op);
	if (s == NULL || s->b == NULL) { hb(0xdead); return; }
	if (net_buf_headroom(s->b) != s->h || s->b->len != s->l || net_buf_tailroom(s->b) != (size_t)(s->cap - s->h - s->l)) {
		a_mismatch++;
	}
	hb(s->h); hb(s->l); hb(s->cap);
	for (size_t i = 0; i < s->b->len; i++) { hash ^= s->b->data[i]; hash *= 16777619u; }
}

static void part_a(void *p1, void *p2, void *p3)
{
	static uint8_t src[256], tmp[512];

	ARG_UNUSED(p1); ARG_UNUSED(p2); ARG_UNUSED(p3);
	rs = SEED;
	for (a_done = 0; a_done < NA; a_done++) {
		int op = rnd() % 14;
		struct slot *s = &sl[rnd() % SLOTS];
		uint32_t r = rnd();
		size_t n;
		bool did = false;

		if (op <= 1) {
			if (s->b == NULL) {
				s->b = (op == 0) ? net_buf_alloc(&fpool, K_NO_WAIT) : net_buf_alloc_len(&vpool, 1 + r % 256, K_NO_WAIT);
				if (s->b == NULL) { a_null++; } else { s->cap = s->b->size; s->h = 0; s->l = 0; s->frags = 0; }
				did = true;
			}
		} else if (s->b != NULL) {
			uint16_t tail = s->cap - s->h - s->l;

			switch (op) {
			case 2: if (s->l == 0 && s->h == 0 && s->frags == 0) { n = r % (s->cap / 2 + 1); net_buf_reserve(s->b, n); s->h = n; did = true; } break;
			case 3: n = r % (tail + 1); for (size_t i = 0; i < n; i++) { src[i] = (uint8_t)rnd(); }
				net_buf_add_mem(s->b, src, n); s->l += n; did = true; break;
			case 4: n = r % (s->h + 1); for (size_t i = 0; i < n; i++) { src[i] = (uint8_t)rnd(); }
				net_buf_push_mem(s->b, src, n); s->h -= n; s->l += n; did = true; break;
			case 5: n = r % (s->l + 1); net_buf_pull(s->b, n); s->h += n; s->l -= n; did = true; break;
			case 6: n = r % (s->l + 1); net_buf_remove_mem(s->b, n); s->l -= n; did = true; break;
			case 7: if (tail >= 4) { net_buf_add_le32(s->b, r); s->l += 4; did = true; } break;
			case 8: if (s->h >= 2) { net_buf_push_be16(s->b, (uint16_t)r); s->h -= 2; s->l += 2; did = true; } break;
			case 9: {
				struct slot *o = &sl[r % SLOTS];

				if (o != s && o->b != NULL && o->frags == 0 && s->frags < 3) {
					net_buf_frag_add(s->b, o->b); o->b = NULL; s->frags++; did = true;
				}
				break;
			}
			case 10: n = net_buf_linearize(tmp, sizeof(tmp), s->b, 0, sizeof(tmp)); hb(n);
				for (size_t i = 0; i < n; i++) { hash ^= tmp[i]; hash *= 16777619u; }
				did = true; break;
			case 11: {
				struct slot *o = &sl[r % SLOTS];

				if (o->b == NULL) {
					o->b = net_buf_clone(s->b, K_NO_WAIT);
					if (o->b == NULL) { a_null++; } else { o->cap = o->b->size; o->h = net_buf_headroom(o->b); o->l = o->b->len; o->frags = 0;
						if (o->h != s->h || o->l != s->l) { a_mismatch++; } fold(11, o); }
					did = true;
				}
				break;
			}
			case 12: net_buf_unref(net_buf_ref(s->b)); did = true; break;
			case 13: net_buf_unref(s->b); s->b = NULL; did = true; break;
			default: break;
			}
		}
		if (did) { opc[op]++; fold(op, s); } else { a_skipped++; }
	}
}

/* ---------------- Part B ---------------- */
static struct net_buf *fb[K];
static volatile uint32_t b_idx;
static uint32_t cnt[3][2];   /* class x (0 completes, 1 exception) */
static struct { unsigned long mcause, mtval2; uint32_t n; } causes[6];
static int cls_of(int id, long off) { long g = (long)id * SZ + off; return (off >= 0 && off < SZ) ? 0 : (g >= 0 && g < K * SZ) ? 1 : 2; }
static void case_of(uint32_t i, int *slot, long *off) { uint32_t r = mix(i * 2654435761u + SEED); *slot = r % K; *off = (long)((r >> 8) % 1536) - 256; }

static void part_b(void *p1, void *p2, void *p3)
{
	ARG_UNUSED(p1); ARG_UNUSED(p2); ARG_UNUSED(p3);
	while (b_idx < NB) {
		int s; long off; unsigned int key; uint8_t v;
		volatile uint8_t *p;

		case_of(b_idx, &s, &off);
		p = fb[s]->__buf;
		key = irq_lock();
		v = p[off];
		p[off] = v;
		irq_unlock(key);
		cnt[cls_of(net_buf_id(fb[s]), off)][0]++;
		b_idx++;
	}
}

K_THREAD_STACK_DEFINE(stk, 16384); static struct k_thread th;

int main(void)
{
	printk("START|netbuf_fuzz_R28|abi=" ABI "|variant=" VAR "|seed=%x|NA=%d|NB=%d|pool=%dx%d\n", SEED, NA, NB, K, SZ);
	trapped = 0;
	k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), part_a, NULL, NULL, NULL, 5, 0, K_NO_WAIT);
	if (k_thread_join(&th, K_SECONDS(300)) != 0) { k_thread_abort(&th); printk("A|no return in 300 s|done=%u\n", (unsigned)a_done); }
	printk("A|abi=" ABI "|variant=" VAR "|operations_drawn=%u|executed=%u|not_applicable=%u|exception=%d|mcause=%lx|mtval2=%lx|mepc=%lx|hash=%08x|model_mismatch=%u|alloc_null=%u\n",
	       (unsigned)a_done, (unsigned)(a_done - a_skipped), (unsigned)a_skipped, (int)trapped, t_mcause, t_mtval2, t_mepc, (unsigned)hash, (unsigned)a_mismatch, (unsigned)a_null);
	printk("AOPS|abi=" ABI "|variant=" VAR "|alloc_fixed=%u|alloc_var=%u|reserve=%u|add_mem=%u|push_mem=%u|pull=%u|remove_mem=%u|add_le32=%u|push_be16=%u|frag_add=%u|linearize=%u|clone=%u|ref_unref=%u|unref=%u\n",
	       opc[0], opc[1], opc[2], opc[3], opc[4], opc[5], opc[6], opc[7], opc[8], opc[9], opc[10], opc[11], opc[12], opc[13]);
	if (trapped) { printk("DONE|netbuf_fuzz_R28|part A raised an exception, part B not run\n"); return 0; }
	for (int i = 0; i < SLOTS; i++) { if (sl[i].b != NULL) { net_buf_unref(sl[i].b); sl[i].b = NULL; } }

	for (int i = 0; i < K; i++) {
		fb[i] = net_buf_alloc(&fpool, K_NO_WAIT);
		if (fb[i] == NULL) { printk("B|allocation %d failed\nDONE|netbuf_fuzz_R28\n", i); return 0; }
		printk("BUFCAP|abi=" ABI "|variant=" VAR "|buffer=%d|id=%d|size=%u|cap_len=%lu|cap_before_pointer=%lu\n", i, net_buf_id(fb[i]), (unsigned)fb[i]->size, CLEN(fb[i]->__buf), CHEAD(fb[i]->__buf));
	}
	while (b_idx < NB) {
		trapped = 0; t_mcause = t_mtval2 = t_mepc = 0;
		k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), part_b, NULL, NULL, NULL, 5, 0, K_NO_WAIT);
		if (k_thread_join(&th, K_SECONDS(300)) != 0) { k_thread_abort(&th); printk("B|no return in 300 s|index=%u\n", (unsigned)b_idx); break; }
		if (b_idx < NB) {   /* the worker was aborted at access b_idx */
			int s; long off; int j;

			if (!trapped) { printk("B|worker ended without exception|index=%u\n", (unsigned)b_idx); break; }
			case_of(b_idx, &s, &off);
			cnt[cls_of(net_buf_id(fb[s]), off)][1]++;
			for (j = 0; j < 6; j++) {
				if (causes[j].n == 0 || (causes[j].mcause == t_mcause && causes[j].mtval2 == t_mtval2)) { break; }
			}
			if (j < 6) { causes[j].mcause = t_mcause; causes[j].mtval2 = t_mtval2; causes[j].n++; }
			b_idx++;
		}
	}
	printk("B|abi=" ABI "|variant=" VAR "|accesses=%u|inside_buffer:completes=%u,exception=%u|other_buffer_of_pool:completes=%u,exception=%u|outside_pool:completes=%u,exception=%u\n",
	       (unsigned)b_idx, cnt[0][0], cnt[0][1], cnt[1][0], cnt[1][1], cnt[2][0], cnt[2][1]);
	for (int j = 0; j < 6 && causes[j].n != 0; j++) {
		printk("BCAUSE|abi=" ABI "|variant=" VAR "|mcause=%lx|mtval2=%lx|count=%u\n", causes[j].mcause, causes[j].mtval2, causes[j].n);
	}
	printk("DONE|netbuf_fuzz_R28\n");
	return 0;
}
