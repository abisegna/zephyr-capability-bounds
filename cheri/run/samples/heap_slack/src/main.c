/* Bounds of the capability returned by the allocators of CHERI-Zephyr for a range of request sizes:
 * bytes before the pointer (head) and after the requested size (tail) that stay inside the bounds. */
#include <zephyr/kernel.h>
#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get(p))
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	ARG_UNUSED(esf); printk("ACCESS|exception, reason=%u\n", reason); for (;;) { }
}
K_HEAP_DEFINE(myheap, 8192);
struct blk { char name[13]; void *next; };
K_MEM_SLAB_DEFINE(slab40, 40, 4, 8);
K_MEM_SLAB_DEFINE(slabs, sizeof(struct blk), 4, 16);
static const int sizes[] = { 1, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33, 40, 48, 50, 63, 64, 65, 69, 74, 100, 128, 255, 1056, 1100 };
int main(void)
{
	int maxtail_m = 0, maxtail_h = 0;

	for (int i = 0; i < ARRAY_SIZE(sizes); i++) {
		int n = sizes[i];
		void *p = k_malloc(n);
		void *q = k_heap_alloc(&myheap, n, K_NO_WAIT);
		long tm = (long)(BASE(p) + LEN(p) - ADDR(p)) - n, th = (long)(BASE(q) + LEN(q) - ADDR(q)) - n;

		printk("HEAP|n=%d|k_malloc head=%ld tail=%ld len=%lu|k_heap head=%ld tail=%ld len=%lu\n", n,
		       (long)(ADDR(p) - BASE(p)), tm, LEN(p), (long)(ADDR(q) - BASE(q)), th, LEN(q));
		if (tm > maxtail_m) { maxtail_m = tm; }
		if (th > maxtail_h) { maxtail_h = th; }
		k_free(p); k_heap_free(&myheap, q);
	}
	void *s = NULL, *t = NULL;
	k_mem_slab_alloc(&slab40, &s, K_NO_WAIT); k_mem_slab_alloc(&slabs, &t, K_NO_WAIT);
	printk("SLAB|block=40|head=%ld|len=%lu\n", (long)(ADDR(s) - BASE(s)), LEN(s));
	printk("SLAB|block=%d|head=%ld|len=%lu\n", (int)sizeof(struct blk), (long)(ADDR(t) - BASE(t)), LEN(t));
	printk("RESULT|max_tail_k_malloc=%d|max_tail_k_heap=%d\n", maxtail_m, maxtail_h);
	void *s2 = NULL; k_mem_slab_alloc(&slab40, &s2, K_NO_WAIT);
	printk("SLAB2|block=40|addr_delta=%ld|base_delta=%ld|len=%lu\n", (long)(ADDR(s2) - ADDR(s)), (long)(BASE(s2) - BASE(s)), LEN(s2));
	char *al = k_aligned_alloc(16, 200); char *ca = k_calloc(1, 1100);
	printk("ALIGNED|n=200|head=%ld|tail=%ld\n", (long)(ADDR(al) - BASE(al)), (long)(BASE(al) + LEN(al) - ADDR(al)) - 200);
	printk("CALLOC|n=1100|head=%ld|tail=%ld\n", (long)(ADDR(ca) - BASE(ca)), (long)(BASE(ca) + LEN(ca) - ADDR(ca)) - 1100);
	ca[1100] = 0; printk("ACCESS|write 1 byte past k_calloc(1100)|completed\n");
	ca[1103] = 0; printk("ACCESS|write 4th byte past k_calloc(1100)|completed\n");
	volatile char *m = k_malloc(1056); printk("ACCESS|read 1 byte past k_malloc(1056)|start\n");
	char c = m[1056]; printk("ACCESS|read 1 byte past k_malloc(1056)|completed %d\n", c);
	return 0;
}
