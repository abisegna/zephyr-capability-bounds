/*
 * Bounds that the pure-capability build of CHERI-Zephyr gives to local variables, global variables,
 * a structure with a trailing array and the blocks of a memory slab initialised at run time.
 * Evidence for the "effective limit" column of the inspection register (R7, task T3).
 */
#include <zephyr/kernel.h>
#include <stddef.h>
#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get(p))

void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	ARG_UNUSED(esf); printk("ACCESS|exception, reason=%u\n", reason); for (;;) { }
}
static __noinline void show(const char *kind, int n, volatile uint8_t *p)
{
	p[0] = 1;
	printk("VAR|%s|size=%d|len=%lu|head=%ld|exact=%d\n", kind, n, LEN(p), (long)(ADDR(p) - BASE(p)),
	       (BASE(p) == ADDR(p) && LEN(p) == (unsigned long)n) ? 1 : 0);
}
#define SIZES(X) X(1) X(7) X(12) X(17) X(19) X(32) X(40) X(50) X(52) X(64) X(69) X(74) X(128) X(140) X(255) X(516) X(1056) X(3188) X(4096) X(5000)
#define LOCAL(n) static __noinline void local_##n(void) { uint8_t a[n]; show("stack", n, a); }
SIZES(LOCAL)
#define GLOBAL(n) static uint8_t g_##n[n];
SIZES(GLOBAL)
#define CALL_LOCAL(n) local_##n();
#define CALL_GLOBAL(n) show("global", n, g_##n);

/* same members as struct tftpc (include/zephyr/net/tftp.h), CVE-2026-104377: the string is read past tftp_buf */
struct sa16 { uint16_t family; uint8_t data[26]; };
struct tftpc_like { struct sa16 server; void (*callback)(void *); uint8_t tftp_buf[516]; };
static struct tftpc_like client;

/* slab initialised at run time with the block size of the filesystem, as subsys/fs/ext2 does */
static uint8_t __aligned(16) slab_mem[4 * 4096];
static struct k_mem_slab rslab;
static void slab_probe(int block)
{
	uint8_t *p = NULL, *q = NULL;

	k_mem_slab_init(&rslab, slab_mem, block, 4);
	k_mem_slab_alloc(&rslab, (void **)&p, K_NO_WAIT); k_mem_slab_alloc(&rslab, (void **)&q, K_NO_WAIT);
	printk("SLABRT|block=%d|len=%lu|head=%ld|second_base_delta=%ld|second_len=%lu|buffer_len=%lu\n", block, LEN(p), (long)(ADDR(p) - BASE(p)),
	       (long)(BASE(q) - BASE(p)), LEN(q), LEN(slab_mem));
}
int main(void)
{
	SIZES(CALL_LOCAL)
	SIZES(CALL_GLOBAL)
	volatile uint8_t *m = client.tftp_buf;

	printk("STRUCT|sizeof=%d|offsetof_buf=%d|tail_padding=%d|len_struct=%lu|len_member_ptr=%lu|member_to_end_of_bounds=%ld\n",
	       (int)sizeof(client), (int)offsetof(struct tftpc_like, tftp_buf), (int)(sizeof(client) - offsetof(struct tftpc_like, tftp_buf) - 516),
	       LEN(&client), LEN(m), (long)(BASE(m) + LEN(m) - ADDR(m)) - 516);
	slab_probe(1024); slab_probe(2048); slab_probe(4096);
	uint8_t *p = NULL;

	k_mem_slab_init(&rslab, slab_mem, 1024, 4); k_mem_slab_alloc(&rslab, (void **)&p, K_NO_WAIT);
	volatile uint8_t *v = p;
	uint8_t c = v[1023]; printk("ACCESS|read last byte of a 1024-byte slab block|completed %d\n", c);
	printk("ACCESS|read 1 byte past a 1024-byte slab block|start\n");
	c = v[1024]; printk("ACCESS|read 1 byte past a 1024-byte slab block|completed %d\n", c);
	return 0;
}
