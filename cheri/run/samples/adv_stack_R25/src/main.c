/*
 * R25, second attempt for CVE-2026-19669, class C (mechanism test): a variable-length array on a thread stack of
 * 4096 bytes, written at its highest and at its lowest element. In the first attempt (adv_misc_R25) the program
 * printed nothing after the array of 4096 bytes. Here each thread prints the state of its stack pointer before the
 * array is created, and the runner records the exceptions that the emulator takes (QEMU option -d int).
 * Sizes that fit are run first; the size of the last array is set at build time (BIG_BYTES).
 * The system-call handler of the advisory is not built: the port has no user mode on this board.
 */
#include <zephyr/kernel.h>

#ifndef BIG_BYTES
#define BIG_BYTES 4096
#endif
#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get((void *)(p)))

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
static volatile int arg; static volatile long res;
static __noinline void vla(int len)
{
	volatile uint64_t vals[len];

	vals[len - 1] = 1; /* highest element: inside the stack */
	vals[0] = 2;       /* lowest element: below the stack when the array is larger than the free part */
	res = (long)(vals[0] + vals[len - 1]);
}
static void t_vla(void)
{
	void *sp = __builtin_cheri_stack_get();

	printk("PRE|array_bytes=%d|stack_cap_len=%lu|free_below_sp=%lu|tag=%d\n", arg * 8, LEN(sp), ADDR(sp) - BASE(sp), (int)__builtin_cheri_tag_get(sp));
	vla(arg);
}

K_THREAD_STACK_DEFINE(stk, 4096); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ARG_UNUSED(b); ARG_UNUSED(c); ((void (*)(void))a)(); }
static const char *run(void (*fn)(void), int a)
{
	trapped = 0; t_mcause = t_mtval2 = 0; arg = a; res = -9999;
	k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, (void *)fn, NULL, NULL, 5, 0, K_NO_WAIT);
	k_thread_join(&th, K_SECONDS(5));
	return trapped ? "trap" : "no trap";
}

int main(void)
{
	static const int bytes[] = { 128, 2048, 3072, BIG_BYTES };
	const char *o;

	for (size_t i = 0; i < ARRAY_SIZE(bytes); i++) {
		o = run(t_vla, bytes[i] / 8);
		printk("VLA|CVE-2026-19669|stack of 4096 bytes|array_bytes=%d|outcome=%s|result=%ld|mcause=%lx|mtval2=%lx\n", bytes[i], o, res, t_mcause, t_mtval2);
	}
	printk("DONE|stack\n");
	return 0;
}
