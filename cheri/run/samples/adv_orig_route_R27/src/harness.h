/* R26 harness: one thread per case; an exception aborts only that thread. Built for the integer and the pure-capability board. */
#include <zephyr/kernel.h>
#include <string.h>
static volatile int trapped;
static volatile unsigned long t_mcause, t_mtval, t_mtval2, t_mepc;
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	unsigned long v;

	ARG_UNUSED(reason);
	if (!trapped) {
		if (esf != NULL) {
#ifdef __CHERI_PURE_CAPABILITY__
			t_mepc = (unsigned long)__builtin_cheri_address_get((void *)esf->mepcc);
#else
			t_mepc = esf->mepc;
#endif
		}
		__asm__ volatile("csrr %0, mcause" : "=r"(v)); t_mcause = v;
		__asm__ volatile("csrr %0, mtval" : "=r"(v)); t_mtval = v;
#if defined(__CHERI_PURE_CAPABILITY__) && defined(CONFIG_RISCV_ISA_ZCHERIPURECAP_ABI)
		__asm__ volatile("csrr %0, mtval2" : "=r"(v)); t_mtval2 = v;
#endif
	}
	trapped = 1; /* return: the kernel aborts the faulting thread */
}
#ifdef __CHERI_PURE_CAPABILITY__
#define ABI "purecap"
#define LEN(p) ((unsigned long)__builtin_cheri_length_get((void *)(p)))
#else
#define ABI "integer"
#define LEN(p) 0UL
#endif
static volatile long arg, res;
K_THREAD_STACK_DEFINE(stk, 16384); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ARG_UNUSED(b); ARG_UNUSED(c); ((void (*)(void))a)(); }
static const char *run(void (*fn)(void), long a)
{
	trapped = 0; t_mcause = t_mtval = t_mtval2 = t_mepc = 0; arg = a; res = -9999;
	k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, (void *)fn, NULL, NULL, 5, 0, K_NO_WAIT);
	if (k_thread_join(&th, K_SECONDS(5)) != 0) { k_thread_abort(&th); return "no return in 5 s"; }
	return trapped ? "trap" : "no trap";
}
#define ROW(cve, fn, what, o) printk("ORIG|%s|%s|%s|abi=" ABI "|return=%ld|outcome=%s|mcause=%lx|mtval=%lx|mtval2=%lx|mepc=%lx\n", cve, fn, what, (long)res, o, t_mcause, t_mtval, t_mtval2, t_mepc)
