/*
 * R25, two advisories that the inspection left unresolved.
 * CVE-2026-10682, class A (original function): log_filter_set() of the source tree of the port, unmodified, with a
 * negative source identifier; the function indexes the log_dynamic linker section with it.
 * CVE-2026-19669, class C (mechanism test): a variable-length array larger than the stack of the thread, written at its
 * first element. The system-call handler of the advisory is not built: the port has no user mode on this board.
 */
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/logging/log_ctrl.h>
#include <zephyr/sys/iterable_sections.h>

LOG_MODULE_REGISTER(app, LOG_LEVEL_INF);

#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get((void *)(p)))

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
static volatile int arg; static volatile long res;
static void t_log(void) { res = log_filter_set(NULL, Z_LOG_LOCAL_DOMAIN_ID, (int16_t)arg, LOG_LEVEL_DBG); }
static __noinline void vla(int len)
{
	volatile uint64_t vals[len];

	vals[len - 1] = 1; /* highest element: inside the stack */
	vals[0] = 2;       /* lowest element: below the stack when the array is larger than it */
	res = (long)(vals[0] + vals[len - 1]);
}
static void t_vla(void) { vla(arg); }

K_THREAD_STACK_DEFINE(stk, 4096); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ARG_UNUSED(b); ARG_UNUSED(c); ((void (*)(void))a)(); }
static const char *run(void (*fn)(void), int a)
{
	trapped = 0; t_mcause = t_mtval = t_mtval2 = 0; arg = a; res = -9999;
	k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, (void *)fn, NULL, NULL, 5, 0, K_NO_WAIT);
	k_thread_join(&th, K_SECONDS(5));
	return trapped ? "trap" : "no trap";
}

int main(void)
{
	static const int ids[] = { 0, -1, -2, -16, -256, -4096, -32768 };
	static const int lens[] = { 16, 256, 512, 4096 };
	struct log_source_dynamic_data *sec = TYPE_SECTION_START(log_dynamic);
	const char *o;

	printk("SECTION|log_dynamic|sources=%u|element=%u|cap_base_off=%ld|cap_len=%lu|bytes_before_address=%lu\n", (unsigned int)log_src_cnt_get(0),
	       (unsigned int)sizeof(*sec), (long)(ADDR(sec) - BASE(sec)), LEN(sec), ADDR(sec) - BASE(sec));
	for (size_t i = 0; i < ARRAY_SIZE(ids); i++) {
		o = run(t_log, ids[i]);
		printk("LOG|CVE-2026-10682|log_filter_set|source_id=%d|byte_offset=%ld|return=%ld|outcome=%s|mcause=%lx|mtval=%lx|mtval2=%lx\n", ids[i],
		       (long)ids[i] * (long)sizeof(*sec), res, o, t_mcause, t_mtval, t_mtval2);
	}
	for (size_t i = 0; i < ARRAY_SIZE(lens); i++) {
		o = run(t_vla, lens[i]);
		printk("VLA|CVE-2026-19669|stack of 4096 bytes|array_bytes=%d|outcome=%s|mcause=%lx|mtval2=%lx\n", lens[i] * 8, o, t_mcause, t_mtval2);
	}
	printk("DONE|misc\n");
	return 0;
}
