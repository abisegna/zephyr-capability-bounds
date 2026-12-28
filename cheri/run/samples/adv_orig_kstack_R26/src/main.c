/*
 * R26, class A. CVE-2026-114591: k_stack_push() of the port, unmodified, on a stack of 4 entries declared with the
 * kernel macro. The only bound is a CHECKIF, compiled out with CONFIG_NO_RUNTIME_CHECKS (not the default configuration).
 */
#include "harness.h"
K_STACK_DEFINE(ks, 4);
static stack_data_t after_marker = 0x5a5a;
static void t_push(void) { for (long i = 0; i < arg; i++) { res = k_stack_push(&ks, (stack_data_t)(0x100 + i)); } }

int main(void)
{
	static const int n[] = { 4, 1, 4 }; /* 4 pushes fill the stack; the next one is the fifth; then 4 more */
	char what[64];

	printk("OBJ|k_stack buffer|entries=4|entry_bytes=%u|cap_len=%lu|runtime_checks=%d\n", (unsigned int)sizeof(stack_data_t), LEN(ks.base),
	       !IS_ENABLED(CONFIG_NO_RUNTIME_CHECKS));
	for (size_t i = 0, tot = 0; i < ARRAY_SIZE(n); i++) {
		const char *o = run(t_push, n[i]);

		tot += n[i];
		snprintk(what, sizeof(what), "stack of 4 entries; pushes so far=%u", (unsigned int)tot);
		ROW("CVE-2026-114591", "k_stack_push", what, o);
	}
	printk("MARK|after_marker=%lx\n", (unsigned long)after_marker);
	printk("DONE|orig_kstack\n");
	return 0;
}
