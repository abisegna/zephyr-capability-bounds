/*
 * R29: rounding rule of the capability format, as the compiler reports it.
 * For every length n from 1 to 2^20 the program asks the two compiler builtins for the representable
 * length of n and for the alignment that a capability of that length needs, and prints the ranges of n
 * over which the alignment is constant. It also checks that the representable length is n rounded up
 * to that alignment.
 */
#include <zephyr/kernel.h>

#define TOP (1UL << 20)

int main(void)
{
	volatile unsigned long vn;
	unsigned long from = 1, cur = 0, bad = 0, first_bad = 0;

	printk("PROBE|pointer_bytes=%d|lengths=1..%lu\n", (int)sizeof(void *), TOP);
	for (unsigned long n = 1; n <= TOP; n++) {
		unsigned long len, al, up;

		vn = n;
		len = __builtin_cheri_round_representable_length(vn);
		al = ~__builtin_cheri_representable_alignment_mask(vn) + 1;
		up = (n + al - 1) / al * al;
		if (len != up) { if (bad == 0) { first_bad = n; } bad++; }
		if (n == 1) { cur = al; }
		if (al != cur) {
			printk("RANGE|from=%lu|to=%lu|alignment=%lu\n", from, n - 1, cur);
			from = n; cur = al;
		}
	}
	printk("RANGE|from=%lu|to=%lu|alignment=%lu\n", from, TOP, cur);
	printk("CHECK|length_is_n_rounded_up_to_alignment|mismatches=%lu|first=%lu\n", bad, first_bad);
	printk("DONE|crrl_probe\n");
	return 0;
}
