/*
 * R29: content that memset of the C library of the port leaves in a buffer.
 * A buffer of 96 bytes is filled with 0x11 by a byte loop; memset then writes n bytes of value c at an
 * aligned address and at an address 3 bytes further. The program counts the bytes of the range that do not
 * hold c and the bytes outside the range that changed, and prints the first 32 bytes of one case.
 */
#include <zephyr/kernel.h>
#include <string.h>

static uint8_t buf[96] __aligned(32);
static const int lens[] = { 1, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33, 48, 64 };
static const int vals[] = { 0x00, 0xA5, 0xFF };

int main(void)
{
	int total_wrong = 0, total_out = 0;

	printk("CONFIG|pointer_bytes=%d|size_optimised_string=%d\n", (int)sizeof(void *),
	       IS_ENABLED(CONFIG_MINIMAL_LIBC_OPTIMIZE_STRING_FOR_SIZE));
	for (size_t v = 0; v < ARRAY_SIZE(vals); v++) {
		for (int off = 0; off <= 3; off += 3) {
			for (size_t i = 0; i < ARRAY_SIZE(lens); i++) {
				volatile uint8_t *q = buf;
				volatile int n = lens[i];
				int wrong = 0, out = 0;

				for (int k = 0; k < 96; k++) { q[k] = 0x11; }
				memset(buf + 16 + off, vals[v], n);
				for (int k = 0; k < 96; k++) {
					int in = (k >= 16 + off && k < 16 + off + n);

					if (in && q[k] != vals[v]) { wrong++; }
					if (!in && q[k] != 0x11) { out++; }
				}
				total_wrong += wrong; total_out += out;
				printk("MEMSET|value=%02x|offset=%d|bytes=%d|wrong_in_range=%d|changed_outside=%d\n", vals[v], off, n, wrong, out);
				if (n == 32 && off == 0) {
					printk("BYTES|value=%02x|", vals[v]);
					for (int k = 16; k < 48; k++) { printk("%02x", q[k]); }
					printk("\n");
				}
			}
		}
	}
	printk("TOTAL|wrong_in_range=%d|changed_outside=%d\n", total_wrong, total_out);
	printk("DONE|memset_probe\n");
	return 0;
}
