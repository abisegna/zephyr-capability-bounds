/*
 * R26, class A. CVE-2026-90833: eeprom_read() and eeprom_write() of the simulated EEPROM driver of the port, unmodified,
 * with a negative offset: offset + len wraps to a small unsigned sum and passes the range check.
 */
#include "harness.h"
#include <zephyr/drivers/eeprom.h>
static const struct device *const dev = DEVICE_DT_GET(DT_NODELABEL(eeprom0));
static uint8_t buf[64];
static void t_read(void) { res = eeprom_read(dev, (off_t)arg, buf, 16); }
static void t_write(void) { memset(buf, 0, 16); res = eeprom_write(dev, (off_t)arg, buf, 16); }

int main(void)
{
	static const long off[] = { 0, 4080, -1, -16 };
	char what[64];

	printk("OBJ|mock_eeprom|size=%u|ready=%d\n", (unsigned int)eeprom_get_size(dev), device_is_ready(dev));
	for (size_t i = 0; i < ARRAY_SIZE(off); i++) {
		const char *o = run(t_read, off[i]);

		snprintk(what, sizeof(what), "mock_eeprom[4096]; read of 16 bytes at offset %ld", off[i]);
		ROW("CVE-2026-90833", "eeprom_read", what, o);
	}
	for (size_t i = 2; i < ARRAY_SIZE(off); i++) {
		const char *o = run(t_write, off[i]);

		snprintk(what, sizeof(what), "mock_eeprom[4096]; write of 16 zero bytes at offset %ld", off[i]);
		ROW("CVE-2026-90833", "eeprom_write", what, o);
	}
	printk("DONE|orig_eeprom\n");
	return 0;
}
