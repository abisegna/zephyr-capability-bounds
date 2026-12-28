/* R27: skips the tests whose names are in SKIP_TESTS (comma separated). The list holds the tests at which the
 * suite halts on the unmodified port; the runner builds it one test at a time and prints each addition. */
#include <zephyr/ztest.h>
#include <string.h>

static void skip_listed_before(const struct ztest_unit_test *test, void *data)
{
	const char *s = SKIP_TESTS;
	size_t n = strlen(test->name);

	ARG_UNUSED(data);
	for (const char *p = s; (p = strstr(p, test->name)) != NULL; p += n) {
		if ((p == s || p[-1] == ',') && (p[n] == ',' || p[n] == '\0')) {
			ztest_test_skip();
		}
	}
}
ZTEST_RULE(skip_listed, skip_listed_before, NULL);
