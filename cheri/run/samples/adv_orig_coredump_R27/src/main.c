/*
 * R27. CVE-2026-10684: "coredump print pretty" of subsys/debug/coredump/coredump_shell.c of the port, unmodified, is run
 * with shell_execute_cmd() on the dummy shell backend. The application-defined coredump backend returns a stored dump made
 * of a header only, with a chosen tgt_code. print_coredump_hdr() uses it as index into coredump_target_code2str[7].
 * The command runs with the shell mutex taken: benign cases and ONE crafted case (-DCRAFT=1, 2, 3) per boot.
 */
#include "harness.h"
#include <errno.h>
#include <zephyr/debug/coredump.h>
#include <zephyr/shell/shell.h>
#include <zephyr/shell/shell_dummy.h>

#ifndef CRAFT
#define CRAFT 1
#endif
#define ENTRIES 7 /* elements of coredump_target_code2str[] */

static struct coredump_hdr_t dump;

/* Application-defined backend (CONFIG_DEBUG_COREDUMP_BACKEND_OTHER) */
static void be_start(void) { }
static void be_end(void) { }
static void be_out(uint8_t *buf, size_t len) { ARG_UNUSED(buf); ARG_UNUSED(len); }
static int be_query(enum coredump_query_id id, void *p)
{
	ARG_UNUSED(p);
	return id == COREDUMP_QUERY_GET_STORED_DUMP_SIZE ? (int)sizeof(dump) : 0;
}
static int be_cmd(enum coredump_cmd_id id, void *p)
{
	struct coredump_cmd_copy_arg *c = p;

	if (id == COREDUMP_CMD_VERIFY_STORED_DUMP) {
		return 1;
	}
	if (id != COREDUMP_CMD_COPY_STORED_DUMP) {
		return -ENOTSUP;
	}
	if ((size_t)c->offset > sizeof(dump) || c->length > sizeof(dump) - (size_t)c->offset) {
		return -EINVAL;
	}
	memcpy(c->buffer, (const uint8_t *)&dump + c->offset, c->length);
	return 0;
}
struct coredump_backend_api coredump_backend_other = {
	.start = be_start, .end = be_end, .buffer_output = be_out, .query = be_query, .cmd = be_cmd,
};

/* Needed to link coredump_core.c; used only when a dump is written, which this program never does. */
void arch_coredump_info_dump(const struct arch_esf *esf) { ARG_UNUSED(esf); }
uint16_t arch_coredump_tgt_code_get(void) { return COREDUMP_TGT_RISC_V; }

static void t_print(void)
{
	res = shell_execute_cmd(shell_backend_dummy_get_ptr(), "coredump print pretty");
}

/* The text the command printed after "Target: " (at most 24 printable characters) */
static void target_text(char *dst)
{
	size_t len, n = 0;
	const char *out = shell_backend_dummy_get_output(shell_backend_dummy_get_ptr(), &len);
	const char *p = strstr(out, "Target: ");

	if (p != NULL) {
		for (p += 8; *p != '\0' && *p != '\r' && *p != '\n' && n < 24; p++) {
			dst[n++] = (*p >= ' ' && *p < 127 && *p != '|') ? *p : '?';
		}
	}
	dst[n] = '\0';
}

static void one(uint16_t code)
{
	char what[200], text[25];
	const char *o;

	dump = (struct coredump_hdr_t){ .id = {'Z', 'E'}, .hdr_version = COREDUMP_HDR_VER,
					.tgt_code = sys_cpu_to_le16(code), .ptr_size_bits = 6 };
	shell_backend_dummy_clear_output(shell_backend_dummy_get_ptr());
	printk("START|tgt_code=%u\n", code);
	o = run(t_print, code);
	target_text(text);
	if (code < ENTRIES) {
		snprintk(what, sizeof(what), "coredump_target_code2str[7] (%u bytes); tgt_code=%u; inside; printed=%s",
			 (unsigned int)(ENTRIES * sizeof(char *)), code, text);
	} else {
		snprintk(what, sizeof(what), "coredump_target_code2str[7] (%u bytes); tgt_code=%u; first byte read at offset %u; printed=%s",
			 (unsigned int)(ENTRIES * sizeof(char *)), code, (unsigned int)(code * sizeof(char *)), text);
	}
	ROW("CVE-2026-10684", "print_coredump_hdr (coredump print pretty)", what, o);
}

int main(void)
{
	static const uint16_t crafted[] = { ENTRIES, 64, 0xffff };

	k_sleep(K_MSEC(200)); /* the dummy shell starts its thread */
	one(COREDUMP_TGT_RISC_V);
	one(COREDUMP_TGT_ARM64);
	one(crafted[CRAFT - 1]);
	printk("DONE|adv_orig_coredump_R27\n");
	return 0;
}
