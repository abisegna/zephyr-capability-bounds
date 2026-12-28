/*
 * R29: the 13 advisories whose object is a member of a structure. One statement each, with the access that the
 * advisory documents and a control access that stays inside the member (26 cases).
 * Structures: the overflowed member and its neighbours are declared as in Zephyr 4.4.0 (file and line of each in
 * data/full/tests/cases_R29.csv); members named *_stand_in replace members that the access does not reach and have
 * an arbitrary size. For CVE-2026-13480 and CVE-2026-12363 the structure belongs to a module whose source is not in
 * the workspace: the geometry follows the advisory text. The vulnerable callers are not built.
 * Built for the pure-capability board with each sub-object bounds mode of CHERI LLVM (SUBOBJ in CMakeLists.txt).
 * Expectations, written before the run: data/full/tests/expectations_R29.csv.
 */
#include <zephyr/kernel.h>
#include <zephyr/net_buf.h>
#include <string.h>

static volatile int trapped;
static volatile unsigned long t_mcause, t_mtval, t_mtval2, t_mepc;
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	unsigned long v;

	ARG_UNUSED(reason);
	if (!trapped) {
		__asm__ volatile("csrr %0, mcause" : "=r"(v)); t_mcause = v;
		__asm__ volatile("csrr %0, mtval" : "=r"(v)); t_mtval = v;
		__asm__ volatile("csrr %0, mtval2" : "=r"(v)); t_mtval2 = v;
		if (esf != NULL) { t_mepc = (unsigned long)__builtin_cheri_address_get((void *)esf->mepcc); }
	}
	trapped = 1;            /* return: the kernel aborts the faulting thread */
}

static volatile long A, B;                 /* inputs of the current case */
static volatile unsigned long sink;
static volatile long over;                 /* bytes read past the member, set when a read case completes */
#define FILL 0x5A
/* the neighbours of the member are saved and compared through a pointer to the whole object, so that this
 * bookkeeping does not depend on the bounds of the members */
static uint8_t shadow[4096];
static uint8_t *volatile s_base; static volatile size_t s_off, s_n;
static void snap(void *whole, size_t off, size_t n) { s_base = whole; s_off = off; s_n = n; memcpy(shadow, (uint8_t *)whole + off, n); }
static long changed(void) { long c = 0; uint8_t *b = s_base; if (b == NULL) { return -1; } for (size_t i = 0; i < s_n; i++) { c += (b[s_off + i] != shadow[i]); } return c; }
#define FILLSNAP(obj, type, first) do { size_t o_ = offsetof(type, first); memset((uint8_t *)(obj) + o_, FILL, sizeof(type) - o_); snap((obj), o_, sizeof(type) - o_); } while (0)

/* ---- CVE-2026-14986 and CVE-2026-90592: drivers/i2c/i2c_ite_it51xxx.c ---- */
struct i2c_it51xxx_data {
	void *head_stand_in[4];
	uint32_t w_index;
	uint32_t r_index;
	uint8_t __aligned(4) target_in_buffer[256];
	uint8_t __aligned(4) target_out_buffer[256];
	uint8_t __aligned(16) target_shared_fifo[256];
	uint8_t registered_addrs[2];
};
static struct i2c_it51xxx_data i2c_it51xxx_data_0;
static void *volatile it51_dev_data = &i2c_it51xxx_data_0;       /* dev->data */
static volatile uint8_t mmio = 0xEE;                            /* stands for the FIFO register */
static void c_it51_w(void)
{
	struct i2c_it51xxx_data *data = it51_dev_data; uint32_t count = B;

	FILLSNAP(data, struct i2c_it51xxx_data, target_out_buffer); data->w_index = A;
	for (uint32_t i = 0; i < count; i++) { data->target_in_buffer[i + data->w_index] = mmio; }   /* :480 */
	data->w_index += count;
}
static void c_it51_r(void)
{
	struct i2c_it51xxx_data *data = it51_dev_data;

	FILLSNAP(data, struct i2c_it51xxx_data, target_shared_fifo); data->r_index = A;
	for (int i = 0; i < 16; i++) { mmio = data->target_out_buffer[i + data->r_index]; sink += mmio; }   /* :467 */
	data->r_index += 16; over = (A + 16 > 256) ? A + 16 - 256 : 0;
}

/* ---- CVE-2026-13481: subsys/net/lib/ptp/tlv.c, struct ptp_msg of msg.h ---- */
struct ptp_port_id { uint8_t clk_id[8]; uint16_t port_number; } __packed;
struct ptp_header { uint8_t type_major_sdo_id; uint8_t version; uint16_t msg_length; uint8_t domain_number; uint8_t minor_sdo_id;
	uint8_t flags[2]; int64_t correction; uint32_t reserved; struct ptp_port_id src_port_id; uint16_t sequence_id;
	uint8_t control; int8_t log_msg_interval; } __packed;
struct ptp_management_msg { struct ptp_header hdr; struct ptp_port_id target_port_id; uint8_t starting_boundary_hops;
	uint8_t boundary_hops; uint8_t action:5; uint8_t reserved; uint8_t suffix[]; } __packed;
struct ptp_tlv_mgmt { uint16_t type; uint16_t length; uint16_t id; uint8_t data[]; } __packed;
struct ptp_timestamp { uint16_t seconds_high; uint32_t seconds_low; uint32_t nanoseconds; } __packed;
struct ptp_msg {
	union { struct ptp_header header; struct ptp_management_msg management; uint8_t mtu[1500]; } __packed;
	struct { uint64_t protocol[2]; uint64_t host[2]; } timestamp;
	long ref; void *node; void *tlvs[2]; uint8_t addr_stand_in[24];
};
K_MEM_SLAB_DEFINE_STATIC(msg_slab, sizeof(struct ptp_msg), 10, __alignof__(struct ptp_msg));
static void c_ptp(void)
{
	struct ptp_msg *msg; uint8_t *suffix; struct ptp_tlv_mgmt *mgmt_tlv; struct ptp_timestamp ts;

	if (k_mem_slab_alloc(&msg_slab, (void **)&msg, K_NO_WAIT) != 0) { return; }
	memset(msg, 0, sizeof(*msg)); FILLSNAP(msg, struct ptp_msg, timestamp);
	suffix = msg->management.suffix;                                 /* msg.c:134 */
	mgmt_tlv = (struct ptp_tlv_mgmt *)(suffix + A);                  /* the TLV, A bytes into the suffix */
	ts = *(struct ptp_timestamp *)mgmt_tlv->data;                    /* tlv.c:244 */
	ts.seconds_low = ~ts.seconds_low;
	memcpy(mgmt_tlv->data, &ts, sizeof(ts));                         /* tlv.c:250 */
}

/* ---- CVE-2026-1679: drivers/wifi/eswifi ---- */
struct eswifi_dev {
	void *head_stand_in[6];
	uint8_t role;
	uint8_t mac[6];
	char buf[1600];
	struct k_mutex mutex;
	long mutex_owner;
	unsigned int mutex_depth;
	void *bus_data;
	uint8_t socket_stand_in[4][64];
};
static struct eswifi_dev eswifi0;
static struct eswifi_dev *volatile eswifi = &eswifi0;
static uint8_t payload[2048];
static void c_eswifi(void)
{
	struct eswifi_dev *e = eswifi; int offset = A; size_t len = B;

	FILLSNAP(e, struct eswifi_dev, mutex);
	memcpy(&e->buf[offset], payload, len);                           /* eswifi_socket_offload.c:311 */
}

/* ---- CVE-2026-13480: LoRaWAN fragmented transport; geometry from the advisory ---- */
static struct { uint8_t head_stand_in[64]; uint8_t RxPayload[255]; uint8_t tail_stand_in[512]; } MacCtx;
static __noinline void frag_cb(const uint8_t *rx_buf)
{
	uint8_t dec[232]; uint8_t rx_pos = A;

	memcpy(dec, &rx_buf[rx_pos], B);                                 /* frag_transport.c:331, copy of the decoder */
	sink += dec[B - 1]; over = (rx_pos + B > 255) ? rx_pos + B - 255 : 0;
}
static void c_lora_rx(void) { memset(MacCtx.tail_stand_in, 'K', sizeof(MacCtx.tail_stand_in)); snap(&MacCtx, 0, 0); frag_cb(MacCtx.RxPayload); }

/* ---- CVE-2026-105419: subsys/net/lib/ftp/ftp_client.c:600 ---- */
struct sockaddr_m { uint16_t sa_family; char data[22]; };          /* 24 bytes: the size with IPv6 */
struct ftp_client {
	struct sockaddr_m remote;
	bool connected;
	int ctrl_sock;
	int data_sock;
	int sec_tag;
	uint8_t ctrl_buf[1024];
	size_t ctrl_len;
	uint8_t data_buf[1024];
	void *ctrl_callback;
	void *data_callback;
};
static struct ftp_client app_client;                                /* supplied by the application: static here */
static struct ftp_client *volatile ftp_c = &app_client;
static void c_ftp(void)
{
	struct ftp_client *client = ftp_c; size_t ai_addrlen = A;

	FILLSNAP(client, struct ftp_client, connected);
	memcpy(&client->remote, payload, ai_addrlen);                    /* :600 */
}

/* ---- CVE-2026-107470: drivers/wifi/winc1500/wifi_winc1500.c ---- */
struct socket_data { void *context; void *connect_cb; void *accept_cb; void *recv_cb; void *connect_user_data; void *recv_user_data;
	void *accept_user_data; void *rx_pkt; void *pkt_buf; int ret_code; struct k_sem wait_sem; };
struct winc1500_data {
	struct socket_data socket_data[2];
	void *iface;
	unsigned char mac[6];
	void *scan_cb;
	uint8_t scan_result;
	bool connecting;
	bool connected;
};
static struct winc1500_data w1500_data;
static void c_winc(void)
{
	struct socket_data *sd = &w1500_data.socket_data[0]; struct socket_data *a_sd; int sock = A;

	FILLSNAP(&w1500_data, struct winc1500_data, iface);
	a_sd = &w1500_data.socket_data[sock];                            /* :888 */
	memcpy(a_sd, sd, sizeof(struct socket_data));                    /* :890 */
}

/* ---- CVE-2026-85034: subsys/bluetooth/audio/bap_unicast_client.c ---- */
struct unicast_client {
	void *head_stand_in[6];
	uint8_t att_buf[512];
	struct net_buf_simple net_buf;
	unsigned long flags[1];
};
static struct unicast_client uni_cli_insts[1];
static void c_bap(void)
{
	struct unicast_client *client = &uni_cli_insts[0]; struct net_buf_simple *long_read_buf; uint16_t length = A;

	net_buf_simple_init_with_data(&client->net_buf, &client->att_buf, sizeof(client->att_buf));   /* :236 */
	net_buf_simple_reset(&client->net_buf);
	snap(client, offsetof(struct unicast_client, net_buf), sizeof(*client) - offsetof(struct unicast_client, net_buf));
	long_read_buf = &client->net_buf;
	net_buf_simple_add_mem(long_read_buf, payload, length);          /* :1863 */
}

/* ---- CVE-2026-82391: subsys/net/lib/http/http_server_core.c:565 ---- */
struct http_client_ctx {
	int fd;
	void *service;
	unsigned char buffer[256];
	unsigned char *cursor;
	size_t data_len;
	int window_size;
	int server_state;
	uint8_t rest_stand_in[1536];
};
struct http_server_ctx { int num_clients; int listen_fds; uint8_t stand_in[64]; struct http_client_ctx clients[3]; };
static struct http_server_ctx server_ctx;
static struct http_client_ctx *volatile http_c;
static void c_http(void)
{
	struct http_client_ctx *client = &server_ctx.clients[0];

	memset(client->rest_stand_in, FILL, sizeof(client->rest_stand_in)); memset(client->buffer, 'G', sizeof(client->buffer));
	client->cursor = client->buffer + 24;                            /* after the request line; offset chosen here */
	client->data_len = A;                                            /* the file size, http_server_http2.c:499 */
	snap(&server_ctx, offsetof(struct http_server_ctx, clients) + offsetof(struct http_client_ctx, cursor),
	     sizeof(struct http_client_ctx) - offsetof(struct http_client_ctx, cursor));
	http_c = client;
	memmove(client->buffer, client->cursor, client->data_len);       /* http_server_core.c:565 */
}

/* ---- CVE-2026-104378: drivers/i3c/i3c_dw.c ---- */
struct dw_i3c_cmd { uint32_t cmd_lo; uint32_t cmd_hi; void *buf; uint16_t tx_len; uint16_t rx_len; uint8_t error; };
struct dw_i3c_xfer { int32_t ret; uint32_t ncmds; struct dw_i3c_cmd cmds[16]; };
struct dw_i3c_i2c_dev_data { uint8_t id; };
struct dw_i3c_data {
	void *head_stand_in[8];
	struct dw_i3c_xfer xfer;
	int mode;
	struct dw_i3c_i2c_dev_data dw_i3c_i2c_priv_data[32];
};
static struct dw_i3c_data dw_i3c_data_0;
static void *volatile i3c_dev_data = &dw_i3c_data_0;
static void c_i3c(void)
{
	struct dw_i3c_data *data = i3c_dev_data; struct dw_i3c_xfer *xfer = &data->xfer; struct dw_i3c_cmd *cmd; uint32_t num_targets = A;

	FILLSNAP(data, struct dw_i3c_data, mode);
	xfer->ncmds = num_targets;                                       /* :1743 */
	for (uint32_t i = 0; i < num_targets; i++) {
		cmd = &xfer->cmds[i];                                    /* :1745 */
		cmd->cmd_hi = 0x1000 + i; cmd->cmd_lo = 0x2000 + i; cmd->buf = payload; cmd->tx_len = 4; cmd->rx_len = 0;
	}
}

/* ---- CVE-2026-12363: LoRaWAN fragment decoder; geometry from the advisory ---- */
static struct { uint16_t FragNb; uint8_t FragSize; uint8_t stand_in; uint16_t before_stand_in; uint16_t FragNbMissingIndex[64];
	uint8_t MatrixM2B[128]; } FragDecoder;
static void c_lora_idx(void)
{
	uint16_t fragCounter = A;

	FragDecoder.before_stand_in = 0x5A5A; snap(&FragDecoder, offsetof(__typeof__(FragDecoder), before_stand_in), 2);
	FragDecoder.FragNbMissingIndex[fragCounter - 1] = 0;             /* statement quoted by the advisory */
}

/* ---- CVE-2026-10672: subsys/net/lib/lwm2m/lwm2m_pull_context.c ---- */
static struct firmware_pull_context {
	uint8_t obj_inst_id;
	char uri[128];
	bool is_firmware_uri;
	void (*result_cb)(uint16_t obj_inst_id, int error_code);
	void *write_cb;
	uint8_t firmware_ctx_stand_in[256];
} context;
static char pkg_uri[255];
static void c_lwm2m(void)
{
	size_t n;

	memset(pkg_uri, 0, sizeof(pkg_uri)); memset(pkg_uri, 'a', A); context.is_firmware_uri = true; snap(&context, 0, 0);
	memcpy(context.uri, pkg_uri, 128);                               /* :444 */
	n = strlen(context.uri);                                         /* :145, argument of http_parser_parse_url() */
	sink += n; over = (n >= 128) ? n + 1 - 128 : 0;
}

/* ---- CVE-2026-10641: subsys/bluetooth/host/classic/hfp_hf.c ---- */
struct at_client { char *buf; uint8_t pos; uint8_t buf_max_len; uint8_t state; uint8_t cmd_state; void *resp; void *finish; };
struct bt_hfp_hf {
	uint8_t rfcomm_dlc_stand_in[128];
	void *acl;
	uint8_t stand_in[64];
	char hf_buffer[140];
	struct at_client at;
	uint32_t hf_features;
	uint32_t ag_features;
	uint8_t hf_codec_ids;
	uint8_t vgm;
	uint8_t vgs;
	int8_t ind_table[20];
	uint32_t hf_ind;
	uint32_t ag_ind;
	uint32_t ind_enable;
	uint16_t ag_sdp_version;
	uint16_t ag_sdp_features;
	uint8_t cmd_init_seq;
	uint32_t chld_features;
	uint8_t tail_stand_in[128];
};
static struct bt_hfp_hf bt_hfp_hf_pool[1];
static __noinline void cind_handle_values(struct at_client *hf_at, uint32_t index, int i)
{
	struct bt_hfp_hf *hf = CONTAINER_OF(hf_at, struct bt_hfp_hf, at);   /* :336 */

	hf->ind_table[index] = i;                                        /* :349 */
}
static void c_hfp(void)
{
	struct bt_hfp_hf *hf = &bt_hfp_hf_pool[0];

	FILLSNAP(hf, struct bt_hfp_hf, hf_ind);
	cind_handle_values(&hf->at, A, 3);                               /* the parser receives the member at */
}

struct tc { const char *id; const char *cve; const char *what; void (*fn)(void); long a, b; const char *e_default; const char *e_safe; };
static const struct tc cases[] = {
	{ "so-01", "CVE-2026-14986", "write of 16 bytes at index 256 of target_in_buffer[256]", c_it51_w, 256, 16, "no", "trap" },
	{ "so-02", "CVE-2026-14986", "control: write of 16 bytes at index 240", c_it51_w, 240, 16, "no", "no" },
	{ "so-03", "CVE-2026-90592", "read of 16 bytes at index 256 of target_out_buffer[256]", c_it51_r, 256, 0, "no", "trap" },
	{ "so-04", "CVE-2026-90592", "control: read of 16 bytes at index 240", c_it51_r, 240, 0, "no", "no" },
	{ "so-05", "CVE-2026-13481", "10-byte read and write, TLV at the end of mtu[1500], 4 bytes past it", c_ptp, 1440, 0, "no", "?" },
	{ "so-06", "CVE-2026-13481", "10-byte read and write, TLV at the start of the suffix, inside mtu[1500]", c_ptp, 0, 0, "no", "no" },
	{ "so-07", "CVE-2026-1679", "copy of 1600 bytes at offset 9 of buf[1600]", c_eswifi, 9, 1600, "no", "trap" },
	{ "so-08", "CVE-2026-1679", "control: copy of 1500 bytes at offset 9", c_eswifi, 9, 1500, "no", "no" },
	{ "so-09", "CVE-2026-13480", "read of 232 bytes at offset 250 of RxPayload[255]", c_lora_rx, 250, 232, "no", "trap" },
	{ "so-10", "CVE-2026-13480", "control: read of 232 bytes at offset 3", c_lora_rx, 3, 232, "no", "no" },
	{ "so-11", "CVE-2026-105419", "copy of 46 bytes into the 24-byte member remote", c_ftp, 46, 0, "no", "trap" },
	{ "so-12", "CVE-2026-105419", "control: copy of 24 bytes", c_ftp, 24, 0, "no", "no" },
	{ "so-13", "CVE-2026-107470", "copy of one entry at index 2 of socket_data[2]", c_winc, 2, 0, "trap", "trap" },
	{ "so-14", "CVE-2026-107470", "control: copy of one entry at index 1", c_winc, 1, 0, "no", "no" },
	{ "so-15", "CVE-2026-85034", "append of 520 bytes to the buffer over att_buf[512]", c_bap, 520, 0, "no", "trap" },
	{ "so-16", "CVE-2026-85034", "control: append of 512 bytes", c_bap, 512, 0, "no", "no" },
	{ "so-17", "CVE-2026-82391", "memmove of 1000 bytes into buffer[256]", c_http, 1000, 0, "no", "trap" },
	{ "so-18", "CVE-2026-82391", "control: memmove of 100 bytes", c_http, 100, 0, "no", "no" },
	{ "so-19", "CVE-2026-104378", "17 targets into cmds[16]", c_i3c, 17, 0, "no", "trap" },
	{ "so-20", "CVE-2026-104378", "control: 16 targets", c_i3c, 16, 0, "no", "no" },
	{ "so-21", "CVE-2026-12363", "store at index -1 of FragNbMissingIndex[]", c_lora_idx, 0, 0, "no", "trap" },
	{ "so-22", "CVE-2026-12363", "control: store at index 0", c_lora_idx, 1, 0, "no", "no" },
	{ "so-23", "CVE-2026-10672", "strlen of uri[128] filled by a 200-character URI", c_lwm2m, 200, 0, "no", "trap" },
	{ "so-24", "CVE-2026-10672", "control: URI of 100 characters", c_lwm2m, 100, 0, "no", "no" },
	{ "so-25", "CVE-2026-10641", "store at index 20 of ind_table[20]", c_hfp, 20, 0, "no", "trap" },
	{ "so-26", "CVE-2026-10641", "control: store at index 19", c_hfp, 19, 0, "no", "?" },
};
K_THREAD_STACK_DEFINE(stk, 16384); static struct k_thread th;
static void entry(void *a, void *b, void *c) { ARG_UNUSED(b); ARG_UNUSED(c); ((void (*)(void))a)(); }

int main(void)
{
	memset(payload, 0xEE, sizeof(payload));
	printk("\n== subobj13_R29 on %s ==\n", CONFIG_BOARD_TARGET);
	printk("LAYOUT|ptp_msg=%lu|suffix_at=%lu|socket_data=%lu|winc_after_array=%lu|dw_i3c_cmd=%lu|i3c_after_xfer=%lu|net_buf_simple=%lu\n",
	       (unsigned long)sizeof(struct ptp_msg), (unsigned long)offsetof(struct ptp_management_msg, suffix),
	       (unsigned long)sizeof(struct socket_data), (unsigned long)(sizeof(struct winc1500_data) - offsetof(struct winc1500_data, iface)),
	       (unsigned long)sizeof(struct dw_i3c_cmd), (unsigned long)(sizeof(struct dw_i3c_data) - offsetof(struct dw_i3c_data, mode)),
	       (unsigned long)sizeof(struct net_buf_simple));
	for (int i = 0; i < ARRAY_SIZE(cases); i++) {
		trapped = 0; t_mcause = t_mtval = t_mtval2 = t_mepc = 0; over = 0; s_base = NULL; s_n = 0; A = cases[i].a; B = cases[i].b;
		k_thread_create(&th, stk, K_THREAD_STACK_SIZEOF(stk), entry, (void *)cases[i].fn, NULL, NULL, 5, 0, K_NO_WAIT);
		k_thread_join(&th, K_SECONDS(5));
		printk("CASE|%s|%s|%s|expected_default=%s|expected_subobject=%s|outcome=%s|mcause=%lx|mtval=%lx|mtval2=%lx|mepc=%lx|neighbour_bytes_changed=%ld|bytes_read_past=%ld\n",
		       cases[i].id, cases[i].cve, cases[i].what, cases[i].e_default, cases[i].e_safe, trapped ? "TRAP" : "no trap",
		       t_mcause, t_mtval, t_mtval2, t_mepc, changed(), (long)over);
	}
	printk("DONE\n");
	return 0;
}
