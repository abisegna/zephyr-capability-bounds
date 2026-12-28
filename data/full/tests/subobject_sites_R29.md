# Sub-object overflow sites, Zephyr 4.4.0 tree

Root of all relative paths: ws/zephyr
Declarations are verbatim; lines marked `...` are omitted. Pointer classes: (a) member named directly; (b) member pointer stored earlier; (c) arithmetic from base/other member; (d) other.

Notes up front:
- loramac-node SOURCES (LoRaMac.c, FragDecoder.c) are NOT present on disk. 13480 and 12363 are only partially resolved.
- CVE-2026-1679: the socket-offload path in 4.4.0 already has the bound check (fixed).
- All other in-tree sites are still vulnerable in this tree.

---

## 1. CVE-2026-14986 (it51xxx I2C target, write)

1. drivers/i2c/i2c_ite_it51xxx.c, `target_i2c_isr_fifo()` (:415); stores at :480/:483 (data phase) and :516/:519 (STOP).
2. `struct i2c_it51xxx_data` (:321)
```c
	uint32_t w_index;
	uint32_t r_index;
	/* Target mode FIFO buffer. */
	uint8_t __aligned(4) target_in_buffer[CONFIG_I2C_TARGET_IT51XXX_MAX_BUF_SIZE];
	uint8_t __aligned(4) target_out_buffer[CONFIG_I2C_TARGET_IT51XXX_MAX_BUF_SIZE];
	/* Target shared FIFO mode. */
	uint8_t __aligned(16) target_shared_fifo[CONFIG_I2C_IT51XXX_MAX_SHARE_FIFO_SIZE];
	uint8_t registered_addrs[MAX_I2C_TARGET_ADDRS];
#endif
#ifdef CONFIG_PM
	ATOMIC_DEFINE(pm_policy_state_flag, I2C_ITE_PM_POLICY_FLAG_COUNT);
```
MAX_I2C_TARGET_ADDRS = 2 (enum, i2c_ite_it51xxx.c). Both buffer macros default 256 (drivers/i2c/Kconfig.it51xxx:37-39 and :41-44).
3. :480-481 (same form at :516)
```c
				data->target_in_buffer[i + data->w_index] =
					sys_read8(config->i2cbase_mapping + SMB_SLDA(config->port));
```
(:483 is the non-IT51526AW variant with `config->target_base + SMB_SLDn`.) Check after the write, :495-496: `data->w_index += count;` / `if (data->w_index > sizeof(data->target_in_buffer)) {` (only logs).
Class (a). `struct i2c_it51xxx_data *data = dev->data;` then member named directly. `i < count`, count = `fifo_status & GENMASK(4, 0)`.
4. Device data, static: `static struct i2c_it51xxx_data i2c_it51xxx_data_##inst;` (:1976).
5. "a single write transaction longer than the buffer (default ... 256 bytes)".
6. Write, 1 byte per store, unbounded cumulative.

## 2. CVE-2026-13481 (PTP TIME TLV, read + write-back)

1. subsys/net/lib/ptp/tlv.c, `tlv_mgmt_post_recv()` (:41), case `PTP_MGMT_TIME` :243-251.
2. `struct ptp_msg` (subsys/net/lib/ptp/msg.h:255)
```c
struct ptp_msg {
	union {
		struct ptp_header		     header;
		...
		struct ptp_management_msg	     management;
		uint8_t				     mtu[NET_ETH_MTU];
	} __packed;
	struct {
		struct net_ptp_time protocol;
		struct net_ptp_time host;
	} timestamp;
	atomic_t ref;
	sys_snode_t node;
	sys_slist_t tlvs;
	struct net_sockaddr addr;
};
```
(comments removed) NET_ETH_MTU = 1500 (include/zephyr/net/ethernet.h:118). TLV: `struct ptp_tlv_mgmt { uint16_t type; uint16_t length; uint16_t id; uint8_t data[]; } __packed;` (tlv.h:161-166). `struct ptp_timestamp { uint16_t seconds_high; uint32_t seconds_low; uint32_t nanoseconds; }` (ddt.h:34).
3. tlv.c:244 and :250
```c
		ts = *(struct ptp_timestamp *)mgmt_tlv->data;
		...
		memcpy(mgmt_tlv->data, &ts, sizeof(ts));
```
Class (c), then stored (b). msg.c:134 `suffix = msg->management.suffix;` -> :158 `tlv_container->tlv = (struct ptp_tlv *)suffix;` -> tlv.c:371 `mgmt = (struct ptp_tlv_mgmt *)tlv;` -> `mgmt_tlv->data`.
4. Memory slab: `K_MEM_SLAB_DEFINE_STATIC(msg_slab, sizeof(struct ptp_msg), CONFIG_PTP_MSG_POLL_SIZE, 4);` (msg.c:22; default 10), allocated in `ptp_msg_alloc()` (msg.c:222).
5. "read and write 8 bytes beyond the validated data"; "at most a few bytes past mtu[]".
6. Read of sizeof(struct ptp_timestamp) (advisory: 10 bytes), then same-size write. Note: the access exceeds the TLV's received data; it leaves `mtu[]` only if the TLV sits at the very end of the 1500 bytes.

## 3. CVE-2026-1679 (eswifi send) -- ALREADY FIXED on the socket-offload path in 4.4.0

1. drivers/wifi/eswifi/eswifi_socket_offload.c, `eswifi_socket_send()` (:267), memcpy :311.
2. `struct eswifi_dev` (drivers/wifi/eswifi/eswifi.h:61)
```c
	uint8_t mac[6];
	char buf[CONFIG_WIFI_ESWIFI_MAX_DATA_SIZE];
	struct k_mutex mutex;
	atomic_val_t mutex_owner;
	unsigned int mutex_depth;
	void *bus_data;
	struct eswifi_off_socket socket[ESWIFI_OFFLOAD_MAX_SOCKETS];
};
```
CONFIG_WIFI_ESWIFI_MAX_DATA_SIZE default 1600 (Kconfig.eswifi:38-41). ESWIFI_OFFLOAD_MAX_SOCKETS = 4 (eswifi_offload.h:13).
3. :294-311
```c
	if (offset + len > sizeof(eswifi->buf)) {
		... TCP: len = sizeof(eswifi->buf) - offset;  others: errno = EMSGSIZE; goto out;
	}
	/* copy payload */
	memcpy(&eswifi->buf[offset], buf, len);
```
(the `...` line is a summary, not verbatim). The vulnerable form is this memcpy without the preceding check; the pre-fix source is not available locally.
Class (a). `eswifi` is a file-level pointer to the device struct (assigned :777 `eswifi = leswifi;`).
Related, unchecked in 4.4.0: eswifi_offload.c:203 `if (net_pkt_read(pkt, &eswifi->buf[offset], bytes)) {` in `__eswifi_off_send_pkt` path, with `bytes = net_pkt_get_len(pkt);` and no size check (advisory does not name it). Also `eswifi_request(..., offset + 1, ...)` can pass sizeof(buf)+1 when payload fills the buffer.
4. Static: `static struct eswifi_dev eswifi0; /* static instance */` (eswifi_core.c:49).
5. "oversized sends overflow eswifi->buf" (no lengths given).
6. Write, memcpy of len bytes.

## 4. CVE-2026-13480 (LoRaWAN over-read) -- PARTIAL

1. subsys/lorawan/services/frag_transport.c, `frag_transport_package_callback()` (:142); DATA_FRAGMENT call :331-332 (lowmem :334-335). Actual read is inside the decoder.
2. `MacCtx` structure / `RxPayload` declaration and following members: NOT FOUND (loramac-node sources absent). Advisory: "the 255-byte static MacCtx.RxPayload buffer".
3.
```c
			decoder_process_status = FragDecoderProcess(
				frag_counter, (uint8_t *)&rx_buf[rx_pos]);
```
Also casts `(const void *)(rx_buf + rx_pos)` at :169, :206, :288, :311.
Class (b). `rx_buf` is the callback argument, from subsys/lorawan/loramac-node/lorawan.c:189-190 `... mcps_indication->BufferSize, mcps_indication->Buffer);`. The line in LoRaMac.c that sets Buffer to RxPayload: NOT FOUND.
4. Static `MacCtx` (per advisory); file:line NOT FOUND.
5. "read up to roughly frag_size bytes past the end of RxPayload". frag_size max CONFIG_LORAWAN_FRAG_TRANSPORT_MAX_FRAG_SIZE default 232 (services/Kconfig:103-107).
6. Read of ctx.frag_size bytes (decoder's copy width: NOT FOUND).

## 5. CVE-2026-105419 (DNS ai_addrlen)

1. Victim site: subsys/net/lib/ftp/ftp_client.c, `ftp_open()` (:574), memcpy :600. Source of bad length: subsys/net/lib/dns/resolve.c:1143.
2. `struct ftp_client` (include/zephyr/net/ftp_client.h:271)
```c
struct ftp_client {
	struct net_sockaddr remote; /**< Server address */
	bool connected; /**< Server connected flag */
	int ctrl_sock; /**< Control socket */
	int data_sock; /**< Data socket */
	int sec_tag; /**< Secure tag */
	uint8_t ctrl_buf[FTP_BUFFER_SIZE]; /**< Control buffer */
	size_t ctrl_len;
	uint8_t data_buf[FTP_BUFFER_SIZE];
	ftp_client_callback_t ctrl_callback;
	ftp_client_callback_t data_callback;
	struct k_mutex lock;
	struct k_work_delayable keepalive_work;
};
```
FTP_BUFFER_SIZE = CONFIG_FTP_CLIENT_BUF_SIZE, default 1024 (ftp/Kconfig:34-37). `remote` size = NET_SOCKADDR_MAX_SIZE: sizeof(net_sockaddr_in6) with IPv6 (net_ip.h:398-441, depends on config; offloaded sockets make it larger).
3. ftp_client.c:600 `memcpy(&client->remote, ai->ai_addr, ai->ai_addrlen);` -- class (a).
   resolve.c:1143-1144 `info->ai_addrlen = MIN(result->len, DNS_MAX_NAME_SIZE);` / `memcpy(info->ai_canonname, result->data, info->ai_addrlen);`
   Second in-object copy: subsys/net/lib/sockets/getaddrinfo.c:86 `memcpy(&ai->_ai_addr, &info->ai_addr, info->ai_addrlen);` into `struct zsock_addrinfo` (include/zephyr/net/socket.h:314), where `struct net_sockaddr_storage _ai_addr;` is followed by `char _ai_canonname[DNS_MAX_NAME_SIZE + 1];` (also class (a)).
4. `struct ftp_client` is supplied by the application: storage NOT FOUND (no fixed instance in the library). The zsock_addrinfo array is the caller's/heap `res` (`ai_state.ai_arr = res;`, getaddrinfo.c:269).
5. "up to DNS_MAX_NAME_SIZE minus the sockaddr size". DNS_MAX_NAME_SIZE: 128 with DNS_SD, 46 with NET_IPV6, else 20 (dns/Kconfig:80-85).
6. Write, memcpy of ai_addrlen bytes.

## 6. CVE-2026-90592 (it51xxx I2C target, read)

1. drivers/i2c/i2c_ite_it51xxx.c, `target_i2c_isr_fifo()`, :464-475.
2. Same struct as #1; `target_out_buffer[256]` followed by `target_shared_fifo[256]` (__aligned(16)), `registered_addrs[MAX_I2C_TARGET_ADDRS]`, then PM flags.
3. :464-475
```c
			for (int i = 0; i < SMB_TARGET_IT51XXX_MAX_FIFO_SIZE; i++) {
				...
				sys_write8(data->target_out_buffer[i + data->r_index],
					   config->i2cbase_mapping + SMB_SLDA(config->port));
				...
			}
			data->r_index += SMB_TARGET_IT51XXX_MAX_FIFO_SIZE;
```
(:470 is the other SoC variant.) SMB_TARGET_IT51XXX_MAX_FIFO_SIZE = 16 (:266). Class (a).
4. Same as #1 (:1976).
5. "every interrupt after that reads 16 bytes from beyond target_out_buffer".
6. Read, 1 byte per load, 16 per interrupt.

## 7. CVE-2026-107470 (WINC1500 socket index)

1. drivers/wifi/winc1500/wifi_winc1500.c: `handle_socket_msg_accept()` (:859), :888-890; `winc1500_socket_cb()` (:927), :929; also `winc1500_put()` :590.
2. `struct winc1500_data` (:146)
```c
struct winc1500_data {
	struct socket_data socket_data[
		CONFIG_WIFI_WINC1500_OFFLOAD_MAX_SOCKETS];
	struct net_if *iface;
	unsigned char mac[6];
	scan_result_cb_t scan_cb;
	uint8_t scan_result;
	bool connecting;
	bool connected;
};
```
`struct socket_data` (:132-144): context, connect_cb, accept_cb, recv_cb, connect_user_data, recv_user_data, accept_user_data, rx_pkt, pkt_buf (pointers), `int ret_code; struct k_sem wait_sem;`. MAX_SOCKETS default 2 (Kconfig.winc1500:63-65).
3.
```c
		a_sd = &w1500_data.socket_data[accept_msg->sock];          /* :888 */
		memcpy(a_sd, sd, sizeof(struct socket_data));              /* :890 */
	struct socket_data *sd = &w1500_data.socket_data[sock];            /* :929 */
	sd->ret_code = 0;
```
Class (b): element pointer formed by indexing the member, then used (memcpy, field stores, passed to handlers).
4. Static global: `static struct winc1500_data w1500_data;` (:157).
5. "report an accepted socket ID of 2 or higher" (firmware pool of 7 TCP sockets).
6. Write: memcpy of sizeof(struct socket_data) plus field writes; later reads too.

## 8. CVE-2026-85034 (BAP unicast client att_buf)

1. subsys/bluetooth/audio/bap_unicast_client.c, `unicast_client_ep_notify()` (:1831), :1863.
2. `static struct unicast_client { ... } uni_cli_insts[CONFIG_BT_MAX_CONN];` (:102-141)
```c
	/* The att_buf needs to use the maximum ATT attribute size as a single
	 * PAC record may use the full size
	 */
	uint8_t att_buf[BT_ATT_MAX_ATTRIBUTE_LEN];
	struct net_buf_simple net_buf;

	ATOMIC_DEFINE(flags, UNICAST_CLIENT_FLAG_NUM_FLAGS);
```
BT_ATT_MAX_ATTRIBUTE_LEN = 512 (include/zephyr/bluetooth/att.h:99). `struct net_buf_simple` (include/zephyr/net_buf.h:89): `uint8_t *data; uint16_t len; uint16_t size; ... __buf`.
3. :1856-1863
```c
	if (length == max_ntf_size) {
		...
			struct net_buf_simple *long_read_buf = &client->net_buf;
			/* store data*/
			net_buf_simple_add_mem(long_read_buf, data, length);
```
lib/net_buf/buf_simple.c:73 `return memcpy(net_buf_simple_add(buf, len), mem, len);` (only `__ASSERT_NO_MSG` on tailroom).
Class (b). Pointer formed in `reset_att_buf()` :236: `net_buf_simple_init_with_data(&client->net_buf, &client->att_buf, sizeof(client->att_buf));` and stored in net_buf.data/__buf.
4. Static array `uni_cli_insts` (:141); CONFIG_BT_MAX_CONN default 1 (subsys/bluetooth/Kconfig:102-107; 2 for BT_MESH_GATT_CLIENT).
5. "a notification or indication whose value exceeds 512 octets" (needs ATT MTU > 515).
6. Write, memcpy of length bytes.

## 9. CVE-2026-82391 (HTTP/2 static FS, data_len corruption)

1. Root: subsys/net/lib/http/http_server_http2.c, `handle_http2_static_fs_resource()` (:454), :496/:499. Overflows: http_server_core.c:565 (memmove) and :697-698 (zsock_recv).
2. `struct http_client_ctx` (include/zephyr/net/http/server.h:414)
```c
	const struct http_service_desc *service;
	unsigned char buffer[HTTP_SERVER_CLIENT_BUFFER_SIZE];
	unsigned char *cursor;
	size_t data_len;
	int window_size;
	enum http_server_state server_state;
	struct http2_frame current_frame;
	struct http_resource_detail *current_detail;
	struct http2_stream_ctx *current_stream;
	struct http_hpack_header_buf header_field;
	struct http2_stream_ctx streams[HTTP_SERVER_MAX_STREAMS];
	struct http_parser_settings parser_settings;
	...
	struct k_work_delayable inactivity_timer;
```
(comments removed). HTTP_SERVER_CLIENT_BUFFER_SIZE default 256 (http/Kconfig:95-98); MAX_STREAMS default 10 (:88-90).
3.
```c
	ret = http_server_find_file(fname, sizeof(fname), &client->data_len, 0, NULL);   /* http2.c:499 */
		memmove(client->buffer, client->cursor, client->data_len);                   /* core.c:565 */
			ret = zsock_recv(client->fd, client->buffer + client->data_len,          /* core.c:697 */
					 sizeof(client->buffer) - client->data_len, 0);
```
memmove dst: class (a). recv dst: class (c)-like (member name + corrupted offset). Over-read source `client->cursor`: class (b) (`client->cursor = client->buffer;` core.c:499, advanced later).
4. Static: `static struct http_server_ctx server_ctx;` (core.c:61), member `clients[HTTP_SERVER_MAX_CLIENTS]` (:58; default 3, Kconfig:81-83). So each buffer is inside an array element inside a struct.
5. "copies the file-size number of bytes into the 256-byte buffer".
6. Write (memmove data_len bytes; recv with underflowed size); also over-reads in frame parsing.

## 10. CVE-2026-104378 (DesignWare I3C direct CCC)

1. drivers/i3c/i3c_dw.c, `dw_i3c_do_ccc()`, :1743-1745 onward.
2. (:347-360)
```c
struct dw_i3c_cmd {
	uint32_t cmd_lo;
	uint32_t cmd_hi;
	void *buf;
	uint16_t tx_len;
	uint16_t rx_len;
	uint8_t error;
};
struct dw_i3c_xfer {
	int32_t ret;
	uint32_t ncmds;
	struct dw_i3c_cmd cmds[DW_I3C_MAX_CMD_BUF_SIZE];
};
```
DW_I3C_MAX_CMD_BUF_SIZE = 16 (:337). `cmds` is the LAST member of dw_i3c_xfer; the siblings are in the outer `struct dw_i3c_data` (:377), after `struct dw_i3c_xfer xfer;` (:403):
```c
#ifdef CONFIG_I3C_CONTROLLER
	enum i3c_bus_mode mode;
	struct dw_i3c_i2c_dev_data dw_i3c_i2c_priv_data[DW_I3C_MAX_DEVS];
#endif /* CONFIG_I3C_CONTROLLER */
};
```
DW_I3C_MAX_DEVS = 32 (:336). (The advisory also mentions a deftgts_work item; no such member exists in this tree's i3c_dw.c.)
3.
```c
		xfer->ncmds = payload->targets.num_targets;                  /* :1743 */
		for (i = 0; i < payload->targets.num_targets; i++) {
			cmd = &xfer->cmds[i];                                     /* :1745 */
			...
			cmd->buf = payload->targets.payloads[i].data;
```
Class (b). `struct dw_i3c_xfer *xfer = &data->xfer;` then `cmd = &xfer->cmds[i];`. No bound in z_vrfy_i3c_do_ccc (drivers/i3c/i3c_handlers.c:11-44).
4. Device data, static: `static struct dw_i3c_data dw_i3c_data_##n` (:2509).
5. "A direct CCC with more than 16 targets".
6. Write, field stores (4-byte words, pointer, 2-byte) of one struct dw_i3c_cmd per extra target.

## 11. CVE-2026-12363 (frag index 0) -- PARTIAL

1. Entry: subsys/lorawan/services/frag_transport.c, `frag_transport_package_callback()`; :312 `uint16_t frag_counter = hdr->frag_index_n & 0x3FFF;`, call :331-332. Faulting line in FragDecoderProcess (loramac-node FragDecoder.c): file:line NOT FOUND.
2. Decoder struct name, definition, `FragNbMissingIndex` declaration, neighbours (`MatrixM2B`) and size macros: NOT FOUND (sources absent). Advisory: "a uint16_t zero ... just before the array and into the adjacent MatrixM2B".
3. From the advisory only (not verified in source): `FragDecoder.FragNbMissingIndex[fragCounter - 1] = 0;`. That would be class (a).
4. Static decoder object (per advisory); file:line NOT FOUND.
5. "fragCounter - 1 evaluates to -1".
6. Write, uint16_t (2 bytes), at offset -2 from the array.

## 12. CVE-2026-10672 (LwM2M pull URI, read)

1. subsys/net/lib/lwm2m/lwm2m_pull_context.c: unterminated copy at :444; over-reads at :145 (`transfer_request`), :155, :190-191, :387-390.
2. `static struct firmware_pull_context { ... } context;` (:36-45)
```c
	uint8_t obj_inst_id;
	char uri[LWM2M_PACKAGE_URI_LEN];
	bool is_firmware_uri;
	void (*result_cb)(uint16_t obj_inst_id, int error_code);
	lwm2m_engine_set_data_cb_t write_cb;

	struct lwm2m_ctx firmware_ctx;
	struct coap_block_context block_ctx;
} context;
```
LWM2M_PACKAGE_URI_LEN = CONFIG_LWM2M_SWMGMT_PACKAGE_URI_LEN (lwm2m_pull_context.h:12), default 128 (lwm2m/Kconfig:417-419). Source buffer is 255 bytes (lwm2m_obj_firmware.c:47).
3.
```c
	memcpy(context.uri, uri, LWM2M_PACKAGE_URI_LEN);                        /* :444 */
	ret = http_parser_parse_url(context.uri, strlen(context.uri), 0, &parser); /* :145 */
	server_addr = context.uri;                                              /* :387 */
```
Class (a) at :145/:190; (b) via `server_addr` (:387) and `cursor = context.uri + off;` (:155).
4. Static global `context` (:36-45).
5. "a URI of 128-254 characters".
6. Read, byte-wise string scan until a NUL (length depends on following bytes). No write past the member.

## 13. CVE-2026-10641 (HFP HF ind_table)

1. subsys/bluetooth/host/classic/hfp_hf.c, `cind_handle_values()` (:333), :349; `index` from `cind_handle()` (:354), no cap.
2. `struct bt_hfp_hf` (hfp_hf_internal.h:208)
```c
	uint8_t vgs;
	int8_t ind_table[HF_MAX_AG_INDICATORS];

	uint32_t hf_ind;
	uint32_t ag_ind;
	uint32_t ind_enable;
	uint16_t ag_sdp_version;
	uint16_t ag_sdp_features;
	uint8_t cmd_init_seq;
	uint32_t chld_features;
	struct k_work work;
	struct k_work_delayable deferred_work;
	struct bt_hfp_hf_call calls[CONFIG_BT_HFP_HF_MAX_CALLS];
	ATOMIC_DEFINE(flags, BT_HFP_HF_NUM_FLAGS);
};
```
(comments removed). HF_MAX_AG_INDICATORS = 20 (hfp_internal.h:75). CONFIG_BT_HFP_HF_MAX_CALLS default 1, or 2 with 3WAY_CALL (classic/Kconfig:246-250).
3. :349 `hf->ind_table[index] = i;` with `struct bt_hfp_hf *hf = CONTAINER_OF(hf_at, struct bt_hfp_hf, at);` (:336).
Class (a) (member named directly); note the base `hf` itself is recovered by CONTAINER_OF from member `at`, relevant for bounds derivation.
4. Static array: `static struct bt_hfp_hf bt_hfp_hf_pool[CONFIG_BT_MAX_CONN];` (hfp_hf.c:45).
5. "more than 20 recognized indicator entries".
6. Write, int8_t (1 byte) per recognized entry at index >= 20.
