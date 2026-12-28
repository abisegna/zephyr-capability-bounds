# How each out-of-bounds access is made (Zephyr 4.4.0, source reading only)

Paths are relative to `ws/zephyr` unless noted. Nothing was built or run.
H = checked helper with a non-fitting length; H-then-D = such a call plus direct invalid accesses even if it is rejected; D = direct access; ? = undetermined.

| CVE | Class | Helper / mechanism | file:line and verbatim statement | Reasoning |
|---|---|---|---|---|
| 2026-79982 | H | net_buf_add_mem | subsys/usb/device_next/class/bt_hci.c:191 `net_buf_add_mem(buf, bt_buf->data, bt_buf->len);` | The only copy into the 64-byte buffer is this call, and nothing writes afterwards using its result. |
| 2026-115858 | H-then-D | net_buf_add, then NULL-based store and memcpy | subsys/bluetooth/host/gatt.c:2319-2322 `nfy = net_buf_add(buf, sizeof(*nfy) + params->len);` / `nfy->handle = sys_cpu_to_le16(handle);` / `(void)memcpy(nfy->value, params->data, params->len);` | The return is not tested, so a rejected add leaves nfy == NULL and the writes go to address 0 onwards instead of past the buffer. |
| 2026-114592 | H | net_buf_add_mem | subsys/canbus/isotp/isotp.c:481 `net_buf_add_mem(rctx->act_frag, data + tailroom, len - tailroom);` | A length above the next fragment's tailroom is rejected, and nothing else writes there (return not tested). |
| 2026-112926 | H | net_buf_add_mem | subsys/bluetooth/host/hci_core.c:2551 `net_buf_add_mem(buf, evt_buf->data, evt_buf->len);` | The single copy into the command buffer (reset just before) is rejected; return not tested. |
| 2026-1678 (fixed in 4.4.0) | H-then-D | net_buf_add_u8 / net_buf_add_mem, then buf->data[buf->len] | Pre-fix, `cheri/zephyr/subsys/net/lib/dns/dns_pack.c`:492 `int dest_size = net_buf_tailroom(buf);`, :547-548 `net_buf_add_u8(buf, '.');` / `net_buf_add_mem(buf, curr_src, label_len);`, :554 `buf->data[buf->len] = '\0';` | The stale bound lets the helpers be called without room (rejected, return ignored), but if the buffer is exactly full the terminator is still written 1 byte past it. |
| 2026-82962 | H | net_buf_push | subsys/net/l2/ethernet/ethernet.c:594 `net_buf_push(pkt->buffer, hdr_len);` | A rejected push leaves data unchanged, so the later header writes at hdr_frag->data land inside the buffer (they overwrite payload); return not tested. |
| 2026-75084 | D | SPI burst into buf->data | drivers/ieee802154/ieee802154_cc1200.c:416 `if (!read_rxfifo(dev, buf->data, len) \|\|` | The bytes are written before the net_buf_add(buf, len) at :421, which would only be rejected afterwards. |
| 2026-75083 | D | indexed store on buf->data | drivers/ieee802154/ieee802154_kw41z.c:529 `buf->data[i] = reg_val & 0xFF;` (MKW40Z4 branch: :540-549) | The loop writes directly; net_buf_add(buf, pkt_len) at :554 comes after. |
| 2026-10652 | D | memcpy from raw message pointer | subsys/net/lib/dns/resolve.c:1199 `memcpy(info->ai_txt.text, pos, info->ai_txt.textlen);` (SRV: :1227-1229 `priority = dns_unpack_srv_priority(pos);` ...) | pos = dns_msg->msg + response_position, no helper involved. |
| 2026-19186, read | D | cipher engine reads through frame + offset | subsys/net/l2/ieee802154/ieee802154_security.c:116, :128 `pkt->in_buf = is_encrypted && payload_len ? frame + ll_hdr_len : NULL;` / `apkt->tag = is_authenticated ? frame + ll_hdr_len + payload_len : NULL;` | Raw pointers from net_pkt_data(pkt) with the wrapped payload_len (ieee802154_frame.c:997). |
| 2026-19186, write | D | in-place decrypt output | ieee802154_security.c:123 `pkt->out_buf = frame + out_buf_offset;` (run by `ret = cipher_ccm_op(&sec_ctx->dec, &apkt, nonce);` :155) | The crypto driver writes directly. |
| 2026-19673, read of bytes 14-17 | D | struct cast over buf->data | subsys/net/l2/ethernet/ethernet.c:310-311 `net_pkt_set_vlan_tci(pkt, net_ntohs(hdr_vlan->vlan.tci));` / `type = net_ntohs(hdr_vlan->type);` | Read before any helper call. |
| 2026-19673, underflow and later accesses | H | net_buf_pull | ethernet.c:377 `net_buf_pull(pkt->frags, hdr_len);` | Pulling 18 from a 14-17 byte buffer is rejected, so len never underflows; return not tested. |
| 2026-10680 | H-then-D | net_buf_pull_mem / net_buf_pull, then NULL dereference and direct buf->data casts | subsys/bluetooth/host/classic/l2cap_br.c:4450 `opt = net_buf_pull_mem(buf, sizeof(*opt));`, :4455 `if (opt_len < opt->len) {`, :3845-3851 `opt_mtu = (struct bt_l2cap_conf_opt_mtu *)buf->data;` ... `opt_mtu->mtu = sys_cpu_to_le16(L2CAP_BR_MIN_MTU);` | The return is not tested (opt->len is read through NULL), and the option handlers can read or write past buf->len directly before the pull at :4525 is rejected. |
| 2026-18747 | H-then-D (see note) | direct len arithmetic, net_buf_pull, then CBOR decoder on nb->data | subsys/mgmt/mcumgr/transport/src/serial_util.c:205 `rx_ctxt->nb->len -= 2U;`; subsys/mgmt/mcumgr/smp/src/smp.c:418, :464 `net_buf_pull(req, sizeof(struct smp_hdr));` / `net_buf_pull(req, req_hdr.nh_len);`, :55-56 `zcbor_new_decode_state(cnr->zs, ARRAY_SIZE(cnr->zs), nb->data,` `nb->len, 1, NULL, 0);` | Pulls on the inconsistent buffer are rejected (return not tested), but the decoder still gets a window of about 65 KB over the 384-byte buffer. |
| 2026-16514 | D | memcmp on struct cast over packet data | subsys/net/l2/ethernet/gptp/gptp_mi.c:1246 `if (memcmp(announce->tlv.path_sequence[i],` | GPTP_ANNOUNCE() is a raw pointer into the fragment. |
| 2026-90832 | D (inside a helper, source side) | source argument buf->data of net_buf_simple_add_mem | subsys/bluetooth/host/scan.c:1128 (and :1115) `net_buf_simple_add_mem(&per_adv_sync->reassembly, buf->data, evt->length);` | The destination fits (tailroom tested at :1097), so hardening does not reject the call and the source over-read still happens. |
| 2026-77685, write past TX buffer | H | net_buf_add_mem | subsys/bluetooth/host/classic/rfcomm.c:825 `net_buf_add_mem(buf, pattern, len);` | 255 bytes exceed the default tailroom, so the call is rejected; return not tested, and the following FCS add fits. |
| 2026-77685, read past RX data | H (conditional) | same call, source side | rfcomm.c:825 (from :1433-1434 `rfcomm_send_test(session, BT_RFCOMM_MSG_RESP_CR, buf->data,` `buf->len - 1);`) | Blocked only because the destination does not fit; with a TX buffer of at least 255 bytes of free space the source over-read would not be checked. |
| 2026-87040 | H-then-D | net_buf_add, then memcpy | subsys/bluetooth/controller/hci/hci.c:9250-9251 `data = (void *)net_buf_add(buf, pdu_data->len);` / `memcpy(data, pdu_data->lldata, pdu_data->len);` | The return is not tested: memcpy writes to NULL and still reads past the node_rx PDU. |
| 2026-16512 | D | header pointer = pkt->frags->data | subsys/net/l2/ethernet/gptp/gptp.c:98 `switch (hdr->message_type) {`; gptp_mi.c:1235 `if (memcmp(hdr->port_id.clk_id, GPTP_DEFAULT_DS()->clk_id,` | Direct struct reads past the received length. |
| 2026-5068 (fixed in 4.4.0) | D | net_buf_user_data | subsys/bluetooth/host/l2cap.c:2620 `memcpy(net_buf_user_data(chan->_sdu), &seg, sizeof(seg));` | Not covered by the option; 4.4.0 adds the guard at :2760 `if (chan->_sdu->user_data_size < sizeof(uint16_t)) {`. |

## Counts (19 advisories)

- H (5): 79982, 114592, 112926, 82962, 77685
- H-then-D (5): 115858, 1678, 10680, 18747, 87040
- D (8): 75084, 75083, 10652, 19186, 16514, 90832, 16512, 5068
- Mixed (1): 19673 (read D, underflow H)
- ?: none

## Notes

- **The option is not in the local tree.** A search for `NET_BUF_HARDENING` in `ws/zephyr` found nothing; `lib/net_buf/buf_simple.c` only has `__ASSERT_NO_MSG`. Its semantics are taken from the task description, not verified in code.
- **net_pkt.c:** the cursor functions do not use the checked helpers to bound data access. `net_pkt_cursor_operate` (:1836-1893) and `net_pkt_copy` (:2001-) use `memcpy`/`memset` with their own length computation from `buf->len` / `net_buf_max_len`, then call `net_buf_add` (:1877, :2037) only to update the length. `net_pkt_pull` (:2255-) changes `c_op->buf->len` directly and uses `memmove`. Hardening would not check these accesses. None of the 19 paths above depends on them.
- **H does not mean harmless.** Callers ignore the rejection, so data is silently dropped or packets corrupted.
- **H-then-D with NULL (115858, 87040, 10680):** the direct access is at or near address 0, not next to the buffer. The effect (fault, ignored write, readable flash) is platform dependent. For these, hardening moves the invalid access rather than removing it.
- **18747, lower confidence:** with the header pull rejected, the CBOR decoder starts at the SMP header itself. Reading past the buffer then needs header bytes that also decode as CBOR with a long item. This looks possible (the reserved bits of the first byte are free) but was not tested. If it is not, the class would be H.
- **114592, DLC 0 trigger (not the listed access):** `isotp.c:473` `net_buf_add_mem(rctx->act_frag, data, tailroom);` fits the destination while over-reading the stack `can_frame`, so hardening would not stop that read.
- **1678:** the pre-fix statements come from the older `cheri/zephyr` port tree. 4.4.0 recomputes `dest_size` per label (dns_pack.c:527). Under hardening only a 1-byte terminator overflow would remain.
