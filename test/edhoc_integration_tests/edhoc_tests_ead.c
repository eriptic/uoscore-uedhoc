/*
 * Copyright (c) 2026 Last Lock Inc.
 *
 * SPDX-License-Identifier: Apache-2.0 or MIT
 */

/*
 * EAD_1, EAD_2, EAD_3 and EAD_4 as sequences of EAD items, RFC 9528
 * Section 3.8.
 */

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <edhoc.h>
#include "edhoc_internal.h"
#include "edhoc/ciphertext.h"
#include "edhoc/error_message.h"
#include "edhoc/plaintext.h"
#include "edhoc/runtime_context.h"
#include "edhoc/suites.h"

#include "edhoc_tests.h"
#include "edhoc_test_vectors_rfc9529.h"

/* Two EAD items: label 1 with a 4-byte value, and the critical label -2
 * without a value. */
static const uint8_t ead_items[] = { 0x01, 0x44, 0x01, 0x02, 0x03, 0x04, 0x21 };

static uint32_t tx_cnt;
static uint32_t rx_cnt;
static uint8_t tx_buf[256];
static uint32_t tx_len;
static uint8_t rx_msg[256];
static uint32_t rx_len;

static enum err tx_record(void *sock, struct byte_array *data)
{
	if (tx_cnt == 0) {
		zassert_true(data->len <= sizeof(tx_buf), "message too long");
		memcpy(tx_buf, data->ptr, data->len);
		tx_len = data->len;
	}
	tx_cnt++;
	return ok;
}

/* Replays rx_msg once, then stops the session. */
static enum err rx_replay(void *sock, struct byte_array *data)
{
	if (rx_cnt++ != 0) {
		return not_implemented;
	}
	TRY(_memcpy_s(data->ptr, data->len, rx_msg, rx_len));
	data->len = rx_len;
	return ok;
}

static enum err ead_accept(void *params, struct byte_array *ead)
{
	return ok;
}

/* ead_items holds a critical item, which this application can't process. */
static enum err ead_refuse_items(void *params, struct byte_array *ead)
{
	return (ead->len != 0) ? not_implemented : ok;
}

static void initiator_init(struct edhoc_initiator_context *c)
{
	memset(c, 0, sizeof(*c));
	c->c_i.len = T1_RFC9529__C_I_LEN;
	c->c_i.ptr = (uint8_t *)T1_RFC9529__C_I;
	c->method = (enum method_type)T1_RFC9529__METHOD;
	c->suites_i.len = T1_RFC9529__SUITES_I_LEN;
	c->suites_i.ptr = (uint8_t *)T1_RFC9529__SUITES_I;
	c->id_cred_i.len = T1_RFC9529__ID_CRED_I_LEN;
	c->id_cred_i.ptr = (uint8_t *)T1_RFC9529__ID_CRED_I;
	c->cred_i.len = T1_RFC9529__CRED_I_LEN;
	c->cred_i.ptr = (uint8_t *)T1_RFC9529__CRED_I;
	c->g_x.len = T1_RFC9529__G_X_LEN;
	c->g_x.ptr = (uint8_t *)T1_RFC9529__G_X;
	c->x.len = T1_RFC9529__X_LEN;
	c->x.ptr = (uint8_t *)T1_RFC9529__X;
	c->sk_i.len = T1_RFC9529__SK_I_LEN;
	c->sk_i.ptr = (uint8_t *)T1_RFC9529__SK_I;
	c->pk_i.len = T1_RFC9529__PK_I_LEN;
	c->pk_i.ptr = (uint8_t *)T1_RFC9529__PK_I;
}

static void responder_init(struct edhoc_responder_context *c)
{
	memset(c, 0, sizeof(*c));
	c->c_r.ptr = (uint8_t *)T1_RFC9529__C_R;
	c->c_r.len = T1_RFC9529__C_R_LEN;
	c->suites_r.len = T1_RFC9529__SUITES_R_LEN;
	c->suites_r.ptr = (uint8_t *)T1_RFC9529__SUITES_R;
	c->id_cred_r.len = T1_RFC9529__ID_CRED_R_LEN;
	c->id_cred_r.ptr = (uint8_t *)T1_RFC9529__ID_CRED_R;
	c->cred_r.len = T1_RFC9529__CRED_R_LEN;
	c->cred_r.ptr = (uint8_t *)T1_RFC9529__CRED_R;
	c->g_y.len = T1_RFC9529__G_Y_LEN;
	c->g_y.ptr = (uint8_t *)T1_RFC9529__G_Y;
	c->y.len = T1_RFC9529__Y_LEN;
	c->y.ptr = (uint8_t *)T1_RFC9529__Y;
	c->sk_r.len = T1_RFC9529__SK_R_LEN;
	c->sk_r.ptr = (uint8_t *)T1_RFC9529__SK_R;
	c->pk_r.len = T1_RFC9529__PK_R_LEN;
	c->pk_r.ptr = (uint8_t *)T1_RFC9529__PK_R;
}

void t_ead_1_items_sent(void)
{
	struct edhoc_initiator_context c;
	struct cred_array creds = { .len = 0, .ptr = NULL };
	uint8_t prk_buf[32];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));

	initiator_init(&c);
	c.ead_1.ptr = (uint8_t *)ead_items;
	c.ead_1.len = sizeof(ead_items);
	tx_cnt = 0;
	rx_cnt = 1;
	edhoc_initiator_run(&c, &creds, &NULL_ARRAY, &prk, tx_record,
			    rx_replay, ead_accept);

	/* message_1 of RFC 9529 Section 2 followed by the EAD items as is */
	zassert_equal(tx_cnt, 1, "message_1 not sent");
	zassert_equal(tx_len, T1_RFC9529__MESSAGE_1_LEN + sizeof(ead_items),
		      "message_1 length %u", tx_len);
	zassert_mem_equal__(tx_buf, T1_RFC9529__MESSAGE_1,
			    T1_RFC9529__MESSAGE_1_LEN, "message_1 differs");
	zassert_mem_equal__(tx_buf + T1_RFC9529__MESSAGE_1_LEN, ead_items,
			    sizeof(ead_items), "EAD_1 differs");
}

void t_ead_1_critical_item_not_dropped(void)
{
	struct edhoc_responder_context c;
	struct cred_array creds = { .len = 0, .ptr = NULL };
	uint8_t prk_buf[32];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));

	responder_init(&c);

	memcpy(rx_msg, T1_RFC9529__MESSAGE_1, T1_RFC9529__MESSAGE_1_LEN);
	memcpy(rx_msg + T1_RFC9529__MESSAGE_1_LEN, ead_items,
	       sizeof(ead_items));
	rx_len = T1_RFC9529__MESSAGE_1_LEN + sizeof(ead_items);
	tx_cnt = 0;
	rx_cnt = 0;

	/* The application refuses the critical item, or the library has no
	 * room to pass it on: either way the session stops before message_2. */
	zassert_not_equal(edhoc_responder_run(&c, &creds, &NULL_ARRAY, &prk,
					      tx_record, rx_replay,
					      ead_refuse_items),
			  ok, "session continued");
	zassert_equal(tx_cnt, 0, "message_2 sent with EAD_1 ignored");

	/* With an err_msg buffer, the initiator is told with an error message */
	uint8_t err_buf[16];
	struct byte_array err_msg = BYTE_ARRAY_INIT(err_buf, sizeof(err_buf));

	tx_cnt = 0;
	rx_cnt = 0;
	zassert_equal(edhoc_responder_run(&c, &creds, &err_msg, &prk,
					  tx_record, rx_replay, NULL),
		      not_supported_feature, "critical item ignored");
	struct byte_array sent = BYTE_ARRAY_INIT(tx_buf, tx_len);
	zassert_equal(tx_cnt, 1, "nothing sent");
	zassert_true(is_error_message(&sent), "not an error message");

	/* EAD_1 wrapped in a byte string, as earlier versions sent it */
	static const uint8_t wrapped[] = { 0x41, 0x00 };

	memcpy(rx_msg + T1_RFC9529__MESSAGE_1_LEN, wrapped, sizeof(wrapped));
	rx_len = T1_RFC9529__MESSAGE_1_LEN + sizeof(wrapped);
	tx_cnt = 0;
	rx_cnt = 0;
	zassert_equal(edhoc_responder_run(&c, &creds, &NULL_ARRAY, &prk,
					  tx_record, rx_replay, ead_accept),
		      cbor_decoding_error, "byte string EAD_1 accepted");
	zassert_equal(tx_cnt, 0, "message_2 sent");
}

/* Sets C_R once EAD_1 is known, as an application that derives C_R from
 * EAD_1 would. */
static enum err ead_1_set_c_r(void *params, struct byte_array *ead)
{
	struct edhoc_responder_context *c = params;

	c->c_r.ptr = (uint8_t *)T1_RFC9529__C_R;
	c->c_r.len = T1_RFC9529__C_R_LEN;
	return ok;
}

void t_msg1_process_c_r_after_c_i(void)
{
	static struct runtime_context rc;
	struct edhoc_responder_context c;
	uint8_t c_i_buf[C_I_SIZE];
	struct byte_array c_i = BYTE_ARRAY_INIT(c_i_buf, sizeof(c_i_buf));

	/* C_R is not known when message_1 is processed */
	responder_init(&c);
	c.c_r = NULL_ARRAY;
	runtime_context_init(&rc);
	memcpy(rc.msg_buf, T1_RFC9529__MESSAGE_1, T1_RFC9529__MESSAGE_1_LEN);
	rc.msg.len = T1_RFC9529__MESSAGE_1_LEN;
	zassert_equal(msg1_process(&c, &rc, &c_i), ok, "message_1");
	zassert_equal(c_i.len, T1_RFC9529__C_I_LEN, "C_I length");
	zassert_mem_equal__(c_i.ptr, T1_RFC9529__C_I, c_i.len, "C_I");

	/* C_R set after C_I is known gives message_2 of RFC 9529 Section 2 */
	c.c_r.ptr = (uint8_t *)T1_RFC9529__C_R;
	c.c_r.len = T1_RFC9529__C_R_LEN;
	zassert_equal(msg2_build(&c, &rc), ok, "message_2");
	zassert_equal(rc.msg.len, T1_RFC9529__MESSAGE_2_LEN,
		      "message_2 length");
	zassert_mem_equal__(rc.msg.ptr, T1_RFC9529__MESSAGE_2, rc.msg.len,
			    "message_2 differs");

	/* edhoc_responder_run() processes EAD_1 before message_2 is created,
	 * so the C_R set by ead_process is in message_2 */
	struct cred_array creds = { .len = 0, .ptr = NULL };
	uint8_t prk_buf[32];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));

	responder_init(&c);
	c.c_r = NULL_ARRAY;
	c.params_ead_process = &c;
	memcpy(rx_msg, T1_RFC9529__MESSAGE_1, T1_RFC9529__MESSAGE_1_LEN);
	rx_len = T1_RFC9529__MESSAGE_1_LEN;
	tx_cnt = 0;
	rx_cnt = 0;
	edhoc_responder_run(&c, &creds, &NULL_ARRAY, &prk, tx_record, rx_replay,
			    ead_1_set_c_r);
	zassert_equal(tx_cnt, 1, "message_2 not sent");
	zassert_equal(tx_len, T1_RFC9529__MESSAGE_2_LEN, "message_2 length");
	zassert_mem_equal__(tx_buf, T1_RFC9529__MESSAGE_2, tx_len,
			    "message_2 differs");
}

/* Padding (label 0) and a non-critical item, RFC 9528 Section 3.8 */
static const uint8_t non_critical_items[] = { 0x00, 0x41, 0x00, 0x01,
					      0x44, 0x01, 0x02, 0x03, 0x04 };

void t_ead_ignored_without_room(void)
{
	/* PLAINTEXT_3: kid 5, an 8-byte MAC_3 and the EAD items */
	uint8_t ptxt_buf[32] = { 0x05, 0x48, 0x01, 0x02, 0x03, 0x04,
				 0x05, 0x06, 0x07, 0x08 };
	uint32_t prefix_len = 10;
	uint8_t id_cred_buf[16];
	uint8_t mac_buf[16];
	struct byte_array id_cred;
	struct byte_array mac;
	struct byte_array ead;
	struct byte_array ptxt;

	/* No EAD buffer: non-critical items are left in place for the MAC */
	memcpy(ptxt_buf + prefix_len, non_critical_items,
	       sizeof(non_critical_items));
	ptxt = (struct byte_array)BYTE_ARRAY_INIT(
		ptxt_buf, prefix_len + sizeof(non_critical_items));
	id_cred = (struct byte_array)BYTE_ARRAY_INIT(id_cred_buf,
						     sizeof(id_cred_buf));
	mac = (struct byte_array)BYTE_ARRAY_INIT(mac_buf, sizeof(mac_buf));
	ead = (struct byte_array)BYTE_ARRAY_INIT(NULL, 0);
	zassert_equal(plaintext_split(&ptxt, NULL, &id_cred, &mac, &ead), ok,
		      "non-critical items refused");
	zassert_equal_ptr(ead.ptr, ptxt_buf + prefix_len, "EAD not in place");
	zassert_equal(ead.len, sizeof(non_critical_items), "EAD length %u",
		      ead.len);

	/* ... a critical item is refused */
	ptxt_buf[prefix_len + sizeof(non_critical_items)] = 0x21;
	ptxt.len++;
	id_cred = (struct byte_array)BYTE_ARRAY_INIT(id_cred_buf,
						     sizeof(id_cred_buf));
	mac = (struct byte_array)BYTE_ARRAY_INIT(mac_buf, sizeof(mac_buf));
	ead = (struct byte_array)BYTE_ARRAY_INIT(NULL, 0);
	zassert_equal(plaintext_split(&ptxt, NULL, &id_cred, &mac, &ead),
		      not_supported_feature, "critical item ignored");

	/* Labels beyond int64 that don't fit: 2^63 is non-critical... */
	static const uint8_t big_label[] = { 0x1b, 0x80, 0x00, 0x00, 0x00,
					     0x00, 0x00, 0x00, 0x00 };

	memcpy(ptxt_buf + prefix_len, big_label, sizeof(big_label));
	ptxt.len = prefix_len + sizeof(big_label);
	id_cred = (struct byte_array)BYTE_ARRAY_INIT(id_cred_buf,
						     sizeof(id_cred_buf));
	mac = (struct byte_array)BYTE_ARRAY_INIT(mac_buf, sizeof(mac_buf));
	ead = (struct byte_array)BYTE_ARRAY_INIT(NULL, 0);
	zassert_equal(plaintext_split(&ptxt, NULL, &id_cred, &mac, &ead), ok,
		      "large label refused");

	/* ... and -2^64 is critical */
	ptxt_buf[prefix_len] = 0x3b;
	memset(ptxt_buf + prefix_len + 1, 0xff, 8);
	id_cred = (struct byte_array)BYTE_ARRAY_INIT(id_cred_buf,
						     sizeof(id_cred_buf));
	mac = (struct byte_array)BYTE_ARRAY_INIT(mac_buf, sizeof(mac_buf));
	ead = (struct byte_array)BYTE_ARRAY_INIT(NULL, 0);
	zassert_equal(plaintext_split(&ptxt, NULL, &id_cred, &mac, &ead),
		      not_supported_feature, "large critical label ignored");

	/* Malformed items are refused, also when they fit */
	uint8_t ead_buf[16];

	ptxt_buf[prefix_len] = 0x60; /* a tstr where a label belongs */
	ptxt.len = prefix_len + 1;
	id_cred = (struct byte_array)BYTE_ARRAY_INIT(id_cred_buf,
						     sizeof(id_cred_buf));
	mac = (struct byte_array)BYTE_ARRAY_INIT(mac_buf, sizeof(mac_buf));
	ead = (struct byte_array)BYTE_ARRAY_INIT(ead_buf, sizeof(ead_buf));
	zassert_equal(plaintext_split(&ptxt, NULL, &id_cred, &mac, &ead),
		      cbor_decoding_error, "malformed EAD accepted");

	/* EAD_1 with padding and a non-critical item: message_2 is sent */
	struct edhoc_responder_context c;
	struct cred_array creds = { .len = 0, .ptr = NULL };
	uint8_t prk_buf[32];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));

	responder_init(&c);
	memcpy(rx_msg, T1_RFC9529__MESSAGE_1, T1_RFC9529__MESSAGE_1_LEN);
	memcpy(rx_msg + T1_RFC9529__MESSAGE_1_LEN, non_critical_items,
	       sizeof(non_critical_items));
	rx_len = T1_RFC9529__MESSAGE_1_LEN + sizeof(non_critical_items);
	tx_cnt = 0;
	rx_cnt = 0;
	edhoc_responder_run(&c, &creds, &NULL_ARRAY, &prk, tx_record,
			    rx_replay, ead_accept);
	zassert_equal(tx_cnt, 1, "message_2 not sent");
}

/* Messages of a handshake, kept to replay them to the other side */
static uint8_t msgs[4][256];
static uint32_t msgs_len[4];
static uint32_t msgs_tx;
static const uint8_t *script[4];
static uint32_t script_len[4];
static uint32_t script_cnt;
static uint32_t script_pos;

static enum err tx_keep(void *sock, struct byte_array *data)
{
	zassert_true(msgs_tx < 4 && data->len <= sizeof(msgs[0]), "");
	memcpy(msgs[msgs_tx], data->ptr, data->len);
	msgs_len[msgs_tx++] = data->len;
	return ok;
}

static enum err rx_script(void *sock, struct byte_array *data)
{
	if (script_pos == script_cnt) {
		return not_implemented;
	}
	TRY(_memcpy_s(data->ptr, data->len, script[script_pos],
		      script_len[script_pos]));
	data->len = script_len[script_pos++];
	return ok;
}

static void script_set(uint32_t cnt, const uint8_t *m0, uint32_t l0,
		       const uint8_t *m1, uint32_t l1)
{
	script[0] = m0;
	script_len[0] = l0;
	script[1] = m1;
	script_len[1] = l1;
	script_cnt = cnt;
	script_pos = 0;
	msgs_tx = 0;
}

void t_ead_2_3_padding_without_room(void)
{
	/* Padding, RFC 9528 Section 3.8 */
	static const uint8_t padding[] = { 0x00, 0x43, 0x00, 0x00, 0x00 };
	struct edhoc_initiator_context c_i;
	struct edhoc_responder_context c_r;
	struct other_party_cred cred_r = { 0 };
	struct other_party_cred cred_i = { 0 };
	struct cred_array cred_r_array = { .len = 1, .ptr = &cred_r };
	struct cred_array cred_i_array = { .len = 1, .ptr = &cred_i };
	uint8_t prk_buf[32];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));
	uint8_t msg2[256];
	uint32_t msg2_len;
	uint8_t msg3[256];
	uint32_t msg3_len;

	initiator_init(&c_i);
	c_i.ead_3.ptr = (uint8_t *)padding;
	c_i.ead_3.len = sizeof(padding);
	responder_init(&c_r);
	c_r.ead_2.ptr = (uint8_t *)padding;
	c_r.ead_2.len = sizeof(padding);
	cred_r.id_cred.len = T1_RFC9529__ID_CRED_R_LEN;
	cred_r.id_cred.ptr = (uint8_t *)T1_RFC9529__ID_CRED_R;
	cred_r.cred.len = T1_RFC9529__CRED_R_LEN;
	cred_r.cred.ptr = (uint8_t *)T1_RFC9529__CRED_R;
	cred_r.pk.len = T1_RFC9529__PK_R_LEN;
	cred_r.pk.ptr = (uint8_t *)T1_RFC9529__PK_R;
	cred_i.id_cred.len = T1_RFC9529__ID_CRED_I_LEN;
	cred_i.id_cred.ptr = (uint8_t *)T1_RFC9529__ID_CRED_I;
	cred_i.cred.len = T1_RFC9529__CRED_I_LEN;
	cred_i.cred.ptr = (uint8_t *)T1_RFC9529__CRED_I;
	cred_i.pk.len = T1_RFC9529__PK_I_LEN;
	cred_i.pk.ptr = (uint8_t *)T1_RFC9529__PK_I;

	/* The responder sends message_2 with EAD_2 */
	script_set(1, T1_RFC9529__MESSAGE_1, T1_RFC9529__MESSAGE_1_LEN, NULL,
		   0);
	edhoc_responder_run(&c_r, &cred_i_array, &NULL_ARRAY, &prk, tx_keep,
			    rx_script, ead_accept);
	zassert_equal(msgs_tx, 1, "message_2 not sent");
	memcpy(msg2, msgs[0], msgs_len[0]);
	msg2_len = msgs_len[0];

	/* The initiator verifies MAC_2 over EAD_2 and sends message_3 */
	script_set(1, msg2, msg2_len, NULL, 0);
	edhoc_initiator_run(&c_i, &cred_r_array, &NULL_ARRAY, &prk, tx_keep,
			    rx_script, ead_accept);
	zassert_equal(msgs_tx, 2, "message_3 not sent");
	memcpy(msg3, msgs[1], msgs_len[1]);
	msg3_len = msgs_len[1];

	/* The responder verifies MAC_3 over EAD_3, here without a callback */
	script_set(2, T1_RFC9529__MESSAGE_1, T1_RFC9529__MESSAGE_1_LEN, msg3,
		   msg3_len);
	zassert_equal(edhoc_responder_run(&c_r, &cred_i_array, &NULL_ARRAY,
					  &prk, tx_keep, rx_script, NULL),
		      ok, "message_3 refused");

	/* The whole run on the initiator side without a callback, with
	 * message_4 if the responder sent one */
	uint8_t msg4[256];
	uint32_t msg4_cnt = msgs_tx - 1;

	memcpy(msg4, msgs[1], msgs_len[1]);
	script_set(1 + msg4_cnt, msg2, msg2_len, msg4, msgs_len[1]);
	zassert_equal(edhoc_initiator_run(&c_i, &cred_r_array, &NULL_ARRAY,
					  &prk, tx_keep, rx_script, NULL),
		      ok, "initiator failed");
}

void t_ead_null_callback(void)
{
	static const uint8_t critical[] = { 0x00, 0x21, 0x41, 0x00 };
	struct byte_array ead = BYTE_ARRAY_INIT((uint8_t *)critical,
						sizeof(critical));

	/* Without a callback, a critical item ends the session */
	zassert_equal(ead_deliver(NULL, NULL, &ead), not_supported_feature,
		      "critical item ignored");
	ead.len = 1; /* padding only */
	zassert_equal(ead_deliver(NULL, NULL, &ead), ok, "padding refused");
	ead.len = sizeof(critical);
	zassert_equal(ead_deliver(ead_accept, NULL, &ead), ok,
		      "callback not used");

	/* A responder without a callback ignores padding in EAD_1 */
	struct edhoc_responder_context c;
	struct cred_array creds = { .len = 0, .ptr = NULL };
	uint8_t prk_buf[32];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));

	responder_init(&c);
	memcpy(rx_msg, T1_RFC9529__MESSAGE_1, T1_RFC9529__MESSAGE_1_LEN);
	memcpy(rx_msg + T1_RFC9529__MESSAGE_1_LEN, non_critical_items,
	       sizeof(non_critical_items));
	rx_len = T1_RFC9529__MESSAGE_1_LEN + sizeof(non_critical_items);
	tx_cnt = 0;
	rx_cnt = 0;
	edhoc_responder_run(&c, &creds, &NULL_ARRAY, &prk, tx_record,
			    rx_replay, NULL);
	zassert_equal(tx_cnt, 1, "message_2 not sent");
}

static void ead_round_trip(enum ciphertext ctxt)
{
	uint8_t c_r_buf[] = { 0x27 };
	uint8_t id_cred_buf[] = { 0xa1, 0x04, 0x41, 0x32 };
	uint8_t mac_buf[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
	struct byte_array c_r = BYTE_ARRAY_INIT(c_r_buf, sizeof(c_r_buf));
	struct byte_array id_cred = BYTE_ARRAY_INIT(id_cred_buf,
						    sizeof(id_cred_buf));
	struct byte_array mac = BYTE_ARRAY_INIT(mac_buf, sizeof(mac_buf));
	struct byte_array ead_in = BYTE_ARRAY_INIT((uint8_t *)ead_items,
						   sizeof(ead_items));
	uint8_t prk_buf[32];
	uint8_t th_buf[32];
	memset(prk_buf, 0x11, sizeof(prk_buf));
	memset(th_buf, 0x22, sizeof(th_buf));
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));
	struct byte_array th = BYTE_ARRAY_INIT(th_buf, sizeof(th_buf));
	struct suite suite;
	zassert_equal(get_suite(SUITE_2, &suite), ok, "");

	uint8_t ctxt_buf[64];
	uint8_t ptxt_buf[64];
	struct byte_array ctxt_ba = BYTE_ARRAY_INIT(ctxt_buf, sizeof(ctxt_buf));
	struct byte_array ptxt = BYTE_ARRAY_INIT(ptxt_buf, sizeof(ptxt_buf));
	zassert_equal(ciphertext_gen(ctxt, &suite, &c_r, &id_cred, &mac,
				     &ead_in, &prk, &th, &ctxt_ba, &ptxt),
		      ok, "ciphertext_gen failed");

	uint8_t c_r_out_buf[4];
	uint8_t id_cred_out_buf[16];
	uint8_t mac_out_buf[16];
	uint8_t ead_buf[64];
	uint8_t out_buf[64];
	struct byte_array c_r_out = BYTE_ARRAY_INIT(c_r_out_buf,
						    sizeof(c_r_out_buf));
	struct byte_array id_cred_out = BYTE_ARRAY_INIT(id_cred_out_buf,
							sizeof(id_cred_out_buf));
	struct byte_array mac_out = BYTE_ARRAY_INIT(mac_out_buf,
						    sizeof(mac_out_buf));
	struct byte_array ead_out = BYTE_ARRAY_INIT(ead_buf, sizeof(ead_buf));
	struct byte_array out = BYTE_ARRAY_INIT(out_buf, ctxt_ba.len);
	zassert_equal(ciphertext_decrypt_split(
			      ctxt, &suite,
			      ctxt == CIPHERTEXT2 ? &c_r_out : NULL,
			      &id_cred_out, &mac_out, &ead_out, &prk, &th,
			      &ctxt_ba, &out),
		      ok, "ciphertext_decrypt_split failed");
	zassert_equal(mac_out.len, sizeof(mac_buf), "MAC length %u",
		      mac_out.len);
	zassert_equal(ead_out.len, sizeof(ead_items), "EAD length %u",
		      ead_out.len);
	zassert_mem_equal__(ead_out.ptr, ead_items, sizeof(ead_items),
			    "EAD differs");
}

void t_ead_2_3_items(void)
{
	ead_round_trip(CIPHERTEXT2);
	ead_round_trip(CIPHERTEXT3);
}

void t_ead_bad_outgoing(void)
{
	/* Bytes that are not a sequence of EAD items */
	static const uint8_t bad[] = { 0xde, 0xad };
	struct edhoc_initiator_context c_i;
	struct edhoc_responder_context c_r;
	struct other_party_cred cred_r = { 0 };
	struct cred_array creds = { .len = 0, .ptr = NULL };
	struct cred_array cred_r_array = { .len = 1, .ptr = &cred_r };
	uint8_t prk_buf[32];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));

	/* EAD_1: nothing is sent */
	initiator_init(&c_i);
	c_i.ead_1.ptr = (uint8_t *)bad;
	c_i.ead_1.len = sizeof(bad);
	script_set(0, NULL, 0, NULL, 0);
	zassert_equal(edhoc_initiator_run(&c_i, &creds, &NULL_ARRAY, &prk,
					  tx_keep, rx_script, ead_accept),
		      cbor_decoding_error, "bad EAD_1 accepted");
	zassert_equal(msgs_tx, 0, "message_1 sent");

	/* EAD_2: message_2 is not sent */
	responder_init(&c_r);
	c_r.ead_2.ptr = (uint8_t *)bad;
	c_r.ead_2.len = sizeof(bad);
	script_set(1, T1_RFC9529__MESSAGE_1, T1_RFC9529__MESSAGE_1_LEN, NULL,
		   0);
	zassert_equal(edhoc_responder_run(&c_r, &creds, &NULL_ARRAY, &prk,
					  tx_keep, rx_script, ead_accept),
		      cbor_decoding_error, "bad EAD_2 accepted");
	zassert_equal(msgs_tx, 0, "message_2 sent");

	/* EAD_3: message_3 is not sent */
	initiator_init(&c_i);
	c_i.ead_3.ptr = (uint8_t *)bad;
	c_i.ead_3.len = sizeof(bad);
	cred_r.id_cred.len = T1_RFC9529__ID_CRED_R_LEN;
	cred_r.id_cred.ptr = (uint8_t *)T1_RFC9529__ID_CRED_R;
	cred_r.cred.len = T1_RFC9529__CRED_R_LEN;
	cred_r.cred.ptr = (uint8_t *)T1_RFC9529__CRED_R;
	cred_r.pk.len = T1_RFC9529__PK_R_LEN;
	cred_r.pk.ptr = (uint8_t *)T1_RFC9529__PK_R;
	script_set(1, T1_RFC9529__MESSAGE_2, T1_RFC9529__MESSAGE_2_LEN, NULL,
		   0);
	zassert_equal(edhoc_initiator_run(&c_i, &cred_r_array, &NULL_ARRAY,
					  &prk, tx_keep, rx_script, ead_accept),
		      cbor_decoding_error, "bad EAD_3 accepted");
	zassert_equal(msgs_tx, 1, "message_3 sent");
}

#ifdef MESSAGE_4
/* Encrypts items as PLAINTEXT_4 and splits it again into an EAD buffer of
 * ead_len bytes. */
static enum err ead_4_receive(const uint8_t *items, uint32_t items_len,
			      uint32_t ead_len, struct byte_array *ead_out)
{
	static uint8_t ead_buf[64];
	static uint8_t out_buf[64];
	struct byte_array ead_in = BYTE_ARRAY_INIT((uint8_t *)items, items_len);
	uint8_t prk_buf[32];
	uint8_t th_buf[32];
	memset(prk_buf, 0x11, sizeof(prk_buf));
	memset(th_buf, 0x22, sizeof(th_buf));
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));
	struct byte_array th = BYTE_ARRAY_INIT(th_buf, sizeof(th_buf));
	struct suite suite;
	zassert_equal(get_suite(SUITE_2, &suite), ok, "");

	uint8_t ctxt_buf[64];
	uint8_t ptxt_buf[64];
	struct byte_array ctxt = BYTE_ARRAY_INIT(ctxt_buf, sizeof(ctxt_buf));
	struct byte_array ptxt = BYTE_ARRAY_INIT(ptxt_buf, sizeof(ptxt_buf));
	zassert_equal(ciphertext_gen(CIPHERTEXT4, &suite, &NULL_ARRAY,
				     &NULL_ARRAY, &NULL_ARRAY, &ead_in, &prk,
				     &th, &ctxt, &ptxt),
		      ok, "ciphertext_gen failed");

	struct byte_array out = BYTE_ARRAY_INIT(out_buf, ctxt.len);
	*ead_out = (struct byte_array)BYTE_ARRAY_INIT(ead_buf, ead_len);
	return ciphertext_decrypt_split(CIPHERTEXT4, &suite, NULL, &NULL_ARRAY,
					&NULL_ARRAY, ead_out, &prk, &th, &ctxt,
					&out);
}

void t_ead_4_items(void)
{
	static const uint8_t bad[] = { 0xde, 0xad };
	struct byte_array ead;

	/* Received as sent when they fit */
	zassert_equal(ead_4_receive(ead_items, sizeof(ead_items), 64, &ead),
		      ok, "EAD_4 refused");
	zassert_equal(ead.len, sizeof(ead_items), "EAD_4 length %u", ead.len);
	zassert_mem_equal__(ead.ptr, ead_items, sizeof(ead_items),
			    "EAD_4 differs");

	/* A critical item that doesn't fit is refused */
	zassert_equal(ead_4_receive(ead_items, sizeof(ead_items), 4, &ead),
		      not_supported_feature, "critical EAD_4 item ignored");

	/* Non-critical items that don't fit are left in the plaintext, which
	 * msg4_process() then ignores */
	zassert_equal(ead_4_receive(non_critical_items,
				    sizeof(non_critical_items), 4, &ead),
		      ok, "non-critical EAD_4 items refused");
	zassert_equal(ead.len, sizeof(non_critical_items), "EAD_4 length %u",
		      ead.len);

	/* Malformed EAD_4 is refused */
	zassert_equal(ead_4_receive(bad, sizeof(bad), 64, &ead),
		      cbor_decoding_error, "malformed EAD_4 accepted");

	/* An EAD_4 that is not a sequence of EAD items is not sent */
	struct edhoc_responder_context c = { 0 };
	struct runtime_context rc = { 0 };

	c.ead_4.ptr = (uint8_t *)bad;
	c.ead_4.len = sizeof(bad);
	runtime_context_init(&rc);
	zassert_equal(get_suite(SUITE_2, &rc.suite), ok, "");
	zassert_equal(msg4_gen(&c, &rc), cbor_decoding_error,
		      "bad EAD_4 accepted");
}
#endif /* MESSAGE_4 */
