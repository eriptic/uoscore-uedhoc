/*
 * Copyright (c) 2026 Last Lock Inc.
 *
 * SPDX-License-Identifier: Apache-2.0 or MIT
 */

/*
 * EDHOC error messages, RFC 9528 Section 6.
 */

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <edhoc.h>
#include "edhoc_internal.h"

#include "common/byte_array.h"
#include "common/crypto_wrapper.h"
#include "common/memcpy_s.h"
#include "common/oscore_edhoc_error.h"

#include "edhoc_tests.h"

#define ARRAY(...) ((const uint8_t[]){ __VA_ARGS__ })

static const uint8_t *rx_msg;
static uint32_t rx_msg_len;
static uint8_t tx_msg[64];
static uint32_t tx_msg_len;
static uint32_t tx_cnt;

static enum err tx_stub(void *sock, struct byte_array *data)
{
	TRY(_memcpy_s(tx_msg, sizeof(tx_msg), data->ptr, data->len));
	tx_msg_len = data->len;
	tx_cnt++;
	return ok;
}

static enum err rx_stub(void *sock, struct byte_array *data)
{
	TRY(_memcpy_s(data->ptr, data->len, rx_msg, rx_msg_len));
	data->len = rx_msg_len;
	return ok;
}

static enum err ead_stub(void *params, struct byte_array *ead)
{
	return ok;
}

/* Builds a message_1 with method 0, the given SUITES_I, a G_X of g_x_len bytes
 * and the given C_I and EAD_1, both already encoded. */
static uint32_t message_1_build(uint8_t *out, const uint8_t *suites_i,
				uint32_t suites_i_len, uint32_t g_x_len,
				const uint8_t *c_i, uint32_t c_i_len,
				const uint8_t *ead, uint32_t ead_len)
{
	uint32_t len = 0;

	out[len++] = 0x00;
	memcpy(&out[len], suites_i, suites_i_len);
	len += suites_i_len;
	out[len++] = 0x58;
	out[len++] = (uint8_t)g_x_len;
	memset(&out[len], 0x11, g_x_len);
	len += g_x_len;
	memcpy(&out[len], c_i, c_i_len);
	len += c_i_len;
	if (ead_len != 0) {
		memcpy(&out[len], ead, ead_len);
		len += ead_len;
	}
	return len;
}

/* Runs a responder that supports suites_r on a received message_1. Without
 * keys it can't get past the checks of message_1. */
static enum err responder_run(const uint8_t *msg, uint32_t msg_len,
			      const uint8_t *suites_r, uint32_t suites_r_len,
			      struct byte_array *err_msg,
			      enum err (*ead)(void *, struct byte_array *))
{
	uint8_t prk_buf[32];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));
	struct edhoc_responder_context c;
	struct cred_array creds = { 0 };

	memset(&c, 0, sizeof(c));
	c.suites_r.ptr = (uint8_t *)suites_r;
	c.suites_r.len = suites_r_len;
	rx_msg = msg;
	rx_msg_len = msg_len;
	tx_cnt = 0;

	return edhoc_responder_run(&c, &creds, err_msg, &prk, tx_stub, rx_stub,
				   ead);
}

void t_error_message_encoding(void)
{
	uint8_t buf[32];
	uint8_t suites_buf[4];
	int32_t code = 0;
	struct byte_array msg = BYTE_ARRAY_INIT(buf, sizeof(buf));
	struct byte_array suites = BYTE_ARRAY_INIT(suites_buf, sizeof(suites_buf));

	/* two suites are an array */
	uint8_t two[] = { 5, 6 };
	struct byte_array suites_r = BYTE_ARRAY_INIT(two, sizeof(two));

	zassert_equal(edhoc_error_encode(error_message_sent, &suites_r, &msg),
		      ok, "encode");
	zassert_equal(msg.len, 4, "length");
	zassert_mem_equal__(buf, ARRAY(0x02, 0x82, 0x05, 0x06), 4, "encoding");
	zassert_equal(edhoc_error_decode(&msg, &code, &suites), ok, "decode");
	zassert_equal(code, 2, "ERR_CODE");
	zassert_equal(suites.len, 2, "SUITES_R length");
	zassert_mem_equal__(suites_buf, two, 2, "SUITES_R");

	/* one suite is an int, here with a uint8 header */
	uint8_t one[] = { 30 };

	suites_r = (struct byte_array)BYTE_ARRAY_INIT(one, sizeof(one));
	msg.len = sizeof(buf);
	suites.len = sizeof(suites_buf);
	zassert_equal(edhoc_error_encode(error_message_sent, &suites_r, &msg),
		      ok, "encode");
	zassert_equal(msg.len, 3, "length");
	zassert_mem_equal__(buf, ARRAY(0x02, 0x18, 0x1e), 3, "encoding");
	zassert_equal(edhoc_error_decode(&msg, &code, &suites), ok, "decode");
	zassert_equal(suites.len, 1, "SUITES_R length");
	zassert_equal(suites_buf[0], 30, "SUITES_R");

	/* any other reason is error code 1 with a text string */
	msg.len = sizeof(buf);
	suites.len = sizeof(suites_buf);
	zassert_equal(edhoc_error_encode(mac_authentication_failed, NULL, &msg),
		      ok, "encode");
	zassert_equal(buf[0], 1, "ERR_CODE");
	zassert_equal(buf[1] >> 5, 3, "ERR_INFO is not a tstr");
	zassert_equal(edhoc_error_decode(&msg, &code, &suites), ok, "decode");
	zassert_equal(code, 1, "ERR_CODE");
	zassert_equal(suites.len, 0, "SUITES_R length");

	/* the buffer is too small */
	msg.len = 2;
	zassert_equal(edhoc_error_encode(mac_authentication_failed, NULL, &msg),
		      buffer_to_small, "small buffer");
}

void t_error_message_exchange(void)
{
	uint8_t msg[64];
	uint8_t err_buf[16];
	uint32_t len;
	struct byte_array err_msg = BYTE_ARRAY_INIT(err_buf, sizeof(err_buf));

	/* a responder with a buffer reports a wrong suite through tx */
	len = message_1_build(msg, ARRAY(0x03), 1, 32, ARRAY(0x00), 1, NULL, 0);
	zassert_equal(responder_run(msg, len, ARRAY(0x02), 1, &err_msg,
				    ead_stub),
		      error_message_sent, "wrong suite");
	zassert_equal(tx_cnt, 1, "error message not sent");
	zassert_equal(tx_msg_len, 2, "error message length");
	zassert_mem_equal__(tx_msg, ARRAY(0x02, 0x02), 2, "error message");

	/* without a buffer nothing is sent */
	zassert_equal(responder_run(msg, len, ARRAY(0x02), 1, &NULL_ARRAY,
				    ead_stub),
		      error_message_sent, "wrong suite");
	zassert_equal(tx_cnt, 0, "error message sent");

	/* the initiator gets an error message instead of message_2 */
	struct edhoc_initiator_context c;
	struct cred_array creds = { 0 };
	uint8_t suites_i[] = { 2 };
	uint8_t g_x[32];
	uint8_t x[32];
	uint8_t c_i[] = { 0x00 };
	uint8_t prk_buf[32];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));

	memset(&c, 0, sizeof(c));
	c.suites_i = (struct byte_array)BYTE_ARRAY_INIT(suites_i, 1);
	c.g_x = (struct byte_array)BYTE_ARRAY_INIT(g_x, sizeof(g_x));
	c.x = (struct byte_array)BYTE_ARRAY_INIT(x, sizeof(x));
	zassert_equal(ephemeral_dh_key_gen(P256, 0, &c.x, &c.g_x), ok, "keys");
	c.c_i = (struct byte_array)BYTE_ARRAY_INIT(c_i, sizeof(c_i));

	static const uint8_t received[] = { 0x02, 0x03 };

	rx_msg = received;
	rx_msg_len = sizeof(received);
	tx_cnt = 0;
	err_msg.len = sizeof(err_buf);
	zassert_equal(edhoc_initiator_run(&c, &creds, &err_msg, &prk, tx_stub,
					  rx_stub, ead_stub),
		      error_message_received, "error message not detected");
	zassert_equal(tx_cnt, 1, "only message_1 is sent");
	zassert_equal(err_msg.len, sizeof(received), "error message length");
	zassert_mem_equal__(err_buf, received, sizeof(received),
			    "error message");

	/* an error message that does not fit is not left for decoding */
	uint8_t small_buf[1];
	struct byte_array small = BYTE_ARRAY_INIT(small_buf, sizeof(small_buf));

	zassert_equal(edhoc_initiator_run(&c, &creds, &small, &prk, tx_stub,
					  rx_stub, ead_stub),
		      error_message_received, "error message not detected");
	zassert_equal(small.len, 0, "error message length");
}

/* Runs msg1_process() on a message_1 for a responder that supports
 * suites_r. */
static enum err message_1_process(const uint8_t *msg, uint32_t msg_len,
				  const uint8_t *suites_r,
				  uint32_t suites_r_len,
				  struct runtime_context *rc)
{
	uint8_t c_i_buf[4];
	struct byte_array c_i = BYTE_ARRAY_INIT(c_i_buf, sizeof(c_i_buf));
	struct edhoc_responder_context c;

	memset(&c, 0, sizeof(c));
	c.suites_r.ptr = (uint8_t *)suites_r;
	c.suites_r.len = suites_r_len;
	runtime_context_init(rc);
	memcpy(rc->msg_buf, msg, msg_len);
	rc->msg.len = msg_len;
	return msg1_process(&c, rc, &c_i);
}

void t_error_message_downgrade(void)
{
	static struct runtime_context rc;
	uint8_t msg[128];
	uint8_t err_buf[16];
	uint32_t len;
	struct byte_array err_msg = BYTE_ARRAY_INIT(err_buf, sizeof(err_buf));

	/* SUITES_I [2, 3]: suite 3 is selected, but the responder supports
	 * suite 2, which the initiator prefers (RFC 9528 Section 5.2.3) */
	len = message_1_build(msg, ARRAY(0x82, 0x02, 0x03), 3, 32, ARRAY(0x00),
			      1, NULL, 0);
	zassert_equal(responder_run(msg, len, ARRAY(0x02, 0x03), 2, &err_msg,
				    ead_stub),
		      error_message_sent, "downgrade accepted");
	zassert_equal(tx_cnt, 1, "error message not sent");
	zassert_equal(tx_msg_len, 4, "error message length");
	zassert_mem_equal__(tx_msg, ARRAY(0x02, 0x82, 0x02, 0x03), 4,
			    "error message");

	/* a responder that supports only suite 3 accepts it */
	zassert_equal(message_1_process(msg, len, ARRAY(0x03), 1, &rc), ok,
		      "suite 3 refused");
	zassert_equal(rc.suite.suite_label, 3, "selected suite");

	/* SUITES_I [6, 2]: suite 6 is not supported, suite 2 is selected */
	len = message_1_build(msg, ARRAY(0x82, 0x06, 0x02), 3, 32, ARRAY(0x00),
			      1, NULL, 0);
	zassert_equal(message_1_process(msg, len, ARRAY(0x02, 0x03), 2, &rc),
		      ok, "suite 2 refused");
	zassert_equal(rc.suite.suite_label, 2, "selected suite");

	/* SUITES_I [6, 5, 2]: more suites than SUITES_I_SIZE in the tests */
	len = message_1_build(msg, ARRAY(0x83, 0x06, 0x05, 0x02), 4, 32,
			      ARRAY(0x00), 1, NULL, 0);
	zassert_equal(message_1_process(msg, len, ARRAY(0x02), 1, &rc), ok,
		      "suite 2 refused");
	zassert_equal(rc.suite.suite_label, 2, "selected suite");

	/* SUITES_I [2, 258]: suite 258 is not supported */
	len = message_1_build(msg, ARRAY(0x82, 0x02, 0x19, 0x01, 0x02), 5, 32,
			      ARRAY(0x00), 1, NULL, 0);
	zassert_equal(message_1_process(msg, len, ARRAY(0x02), 1, &rc),
		      error_message_sent, "suite 258 accepted");

	/* the decoder refuses an empty SUITES_I list and one with more than
	 * 10 suites, before the suite is checked */
	len = message_1_build(msg, ARRAY(0x80), 1, 32, ARRAY(0x00), 1, NULL, 0);
	zassert_equal(message_1_process(msg, len, ARRAY(0x02), 1, &rc),
		      unexpected_result_from_ext_lib, "empty SUITES_I");
	len = message_1_build(msg,
			      ARRAY(0x8b, 0x06, 0x06, 0x06, 0x06, 0x06, 0x06,
				    0x06, 0x06, 0x06, 0x06, 0x02),
			      12, 32, ARRAY(0x00), 1, NULL, 0);
	zassert_equal(message_1_process(msg, len, ARRAY(0x02), 1, &rc),
		      unexpected_result_from_ext_lib, "11 suites in SUITES_I");

	/* a selected suite with a G_X larger than G_X_SIZE gets SUITES_R */
	len = message_1_build(msg, ARRAY(0x03), 1, 65, ARRAY(0x00), 1, NULL, 0);
	err_msg.len = sizeof(err_buf);
	zassert_equal(responder_run(msg, len, ARRAY(0x02), 1, &err_msg,
				    ead_stub),
		      error_message_sent, "large G_X");
	zassert_equal(tx_cnt, 1, "error message not sent");
	zassert_equal(tx_msg_len, 2, "error message length");
	zassert_mem_equal__(tx_msg, ARRAY(0x02, 0x02), 2, "error message");

	/* a malformed message_1 is not reported as a wrong suite */
	len = message_1_build(msg, ARRAY(0x82, 0x02, 0x03), 3, 32, ARRAY(0x41),
			      1, NULL, 0);
	zassert_not_equal(message_1_process(msg, len, ARRAY(0x02, 0x03), 2,
					    &rc),
			  error_message_sent, "malformed C_I");
}

void t_msg1_gen_suites_i_len(void)
{
	static struct runtime_context rc;
	uint8_t suites[11] = { 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2 };
	uint8_t g_x[32] = { 0 };
	uint8_t c_i = 0x37;
	struct edhoc_initiator_context c;

	memset(&c, 0, sizeof(c));
	c.c_i.ptr = &c_i;
	c.c_i.len = 1;
	c.g_x.ptr = g_x;
	c.g_x.len = sizeof(g_x);
	c.suites_i.ptr = suites;

	c.suites_i.len = 0;
	runtime_context_init(&rc);
	zassert_equal(msg1_gen(&c, &rc), suites_i_list_empty, "empty SUITES_I");

	c.suites_i.len = 11;
	runtime_context_init(&rc);
	zassert_equal(msg1_gen(&c, &rc), suites_i_list_to_long,
		      "11 suites in SUITES_I");

	c.suites_i.len = 10;
	runtime_context_init(&rc);
	zassert_equal(msg1_gen(&c, &rc), ok, "10 suites in SUITES_I");
	zassert_equal(rc.msg.ptr[1], 0x8a, "SUITES_I is not a list of 10");
}
