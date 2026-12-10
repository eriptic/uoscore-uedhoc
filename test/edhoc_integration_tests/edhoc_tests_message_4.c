/*
 * Copyright (c) 2026 Last Lock Inc.
 *
 * SPDX-License-Identifier: Apache-2.0 or MIT
 */

/*
 * EAD_4, RFC 9528 Section 5.5.
 */

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <edhoc.h>
#include "edhoc_internal.h"
#include "edhoc/bstr_encode_decode.h"
#include "edhoc/ciphertext.h"
#include "edhoc/runtime_context.h"
#include "edhoc/suites.h"

#include "edhoc_tests.h"

void t_message_4_ead(void)
{
	/* One EAD item: label 1 and a 4-byte value. */
	uint8_t ead_4[] = { 0x01, 0x44, 0x01, 0x02, 0x03, 0x04 };
	struct byte_array ead_in = BYTE_ARRAY_INIT(ead_4, sizeof(ead_4));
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

	uint8_t ead_buf[64];
	uint8_t out_buf[64];
	struct byte_array ead_out = BYTE_ARRAY_INIT(ead_buf, sizeof(ead_buf));
	struct byte_array out = BYTE_ARRAY_INIT(out_buf, ctxt.len);
	zassert_equal(ciphertext_decrypt_split(
			      CIPHERTEXT4, &suite, NULL, &NULL_ARRAY,
			      &NULL_ARRAY, &ead_out, &prk, &th, &ctxt, &out),
		      ok, "ciphertext_decrypt_split failed");
	zassert_equal(ead_out.len, sizeof(ead_4), "EAD_4 length %u",
		      ead_out.len);
	zassert_mem_equal(ead_out.ptr, ead_4, sizeof(ead_4), "EAD_4 differs");
}

#ifdef MESSAGE_4
void t_message_4_larger_than_message_3(void)
{
#if EAD_SIZE >= 64
	/* A 64-byte EAD_4 after a 40-byte message_3. Runs when
	 * makefile_config.mk sets EAD_SIZE to 64 or more. */
	uint8_t ead_4[64];
	memset(ead_4, 0xab, sizeof(ead_4));
	ead_4[0] = 0x01;
	ead_4[1] = 0x58;
	ead_4[2] = sizeof(ead_4) - 3;
	const uint32_t msg_3_len = 40;
#else
	/* Without EAD, message_4 is smaller than any message_3. A zero length
	 * still shows whether msg4_gen() takes it as its capacity. */
	uint8_t ead_4[1];
	const uint32_t msg_3_len = 0;
#endif
	struct edhoc_responder_context c = { 0 };
	c.ead_4.ptr = ead_4;
	c.ead_4.len = EAD_SIZE >= 64 ? sizeof(ead_4) : 0;

	struct runtime_context rc = { 0 };
	runtime_context_init(&rc);
	zassert_equal(get_suite(SUITE_2, &rc.suite), ok, "");
	memset(rc.prk_4e3m_buf, 0x11, sizeof(rc.prk_4e3m_buf));
	memset(rc.th4_buf, 0x22, sizeof(rc.th4_buf));
	/* the length rx() left for message_3 */
	rc.msg.len = msg_3_len;

	zassert_equal(msg4_gen(&c, &rc), ok, "msg4_gen failed");

	uint8_t ctxt_buf[sizeof(rc.msg_buf)];
	struct byte_array ctxt = BYTE_ARRAY_INIT(ctxt_buf, sizeof(ctxt_buf));
	zassert_equal(decode_bstr(&rc.msg, &ctxt), ok, "decode_bstr failed");

	uint8_t ead_buf[sizeof(ead_4)];
	uint8_t out_buf[sizeof(rc.msg_buf)];
	struct byte_array ead_out = BYTE_ARRAY_INIT(ead_buf, sizeof(ead_buf));
	struct byte_array out = BYTE_ARRAY_INIT(out_buf, ctxt.len);
	zassert_equal(ciphertext_decrypt_split(CIPHERTEXT4, &rc.suite, NULL,
					       &NULL_ARRAY, &NULL_ARRAY,
					       &ead_out, &rc.prk_4e3m,
					       &rc.th4, &ctxt, &out),
		      ok, "ciphertext_decrypt_split failed");
	zassert_equal(ead_out.len, c.ead_4.len, "EAD_4 length %u",
		      ead_out.len);
	if (c.ead_4.len != 0) {
		zassert_mem_equal(ead_out.ptr, ead_4, c.ead_4.len,
				  "EAD_4 differs");
	}
}
#endif /* MESSAGE_4 */
