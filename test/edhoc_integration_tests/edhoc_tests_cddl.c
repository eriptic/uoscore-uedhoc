/*
 * Copyright (c) 2026 Last Lock.
 *
 * SPDX-License-Identifier: Apache-2.0 or MIT
 */

/*
 * Messages that do not match their CDDL, RFC 9528 Section 9.8.
 */

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include <edhoc.h>
#include "edhoc/bstr_encode_decode.h"

#include "common/byte_array.h"
#include "common/memcpy_s.h"
#include "common/oscore_edhoc_error.h"

/* message_1 with method 3, SUITES_I 2, a 31-byte G_X and C_I = -2 */
static const uint8_t message_1_short_g_x[] = {
	0x03, 0x02, 0x58, 0x1f, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
	0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
	0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
	0x01, 0x01, 0x21
};

static uint32_t rx_count;

static enum err rx_message_1(void *sock, struct byte_array *data)
{
	if (rx_count++ != 0) {
		return wrong_parameter;
	}
	TRY(_memcpy_s(data->ptr, data->len, message_1_short_g_x,
		      sizeof(message_1_short_g_x)));
	data->len = sizeof(message_1_short_g_x);
	return ok;
}

static enum err tx_none(void *sock, struct byte_array *data)
{
	return ok;
}

static enum err ead_none(void *params, struct byte_array *ead)
{
	return ok;
}

void t_message_cddl(void)
{
	/* a byte string followed by more bytes */
	uint8_t buf[8];
	uint8_t bstr[] = { 0x42, 0x01, 0x02, 0xff };
	struct byte_array in = BYTE_ARRAY_INIT(bstr, sizeof(bstr));
	struct byte_array out = BYTE_ARRAY_INIT(buf, sizeof(buf));

	zassert_equal(decode_bstr(&in, &out), cbor_decoding_error,
		      "trailing bytes accepted");
	in.len = 3;
	out.len = sizeof(buf);
	zassert_equal(decode_bstr(&in, &out), ok, "valid byte string");

	/* a G_X of the wrong length */
	static const uint8_t suites_r[] = { 2 };
	uint8_t y[32] = { 1 };
	uint8_t g_y[32] = { 1 };
	struct edhoc_responder_context c_r = {
		.suites_r = { .ptr = (uint8_t *)suites_r,
			      .len = sizeof(suites_r) },
		.y = { .ptr = y, .len = sizeof(y) },
		.g_y = { .ptr = g_y, .len = sizeof(g_y) },
	};
	struct cred_array creds = { .len = 0, .ptr = NULL };
	uint8_t prk_out_buf[32];
	struct byte_array prk_out = { .ptr = prk_out_buf,
				      .len = sizeof(prk_out_buf) };

	rx_count = 0;
	zassert_equal(edhoc_responder_run(&c_r, &creds, &NULL_ARRAY, &prk_out,
					  tx_none, rx_message_1, ead_none),
		      cbor_decoding_error, "short G_X accepted");
}
