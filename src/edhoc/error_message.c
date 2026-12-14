/*
 * Copyright (c) 2026 Last Lock Inc.
 *
 * SPDX-License-Identifier: Apache-2.0 or MIT
 */

#include <zcbor_decode.h>

#include "edhoc.h"
#include "edhoc/error_message.h"

#include "common/memcpy_s.h"

#define ERR_CODE_UNSPECIFIED 1
#define ERR_CODE_WRONG_SELECTED_SUITE 2

#define CBOR_ONE_BYTE_UINT_LIMIT 24
#define CBOR_UINT8_HEADER 0x18
#define CBOR_ARRAY_HEADER 0x80
#define CBOR_MAJOR_UINT 0
#define CBOR_MAJOR_NINT 1

static const uint8_t unspecified_error[] = { ERR_CODE_UNSPECIFIED,
					     0x6c,
					     'E',
					     'D',
					     'H',
					     'O',
					     'C',
					     ' ',
					     'f',
					     'a',
					     'i',
					     'l',
					     'e',
					     'd' };

enum err edhoc_error_encode(enum err reason, const struct byte_array *suites_r,
			    struct byte_array *err_msg)
{
	if (reason != error_message_sent) {
		TRY(_memcpy_s(err_msg->ptr, err_msg->len, unspecified_error,
			      sizeof(unspecified_error)));
		err_msg->len = sizeof(unspecified_error);
		return ok;
	}

	if ((suites_r == NULL) || (suites_r->len == 0) ||
	    (suites_r->len >= CBOR_ONE_BYTE_UINT_LIMIT)) {
		return wrong_parameter;
	}

	/*ERR_CODE, an array header and each suite with a uint8 header*/
	TRY(check_buffer_size(err_msg->len, 2 + (2 * suites_r->len)));

	uint32_t len = 0;

	err_msg->ptr[len++] = ERR_CODE_WRONG_SELECTED_SUITE;
	if (suites_r->len > 1) {
		err_msg->ptr[len++] =
			(uint8_t)(CBOR_ARRAY_HEADER | suites_r->len);
	}
	for (uint32_t i = 0; i < suites_r->len; i++) {
		if (suites_r->ptr[i] >= CBOR_ONE_BYTE_UINT_LIMIT) {
			err_msg->ptr[len++] = CBOR_UINT8_HEADER;
		}
		err_msg->ptr[len++] = suites_r->ptr[i];
	}
	err_msg->len = len;
	return ok;
}

enum err edhoc_error_decode(const struct byte_array *err_msg, int32_t *err_code,
			    struct byte_array *suites_r)
{
	int32_t suite;
	uint32_t capacity = suites_r->len;
	ZCBOR_STATE_D(state, 1, err_msg->ptr, err_msg->len, 2, 0);

	suites_r->len = 0;
	TRY_EXPECT(zcbor_int32_decode(state, err_code), true);
	if (*err_code != ERR_CODE_WRONG_SELECTED_SUITE) {
		return ok;
	}

	bool list = zcbor_list_start_decode(state);

	while (zcbor_int32_decode(state, &suite)) {
		if ((suite >= 0) && (suite <= UINT8_MAX)) {
			TRY(check_buffer_size(capacity, suites_r->len + 1));
			suites_r->ptr[suites_r->len++] = (uint8_t)suite;
		}
		if (!list) {
			break;
		}
	}
	return ok;
}

bool is_error_message(const struct byte_array *msg)
{
	uint8_t major_type;

	if (msg->len == 0) {
		return false;
	}
	major_type = (uint8_t)(msg->ptr[0] >> 5);
	return (major_type == CBOR_MAJOR_UINT) ||
	       (major_type == CBOR_MAJOR_NINT);
}

enum err
error_message_report(enum err reason, const struct byte_array *suites_r,
		     struct byte_array *err_msg, void *sock,
		     enum err (*tx)(void *sock, struct byte_array *data))
{
	if ((err_msg == NULL) || (err_msg->ptr == NULL) ||
	    (err_msg->len == 0)) {
		return reason;
	}
	if (ok == edhoc_error_encode(reason, suites_r, err_msg)) {
		(void)tx(sock, err_msg);
	}
	return reason;
}

enum err error_message_take(const struct byte_array *msg,
			    struct byte_array *err_msg)
{
	if ((err_msg != NULL) && (err_msg->ptr != NULL)) {
		if (ok ==
		    _memcpy_s(err_msg->ptr, err_msg->len, msg->ptr, msg->len)) {
			err_msg->len = msg->len;
		} else {
			err_msg->len = 0;
		}
	}
	return error_message_received;
}
