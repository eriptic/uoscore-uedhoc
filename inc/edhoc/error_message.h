/*
 * Copyright (c) 2026 Last Lock Inc.
 *
 * SPDX-License-Identifier: Apache-2.0 or MIT
 */

#ifndef EDHOC_ERROR_MESSAGE_H
#define EDHOC_ERROR_MESSAGE_H

#include <stdbool.h>

#include "common/byte_array.h"
#include "common/oscore_edhoc_error.h"

/**
 * @brief 			Tells an error message from message_2, message_3
 * 				and message_4, which start with a byte string.
 * @param[in] msg 		The received message.
 * @return 			True if msg starts with ERR_CODE.
 */
bool is_error_message(const struct byte_array *msg);

/**
 * @brief 			Sends an error message if the caller gave a
 * 				buffer for one.
 * @param reason 		The error that ended the session.
 * @param[in] suites_r 		The cipher suites of the responder, or NULL.
 * @param[in,out] err_msg 	The buffer.
 * @param sock 			Passed to tx.
 * @param tx 			The function that sends a message.
 * @return 			reason
 */
enum err
error_message_report(enum err reason, const struct byte_array *suites_r,
		     struct byte_array *err_msg, void *sock,
		     enum err (*tx)(void *sock, struct byte_array *data));

/**
 * @brief 			Keeps a received error message for the caller.
 * @param[in] msg 		The error message.
 * @param[in,out] err_msg 	The buffer, or empty. Its len field is 0 if the
 * 				message does not fit.
 * @return 			error_message_received
 */
enum err error_message_take(const struct byte_array *msg,
			    struct byte_array *err_msg);

#endif
