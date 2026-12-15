/*
   Copyright (c) 2021 Fraunhofer AISEC. See the COPYRIGHT
   file at the top-level directory of this distribution.

   Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
   http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
   <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
   option. This file may not be copied, modified, or distributed
   except according to those terms.
*/
#ifndef PLAINTEXT_H
#define PLAINTEXT_H

#include <stdbool.h>
#include <stdint.h>

#include "common/oscore_edhoc_error.h"

/**
 * @brief                       Decodes id_cred to kid.
 * 
 * @param[in] id_cred           ID_CRED_x
 * @param[out] kid              The result.
 * @retval                      Ok or error code.
 */
enum err id_cred2kid(const struct byte_array *id_cred, struct byte_array *kid);

/**
 * @brief                       Checks and copies a sequence of EAD items. If
 *                              ead has no room for them and none is
 *                              critical, ead refers to items instead, so the
 *                              caller can cover them by the MAC and then
 *                              ignore them.
 *
 * @param[in] items             The EAD items as received.
 * @param items_len             Length of items.
 * @param[in,out] ead           Buffer for the items, the items on return.
 * @retval                      Ok, cbor_decoding_error for malformed items,
 *                              not_supported_feature for a critical item that
 *                              does not fit, or other error code.
 */
enum err ead_items_copy(uint8_t *items, uint32_t items_len,
			struct byte_array *ead);

/**
 * @brief                       Checks that items is a sequence of EAD items,
 *                              ( ead_label : int, ? ead_value : bstr ).
 *
 * @param[in] items             The EAD items.
 * @param items_len             Length of items.
 * @param refuse_critical       True to refuse a critical item.
 * @retval                      Ok, cbor_decoding_error, or
 *                              not_supported_feature for a critical item.
 */
enum err ead_items_check(const uint8_t *items, uint32_t items_len,
			 bool refuse_critical);

/**
 * @brief                       Passes received EAD items to the application.
 *
 * @param ead_process           The application's callback, or NULL.
 * @param params                Parameters for ead_process.
 * @param[in] ead               The EAD items.
 * @retval                      The result of ead_process. Without it,
 *                              not_supported_feature for a critical item.
 */
enum err ead_deliver(enum err (*ead_process)(void *params,
					     struct byte_array *ead),
		     void *params, struct byte_array *ead);

/**
 * @brief                       Splits the plaintext of message 2. 
 *
 * @param[in] ptxt              Pointer to the plaintext.
 * @param[out] c_r              Connection identifier of the responder. 
 *                              This MUST be NULL when used plaintext 3 
 * @param[out] id_cred_x        ID_CRED_x.
 * @param[out] sign_or_mac      Signature or mac.
 * @param[out] ead              External Authorization Data, see
 *                              ead_items_copy().
 * @retval                      Ok or error code.
 */
enum err plaintext_split(struct byte_array *ptxt, struct byte_array *c_r,
			 struct byte_array *id_cred_x,
			 struct byte_array *sign_or_mac, struct byte_array *ad);

#endif
