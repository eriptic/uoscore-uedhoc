/*
   Copyright (c) 2021 Fraunhofer AISEC. See the COPYRIGHT
   file at the top-level directory of this distribution.

   Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
   http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
   <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
   option. This file may not be copied, modified, or distributed
   except according to those terms.
*/

#include "edhoc/buffer_sizes.h"
#include "edhoc_internal.h"

#include "common/memcpy_s.h"
#include "common/print_util.h"
#include "common/crypto_wrapper.h"
#include "common/oscore_edhoc_error.h"

#include "edhoc/hkdf_info.h"
#include "edhoc/messages.h"
#include "edhoc/okm.h"
#include "edhoc/plaintext.h"
#include "edhoc/prk.h"
#include "edhoc/retrieve_cred.h"
#include "edhoc/signature_or_mac_msg.h"
#include "edhoc/suites.h"
#include "edhoc/th.h"
#include "edhoc/txrx_wrapper.h"
#include "edhoc/ciphertext.h"
#include "edhoc/error_message.h"
#include "edhoc/suites.h"
#include "edhoc/runtime_context.h"
#include "edhoc/bstr_encode_decode.h"
#include "edhoc/int_encode_decode.h"

#include "cbor/edhoc_decode_message_1.h"
#include "cbor/edhoc_encode_message_2.h"
#include "cbor/edhoc_decode_message_3.h"

#define CBOR_UINT_SINGLE_BYTE_UINT_MAX_VALUE (0x17)
#define CBOR_UINT_MULTI_BYTE_UINT_MAX_VALUE (0x17)
#define CBOR_BSTR_TYPE_MIN_VALUE (0x40)
#define CBOR_BSTR_TYPE_MAX_VALUE (0x57)

/**
 * @brief   			Selects the cipher suite, RFC 9528 Section 5.2.3.
 * 				The selected suite is the last one in SUITES_I.
 * 				It is refused if the responder doesn't support
 * 				it or supports a suite listed before it.
 * @param[in] suites_i 		SUITES_I.
 * @param count 		The number of suites in SUITES_I.
 * @param[in] suites_r 		The cipher suites of the responder.
 * @param[out] selected 	The selected suite.
 * @retval 			Ok, or error_message_sent if the suite is
 * 				refused.
 */
static inline enum err suite_select(const int32_t *suites_i, uint32_t count,
				    const struct byte_array *suites_r,
				    uint8_t *selected)
{
	for (uint32_t i = 0; i < count; i++) {
		bool supported = false;

		for (uint32_t j = 0; j < suites_r->len; j++) {
			if (suites_i[i] == (int32_t)suites_r->ptr[j]) {
				supported = true;
				break;
			}
		}
		if (supported) {
			if (i != count - 1) {
				/*a suite preferred by the initiator is
				supported, the selected one is a downgrade*/
				return error_message_sent;
			}
			*selected = (uint8_t)suites_i[i];
			PRINTF("Suite %d will be used in this EDHOC run.\n",
			       *selected);
			return ok;
		}
	}
	return error_message_sent;
}

/**
 * @brief   			Parses message 1.
 * @param[in] msg1 		Message 1.
 * @param[in] suites_r 		The cipher suites of the responder.
 * @param[out] method 		EDHOC method.
 * @param[out] suite 		The selected cipher suite.
 * @param[out] g_x 		Public ephemeral key of the initiator.
 * @param[out] c_i 		Connection identifier of the initiator.
 * @param[out] ead1 		External authorized data 1.
 * @retval 			Ok, error_message_sent if the selected cipher
 * 				suite is refused, or another error code.
 */
static inline enum err
msg1_parse(struct byte_array *msg1, const struct byte_array *suites_r,
	   enum method_type *method, uint8_t *suite, struct byte_array *g_x,
	   struct byte_array *c_i, struct byte_array *ead1)
{
	const int32_t *suites_i;
	uint32_t suites_i_len;
	struct message_1 m;
	size_t decode_len = 0;

	TRY_EXPECT(cbor_decode_message_1(msg1->ptr, msg1->len, &m, &decode_len),
		   0);

	/*METHOD*/
	if ((m.message_1_METHOD > INITIATOR_SDHK_RESPONDER_SDHK) ||
	    (m.message_1_METHOD < INITIATOR_SK_RESPONDER_SK)) {
		return wrong_parameter;
	}
	*method = (enum method_type)m.message_1_METHOD;
	PRINTF("msg1 METHOD: %d\n", (int)*method);

	/*SUITES_I*/
	if (m.message_1_SUITES_I_choice == message_1_SUITES_I_int_c) {
		/*the initiator supports only one suite*/
		suites_i = &m.message_1_SUITES_I_int;
		suites_i_len = 1;
	} else {
		if (0 == m.SUITES_I_suite_l_suite_count) {
			return suites_i_list_empty;
		}

		/*the initiator supports more than one suite*/
		suites_i = m.SUITES_I_suite_l_suite;
		suites_i_len = (uint32_t)m.SUITES_I_suite_l_suite_count;
	}

	/*C_I*/
	if (m.message_1_C_I_choice == message_1_C_I_int_c) {
		/* keep C_I in its CBOR encoding, as done for C_R in
		 * plaintext2_split() and as used by the initiator */
		TRY(c_x_int_encode(m.message_1_C_I_int, c_i));
	} else {
		TRY(_memcpy_s(c_i->ptr, c_i->len, m.message_1_C_I_bstr.value,
			      (uint32_t)m.message_1_C_I_bstr.len));
		c_i->len = (uint32_t)m.message_1_C_I_bstr.len;
		/*this byte string has to be sent as an int*/
		if (c_x_is_encoded_int(c_i)) {
			return cbor_decoding_error;
		}
	}
	PRINT_ARRAY("msg1 C_I_raw", c_i->ptr, c_i->len);

	/*EAD_1 is the sequence of EAD items after C_I. A byte string in its
	place is refused as a malformed item.*/
	uint8_t *ead1_buf = ead1->ptr;

	TRY(ead_items_copy(msg1->ptr + decode_len,
			   msg1->len - (uint32_t)decode_len, ead1));
	if (ead1->ptr != ead1_buf) {
		/*no room: the non-critical items are ignored*/
		ead1->ptr = ead1_buf;
		ead1->len = 0;
	}
	PRINT_ARRAY("msg1 ead_1", ead1->ptr, ead1->len);

	/*checked after the format checks, but before G_X is copied: the size
	of G_X depends on the suite, so an initiator that selected a suite
	with a larger G_X gets SUITES_R and can retry*/
	TRY(suite_select(suites_i, suites_i_len, suites_r, suite));

	/*G_X*/
	TRY(_memcpy_s(g_x->ptr, g_x->len, m.message_1_G_X.value,
		      (uint32_t)m.message_1_G_X.len));
	g_x->len = (uint32_t)m.message_1_G_X.len;
	PRINT_ARRAY("msg1 G_X", g_x->ptr, g_x->len);

	return ok;
}

/**
 * @brief   			Encodes message 2.
 * @param[in] g_y 		Public ephemeral DH key of the responder. 
 * @param[in] c_r 		Connection identifier of the responder.
 * @param[in] ciphertext_2 	The ciphertext.
 * @param[out] msg2 		The encoded message.
 * @retval  			Ok or error code.
 */
static inline enum err msg2_encode(const struct byte_array *g_y,
				   struct byte_array *c_r,
				   const struct byte_array *ciphertext_2,
				   struct byte_array *msg2)
{
	BYTE_ARRAY_NEW(g_y_ciphertext_2, G_Y_CIPHERTEXT_2,
		       g_y->len + ciphertext_2->len);

	memcpy(g_y_ciphertext_2.ptr, g_y->ptr, g_y->len);
	memcpy(g_y_ciphertext_2.ptr + g_y->len, ciphertext_2->ptr,
	       ciphertext_2->len);

	TRY(encode_bstr(&g_y_ciphertext_2, msg2));

	PRINT_ARRAY("message_2 (CBOR Sequence)", msg2->ptr, msg2->len);
	return ok;
}

enum err msg1_process(struct edhoc_responder_context *c,
		      struct runtime_context *rc, struct byte_array *c_i)
{
	PRINT_ARRAY("message_1 (CBOR Sequence)", rc->msg.ptr, rc->msg.len);

	enum method_type method = INITIATOR_SK_RESPONDER_SK;
	uint8_t suite = 0;

	rc->g_x.ptr = rc->g_x_buf;
	rc->g_x.len = sizeof(rc->g_x_buf);
	TRY(msg1_parse(&rc->msg, &c->suites_r, &method, &suite, &rc->g_x, c_i,
		       &rc->ead));

	/*get cipher suite*/
	TRY(get_suite((enum suite_label)suite, &rc->suite));

	authentication_type_get(method, &rc->static_dh_i, &rc->static_dh_r);

	if (rc->g_x.len != get_ecdh_pk_len(rc->suite.edhoc_ecdh)) {
		return cbor_decoding_error;
	}

	/*message_1 is hashed now, its buffer is reused for message_2*/
	rc->msg1_hash.len = sizeof(rc->msg1_hash_buf);
	TRY(hash(rc->suite.edhoc_hash, &rc->msg, &rc->msg1_hash));
	return ok;
}

enum err msg2_build(struct edhoc_responder_context *c,
		    struct runtime_context *rc)
{
	/*EAD_2 is sent as is, it must be a sequence of EAD items*/
	TRY(ead_items_check(c->ead_2.ptr, c->ead_2.len, false));

	/******************* create and send message 2*************************/
	BYTE_ARRAY_NEW(th2, HASH_SIZE, get_hash_len(rc->suite.edhoc_hash));
	TRY(th2_calculate(rc->suite.edhoc_hash, &rc->msg1_hash, &c->g_y, &th2));

	/*calculate the DH shared secret*/
	struct byte_array g_xy =
		BYTE_ARRAY_INIT(rc->g_xy_buf, ECDH_SECRET_SIZE);
	TRY(shared_secret_derive_key(rc->suite.edhoc_ecdh, &c->y, c->y_key_id,
				     &rc->g_x, g_xy.ptr));

	PRINT_ARRAY("G_XY (ECDH shared secret) ", g_xy.ptr, g_xy.len);

	struct byte_array PRK_2e = BYTE_ARRAY_INIT(rc->prk_2e_buf, PRK_SIZE);
	TRY(hkdf_extract(rc->suite.edhoc_hash, &th2, &g_xy, PRK_2e.ptr));
	PRINT_ARRAY("PRK_2e", PRK_2e.ptr, PRK_2e.len);
	secure_zero(rc->g_xy_buf, sizeof(rc->g_xy_buf));

	/*derive prk_3e2m*/
	TRY(prk_derive(rc->static_dh_r, rc->suite, SALT_3e2m, &th2, &PRK_2e,
		       &rc->g_x, &c->r, c->r_key_id, rc->prk_3e2m.ptr));
	PRINT_ARRAY("prk_3e2m", rc->prk_3e2m.ptr, rc->prk_3e2m.len);

	/*compute signature_or_MAC_2*/
	BYTE_ARRAY_NEW(sign_or_mac_2, SIGNATURE_SIZE,
		       get_signature_len(rc->suite.edhoc_sign));

	TRY(signature_or_mac(GENERATE, rc->static_dh_r, &rc->suite, &c->sk_r,
			     &c->pk_r, &rc->prk_3e2m, &c->c_r, &th2,
			     &c->id_cred_r, &c->cred_r, &c->ead_2, MAC_2,
			     &sign_or_mac_2));

	/*compute ciphertext_2*/
	BYTE_ARRAY_NEW(plaintext_2, PLAINTEXT2_SIZE,
		       AS_BSTR_SIZE(c->c_r.len) + c->id_cred_r.len +
			       AS_BSTR_SIZE(sign_or_mac_2.len) + c->ead_2.len);
	BYTE_ARRAY_NEW(ciphertext_2, CIPHERTEXT2_SIZE, plaintext_2.len);

	TRY(ciphertext_gen(CIPHERTEXT2, &rc->suite, &c->c_r, &c->id_cred_r,
			   &sign_or_mac_2, &c->ead_2, &PRK_2e, &th2,
			   &ciphertext_2, &plaintext_2));
	secure_zero(rc->prk_2e_buf, sizeof(rc->prk_2e_buf));

	/* Clear the message buffer. */
	memset(rc->msg.ptr, 0, rc->msg.len);
	rc->msg.len = sizeof(rc->msg_buf);
	/*message 2 create*/
	TRY(msg2_encode(&c->g_y, &c->c_r, &ciphertext_2, &rc->msg));

	TRY(th34_calculate(rc->suite.edhoc_hash, &th2, &plaintext_2, &c->cred_r,
			   &rc->th3));

	return ok;
}

enum err msg3_process(struct edhoc_responder_context *c,
		      struct runtime_context *rc,
		      struct cred_array *cred_i_array,
		      struct byte_array *prk_out,
		      struct byte_array *initiator_pk)
{
	BYTE_ARRAY_NEW(ctxt3, CIPHERTEXT3_SIZE, rc->msg.len);
	TRY(decode_bstr(&rc->msg, &ctxt3));
	PRINT_ARRAY("CIPHERTEXT_3", ctxt3.ptr, ctxt3.len);

	BYTE_ARRAY_NEW(id_cred_i, ID_CRED_I_SIZE, ID_CRED_I_SIZE);
	BYTE_ARRAY_NEW(sign_or_mac, SIG_OR_MAC_SIZE, SIG_OR_MAC_SIZE);

	PRINTF("PLAINTEXT3_SIZE: %d\n", PLAINTEXT3_SIZE);
	PRINTF("ctxt3.len: %d\n", ctxt3.len);
#if defined(_WIN32)
	BYTE_ARRAY_NEW(ptxt3,
		       PLAINTEXT3_SIZE + 16, // 16 is max aead mac length
		       ctxt3.len);
#else
	BYTE_ARRAY_NEW(ptxt3,
		       PLAINTEXT3_SIZE + get_aead_mac_len(rc->suite.edhoc_aead),
		       ctxt3.len);
#endif

#if EAD_SIZE != 0
	rc->ead.ptr = rc->ead_buf;
	rc->ead.len = sizeof(rc->ead_buf);
#endif
	struct byte_array ead = rc->ead;

	TRY(ciphertext_decrypt_split(CIPHERTEXT3, &rc->suite, NULL, &id_cred_i,
				     &sign_or_mac, &ead, &rc->prk_3e2m,
				     &rc->th3, &ctxt3, &ptxt3));
	/*EAD_3 items that don't fit are ignored but covered by MAC_3*/
	rc->ead.len = (ead.ptr == rc->ead.ptr) ? ead.len : 0;

	/*check the authenticity of the initiator*/
	BYTE_ARRAY_NEW(cred_i, CRED_I_SIZE, CRED_I_SIZE);
	BYTE_ARRAY_NEW(pk, PK_SIZE, PK_SIZE);
	BYTE_ARRAY_NEW(g_i, G_I_SIZE, G_I_SIZE);

	TRY(retrieve_cred(rc->static_dh_i, cred_i_array, &id_cred_i, &cred_i,
			  &pk, &g_i));
	PRINT_ARRAY("CRED_I", cred_i.ptr, cred_i.len);
	PRINT_ARRAY("pk", pk.ptr, pk.len);
	PRINT_ARRAY("g_i", g_i.ptr, g_i.len);

	/* Export public key. */
	if ((NULL != initiator_pk) && (NULL != initiator_pk->ptr)) {
		TRY(_memcpy_s(initiator_pk->ptr, initiator_pk->len, pk.ptr,
			      pk.len));
		initiator_pk->len = pk.len;
	}

	/*derive prk_4e3m*/
	TRY(prk_derive(rc->static_dh_i, rc->suite, SALT_4e3m, &rc->th3,
		       &rc->prk_3e2m, &g_i, &c->y, c->y_key_id,
		       rc->prk_4e3m.ptr));
	PRINT_ARRAY("prk_4e3m", rc->prk_4e3m.ptr, rc->prk_4e3m.len);

	TRY(signature_or_mac(VERIFY, rc->static_dh_i, &rc->suite, NULL, &pk,
			     &rc->prk_4e3m, &NULL_ARRAY, &rc->th3, &id_cred_i,
			     &cred_i, &ead, MAC_3, &sign_or_mac));

	/*TH4*/
	// ptxt3.len = ptxt3.len - get_aead_mac_len(rc->suite.edhoc_aead);
	TRY(th34_calculate(rc->suite.edhoc_hash, &rc->th3, &ptxt3, &cred_i,
			   &rc->th4));

	/*PRK_out*/
	TRY(edhoc_kdf(rc->suite.edhoc_hash, &rc->prk_4e3m, PRK_out, &rc->th4,
		      prk_out));
	return ok;
}

#ifdef MESSAGE_4
enum err msg4_gen(struct edhoc_responder_context *c, struct runtime_context *rc)
{
	/*EAD_4 is sent as is, it must be a sequence of EAD items*/
	TRY(ead_items_check(c->ead_4.ptr, c->ead_4.len, false));

	/*Ciphertext 4 calculate*/
	BYTE_ARRAY_NEW(ctxt4, CIPHERTEXT4_SIZE, CIPHERTEXT4_SIZE);
#if PLAINTEXT4_SIZE != 0
	BYTE_ARRAY_NEW(ptxt4, PLAINTEXT4_SIZE, PLAINTEXT4_SIZE);
#else
	struct byte_array ptxt4 = BYTE_ARRAY_INIT(NULL, 0);
#endif

	TRY(ciphertext_gen(CIPHERTEXT4, &rc->suite, &NULL_ARRAY, &NULL_ARRAY,
			   &NULL_ARRAY, &c->ead_4, &rc->prk_4e3m, &rc->th4,
			   &ctxt4, &ptxt4));

	rc->msg.len = sizeof(rc->msg_buf);
	TRY(encode_bstr(&ctxt4, &rc->msg));

	PRINT_ARRAY("Message 4 ", rc->msg.ptr, rc->msg.len);
	return ok;
}
#endif // MESSAGE_4

static enum err
responder_run(struct runtime_context *rc, struct edhoc_responder_context *c,
	      struct cred_array *cred_i_array, struct byte_array *prk_out,
	      struct byte_array *initiator_pub_key, struct byte_array *c_i_bytes,
	      struct byte_array *err_msg,
	      enum err (*tx)(void *sock, struct byte_array *data),
	      enum err (*rx)(void *sock, struct byte_array *data),
	      enum err (*ead_process)(void *params, struct byte_array *ead13))
{
	/*receive message 1*/
	PRINT_MSG("waiting to receive message 1...\n");
	TRY(rx(c->sock, &rc->msg));

	/*process message 1, EAD_1 is processed before message 2 is created
	(RFC 9528 Section 5.2.3)*/
	enum err r = msg1_process(c, rc, c_i_bytes);
	if (r == ok) {
		r = ead_deliver(ead_process, c->params_ead_process, &rc->ead);
	}
	/*create and send message 2*/
	if (r == ok) {
		r = msg2_build(c, rc);
	}
	if (r != ok) {
		return error_message_report(r, &c->suites_r, err_msg, c->sock,
					    tx);
	}
	TRY(tx(c->sock, &rc->msg));

	/*receive message 3*/
	PRINT_MSG("waiting to receive message 3...\n");
	rc->msg.len = sizeof(rc->msg_buf);
	TRY(rx(c->sock, &rc->msg));
	if (is_error_message(&rc->msg)) {
		return error_message_take(&rc->msg, err_msg);
	}
	r = msg3_process(c, rc, cred_i_array, prk_out, initiator_pub_key);
	if (r == ok) {
		r = ead_deliver(ead_process, c->params_ead_process, &rc->ead);
	}
	if (r != ok) {
		return error_message_report(r, &c->suites_r, err_msg, c->sock,
					    tx);
	}

	/*create and send message 4*/
#ifdef MESSAGE_4
	TRY(msg4_gen(c, rc));
	TRY(tx(c->sock, &rc->msg));
#endif // MESSAGE_4
	return ok;
}

enum err edhoc_responder_run_extended(
	struct edhoc_responder_context *c, struct cred_array *cred_i_array,
	struct byte_array *err_msg, struct byte_array *prk_out,
	struct byte_array *initiator_pub_key, struct byte_array *c_i_bytes,
	enum err (*tx)(void *sock, struct byte_array *data),
	enum err (*rx)(void *sock, struct byte_array *data),
	enum err (*ead_process)(void *params, struct byte_array *ead13))
{
	struct runtime_context rc = { 0 };
	runtime_context_init(&rc);

	enum err r = responder_run(&rc, c, cred_i_array, prk_out,
				   initiator_pub_key, c_i_bytes, err_msg, tx,
				   rx, ead_process);
	secure_zero(&rc, sizeof(rc));
	if (r != ok) {
		secure_zero(prk_out->ptr, prk_out->len);
	}
	return r;
}

enum err edhoc_responder_run(
	struct edhoc_responder_context *c, struct cred_array *cred_i_array,
	struct byte_array *err_msg, struct byte_array *prk_out,
	enum err (*tx)(void *sock, struct byte_array *data),
	enum err (*rx)(void *sock, struct byte_array *data),
	enum err (*ead_process)(void *params, struct byte_array *ead13))
{
	BYTE_ARRAY_NEW(c_i, C_I_SIZE, C_I_SIZE);
	return edhoc_responder_run_extended(c, cred_i_array, err_msg, prk_out,
					    &NULL_ARRAY, &c_i, tx, rx,
					    ead_process);
}
