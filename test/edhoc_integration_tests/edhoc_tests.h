/*
   Copyright (c) 2021 Fraunhofer AISEC. See the COPYRIGHT
   file at the top-level directory of this distribution.

   Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
   http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
   <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
   option. This file may not be copied, modified, or distributed
   except according to those terms.
*/
#ifndef EDHOC_TESTS_H
#define EDHOC_TESTS_H

#include <stdint.h>
//#include "../../samples/common/test_vec_parser.h"

struct messages {
	uint8_t *m1;
	uint32_t m1_len;
	uint8_t *m2;
	uint32_t m2_len;
	uint8_t *m3;
	uint32_t m3_len;
	uint8_t *m4;
	uint32_t m4_len;
};

//extern struct messages_bufs m_bufs;
extern struct messages m;

/**
 * @brief       Test EDHOC initiator according to RFC9529 Section 2.
 *              Authentication with Signatures, X.509 Identified by 'x5t'
 */
void test_edhoc_initiator_x509_x5t_rfc9529();
/**
 * @brief       Test EDHOC initiator according to RFC9529 Section 2.
 *              Authentication with Signatures, X.509 Identified by 'x5t'
 */
void test_edhoc_responder_x509_x5t_rfc9529();

/**
 * @brief       Test EDHOC initiator according to RFC9529 Section 3.
 *              Static DH authentication, CCS identified by 'kid'.
 */
void test_edhoc_initiator_static_dh_kid_rfc9529();

/**
 * @brief       Test EDHOC responder according to RFC9529 Section 3.
 *              Static DH authentication, CCS identified by 'kid'.
 */
void test_edhoc_responder_static_dh_kid_rfc9529();

/**
 * @brief       Test EDHOC initiator with RFC9529 Section 3 and C_R = h''.
 */
void test_edhoc_initiator_empty_c_r(void);

/**
 * @brief       Test EDHOC responder with RFC9529 Section 3 and C_R = h''.
 */
void test_edhoc_responder_empty_c_r(void);

/**
 * @brief       Test EDHOC initiator according to RFC9529 Section 3 with the
 *              private DH keys X and I given as PSA key IDs.
 */
void test_edhoc_initiator_static_dh_kid_psa_rfc9529(void);

/**
 * @brief       Test EDHOC responder according to RFC9529 Section 3 with the
 *              private DH keys Y and R given as PSA key IDs.
 */
void test_edhoc_responder_static_dh_kid_psa_rfc9529(void);

/**
 * @brief       Tests that ECDH with a key from ephemeral_dh_key_gen_psa()
 *              matches ECDH with raw keys.
 */
void test_ephemeral_dh_key_gen_psa(void);

/**
 * @brief       Tests the compact encoding of a 'kid' in id_cred2kid().
 */
void t_kid_id_cred2kid(void);

/**
 * @brief       Tests the reconstruction of ID_CRED_x from a 'kid' in
 *              plaintext_split().
 */
void t_kid_plaintext_split(void);

/**
 * @brief       Tests the credential lookup with RFC 9528 and int 'kid's.
 */
void t_kid_retrieve_cred(void);

/**
 * @brief       Tests that an uncompressed static DH public key is retrieved
 *              as its x-coordinate.
 */
void t_retrieve_cred_uncompressed_g(void);

/**
 * @brief       Tests clearing a buffer.
 */
void t_secure_zero(void);

/**
 * @brief       Tests that messages that do not match their CDDL are rejected.
 */
void t_message_cddl(void);

/**
 * @brief       Tests that plaintext_split() keeps a map in ID_CRED_x as sent
 *              and rejects a malformed one.
 */
void t_id_cred_map_plaintext_split(void);

/**
 * @brief       Tests plaintext_split() with a deeply nested map in ID_CRED_x.
 */
void t_id_cred_map_nesting(void);

/**
 * @brief       Tests a handshake in which message_3 is larger than message_2.
 */
void t_message_3_larger_than_message_2(void);

/**
 * @brief       Tests encoding and decoding of EDHOC error messages.
 */
void t_error_message_encoding(void);

/**
 * @brief       Tests sending and receiving EDHOC error messages.
 */
void t_error_message_exchange(void);

/**
 * @brief       Tests that the responder refuses a selected cipher suite when
 *              it supports one the initiator prefers.
 */
void t_error_message_downgrade(void);

/**
 * @brief       Tests that the initiator refuses to build a message_1 with an
 *              empty SUITES_I or more than 10 suites.
 */
void t_msg1_gen_suites_i_len(void);

/**
 * @brief       Tests that the responder can pick C_R after message_1 is
 *              processed, and that EAD_1 is processed before message_2.
 */
void t_msg1_process_c_r_after_c_i(void);

/**
 * @brief       Tests that the responder sends an error message after a
 *              message_3 with a CIPHERTEXT_3 shorter than the tag.
 */
void test_edhoc_responder_error_message(void);
 
/**
 * @brief       Tests handshakes in which the application retrieves the
 *              credentials from ID_CRED_x.
 */
void t_retrieve_callback(void);

/**
 * @brief 		Tests the functions of the exporter interface
 */
void test_exporter(void);

/**
 * @brief       Tests the exporter with a label and context.
 */
void t_exporter_context(void);

/**
 * @brief 		Executes an instance of a responder and a initiator in 
 * 				parallel and checks if the results are the same. This test is 
 * 				especially relevant for ECC suites, e.g. P256 since signatures 
 * 				created with such suites are non-deterministic and therefore it 
 * 				is not possible to run only one of the party and to compare the 
 * 				results with pre computed values.  
 * @param		vec_num the test vector number
 */
void test_initiator_responder_interaction(int vec_num);

void t_initiator_responder_interaction1();
void t_initiator_responder_interaction2();

/**
 * @brief       Tests that the initiator receives a non-empty EAD_4 as sent.
 */
void t_message_4_ead(void);

/**
 * @brief       Tests that the responder encodes a message_4 larger than the
 *              message_3 it received.
 */
void t_message_4_larger_than_message_3(void);

/**
 * @brief       Tests that identifiers sent in a form that is not allowed are rejected.
 */
void t_identifier_encoding(void);

/**
 * @brief       Tests that the initiator sends EAD_1 as a sequence of EAD
 *              items.
 */
void t_ead_1_items_sent(void);

/**
 * @brief       Tests that the responder does not ignore a critical EAD_1 item.
 */
void t_ead_1_critical_item_not_dropped(void);

/**
 * @brief       Tests that without an EAD callback a critical item ends the
 *              session and other items are ignored.
 */
void t_ead_null_callback(void);

/**
 * @brief       Tests that EAD_2 and EAD_3 items are received as sent.
 */
void t_ead_2_3_items(void);

/**
 * @brief       Tests that EAD items that don't fit are ignored unless
 *              critical.
 */
void t_ead_ignored_without_room(void);

/**
 * @brief       Tests a handshake with padding in EAD_2 and EAD_3 that doesn't
 *              fit in the EAD buffer.
 */
void t_ead_2_3_padding_without_room(void);

/**
 * @brief       Tests that EAD_1, EAD_2 and EAD_3 that are not sequences of
 *              EAD items are not sent.
 */
void t_ead_bad_outgoing(void);

/**
 * @brief       Tests that EAD_4 is received as EAD items, that items that
 *              don't fit are ignored unless critical, and that an EAD_4 that
 *              is not a sequence of EAD items is not sent.
 */
void t_ead_4_items(void);
#endif