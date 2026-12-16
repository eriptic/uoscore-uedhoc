/*
   Copyright (c) 2021 Fraunhofer AISEC. See the COPYRIGHT
   file at the top-level directory of this distribution.

   Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
   http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
   <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
   option. This file may not be copied, modified, or distributed
   except according to those terms.
*/

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>
#include "edhoc_integration_tests/edhoc_tests.h"
#include "oscore_tests.h"

#define TEST_EDHOC_EXPORTER 1
#define TEST_INITIATOR_RESPONDER_INTERACTION1 2
#define TEST_INITIATOR_RESPONDER_INTERACTION2 3
#define T1_OSCORE_CLIENT_REQUEST_RESPONSE 4
#define T2_OSCORE_SERVER_REQUEST_RESPONSE 5
#define T3_OSCORE_CLIENT_REQUEST 6
#define T4_OSCORE_SERVER_KEY_DERIVATION 7
#define T5_OSCORE_CLIENT_REQUEST 8
#define T6_OSCORE_SERVER_KEY_DERIVATION 9
#define T8_OSCORE_SERVER_RESPONSE_SIMPLE_ACK 10
#define T9_OSCORE_CLIENT_SERVER_OBSERVE 11
#define T10_OSCORE_CLIENT_SERVER_AFTER_REBOOT 12
#define T100_INNER_OUTER_OPTION_SPLIT__NO_SPECIAL_OPTIONS 13
#define T101_INNER_OUTER_OPTION_SPLIT__WITH_OBSERVE_NOTIFICATION 14
#define T102_INNER_OUTER_OPTION_SPLIT__WITH_OBSERVE_REGISTRATION 15
#define T103_OSCORE_PKG_GENERATE__REQUEST_WITH_OBSERVE_REGISTRATION 16
#define T104_OSCORE_PKG_GENERATE__REQUEST_WITH_OBSERVE_NOTIFICATION 17
#define T105_INNER_OUTER_OPTION_SPLIT__TOO_MANY_OPTIONS 18
#define T106_OSCORE_OPTION_GENERATE_NO_PIV 19
#define T200_OPTIONS_SERIALIZE_DESERIALIZE 20
#define T201_COAP_SERIALIZE_DESERIALIZE 21
#define T202_OPTIONS_DESERIALIZE_CORNER_CASES 22
#define T300_OSCORE_OPTION_PARSER_NO_PIV 23
#define T301_OSCORE_OPTION_PARSER_WRONG_N 24
#define T302_OSCORE_OPTION_PARSER_NO_KID 25
#define T303_OPTIONS_REORDER 26
#define T400_IS_CLASS_E 27
#define T401_CACHE_ECHO_VAL 28
#define T402_ECHO_VAL_IS_FRESH 29
#define T500_OSCORE_CONTEXT_INIT_CORNER_CASES 30
#define T501_PIV2SSN 31
#define T502_SSN2PIV 32
#define T503_DERIVE_CORNER_CASE 33
#define T600_SERVER_REPLAY_INIT_TEST 34
#define T601_SERVER_REPLAY_REINIT_TEST 35
#define T602_SERVER_REPLAY_CHECK_AT_START_TEST 36
#define T603_SERVER_REPLAY_CHECK_IN_PROGRESS_TEST 37
#define T604_SERVER_REPLAY_INSERT_ZERO_TEST 38
#define T605_SERVER_REPLAY_INSERT_TEST 39
#define T606_SERVER_REPLAY_STANDARD_SCENARIO_TEST 40
#define T800_OSCORE_LATENCY_TEST 41
#define TEST_EDHOC_INITIATOR_X509_X5T_RFC9529 42
#define TEST_EDHOC_RESPONDER_X509_X5T_RFC9529 43
#define TEST_EDHOC_INITIATOR_STATIC_DH_KID_RFC9529 44
#define TEST_EDHOC_RESPONDER_STATIC_DH_KID_RFC9529 45
#define T_KID_ID_CRED2KID 46
#define T_KID_PLAINTEXT_SPLIT 47
#define T_KID_RETRIEVE_CRED 48
#define TEST_EDHOC_INITIATOR_EMPTY_C_R 49
#define TEST_EDHOC_RESPONDER_EMPTY_C_R 50
#define T_RETRIEVE_CRED_UNCOMPRESSED_G 51
#define T_ID_CRED_MAP_PLAINTEXT_SPLIT 52
#define T_ID_CRED_MAP_NESTING 53
#define T_MESSAGE_4_EAD 54
#define T_MESSAGE_3_LARGER_THAN_MESSAGE_2 55
#define T_MESSAGE_4_LARGER_THAN_MESSAGE_3 56
#define T_RETRIEVE_CALLBACK 57
#define T12_OSCORE_SERVER_REPLAY_MULTI_BYTE_PIV 58
#define T_ERROR_MESSAGE_ENCODING 59
#define T_ERROR_MESSAGE_EXCHANGE 60
#define TEST_EDHOC_RESPONDER_ERROR_MESSAGE 61
#define T_IDENTIFIER_ENCODING 62
#define T_EXPORTER_CONTEXT 63
#define T25_OSCORE_SERVER_UNKNOWN_COAP_VERSION 64
#define T26_OSCORE_EMPTY_MESSAGES 65
#define T13_OSCORE_LONG_IDS 66
#define T_SECURE_ZERO 67
#define T_MESSAGE_CDDL 68
#define T14_OSCORE_MASTER_SECRET_KEY_ID 69
#define T505_OSCORE_CONTEXT_DEINIT 70
#define T15_OSCORE_CLIENT_REFUSES_NESTED_OSCORE 79
#define T16_OSCORE_SERVER_REFUSES_NESTED_OSCORE 80
#define T17_OSCORE_LONG_ID_CONTEXT 81
#define T_EAD_1_ITEMS_SENT 71
#define T_EAD_1_CRITICAL_ITEM_NOT_DROPPED 72
#define T_EAD_NULL_CALLBACK 73
#define T_EAD_2_3_ITEMS 74
#define T_EAD_IGNORED_WITHOUT_ROOM 75
#define T_EAD_2_3_PADDING_WITHOUT_ROOM 76
#define T_EAD_BAD_OUTGOING 77
#define T_EAD_4_ITEMS 78
#define TEST_EDHOC_INITIATOR_STATIC_DH_KID_PSA_RFC9529 82
#define TEST_EDHOC_RESPONDER_STATIC_DH_KID_PSA_RFC9529 83
#define TEST_EPHEMERAL_DH_KEY_GEN_PSA 84
#define T_MSG1_PROCESS_C_R_AFTER_C_I 85
#define T_ERROR_MESSAGE_DOWNGRADE 86
#define T_MSG1_GEN_SUITES_I_LEN 87

// if this macro is defined all tests will be executed
 #define EXECUTE_ALL_TESTS

// in order to execute only a specific tes set this macro to a specific
// test macro and comment out EXECUTE_ALL_TESTS
#define EXECUTE_ONLY_TEST TEST_EDHOC_RESPONDER_X509_X5T_RFC9529

/**
 * @brief       This function allows to skip a given test if only one other test 
 *              needs to be executed.
 * 
 * @param test_name_macro 
 */
static void skip(int test_name_macro, void (*test_function)())
{
#if !defined EXECUTE_ALL_TESTS
	if (EXECUTE_ONLY_TEST == test_name_macro) {
		test_function();
	} else {
		ztest_test_skip();
	}
#else
	test_function();
#endif
}

ZTEST_SUITE(uoscore_uedhoc, NULL, NULL, NULL, NULL, NULL);

ZTEST(uoscore_uedhoc, test_edhoc_exporter)
{
	skip(TEST_EDHOC_EXPORTER, test_exporter);
};

ZTEST(uoscore_uedhoc, test_initiator_responder_interaction1)
{
	skip(TEST_INITIATOR_RESPONDER_INTERACTION1,
	     t_initiator_responder_interaction1);
};

ZTEST(uoscore_uedhoc, test_initiator_responder_interaction2)
{
	skip(TEST_INITIATOR_RESPONDER_INTERACTION2,
	     t_initiator_responder_interaction2);
};

ZTEST(uoscore_uedhoc, t1_oscore)
{
	skip(T1_OSCORE_CLIENT_REQUEST_RESPONSE,
	     t1_oscore_client_request_response);
}

ZTEST(uoscore_uedhoc, t2_oscore)
{
	skip(T2_OSCORE_SERVER_REQUEST_RESPONSE,
	     t2_oscore_server_request_response);
}

ZTEST(uoscore_uedhoc, t3_oscore)
{
	skip(T3_OSCORE_CLIENT_REQUEST, t3_oscore_client_request);
}

ZTEST(uoscore_uedhoc, t4_oscore)
{
	skip(T4_OSCORE_SERVER_KEY_DERIVATION, t4_oscore_server_key_derivation);
}

ZTEST(uoscore_uedhoc, t5_oscore)
{
	skip(T5_OSCORE_CLIENT_REQUEST, t5_oscore_client_request);
}

ZTEST(uoscore_uedhoc, t6_oscore)
{
	skip(T6_OSCORE_SERVER_KEY_DERIVATION, t6_oscore_server_key_derivation);
}

ZTEST(uoscore_uedhoc, t8_oscore)
{
	skip(T8_OSCORE_SERVER_RESPONSE_SIMPLE_ACK,
	     t8_oscore_server_response_simple_ack);
}

ZTEST(uoscore_uedhoc, t9_oscore)
{
	skip(T9_OSCORE_CLIENT_SERVER_OBSERVE, t9_oscore_client_server_observe);
}

ZTEST(uoscore_uedhoc, t10_oscore)
{
	skip(T10_OSCORE_CLIENT_SERVER_AFTER_REBOOT,
	     t10_oscore_client_server_after_reboot);
}

ZTEST(uoscore_uedhoc, t12_oscore)
{
	skip(T12_OSCORE_SERVER_REPLAY_MULTI_BYTE_PIV,
	     t12_oscore_server_replay_multi_byte_piv);
}

ZTEST(uoscore_uedhoc, t13_oscore_long_ids)
{
	skip(T13_OSCORE_LONG_IDS, t13_oscore_long_ids);
}

ZTEST(uoscore_uedhoc, t14_oscore_master_secret_key_id)
{
	skip(T14_OSCORE_MASTER_SECRET_KEY_ID, t14_oscore_master_secret_key_id);
}

ZTEST(uoscore_uedhoc, t15_oscore_client_refuses_nested_oscore)
{
	skip(T15_OSCORE_CLIENT_REFUSES_NESTED_OSCORE,
	     t15_oscore_client_refuses_nested_oscore);
}

ZTEST(uoscore_uedhoc, t16_oscore_server_refuses_nested_oscore)
{
	skip(T16_OSCORE_SERVER_REFUSES_NESTED_OSCORE,
	     t16_oscore_server_refuses_nested_oscore);
}

ZTEST(uoscore_uedhoc, t17_oscore_long_id_context)
{
	skip(T17_OSCORE_LONG_ID_CONTEXT, t17_oscore_long_id_context);
}

ZTEST(uoscore_uedhoc, t100_oscore)
{
	skip(T100_INNER_OUTER_OPTION_SPLIT__NO_SPECIAL_OPTIONS,
	     t100_inner_outer_option_split__no_special_options);
}

ZTEST(uoscore_uedhoc, t101_oscore)
{
	skip(T101_INNER_OUTER_OPTION_SPLIT__WITH_OBSERVE_NOTIFICATION,
	     t101_inner_outer_option_split__with_observe_notification);
}

ZTEST(uoscore_uedhoc, t102_oscore)
{
	skip(T102_INNER_OUTER_OPTION_SPLIT__WITH_OBSERVE_REGISTRATION,
	     t102_inner_outer_option_split__with_observe_registration);
}

ZTEST(uoscore_uedhoc, t103_oscore)
{
	skip(T103_OSCORE_PKG_GENERATE__REQUEST_WITH_OBSERVE_REGISTRATION,
	     t103_oscore_pkg_generate__request_with_observe_registration);
}

ZTEST(uoscore_uedhoc, t104_oscore)
{
	skip(T104_OSCORE_PKG_GENERATE__REQUEST_WITH_OBSERVE_NOTIFICATION,
	     t104_oscore_pkg_generate__request_with_observe_notification);
}

ZTEST(uoscore_uedhoc, t105_oscore)
{
	skip(T105_INNER_OUTER_OPTION_SPLIT__TOO_MANY_OPTIONS,
	     t105_inner_outer_option_split__too_many_options);
}

ZTEST(uoscore_uedhoc, t106_oscore)
{
	skip(T106_OSCORE_OPTION_GENERATE_NO_PIV,
	     t106_oscore_option_generate_no_piv);
}

ZTEST(uoscore_uedhoc, t200_oscore)
{
	skip(T200_OPTIONS_SERIALIZE_DESERIALIZE,
	     t200_options_serialize_deserialize);
}

ZTEST(uoscore_uedhoc, t201_oscore)
{
	skip(T201_COAP_SERIALIZE_DESERIALIZE, t201_coap_serialize_deserialize);
}

ZTEST(uoscore_uedhoc, t202_oscore)
{
	skip(T202_OPTIONS_DESERIALIZE_CORNER_CASES,
	     t202_options_deserialize_corner_cases);
}

ZTEST(uoscore_uedhoc, t300_oscore)
{
	skip(T300_OSCORE_OPTION_PARSER_NO_PIV,
	     t300_oscore_option_parser_no_piv);
}

ZTEST(uoscore_uedhoc, t301_oscore)
{
	skip(T301_OSCORE_OPTION_PARSER_WRONG_N,
	     t301_oscore_option_parser_wrong_n);
}

ZTEST(uoscore_uedhoc, t302_oscore)
{
	skip(T302_OSCORE_OPTION_PARSER_NO_KID,
	     t302_oscore_option_parser_no_kid);
}

ZTEST(uoscore_uedhoc, t303_oscore)
{
	skip(T303_OPTIONS_REORDER, t303_options_reorder);
}

ZTEST(uoscore_uedhoc, t400_oscore)
{
	skip(T400_IS_CLASS_E, t400_is_class_e);
}

ZTEST(uoscore_uedhoc, t401_oscore)
{
	skip(T401_CACHE_ECHO_VAL, t401_cache_echo_val);
}

ZTEST(uoscore_uedhoc, t402_oscore)
{
	skip(T402_ECHO_VAL_IS_FRESH, t402_echo_val_is_fresh);
}

ZTEST(uoscore_uedhoc, t500_oscore)
{
	skip(T500_OSCORE_CONTEXT_INIT_CORNER_CASES,
	     t500_oscore_context_init_corner_cases);
}

ZTEST(uoscore_uedhoc, t501_oscore)
{
	skip(T501_PIV2SSN, t501_piv2ssn);
}

ZTEST(uoscore_uedhoc, t502_oscore)
{
	skip(T502_SSN2PIV, t502_ssn2piv);
}

ZTEST(uoscore_uedhoc, t503_oscore)
{
	skip(T503_DERIVE_CORNER_CASE, t503_derive_corner_case);
}

ZTEST(uoscore_uedhoc, t505_oscore)
{
	skip(T505_OSCORE_CONTEXT_DEINIT, t505_oscore_context_deinit);
}

ZTEST(uoscore_uedhoc, t600_oscore)
{
	skip(T600_SERVER_REPLAY_INIT_TEST, t600_server_replay_init_test);
}

ZTEST(uoscore_uedhoc, t601_oscore)
{
	skip(T601_SERVER_REPLAY_REINIT_TEST, t601_server_replay_reinit_test);
}

ZTEST(uoscore_uedhoc, t602_oscore)
{
	skip(T602_SERVER_REPLAY_CHECK_AT_START_TEST,
	     t602_server_replay_check_at_start_test);
}

ZTEST(uoscore_uedhoc, t603_oscore)
{
	skip(T603_SERVER_REPLAY_CHECK_IN_PROGRESS_TEST,
	     t603_server_replay_check_in_progress_test);
}

ZTEST(uoscore_uedhoc, t604_oscore)
{
	skip(T604_SERVER_REPLAY_INSERT_ZERO_TEST,
	     t604_server_replay_insert_zero_test);
}

ZTEST(uoscore_uedhoc, t605_oscore)
{
	skip(T605_SERVER_REPLAY_INSERT_TEST, t605_server_replay_insert_test);
}

ZTEST(uoscore_uedhoc, t606_oscore)
{
	skip(T606_SERVER_REPLAY_STANDARD_SCENARIO_TEST,
	     t606_server_replay_standard_scenario_test);
}

ZTEST(uoscore_uedhoc, test_edhoc_initiator_x509_x5t_rfc9529)
{
	skip(TEST_EDHOC_INITIATOR_X509_X5T_RFC9529,
	     test_edhoc_initiator_x509_x5t_rfc9529);
}

ZTEST(uoscore_uedhoc, test_edhoc_responder_x509_x5t_rfc9529)
{
	skip(TEST_EDHOC_RESPONDER_X509_X5T_RFC9529,
	     test_edhoc_responder_x509_x5t_rfc9529);
}

ZTEST(uoscore_uedhoc, test_edhoc_initiator_static_dh_kid_rfc9529)
{
	skip(TEST_EDHOC_INITIATOR_STATIC_DH_KID_RFC9529,
	     test_edhoc_initiator_static_dh_kid_rfc9529);
}

ZTEST(uoscore_uedhoc, test_edhoc_responder_static_dh_kid_rfc9529)
{
	skip(TEST_EDHOC_RESPONDER_STATIC_DH_KID_RFC9529,
	     test_edhoc_responder_static_dh_kid_rfc9529);
}

ZTEST(uoscore_uedhoc, test_edhoc_initiator_static_dh_kid_psa_rfc9529)
{
	skip(TEST_EDHOC_INITIATOR_STATIC_DH_KID_PSA_RFC9529,
	     test_edhoc_initiator_static_dh_kid_psa_rfc9529);
}

ZTEST(uoscore_uedhoc, test_edhoc_responder_static_dh_kid_psa_rfc9529)
{
	skip(TEST_EDHOC_RESPONDER_STATIC_DH_KID_PSA_RFC9529,
	     test_edhoc_responder_static_dh_kid_psa_rfc9529);
}

ZTEST(uoscore_uedhoc, test_ephemeral_dh_key_gen_psa)
{
	skip(TEST_EPHEMERAL_DH_KEY_GEN_PSA, test_ephemeral_dh_key_gen_psa);
}

ZTEST(uoscore_uedhoc, test_edhoc_initiator_empty_c_r)
{
	skip(TEST_EDHOC_INITIATOR_EMPTY_C_R, test_edhoc_initiator_empty_c_r);
}

ZTEST(uoscore_uedhoc, test_edhoc_responder_empty_c_r)
{
	skip(TEST_EDHOC_RESPONDER_EMPTY_C_R, test_edhoc_responder_empty_c_r);
}

ZTEST(uoscore_uedhoc, t_kid_id_cred2kid)
{
	skip(T_KID_ID_CRED2KID, t_kid_id_cred2kid);
}

ZTEST(uoscore_uedhoc, t_kid_plaintext_split)
{
	skip(T_KID_PLAINTEXT_SPLIT, t_kid_plaintext_split);
}

ZTEST(uoscore_uedhoc, t_kid_retrieve_cred)
{
	skip(T_KID_RETRIEVE_CRED, t_kid_retrieve_cred);
}

ZTEST(uoscore_uedhoc, t_retrieve_cred_uncompressed_g)
{
	skip(T_RETRIEVE_CRED_UNCOMPRESSED_G, t_retrieve_cred_uncompressed_g);
}

ZTEST(uoscore_uedhoc, t_secure_zero)
{
	skip(T_SECURE_ZERO, t_secure_zero);
}  
  
ZTEST(uoscore_uedhoc, t_message_cddl)
{
	skip(T_MESSAGE_CDDL, t_message_cddl);
}

ZTEST(uoscore_uedhoc, t_id_cred_map_plaintext_split)
{
	skip(T_ID_CRED_MAP_PLAINTEXT_SPLIT, t_id_cred_map_plaintext_split);
}

ZTEST(uoscore_uedhoc, t_id_cred_map_nesting)
{
	skip(T_ID_CRED_MAP_NESTING, t_id_cred_map_nesting);
}  
  
ZTEST(uoscore_uedhoc, t_message_4_ead)
{
	skip(T_MESSAGE_4_EAD, t_message_4_ead);
}

ZTEST(uoscore_uedhoc, t_message_3_larger_than_message_2)
{
	skip(T_MESSAGE_3_LARGER_THAN_MESSAGE_2,
	     t_message_3_larger_than_message_2);
}

ZTEST(uoscore_uedhoc, t_error_message_encoding)
{
	skip(T_ERROR_MESSAGE_ENCODING, t_error_message_encoding);
}

ZTEST(uoscore_uedhoc, t_error_message_exchange)
{
	skip(T_ERROR_MESSAGE_EXCHANGE, t_error_message_exchange);
}

ZTEST(uoscore_uedhoc, t_error_message_downgrade)
{
	skip(T_ERROR_MESSAGE_DOWNGRADE, t_error_message_downgrade);
}

ZTEST(uoscore_uedhoc, t_msg1_gen_suites_i_len)
{
	skip(T_MSG1_GEN_SUITES_I_LEN, t_msg1_gen_suites_i_len);
}

ZTEST(uoscore_uedhoc, t_msg1_process_c_r_after_c_i)
{
	skip(T_MSG1_PROCESS_C_R_AFTER_C_I, t_msg1_process_c_r_after_c_i);
}

ZTEST(uoscore_uedhoc, test_edhoc_responder_error_message)
{
	skip(TEST_EDHOC_RESPONDER_ERROR_MESSAGE,
	     test_edhoc_responder_error_message);
}
  
#ifdef MESSAGE_4
ZTEST(uoscore_uedhoc, t_message_4_larger_than_message_3)
{
	skip(T_MESSAGE_4_LARGER_THAN_MESSAGE_3,
	     t_message_4_larger_than_message_3);
}
#endif

ZTEST(uoscore_uedhoc, t_identifier_encoding)
{
	skip(T_IDENTIFIER_ENCODING, t_identifier_encoding);
}  
  
ZTEST(uoscore_uedhoc, t_exporter_context)
{
	skip(T_EXPORTER_CONTEXT, t_exporter_context);
}  
  
ZTEST(uoscore_uedhoc, t25_oscore_server_unknown_coap_version)
{
	skip(T25_OSCORE_SERVER_UNKNOWN_COAP_VERSION, t25_oscore_server_unknown_coap_version);
}

ZTEST(uoscore_uedhoc, t26_oscore_empty_messages)
{
	skip(T26_OSCORE_EMPTY_MESSAGES, t26_oscore_empty_messages);
}  
  
ZTEST(uoscore_uedhoc, t_retrieve_callback)
{
	skip(T_RETRIEVE_CALLBACK, t_retrieve_callback);
}

ZTEST(uoscore_uedhoc, t_ead_1_items_sent)
{
	skip(T_EAD_1_ITEMS_SENT, t_ead_1_items_sent);
}

ZTEST(uoscore_uedhoc, t_ead_1_critical_item_not_dropped)
{
	skip(T_EAD_1_CRITICAL_ITEM_NOT_DROPPED,
	     t_ead_1_critical_item_not_dropped);
}

ZTEST(uoscore_uedhoc, t_ead_null_callback)
{
	skip(T_EAD_NULL_CALLBACK, t_ead_null_callback);
}

ZTEST(uoscore_uedhoc, t_ead_2_3_items)
{
	skip(T_EAD_2_3_ITEMS, t_ead_2_3_items);
}

ZTEST(uoscore_uedhoc, t_ead_ignored_without_room)
{
	skip(T_EAD_IGNORED_WITHOUT_ROOM, t_ead_ignored_without_room);
}

ZTEST(uoscore_uedhoc, t_ead_2_3_padding_without_room)
{
	skip(T_EAD_2_3_PADDING_WITHOUT_ROOM, t_ead_2_3_padding_without_room);
}

ZTEST(uoscore_uedhoc, t_ead_bad_outgoing)
{
	skip(T_EAD_BAD_OUTGOING, t_ead_bad_outgoing);
}

#ifdef MESSAGE_4
ZTEST(uoscore_uedhoc, t_ead_4_items)
{
	skip(T_EAD_4_ITEMS, t_ead_4_items);
}
#endif

/*
 * In order to measure the latency of coap2oscore, oscore2coap, 
 * edhoc_responder_run, edhoc_initiator_run you need one of the supported boards 
 * by Zephyr OS, see https://docs.zephyrproject.org/latest/boards/index.html
 * Make sure that MEASURE_LATENCY_ON is enabled in CMakeLists.txt
 * Build flash the test project for your board e.g.,
 * west build -b=nrf9160dk/nrf9160; west flash.
 * make also sure that DEBUG_PRINT is disabled
 */
#ifdef MEASURE_LATENCY_ON
ZTEST(uoscore_uedhoc, t800_oscore)
{
	skip(T800_OSCORE_LATENCY_TEST, t800_oscore_latency_test);
}
#endif /*MEASURE_LATENCY_ON*/
