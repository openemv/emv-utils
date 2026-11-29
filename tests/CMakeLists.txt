##############################################################################
# Copyright 2021-2026 Leon Lynch
#
# This file is licensed under the terms of the LGPL v2.1 license.
# See LICENSE file.
##############################################################################

if (BUILD_TESTING)
	add_library(emv_cardreader_emul OBJECT EXCLUDE_FROM_ALL emv_cardreader_emul.c)

	add_executable(emv_debug_test emv_debug_test.c)
	target_link_libraries(emv_debug_test PRIVATE print_helpers emv)
	add_test(emv_debug_test emv_debug_test)
	string(CONCAT emv_debug_test_regex
		"\\[APP\\] asdf=1337[\r\n]"
		"\\[APP\\] tests/emv_debug_test\.c\\[46\\]: This is a trace message: DEADBEEF[\r\n]"
	)
	set_tests_properties(emv_debug_test
		PROPERTIES
			PASS_REGULAR_EXPRESSION ${emv_debug_test_regex}
	)

	add_executable(iso14443_ats_parse_test iso14443_ats_parse_test.c)
	target_link_libraries(iso14443_ats_parse_test PRIVATE iso14443)
	add_test(iso14443_ats_parse_test iso14443_ats_parse_test)

	add_executable(iso14443_atqb_parse_test iso14443_atqb_parse_test.c)
	target_link_libraries(iso14443_atqb_parse_test PRIVATE iso14443)
	add_test(iso14443_atqb_parse_test iso14443_atqb_parse_test)

	add_executable(emv_atr_parse_test emv_atr_parse_test.c)
	target_link_libraries(emv_atr_parse_test PRIVATE print_helpers emv)
	add_test(emv_atr_parse_test emv_atr_parse_test)

	add_executable(emv_ats_parse_test emv_ats_parse_test.c)
	target_link_libraries(emv_ats_parse_test PRIVATE print_helpers emv)
	add_test(emv_ats_parse_test emv_ats_parse_test)

	add_executable(emv_atqb_parse_test emv_atqb_parse_test.c)
	target_link_libraries(emv_atqb_parse_test PRIVATE print_helpers emv)
	add_test(emv_atqb_parse_test emv_atqb_parse_test)

	add_executable(emv_ttl_tpdu_test emv_ttl_tpdu_test.c)
	target_link_libraries(emv_ttl_tpdu_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_ttl_tpdu_test emv_ttl_tpdu_test)

	add_executable(emv_ttl_pcsc_test emv_ttl_pcsc_test.c)
	target_link_libraries(emv_ttl_pcsc_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_ttl_pcsc_test emv_ttl_pcsc_test)

	add_executable(emv_str_parse_test emv_str_parse_test.c)
	target_link_libraries(emv_str_parse_test PRIVATE print_helpers emv_strings)
	add_test(emv_str_parse_test emv_str_parse_test)

	add_executable(emv_aid_info_test emv_aid_info_test.c)
	target_link_libraries(emv_aid_info_test PRIVATE emv)
	add_test(emv_aid_info_test emv_aid_info_test)

	add_executable(emv_cvmlist_test emv_cvmlist_test.c)
	target_link_libraries(emv_cvmlist_test PRIVATE emv)
	add_test(emv_cvmlist_test emv_cvmlist_test)

	add_executable(emv_dol_test emv_dol_test.c)
	target_link_libraries(emv_dol_test PRIVATE print_helpers emv)
	add_test(emv_dol_test emv_dol_test)

	add_executable(emv_capk_test emv_capk_test.c)
	target_link_libraries(emv_capk_test PRIVATE print_helpers emv)
	add_test(emv_capk_test emv_capk_test)

	if(BUILD_EMV_CONFIG_XML)
		add_executable(emv_config_xml_test emv_config_xml_test.c)
		target_link_libraries(emv_config_xml_test PRIVATE print_helpers emv)
		add_test(emv_config_xml_test emv_config_xml_test)
	endif()

	add_executable(emv_rsa_test emv_rsa_test.c)
	target_link_libraries(emv_rsa_test PRIVATE print_helpers emv)
	add_test(emv_rsa_test emv_rsa_test)

	add_executable(emv_rsa_cda_test emv_rsa_cda_test.c)
	target_link_libraries(emv_rsa_cda_test PRIVATE print_helpers emv)
	add_test(emv_rsa_cda_test emv_rsa_cda_test)

	add_executable(emv_oda_apply_fdda_test emv_oda_apply_fdda_test.c)
	target_link_libraries(emv_oda_apply_fdda_test PRIVATE print_helpers emv)
	add_test(emv_oda_apply_fdda_test emv_oda_apply_fdda_test)

	add_executable(emv_date_test emv_date_test.c)
	target_link_libraries(emv_date_test PRIVATE emv)
	add_test(emv_date_test emv_date_test)

	add_executable(emv_ctx_prepare_txn_test emv_ctx_prepare_txn_test.c)
	target_link_libraries(emv_ctx_prepare_txn_test PRIVATE print_helpers emv)
	add_test(emv_ctx_prepare_txn_test emv_ctx_prepare_txn_test)

	add_executable(emv_build_candidate_list_test emv_build_candidate_list_test.c)
	target_link_libraries(emv_build_candidate_list_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_build_candidate_list_test emv_build_candidate_list_test)

	add_executable(emv_select_application_test emv_select_application_test.c)
	target_link_libraries(emv_select_application_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_select_application_test emv_select_application_test)

	add_executable(emv_initiate_application_processing_test emv_initiate_application_processing_test.c)
	target_link_libraries(emv_initiate_application_processing_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_initiate_application_processing_test emv_initiate_application_processing_test)

	add_executable(emv_read_application_data_test emv_read_application_data_test.c)
	target_link_libraries(emv_read_application_data_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_read_application_data_test emv_read_application_data_test)

	add_executable(emv_processing_restrictions_test emv_processing_restrictions_test.c)
	target_link_libraries(emv_processing_restrictions_test PRIVATE print_helpers emv)
	add_test(emv_processing_restrictions_test emv_processing_restrictions_test)

	add_executable(emv_terminal_risk_management_test emv_terminal_risk_management_test.c)
	target_link_libraries(emv_terminal_risk_management_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_terminal_risk_management_test emv_terminal_risk_management_test)

	add_executable(emv_card_action_analysis_test emv_card_action_analysis_test.c)
	target_link_libraries(emv_card_action_analysis_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_card_action_analysis_test emv_card_action_analysis_test)

	add_executable(emv_online_processing_test emv_online_processing_test.c)
	target_link_libraries(emv_online_processing_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_online_processing_test emv_online_processing_test)

	add_executable(emv_completion_test emv_completion_test.c)
	target_link_libraries(emv_completion_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_completion_test emv_completion_test)

	add_executable(emv_ep_preprocess_test emv_ep_preprocess_test.c)
	target_link_libraries(emv_ep_preprocess_test PRIVATE print_helpers emv)
	add_test(emv_ep_preprocess_test emv_ep_preprocess_test)

	add_executable(emv_ep_build_candidate_list_test emv_ep_build_candidate_list_test.c)
	target_link_libraries(emv_ep_build_candidate_list_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_ep_build_candidate_list_test emv_ep_build_candidate_list_test)

	add_executable(emv_ep_select_application_test emv_ep_select_application_test.c)
	target_link_libraries(emv_ep_select_application_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_ep_select_application_test emv_ep_select_application_test)

	add_executable(emv_ep_create_common_kernel_data_test emv_ep_create_common_kernel_data_test.c)
	target_link_libraries(emv_ep_create_common_kernel_data_test PRIVATE print_helpers emv)
	add_test(emv_ep_create_common_kernel_data_test emv_ep_create_common_kernel_data_test)

	add_executable(emv_c2_initiate_kernel_processing_test emv_c2_initiate_kernel_processing_test.c)
	target_link_libraries(emv_c2_initiate_kernel_processing_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_c2_initiate_kernel_processing_test emv_c2_initiate_kernel_processing_test)

	add_executable(emv_c3_initiate_kernel_processing_test emv_c3_initiate_kernel_processing_test.c)
	target_link_libraries(emv_c3_initiate_kernel_processing_test PRIVATE emv_cardreader_emul print_helpers emv)
	add_test(emv_c3_initiate_kernel_processing_test emv_c3_initiate_kernel_processing_test)

	add_executable(emv_c3_card_action_analysis_test emv_c3_card_action_analysis_test.c)
	target_link_libraries(emv_c3_card_action_analysis_test PRIVATE print_helpers emv)
	add_test(emv_c3_card_action_analysis_test emv_c3_card_action_analysis_test)

	add_executable(emv_c3_processing_restrictions_test emv_c3_processing_restrictions_test.c)
	target_link_libraries(emv_c3_processing_restrictions_test PRIVATE print_helpers emv)
	add_test(emv_c3_processing_restrictions_test emv_c3_processing_restrictions_test)

	add_executable(emv_c3_offline_data_authentication_test emv_c3_offline_data_authentication_test.c)
	target_link_libraries(emv_c3_offline_data_authentication_test PRIVATE print_helpers emv)
	add_test(emv_c3_offline_data_authentication_test emv_c3_offline_data_authentication_test)

	add_executable(emv_c3_offline_completion_test emv_c3_offline_completion_test.c)
	target_link_libraries(emv_c3_offline_completion_test PRIVATE print_helpers emv)
	add_test(emv_c3_offline_completion_test emv_c3_offline_completion_test)

	add_executable(iso8825_oid_encode_test iso8825_oid_encode_test.c)
	target_link_libraries(iso8825_oid_encode_test PRIVATE iso8825 print_helpers)
	add_test(iso8825_oid_encode_test iso8825_oid_encode_test)

	add_executable(iso8825_ber_encode_test iso8825_ber_encode_test.c)
	target_link_libraries(iso8825_ber_encode_test PRIVATE iso8825 print_helpers)
	add_test(iso8825_ber_encode_test iso8825_ber_encode_test)

	add_executable(emv_tlv_encode_test emv_tlv_encode_test.c)
	target_link_libraries(emv_tlv_encode_test PRIVATE print_helpers emv)
	add_test(emv_tlv_encode_test emv_tlv_encode_test)

	add_executable(emv_txn_record_encode_test emv_txn_record_encode_test.c)
	target_link_libraries(emv_txn_record_encode_test PRIVATE print_helpers emv)
	add_test(emv_txn_record_encode_test emv_txn_record_encode_test)

	add_executable(isocodes_test isocodes_test.c)
	find_package(Intl)
	if(Intl_FOUND)
		target_compile_definitions(isocodes_test PRIVATE HAVE_LIBINTL_H)
		if(NOT Intl_IS_BUILT_IN)
			target_include_directories(isocodes_test PRIVATE ${Intl_INCLUDE_DIRS})
			target_link_libraries(isocodes_test PRIVATE ${Intl_LIBRARIES})
		endif()
	endif()
	target_link_libraries(isocodes_test PRIVATE emv_strings)
	add_test(isocodes_test isocodes_test)

	add_executable(mcc_test mcc_test.c)
	target_include_directories(mcc_test PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/../src/) # For generated headers
	target_link_libraries(mcc_test PRIVATE emv_strings)
	add_test(mcc_test mcc_test)

	add_executable(iso8859_test iso8859_test.c)
	if(ISO8859_IMPL STREQUAL "simple")
		target_compile_definitions(iso8859_test PRIVATE ISO8859_SIMPLE)
	endif()
	target_link_libraries(iso8859_test PRIVATE iso8859)
	add_test(iso8859_test iso8859_test)

	if(TARGET socket_helpers)
		add_executable(socket_helpers_test socket_helpers_test.c)
		target_link_libraries(socket_helpers_test PRIVATE socket_helpers)
		add_test(socket_helpers_test socket_helpers_test)
	endif()

	if(WIN32)
		# Ensure that tests can find required DLLs (if any)
		# Assume that the PATH already contains the compiler runtime DLLs
		set(EMVUTILS_TEST_PATH "${CMAKE_CURRENT_BINARY_DIR}/../src/;$ENV{PATH}")
		cmake_path(NATIVE_PATH EMVUTILS_TEST_PATH NORMALIZE EMVUTILS_TEST_PATH)
		get_property(EMVUTILS_TEST_TARGETS DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR} PROPERTY TESTS)
		set_property(TEST ${EMVUTILS_TEST_TARGETS}
			PROPERTY
				ENVIRONMENT "PATH=${EMVUTILS_TEST_PATH}"
		)
	endif()
endif()
