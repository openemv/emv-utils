/**
 * @file emv_c3_processing_restrictions_test.c
 * @brief Unit tests for EMV contactless kernel C-3 Processing Restrictions
 *
 * Copyright 2026 Leon Lynch
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this program. If not, see
 * <https://www.gnu.org/licenses/>.
 */

#include "emv.h"
#include "emv_c3.h"
#include "emv_tlv.h"
#include "emv_tags.h"
#include "emv_fields.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

// For debug output
#include "emv_debug.h"
#include "print_helpers.h"

// Terminal Country Code: Netherlands (528)
static const uint8_t test_term_country_code[] = { 0x05, 0x28 };

// Transaction Date: 2026-11-26
static const uint8_t test_txn_date[] = { 0x26, 0x11, 0x26 };

// Additional Terminal Capabilities: Cash, goods, services, cashback
static const uint8_t test_addl_term_caps[] = {
	EMV_ADDL_TERM_CAPS_TXN_TYPE_CASH |
	EMV_ADDL_TERM_CAPS_TXN_TYPE_GOODS |
	EMV_ADDL_TERM_CAPS_TXN_TYPE_SERVICES |
	EMV_ADDL_TERM_CAPS_TXN_TYPE_CASHBACK,
	0x00, 0x00, 0x00, 0x00
};

// Additional Terminal Capabilities: Goods, services
static const uint8_t test_addl_term_caps_no_cash[] = {
	EMV_ADDL_TERM_CAPS_TXN_TYPE_GOODS |
	EMV_ADDL_TERM_CAPS_TXN_TYPE_SERVICES,
	0x00, 0x00, 0x00, 0x00
};

struct test_t {
	const char* name;

	struct emv_tlv_t* icc_data;

	uint8_t txn_type;
	const uint8_t* addl_term_caps;

	int expected_result;
	bool expected_online_required;
	bool expected_decline_required;
};

static const struct test_t test[] = {
	{
		.name = "TC; application not expired",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_TC }, 0 }}, NULL },
			{ {{ EMV_TAG_5F24_APPLICATION_EXPIRATION_DATE, 3, (uint8_t[]){ 0x30, 0x12, 0x31 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_GOODS_AND_SERVICES,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "TC; application expired; no CTQ",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_TC }, 0 }}, NULL },
			{ {{ EMV_TAG_5F24_APPLICATION_EXPIRATION_DATE, 3, (uint8_t[]){ 0x25, 0x12, 0x31 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_GOODS_AND_SERVICES,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "TC; application expired; CTQ online if application expired",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_TC }, 0 }}, NULL },
			{ {{ EMV_TAG_5F24_APPLICATION_EXPIRATION_DATE, 3, (uint8_t[]){ 0x25, 0x12, 0x31 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_ONLINE_IF_APPLICATION_EXPIRED, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_GOODS_AND_SERVICES,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = true,
		.expected_decline_required = false,
	},

	{
		.name = "TC; application expired; CTQ without online if application expired",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_TC }, 0 }}, NULL },
			{ {{ EMV_TAG_5F24_APPLICATION_EXPIRATION_DATE, 3, (uint8_t[]){ 0x25, 0x12, 0x31 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_ONLINE_IF_ODA_FAILED, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_GOODS_AND_SERVICES,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "TC; no application expiration date",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_TC }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_GOODS_AND_SERVICES,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "ARQC; application expired",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_5F24_APPLICATION_EXPIRATION_DATE, 3, (uint8_t[]){ 0x25, 0x12, 0x31 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_GOODS_AND_SERVICES,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "No CID; application expired",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_5F24_APPLICATION_EXPIRATION_DATE, 3, (uint8_t[]){ 0x25, 0x12, 0x31 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_GOODS_AND_SERVICES,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "Domestic cash; AUC allows domestic cash",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_9F07_APPLICATION_USAGE_CONTROL, 2, (uint8_t[]){ EMV_AUC_DOMESTIC_CASH, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_5F28_ISSUER_COUNTRY_CODE, 2, (uint8_t[]){ 0x05, 0x28 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASH,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "International cash; AUC allows only domestic cash; CTQ switch interface for cash",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_9F07_APPLICATION_USAGE_CONTROL, 2, (uint8_t[]){ EMV_AUC_DOMESTIC_CASH, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_5F28_ISSUER_COUNTRY_CODE, 2, (uint8_t[]){ 0x02, 0x76 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_SWITCH_INTERFACE_IF_CASH, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASH,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = EMV_OUTCOME_TRY_ANOTHER_INTERFACE,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "International cash; AUC allows only domestic cash; no CTQ",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_9F07_APPLICATION_USAGE_CONTROL, 2, (uint8_t[]){ EMV_AUC_DOMESTIC_CASH, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_5F28_ISSUER_COUNTRY_CODE, 2, (uint8_t[]){ 0x02, 0x76 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASH,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "Cash; no AUC",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_5F28_ISSUER_COUNTRY_CODE, 2, (uint8_t[]){ 0x05, 0x28 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASH,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "Cash; no issuer country code",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_9F07_APPLICATION_USAGE_CONTROL, 2, (uint8_t[]){ EMV_AUC_DOMESTIC_CASH | EMV_AUC_INTERNATIONAL_CASH, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASH,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "Cash; reader does not support cash",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_9F07_APPLICATION_USAGE_CONTROL, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_5F28_ISSUER_COUNTRY_CODE, 2, (uint8_t[]){ 0x05, 0x28 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASH,
		.addl_term_caps = test_addl_term_caps_no_cash,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "International cashback; AUC allows international cashback",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_9F07_APPLICATION_USAGE_CONTROL, 2, (uint8_t[]){ 0x00, EMV_AUC_INTERNATIONAL_CASHBACK }, 0 }}, NULL },
			{ {{ EMV_TAG_5F28_ISSUER_COUNTRY_CODE, 2, (uint8_t[]){ 0x02, 0x76 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASHBACK,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "Domestic cashback; AUC allows only international cashback; CTQ switch interface for cashback",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_9F07_APPLICATION_USAGE_CONTROL, 2, (uint8_t[]){ 0x00, EMV_AUC_INTERNATIONAL_CASHBACK }, 0 }}, NULL },
			{ {{ EMV_TAG_5F28_ISSUER_COUNTRY_CODE, 2, (uint8_t[]){ 0x05, 0x28 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_SWITCH_INTERFACE_IF_CASHBACK, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASHBACK,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = EMV_OUTCOME_TRY_ANOTHER_INTERFACE,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "Domestic cashback; AUC allows only international cashback; CTQ switch interface for cash",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_9F07_APPLICATION_USAGE_CONTROL, 2, (uint8_t[]){ 0x00, EMV_AUC_INTERNATIONAL_CASHBACK }, 0 }}, NULL },
			{ {{ EMV_TAG_5F28_ISSUER_COUNTRY_CODE, 2, (uint8_t[]){ 0x05, 0x28 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_SWITCH_INTERFACE_IF_CASH, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASHBACK,
		.addl_term_caps = test_addl_term_caps,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "Cashback; reader does not support cashback",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC }, 0 }}, NULL },
			{ {{ EMV_TAG_9F07_APPLICATION_USAGE_CONTROL, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_5F28_ISSUER_COUNTRY_CODE, 2, (uint8_t[]){ 0x05, 0x28 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_CASHBACK,
		.addl_term_caps = test_addl_term_caps_no_cash,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "No Additional Terminal Capabilities",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA, 1, (uint8_t[]){ EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_TC }, 0 }}, NULL },
			{ {{ EMV_TAG_5F24_APPLICATION_EXPIRATION_DATE, 3, (uint8_t[]){ 0x30, 0x12, 0x31 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.txn_type = EMV_TRANSACTION_TYPE_GOODS_AND_SERVICES,
		.addl_term_caps = NULL,

		.expected_result = EMV_ERROR_INVALID_CONFIG,
		.expected_online_required = false,
		.expected_decline_required = false,
	},
};

static int append_tlv_list(
	const struct emv_tlv_t* tlv_array,
	struct emv_tlv_list_t* list
)
{
	int r;

	while (tlv_array && tlv_array->tag) {
		r = emv_tlv_list_push(list, tlv_array->tag, tlv_array->length, tlv_array->value, 0);
		if (r) {
			return r;
		}

		++tlv_array;
	}

	return 0;
}

int main(void)
{
	int r;
	struct emv_ctx_t emv;

	r = emv_debug_init(
		EMV_DEBUG_SOURCE_ALL,
		EMV_DEBUG_LEVEL_CARD,
		&print_emv_debug
	);
	if (r) {
		printf("Failed to initialise EMV debugging\n");
		return 1;
	}

	// Ensure that the exit path is safe if emv_ctx_init() fails
	memset(&emv, 0, sizeof(emv));

	for (size_t i = 0; i < sizeof(test) / sizeof(test[0]); ++i) {
		bool online_required = false;
		bool decline_required = false;

		printf("Test %zu (%s)...\n", i + 1, test[i].name);

		// Prepare EMV context for current test
		r = emv_ctx_init(&emv, NULL);
		if (r) {
			fprintf(stderr, "emv_ctx_init() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}
		r = emv_tlv_list_push(&emv.config.data, EMV_TAG_9F1A_TERMINAL_COUNTRY_CODE, sizeof(test_term_country_code), test_term_country_code, 0);
		if (r) {
			fprintf(stderr, "emv_tlv_list_push() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}
		if (test[i].addl_term_caps) {
			r = emv_tlv_list_push(&emv.config.data, EMV_TAG_9F40_ADDITIONAL_TERMINAL_CAPABILITIES, 5, test[i].addl_term_caps, 0);
			if (r) {
				fprintf(stderr, "emv_tlv_list_push() failed; r=%d\n", r);
				r = 1;
				goto exit;
			}
		}
		r = emv_tlv_list_push(&emv.params, EMV_TAG_9A_TRANSACTION_DATE, sizeof(test_txn_date), test_txn_date, 0);
		if (r) {
			fprintf(stderr, "emv_tlv_list_push() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}
		r = emv_tlv_list_push(&emv.params, EMV_TAG_9C_TRANSACTION_TYPE, 1, &test[i].txn_type, 0);
		if (r) {
			fprintf(stderr, "emv_tlv_list_push() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}
		r = append_tlv_list(test[i].icc_data, &emv.icc);
		if (r) {
			fprintf(stderr, "append_tlv_list() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}
		print_emv_tlv_list(&emv.icc);

		// Test processing restrictions...
		r = emv_c3_processing_restrictions(&emv, &online_required, &decline_required);
		if (r != test[i].expected_result) {
			fprintf(stderr, "Unexpected emv_c3_processing_restrictions() result; error %d: %s\n", r, r < 0 ? emv_error_get_string(r) : emv_outcome_get_string(r));
			r = 1;
			goto exit;
		}
		if (online_required != test[i].expected_online_required ||
			decline_required != test[i].expected_decline_required
		) {
			fprintf(stderr, "Unexpected indicators; online_required=%d, decline_required=%d\n", online_required, decline_required);
			r = 1;
			goto exit;
		}

		r = emv_ctx_clear(&emv);
		if (r) {
			fprintf(stderr, "emv_ctx_clear() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}

		printf("Passed!\n\n");
	}

	// Success
	printf("Success!\n");
	r = 0;
	goto exit;

exit:
	emv_ctx_clear(&emv);

	return r;
}
