/**
 * @file emv_c3_offline_data_authentication_test.c
 * @brief Unit tests for EMV contactless kernel C-3 Offline Data Authentication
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
#include "emv_oda.h"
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

// Visa Credit/Debit
static const uint8_t test_aid[] = { 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10 };

static const uint8_t test_un[] = { 0x12, 0x34, 0x56, 0x78 };

// Application File Locator with one record for offline data authentication
static const uint8_t test_afl[] = { 0x08, 0x01, 0x01, 0x01 };

// Terminal Transaction Qualifiers: EMV mode supported
static const uint8_t test_ttq[] = { EMV_TTQ_EMV_MODE_SUPPORTED, 0x00, 0x00, 0x00 };

// Terminal Transaction Qualifiers: EMV mode supported, offline-only reader
static const uint8_t test_ttq_offline_only[] = { EMV_TTQ_EMV_MODE_SUPPORTED | EMV_TTQ_OFFLINE_ONLY_READER, 0x00, 0x00, 0x00 };

// Terminal Transaction Qualifiers: EMV mode supported, EMV contact chip supported
static const uint8_t test_ttq_contact[] = { EMV_TTQ_EMV_MODE_SUPPORTED | EMV_TTQ_EMV_CONTACT_SUPPORTED, 0x00, 0x00, 0x00 };

// Terminal Transaction Qualifiers: EMV mode supported, EMV contact chip supported, offline-only reader
static const uint8_t test_ttq_offline_only_contact[] = { EMV_TTQ_EMV_MODE_SUPPORTED | EMV_TTQ_EMV_CONTACT_SUPPORTED | EMV_TTQ_OFFLINE_ONLY_READER, 0x00, 0x00, 0x00 };

struct test_t {
	const char* name;

	struct emv_tlv_t* icc_data;

	const uint8_t* ttq;
	bool online_required;
	bool decline_required;

	int expected_result;
	bool expected_online_required;
	bool expected_decline_required;
};

static const struct test_t test[] = {
	{
		.name = "Online required by reader",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = test_ttq,
		.online_required = true,
		.decline_required = false,

		.expected_result = 0,
		.expected_online_required = true,
		.expected_decline_required = false,
	},

	{
		.name = "Decline required by reader",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = test_ttq,
		.online_required = false,
		.decline_required = true,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "fDDA failed; no CTQ",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = test_ttq_contact,
		.online_required = false,
		.decline_required = false,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "fDDA failed; CTQ online if ODA fails",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_ONLINE_IF_ODA_FAILED, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = test_ttq,
		.online_required = false,
		.decline_required = false,

		.expected_result = 0,
		.expected_online_required = true,
		.expected_decline_required = false,
	},

	{
		.name = "fDDA failed; CTQ online if ODA fails; offline-only reader",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_ONLINE_IF_ODA_FAILED, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = test_ttq_offline_only,
		.online_required = false,
		.decline_required = false,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "fDDA failed; CTQ switch interface if ODA fails",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_SWITCH_INTERFACE_IF_ODA_FAILED, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = test_ttq_contact,
		.online_required = false,
		.decline_required = false,

		.expected_result = EMV_OUTCOME_TRY_ANOTHER_INTERFACE,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "fDDA failed; CTQ switch interface if ODA fails; contact not supported",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_SWITCH_INTERFACE_IF_ODA_FAILED, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = test_ttq,
		.online_required = false,
		.decline_required = false,

		.expected_result = 0,
		.expected_online_required = false,
		.expected_decline_required = true,
	},

	{
		.name = "fDDA failed; CTQ online or switch interface if ODA fails; offline-only reader",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_ONLINE_IF_ODA_FAILED | EMV_CTQ_SWITCH_INTERFACE_IF_ODA_FAILED, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = test_ttq_offline_only_contact,
		.online_required = false,
		.decline_required = false,

		.expected_result = EMV_OUTCOME_TRY_ANOTHER_INTERFACE,
		.expected_online_required = false,
		.expected_decline_required = false,
	},

	{
		.name = "fDDA data missing; CTQ online if ODA fails",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ EMV_AIP_DDA_SUPPORTED, 0x00 }, 0 }}, NULL },
			{ {{ EMV_TAG_9F6C_CTQ, 2, (uint8_t[]){ EMV_CTQ_ONLINE_IF_ODA_FAILED, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = test_ttq,
		.online_required = false,
		.decline_required = false,

		.expected_result = 0,
		.expected_online_required = true,
		.expected_decline_required = false,
	},

	{
		.name = "No TTQ",

		.icc_data = (struct emv_tlv_t[]){
			{ {{ EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE, 2, (uint8_t[]){ 0x00, 0x00 }, 0 }}, NULL },
			{ {{ 0 }} },
		},

		.ttq = NULL,
		.online_required = false,
		.decline_required = false,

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
		bool online_required = test[i].online_required;
		bool decline_required = test[i].decline_required;

		printf("Test %zu (%s)...\n", i + 1, test[i].name);

		// Prepare EMV context for current test
		r = emv_ctx_init(&emv, NULL);
		if (r) {
			fprintf(stderr, "emv_ctx_init() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}
		r = emv_tlv_list_push(&emv.terminal, EMV_TAG_9F06_AID, sizeof(test_aid), test_aid, 0);
		if (r) {
			fprintf(stderr, "emv_tlv_list_push() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}
		r = emv_tlv_list_push(&emv.terminal, EMV_TAG_9F37_UNPREDICTABLE_NUMBER, sizeof(test_un), test_un, 0);
		if (r) {
			fprintf(stderr, "emv_tlv_list_push() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}
		if (test[i].ttq) {
			r = emv_tlv_list_push(&emv.terminal, EMV_TAG_9F66_TTQ, 4, test[i].ttq, 0);
			if (r) {
				fprintf(stderr, "emv_tlv_list_push() failed; r=%d\n", r);
				r = 1;
				goto exit;
			}
		}
		r = append_tlv_list(test[i].icc_data, &emv.icc);
		if (r) {
			fprintf(stderr, "append_tlv_list() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}
		print_emv_tlv_list(&emv.icc);
		emv.aid = emv_tlv_list_find_const(&emv.terminal, EMV_TAG_9F06_AID);
		emv.aip = emv_tlv_list_find_const(&emv.icc, EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE);
		r = emv_oda_prepare_records(&emv.oda, test_afl, sizeof(test_afl));
		if (r) {
			fprintf(stderr, "emv_oda_prepare_records() failed; r=%d\n", r);
			r = 1;
			goto exit;
		}

		// Test offline data authentication...
		r = emv_c3_offline_data_authentication(&emv, &online_required, &decline_required);
		if (r != test[i].expected_result) {
			fprintf(stderr, "Unexpected emv_c3_offline_data_authentication() result; error %d: %s\n", r, r < 0 ? emv_error_get_string(r) : emv_outcome_get_string(r));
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
		if (emv.oda.record_buf) {
			fprintf(stderr, "ODA records not cleared\n");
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
