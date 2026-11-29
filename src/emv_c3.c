/**
 * @file emv_c3.c
 * @brief High level EMV contactless kernel C-3 interface
 *
 * Copyright 2026 Leon Lynch
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library. If not, see
 * <https://www.gnu.org/licenses/>.
 */

#include "emv_c3.h"
#include "emv.h"
#include "emv_ep.h"
#include "emv_tal.h"
#include "emv_app.h"
#include "emv_oda.h"
#include "emv_tags.h"
#include "emv_fields.h"
#include "emv_date.h"

#define EMV_DEBUG_SOURCE EMV_DEBUG_SOURCE_EMV
#include "emv_debug.h"

#include "crypto_mem.h"
#include "crypto_rand.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

int emv_c3_initiate_kernel_processing(
	struct emv_ctx_t* ctx,
	uint8_t pos_entry_mode
)
{
	int r;
	struct emv_tlv_list_t gpo_list = EMV_TLV_LIST_INIT;
	int gpo_tal_result;

	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ERROR_INVALID_PARAMETER;
	}
	if (!ctx->selected_app) {
		emv_debug_trace_msg("selected_app=%p", ctx->selected_app);
		emv_debug_error("No selected application");
		return EMV_ERROR_INVALID_PARAMETER;
	}

	emv_debug_info("Initiate application processing");

	// Clear existing ICC data, terminal data and completion data lists to
	// avoid ambiguity
	emv_tlv_list_clear(&ctx->icc);
	emv_tlv_list_clear(&ctx->terminal);
	emv_tlv_list_clear(&ctx->completion);

	// Clear existing cached terminal fields to avoid stale pointers
	ctx->kernel_id = NULL;
	ctx->aid = NULL;
	ctx->tvr = NULL;
	ctx->tsi = NULL;
	ctx->aip = NULL;
	ctx->afl = NULL;

	// Clear existing ODA state to avoid ambiguity
	r = emv_oda_init(&ctx->oda);
	if (r) {
		emv_debug_trace_msg("emv_oda_init() failed; r=%d", r);
		emv_debug_error("Internal error");
		return EMV_ERROR_INTERNAL;
	}

	// NOTE: EMV 4.4 Book 1, 12.4, states that the terminal should set the
	// value of Application Identifier (AID) - terminal (field 9F06) before
	// GET PROCESSING OPTIONS. It is not explicitly stated that PDOL may list
	// 9F06, but the assumption is that the PDOL may list any field having the
	// terminal as the source. Therefore, this implementation will create the
	// initial terminal data fields for the current transaction before PDOL
	// processing and GET PROCESSING OPTIONS. This includes contactless fields
	// like Kernel Identifier - Terminal (field 96).

	// See EMV Contactless Book C-3 v2.12, 2.1
	r = emv_ep_create_common_kernel_data(ctx, pos_entry_mode);
	if (r) {
		emv_debug_trace_msg("emv_ep_create_common_kernel_data() failed; r=%d", r);
		emv_debug_error("Failed to create initial terminal data");
		return r;
	}

	// Cache various terminal fields
	ctx->kernel_id = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_96_KERNEL_IDENTIFIER_TERMINAL);
	if (!ctx->kernel_id) {
		emv_debug_error("Kernel Identifier - Terminal (96) not found");
		return EMV_ERROR_INTERNAL;
	}
	ctx->aid = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_9F06_AID);
	if (!ctx->aid) {
		emv_debug_error("AID not found");
		return EMV_ERROR_INTERNAL;
	}
	ctx->tvr = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_95_TERMINAL_VERIFICATION_RESULTS);
	if (!ctx->tvr) {
		emv_debug_error("TVR not found");
		return EMV_ERROR_INTERNAL;
	}
	ctx->tsi = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_9B_TRANSACTION_STATUS_INFORMATION);
	if (!ctx->tsi) {
		emv_debug_error("TSI not found");
		return EMV_ERROR_INTERNAL;
	}

	// See EMV Contactless Book C-3 v2.12, 5.2.2
	r = emv_ep_initiate_kernel_processing(ctx, &gpo_list, &gpo_tal_result);
	if (r) {
		emv_debug_trace_msg("emv_ep_initiate_kernel_processing() failed; r=%d", r);

		// Return error as-is
		goto error;
	}
	if (gpo_tal_result) {
		emv_debug_trace_msg("gpo_tal_result=%d", gpo_tal_result);

		switch (gpo_tal_result) {
			// See EMV Contactless Book C-3 v2.12, 4.1.1.2
			case EMV_TAL_ERROR_TTL_FAILURE:
				r = EMV_OUTCOME_CARD_ERROR;
				break;

			// See EMV Contactless Book C-3 v2.12, 5.2.2.2
			case EMV_TAL_RESULT_GPO_DATA_NOT_USABLE:
				r = EMV_OUTCOME_TRY_ANOTHER_INTERFACE;
				break;

			// See EMV Contactless Book C-3 v2.12, 5.2.2.2
			case EMV_TAL_RESULT_GPO_CONDITIONS_NOT_SATISFIED:
				r = EMV_OUTCOME_SELECT_NEXT;
				break;

			// See EMV Contactless Book C-3 v2.12, 5.2.2.2
			case EMV_TAL_RESULT_GPO_NOT_ALLOWED:
				r = EMV_OUTCOME_TRY_AGAIN_SEE_PHONE;
				break;

			// See EMV Contactless Book C-3 v2.12, 5.2.2.2
			case EMV_TAL_ERROR_GPO_FAILED:
				r = EMV_OUTCOME_END_APPLICATION_TRY_ANOTHER_CARD;
				break;

			// See EMV Contactless Book C-3 v2.12, 4.1.1.4
			default:
				// See EMV Contactless Book C-3 v2.12, 4.2.1.1
				r = EMV_OUTCOME_END_APPLICATION_TRY_ANOTHER_CARD;
				break;
		}

		goto error;
	}

	// Populate AIP pointer (if available)
	// See EMV Contactless Book C-3 v2.12, Annex D.1
	ctx->aip = emv_tlv_list_find_const(&gpo_list, EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE);
	if (ctx->aip && ctx->aip->length != 2) {
		emv_debug_error("AIP in GPO response is invalid");
		// See EMV Contactless Book C-3 v2.12, 4.2.1.1
		r = EMV_OUTCOME_END_APPLICATION_TRY_ANOTHER_CARD;
		goto error;
	}

	// Populate AFL pointer (if available)
	// See EMV Contactless Book C-3 v2.12, Annex D.1
	ctx->afl = emv_tlv_list_find_const(&gpo_list, EMV_TAG_94_APPLICATION_FILE_LOCATOR);
	if (ctx->afl && (!ctx->afl->length || (ctx->afl->length & 0x3) != 0)) {
		emv_debug_error("AFL in GPO response is invalid");
		// See EMV Contactless Book C-3 v2.12, 4.2.1.1
		r = EMV_OUTCOME_END_APPLICATION_TRY_ANOTHER_CARD;
		goto error;
	}

	// Move application data to ICC data list
	ctx->icc = ctx->selected_app->tlv_list;
	ctx->selected_app->tlv_list = EMV_TLV_LIST_INIT;

	// Append GPO output to ICC data list
	r = emv_tlv_list_append(&ctx->icc, &gpo_list);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_append() failed; r=%d", r);

		// Internal error; terminate session
		emv_debug_error("Internal error");
		r = EMV_ERROR_INTERNAL;
		goto error;
	}

	// Success
	r = 0;
	goto exit;

error:
	ctx->aip = NULL;
	ctx->afl = NULL;
	emv_tlv_list_clear(&gpo_list);
exit:
	return r;
}

int emv_c3_read_application_data(struct emv_ctx_t* ctx)
{
	int r;
	struct emv_tlv_list_t record_data = EMV_TLV_LIST_INIT;
	int rr_tal_result;
	bool found_82 = false;
	bool found_9F36 = false;
	bool found_9F26 = false;
	bool found_9F10 = false;
	bool found_57 = false;
	bool found_9F38 = false;

	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ERROR_INVALID_PARAMETER;
	}

	emv_debug_info("Read application data");

	// Application File Locator (AFL) is optional for kernel C-3
	if (ctx->afl) {
		// AFL found; read application data
		// See EMV Contactless Book C-3 v2.12, 5.3.2.1
		// See EMV 4.4 Book 3, 10.2
		r = emv_ep_read_application_data(ctx, &record_data, &rr_tal_result);
		if (r) {
			emv_debug_trace_msg("emv_ep_read_application_data() failed; r=%d", r);

			// Return error as-is
			goto error;
		}
		if (rr_tal_result && rr_tal_result != EMV_TAL_RESULT_ODA_RECORD_INVALID) {
			emv_debug_trace_msg("rr_tal_result=%d", rr_tal_result);

			switch (rr_tal_result) {
				// See EMV Contactless Book C-3 v2.12, 4.1.1.2
				case EMV_TAL_ERROR_TTL_FAILURE:
					r = EMV_OUTCOME_CARD_ERROR;
					break;

				// See EMV Contactless Book C-3 v2.12, 4.1.1.4
				case EMV_TAL_ERROR_AFL_INVALID:
				case EMV_TAL_ERROR_READ_RECORD_FAILED:
				case EMV_TAL_ERROR_READ_RECORD_INVALID:
				case EMV_TAL_ERROR_READ_RECORD_PARSE_FAILED:
					// See EMV Contactless Book C-3 v2.12, 4.2.1.1
					r = EMV_OUTCOME_END_APPLICATION_TRY_ANOTHER_CARD;
					break;

				// See EMV Contactless Book C-3 v2.12, 4.1.1.4
				default:
					// See EMV Contactless Book C-3 v2.12, 4.2.1.1
					r = EMV_OUTCOME_END_APPLICATION_TRY_ANOTHER_CARD;
					break;
			}

			goto error;
		}

		r = emv_tlv_list_append(&ctx->icc, &record_data);
		if (r) {
			emv_debug_trace_msg("emv_tlv_list_append() failed; r=%d", r);

			// Internal error; terminate session
			emv_debug_error("Internal error");
			r = EMV_ERROR_INTERNAL;
			goto error;
		}
	} else {
		// AFL not found; skip read application data
		// See EMV Contactless Book C-3 v2.12, 5.3.2.1
		emv_debug_info("No AFL; skip read application data");
	}

	// Card Read Complete
	// See EMV Contactless Book C-3 v2.12, 5.4.1.1
	emv_debug_trace_msg("Card Read OK");

	for (const struct emv_tlv_t* tlv = ctx->icc.front; tlv != NULL; tlv = tlv->next) {
		// Mandatory data objects
		// See EMV Contactless Book C-3 v2.12, 5.4.2.1
		// See EMV Contactless Book C-3 v2.12, Annex A.2, Table A-1

		// NOTE: Some mandatory data objects are not checked here:
		// - Application Identifier (field 4F) is provided by the PPSE but
		//   those fields are not added to the ICC list
		// - Template/constructed fields are not added to the ICC list

		if (tlv->tag == EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE) {
			found_82 = true;
		}
		if (tlv->tag == EMV_TAG_9F36_APPLICATION_TRANSACTION_COUNTER) {
			found_9F36 = true;
		}
		if (tlv->tag == EMV_TAG_9F26_APPLICATION_CRYPTOGRAM) {
			found_9F26 = true;
		}
		if (tlv->tag == EMV_TAG_9F10_ISSUER_APPLICATION_DATA) {
			found_9F10 = true;
		}
		if (tlv->tag == EMV_TAG_57_TRACK2_EQUIVALENT_DATA) {
			found_57 = true;
		}
		if (tlv->tag == EMV_TAG_9F38_PDOL) {
			found_9F38 = true;
		}
	}
	if (!found_82 || !found_9F36 || !found_9F26 ||
		!found_9F10 || !found_57 || !found_9F38
	) {
		emv_debug_trace_msg("82=%s, 9F36=%s, 9F26=%s, 9F10=%s, 57=%s, 9F38=%s",
			found_82 ? "found" : "missing",
			found_9F36 ? "found" : "missing",
			found_9F26 ? "found" : "missing",
			found_9F10 ? "found" : "missing",
			found_57 ? "found" : "missing",
			found_9F38 ? "found" : "missing"
		);

		// Mandatory field not found; terminate session
		// See EMV Contactless Book C-3 v2.12, 5.4.2.1
		emv_debug_error("Mandatory field not found");
		// See EMV Contactless Book C-3 v2.12, 4.2.1.1
		r = EMV_OUTCOME_END_APPLICATION_TRY_ANOTHER_CARD;
		goto error;
	}

	if (emv_tlv_list_has_duplicate(&ctx->icc)) {
		// Redundant primitive data objects are not permitted
		// See EMV Contactless Book C-3 v2.12, 5.4.2.2

		// NOTE: This implementation adds the application selection response
		// fields to the ICC list and therefore deviates from the specification
		// requiring that the redundancy check is for fields read during
		// Initiate Application Processing and Read Application Data.

		emv_debug_error("Application data contains redundant fields");
#if defined(EMV_DEBUG_ENABLED) && !defined(EMV_DEBUG_TRACE_DISABLED)
		for (const struct emv_tlv_t* tlv = ctx->icc.front; tlv != NULL; tlv = tlv->next) {
			if (emv_tlv_list_find_duplicate(&ctx->icc, tlv)) {
				emv_debug_trace_data("Redundant field 0x%02X", tlv->value, tlv->length, tlv->tag);
			}
		}
#endif // EMV_DEBUG_ENABLED && !EMV_DEBUG_TRACE_DISABLED
		// See EMV Contactless Book C-3 v2.12, 4.2.1.1
		r = EMV_OUTCOME_END_APPLICATION_TRY_ANOTHER_CARD;
		goto error;
	}

	// Success
	r = 0;
	goto exit;

error:
	emv_oda_clear(&ctx->oda);
exit:
	emv_tlv_list_clear(&record_data);
	return r;
}

int emv_c3_card_action_analysis(struct emv_ctx_t* ctx)
{
	int r;
	const struct emv_tlv_t* ttq;
	const struct emv_tlv_t* cid;
	uint8_t cid_value;
	int outcome;

	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ERROR_INVALID_PARAMETER;
	}

	emv_debug_info("Card action analysis");

	ttq = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_9F66_TTQ);
	if (!ttq || ttq->length != 4) {
		emv_debug_trace_msg("ttq=%p, ttq->length=%u",
			ttq, ttq ? ttq->length : 0);
		emv_debug_error("Terminal Transaction Qualifiers (9F66) not found or invalid");
		return EMV_ERROR_INVALID_CONFIG;
	}

	cid = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA);
	if (cid) {
		if (cid->length != 1) {
			// Cryptogram type cannot be determined
			// See EMV Contactless Book C-3 v2.12, 5.4.3.2
			emv_debug_error("Cryptogram Information Data (CID) invalid");
			return EMV_OUTCOME_DECLINED;
		}
		cid_value = cid->value[0];

	} else {
		const struct emv_tlv_t* iad;

		// Extract CID from Issuer Application Data (field 9F10) if card did
		// not provide CID
		// See EMV Contactless Book C-3 v2.12, 5.4.3.1
		// See EMV Contactless Book C-3 v2.12, Annex A.2
		iad = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F10_ISSUER_APPLICATION_DATA);
		if (!iad || iad->length < 5) {
			// Cryptogram type cannot be determined
			// See EMV Contactless Book C-3 v2.12, 5.4.3.2
			emv_debug_error("Issuer Application Data (IAD) not found or invalid");
			return EMV_OUTCOME_DECLINED;
		}
		cid_value = (iad->value[4] & 0x30) << 2;

		// Create Cryptogram Information Data (field 9F27)
		r = emv_tlv_list_push(
			&ctx->icc,
			EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA,
			1,
			&cid_value,
			0
		);
		if (r) {
			emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);

			// Internal error; terminate session
			emv_debug_error("Internal error");
			return EMV_ERROR_INTERNAL;
		}
	}

	// Determine Card Action Analysis outcome
	// See EMV Contactless Book C-3 v2.12, 5.4.3.2
	switch (cid_value & EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_MASK) {
		case EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_AAC:
			emv_debug_info("GPO: Application Authentication Cryptogram (AAC)");
			return EMV_OUTCOME_DECLINED;

		case EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_TC:
			emv_debug_info("GPO: Transaction Certificate (TC)");
			outcome = EMV_OUTCOME_APPROVED;
			break;

		case EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_ARQC:
			emv_debug_info("GPO: Authorisation Request Cryptogram (ARQC)");
			outcome = 0; // Online required
			break;

		default:
			// Cryptogram type cannot be determined
			emv_debug_error("Unexpected CID 0x%02X", cid_value);
			return EMV_OUTCOME_DECLINED;
	}

	// See EMV Contactless Book C-3 v2.12, 5.4.3.2
	if (ttq->value[1] & EMV_TTQ_ONLINE_CRYPTOGRAM_REQUIRED) {
		emv_debug_info("Online cryptogram required by reader");
		outcome = 0; // Online required
	}

	return outcome;
}

int emv_c3_processing_restrictions(
	struct emv_ctx_t* ctx,
	bool* online_required,
	bool* decline_required
)
{
	const struct emv_tlv_t* term_country_code;
	const struct emv_tlv_t* addl_term_caps;
	const struct emv_tlv_t* txn_type;
	const struct emv_tlv_t* txn_date;
	const struct emv_tlv_t* cid;
	const struct emv_tlv_t* ctq;
	const struct emv_tlv_t* auc;
	const struct emv_tlv_t* issuer_country_code;
	bool domestic = false;

	if (!ctx || !online_required || !decline_required) {
		emv_debug_trace_msg("ctx=%p, online_required=%p, decline_required=%p",
			ctx, online_required, decline_required);
		emv_debug_error("Invalid parameter");
		return EMV_ERROR_INVALID_PARAMETER;
	}

	emv_debug_info("Processing restrictions");

	// Ensure mandatory configuration fields are present and have valid length
	term_country_code = emv_config_data_get(ctx, EMV_TAG_9F1A_TERMINAL_COUNTRY_CODE);
	if (!term_country_code || term_country_code->length != 2) {
		emv_debug_trace_msg("term_country_code=%p, term_country_code->length=%u",
			term_country_code, term_country_code ? term_country_code->length : 0);
		emv_debug_error("Terminal Country Code (9F1A) not found or invalid");
		return EMV_ERROR_INVALID_CONFIG;
	}
	addl_term_caps = emv_config_data_get(ctx, EMV_TAG_9F40_ADDITIONAL_TERMINAL_CAPABILITIES);
	if (!addl_term_caps || addl_term_caps->length != 5) {
		emv_debug_trace_msg("addl_term_caps=%p, addl_term_caps->length=%u",
			addl_term_caps, addl_term_caps ? addl_term_caps->length : 0);
		emv_debug_error("Additional Terminal Capabilities (9F40) not found or invalid");
		return EMV_ERROR_INVALID_CONFIG;
	}

	// Ensure mandatory transaction parameters are present and have valid length
	txn_type = emv_tlv_list_find_const(&ctx->params, EMV_TAG_9C_TRANSACTION_TYPE);
	if (!txn_type || txn_type->length != 1) {
		emv_debug_trace_msg("txn_type=%p, txn_type->length=%u",
			txn_type, txn_type ? txn_type->length : 0);
		emv_debug_error("Transaction Type (9C) not found or invalid");
		return EMV_ERROR_INVALID_PARAMETER;
	}
	txn_date = emv_tlv_list_find_const(&ctx->params, EMV_TAG_9A_TRANSACTION_DATE);
	if (!txn_date || txn_date->length != 3) {
		emv_debug_trace_msg("txn_date=%p, txn_date->length=%u",
			txn_date, txn_date ? txn_date->length : 0);
		emv_debug_error("Transaction Date (9A) not found or invalid");
		return EMV_ERROR_INVALID_PARAMETER;
	}

	// Card Transaction Qualifiers (field 9F6C) is optional
	ctq = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F6C_CTQ);
	if (ctq && ctq->length != 2) {
		ctq = NULL;
	}

	// Cryptogram Information Data (field 9F27) is either provided by the card
	// or created by emv_c3_card_action_analysis(), but may be absent or
	// invalid if emv_c3_card_action_analysis() indicated decline
	cid = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA);
	if (cid &&
		cid->length == 1 &&
		(cid->value[0] & EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_MASK) == EMV_CID_APPLICATION_CRYPTOGRAM_TYPE_TC
	) {
		const struct emv_tlv_t* app_expiration_date;

		// Application Expiration Date (field 5F24) is optional for kernel C-3
		// and the application is considered expired if it is not provided
		// See EMV Contactless Book C-3 v2.12, 5.5.1.1
		app_expiration_date = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_5F24_APPLICATION_EXPIRATION_DATE);
		if (emv_date_is_expired(txn_date, app_expiration_date)) {
			emv_debug_info("Application is expired");
			if (ctq && (ctq->value[0] & EMV_CTQ_ONLINE_IF_APPLICATION_EXPIRED)) {
				emv_debug_info("Online processing is required if application is expired");
				*online_required = true;
			} else {
				emv_debug_info("Decline is required if application is expired");
				*decline_required = true;
			}
		} else {
			emv_debug_info("Application is not expired");
		}

		// NOTE: This implementation does not support the Terminal Exception
		// File check
		// See EMV Contactless Book C-3 v2.12, 5.5.1.2
	}

	// Application Usage Control (field 9F07) and Issuer Country Code (field
	// 5F28) are optional for kernel C-3
	auc = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F07_APPLICATION_USAGE_CONTROL);
	if (auc && auc->length != 2) {
		auc = NULL;
	}
	issuer_country_code = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_5F28_ISSUER_COUNTRY_CODE);
	if (issuer_country_code && issuer_country_code->length != 2) {
		issuer_country_code = NULL;
	}

	// Determine whether it is a domestic transaction
	if (issuer_country_code &&
		memcmp(issuer_country_code->value, term_country_code->value, term_country_code->length) == 0
	) {
		domestic = true;
	}

	// Additional Terminal Capabilities (field 9F40) indicates whether the
	// reader supports cash and cashback transactions and therefore also
	// determines whether the Application Usage Control (field 9F07) checks are
	// enabled

	// Application Usage Control - Manual Cash Transactions
	// See EMV Contactless Book C-3 v2.12, 5.5.1.3
	if ((addl_term_caps->value[0] & EMV_ADDL_TERM_CAPS_TXN_TYPE_CASH) &&
		txn_type->value[0] == EMV_TRANSACTION_TYPE_CASH
	) {
		bool allowed = false;

		if (auc && issuer_country_code) {
			if (domestic &&
				(auc->value[0] & EMV_AUC_DOMESTIC_CASH)
			) {
				emv_debug_info("AUC allows domestic cash transaction");
				allowed = true;
			}
			if (!domestic &&
				(auc->value[0] & EMV_AUC_INTERNATIONAL_CASH)
			) {
				emv_debug_info("AUC allows international cash transaction");
				allowed = true;
			}
		}

		if (!allowed) {
			emv_debug_info("AUC does not allow cash transaction");
			if (ctq && (ctq->value[0] & EMV_CTQ_SWITCH_INTERFACE_IF_CASH)) {
				emv_debug_info("Switch interface for cash transaction");
				return EMV_OUTCOME_TRY_ANOTHER_INTERFACE;
			}

			*decline_required = true;
		}
	}

	// Application Usage Control - Cashback Transactions
	// See EMV Contactless Book C-3 v2.12, 5.5.1.4
	if ((addl_term_caps->value[0] & EMV_ADDL_TERM_CAPS_TXN_TYPE_CASHBACK) &&
		txn_type->value[0] == EMV_TRANSACTION_TYPE_CASHBACK
	) {
		bool allowed = false;

		if (auc && issuer_country_code) {
			if (domestic &&
				(auc->value[1] & EMV_AUC_DOMESTIC_CASHBACK)
			) {
				emv_debug_info("AUC allows domestic cashback transaction");
				allowed = true;
			}
			if (!domestic &&
				(auc->value[1] & EMV_AUC_INTERNATIONAL_CASHBACK)
			) {
				emv_debug_info("AUC allows international cashback transaction");
				allowed = true;
			}
		}

		if (!allowed) {
			emv_debug_info("AUC does not allow cashback transaction");
			if (ctq && (ctq->value[0] & EMV_CTQ_SWITCH_INTERFACE_IF_CASHBACK)) {
				emv_debug_info("Switch interface for cashback transaction");
				return EMV_OUTCOME_TRY_ANOTHER_INTERFACE;
			}

			*decline_required = true;
		}
	}

	return 0;
}

int emv_c3_offline_data_authentication(
	struct emv_ctx_t* ctx,
	bool* online_required,
	bool* decline_required
)
{
	int r;
	const struct emv_tlv_t* ttq;
	const struct emv_tlv_t* ctq;

	if (!ctx || !online_required || !decline_required) {
		emv_debug_trace_msg("ctx=%p, online_required=%p, decline_required=%p",
			ctx, online_required, decline_required);
		emv_debug_error("Invalid parameter");
		return EMV_ERROR_INVALID_PARAMETER;
	}

	emv_debug_info("Offline data authentication");

	// Offline Data Authentication is only performed for card requested
	// offline transactions
	// See EMV Contactless Book C-3 v2.12, 5.6.1
	if (*online_required || *decline_required) {
		emv_debug_info("Offline data authentication not required");
		r = 0;
		goto exit;
	}

	ttq = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_9F66_TTQ);
	if (!ttq || ttq->length != 4) {
		emv_debug_trace_msg("ttq=%p, ttq->length=%u",
			ttq, ttq ? ttq->length : 0);
		emv_debug_error("Terminal Transaction Qualifiers (9F66) not found or invalid");
		r = EMV_ERROR_INVALID_CONFIG;
		goto exit;
	}

	// Card Transaction Qualifiers (field 9F6C) is optional
	ctq = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F6C_CTQ);
	if (ctq && ctq->length != 2) {
		ctq = NULL;
	}

	// See EMV Contactless Book C-3 v2.12, 5.6.1.2
	// See EMV Contactless Book C-3 v2.12, Annex C
	r = emv_oda_apply_fdda(ctx);
	if (r < 0) {
		emv_debug_trace_msg("emv_oda_apply_fdda() failed; r=%d", r);

		// fDDA does not perform any card commands and therefore all errors
		// are internal errors
		emv_debug_error("Internal error");
		r = EMV_ERROR_INTERNAL;
		goto exit;
	}
	if (r > 0) {
		// fDDA failed or the kernel is unable to perform fDDA
		// See EMV Contactless Book C-3 v2.12, 5.6.1.2
		emv_debug_error("Offline data authentication failed");
		if (ctq &&
			(ctq->value[0] & EMV_CTQ_ONLINE_IF_ODA_FAILED) &&
			!(ttq->value[0] & EMV_TTQ_OFFLINE_ONLY_READER)
		) {
			emv_debug_info("Online processing is required if ODA fails");
			*online_required = true;
		} else if (ctq &&
			(ctq->value[0] & EMV_CTQ_SWITCH_INTERFACE_IF_ODA_FAILED) &&
			(ttq->value[0] & EMV_TTQ_EMV_CONTACT_SUPPORTED)
		) {
			emv_debug_info("Switch interface if ODA fails");
			r = EMV_OUTCOME_TRY_ANOTHER_INTERFACE;
			goto exit;
		} else {
			emv_debug_info("Decline is required if ODA fails");
			*decline_required = true;
		}
	}

	// Success
	r = 0;
	goto exit;

exit:
	// Clear only records because they are no longer needed and contain
	// sensitive card data.
	emv_oda_clear_records(&ctx->oda);
	return r;
}

int emv_c3_offline_completion(
	struct emv_ctx_t* ctx,
	bool online_required,
	bool decline_required
)
{
	int r;
	const struct emv_tlv_t* ttq;

	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ERROR_INVALID_PARAMETER;
	}

	emv_debug_info("Offline completion");

	ttq = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_9F66_TTQ);
	if (!ttq || ttq->length != 4) {
		emv_debug_trace_msg("ttq=%p, ttq->length=%u",
			ttq, ttq ? ttq->length : 0);
		emv_debug_error("Terminal Transaction Qualifiers (9F66) not found or invalid");
		return EMV_ERROR_INVALID_CONFIG;
	}

	if (online_required && (ttq->value[0] & EMV_TTQ_OFFLINE_ONLY_READER)) {
		// Decline if online processing is not supported
		// See EMV Contactless Book C-3 v2.12, 5.9.1.2
		emv_debug_info("Online processing not supported by reader");
		decline_required = true;
	}

	if (decline_required) {
		// Populate Authorisation Response Code (field 8A) for offline decline
		// See EMV Contactless Book C-3 v2.12, Annex A.2
		// See EMV Contactless Book C-3 v2.12, 5.9.1.2
		r = emv_tlv_list_push(
			&ctx->terminal,
			EMV_TAG_8A_AUTHORISATION_RESPONSE_CODE,
			2,
			(uint8_t[]){ 0x5A, 0x31 }, // Z1 - Offline declined
			0
		);
		if (r) {
			emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);

			// Internal error; terminate session
			emv_debug_error("Internal error");
			return EMV_ERROR_INTERNAL;
		}

		return EMV_OUTCOME_DECLINED;
	}

	if (online_required) {
		// Continue to emv_online_processing()
		// See EMV Contactless Book C-3 v2.12, 5.8.1.1
		return 0;
	}

	// Populate Authorisation Response Code (field 8A) for offline approval
	// See EMV Contactless Book C-3 v2.12, Annex A.2
	// See EMV Contactless Book C-3 v2.12, 5.9.1.1
	r = emv_tlv_list_push(
		&ctx->terminal,
		EMV_TAG_8A_AUTHORISATION_RESPONSE_CODE,
		2,
		(uint8_t[]){ 0x59, 0x31 }, // Y1 - Offline approved
		0
	);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);

		// Internal error; terminate session
		emv_debug_error("Internal error");
		return EMV_ERROR_INTERNAL;
	}

	return EMV_OUTCOME_APPROVED;
}
