/**
 * @file emv_oda.c
 * @brief EMV Offline Data Authentication (ODA) helper functions
 *
 * Copyright 2025-2026 Leon Lynch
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

#include "emv_oda.h"
#include "emv.h"
#include "emv_tlv.h"
#include "emv_tags.h"
#include "emv_fields.h"
#include "emv_ttl.h"
#include "emv_capk.h"
#include "emv_rsa.h"
#include "emv_dol.h"
#include "emv_tal.h"

#define EMV_DEBUG_SOURCE EMV_DEBUG_SOURCE_ODA
#include "emv_debug.h"

#include "crypto_mem.h"
#include "crypto_sha.h"

#include <stdbool.h>
#include <stdlib.h> // For malloc() and free()
#include <string.h>

int emv_oda_init(struct emv_oda_ctx_t* ctx)
{
	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	memset(ctx, 0, sizeof(*ctx));

	return 0;
}

int emv_oda_prepare_records(
	struct emv_oda_ctx_t* ctx,
	const uint8_t* afl,
	size_t afl_len
)
{
	int r;
	struct emv_afl_itr_t afl_itr;
	struct emv_afl_entry_t afl_entry;
	unsigned int oda_record_count = 0;

	if (!ctx || !afl || !afl_len) {
		emv_debug_trace_msg("ctx=%p, afl=%p, afl_len=%zu", ctx, afl, afl_len);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	r = emv_oda_clear_records(ctx);
	if (r) {
		emv_debug_trace_msg("emv_oda_clear_records() failed; r=%d", r);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INTERNAL;
	}

	r = emv_afl_itr_init(afl, afl_len, &afl_itr);
	if (r) {
		emv_debug_trace_msg("emv_afl_itr_init() failed; r=%d", r);
		if (r < 0) {
			emv_debug_error("Internal error");
			return EMV_ODA_ERROR_INTERNAL;
		}
		if (r > 0) {
			emv_debug_error("Invalid AFL");
			return EMV_ODA_ERROR_AFL_INVALID;
		}
	}

	while ((r = emv_afl_itr_next(&afl_itr, &afl_entry)) > 0) {
		oda_record_count += afl_entry.oda_record_count;

		// ODA record count should not be excessively large
		if (oda_record_count > 0xFF) {
			return EMV_ODA_ERROR_AFL_INVALID;
		}
	}
	if (r < 0) {
		emv_debug_trace_msg("emv_afl_itr_next() failed; r=%d", r);

		emv_debug_error("AFL parse error");
		return EMV_ODA_ERROR_AFL_INVALID;
	}

	// Allocate enough space for the total number of full length records
	// that are intended for offline data authentication, as well as the
	// encoded AIP, AID (terminal) and PDOL. Assume that the encoded fields
	// cannot exceed two R-APDU responses in total.
	// See EMV 4.4 Book 3, 10.3 (page 98)
	ctx->record_buf = malloc(EMV_RAPDU_DATA_MAX * (oda_record_count + 2));
	if (!ctx->record_buf) {
		emv_debug_error("Failed to allocate ODA buffer");
		return EMV_ODA_ERROR_INTERNAL;
	}

	return 0;
}

int emv_oda_clear_records(struct emv_oda_ctx_t* ctx)
{
	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	if (ctx->record_buf) {
		crypto_cleanse(ctx->record_buf, ctx->record_buf_len);
		free(ctx->record_buf);
	}
	ctx->record_buf = NULL;
	ctx->record_buf_len = 0;

	return 0;
}

int emv_oda_clear(struct emv_oda_ctx_t* ctx)
{
	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	emv_oda_clear_records(ctx);
	crypto_cleanse(ctx, sizeof(*ctx));

	return 0;
}

int emv_oda_append_record(
	struct emv_oda_ctx_t* ctx,
	const void* record,
	unsigned int record_len
)
{
	if (!ctx || !record || !record_len) {
		emv_debug_trace_msg("ctx=%p, record=%p, record_len=%u",
			ctx, record, record_len
		);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	if (!ctx->record_buf) {
		emv_debug_trace_msg("ctx->record_buf=%p", ctx->record_buf);
		emv_debug_error("Invalid ODA buffer");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	if (record_len > EMV_RAPDU_DATA_MAX) {
		emv_debug_trace_msg("record_len=%u", record_len);
		emv_debug_error("Invalid ODA record length");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	memcpy(ctx->record_buf + ctx->record_buf_len, record, record_len);
	ctx->record_buf_len += record_len;

	return 0;
}

int emv_oda_apply(
	struct emv_ctx_t* ctx,
	const uint8_t* term_caps
)
{
	if (!ctx || !term_caps) {
		emv_debug_trace_msg("ctx=%p, term_caps=%p", ctx, term_caps);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	if (!ctx->aid || !ctx->tvr || !ctx->tsi || !ctx->aip) {
		emv_debug_trace_msg("aid=%p, tvr=%p, tsi=%p, aip=%p",
			ctx->aid, ctx->tvr, ctx->tsi, ctx->aip
		);
		emv_debug_error("Invalid context variable");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	// Determine whether Extended Data Authentication (XDA) is supported by
	// both the terminal and the card. If so, apply it.
	// See EMV 4.4 Book 3, 10.3 (page 96)
	if (term_caps[2] & EMV_TERM_CAPS_SECURITY_XDA &&
		ctx->aip->value[0] & EMV_AIP_XDA_SUPPORTED
	) {
		ctx->oda.method = EMV_ODA_METHOD_XDA;
		emv_debug_error("XDA selected but not implemented");
		ctx->tvr->value[3] |= EMV_TVR_XDA_FAILED;
		return EMV_ODA_ERROR_INTERNAL;
	}

	// Determine whether Combined DDA/Application Cryptogram Generation (CDA)
	// is supported by both the terminal and the card. If so, apply it.
	// See EMV 4.4 Book 3, 10.3 (page 96)
	if (term_caps[2] & EMV_TERM_CAPS_SECURITY_CDA &&
		ctx->aip->value[0] & EMV_AIP_CDA_SUPPORTED
	) {
		ctx->oda.method = EMV_ODA_METHOD_CDA;
		return emv_oda_apply_cda(ctx);
	}

	// Determine whether Dynamic Data Authentication (DDA) is supported by both
	// the terminal and the card. If so, apply it.
	// See EMV 4.4 Book 3, 10.3 (page 96)
	if (term_caps[2] & EMV_TERM_CAPS_SECURITY_DDA &&
		ctx->aip->value[0] & EMV_AIP_DDA_SUPPORTED
	) {
		ctx->oda.method = EMV_ODA_METHOD_DDA;
		return emv_oda_apply_dda(ctx);
	}

	// Determine whether Static Data Authentication (SDA) is supported by both
	// the terminal and the card. If so, apply it.
	// See EMV 4.4 Book 3, 10.3 (page 96)
	if (term_caps[2] & EMV_TERM_CAPS_SECURITY_SDA &&
		ctx->aip->value[0] & EMV_AIP_SDA_SUPPORTED
	) {
		ctx->oda.method = EMV_ODA_METHOD_SDA;
		return emv_oda_apply_sda(ctx);
	}

	// No supported ODA method
	// See EMV 4.4 Book 3, 10.3 (page 96)
	emv_debug_trace_msg("term_caps=%02X%02X%02X, aip=%02X%02x",
		term_caps[0], term_caps[1], term_caps[2],
		ctx->aip->value[0], ctx->aip->value[1]
	);
	emv_debug_info("No supported offline data authentication method");
	ctx->oda.method = EMV_ODA_METHOD_NONE;
	ctx->tvr->value[0] |= EMV_TVR_OFFLINE_DATA_AUTH_NOT_PERFORMED;
	return EMV_ODA_NO_SUPPORTED_METHOD;
}

int emv_oda_apply_sda(struct emv_ctx_t* ctx)
{
	int r;
	const struct emv_tlv_t* capk_index;
	const struct emv_tlv_t* ipk_cert;
	const struct emv_tlv_t* ipk_exp;
	const struct emv_tlv_t* enc_ssad;
	const struct emv_tlv_t* sdatl;
	const struct emv_capk_t* capk;
	struct emv_rsa_issuer_pkey_t ipk;
	struct emv_rsa_ssad_t ssad;

	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	if (!ctx->aid || !ctx->tvr || !ctx->tsi || !ctx->aip) {
		emv_debug_trace_msg("aid=%p, tvr=%p, tsi=%p, aip=%p",
			ctx->aid, ctx->tvr, ctx->tsi, ctx->aip
		);
		emv_debug_error("Invalid context variable");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	// Indicate that SDA is selected and performed, but assume that it has
	// failed until the related steps have succeeded
	emv_debug_info("Select Static Data Authentication (SDA)");
	ctx->tvr->value[0] |=
		EMV_TVR_SDA_SELECTED |
		EMV_TVR_SDA_FAILED |
		EMV_TVR_ICC_DATA_MISSING;
	ctx->tsi->value[0] |= EMV_TSI_OFFLINE_DATA_AUTH_PERFORMED;

	// Mandatory data objects for SDA
	// See EMV 4.4 Book 2, 5.1.1, table 4
	// See EMV 4.4 Book 3, 7.2, table 29
	// Although Issuer Public Key Remainder (field 92) is mandatory, it
	// will not always be used. As such, this implementation does not
	// enforce its presence.
	capk_index = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_8F_CERTIFICATION_AUTHORITY_PUBLIC_KEY_INDEX);
	ipk_cert = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_90_ISSUER_PUBLIC_KEY_CERTIFICATE);
	ipk_exp = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F32_ISSUER_PUBLIC_KEY_EXPONENT);
	enc_ssad = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_93_SIGNED_STATIC_APPLICATION_DATA);
	if (!capk_index || capk_index->length != 1 ||
		!ipk_cert ||
		!ipk_exp ||
		!enc_ssad
	) {
		emv_debug_trace_msg("capk_index=%p, ipk_cert=%p, ipk_exp=%p, enc_ssad=%p",
			capk_index, ipk_cert, ipk_exp, enc_ssad
		);
		emv_debug_error("Mandatory data object missing for SDA");
		// EMV_TVR_SDA_FAILED and EMV_TVR_ICC_DATA_MISSING already set in TVR
		return EMV_ODA_ICC_DATA_MISSING;
	}
	ctx->tvr->value[0] &= ~EMV_TVR_ICC_DATA_MISSING;

	// Validate Static Data Authentication Tag List (field 9F4A), if present
	// See EMV 4.4 Book 2, 5.1.1
	// See EMV 4.4 Book 3, 10.3 (page 98)
	sdatl = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F4A_SDA_TAG_LIST);
	if (sdatl) {
		if (sdatl->length != 1 || sdatl->value[0] != EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE) {
			emv_debug_trace_data("9F4A", sdatl->value, sdatl->length);
			emv_debug_error("Invalid SDA tag list");
			// EMV_TVR_SDA_FAILED already set in TVR
			return EMV_ODA_SDA_FAILED;
		}

		// Append AIP to ODA record data
		// See EMV 4.4 Book 2, 5.4, step 5
		// See EMV 4.4 Book 3, 10.3 (page 98)
		r = emv_oda_append_record(&ctx->oda, ctx->aip->value, ctx->aip->length);
		if (r) {
			emv_debug_trace_msg("emv_oda_append_record() failed; r=%d", r);
			emv_debug_error("Internal error");
			// EMV_TVR_SDA_FAILED already set in TVR
			return EMV_ODA_ERROR_INTERNAL;
		}
	}

	// Retrieve Certificate Authority Public Key (CAPK)
	// See EMV 4.4 Book 2, 5.2
	capk = emv_capk_lookup(ctx->aid->value, capk_index->value[0]);
	if (!capk) {
		emv_debug_error(
			"CAPK %02X%02X%02X%02X%02X #%02X not found",
			ctx->aid->value[0],
			ctx->aid->value[1],
			ctx->aid->value[2],
			ctx->aid->value[3],
			ctx->aid->value[4],
			capk_index->value[0]
		);
		// EMV_TVR_SDA_FAILED already set in TVR
		return EMV_ODA_SDA_FAILED;
	}
	emv_debug_info("Using CAPK %02X%02X%02X%02X%02X #%02X",
		ctx->aid->value[0],
		ctx->aid->value[1],
		ctx->aid->value[2],
		ctx->aid->value[3],
		ctx->aid->value[4],
		capk_index->value[0]
	);

	// Retrieve issuer public key
	// See EMV 4.4 Book 2, 5.3
	r = emv_rsa_retrieve_issuer_pkey(
		ipk_cert->value,
		ipk_cert->length,
		capk,
		&ctx->icc,
		&ctx->params,
		&ipk
	);
	if (r) {
		emv_debug_trace_msg("emv_rsa_retrieve_issuer_pkey() failed; r=%d", r);
		emv_debug_error("Failed to retrieve issuer public key");
		// EMV_TVR_SDA_FAILED already set in TVR
		r = EMV_ODA_SDA_FAILED;
		goto exit;
	}

	// Retrieve Signed Static Application Data (SSAD)
	// See EMV 4.4 Book 2, 5.4
	r = emv_rsa_retrieve_ssad(
		enc_ssad->value,
		enc_ssad->length,
		&ipk,
		&ctx->oda,
		&ssad
	);
	if (r) {
		emv_debug_trace_msg("emv_rsa_retrieve_ssad() failed; r=%d", r);
		if (r < 0) {
			emv_debug_error("Failed to retrieve Signed Static Application Data");
		} else {
			emv_debug_error("Failed to validate Signed Static Application Data hash");
		}
		// EMV_TVR_SDA_FAILED already set in TVR
		r = EMV_ODA_SDA_FAILED;
		goto exit;
	}
	emv_debug_info("Valid Signed Static Application Data hash");

	// Create Certification Authority Public Key (CAPK) Index - terminal (field 9F22)
	r = emv_tlv_list_push(
		&ctx->terminal,
		EMV_TAG_9F22_CERTIFICATION_AUTHORITY_PUBLIC_KEY_INDEX,
		1,
		capk_index->value,
		0
	);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);
		emv_debug_error("Internal error");
		// EMV_TVR_SDA_FAILED already set in TVR
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Create Data Authentication Code (field 9F45)
	// See EMV 4.4 Book 2, 5.4 (page 48)
	r = emv_tlv_list_push(
		&ctx->icc,
		EMV_TAG_9F45_DATA_AUTHENTICATION_CODE,
		sizeof(ssad.data_auth_code),
		ssad.data_auth_code,
		0
	);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);
		emv_debug_error("Internal error");
		// EMV_TVR_SDA_FAILED already set in TVR
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Successful SDA processing
	emv_debug_info("Static Data Authentication (SDA) succeeded");
	ctx->tvr->value[0] &= ~EMV_TVR_SDA_FAILED;
	r = 0;
	goto exit;

exit:
	// Cleanse issuer public key because it contains up to 8 PAN digits
	crypto_cleanse(&ipk, sizeof(ipk));
	return r;
}

static int emv_oda_apply_sad_auth(struct emv_ctx_t* ctx, struct emv_rsa_icc_pkey_t* icc_pkey)
{
	int r;
	const struct emv_tlv_t* capk_index;
	const struct emv_tlv_t* ipk_cert;
	const struct emv_tlv_t* ipk_exp;
	const struct emv_tlv_t* icc_cert;
	const struct emv_tlv_t* icc_exp;
	const struct emv_tlv_t* sdatl;
	const struct emv_capk_t* capk;
	struct emv_rsa_issuer_pkey_t ipk;

	// Mandatory data objects for DDA/CDA
	// See EMV 4.4 Book 2, 6.1.1, table 12
	// See EMV 4.4 Book 3, 7.2, table 30
	// Although Issuer Public Key Remainder (field 92) and ICC Public Key
	// Remainder (field 9F48) are mandatory, they will not always be used. As
	// such, this implementation does not enforce its presence.
	capk_index = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_8F_CERTIFICATION_AUTHORITY_PUBLIC_KEY_INDEX);
	ipk_cert = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_90_ISSUER_PUBLIC_KEY_CERTIFICATE);
	ipk_exp = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F32_ISSUER_PUBLIC_KEY_EXPONENT);
	icc_cert = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F46_ICC_PUBLIC_KEY_CERTIFICATE);
	icc_exp = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F47_ICC_PUBLIC_KEY_EXPONENT);
	if (!capk_index || capk_index->length != 1 ||
		!ipk_cert ||
		!ipk_exp ||
		!icc_cert ||
		!icc_exp
	) {
		emv_debug_trace_msg(
			"capk_index=%p, ipk_cert=%p, ipk_exp=%p, icc_cert=%p, icc_exp=%p",
			capk_index, ipk_cert, ipk_exp, icc_cert, icc_exp
		);
		emv_debug_error("Mandatory data object missing for DDA/CDA");
		return EMV_ODA_ICC_DATA_MISSING;
	}

	// Validate Static Data Authentication Tag List (field 9F4A), if present
	// See EMV 4.4 Book 2, 6.1.1
	// See EMV 4.4 Book 3, 10.3 (page 98)
	sdatl = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F4A_SDA_TAG_LIST);
	if (sdatl) {
		if (sdatl->length != 1 || sdatl->value[0] != EMV_TAG_82_APPLICATION_INTERCHANGE_PROFILE) {
			emv_debug_trace_data("9F4A", sdatl->value, sdatl->length);
			emv_debug_error("Invalid SDA tag list");
			return EMV_ODA_SAD_AUTH_FAILED;
		}

		// Append AIP to ODA record data
		// See EMV 4.4 Book 2, 6.4, step 5
		// See EMV 4.4 Book 3, 10.3 (page 98)
		r = emv_oda_append_record(&ctx->oda, ctx->aip->value, ctx->aip->length);
		if (r) {
			emv_debug_trace_msg("emv_oda_append_record() failed; r=%d", r);
			emv_debug_error("Internal error");
			return EMV_ODA_ERROR_INTERNAL;
		}
	}

	// Retrieve Certificate Authority Public Key (CAPK)
	// See EMV 4.4 Book 2, 6.2
	capk = emv_capk_lookup(ctx->aid->value, capk_index->value[0]);
	if (!capk) {
		emv_debug_error(
			"CAPK %02X%02X%02X%02X%02X #%02X not found",
			ctx->aid->value[0],
			ctx->aid->value[1],
			ctx->aid->value[2],
			ctx->aid->value[3],
			ctx->aid->value[4],
			capk_index->value[0]
		);
		return EMV_ODA_SAD_AUTH_FAILED;
	}
	emv_debug_info("Using CAPK %02X%02X%02X%02X%02X #%02X",
		ctx->aid->value[0],
		ctx->aid->value[1],
		ctx->aid->value[2],
		ctx->aid->value[3],
		ctx->aid->value[4],
		capk_index->value[0]
	);

	// Retrieve issuer public key
	// See EMV 4.4 Book 2, 6.3
	r = emv_rsa_retrieve_issuer_pkey(
		ipk_cert->value,
		ipk_cert->length,
		capk,
		&ctx->icc,
		&ctx->params,
		&ipk
	);
	if (r) {
		emv_debug_trace_msg("emv_rsa_retrieve_issuer_pkey() failed; r=%d", r);
		if (r < 0) {
			emv_debug_error("Failed to retrieve issuer public key");
		} else {
			emv_debug_error("Failed to validate issuer certificate hash");
		}
		r = EMV_ODA_SAD_AUTH_FAILED;
		goto exit;
	}

	// Retrieve ICC public key
	// See EMV 4.4 Book 2, 6.4
	r = emv_rsa_retrieve_icc_pkey(
		icc_cert->value,
		icc_cert->length,
		&ipk,
		&ctx->icc,
		&ctx->params,
		&ctx->oda,
		icc_pkey
	);
	if (r) {
		emv_debug_trace_msg("emv_rsa_retrieve_icc_pkey() failed; r=%d", r);
		if (r < 0) {
			emv_debug_error("Failed to retrieve ICC public key");
		} else {
			emv_debug_error("Failed to validate ICC certificate hash");
		}
		r = EMV_ODA_SAD_AUTH_FAILED;
		goto exit;
	}
	emv_debug_info("Valid ICC certificate hash");

	// Create Certification Authority Public Key (CAPK) Index - terminal (field 9F22)
	r = emv_tlv_list_push(
		&ctx->terminal,
		EMV_TAG_9F22_CERTIFICATION_AUTHORITY_PUBLIC_KEY_INDEX,
		1,
		capk_index->value,
		0
	);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);
		emv_debug_error("Internal error");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

exit:
	// Cleanse issuer public key because it contains up to 8 PAN digits
	crypto_cleanse(&ipk, sizeof(ipk));
	return r;
}

int emv_oda_apply_dda(struct emv_ctx_t* ctx)
{
	int r;
	const struct emv_tlv_t* un;
	struct emv_rsa_icc_pkey_t icc_pkey;
	const struct emv_tlv_t* ddol;
	struct emv_tlv_sources_t sources = EMV_TLV_SOURCES_INIT;
	uint8_t ddol_data_buf[EMV_CAPDU_DATA_MAX];
	size_t ddol_data_len = sizeof(ddol_data_buf);
	struct emv_tlv_list_t list = EMV_TLV_LIST_INIT;
	const struct emv_tlv_t* enc_sdad;
	struct emv_rsa_sdad_t sdad;

	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	if (!ctx->aid || !ctx->tvr || !ctx->tsi || !ctx->aip) {
		emv_debug_trace_msg("aid=%p, tvr=%p, tsi=%p, aip=%p",
			ctx->aid, ctx->tvr, ctx->tsi, ctx->aip
		);
		emv_debug_error("Invalid context variable");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	un = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_9F37_UNPREDICTABLE_NUMBER);
	if (!un) {
		// Unpredictable Number should have been created by
		// emv_initiate_application_processing()
		emv_debug_error("Unpredictable Number not found");
		return EMV_ODA_ERROR_INTERNAL;
	}

	// Assume that DDA has failed until the related steps have succeeded
	emv_debug_info("Select Dynamic Data Authentication (DDA)");
	ctx->tvr->value[0] |=
		EMV_TVR_DDA_FAILED |
		EMV_TVR_ICC_DATA_MISSING;
	ctx->tsi->value[0] |= EMV_TSI_OFFLINE_DATA_AUTH_PERFORMED;

	// Authenticate static application data and retrieve ICC public key
	// See EMV 4.4 Book 2, 6.1 - 6.4
	r = emv_oda_apply_sad_auth(ctx, &icc_pkey);
	if (r) {
		emv_debug_trace_msg("emv_oda_apply_sad_auth() failed; r=%d", r);

		if (r < 0 || r == EMV_ODA_ICC_DATA_MISSING) {
			// EMV_TVR_DDA_FAILED and EMV_TVR_ICC_DATA_MISSING already set in TVR
			// Return error as-is
			goto exit;
		}

		ctx->tvr->value[0] &= ~EMV_TVR_ICC_DATA_MISSING;
		if (r == EMV_ODA_SAD_AUTH_FAILED) {
			// EMV_TVR_DDA_FAILED already set in TVR
			r = EMV_ODA_DDA_FAILED;
			goto exit;
		}

		emv_debug_error("Internal error");
		// EMV_TVR_DDA_FAILED already set in TVR
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}
	ctx->tvr->value[0] &= ~EMV_TVR_ICC_DATA_MISSING;

	// Prepare DDOL
	// See EMV 4.4 Book 2, 6.5.1
	ddol = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F49_DDOL);
	if (!ddol) {
		emv_debug_info("Use default Dynamic Data Authentication Data Object List (DDOL)");
		ddol = emv_config_data_get(ctx, EMV_TAG_9F49_DDOL);
		if (!ddol) {
			// Presence of Default DDOL should have been confirmed by
			// emv_offline_data_authentication(), but if it is missing then
			// EMV 4.4 Book 2, 6.5.1 consider DDA to have failed and it is not
			// an internal error like other missing fields.
			emv_debug_error("Default Dynamic Data Authentication Data Object List (DDOL) not found");
			// EMV_TVR_DDA_FAILED already set in TVR
			r = EMV_ODA_DDA_FAILED;
			goto exit;
		}
	}

	// Validate DDOL
	// See EMV 4.4 Book 2, 6.5.1
	r = emv_dol_find_tag(
		ddol->value,
		ddol->length,
		EMV_TAG_9F37_UNPREDICTABLE_NUMBER,
		NULL
	);
	if (r < 0) {
		emv_debug_trace_msg("emv_dol_find_tag() failed; r=%d", r);
		emv_debug_error("Invalid Dynamic Data Authentication Data Object List (DDOL)");
		// EMV_TVR_DDA_FAILED already set in TVR
		r = EMV_ODA_DDA_FAILED;
		goto exit;
	}
	if (r > 0) {
		emv_debug_error("Dynamic Data Authentication Data Object List (DDOL) does not contain Unpredictable Number (9F37)");
		// EMV_TVR_DDA_FAILED already set in TVR
		r = EMV_ODA_DDA_FAILED;
		goto exit;
	}

	// Prepare ordered data sources
	r = emv_tlv_sources_init_from_ctx(&sources, ctx);
	if (r) {
		emv_debug_trace_msg("emv_tlv_sources_init_from_ctx() failed; r=%d", r);
		emv_debug_error("Failed to build DDOL sources");
		return EMV_ERROR_INTERNAL;
	}

	// Build DDOL data
	// See EMV 4.4 Book 3, 5.4
	r = emv_dol_build_data(
		ddol->value,
		ddol->length,
		&sources,
		ddol_data_buf,
		&ddol_data_len
	);
	if (r) {
		emv_debug_trace_msg("emv_dol_build_data() failed; r=%d", r);
		emv_debug_error("Failed to build DDOL data");
		// EMV_TVR_DDA_FAILED already set in TVR
		r = EMV_ODA_DDA_FAILED;
		goto exit;
	}

	// Authenticate ICC
	// See EMV 4.4 Book 2, 6.5.1
	r = emv_tal_internal_authenticate(
		ctx->ttl,
		ddol_data_buf,
		ddol_data_len,
		&list
	);
	if (r) {
		emv_debug_trace_msg("emv_tal_internal_authenticate() failed; r=%d", r);
		emv_debug_error("Error during dynamic data authentication");
		if (r == EMV_TAL_ERROR_INTERNAL || r == EMV_TAL_ERROR_INVALID_PARAMETER) {
			r = EMV_ODA_ERROR_INTERNAL;
		} else {
			r = EMV_ODA_ERROR_INT_AUTH_FAILED;
		}
		// Internal errors, parse errors or missing mandatory fields in
		// INTERNAL AUTHENTICATE response all require the terminal
		// to terminate the session
		// See EMV 4.4 Book 3, 6.5.9.4
		goto exit;
	}
	enc_sdad = emv_tlv_list_find_const(&list, EMV_TAG_9F4B_SIGNED_DYNAMIC_APPLICATION_DATA);
	if (!enc_sdad) {
		// Presence of SDAD should have been confirmed by
		// emv_tal_internal_authenticate()
		emv_debug_error("SDAD not found in INTERNAL AUTHENTICATE response");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Retrieve Signed Dynamic Application Data (SDAD)
	// See EMV 4.4 Book 2, 6.5.2
	r = emv_rsa_retrieve_sdad(
		enc_sdad->value,
		enc_sdad->length,
		&icc_pkey,
		ddol_data_buf,
		ddol_data_len,
		&sdad
	);
	if (r) {
		emv_debug_trace_msg("emv_rsa_retrieve_sdad() failed; r=%d", r);
		if (r < 0) {
			emv_debug_error("Failed to retrieve Signed Dynamic Application Data");
		} else {
			emv_debug_error("Failed to validate Signed Dynamic Application Data hash");
		}
		// EMV_TVR_DDA_FAILED already set in TVR
		r = EMV_ODA_DDA_FAILED;
		goto exit;
	}
	emv_debug_info("Valid Signed Dynamic Application Data hash");

	// Append INTERNAL AUTHENTICATE output to ICC data list
	r = emv_tlv_list_append(&ctx->icc, &list);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_append() failed; r=%d", r);

		// Internal error; terminate session
		emv_debug_error("Internal error");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Create ICC Dynamic Number (field 9F4C)
	// See EMV 4.4 Book 2, 6.5.2 (page 64)
	r = emv_tlv_list_push(
		&ctx->icc,
		EMV_TAG_9F4C_ICC_DYNAMIC_NUMBER,
		sdad.icc_dynamic_number_len,
		sdad.icc_dynamic_number,
		0
	);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);
		emv_debug_error("Internal error");
		// EMV_TVR_DDA_FAILED already set in TVR
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Successful DDA processing
	emv_debug_info("Dynamic Data Authentication (DDA) succeeded");
	ctx->tvr->value[0] &= ~EMV_TVR_DDA_FAILED;
	r = 0;
	goto exit;

exit:
	// Cleanse ICC public key because it contains the PAN
	crypto_cleanse(&icc_pkey, sizeof(icc_pkey));
	return r;
}

int emv_oda_apply_cda(struct emv_ctx_t* ctx)
{
	int r;
	struct emv_rsa_icc_pkey_t icc_pkey;

	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	if (!ctx->aid || !ctx->tvr || !ctx->tsi || !ctx->aip) {
		emv_debug_trace_msg("aid=%p, tvr=%p, tsi=%p, aip=%p",
			ctx->aid, ctx->tvr, ctx->tsi, ctx->aip
		);
		emv_debug_error("Invalid context variable");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	// Assume that CDA has failed until the related steps have succeeded. Note
	// that TSI is set here as if an error occurred and must be unset again at
	// the end of the function in preparation for GENAC1.
	// See EMV 4.4 Book 3, 10.3 (page 98)
	emv_debug_info("Select Combined DDA/Application Cryptogram Generation (CDA)");
	ctx->tvr->value[0] |=
		EMV_TVR_CDA_FAILED |
		EMV_TVR_ICC_DATA_MISSING;
	ctx->tsi->value[0] |= EMV_TSI_OFFLINE_DATA_AUTH_PERFORMED;

	// Authenticate static application data and retrieve ICC public key
	// See EMV 4.4 Book 2, 6.1 - 6.4
	r = emv_oda_apply_sad_auth(ctx, &icc_pkey);
	if (r) {
		emv_debug_trace_msg("emv_oda_apply_sad_auth() failed; r=%d", r);

		if (r < 0 || r == EMV_ODA_ICC_DATA_MISSING) {
			// EMV_TVR_CDA_FAILED and EMV_TVR_ICC_DATA_MISSING already set in TVR
			// Return error as-is
			goto exit;
		}

		ctx->tvr->value[0] &= ~EMV_TVR_ICC_DATA_MISSING;
		if (r == EMV_ODA_SAD_AUTH_FAILED) {
			// EMV_TVR_CDA_FAILED already set in TVR
			r = EMV_ODA_CDA_FAILED;
			goto exit;
		}

		emv_debug_error("Internal error");
		// EMV_TVR_CDA_FAILED already set in TVR
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}
	ctx->tvr->value[0] &= ~EMV_TVR_ICC_DATA_MISSING;

	// Successful CDA processing
	emv_debug_info("Combined DDA/Application Cryptogram Generation (CDA) applied");
	ctx->oda.icc_pkey = icc_pkey;
	ctx->tvr->value[0] &= ~EMV_TVR_CDA_FAILED;
	ctx->tsi->value[0] &= ~EMV_TSI_OFFLINE_DATA_AUTH_PERFORMED;
	r = 0;
	goto exit;

exit:
	// Cleanse ICC public key because it contains the PAN
	crypto_cleanse(&icc_pkey, sizeof(icc_pkey));
	return r;
}

int emv_oda_apply_fdda(struct emv_ctx_t* ctx)
{
	int r;
	const struct emv_tlv_t* un;
	const struct emv_tlv_t* card_auth_data;
	const struct emv_tlv_t* enc_sdad;
	struct emv_rsa_icc_pkey_t icc_pkey;
	// Default DDOL for fDDA version '01'
	// See EMV Contactless Book C-3 v2.12, Annex C.1, Table C-1
	uint8_t fdda_ddol[] = {
		0x9F, 0x37, 0x04, // Unpredictable Number (field 9F37)
		0x9F, 0x02, 0x06, // Amount, Authorised (field 9F02)
		0x5F, 0x2A, 0x02, // Transaction Currency Code (field 5F2A)
		0x9F, 0x69, 0x00, // Card Authentication Related Data (field 9F69)
	};
	struct emv_tlv_sources_t sources = EMV_TLV_SOURCES_INIT;
	uint8_t fdda_data_buf[EMV_CAPDU_DATA_MAX];
	size_t fdda_data_len = sizeof(fdda_data_buf);
	struct emv_rsa_sdad_t sdad;

	if (!ctx) {
		emv_debug_trace_msg("ctx=%p", ctx);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	if (!ctx->aid) {
		emv_debug_trace_msg("aid=%p", ctx->aid);
		emv_debug_error("Invalid context variable");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	un = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_9F37_UNPREDICTABLE_NUMBER);
	if (!un) {
		// Unpredictable Number should have been created by
		// emv_ep_create_common_kernel_data()
		emv_debug_error("Unpredictable Number not found");
		return EMV_ODA_ERROR_INTERNAL;
	}

	emv_debug_info("Select fast Dynamic Data Authentication (fDDA)");
	ctx->oda.method = EMV_ODA_METHOD_FDDA;

	// fDDA fails if AIP indicates that DDA is not supported
	// See EMV Contactless Book C-3 v2.12, Annex C.1
	if (!ctx->aip || !(ctx->aip->value[0] & EMV_AIP_DDA_SUPPORTED)) {
		emv_debug_error("AIP indicates that DDA is not supported");
		return EMV_ODA_FDDA_FAILED;
	}

	// Mandatory data objects for fDDA
	// See EMV Contactless Book C-3 v2.12, Annex A.2
	// See EMV Contactless Book C-3 v2.12, Annex C.1
	card_auth_data = emv_tlv_list_find_const(&ctx->icc, EMV_C3_TAG_9F69_CARD_AUTHENTICATION_RELATED_DATA);
	enc_sdad = emv_tlv_list_find_const(&ctx->icc, EMV_TAG_9F4B_SIGNED_DYNAMIC_APPLICATION_DATA);
	if (!card_auth_data || !enc_sdad) {
		emv_debug_trace_msg("card_auth_data=%p, enc_sdad=%p", card_auth_data, enc_sdad);
		emv_debug_error("Mandatory data object missing for fDDA");
		return EMV_ODA_ICC_DATA_MISSING;
	}

	// Validate Card Authentication Related Data (field 9F69)
	// See EMV Contactless Book C-3 v2.12, Annex A.2
	// See EMV Contactless Book C-3 v2.12, Annex C.1
	if (card_auth_data->length < 5 || card_auth_data->length > 16) {
		emv_debug_trace_data("9F69", card_auth_data->value, card_auth_data->length);
		emv_debug_error("Card Authentication Related Data (9F69) invalid");
		return EMV_ODA_FDDA_FAILED;
	}
	if (card_auth_data->value[0] != 0x01) {
		emv_debug_error("Unsupported fDDA version 0x%02X", card_auth_data->value[0]);
		return EMV_ODA_FDDA_FAILED;
	}

	// fDDA is not possible without the records for offline data authentication
	// See EMV Contactless Book C-3 v2.12, 2.4.1
	// See EMV Contactless Book C-3 v2.12, Annex A.2
	// See EMV Contactless Book C-3 v2.12, Annex C.1
	if (!ctx->oda.record_buf) {
		emv_debug_error("Records for offline data authentication not found");
		return EMV_ODA_ICC_DATA_MISSING;
	}

	// Authenticate static application data and retrieve ICC public key
	// See EMV Contactless Book C-3 v2.12, Annex C.1
	// See EMV 4.4 Book 2, 6.1 - 6.4
	r = emv_oda_apply_sad_auth(ctx, &icc_pkey);
	if (r) {
		emv_debug_trace_msg("emv_oda_apply_sad_auth() failed; r=%d", r);

		if (r < 0 || r == EMV_ODA_ICC_DATA_MISSING) {
			// Return error as-is
			goto exit;
		}

		if (r == EMV_ODA_SAD_AUTH_FAILED) {
			r = EMV_ODA_FDDA_FAILED;
			goto exit;
		}

		emv_debug_error("Internal error");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Prepare default DDOL using actual length of Card Authentication Related
	// Data (field 9F69)
	// See EMV Contactless Book C-3 v2.12, Annex C.1, Table C-1
	fdda_ddol[sizeof(fdda_ddol) - 1] = card_auth_data->length;

	// Prepare ordered data sources
	r = emv_tlv_sources_init_from_ctx(&sources, ctx);
	if (r) {
		emv_debug_trace_msg("emv_tlv_sources_init_from_ctx() failed; r=%d", r);
		emv_debug_error("Failed to build fDDA sources");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Build terminal dynamic data
	// See EMV Contactless Book C-3 v2.12, Annex C.1
	// See EMV 4.4 Book 3, 5.4
	r = emv_dol_build_data(
		fdda_ddol,
		sizeof(fdda_ddol),
		&sources,
		fdda_data_buf,
		&fdda_data_len
	);
	if (r) {
		emv_debug_trace_msg("emv_dol_build_data() failed; r=%d", r);
		emv_debug_error("Failed to build fDDA data");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Retrieve Signed Dynamic Application Data (SDAD). This also ensures that
	// the Signed Data Format is '05' as required for offline approval.
	// See EMV Contactless Book C-3 v2.12, Annex C.1
	// See EMV 4.4 Book 2, 6.5.2
	r = emv_rsa_retrieve_sdad(
		enc_sdad->value,
		enc_sdad->length,
		&icc_pkey,
		fdda_data_buf,
		fdda_data_len,
		&sdad
	);
	if (r) {
		emv_debug_trace_msg("emv_rsa_retrieve_sdad() failed; r=%d", r);
		if (r < 0) {
			emv_debug_error("Failed to retrieve Signed Dynamic Application Data");
		} else {
			emv_debug_error("Failed to validate Signed Dynamic Application Data hash");
		}
		r = EMV_ODA_FDDA_FAILED;
		goto exit;
	}
	emv_debug_info("Valid Signed Dynamic Application Data hash");

	// Create ICC Dynamic Number (field 9F4C)
	// See EMV 4.4 Book 2, 6.5.2 (page 64)
	r = emv_tlv_list_push(
		&ctx->icc,
		EMV_TAG_9F4C_ICC_DYNAMIC_NUMBER,
		sdad.icc_dynamic_number_len,
		sdad.icc_dynamic_number,
		0
	);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);
		emv_debug_error("Internal error");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Successful fDDA processing
	emv_debug_info("Fast Dynamic Data Authentication (fDDA) succeeded");
	r = 0;
	goto exit;

exit:
	// Cleanse ICC public key because it contains the PAN
	crypto_cleanse(&icc_pkey, sizeof(icc_pkey));
	return r;
}

int emv_oda_process_genac(
	struct emv_ctx_t* ctx,
	struct emv_tlv_list_t* genac_list
)
{
	int r;
	const struct emv_tlv_t* un;
	const struct emv_tlv_t* enc_sdad;
	struct emv_rsa_sdad_t sdad;
	const struct emv_tlv_t* cid_tlv;
	crypto_sha1_ctx_t sha1_ctx = NULL;
	uint8_t tdhc[SHA1_SIZE];

	if (!ctx || !genac_list) {
		emv_debug_trace_msg("ctx=%p, genac_list=%p", ctx, genac_list);
		emv_debug_error("Invalid parameter");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	if (!ctx->tvr || !ctx->tsi) {
		emv_debug_trace_msg("tvr=%p, tsi=%p", ctx->tvr, ctx->tsi);
		emv_debug_error("Invalid context variable");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}
	if (ctx->oda.method != EMV_ODA_METHOD_CDA) {
		emv_debug_trace_msg("method=%u", ctx->oda.method);
		emv_debug_error("Selected ODA is not CDA");
		return EMV_ODA_ERROR_INVALID_PARAMETER;
	}

	// Assume that CDA has failed until the related steps have succeeded
	emv_debug_info("Finalise Combined DDA/Application Cryptogram Generation (CDA)");
	ctx->tvr->value[0] |= EMV_TVR_CDA_FAILED;
	ctx->tsi->value[0] |= EMV_TSI_OFFLINE_DATA_AUTH_PERFORMED;

	un = emv_tlv_list_find_const(&ctx->terminal, EMV_TAG_9F37_UNPREDICTABLE_NUMBER);
	if (!un) {
		// Unpredictable Number should have been created by
		// emv_initiate_application_processing()
		emv_debug_error("Unpredictable Number not found");
		return EMV_ODA_ERROR_INTERNAL;
	}

	enc_sdad = emv_tlv_list_find_const(genac_list, EMV_TAG_9F4B_SIGNED_DYNAMIC_APPLICATION_DATA);
	if (!enc_sdad) {
		// Presence of SDAD should have been confirmed by emv_tal_genac()
		emv_debug_error("SDAD not found in GENAC response");
		return EMV_ODA_ERROR_INTERNAL;
	}

	// Retrieve Signed Dynamic Application Data (SDAD)
	// See EMV 4.4 Book 2, 6.6.2
	r = emv_rsa_retrieve_sdad(
		enc_sdad->value,
		enc_sdad->length,
		&ctx->oda.icc_pkey,
		un->value,
		un->length,
		&sdad
	);
	if (r) {
		emv_debug_trace_msg("emv_rsa_retrieve_sdad() failed; r=%d", r);
		if (r < 0) {
			emv_debug_error("Failed to retrieve Signed Dynamic Application Data");
		} else {
			emv_debug_error("Failed to validate Signed Dynamic Application Data hash");
		}
		// EMV_TVR_CDA_FAILED already set in TVR
		r = EMV_ODA_CDA_FAILED;
		goto exit;
	}
	emv_debug_info("Valid Signed Dynamic Application Data hash");

	// Validate Cryptogram Information Data (field 9F27)
	// See EMV 4.4 Book 2, 6.6.2, step 6
	cid_tlv = emv_tlv_list_find_const(genac_list, EMV_TAG_9F27_CRYPTOGRAM_INFORMATION_DATA);
	if (!cid_tlv) {
		// Presence of CID should have been confirmed by emv_tal_genac()
		emv_debug_error("CID not found in GENAC response");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}
	if (cid_tlv->length != 1 || cid_tlv->value[0] != sdad.cid) {
		emv_debug_error("CID mismatch");
		// EMV_TVR_CDA_FAILED already set in TVR
		r = EMV_ODA_CDA_FAILED;
		goto exit;
	}

	// Compute Transaction Data Hash Code
	// See EMV 4.4 Book 2, 6.6.2, step 10 - 11
	// - For GENAC1 use PDOL || CDOL1 || GENAC1 response (minus SDAD)
	// - For GENAC2 use PDOL || CDOL1 || CDOL2 || GENAC2 response (minus SDAD)
	r = crypto_sha1_init(&sha1_ctx);
	if (r) {
		emv_debug_trace_msg("crypto_sha1_init() failed; r=%d", r);
		emv_debug_error("Internal error");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}
	if (ctx->oda.pdol_data_len) {
		r = crypto_sha1_update(
			&sha1_ctx,
			ctx->oda.pdol_data,
			ctx->oda.pdol_data_len
		);
		if (r) {
			emv_debug_trace_msg("crypto_sha1_update() failed; r=%d", r);
			emv_debug_error("Internal error");
			r = EMV_ODA_ERROR_INTERNAL;
			goto exit;
		}
	}
	if (ctx->oda.cdol1_data_len) {
		r = crypto_sha1_update(
			&sha1_ctx,
			ctx->oda.cdol1_data,
			ctx->oda.cdol1_data_len
		);
		if (r) {
			emv_debug_trace_msg("crypto_sha1_update() failed; r=%d", r);
			emv_debug_error("Internal error");
			r = EMV_ODA_ERROR_INTERNAL;
			goto exit;
		}
	}
	if (ctx->oda.cdol2_data_len) {
		r = crypto_sha1_update(
			&sha1_ctx,
			ctx->oda.cdol2_data,
			ctx->oda.cdol2_data_len
		);
		if (r) {
			emv_debug_trace_msg("crypto_sha1_update() failed; r=%d", r);
			emv_debug_error("Internal error");
			r = EMV_ODA_ERROR_INTERNAL;
			goto exit;
		}
	}
	if (ctx->oda.genac_data_len) {
		r = crypto_sha1_update(
			&sha1_ctx,
			ctx->oda.genac_data,
			ctx->oda.genac_data_len
		);
		if (r) {
			emv_debug_trace_msg("crypto_sha1_update() failed; r=%d", r);
			emv_debug_error("Internal error");
			r = EMV_ODA_ERROR_INTERNAL;
			goto exit;
		}
	}
	r = crypto_sha1_finish(&sha1_ctx, tdhc);
	if (r) {
		emv_debug_trace_msg("crypto_sha1_finish() failed; r=%d", r);
		emv_debug_error("Internal error");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Verify Transaction Data Hash Code
	// See EMV 4.4 Book 2, 6.6.2, step 12
	emv_debug_trace_data("Computed TDHC", tdhc, sizeof(tdhc));
	emv_debug_trace_data("SDAD obj TDHC", sdad.txn_data_hash_code, sizeof(sdad.txn_data_hash_code));
	if (crypto_memcmp_s(tdhc, sdad.txn_data_hash_code, sizeof(sdad.txn_data_hash_code)) != 0) {
		emv_debug_error("Invalid Transaction Data Hash Code");
		// EMV_TVR_CDA_FAILED already set in TVR
		r = EMV_ODA_CDA_FAILED;
		goto exit;
	}

	// Create ICC Dynamic Number (field 9F4C)
	// See EMV 4.4 Book 2, 6.6.2 (page 71)
	r = emv_tlv_list_push(
		genac_list,
		EMV_TAG_9F4C_ICC_DYNAMIC_NUMBER,
		sdad.icc_dynamic_number_len,
		sdad.icc_dynamic_number,
		0
	);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);
		emv_debug_error("Internal error");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Create Application Cryptogram (field 9F26)
	// See EMV 4.4 Book 2, 6.6.2 (page 71)
	r = emv_tlv_list_push(
		genac_list,
		EMV_TAG_9F26_APPLICATION_CRYPTOGRAM,
		sizeof(sdad.cryptogram),
		sdad.cryptogram,
		0
	);
	if (r) {
		emv_debug_trace_msg("emv_tlv_list_push() failed; r=%d", r);
		emv_debug_error("Internal error");
		r = EMV_ODA_ERROR_INTERNAL;
		goto exit;
	}

	// Successful CDA processing
	emv_debug_info("Combined DDA/Application Cryptogram Generation (CDA) succeeded");
	ctx->tvr->value[0] &= ~EMV_TVR_CDA_FAILED;
	r = 0;
	goto exit;

exit:
	// Cleanse Signed Dynamic Application Data (SDAD) because it contains the
	// application cryptogram
	crypto_cleanse(&sdad, sizeof(sdad));
	crypto_sha1_free(&sha1_ctx);
	return r;
}
