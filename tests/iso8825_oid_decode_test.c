/**
 * @file iso8825_oid_decode_test.c
 * @brief Unit tests for ISO 8825-1 BER OID and RELATIVE-OID decoding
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

#include "iso8825_ber.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
	int r;
	struct iso8825_oid_t oid;
	struct iso8825_rel_oid_t rel_oid;
	struct iso8825_tlv_t tlv;

	printf("\nTesting decoding of OID with maximum number of components...\n");
	const uint8_t encoded_oid_max[] = { 0x2A, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A };
	r = iso8825_ber_oid_decode(encoded_oid_max, sizeof(encoded_oid_max), &oid);
	if (r) {
		fprintf(stderr, "iso8825_ber_oid_decode() failed; r=%d\n", r);
		return 1;
	}
	const uint32_t oid_max[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
	if (oid.length != sizeof(oid_max) / sizeof(oid_max[0]) ||
		memcmp(oid.value, oid_max, sizeof(oid_max)) != 0
	) {
		fprintf(stderr, "Decoded OID is incorrect\n");
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of OID with too many components...\n");
	const uint8_t encoded_oid_too_long[] = { 0x2A, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B };
	r = iso8825_ber_oid_decode(encoded_oid_too_long, sizeof(encoded_oid_too_long), &oid);
	if (r != -5) {
		fprintf(stderr, "Unexpected iso8825_ber_oid_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of OID with maximum encoded length...\n");
	const uint8_t encoded_oid_max_len[] = {
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
	};
	r = iso8825_ber_oid_decode(encoded_oid_max_len, sizeof(encoded_oid_max_len), &oid);
	if (r) {
		fprintf(stderr, "iso8825_ber_oid_decode() failed; r=%d\n", r);
		return 1;
	}
	const uint32_t oid_max_len[] = {
		2, 0xFFFFFFAF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
		0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	};
	if (oid.length != sizeof(oid_max_len) / sizeof(oid_max_len[0]) ||
		memcmp(oid.value, oid_max_len, sizeof(oid_max_len)) != 0
	) {
		fprintf(stderr, "Decoded OID is incorrect\n");
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of OID with subidentifier that is too large...\n");
	const uint8_t encoded_oid_subid_too_large[] = { 0x2A, 0x90, 0x80, 0x80, 0x80, 0x00 };
	r = iso8825_ber_oid_decode(encoded_oid_subid_too_large, sizeof(encoded_oid_subid_too_large), &oid);
	if (r != -3) {
		fprintf(stderr, "Unexpected iso8825_ber_oid_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of OID with incomplete subidentifier...\n");
	const uint8_t encoded_oid_subid_incomplete[] = { 0x2A, 0x86 };
	r = iso8825_ber_oid_decode(encoded_oid_subid_incomplete, sizeof(encoded_oid_subid_incomplete), &oid);
	if (r != -4) {
		fprintf(stderr, "Unexpected iso8825_ber_oid_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of RELATIVE-OID with maximum number of components...\n");
	const uint8_t encoded_rel_oid_max[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A };
	r = iso8825_ber_rel_oid_decode(encoded_rel_oid_max, sizeof(encoded_rel_oid_max), &rel_oid);
	if (r) {
		fprintf(stderr, "iso8825_ber_rel_oid_decode() failed; r=%d\n", r);
		return 1;
	}
	const uint32_t rel_oid_max[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
	if (rel_oid.length != sizeof(rel_oid_max) / sizeof(rel_oid_max[0]) ||
		memcmp(rel_oid.value, rel_oid_max, sizeof(rel_oid_max)) != 0
	) {
		fprintf(stderr, "Decoded RELATIVE-OID is incorrect\n");
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of RELATIVE-OID with too many components...\n");
	const uint8_t encoded_rel_oid_too_long[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B };
	r = iso8825_ber_rel_oid_decode(encoded_rel_oid_too_long, sizeof(encoded_rel_oid_too_long), &rel_oid);
	if (r != -5) {
		fprintf(stderr, "Unexpected iso8825_ber_rel_oid_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of RELATIVE-OID with maximum encoded length...\n");
	const uint8_t encoded_rel_oid_max_len[] = {
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
		0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
	};
	r = iso8825_ber_rel_oid_decode(encoded_rel_oid_max_len, sizeof(encoded_rel_oid_max_len), &rel_oid);
	if (r) {
		fprintf(stderr, "iso8825_ber_rel_oid_decode() failed; r=%d\n", r);
		return 1;
	}
	const uint32_t rel_oid_max_len[] = {
		0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
		0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
	};
	if (rel_oid.length != sizeof(rel_oid_max_len) / sizeof(rel_oid_max_len[0]) ||
		memcmp(rel_oid.value, rel_oid_max_len, sizeof(rel_oid_max_len)) != 0
	) {
		fprintf(stderr, "Decoded RELATIVE-OID is incorrect\n");
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of RELATIVE-OID with subidentifier that is too large...\n");
	const uint8_t encoded_rel_oid_subid_too_large[] = { 0x90, 0x80, 0x80, 0x80, 0x00 };
	r = iso8825_ber_rel_oid_decode(encoded_rel_oid_subid_too_large, sizeof(encoded_rel_oid_subid_too_large), &rel_oid);
	if (r != -3) {
		fprintf(stderr, "Unexpected iso8825_ber_rel_oid_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of RELATIVE-OID with incomplete subidentifier...\n");
	const uint8_t encoded_rel_oid_subid_incomplete[] = { 0x01, 0x86 };
	r = iso8825_ber_rel_oid_decode(encoded_rel_oid_subid_incomplete, sizeof(encoded_rel_oid_subid_incomplete), &rel_oid);
	if (r != -4) {
		fprintf(stderr, "Unexpected iso8825_ber_rel_oid_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of ASN.1 object with incomplete second subfield...\n");
	const uint8_t asn1_object_incomplete[] = { 0x06, 0x03, 0x2A, 0x03, 0x04, 0x1F };
	tlv = (struct iso8825_tlv_t){ ISO8825_BER_CONSTRUCTED | ASN1_SEQUENCE, sizeof(asn1_object_incomplete), asn1_object_incomplete, 0 };
	r = iso8825_ber_asn1_object_decode(&tlv, &oid);
	if (r != -4) {
		fprintf(stderr, "Unexpected iso8825_ber_asn1_object_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	return 0;
}
