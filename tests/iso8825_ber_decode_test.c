/**
 * @file iso8825_ber_decode_test.c
 * @brief Unit tests for ISO 8825-1 BER decoding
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
#include <stdlib.h>

int main(void)
{
	int r;
	struct iso8825_tlv_t tlv;

	printf("\nTesting decoding of indefinite length form...\n");
	const uint8_t indefinite[] = { 0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00 };
	r = iso8825_ber_decode(indefinite, sizeof(indefinite), &tlv);
	if (r != 7) {
		fprintf(stderr, "Unexpected iso8825_ber_decode() return value; r=%d\n", r);
		return 1;
	}
	if (tlv.tag != (ISO8825_BER_CONSTRUCTED | ASN1_SEQUENCE) ||
		tlv.length != 3 ||
		tlv.value != indefinite + 2
	) {
		fprintf(stderr, "Decoded TLV is incorrect\n");
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of nested indefinite length form...\n");
	const uint8_t indefinite_nested[] = { 0x30, 0x80, 0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00 };
	r = iso8825_ber_decode(indefinite_nested, sizeof(indefinite_nested), &tlv);
	if (r != 11) {
		fprintf(stderr, "Unexpected iso8825_ber_decode() return value; r=%d\n", r);
		return 1;
	}
	if (tlv.tag != (ISO8825_BER_CONSTRUCTED | ASN1_SEQUENCE) ||
		tlv.length != 7 ||
		tlv.value != indefinite_nested + 2
	) {
		fprintf(stderr, "Decoded TLV is incorrect\n");
		return 1;
	}
	printf("Success\n");

	printf("\nTesting iteration over indefinite length form followed by definite length form...\n");
	const uint8_t indefinite_then_definite[] = { 0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0x04, 0x01, 0x0A };
	struct iso8825_ber_itr_t itr;
	r = iso8825_ber_itr_init(indefinite_then_definite, sizeof(indefinite_then_definite), &itr);
	if (r) {
		fprintf(stderr, "iso8825_ber_itr_init() failed; r=%d\n", r);
		return 1;
	}
	r = iso8825_ber_itr_next(&itr, &tlv);
	if (r != 7) {
		fprintf(stderr, "Unexpected iso8825_ber_itr_next() return value; r=%d\n", r);
		return 1;
	}
	if (tlv.tag != (ISO8825_BER_CONSTRUCTED | ASN1_SEQUENCE) ||
		tlv.length != 3 ||
		tlv.value != indefinite_then_definite + 2
	) {
		fprintf(stderr, "Decoded TLV is incorrect\n");
		return 1;
	}
	r = iso8825_ber_itr_next(&itr, &tlv);
	if (r != 3) {
		fprintf(stderr, "Unexpected iso8825_ber_itr_next() return value; r=%d\n", r);
		return 1;
	}
	if (tlv.tag != ASN1_OCTET_STRING ||
		tlv.length != 1 ||
		tlv.value != indefinite_then_definite + 9
	) {
		fprintf(stderr, "Decoded TLV is incorrect\n");
		return 1;
	}
	r = iso8825_ber_itr_next(&itr, &tlv);
	if (r != 0) {
		fprintf(stderr, "Unexpected iso8825_ber_itr_next() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of nested indefinite length form without outer end-of-contents...\n");
	const uint8_t indefinite_nested_no_eoc[] = { 0x30, 0x80, 0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00 };
	r = iso8825_ber_decode(indefinite_nested_no_eoc, sizeof(indefinite_nested_no_eoc), &tlv);
	if (r != -8) {
		fprintf(stderr, "Unexpected iso8825_ber_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of indefinite length form with invalid end-of-contents...\n");
	const uint8_t indefinite_invalid_eoc[] = { 0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x01, 0xFF };
	r = iso8825_ber_decode(indefinite_invalid_eoc, sizeof(indefinite_invalid_eoc), &tlv);
	if (r != -10) {
		fprintf(stderr, "Unexpected iso8825_ber_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of primitive indefinite length form...\n");
	const uint8_t indefinite_primitive[] = { 0x02, 0x80, 0x05, 0x00, 0x00 };
	r = iso8825_ber_decode(indefinite_primitive, sizeof(indefinite_primitive), &tlv);
	if (r != -6) {
		fprintf(stderr, "Unexpected iso8825_ber_decode() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	printf("\nTesting decoding of deeply nested indefinite length form...\n");
	const size_t depth = 100000;
	uint8_t* indefinite_deep = malloc(depth * 4);
	if (!indefinite_deep) {
		fprintf(stderr, "malloc() failed\n");
		return 1;
	}
	for (size_t i = 0; i < depth; ++i) {
		indefinite_deep[i * 2] = ISO8825_BER_CONSTRUCTED | ASN1_SEQUENCE;
		indefinite_deep[i * 2 + 1] = ISO8825_BER_LEN_INDEFINITE_FORM;
		indefinite_deep[depth * 2 + i * 2] = ASN1_EOC;
		indefinite_deep[depth * 2 + i * 2 + 1] = 0x00;
	}
	r = iso8825_ber_decode(indefinite_deep, depth * 4, &tlv);
	if (r != (int)(4 * depth)) {
		fprintf(stderr, "Unexpected iso8825_ber_decode() return value; r=%d\n", r);
		free(indefinite_deep);
		return 1;
	}
	if (tlv.tag != (ISO8825_BER_CONSTRUCTED | ASN1_SEQUENCE) ||
		tlv.length != 4 * (depth - 1) ||
		tlv.value != indefinite_deep + 2
	) {
		fprintf(stderr, "Decoded TLV is incorrect\n");
		free(indefinite_deep);
		return 1;
	}
	free(indefinite_deep);
	printf("Success\n");

	return 0;
}
