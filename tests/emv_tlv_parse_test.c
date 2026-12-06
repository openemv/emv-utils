/**
 * @file emv_tlv_parse_test.c
 * @brief Unit tests for EMV TLV parsing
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

#include "emv_tlv.h"
#include "emv_utils_config.h"
#include "emv_tags.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
	int r;
	struct emv_tlv_list_t list = EMV_TLV_LIST_INIT;
	const uint8_t amount[] = { 0x9F, 0x02, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00 };
	uint8_t nested[sizeof(amount) + 2 * (EMV_UTILS_MAX_BER_DEPTH + 1)];
	size_t offset;

	// Wrap the primitive field in one more level of nesting than the maximum
	offset = sizeof(nested) - sizeof(amount);
	memcpy(nested + offset, amount, sizeof(amount));
	for (unsigned int i = 0; i < EMV_UTILS_MAX_BER_DEPTH + 1; ++i) {
		offset -= 2;
		nested[offset] = EMV_TAG_70_DATA_TEMPLATE;
		nested[offset + 1] = sizeof(nested) - offset - 2;
	}

	printf("\nTesting parsing of maximum nesting depth...\n");
	r = emv_tlv_parse(nested + 2, sizeof(nested) - 2, &list);
	if (r) {
		fprintf(stderr, "emv_tlv_parse() failed; r=%d\n", r);
		emv_tlv_list_clear(&list);
		return 1;
	}
	if (!list.front ||
		list.front != list.back ||
		list.front->tag != EMV_TAG_9F02_AMOUNT_AUTHORISED_NUMERIC ||
		list.front->length != 6 ||
		memcmp(list.front->value, amount + 3, 6) != 0
	) {
		fprintf(stderr, "Parsed EMV TLV list is incorrect\n");
		emv_tlv_list_clear(&list);
		return 1;
	}
	emv_tlv_list_clear(&list);
	printf("Success\n");

	printf("\nTesting parsing of excessive nesting depth...\n");
	r = emv_tlv_parse(nested, sizeof(nested), &list);
	emv_tlv_list_clear(&list);
	if (r != 2) {
		fprintf(stderr, "Unexpected emv_tlv_parse() return value; r=%d\n", r);
		return 1;
	}
	printf("Success\n");

	return 0;
}
