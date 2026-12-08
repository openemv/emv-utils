/**
 * @file iso8825_ber.c
 * @brief Basic Encoding Rules (BER) implementation
 *        (see ISO/IEC 8825-1:2021 or Rec. ITU-T X.690 02/2021)
 *
 * Copyright 2021, 2024-2026 Leon Lynch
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

#include "iso8825_ber.h"

#include <string.h>

int iso8825_ber_tag_decode(const void* ptr, size_t len, unsigned int* tag)
{
	const uint8_t* buf = ptr;
	size_t offset = 0;

	if (!ptr || !tag) {
		return -1;
	}
	if (!len) {
		// End of encoded data
		return 0;
	}

	// Ensure minimum encoded data length
	if (len < 1) {
		return -2;
	}

	// Decode tag octets
	if ((buf[offset] & ISO8825_BER_TAG_NUMBER_MASK) == ISO8825_BER_TAG_HIGH_FORM) {
		// High tag number form
		// See ISO 8825-1:2021, 8.1.2.4
		*tag = buf[offset];
		++offset;

		do {
			if (offset >= len) {
				// Not enough bytes remaining
				return -3;
			}

			if (offset >= sizeof(*tag)) {
				// Decoded tag field size is too small for next high tag
				// number form octet
				return -4;
			}

			// Shift next octet into tag
			*tag <<= 8;
			*tag |= buf[offset];
			++offset;

			// Read octets while highest bit is set
			// See ISO 8825-1:2021, 8.1.2.4.2
			if (!(buf[offset-1] & ISO8825_BER_TAG_HIGH_FORM_MORE)) {
				break;
			}
		} while (1);
	} else {
		// Low tag number form
		// See ISO 8825-1:2021, 8.1.2.2
		*tag = buf[offset];
		++offset;
	}

	return offset;
}

static int iso8825_ber_len_decode(const void* ptr, size_t len, unsigned int* length)
{
	const uint8_t* buf = ptr;
	size_t offset = 0;

	if (!ptr || !length) {
		return -1;
	}
	if (!len) {
		// End of encoded data
		return 0;
	}

	if (buf[offset] == ISO8825_BER_LEN_INDEFINITE_FORM) {
		// Indefinite form is not supported by this function
		return -2;
	}

	if (buf[offset] & ISO8825_BER_LEN_LONG_FORM) {
		// Long length form
		// See ISO 8825-1:2021, 8.1.3.5

		// Remaining bits indicate number of length octets
		size_t octet_count = buf[offset] & ISO8825_BER_LEN_LONG_FORM_COUNT_MASK;
		++offset;

		if (octet_count > sizeof(*length)) {
			// Decoded length field size is too small for long length
			// form octets
			return -14;
		}

		// Validate length octet count
		if (offset + octet_count > len) {
			return -15;
		}

		// Shift length octets into length field
		*length = 0;
		for (size_t i = 0; i < octet_count; ++i) {
			// Each subsequent octet is the next 8 bits of the length value
			// See ISO 8825-1:2021, 8.1.3.5
			*length <<= 8;
			*length |= buf[offset];
			++offset;
		}
	} else {
		// Short length form
		// Remaining bits indicate number of content octets
		// See ISO 8825-1:2021, 8.1.3.4
		*length = buf[offset];
		++offset;
	}

	return offset;
}

static int iso8825_ber_eoc_find(const void* ptr, size_t len, unsigned int* content_len)
{
	int r;
	const uint8_t* buf = ptr;
	size_t offset = 0;
	size_t nesting = 0;

	// BER decode content octets to find end-of-content without recursion by
	// counting the nested indefinite length form fields
	do {
		size_t inner_offset = offset;
		unsigned int inner_tag;
		unsigned int inner_length;

		r = iso8825_ber_tag_decode(buf + inner_offset, len - inner_offset, &inner_tag);
		if (r < 0) {
			// Error while decoding inner TLV
			return -7;
		}
		if (r == 0) {
			// Unexpected end-of-data before end-of-content
			return -8;
		}
		inner_offset += r;

		if (inner_offset >= len) {
			// Not enough bytes remaining for inner TLV length octets
			return -9;
		}

		// Check for end-of-content which must be two zero octets
		// See ISO 8825-1:2021, 8.1.5
		if (inner_tag == ASN1_EOC) {
			if (buf[inner_offset] != 0x00) {
				// Invalid end-of-content
				return -10;
			}

			if (!nesting) {
				// Exclude end-of-content from length
				*content_len = offset;
				return 0;
			}

			// Step over the end-of-content of the inner TLV
			--nesting;
			offset = inner_offset + 1;
			continue;
		}

		if (buf[inner_offset] == ISO8825_BER_LEN_INDEFINITE_FORM) {
			// Ensure that this is a constructed type
			if ((buf[offset] & ISO8825_BER_CONSTRUCTED) == 0) {
				// Inner TLV with indefinite length form is not constructed
				return -11;
			}

			// Step into the content of the inner TLV
			++nesting;
			offset = inner_offset + 1;
			continue;
		}

		r = iso8825_ber_len_decode(buf + inner_offset, len - inner_offset, &inner_length);
		if (r <= 0) {
			// Error while decoding inner TLV
			return -12;
		}
		inner_offset += r;

		// Validate inner TLV length
		if (inner_length > len - inner_offset) {
			// Error while decoding inner TLV
			return -13;
		}

		// Skip the content of the inner TLV
		offset = inner_offset + inner_length;
	} while (true);
}

int iso8825_ber_decode(const void* ptr, size_t len, struct iso8825_tlv_t* tlv)
{
	int r;
	const uint8_t* buf = ptr;
	size_t offset = 0;
	size_t eoc_len = 0;

	if (!ptr || !tlv) {
		return -1;
	}
	if (!len) {
		// End of encoded data
		return 0;
	}

	// Ensure minimum encoded data length
	// 1 byte tag and 1 byte length
	if (len < 2) {
		return -2;
	}

	// Decode tag octets
	r = iso8825_ber_tag_decode(ptr, len, &tlv->tag);
	if (r <= 0) {
		// Error or end of encoded data
		return r;
	}
	offset += r;

	if (offset >= len) {
		// Not enough bytes remaining
		return -5;
	}

	// Decode length octets
	if (buf[offset] == ISO8825_BER_LEN_INDEFINITE_FORM) {
		// Indefinite length form
		// See ISO 8825-1:2021, 8.1.3.6
		++offset;

		// Ensure that this is a constructed type
		if ((buf[0] & ISO8825_BER_CONSTRUCTED) == 0) {
			return -6;
		}

		r = iso8825_ber_eoc_find(buf + offset, len - offset, &tlv->length);
		if (r) {
			return r;
		}

		// End-of-content octets are part of the encoding, not the content
		// See ISO 8825-1:2021, 8.1.5
		eoc_len = 2;

	} else {
		// Definite length form
		r = iso8825_ber_len_decode(buf + offset, len - offset, &tlv->length);
		if (r < 0) {
			return r;
		}
		offset += r;
	}

	// Validate tag length
	if (tlv->length > len - offset) {
		return -16;
	}

	// Consume encoded data
	tlv->value = &buf[offset];
	offset += tlv->length + eoc_len;

	// Capture class and primitive/constructed bits as flags
	tlv->flags = buf[0] & (ISO8825_BER_CLASS_MASK | ISO8825_BER_CONSTRUCTED);

	return offset;
}

static unsigned int iso8825_ber_tag_octet_count(unsigned int tag)
{
	unsigned int octet_count = sizeof(tag);

	// Find most significant non-zero octet of BER encoded tag
	// See ISO 8825-1:2021, 8.1.2
	while (octet_count > 1 && (tag >> ((octet_count - 1) * 8)) == 0) {
		--octet_count;
	}

	return octet_count;
}

int iso8825_ber_tag_compute_encoded_length(unsigned int tag)
{
	unsigned int octet_count;
	uint8_t first_octet;

	octet_count = iso8825_ber_tag_octet_count(tag);
	first_octet = (tag >> ((octet_count - 1) * 8)) & 0xFF;

	if (octet_count == 1) {
		// Low tag number form
		// See ISO 8825-1:2021, 8.1.2.2
		if ((first_octet & ISO8825_BER_TAG_NUMBER_MASK) == ISO8825_BER_TAG_HIGH_FORM) {
			// High tag number form requires subsequent octets
			return -1;
		}

		return octet_count;
	}

	// High tag number form
	// See ISO 8825-1:2021, 8.1.2.4
	if ((first_octet & ISO8825_BER_TAG_NUMBER_MASK) != ISO8825_BER_TAG_HIGH_FORM) {
		// Low tag number form cannot have subsequent octets
		return -2;
	}

	for (unsigned int i = 1; i < octet_count; ++i) {
		uint8_t octet = (tag >> ((octet_count - 1 - i) * 8)) & 0xFF;

		// All but the last octet must indicate that more octets follow
		// See ISO 8825-1:2021, 8.1.2.4.2
		if (i < octet_count - 1) {
			if (!(octet & ISO8825_BER_TAG_HIGH_FORM_MORE)) {
				return -3;
			}
		} else {
			if (octet & ISO8825_BER_TAG_HIGH_FORM_MORE) {
				return -4;
			}
		}
	}

	return octet_count;
}

int iso8825_ber_tag_encode(unsigned int tag, void* ptr, size_t* len)
{
	int r;
	uint8_t* buf = ptr;
	size_t remaining_len;
	unsigned int octet_count;

	if (!ptr || !len) {
		return -1;
	}
	remaining_len = *len;
	*len = 0;

	r = iso8825_ber_tag_compute_encoded_length(tag);
	if (r <= 0) {
		// Invalid BER encoded tag
		return -2;
	}
	octet_count = r;

	if (octet_count > remaining_len) {
		// Not enough space in output buffer
		return -3;
	}

	// Encode tag octets from the most significant octet onwards
	// See ISO 8825-1:2021, 8.1.2
	for (unsigned int i = octet_count; i; --i) {
		buf[*len] = (tag >> ((i - 1) * 8)) & 0xFF;
		++*len;
	}

	return 0;
}

int iso8825_ber_len_compute_encoded_length(unsigned int length)
{
	// Short length form uses a single octet
	// See ISO 8825-1:2021, 8.1.3.4
	if (length < ISO8825_BER_LEN_LONG_FORM) {
		return 1;
	}

	// Long length form uses an initial octet followed by the length octets
	// See ISO 8825-1:2021, 8.1.3.5
	if (length <= 0xFF) {
		return 1 + 1;
	}
	if (length <= 0xFFFF) {
		return 1 + 2;
	}
	if (length <= 0xFFFFFF) {
		return 1 + 3;
	}

	return 1 + 4;
}

int iso8825_ber_len_encode(unsigned int length, void* ptr, size_t* len)
{
	uint8_t* buf = ptr;
	size_t remaining_len;
	unsigned int octet_count;

	if (!ptr || !len) {
		return -1;
	}
	remaining_len = *len;
	*len = 0;

	octet_count = iso8825_ber_len_compute_encoded_length(length);
	if (octet_count > remaining_len) {
		// Not enough space in output buffer
		return -2;
	}

	if (octet_count == 1) {
		// Short length form
		// See ISO 8825-1:2021, 8.1.3.4
		buf[0] = length;
		*len = 1;

		return 0;
	}

	// Long length form
	// Remaining bits of the initial octet indicate the number of length octets
	// See ISO 8825-1:2021, 8.1.3.5
	buf[0] = ISO8825_BER_LEN_LONG_FORM | (octet_count - 1);
	*len = 1;

	// Each subsequent octet is the next 8 bits of the length value
	// See ISO 8825-1:2021, 8.1.3.5
	for (unsigned int i = octet_count - 1; i; --i) {
		buf[*len] = (length >> ((i - 1) * 8)) & 0xFF;
		++*len;
	}

	return 0;
}

int iso8825_ber_compute_encoded_length(const struct iso8825_tlv_t* tlv)
{
	int r;
	unsigned int total;

	if (!tlv) {
		return -1;
	}

	// Tag octets
	r = iso8825_ber_tag_compute_encoded_length(tlv->tag);
	if (r <= 0) {
		// Invalid BER encoded tag
		return -2;
	}
	total = r;

	// Length octets
	r = iso8825_ber_len_compute_encoded_length(tlv->length);
	if (r <= 0) {
		// This should never happen
		return -3;
	}
	total += r;

	// Content octets
	if (total + tlv->length > 0xFFFF) {
		// Content should not be excessively large
		return -4;
	}
	total += tlv->length;

	return total;
}

int iso8825_ber_encode(const struct iso8825_tlv_t* tlv, void* ptr, size_t* len)
{
	int r;
	uint8_t* buf = ptr;
	size_t remaining_len;
	size_t octet_count;

	if (!ptr || !tlv || !len) {
		return -1;
	}
	remaining_len = *len;
	*len = 0;

	if (tlv->length && !tlv->value) {
		return -2;
	}

	r = iso8825_ber_compute_encoded_length(tlv);
	if (r <= 0) {
		// Invalid TLV structure
		return -3;
	}
	if ((size_t)r > remaining_len) {
		// Not enough space in output buffer
		return -4;
	}

	// Encode tag octets
	octet_count = remaining_len;
	r = iso8825_ber_tag_encode(tlv->tag, buf, &octet_count);
	if (r) {
		return -5;
	}
	*len += octet_count;
	remaining_len -= octet_count;

	// Encode length octets
	octet_count = remaining_len;
	r = iso8825_ber_len_encode(tlv->length, buf + *len, &octet_count);
	if (r) {
		return -6;
	}
	*len += octet_count;
	remaining_len -= octet_count;

	// Encode content octets
	if (tlv->length) {
		if (tlv->length > remaining_len) {
			// Not enough space in output buffer
			return -7;
		}
		memcpy(buf + *len, tlv->value, tlv->length);
		*len += tlv->length;
	}

	return 0;
}

static uint8_t iso8825_ber_tag_first_octet(unsigned int tag)
{
	return (tag >> ((iso8825_ber_tag_octet_count(tag) - 1) * 8)) & 0xFF;
}

bool iso8825_ber_tag_is_constructed(unsigned int tag)
{
	// Primitive/constructed bit is in the first octet of the BER encoded tag
	// See ISO 8825-1:2021, 8.1.2.5
	return (iso8825_ber_tag_first_octet(tag) & ISO8825_BER_CONSTRUCTED) != 0;
}

bool iso8825_ber_is_string(const struct iso8825_tlv_t* tlv)
{
	if (!tlv) {
		return false;
	}

	switch (tlv->tag) {
		// ASN.1 character string types, as well as derived types that can
		// also be interpreted as strings
		// See ISO 8824-1:2021, 41.1, table 8
		// See ISO 8824-1:2021, Annex H
		case ASN1_OBJECT_DESCRIPTOR: // See ISO 8824-1:2021, 48.3
		case ASN1_UTF8STRING:
		case ASN1_TIME: // See ISO 8824-1:2021, 38.1.3
		case ASN1_NUMERICSTRING:
		case ASN1_PRINTABLESTRING:
		case ASN1_TELETEXSTRING:
		case ASN1_VIDEOTEXSTRING:
		case ASN1_IA5STRING:
		case ASN1_UTCTIME: // See ISO 8824-1:2021, 47.3
		case ASN1_GENERALIZEDTIME: // See ISO 8824-1:2021, 46.3
		case ASN1_GRAPHICSTRING:
		case ASN1_VISIBLESTRING:
		case ASN1_GENERALSTRING:
		case ASN1_UNIVERSALSTRING:
		case ASN1_CHARACTERSTRING: // See ISO 824-1:2021, 44.1
		case ASN1_BMPSTRING:
		case ASN1_DATE: // See ISO 8824-1:2021, 38.4.1
		case ASN1_TIME_OF_DAY: // See ISO 8824-1:2021, 38.4.2
		case ASN1_DATE_TIME: // See ISO 8824-1:2021, 38.4.3
		case ASN1_DURATION: // See ISO 8824-1:2021, 38.4.4
		case ASN1_OID_IRI: // See ISO 8825-1:2021, 8.21.2
		case ASN1_RELATIVE_OID_IRI: // See ISO 8825-1:2021, 8.22.2
			return true;

		default:
			return false;
	}
}

int iso8825_ber_itr_init(const void* ptr, size_t len, struct iso8825_ber_itr_t* itr)
{
	if (!ptr || !itr) {
		return -1;
	}

	itr->ptr = ptr;
	itr->len = len;

	return 0;
}

int iso8825_ber_itr_next(struct iso8825_ber_itr_t* itr, struct iso8825_tlv_t* tlv)
{
	int r;

	if (!itr || !tlv) {
		return -1;
	}

	r = iso8825_ber_decode(itr->ptr, itr->len, tlv);
	if (r > 0) {
		// Advance iterator
		itr->ptr += r;
		itr->len -= r;
	}

	return r;
}

int iso8825_ber_oid_decode(const void* ptr, size_t len, struct iso8825_oid_t* oid)
{
	const uint8_t* buf = ptr;

	if (!ptr || !oid || !len) {
		return -1;
	}
	memset(oid, 0, sizeof(*oid));

	// Assume a maximum of 5 octets per OID subidentifier and that the first
	// subidentifier is derived from the first two object identifier components
	if (len > (sizeof(oid->value) / sizeof(oid->value[0]) - 1) * 5) {
		// OID too long
		return -2;
	}

	// See ISO 8825-1:2021, 8.19
	while (len && oid->length < sizeof(oid->value) / sizeof(oid->value[0])) {
		uint32_t subid = 0;
		bool last_octet = false;

		// Decode multibyte subidentifier
		while (len) {
			// Determine whether it is the last octet of the subidentifier
			// See ISO 8825-1:2021, 8.19.2
			last_octet = !(*buf & 0x80);

			if ((subid >> 25) != 0) { // Fewer than 7 of 32 bits left
				// Subidentifier too large
				return -3;
			}

			// Extract the next 7 bits of the subidentifier
			// See ISO 8825-1:2021, 8.19.2
			subid <<= 7;
			subid |= *buf & 0x7F;
			++buf;
			--len;

			if (last_octet)
				break;
		}

		if (!last_octet) {
			// Last octet of subidentifier is missing
			return -4;
		}

		// Store subidentifier
		if (oid->length == 0) {
			// First subidentifier is derived from the first two object
			// identifier components
			// See ISO 8825-1:2021, 8.19.4
			if (subid < 40) { // ITU-T
				oid->value[0] = ASN1_OID_ITU_T;
				oid->value[1] = subid;
			} else if (subid < 80) { // ISO
				oid->value[0] = ASN1_OID_ISO;
				oid->value[1] = subid - 40;
			} else { // joint-iso-itu-t
				oid->value[0] = ASN1_OID_JOINT;
				oid->value[1] = subid - 80;
			}
			oid->length = 2;
		} else {
			// Other subidentifier
			oid->value[oid->length] = subid;
			++oid->length;
		}
	}

	// Confirm that entire OID was decoded
	if (len) {
		// OID too long
		return -5;
	}

	return 0;
}

int iso8825_ber_oid_encode(const struct iso8825_oid_t* oid, void* ptr, size_t* len)
{
	uint8_t* buf = ptr;
	size_t remaining_len;

	if (!ptr || !oid || !len) {
		return -1;
	}
	remaining_len = *len;
	*len = 0;

	if (oid->length < 2 ||
		oid->length > sizeof(oid->value) / sizeof(oid->value[0])
	) {
		return -2;
	}

	// Each subidentifier requires at least one octet and the first
	// subidentifier is derived from the first two object identifier
	// components
	if (remaining_len < oid->length - 1) {
		// OID too long for output buffer
		return -3;
	}

	// Validate first two object identifier components
	// See ISO 8825-1:2021, 8.19.4
	if (oid->value[0] > ASN1_OID_JOINT ||
		(oid->value[0] < ASN1_OID_JOINT && oid->value[1] >= 40) ||
		oid->value[1] > UINT32_MAX - (40 * 2)
	) {
		return -4;
	}

	// Encode object identifier components
	// See ISO 8825-1:2021, 8.19
	for (unsigned int i = 1; i < oid->length; ++i) {
		uint32_t subid;

		// Pack object identifier components as subidentifiers
		if (i == 1) {
			// First subidentifier is derived from the first two object
			// identifier components
			// See ISO 8825-1:2021, 8.19.4
			subid = oid->value[0] * 40 + oid->value[1];
		} else {
			// Remaining subidentifiers
			// See ISO 8825-1:2021, 8.19.5
			subid = oid->value[i];
		}

		// Find encoded octet length of subidentifier (assume 32-bit)
		unsigned int subid_octets = 5;
		unsigned int subid_shift = 28;
		while (subid_octets && (subid >> subid_shift) == 0) {
			subid_octets -= 1;
			subid_shift -= 7;
		}

		if (subid_octets == 0) {
			// Encode zero subidentifier using a single octet
			subid_octets = 1;
		}

		if (subid_octets > remaining_len) {
			// Not enough space in output buffer
			return -5;
		}

		// Encode multibyte subidentifier
		while (subid_octets--) {
			// Note that subid_octets has already been decremented above
			// and can be multiplied by 7 for the shift value
			buf[*len] = (subid >> (subid_octets * 7)) & 0x7F;

			// Set the highest bit for all but the last octet
			if (subid_octets) {
				buf[*len] |= 0x80;
			}

			// Advance
			++*len;
			--remaining_len;
		}
	}

	return 0;
}

int iso8825_ber_rel_oid_decode(const void* ptr, size_t len, struct iso8825_rel_oid_t* rel_oid)
{
	const uint8_t* buf = ptr;

	if (!ptr || !rel_oid || !len) {
		return -1;
	}
	memset(rel_oid, 0, sizeof(*rel_oid));

	// Assume a maximum of 5 octets per RELATIVE-OID subidentifier
	if (len > sizeof(rel_oid->value) / sizeof(rel_oid->value[0]) * 5) {
		// RELATIVE-OID too long
		return -2;
	}

	// See ISO 8825-1:2021, 8.20
	while (len && rel_oid->length < sizeof(rel_oid->value) / sizeof(rel_oid->value[0])) {
		uint32_t subid = 0;
		bool last_octet = false;

		// Decode multibyte subidentifier
		while (len) {
			// Determine whether it is the last octet of the subidentifier
			// See ISO 8825-1:2021, 8.20.2
			last_octet = !(*buf & 0x80);

			if ((subid >> 25) != 0) { // Fewer than 7 of 32 bits left
				// Subidentifier too large
				return -3;
			}

			// Extract the next 7 bits of the subidentifier
			// See ISO 8825-1:2021, 8.20.2
			subid <<= 7;
			subid |= *buf & 0x7F;
			++buf;
			--len;

			if (last_octet)
				break;
		}

		if (!last_octet) {
			// Last octet of subidentifier is missing
			return -4;
		}

		// Store subidentifier
		rel_oid->value[rel_oid->length] = subid;
		++rel_oid->length;
	}

	// Confirm that entire RELATIVE-OID was decoded
	if (len) {
		// RELATIVE-OID too long
		return -5;
	}

	return 0;
}

int iso8825_ber_asn1_object_decode(
	const struct iso8825_tlv_t* tlv,
	struct iso8825_oid_t* oid
)
{
	int r;
	struct iso8825_tlv_t oid_tlv;
	struct iso8825_tlv_t other_tlv;
	unsigned int offset;

	if (!tlv || !tlv->length || !tlv->value) {
		return -1;
	}

	if (tlv->tag != (ISO8825_BER_CONSTRUCTED | ASN1_SEQUENCE)) {
		// Type is not a constructed sequence field
		return 0;
	}
	if (tlv->length < 6) { // OID TLV of 4 bytes + other TLV of 2 bytes
		// Length too short to contain OID subfield and another subfield
		return 0;
	}
	if (tlv->value[0] != ASN1_OBJECT_IDENTIFIER) {
		// First subfield is not an OID
		return 0;
	}

	// Decode first subfield
	r = iso8825_ber_decode(tlv->value, tlv->length, &oid_tlv);
	if (r < 0) {
		// BER decoding error
		return -2;
	}
	if (r > tlv->length) {
		// Unknown BER decoding anomaly
		return -3;
	}
	if (oid_tlv.tag != ASN1_OBJECT_IDENTIFIER) {
		// First subfield is not an OID
		return 0;
	}
	if (r == tlv->length) {
		// Constructed field only contains single subfield
		return 0;
	}
	// Remember offset of second field
	offset = r;

	// Decode second subfield
	r = iso8825_ber_decode(tlv->value + offset, tlv->length - offset, &other_tlv);
	if (r < 0) {
		// BER decoding error
		return -4;
	}
	if (r > tlv->length - offset) {
		// Unknown BER decoding anomaly
		return -5;
	}
	if (r == 0) {
		// No second subfield
		return 0;
	}

	if (oid) {
		r = iso8825_ber_oid_decode(oid_tlv.value, oid_tlv.length, oid);
		if (r) {
			// OID decoding error
			return -6;
		}
	}

	return offset;
}
