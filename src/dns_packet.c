#include "dns_packet.h"

#include <ctype.h>
#include <string.h>

uint16_t dns_read_u16(const uint8_t *packet, size_t offset)
{
    return (uint16_t)(((uint16_t)packet[offset] << 8) | packet[offset + 1]);
}

uint32_t dns_read_u32(const uint8_t *packet, size_t offset)
{
    return ((uint32_t)packet[offset] << 24) |
           ((uint32_t)packet[offset + 1] << 16) |
           ((uint32_t)packet[offset + 2] << 8) |
           (uint32_t)packet[offset + 3];
}

void dns_write_u16(uint8_t *packet, size_t offset, uint16_t value)
{
    packet[offset] = (uint8_t)(value >> 8);
    packet[offset + 1] = (uint8_t)(value & 0xffu);
}

void dns_write_u32(uint8_t *packet, size_t offset, uint32_t value)
{
    packet[offset] = (uint8_t)(value >> 24);
    packet[offset + 1] = (uint8_t)((value >> 16) & 0xffu);
    packet[offset + 2] = (uint8_t)((value >> 8) & 0xffu);
    packet[offset + 3] = (uint8_t)(value & 0xffu);
}

int dns_parse_header(const uint8_t *packet, size_t len, DnsHeader *header)
{
    if (len < DNS_HEADER_SIZE) {
        return -1;
    }

    header->id = dns_read_u16(packet, 0);
    header->flags = dns_read_u16(packet, 2);
    header->qdcount = dns_read_u16(packet, 4);
    header->ancount = dns_read_u16(packet, 6);
    header->nscount = dns_read_u16(packet, 8);
    header->arcount = dns_read_u16(packet, 10);
    return 0;
}

void dns_write_header(uint8_t *packet, const DnsHeader *header)
{
    dns_write_u16(packet, 0, header->id);
    dns_write_u16(packet, 2, header->flags);
    dns_write_u16(packet, 4, header->qdcount);
    dns_write_u16(packet, 6, header->ancount);
    dns_write_u16(packet, 8, header->nscount);
    dns_write_u16(packet, 10, header->arcount);
}

uint16_t dns_get_id(const uint8_t *packet)
{
    return dns_read_u16(packet, 0);
}

void dns_set_id(uint8_t *packet, uint16_t id)
{
    dns_write_u16(packet, 0, id);
}

int dns_is_response(const uint8_t *packet, size_t len)
{
    if (len < DNS_HEADER_SIZE) {
        return 0;
    }
    return (dns_read_u16(packet, 2) & 0x8000u) != 0;
}

unsigned dns_opcode(uint16_t flags)
{
    return (unsigned)((flags >> 11) & 0x0fu);
}

int dns_skip_name(const uint8_t *packet, size_t len, size_t *offset)
{
    size_t pos = *offset;

    while (pos < len) {
        uint8_t label_len = packet[pos++];
        if (label_len == 0) {
            *offset = pos;
            return 0;
        }
        if ((label_len & 0xc0u) == 0xc0u) {
            if (pos >= len) {
                return -1;
            }
            *offset = pos + 1;
            return 0;
        }
        if ((label_len & 0xc0u) != 0 || pos + label_len > len) {
            return -1;
        }
        pos += label_len;
    }

    return -1;
}

int dns_read_name(const uint8_t *packet, size_t len, size_t *offset, char *out, size_t out_len)
{
    size_t pos = *offset;
    size_t out_pos = 0;
    size_t jumps = 0;
    int jumped = 0;

    if (out_len == 0) {
        return -1;
    }

    while (pos < len) {
        uint8_t label_len = packet[pos++];
        if (label_len == 0) {
            if (!jumped) {
                *offset = pos;
            }
            if (out_pos == 0) {
                if (out_len < 2) {
                    return -1;
                }
                out[out_pos++] = '.';
            }
            out[out_pos] = '\0';
            return 0;
        }

        if ((label_len & 0xc0u) == 0xc0u) {
            uint16_t ptr;
            if (pos >= len) {
                return -1;
            }
            ptr = (uint16_t)(((label_len & 0x3fu) << 8) | packet[pos++]);
            if (ptr >= len || ++jumps > 16) {
                return -1;
            }
            if (!jumped) {
                *offset = pos;
            }
            pos = ptr;
            jumped = 1;
            continue;
        }

        if ((label_len & 0xc0u) != 0 || pos + label_len > len) {
            return -1;
        }
        if (out_pos != 0) {
            if (out_pos + 1 >= out_len) {
                return -1;
            }
            out[out_pos++] = '.';
        }
        if (out_pos + label_len >= out_len) {
            return -1;
        }
        for (uint8_t i = 0; i < label_len; ++i) {
            out[out_pos++] = (char)tolower(packet[pos + i]);
        }
        pos += label_len;
    }

    return -1;
}

int dns_parse_question(const uint8_t *packet, size_t len, DnsQuestion *question)
{
    DnsHeader header;
    size_t offset = DNS_HEADER_SIZE;

    if (dns_parse_header(packet, len, &header) != 0 || header.qdcount < 1) {
        return -1;
    }

    memset(question, 0, sizeof(*question));
    question->question_offset = offset;

    if (dns_read_name(packet, len, &offset, question->qname, sizeof(question->qname)) != 0) {
        return -1;
    }
    if (offset + 4 > len) {
        return -1;
    }

    question->qtype = dns_read_u16(packet, offset);
    question->qclass = dns_read_u16(packet, offset + 2);
    offset += 4;
    question->question_len = offset - question->question_offset;
    return 0;
}

static uint16_t response_flags(uint16_t query_flags, uint8_t rcode)
{
    uint16_t flags = 0x8000u;
    flags |= (uint16_t)(query_flags & 0x0100u);
    flags |= 0x0080u;
    flags |= (uint16_t)(rcode & 0x0fu);
    return flags;
}

int dns_build_a_response(const uint8_t *query, size_t query_len, const DnsQuestion *question,
                         uint32_t ipv4_network_order, uint8_t *out, size_t out_cap, size_t *out_len)
{
    DnsHeader header;
    size_t base_len = question->question_offset + question->question_len;
    size_t pos = base_len;

    if (dns_parse_header(query, query_len, &header) != 0 || base_len > query_len) {
        return -1;
    }
    if (pos + 16 > out_cap) {
        return -1;
    }

    memcpy(out, query, base_len);
    header.flags = response_flags(header.flags, 0);
    header.qdcount = 1;
    header.ancount = 1;
    header.nscount = 0;
    header.arcount = 0;
    dns_write_header(out, &header);

    out[pos++] = 0xc0u;
    out[pos++] = 0x0cu;
    dns_write_u16(out, pos, DNS_TYPE_A);
    pos += 2;
    dns_write_u16(out, pos, DNS_CLASS_IN);
    pos += 2;
    dns_write_u32(out, pos, DNS_DEFAULT_LOCAL_TTL);
    pos += 4;
    dns_write_u16(out, pos, 4);
    pos += 2;
    memcpy(out + pos, &ipv4_network_order, 4);
    pos += 4;

    *out_len = pos;
    return 0;
}

int dns_build_error_response(const uint8_t *query, size_t query_len, const DnsQuestion *question,
                             uint8_t rcode, uint8_t *out, size_t out_cap, size_t *out_len)
{
    DnsHeader header;
    size_t base_len = DNS_HEADER_SIZE;

    if (dns_parse_header(query, query_len, &header) != 0) {
        return -1;
    }
    if (question != NULL && question->question_len > 0) {
        base_len = question->question_offset + question->question_len;
    } else if (query_len < DNS_HEADER_SIZE) {
        return -1;
    }
    if (base_len > query_len || base_len > out_cap) {
        return -1;
    }

    memcpy(out, query, base_len);
    header.flags = response_flags(header.flags, rcode);
    header.qdcount = question != NULL && question->question_len > 0 ? 1 : 0;
    header.ancount = 0;
    header.nscount = 0;
    header.arcount = 0;
    dns_write_header(out, &header);
    *out_len = base_len;
    return 0;
}

int dns_extract_min_a_ttl(const uint8_t *packet, size_t len, uint32_t *min_ttl)
{
    DnsHeader header;
    size_t offset = DNS_HEADER_SIZE;
    uint32_t best = 0;
    int found = 0;

    if (dns_parse_header(packet, len, &header) != 0 || (header.flags & 0x000fu) != 0) {
        return -1;
    }

    for (uint16_t i = 0; i < header.qdcount; ++i) {
        if (dns_skip_name(packet, len, &offset) != 0 || offset + 4 > len) {
            return -1;
        }
        offset += 4;
    }

    for (uint16_t i = 0; i < header.ancount; ++i) {
        uint16_t type;
        uint16_t class_code;
        uint32_t ttl;
        uint16_t rdlength;

        if (dns_skip_name(packet, len, &offset) != 0 || offset + 10 > len) {
            return -1;
        }
        type = dns_read_u16(packet, offset);
        class_code = dns_read_u16(packet, offset + 2);
        ttl = dns_read_u32(packet, offset + 4);
        rdlength = dns_read_u16(packet, offset + 8);
        offset += 10;
        if (offset + rdlength > len) {
            return -1;
        }

        if (type == DNS_TYPE_A && class_code == DNS_CLASS_IN && rdlength == 4 && ttl > 0) {
            if (!found || ttl < best) {
                best = ttl;
            }
            found = 1;
        }
        offset += rdlength;
    }

    if (!found) {
        return -1;
    }
    *min_ttl = best;
    return 0;
}
