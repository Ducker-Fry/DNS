#ifndef DNS_PACKET_H
#define DNS_PACKET_H

#include <stddef.h>
#include <stdint.h>

#define DNS_HEADER_SIZE 12
#define DNS_MAX_PACKET_SIZE 4096
#define DNS_MAX_NAME_LEN 255
#define DNS_TYPE_A 1
#define DNS_CLASS_IN 1
#define DNS_DEFAULT_LOCAL_TTL 60u

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} DnsHeader;

typedef struct {
    char qname[DNS_MAX_NAME_LEN + 1];
    uint16_t qtype;
    uint16_t qclass;
    size_t question_offset;
    size_t question_len;
} DnsQuestion;

uint16_t dns_read_u16(const uint8_t *packet, size_t offset);
uint32_t dns_read_u32(const uint8_t *packet, size_t offset);
void dns_write_u16(uint8_t *packet, size_t offset, uint16_t value);
void dns_write_u32(uint8_t *packet, size_t offset, uint32_t value);

int dns_parse_header(const uint8_t *packet, size_t len, DnsHeader *header);
void dns_write_header(uint8_t *packet, const DnsHeader *header);
uint16_t dns_get_id(const uint8_t *packet);
void dns_set_id(uint8_t *packet, uint16_t id);
int dns_is_response(const uint8_t *packet, size_t len);
unsigned dns_opcode(uint16_t flags);

int dns_parse_question(const uint8_t *packet, size_t len, DnsQuestion *question);
int dns_skip_name(const uint8_t *packet, size_t len, size_t *offset);
int dns_read_name(const uint8_t *packet, size_t len, size_t *offset, char *out, size_t out_len);

int dns_build_a_response(const uint8_t *query, size_t query_len, const DnsQuestion *question,
                         uint32_t ipv4_network_order, uint8_t *out, size_t out_cap, size_t *out_len);
int dns_build_error_response(const uint8_t *query, size_t query_len, const DnsQuestion *question,
                             uint8_t rcode, uint8_t *out, size_t out_cap, size_t *out_len);
int dns_extract_min_a_ttl(const uint8_t *packet, size_t len, uint32_t *min_ttl);

#endif
