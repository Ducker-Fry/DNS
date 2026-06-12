#ifndef CACHE_H
#define CACHE_H

#include <stddef.h>
#include <stdint.h>

#include "dns_packet.h"

#define DNS_CACHE_DEFAULT_CAPACITY 1024u
#define DNS_CACHE_MAX_TTL 300u

typedef struct {
    int used;
    char domain[DNS_MAX_NAME_LEN + 1];
    uint16_t qtype;
    uint16_t qclass;
    uint64_t expires_at_ms;
    uint64_t last_used;
    size_t packet_len;
    uint8_t packet[DNS_MAX_PACKET_SIZE];
} DnsCacheEntry;

typedef struct {
    DnsCacheEntry *entries;
    size_t capacity;
    uint64_t clock;
} DnsCache;

int dns_cache_init(DnsCache *cache, size_t capacity);
void dns_cache_free(DnsCache *cache);
int dns_cache_get(DnsCache *cache, const char *domain, uint16_t qtype, uint16_t qclass,
                  uint64_t now_ms, uint16_t client_id, uint8_t *out, size_t out_cap, size_t *out_len);
void dns_cache_put_response(DnsCache *cache, const char *domain, uint16_t qtype, uint16_t qclass,
                            uint64_t now_ms, const uint8_t *packet, size_t packet_len);

#endif
