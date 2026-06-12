#include "cache.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static void copy_lower_name(char *dst, size_t dst_len, const char *src)
{
    size_t i = 0;
    if (dst_len == 0) {
        return;
    }
    for (; i + 1 < dst_len && src[i] != '\0'; ++i) {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[i] = '\0';
}

int dns_cache_init(DnsCache *cache, size_t capacity)
{
    memset(cache, 0, sizeof(*cache));
    cache->entries = (DnsCacheEntry *)calloc(capacity, sizeof(DnsCacheEntry));
    if (cache->entries == NULL) {
        return -1;
    }
    cache->capacity = capacity;
    return 0;
}

void dns_cache_free(DnsCache *cache)
{
    if (cache == NULL) {
        return;
    }
    free(cache->entries);
    memset(cache, 0, sizeof(*cache));
}

int dns_cache_get(DnsCache *cache, const char *domain, uint16_t qtype, uint16_t qclass,
                  uint64_t now_ms, uint16_t client_id, uint8_t *out, size_t out_cap, size_t *out_len)
{
    char key[DNS_MAX_NAME_LEN + 1];

    copy_lower_name(key, sizeof(key), domain);
    for (size_t i = 0; i < cache->capacity; ++i) {
        DnsCacheEntry *entry = &cache->entries[i];
        if (!entry->used) {
            continue;
        }
        if (entry->expires_at_ms <= now_ms) {
            entry->used = 0;
            continue;
        }
        if (entry->qtype == qtype && entry->qclass == qclass && strcmp(entry->domain, key) == 0) {
            if (entry->packet_len > out_cap) {
                return -1;
            }
            memcpy(out, entry->packet, entry->packet_len);
            dns_set_id(out, client_id);
            *out_len = entry->packet_len;
            entry->last_used = ++cache->clock;
            return 0;
        }
    }
    return -1;
}

void dns_cache_put_response(DnsCache *cache, const char *domain, uint16_t qtype, uint16_t qclass,
                            uint64_t now_ms, const uint8_t *packet, size_t packet_len)
{
    uint32_t ttl;
    uint64_t expires_at;
    size_t slot = cache->capacity;
    uint64_t oldest = UINT64_MAX;
    char key[DNS_MAX_NAME_LEN + 1];

    if (qtype != DNS_TYPE_A || qclass != DNS_CLASS_IN || packet_len > DNS_MAX_PACKET_SIZE) {
        return;
    }
    if (dns_extract_min_a_ttl(packet, packet_len, &ttl) != 0) {
        return;
    }
    if (ttl > DNS_CACHE_MAX_TTL) {
        ttl = DNS_CACHE_MAX_TTL;
    }
    if (ttl == 0) {
        return;
    }

    copy_lower_name(key, sizeof(key), domain);
    expires_at = now_ms + (uint64_t)ttl * 1000u;

    for (size_t i = 0; i < cache->capacity; ++i) {
        DnsCacheEntry *entry = &cache->entries[i];
        if (entry->used && entry->qtype == qtype && entry->qclass == qclass &&
            strcmp(entry->domain, key) == 0) {
            slot = i;
            break;
        }
        if (!entry->used) {
            slot = i;
            break;
        }
        if (entry->last_used < oldest) {
            oldest = entry->last_used;
            slot = i;
        }
    }

    cache->entries[slot].used = 1;
    copy_lower_name(cache->entries[slot].domain, sizeof(cache->entries[slot].domain), domain);
    cache->entries[slot].qtype = qtype;
    cache->entries[slot].qclass = qclass;
    cache->entries[slot].expires_at_ms = expires_at;
    cache->entries[slot].last_used = ++cache->clock;
    cache->entries[slot].packet_len = packet_len;
    memcpy(cache->entries[slot].packet, packet, packet_len);
}
