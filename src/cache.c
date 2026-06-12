/**
 * @file cache.c
 * @brief DNS响应缓存实现
 * 
 * 该模块实现DNS响应的内存缓存，支持：
 * 1. 缓存查询（按域名+类型+类别精确匹配）
 * 2. 缓存存储（带TTL过期机制）
 * 3. LRU淘汰策略（当缓存满时）
 * 4. 缓存条目自动过期清理
 */

#include "cache.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief 将域名转换为小写并存入目标缓冲区
 * 
 * 域名比较是大小写不敏感的，因此缓存键使用小写形式。
 * 
 * @param dst 目标缓冲区
 * @param dst_len 目标缓冲区长度
 * @param src 源域名字符串
 */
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

/**
 * @brief 初始化DNS缓存
 * 
 * @param cache 缓存结构指针
 * @param capacity 缓存最大容量（条目数）
 * @return 0表示成功，-1表示失败（内存分配失败）
 */
int dns_cache_init(DnsCache *cache, size_t capacity)
{
    memset(cache, 0, sizeof(*cache));
    /* 分配缓存条目数组 */
    cache->entries = (DnsCacheEntry *)calloc(capacity, sizeof(DnsCacheEntry));
    if (cache->entries == NULL) {
        return -1;
    }
    cache->capacity = capacity;
    return 0;
}

/**
 * @brief 释放DNS缓存资源
 * 
 * @param cache 缓存结构指针
 */
void dns_cache_free(DnsCache *cache)
{
    if (cache == NULL) {
        return;
    }
    free(cache->entries);
    memset(cache, 0, sizeof(*cache));
}

/**
 * @brief 查询DNS缓存
 * 
 * 缓存命中条件：
 * 1. 域名匹配（大小写不敏感）
 * 2. 查询类型匹配
 * 3. 查询类别匹配
 * 4. 缓存条目未过期
 * 
 * @param cache 缓存结构指针
 * @param domain 查询域名
 * @param qtype 查询类型（如DNS_TYPE_A）
 * @param qclass 查询类别（如DNS_CLASS_IN）
 * @param now_ms 当前时间戳（毫秒）
 * @param client_id 客户端请求ID（用于修改响应包的ID）
 * @param out 输出缓冲区（存储命中的响应包）
 * @param out_cap 输出缓冲区容量
 * @param out_len 输出数据长度（输出参数）
 * @return 0表示命中，-1表示未命中
 */
int dns_cache_get(DnsCache *cache, const char *domain, uint16_t qtype, uint16_t qclass,
                  uint64_t now_ms, uint16_t client_id, uint8_t *out, size_t out_cap, size_t *out_len)
{
    char key[DNS_MAX_NAME_LEN + 1];

    /* 将域名转换为小写作为缓存键 */
    copy_lower_name(key, sizeof(key), domain);
    
    /* 遍历所有缓存条目 */
    for (size_t i = 0; i < cache->capacity; ++i) {
        DnsCacheEntry *entry = &cache->entries[i];
        
        /* 跳过未使用的条目 */
        if (!entry->used) {
            continue;
        }
        
        /* 检查是否过期，过期则标记为未使用 */
        if (entry->expires_at_ms <= now_ms) {
            entry->used = 0;
            continue;
        }
        
        /* 精确匹配：类型、类别、域名 */
        if (entry->qtype == qtype && entry->qclass == qclass && strcmp(entry->domain, key) == 0) {
            /* 检查输出缓冲区是否足够 */
            if (entry->packet_len > out_cap) {
                return -1;
            }
            /* 复制缓存的响应包 */
            memcpy(out, entry->packet, entry->packet_len);
            /* 修改响应包的ID为客户端请求的ID */
            dns_set_id(out, client_id);
            *out_len = entry->packet_len;
            /* 更新最后使用时间（用于LRU淘汰） */
            entry->last_used = ++cache->clock;
            return 0;
        }
    }
    return -1;
}

/**
 * @brief 将DNS响应存入缓存
 * 
 * 缓存策略：
 * 1. 仅缓存A记录（IPv4地址）
 * 2. 使用TTL作为过期时间（最大不超过DNS_CACHE_MAX_TTL）
 * 3. 优先更新已存在的相同条目
 * 4. 其次使用空闲槽位
 * 5. 最后使用LRU策略淘汰最久未使用的条目
 * 
 * @param cache 缓存结构指针
 * @param domain 查询域名
 * @param qtype 查询类型
 * @param qclass 查询类别
 * @param now_ms 当前时间戳（毫秒）
 * @param packet DNS响应包数据
 * @param packet_len 响应包长度
 */
void dns_cache_put_response(DnsCache *cache, const char *domain, uint16_t qtype, uint16_t qclass,
                            uint64_t now_ms, const uint8_t *packet, size_t packet_len)
{
    uint32_t ttl;
    uint64_t expires_at;
    size_t slot = cache->capacity;  /* 默认值，表示未找到槽位 */
    uint64_t oldest = UINT64_MAX;   /* 用于LRU淘汰 */
    char key[DNS_MAX_NAME_LEN + 1];

    /* 过滤条件：仅缓存A记录、IN类别、且包长度有效 */
    if (qtype != DNS_TYPE_A || qclass != DNS_CLASS_IN || packet_len > DNS_MAX_PACKET_SIZE) {
        return;
    }
    
    /* 提取响应中的最小TTL */
    if (dns_extract_min_a_ttl(packet, packet_len, &ttl) != 0) {
        return;
    }
    
    /* TTL上限检查（防止缓存时间过长） */
    if (ttl > DNS_CACHE_MAX_TTL) {
        ttl = DNS_CACHE_MAX_TTL;
    }
    
    /* TTL为0表示不缓存 */
    if (ttl == 0) {
        return;
    }

    /* 计算过期时间戳 */
    copy_lower_name(key, sizeof(key), domain);
    expires_at = now_ms + (uint64_t)ttl * 1000u;

    /* 查找存储位置 */
    for (size_t i = 0; i < cache->capacity; ++i) {
        DnsCacheEntry *entry = &cache->entries[i];
        
        /* 优先级1：找到相同域名+类型+类别的条目，更新它 */
        if (entry->used && entry->qtype == qtype && entry->qclass == qclass &&
            strcmp(entry->domain, key) == 0) {
            slot = i;
            break;
        }
        
        /* 优先级2：找到空闲槽位 */
        if (!entry->used) {
            slot = i;
            break;
        }
        
        /* 优先级3：记录最久未使用的条目（LRU淘汰） */
        if (entry->last_used < oldest) {
            oldest = entry->last_used;
            slot = i;
        }
    }

    /* 填充缓存条目 */
    cache->entries[slot].used = 1;
    copy_lower_name(cache->entries[slot].domain, sizeof(cache->entries[slot].domain), domain);
    cache->entries[slot].qtype = qtype;
    cache->entries[slot].qclass = qclass;
    cache->entries[slot].expires_at_ms = expires_at;
    cache->entries[slot].last_used = ++cache->clock;
    cache->entries[slot].packet_len = packet_len;
    memcpy(cache->entries[slot].packet, packet, packet_len);
}