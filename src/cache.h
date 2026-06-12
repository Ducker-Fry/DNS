/**
 * @file cache.h
 * @brief DNS响应缓存接口
 * 
 * 该模块实现DNS响应的内存缓存，支持：
 * 1. 缓存查询（按域名+类型+类别精确匹配）
 * 2. 缓存存储（带TTL过期机制）
 * 3. LRU淘汰策略（当缓存满时）
 * 4. 缓存条目自动过期清理
 */

#ifndef CACHE_H
#define CACHE_H

#include <stddef.h>
#include <stdint.h>

#include "dns_packet.h"

/**
 * @def DNS_CACHE_DEFAULT_CAPACITY
 * @brief DNS缓存默认容量（条目数）
 */
#define DNS_CACHE_DEFAULT_CAPACITY 1024u

/**
 * @def DNS_CACHE_MAX_TTL
 * @brief 缓存最大TTL（秒）
 * 
 * 防止缓存时间过长导致数据过时。
 */
#define DNS_CACHE_MAX_TTL 300u

/**
 * @struct DnsCacheEntry
 * @brief DNS缓存条目
 * 
 * 存储单个DNS响应的缓存信息。
 */
typedef struct {
    int used;                     /* 是否被使用（0=未使用，1=已使用） */
    char domain[DNS_MAX_NAME_LEN + 1];  /* 域名（小写） */
    uint16_t qtype;               /* 查询类型（如DNS_TYPE_A） */
    uint16_t qclass;              /* 查询类别（如DNS_CLASS_IN） */
    uint64_t expires_at_ms;       /* 过期时间戳（毫秒） */
    uint64_t last_used;           /* 最后使用时间（用于LRU淘汰） */
    size_t packet_len;            /* 缓存的数据包长度 */
    uint8_t packet[DNS_MAX_PACKET_SIZE];  /* 缓存的DNS响应包 */
} DnsCacheEntry;

/**
 * @struct DnsCache
 * @brief DNS缓存结构
 * 
 * 管理所有缓存条目，支持动态容量和LRU淘汰策略。
 */
typedef struct {
    DnsCacheEntry *entries;       /* 缓存条目数组（动态分配） */
    size_t capacity;              /* 缓存容量（条目数） */
    uint64_t clock;               /* 时钟计数器（用于LRU） */
} DnsCache;

/**
 * @brief 初始化DNS缓存
 * 
 * @param cache 缓存结构指针
 * @param capacity 缓存容量（条目数）
 * @return 0表示成功，-1表示失败
 */
int dns_cache_init(DnsCache *cache, size_t capacity);

/**
 * @brief 释放DNS缓存资源
 * 
 * @param cache 缓存结构指针
 */
void dns_cache_free(DnsCache *cache);

/**
 * @brief 查询DNS缓存
 * 
 * @param cache 缓存结构指针
 * @param domain 查询域名
 * @param qtype 查询类型
 * @param qclass 查询类别
 * @param now_ms 当前时间戳（毫秒）
 * @param client_id 客户端请求ID（用于修改响应包的ID）
 * @param out 输出缓冲区
 * @param out_cap 输出缓冲区容量
 * @param out_len 输出数据长度（输出参数）
 * @return 0表示命中，-1表示未命中
 */
int dns_cache_get(DnsCache *cache, const char *domain, uint16_t qtype, uint16_t qclass,
                  uint64_t now_ms, uint16_t client_id, uint8_t *out, size_t out_cap, size_t *out_len);

/**
 * @brief 将DNS响应存入缓存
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
                            uint64_t now_ms, const uint8_t *packet, size_t packet_len);

#endif