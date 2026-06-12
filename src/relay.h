/**
 * @file relay.h
 * @brief DNS中继请求跟踪表接口
 * 
 * 该模块提供DNS请求中继跟踪功能，用于管理客户端请求与上游响应之间的映射关系。
 * 核心功能包括：分配唯一中继ID、存储客户端信息、查询中继条目、清理超时请求。
 */

#ifndef RELAY_H
#define RELAY_H

#include <stddef.h>
#include <stdint.h>

#include "dns_packet.h"
#include "platform.h"

/**
 * @def RELAY_TABLE_CAPACITY
 * @brief 中继表最大容量（条目数）
 */
#define RELAY_TABLE_CAPACITY 4096u

/**
 * @def RELAY_TIMEOUT_MS
 * @brief 中继条目超时时间（毫秒）
 * 
 * 超过此时间未收到上游响应的中继条目将被清理。
 */
#define RELAY_TIMEOUT_MS 5000u

/**
 * @struct RelayEntry
 * @brief 中继条目结构
 * 
 * 存储单个DNS请求的中继信息，用于将上游响应与原始客户端请求关联。
 */
typedef struct {
    int used;                      /* 是否被使用（0=未使用，1=已使用） */
    uint16_t original_id;          /* 客户端原始DNS ID */
    uint16_t relay_id;             /* 服务器分配的中继ID（用于与上游通信） */
    struct sockaddr_storage client_addr;  /* 客户端地址（IP+端口） */
    int client_addr_len;           /* 客户端地址长度 */
    uint64_t created_at_ms;        /* 创建时间戳（毫秒），用于超时判断 */
    char query_name[DNS_MAX_NAME_LEN + 1];  /* 查询域名（小写） */
    uint16_t qtype;                /* 查询类型（如DNS_TYPE_A） */
    uint16_t qclass;               /* 查询类别（如DNS_CLASS_IN） */
} RelayEntry;

/**
 * @struct RelayTable
 * @brief 中继表结构
 * 
 * 管理所有活跃的中继条目，支持并发请求的跟踪。
 */
typedef struct {
    RelayEntry entries[RELAY_TABLE_CAPACITY];  /* 中继条目数组 */
    uint16_t next_id;              /* 下一个待分配的中继ID */
} RelayTable;

/**
 * @brief 初始化中继表
 * 
 * @param table 中继表指针
 * @param seed 随机种子（用于初始化next_id，通常使用时间戳）
 */
void relay_table_init(RelayTable *table, uint64_t seed);

/**
 * @brief 分配新的中继条目并生成唯一中继ID
 * 
 * @param table 中继表指针
 * @param original_id 客户端原始DNS ID
 * @param client_addr 客户端地址
 * @param client_addr_len 客户端地址长度
 * @param query_name 查询域名
 * @param qtype 查询类型
 * @param qclass 查询类别
 * @param now_ms 当前时间戳（毫秒）
 * @return 成功返回中继条目指针，失败返回NULL
 */
RelayEntry *relay_alloc_id(RelayTable *table, uint16_t original_id,
                           const struct sockaddr_storage *client_addr, int client_addr_len,
                           const char *query_name, uint16_t qtype, uint16_t qclass, uint64_t now_ms);

/**
 * @brief 根据中继ID查找中继条目
 * 
 * @param table 中继表指针
 * @param relay_id 中继ID
 * @return 找到的中继条目指针，未找到返回NULL
 */
RelayEntry *relay_find(RelayTable *table, uint16_t relay_id);

/**
 * @brief 释放中继条目
 * 
 * @param entry 要释放的中继条目指针
 */
void relay_remove(RelayEntry *entry);

/**
 * @brief 清理超时的中继条目
 * 
 * @param table 中继表指针
 * @param now_ms 当前时间戳（毫秒）
 * @return 清理的超时条目数量
 */
size_t relay_remove_expired(RelayTable *table, uint64_t now_ms);

#endif