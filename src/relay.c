/**
 * @file relay.c
 * @brief DNS中继请求跟踪表实现
 * 
 * 该模块负责管理DNS请求的中继状态，实现客户端请求与上游响应的关联映射。
 * 核心功能包括：分配唯一的中继ID、存储客户端信息、查询中继条目、清理超时请求。
 */

#include "relay.h"

#include <string.h>

/**
 * @brief 初始化中继表
 * 
 * @param table 中继表指针
 * @param seed 随机种子（用于初始化next_id，通常使用时间戳）
 */
void relay_table_init(RelayTable *table, uint64_t seed)
{
    memset(table, 0, sizeof(*table));
    /* 使用种子的低16位作为初始ID，避免每次启动都从1开始 */
    table->next_id = (uint16_t)(seed & 0xffffu);
    /* ID=0作为无效标记，跳过 */
    if (table->next_id == 0) {
        table->next_id = 1;
    }
}

/**
 * @brief 根据中继ID查找中继条目
 * 
 * @param table 中继表指针
 * @param relay_id 中继ID
 * @return 找到的中继条目指针，未找到返回NULL
 */
RelayEntry *relay_find(RelayTable *table, uint16_t relay_id)
{
    for (size_t i = 0; i < RELAY_TABLE_CAPACITY; ++i) {
        if (table->entries[i].used && table->entries[i].relay_id == relay_id) {
            return &table->entries[i];
        }
    }
    return NULL;
}

/**
 * @brief 分配新的中继条目并生成唯一中继ID
 * 
 * 该函数完成以下工作：
 * 1. 在中继表中查找空闲槽位
 * 2. 生成唯一的中继ID（顺序递增+冲突检测）
 * 3. 填充中继条目信息（客户端地址、原始ID、查询信息等）
 * 
 * @param table 中继表指针
 * @param original_id 客户端原始DNS ID
 * @param client_addr 客户端地址
 * @param client_addr_len 客户端地址长度
 * @param query_name 查询域名
 * @param qtype 查询类型（如A记录）
 * @param qclass 查询类别（如IN）
 * @param now_ms 当前时间戳（毫秒）
 * @return 成功返回中继条目指针，失败返回NULL（表满或ID分配失败）
 */
RelayEntry *relay_alloc_id(RelayTable *table, uint16_t original_id,
                           const struct sockaddr_storage *client_addr, int client_addr_len,
                           const char *query_name, uint16_t qtype, uint16_t qclass, uint64_t now_ms)
{
    RelayEntry *slot = NULL;

    /* 第一步：查找空闲槽位 */
    for (size_t i = 0; i < RELAY_TABLE_CAPACITY; ++i) {
        if (!table->entries[i].used) {
            slot = &table->entries[i];
            break;
        }
    }
    /* 表已满 */
    if (slot == NULL) {
        return NULL;
    }

    /* 第二步：生成唯一中继ID（顺序递增+冲突检测） */
    for (size_t attempts = 0; attempts < 65535u; ++attempts) {
        uint16_t candidate = ++table->next_id;
        /* 跳过ID=0（无效标记） */
        if (candidate == 0) {
            candidate = ++table->next_id;
        }
        /* 检查ID是否已被使用 */
        if (relay_find(table, candidate) == NULL) {
            /* 找到未使用的ID，填充条目 */
            memset(slot, 0, sizeof(*slot));
            slot->used = 1;                     /* 标记为已使用 */
            slot->original_id = original_id;    /* 客户端原始ID */
            slot->relay_id = candidate;         /* 分配的中继ID */
            slot->client_addr = *client_addr;   /* 客户端地址 */
            slot->client_addr_len = client_addr_len;
            slot->created_at_ms = now_ms;       /* 创建时间（用于超时判断） */
            slot->qtype = qtype;                /* 查询类型 */
            slot->qclass = qclass;              /* 查询类别 */
            strncpy(slot->query_name, query_name, sizeof(slot->query_name) - 1);
            return slot;
        }
    }

    /* 所有ID都已被使用（极端情况） */
    return NULL;
}

/**
 * @brief 释放中继条目
 * 
 * @param entry 要释放的中继条目指针
 */
void relay_remove(RelayEntry *entry)
{
    if (entry != NULL) {
        entry->used = 0;
    }
}

/**
 * @brief 清理超时的中继条目
 * 
 * @param table 中继表指针
 * @param now_ms 当前时间戳（毫秒）
 * @return 清理的超时条目数量
 */
size_t relay_remove_expired(RelayTable *table, uint64_t now_ms)
{
    size_t removed = 0;
    for (size_t i = 0; i < RELAY_TABLE_CAPACITY; ++i) {
        RelayEntry *entry = &table->entries[i];
        /* 检查是否超时（当前时间 - 创建时间 > 超时阈值） */
        if (entry->used && now_ms - entry->created_at_ms > RELAY_TIMEOUT_MS) {
            entry->used = 0;
            removed++;
        }
    }
    return removed;
}