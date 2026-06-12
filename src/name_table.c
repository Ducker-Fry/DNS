/**
 * @file name_table.c
 * @brief 域名映射表实现
 * 
 * 该模块实现域名到IP地址的静态映射表，支持：
 * 1. 从文件加载域名映射（格式：IP 域名）
 * 2. 动态扩容（当表满时自动扩容）
 * 3. 二分查找（高效查询）
 * 4. 域名拦截（IP为0.0.0.0时表示拦截）
 */

#include "name_table.h"

#include "platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief 复制字符串并转换为小写
 * 
 * @param src 源字符串
 * @return 小写副本（需要手动free），失败返回NULL
 */
static char *dup_lower(const char *src)
{
    size_t len = strlen(src);
    char *copy = (char *)malloc(len + 1);
    if (copy == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < len; ++i) {
        copy[i] = (char)tolower((unsigned char)src[i]);
    }
    copy[len] = '\0';
    return copy;
}

/**
 * @brief qsort比较函数：按域名字典序排序
 * 
 * @param lhs 左操作数
 * @param rhs 右操作数
 * @return 负数（lhs<rhs）、0（相等）、正数（lhs>rhs）
 */
static int compare_entries(const void *lhs, const void *rhs)
{
    const NameTableEntry *a = (const NameTableEntry *)lhs;
    const NameTableEntry *b = (const NameTableEntry *)rhs;
    return strcmp(a->domain, b->domain);
}

/**
 * @brief 确保有足够的空间存储新条目（动态扩容）
 * 
 * 扩容策略：初始容量256，后续每次翻倍。
 * 
 * @param table 域名表指针
 * @return 0表示成功，-1表示失败（内存分配失败）
 */
static int reserve_entry(NameTable *table)
{
    NameTableEntry *next_entries;
    size_t next_capacity;

    /* 已有足够空间 */
    if (table->count < table->capacity) {
        return 0;
    }

    /* 计算新容量：初始256，后续翻倍 */
    next_capacity = table->capacity == 0 ? 256 : table->capacity * 2;
    next_entries = (NameTableEntry *)realloc(table->entries, next_capacity * sizeof(NameTableEntry));
    if (next_entries == NULL) {
        return -1;
    }
    table->entries = next_entries;
    table->capacity = next_capacity;
    return 0;
}

/**
 * @brief 从文件加载域名映射表
 * 
 * 文件格式：每行包含IP地址和域名，用空格分隔。
 * 示例：
 *   127.0.0.1 localhost
 *   0.0.0.0 ads.example.com  (拦截该域名)
 * 
 * @param table 域名表指针
 * @param path 配置文件路径
 * @return 0表示成功，-1表示失败
 */
int name_table_load(NameTable *table, const char *path)
{
    FILE *fp;
    char line[1024];

    /* 初始化表结构 */
    memset(table, 0, sizeof(*table));
    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }

    /* 逐行读取文件 */
    while (fgets(line, sizeof(line), fp) != NULL) {
        char ip_text[64];
        char domain[512];
        unsigned long ip_addr;

        /* 解析IP和域名 */
        if (sscanf(line, "%63s %511s", ip_text, domain) != 2) {
            continue;
        }
        
        /* 转换IP字符串为网络字节序 */
        ip_addr = inet_addr(ip_text);
        /* 过滤无效IP（255.255.255.255除外，用于特殊用途） */
        if (ip_addr == INADDR_NONE && strcmp(ip_text, "255.255.255.255") != 0) {
            continue;
        }
        
        /* 确保有足够空间 */
        if (reserve_entry(table) != 0) {
            fclose(fp);
            name_table_free(table);
            return -1;
        }

        /* 存储域名（小写）和IP */
        table->entries[table->count].domain = dup_lower(domain);
        if (table->entries[table->count].domain == NULL) {
            fclose(fp);
            name_table_free(table);
            return -1;
        }
        table->entries[table->count].ipv4_network_order = (uint32_t)ip_addr;
        table->count++;
    }

    fclose(fp);
    /* 排序（为二分查找做准备） */
    qsort(table->entries, table->count, sizeof(NameTableEntry), compare_entries);
    return 0;
}

/**
 * @brief 释放域名表资源
 * 
 * @param table 域名表指针
 */
void name_table_free(NameTable *table)
{
    if (table == NULL) {
        return;
    }
    /* 释放每个条目的域名字符串 */
    for (size_t i = 0; i < table->count; ++i) {
        free(table->entries[i].domain);
    }
    /* 释放条目数组 */
    free(table->entries);
    memset(table, 0, sizeof(*table));
}

/**
 * @brief 使用二分查找查询域名
 * 
 * @param table 域名表指针
 * @param domain 要查询的域名
 * @return 找到的条目指针，未找到返回NULL
 */
const NameTableEntry *name_table_find(const NameTable *table, const char *domain)
{
    size_t left = 0;
    size_t right = table->count;
    char *needle = dup_lower(domain);

    if (needle == NULL) {
        return NULL;
    }

    /* 二分查找 */
    while (left < right) {
        size_t mid = left + (right - left) / 2;
        int cmp = strcmp(needle, table->entries[mid].domain);
        if (cmp == 0) {
            free(needle);
            return &table->entries[mid];
        }
        if (cmp < 0) {
            right = mid;
        } else {
            left = mid + 1;
        }
    }

    free(needle);
    return NULL;
}