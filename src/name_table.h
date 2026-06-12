/**
 * @file name_table.h
 * @brief 域名映射表接口
 * 
 * 该模块实现域名到IP地址的静态映射表，支持从文件加载映射规则、
 * 动态扩容和高效的二分查找。主要用于实现本地域名解析和域名拦截功能。
 */

#ifndef NAME_TABLE_H
#define NAME_TABLE_H

#include <stddef.h>
#include <stdint.h>

/**
 * @struct NameTableEntry
 * @brief 域名映射条目
 * 
 * 存储单个域名到IP地址的映射关系。
 */
typedef struct {
    char *domain;               /* 域名（小写，动态分配） */
    uint32_t ipv4_network_order; /* IPv4地址（网络字节序），0表示拦截该域名 */
} NameTableEntry;

/**
 * @struct NameTable
 * @brief 域名映射表
 * 
 * 管理所有域名映射条目，支持动态扩容和二分查找。
 */
typedef struct {
    NameTableEntry *entries;    /* 条目数组（动态分配） */
    size_t count;               /* 当前条目数量 */
    size_t capacity;            /* 当前容量 */
} NameTable;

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
int name_table_load(NameTable *table, const char *path);

/**
 * @brief 释放域名表资源
 * 
 * @param table 域名表指针
 */
void name_table_free(NameTable *table);

/**
 * @brief 使用二分查找查询域名
 * 
 * @param table 域名表指针
 * @param domain 要查询的域名
 * @return 找到的条目指针，未找到返回NULL
 */
const NameTableEntry *name_table_find(const NameTable *table, const char *domain);

#endif