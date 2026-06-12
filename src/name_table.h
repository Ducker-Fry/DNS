#ifndef NAME_TABLE_H
#define NAME_TABLE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    char *domain;
    uint32_t ipv4_network_order;
} NameTableEntry;

typedef struct {
    NameTableEntry *entries;
    size_t count;
    size_t capacity;
} NameTable;

int name_table_load(NameTable *table, const char *path);
void name_table_free(NameTable *table);
const NameTableEntry *name_table_find(const NameTable *table, const char *domain);

#endif
