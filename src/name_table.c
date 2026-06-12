#include "name_table.h"

#include "platform.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static int compare_entries(const void *lhs, const void *rhs)
{
    const NameTableEntry *a = (const NameTableEntry *)lhs;
    const NameTableEntry *b = (const NameTableEntry *)rhs;
    return strcmp(a->domain, b->domain);
}

static int reserve_entry(NameTable *table)
{
    NameTableEntry *next_entries;
    size_t next_capacity;

    if (table->count < table->capacity) {
        return 0;
    }

    next_capacity = table->capacity == 0 ? 256 : table->capacity * 2;
    next_entries = (NameTableEntry *)realloc(table->entries, next_capacity * sizeof(NameTableEntry));
    if (next_entries == NULL) {
        return -1;
    }
    table->entries = next_entries;
    table->capacity = next_capacity;
    return 0;
}

int name_table_load(NameTable *table, const char *path)
{
    FILE *fp;
    char line[1024];

    memset(table, 0, sizeof(*table));
    fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char ip_text[64];
        char domain[512];
        unsigned long ip_addr;

        if (sscanf(line, "%63s %511s", ip_text, domain) != 2) {
            continue;
        }
        ip_addr = inet_addr(ip_text);
        if (ip_addr == INADDR_NONE && strcmp(ip_text, "255.255.255.255") != 0) {
            continue;
        }
        if (reserve_entry(table) != 0) {
            fclose(fp);
            name_table_free(table);
            return -1;
        }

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
    qsort(table->entries, table->count, sizeof(NameTableEntry), compare_entries);
    return 0;
}

void name_table_free(NameTable *table)
{
    if (table == NULL) {
        return;
    }
    for (size_t i = 0; i < table->count; ++i) {
        free(table->entries[i].domain);
    }
    free(table->entries);
    memset(table, 0, sizeof(*table));
}

const NameTableEntry *name_table_find(const NameTable *table, const char *domain)
{
    size_t left = 0;
    size_t right = table->count;
    char *needle = dup_lower(domain);

    if (needle == NULL) {
        return NULL;
    }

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
