#include "relay.h"

#include <string.h>

void relay_table_init(RelayTable *table, uint64_t seed)
{
    memset(table, 0, sizeof(*table));
    table->next_id = (uint16_t)(seed & 0xffffu);
    if (table->next_id == 0) {
        table->next_id = 1;
    }
}

RelayEntry *relay_find(RelayTable *table, uint16_t relay_id)
{
    for (size_t i = 0; i < RELAY_TABLE_CAPACITY; ++i) {
        if (table->entries[i].used && table->entries[i].relay_id == relay_id) {
            return &table->entries[i];
        }
    }
    return NULL;
}

RelayEntry *relay_alloc_id(RelayTable *table, uint16_t original_id,
                           const struct sockaddr_storage *client_addr, int client_addr_len,
                           const char *query_name, uint16_t qtype, uint16_t qclass, uint64_t now_ms)
{
    RelayEntry *slot = NULL;

    for (size_t i = 0; i < RELAY_TABLE_CAPACITY; ++i) {
        if (!table->entries[i].used) {
            slot = &table->entries[i];
            break;
        }
    }
    if (slot == NULL) {
        return NULL;
    }

    for (size_t attempts = 0; attempts < 65535u; ++attempts) {
        uint16_t candidate = ++table->next_id;
        if (candidate == 0) {
            candidate = ++table->next_id;
        }
        if (relay_find(table, candidate) == NULL) {
            memset(slot, 0, sizeof(*slot));
            slot->used = 1;
            slot->original_id = original_id;
            slot->relay_id = candidate;
            slot->client_addr = *client_addr;
            slot->client_addr_len = client_addr_len;
            slot->created_at_ms = now_ms;
            slot->qtype = qtype;
            slot->qclass = qclass;
            strncpy(slot->query_name, query_name, sizeof(slot->query_name) - 1);
            return slot;
        }
    }

    return NULL;
}

void relay_remove(RelayEntry *entry)
{
    if (entry != NULL) {
        entry->used = 0;
    }
}

size_t relay_remove_expired(RelayTable *table, uint64_t now_ms)
{
    size_t removed = 0;
    for (size_t i = 0; i < RELAY_TABLE_CAPACITY; ++i) {
        RelayEntry *entry = &table->entries[i];
        if (entry->used && now_ms - entry->created_at_ms > RELAY_TIMEOUT_MS) {
            entry->used = 0;
            removed++;
        }
    }
    return removed;
}
