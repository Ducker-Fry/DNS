#ifndef RELAY_H
#define RELAY_H

#include <stddef.h>
#include <stdint.h>

#include "dns_packet.h"
#include "platform.h"

#define RELAY_TABLE_CAPACITY 4096u
#define RELAY_TIMEOUT_MS 5000u

typedef struct {
    int used;
    uint16_t original_id;
    uint16_t relay_id;
    struct sockaddr_storage client_addr;
    int client_addr_len;
    uint64_t created_at_ms;
    char query_name[DNS_MAX_NAME_LEN + 1];
    uint16_t qtype;
    uint16_t qclass;
} RelayEntry;

typedef struct {
    RelayEntry entries[RELAY_TABLE_CAPACITY];
    uint16_t next_id;
} RelayTable;

void relay_table_init(RelayTable *table, uint64_t seed);
RelayEntry *relay_alloc_id(RelayTable *table, uint16_t original_id,
                           const struct sockaddr_storage *client_addr, int client_addr_len,
                           const char *query_name, uint16_t qtype, uint16_t qclass, uint64_t now_ms);
RelayEntry *relay_find(RelayTable *table, uint16_t relay_id);
void relay_remove(RelayEntry *entry);
size_t relay_remove_expired(RelayTable *table, uint64_t now_ms);

#endif
