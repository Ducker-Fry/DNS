#include "cache.h"
#include "dns_packet.h"
#include "name_table.h"
#include "platform.h"
#include "relay.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEFAULT_DNS_SERVER "202.106.0.20"
#define DEFAULT_TABLE_FILE "dnsrelay.txt"
#define DEFAULT_LISTEN_PORT 53

typedef struct {
    int debug_level;
    unsigned short listen_port;
    const char *upstream_ip;
    const char *table_file;
} Options;

static void print_usage(const char *program)
{
    printf("Usage: %s [-d | -dd] [-p port] [dns-server-ipaddr] [filename]\n", program);
}

static int is_option(const char *arg)
{
    return arg != NULL && arg[0] == '-';
}

static int parse_options(int argc, char **argv, Options *options)
{
    int positional = 0;

    options->debug_level = 0;
    options->listen_port = DEFAULT_LISTEN_PORT;
    options->upstream_ip = DEFAULT_DNS_SERVER;
    options->table_file = DEFAULT_TABLE_FILE;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-d") == 0) {
            options->debug_level = 1;
        } else if (strcmp(argv[i], "-dd") == 0) {
            options->debug_level = 2;
        } else if (strcmp(argv[i], "-p") == 0) {
            long port;
            if (i + 1 >= argc) {
                return -1;
            }
            port = strtol(argv[++i], NULL, 10);
            if (port <= 0 || port > 65535) {
                return -1;
            }
            options->listen_port = (unsigned short)port;
        } else if (is_option(argv[i])) {
            return -1;
        } else if (positional == 0) {
            options->upstream_ip = argv[i];
            positional++;
        } else if (positional == 1) {
            options->table_file = argv[i];
            positional++;
        } else {
            return -1;
        }
    }

    return 0;
}

static void format_addr(const struct sockaddr_storage *addr, char *out, size_t out_len)
{
    const struct sockaddr_in *addr4 = (const struct sockaddr_in *)addr;
    const char *text = inet_ntoa(addr4->sin_addr);
    snprintf(out, out_len, "%s:%u", text != NULL ? text : "?", (unsigned)ntohs(addr4->sin_port));
}

static int same_endpoint(const struct sockaddr_storage *addr, const struct sockaddr_in *upstream)
{
    const struct sockaddr_in *addr4;
    if (addr->ss_family != AF_INET) {
        return 0;
    }
    addr4 = (const struct sockaddr_in *)addr;
    return addr4->sin_addr.s_addr == upstream->sin_addr.s_addr && addr4->sin_port == upstream->sin_port;
}

static int send_packet(socket_t sock, const uint8_t *packet, size_t packet_len,
                       const struct sockaddr_storage *addr, int addr_len)
{
    int sent = sendto(sock, (const char *)packet, (int)packet_len, 0,
                      (const struct sockaddr *)addr, addr_len);
    return sent == (int)packet_len ? 0 : -1;
}

static int send_packet4(socket_t sock, const uint8_t *packet, size_t packet_len,
                        const struct sockaddr_in *addr)
{
    int sent = sendto(sock, (const char *)packet, (int)packet_len, 0,
                      (const struct sockaddr *)addr, (int)sizeof(*addr));
    return sent == (int)packet_len ? 0 : -1;
}

static void log_query(int debug_level, unsigned long seq, const struct sockaddr_storage *client,
                      const DnsQuestion *question)
{
    char addr_text[64];
    if (debug_level <= 0) {
        return;
    }
    format_addr(client, addr_text, sizeof(addr_text));
    printf("[%lu] client=%s qname=%s qtype=%u qclass=%u\n",
           seq, addr_text, question->qname, (unsigned)question->qtype, (unsigned)question->qclass);
}

static int handle_local_or_blocked(socket_t sock, const uint8_t *packet, size_t packet_len,
                                   const DnsQuestion *question, const NameTableEntry *entry,
                                   const struct sockaddr_storage *client, int client_len,
                                   int debug_level)
{
    uint8_t response[DNS_MAX_PACKET_SIZE];
    size_t response_len = 0;
    int rc;

    if (entry->ipv4_network_order == 0) {
        rc = dns_build_error_response(packet, packet_len, question, 3, response, sizeof(response), &response_len);
        if (debug_level >= 2) {
            printf("  blocked: %s -> NXDOMAIN\n", question->qname);
        }
    } else {
        rc = dns_build_a_response(packet, packet_len, question, entry->ipv4_network_order,
                                  response, sizeof(response), &response_len);
        if (debug_level >= 2) {
            struct in_addr ip;
            ip.s_addr = entry->ipv4_network_order;
            printf("  local: %s -> %s\n", question->qname, inet_ntoa(ip));
        }
    }

    if (rc != 0) {
        return -1;
    }
    return send_packet(sock, response, response_len, client, client_len);
}

/**
 * @brief 处理客户端DNS查询请求
 * 
 * 该函数是DNS中继服务器的核心处理函数，负责处理从客户端收到的DNS查询请求。
 * 处理流程：
 * 1. 解析DNS消息头部和问题部分
 * 2. 检查操作码，仅支持标准查询(OPCODE=0)
 * 3. 对于A记录查询，依次尝试：本地域名表 → 缓存 → 上游转发
 * 4. 转发时分配唯一中继ID，将原始ID替换为中继ID后发送给上游
 * 
 * @param sock 服务器socket
 * @param packet DNS请求数据包
 * @param packet_len 数据包长度
 * @param client 客户端地址
 * @param client_len 客户端地址长度
 * @param upstream 上游DNS服务器地址
 * @param name_table 本地域名映射表
 * @param cache DNS响应缓存
 * @param relay_table 中继请求跟踪表
 * @param debug_level 调试级别
 * @param seq 请求序列号（用于日志）
 */
static void handle_client_query(socket_t sock, uint8_t *packet, size_t packet_len,
                                const struct sockaddr_storage *client, int client_len,
                                const struct sockaddr_in *upstream, const NameTable *name_table,
                                DnsCache *cache, RelayTable *relay_table, int debug_level,
                                unsigned long *seq)
{
    DnsHeader header;           /* DNS消息头部 */
    DnsQuestion question;       /* DNS查询问题 */
    const NameTableEntry *entry; /* 域名表匹配结果 */
    uint8_t response[DNS_MAX_PACKET_SIZE]; /* 响应缓冲区 */
    size_t response_len = 0;    /* 响应数据长度 */
    uint64_t now = platform_now_ms(); /* 当前时间戳（毫秒） */

    /* 步骤1：解析DNS头部 */
    if (dns_parse_header(packet, packet_len, &header) != 0) {
        return;  /* 头部解析失败，直接丢弃 */
    }

    /* 步骤2：解析DNS问题部分 */
    if (dns_parse_question(packet, packet_len, &question) != 0) {
        /* 问题解析失败，返回格式错误(FormErr) */
        if (dns_build_error_response(packet, packet_len, NULL, 1, response, sizeof(response), &response_len) == 0) {
            send_packet(sock, response, response_len, client, client_len);
        }
        return;
    }

    /* 步骤3：记录查询日志 */
    (*seq)++;
    log_query(debug_level, *seq, client, &question);

    /* 步骤4：检查操作码，仅支持标准查询(OPCODE=0) */
    if (dns_opcode(header.flags) != 0) {
        /* 不支持的操作码，返回拒绝(Refused) */
        if (dns_build_error_response(packet, packet_len, &question, 4, response, sizeof(response), &response_len) == 0) {
            send_packet(sock, response, response_len, client, client_len);
        }
        return;
    }

    /* 步骤5：仅处理A记录查询 */
    if (question.qtype == DNS_TYPE_A && question.qclass == DNS_CLASS_IN) {
        /* 5.1 尝试本地域名表匹配 */
        entry = name_table_find(name_table, question.qname);
        if (entry != NULL) {
            handle_local_or_blocked(sock, packet, packet_len, &question, entry, client, client_len, debug_level);
            return;
        }

        /* 5.2 尝试缓存查询 */
        if (dns_cache_get(cache, question.qname, question.qtype, question.qclass, now, header.id,
                          response, sizeof(response), &response_len) == 0) {
            if (debug_level >= 2) {
                printf("  cache hit: %s\n", question.qname);
            }
            send_packet(sock, response, response_len, client, client_len);
            return;
        }
    }

    /* 步骤6：转发到上游DNS服务器 */
    {
        /* 6.1 分配中继ID，建立客户端请求与上游响应的映射 */
        RelayEntry *relay = relay_alloc_id(relay_table, header.id, client, client_len,
                                           question.qname, question.qtype, question.qclass, now);
        if (relay == NULL) {
            /* 中继表已满，返回服务器失败(ServFail) */
            if (dns_build_error_response(packet, packet_len, &question, 2, response, sizeof(response), &response_len) == 0) {
                send_packet(sock, response, response_len, client, client_len);
            }
            return;
        }

        /* 6.2 将DNS包ID替换为中继ID */
        dns_set_id(packet, relay->relay_id);

        /* 6.3 发送到上游服务器 */
        if (send_packet4(sock, packet, packet_len, upstream) != 0) {
            if (debug_level >= 1) {
                printf("  upstream send failed: %s\n", platform_socket_error());
            }
            relay_remove(relay);  /* 发送失败，清理中继条目 */
            /* 返回服务器失败(ServFail) */
            if (dns_build_error_response(packet, packet_len, &question, 2, response, sizeof(response), &response_len) == 0) {
                dns_set_id(response, header.id);
                send_packet(sock, response, response_len, client, client_len);
            }
            return;
        }

        /* 6.4 调试日志 */
        if (debug_level >= 2) {
            printf("  relay: original_id=%u relay_id=%u upstream=%s\n",
                   (unsigned)header.id, (unsigned)relay->relay_id, inet_ntoa(upstream->sin_addr));
        }
    }
}

static void handle_upstream_response(socket_t sock, uint8_t *packet, size_t packet_len,
                                     DnsCache *cache, RelayTable *relay_table, int debug_level)
{
    uint16_t relay_id;
    RelayEntry *entry;

    if (packet_len < DNS_HEADER_SIZE) {
        return;
    }

    relay_id = dns_get_id(packet);
    entry = relay_find(relay_table, relay_id);
    if (entry == NULL) {
        if (debug_level >= 2) {
            printf("  late or unknown upstream response: relay_id=%u\n", (unsigned)relay_id);
        }
        return;
    }

    dns_set_id(packet, entry->original_id);
    dns_cache_put_response(cache, entry->query_name, entry->qtype, entry->qclass,
                           platform_now_ms(), packet, packet_len);

    if (send_packet(sock, packet, packet_len, &entry->client_addr, entry->client_addr_len) != 0 &&
        debug_level >= 1) {
        printf("  client send failed: %s\n", platform_socket_error());
    }

    if (debug_level >= 2) {
        printf("  response: relay_id=%u original_id=%u qname=%s\n",
               (unsigned)relay_id, (unsigned)entry->original_id, entry->query_name);
    }
    relay_remove(entry);
}

/**
 * @brief DNS 中继服务器主函数
 * 
 * 该函数实现了一个完整的 DNS 中继代理服务器，主要功能包括：
 * 1. 解析命令行参数（调试级别、监听端口、上游DNS、域名表文件）
 * 2. 初始化网络平台和数据结构（域名表、DNS缓存、中继表）
 * 3. 创建UDP socket并绑定监听端口
 * 4. 主循环监听DNS请求，区分客户端查询和上游响应
 * 5. 处理查询：本地域名表匹配 → 缓存查询 → 上游转发
 * 6. 定期清理超时的中继条目
 * 
 * @param argc 命令行参数数量
 * @param argv 命令行参数数组
 * @return 0 表示正常退出，非0表示错误
 */
int main(int argc, char **argv)
{
    Options options;           /* 命令行解析后的配置参数 */
    NameTable name_table;     /* 域名→IP 映射表（支持拦截） */
    DnsCache cache;           /* DNS 响应缓存 */
    RelayTable relay_table;   /* 正在进行的转发请求表 */
    socket_t sock = SOCKET_INVALID;  /* UDP 监听套接字 */
    struct sockaddr_in listen_addr;  /* 监听地址结构 */
    struct sockaddr_in upstream_addr;/* 上游DNS服务器地址 */
    unsigned long seq = 0;    /* 查询序列号（用于日志） */
    int exit_code = 1;        /* 退出码，默认失败 */

    /* 1. 解析命令行参数 */
    if (parse_options(argc, argv, &options) != 0) {
        print_usage(argv[0]);
        return 1;
    }

    /* 2. 初始化网络平台（跨平台socket支持） */
    if (platform_init() != 0) {
        fprintf(stderr, "Failed to initialize socket platform\n");
        return 1;
    }

    /* 3. 加载域名映射表（本地解析规则） */
    if (name_table_load(&name_table, options.table_file) != 0) {
        fprintf(stderr, "Failed to load name table: %s\n", options.table_file);
        goto cleanup_platform;
    }

    /* 4. 初始化DNS缓存 */
    if (dns_cache_init(&cache, DNS_CACHE_DEFAULT_CAPACITY) != 0) {
        fprintf(stderr, "Failed to initialize DNS cache\n");
        goto cleanup_table;
    }

    /* 5. 初始化中继表（跟踪转发到上游的请求） */
    relay_table_init(&relay_table, platform_now_ms());

    /* 6. 配置上游DNS服务器地址 */
    memset(&upstream_addr, 0, sizeof(upstream_addr));
    upstream_addr.sin_family = AF_INET;
    upstream_addr.sin_port = htons(53);  /* DNS服务默认端口 */
    upstream_addr.sin_addr.s_addr = inet_addr(options.upstream_ip);
    if (upstream_addr.sin_addr.s_addr == INADDR_NONE) {
        fprintf(stderr, "Invalid upstream DNS server: %s\n", options.upstream_ip);
        goto cleanup_cache;
    }

    /* 7. 创建UDP socket */
    sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == SOCKET_INVALID) {
        fprintf(stderr, "socket() failed: %s\n", platform_socket_error());
        goto cleanup_cache;
    }

    /* 8. 配置监听地址（监听所有接口） */
    memset(&listen_addr, 0, sizeof(listen_addr));
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_addr.s_addr = htonl(INADDR_ANY);  /* 绑定所有网卡 */
    listen_addr.sin_port = htons(options.listen_port); /* 监听端口 */

    /* 9. 绑定socket到监听地址 */
    if (bind(sock, (const struct sockaddr *)&listen_addr, (int)sizeof(listen_addr)) != 0) {
        fprintf(stderr, "bind(UDP %u) failed: %s\n",
                (unsigned)options.listen_port, platform_socket_error());
        goto cleanup_socket;
    }

    /* 输出启动信息 */
    printf("dnsrelay listening on UDP %u, upstream %s, table %s (%lu entries)\n",
           (unsigned)options.listen_port, options.upstream_ip, options.table_file,
           (unsigned long)name_table.count);

    /* 10. 主循环：监听DNS请求 */
    for (;;) {
        fd_set readfds;        /* select读描述符集 */
        struct timeval timeout;/* select超时时间 */
        int ready;             /* select返回值 */
        uint64_t now;          /* 当前时间戳（毫秒） */
        size_t expired;        /* 过期的中继条目数 */

        /* 初始化select参数 */
        FD_ZERO(&readfds);
        FD_SET(sock, &readfds);
        timeout.tv_sec = 0;
        timeout.tv_usec = 200000;  /* 200ms超时，用于定期清理 */

        /* 等待socket可读 */
        ready = select((int)(sock + 1), &readfds, NULL, NULL, &timeout);

        if (ready > 0 && FD_ISSET(sock, &readfds)) {
            uint8_t packet[DNS_MAX_PACKET_SIZE];  /* 接收的DNS数据包 */
            struct sockaddr_storage peer;         /* 发送方地址 */
            int peer_len = (int)sizeof(peer);     /* 地址长度 */

            /* 接收DNS数据包 */
            int received = recvfrom(sock, (char *)packet, sizeof(packet), 0,
                                    (struct sockaddr *)&peer, &peer_len);

            if (received > 0) {
                /* 判断是上游响应还是客户端请求 */
                if (same_endpoint(&peer, &upstream_addr) && dns_is_response(packet, (size_t)received)) {
                    /* 来自上游DNS的响应 */
                    handle_upstream_response(sock, packet, (size_t)received, &cache, &relay_table,
                                             options.debug_level);
                } else {
                    /* 来自客户端的查询请求 */
                    handle_client_query(sock, packet, (size_t)received, &peer, peer_len, &upstream_addr,
                                        &name_table, &cache, &relay_table, options.debug_level, &seq);
                }
            }
        } else if (ready < 0) {
            /* select错误 */
            fprintf(stderr, "select() failed: %s\n", platform_socket_error());
            break;
        }

        /* 定期清理超时的中继条目 */
        now = platform_now_ms();
        expired = relay_remove_expired(&relay_table, now);
        if (expired > 0 && options.debug_level >= 2) {
            printf("  expired relay entries: %lu\n", (unsigned long)expired);
        }
    }

    exit_code = 0;  /* 正常退出 */

cleanup_socket:
    platform_close_socket(sock);  /* 关闭socket */
cleanup_cache:
    dns_cache_free(&cache);      /* 释放缓存 */
cleanup_table:
    name_table_free(&name_table);/* 释放域名表 */
cleanup_platform:
    platform_cleanup();          /* 清理网络平台 */
    return exit_code;
}