/*
 * DNS 中继服务器 (DNS Relay Server)
 * 计算机网络课程设计
 *
 * 功能:
 *   1. 加载本地域名-IP映射表 (dnsrelay.txt)
 *   2. 接收客户端 DNS 查询 (UDP 53端口)
 *   3. 查本地表:
 *      - 命中且 IP ≠ 0.0.0.0 → 返回本地 IP
 *      - 命中且 IP = 0.0.0.0 → 屏蔽,返回 0.0.0.0
 *      - 未命中 → 转发到上游 DNS 服务器
 *   4. 将响应返回给客户端
 *
 * 编译:
 *   cl dnsrelay.c /Fe:dnsrelay.exe /link ws2_32.lib
 *   或在 Visual Studio 中创建控制台项目,添加 ws2_32.lib
 *
 * 运行:
 *   dnsrelay.exe              (使用默认上游 DNS: 114.114.114.114)
 *   dnsrelay.exe 8.8.8.8      (指定上游 DNS)
 *
 * 测试:
 *   nslookup sina 127.0.0.1           (本地表命中)
 *   nslookup baidu.com 127.0.0.1      (转发)
 *   nslookup www.5dsoft.com 127.0.0.1 (屏蔽)
 */

#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Visual Studio 用: #pragma comment(lib, "ws2_32.lib") */
/* MinGW 编译时请加 -lws2_32 */

/* ============================ 常量定义 ============================ */
#define DNS_PORT          53                /* DNS 标准端口 */
#define BUFFER_SIZE       2048              /* 收发缓冲区大小 */
#define MAX_DOMAIN        256               /* 域名最大长度 */
#define MAX_TABLE         2000              /* 本地映射表最大条目数 */
#define CONFIG_FILE       "dnsrelay.txt"    /* 本地映射表文件名 */
#define DEFAULT_UPSTREAM  "114.114.114.114" /* 默认上游 DNS */
#define TIMEOUT_SEC       5                 /* 上游查询超时(秒) */
#define MAX_ANSWER        4096              /* 响应构造缓冲区 */

/* ============================ 数据结构 ============================ */

/* DNS 报文头部 (12字节) — RFC 1035 4.1.1 */
#pragma pack(push, 1)
typedef struct {
    unsigned short id;       /* 事务 ID,客户端随机生成 */
    unsigned short flags;    /* 标志位 */
    unsigned short qdcount;  /* Question 数量 */
    unsigned short ancount;  /* Answer 数量 */
    unsigned short nscount;  /* Authority 数量 */
    unsigned short arcount;  /* Additional 数量 */
} DNS_HEADER;

/* DNS 资源记录尾部 (Answer/Authority/Additional 的固定部分) */
typedef struct {
    unsigned short type;     /* 记录类型: 1=A, 5=CNAME 等 */
    unsigned short _class;   /* 类: 1=IN(Internet) */
    unsigned int   ttl;      /* 生存时间 */
    unsigned short rdlength; /* RDATA 长度 */
} DNS_RR_TAIL;
#pragma pack(pop)

/* 本地映射表条目 */
typedef struct {
    char domain[MAX_DOMAIN];  /* 域名(小写存储) */
    char ip[16];              /* 映射 IP 地址 */
} TABLE_ENTRY;

/* ============================ 全局变量 ============================ */
TABLE_ENTRY table[MAX_TABLE];  /* 本地映射表 */
int         table_count = 0;   /* 当前条目数 */
char        upstream_dns[32] = DEFAULT_UPSTREAM;  /* 上游 DNS 地址 */
FILE       *log_file = NULL;   /* 日志文件句柄 */

/* ============================ 函数声明 ============================ */
int  load_config(const char *filename);
int  find_in_table(const char *domain, char *out_ip);
int  extract_domain(const unsigned char *buf, int buf_len, int offset, char *domain);
int  parse_dns_name(const unsigned char *buf, int buf_len, int offset, char *domain, int *next);
void build_response(const unsigned char *query, int query_len, const char *ip,
                    unsigned char *response, int *resp_len);
void log_query(const char *client_ip, const char *domain, const char *action, const char *ip);
void print_banner(void);

/* ============================ 加载配置表 ============================ */
int load_config(const char *filename)
{
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        printf("[错误] 无法打开配置文件: %s\n", filename);
        return -1;
    }

    table_count = 0;
    char line[512];
    int lineno = 0;

    while (fgets(line, sizeof(line), fp) && table_count < MAX_TABLE) {
        lineno++;

        /* 跳过空行和空白行 */
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\n' || *p == '\r' || *p == '\0') continue;
        if (p[0] == '/' && p[1] == '/') continue;  /* 跳过注释行 */

        /* 解析: IP 域名 — 格式: "0.0.0.0 domain.name" */
        char ip[32] = {0};
        char domain[MAX_DOMAIN] = {0};

        if (sscanf(line, "%31s %[^ \t\r\n]", ip, domain) < 2)
        {
            printf("[警告] 第%d行格式不正确,已跳过: %s", lineno, line);
            continue;
        }

        /* 域名转小写(统一存储,方便大小写不敏感匹配) */
        for (int i = 0; domain[i]; i++)
            domain[i] = (char)tolower((unsigned char)domain[i]);

        strncpy(table[table_count].ip, ip, 15);
        strncpy(table[table_count].domain, domain, MAX_DOMAIN - 1);
        table_count++;
    }

    fclose(fp);
    printf("[信息] 成功加载 %d 条本地映射记录\n", table_count);

    /* 打印统计信息 */
    int block_count = 0, local_count = 0;
    for (int i = 0; i < table_count; i++) {
        if (strcmp(table[i].ip, "0.0.0.0") == 0)
            block_count++;
        else
            local_count++;
    }
    printf("[信息]   - 屏蔽条目: %d 条 (→ 0.0.0.0)\n", block_count);
    printf("[信息]   - 本地解析: %d 条\n", local_count);
    return 0;
}

/* ============================ 查本地表 ============================ */
int find_in_table(const char *domain, char *out_ip)
{
    /* 域名转小写后查找 */
    char lower[MAX_DOMAIN];
    int i;
    for (i = 0; domain[i] && i < MAX_DOMAIN - 1; i++)
        lower[i] = (char)tolower((unsigned char)domain[i]);
    lower[i] = '\0';

    for (int i = 0; i < table_count; i++) {
        if (strcmp(lower, table[i].domain) == 0) {
            strcpy(out_ip, table[i].ip);
            return 1;  /* 找到 */
        }
    }
    return 0;  /* 未找到 */
}

/* ============================ 域名解析辅助 ============================ */

/*
 * 解析 DNS 报文中的域名(支持指针压缩)
 * buf:      完整的 DNS 报文缓冲区
 * buf_len:  报文总长度
 * offset:   域名起始偏移
 * domain:   输出,解析后的点分域名
 * next:     输出,域名后下一个字节的偏移
 * 返回: 0=成功, -1=失败
 */
int parse_dns_name(const unsigned char *buf, int buf_len, int offset,
                   char *domain, int *next)
{
    int jumped = 0;
    int max_jumps = 10;  /* 防止指针循环 */
    int pos = 0;

    while (max_jumps-- > 0) {
        if (offset >= buf_len) return -1;

        unsigned char len = buf[offset];

        /* 指针压缩标记: 高2位为 11 */
        if ((len & 0xC0) == 0xC0) {
            if (offset + 1 >= buf_len) return -1;
            unsigned short ptr = ((len & 0x3F) << 8) | buf[offset + 1];
            if (!jumped) {
                /* 记录第一次跳转后的下一个位置 */
                *next = offset + 2;
            }
            offset = ptr;
            jumped = 1;
            continue;
        }

        /* 标签结束符 */
        if (len == 0x00) {
            if (!jumped) *next = offset + 1;
            if (pos > 0) domain[pos - 1] = '\0';  /* 去掉最后一个 '.' */
            else domain[0] = '\0';
            return 0;
        }

        /* 普通标签: 长度 + 内容 */
        offset++;
        if (offset + len > buf_len) return -1;

        /* 限制域名总长度 */
        if (pos + len + 1 >= MAX_DOMAIN) return -1;

        for (int i = 0; i < len; i++)
            domain[pos++] = (char)buf[offset++];
        domain[pos++] = '.';
    }
    return -1;  /* 跳转次数过多 */
}

/*
 * 从 DNS Question 段提取域名(便捷函数)
 */
int extract_domain(const unsigned char *buf, int buf_len, int offset, char *domain)
{
    int next;
    return parse_dns_name(buf, buf_len, offset, domain, &next);
}

/* ============================ 构造 DNS 响应 ============================ */

/*
 * 为本地命中的查询构造 DNS 响应报文
 *
 * 响应格式:
 *   Header(12) + Question(*) + Answer(NamePtr 2 + Type 2 + Class 2 + TTL 4 + RDLen 2 + IP 4)
 *
 * 我们采用"就地修改查询报文再追加 Answer"的策略:
 *   1. 复制原查询头部,修改标志位和各计数字段
 *   2. 原样保留 Question 段
 *   3. 在 Question 后面追加 Answer RR
 */
void build_response(const unsigned char *query, int query_len, const char *ip,
                    unsigned char *response, int *resp_len)
{
    /* 确保不是空查询 */
    if (query_len < (int)sizeof(DNS_HEADER)) {
        *resp_len = 0;
        return;
    }

    DNS_HEADER *req_hdr = (DNS_HEADER *)query;

    /* ---- 跳过 Question 段,计算其长度 ---- */
    int pos = sizeof(DNS_HEADER);
    int qdcount = ntohs(req_hdr->qdcount);

    for (int i = 0; i < qdcount; i++) {
        char tmp[MAX_DOMAIN];
        int next;
        if (parse_dns_name(query, query_len, pos, tmp, &next) < 0) {
            *resp_len = 0;
            return;
        }
        pos = next + 4;  /* QTYPE(2) + QCLASS(2) */
        if (pos > query_len) { *resp_len = 0; return; }
    }

    int question_len = pos - sizeof(DNS_HEADER);

    /* ---- 计算响应总长度 ---- */
    int answer_len = 2             /* NAME: 指针 0xC00C */
                   + 2             /* TYPE: A = 1 */
                   + 2             /* CLASS: IN = 1 */
                   + 4             /* TTL */
                   + 2             /* RDLENGTH */
                   + 4;            /* RDATA: IPv4 */
    int total_len = sizeof(DNS_HEADER) + question_len + answer_len;

    if (total_len > MAX_ANSWER) {
        *resp_len = 0;
        return;
    }

    /* ---- 填充响应 ---- */
    /* 复制原查询数据(Header + Question) */
    memcpy(response, query, sizeof(DNS_HEADER) + question_len);

    DNS_HEADER *resp_hdr = (DNS_HEADER *)response;

    /* 修改标志位 */
    resp_hdr->flags = htons(
        0x8180  /* QR=1(响应) | OPCODE=0 | AA=0 | TC=0 | RD=1 | RA=1 | RCODE=0 */
    );
    resp_hdr->ancount = htons(1);  /* 1 个 Answer */
    resp_hdr->nscount = 0;
    resp_hdr->arcount = 0;

    /* ---- 追加 Answer RR ---- */
    unsigned char *answer = response + sizeof(DNS_HEADER) + question_len;

    /* NAME: 指针指向 Question 中的域名 (偏移 12 = sizeof(DNS_HEADER)) */
    answer[0] = 0xC0;
    answer[1] = 0x0C;

    /* TYPE: A (Host Address) */
    answer[2] = 0x00;
    answer[3] = 0x01;

    /* CLASS: IN */
    answer[4] = 0x00;
    answer[5] = 0x01;

    /* TTL: 3600 秒 */
    answer[6] = 0x00;
    answer[7] = 0x00;
    answer[8] = 0x0E;
    answer[9] = 0x10;

    /* RDLENGTH: 4 */
    answer[10] = 0x00;
    answer[11] = 0x04;

    /* RDATA: 解析 IP 地址 */
    unsigned int a, b, c, d;
    sscanf(ip, "%u.%u.%u.%u", &a, &b, &c, &d);
    answer[12] = (unsigned char)a;
    answer[13] = (unsigned char)b;
    answer[14] = (unsigned char)c;
    answer[15] = (unsigned char)d;

    *resp_len = total_len;
}

/* ============================ 日志记录 ============================ */
void log_query(const char *client_ip, const char *domain, const char *action, const char *ip)
{
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char timestamp[32];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", t);

    printf("[%s] %-15s | %-40s | %-8s | %s\n",
           timestamp, client_ip, domain, action, ip);

    if (log_file) {
        fprintf(log_file, "[%s] %-15s | %-40s | %-8s | %s\n",
                timestamp, client_ip, domain, action, ip);
        fflush(log_file);
    }
}

/* ============================ 启动横幅 ============================ */
void print_banner(void)
{
    printf("\n");
    printf("╔══════════════════════════════════════════════════╗\n");
    printf("║         DNS 中继服务器  v1.0                      ║\n");
    printf("║         计算机网络课程设计                          ║\n");
    printf("╠══════════════════════════════════════════════════╣\n");
    printf("║  监听端口: 53 (UDP)                               ║\n");
    printf("║  上游 DNS: %-37s ║\n", upstream_dns);
    printf("║  配置文件: %-37s ║\n", CONFIG_FILE);
    printf("║  日志文件: dnsrelay.log                            ║\n");
    printf("╚══════════════════════════════════════════════════╝\n\n");
}

/* ============================ 主函数 ============================ */
int main(int argc, char *argv[])
{
    /* ---- 设置控制台编码为 UTF-8,防止中文乱码 ---- */
    SetConsoleOutputCP(65001);
    SetConsoleCP(65001);

    /* ---- 命令行参数: 可指定上游 DNS ---- */
    if (argc > 1) {
        strncpy(upstream_dns, argv[1], 31);
        upstream_dns[31] = '\0';
    }

    /* ---- 加载本地映射表 ---- */
    if (load_config(CONFIG_FILE) < 0) {
        printf("[错误] 配置加载失败,退出\n");
        system("pause");
        return 1;
    }

    /* ---- 打开日志文件 ---- */
    log_file = fopen("dnsrelay.log", "a");
    if (log_file) {
        fprintf(log_file, "\n===== DNS Relay 启动 =====\n");
        fflush(log_file);
    }

    print_banner();

    /* ---- 初始化 Winsock ---- */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        printf("[错误] WSAStartup 失败\n");
        system("pause");
        return 1;
    }

    /* ---- 创建监听 Socket (接收客户端 DNS 查询) ---- */
    SOCKET listen_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (listen_sock == INVALID_SOCKET) {
        printf("[错误] 创建监听 socket 失败: %d\n", WSAGetLastError());
        WSACleanup();
        system("pause");
        return 1;
    }

    /* 绑定到 53 端口 */
    struct sockaddr_in local_addr;
    local_addr.sin_family = AF_INET;
    local_addr.sin_port = htons(DNS_PORT);
    local_addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(listen_sock, (struct sockaddr *)&local_addr, sizeof(local_addr)) == SOCKET_ERROR) {
        printf("[错误] 绑定端口 53 失败 (错误码: %d)\n", WSAGetLastError());
        printf("[提示] 请确保:\n");
        printf("       1. 以管理员权限运行本程序\n");
        printf("       2. 端口 53 未被其他程序占用\n");
        printf("       3. 已关闭系统 DNS Client 服务 (net stop dnscache)\n");
        closesocket(listen_sock);
        WSACleanup();
        system("pause");
        return 1;
    }

    printf("[信息] 成功绑定 UDP 53 端口,等待 DNS 查询...\n\n");

    /* ---- 主循环 ---- */
    unsigned char recv_buf[BUFFER_SIZE];
    unsigned char send_buf[MAX_ANSWER];
    int total_queries = 0;

    while (1)
    {
        /* 接收客户端的 DNS 查询 */
        struct sockaddr_in client_addr;
        int client_addr_len = sizeof(client_addr);
        int recv_len = recvfrom(listen_sock, (char *)recv_buf, BUFFER_SIZE, 0,
                                (struct sockaddr *)&client_addr, &client_addr_len);
        if (recv_len == SOCKET_ERROR || recv_len < (int)sizeof(DNS_HEADER))
            continue;  /* 丢弃无效报文 */

        total_queries++;

        /* 获取客户端 IP */
        char client_ip[32];
        strcpy(client_ip, inet_ntoa(client_addr.sin_addr));

        /* ---- 解析查询中的域名 ---- */
        char domain[MAX_DOMAIN] = {0};
        if (extract_domain(recv_buf, recv_len, sizeof(DNS_HEADER), domain) < 0) {
            log_query(client_ip, "(解析失败)", "丢弃", "-");
            continue;
        }

        /* ---- 查本地映射表 ---- */
        char local_ip[32];
        int send_len = 0;
        int found = find_in_table(domain, local_ip);

        if (found)
        {
            /* === 本地表命中 === */
            if (strcmp(local_ip, "0.0.0.0") == 0)
            {
                /* 屏蔽域名: 返回 0.0.0.0 */
                build_response(recv_buf, recv_len, "0.0.0.0", send_buf, &send_len);
                if (send_len > 0) {
                    sendto(listen_sock, (char *)send_buf, send_len, 0,
                           (struct sockaddr *)&client_addr, client_addr_len);
                }
                log_query(client_ip, domain, "屏蔽", "0.0.0.0");
            }
            else
            {
                /* 本地解析: 返回配置的 IP */
                build_response(recv_buf, recv_len, local_ip, send_buf, &send_len);
                if (send_len > 0) {
                    sendto(listen_sock, (char *)send_buf, send_len, 0,
                           (struct sockaddr *)&client_addr, client_addr_len);
                }
                log_query(client_ip, domain, "本地解析", local_ip);
            }
        }
        else
        {
            /* === 本地未命中: 转发到上游 DNS === */

            /* 创建临时 socket 用于向上游查询 */
            SOCKET upstream_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (upstream_sock == INVALID_SOCKET) {
                log_query(client_ip, domain, "转发失败", "-");
                continue;
            }

            /* 设置接收超时 */
            int timeout = TIMEOUT_SEC * 1000;  /* 毫秒 */
            setsockopt(upstream_sock, SOL_SOCKET, SO_RCVTIMEO,
                       (char *)&timeout, sizeof(timeout));

            /* 上游 DNS 地址 */
            struct sockaddr_in upstream_addr;
            upstream_addr.sin_family = AF_INET;
            upstream_addr.sin_port = htons(DNS_PORT);
            upstream_addr.sin_addr.s_addr = inet_addr(upstream_dns);

            /* 原封不动转发查询 */
            sendto(upstream_sock, (char *)recv_buf, recv_len, 0,
                   (struct sockaddr *)&upstream_addr, sizeof(upstream_addr));

            /* 接收上游响应 */
            int rlen = recvfrom(upstream_sock, (char *)send_buf, MAX_ANSWER, 0, NULL, NULL);

            if (rlen > 0 && rlen < MAX_ANSWER)
            {
                /* 原封不动转发响应给客户端 */
                sendto(listen_sock, (char *)send_buf, rlen, 0,
                       (struct sockaddr *)&client_addr, client_addr_len);

                /* 从响应中提取 IP (用于日志) */
                DNS_HEADER *resp = (DNS_HEADER *)send_buf;
                if (ntohs(resp->ancount) > 0) {
                    /* Answer 的 IP 在最后 4 字节 */
                    unsigned char *ipbytes = (unsigned char *)send_buf + rlen - 4;
                    char result_ip[32];
                    sprintf(result_ip, "%u.%u.%u.%u",
                            ipbytes[0], ipbytes[1], ipbytes[2], ipbytes[3]);
                    log_query(client_ip, domain, "转发成功", result_ip);
                } else {
                    log_query(client_ip, domain, "转发成功", "(无记录)");
                }
            }
            else
            {
                /* 上游超时或无响应 — 不回复客户端,让它自己重试 */
                log_query(client_ip, domain, "上游超时", "-");
            }

            closesocket(upstream_sock);
        }

        /* 每100次查询打印一次统计 */
        if (total_queries % 100 == 0) {
            printf("-------- 已处理 %d 次查询 --------\n", total_queries);
        }
    }

    /* ---- 清理(正常不会执行到这里) ---- */
    if (log_file) fclose(log_file);
    closesocket(listen_sock);
    WSACleanup();
    return 0;
}
