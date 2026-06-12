/**
 * @file dns_packet.h
 * @brief DNS协议数据包处理接口
 * 
 * 该模块提供DNS协议的核心功能：
 * 1. DNS消息解析（头部、问题、资源记录）
 * 2. DNS消息构建（响应、错误响应）
 * 3. DNS名称压缩处理
 * 4. 网络字节序转换
 */

#ifndef DNS_PACKET_H
#define DNS_PACKET_H

#include <stddef.h>
#include <stdint.h>

/**
 * @def DNS_HEADER_SIZE
 * @brief DNS消息头部固定长度（字节）
 */
#define DNS_HEADER_SIZE 12

/**
 * @def DNS_MAX_PACKET_SIZE
 * @brief DNS数据包最大长度（字节）
 * 
 * RFC 1035规定UDP DNS消息最大512字节，但现代实现支持更大的包。
 */
#define DNS_MAX_PACKET_SIZE 4096

/**
 * @def DNS_MAX_NAME_LEN
 * @brief DNS域名最大长度（字节）
 * 
 * RFC 1035规定每个标签最多63字节，完整域名最多255字节。
 */
#define DNS_MAX_NAME_LEN 255

/**
 * @def DNS_TYPE_A
 * @brief DNS查询类型：A记录（IPv4地址）
 */
#define DNS_TYPE_A 1

/**
 * @def DNS_CLASS_IN
 * @brief DNS查询类别：IN（Internet）
 */
#define DNS_CLASS_IN 1

/**
 * @def DNS_DEFAULT_LOCAL_TTL
 * @brief 本地生成响应的默认TTL（秒）
 */
#define DNS_DEFAULT_LOCAL_TTL 60u

/**
 * @struct DnsHeader
 * @brief DNS消息头部结构
 * 
 * DNS头部固定12字节，包含消息标识、标志位和各部分计数。
 */
typedef struct {
    uint16_t id;          /* 消息ID（用于匹配请求和响应） */
    uint16_t flags;       /* 标志位（QR、Opcode、AA、RD、RA等） */
    uint16_t qdcount;     /* 问题部分条目数 */
    uint16_t ancount;     /* 回答部分条目数 */
    uint16_t nscount;     /* 权威部分条目数 */
    uint16_t arcount;     /* 附加部分条目数 */
} DnsHeader;

/**
 * @struct DnsQuestion
 * @brief DNS问题结构
 * 
 * 存储DNS查询问题的相关信息。
 */
typedef struct {
    char qname[DNS_MAX_NAME_LEN + 1];  /* 查询域名（点分格式，小写） */
    uint16_t qtype;                    /* 查询类型（如DNS_TYPE_A） */
    uint16_t qclass;                   /* 查询类别（如DNS_CLASS_IN） */
    size_t question_offset;            /* 问题在包中的起始偏移 */
    size_t question_len;               /* 问题部分长度 */
} DnsQuestion;

/**
 * @brief 从DNS包中读取16位无符号整数（大端序）
 * 
 * @param packet DNS数据包指针
 * @param offset 偏移量
 * @return 读取的16位值
 */
uint16_t dns_read_u16(const uint8_t *packet, size_t offset);

/**
 * @brief 从DNS包中读取32位无符号整数（大端序）
 * 
 * @param packet DNS数据包指针
 * @param offset 偏移量
 * @return 读取的32位值
 */
uint32_t dns_read_u32(const uint8_t *packet, size_t offset);

/**
 * @brief 向DNS包中写入16位无符号整数（大端序）
 * 
 * @param packet DNS数据包指针
 * @param offset 偏移量
 * @param value 要写入的值
 */
void dns_write_u16(uint8_t *packet, size_t offset, uint16_t value);

/**
 * @brief 向DNS包中写入32位无符号整数（大端序）
 * 
 * @param packet DNS数据包指针
 * @param offset 偏移量
 * @param value 要写入的值
 */
void dns_write_u32(uint8_t *packet, size_t offset, uint32_t value);

/**
 * @brief 解析DNS消息头部
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @param header 输出的头部结构
 * @return 0表示成功，-1表示失败
 */
int dns_parse_header(const uint8_t *packet, size_t len, DnsHeader *header);

/**
 * @brief 将DNS头部写入数据包
 * 
 * @param packet DNS数据包指针
 * @param header 要写入的头部结构
 */
void dns_write_header(uint8_t *packet, const DnsHeader *header);

/**
 * @brief 获取DNS消息ID
 * 
 * @param packet DNS数据包指针
 * @return DNS消息ID
 */
uint16_t dns_get_id(const uint8_t *packet);

/**
 * @brief 设置DNS消息ID
 * 
 * @param packet DNS数据包指针
 * @param id 要设置的ID
 */
void dns_set_id(uint8_t *packet, uint16_t id);

/**
 * @brief 判断DNS消息是否为响应
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @return 1表示响应，0表示查询
 */
int dns_is_response(const uint8_t *packet, size_t len);

/**
 * @brief 从flags中提取操作码
 * 
 * @param flags DNS头部flags字段
 * @return 操作码
 */
unsigned dns_opcode(uint16_t flags);

/**
 * @brief 解析DNS问题部分
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @param question 输出的问题结构
 * @return 0表示成功，-1表示失败
 */
int dns_parse_question(const uint8_t *packet, size_t len, DnsQuestion *question);

/**
 * @brief 跳过域名（用于快速解析）
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @param offset 当前偏移量（输入/输出参数）
 * @return 0表示成功，-1表示失败
 */
int dns_skip_name(const uint8_t *packet, size_t len, size_t *offset);

/**
 * @brief 读取并解析域名（支持压缩）
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @param offset 当前偏移量（输入/输出参数）
 * @param out 输出的域名（点分格式，小写）
 * @param out_len 输出缓冲区长度
 * @return 0表示成功，-1表示失败
 */
int dns_read_name(const uint8_t *packet, size_t len, size_t *offset, char *out, size_t out_len);

/**
 * @brief 构建A记录响应
 * 
 * @param query 查询数据包
 * @param query_len 查询包长度
 * @param question 查询问题结构
 * @param ipv4_network_order IPv4地址（网络字节序）
 * @param out 输出缓冲区
 * @param out_cap 输出缓冲区容量
 * @param out_len 输出数据长度（输出参数）
 * @return 0表示成功，-1表示失败
 */
int dns_build_a_response(const uint8_t *query, size_t query_len, const DnsQuestion *question,
                         uint32_t ipv4_network_order, uint8_t *out, size_t out_cap, size_t *out_len);

/**
 * @brief 构建错误响应
 * 
 * @param query 查询数据包
 * @param query_len 查询包长度
 * @param question 查询问题结构（可为NULL）
 * @param rcode 错误码
 * @param out 输出缓冲区
 * @param out_cap 输出缓冲区容量
 * @param out_len 输出数据长度（输出参数）
 * @return 0表示成功，-1表示失败
 */
int dns_build_error_response(const uint8_t *query, size_t query_len, const DnsQuestion *question,
                             uint8_t rcode, uint8_t *out, size_t out_cap, size_t *out_len);

/**
 * @brief 从响应包中提取A记录的最小TTL
 * 
 * @param packet DNS响应数据包
 * @param len 数据包长度
 * @param min_ttl 输出的最小TTL值
 * @return 0表示成功，-1表示失败
 */
int dns_extract_min_a_ttl(const uint8_t *packet, size_t len, uint32_t *min_ttl);

#endif