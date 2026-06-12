/**
 * @file dns_packet.c
 * @brief DNS协议数据包处理
 * 
 * 该模块实现DNS协议的核心功能：
 * 1. DNS消息解析（头部、问题、资源记录）
 * 2. DNS消息构建（响应、错误响应）
 * 3. DNS名称压缩处理
 * 4. 网络字节序转换
 */

#include "dns_packet.h"

#include <ctype.h>
#include <string.h>

/**
 * @brief 从DNS包中读取16位无符号整数（大端序）
 * 
 * @param packet DNS数据包指针
 * @param offset 偏移量
 * @return 读取的16位值
 */
uint16_t dns_read_u16(const uint8_t *packet, size_t offset)
{
    return (uint16_t)(((uint16_t)packet[offset] << 8) | packet[offset + 1]);
}

/**
 * @brief 从DNS包中读取32位无符号整数（大端序）
 * 
 * @param packet DNS数据包指针
 * @param offset 偏移量
 * @return 读取的32位值
 */
uint32_t dns_read_u32(const uint8_t *packet, size_t offset)
{
    return ((uint32_t)packet[offset] << 24) |
           ((uint32_t)packet[offset + 1] << 16) |
           ((uint32_t)packet[offset + 2] << 8) |
           (uint32_t)packet[offset + 3];
}

/**
 * @brief 向DNS包中写入16位无符号整数（大端序）
 * 
 * @param packet DNS数据包指针
 * @param offset 偏移量
 * @param value 要写入的值
 */
void dns_write_u16(uint8_t *packet, size_t offset, uint16_t value)
{
    packet[offset] = (uint8_t)(value >> 8);
    packet[offset + 1] = (uint8_t)(value & 0xffu);
}

/**
 * @brief 向DNS包中写入32位无符号整数（大端序）
 * 
 * @param packet DNS数据包指针
 * @param offset 偏移量
 * @param value 要写入的值
 */
void dns_write_u32(uint8_t *packet, size_t offset, uint32_t value)
{
    packet[offset] = (uint8_t)(value >> 24);
    packet[offset + 1] = (uint8_t)((value >> 16) & 0xffu);
    packet[offset + 2] = (uint8_t)((value >> 8) & 0xffu);
    packet[offset + 3] = (uint8_t)(value & 0xffu);
}

/**
 * @brief 解析DNS消息头部
 * 
 * DNS头部固定12字节，包含：ID、标志位、问题数、回答数、权威数、附加数
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @param header 输出的头部结构
 * @return 0表示成功，-1表示失败
 */
int dns_parse_header(const uint8_t *packet, size_t len, DnsHeader *header)
{
    if (len < DNS_HEADER_SIZE) {
        return -1;
    }

    header->id = dns_read_u16(packet, 0);
    header->flags = dns_read_u16(packet, 2);
    header->qdcount = dns_read_u16(packet, 4);
    header->ancount = dns_read_u16(packet, 6);
    header->nscount = dns_read_u16(packet, 8);
    header->arcount = dns_read_u16(packet, 10);
    return 0;
}

/**
 * @brief 将DNS头部写入数据包
 * 
 * @param packet DNS数据包指针
 * @param header 要写入的头部结构
 */
void dns_write_header(uint8_t *packet, const DnsHeader *header)
{
    dns_write_u16(packet, 0, header->id);
    dns_write_u16(packet, 2, header->flags);
    dns_write_u16(packet, 4, header->qdcount);
    dns_write_u16(packet, 6, header->ancount);
    dns_write_u16(packet, 8, header->nscount);
    dns_write_u16(packet, 10, header->arcount);
}

/**
 * @brief 获取DNS消息ID
 * 
 * @param packet DNS数据包指针
 * @return DNS消息ID
 */
uint16_t dns_get_id(const uint8_t *packet)
{
    return dns_read_u16(packet, 0);
}

/**
 * @brief 设置DNS消息ID
 * 
 * @param packet DNS数据包指针
 * @param id 要设置的ID
 */
void dns_set_id(uint8_t *packet, uint16_t id)
{
    dns_write_u16(packet, 0, id);
}

/**
 * @brief 判断DNS消息是否为响应
 * 
 * 通过检查flags字段的QR位（bit 15）判断。
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @return 1表示响应，0表示查询
 */
int dns_is_response(const uint8_t *packet, size_t len)
{
    if (len < DNS_HEADER_SIZE) {
        return 0;
    }
    return (dns_read_u16(packet, 2) & 0x8000u) != 0;
}

/**
 * @brief 从flags中提取操作码
 * 
 * @param flags DNS头部flags字段
 * @return 操作码（0=查询，1=反向查询等）
 */
unsigned dns_opcode(uint16_t flags)
{
    return (unsigned)((flags >> 11) & 0x0fu);
}

/**
 * @brief 跳过域名（用于快速解析，不提取域名内容）
 * 
 * 支持DNS名称压缩（指针跳转）。
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @param offset 当前偏移量（输入/输出参数）
 * @return 0表示成功，-1表示失败
 */
int dns_skip_name(const uint8_t *packet, size_t len, size_t *offset)
{
    size_t pos = *offset;

    while (pos < len) {
        uint8_t label_len = packet[pos++];
        if (label_len == 0) {
            *offset = pos;
            return 0;
        }
        /* 处理指针压缩（0xc0xxxx表示指针） */
        if ((label_len & 0xc0u) == 0xc0u) {
            if (pos >= len) {
                return -1;
            }
            *offset = pos + 1;
            return 0;
        }
        if ((label_len & 0xc0u) != 0 || pos + label_len > len) {
            return -1;
        }
        pos += label_len;
    }

    return -1;
}

/**
 * @brief 读取并解析域名（支持压缩）
 * 
 * DNS域名格式：以长度字节开头的标签序列，以0结尾。
 * 支持指针压缩（0xc0xxxx指向包内其他位置）。
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @param offset 当前偏移量（输入/输出参数）
 * @param out 输出的域名（点分格式，小写）
 * @param out_len 输出缓冲区长度
 * @return 0表示成功，-1表示失败
 */
int dns_read_name(const uint8_t *packet, size_t len, size_t *offset, char *out, size_t out_len)
{
    size_t pos = *offset;
    size_t out_pos = 0;
    size_t jumps = 0;
    int jumped = 0;

    if (out_len == 0) {
        return -1;
    }

    while (pos < len) {
        uint8_t label_len = packet[pos++];
        if (label_len == 0) {
            if (!jumped) {
                *offset = pos;
            }
            /* 空域名处理 */
            if (out_pos == 0) {
                if (out_len < 2) {
                    return -1;
                }
                out[out_pos++] = '.';
            }
            out[out_pos] = '\0';
            return 0;
        }

        /* 指针压缩处理 */
        if ((label_len & 0xc0u) == 0xc0u) {
            uint16_t ptr;
            if (pos >= len) {
                return -1;
            }
            ptr = (uint16_t)(((label_len & 0x3fu) << 8) | packet[pos++]);
            /* 防止无限循环 */
            if (ptr >= len || ++jumps > 16) {
                return -1;
            }
            if (!jumped) {
                *offset = pos;
            }
            pos = ptr;
            jumped = 1;
            continue;
        }

        if ((label_len & 0xc0u) != 0 || pos + label_len > len) {
            return -1;
        }
        /* 添加点分隔符 */
        if (out_pos != 0) {
            if (out_pos + 1 >= out_len) {
                return -1;
            }
            out[out_pos++] = '.';
        }
        /* 复制标签内容（转换为小写） */
        if (out_pos + label_len >= out_len) {
            return -1;
        }
        for (uint8_t i = 0; i < label_len; ++i) {
            out[out_pos++] = (char)tolower(packet[pos + i]);
        }
        pos += label_len;
    }

    return -1;
}

/**
 * @brief 解析DNS问题部分
 * 
 * @param packet DNS数据包指针
 * @param len 数据包长度
 * @param question 输出的问题结构
 * @return 0表示成功，-1表示失败
 */
int dns_parse_question(const uint8_t *packet, size_t len, DnsQuestion *question)
{
    DnsHeader header;
    size_t offset = DNS_HEADER_SIZE;

    if (dns_parse_header(packet, len, &header) != 0 || header.qdcount < 1) {
        return -1;
    }

    memset(question, 0, sizeof(*question));
    question->question_offset = offset;

    /* 读取查询域名 */
    if (dns_read_name(packet, len, &offset, question->qname, sizeof(question->qname)) != 0) {
        return -1;
    }
    /* 读取查询类型和类别 */
    if (offset + 4 > len) {
        return -1;
    }

    question->qtype = dns_read_u16(packet, offset);
    question->qclass = dns_read_u16(packet, offset + 2);
    offset += 4;
    question->question_len = offset - question->question_offset;
    return 0;
}

/**
 * @brief 构建响应消息的flags字段
 * 
 * @param query_flags 查询消息的flags
 * @param rcode 响应码
 * @return 响应消息的flags
 */
static uint16_t response_flags(uint16_t query_flags, uint8_t rcode)
{
    uint16_t flags = 0x8000u;           /* QR=1（响应） */
    flags |= (uint16_t)(query_flags & 0x0100u);  /* 保持AA位 */
    flags |= 0x0080u;                   /* RD=1（递归期望） */
    flags |= (uint16_t)(rcode & 0x0fu); /* 响应码 */
    return flags;
}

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
                         uint32_t ipv4_network_order, uint8_t *out, size_t out_cap, size_t *out_len)
{
    DnsHeader header;
    size_t base_len = question->question_offset + question->question_len;
    size_t pos = base_len;

    if (dns_parse_header(query, query_len, &header) != 0 || base_len > query_len) {
        return -1;
    }
    /* 检查输出缓冲区是否足够（基础长度+回答资源记录16字节） */
    if (pos + 16 > out_cap) {
        return -1;
    }

    /* 复制查询部分（头部+问题） */
    memcpy(out, query, base_len);
    /* 修改头部为响应 */
    header.flags = response_flags(header.flags, 0);
    header.qdcount = 1;
    header.ancount = 1;
    header.nscount = 0;
    header.arcount = 0;
    dns_write_header(out, &header);

    /* 构建回答资源记录 */
    out[pos++] = 0xc0u;  /* 指针指向偏移12（问题中的域名） */
    out[pos++] = 0x0cu;
    dns_write_u16(out, pos, DNS_TYPE_A);   /* 类型：A记录 */
    pos += 2;
    dns_write_u16(out, pos, DNS_CLASS_IN); /* 类别：IN */
    pos += 2;
    dns_write_u32(out, pos, DNS_DEFAULT_LOCAL_TTL);  /* TTL */
    pos += 4;
    dns_write_u16(out, pos, 4);            /* 数据长度：4字节 */
    pos += 2;
    memcpy(out + pos, &ipv4_network_order, 4);  /* IPv4地址 */
    pos += 4;

    *out_len = pos;
    return 0;
}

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
                             uint8_t rcode, uint8_t *out, size_t out_cap, size_t *out_len)
{
    DnsHeader header;
    size_t base_len = DNS_HEADER_SIZE;

    if (dns_parse_header(query, query_len, &header) != 0) {
        return -1;
    }
    /* 确定基础长度（包含问题部分） */
    if (question != NULL && question->question_len > 0) {
        base_len = question->question_offset + question->question_len;
    } else if (query_len < DNS_HEADER_SIZE) {
        return -1;
    }
    if (base_len > query_len || base_len > out_cap) {
        return -1;
    }

    /* 复制查询部分 */
    memcpy(out, query, base_len);
    /* 修改头部为错误响应 */
    header.flags = response_flags(header.flags, rcode);
    header.qdcount = question != NULL && question->question_len > 0 ? 1 : 0;
    header.ancount = 0;
    header.nscount = 0;
    header.arcount = 0;
    dns_write_header(out, &header);
    *out_len = base_len;
    return 0;
}

/**
 * @brief 从响应包中提取A记录的最小TTL
 * 
 * @param packet DNS响应数据包
 * @param len 数据包长度
 * @param min_ttl 输出的最小TTL值
 * @return 0表示成功，-1表示失败（无A记录）
 */
int dns_extract_min_a_ttl(const uint8_t *packet, size_t len, uint32_t *min_ttl)
{
    DnsHeader header;
    size_t offset = DNS_HEADER_SIZE;
    uint32_t best = 0;
    int found = 0;

    /* 检查响应是否有错误 */
    if (dns_parse_header(packet, len, &header) != 0 || (header.flags & 0x000fu) != 0) {
        return -1;
    }

    /* 跳过问题部分 */
    for (uint16_t i = 0; i < header.qdcount; ++i) {
        if (dns_skip_name(packet, len, &offset) != 0 || offset + 4 > len) {
            return -1;
        }
        offset += 4;
    }

    /* 遍历回答资源记录，找A记录的最小TTL */
    for (uint16_t i = 0; i < header.ancount; ++i) {
        uint16_t type;
        uint16_t class_code;
        uint32_t ttl;
        uint16_t rdlength;

        if (dns_skip_name(packet, len, &offset) != 0 || offset + 10 > len) {
            return -1;
        }
        type = dns_read_u16(packet, offset);
        class_code = dns_read_u16(packet, offset + 2);
        ttl = dns_read_u32(packet, offset + 4);
        rdlength = dns_read_u16(packet, offset + 8);
        offset += 10;
        if (offset + rdlength > len) {
            return -1;
        }

        /* 只关注A记录 */
        if (type == DNS_TYPE_A && class_code == DNS_CLASS_IN && rdlength == 4 && ttl > 0) {
            if (!found || ttl < best) {
                best = ttl;
            }
            found = 1;
        }
        offset += rdlength;
    }

    if (!found) {
        return -1;
    }
    *min_ttl = best;
    return 0;
}