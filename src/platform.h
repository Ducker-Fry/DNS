/**
 * @file platform.h
 * @brief 跨平台网络接口封装
 * 
 * 该模块提供跨平台的socket操作接口，屏蔽Windows和Unix-like系统的差异，
 * 使上层代码可以在不同操作系统上以相同方式使用网络功能。
 */

#ifndef PLATFORM_H
#define PLATFORM_H

#include <stdint.h>

#ifdef _WIN32
/* Windows平台定义 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

/**
 * @typedef socket_t
 * @brief socket句柄类型（Windows平台）
 */
typedef SOCKET socket_t;

/**
 * @def SOCKET_INVALID
 * @brief 无效socket句柄常量（Windows平台）
 */
#define SOCKET_INVALID INVALID_SOCKET

#else
/* Unix-like平台定义（Linux、macOS等） */
#include <netinet/in.h>
#include <sys/socket.h>

/**
 * @typedef socket_t
 * @brief socket文件描述符类型（Unix平台）
 */
typedef int socket_t;

/**
 * @def SOCKET_INVALID
 * @brief 无效socket文件描述符常量（Unix平台）
 */
#define SOCKET_INVALID (-1)

#endif

/**
 * @brief 初始化网络平台
 * 
 * 在Windows上调用WSAStartup，在Unix上无需特殊操作。
 * 
 * @return 0表示成功，非0表示失败（仅Windows可能失败）
 */
int platform_init(void);

/**
 * @brief 清理网络平台资源
 * 
 * 在Windows上调用WSACleanup，在Unix上无需特殊操作。
 */
void platform_cleanup(void);

/**
 * @brief 关闭socket
 * 
 * 安全地关闭socket，避免重复关闭无效socket。
 * 
 * @param sock 要关闭的socket句柄/文件描述符
 */
void platform_close_socket(socket_t sock);

/**
 * @brief 获取当前时间戳（毫秒）
 * 
 * 返回高精度时间戳，用于超时判断和时间计算。
 * 
 * @return 当前时间戳（毫秒）
 */
uint64_t platform_now_ms(void);

/**
 * @brief 获取最后一次socket操作的错误信息
 * 
 * @return 错误信息字符串（指向静态缓冲区，线程不安全）
 */
const char *platform_socket_error(void);

#endif