/**
 * @file platform.c
 * @brief 跨平台网络接口封装
 * 
 * 该模块提供跨平台的socket操作接口，屏蔽Windows和Unix-like系统的差异。
 * 主要功能包括：
 * 1. 平台初始化/清理
 * 2. Socket创建/关闭
 * 3. 时间戳获取
 * 4. 错误信息获取
 */

#include "platform.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
/* Windows平台实现 */
#include <windows.h>

/* 错误信息缓冲区（线程不安全，但本程序为单线程） */
static char g_error_buffer[128];

/**
 * @brief 初始化Windows socket平台
 * 
 * 调用WSAStartup初始化WinSock库。
 * 
 * @return 0表示成功，非0表示失败
 */
int platform_init(void)
{
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data);
}

/**
 * @brief 清理Windows socket平台
 * 
 * 调用WSACleanup释放WinSock资源。
 */
void platform_cleanup(void)
{
    WSACleanup();
}

/**
 * @brief 关闭socket
 * 
 * @param sock 要关闭的socket句柄
 */
void platform_close_socket(socket_t sock)
{
    if (sock != SOCKET_INVALID) {
        closesocket(sock);
    }
}

/**
 * @brief 获取当前时间戳（毫秒）
 * 
 * @return 自系统启动以来的毫秒数
 */
uint64_t platform_now_ms(void)
{
    return GetTickCount64();
}

/**
 * @brief 获取最后一次socket操作的错误信息
 * 
 * @return 错误信息字符串（指向静态缓冲区，下次调用会覆盖）
 */
const char *platform_socket_error(void)
{
    snprintf(g_error_buffer, sizeof(g_error_buffer), "WSA error %d", WSAGetLastError());
    return g_error_buffer;
}

#else
/* Unix-like平台实现（Linux、macOS等） */
#include <errno.h>
#include <sys/time.h>
#include <unistd.h>

/**
 * @brief 初始化Unix socket平台
 * 
 * Unix系统无需特殊初始化，直接返回成功。
 * 
 * @return 0（始终成功）
 */
int platform_init(void)
{
    return 0;
}

/**
 * @brief 清理Unix socket平台
 * 
 * Unix系统无需特殊清理。
 */
void platform_cleanup(void)
{
}

/**
 * @brief 关闭socket
 * 
 * @param sock 要关闭的socket文件描述符
 */
void platform_close_socket(socket_t sock)
{
    if (sock != SOCKET_INVALID) {
        close(sock);
    }
}

/**
 * @brief 获取当前时间戳（毫秒）
 * 
 * 使用gettimeofday获取高精度时间。
 * 
 * @return 当前Unix时间戳（毫秒）
 */
uint64_t platform_now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000u + (uint64_t)tv.tv_usec / 1000u;
}

/**
 * @brief 获取最后一次socket操作的错误信息
 * 
 * @return 错误信息字符串（由strerror返回）
 */
const char *platform_socket_error(void)
{
    return strerror(errno);
}
#endif