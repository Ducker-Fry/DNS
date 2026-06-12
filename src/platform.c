#include "platform.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>

static char g_error_buffer[128];

int platform_init(void)
{
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data);
}

void platform_cleanup(void)
{
    WSACleanup();
}

void platform_close_socket(socket_t sock)
{
    if (sock != SOCKET_INVALID) {
        closesocket(sock);
    }
}

uint64_t platform_now_ms(void)
{
    return GetTickCount64();
}

const char *platform_socket_error(void)
{
    snprintf(g_error_buffer, sizeof(g_error_buffer), "WSA error %d", WSAGetLastError());
    return g_error_buffer;
}

#else
#include <errno.h>
#include <sys/time.h>
#include <unistd.h>

int platform_init(void)
{
    return 0;
}

void platform_cleanup(void)
{
}

void platform_close_socket(socket_t sock)
{
    if (sock != SOCKET_INVALID) {
        close(sock);
    }
}

uint64_t platform_now_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000u + (uint64_t)tv.tv_usec / 1000u;
}

const char *platform_socket_error(void)
{
    return strerror(errno);
}
#endif
