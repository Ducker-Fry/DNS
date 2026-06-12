#ifndef PLATFORM_H
#define PLATFORM_H

#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET socket_t;
#define SOCKET_INVALID INVALID_SOCKET
#else
#include <netinet/in.h>
#include <sys/socket.h>
typedef int socket_t;
#define SOCKET_INVALID (-1)
#endif

int platform_init(void);
void platform_cleanup(void);
void platform_close_socket(socket_t sock);
uint64_t platform_now_ms(void);
const char *platform_socket_error(void);

#endif
