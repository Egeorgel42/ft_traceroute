#ifndef TERMINAL_OUTPUT_H
#define TERMINAL_OUTPUT_H

#include "compiler.h"

#include <stdio.h>
#include <stdlib.h>

#define STRINGIFY_HELPER(x) #x
#define STRINGIFY(x) STRINGIFY_HELPER(x)

#define EXECUTABLE_NAME "ft_traceroute"
#define PROGRAM_NAME EXECUTABLE_NAME ": "
#define PROGRAM_PREFIX_MESSAGE PROGRAM_NAME __FILE__ ", " STRINGIFY(__LINE__) ": "

#define INCOMPLETE_UDP_ERR PROGRAM_PREFIX_MESSAGE "sendto: incomplete UDP datagram\n"
#define SOCKET_ERR PROGRAM_PREFIX_MESSAGE "socket error: %s\n"
#define SENDTO_ERR PROGRAM_PREFIX_MESSAGE "sendto error: %s\n"
#define RECVMSG_ERR PROGRAM_PREFIX_MESSAGE "recvmsg error: %s\n"
#define POLL_ERROR PROGRAM_PREFIX_MESSAGE "poll error: %s\n"
#define ON_EXIT_ERR PROGRAM_PREFIX_MESSAGE "on_exit registration failed\n"
#define SIGACTION_ERR PROGRAM_PREFIX_MESSAGE "sigaction error: %s\n"
#define CLOCK_ERR PROGRAM_PREFIX_MESSAGE "clock error: %s\n"
#define INET_NTOP_ERR PROGRAM_PREFIX_MESSAGE "inet_ntop error: %s\n"
#define SETSOCKOPT_ERR PROGRAM_PREFIX_MESSAGE "setsockopt(%s) error: %s\n"

#define print_error(format, ...) \
    fprintf(stderr, format, ##__VA_ARGS__);

#define error(format, ...) {                    \
    print_error(format, ##__VA_ARGS__);         \
    exit(1);                                    \
    COMPILER_UNREACHABLE();                     \
}

#define error_if(condition, format, ...) {      \
    if (BRANCH_UNLIKELY(condition)) {           \
        error(format, ##__VA_ARGS__);           \
    }                                           \
}

#endif