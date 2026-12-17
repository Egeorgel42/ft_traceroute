#define _GNU_SOURCE

#include "traceroute.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/errqueue.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "terminal_output.h"

#define MAX_HOPS 30
#define FIRST_DESTINATION_PORT 33434
#define UDP_PAYLOAD_SIZE 52
#define REPLY_TIMEOUT_US 5000000ULL
#define CONTROL_BUFFER_SIZE 512

typedef enum e_receive_result {
    RECEIVE_IGNORED = 0,
    RECEIVE_MATCHED = 1,
    RECEIVE_EMPTY = 2
} t_receive_result;

typedef struct s_traceroute {
    const char *host;
    char destination_ip[INET_ADDRSTRLEN];
    struct sockaddr_in destination;
    uint16_t destination_port;
    uint64_t sent_at_us;
    bool hop_in_progress;
    int socket_fd;
} t_traceroute;

typedef struct s_response {
    int reached_destination;
    const char *annotation;
    char annotation_storage[16];
    struct in_addr responder;
} t_response;

static volatile sig_atomic_t g_interrupted = 0;

static void handle_sigint(int signal_number) {
    (void)signal_number;
    g_interrupted = 1;
}

static void finish_hop_line(t_traceroute *traceroute) {
    if (!traceroute->hop_in_progress)
        return;
    printf("\n");
    fflush(stdout);
    traceroute->hop_in_progress = false;
}

static void cleanup_on_exit(int status, void *argument) {
    t_traceroute *traceroute = argument;

    (void)status;
    finish_hop_line(traceroute);
    if (traceroute->socket_fd != -1) {
        close(traceroute->socket_fd);
        traceroute->socket_fd = -1;
    }
}

static uint64_t get_time_us(t_traceroute *traceroute) {
    struct timespec now;
    int status;

    status = clock_gettime(CLOCK_MONOTONIC, &now);
    if (status == -1) {
        finish_hop_line(traceroute);
        error(CLOCK_ERR, strerror(errno));
    }
    return (uint64_t)now.tv_sec * 1000000ULL
        + (uint64_t)now.tv_nsec / 1000ULL;
}

static const char *
unreachable_annotation(unsigned int code, t_response *response) {
    static const char *const annotations[16] = {
        "!N", "!H", "!P", "", "!F", "!S", "!N", "!H",
        "!H", "!N", "!H", "!N", "!H", "!X", "!V", "!C"
    };

    if (code < 16)
        return annotations[code];
    snprintf(response->annotation_storage, sizeof(response->annotation_storage),
        "!%u", code);
    return response->annotation_storage;
}

static bool
original_probe_matches(t_traceroute const *traceroute, struct msghdr const *message) {
    struct sockaddr_in const *original_destination;

    if (message->msg_namelen < sizeof(struct sockaddr_in)
        || message->msg_name == NULL) {
        return false;
    }
    original_destination = message->msg_name;
    return original_destination->sin_family == AF_INET
        && original_destination->sin_port == htons(traceroute->destination_port)
        && original_destination->sin_addr.s_addr
            == traceroute->destination.sin_addr.s_addr;
}

static bool
parse_error_message(t_traceroute *traceroute, struct msghdr *message, t_response *response) {
    struct cmsghdr *control_message;

    if (!original_probe_matches(traceroute, message)) {
        return false;
    }
    for (control_message = CMSG_FIRSTHDR(message);
        control_message != NULL;
        control_message = CMSG_NXTHDR(message, control_message)) {
        struct sock_extended_err *error;
        struct sockaddr_in *responder;

        if (control_message->cmsg_level != SOL_IP
            || control_message->cmsg_type != IP_RECVERR
            || control_message->cmsg_len
                < CMSG_LEN(sizeof(struct sock_extended_err))) {
            continue;
        }
        error = (struct sock_extended_err *)CMSG_DATA(control_message);
        if (error->ee_origin != SO_EE_ORIGIN_ICMP) {
            continue;
        }
        if (!((error->ee_type == ICMP_TIME_EXCEEDED && error->ee_code == 0)
                || error->ee_type == ICMP_DEST_UNREACH)) {
            continue;
        }
        if (control_message->cmsg_len
            < CMSG_LEN(sizeof(struct sock_extended_err)
                + sizeof(struct sockaddr_in))) {
            continue;
        }
        responder = (struct sockaddr_in *)SO_EE_OFFENDER(error);
        if (responder->sin_family != AF_INET) {
            continue;
        }
        memset(response, 0, sizeof(*response));
        response->responder = responder->sin_addr;
        response->annotation = "";
        if (error->ee_type == ICMP_DEST_UNREACH) {
            response->annotation = unreachable_annotation(error->ee_code,
                response);
            response->reached_destination = error->ee_code == ICMP_PORT_UNREACH
                && responder->sin_addr.s_addr
                    == traceroute->destination.sin_addr.s_addr;
        }
        return true;
    }
    return false;
}

static void
resolve_destination(t_traceroute *traceroute)
{
    struct addrinfo hints;
    struct addrinfo *result;
    int status;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    result = NULL;
    status = getaddrinfo(traceroute->host, NULL, &hints, &result);
    
    error_if(status != 0, "ft_traceroute: %s: %s\n", traceroute->host, gai_strerror(status));
    memcpy(&traceroute->destination, result->ai_addr,
        sizeof(traceroute->destination));
    freeaddrinfo(result);
    error_if(inet_ntop(AF_INET, &traceroute->destination.sin_addr,
            traceroute->destination_ip,
            sizeof(traceroute->destination_ip)) == NULL,
            INET_NTOP_ERR, strerror(errno));
}

static void
open_socket(t_traceroute *traceroute)
{
    int enabled = 1;

    traceroute->socket_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    error_if(traceroute->socket_fd == -1, SOCKET_ERR, strerror(errno));
    error_if(setsockopt(traceroute->socket_fd, SOL_IP, IP_RECVERR,
            &enabled, sizeof(enabled)) == -1,
        SETSOCKOPT_ERR, "IP_RECVERR", strerror(errno));
}

static bool
send_probe(t_traceroute *traceroute, int hop) {
    unsigned char payload[UDP_PAYLOAD_SIZE] = {0};
    ssize_t sent;

    traceroute->destination_port = (uint16_t)(FIRST_DESTINATION_PORT + hop - 1);
    traceroute->destination.sin_port = htons(traceroute->destination_port);
    traceroute->sent_at_us = get_time_us(traceroute);
    sent = sendto(traceroute->socket_fd, payload, sizeof(payload), 0,
        (struct sockaddr *)&traceroute->destination,
        sizeof(traceroute->destination));
    while (sent == -1 && errno == EINTR && !g_interrupted)
        sent = sendto(traceroute->socket_fd, payload, sizeof(payload), 0,
            (struct sockaddr *)&traceroute->destination,
            sizeof(traceroute->destination));
    if (g_interrupted) {
        return false;
    }
    if (sent == -1) {
        finish_hop_line(traceroute);
        error(SENDTO_ERR, strerror(errno));
    }
    if ((size_t)sent != sizeof(payload)) {
        finish_hop_line(traceroute);
        error(INCOMPLETE_UDP_ERR);
    }
    return true;
}

static t_receive_result
receive_response(t_traceroute *traceroute,
                 t_response *response) {
    unsigned char payload[UDP_PAYLOAD_SIZE];
    unsigned char control[CONTROL_BUFFER_SIZE];
    struct sockaddr_in original_destination;
    struct iovec io_vector;
    struct msghdr message;
    ssize_t length;

    memset(&message, 0, sizeof(message));
    memset(&original_destination, 0, sizeof(original_destination));
    io_vector.iov_base = payload;
    io_vector.iov_len = sizeof(payload);
    message.msg_name = &original_destination;
    message.msg_namelen = sizeof(original_destination);
    message.msg_iov = &io_vector;
    message.msg_iovlen = 1;
    message.msg_control = control;
    message.msg_controllen = sizeof(control);
    length = recvmsg(traceroute->socket_fd, &message, MSG_ERRQUEUE);
    while (length == -1 && errno == EINTR && !g_interrupted) {
        length = recvmsg(traceroute->socket_fd, &message, MSG_ERRQUEUE);
    }
    if (length == -1 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return RECEIVE_EMPTY;
    if (g_interrupted)
        return RECEIVE_IGNORED;
    if (length == -1) {
        finish_hop_line(traceroute);
        error(RECVMSG_ERR, strerror(errno));
    }
    if (parse_error_message(traceroute, &message, response))
        return RECEIVE_MATCHED;
    return RECEIVE_IGNORED;
}

static void
print_reply(t_traceroute *traceroute, const t_response *response, double elapsed_ms) {
    char responder_ip[INET_ADDRSTRLEN];
    const char *result;

    result = inet_ntop(AF_INET,
                       &response->responder,
                       responder_ip,
                       sizeof(responder_ip));
    if (result == NULL) {
        finish_hop_line(traceroute);
        error(INET_NTOP_ERR, strerror(errno));
    }
    printf(" %s  %.3f ms%s", responder_ip, elapsed_ms, response->annotation);
}

static bool
wait_for_reply(t_traceroute *traceroute, int *reached_destination) {
    uint64_t deadline;

    deadline = traceroute->sent_at_us + REPLY_TIMEOUT_US;
    while (!g_interrupted)
    {
        t_response response;
        t_receive_result receive_result;
        struct pollfd poll_fd;
        uint64_t received_at_us;
        int poll_result;
        int timeout_ms;

        received_at_us = get_time_us(traceroute);
        if (received_at_us >= deadline)
            break;
        timeout_ms = (int)((deadline - received_at_us + 999ULL) / 1000ULL);
        poll_fd.fd = traceroute->socket_fd;
        poll_fd.events = POLLIN;
        poll_fd.revents = 0;
        poll_result = poll(&poll_fd, 1, timeout_ms);
        if (poll_result == -1 && errno == EINTR)
            continue;
        if (poll_result == -1) {
            finish_hop_line(traceroute);
            error(POLL_ERROR, strerror(errno));
        }
        if (poll_result == 0 || g_interrupted)
            break;
        receive_result = receive_response(traceroute, &response);
        if (receive_result == RECEIVE_MATCHED)
        {
            received_at_us = get_time_us(traceroute);
            print_reply(traceroute, &response, (double)(received_at_us - traceroute->sent_at_us) / 1000.0);
            if (response.reached_destination)
                *reached_destination = 1;
            return true;
        }
    }
    if (!g_interrupted)
        printf(" *");
    return !g_interrupted;
}

int traceroute_run(const char *host) {
    static t_traceroute traceroute;
    struct sigaction action;
    int reached_destination;
    int result;
    int hop;
    bool running;

    memset(&traceroute, 0, sizeof(traceroute));
    traceroute.host = host;
    traceroute.socket_fd = -1;
    reached_destination = 0;
    result = 1;
    running = true;
    g_interrupted = 0;
    traceroute.hop_in_progress = false;
    error_if(on_exit(cleanup_on_exit, &traceroute) != 0, ON_EXIT_ERR);
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_sigint;
    sigemptyset(&action.sa_mask);
    error_if(sigaction(SIGINT, &action, NULL) == -1, SIGACTION_ERR, strerror(errno));
    resolve_destination(&traceroute);
    open_socket(&traceroute);
    printf("traceroute to %s (%s), %d hops max, 60 byte packets\n",
        traceroute.host, traceroute.destination_ip, MAX_HOPS);
    fflush(stdout);
    for (hop = 1; hop <= MAX_HOPS && !reached_destination && running; ++hop)
    {
        if (g_interrupted)
            break;
        traceroute.hop_in_progress = true;
        printf("%2d ", hop);
        fflush(stdout);
        int ttl_result = setsockopt(traceroute.socket_fd,
                                IPPROTO_IP,
                                IP_TTL,
                                &hop,
                                sizeof(hop));
        if (ttl_result == -1)
            finish_hop_line(&traceroute);
        error_if(ttl_result == -1,
            SETSOCKOPT_ERR, "IP_TTL", strerror(errno));
        running = send_probe(&traceroute, hop)
            && wait_for_reply(&traceroute, &reached_destination);
        if (running)
            finish_hop_line(&traceroute);
    }
    if (g_interrupted) {
        result = 130;
    }
    else {
        result = reached_destination ? 0 : 1;
    }
    finish_hop_line(&traceroute);
    if (traceroute.socket_fd != -1) {
        close(traceroute.socket_fd);
        traceroute.socket_fd = -1;
    }
    return result;
}