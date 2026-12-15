#include "ping.h"
#include <stddef.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <limits.h>
#include <float.h>
#include <getopt.h>
#include "terminal_output.h"

static volatile sig_atomic_t g_stop = 0;

void handle_sigint(int signal) {
    (void)signal;
    g_stop = 1;
}

static double nabs(double value)
{
    return value < 0.0 ? -value : value;
}

static double nsqrt(double value, double precision)
{
    double x0;
    double x1;

    if (value < 0.0)
        return 0.0;

    if (value < precision)
        return 0.0;

    x1 = value / 2.0;

    do {
        x0 = x1;
        x1 = (x0 + value / x0) / 2.0;
    } while (nabs(x1 - x0) > precision);

    return x1;
}

void run_logic(ping_config_t* config) {

        error_if(setsockopt(config->send_socket_fd,
                    IPPROTO_IP,
                    IP_TTL,
                    &config->ttl,
                    sizeof(config->ttl)) < 0,
                SETSOCKOPT_ERR,
                "IP_TTL",
                strerror(errno));


    print_message("--- %s ping statistics ---\n", config->hostname_str);
    uint32_t packet_lost = config->sequence_count - config->response_count;
    uint32_t lost_percent = (packet_lost * 100u) / config->sequence_count;
    print_message("%d packets transmitted, %d packets received, %d%% packet loss\n",
        config->sequence_count,
        config->response_count,
        lost_percent);
    if (config->response_count == 0) {
        return;
    }
    double avg_time = config->sum_time / config->response_count;
    double stddev = nsqrt(
        (config->sum_time_sq / config->response_count) -
        (avg_time * avg_time),
        0.0005);
    print_message("round-trip min/avg/max/stddev = %.3f/%.3f/%.3f/%.3f ms\n",
        config->min_time,
        avg_time,
        config->max_time,
        stddev);
}

void parse_args(int argc, char** argv, ping_config_t* config) {
    static const struct option long_options[] = {
        {"help",  no_argument, nullptr, 'h'},
        {nullptr, 0,           nullptr,  0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "h", long_options, nullptr)) != -1) {
        switch (c) {
        case 'h':
            print_message(HELP_MESSAGE);
            return;

        case '?': {
            const char* token = optind > 0 ? argv[optind - 1] : "";
            error_if(token[0] == '-' && token[1] == '-', INVALID_STR_OPTION, token);
            error_if(optopt != 0, INVALID_OPTION, optopt);
        }
        default:
            error(GETSOCKOPT_ERR);
        }
    }
    error_if(optind >= argc, MISSING_HOST_OP);
    config->hostname_str = argv[optind];
}

int main(int argc, char** argv) {
    ping_config_t config = {
		.mode = 0,
		.process_id = getpid() & 0xFFFF,
        .sequence_count = 0,
		.destination_addr = {0},
        .interval = 1000000,
        .next_send_time = get_time_us(),
		.socket_fd = -1,
        .hostname_str = NULL,
		.destination_str = NULL,
        .min_time = DBL_MAX,
        .max_time = 0,
        .sum_time = 0,
        .sum_time_sq = 0,
        .response_count = 0};

    struct sigaction sa = {0};
    sa.sa_handler = handle_sigint;
    error_if(sigaction(SIGINT, &sa, NULL) == -1, SIGACTION_ERR, strerror(errno));
    parse_args(argc, argv, &config);
    init_config(&config);

    error_if(setvbuf(stdout, NULL, _IOLBF, 0) != 0, "setvbuf error: %s\n", strerror(errno));
    print_message("\n");
    run_logic(&config);
    return config.response_count == 0;
}