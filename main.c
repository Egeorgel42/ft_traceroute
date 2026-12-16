#include "traceroute.h"

#include <stdio.h>
#include <string.h>

static void print_help(void)
{
    printf("Usage: ft_traceroute [--help] HOST\n"
           "\n"
           "Print the route packets trace to an IPv4 network host.\n"
           "\n"
           "Options:\n"
           "  --help  display this help and exit\n");
}

static int usage_error(const char *message, const char *argument)
{
    if (argument != NULL)
        fprintf(stderr, "ft_traceroute: %s: %s\n", message, argument);
    else
        fprintf(stderr, "ft_traceroute: %s\n", message);
    fprintf(stderr, "Try 'ft_traceroute --help' for more information.\n");
    return 2;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--help") == 0)
    {
        print_help();
        return 0;
    }
    if (argc < 2)
        return usage_error("missing host operand", NULL);
    if (argv[1][0] == '-')
        return usage_error("invalid option", argv[1]);
    if (argc > 2)
        return usage_error("extra operand", argv[2]);
    return traceroute_run(argv[1]);
}