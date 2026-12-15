#ifndef PING_H
# define PING_H

#ifndef _POSIX_C_SOURCE
# define _POSIX_C_SOURCE 200112L
#endif

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#define MAX_READ_SIZE 65535
#define PAYLOAD_DEFAULT_SIZE 56

# include <stdint.h>
# include <netinet/in.h>

# define MODE_DEF(x) 1 << x

typedef struct {
    uint8_t     type;
    uint8_t     code;
    uint16_t    checksum;
    uint16_t    process_id;
    uint16_t    sequence_id;
} icmp_packet_t;

typedef enum {
    ICMP_ECHO_REPLY = 0,
    ICMP_UNREACHABLE = 3,
    ICMP_ECHO_REQUEST = 8,
    ICMP_TIME_EXCEEDED = 11,
} icmp_type_e;

typedef enum {
    PING_VERBOSE = MODE_DEF(0),
    PING_NUMERIC = MODE_DEF(1),
} ping_mode_e;

typedef struct {
    uint8_t 	        mode;
    char*               send_buffer;
	char const* 	    hostname_str;
	char* 	            destination_str;
	struct in_addr	    destination_addr;
    uint16_t    	    process_id;
    uint32_t            sequence_count;
    uint64_t            next_send_time;
    uint64_t            interval;
	int 		        send_socket_fd;
    int                 recv_socket_fd;
    uint32_t            response_count;
    double              min_time;
    double              max_time;
    double              sum_time;
    double              sum_time_sq;
} ping_config_t;

typedef struct {
    uint16_t sequence_id;
    uint64_t send_time;
} ping_transaction_t;

#endif