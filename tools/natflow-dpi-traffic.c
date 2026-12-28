#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#define TRAFFIC_PAYLOAD_MAX 2048U
#define TRAFFIC_SEQUENCE_STEPS_MAX 16U
#define TRAFFIC_TIMEOUT_SECONDS 3
#define TRAFFIC_ACK_TIMEOUT_SECONDS 15
#define TRAFFIC_WAIT_STEPS 250U

/* Some netinet/tcp.h versions expose TCP_REPAIR without its Linux modes. */
#ifndef TCP_REPAIR_ON
#define TCP_REPAIR_ON 1
#endif
#ifndef TCP_REPAIR_OFF
#define TCP_REPAIR_OFF 0
#endif

#define TRAFFIC_TCP_RECV_QUEUE 1
#define TRAFFIC_TCP_SEND_QUEUE 2

static const unsigned char traffic_ack = 0xa5;

enum traffic_role {
	TRAFFIC_SERVER,
	TRAFFIC_CLIENT,
};

enum traffic_direction {
	TRAFFIC_ORIGINAL,
	TRAFFIC_REPLY,
};

struct traffic_endpoint {
	struct sockaddr_storage address;
	socklen_t address_len;
	int family;
};

static void usage(FILE *stream, const char *program)
{
	fprintf(stream,
	        "Usage: %s server tcp|udp bind-ip port original|reply hex ready-file\n"
	        "       %s client tcp|udp server-ip port original|reply hex [source-port]\n"
	        "       %s server-sequence tcp bind-ip port script ready-file\n"
	        "       %s client-sequence tcp server-ip port script\n"
	        "       %s udp-count-server bind-ip port count ready-file\n"
	        "       %s udp-count-client server-ip port count source-port\n"
	        "       %s tcp-ack-server bind-ip port ready-file\n"
	        "       %s tcp-ack-client server-ip port count source-port done-file continue-file\n"
	        "For UDP reply, hex may be request-hex/reply-hex.\n",
	        program, program, program, program, program, program, program,
	        program);
}

static void fail(const char *operation)
{
	fprintf(stderr, "FAIL: %s: %s\n", operation, strerror(errno));
	exit(EXIT_FAILURE);
}

static void fail_message(const char *message)
{
	fprintf(stderr, "FAIL: %s\n", message);
	exit(EXIT_FAILURE);
}

static unsigned int parse_port(const char *value)
{
	char *end;
	unsigned long port;

	errno = 0;
	port = strtoul(value, &end, 10);
	if (errno || *value == '\0' || *end != '\0' || port == 0 || port > 65535)
		fail_message("invalid port");
	return (unsigned int)port;
}

static unsigned int parse_count(const char *value)
{
	char *end;
	unsigned long count;

	errno = 0;
	count = strtoul(value, &end, 10);
	if (errno || *value == '\0' || *end != '\0' || count == 0 ||
	        count > 100000)
		fail_message("invalid packet count");
	return (unsigned int)count;
}

static int hex_digit(char value)
{
	if (value >= '0' && value <= '9')
		return value - '0';
	if (value >= 'a' && value <= 'f')
		return value - 'a' + 10;
	if (value >= 'A' && value <= 'F')
		return value - 'A' + 10;
	return -1;
}

static size_t parse_payload_span(const char *hex, size_t hex_length,
                                 unsigned char *payload)
{
	size_t payload_length;
	size_t i;

	if (hex_length == 0 || (hex_length & 1) != 0)
		fail_message("payload hex must contain complete bytes");
	payload_length = hex_length / 2;
	if (payload_length > TRAFFIC_PAYLOAD_MAX)
		fail_message("payload exceeds traffic helper limit");

	for (i = 0; i < payload_length; i++) {
		int high = hex_digit(hex[i * 2]);
		int low = hex_digit(hex[i * 2 + 1]);

		if (high < 0 || low < 0)
			fail_message("payload contains a non-hex character");
		payload[i] = (unsigned char)((high << 4) | low);
	}
	return payload_length;
}

static size_t parse_payload(const char *hex, unsigned char *payload)
{
	return parse_payload_span(hex, strlen(hex), payload);
}

static struct traffic_endpoint parse_address(const char *address,
        unsigned int port)
{
	struct traffic_endpoint endpoint;
	struct sockaddr_in address4;
	struct sockaddr_in6 address6;

	memset(&endpoint, 0, sizeof(endpoint));
	memset(&address4, 0, sizeof(address4));
	if (inet_pton(AF_INET, address, &address4.sin_addr) == 1) {
		address4.sin_family = AF_INET;
		address4.sin_port = htons((uint16_t)port);
		memcpy(&endpoint.address, &address4, sizeof(address4));
		endpoint.address_len = sizeof(address4);
		endpoint.family = AF_INET;
		return endpoint;
	}

	memset(&address6, 0, sizeof(address6));
	if (inet_pton(AF_INET6, address, &address6.sin6_addr) == 1) {
		address6.sin6_family = AF_INET6;
		address6.sin6_port = htons((uint16_t)port);
		memcpy(&endpoint.address, &address6, sizeof(address6));
		endpoint.address_len = sizeof(address6);
		endpoint.family = AF_INET6;
		return endpoint;
	}
	fail_message("invalid IP address");
	return endpoint;
}

static void configure_socket(int fd)
{
	struct timeval timeout = {
		.tv_sec = TRAFFIC_TIMEOUT_SECONDS,
	};
	int enabled = 1;

	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &enabled,
	               sizeof(enabled)) != 0 ||
	        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
	                   sizeof(timeout)) != 0 ||
	        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout,
	                   sizeof(timeout)) != 0)
		fail("configure socket");
}

static void configure_tcp_ack_socket(int fd)
{
	struct timeval timeout = {
		.tv_sec = TRAFFIC_ACK_TIMEOUT_SECONDS,
	};

	if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
	               sizeof(timeout)) != 0 ||
	        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout,
	                   sizeof(timeout)) != 0)
		fail("configure TCP ACK socket timeout");
}

static void configure_tcp_connection(int fd)
{
	int enabled = 1;

	if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled,
	               sizeof(enabled)) != 0)
		fail("configure TCP connection");
}

static void bind_source_port(int fd, int family, unsigned int port)
{
	struct sockaddr_in address4;
	struct sockaddr_in6 address6;

	if (port == 0)
		return;
	if (family == AF_INET) {
		memset(&address4, 0, sizeof(address4));
		address4.sin_family = AF_INET;
		address4.sin_port = htons((uint16_t)port);
		if (bind(fd, (const struct sockaddr *)&address4,
		         sizeof(address4)) != 0)
			fail("bind client source port");
		return;
	}
	if (family == AF_INET6) {
		memset(&address6, 0, sizeof(address6));
		address6.sin6_family = AF_INET6;
		address6.sin6_port = htons((uint16_t)port);
		if (bind(fd, (const struct sockaddr *)&address6,
		         sizeof(address6)) != 0)
			fail("bind client source port");
		return;
	}
	fail_message("unsupported client address family");
}

static void mark_ready(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

	if (fd < 0)
		fail("create ready file");
	if (close(fd) != 0)
		fail("close ready file");
}

static void wait_for_file(const char *path)
{
	unsigned int step;

	for (step = 0; step < TRAFFIC_WAIT_STEPS; step++) {
		if (access(path, F_OK) == 0)
			return;
		if (errno != ENOENT)
			fail("inspect synchronization file");
		usleep(20000);
	}
	errno = ETIMEDOUT;
	fail("wait for synchronization file");
}

static uint16_t internet_checksum(const void *data, size_t length)
{
	const unsigned char *bytes = data;
	uint32_t sum = 0;

	while (length >= 2) {
		sum += ((uint32_t)bytes[0] << 8) | bytes[1];
		bytes += 2;
		length -= 2;
	}
	if (length != 0)
		sum += (uint32_t)bytes[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffffU) + (sum >> 16);
	return htons((uint16_t)~sum);
}

static uint16_t tcp_ipv4_checksum(const struct iphdr *iph,
                                  const struct tcphdr *tcph)
{
	unsigned char input[12 + sizeof(*tcph)];
	uint16_t tcp_length = htons(sizeof(*tcph));

	memcpy(input, &iph->saddr, sizeof(iph->saddr));
	memcpy(input + 4, &iph->daddr, sizeof(iph->daddr));
	input[8] = 0;
	input[9] = IPPROTO_TCP;
	memcpy(input + 10, &tcp_length, sizeof(tcp_length));
	memcpy(input + 12, tcph, sizeof(*tcph));
	return internet_checksum(input, sizeof(input));
}

static void send_all(int fd, const unsigned char *payload, size_t length)
{
	size_t sent = 0;

	while (sent < length) {
		ssize_t result = send(fd, payload + sent, length - sent, 0);

		if (result < 0) {
			if (errno == EINTR)
				continue;
			fail("send payload");
		}
		if (result == 0)
			fail_message("send returned zero");
		sent += (size_t)result;
	}
}

static void receive_exact(int fd, const unsigned char *expected, size_t length)
{
	unsigned char received[TRAFFIC_PAYLOAD_MAX];
	size_t total = 0;

	while (total < length) {
		ssize_t result = recv(fd, received + total, length - total, 0);

		if (result < 0) {
			if (errno == EINTR)
				continue;
			fail("receive payload");
		}
		if (result == 0)
			fail_message("connection closed before complete payload");
		total += (size_t)result;
	}
	if (memcmp(received, expected, length) != 0)
		fail_message("received payload differs from fixture");
}

static void run_tcp_sequence(int fd, enum traffic_role role,
                             const char *script)
{
	unsigned char first_payload[TRAFFIC_PAYLOAD_MAX];
	unsigned char second_payload[TRAFFIC_PAYLOAD_MAX];
	const char *step = script;
	unsigned int step_count = 0;

	if (!script || *script == '\0')
		fail_message("empty TCP sequence");

	for (;;) {
		const char *end = strchr(step, ',');
		size_t step_len = end ? (size_t)(end - step) : strlen(step);
		size_t first_len;

		if (++step_count > TRAFFIC_SEQUENCE_STEPS_MAX)
			fail_message("TCP sequence has too many steps");
		if (step_len < 2)
			fail_message("invalid TCP sequence step");

		if (step[0] == 's' || step[0] == 'r') {
			int client_sends = step[0] == 's';

			first_len = parse_payload_span(step + 1, step_len - 1,
			                               first_payload);
			if ((role == TRAFFIC_CLIENT) == client_sends)
				send_all(fd, first_payload, first_len);
			else
				receive_exact(fd, first_payload, first_len);
		} else if (step[0] == 'x') {
			const char *separator = memchr(step + 1, '/', step_len - 1);
			size_t second_len;

			if (!separator || memchr(separator + 1, '/',
			                         (step + step_len) - separator - 1))
				fail_message("invalid TCP exchange step");
			first_len = parse_payload_span(step + 1,
			                               (size_t)(separator - step - 1),
			                               first_payload);
			second_len = parse_payload_span(separator + 1,
			                                (size_t)((step + step_len) - separator - 1),
			                                second_payload);
			if (role == TRAFFIC_CLIENT) {
				send_all(fd, first_payload, first_len);
				receive_exact(fd, second_payload, second_len);
			} else {
				send_all(fd, second_payload, second_len);
				receive_exact(fd, first_payload, first_len);
			}
		} else {
			fail_message("unknown TCP sequence operation");
		}

		if (!end)
			break;
		step = end + 1;
		if (*step == '\0')
			fail_message("empty trailing TCP sequence step");
	}
}

static void run_tcp_server(const struct traffic_endpoint *endpoint,
                           enum traffic_direction direction,
                           const unsigned char *payload, size_t payload_length,
                           const char *ready_file)
{
	int listener = socket(endpoint->family, SOCK_STREAM, 0);
	int connection;

	if (listener < 0)
		fail("create TCP listener");
	configure_socket(listener);
	if (bind(listener, (const struct sockaddr *)&endpoint->address,
	         endpoint->address_len) != 0)
		fail("bind TCP listener");
	if (listen(listener, 1) != 0)
		fail("listen TCP");
	mark_ready(ready_file);
	connection = accept(listener, NULL, NULL);
	if (connection < 0)
		fail("accept TCP connection");
	configure_socket(connection);
	if (direction == TRAFFIC_ORIGINAL) {
		receive_exact(connection, payload, payload_length);
		send_all(connection, &traffic_ack, sizeof(traffic_ack));
	} else {
		send_all(connection, payload, payload_length);
		receive_exact(connection, &traffic_ack, sizeof(traffic_ack));
	}
	close(connection);
	close(listener);
}

static void run_tcp_client(const struct traffic_endpoint *endpoint,
                           enum traffic_direction direction,
                           const unsigned char *payload, size_t payload_length,
                           unsigned int source_port)
{
	int fd = socket(endpoint->family, SOCK_STREAM, 0);

	if (fd < 0)
		fail("create TCP client");
	configure_socket(fd);
	bind_source_port(fd, endpoint->family, source_port);
	if (connect(fd, (const struct sockaddr *)&endpoint->address,
	            endpoint->address_len) != 0)
		fail("connect TCP client");
	if (direction == TRAFFIC_ORIGINAL) {
		send_all(fd, payload, payload_length);
		receive_exact(fd, &traffic_ack, sizeof(traffic_ack));
	} else {
		receive_exact(fd, payload, payload_length);
		send_all(fd, &traffic_ack, sizeof(traffic_ack));
	}
	close(fd);
}

static void run_tcp_sequence_server(const struct traffic_endpoint *endpoint,
                                    const char *script,
                                    const char *ready_file)
{
	int listener = socket(endpoint->family, SOCK_STREAM, 0);
	int connection;

	if (listener < 0)
		fail("create TCP listener");
	configure_socket(listener);
	if (bind(listener, (const struct sockaddr *)&endpoint->address,
	         endpoint->address_len) != 0)
		fail("bind TCP listener");
	if (listen(listener, 1) != 0)
		fail("listen TCP");
	mark_ready(ready_file);
	connection = accept(listener, NULL, NULL);
	if (connection < 0)
		fail("accept TCP connection");
	configure_socket(connection);
	configure_tcp_connection(connection);
	run_tcp_sequence(connection, TRAFFIC_SERVER, script);
	close(connection);
	close(listener);
}

static void run_tcp_sequence_client(const struct traffic_endpoint *endpoint,
                                    const char *script)
{
	int fd = socket(endpoint->family, SOCK_STREAM, 0);

	if (fd < 0)
		fail("create TCP client");
	configure_socket(fd);
	if (connect(fd, (const struct sockaddr *)&endpoint->address,
	            endpoint->address_len) != 0)
		fail("connect TCP client");
	configure_tcp_connection(fd);
	run_tcp_sequence(fd, TRAFFIC_CLIENT, script);
	close(fd);
}

static void run_udp_server(const struct traffic_endpoint *endpoint,
                           enum traffic_direction direction,
                           const unsigned char *payload, size_t payload_length,
                           const unsigned char *probe, size_t probe_length,
                           const char *ready_file)
{
	unsigned char received[TRAFFIC_PAYLOAD_MAX];
	struct sockaddr_storage peer;
	socklen_t peer_length = sizeof(peer);
	int fd = socket(endpoint->family, SOCK_DGRAM, 0);
	ssize_t length;

	if (fd < 0)
		fail("create UDP server");
	configure_socket(fd);
	if (bind(fd, (const struct sockaddr *)&endpoint->address,
	         endpoint->address_len) != 0)
		fail("bind UDP server");
	mark_ready(ready_file);
	length = recvfrom(fd, received, sizeof(received), 0,
	                  (struct sockaddr *)&peer, &peer_length);
	if (length < 0)
		fail("receive UDP payload");
	if (direction == TRAFFIC_ORIGINAL) {
		if ((size_t)length != payload_length ||
		        memcmp(received, payload, payload_length) != 0)
			fail_message("received UDP payload differs from fixture");
	} else {
		if ((size_t)length != probe_length ||
		        memcmp(received, probe, probe_length) != 0)
			fail_message("received UDP probe differs from fixture");
		if (sendto(fd, payload, payload_length, 0,
		           (const struct sockaddr *)&peer, peer_length) !=
		        (ssize_t)payload_length)
			fail("send UDP reply");
	}
	close(fd);
}

static void run_udp_client(const struct traffic_endpoint *endpoint,
                           enum traffic_direction direction,
                           const unsigned char *payload, size_t payload_length,
                           const unsigned char *probe, size_t probe_length,
                           unsigned int source_port)
{
	unsigned char received[TRAFFIC_PAYLOAD_MAX];
	int fd = socket(endpoint->family, SOCK_DGRAM, 0);
	ssize_t length;

	if (fd < 0)
		fail("create UDP client");
	configure_socket(fd);
	bind_source_port(fd, endpoint->family, source_port);
	if (connect(fd, (const struct sockaddr *)&endpoint->address,
	            endpoint->address_len) != 0)
		fail("connect UDP client");
	if (direction == TRAFFIC_ORIGINAL) {
		if (send(fd, payload, payload_length, 0) != (ssize_t)payload_length)
			fail("send UDP payload");
	} else {
		if (send(fd, probe, probe_length, 0) != (ssize_t)probe_length)
			fail("send UDP probe");
		length = recv(fd, received, sizeof(received), 0);
		if (length < 0)
			fail("receive UDP reply");
		if ((size_t)length != payload_length ||
		        memcmp(received, payload, payload_length) != 0)
			fail_message("received UDP reply differs from fixture");
	}
	close(fd);
}

static void run_udp_count_server(const struct traffic_endpoint *endpoint,
                                 unsigned int count, const char *ready_file)
{
	unsigned char byte;
	unsigned int received = 0;
	int rcvbuf = 1024 * 1024;
	int fd = socket(endpoint->family, SOCK_DGRAM, 0);

	if (fd < 0)
		fail("create UDP count server");
	configure_socket(fd);
	/* Even empty datagrams charge skb memory for the entire burst. */
	if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) != 0)
		fail("configure UDP count receive buffer");
	if (bind(fd, (const struct sockaddr *)&endpoint->address,
	         endpoint->address_len) != 0)
		fail("bind UDP count server");
	mark_ready(ready_file);

	while (received < count) {
		ssize_t length = recv(fd, &byte, sizeof(byte), 0);

		if (length < 0) {
			if (errno == EINTR)
				continue;
			fail("receive empty UDP datagram");
		}
		if (length != 0)
			fail_message("UDP count packet is not empty");
		received++;
	}
	close(fd);
}

static void run_udp_count_client(const struct traffic_endpoint *endpoint,
                                 unsigned int count, unsigned int source_port)
{
	unsigned int sent = 0;
	int fd = socket(endpoint->family, SOCK_DGRAM, 0);

	if (fd < 0)
		fail("create UDP count client");
	configure_socket(fd);
	bind_source_port(fd, endpoint->family, source_port);
	if (connect(fd, (const struct sockaddr *)&endpoint->address,
	            endpoint->address_len) != 0)
		fail("connect UDP count client");

	while (sent < count) {
		ssize_t length = send(fd, &traffic_ack, 0, 0);

		if (length < 0) {
			if (errno == EINTR)
				continue;
			fail("send empty UDP datagram");
		}
		if (length != 0)
			fail_message("empty UDP send returned a payload length");
		sent++;
	}
	close(fd);
}

static uint32_t tcp_repair_sequence(int fd, int queue)
{
	uint32_t sequence;
	socklen_t length = sizeof(sequence);

	if (setsockopt(fd, IPPROTO_TCP, TCP_REPAIR_QUEUE, &queue,
	               sizeof(queue)) != 0)
		fail("select TCP repair queue");
	if (getsockopt(fd, IPPROTO_TCP, TCP_QUEUE_SEQ, &sequence, &length) != 0)
		fail("read TCP repair sequence");
	if (length != sizeof(sequence))
		fail_message("unexpected TCP repair sequence length");
	return sequence;
}

static void send_tcp_ack_packets(int fd,
                                 const struct traffic_endpoint *endpoint, unsigned int count)
{
	struct {
		struct iphdr ip;
		struct tcphdr tcp;
	} packet;
	struct sockaddr_in local;
	const struct sockaddr_in *remote;
	socklen_t local_length = sizeof(local);
	uint32_t send_sequence;
	uint32_t receive_sequence;
	unsigned int index;
	int raw_fd;

	if (endpoint->family != AF_INET)
		fail_message("TCP ACK packet mode only supports IPv4");
	remote = (const struct sockaddr_in *)&endpoint->address;
	memset(&local, 0, sizeof(local));
	if (getsockname(fd, (struct sockaddr *)&local, &local_length) != 0)
		fail("read TCP client address");
	if (local_length != sizeof(local) || local.sin_family != AF_INET)
		fail_message("unexpected TCP client address");

	send_sequence = tcp_repair_sequence(fd, TRAFFIC_TCP_SEND_QUEUE);
	receive_sequence = tcp_repair_sequence(fd, TRAFFIC_TCP_RECV_QUEUE);
	raw_fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
	if (raw_fd < 0)
		fail("create raw TCP ACK socket");

	memset(&packet, 0, sizeof(packet));
	packet.ip.version = 4;
	packet.ip.ihl = sizeof(packet.ip) / 4;
	packet.ip.tot_len = htons(sizeof(packet));
	packet.ip.ttl = 64;
	packet.ip.protocol = IPPROTO_TCP;
	packet.ip.saddr = local.sin_addr.s_addr;
	packet.ip.daddr = remote->sin_addr.s_addr;
	packet.tcp.source = local.sin_port;
	packet.tcp.dest = remote->sin_port;
	packet.tcp.seq = htonl(send_sequence);
	packet.tcp.ack_seq = htonl(receive_sequence);
	packet.tcp.doff = sizeof(packet.tcp) / 4;
	packet.tcp.ack = 1;
	packet.tcp.window = htons(65535);
	packet.tcp.check = tcp_ipv4_checksum(&packet.ip, &packet.tcp);

	for (index = 0; index < count; index++) {
		packet.ip.id = htons((uint16_t)(index + 1));
		packet.ip.check = 0;
		packet.ip.check = internet_checksum(&packet.ip, sizeof(packet.ip));
		if (sendto(raw_fd, &packet, sizeof(packet), 0,
		           (const struct sockaddr *)remote, sizeof(*remote)) !=
		        (ssize_t)sizeof(packet))
			fail("send raw TCP ACK packet");
	}
	close(raw_fd);
}

static void run_tcp_ack_server(const struct traffic_endpoint *endpoint,
                               const char *ready_file)
{
	unsigned char byte;
	int listener = socket(endpoint->family, SOCK_STREAM, 0);
	int connection;
	ssize_t length;

	if (listener < 0)
		fail("create TCP ACK listener");
	configure_socket(listener);
	configure_tcp_ack_socket(listener);
	if (bind(listener, (const struct sockaddr *)&endpoint->address,
	         endpoint->address_len) != 0)
		fail("bind TCP ACK listener");
	if (listen(listener, 1) != 0)
		fail("listen for TCP ACK client");
	mark_ready(ready_file);
	connection = accept(listener, NULL, NULL);
	if (connection < 0)
		fail("accept TCP ACK client");
	configure_socket(connection);
	configure_tcp_ack_socket(connection);
	do {
		length = recv(connection, &byte, sizeof(byte), 0);
	} while (length < 0 && errno == EINTR);
	if (length < 0)
		fail("wait for TCP ACK client close");
	if (length != 0)
		fail_message("TCP ACK client sent payload");
	close(connection);
	close(listener);
}

static void run_tcp_ack_client(const struct traffic_endpoint *endpoint,
                               unsigned int count, unsigned int source_port,
                               const char *done_file, const char *continue_file)
{
	int repair = TCP_REPAIR_ON;
	int fd = socket(endpoint->family, SOCK_STREAM, 0);

	if (fd < 0)
		fail("create TCP ACK client");
	configure_socket(fd);
	configure_tcp_ack_socket(fd);
	bind_source_port(fd, endpoint->family, source_port);
	if (connect(fd, (const struct sockaddr *)&endpoint->address,
	            endpoint->address_len) != 0)
		fail("connect TCP ACK client");
	if (setsockopt(fd, IPPROTO_TCP, TCP_REPAIR, &repair,
	               sizeof(repair)) != 0)
		fail("enable TCP repair mode");
	send_tcp_ack_packets(fd, endpoint, count);
	mark_ready(done_file);
	wait_for_file(continue_file);
	repair = TCP_REPAIR_OFF;
	if (setsockopt(fd, IPPROTO_TCP, TCP_REPAIR, &repair,
	               sizeof(repair)) != 0)
		fail("disable TCP repair mode");
	close(fd);
}

int main(int argc, char **argv)
{
	unsigned char payload[TRAFFIC_PAYLOAD_MAX];
	unsigned char probe[TRAFFIC_PAYLOAD_MAX];
	size_t probe_length = 1;
	const char *payload_hex;
	struct traffic_endpoint endpoint;
	enum traffic_role role;
	enum traffic_direction direction;
	size_t payload_length;
	unsigned int port;
	unsigned int source_port = 0;
	int protocol;
	int sequence = 0;

	if (argc < 2) {
		usage(stderr, argv[0]);
		return EXIT_FAILURE;
	}
	if (strcmp(argv[1], "udp-count-server") == 0 && argc == 6) {
		endpoint = parse_address(argv[2], parse_port(argv[3]));
		run_udp_count_server(&endpoint, parse_count(argv[4]), argv[5]);
		return EXIT_SUCCESS;
	}
	if (strcmp(argv[1], "udp-count-client") == 0 && argc == 6) {
		endpoint = parse_address(argv[2], parse_port(argv[3]));
		run_udp_count_client(&endpoint, parse_count(argv[4]),
		                     parse_port(argv[5]));
		return EXIT_SUCCESS;
	}
	if (strcmp(argv[1], "tcp-ack-server") == 0 && argc == 5) {
		endpoint = parse_address(argv[2], parse_port(argv[3]));
		run_tcp_ack_server(&endpoint, argv[4]);
		return EXIT_SUCCESS;
	}
	if (strcmp(argv[1], "tcp-ack-client") == 0 && argc == 8) {
		endpoint = parse_address(argv[2], parse_port(argv[3]));
		run_tcp_ack_client(&endpoint, parse_count(argv[4]),
		                   parse_port(argv[5]), argv[6], argv[7]);
		return EXIT_SUCCESS;
	}
	if (strcmp(argv[1], "server") == 0 && argc == 8)
		role = TRAFFIC_SERVER;
	else if (strcmp(argv[1], "client") == 0 && (argc == 7 || argc == 8))
		role = TRAFFIC_CLIENT;
	else if (strcmp(argv[1], "server-sequence") == 0 && argc == 7) {
		role = TRAFFIC_SERVER;
		sequence = 1;
	} else if (strcmp(argv[1], "client-sequence") == 0 && argc == 6) {
		role = TRAFFIC_CLIENT;
		sequence = 1;
	}
	else {
		usage(stderr, argv[0]);
		return EXIT_FAILURE;
	}
	if (strcmp(argv[2], "tcp") == 0)
		protocol = IPPROTO_TCP;
	else if (strcmp(argv[2], "udp") == 0)
		protocol = IPPROTO_UDP;
	else
		fail_message("invalid transport protocol");
	if (sequence && protocol != IPPROTO_TCP)
		fail_message("sequence mode requires TCP");
	port = parse_port(argv[4]);
	if (role == TRAFFIC_CLIENT && !sequence && argc == 8)
		source_port = parse_port(argv[7]);
	endpoint = parse_address(argv[3], port);
	signal(SIGPIPE, SIG_IGN);

	if (sequence) {
		if (role == TRAFFIC_SERVER)
			run_tcp_sequence_server(&endpoint, argv[5], argv[6]);
		else
			run_tcp_sequence_client(&endpoint, argv[5]);
		return EXIT_SUCCESS;
	}

	if (strcmp(argv[5], "original") == 0)
		direction = TRAFFIC_ORIGINAL;
	else if (strcmp(argv[5], "reply") == 0)
		direction = TRAFFIC_REPLY;
	else
		fail_message("invalid traffic direction");
	probe[0] = 0;
	payload_hex = argv[6];
	if (protocol == IPPROTO_UDP && direction == TRAFFIC_REPLY) {
		const char *separator = strchr(payload_hex, '/');

		if (separator) {
			probe_length = parse_payload_span(payload_hex, separator - payload_hex, probe);
			payload_hex = separator + 1;
		}
	}
	payload_length = parse_payload(payload_hex, payload);

	if (role == TRAFFIC_SERVER && protocol == IPPROTO_TCP)
		run_tcp_server(&endpoint, direction, payload, payload_length, argv[7]);
	else if (role == TRAFFIC_CLIENT && protocol == IPPROTO_TCP)
		run_tcp_client(&endpoint, direction, payload, payload_length,
		               source_port);
	else if (role == TRAFFIC_SERVER)
		run_udp_server(&endpoint, direction, payload, payload_length,
		               probe, probe_length, argv[7]);
	else
		run_udp_client(&endpoint, direction, payload, payload_length,
		               probe, probe_length, source_port);

	return EXIT_SUCCESS;
}
