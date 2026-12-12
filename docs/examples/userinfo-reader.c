/* Standalone Linux example for /dev/natflow_userinfo_queue, ABI v3. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

#define USERINFO_QUEUE "/dev/natflow_userinfo_queue"

struct natflow_userinfo_event_hdr {
	uint16_t version;
	uint16_t header_len;
	uint16_t record_len;
	uint16_t family;
	uint32_t idle_time;
	uint8_t ip[16];
	uint8_t mac[6];
	uint8_t auth_type;
	uint8_t auth_status;
	uint16_t auth_rule_id;
	uint64_t rx_packets;
	uint64_t rx_bytes;
	uint64_t tx_packets;
	uint64_t tx_bytes;
	uint32_t rx_speed_packets;
	uint32_t rx_speed_bytes;
	uint32_t tx_speed_packets;
	uint32_t tx_speed_bytes;
	uint8_t ifname[16];
} __attribute__((packed));

_Static_assert(sizeof(struct natflow_userinfo_event_hdr) == 102, "unexpected event layout");

#define CACHE_LIMIT 256U

static int set_cache_limit(int fd)
{
	char cmd[32];
	int cmd_len = snprintf(cmd, sizeof(cmd), "cache=%u\n", CACHE_LIMIT);
	ssize_t len;

	if (cmd_len < 0 || (size_t)cmd_len >= sizeof(cmd)) {
		fprintf(stderr, "invalid cache command\n");
		return -1;
	}
	len = write(fd, cmd, cmd_len);
	if (len < 0) {
		perror("write cache limit");
		return -1;
	}
	if (len != cmd_len) {
		fprintf(stderr, "short write cache limit\n");
		return -1;
	}
	return 0;
}

static int wait_queue_readable(int fd, int timeout_ms)
{
	for (;;) {
		struct pollfd pfd = {
			.fd = fd,
			.events = POLLIN | POLLRDNORM,
		};
		int ret = poll(&pfd, 1, timeout_ms);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			return -1;
		}
		if (ret == 0)
			return 0;
		if (pfd.revents & POLLNVAL) {
			fprintf(stderr, "poll: invalid queue fd\n");
			return -1;
		}
		if (pfd.revents & (POLLERR | POLLHUP)) {
			fprintf(stderr, "poll: queue error revents=0x%x\n",
			        pfd.revents);
			return -1;
		}
		if (pfd.revents & (POLLIN | POLLRDNORM))
			return 1;
	}
}

int main(void)
{
	int fd = open(USERINFO_QUEUE, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror("open " USERINFO_QUEUE);
		return 1;
	}
	if (set_cache_limit(fd) != 0) {
		close(fd);
		return 1;
	}

	for (;;) {
		int ready = wait_queue_readable(fd, -1);

		if (ready < 0)
			break;
		if (ready == 0)
			continue;

		for (;;) {
			struct natflow_userinfo_event_hdr events[32];
			size_t i;
			size_t event_count;
			ssize_t len = read(fd, events, sizeof(events));

			if (len < 0) {
				if (errno == EINTR)
					continue;
				perror("read");
				close(fd);
				return 1;
			}
			if (len == 0)
				break;
			if ((size_t)len % sizeof(events[0]) != 0) {
				fprintf(stderr, "skip partial userinfo batch: %zd\n", len);
				continue;
			}
			event_count = (size_t)len / sizeof(events[0]);

			for (i = 0; i < event_count; i++) {
				const struct natflow_userinfo_event_hdr *ev = &events[i];
				char ip[INET6_ADDRSTRLEN];

				if (ev->version != 3 ||
				        ev->header_len != sizeof(*ev) ||
				        ev->record_len != sizeof(*ev)) {
					fprintf(stderr, "skip unsupported userinfo event\n");
					continue;
				}

				if (ev->family == AF_INET6) {
					if (!inet_ntop(AF_INET6, ev->ip, ip, sizeof(ip)))
						snprintf(ip, sizeof(ip), "?");
				} else if (ev->family == AF_INET) {
					if (!inet_ntop(AF_INET, ev->ip, ip, sizeof(ip)))
						snprintf(ip, sizeof(ip), "?");
				} else {
					snprintf(ip, sizeof(ip), "family-%u", ev->family);
				}

				printf("%s %02x:%02x:%02x:%02x:%02x:%02x "
				       "auth=0x%x status=0x%x rule=%u idle=%u "
				       "rx=%" PRIu64 ":%" PRIu64 " tx=%" PRIu64 ":%" PRIu64 " "
				       "rx_speed=%u:%u tx_speed=%u:%u ifname=%.*s\n",
				       ip,
				       ev->mac[0], ev->mac[1], ev->mac[2],
				       ev->mac[3], ev->mac[4], ev->mac[5],
				       ev->auth_type, ev->auth_status, ev->auth_rule_id,
				       ev->idle_time, ev->rx_packets, ev->rx_bytes,
				       ev->tx_packets, ev->tx_bytes,
				       ev->rx_speed_packets, ev->rx_speed_bytes,
				       ev->tx_speed_packets, ev->tx_speed_bytes,
				       (int)sizeof(ev->ifname), (const char *)ev->ifname);
			}
		}
	}

	close(fd);
	return 1;
}
