/* Standalone Linux example for /dev/natflow_urllogger_queue, ABI v2. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define URLLOGGER_QUEUE "/dev/natflow_urllogger_queue"
#define READ_BUF_LEN 65536

struct natflow_urllogger_event_hdr {
	uint16_t version;
	uint16_t header_len;
	uint16_t record_len;
	uint16_t family;
	uint32_t timestamp;
	uint16_t sport;
	uint16_t dport;
	uint8_t sip[16];
	uint8_t dip[16];
	uint8_t mac[6];
	uint16_t hits;
	uint16_t host_len;
	uint8_t method;
	uint8_t source;
	uint8_t acl_idx;
	uint8_t acl_action;
} __attribute__((packed));

_Static_assert(sizeof(struct natflow_urllogger_event_hdr) == 62, "unexpected event layout");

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

static const char *source_name(uint8_t source)
{
	switch (source) {
	case 1:
		return "HTTP";
	case 2:
		return "TLS";
	case 3:
		return "QUIC";
	default:
		return "UNKNOWN";
	}
}

static void print_field(const unsigned char *data, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		unsigned char ch = data[i];

		if (ch < 0x20 || ch > 0x7e || ch == '\\')
			printf("\\x%02x", ch);
		else
			putchar(ch);
	}
}

int main(void)
{
	int fd = open(URLLOGGER_QUEUE, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror("open " URLLOGGER_QUEUE);
		return 1;
	}
	if (set_cache_limit(fd) != 0) {
		close(fd);
		return 1;
	}

	for (;;) {
		int ready = wait_queue_readable(fd, 1000);

		if (ready < 0)
			break;
		if (ready == 0)
			continue;

		for (;;) {
			unsigned char buf[READ_BUF_LEN];
			size_t off = 0;
			ssize_t len = read(fd, buf, sizeof(buf));

			if (len < 0) {
				if (errno == EINTR)
					continue;
				perror("read");
				close(fd);
				return 1;
			}
			if (len == 0)
				break;

			while (off < (size_t)len) {
				struct natflow_urllogger_event_hdr hdr;
				char sip[INET6_ADDRSTRLEN];
				char dip[INET6_ADDRSTRLEN];
				unsigned char *payload;
				unsigned int payload_len;
				unsigned int host_len;
				size_t remaining = (size_t)len - off;

				if (remaining < sizeof(hdr)) {
					fprintf(stderr, "skip partial urllogger tail: %zu\n",
					        remaining);
					break;
				}

				memcpy(&hdr, buf + off, sizeof(hdr));
				if (hdr.version != 2 || hdr.header_len < sizeof(hdr) ||
				        hdr.record_len < hdr.header_len ||
				        hdr.record_len > remaining) {
					fprintf(stderr, "skip unsupported urllogger event\n");
					break;
				}

				payload = buf + off + hdr.header_len;
				payload_len = hdr.record_len - hdr.header_len;
				host_len = hdr.host_len;
				if (host_len > payload_len) {
					fprintf(stderr, "skip invalid host length\n");
					off += hdr.record_len;
					continue;
				}

				if (hdr.family == AF_INET6) {
					if (!inet_ntop(AF_INET6, hdr.sip, sip, sizeof(sip)))
						snprintf(sip, sizeof(sip), "?");
					if (!inet_ntop(AF_INET6, hdr.dip, dip, sizeof(dip)))
						snprintf(dip, sizeof(dip), "?");
				} else if (hdr.family == AF_INET) {
					if (!inet_ntop(AF_INET, hdr.sip, sip, sizeof(sip)))
						snprintf(sip, sizeof(sip), "?");
					if (!inet_ntop(AF_INET, hdr.dip, dip, sizeof(dip)))
						snprintf(dip, sizeof(dip), "?");
				} else {
					snprintf(sip, sizeof(sip), "family-%u", hdr.family);
					snprintf(dip, sizeof(dip), "family-%u", hdr.family);
				}

				printf("%u %02x:%02x:%02x:%02x:%02x:%02x %s:%u -> %s:%u "
				       "hits=%u method=%u source=%s acl=%u/%u host=",
				       hdr.timestamp,
				       hdr.mac[0], hdr.mac[1], hdr.mac[2],
				       hdr.mac[3], hdr.mac[4], hdr.mac[5],
				       sip, hdr.sport, dip, hdr.dport, hdr.hits, hdr.method,
				       source_name(hdr.source), hdr.acl_idx, hdr.acl_action);
				print_field(payload, host_len);
				fputs(" uri=", stdout);
				print_field(payload + host_len, payload_len - host_len);
				putchar('\n');
				off += hdr.record_len;
			}
		}
	}

	close(fd);
	return 1;
}
