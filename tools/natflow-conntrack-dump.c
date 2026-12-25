/* Read one complete conntrack snapshot, or time repeated full reads. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define DEVICE "/dev/natflow_conntrackinfo_ctl"

static unsigned long long now_us(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts)) {
		perror("clock_gettime");
		exit(1);
	}
	return (unsigned long long)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

static void dump(bool dpi, unsigned int run)
{
	static char buf[65536];
	static const char command[] = "dpi=1\n";
	unsigned long long bytes = 0, start = run ? now_us() : 0;
	unsigned int rows = 0, reads = 0, retries = 0;
	int fd = open(DEVICE, dpi ? O_RDWR : O_RDONLY);
	ssize_t n;

	if (fd < 0) {
		perror(DEVICE);
		exit(1);
	}
	if (dpi) {
		do {
			n = write(fd, command, sizeof(command) - 1);
		} while (n < 0 && errno == EINTR);
		if (n != sizeof(command) - 1) {
			if (n >= 0)
				errno = EIO;
			perror("dpi=1");
			exit(1);
		}
	}
	for (;;) {
		const char *p = buf;

		n = read(fd, buf, sizeof(buf));
		if (!n)
			break;
		if (n < 0) {
			if (errno == EINTR || errno == EAGAIN) {
				retries++;
				continue;
			}
			perror("read");
			exit(1);
		}
		if (!run) {
			if (fwrite(buf, 1, n, stdout) != (size_t)n) {
				perror("stdout");
				exit(1);
			}
			continue;
		}
		reads++;
		bytes += n;
		while ((p = memchr(p, '\n', buf + n - p)) != NULL) {
			rows++;
			p++;
		}
	}
	close(fd);
	if (run)
		printf("mode=%s run=%u rows=%u bytes=%llu reads=%u retries=%u us=%llu\n",
		       dpi ? "dpi" : "plain", run, rows, bytes, reads, retries, now_us() - start);
}

int main(int argc, char **argv)
{
	bool dpi = argc > 1 && !strcmp(argv[1], "--dpi");
	int i = dpi ? 2 : 1;
	long runs = 0;
	char *end;

	if (argc == i) {
		dump(dpi, 0);
	} else {
		if (argc == i + 2 && !strcmp(argv[i], "--bench")) {
			runs = strtol(argv[i + 1], &end, 10);
			if (*end)
				runs = 0;
		}
		if (runs < 1 || runs > 10000) {
			fprintf(stderr, "Usage: %s [--dpi] [--bench N]\n", argv[0]);
			return 2;
		}
		for (i = 1; i <= runs; i++)
			dump(dpi, i);
	}
	if (fflush(stdout) || ferror(stdout)) {
		perror("stdout");
		return 1;
	}
	return 0;
}
