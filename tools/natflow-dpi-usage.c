/* One read of each traffic table, with independent live and historical totals. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "natflow-dpi-event.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

enum device { CONTROL, HISTORY, CURRENT, APP_CATALOG };
static const char *const paths[] = {
	[APP_CATALOG] = "/dev/natflow_dpi_catalog",
	[CONTROL] = "/dev/natflow_dpi_ctl",
	[HISTORY] = "/dev/natflow_dpi_history",
	[CURRENT] = "/dev/natflow_conntrackinfo_ctl"
};

enum state { EMPTY, MATCHED, UNKNOWN, PENDING, UNTRACKED };
static const char *const states[] = { NULL, "matched", "unknown", "pending", "untracked" };

enum metric { CONNECTIONS, UP_BYTES, DOWN_BYTES, UP_PACKETS, DOWN_PACKETS, METRICS };
static const char *const metrics[METRICS] = {
	"connections", "upload_bytes", "download_bytes", "upload_packets", "download_packets"
};

struct key {
	uint32_t app;
	uint16_t state, family;
	unsigned char ip[16];
};
_Static_assert(sizeof(struct key) == 24, "hash key must have no padding");

struct counters {
	uint64_t v[METRICS];
};

struct tuple {
	unsigned char src[16], dst[16];
	uint16_t sport, dport;
};

static const char *const end_labels[] = {
	NULL, "unavailable", "budget", "transport", "acct_limit", "no_candidate", "aborted"
};
static const char *const miss_labels[] = { NULL, "none", "http", "tls", "quic" };
static const char *const reason_labels[] = {
	NULL, "unavailable", "no_sni", "domain_miss", "no_evidence"
};
static const char *const quic_labels[] = {
	NULL, "no_initial", "unsupported_version", "incomplete", "parse_failed"
};

static uint8_t label_index(const char *value, const char *const *names, size_t count)
{
	size_t i;

	for (i = 1; i < count; i++)
		if (!strcmp(value, names[i]))
			return i;
	return 0;
}

struct connection {
	uint64_t packets[2], bytes[2];
	struct tuple tuple[2];
	uint32_t category, timeout, mark;
	char transport_state[24];
	uint16_t family;
	uint8_t protocol, addresses, end, miss, reason, quic;
	int8_t upload;
	bool accounted, ports, has_mark, assured, unreplied, expired;
};

/* Keep binary rows in scan order until the generation check succeeds. */
struct raw_row {
	struct key key;
	union {
		struct counters history;
		struct connection conn;
	};
};

struct raw_block {
	struct raw_block *next;
	size_t count;
	struct raw_row rows[128];
};

struct raw_table {
	struct raw_block *head, *tail;
};

enum usage_source { USAGE_HISTORY, USAGE_LIVE, USAGE_SETTLING };

struct row {
	struct key key;
	struct counters history, live, settling;
};

struct table {
	struct row *rows;
	size_t size, used;
};

enum field {
	ENABLE, CATALOG, AVAILABLE, ALLOCATED, ACTIVE, CAPACITY, ENTRIES, GENERATION,
	FAILED, CHAIN_FULL, LOST_UP_PACKETS, LOST_UP_BYTES, LOST_DOWN_PACKETS, LOST_DOWN_BYTES,
	LIB_GENERATION, LIB_LOADED, LIB_VERSION, LIB_ABI, STATE_VERSION, CATALOG_APPS, CATALOG_ENTRIES, FIELDS
};
static const char *const fields[FIELDS] = {
	"enable", "catalog_revision", "history_available", "history_allocated", "history_enable",
	"history_capacity", "history_entries", "history_generation", "history_insert_failed",
	"history_chain_full", "history_overflow_upload_packets", "history_overflow_upload_bytes",
	"history_overflow_download_packets", "history_overflow_download_bytes",
	"library_generation", "library_loaded", "library_version", "library_abi", "state_version",
	"catalog_apps", "catalog_entries"
};

struct control {
	uint64_t v[FIELDS];
	unsigned int seen;
};

struct report {
	struct table users, apps;
	struct raw_table history, connections;
	struct control ctl;
	size_t history_rows, live_rows, expired_rows;
	size_t untracked, no_user, no_direction, no_acct;
};

static struct {
	struct key filter;
	bool app, apps_only, json, raw;
	size_t top;
} opt;

static bool number(const char *s, uint64_t *value, int base)
{
	char *end;
	unsigned long long n;

	if (*s < '0' || *s > '9')
		return false;
	errno = 0;
	n = strtoull(s, &end, base);
	if (*end || errno || n > UINT64_MAX)
		return false;
	*value = n;
	return true;
}

static bool address(const char *s, struct key *key)
{
	key->family = strchr(s, ':') ? AF_INET6 : AF_INET;
	return inet_pton(key->family, s, key->ip) == 1;
}

/* One immutable name table for this collection attempt. Older kernels have
 * no catalog device and use the original static names.
 */
struct app_label {
	uint32_t id;
	char name[48];
};

static struct app_label *labels;
static size_t label_count;

static int catalog_line(char *line, const struct control *ctl)
{
	char *category = strchr(line, ' '), *name;
	uint64_t id, group;
	struct app_label *label;
	size_t len;

	if (!category || strncmp(line, "app_id=", 7))
		return -EPROTO;
	*category++ = 0;
	name = strchr(category, ' ');
	if (!name || strncmp(category, "category_id=", 12))
		return -EPROTO;
	*name++ = 0;
	if (strncmp(name, "name=", 5) || !number(line + 7, &id, 10) ||
	        !number(category + 12, &group, 10) || !id || id > UINT32_MAX ||
	        !group || group > UINT32_MAX || (label_count && id <= labels[label_count - 1].id))
		return -EPROTO;
	name += 5;
	len = strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_");
	if (!len || name[len] || len >= sizeof(label->name))
		return -EPROTO;
	if (label_count >= ctl->v[CATALOG_ENTRIES])
		return -ESTALE;
	label = &labels[label_count++];
	label->id = id;
	memcpy(label->name, name, len + 1);
	return 0;
}

static const char *app_name(uint32_t id)
{
#define APP(n) { NATFLOW_DPI_APP_##n, #n }
	static const struct {
		uint32_t id;
		const char *name;
	} names[] = {
		APP(DNS), APP(SSH), APP(WIREGUARD), APP(STUN), APP(TURN), APP(BITTORRENT),
		APP(FTP), APP(SMTP), APP(POP3), APP(IMAP), APP(SIP), APP(RTSP), APP(MQTT),
		APP(RESP), APP(MYSQL), APP(POSTGRESQL), APP(RDP), APP(SMB), APP(NTP),
		APP(SNMP), APP(RADIUS), APP(TFTP), APP(LDAP), APP(NFS), APP(SOCKS), APP(COAP),
		APP(YOUTUBE), APP(NETFLIX), APP(IQIYI), APP(TENCENT_VIDEO), APP(SPOTIFY),
		APP(APPLE_TV), APP(TELEGRAM), APP(WECHAT), APP(QQ), APP(DINGTALK),
		APP(WHATSAPP), APP(MESSENGER), APP(DISCORD), APP(ZOOM), APP(GOOGLE_MEET),
		APP(GOOGLE_CHAT), APP(MS_TEAMS), APP(GMAIL), APP(OUTLOOK), APP(TAOBAO),
		APP(ALIEXPRESS), APP(TEMU), APP(SHEIN), APP(TIKTOK), APP(FACEBOOK),
		APP(INSTAGRAM), APP(TWITTER), APP(WEIBO), APP(CHATGPT), APP(DEEPSEEK),
		APP(GEMINI), APP(CLAUDE), APP(PERPLEXITY), APP(NOTEBOOKLM), APP(APPLE_PUSH),
		APP(APPLE_ICLOUD), APP(ICLOUD_PRIVATE_RELAY), APP(APPLE_APP_STORE),
		APP(GOOGLE_PLAY), APP(GOOGLE_SERVICES), APP(WINDOWS_UPDATE),
		APP(GOOGLE_DRIVE), APP(GOOGLE_DOCS), APP(HUAWEI_CLOUD), APP(APPLE_SERVICES),
		APP(MICROSOFT_SERVICES), APP(ALIPAY), APP(BAIDU_SEARCH)
	};
#undef APP
	size_t i;

	if (labels) {
		size_t lo = 0, hi = label_count;

		while (lo < hi) {
			size_t mid = lo + (hi - lo) / 2;

			if (id == labels[mid].id)
				return labels[mid].name;
			if (id < labels[mid].id)
				hi = mid;
			else
				lo = mid + 1;
		}
		return NULL;
	}
	for (i = 0; i < ARRAY_SIZE(names); i++)
		if (names[i].id == id)
			return names[i].name;
	return NULL;
}

/* No deletions. Keep at least a quarter of the power-of-two table empty. */
static struct row *slot(struct table *table, const struct key *key)
{
	const unsigned char *p = (const unsigned char *)key;
	uint32_t hash = 2166136261U;
	size_t i;

	for (i = 0; i < sizeof(*key); i++)
		hash = (hash ^ p[i]) * 16777619U;
	i = hash & (table->size - 1);
	while (table->rows[i].key.state && memcmp(&table->rows[i].key, key, sizeof(*key)))
		i = (i + 1) & (table->size - 1);
	return &table->rows[i];
}

static int grow(struct table *table)
{
	struct table next = { .used = table->used };
	size_t i;

	if (table->size > SIZE_MAX / sizeof(struct row) / 2)
		return -ENOMEM;
	next.size = table->size ? table->size * 2 : 64;
	next.rows = calloc(next.size, sizeof(*next.rows));
	if (!next.rows)
		return -ENOMEM;
	for (i = 0; i < table->size; i++)
		if (table->rows[i].key.state)
			*slot(&next, &table->rows[i].key) = table->rows[i];
	free(table->rows);
	*table = next;
	return 0;
}

static int add(struct table *table, const struct key *key, const struct counters *counts,
               enum usage_source source)
{
	struct row *r;
	struct counters *dst;
	unsigned int i;

	if (table->used >= table->size - table->size / 4 && grow(table))
		return -ENOMEM;
	r = slot(table, key);
	if (!r->key.state) {
		r->key = *key;
		table->used++;
	}
	dst = source == USAGE_HISTORY ? &r->history : source == USAGE_LIVE ? &r->live : &r->settling;
	for (i = 0; i < METRICS; i++) {
		if (counts->v[i] > UINT64_MAX - r->history.v[i] - r->live.v[i] - r->settling.v[i])
			return -EOVERFLOW;
		dst->v[i] += counts->v[i];
	}
	return 0;
}

static int aggregate(struct report *report)
{
	size_t i;

	for (i = 0; i < report->users.size; i++) {
		struct row *r = &report->users.rows[i];
		struct key key = { .app = r->key.app, .state = r->key.state };
		int ret;

		if (!key.state)
			continue;
		ret = add(&report->apps, &key, &r->history, USAGE_HISTORY);
		if (!ret)
			ret = add(&report->apps, &key, &r->live, USAGE_LIVE);
		if (!ret && r->settling.v[CONNECTIONS])
			ret = add(&report->apps, &key, &r->settling, USAGE_SETTLING);
		if (ret)
			return ret;
	}
	return 0;
}

static int control_line(char *line, struct control *ctl)
{
	char *value = strchr(line, '=');
	unsigned int i;

	if (!value)
		return 0;
	*value++ = 0;
	for (i = 0; i < FIELDS; i++) {
		if (strcmp(line, fields[i]))
			continue;
		if ((ctl->seen & (1U << i)) || !number(value, &ctl->v[i], 10))
			return -EPROTO;
		ctl->seen |= 1U << i;
		break;
	}
	return 0;
}

static int append_raw(struct raw_table *table, const struct key *key,
                      const struct counters *history, const struct connection *conn)
{
	struct raw_block *block = table->tail;
	struct raw_row *row;

	if (!block || block->count == ARRAY_SIZE(block->rows)) {
		struct raw_block *next = malloc(sizeof(*next));

		if (!next)
			return -ENOMEM;
		next->count = 0;
		next->next = NULL;
		if (block)
			block->next = next;
		else
			table->head = next;
		table->tail = block = next;
	}
	row = &block->rows[block->count++];
	row->key = *key;
	if (conn)
		row->conn = *conn;
	else
		row->history = *history;
	return 0;
}

static void free_raw(struct raw_table *table)
{
	while (table->head) {
		struct raw_block *next = table->head->next;

		free(table->head);
		table->head = next;
	}
}

/* L3 name, family, L4 name, protocol, remaining seconds and optional state. */
static int connection_header(char **line, struct connection *conn)
{
	char *save, *token;
	uint64_t value;

	conn->assured = strstr(*line, " [ASSURED] ") != NULL;
	conn->unreplied = strstr(*line, " [UNREPLIED] ") != NULL;
	if (!strtok_r(*line, " ", &save))
		return -EPROTO;
	token = strtok_r(NULL, " ", &save);
	if (!token || !number(token, &value, 10) || value > UINT16_MAX)
		return -EPROTO;
	conn->family = value;
	if (!strtok_r(NULL, " ", &save))
		return -EPROTO;
	token = strtok_r(NULL, " ", &save);
	if (!token || !number(token, &value, 10) || value > UINT8_MAX)
		return -EPROTO;
	conn->protocol = value;
	token = strtok_r(NULL, " ", &save);
	if (!token || !number(token, &value, 10) || value > UINT32_MAX)
		return -EPROTO;
	conn->timeout = value;
	if (save && *save >= 'A' && *save <= 'Z') {
		token = strtok_r(NULL, " ", &save);
		if (strlen(token) >= sizeof(conn->transport_state) ||
		        token[strspn(token, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")])
			return -EPROTO;
		strcpy(conn->transport_state, token);
	}
	*line = save;
	return 0;
}

struct tuple_fields {
	const char *src[2], *dst[2], *sport[2], *dport[2];
};

static int connection_tuples(struct connection *conn, const struct tuple_fields *f)
{
	unsigned int i;
	uint64_t port;

	/* For an unsupported L4 protocol the kernel can print only reply
	 * addresses. Never represent that pair as the original direction.
	 */
	conn->addresses = (f->src[0] != NULL) + (f->src[1] != NULL);
	conn->ports = f->sport[1] != NULL;
	if ((conn->ports && conn->addresses != 2) ||
	        (!conn->ports && (conn->protocol == IPPROTO_TCP || conn->protocol == IPPROTO_UDP)))
		return -EPROTO;
	for (i = 0; i < 2; i++) {
		struct tuple *t = &conn->tuple[conn->addresses == 1 ? 1 : i];

		if (!!f->src[i] != !!f->dst[i] || !!f->sport[i] != conn->ports ||
		        !!f->dport[i] != conn->ports)
			return -EPROTO;
		if (f->src[i] && (inet_pton(conn->family, f->src[i], t->src) != 1 ||
		                  inet_pton(conn->family, f->dst[i], t->dst) != 1))
			return -EPROTO;
		if (conn->ports) {
			if (!number(f->sport[i], &port, 10) || port > UINT16_MAX)
				return -EPROTO;
			t->sport = port;
			if (!number(f->dport[i], &port, 10) || port > UINT16_MAX)
				return -EPROTO;
			t->dport = port;
		}
	}
	return 0;
}

/* Protocol-specific tokens and flags vary. Tuple and accounting fields
 * appear in original, then reply order.
 */
static int traffic_line(char *line, struct report *report, bool live)
{
	struct key key = {0};
	struct counters c = {0};
	struct connection conn = { .upload = -1 };
	struct tuple_fields f = { .src = {NULL} };
	const char *ip = NULL, *app = NULL, *state = NULL, *dir = NULL;
	const char *category = NULL, *end = NULL, *miss = NULL, *reason = NULL;
	const char *quic = NULL;
	uint64_t id;
	unsigned int np = 0, nb = 0, seen = 0, i;
	char *value;

	if (opt.raw && live && connection_header(&line, &conn))
		return -EPROTO;
	while (line && (value = strchr(line, '='))) {
		const char **field = NULL;
		char *token = value;

		/* Skip the protocol prefix and any flags preceding this key. */
		while (token > line && token[-1] != ' ')
			token--;
		*value++ = 0;
		line = strchr(value, ' ');
		if (line)
			*line++ = 0;
		if (!strcmp(token, live ? "user_ip" : "ip"))
			field = &ip;
		else if (!strcmp(token, "app_id"))
			field = &app;
		else if (!strcmp(token, live ? "dpi_state" : "state"))
			field = &state;
		else if (live) {
			if (!strcmp(token, "expired")) {
				if (conn.expired || strcmp(value, "1"))
					return -EPROTO;
				conn.expired = true;
			} else if (!strcmp(token, "upload_dir")) {
				field = &dir;
			} else if (!strcmp(token, "packets")) {
				if (np == 2 || np != nb || !number(value, &conn.packets[np], 10))
					return -EPROTO;
				np++;
			} else if (!strcmp(token, "bytes")) {
				if (nb >= np || !number(value, &conn.bytes[nb], 10))
					return -EPROTO;
				nb++;
			} else if (opt.raw) {
				if (!strcmp(token, "mark")) {
					if (conn.has_mark || !number(value, &id, 10) || id > UINT32_MAX)
						return -EPROTO;
					conn.mark = id;
					conn.has_mark = true;
				} else if (!strcmp(token, "category_id"))
					field = &category;
				else if (!strcmp(token, "dpi_end"))
					field = &end;
				else if (!strcmp(token, "dpi_miss"))
					field = &miss;
				else if (!strcmp(token, "dpi_reason"))
					field = &reason;
				else if (!strcmp(token, "dpi_quic"))
					field = &quic;
				else if (!strcmp(token, "src"))
					field = &f.src[f.src[0] != NULL];
				else if (!strcmp(token, "dst"))
					field = &f.dst[f.dst[0] != NULL];
				else if (!strcmp(token, "sport"))
					field = &f.sport[f.sport[0] != NULL];
				else if (!strcmp(token, "dport"))
					field = &f.dport[f.dport[0] != NULL];
			}
		} else {
			for (i = 0; i < METRICS; i++) {
				if (strcmp(token, metrics[i]))
					continue;
				if ((seen & (1U << i)) || !number(value, &c.v[i], 10))
					return -EPROTO;
				seen |= 1U << i;
				break;
			}
		}
		if (field) {
			if (*field)
				return -EPROTO;
			*field = value;
		}
	}
	if (!ip || !app || !state || !number(app, &id, 10) || id > UINT32_MAX)
		return -EPROTO;
	key.app = id;
	for (i = MATCHED; i <= UNTRACKED; i++)
		if (!strcmp(state, states[i]))
			key.state = i;
	if (!key.state || (key.state == MATCHED) != (id != 0))
		return -EPROTO;
	if (strcmp(ip, "-") && !address(ip, &key))
		return -EPROTO;

	if (live) {
		unsigned int up;

		if (conn.expired)
			report->expired_rows++;
		else
			report->live_rows++;
		if (!dir || (strcmp(dir, "0") && strcmp(dir, "1") && strcmp(dir, "-")) ||
		        np != nb || (np && np != 2))
			return -EPROTO;
		if (opt.raw) {
			if (!category || !number(category, &id, 10) || id > UINT32_MAX ||
			        connection_tuples(&conn, &f))
				return -EPROTO;
			conn.category = id;
			if (*dir != '-')
				conn.upload = *dir - '0';
			conn.accounted = np != 0;
			if (end || miss || reason || quic) {
				if (!end || !miss || key.state != UNKNOWN)
					return -EPROTO;
				conn.end = label_index(end, end_labels, ARRAY_SIZE(end_labels));
				conn.miss = label_index(miss, miss_labels, ARRAY_SIZE(miss_labels));
				if (!conn.end || !conn.miss)
					return -EPROTO;
				if (reason) {
					conn.reason = label_index(reason, reason_labels, ARRAY_SIZE(reason_labels));
					if (!conn.reason ||
					        (!strcmp(reason, "unavailable") != !strcmp(end, "unavailable")) ||
					        (!strcmp(reason, "domain_miss") != !!strcmp(miss, "none")))
						return -EPROTO;
				}
				if (quic) {
					conn.quic = label_index(quic, quic_labels, ARRAY_SIZE(quic_labels));
					if (!conn.quic || conn.protocol != IPPROTO_UDP ||
					        (conn.tuple[0].dport != 443 && conn.tuple[0].dport != 7844) ||
					        !reason || strcmp(reason, "no_evidence"))
						return -EPROTO;
				}
			}
		} else if (key.state == UNTRACKED)
			report->untracked++;
		else if (!key.family)
			report->no_user++;
		else if (*dir == '-')
			report->no_direction++;
		else if (!np)
			report->no_acct++;
		else {
			up = *dir == '1';
			c.v[CONNECTIONS] = 1;
			c.v[UP_PACKETS] = conn.packets[up];
			c.v[UP_BYTES] = conn.bytes[up];
			c.v[DOWN_PACKETS] = conn.packets[!up];
			c.v[DOWN_BYTES] = conn.bytes[!up];
		}
		if (!opt.raw && !c.v[CONNECTIONS])
			return 0;
	} else {
		if (!key.family || key.state == UNTRACKED || seen != (1U << METRICS) - 1)
			return -EPROTO;
		report->history_rows++;
	}

	if (opt.app && opt.filter.app != key.app)
		return 0;
	if (opt.filter.family && (opt.filter.family != key.family ||
	                          memcmp(opt.filter.ip, key.ip, sizeof(key.ip))))
		return 0;
	if (opt.raw)
		return live ? append_raw(&report->connections, &key, NULL, &conn) :
		       append_raw(&report->history, &key, &c, NULL);
	return add(&report->users, &key, &c, !live ? USAGE_HISTORY :
	           conn.expired ? USAGE_SETTLING : USAGE_LIVE);
}

static time_t deadline;

static int check_time(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return -errno;
	if (!deadline)
		deadline = now.tv_sec + 30;
	return now.tv_sec >= deadline ? -ETIMEDOUT : 0;
}

static int select_dpi(int fd, bool usage)
{
	const char *cmd = usage ? "dpi=usage\n" : "dpi=1\n";
	size_t off = 0, len = strlen(cmd);

	while (off < len) {
		ssize_t n;
		int ret = check_time();

		if (ret)
			return ret;
		n = write(fd, cmd + off, len - off);
		if (n > 0)
			off += n;
		else if (n < 0 && errno == EAGAIN)
			off = 0;
		else if (!n || errno != EINTR)
			return n ? -errno : -EIO;
	}
	return 0;
}

static int read_table(enum device which, struct report *report)
{
	static char buf[65536];
	size_t used = 0, line = 0;
	bool current = which == CURRENT;
	int fd, ret;

	fd = open(paths[which], (current ? O_RDWR : O_RDONLY) | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	/* Older drivers discard the rejected command before returning EINVAL. */
	ret = current ? select_dpi(fd, report->ctl.v[ACTIVE]) : 0;
	if (current && ret == -EINVAL && report->ctl.v[ACTIVE])
		ret = select_dpi(fd, false);
	while (!ret) {
		char *p = buf, *end, *nl;
		ssize_t n;

		ret = check_time();
		if (ret)
			break;
		n = read(fd, buf + used, sizeof(buf) - used);
		if (n < 0) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			ret = -errno;
			break;
		}
		if (!n) {
			if (used)
				ret = -EPROTO;
			break;
		}
		if (memchr(buf + used, 0, n)) {
			ret = -EPROTO;
			break;
		}
		end = buf + used + n;
		while ((nl = memchr(p, '\n', end - p))) {
			*nl = 0;
			if (which == CONTROL)
				ret = control_line(p, &report->ctl);
			else if (which == APP_CATALOG)
				ret = catalog_line(p, &report->ctl);
			else
				ret = traffic_line(p, report, current);
			if (ret)
				break;
			line++;
			p = nl + 1;
		}
		used = end - p;
		if (used == sizeof(buf))
			ret = -E2BIG;
		if (used && !ret)
			memmove(buf, p, used);
	}
	close(fd);
	if (ret == -EPROTO || ret == -E2BIG)
		fprintf(stderr, "%s: invalid or incomplete record %zu\n", paths[which], line + 1);
	return ret;
}

static int read_control(struct report *report)
{
	struct control *ctl = &report->ctl;
	unsigned int required;
	int ret;

	memset(ctl, 0, sizeof(*ctl));
	ret = read_table(CONTROL, report);
	if (ret)
		return ret;
	required = ctl->v[AVAILABLE] ? LIB_GENERATION : AVAILABLE + 1;
	if (ctl->seen & (1U << LIB_GENERATION)) {
		unsigned int mask = (1U << FIELDS) - (1U << LIB_GENERATION);

		if ((ctl->seen & mask) != mask || ctl->v[LIB_LOADED] > 1 ||
		        ctl->v[CATALOG_ENTRIES] > 4096 || ctl->v[CATALOG_APPS] > ctl->v[CATALOG_ENTRIES])
			return -EPROTO;
	}
	if ((ctl->seen & ((1U << required) - 1)) != (1U << required) - 1 ||
	        ctl->v[AVAILABLE] > 1 || ctl->v[ALLOCATED] > ctl->v[AVAILABLE] ||
	        ctl->v[ACTIVE] > ctl->v[ALLOCATED])
		return -EPROTO;
	return 0;
}

static int collect(struct report *report, const char **source)
{
	struct control before;
	int ret;

	*source = paths[CONTROL];
	ret = read_control(report);
	if (ret)
		return ret;
	before = report->ctl;
	if (before.seen & (1U << LIB_GENERATION)) {
		*source = paths[APP_CATALOG];
		labels = calloc(before.v[CATALOG_ENTRIES] ? before.v[CATALOG_ENTRIES] : 1, sizeof(*labels));
		if (!labels)
			return -ENOMEM;
		ret = read_table(APP_CATALOG, report);
		if (ret || label_count != before.v[CATALOG_ENTRIES])
			return ret ? ret : -ESTALE;
	}
	if (before.v[ALLOCATED]) {
		*source = paths[HISTORY];
		ret = read_table(HISTORY, report);
		if (ret)
			return ret;
	}
	*source = paths[CURRENT];
	ret = read_table(CURRENT, report);
	if (ret)
		return ret;

	/* A clear after history EOF cannot be detected by the seq_file reader. */
	*source = paths[CONTROL];
	ret = read_control(report);
	if (ret)
		return ret;
	if (before.v[AVAILABLE] != report->ctl.v[AVAILABLE] ||
	        before.v[CATALOG] != report->ctl.v[CATALOG] ||
	        before.v[LIB_GENERATION] != report->ctl.v[LIB_GENERATION] ||
	        ((before.seen ^ report->ctl.seen) & (1U << LIB_GENERATION)) ||
	        before.v[GENERATION] != report->ctl.v[GENERATION] ||
	        before.v[ALLOCATED] != report->ctl.v[ALLOCATED] ||
	        before.v[ACTIVE] != report->ctl.v[ACTIVE])
		return -ESTALE;
	if (opt.raw)
		return 0;
	*source = "application totals";
	return aggregate(report);
}

static uint64_t total(const struct row *r, unsigned int i)
{
	return r->history.v[i] + r->live.v[i] + r->settling.v[i];
}

/* Compare up + down as a 65-bit value. Break ties independent of hash order. */
static int by_traffic(const void *a, const void *b)
{
	const struct row *x = *(const struct row *const *)a;
	const struct row *y = *(const struct row *const *)b;
	uint64_t xu = total(x, UP_BYTES), yu = total(y, UP_BYTES);
	uint64_t xs = xu + total(x, DOWN_BYTES), ys = yu + total(y, DOWN_BYTES);

	if ((xs < xu) != (ys < yu))
		return xs < xu ? -1 : 1;
	if (xs != ys)
		return xs > ys ? -1 : 1;
	if (x->key.app != y->key.app)
		return x->key.app < y->key.app ? -1 : 1;
	if (x->key.state != y->key.state)
		return x->key.state - y->key.state;
	if (x->key.family != y->key.family)
		return x->key.family - y->key.family;
	return memcmp(x->key.ip, y->key.ip, sizeof(x->key.ip));
}

static const char *history_mode(const struct control *ctl)
{
	if (!ctl->v[AVAILABLE])
		return "unavailable";
	if (!ctl->v[ALLOCATED])
		return "disabled";
	return ctl->v[ACTIVE] ? "active" : "paused";
}

static void print_meta(const struct report *r)
{
	const uint64_t *v = r->ctl.v;
	const char *mode = history_mode(&r->ctl);
	unsigned int i;

	if (!opt.json) {
		fprintf(stderr, "history=%s entries=%" PRIu64 "/%" PRIu64 " insert_failed=%" PRIu64
		        " overflow_up_bytes=%" PRIu64 " overflow_down_bytes=%" PRIu64 "\n",
		        mode, v[ENTRIES], v[CAPACITY], v[FAILED], v[LOST_UP_BYTES], v[LOST_DOWN_BYTES]);
		fprintf(stderr, "live_rows=%zu untracked=%zu no_user=%zu no_direction=%zu no_acct=%zu\n",
		        r->live_rows, r->untracked, r->no_user, r->no_direction, r->no_acct);
		printf("IP\tAPP_ID\tAPP\tSTATE\tHISTORY_CONN\tLIVE_CONN\tUP_BYTES\tDOWN_BYTES\tUP_PACKETS\tDOWN_PACKETS\n");
		return;
	}
	printf("{\"meta\":{\"history_mode\":\"%s\"", mode);
	for (i = 0; i < FIELDS; i++) {
		if (i >= LIB_GENERATION && !(r->ctl.seen & (1U << LIB_GENERATION)))
			continue;
		if (i >= GENERATION && i < LIB_GENERATION)
			printf(",\"%s\":\"%" PRIu64 "\"", fields[i], v[i]);
		else
			printf(",\"%s\":%" PRIu64, fields[i], v[i]);
	}
	printf(",\"history_rows\":%zu,\"live_rows\":%zu", r->history_rows, r->live_rows);
	if (r->expired_rows)
		printf(",\"expired_rows\":%zu", r->expired_rows);
	if (opt.raw) {
		putchar('}');
		return;
	}
	printf(",\"user_app_groups\":%zu,\"app_groups\":%zu,"
	       "\"skipped\":{\"untracked\":%zu,\"no_user\":%zu,\"no_direction\":%zu,\"no_acct\":%zu}}",
	       r->users.used, r->apps.used,
	       r->untracked, r->no_user, r->no_direction, r->no_acct);
}

static void print_app(uint32_t app)
{
	const char *name = app_name(app);

	printf("\"app_id\":%" PRIu32 ",\"app_name\":", app);
	if (name)
		printf("\"%s\"", name);
	else
		printf("null");
}

static void print_address(int family, const unsigned char *ip)
{
	char buf[INET6_ADDRSTRLEN];

	if (family && inet_ntop(family, ip, buf, sizeof(buf)))
		printf("\"%s\"", buf);
	else
		printf("null");
}

/* Official prefixes from https://core.telegram.org/resources/cidr.txt.
 * Compare network-order bytes, including the partial IPv4 octet.
 */
static bool telegram_address(const struct connection *conn)
{
	const unsigned char *ip = conn->tuple[0].dst;

	if (conn->family == AF_INET) {
		if (ip[0] == 91 && ip[1] == 108)
			return (ip[2] >= 4 && ip[2] <= 23) || (ip[2] & 0xfc) == 56;
		return (ip[0] == 149 && ip[1] == 154 && (ip[2] & 0xf0) == 160) ||
		       (ip[0] == 91 && ip[1] == 105 && (ip[2] & 0xfe) == 192) ||
		       (ip[0] == 185 && ip[1] == 76 && ip[2] == 151);
	}
	return conn->family == AF_INET6 &&
	       (!memcmp(ip, "\x2a\x0a\xf2\x80", 4) ||
	        !memcmp(ip, "\x20\x01\x06\x7c\x04\xe8", 6) ||
	        (!memcmp(ip, "\x20\x01\x0b\x28\xf2", 5) &&
	         (ip[5] == 0x3c || ip[5] == 0x3d || ip[5] == 0x3f)));
}

/* Only unknown rows have diagnostics. Use the original destination even
 * for DNAT. A hint never participates in an application key or accounting.
 */
static const char *connection_hint(const struct connection *conn)
{
	uint16_t port = conn->tuple[0].dport;

	if (conn->protocol != IPPROTO_TCP || !conn->end ||
	        !strcmp(end_labels[conn->end], "unavailable") ||
	        !strcmp(end_labels[conn->end], "aborted"))
		return NULL;
	if ((port == 80 || port == 443 || port == 5222) &&
	        conn->accounted && conn->bytes[0] && conn->bytes[1] &&
	        conn->reason && !strcmp(reason_labels[conn->reason], "no_evidence") &&
	        telegram_address(conn))
		return "TELEGRAM";
	if (strcmp(miss_labels[conn->miss], "tls") &&
	        (!conn->reason || strcmp(reason_labels[conn->reason], "no_sni")))
		return NULL;

	switch (port) {
	case 465:
		return "SMTPS";
	case 990:
		return "FTPS";
	case 993:
		return "IMAPS";
	case 995:
		return "POP3S";
	default:
		return NULL;
	}
}

static void print_connection(const struct connection *conn)
{
	const char *hint = connection_hint(conn);
	unsigned int i;

	if (conn->expired)
		printf(",\"expired\":true");
	if (conn->end)
		printf(",\"dpi_end\":\"%s\",\"dpi_miss\":\"%s\"",
		       end_labels[conn->end], miss_labels[conn->miss]);
	if (conn->reason)
		printf(",\"dpi_reason\":\"%s\"", reason_labels[conn->reason]);
	if (conn->quic)
		printf(",\"dpi_quic\":\"%s\"", quic_labels[conn->quic]);
	if (hint)
		printf(",\"dpi_hint\":\"%s\"", hint);
	printf(",\"category_id\":%" PRIu32 ",\"upload_dir\":", conn->category);
	if (conn->upload < 0)
		printf("null");
	else
		printf("%d", conn->upload);
	printf(",\"family\":%s,\"protocol\":%u", conn->family == AF_INET ? "4" :
	       conn->family == AF_INET6 ? "6" : "null", conn->protocol);
	printf(",\"timeout\":%" PRIu32 ",\"transport_state\":", conn->timeout);
	if (*conn->transport_state)
		printf("\"%s\"", conn->transport_state);
	else
		printf("null");
	printf(",\"assured\":%s,\"unreplied\":%s,\"mark\":",
	       conn->assured ? "true" : "false", conn->unreplied ? "true" : "false");
	if (conn->has_mark)
		printf("%" PRIu32, conn->mark);
	else
		printf("null");
	for (i = 0; i < 2; i++) {
		const struct tuple *t = &conn->tuple[i];
		int af = conn->addresses == 2 || (i && conn->addresses == 1) ? conn->family : 0;

		printf(",\"%s\":{\"src\":", i ? "reply" : "original");
		print_address(af, t->src);
		printf(",\"dst\":");
		print_address(af, t->dst);
		if (conn->ports)
			printf(",\"sport\":%u,\"dport\":%u", t->sport, t->dport);
		else
			printf(",\"sport\":null,\"dport\":null");
		if (conn->accounted)
			printf(",\"packets\":\"%" PRIu64 "\",\"bytes\":\"%" PRIu64 "\"",
			       conn->packets[i], conn->bytes[i]);
		else
			printf(",\"packets\":null,\"bytes\":null");
		putchar('}');
	}
}

static void print_raw(const struct raw_table *table, bool live)
{
	const struct raw_block *block;
	size_t i;

	printf(",\"%s\":[", live ? "connections" : "history");
	for (block = table->head; block; block = block->next) {
		for (i = 0; i < block->count; i++) {
			const struct raw_row *r = &block->rows[i];
			const struct key *key = &r->key;
			unsigned int j;

			if (block != table->head || i)
				putchar(',');
			printf("{\"%s\":", live ? "user_ip" : "ip");
			print_address(key->family, key->ip);
			putchar(',');
			print_app(key->app);
			printf(",\"%s\":\"%s\"", live ? "dpi_state" : "state", states[key->state]);
			if (live)
				print_connection(&r->conn);
			else
				for (j = 0; j < METRICS; j++)
					printf(",\"%s\":\"%" PRIu64 "\"", metrics[j], r->history.v[j]);
			putchar('}');
		}
	}
	putchar(']');
}

static void print_counters(const char *name, const struct row *r, const struct counters *c)
{
	unsigned int i;

	printf(",\"%s\":{", name);
	for (i = 0; i < METRICS; i++)
		printf("%s\"%s\":\"%" PRIu64 "\"", i ? "," : "", metrics[i], c ? c->v[i] : total(r, i));
	putchar('}');
}

static void print_row(const struct row *r)
{
	char ip[INET6_ADDRSTRLEN] = "-";
	const char *state = states[r->key.state];

	if (r->key.family)
		inet_ntop(r->key.family, r->key.ip, ip, sizeof(ip));
	if (!opt.json) {
		const char *name = app_name(r->key.app);

		printf("%s\t%" PRIu32 "\t%s\t%s\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64
		       "\t%" PRIu64 "\t%" PRIu64 "\n", ip, r->key.app, name ? name : "-", state,
		       r->history.v[CONNECTIONS], r->live.v[CONNECTIONS], total(r, UP_BYTES),
		       total(r, DOWN_BYTES), total(r, UP_PACKETS), total(r, DOWN_PACKETS));
		return;
	}
	putchar('{');
	if (r->key.family)
		printf("\"ip\":\"%s\",", ip);
	print_app(r->key.app);
	printf(",\"state\":\"%s\"", state);
	print_counters("history", r, &r->history);
	print_counters("live", r, &r->live);
	if (r->settling.v[CONNECTIONS])
		print_counters("settling", r, &r->settling);
	print_counters("total", r, NULL);
	putchar('}');
}

static void print_table(const struct table *table, const char *name, const struct row **rows)
{
	size_t i, n = 0;

	for (i = 0; i < table->size; i++)
		if (table->rows[i].key.state)
			rows[n++] = &table->rows[i];
	if (n > 1)
		qsort(rows, n, sizeof(*rows), by_traffic);
	if (opt.top && n > opt.top)
		n = opt.top;
	if (opt.json)
		printf(",\"%s\":[", name);
	for (i = 0; i < n; i++) {
		if (i && opt.json)
			putchar(',');
		print_row(rows[i]);
	}
	if (opt.json)
		putchar(']');
}

static int output(const struct report *report)
{
	bool users = !opt.apps_only && (opt.json || opt.app || opt.filter.family);
	const struct row **rows;
	size_t n = users ? report->users.used : report->apps.used;

	if (opt.raw) {
		print_meta(report);
		print_raw(&report->history, false);
		print_raw(&report->connections, true);
		puts("}");
		return fflush(stdout) || ferror(stdout) ? -EIO : 0;
	}

	/* Each application has at least one user group, so reuse the ordering array. */
	rows = calloc(n ? n : 1, sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	print_meta(report);
	if (users)
		print_table(&report->users, "user_apps", rows);
	if (opt.json || !users)
		print_table(&report->apps, "apps", rows);
	if (opt.json)
		puts("}");
	free(rows);
	return fflush(stdout) || ferror(stdout) ? -EIO : 0;
}

static void usage(FILE *out)
{
	fprintf(out, "Usage: natflow-dpi-usage [--json] [--apps] [--user IP] [--app ID] [--top N]\n"
	        "       natflow-dpi-usage --raw [--user IP] [--app ID]\n"
	        "  --raw      Return JSON history rows and individual connections, without aggregation\n"
	        "  --json     Return metadata, per-user groups and application totals\n"
	        "  --apps     Only show application totals (default text view)\n"
	        "  --user IP  Filter by IPv4 or IPv6 address and show per-user groups\n"
	        "  --app ID   Filter by decimal or 0x application ID and show per-user groups\n"
	        "  --top N    Limit each ranking after aggregation by combined bytes\n");
}

int main(int argc, char **argv)
{
	const char *source = NULL;
	int i, ret;

	for (i = 1; i < argc; i++) {
		uint64_t value;

		if (!strcmp(argv[i], "--json")) {
			opt.json = true;
		} else if (!strcmp(argv[i], "--raw")) {
			opt.raw = opt.json = true;
		} else if (!strcmp(argv[i], "--apps")) {
			opt.apps_only = true;
		} else if (!strcmp(argv[i], "--user") && !opt.filter.family && i + 1 < argc) {
			if (!address(argv[++i], &opt.filter))
				goto invalid;
		} else if (!strcmp(argv[i], "--app") && !opt.app && i + 1 < argc) {
			const char *s = argv[++i];

			if (!number(s, &value, !strncmp(s, "0x", 2) ? 16 : 10) || value > UINT32_MAX)
				goto invalid;
			opt.filter.app = value;
			opt.app = true;
		} else if (!strcmp(argv[i], "--top") && !opt.top && i + 1 < argc) {
			if (!number(argv[++i], &value, 10) || !value || value > SIZE_MAX)
				goto invalid;
			opt.top = value;
		} else if (!strcmp(argv[i], "--help")) {
			usage(stdout);
			return 0;
		} else {
			goto invalid;
		}
	}

	if (opt.raw && (opt.apps_only || opt.top))
		goto invalid;
	for (i = 0; i < 3; i++) {
		struct report report = { .live_rows = 0 };

		ret = collect(&report, &source);
		if (!ret) {
			source = "stdout";
			ret = output(&report);
		}
		free(labels);
		labels = NULL;
		label_count = 0;
		free(report.users.rows);
		free(report.apps.rows);
		free_raw(&report.history);
		free_raw(&report.connections);
		if (ret != -ESTALE)
			break;
	}
	if (ret)
		fprintf(stderr, "%s: %s\n", source, strerror(-ret));
	return ret ? 1 : 0;

invalid:
	usage(stderr);
	return 2;
}
