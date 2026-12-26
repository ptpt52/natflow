/*
 * Natflow DPI control, classifier dispatch, and event queue.
 */
#include <linux/atomic.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/poll.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include "natflow_common.h"
#include "natflow_conntrack.h"
#include "natflow_history.h"
#include "natflow_unknown.h"
#include "natflow_control.h"
#include "natflow_dpi.h"
#include "natflow_l7.h"
#include "natflow_dpi_provider.h"

enum natflow_dpi_state {
	NATFLOW_DPI_STATE_DISABLED = 0,
	NATFLOW_DPI_STATE_ENABLED = 1,
	NATFLOW_DPI_STATE_CLEARING,
};

#define NATFLOW_DPI_EVENT_TIMESTAMP_NOW ((u64)((jiffies - INITIAL_JIFFIES) / HZ))

enum natflow_dpi_context_result {
	NATFLOW_DPI_CONTEXT_WAIT,
	NATFLOW_DPI_CONTEXT_EXHAUSTED,
	NATFLOW_DPI_CONTEXT_EMPTY,
};

#define NATFLOW_DPI_DIRECTION_PACKET_BUDGET 4
#define NATFLOW_DPI_FLOW_PACKET_BUDGET \
	(NF_FF_DIR_MAX * NATFLOW_DPI_DIRECTION_PACKET_BUDGET)
#define NATFLOW_DPI_CONNTRACK_PACKET_LIMIT 256U
#define NATFLOW_DPI_EVENT_SOURCE_MAX NATFLOW_DPI_EVENT_SOURCE_PAYLOAD

/* Copy only the numeric result. No reference to the classifier survives RCU. */
struct natflow_dpi_hit {
	u32 app_id;
	u32 category_id;
	u32 revision;
};

struct natflow_dpi_event_node {
	struct list_head list;
	struct natflow_dpi_event_hdr hdr;
};

static int natflow_dpi_ctl_major = 0;
static int natflow_dpi_ctl_minor = 0;
static struct cdev natflow_dpi_ctl_cdev;
static const char * const natflow_dpi_ctl_dev_name = "natflow_dpi_ctl";
static struct class *natflow_dpi_ctl_class;
static struct device *natflow_dpi_ctl_dev;

static int natflow_dpi_queue_major = 0;
static int natflow_dpi_queue_minor = 0;
static struct cdev natflow_dpi_queue_cdev;
static const char * const natflow_dpi_queue_dev_name = "natflow_dpi_queue";
static struct class *natflow_dpi_queue_class;
static struct device *natflow_dpi_queue_dev;

static DEFINE_MUTEX(natflow_dpi_lock);
static wait_queue_head_t natflow_dpi_wait;
static LIST_HEAD(natflow_dpi_event_list);
static DEFINE_SPINLOCK(natflow_dpi_event_lock);
static unsigned int natflow_dpi_event_count;
static unsigned int natflow_dpi_queue_readers;
static unsigned int natflow_dpi_queue_cache_limit;
/* Reused by successive opens, with only one reader at a time. */
static struct natflow_ctl_input natflow_dpi_queue_input;
static unsigned int natflow_dpi_state = NATFLOW_DPI_STATE_DISABLED;
static atomic64_t natflow_dpi_matches;
static atomic64_t natflow_dpi_source_matches[NATFLOW_DPI_EVENT_SOURCE_MAX + 1];
static atomic64_t natflow_dpi_events;
static atomic64_t natflow_dpi_events_suppressed;
static atomic64_t natflow_dpi_events_lost;
static atomic64_t natflow_dpi_source_events[NATFLOW_DPI_EVENT_SOURCE_MAX + 1];
static const char * const natflow_dpi_source_names[] = {
	[NATFLOW_DPI_EVENT_SOURCE_HTTP] = "http",
	[NATFLOW_DPI_EVENT_SOURCE_TLS] = "tls",
	[NATFLOW_DPI_EVENT_SOURCE_QUIC] = "quic",
	[NATFLOW_DPI_EVENT_SOURCE_DNS] = "dns",
	[NATFLOW_DPI_EVENT_SOURCE_SSH] = "ssh",
	[NATFLOW_DPI_EVENT_SOURCE_WIREGUARD] = "wireguard",
	[NATFLOW_DPI_EVENT_SOURCE_STUN] = "stun",
	[NATFLOW_DPI_EVENT_SOURCE_TURN] = "turn",
	[NATFLOW_DPI_EVENT_SOURCE_BITTORRENT] = "bittorrent",
	[NATFLOW_DPI_EVENT_SOURCE_FTP] = "ftp",
	[NATFLOW_DPI_EVENT_SOURCE_SMTP] = "smtp",
	[NATFLOW_DPI_EVENT_SOURCE_POP3] = "pop3",
	[NATFLOW_DPI_EVENT_SOURCE_IMAP] = "imap",
	[NATFLOW_DPI_EVENT_SOURCE_SIP] = "sip",
	[NATFLOW_DPI_EVENT_SOURCE_RTSP] = "rtsp",
	[NATFLOW_DPI_EVENT_SOURCE_MQTT] = "mqtt",
	[NATFLOW_DPI_EVENT_SOURCE_RESP] = "resp",
	[NATFLOW_DPI_EVENT_SOURCE_MYSQL] = "mysql",
	[NATFLOW_DPI_EVENT_SOURCE_POSTGRESQL] = "postgresql",
	[NATFLOW_DPI_EVENT_SOURCE_RDP] = "rdp",
	[NATFLOW_DPI_EVENT_SOURCE_SMB] = "smb",
	[NATFLOW_DPI_EVENT_SOURCE_DINGTALK] = "dingtalk",
	[NATFLOW_DPI_EVENT_SOURCE_QQ] = "qq",
	[NATFLOW_DPI_EVENT_SOURCE_IQIYI] = "iqiyi",
	[NATFLOW_DPI_EVENT_SOURCE_NTP] = "ntp",
	[NATFLOW_DPI_EVENT_SOURCE_SNMP] = "snmp",
	[NATFLOW_DPI_EVENT_SOURCE_RADIUS] = "radius",
	[NATFLOW_DPI_EVENT_SOURCE_TFTP] = "tftp",
	[NATFLOW_DPI_EVENT_SOURCE_LDAP] = "ldap",
	[NATFLOW_DPI_EVENT_SOURCE_NFS] = "nfs",
	[NATFLOW_DPI_EVENT_SOURCE_SOCKS] = "socks",
	[NATFLOW_DPI_EVENT_SOURCE_COAP] = "coap",
	[NATFLOW_DPI_EVENT_SOURCE_WHATSAPP] = "whatsapp",
	[NATFLOW_DPI_EVENT_SOURCE_DISCORD] = "discord",
	[NATFLOW_DPI_EVENT_SOURCE_SPOTIFY] = "spotify",
	[NATFLOW_DPI_EVENT_SOURCE_ZOOM] = "zoom",
	[NATFLOW_DPI_EVENT_SOURCE_PAYLOAD] = "payload",
};
static atomic64_t natflow_dpi_domain_lookups;
static atomic64_t natflow_dpi_domain_matches;
static atomic64_t natflow_dpi_dns_app_intents;
static atomic64_t natflow_dpi_packet_inspections[IP_CT_DIR_MAX];
static atomic64_t natflow_dpi_packet_matches[IP_CT_DIR_MAX];
static atomic64_t natflow_dpi_context_armed;
static atomic64_t natflow_dpi_context_cleared_match;
static atomic64_t natflow_dpi_context_cleared_budget;
static atomic64_t natflow_dpi_context_cleared_transport;
static atomic64_t natflow_dpi_context_cleared_app;
static atomic64_t natflow_dpi_context_cleared_no_candidate;
static atomic64_t natflow_dpi_context_cleared_acct_limit;
static atomic64_t natflow_dpi_context_aborted;
static atomic64_t natflow_dpi_proto_no_session;
static atomic64_t natflow_dpi_proto_app_exists;
static atomic64_t natflow_dpi_quic_events[NATFLOW_L7_QUIC_EV_COUNT];
static const char *const natflow_dpi_quic_names[NATFLOW_L7_QUIC_EV_COUNT] = {
	[NATFLOW_L7_QUIC_EV_CACHE_SAVED] = "cache_saved",
	[NATFLOW_L7_QUIC_EV_CACHE_HIT] = "cache_hit",
	[NATFLOW_L7_QUIC_EV_CACHE_MISS] = "cache_miss",
	[NATFLOW_L7_QUIC_EV_CRYPTO_GAP] = "crypto_gap",
	[NATFLOW_L7_QUIC_EV_CRYPTO_NOMEM] = "crypto_nomem",
	[NATFLOW_L7_QUIC_EV_CACHE_STORE_FAILED] = "cache_store_failed",
	[NATFLOW_L7_QUIC_EV_NON_INITIAL_STOP] = "non_initial_stop",
	[NATFLOW_L7_QUIC_EV_REASSEMBLED] = "reassembled",
	[NATFLOW_L7_QUIC_EV_NEED_MORE] = "need_more",
	[NATFLOW_L7_QUIC_EV_GAP_RECOVERED] = "gap_recovered",
	[NATFLOW_L7_QUIC_EV_GAP_SKIPPED] = "gap_skipped",
};

void natflow_dpi_quic_count(unsigned int events)
{
	BUILD_BUG_ON(NATFLOW_L7_QUIC_EV_COUNT > sizeof(events) * 8);
	if (READ_ONCE(natflow_dpi_state) != NATFLOW_DPI_STATE_ENABLED)
		return;
	while (events) {
		unsigned int bit = __ffs(events);

		if (bit >= NATFLOW_L7_QUIC_EV_COUNT)
			break;
		atomic64_inc(&natflow_dpi_quic_events[bit]);
		events &= events - 1;
	}
}


static bool natflow_dpi_commit_app(struct nf_conn *ct,
                                   const struct natflow_dpi_hit *app,
                                   unsigned int source, unsigned char direction);
static bool natflow_dpi_finish_locked(natflow_t *nf, enum natflow_dpi_end end);
static bool natflow_dpi_commit_app_locked(natflow_t *nf,
        const struct natflow_dpi_hit *app, bool *app_exists,
        bool *context_cleared);

static const char *natflow_dpi_state_name(unsigned int state)
{
	switch (state) {
	case NATFLOW_DPI_STATE_ENABLED:
		return "enabled";
	case NATFLOW_DPI_STATE_DISABLED:
	default:
		return "disabled";
	}
}

static void natflow_dpi_event_fill_tuple(struct natflow_dpi_event_hdr *hdr,
        const struct nf_conn *ct)
{
	const struct nf_conntrack_tuple *tuple;

	if (!ct)
		return;

	tuple = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	hdr->family = tuple->src.l3num;
	hdr->l4proto = tuple->dst.protonum;
	hdr->tuple_dir = IP_CT_DIR_ORIGINAL;

	switch (tuple->src.l3num) {
	case AF_INET:
		memcpy(hdr->sip, &tuple->src.u3.ip, sizeof(tuple->src.u3.ip));
		memcpy(hdr->dip, &tuple->dst.u3.ip, sizeof(tuple->dst.u3.ip));
		break;
	case AF_INET6:
		memcpy(hdr->sip, tuple->src.u3.ip6, sizeof(hdr->sip));
		memcpy(hdr->dip, tuple->dst.u3.ip6, sizeof(hdr->dip));
		break;
	default:
		break;
	}

	switch (tuple->dst.protonum) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
	case IPPROTO_UDPLITE:
	case IPPROTO_SCTP:
	case IPPROTO_DCCP:
		hdr->sport = ntohs(tuple->src.u.all);
		hdr->dport = ntohs(tuple->dst.u.all);
		break;
	default:
		break;
	}
}

static void natflow_dpi_event_queue(const struct nf_conn *ct,
                                    unsigned int reason, unsigned int generation,
                                    unsigned int app_id, unsigned int category_id,
                                    unsigned int rule_id,
                                    unsigned int flags, unsigned char direction)
{
	struct natflow_dpi_event_node *node;

	atomic64_inc(&natflow_dpi_matches);
	if (flags <= NATFLOW_DPI_EVENT_SOURCE_MAX)
		atomic64_inc(&natflow_dpi_source_matches[flags]);

	if (READ_ONCE(natflow_dpi_queue_readers) == 0 ||
	        READ_ONCE(natflow_dpi_queue_cache_limit) == 0) {
		atomic64_inc(&natflow_dpi_events_suppressed);
		return;
	}

	node = kzalloc(sizeof(*node), GFP_ATOMIC);
	if (!node) {
		atomic64_inc(&natflow_dpi_events_lost);
		return;
	}

	node->hdr.version = NATFLOW_DPI_EVENT_VERSION;
	node->hdr.header_len = sizeof(struct natflow_dpi_event_hdr);
	node->hdr.record_len = sizeof(struct natflow_dpi_event_hdr);
	node->hdr.reason = reason;
	node->hdr.generation = generation;
	node->hdr.app_id = app_id;
	node->hdr.category_id = category_id;
	node->hdr.rule_id = rule_id;
	node->hdr.flags = flags;
	node->hdr.evidence_dir = direction == NATFLOW_L7_DIR_REPLY ?
	                         IP_CT_DIR_REPLY : IP_CT_DIR_ORIGINAL;
	node->hdr.timestamp = NATFLOW_DPI_EVENT_TIMESTAMP_NOW;
	natflow_dpi_event_fill_tuple(&node->hdr, ct);

	spin_lock_bh(&natflow_dpi_event_lock);
	if (natflow_dpi_queue_readers == 0 ||
	        natflow_dpi_queue_cache_limit == 0) {
		spin_unlock_bh(&natflow_dpi_event_lock);
		kfree(node);
		atomic64_inc(&natflow_dpi_events_suppressed);
		return;
	}
	if (natflow_dpi_event_count >= natflow_dpi_queue_cache_limit) {
		spin_unlock_bh(&natflow_dpi_event_lock);
		kfree(node);
		atomic64_inc(&natflow_dpi_events_lost);
		return;
	}
	list_add_tail(&node->list, &natflow_dpi_event_list);
	natflow_dpi_event_count++;
	spin_unlock_bh(&natflow_dpi_event_lock);

	atomic64_inc(&natflow_dpi_events);
	if (flags <= NATFLOW_DPI_EVENT_SOURCE_MAX)
		atomic64_inc(&natflow_dpi_source_events[flags]);
	wake_up_interruptible(&natflow_dpi_wait);
}

static void natflow_dpi_event_purge_locked(struct list_head *free_list)
{
	list_splice_init(&natflow_dpi_event_list, free_list);
	natflow_dpi_event_count = 0;
}

static void natflow_dpi_event_free_list(struct list_head *free_list)
{
	struct natflow_dpi_event_node *node;
	struct natflow_dpi_event_node *tmp;

	list_for_each_entry_safe(node, tmp, free_list, list) {
		list_del(&node->list);
		kfree(node);
	}
}

static void natflow_dpi_event_purge(void)
{
	LIST_HEAD(free_list);

	spin_lock_bh(&natflow_dpi_event_lock);
	natflow_dpi_event_purge_locked(&free_list);
	spin_unlock_bh(&natflow_dpi_event_lock);

	natflow_dpi_event_free_list(&free_list);
}

static void natflow_dpi_counters_clear(void)
{
	int i;

	atomic64_set(&natflow_dpi_matches, 0);
	atomic64_set(&natflow_dpi_events, 0);
	atomic64_set(&natflow_dpi_events_suppressed, 0);
	atomic64_set(&natflow_dpi_events_lost, 0);
	atomic64_set(&natflow_dpi_domain_lookups, 0);
	atomic64_set(&natflow_dpi_domain_matches, 0);
	atomic64_set(&natflow_dpi_dns_app_intents, 0);
	atomic64_set(&natflow_dpi_packet_inspections[IP_CT_DIR_ORIGINAL], 0);
	atomic64_set(&natflow_dpi_packet_inspections[IP_CT_DIR_REPLY], 0);
	atomic64_set(&natflow_dpi_packet_matches[IP_CT_DIR_ORIGINAL], 0);
	atomic64_set(&natflow_dpi_packet_matches[IP_CT_DIR_REPLY], 0);
	atomic64_set(&natflow_dpi_context_armed, 0);
	atomic64_set(&natflow_dpi_context_cleared_match, 0);
	atomic64_set(&natflow_dpi_context_cleared_budget, 0);
	atomic64_set(&natflow_dpi_context_cleared_transport, 0);
	atomic64_set(&natflow_dpi_context_cleared_app, 0);
	atomic64_set(&natflow_dpi_context_cleared_no_candidate, 0);
	atomic64_set(&natflow_dpi_context_cleared_acct_limit, 0);
	atomic64_set(&natflow_dpi_context_aborted, 0);
	atomic64_set(&natflow_dpi_proto_no_session, 0);
	atomic64_set(&natflow_dpi_proto_app_exists, 0);
	for (i = 0; i < NATFLOW_L7_QUIC_EV_COUNT; i++)
		atomic64_set(&natflow_dpi_quic_events[i], 0);
	for (i = 0; i <= NATFLOW_DPI_EVENT_SOURCE_MAX; i++) {
		atomic64_set(&natflow_dpi_source_matches[i], 0);
		atomic64_set(&natflow_dpi_source_events[i], 0);
	}
}

static void natflow_dpi_events_clear(void)
{
	unsigned int state = READ_ONCE(natflow_dpi_state);

	/* Producers run from Netfilter hooks; drain them before resetting counters. */
	WRITE_ONCE(natflow_dpi_state, NATFLOW_DPI_STATE_CLEARING);
	synchronize_net();
	natflow_dpi_event_purge();
	natflow_dpi_counters_clear();
	WRITE_ONCE(natflow_dpi_state, state);
	wake_up_interruptible(&natflow_dpi_wait);
}

static void natflow_dpi_queue_cache_set(unsigned int cache_limit)
{
	LIST_HEAD(free_list);

	spin_lock_bh(&natflow_dpi_event_lock);
	WRITE_ONCE(natflow_dpi_queue_cache_limit, cache_limit);
	if (!cache_limit)
		natflow_dpi_event_purge_locked(&free_list);

	while (natflow_dpi_event_count > cache_limit) {
		struct natflow_dpi_event_node *node;

		node = list_first_entry(&natflow_dpi_event_list,
		                        struct natflow_dpi_event_node, list);
		list_del(&node->list);
		natflow_dpi_event_count--;
		list_add_tail(&node->list, &free_list);
	}
	spin_unlock_bh(&natflow_dpi_event_lock);

	natflow_dpi_event_free_list(&free_list);
	if (!cache_limit)
		wake_up_interruptible(&natflow_dpi_wait);
}

int natflow_dpi_consumer_enabled(void)
{
	return READ_ONCE(natflow_dpi_state) == NATFLOW_DPI_STATE_ENABLED &&
	       natflow_dpi_library_loaded();
}

bool natflow_dpi_should_abort(void)
{
	unsigned int state = READ_ONCE(natflow_dpi_state);

	/* events_clear pauses producers without ending pending flows. */
	return state != NATFLOW_DPI_STATE_CLEARING &&
	       (state == NATFLOW_DPI_STATE_DISABLED || !natflow_dpi_library_loaded());
}

static bool natflow_dpi_resolve(const struct natflow_dpi_ops *ops, u32 id,
                                struct natflow_dpi_hit *hit)
{
	const struct natflow_dpi_app_meta *app =
	    natflow_dpi_find(ops->apps, ops->app_count, id);
	if (!app)
		return false;

	hit->app_id = id;
	hit->category_id = app->category_id;
	hit->revision = ops->catalog_revision;
	return true;
}

static bool natflow_dpi_lookup_host(const struct natflow_dpi_ops *ops,
                                    const unsigned char *host, unsigned int len,
                                    unsigned int source, struct natflow_dpi_hit *hit)
{
	u32 id;

	atomic64_inc(&natflow_dpi_domain_lookups);
	id = ops->match_host(host, len);
	if (!id || !natflow_dpi_resolve(ops, id, hit))
		return false;
	if (source == NATFLOW_DPI_EVENT_SOURCE_DNS) {
		atomic64_inc(&natflow_dpi_dns_app_intents);
		return false;
	}
	if (source != NATFLOW_DPI_EVENT_SOURCE_HTTP &&
	        source != NATFLOW_DPI_EVENT_SOURCE_TLS &&
	        source != NATFLOW_DPI_EVENT_SOURCE_QUIC)
		return false;
	atomic64_inc(&natflow_dpi_domain_matches);
	return true;
}

static void natflow_dpi_record_miss_locked(natflow_t *nf, unsigned int source)
{
	if (!(nf->dpi_automaton & (NATFLOW_DPI_MISS_SOURCE << NATFLOW_DPI_MISS_SHIFT)))
		nf->dpi_automaton |= source << NATFLOW_DPI_MISS_SHIFT;
}

void natflow_dpi_classify_host_normalized(struct nf_conn *ct,
        const unsigned char *host, unsigned short host_len, unsigned int source)
{
	const struct natflow_dpi_ops *ops;
	struct natflow_dpi_hit hit;
	bool found;

	if (!ct || !host || host_len == 0 || host_len > NATFLOW_DPI_HOST_MAX_LEN)
		return;
	if (READ_ONCE(natflow_dpi_state) != NATFLOW_DPI_STATE_ENABLED)
		return;

	rcu_read_lock();
	ops = rcu_dereference(natflow_dpi_library);
	found = ops && natflow_dpi_lookup_host(ops, host, host_len, source, &hit);
	if (ops && !found && source >= NATFLOW_DPI_EVENT_SOURCE_HTTP &&
	        source <= NATFLOW_DPI_EVENT_SOURCE_QUIC) {
		natflow_t *nf = natflow_session_get(ct);

		/* No hostname or library pointer survives the lookup. */
		if (nf) {
			spin_lock_bh(&ct->lock);
			if (!(READ_ONCE(nf->status) & NF_FF_L7_DPI_PACKET_DONE))
				natflow_dpi_record_miss_locked(nf, source);
			spin_unlock_bh(&ct->lock);
		}
	}
	rcu_read_unlock();
	if (found)
		natflow_dpi_commit_app(ct, &hit, source, NATFLOW_L7_DIR_ORIGINAL);
}

void natflow_dpi_classify_host_flags(struct nf_conn *ct,
                                     const unsigned char *host,
                                     unsigned short host_len,
                                     unsigned int source,
                                     unsigned int host_flags)
{
	unsigned char normalized[NATFLOW_DPI_HOST_MAX_LEN + 1];
	int normalized_len;

	if (!ct || !host || host_len == 0)
		return;
	if (READ_ONCE(natflow_dpi_state) != NATFLOW_DPI_STATE_ENABLED)
		return;

	if (!host_flags && host_len > NATFLOW_DPI_HOST_MAX_LEN)
		return;
	normalized_len = natflow_l7_copy_host_tolower(normalized, host, host_len, host_flags);
	if (normalized_len <= 0)
		return;

	natflow_dpi_classify_host_normalized(ct, normalized,
	                                     normalized_len, source);
}

static bool natflow_dpi_commit_app(struct nf_conn *ct,
                                   const struct natflow_dpi_hit *app,
                                   unsigned int source,
                                   unsigned char direction)
{
	natflow_t *nf;
	bool committed;
	bool app_exists;
	bool context_cleared;

	if (!ct || !app || app->app_id == NATFLOW_DPI_APP_UNKNOWN || source == 0)
		return false;

	nf = natflow_session_get(ct);
	if (!nf) {
		atomic64_inc(&natflow_dpi_proto_no_session);
		return false;
	}

	spin_lock_bh(&ct->lock);
	committed = natflow_dpi_commit_app_locked(nf, app, &app_exists,
	            &context_cleared);
	spin_unlock_bh(&ct->lock);

	if (context_cleared)
		atomic64_inc(&natflow_dpi_context_cleared_app);
	if (app_exists) {
		atomic64_inc(&natflow_dpi_proto_app_exists);
		return false;
	}
	if (!committed)
		return false;

	natflow_dpi_event_queue(ct, NATFLOW_DPI_REASON_MATCHED,
	                        app->revision, app->app_id,
	                        app->category_id, 0, source, direction);
	return true;
}

static void *natflow_dpi_ctl_start(struct seq_file *m, loff_t *pos)
{
	return *pos == 0 ? SEQ_START_TOKEN : NULL;
}

static void *natflow_dpi_ctl_next(struct seq_file *m, void *v, loff_t *pos)
{
	(*pos)++;
	return NULL;
}

static void natflow_dpi_ctl_stop(struct seq_file *m, void *v)
{
}

static int natflow_dpi_ctl_show(struct seq_file *m, void *v)
{
	unsigned int i;

	mutex_lock(&natflow_dpi_lock);
	seq_printf(m,
	           "# Version: %s\n"
	           "# Usage:\n"
	           "#    enable=0|1\n"
	           "#    events_clear\n"
	           "#    unknown_min_bytes=N (0 stops and clears)\n"
	           "#    history_enable=0|1 history_capacity=N history_clear\n"
	           "# Event ABI:\n"
	           "#    version=%u header_len=%u\n"
	           "\n"
	           "state=%s\n"
	           "enable=%u\n"
	           "matches=%llu\n"
	           "events=%llu\n"
	           "events_suppressed=%llu\n"
	           "events_lost=%llu\n"
	           "domain_lookups=%llu\n"
	           "domain_matches=%llu\n"
	           "dns_app_intents=%llu\n"
	           "packet_inspect_original=%llu\n"
	           "packet_inspect_reply=%llu\n"
	           "packet_match_original=%llu\n"
	           "packet_match_reply=%llu\n"
	           "context_armed=%llu\n"
	           "context_cleared_match=%llu\n"
	           "context_cleared_budget=%llu\n"
	           "context_cleared_transport=%llu\n"
	           "context_cleared_app=%llu\n"
	           "context_cleared_no_candidate=%llu\n"
	           "context_cleared_acct_limit=%llu\n"
	           "context_aborted=%llu\n"
	           "proto_no_session=%llu\n"
	           "proto_app_exists=%llu\n",
	           NATFLOW_VERSION,
	           NATFLOW_DPI_EVENT_VERSION,
	           (unsigned int)sizeof(struct natflow_dpi_event_hdr),
	           natflow_dpi_state_name(natflow_dpi_state),
	           natflow_dpi_state == NATFLOW_DPI_STATE_ENABLED,
	           (unsigned long long)atomic64_read(&natflow_dpi_matches),
	           (unsigned long long)atomic64_read(&natflow_dpi_events),
	           (unsigned long long)atomic64_read(&natflow_dpi_events_suppressed),
	           (unsigned long long)atomic64_read(&natflow_dpi_events_lost),
	           (unsigned long long)atomic64_read(&natflow_dpi_domain_lookups),
	           (unsigned long long)atomic64_read(&natflow_dpi_domain_matches),
	           (unsigned long long)atomic64_read(&natflow_dpi_dns_app_intents),
	           (unsigned long long)atomic64_read(&natflow_dpi_packet_inspections[IP_CT_DIR_ORIGINAL]),
	           (unsigned long long)atomic64_read(&natflow_dpi_packet_inspections[IP_CT_DIR_REPLY]),
	           (unsigned long long)atomic64_read(&natflow_dpi_packet_matches[IP_CT_DIR_ORIGINAL]),
	           (unsigned long long)atomic64_read(&natflow_dpi_packet_matches[IP_CT_DIR_REPLY]),
	           (unsigned long long)atomic64_read(&natflow_dpi_context_armed),
	           (unsigned long long)atomic64_read(&natflow_dpi_context_cleared_match),
	           (unsigned long long)atomic64_read(&natflow_dpi_context_cleared_budget),
	           (unsigned long long)atomic64_read(&natflow_dpi_context_cleared_transport),
	           (unsigned long long)atomic64_read(&natflow_dpi_context_cleared_app),
	           (unsigned long long)atomic64_read(&natflow_dpi_context_cleared_no_candidate),
	           (unsigned long long)atomic64_read(&natflow_dpi_context_cleared_acct_limit),
	           (unsigned long long)atomic64_read(&natflow_dpi_context_aborted),
	           (unsigned long long)atomic64_read(&natflow_dpi_proto_no_session),
	           (unsigned long long)atomic64_read(&natflow_dpi_proto_app_exists));
	for (i = 0; i < NATFLOW_L7_QUIC_EV_COUNT; i++)
		seq_printf(m, "quic_%s=%llu\n", natflow_dpi_quic_names[i],
		           (unsigned long long)atomic64_read(&natflow_dpi_quic_events[i]));
	natflow_dpi_provider_show(m);
	for (i = NATFLOW_DPI_EVENT_SOURCE_HTTP; i <= NATFLOW_DPI_EVENT_SOURCE_MAX; i++) {
		seq_printf(m, "matches_%s=%llu\nevents_%s=%llu\n",
		           natflow_dpi_source_names[i],
		           (unsigned long long)atomic64_read(&natflow_dpi_source_matches[i]),
		           natflow_dpi_source_names[i],
		           (unsigned long long)atomic64_read(&natflow_dpi_source_events[i]));
	}
	mutex_unlock(&natflow_dpi_lock);
	natflow_ct_final_show(m);
	natflow_history_show(m);
	natflow_unknown_show(m);
	return 0;
}

static const struct seq_operations natflow_dpi_ctl_seq_ops = {
	.start = natflow_dpi_ctl_start,
	.next  = natflow_dpi_ctl_next,
	.stop  = natflow_dpi_ctl_stop,
	.show  = natflow_dpi_ctl_show,
};

static int natflow_dpi_ctl_open(struct inode *inode, struct file *file)
{
	struct seq_file *m;
	struct natflow_ctl_seq *ctl;
	int ret = natflow_ctl_seq_open(file, &natflow_dpi_ctl_seq_ops);

	if (ret)
		return ret;
	m = file->private_data;
	ctl = m->private;
	BUILD_BUG_ON(NATFLOW_DPI_CTL_MAX_LINE > sizeof(ctl->input.data));
	ctl->input.limit = NATFLOW_DPI_CTL_MAX_LINE;
	return 0;
}

static int natflow_dpi_ctl_release(struct inode *inode, struct file *file)
{
	return natflow_ctl_seq_release(inode, file);
}

static int natflow_dpi_ctl_apply_line(struct file *file, char *data)
{
	int err = 0;

	if (!strncmp(data, "history_", sizeof("history_") - 1))
		return natflow_history_control(data);
	if (!strncmp(data, "unknown_min_bytes=", sizeof("unknown_min_bytes=") - 1))
		return natflow_unknown_control(data + sizeof("unknown_min_bytes=") - 1);

	mutex_lock(&natflow_dpi_lock);
	if (strcmp(data, "enable=1") == 0 || strcmp(data, "enable") == 0) {
		WRITE_ONCE(natflow_dpi_state, NATFLOW_DPI_STATE_ENABLED);
	} else if (strcmp(data, "enable=0") == 0 || strcmp(data, "disable") == 0) {
		WRITE_ONCE(natflow_dpi_state, NATFLOW_DPI_STATE_DISABLED);
		wake_up_interruptible(&natflow_dpi_wait);
	} else if (strcmp(data, "events_clear") == 0) {
		natflow_dpi_events_clear();
	} else {
		err = -EINVAL;
	}

	mutex_unlock(&natflow_dpi_lock);
	return err;
}

static ssize_t natflow_dpi_ctl_write(struct file *file, const char __user *buf,
                                     size_t buf_len, loff_t *offset)
{
	return natflow_ctl_seq_write(file, buf, buf_len, offset, natflow_dpi_ctl_apply_line);
}
static const struct file_operations natflow_dpi_ctl_fops = {
	.owner = THIS_MODULE,
	.open = natflow_dpi_ctl_open,
	.release = natflow_dpi_ctl_release,
	.read = seq_read,
	.write = natflow_dpi_ctl_write,
	.llseek = seq_lseek,
};

static int natflow_dpi_queue_open(struct inode *inode, struct file *file)
{
	LIST_HEAD(free_list);

	spin_lock_bh(&natflow_dpi_event_lock);
	if (natflow_dpi_queue_readers != 0) {
		spin_unlock_bh(&natflow_dpi_event_lock);
		return -EBUSY;
	}
	WRITE_ONCE(natflow_dpi_queue_readers, 1);
	WRITE_ONCE(natflow_dpi_queue_cache_limit, 0);
	natflow_dpi_queue_input.len = 0;
	natflow_dpi_event_purge_locked(&free_list);
	spin_unlock_bh(&natflow_dpi_event_lock);

	natflow_dpi_event_free_list(&free_list);
	file->f_mode &= ~(FMODE_LSEEK | FMODE_PREAD | FMODE_PWRITE);
	return 0;
}

static int natflow_dpi_queue_release(struct inode *inode, struct file *file)
{
	LIST_HEAD(free_list);

	spin_lock_bh(&natflow_dpi_event_lock);
	WRITE_ONCE(natflow_dpi_queue_readers, 0);
	WRITE_ONCE(natflow_dpi_queue_cache_limit, 0);
	natflow_dpi_queue_input.len = 0;
	natflow_dpi_event_purge_locked(&free_list);
	spin_unlock_bh(&natflow_dpi_event_lock);

	natflow_dpi_event_free_list(&free_list);
	wake_up_interruptible(&natflow_dpi_wait);
	return 0;
}

static ssize_t natflow_dpi_queue_read(struct file *file, char __user *buf,
                                      size_t count, loff_t *ppos)
{
	struct natflow_dpi_event_node *node;
	size_t copied = 0;

	if (count < sizeof(struct natflow_dpi_event_hdr))
		return -EINVAL;

	while (count - copied >= sizeof(struct natflow_dpi_event_hdr)) {
		spin_lock_bh(&natflow_dpi_event_lock);
		if (list_empty(&natflow_dpi_event_list)) {
			spin_unlock_bh(&natflow_dpi_event_lock);
			break;
		}

		node = list_first_entry(&natflow_dpi_event_list,
		                        struct natflow_dpi_event_node, list);
		list_del(&node->list);
		natflow_dpi_event_count--;
		spin_unlock_bh(&natflow_dpi_event_lock);

		if (copy_to_user(buf + copied, &node->hdr, sizeof(node->hdr)) != 0) {
			kfree(node);
			return copied > 0 ? (ssize_t)copied : -EFAULT;
		}
		copied += sizeof(node->hdr);
		kfree(node);
	}
	return copied;
}

static int natflow_dpi_queue_write_apply(struct file *file, char *data)
{
	return natflow_queue_cache_apply(data, natflow_dpi_queue_cache_set);
}

static ssize_t natflow_dpi_queue_write(struct file *file, const char __user *buf,
                                       size_t buf_len, loff_t *offset)
{
	return natflow_ctl_write(&natflow_dpi_queue_input, file, buf, buf_len, offset,
	                         natflow_dpi_queue_write_apply);
}

static unsigned int natflow_dpi_queue_poll(struct file *file, poll_table *wait)
{
	unsigned int mask = 0;

	poll_wait(file, &natflow_dpi_wait, wait);
	spin_lock_bh(&natflow_dpi_event_lock);
	if (!list_empty(&natflow_dpi_event_list))
		mask = POLLIN | POLLRDNORM;
	spin_unlock_bh(&natflow_dpi_event_lock);
	return mask;
}

static const struct file_operations natflow_dpi_queue_fops = {
	.owner = THIS_MODULE,
	.open = natflow_dpi_queue_open,
	.release = natflow_dpi_queue_release,
	.read = natflow_dpi_queue_read,
	.write = natflow_dpi_queue_write,
	.poll = natflow_dpi_queue_poll,
	.llseek = natflow_no_llseek,
};

#define NATFLOW_DPI_DNS_INSPECT_MAX (2 + 12 + NATFLOW_L7_DNS_QNAME_WIRE_MAX + 4)
#define NATFLOW_DPI_PAYLOAD_BYTE_BUDGET \
	(NATFLOW_DPI_DIRECTION_PACKET_BUDGET * NATFLOW_DPI_PAYLOAD_INSPECT_MAX)

static int natflow_dpi_direction_index(unsigned char direction)
{
	if (direction == NATFLOW_L7_DIR_ORIGINAL)
		return NF_FF_DIR_ORIGINAL;
	if (direction == NATFLOW_L7_DIR_REPLY)
		return NF_FF_DIR_REPLY;
	return -EINVAL;
}

static bool natflow_dpi_finish_locked(natflow_t *nf, enum natflow_dpi_end end)
{
	u32 clear = NF_FF_DPI_USE;
	bool active;

	if (!nf)
		return false;

	if (READ_ONCE(nf->status) & NF_FF_L7_DPI_PACKET_DONE)
		return false;
	active = (READ_ONCE(nf->status) & NF_FF_DPI_USE) != 0;
	/* Both DPI consumers share one result and one waiting window.
	 * URL logging and Host ACL retain their own completion bit.
	 */
	if (!end)
		clear |= NF_FF_QUIC_DIAG_MASK;
	nf->status = (nf->status & ~clear) |
	             NF_FF_L7_DPI_PACKET_DONE | NF_FF_L7_DPI_DOMAIN_DONE;
	nf->dpi_byte_count[NF_FF_DIR_ORIGINAL] = 0;
	nf->dpi_byte_count[NF_FF_DIR_REPLY] = 0;
	nf->dpi_packet_count[NF_FF_DIR_ORIGINAL] = 0;
	nf->dpi_packet_count[NF_FF_DIR_REPLY] = 0;
	/* A match discards diagnostics, a miss keeps its evidence only. */
	nf->dpi_automaton = end ? (nf->dpi_automaton & NATFLOW_DPI_MISS_MASK) |
	                    ((u32)end << NATFLOW_DPI_END_SHIFT) : 0;
	return active;
}

static bool natflow_dpi_commit_app_locked(natflow_t *nf,
        const struct natflow_dpi_hit *app, bool *app_exists,
        bool *context_cleared)
{
	bool committed = false;

	*app_exists = false;
	*context_cleared = false;
	if (!nf || !app || app->app_id == NATFLOW_DPI_APP_UNKNOWN)
		return false;

	if (READ_ONCE(nf->app_id) != NATFLOW_DPI_APP_UNKNOWN) {
		*app_exists = true;
	} else if (READ_ONCE(nf->status) & NF_FF_L7_DPI_PACKET_DONE) {
		/* A concurrent host lookup may have started before expiry. */
		return false;
	} else if (cmpxchg(&nf->app_id, NATFLOW_DPI_APP_UNKNOWN, app->app_id) ==
	           NATFLOW_DPI_APP_UNKNOWN) {
		committed = true;
	} else {
		*app_exists = true;
	}
	if (committed || *app_exists)
		*context_cleared = natflow_dpi_finish_locked(nf, NATFLOW_DPI_END_NONE);
	return committed;
}

void natflow_dpi_packet_context_abort(struct nf_conn *ct)
{
	natflow_t *nf;
	bool active;

	if (!ct)
		return;
	nf = natflow_session_get(ct);
	if (!nf)
		return;

	spin_lock_bh(&ct->lock);
	active = natflow_dpi_finish_locked(nf, NATFLOW_DPI_END_ABORTED);
	spin_unlock_bh(&ct->lock);
	if (active)
		atomic64_inc(&natflow_dpi_context_aborted);
}

static bool natflow_dpi_packet_direction_valid(unsigned char direction)
{
	return direction == NATFLOW_L7_DIR_ORIGINAL ||
	       direction == NATFLOW_L7_DIR_REPLY;
}

static bool natflow_dpi_l4_supported(unsigned char l4proto)
{
	return l4proto == IPPROTO_TCP || l4proto == IPPROTO_UDP;
}

/* The library owns the encoding. The core owns all limits and publication
 * under ct->lock. At most four inspected prefixes per direction are charged.
 */
static enum natflow_dpi_context_result natflow_dpi_context_observe(
    natflow_t *nf, int dir, u16 state, unsigned int payload_len, unsigned int inspected)
{
	if (!state)
		return NATFLOW_DPI_CONTEXT_EMPTY;
	nf->dpi_automaton = (nf->dpi_automaton & NATFLOW_DPI_MISS_MASK) | state;

	/* Count all payloads toward the flow limit, even after one direction
	 * stops inspecting. Eligible evidence on the last packet ran above.
	 */
	if (payload_len > 0) {
		nf->dpi_packet_count[dir]++;
		if (nf->dpi_packet_count[NF_FF_DIR_ORIGINAL] +
		        nf->dpi_packet_count[NF_FF_DIR_REPLY] >= NATFLOW_DPI_FLOW_PACKET_BUDGET)
			return NATFLOW_DPI_CONTEXT_EXHAUSTED;
	}

	nf->dpi_byte_count[dir] += min_t(unsigned int, inspected, NATFLOW_DPI_PAYLOAD_INSPECT_MAX);

	if (!(READ_ONCE(nf->status) & NF_FF_L7_USE))
		simple_set_bit(NF_FF_L7_USE_BIT, &nf->status);
	if (!(READ_ONCE(nf->status) & NF_FF_DPI_USE)) {
		simple_set_bit(NF_FF_DPI_USE_BIT, &nf->status);
		atomic64_inc(&natflow_dpi_context_armed);
	}
	return NATFLOW_DPI_CONTEXT_WAIT;
}

static bool natflow_dpi_packet_is_terminal(
    const struct natflow_l7_packet_view *view)
{
	if (!view || view->l4proto != IPPROTO_TCP || !view->l4)
		return false;
	return TCPH(view->l4)->fin || TCPH(view->l4)->rst;
}

static bool natflow_dpi_conntrack_packet_limit_exceeded(const struct nf_conn *ct)
{
	struct nf_conn_acct *acct;
	struct nf_conn_counter *counter;
	u64 original_packets;
	u64 reply_packets;

	if (!ct)
		return false;
	acct = nf_conn_acct_find(ct);
	if (!acct)
		return false;

	counter = acct->counter;
	original_packets = atomic64_read(
	                       &counter[IP_CT_DIR_ORIGINAL].packets);
	reply_packets = atomic64_read(&counter[IP_CT_DIR_REPLY].packets);
	if (original_packets > NATFLOW_DPI_CONNTRACK_PACKET_LIMIT ||
	        reply_packets > NATFLOW_DPI_CONNTRACK_PACKET_LIMIT)
		return true;
	return original_packets + reply_packets >
	       NATFLOW_DPI_CONNTRACK_PACKET_LIMIT;
}

static noinline int natflow_dpi_classify_dns_query(const struct natflow_dpi_ops *ops,
        const unsigned char *payload, unsigned int payload_len,
        unsigned char l4proto, bool classify_domain)
{
	struct natflow_l7_feature feature;
	int ret;

	if (payload_len == 0)
		return 0;
	ret = natflow_l7_dns_parse(payload, payload_len, l4proto, &feature);
	if (ret <= 0)
		return ret;

	if (classify_domain && (feature.flags & NATFLOW_L7_FEATURE_HOST)) {
		struct natflow_dpi_hit intent;

		natflow_dpi_lookup_host(ops, feature.host, feature.host_len,
		                        NATFLOW_DPI_EVENT_SOURCE_DNS, &intent);
	}
	return 1;
}

unsigned int natflow_dpi_consume_local_dns_query(
    const struct natflow_l7_packet_view *view)
{
	const struct natflow_dpi_ops *ops;
	struct natflow_dpi_hit hit;
	bool matched = false;
	unsigned int consumer_mask;
	unsigned int inspect_len;
	int parse_ret;

	if (!view || !view->ct || !view->l4)
		return 0;
	if (!natflow_dpi_consumer_enabled() ||
	        view->direction != NATFLOW_L7_DIR_ORIGINAL ||
	        natflow_l7_packet_server_port(view) != __constant_htons(53) ||
	        (view->l4proto != IPPROTO_TCP && view->l4proto != IPPROTO_UDP))
		return 0;
	consumer_mask = view->consumer_mask & NATFLOW_L7_CONSUMER_DPI;
	if (!consumer_mask)
		return 0;

	if (view->l4proto == IPPROTO_TCP &&
	        (TCPH(view->l4)->fin || TCPH(view->l4)->rst))
		return consumer_mask;
	if (view->payload_len == 0)
		return view->l4proto == IPPROTO_UDP ?
		       consumer_mask : 0;

	inspect_len = view->payload_len > NATFLOW_DPI_DNS_INSPECT_MAX ?
	              NATFLOW_DPI_DNS_INSPECT_MAX : view->payload_len;
	if (inspect_len > view->payload_linear_len)
		inspect_len = view->payload_linear_len;
	if (inspect_len == 0 || !view->payload)
		return view->l4proto == IPPROTO_UDP ?
		       consumer_mask : 0;

	rcu_read_lock();
	ops = rcu_dereference(natflow_dpi_library);
	if (!ops) {
		rcu_read_unlock();
		return consumer_mask;
	}
	parse_ret = natflow_dpi_classify_dns_query(ops, view->payload,
	            inspect_len, view->l4proto,
	            (consumer_mask & NATFLOW_L7_CONSUMER_DPI_DOMAIN) != 0);
	if (consumer_mask & NATFLOW_L7_CONSUMER_DPI_PACKET)
		atomic64_inc(&natflow_dpi_packet_inspections[IP_CT_DIR_ORIGINAL]);
	if (parse_ret > 0 && (consumer_mask & NATFLOW_L7_CONSUMER_DPI_PACKET))
		matched = natflow_dpi_resolve(ops, NATFLOW_DPI_APP_DNS, &hit);
	rcu_read_unlock();
	if (matched && natflow_dpi_commit_app(view->ct, &hit, NATFLOW_DPI_EVENT_SOURCE_DNS,
	                                      NATFLOW_L7_DIR_ORIGINAL))
		atomic64_inc(&natflow_dpi_packet_matches[IP_CT_DIR_ORIGINAL]);
	if (parse_ret > 0)
		return consumer_mask;

	/* UDP is a complete DNS message; TCP can provide more request bytes. */
	return view->l4proto == IPPROTO_UDP ? consumer_mask : 0;
}

static bool natflow_dpi_dns_candidate(unsigned char l4proto,
                                      unsigned char direction, __be16 server_port)
{
	return natflow_dpi_l4_supported(l4proto) &&
	       natflow_dpi_packet_direction_valid(direction) &&
	       server_port == __constant_htons(53);
}

unsigned int natflow_dpi_packet_view_pull_len(unsigned int consumer_mask,
        unsigned char l4proto, unsigned char direction, __be16 server_port,
        unsigned int payload_len)
{
	const struct natflow_dpi_ops *ops;
	unsigned int inspect_max = 0;

	if (payload_len == 0)
		return 0;
	if (!natflow_dpi_l4_supported(l4proto) ||
	        !natflow_dpi_packet_direction_valid(direction))
		return 0;

	if (natflow_dpi_dns_candidate(l4proto, direction, server_port) &&
	        (((consumer_mask & NATFLOW_L7_CONSUMER_DPI_DOMAIN) &&
	          direction == NATFLOW_L7_DIR_ORIGINAL) ||
	         (consumer_mask & NATFLOW_L7_CONSUMER_DPI_PACKET)))
		return payload_len > NATFLOW_DPI_DNS_INSPECT_MAX ?
		       NATFLOW_DPI_DNS_INSPECT_MAX : payload_len;

	if (!(consumer_mask & NATFLOW_L7_CONSUMER_DPI_PACKET))
		return 0;

	rcu_read_lock();
	ops = rcu_dereference(natflow_dpi_library);
	if (ops)
		inspect_max = ops->pull_len(l4proto, payload_len);
	rcu_read_unlock();
	return min_t(unsigned int, min(inspect_max, payload_len), NATFLOW_DPI_INSPECT_LIMIT);
}

unsigned int natflow_dpi_consume_packet_view(
    const struct natflow_l7_packet_view *view, unsigned int consumer_mask)
{
	const struct natflow_dpi_ops *ops;
	struct natflow_dpi_packet packet = {};
	struct natflow_dpi_result result = {};
	struct natflow_dpi_hit hit = {};
	natflow_t *nf;
	unsigned int done_mask = 0;
	enum natflow_dpi_context_result context_result;
	bool eligible;
	bool app_committed = false;
	bool app_exists = false;
	bool context_cleared = false;
	int dir;

	if (!view || !view->ct || !view->l4)
		return 0;
	if (READ_ONCE(natflow_dpi_state) != NATFLOW_DPI_STATE_ENABLED)
		return 0;

	consumer_mask &= view->consumer_mask & NATFLOW_L7_CONSUMER_DPI;
	if (view->direction != NATFLOW_L7_DIR_ORIGINAL)
		consumer_mask &= ~NATFLOW_L7_CONSUMER_DPI_DOMAIN;
	if (!(consumer_mask & NATFLOW_L7_CONSUMER_DPI_PACKET))
		return 0;
	if (!natflow_dpi_packet_direction_valid(view->direction))
		return 0;
	dir = natflow_dpi_direction_index(view->direction);
	if (dir < 0)
		return 0;

	if (!natflow_dpi_l4_supported(view->l4proto))
		return 0;
	nf = natflow_session_get(view->ct);

	if (!nf) {
		atomic64_inc(&natflow_dpi_proto_no_session);
		done_mask |= NATFLOW_L7_CONSUMER_DPI_PACKET;
		return done_mask;
	}

	rcu_read_lock();
	spin_lock_bh(&view->ct->lock);
	/* Another CPU may have finished while this packet was being prepared. */
	if (READ_ONCE(nf->status) & NF_FF_L7_DPI_PACKET_DONE) {
		done_mask |= NATFLOW_L7_CONSUMER_DPI_PACKET;
		goto out_unlock;
	}
	if (READ_ONCE(nf->app_id) != 0) {
		if (natflow_dpi_finish_locked(nf, NATFLOW_DPI_END_NONE))
			atomic64_inc(&natflow_dpi_context_cleared_app);
		done_mask |= NATFLOW_L7_CONSUMER_DPI_PACKET;
		goto out_unlock;
	}
	/* QUIC finishes its host consumer before packet dispatch. Use the
	 * original view mask here, under the existing packet lock. */
	if ((view->quic_diag || (view->flags & NATFLOW_L7_PACKET_F_NO_SNI)) &&
	        (view->consumer_mask & NATFLOW_L7_CONSUMER_DPI_DOMAIN) &&
	        view->direction == NATFLOW_L7_DIR_ORIGINAL) {
		/* A later non-Initial datagram must not erase a partial hello. */
		u32 diag = (u32)view->quic_diag << NF_FF_QUIC_DIAG_SHIFT;

		BUILD_BUG_ON(NATFLOW_L7_QUIC_INCOMPLETE > (NF_FF_QUIC_DIAG_MASK >> NF_FF_QUIC_DIAG_SHIFT));
		if (diag > (nf->status & NF_FF_QUIC_DIAG_MASK))
			nf->status = (nf->status & ~NF_FF_QUIC_DIAG_MASK) | diag;
		if (view->flags & NATFLOW_L7_PACKET_F_NO_SNI)
			nf->dpi_automaton |= NATFLOW_DPI_MISS_NO_SNI << NATFLOW_DPI_MISS_SHIFT;
	}
	if (natflow_dpi_packet_is_terminal(view)) {
		if (natflow_dpi_finish_locked(nf, NATFLOW_DPI_END_TRANSPORT))
			atomic64_inc(&natflow_dpi_context_cleared_transport);
		done_mask |= NATFLOW_L7_CONSUMER_DPI_PACKET;
		goto out_unlock;
	}

	if (natflow_dpi_conntrack_packet_limit_exceeded(view->ct)) {
		if (natflow_dpi_finish_locked(nf, NATFLOW_DPI_END_ACCT_LIMIT))
			atomic64_inc(&natflow_dpi_context_cleared_acct_limit);
		done_mask |= NATFLOW_L7_CONSUMER_DPI_PACKET;
		goto out_unlock;
	}

	ops = rcu_dereference(natflow_dpi_library);
	if (!ops) {
		if (natflow_dpi_finish_locked(nf, NATFLOW_DPI_END_ABORTED))
			atomic64_inc(&natflow_dpi_context_aborted);
		done_mask |= NATFLOW_L7_CONSUMER_DPI_PACKET;
		goto out_unlock;
	}
	packet.state = (u16)nf->dpi_automaton;
	packet.client_port = natflow_l7_packet_client_port(view);
	packet.server_port = natflow_l7_packet_server_port(view);
	packet.direction = view->direction;
	packet.l4proto = view->l4proto;
	packet.payload_len = view->payload_len;
	eligible = nf->dpi_packet_count[dir] < NATFLOW_DPI_DIRECTION_PACKET_BUDGET &&
	           nf->dpi_byte_count[dir] < NATFLOW_DPI_PAYLOAD_BYTE_BUDGET;
	if (eligible && view->payload && view->payload_len) {
		packet.inspect_len = min_t(unsigned int, NATFLOW_DPI_INSPECT_LIMIT,
		                           min_t(unsigned int, view->payload_linear_len, view->payload_len));
		if (packet.inspect_len) {
			packet.payload = view->payload;
			atomic64_inc(&natflow_dpi_packet_inspections[dir]);
		}
	}
	if (eligible && !(packet.state & NATFLOW_DPI_AUTOMATON_CLAIMED) &&
	        packet.server_port == __constant_htons(53)) {
		unsigned int len = min_t(unsigned int, packet.inspect_len, NATFLOW_DPI_DNS_INSPECT_MAX);
		int ret;

		done_mask |= consumer_mask & NATFLOW_L7_CONSUMER_DPI_DOMAIN;
		if (packet.direction == NATFLOW_L7_DIR_ORIGINAL)
			ret = natflow_dpi_classify_dns_query(ops, packet.payload, len, packet.l4proto,
			                                     consumer_mask & NATFLOW_L7_CONSUMER_DPI_DOMAIN);
		else
			ret = len ? natflow_l7_dns_response_parse(packet.payload, len, packet.l4proto) : 0;
		if (ret > 0) {
			result.app_id = NATFLOW_DPI_APP_DNS;
			result.source = NATFLOW_DPI_EVENT_SOURCE_DNS;
		}
	}
	if (!result.app_id)
		ops->match_packet(&packet, &result);
	if (result.app_id && result.source && result.source <= NATFLOW_DPI_EVENT_SOURCE_MAX &&
	        natflow_dpi_resolve(ops, result.app_id, &hit)) {
		atomic64_inc(&natflow_dpi_packet_matches[dir]);
		app_committed = natflow_dpi_commit_app_locked(nf, &hit, &app_exists, &context_cleared);
		if (context_cleared)
			atomic64_inc(&natflow_dpi_context_cleared_match);
		done_mask |= NATFLOW_L7_CONSUMER_DPI_PACKET;
		goto out_unlock;
	}

	if (!result.app_id && result.source == NATFLOW_DPI_EVENT_SOURCE_HTTP &&
	        packet.direction == NATFLOW_L7_DIR_ORIGINAL && packet.l4proto == IPPROTO_TCP)
		natflow_dpi_record_miss_locked(nf, result.source);

	context_result = natflow_dpi_context_observe(nf, dir, result.state,
	                 packet.payload_len, packet.inspect_len);
	if (context_result != NATFLOW_DPI_CONTEXT_WAIT) {
		if (natflow_dpi_finish_locked(nf, context_result == NATFLOW_DPI_CONTEXT_EXHAUSTED ?
		                              NATFLOW_DPI_END_BUDGET : NATFLOW_DPI_END_NO_CANDIDATE)) {
			if (context_result == NATFLOW_DPI_CONTEXT_EXHAUSTED)
				atomic64_inc(&natflow_dpi_context_cleared_budget);
			else
				atomic64_inc(&natflow_dpi_context_cleared_no_candidate);
		}
		done_mask |= NATFLOW_L7_CONSUMER_DPI_PACKET;
	}

out_unlock:
	spin_unlock_bh(&view->ct->lock);
	rcu_read_unlock();
	if (app_exists)
		atomic64_inc(&natflow_dpi_proto_app_exists);
	if (app_committed)
		natflow_dpi_event_queue(view->ct, NATFLOW_DPI_REASON_MATCHED,
		                        hit.revision, hit.app_id, hit.category_id,
		                        0, result.source, view->direction);
	return done_mask;
}

static int natflow_dpi_ctl_device_init(void)
{
	int ret;
	dev_t devno;

	if (natflow_dpi_ctl_major > 0) {
		devno = MKDEV(natflow_dpi_ctl_major, natflow_dpi_ctl_minor);
		ret = register_chrdev_region(devno, 1, natflow_dpi_ctl_dev_name);
	} else {
		ret = alloc_chrdev_region(&devno, natflow_dpi_ctl_minor, 1, natflow_dpi_ctl_dev_name);
	}
	if (ret < 0)
		return ret;

	natflow_dpi_ctl_major = MAJOR(devno);
	natflow_dpi_ctl_minor = MINOR(devno);
	NATFLOW_println("natflow_dpi_ctl_major=%d, natflow_dpi_ctl_minor=%d",
	                natflow_dpi_ctl_major, natflow_dpi_ctl_minor);

	cdev_init(&natflow_dpi_ctl_cdev, &natflow_dpi_ctl_fops);
	natflow_dpi_ctl_cdev.owner = THIS_MODULE;
	ret = cdev_add(&natflow_dpi_ctl_cdev, devno, 1);
	if (ret)
		goto cdev_add_failed;

	natflow_dpi_ctl_class = natflow_class_create("natflow_dpi_ctl_class");
	if (IS_ERR(natflow_dpi_ctl_class)) {
		ret = PTR_ERR(natflow_dpi_ctl_class);
		NATFLOW_println("failed to create DPI ctl class, error=%d", ret);
		goto class_create_failed;
	}

	natflow_dpi_ctl_dev = device_create(natflow_dpi_ctl_class, NULL, devno,
	                                    NULL, natflow_dpi_ctl_dev_name);
	if (IS_ERR(natflow_dpi_ctl_dev)) {
		ret = PTR_ERR(natflow_dpi_ctl_dev);
		NATFLOW_println("failed to create DPI ctl device, error=%d", ret);
		goto device_create_failed;
	}

	return 0;

device_create_failed:
	class_destroy(natflow_dpi_ctl_class);
class_create_failed:
	cdev_del(&natflow_dpi_ctl_cdev);
cdev_add_failed:
	unregister_chrdev_region(devno, 1);
	return ret;
}

static void natflow_dpi_ctl_device_exit(void)
{
	dev_t devno = MKDEV(natflow_dpi_ctl_major, natflow_dpi_ctl_minor);

	device_destroy(natflow_dpi_ctl_class, devno);
	class_destroy(natflow_dpi_ctl_class);
	cdev_del(&natflow_dpi_ctl_cdev);
	unregister_chrdev_region(devno, 1);
}

static int natflow_dpi_queue_device_init(void)
{
	int ret;
	dev_t devno;

	if (natflow_dpi_queue_major > 0) {
		devno = MKDEV(natflow_dpi_queue_major, natflow_dpi_queue_minor);
		ret = register_chrdev_region(devno, 1, natflow_dpi_queue_dev_name);
	} else {
		ret = alloc_chrdev_region(&devno, natflow_dpi_queue_minor, 1, natflow_dpi_queue_dev_name);
	}
	if (ret < 0)
		return ret;

	natflow_dpi_queue_major = MAJOR(devno);
	natflow_dpi_queue_minor = MINOR(devno);
	NATFLOW_println("natflow_dpi_queue_major=%d, natflow_dpi_queue_minor=%d",
	                natflow_dpi_queue_major, natflow_dpi_queue_minor);

	cdev_init(&natflow_dpi_queue_cdev, &natflow_dpi_queue_fops);
	natflow_dpi_queue_cdev.owner = THIS_MODULE;
	ret = cdev_add(&natflow_dpi_queue_cdev, devno, 1);
	if (ret)
		goto cdev_add_failed;

	natflow_dpi_queue_class = natflow_class_create("natflow_dpi_queue_class");
	if (IS_ERR(natflow_dpi_queue_class)) {
		ret = PTR_ERR(natflow_dpi_queue_class);
		NATFLOW_println("failed to create DPI queue class, error=%d", ret);
		goto class_create_failed;
	}

	natflow_dpi_queue_dev = device_create(natflow_dpi_queue_class, NULL, devno,
	                                      NULL, natflow_dpi_queue_dev_name);
	if (IS_ERR(natflow_dpi_queue_dev)) {
		ret = PTR_ERR(natflow_dpi_queue_dev);
		NATFLOW_println("failed to create DPI queue device, error=%d", ret);
		goto device_create_failed;
	}

	return 0;

device_create_failed:
	class_destroy(natflow_dpi_queue_class);
class_create_failed:
	cdev_del(&natflow_dpi_queue_cdev);
cdev_add_failed:
	unregister_chrdev_region(devno, 1);
	return ret;
}

static void natflow_dpi_queue_device_exit(void)
{
	dev_t devno = MKDEV(natflow_dpi_queue_major, natflow_dpi_queue_minor);

	device_destroy(natflow_dpi_queue_class, devno);
	class_destroy(natflow_dpi_queue_class);
	cdev_del(&natflow_dpi_queue_cdev);
	unregister_chrdev_region(devno, 1);
}

int natflow_dpi_init(void)
{
	int ret;

	BUILD_BUG_ON(sizeof(struct natflow_dpi_event_hdr) !=
	             NATFLOW_DPI_EVENT_HEADER_LEN);
	BUILD_BUG_ON(ARRAY_SIZE(natflow_dpi_source_names) !=
	             NATFLOW_DPI_EVENT_SOURCE_MAX + 1);

	init_waitqueue_head(&natflow_dpi_wait);
	natflow_ctl_input_init(&natflow_dpi_queue_input);
	natflow_dpi_counters_clear();
	WRITE_ONCE(natflow_dpi_queue_readers, 0);
	WRITE_ONCE(natflow_dpi_queue_cache_limit, 0);
	WRITE_ONCE(natflow_dpi_state, NATFLOW_DPI_STATE_DISABLED);

	ret = natflow_dpi_ctl_device_init();
	if (ret != 0)
		return ret;

	ret = natflow_dpi_queue_device_init();
	if (ret != 0)
		goto queue_device_init_failed;

	ret = natflow_dpi_provider_init();
	if (ret) {
		natflow_dpi_queue_device_exit();
		goto queue_device_init_failed;
	}
	return 0;

queue_device_init_failed:
	natflow_dpi_ctl_device_exit();
	return ret;
}

void natflow_dpi_exit(void)
{
	mutex_lock(&natflow_dpi_lock);
	WRITE_ONCE(natflow_dpi_state, NATFLOW_DPI_STATE_DISABLED);
	WRITE_ONCE(natflow_dpi_queue_readers, 0);
	WRITE_ONCE(natflow_dpi_queue_cache_limit, 0);
	mutex_unlock(&natflow_dpi_lock);

	wake_up_interruptible(&natflow_dpi_wait);
	natflow_dpi_provider_exit();
	natflow_dpi_queue_device_exit();
	natflow_dpi_ctl_device_exit();
	natflow_dpi_event_purge();
}
