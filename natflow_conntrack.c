/*
 * Author: Chen Minqiang <ptpt52@gmail.com>
 *  Date : Wed, 27 Jun 2018 22:13:17 +0800
 */
#include <linux/ctype.h>
#include <linux/capability.h>
#include <linux/cdev.h>
#include <linux/fs.h>
#include <linux/seq_file.h>
#include <linux/device.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_arp.h>
#include <linux/init.h>
#include <linux/ip.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/netdevice.h>
#include <linux/inetdevice.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/spinlock.h>
#include <linux/seqlock.h>
#include <linux/netdevice.h>
#include <linux/bitops.h>
#include <linux/timer.h>
#include <linux/vmalloc.h>
#include <linux/highmem.h>
#include <linux/netfilter.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_helper.h>
#include <net/netfilter/nf_conntrack_extend.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <net/ipv6.h>
#include "natflow.h"
#include "natflow_control.h"
#include "natflow_common.h"
#include "natflow_conntrack.h"
#include "natflow_history.h"
#include "natflow_unknown.h"
#include "natflow_dpi.h"
#include "natflow_path.h"

static const int number_of_devices = 1;

struct conntrackinfo {
	struct list_head list;
	unsigned int len;
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L
	unsigned char data[];
#else
	unsigned char data[0];
#endif
};
#define CONNTRACKINFO_MEMSIZE ALIGN(sizeof(struct conntrackinfo), 4096)
#define CONNTRACKINFO_DATALEN (CONNTRACKINFO_MEMSIZE - sizeof(struct conntrackinfo))
#define CONNTRACKINFO_LINE_MAX 448
#define CONNTRACKINFO_DPI_EXTRA sizeof("expired=1 dpi_end=no_candidate dpi_miss=http dpi_reason=no_evidence " \
                                       "dpi_quic=unsupported_version " \
                                       "user_ip=ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255 upload_dir=0 " \
                                       "app_id=4294967295 category_id=4294967295 dpi_state=untracked ")

enum conntrackinfo_mode {
	CONNTRACKINFO_PLAIN,
	CONNTRACKINFO_DPI,
	CONNTRACKINFO_USAGE,
};

struct conntrackinfo_user {
	struct natflow_ctl_input input;
	struct mutex lock;
	struct list_head head;
	unsigned int next_bucket;
	unsigned int count;
	unsigned int status;
	enum conntrackinfo_mode mode;
};

static int conntrackinfo_kickall_match(struct nf_conn *ct, void *data)
{
	(void)data;

	return !(READ_ONCE(ct->status) & (IPS_NATFLOW_USER | IPS_NATCAP_PEER));
}

static void conntrackinfo_iterate_cleanup_net(struct net *net,
        int (*iter)(struct nf_conn *ct, void *data), void *data)
{
#if NATFLOW_NF_CT_ITERATE_CLEANUP_USES_ITER_DATA
	struct nf_ct_iter_data iter_data = {
		.net = net,
		.data = data,
	};

	nf_ct_iterate_cleanup_net(iter, &iter_data);
#elif NATFLOW_HAVE_NF_CT_ITERATE_CLEANUP_NET
	nf_ct_iterate_cleanup_net(net, iter, data, 0, 0);
#elif NATFLOW_NF_CT_ITERATE_CLEANUP_HAS_REPORT
	nf_ct_iterate_cleanup(net, iter, data, 0, 0);
#else
	nf_ct_iterate_cleanup(net, iter, data);
#endif
}

static int conntrackinfo_apply_line(struct file *file, char *data)
{
	int err = 0;

	if (strncmp(data, "dpi=", 4) == 0) {
		struct conntrackinfo_user *user = file->private_data;
		enum conntrackinfo_mode mode;

		if (!strcmp(data, "dpi=0"))
			mode = CONNTRACKINFO_PLAIN;
		else if (!strcmp(data, "dpi=1"))
			mode = CONNTRACKINFO_DPI;
		else if (!strcmp(data, "dpi=usage"))
			mode = CONNTRACKINFO_USAGE;
		else
			return -EINVAL;
#ifndef CONFIG_NATFLOW_DPI
		if (mode != CONNTRACKINFO_PLAIN)
			return -EOPNOTSUPP;
#endif
		/* Never mix two formats in a partially consumed scan. */
		mutex_lock(&user->lock);
		if (mode != user->mode &&
		        (user->status || user->next_bucket || !list_empty(&user->head)))
			err = -EBUSY;
		else
			user->mode = mode;
		mutex_unlock(&user->lock);
		return err;
	}

	if (strcmp(data, "kickall") == 0) {
		if (!ns_capable(init_net.user_ns, CAP_NET_ADMIN))
			return -EPERM;

#ifdef CONFIG_NATFLOW_PATH
		err = natflow_path_kickall_begin();
		if (err)
			return err;
#endif
		conntrackinfo_iterate_cleanup_net(&init_net, conntrackinfo_kickall_match, NULL);
#ifdef CONFIG_NATFLOW_PATH
		natflow_path_kickall_end();
#endif
		return 0;
	}

	NATFLOW_println("ignoring line: [%s]", data);
	return 0;
}


static ssize_t conntrackinfo_write(struct file *file, const char __user *buf, size_t buf_len, loff_t *offset)
{
	struct conntrackinfo_user *user = file->private_data;

	return natflow_ctl_write(&user->input, file, buf, buf_len, offset, conntrackinfo_apply_line);
}

static const char *const sctp_conntrack_names[] = {
	"NONE",
	"CLOSED",
	"COOKIE_WAIT",
	"COOKIE_ECHOED",
	"ESTABLISHED",
	"SHUTDOWN_SENT",
	"SHUTDOWN_RECD",
	"SHUTDOWN_ACK_SENT",
	"HEARTBEAT_SENT",
	"HEARTBEAT_ACKED",
};

#if !NATFLOW_DCCP_STATES_ARE_LOCAL
static const char * const dccp_state_names[] = {
	[CT_DCCP_NONE]          = "NONE",
	[CT_DCCP_REQUEST]       = "REQUEST",
	[CT_DCCP_RESPOND]       = "RESPOND",
	[CT_DCCP_PARTOPEN]      = "PARTOPEN",
	[CT_DCCP_OPEN]          = "OPEN",
	[CT_DCCP_CLOSEREQ]      = "CLOSEREQ",
	[CT_DCCP_CLOSING]       = "CLOSING",
	[CT_DCCP_TIMEWAIT]      = "TIMEWAIT",
	[CT_DCCP_IGNORE]        = "IGNORE",
	[CT_DCCP_INVALID]       = "INVALID",
};
#endif

static const char *const tcp_conntrack_names[] = {
	"NONE",
	"SYN_SENT",
	"SYN_RECV",
	"ESTABLISHED",
	"FIN_WAIT",
	"CLOSE_WAIT",
	"LAST_ACK",
	"TIME_WAIT",
	"CLOSE",
	"SYN_SENT2",
};

static const char *conntrack_state_name(const char *const *names, unsigned int count, unsigned int state)
{
	if (state < count && names[state])
		return names[state];

	return "UNKNOWN";
}

static const char* l3proto_name(u16 proto)
{
	switch (proto) {
	case AF_INET:
		return "ipv4";
	case AF_INET6:
		return "ipv6";
	}

	return "unknown";
}

static const char* l4proto_name(u16 proto)
{
	switch (proto) {
	case IPPROTO_ICMP:
		return "icmp";
	case IPPROTO_TCP:
		return "tcp";
	case IPPROTO_UDP:
		return "udp";
	case IPPROTO_DCCP:
		return "dccp";
	case IPPROTO_GRE:
		return "gre";
	case IPPROTO_SCTP:
		return "sctp";
	case IPPROTO_UDPLITE:
		return "udplite";
	case IPPROTO_ICMPV6:
		return "icmpv6";
	}

	return "unknown";
}


#ifdef CONFIG_NATFLOW_DPI
const char * const natflow_flow_states[] = {
	[NATFLOW_FLOW_UNTRACKED] = "untracked",
	[NATFLOW_FLOW_MATCHED] = "matched",
	[NATFLOW_FLOW_UNKNOWN] = "unknown",
	[NATFLOW_FLOW_PENDING] = "pending",
};

static enum natflow_flow_state natflow_flow_state(unsigned int app_id, unsigned int status)
{
	if (app_id)
		return NATFLOW_FLOW_MATCHED;
	if (status & NF_FF_L7_DPI_PACKET_DONE)
		return NATFLOW_FLOW_UNKNOWN;
	if (status & NF_FF_DPI_USE)
		return NATFLOW_FLOW_PENDING;
	return NATFLOW_FLOW_UNTRACKED;
}

/* In-flight packets may still finish classification after hash removal. */
static enum natflow_flow_state natflow_ct_dpi_state(struct nf_conn *ct, struct natflow_final_flow *flow)
{
	const natflow_t *nf = natflow_session_get_safe(ct);
	unsigned int status;

	if (!nf) {
		flow->app_id = NATFLOW_DPI_APP_UNKNOWN;
		return NATFLOW_FLOW_UNTRACKED;
	}
	spin_lock_bh(&ct->lock);
	flow->app_id = nf->app_id;
	flow->host_miss = (u8)(nf->dpi_automaton >> NATFLOW_DPI_MISS_SHIFT);
	flow->end = (u8)(nf->dpi_automaton >> NATFLOW_DPI_END_SHIFT);
	status = READ_ONCE(nf->status);
	flow->quic_diag = (status & NF_FF_QUIC_DIAG_MASK) >> NF_FF_QUIC_DIAG_SHIFT;
	spin_unlock_bh(&ct->lock);
	return natflow_flow_state(flow->app_id, status);
}

static bool natflow_ct_business(const struct nf_conn *ct)
{
	u8 proto = ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.protonum;

	return net_eq(nf_ct_net(ct), &init_net) &&
	       !(READ_ONCE(ct->status) & (IPS_NATFLOW_USER | IPS_NATCAP_PEER)) &&
	       (proto == IPPROTO_TCP || proto == IPPROTO_UDP);
}

/* A dying fakeuser still has its original address while the master chain
 * owns it. Never revive it or look up a replacement user by address.
 */
static bool natflow_ct_user(const struct nf_conn *ct, struct natflow_final_flow *flow)
{
	const struct nf_conn *user = READ_ONCE(ct->master);
	const struct nf_conntrack_tuple *tuple;

	if (user && !(READ_ONCE(user->status) & IPS_NATFLOW_USER))
		user = READ_ONCE(user->master);
	if (!user || !(READ_ONCE(user->status) & IPS_NATFLOW_USER))
		return false;

	tuple = &user->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	flow->family = tuple->src.l3num;
	if (flow->family == AF_INET)
		flow->user_ip.ip = tuple->src.u3.ip;
	else if (flow->family == AF_INET6)
		flow->user_ip.in6 = tuple->src.u3.in6;
	else
		return false;
	return true;
}

static bool natflow_ct_user_source(const struct natflow_final_flow *flow,
                                   const struct nf_conntrack_tuple *tuple)
{
	if (tuple->src.l3num != flow->family)
		return false;
	if (flow->family == AF_INET)
		return flow->user_ip.ip == tuple->src.u3.ip;
	return ipv6_addr_equal(&flow->user_ip.in6, &tuple->src.u3.in6);
}

/* Both the listing and unlink accounting must attribute DNAT the same way. */
static int natflow_ct_upload_dir(const struct nf_conn *ct, const struct natflow_final_flow *flow)
{
	bool orig = natflow_ct_user_source(flow, &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple);
	bool reply = natflow_ct_user_source(flow, &ct->tuplehash[IP_CT_DIR_REPLY].tuple);

	if (orig == reply)
		return -EINVAL;
	return orig ? IP_CT_DIR_ORIGINAL : IP_CT_DIR_REPLY;
}

static unsigned int conntrackinfo_print_dpi(char *buf, struct nf_conn *ct)
{
	struct natflow_final_flow flow;
	unsigned int len = 0;
	int upload = -EINVAL;

	flow.state = natflow_ct_dpi_state(ct, &flow);
	if (flow.state == NATFLOW_FLOW_UNKNOWN)
		len = sprintf(buf, "dpi_end=%s dpi_miss=%s dpi_reason=%s%s ",
		              natflow_unknown_end(flow.end), natflow_unknown_miss(flow.host_miss),
		              natflow_unknown_reason(flow.end, flow.host_miss),
		              natflow_unknown_quic(flow.end, flow.host_miss, flow.quic_diag));
	if (natflow_ct_business(ct) && natflow_ct_user(ct, &flow)) {
		upload = natflow_ct_upload_dir(ct, &flow);
		if (flow.family == AF_INET)
			len += sprintf(buf + len, "user_ip=%pI4 ", &flow.user_ip.ip);
		else
			len += sprintf(buf + len, "user_ip=%pI6c ", &flow.user_ip.in6);
	} else {
		len += sprintf(buf + len, "user_ip=- ");
	}
	return len + sprintf(buf + len, "upload_dir=%c app_id=%u category_id=%u dpi_state=%s ",
	                     upload < 0 ? '-' : '0' + upload, flow.app_id,
	                     natflow_dpi_category_by_id(flow.app_id), natflow_flow_states[flow.state]);
}
#endif

#if defined(CONFIG_NATFLOW_DPI) && defined(NF_CT_UNLINK_API_VERSION) && NF_CT_UNLINK_API_VERSION == 1
static const struct nf_ct_unlink_api *natflow_unlink_api;
static const char *natflow_final_status = "unsupported";
static atomic64_t natflow_final_count[ARRAY_SIZE(natflow_flow_states)];
static atomic64_t natflow_final_no_user, natflow_final_no_acct, natflow_final_bad_direction;
static atomic64_t natflow_final_upload_packets, natflow_final_upload_bytes;
static atomic64_t natflow_final_download_packets, natflow_final_download_bytes;

static void natflow_final_account(const struct natflow_final_flow *flow)
{
	atomic64_inc(&natflow_final_count[flow->state]);
	atomic64_add(flow->upload_packets, &natflow_final_upload_packets);
	atomic64_add(flow->upload_bytes, &natflow_final_upload_bytes);
	atomic64_add(flow->download_packets, &natflow_final_download_packets);
	atomic64_add(flow->download_bytes, &natflow_final_download_bytes);
	natflow_history_account(flow);
}

/* Both tuples are unlinked. The table reference still pins ct and its
 * masters. Sample each counter once, with no catch-up at the last put.
 */
static void natflow_ct_unlink(struct nf_conn *ct)
{
	const struct nf_conn_acct *acct;
	struct natflow_final_flow flow = {};
	int upload;

	if (!natflow_ct_business(ct))
		return;
	flow.state = natflow_ct_dpi_state(ct, &flow);
	if (flow.state == NATFLOW_FLOW_UNTRACKED)
		return;
	if (!natflow_ct_user(ct, &flow)) {
		atomic64_inc(&natflow_final_no_user);
		return;
	}
	upload = natflow_ct_upload_dir(ct, &flow);
	if (upload < 0) {
		atomic64_inc(&natflow_final_bad_direction);
		return;
	}
	acct = nf_conn_acct_find(ct);
	if (!acct) {
		atomic64_inc(&natflow_final_no_acct);
		return;
	}
	flow.upload_packets = atomic64_read(&acct->counter[upload].packets);
	flow.upload_bytes = atomic64_read(&acct->counter[upload].bytes);
	flow.download_packets = atomic64_read(&acct->counter[!upload].packets);
	flow.download_bytes = atomic64_read(&acct->counter[!upload].bytes);
	natflow_final_account(&flow);
	if (flow.state == NATFLOW_FLOW_UNKNOWN)
		natflow_unknown_account(&ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple, &flow, upload);
}

static void natflow_ct_unlink_init(void)
{
	const struct nf_ct_unlink_api *api = symbol_get(nf_ct_unlink_api);

	if (!api)
		return;
	if (api->version != NF_CT_UNLINK_API_VERSION || !api->register_cb || !api->unregister_cb)
		goto put_api;
	if (api->register_cb(natflow_ct_unlink)) {
		natflow_final_status = "busy";
		goto put_api;
	}
	natflow_unlink_api = api;
	natflow_final_status = "ready";
	natflow_history_init();
	natflow_unknown_init();
	return;
put_api:
	symbol_put(nf_ct_unlink_api);
}

static void natflow_ct_unlink_exit(void)
{
	if (natflow_unlink_api) {
		natflow_unlink_api->unregister_cb(natflow_ct_unlink);
		natflow_unknown_exit();
		natflow_history_exit();
		symbol_put(nf_ct_unlink_api);
	}
}

void natflow_ct_final_show(struct seq_file *m)
{
	unsigned int i;

	seq_printf(m, "ct_final=%s\n", natflow_final_status);
	if (!natflow_unlink_api)
		return;
	for (i = NATFLOW_FLOW_MATCHED; i < ARRAY_SIZE(natflow_flow_states); i++)
		seq_printf(m, "ct_final_%s=%llu\n", natflow_flow_states[i],
		           (unsigned long long)atomic64_read(&natflow_final_count[i]));
	seq_printf(m, "ct_final_no_user=%llu\nct_final_bad_direction=%llu\nct_final_no_acct=%llu\n"
	           "ct_final_upload_packets=%llu\nct_final_upload_bytes=%llu\n"
	           "ct_final_download_packets=%llu\nct_final_download_bytes=%llu\n",
	           (unsigned long long)atomic64_read(&natflow_final_no_user),
	           (unsigned long long)atomic64_read(&natflow_final_bad_direction),
	           (unsigned long long)atomic64_read(&natflow_final_no_acct),
	           (unsigned long long)atomic64_read(&natflow_final_upload_packets),
	           (unsigned long long)atomic64_read(&natflow_final_upload_bytes),
	           (unsigned long long)atomic64_read(&natflow_final_download_packets),
	           (unsigned long long)atomic64_read(&natflow_final_download_bytes));
}
#else
static inline void natflow_ct_unlink_init(void) {}
static inline void natflow_ct_unlink_exit(void) {}

void natflow_ct_final_show(struct seq_file *m)
{
	seq_puts(m, "ct_final=unsupported\n");
}
#endif

/* read one and clear one */
static ssize_t conntrackinfo_read(struct file *file, char __user *buf,
                                  size_t count, loff_t *ppos)
{
	unsigned long end_time = jiffies + msecs_to_jiffies(100);
	ssize_t ret;
	struct conntrackinfo *ct_i = NULL;
	struct conntrackinfo_user *user = file->private_data;

	if (!user)
		return -EBADF;
	if (!count)
		return 0;

	ret = mutex_lock_interruptible(&user->lock);
	if (ret != 0)
		return -EAGAIN;
	if (user->status == 0 && list_empty(&user->head)) {
		unsigned int i;
		struct nf_conntrack_tuple_hash *h;
		struct natflow_ct_scan scan;
		struct hlist_nulls_node *n;
		struct nf_conn *ct;
		const struct nf_conntrack_l4proto *l4proto;
		const struct nf_conntrack_tuple *tuple;
		struct nf_conn_acct *acct;
		struct nf_conn_counter *counter;
		unsigned int line_max = CONNTRACKINFO_LINE_MAX;

		if (user->mode != CONNTRACKINFO_PLAIN)
			line_max += CONNTRACKINFO_DPI_EXTRA;
		user->status = 1;
		rcu_read_lock();

		natflow_ct_scan_init(&scan);
		for (i = user->next_bucket; i < scan.size; i++) {
			hlist_nulls_for_each_entry_rcu(h, n, natflow_ct_scan_bucket(&scan, i), hnnode) {
				bool expired = false;

				ct = natflow_ct_scan_get_entry(h, user->mode == CONNTRACKINFO_USAGE ? &expired : NULL);
				if (!ct)
					continue;
#ifdef CONFIG_NATFLOW_DPI
				if (expired && !natflow_ct_business(ct)) {
					nf_ct_put(ct);
					continue;
				}
#endif
				if ((IPS_NATFLOW_USER & ct->status) || (IPS_NATCAP_PEER & ct->status)) {
					nf_ct_put(ct);
					continue;
				}

				if (!ct_i || ct_i->len + line_max > CONNTRACKINFO_DATALEN) {
					ct_i = kmalloc(CONNTRACKINFO_MEMSIZE, GFP_ATOMIC);
					if (!ct_i) {
						nf_ct_put(ct);
						user->next_bucket = i;
						user->status = 0;
						rcu_read_unlock();
						ret = -ENOMEM;
						goto out;
					}
					INIT_LIST_HEAD(&ct_i->list);
					ct_i->len = 0;
					list_add_tail(&ct_i->list, &user->head);
					user->count++;
				}

#if NATFLOW_NF_CT_L4PROTO_FIND_TAKES_L4NUM
				l4proto = nf_ct_l4proto_find(nf_ct_protonum(ct));
#elif NATFLOW_NF_CT_L4PROTO_FIND_TAKES_L4NUM_COMPAT
				l4proto = __nf_ct_l4proto_find(nf_ct_protonum(ct));
#else
				l4proto = __nf_ct_l4proto_find(nf_ct_l3num(ct), nf_ct_protonum(ct));
#endif

				ct_i->len += sprintf(ct_i->data + ct_i->len, "%-8s %u %-8s %u ",
				                     l3proto_name(nf_ct_l3num(ct)), nf_ct_l3num(ct),
				                     l4proto_name(l4proto->l4proto), nf_ct_protonum(ct));
				ct_i->len += sprintf(ct_i->data + ct_i->len, "%ld ", nf_ct_expires(ct) / HZ);

				acct = nf_conn_acct_find(ct);

				tuple = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
				switch (l4proto->l4proto) {
				case IPPROTO_ICMP:
					switch (tuple->src.l3num) {
					case NFPROTO_IPV4:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI4 dst=%pI4 ",
						                     &tuple->src.u3.ip, &tuple->dst.u3.ip);
						break;
					case NFPROTO_IPV6:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI6 dst=%pI6 ",
						                     tuple->src.u3.ip6, tuple->dst.u3.ip6);
						break;
					default:
						break;
					}
					ct_i->len += sprintf(ct_i->data + ct_i->len, "type=%u code=%u id=%u ",
					                     tuple->dst.u.icmp.type,
					                     tuple->dst.u.icmp.code,
					                     ntohs(tuple->src.u.icmp.id));
					break;
				case IPPROTO_TCP:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "%s ",
					                     conntrack_state_name(tcp_conntrack_names,
					                             ARRAY_SIZE(tcp_conntrack_names),
					                             ct->proto.tcp.state));
					switch (tuple->src.l3num) {
					case NFPROTO_IPV4:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI4 dst=%pI4 ",
						                     &tuple->src.u3.ip, &tuple->dst.u3.ip);
						break;
					case NFPROTO_IPV6:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI6 dst=%pI6 ",
						                     tuple->src.u3.ip6, tuple->dst.u3.ip6);
						break;
					default:
						break;
					}
					ct_i->len += sprintf(ct_i->data + ct_i->len, "sport=%hu dport=%hu ",
					                     ntohs(tuple->src.u.tcp.port),
					                     ntohs(tuple->dst.u.tcp.port));
					break;
				case IPPROTO_UDPLITE:
				case IPPROTO_UDP:
					switch (tuple->src.l3num) {
					case NFPROTO_IPV4:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI4 dst=%pI4 ",
						                     &tuple->src.u3.ip, &tuple->dst.u3.ip);
						break;
					case NFPROTO_IPV6:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI6 dst=%pI6 ",
						                     tuple->src.u3.ip6, tuple->dst.u3.ip6);
						break;
					default:
						break;
					}
					ct_i->len += sprintf(ct_i->data + ct_i->len, "sport=%hu dport=%hu ",
					                     ntohs(tuple->src.u.udp.port),
					                     ntohs(tuple->dst.u.udp.port));
					break;
#if !NATFLOW_DCCP_STATES_ARE_LOCAL
				case IPPROTO_DCCP:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "%s ",
					                     conntrack_state_name(dccp_state_names,
					                             ARRAY_SIZE(dccp_state_names),
					                             ct->proto.dccp.state));
					switch (tuple->src.l3num) {
					case NFPROTO_IPV4:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI4 dst=%pI4 ",
						                     &tuple->src.u3.ip, &tuple->dst.u3.ip);
						break;
					case NFPROTO_IPV6:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI6 dst=%pI6 ",
						                     tuple->src.u3.ip6, tuple->dst.u3.ip6);
						break;
					default:
						break;
					}
					ct_i->len += sprintf(ct_i->data + ct_i->len, "sport=%hu dport=%hu ",
					                     ntohs(tuple->src.u.dccp.port),
					                     ntohs(tuple->dst.u.dccp.port));
					break;
#endif
				case IPPROTO_SCTP:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "%s ",
					                     conntrack_state_name(sctp_conntrack_names,
					                             ARRAY_SIZE(sctp_conntrack_names),
					                             ct->proto.sctp.state));
					switch (tuple->src.l3num) {
					case NFPROTO_IPV4:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI4 dst=%pI4 ",
						                     &tuple->src.u3.ip, &tuple->dst.u3.ip);
						break;
					case NFPROTO_IPV6:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI6 dst=%pI6 ",
						                     tuple->src.u3.ip6, tuple->dst.u3.ip6);
						break;
					default:
						break;
					}
					ct_i->len += sprintf(ct_i->data + ct_i->len, "sport=%hu dport=%hu ",
					                     ntohs(tuple->src.u.sctp.port),
					                     ntohs(tuple->dst.u.sctp.port));
					break;
				case IPPROTO_ICMPV6:
					switch (tuple->src.l3num) {
					case NFPROTO_IPV4:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI4 dst=%pI4 ",
						                     &tuple->src.u3.ip, &tuple->dst.u3.ip);
						break;
					case NFPROTO_IPV6:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI6 dst=%pI6 ",
						                     tuple->src.u3.ip6, tuple->dst.u3.ip6);
						break;
					default:
						break;
					}
					ct_i->len += sprintf(ct_i->data + ct_i->len, "type=%u code=%u id=%u ",
					                     tuple->dst.u.icmp.type,
					                     tuple->dst.u.icmp.code,
					                     ntohs(tuple->src.u.icmp.id));
					break;
				case IPPROTO_GRE:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "timeout=%u, stream_timeout=%u ",
					                     (ct->proto.gre.timeout / HZ),
					                     (ct->proto.gre.stream_timeout / HZ));
					switch (tuple->src.l3num) {
					case NFPROTO_IPV4:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI4 dst=%pI4 ",
						                     &tuple->src.u3.ip, &tuple->dst.u3.ip);
						break;
					case NFPROTO_IPV6:
						ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI6 dst=%pI6 ",
						                     tuple->src.u3.ip6, tuple->dst.u3.ip6);
						break;
					default:
						break;
					}
					ct_i->len += sprintf(ct_i->data + ct_i->len, "srckey=0x%x dstkey=0x%x ",
					                     ntohs(tuple->src.u.gre.key),
					                     ntohs(tuple->dst.u.gre.key));
					break;
				default:
					break;
				}
				if (acct) {
					counter = acct->counter;
					ct_i->len += sprintf(ct_i->data + ct_i->len, "packets=%llu bytes=%llu ",
					                     (unsigned long long)atomic64_read(&counter[IP_CT_DIR_ORIGINAL].packets),
					                     (unsigned long long)atomic64_read(&counter[IP_CT_DIR_ORIGINAL].bytes));
				}

				if (!(test_bit(IPS_SEEN_REPLY_BIT, &ct->status)))
					ct_i->len += sprintf(ct_i->data + ct_i->len, "[UNREPLIED] ");

				tuple = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;
				switch (tuple->src.l3num) {
				case NFPROTO_IPV4:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI4 dst=%pI4 ",
					                     &tuple->src.u3.ip, &tuple->dst.u3.ip);
					break;
				case NFPROTO_IPV6:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "src=%pI6 dst=%pI6 ",
					                     tuple->src.u3.ip6, tuple->dst.u3.ip6);
					break;
				default:
					break;
				}
				switch (l4proto->l4proto) {
				case IPPROTO_ICMP:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "type=%u code=%u id=%u ",
					                     tuple->dst.u.icmp.type,
					                     tuple->dst.u.icmp.code,
					                     ntohs(tuple->src.u.icmp.id));
					break;
				case IPPROTO_TCP:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "sport=%hu dport=%hu ",
					                     ntohs(tuple->src.u.tcp.port),
					                     ntohs(tuple->dst.u.tcp.port));
					break;
				case IPPROTO_UDPLITE:
				case IPPROTO_UDP:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "sport=%hu dport=%hu ",
					                     ntohs(tuple->src.u.udp.port),
					                     ntohs(tuple->dst.u.udp.port));
					break;
#if !NATFLOW_DCCP_STATES_ARE_LOCAL
				case IPPROTO_DCCP:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "sport=%hu dport=%hu ",
					                     ntohs(tuple->src.u.dccp.port),
					                     ntohs(tuple->dst.u.dccp.port));
					break;
#endif
				case IPPROTO_SCTP:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "sport=%hu dport=%hu ",
					                     ntohs(tuple->src.u.sctp.port),
					                     ntohs(tuple->dst.u.sctp.port));
					break;
				case IPPROTO_ICMPV6:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "type=%u code=%u id=%u ",
					                     tuple->dst.u.icmp.type,
					                     tuple->dst.u.icmp.code,
					                     ntohs(tuple->src.u.icmp.id));
					break;
				case IPPROTO_GRE:
					ct_i->len += sprintf(ct_i->data + ct_i->len, "srckey=0x%x dstkey=0x%x ",
					                     ntohs(tuple->src.u.gre.key),
					                     ntohs(tuple->dst.u.gre.key));
					break;
				default:
					break;
				}
				if (acct) {
					counter = acct->counter;
					ct_i->len += sprintf(ct_i->data + ct_i->len, "packets=%llu bytes=%llu ",
					                     (unsigned long long)atomic64_read(&counter[IP_CT_DIR_REPLY].packets),
					                     (unsigned long long)atomic64_read(&counter[IP_CT_DIR_REPLY].bytes));
				}

				if (test_bit(IPS_ASSURED_BIT, &ct->status))
					ct_i->len += sprintf(ct_i->data + ct_i->len, "[ASSURED] ");

#ifdef CONFIG_NF_CONNTRACK_MARK
				ct_i->len += sprintf(ct_i->data + ct_i->len, "mark=%u ", ct->mark);
#endif

#ifdef CONFIG_NATFLOW_DPI
				if (expired)
					ct_i->len += sprintf(ct_i->data + ct_i->len, "expired=1 ");
				if (user->mode != CONNTRACKINFO_PLAIN)
					ct_i->len += conntrackinfo_print_dpi(ct_i->data + ct_i->len, ct);
#endif
				ct_i->len += sprintf(ct_i->data + ct_i->len, "use=%u\n", REFCOUNT_read(&ct->ct_general.use));

				nf_ct_put(ct);
			}

			/* limit memory usage: 256 x 4096 = 1Mbytes */
			if ((time_after(jiffies, end_time) || user->count >= 256) && i + 1 < scan.size) {
				user->next_bucket = i + 1;
				user->status = 0;
				break;
			}
		}

		rcu_read_unlock();
	}

	ct_i = list_first_entry_or_null(&user->head, struct conntrackinfo, list);
	if (ct_i) {
		if (ct_i->len > count) {
			if (copy_to_user(buf, ct_i->data, count)) {
				ret = -EFAULT;
				goto out;
			}
			ct_i->len -= count;
			memmove(ct_i->data, ct_i->data + count, ct_i->len);
			ret = count;
		} else {
			if (copy_to_user(buf, ct_i->data, ct_i->len)) {
				ret = -EFAULT;
				goto out;
			}
			ret = ct_i->len;
			list_del(&ct_i->list);
			kfree(ct_i);
			user->count--;
		}
	} else if (user->status == 0) {
		ret = -EAGAIN;
	} else {
		user->next_bucket = 0;
		user->status = 0;
		ret = 0;
	}

out:
	mutex_unlock(&user->lock);

	return ret;
}

static int conntrackinfo_open(struct inode *inode, struct file *file)
{
	struct conntrackinfo_user *user;

	user = kmalloc(sizeof(struct conntrackinfo_user), GFP_KERNEL);
	if (!user)
		return -ENOMEM;

	/* Set nonseekable. */
	file->f_mode &= ~(FMODE_LSEEK | FMODE_PREAD | FMODE_PWRITE);

	natflow_ctl_input_init(&user->input);
	mutex_init(&user->lock);
	user->next_bucket = 0;
	user->count = 0;
	user->status = 0;
	user->mode = CONNTRACKINFO_PLAIN;
	INIT_LIST_HEAD(&user->head);

	file->private_data = user;
	return 0;
}

static int conntrackinfo_release(struct inode *inode, struct file *file)
{
	struct conntrackinfo *ct_i;
	struct conntrackinfo_user *user = file->private_data;

	if (!user)
		return 0;

	while ((ct_i = list_first_entry_or_null(&user->head, struct conntrackinfo, list))) {
		list_del(&ct_i->list);
		kfree(ct_i);
	}

	mutex_destroy(&user->input.lock);
	mutex_destroy(&user->lock);
	kfree(user);
	return 0;
}

static const struct file_operations conntrackinfo_fops = {
	.open = conntrackinfo_open,
	.read = conntrackinfo_read,
	.write = conntrackinfo_write,
	.release = conntrackinfo_release,
};

static int conntrackinfo_major = 0;
static int conntrackinfo_minor = 0;
static struct cdev conntrackinfo_cdev;
static const char * const conntrackinfo_dev_name = "natflow_conntrackinfo_ctl";
static struct class *conntrackinfo_class;
static struct device *conntrackinfo_dev;

int conntrackinfo_init(void)
{
	int retval = 0;
	dev_t devno;

	if (conntrackinfo_major > 0) {
		devno = MKDEV(conntrackinfo_major, conntrackinfo_minor);
		retval = register_chrdev_region(devno, number_of_devices, conntrackinfo_dev_name);
	} else {
		retval = alloc_chrdev_region(&devno, conntrackinfo_minor, number_of_devices, conntrackinfo_dev_name);
	}
	if (retval < 0) {
		NATFLOW_println("failed to allocate chrdev region");
		goto chrdev_region_failed;
	}
	conntrackinfo_major = MAJOR(devno);
	conntrackinfo_minor = MINOR(devno);
	NATFLOW_println("conntrackinfo_major=%d, conntrackinfo_minor=%d", conntrackinfo_major, conntrackinfo_minor);

	cdev_init(&conntrackinfo_cdev, &conntrackinfo_fops);
	conntrackinfo_cdev.owner = THIS_MODULE;
	conntrackinfo_cdev.ops = &conntrackinfo_fops;

	retval = cdev_add(&conntrackinfo_cdev, devno, 1);
	if (retval) {
		NATFLOW_println("failed to add cdev, error=%d", retval);
		goto cdev_add_failed;
	}

	conntrackinfo_class = natflow_class_create("conntrackinfo_class");
	if (IS_ERR(conntrackinfo_class)) {
		retval = PTR_ERR(conntrackinfo_class);
		NATFLOW_println("failed to create class, error=%d", retval);
		goto class_create_failed;
	}

	conntrackinfo_dev = device_create(conntrackinfo_class, NULL, devno, NULL, conntrackinfo_dev_name);
	if (IS_ERR(conntrackinfo_dev)) {
		retval = PTR_ERR(conntrackinfo_dev);
		NATFLOW_println("failed to create device, error=%d", retval);
		goto device_create_failed;
	}

	natflow_ct_unlink_init();
	return 0;

	/* device_create() failed before creating a device node. */
device_create_failed:
	class_destroy(conntrackinfo_class);
class_create_failed:
	cdev_del(&conntrackinfo_cdev);
cdev_add_failed:
	unregister_chrdev_region(devno, number_of_devices);
chrdev_region_failed:
	return retval;
}

void conntrackinfo_exit(void)
{
	dev_t devno;

	natflow_ct_unlink_exit();
	devno = MKDEV(conntrackinfo_major, conntrackinfo_minor);
	device_destroy(conntrackinfo_class, devno);
	class_destroy(conntrackinfo_class);
	cdev_del(&conntrackinfo_cdev);
	unregister_chrdev_region(devno, number_of_devices);
}
