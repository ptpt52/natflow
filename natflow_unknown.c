/* Bounded snapshots of completed unknown connections. No payload or URI. */
#include <linux/capability.h>
#include <linux/jiffies.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/seq_file.h>
#include <linux/vmalloc.h>
#include <net/netfilter/nf_conntrack.h>
#include "natflow_history.h"
#include "natflow_l7.h"
#include "natflow_dpi.h"
#include "natflow_unknown.h"

const char *natflow_unknown_end(unsigned int reason)
{
	switch (reason) {
	case NATFLOW_DPI_END_BUDGET:
		return "budget";
	case NATFLOW_DPI_END_TRANSPORT:
		return "transport";
	case NATFLOW_DPI_END_ACCT_LIMIT:
		return "acct_limit";
	case NATFLOW_DPI_END_NO_CANDIDATE:
		return "no_candidate";
	case NATFLOW_DPI_END_ABORTED:
		return "aborted";
	default:
		return "unavailable";
	}
}

const char *natflow_unknown_miss(unsigned int source)
{
	switch (source & NATFLOW_DPI_MISS_SOURCE) {
	case NATFLOW_DPI_EVENT_SOURCE_HTTP:
		return "http";
	case NATFLOW_DPI_EVENT_SOURCE_TLS:
		return "tls";
	case NATFLOW_DPI_EVENT_SOURCE_QUIC:
		return "quic";
	default:
		return "none";
	}
}

const char *natflow_unknown_reason(unsigned int end, unsigned int miss)
{
	if (!end)
		return "unavailable";
	/* A real lookup is stronger evidence than a hello without SNI. */
	if (miss & NATFLOW_DPI_MISS_SOURCE)
		return "domain_miss";
	if (miss & NATFLOW_DPI_MISS_NO_SNI)
		return "no_sni";
	return "no_evidence";
}

/* Only refine no_evidence. A real lookup or a complete hello takes priority. */
const char *natflow_unknown_quic(unsigned int end, unsigned int miss, unsigned int diag)
{
	if (!end || (miss & (NATFLOW_DPI_MISS_SOURCE | NATFLOW_DPI_MISS_NO_SNI)))
		return "";
	switch (diag) {
	case NATFLOW_L7_QUIC_NO_INITIAL:
		return " dpi_quic=no_initial";
	case NATFLOW_L7_QUIC_UNSUPPORTED_VERSION:
		return " dpi_quic=unsupported_version";
	case NATFLOW_L7_QUIC_INCOMPLETE:
		return " dpi_quic=incomplete";
	case NATFLOW_L7_QUIC_PARSE_FAILED:
		return " dpi_quic=parse_failed";
	default:
		return "";
	}
}

#if defined(NF_CT_UNLINK_API_VERSION) && NF_CT_UNLINK_API_VERSION == 1
#define UNKNOWN_SLOTS 128

struct unknown_entry {
	union nf_inet_addr user, src, dst;
	u64 up, down, ended;
	u16 sport, dport;
	u8 family, proto, upload, end, miss, quic_diag;
};

struct unknown_ring {
	u64 recorded;
	unsigned int min_bytes;
	struct unknown_entry entries[UNKNOWN_SLOTS];
};

static DEFINE_MUTEX(config_lock);
static DEFINE_RAW_SPINLOCK(sample_lock);
static struct unknown_ring *samples;
static bool available;
static unsigned int cutoff;

static u64 uptime_seconds(void)
{
	return div_u64(get_jiffies_64() - INITIAL_JIFFIES, HZ);
}

/* The unlocked test is only a hint. Recheck before dereferencing the ring. */
void natflow_unknown_account(const struct nf_conntrack_tuple *tuple,
                             const struct natflow_final_flow *flow, unsigned int upload)
{
	struct unknown_entry *e;
	unsigned long flags;
	unsigned int min_bytes = READ_ONCE(cutoff);

	if (!min_bytes || (flow->upload_bytes < min_bytes &&
	                   flow->download_bytes < min_bytes - flow->upload_bytes))
		return;
	raw_spin_lock_irqsave(&sample_lock, flags);
	if (samples && samples->min_bytes == min_bytes) {
		e = &samples->entries[samples->recorded++ % UNKNOWN_SLOTS];
		e->ended = uptime_seconds();
		e->user = flow->user_ip;
		e->src = tuple->src.u3;
		e->dst = tuple->dst.u3;
		e->sport = ntohs(tuple->src.u.all);
		e->dport = ntohs(tuple->dst.u.all);
		e->family = flow->family;
		e->proto = tuple->dst.protonum;
		e->upload = upload;
		e->up = flow->upload_bytes;
		e->down = flow->download_bytes;
		e->end = flow->end;
		e->miss = flow->host_miss;
		e->quic_diag = flow->quic_diag;
	}
	raw_spin_unlock_irqrestore(&sample_lock, flags);
}

static int set_cutoff(unsigned int bytes)
{
	struct unknown_ring *next = NULL, *old;
	unsigned long flags;

	if (bytes == cutoff)
		return 0;
	if (bytes) {
		next = vzalloc(sizeof(*next));
		if (!next)
			return -ENOMEM;
		next->min_bytes = bytes;
	}
	raw_spin_lock_irqsave(&sample_lock, flags);
	old = samples;
	samples = next;
	WRITE_ONCE(cutoff, bytes);
	raw_spin_unlock_irqrestore(&sample_lock, flags);
	vfree(old);
	return 0;
}

int natflow_unknown_control(const char *value)
{
	unsigned int bytes;
	int ret;

	if (kstrtouint(value, 10, &bytes))
		return -EINVAL;
	if (!ns_capable(&init_user_ns, CAP_NET_ADMIN))
		return -EPERM;
	mutex_lock(&config_lock);
	ret = available ? set_cutoff(bytes) : -EOPNOTSUPP;
	mutex_unlock(&config_lock);
	return ret;
}

void natflow_unknown_show(struct seq_file *m)
{
	u64 recorded;
	unsigned long flags;

	mutex_lock(&config_lock);
	raw_spin_lock_irqsave(&sample_lock, flags);
	recorded = samples ? samples->recorded : 0;
	raw_spin_unlock_irqrestore(&sample_lock, flags);
	seq_printf(m, "unknown_available=%u\nunknown_min_bytes=%u\nunknown_capacity=%u\n"
	           "unknown_recorded=%llu\nunknown_overwritten=%llu\n",
	           available, cutoff, UNKNOWN_SLOTS, recorded,
	           recorded > UNKNOWN_SLOTS ? recorded - UNKNOWN_SLOTS : 0);
	mutex_unlock(&config_lock);
}

static void *unknown_start(struct seq_file *m, loff_t *pos)
{
	struct unknown_ring *snapshot = m->private;

	if (!*pos)
		return SEQ_START_TOKEN;
	if (*pos < 0 || *pos > UNKNOWN_SLOTS || (u64)*pos > snapshot->recorded)
		return NULL;
	return &snapshot->entries[(snapshot->recorded - *pos) % UNKNOWN_SLOTS];
}

static void *unknown_next(struct seq_file *m, void *v, loff_t *pos)
{
	(void)v;
	++*pos;
	return unknown_start(m, pos);
}

static void unknown_stop(struct seq_file *m, void *v)
{
}

static int unknown_show(struct seq_file *m, void *v)
{
	const struct unknown_entry *e = v;

	if (v == SEQ_START_TOKEN) {
		const struct unknown_ring *snapshot = m->private;

		seq_printf(m, "# min_bytes=%u recorded=%llu capacity=%u\n",
		           snapshot->min_bytes, snapshot->recorded, UNKNOWN_SLOTS);
		return 0;
	}
	seq_printf(m, "ended=%llu protocol=%u ", e->ended, e->proto);
	if (e->family == AF_INET)
		seq_printf(m, "user_ip=%pI4 src=%pI4 dst=%pI4 ", &e->user.ip, &e->src.ip, &e->dst.ip);
	else
		seq_printf(m, "user_ip=%pI6c src=%pI6c dst=%pI6c ", e->user.all, e->src.all, e->dst.all);
	seq_printf(m, "sport=%u dport=%u upload_dir=%u upload_bytes=%llu download_bytes=%llu "
	           "dpi_end=%s dpi_miss=%s dpi_reason=%s%s\n",
	           e->sport, e->dport, e->upload, e->up, e->down,
	           natflow_unknown_end(e->end), natflow_unknown_miss(e->miss),
	           natflow_unknown_reason(e->end, e->miss), natflow_unknown_quic(e->end, e->miss, e->quic_diag));
	return 0;
}

static const struct seq_operations unknown_ops = {
	.start = unknown_start,
	.next = unknown_next,
	.stop = unknown_stop,
	.show = unknown_show,
};

static int unknown_open(struct inode *inode, struct file *file)
{
	struct unknown_ring *snapshot;
	unsigned long flags;
	int err;

	if (!ns_capable(&init_user_ns, CAP_NET_ADMIN))
		return -EPERM;
	snapshot = vzalloc(sizeof(*snapshot));
	if (!snapshot)
		return -ENOMEM;
	/* misc_open sets private_data. seq_open requires an empty slot. */
	file->private_data = NULL;
	err = seq_open(file, &unknown_ops);
	if (err) {
		vfree(snapshot);
		return err;
	}
	raw_spin_lock_irqsave(&sample_lock, flags);
	if (samples)
		memcpy(snapshot, samples, sizeof(*snapshot));
	raw_spin_unlock_irqrestore(&sample_lock, flags);
	((struct seq_file *)file->private_data)->private = snapshot;
	return 0;
}

static int unknown_release(struct inode *inode, struct file *file)
{
	struct seq_file *m = file->private_data;

	vfree(m->private);
	return seq_release(inode, file);
}

static const struct file_operations unknown_fops = {
	.owner = THIS_MODULE,
	.open = unknown_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = unknown_release,
};

static struct miscdevice unknown_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "natflow_dpi_unknown",
	.fops = &unknown_fops,
	.mode = 0400,
};

void natflow_unknown_init(void)
{
	int err = misc_register(&unknown_device);

	if (err) {
		pr_warn("natflow: unknown diagnostics unavailable (%d)\n", err);
		return;
	}
	mutex_lock(&config_lock);
	available = true;
	mutex_unlock(&config_lock);
}

void natflow_unknown_exit(void)
{
	if (!available)
		return;
	misc_deregister(&unknown_device);
	mutex_lock(&config_lock);
	available = false;
	set_cutoff(0);
	mutex_unlock(&config_lock);
}
#else
int natflow_unknown_control(const char *value)
{
	unsigned int bytes;

	return kstrtouint(value, 10, &bytes) ? -EINVAL : -EOPNOTSUPP;
}

void natflow_unknown_show(struct seq_file *m)
{
	seq_puts(m, "unknown_available=0\n");
}
#endif
