/* Bounded per-address DPI history and on-demand conntrack snapshots. */
#include <linux/capability.h>
#include <linux/jhash.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/random.h>
#include <linux/seq_file.h>
#include <linux/vmalloc.h>
#include <net/netfilter/nf_conntrack.h>
#include "natflow_history.h"

#define HISTORY_MIN_ENTRIES 64
#define HISTORY_MAX_ENTRIES 32768

enum history_command {
	HISTORY_ENABLE,
	HISTORY_PAUSE,
	HISTORY_CLEAR,
	HISTORY_CAPACITY,
};

static int history_apply(enum history_command command, unsigned int capacity);

/* Keep command syntax and -EINVAL consistent on kernels without the API. */
int natflow_history_control(const char *cmd)
{
	unsigned int capacity;

	if (!strcmp(cmd, "history_enable=1"))
		return history_apply(HISTORY_ENABLE, 0);
	if (!strcmp(cmd, "history_enable=0"))
		return history_apply(HISTORY_PAUSE, 0);
	if (!strcmp(cmd, "history_clear"))
		return history_apply(HISTORY_CLEAR, 0);
	if (!strncmp(cmd, "history_capacity=", sizeof("history_capacity=") - 1) &&
	        !kstrtouint(cmd + sizeof("history_capacity=") - 1, 10, &capacity) &&
	        capacity >= HISTORY_MIN_ENTRIES && capacity <= HISTORY_MAX_ENTRIES &&
	        is_power_of_2(capacity))
		return history_apply(HISTORY_CAPACITY, capacity);
	return -EINVAL;
}

#if defined(CONFIG_NATFLOW_DPI) && defined(NF_CT_UNLINK_API_VERSION) && NF_CT_UNLINK_API_VERSION == 1

#define HISTORY_CHAIN_LIMIT 16
#define HISTORY_LOCKS 64

struct history_entry {
	union nf_inet_addr user_ip;
	u32 app_id;
	u8 family, state;
	u16 next;
	u64 connections;
	u64 upload_packets, upload_bytes;
	u64 download_packets, download_bytes;
};

struct history_table {
	struct history_entry *entries;
	unsigned int capacity;
	u32 seed;
	atomic_t used, revision;
	atomic64_t insert_failed, chain_full;
	atomic64_t overflow_upload_packets, overflow_upload_bytes;
	atomic64_t overflow_download_packets, overflow_download_bytes;
	raw_spinlock_t locks[HISTORY_LOCKS];
	/* Index zero ends a chain, all other indices are one-based. */
	u16 heads[];
};

/* The control plane retains a paused table for readers. Only active tables
 * are visible to producers, inside the unlink callback's RCU read section.
 */
static DEFINE_MUTEX(history_lock);
static bool history_available;
static struct history_table *history_table;
static struct history_table __rcu *history_active;
static unsigned int history_capacity = 4096;
static u64 history_generation;

static struct history_table *history_alloc(unsigned int capacity)
{
	struct history_table *t;
	unsigned int i;

	BUILD_BUG_ON(sizeof(struct history_entry) != 64);
	BUILD_BUG_ON(HISTORY_MAX_ENTRIES > U16_MAX);
	t = vzalloc(struct_size(t, heads, capacity / 2));
	if (!t)
		return NULL;
	t->entries = vzalloc(capacity * sizeof(*t->entries));
	if (!t->entries) {
		vfree(t);
		return NULL;
	}
	t->capacity = capacity;
	t->seed = get_random_u32();
	for (i = 0; i < HISTORY_LOCKS; i++)
		raw_spin_lock_init(&t->locks[i]);
	return t;
}

static void history_free(struct history_table *t)
{
	if (t) {
		vfree(t->entries);
		vfree(t);
	}
}

static unsigned int history_hash(const struct history_table *t, const struct natflow_final_flow *flow)
{
	u32 seed = t->seed ^ flow->app_id ^ (flow->family << 16) ^ (flow->state << 24);

	return jhash2(flow->user_ip.all, flow->family == AF_INET ? 1 : 4, seed) & (t->capacity / 2 - 1);
}

static struct history_entry *history_lookup(struct history_table *t, unsigned int bucket,
        const struct natflow_final_flow *flow, unsigned int *depth)
{
	struct history_entry *e;
	u16 id;

	*depth = 0;
	for (id = t->heads[bucket]; id && *depth < HISTORY_CHAIN_LIMIT; id = e->next) {
		e = &t->entries[id - 1];
		if (e->app_id == flow->app_id && e->family == flow->family && e->state == flow->state &&
		        !memcmp(&e->user_ip, &flow->user_ip, flow->family == AF_INET ? 4 : 16))
			return e;
		(*depth)++;
	}
	return NULL;
}

/* Called with the bucket lock held, or on the reader's private table. */
static struct history_entry *history_add(struct history_table *t, unsigned int bucket,
        const struct natflow_final_flow *flow)
{
	unsigned int depth, slot;
	struct history_entry *e = history_lookup(t, bucket, flow, &depth);

	if (!e) {
		if (depth == HISTORY_CHAIN_LIMIT) {
			atomic64_inc(&t->chain_full);
			goto overflow;
		}
		slot = atomic_fetch_add_unless(&t->used, 1, t->capacity);
		if (slot == t->capacity)
			goto overflow;
		e = &t->entries[slot];
		e->user_ip = flow->user_ip;
		e->app_id = flow->app_id;
		e->family = flow->family;
		e->state = flow->state;
		e->next = t->heads[bucket];
		t->heads[bucket] = slot + 1;
	}
	e->connections++;
	e->upload_packets += flow->upload_packets;
	e->upload_bytes += flow->upload_bytes;
	e->download_packets += flow->download_packets;
	e->download_bytes += flow->download_bytes;
	return e;

overflow:
	atomic64_inc(&t->insert_failed);
	atomic64_add(flow->upload_packets, &t->overflow_upload_packets);
	atomic64_add(flow->upload_bytes, &t->overflow_upload_bytes);
	atomic64_add(flow->download_packets, &t->overflow_download_packets);
	atomic64_add(flow->download_bytes, &t->overflow_download_bytes);
	return NULL;
}

void natflow_history_account(const struct natflow_final_flow *flow)
{
	struct history_table *t = rcu_dereference(history_active);
	raw_spinlock_t *lock;
	unsigned long flags;
	unsigned int bucket;

	if (!t)
		return;
	bucket = history_hash(t, flow);
	lock = &t->locks[bucket % HISTORY_LOCKS];
	raw_spin_lock_irqsave(lock, flags);
	history_add(t, bucket, flow);
	atomic_inc(&t->revision);
	raw_spin_unlock_irqrestore(lock, flags);
}

static int history_enable(bool enable)
{
	if (!!rcu_access_pointer(history_active) == enable)
		return 0;
	if (enable) {
		if (!history_table) {
			history_table = history_alloc(history_capacity);
			if (!history_table)
				return -ENOMEM;
			history_generation++;
		}
		rcu_assign_pointer(history_active, history_table);
	} else {
		RCU_INIT_POINTER(history_active, NULL);
		synchronize_rcu();
	}
	return 0;
}

static int history_clear(void)
{
	struct history_table *old = history_table, *next = NULL;

	/* Replace a live table without a window where unlinks go uncounted.
	 * On allocation failure retain the original data and enabled state.
	 */
	if (rcu_access_pointer(history_active)) {
		next = history_alloc(history_capacity);
		if (!next)
			return -ENOMEM;
		rcu_assign_pointer(history_active, next);
		synchronize_rcu();
	}
	history_table = next;
	history_generation++;
	history_free(old);
	return 0;
}

static int history_apply(enum history_command command, unsigned int capacity)
{
	int ret = 0;

	if (!history_available)
		return -EOPNOTSUPP;
	if (!ns_capable(init_net.user_ns, CAP_NET_ADMIN))
		return -EPERM;

	mutex_lock(&history_lock);
	switch (command) {
	case HISTORY_ENABLE:
	case HISTORY_PAUSE:
		ret = history_enable(command == HISTORY_ENABLE);
		break;
	case HISTORY_CLEAR:
		ret = history_clear();
		break;
	case HISTORY_CAPACITY:
		if (history_table && capacity != history_capacity)
			ret = -EBUSY;
		else
			history_capacity = capacity;
		break;
	}
	mutex_unlock(&history_lock);
	return ret;
}

struct history_dump {
	u64 generation;
	struct history_entry entries[HISTORY_CHAIN_LIMIT];
};

static unsigned int history_copy_bucket(struct history_table *t, unsigned int bucket,
                                        struct history_dump *dump)
{
	raw_spinlock_t *lock = &t->locks[bucket % HISTORY_LOCKS];
	unsigned long flags;
	unsigned int n = 0;
	u16 id;

	raw_spin_lock_irqsave(lock, flags);
	id = t->heads[bucket];
	while (id && n < HISTORY_CHAIN_LIMIT) {
		dump->entries[n] = t->entries[id - 1];
		id = dump->entries[n++].next;
	}
	raw_spin_unlock_irqrestore(lock, flags);
	return n;
}

/* One seq_file record per bucket. Hold the control mutex only for one
 * fill, never across reads. Do not splice two generations into one scan.
 */
static void *history_bucket(loff_t pos)
{
	if (!history_table || pos >= history_table->capacity / 2)
		return NULL;
	return &history_table->heads[pos];
}

static void *history_seq_start(struct seq_file *m, loff_t *pos)
{
	struct history_dump *dump = m->private;

	mutex_lock(&history_lock);
	if (!*pos)
		dump->generation = history_generation;
	else if (dump->generation != history_generation)
		return ERR_PTR(-ESTALE);
	return history_bucket(*pos);
}

static void *history_seq_next(struct seq_file *m, void *v, loff_t *pos)
{
	return history_bucket(++*pos);
}

static void history_seq_stop(struct seq_file *m, void *v)
{
	mutex_unlock(&history_lock);
}

static void history_show_key(struct seq_file *m, const struct history_entry *e)
{
	if (e->family == AF_INET)
		seq_printf(m, "ip=%pI4", &e->user_ip.ip);
	else
		seq_printf(m, "ip=%pI6c", &e->user_ip.in6);
	seq_printf(m, " app_id=%u state=%s", e->app_id, natflow_flow_states[e->state]);
}

static int history_seq_show(struct seq_file *m, void *v)
{
	struct history_dump *dump = m->private;
	unsigned int bucket = (u16 *)v - history_table->heads;
	unsigned int i, count = history_copy_bucket(history_table, bucket, dump);

	for (i = 0; i < count; i++) {
		const struct history_entry *e = &dump->entries[i];

		history_show_key(m, e);
		seq_printf(m, " connections=%llu upload_bytes=%llu download_bytes=%llu"
		           " upload_packets=%llu download_packets=%llu\n",
		           (unsigned long long)e->connections,
		           (unsigned long long)e->upload_bytes,
		           (unsigned long long)e->download_bytes,
		           (unsigned long long)e->upload_packets,
		           (unsigned long long)e->download_packets);
	}
	return 0;
}

static const struct seq_operations history_seq_ops = {
	.start = history_seq_start,
	.next = history_seq_next,
	.stop = history_seq_stop,
	.show = history_seq_show,
};

static int history_open(struct inode *inode, struct file *file)
{
	nonseekable_open(inode, file);
	/* misc_open installs the miscdevice, seq_open expects an empty slot. */
	file->private_data = NULL;
	return seq_open_private(file, &history_seq_ops, sizeof(struct history_dump));
}

static const struct file_operations history_fops = {
	.owner = THIS_MODULE,
	.open = history_open,
	.read = seq_read,
	.release = seq_release_private,
};

static struct miscdevice history_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "natflow_dpi_history",
	.fops = &history_fops,
	.mode = 0400,
};

/* Immutable after the first read. Two pools let a full history table coexist
 * with new resident keys. Only one stats fd may pin these allocations.
 */
struct natflow_stats {
	struct history_table *closed, *resident;
	u32 *active;
	u64 generation;
	bool enabled, raced, history_row;
	struct history_dump scratch;
};

static atomic_t stats_opened = ATOMIC_INIT(0);
static bool stats_available;

static void stats_free(struct natflow_stats *s)
{
	history_free(s->closed);
	history_free(s->resident);
	vfree(s->active);
	s->closed = NULL;
	s->resident = NULL;
	s->active = NULL;
}

/* The kernel iterator owns the conntrack bucket. No allocation, sleeping,
 * history lock or reference transfer from this callback.
 */
void natflow_stats_account(struct natflow_stats *s, const struct natflow_final_flow *flow, bool active)
{
	struct history_table *t = s->resident;
	struct history_entry *e = history_add(t, history_hash(t, flow), flow);

	if (e && active)
		s->active[e - t->entries]++;
}

/* The source has no removals. Rebuild dense indices because concurrent
 * insertions can reserve slots in a bucket we have already visited.
 */
static void stats_copy_history(struct natflow_stats *s, struct history_table *src)
{
	struct history_table *dst = s->closed;
	unsigned int bucket, i, n, used = 0;

	dst->seed = src->seed;
	for (bucket = 0; bucket < src->capacity / 2; bucket++) {
		n = history_copy_bucket(src, bucket, &s->scratch);
		dst->heads[bucket] = 0;
		for (i = 0; i < n; i++) {
			struct history_entry *e = &dst->entries[used++];

			*e = s->scratch.entries[i];
			e->next = dst->heads[bucket];
			dst->heads[bucket] = used;
		}
		cond_resched();
	}
	atomic_set(&dst->used, used);
	atomic64_set(&dst->insert_failed, atomic64_read(&src->insert_failed));
	atomic64_set(&dst->overflow_upload_packets, atomic64_read(&src->overflow_upload_packets));
	atomic64_set(&dst->overflow_upload_bytes, atomic64_read(&src->overflow_upload_bytes));
	atomic64_set(&dst->overflow_download_packets, atomic64_read(&src->overflow_download_packets));
	atomic64_set(&dst->overflow_download_bytes, atomic64_read(&src->overflow_download_bytes));
}

/* Reuse the private pool on retry, without another round of vmalloc. */
static void stats_reset_resident(struct natflow_stats *s)
{
	struct history_table *t = s->resident;

	memset(t->entries, 0, atomic_read(&t->used) * sizeof(*t->entries));
	memset(s->active, 0, atomic_read(&t->used) * sizeof(*s->active));
	memset(t->heads, 0, t->capacity / 2 * sizeof(*t->heads));
	atomic_set(&t->used, 0);
	atomic64_set(&t->insert_failed, 0);
	atomic64_set(&t->chain_full, 0);
	atomic64_set(&t->overflow_upload_packets, 0);
	atomic64_set(&t->overflow_upload_bytes, 0);
	atomic64_set(&t->overflow_download_packets, 0);
	atomic64_set(&t->overflow_download_bytes, 0);
}

/* Copy history before walking conntrack: a flow already in the copy can
 * no longer be found in the hash. An unlink ahead of the cursor can be
 * missed, so retry once, then report concurrent changes to the reader.
 */
static int stats_build(struct natflow_stats *s)
{
	unsigned int attempt;
	int revision, ret;

	ret = mutex_lock_interruptible(&history_lock);
	if (ret)
		return ret;
	s->enabled = !!rcu_access_pointer(history_active);
	s->generation = history_generation;
	if (history_table) {
		s->closed = history_alloc(history_capacity);
		if (!s->closed)
			goto nomem;
	}
	s->resident = history_alloc(history_capacity);
	s->active = vzalloc(history_capacity * sizeof(*s->active));
	if (!s->resident || !s->active)
		goto nomem;
	for (attempt = 0; attempt < 2; attempt++) {
		revision = history_table ? atomic_read(&history_table->revision) : 0;
		if (history_table)
			stats_copy_history(s, history_table);
		natflow_ct_scan(s);
		s->raced = history_table && revision != atomic_read(&history_table->revision);
		if (!s->raced || attempt)
			break;
		stats_reset_resident(s);
	}
	mutex_unlock(&history_lock);
	return 0;
nomem:
	mutex_unlock(&history_lock);
	stats_free(s);
	return -ENOMEM;
}

static struct history_entry *stats_peer(struct history_table *t, const struct history_entry *e)
{
	struct natflow_final_flow key = {
		.family = e->family, .user_ip = e->user_ip, .app_id = e->app_id, .state = e->state,
	};
	unsigned int depth;

	return t ? history_lookup(t, history_hash(t, &key), &key, &depth) : NULL;
}

static void *stats_row(struct natflow_stats *s, loff_t pos)
{
	unsigned int closed = s->closed ? atomic_read(&s->closed->used) : 0;

	if (!pos)
		return SEQ_START_TOKEN;
	pos--;
	s->history_row = pos < closed;
	if (s->history_row)
		return &s->closed->entries[pos];
	pos -= closed;
	if (pos >= atomic_read(&s->resident->used))
		return NULL;
	return &s->resident->entries[pos];
}

static void *stats_seq_start(struct seq_file *m, loff_t *pos)
{
	struct natflow_stats *s = m->private;
	int ret;

	if (!s->resident) {
		ret = stats_build(s);
		if (ret)
			return ERR_PTR(ret);
	}
	return stats_row(s, *pos);
}

static void *stats_seq_next(struct seq_file *m, void *v, loff_t *pos)
{
	return stats_row(m->private, ++*pos);
}

static void stats_seq_stop(struct seq_file *m, void *v)
{
}

static void stats_show_overflow(struct seq_file *m, const char *name, struct history_table *t)
{
	seq_printf(m, " %s_overflow_connections=%llu %s_overflow_upload_bytes=%llu"
	           " %s_overflow_download_bytes=%llu %s_overflow_upload_packets=%llu"
	           " %s_overflow_download_packets=%llu",
	           name, t ? (u64)atomic64_read(&t->insert_failed) : 0,
	           name, t ? (u64)atomic64_read(&t->overflow_upload_bytes) : 0,
	           name, t ? (u64)atomic64_read(&t->overflow_download_bytes) : 0,
	           name, t ? (u64)atomic64_read(&t->overflow_upload_packets) : 0,
	           name, t ? (u64)atomic64_read(&t->overflow_download_packets) : 0);
}

static int stats_seq_show(struct seq_file *m, void *v)
{
	struct natflow_stats *s = m->private;
	const struct history_entry *resident, *e = v;
	struct history_entry total = {};
	unsigned int active = 0;
	u64 settled, closing;

	if (v == SEQ_START_TOKEN) {
		seq_printf(m, "# history_enable=%u history_generation=%llu raced=%u",
		           s->enabled, s->generation, s->raced);
		stats_show_overflow(m, "history", s->closed);
		stats_show_overflow(m, "resident", s->resident);
		seq_putc(m, '\n');
		return 0;
	}
	if (s->history_row) {
		total = *e;
		resident = stats_peer(s->resident, e);
	} else {
		/* Keys present on both sides were printed with history. */
		if (stats_peer(s->closed, e))
			return SEQ_SKIP;
		resident = e;
	}
	settled = total.connections;
	if (resident) {
		active = s->active[resident - s->resident->entries];
		total.connections += resident->connections;
		total.upload_bytes += resident->upload_bytes;
		total.download_bytes += resident->download_bytes;
		total.upload_packets += resident->upload_packets;
		total.download_packets += resident->download_packets;
	}
	closing = total.connections - settled - active;
	history_show_key(m, e);
	seq_printf(m, " connections=%llu active_connections=%u closing_connections=%llu"
	           " history_connections=%llu upload_bytes=%llu download_bytes=%llu"
	           " upload_packets=%llu download_packets=%llu"
	           " resident_upload_bytes=%llu resident_download_bytes=%llu"
	           " resident_upload_packets=%llu resident_download_packets=%llu\n",
	           total.connections, active, closing, settled,
	           total.upload_bytes, total.download_bytes, total.upload_packets, total.download_packets,
	           resident ? resident->upload_bytes : 0, resident ? resident->download_bytes : 0,
	           resident ? resident->upload_packets : 0, resident ? resident->download_packets : 0);
	return 0;
}

static const struct seq_operations stats_seq_ops = {
	.start = stats_seq_start,
	.next = stats_seq_next,
	.stop = stats_seq_stop,
	.show = stats_seq_show,
};

static int stats_open(struct inode *inode, struct file *file)
{
	int ret;

	if (atomic_cmpxchg(&stats_opened, 0, 1))
		return -EBUSY;
	nonseekable_open(inode, file);
	file->private_data = NULL;
	ret = seq_open_private(file, &stats_seq_ops, sizeof(struct natflow_stats));
	if (ret)
		atomic_set(&stats_opened, 0);
	return ret;
}

static int stats_release(struct inode *inode, struct file *file)
{
	struct seq_file *m = file->private_data;

	stats_free(m->private);
	seq_release_private(inode, file);
	atomic_set(&stats_opened, 0);
	return 0;
}

static const struct file_operations stats_fops = {
	.owner = THIS_MODULE,
	.open = stats_open,
	.read = seq_read,
	.release = stats_release,
};

static struct miscdevice stats_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "natflow_dpi_stats",
	.fops = &stats_fops,
	.mode = 0400,
};

void natflow_history_show(struct seq_file *m)
{
	struct history_table *t;

	seq_printf(m, "history_available=%u\nstats_available=%u\n", history_available, stats_available);
	if (!history_available)
		return;
	mutex_lock(&history_lock);
	t = history_table;
	seq_printf(m, "history_enable=%u\nhistory_capacity=%u\nhistory_entries=%u\n"
	           "history_allocated=%u\nhistory_generation=%llu\n",
	           !!rcu_access_pointer(history_active), history_capacity,
	           t ? atomic_read(&t->used) : 0, !!t, (unsigned long long)history_generation);
	seq_printf(m, "history_insert_failed=%llu\nhistory_chain_full=%llu\n"
	           "history_overflow_upload_packets=%llu\nhistory_overflow_upload_bytes=%llu\n"
	           "history_overflow_download_packets=%llu\nhistory_overflow_download_bytes=%llu\n",
	           t ? (unsigned long long)atomic64_read(&t->insert_failed) : 0,
	           t ? (unsigned long long)atomic64_read(&t->chain_full) : 0,
	           t ? (unsigned long long)atomic64_read(&t->overflow_upload_packets) : 0,
	           t ? (unsigned long long)atomic64_read(&t->overflow_upload_bytes) : 0,
	           t ? (unsigned long long)atomic64_read(&t->overflow_download_packets) : 0,
	           t ? (unsigned long long)atomic64_read(&t->overflow_download_bytes) : 0);
	mutex_unlock(&history_lock);
}

void natflow_history_init(void)
{
	/* A missing history reader must not break global accounting. */
	int ret = misc_register(&history_device);

	history_available = !ret;
	if (ret) {
		pr_warn("natflow: cannot register DPI history device, error=%d\n", ret);
		return;
	}
	ret = misc_register(&stats_device);
	stats_available = !ret;
	if (ret)
		pr_warn("natflow: cannot register DPI stats device, error=%d\n", ret);
}

/* The owner has already unregistered the observer and waited for RCU. */
void natflow_history_exit(void)
{
	if (stats_available) {
		misc_deregister(&stats_device);
		stats_available = false;
	}
	if (history_available) {
		misc_deregister(&history_device);
		history_available = false;
	}
	RCU_INIT_POINTER(history_active, NULL);
	history_free(history_table);
	history_table = NULL;
}
#else
static int history_apply(enum history_command command, unsigned int capacity)
{
	return -EOPNOTSUPP;
}

void natflow_history_show(struct seq_file *m)
{
	seq_puts(m, "history_available=0\nstats_available=0\n");
}
#endif
