/* The catalog belongs to the core. Its readers must not pin classifier code. */
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/seq_file.h>
#include <linux/kref.h>
#include <linux/vmalloc.h>
#include "natflow_dpi.h"
#include "natflow_dpi_provider.h"

/* The built-in catalog uses dense runs starting at 0x0001, 0x1001, ... */
#define DPI_APP_GROUP_SHIFT 12
#define DPI_APP_GROUP_MASK ((1U << DPI_APP_GROUP_SHIFT) - 1)

struct dpi_app_index {
	u16 first[16];
};

struct dpi_catalog {
	struct kref refs;
	unsigned int count;
	unsigned int revision;
	struct dpi_app_index active;   /* Positions in ops->apps. */
	struct dpi_app_index retained; /* Positions in apps, including retired IDs. */
	struct natflow_dpi_app_meta apps[];
};

static DEFINE_MUTEX(provider_lock);
static struct dpi_catalog __rcu *catalog;
static unsigned int library_generation;
const struct natflow_dpi_ops __rcu *natflow_dpi_library;

static void catalog_free(struct kref *ref)
{
	vfree(container_of(ref, struct dpi_catalog, refs));
}

static void catalog_put(struct dpi_catalog *c)
{
	if (c)
		kref_put(&c->refs, catalog_free);
}

static void index_app(struct dpi_app_index *index, u32 id, unsigned int pos)
{
	u32 group = id >> DPI_APP_GROUP_SHIFT;

	if (group < ARRAY_SIZE(index->first) && (id & DPI_APP_GROUP_MASK) == 1)
		index->first[group] = pos;
}

static const struct natflow_dpi_app_meta *
indexed_find(const struct dpi_app_index *index, const struct natflow_dpi_app_meta *apps,
             unsigned int count, u32 id)
{
	u32 group = id >> DPI_APP_GROUP_SHIFT;

	/* The offset is one-based. Sparse and full-width IDs remain valid. */
	if (index && group < ARRAY_SIZE(index->first)) {
		unsigned int pos = index->first[group] + (id & DPI_APP_GROUP_MASK);

		if (pos && pos <= count && apps[pos - 1].app_id == id)
			return &apps[pos - 1];
	}
	return natflow_dpi_find(apps, count, id);
}

const struct natflow_dpi_app_meta *
natflow_dpi_active_app_rcu(const struct natflow_dpi_ops *ops, u32 id)
{
	const struct dpi_catalog *c = rcu_dereference(catalog);

	return indexed_find(c ? &c->active : NULL, ops->apps, ops->app_count, id);
}

static bool valid_app(const struct natflow_dpi_app_meta *app)
{
	unsigned int i;

	if (!app->app_id || !app->category_id || !app->name[0])
		return false;
	for (i = 0; i < sizeof(app->name); i++) {
		char ch = app->name[i];

		if (!ch)
			return true;
		if (ch != '_' && !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9'))
			return false;
	}
	return false;
}

/* Preserve retired IDs, including during rollback. History only stores app_id. */
static struct dpi_catalog *catalog_merge(const struct dpi_catalog *old,
        const struct natflow_dpi_ops *ops)
{
	unsigned int i = 0, j = 0, n = old ? old->count : 0;
	unsigned int capacity = min_t(unsigned int, n + ops->app_count,
	                              NATFLOW_DPI_CATALOG_MAX);
	struct dpi_catalog *c;

	c = vzalloc(sizeof(*c) + capacity * sizeof(c->apps[0]));
	if (!c)
		return ERR_PTR(-ENOMEM);
	kref_init(&c->refs);
	c->revision = ops->catalog_revision;
	while (i < n || j < ops->app_count) {
		const struct natflow_dpi_app_meta *app;

		if (c->count == capacity) {
			catalog_put(c);
			return ERR_PTR(-E2BIG);
		}
		if (j == ops->app_count ||
		        (i < n && old->apps[i].app_id < ops->apps[j].app_id)) {
			app = &old->apps[i++];
		} else {
			app = &ops->apps[j++];
			if (!valid_app(app))
				goto invalid;
			index_app(&c->active, app->app_id, j - 1);
			if (i < n && old->apps[i].app_id == app->app_id) {
				if (old->apps[i].category_id != app->category_id ||
				        strcmp(old->apps[i].name, app->name))
					goto invalid;
				i++;
			}
		}
		if (c->count && c->apps[c->count - 1].app_id >= app->app_id)
			goto invalid;
		index_app(&c->retained, app->app_id, c->count);
		c->apps[c->count++] = *app;
	}
	return c;
invalid:
	catalog_put(c);
	return ERR_PTR(-EINVAL);
}

int natflow_dpi_register(const struct natflow_dpi_ops *ops)
{
	struct dpi_catalog *old, *next;
	int ret = 0;

	if (!ops || ops->abi_version != NATFLOW_DPI_LIB_ABI ||
	        ops->state_version != NATFLOW_DPI_STATE_VERSION)
		return -EPROTONOSUPPORT;
	if (!ops->library_version || !ops->catalog_revision || !ops->app_count ||
	        ops->app_count > NATFLOW_DPI_CATALOG_MAX || !ops->apps ||
	        ops->apps[0].app_id != NATFLOW_DPI_APP_DNS ||
	        ops->apps[0].category_id != NATFLOW_DPI_CATEGORY_INFRASTRUCTURE ||
	        !ops->match_host || !ops->match_packet || !ops->pull_len)
		return -EINVAL;

	mutex_lock(&provider_lock);
	if (rcu_access_pointer(natflow_dpi_library)) {
		ret = -EBUSY;
		goto out;
	}
	old = rcu_dereference_protected(catalog, lockdep_is_held(&provider_lock));
	next = catalog_merge(old, ops);
	if (IS_ERR(next)) {
		ret = PTR_ERR(next);
		goto out;
	}
	rcu_assign_pointer(catalog, next);
	rcu_assign_pointer(natflow_dpi_library, ops);
	library_generation++;
	if (old) {
		synchronize_rcu();
		catalog_put(old);
	}
out:
	mutex_unlock(&provider_lock);
	return ret;
}

void natflow_dpi_unregister(const struct natflow_dpi_ops *ops)
{
	mutex_lock(&provider_lock);
	if (ops && rcu_access_pointer(natflow_dpi_library) == ops) {
		rcu_assign_pointer(natflow_dpi_library, NULL);
		library_generation++;
		/* The caller's module_exit must wait for the last callback. */
		synchronize_rcu();
	}
	mutex_unlock(&provider_lock);
}

EXPORT_SYMBOL_GPL(natflow_dpi_register);
EXPORT_SYMBOL_GPL(natflow_dpi_unregister);

int natflow_dpi_library_loaded(void)
{
	return rcu_access_pointer(natflow_dpi_library) != NULL;
}

void natflow_dpi_provider_show(struct seq_file *m)
{
	const struct dpi_catalog *c;
	const struct natflow_dpi_ops *ops;

	mutex_lock(&provider_lock);
	c = rcu_dereference_protected(catalog, lockdep_is_held(&provider_lock));
	ops = rcu_dereference_protected(natflow_dpi_library, lockdep_is_held(&provider_lock));
	seq_printf(m,
	           "library_loaded=%u\nlibrary_version=%u\nlibrary_abi=%u\nstate_version=%u\n"
	           "library_generation=%u\ncatalog_revision=%u\ncatalog_apps=%u\ncatalog_entries=%u\n",
	           !!ops, ops ? ops->library_version : 0, NATFLOW_DPI_LIB_ABI, NATFLOW_DPI_STATE_VERSION,
	           library_generation, c ? c->revision : 0,
	           ops ? ops->app_count : 0, c ? c->count : 0);
	mutex_unlock(&provider_lock);
}

unsigned int natflow_dpi_category_by_id(unsigned int app_id)
{
	const struct dpi_catalog *c;
	const struct natflow_dpi_app_meta *app;
	unsigned int category = 0;

	if (!app_id)
		return 0;
	rcu_read_lock();
	c = rcu_dereference(catalog);
	app = c ? indexed_find(&c->retained, c->apps, c->count, app_id) : NULL;
	if (app)
		category = app->category_id;
	rcu_read_unlock();
	return category;
}

static void *catalog_start(struct seq_file *m, loff_t *pos)
{
	struct dpi_catalog *c = m->private;

	return c && *pos >= 0 && *pos < c->count ? &c->apps[*pos] : NULL;
}

static void *catalog_next(struct seq_file *m, void *v, loff_t *pos)
{
	++*pos;
	return catalog_start(m, pos);
}

static void catalog_stop(struct seq_file *m, void *v)
{
}

static int catalog_show(struct seq_file *m, void *v)
{
	const struct natflow_dpi_app_meta *app = v;

	seq_printf(m, "app_id=%u category_id=%u name=%s\n",
	           app->app_id, app->category_id, app->name);
	return 0;
}

static const struct seq_operations catalog_ops = {
	.start = catalog_start,
	.next = catalog_next,
	.stop = catalog_stop,
	.show = catalog_show,
};

static int catalog_open(struct inode *inode, struct file *file)
{
	struct dpi_catalog *c;
	struct seq_file *m;
	int ret;

	/* misc_open installs the miscdevice, seq_open expects an empty slot. */
	file->private_data = NULL;
	ret = seq_open(file, &catalog_ops);
	if (ret)
		return ret;
	m = file->private_data;
	mutex_lock(&provider_lock);
	c = rcu_dereference_protected(catalog, lockdep_is_held(&provider_lock));
	if (c)
		kref_get(&c->refs);
	m->private = c;
	mutex_unlock(&provider_lock);
	return 0;
}

static int catalog_release(struct inode *inode, struct file *file)
{
	struct seq_file *m = file->private_data;

	catalog_put(m->private);
	return seq_release(inode, file);
}

static const struct file_operations catalog_fops = {
	.owner = THIS_MODULE,
	.open = catalog_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = catalog_release,
};

static struct miscdevice catalog_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "natflow_dpi_catalog",
	.fops = &catalog_fops,
	.mode = 0400,
};

int natflow_dpi_provider_init(void)
{
	return misc_register(&catalog_device);
}

void natflow_dpi_provider_exit(void)
{
	struct dpi_catalog *c;

	misc_deregister(&catalog_device);
	mutex_lock(&provider_lock);
	c = rcu_dereference_protected(catalog, lockdep_is_held(&provider_lock));
	rcu_assign_pointer(catalog, NULL);
	synchronize_rcu();
	catalog_put(c);
	mutex_unlock(&provider_lock);
}
