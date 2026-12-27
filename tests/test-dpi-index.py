#!/usr/bin/env python3
"""Compare current and retained DPI catalog lookups with the original binary search."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]


def fragment(path, start, end):
    text = (root / path).read_text()
    pos = text.index(start)
    return text[pos:text.index(end, pos)]


provider = "natflow_dpi_provider.c"
model = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16, __be16;
typedef uint32_t u32;
struct kref { unsigned refs; };
#define kref_init(p) ((p)->refs = 1)
#define catalog_put free
#define vzalloc(n) calloc(1, n)
#define ERR_PTR(n) ((void *)(intptr_t)(n))
#define min_t(t, a, b) ((t)(a) < (t)(b) ? (t)(a) : (t)(b))
#define ARRAY_SIZE(a) (sizeof(a) / sizeof(*(a)))
#define rcu_dereference(p) (p)
#define rcu_read_lock()
#define rcu_read_unlock()
#define natflow_dpi_find reference_find
"""
model += fragment("natflow_dpi.h", "#define NATFLOW_DPI_HOST_MAX_LEN", "enum natflow_dpi_event_reason")
model += fragment("natflow_dpi_lib.h", "#define NATFLOW_DPI_LIB_ABI", "int natflow_dpi_register(")
model += fragment("natflow_dpi_lib.c", "enum natflow_dpi_proto {", "enum natflow_dpi_machine_class_id")
model += fragment("natflow_dpi_lib.c", "static const struct natflow_dpi_app_meta natflow_dpi_app_catalog[]",
                  "/* Exact entries precede")
model += fragment(provider, "#define DPI_APP_GROUP_SHIFT", "static DEFINE_MUTEX")
model += r"""
#undef natflow_dpi_find
static struct dpi_catalog *catalog;
static unsigned fallbacks;
static const struct natflow_dpi_app_meta *
natflow_dpi_find(const struct natflow_dpi_app_meta *apps, unsigned count, u32 id)
{
    fallbacks++;
    return reference_find(apps, count, id);
}
"""
model += fragment(provider, "static void index_app(", "int natflow_dpi_register(")
model += fragment(provider, "unsigned int natflow_dpi_category_by_id(", "static void *catalog_start(")
model += r"""
static void check(const struct natflow_dpi_ops *ops, u32 id)
{
    const struct natflow_dpi_app_meta *app = reference_find(catalog->apps, catalog->count, id);
    assert(natflow_dpi_category_by_id(id) == (app ? app->category_id : 0));
    assert(natflow_dpi_active_app_rcu(ops, id) == reference_find(ops->apps, ops->app_count, id));
}

int main(void)
{
    const struct natflow_dpi_app_meta *apps = natflow_dpi_app_catalog;
    const unsigned n = ARRAY_SIZE(natflow_dpi_app_catalog);
    struct natflow_dpi_ops ops = { .apps = apps, .app_count = n };
    assert(!natflow_dpi_category_by_id(1));
    catalog = catalog_merge(NULL, &ops);
    assert(catalog->count == n);
    for (unsigned i = 0; i < n; i++)
        check(&ops, apps[i].app_id);
    assert(!fallbacks);
    for (u32 id = 0; id <= 0x10000; id++)
        check(&ops, id);

    /* Roll back to a smaller table with holes and IDs beyond 16 bits. */
    struct dpi_catalog *old = catalog;
    struct natflow_dpi_app_meta sparse[] = {
        apps[0], apps[2], apps[4],
        *reference_find(apps, n, 0x1001), *reference_find(apps, n, 0x1003),
        {0xf000, 20, 0, "BOUNDARY"}, {70000, 21, 0, "EXT"}, {UINT32_MAX, 22, 0, "LAST"}
    };
    ops.apps = sparse;
    ops.app_count = ARRAY_SIZE(sparse);
    catalog = catalog_merge(old, &ops);
    assert(old->count == n && catalog->count == n + 3);
    assert(!natflow_dpi_active_app_rcu(&ops, 2) && natflow_dpi_category_by_id(2));
    fallbacks = 0;
    check(&ops, 0x1001);
    assert(!fallbacks);
    for (u32 id = 0; id <= 70001; id++)
        check(&ops, id);
    check(&ops, UINT32_MAX - 1);
    check(&ops, UINT32_MAX);
    assert(fallbacks);
    sparse[0].category_id++;
    assert(catalog_merge(catalog, &ops) == ERR_PTR(-EINVAL));
    free(old);
    free(catalog);

    /* Highest legal position, plus candidates just outside the array. */
    static struct natflow_dpi_app_meta full[NATFLOW_DPI_CATALOG_MAX];
    for (unsigned i = 0; i < ARRAY_SIZE(full); i++) {
        full[i] = apps[0];
        full[i].app_id = i + 1;
    }
    full[ARRAY_SIZE(full) - 1].app_id = 0xf001;
    ops.apps = full;
    ops.app_count = ARRAY_SIZE(full);
    catalog = catalog_merge(NULL, &ops);
    fallbacks = 0;
    check(&ops, 0xf001);
    assert(!fallbacks);
    check(&ops, 0xf002);
    check(&ops, 0xffff);
    free(catalog);
    printf("PASS: %u direct IDs, rollback, sparse u32 IDs and full catalog\n", n);
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    source = directory / "index.c"
    source.write_text(model)
    binary = directory / "index"
    subprocess.run(shlex.split(os.environ.get("CC", "cc")) +
                   ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(binary)],
                   check=True)
    subprocess.run([str(binary)], check=True)
