#!/usr/bin/env python3
"""Exercise conntrack scan helpers with the different kernel lock protocols."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


source = (Path(__file__).resolve().parents[1] / "natflow_common.h").read_text()
helpers = source[source.index("struct natflow_ct_scan {"):
                 source.index("static inline void *natflow_ct_ext_krealloc")]

header = r"""
#include <assert.h>
#include <stddef.h>

typedef int spinlock_t;
static spinlock_t *held;
static unsigned locks, bh;
#if API == 0
static spinlock_t nf_conntrack_lock;
#else
#define CONNTRACK_LOCKS 2
static spinlock_t nf_conntrack_locks[CONNTRACK_LOCKS];
#endif
#define NATFLOW_HAVE_NF_CONNTRACK_LOCK_FN (API >= 2)
#define NATFLOW_HAVE_NF_CONNTRACK_GLOBAL_HASH (API >= 3)
#define local_bh_disable() (++bh)
static void take(spinlock_t *lock)
{
    assert(!held && bh == 1);
    held = lock;
    locks++;
}
#if NATFLOW_HAVE_NF_CONNTRACK_LOCK_FN
#define nf_conntrack_lock(lock) take(lock)
#else
#define spin_lock_bh(lock) (local_bh_disable(), take(lock))
#endif
static void spin_unlock_bh(spinlock_t *lock)
{
    assert(held == lock && bh == 1);
    held = NULL;
    bh--;
}

struct hlist_nulls_head { int first; };
#define INIT_HLIST_NULLS_HEAD(h, bucket) ((h)->first = -1)
static struct hlist_nulls_head table[4] = { [3] = { 42 } };
#if NATFLOW_HAVE_NF_CONNTRACK_GLOBAL_HASH
#define nf_conntrack_hash (assert(held), table)
#define nf_conntrack_htable_size (assert(held), 4)
#else
static struct { struct { unsigned htable_size; struct hlist_nulls_head *hash; } ct; }
    net = { { 4, table } };
#define init_net (assert(held), net)
#endif
"""

main = r"""
int main(void)
{
    struct natflow_ct_scan scan;
    struct hlist_nulls_head *head;
    natflow_ct_scan_init(&scan);
    assert(scan.size == 4 && locks == 1 && !held && !bh);
    head = natflow_ct_scan_bucket(&scan, 3);
    assert(head->first == 42 && !held && !bh);
#if NATFLOW_HAVE_NF_CONNTRACK_GLOBAL_HASH
    assert(head == &table[3] && locks == 1);
#else
    assert(locks == 2);
    table[3].first = 0;
    assert(head->first == 42);
    net.ct.htable_size = 1;
    net.ct.hash = NULL; /* Any dereference of the removed bucket is invalid. */
    head = natflow_ct_scan_bucket(&scan, 2);
    assert(head->first == -1 && locks == 3 && !held && !bh);
#endif
    return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "scan"
    for api, name in enumerate(("single lock", "bucket locks", "lock function", "global hash")):
        subprocess.run([*shlex.split(os.getenv("CC", "cc")), "-std=gnu11", "-Wall", "-Wextra",
                        "-Werror", "-Wno-unused-parameter", f"-DAPI={api}", "-x", "c", "-", "-o", exe],
                       input=header + helpers + main, text=True, check=True)
        subprocess.run([exe], check=True)
        print(f"PASS conntrack scan, {name}")
