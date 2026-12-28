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
#include <stdbool.h>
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

#define NATFLOW_REFCOUNT_USES_REFCOUNT_T (API >= 4)
#define NATFLOW_HAVE_NF_CT_IS_EXPIRED (API >= 3)
#define IP_CT_DIR_ORIGINAL 0
#define unlikely(x) (x)
struct nf_conn {
    struct { unsigned use; } ct_general;
    bool confirmed, expired;
};
struct nf_conntrack_tuple_hash { struct nf_conn *ct; int dir; };
#define nf_ct_tuplehash_to_ctrack(h) ((h)->ct)
#define NF_CT_DIRECTION(h) ((h)->dir)
static bool acquired, checked, published;
static bool REFCOUNT_inc_not_zero(unsigned *use)
{
    assert(!held && !bh);
    acquired = !NATFLOW_REFCOUNT_USES_REFCOUNT_T;
    checked = published = false;
    if (!*use)
        return false;
    ++*use;
    return true;
}
#define smp_acquire__after_ctrl_dep() (acquired = true)
#define nf_ct_is_confirmed(c) (assert(acquired && (c)->ct_general.use == 2), checked = true, (c)->confirmed)
#define smp_rmb() (assert(checked), published = true)
#define nf_ct_is_expired(c) (assert(published), (c)->expired)
#define nf_ct_put(c) (assert((c)->ct_general.use == 2), --(c)->ct_general.use)
"""

main = r"""
int main(void)
{
    struct natflow_ct_scan scan;
    struct hlist_nulls_head *head;
    struct nf_conn ct = {0};
    struct nf_conntrack_tuple_hash h = { &ct, IP_CT_DIR_ORIGINAL };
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
    assert(!natflow_ct_scan_get(&h) && !checked && ct.ct_general.use == 0);
    ct.ct_general.use = 1; /* The slab slot now belongs to an unconfirmed object. */
    assert(!natflow_ct_scan_get(&h) && checked && ct.ct_general.use == 1);
    ct.confirmed = true;
    h.dir = 1;
    assert(!natflow_ct_scan_get(&h) && ct.ct_general.use == 1);
    h.dir = 0;
#if NATFLOW_HAVE_NF_CT_IS_EXPIRED
    ct.expired = true;
    bool expired = false;
    assert(natflow_ct_scan_get_entry(&h, &expired) == &ct && expired);
    nf_ct_put(&ct);
    assert(!natflow_ct_scan_get(&h) && ct.ct_general.use == 1);
    ct.expired = false;
    assert(natflow_ct_scan_get_entry(&h, &expired) == &ct && !expired);
    nf_ct_put(&ct);
#endif
    assert(natflow_ct_scan_get(&h) == &ct && published && ct.ct_general.use == 2);
    nf_ct_put(&ct);
    assert(ct.ct_general.use == 1);
    return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "scan"
    for api, name in enumerate(("single lock", "bucket locks", "lock function",
                                "global hash, atomic_t", "global hash, refcount_t")):
        subprocess.run([*shlex.split(os.getenv("CC", "cc")), "-std=gnu11", "-Wall", "-Wextra",
                        "-Werror", "-Wno-unused-parameter", f"-DAPI={api}", "-x", "c", "-", "-o", exe],
                       input=header + helpers + main, text=True, check=True)
        subprocess.run([exe], check=True)
        print(f"PASS conntrack scan, {name}")
