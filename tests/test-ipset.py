#!/usr/bin/env python3
"""Check ipset kadt locking at kernel API boundaries without loading the module."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
compat = (root / "natflow_compat.h").read_text()
common = (root / "natflow_common.c").read_text()
prod = compat[compat.index("#define NATFLOW_KERNEL_BEFORE"):compat.index("#define NATFLOW_NF_HOOK_OPS")]
prod += compat[compat.index("#define NATFLOW_IP_SET_USES_RWLOCK"):compat.index("#define NATFLOW_HAVE_IP_SET_STATE_API")]
prod += common[common.index("static inline int natflow_ip_set_update("):common.index("const char *const hooknames")]

fixture = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#define KERNEL_VERSION(x,y,z) (((x)<<16) | ((y)<<8) | (z))
#define unlikely(x) (x)
#define NFPROTO_UNSPEC 0
#define IPSET_FLAG_RETURN_NOMATCH 1
#define IPSET_TYPE_NOMATCH 1
#define IPSET_ERR_TYPE_MISMATCH 10
struct sk_buff;
struct xt_action_param;
struct ip_set;
struct ip_set_adt_opt { int family, dim, cmdflags; };
enum ipset_adt { IPSET_TEST, IPSET_ADD, IPSET_DEL };
struct variant {
    int (*kadt)(struct ip_set *, const struct sk_buff *, const struct xt_action_param *,
                enum ipset_adt, struct ip_set_adt_opt *);
#if HAS_REGION
    bool region_lock;
#endif
};
struct type { int dimension, features; };
struct ip_set { int family, lock; struct type *type; struct variant *variant; };
enum { NONE, READ, WRITE, RCU, SPIN };
static int held, expected_write, adds, dels, test_result;
static void acquire(int kind) { assert(held == NONE); held = kind; }
static void release(int kind) { assert(held == kind); held = NONE; }
#define read_lock_bh(l) acquire(READ)
#define read_unlock_bh(l) release(READ)
#define write_lock_bh(l) acquire(WRITE)
#define write_unlock_bh(l) release(WRITE)
#define spin_lock_bh(l) acquire(SPIN)
#define spin_unlock_bh(l) release(SPIN)
#define rcu_read_lock_bh() acquire(RCU)
#define rcu_read_unlock_bh() release(RCU)
static int kadt(struct ip_set *set, const struct sk_buff *skb, const struct xt_action_param *par,
                enum ipset_adt op, struct ip_set_adt_opt *opt)
{
    if (op == IPSET_TEST) {
        assert(held == EXPECT_READ);
        return test_result;
    }
    assert(held == expected_write);
    if (op == IPSET_ADD) adds++; else dels++;
    return -EEXIST;
}
"""
cases = r"""
int main(void)
{
    struct type type = {1, IPSET_TYPE_NOMATCH};
    struct variant variant = {.kadt = kadt};
    struct ip_set set = {2, 0, &type, &variant};
    struct ip_set_adt_opt opt = {2, 1, 0};

    assert(NATFLOW_HAVE_IP_SET_REGION_LOCK == HAS_REGION);
    for (int region = 0; region <= HAS_REGION; region++) {
#if HAS_REGION
        variant.region_lock = region;
#endif
        expected_write = region ? NONE : EXPECT_WRITE;
        adds = dels = 0;
        assert(natflow_ip_set_update(&set, NULL, NULL, IPSET_ADD, &opt) == -EEXIST);
        assert(natflow_ip_set_update(&set, NULL, NULL, IPSET_DEL, &opt) == -EEXIST);
        test_result = -EAGAIN;
        assert(natflow_ip_set_test(&set, NULL, NULL, &opt) == 1);
        test_result = 0;
        assert(natflow_ip_set_test(&set, NULL, NULL, &opt) == 0);
        assert(held == NONE && adds == 2 && dels == 1);
    }
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "ipset"
    for version, read, write, region in (
        ("4.1.0", "READ", "WRITE", 0), ("4.2.0", "RCU", "SPIN", 0),
        ("4.15.0", "RCU", "SPIN", 0), ("5.4.23", "RCU", "SPIN", 0),
        ("5.4.24", "RCU", "SPIN", 1), ("5.5.7", "RCU", "SPIN", 0),
        ("5.5.8", "RCU", "SPIN", 1), ("5.6.0", "RCU", "SPIN", 1),
        ("6.4.0", "RCU", "SPIN", 1), ("6.5.0", "NONE", "SPIN", 1),
    ):
        flags = [f"-DLINUX_VERSION_CODE=KERNEL_VERSION({version.replace('.', ',')})",
                 f"-DEXPECT_READ={read}", f"-DEXPECT_WRITE={write}", f"-DHAS_REGION={region}"]
        subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-std=gnu11", "-Wall", "-Werror",
                        "-O2", *flags, "-x", "c", "-", "-o", exe],
                       input=fixture + prod + cases, text=True, check=True)
        subprocess.run([exe], check=True)
        print(f"PASS ipset {version} test, add, del and completion")
