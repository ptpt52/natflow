#!/usr/bin/env python3
"""Run the DPI history store against deterministic collisions and concurrent producers."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
header = (root / "natflow_history.h").read_text()
source = (root / "natflow_history.c").read_text()
prod = header[header.index("enum natflow_flow_state {"):header.index("extern const char")]
prod += source[source.index("#define HISTORY_MIN_ENTRIES"):source.index("/* One seq_file record")]
prod += source[source.index("void natflow_history_init("):source.index("#else")] + "#endif\n"
ring = (root / "natflow_unknown.c").read_text()
for filename, enum in (("natflow_l7.h", "natflow_l7_quic_diag"),
                       ("natflow_dpi.h", "natflow_dpi_event_source")):
    text = (root / filename).read_text()
    begin = text.index("enum " + enum + " {")
    prod += text[begin:text.index("};", begin) + 2] + "\n"
prod += ring[ring.index("const char *natflow_unknown_end("):ring.index("#if defined(NF_CT_UNLINK_API_VERSION)")]
prod += ring[ring.index("#define UNKNOWN_SLOTS"):ring.index("void natflow_unknown_show(")]
prod += ring[ring.index("static void *unknown_start("):ring.index("static void unknown_stop(")]

model = r"""
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
union nf_inet_addr { u32 ip, all[4]; struct in6_addr in6; };
struct nf_conntrack_tuple {
    struct { union nf_inet_addr u3; struct { u16 all; } u; u8 protonum; } src, dst;
};
struct seq_file { void *private; };
#define SEQ_START_TOKEN ((void *)1)
#define READ_ONCE(n) __atomic_load_n(&(n), __ATOMIC_RELAXED)
#define WRITE_ONCE(n, v) __atomic_store_n(&(n), (v), __ATOMIC_RELAXED)
#define DEFINE_RAW_SPINLOCK(m) raw_spinlock_t m
#define HZ 100
#define INITIAL_JIFFIES 0
#define get_jiffies_64() 300
#define div_u64(n, d) ((n)/(d))
#define U16_MAX UINT16_MAX
#define BUILD_BUG_ON(x) _Static_assert(!(x), #x)
#define struct_size(p, member, n) (sizeof(*(p)) + (n) * sizeof((p)->member[0]))
#define is_power_of_2(n) ((n) && !((n) & ((n)-1)))
#define get_random_u32() 0U
#define CONFIG_NATFLOW_DPI 1
#define NF_CT_UNLINK_API_VERSION 1
#define pr_warn(...) ((void)0)
static bool authorized;
#define ns_capable(ns, cap) authorized
static int history_device;
#define misc_register(dev) (*(dev) = 1, 0)
#define misc_deregister(dev) (*(dev) = 0)
/* Adjacent IPv4 addresses use adjacent buckets. Step by 32 for collisions. */
#define jhash2(key, len, seed) ((key)[0] ^ (seed))
static int kstrtouint(const char *s, int base, unsigned *out)
{
    char *end;
    unsigned long v = strtoul(s, &end, base);
    if (end == s || *end || v > UINT32_MAX)
        return -EINVAL;
    *out = v;
    return 0;
}
static unsigned fail_at;
static void *vzalloc(size_t size)
{
    return fail_at && !--fail_at ? NULL : calloc(1, size);
}
#define vfree free
typedef int atomic_t;
typedef uint64_t atomic64_t;
#define atomic64_inc(p) __atomic_fetch_add(p, 1, __ATOMIC_RELAXED)
#define atomic64_add(v, p) __atomic_fetch_add(p, v, __ATOMIC_RELAXED)
static int atomic_fetch_add_unless(atomic_t *p, int inc, int limit)
{
    int n = __atomic_load_n(p, __ATOMIC_RELAXED);
    while (n != limit && !__atomic_compare_exchange_n(p, &n, n + inc, 0, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {}
    return n;
}
typedef unsigned char raw_spinlock_t;
#define raw_spin_lock_init(p) (*(p) = 0)
#define raw_spin_lock_irqsave(p, f) do { (f) = 0; while (__atomic_test_and_set(p, __ATOMIC_ACQUIRE)) {} } while (0)
#define raw_spin_unlock_irqrestore(p, f) do { (void)(f); __atomic_clear(p, __ATOMIC_RELEASE); } while (0)
#define DEFINE_MUTEX(m) pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER
#define mutex_lock(p) assert(!pthread_mutex_lock(p))
#define mutex_unlock(p) assert(!pthread_mutex_unlock(p))
static pthread_rwlock_t readers = PTHREAD_RWLOCK_INITIALIZER;
#define __rcu
#define rcu_dereference(p) __atomic_load_n(&(p), __ATOMIC_ACQUIRE)
#define rcu_access_pointer rcu_dereference
#define rcu_assign_pointer(p, v) __atomic_store_n(&(p), v, __ATOMIC_RELEASE)
#define RCU_INIT_POINTER rcu_assign_pointer
static void synchronize_rcu(void)
{
    assert(!pthread_rwlock_wrlock(&readers));
    assert(!pthread_rwlock_unlock(&readers));
}
"""

checks = r"""
static void submit(struct natflow_final_flow flow)
{
    assert(!pthread_rwlock_rdlock(&readers));
    natflow_history_account(&flow);
    assert(!pthread_rwlock_unlock(&readers));
}
static void command(const char *s, int expected)
{
    assert(natflow_history_control(s) == expected);
}
static struct natflow_final_flow sample = {
    .family = AF_INET, .state = NATFLOW_FLOW_MATCHED, .app_id = 8194,
    .upload_packets = 3, .upload_bytes = 5000000000ULL,
    .download_packets = 7, .download_bytes = 8000000000ULL
};
static void *producer(void *arg)
{
    struct natflow_final_flow f = sample;
    for (unsigned i = 0; i < 10000; i++) {
        f.user_ip.ip = i % 2 ? (uintptr_t)arg : 0;
        submit(f);
    }
    return NULL;
}
static void concurrent(bool reset)
{
    pthread_t threads[8];
    command("history_clear", 0);
    for (uintptr_t i = 0; i < 8; i++)
        assert(!pthread_create(&threads[i], NULL, producer, (void *)(i + 1)));
    if (reset) {
        for (int i = 0; i < 10; i++) {
            command("history_clear", 0);
            command("history_enable=0", 0);
            command("history_enable=1", 0);
        }
    }
    for (int i = 0; i < 8; i++)
        assert(!pthread_join(threads[i], NULL));
    if (!reset) {
        assert(history_table->used == 9 && !history_table->insert_failed);
        for (int i = 0; i < 9; i++) {
            struct history_entry *e = &history_table->entries[i];
            u64 n = e->user_ip.ip ? 5000 : 40000;
            assert(e->connections == n && e->upload_bytes == n * sample.upload_bytes);
            assert(e->download_bytes == n * sample.download_bytes);
            assert(e->upload_packets == 3*n && e->download_packets == 7*n);
        }
    }
}

static void check_unknown(void)
{
    struct natflow_final_flow f = {.upload_bytes = 19, .download_bytes = 20,
        .family = AF_INET6, .state = NATFLOW_FLOW_UNKNOWN, .host_miss = 3,
        .end = NATFLOW_DPI_END_BUDGET};
    struct nf_conntrack_tuple t = {.dst.protonum = IPPROTO_UDP};
    assert(natflow_unknown_control("1") == -EPERM);
    authorized = true;
    assert(natflow_unknown_control("1") == -EOPNOTSUPP);
    available = true;
    assert(natflow_unknown_control("42x") == -EINVAL);
    natflow_unknown_account(&t, &f, 1);
    assert(!samples && !cutoff);
    assert(!natflow_unknown_control("40"));
    natflow_unknown_account(&t, &f, 1);
    assert(!samples->recorded);
    f.upload_bytes++;
    natflow_unknown_account(&t, &f, 1);
    assert(samples->recorded == 1);
    f.download_bytes = UINT64_MAX;
    for (int i = 1; i <= 135; ++i) {
        t.src.u.all = htons(i);
        natflow_unknown_account(&t, &f, 1);
    }
    fail_at = 1;
    assert(natflow_unknown_control("41") == -ENOMEM);
    assert(!natflow_unknown_control("40"));
    assert(samples->recorded == 136 && cutoff == 40);
    struct seq_file m = {.private = samples};
    loff_t pos = 0;
    void *v = unknown_start(&m, &pos);
    assert(v == SEQ_START_TOKEN);
    for (int i = 135; i >= 8; --i) {
        v = unknown_next(&m, v, &pos);
        const struct unknown_entry *e = v;
        assert(e && e->sport == i && e->proto == IPPROTO_UDP && e->upload == 1);
        assert(e->up == 20 && e->down == UINT64_MAX && e->ended == 3);
        assert(e->miss == 3 && e->end == NATFLOW_DPI_END_BUDGET);
    }
    assert(!unknown_next(&m, v, &pos));
    /* The sample carries the same parser progress as the live snapshot.
     * Never reinterpret a partial hello as a host lookup or a missing SNI. */
    f.host_miss = 0;
    f.quic_diag = NATFLOW_L7_QUIC_INCOMPLETE;
    t.dst.u.all = htons(443);
    natflow_unknown_account(&t, &f, 1);
    pos = 1;
    const struct unknown_entry *q = unknown_start(&m, &pos);
    assert(q && !q->miss && q->quic_diag == f.quic_diag && q->dport == 443);
    assert(!strcmp(natflow_unknown_miss(q->miss), "none"));
    assert(!strcmp(natflow_unknown_reason(q->end, q->miss), "no_evidence"));
    assert(!strcmp(natflow_unknown_quic(q->end, q->miss, q->quic_diag), " dpi_quic=incomplete"));
    unsigned miss = q->miss | NATFLOW_DPI_MISS_NO_SNI;
    assert(!strcmp(natflow_unknown_reason(q->end, miss), "no_sni"));
    assert(!*natflow_unknown_quic(q->end, miss, q->quic_diag));
    miss |= NATFLOW_DPI_EVENT_SOURCE_QUIC;
    assert(!strcmp(natflow_unknown_miss(miss), "quic"));
    assert(!strcmp(natflow_unknown_reason(q->end, miss), "domain_miss"));
    assert(!*natflow_unknown_quic(q->end, miss, q->quic_diag));
    assert(!*natflow_unknown_quic(0, q->miss, q->quic_diag));
    assert(!natflow_unknown_control("41") && !samples->recorded);
    assert(!natflow_unknown_control("0") && !samples && !cutoff);
    authorized = false;
}

int main(void)
{
    check_unknown();
    struct natflow_final_flow f = sample;
    struct history_dump dump;
    command("history_enable=1", -EOPNOTSUPP);
    natflow_history_init();
    command("history_enable=1", -EPERM);
    authorized = true;
    submit(f);
    assert(!history_table && history_capacity == 4096);
    command("history_capacity=63", -EINVAL);
    command("history_capacity=65", -EINVAL);
    command("history_capacity=65536", -EINVAL);
    command("history_capacity=64x", -EINVAL);
    command("history_enable=01", -EINVAL);
    command("history_clearx", -EINVAL);
    command("history_capacity=64", 0);
    fail_at = 2;
    command("history_enable=1", -ENOMEM);
    assert(!history_active && !history_table);
    command("history_enable=1", 0);
    command("history_enable=1", 0);
    command("history_capacity=128", -EBUSY);
    submit(f);
    f.user_ip.all[2] = 1;
    submit(f);  /* Unused IPv4 bytes must not affect equality. */
    f.app_id++;
    submit(f);
    f.family = AF_INET6;
    submit(f);
    f.user_ip.all[3]++;
    submit(f);
    f.app_id = 0;
    f.state = NATFLOW_FLOW_UNKNOWN;
    submit(f);
    f.state = NATFLOW_FLOW_PENDING;
    submit(f);
    assert(history_table->used == 6 && history_table->entries[0].connections == 2);
    command("history_enable=0", 0);
    submit(f);
    assert(history_table->entries[5].connections == 1);
    command("history_capacity=128", -EBUSY);
    command("history_enable=1", 0);
    submit(f);
    assert(history_table->entries[5].connections == 2);
    fail_at = 1;
    command("history_clear", -ENOMEM);
    assert(history_active == history_table && history_table->used == 6);
    command("history_clear", 0);
    f = sample;
    for (int i = 0; i < 17; i++) {
        f.user_ip.ip = 32*i;
        submit(f);
    }
    submit(sample); /* Hit at the end of a full chain. */
    assert(history_table->used == 16 && history_table->entries[0].connections == 2);
    assert(history_table->chain_full == 1 && history_table->insert_failed == 1);
    assert(history_copy_bucket(history_table, history_hash(history_table, &sample), &dump) == 16);
    assert(dump.entries[15].connections == 2 && dump.entries[0].user_ip.ip == 15 * 32);
    command("history_clear", 0);
    for (int i = 0; i < 66; i++) {
        f.user_ip.ip = i;
        submit(f);
    }
    submit(sample);
    assert(history_table->used == 64 && history_table->entries[0].connections == 2);
    assert(!history_table->chain_full && history_table->insert_failed == 2);
    assert(history_table->overflow_upload_packets == 6 && history_table->overflow_download_packets == 14);
    assert(history_table->overflow_upload_bytes == 10000000000ULL);
    assert(history_table->overflow_download_bytes == 16000000000ULL);
    concurrent(false);
    concurrent(true);
    command("history_enable=0", 0);
    command("history_clear", 0);
    assert(!history_table && !history_active);
    command("history_capacity=32768", 0);
    command("history_enable=1", 0);
    for (int i = 0; i < 32768; i++) {
        f.user_ip.ip = i;
        submit(f);
    }
    submit(f);
    assert(history_table->entries[32767].connections == 2 && !history_table->insert_failed);
    natflow_history_exit();
    assert(!history_active && !history_table && !history_device);
    return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp) / "history.c"
    exe = Path(tmp) / "history"
    src.write_text(model + prod + checks)
    cc = shlex.split(os.environ.get("CC", "cc"))
    subprocess.run([*cc, "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2", "-pthread",
                    "-fsanitize=address,undefined", "-no-pie", str(src), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
    print("PASS unknown sampling threshold, allocation failure, newest 128, reset and disable")
    print("PASS DPI history collisions, pool exhaustion, 64-bit totals, pause, clear and concurrency")
