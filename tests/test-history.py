#!/usr/bin/env python3
"""Exercise DPI history and the combined read-only snapshot under churn."""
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
prod += source[source.index("/* Immutable after"):source.index("static void *stats_row")]
prod += source[source.index("static void *stats_row"):source.index("static void *stats_seq_start")]
prod += source[source.index("static void stats_show_overflow"):source.index("static const struct seq_operations stats_seq_ops")]
prod += source[source.index("void natflow_history_init("):source.index("#else")] + "#endif\n"

model = r"""
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef unsigned long long u64;
union nf_inet_addr { u32 ip, all[4]; struct in6_addr in6; };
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
struct natflow_stats;
static void natflow_ct_scan(struct natflow_stats *s);
struct seq_file { struct natflow_stats *private; FILE *out; };
#define SEQ_START_TOKEN ((void *)1)
#define SEQ_SKIP 1
#define seq_printf(m, ...) fprintf((m)->out, __VA_ARGS__)
#define seq_putc(m, c) fputc(c, (m)->out)
#define history_show_key(m, e) seq_printf(m, "key=%u", (e)->user_ip.ip)
static int history_device, stats_device;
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
#define ATOMIC_INIT(v) (v)
#define atomic_read(p) __atomic_load_n(p, __ATOMIC_RELAXED)
#define atomic_set(p, v) __atomic_store_n(p, v, __ATOMIC_RELAXED)
#define atomic_inc(p) __atomic_fetch_add(p, 1, __ATOMIC_RELAXED)
#define atomic64_read atomic_read
#define atomic64_set atomic_set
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
#define cond_resched() ((void)0)
#define mutex_lock_interruptible(p) pthread_mutex_lock(p)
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
static unsigned scans, changes, extra_keys;
static void natflow_ct_scan(struct natflow_stats *s)
{
    struct natflow_final_flow f = sample;
    if (++scans <= changes)
        submit(sample); /* unlink after the history copy, ahead of the cursor */
    natflow_stats_account(s, &sample, true);
    natflow_stats_account(s, &sample, false);
    for (unsigned i = 0; i < extra_keys; i++) {
        f.user_ip.ip = 1000 + i;
        natflow_stats_account(s, &f, true);
    }
}

static void check_rows(struct natflow_stats *s)
{
    char buf[2048];
    unsigned emitted = 0, skipped = 0;
    struct seq_file m = {s, fmemopen(buf, sizeof(buf), "w")};
    assert(m.out);
    for (loff_t pos = 0; ; pos++) {
        void *row = stats_row(s, pos);
        if (!row)
            break;
        if (stats_seq_show(&m, row) == SEQ_SKIP)
            skipped++;
        else
            emitted++;
    }
    assert(!fclose(m.out) && emitted == 2 && skipped == 1);
    assert(!strncmp(buf, "# history_enable=1 ", 19));
    assert(strstr(buf, " raced=1 history_overflow_connections=0 "));
    assert(strstr(buf, " resident_overflow_connections=0 "));
    assert(!strcmp(strchr(buf, '\n') + 1,
        "key=0 connections=4 active_connections=1 closing_connections=1 history_connections=2"
        " upload_bytes=20000000000 download_bytes=32000000000 upload_packets=12 download_packets=28"
        " resident_upload_bytes=10000000000 resident_download_bytes=16000000000"
        " resident_upload_packets=6 resident_download_packets=14\n"));
}

static void snapshots(void)
{
    struct natflow_stats s = {0};
    struct history_entry *e;
    assert(!stats_opened && stats_available && stats_device);
    /* A full history table and its overflow do not consume the resident pool. */
    extra_keys = 65;
    assert(!stats_build(&s) && scans == 1 && s.enabled && !s.raced);
    assert(s.closed->used == 64 && s.closed->insert_failed == 2);
    assert(s.closed->overflow_upload_bytes == 2 * sample.upload_bytes);
    assert(s.resident->used == 64 && s.resident->insert_failed == 2);
    assert(s.resident->overflow_download_bytes == 2 * sample.download_bytes);
    e = stats_peer(s.closed, &s.resident->entries[0]);
    assert(e && e->connections == 2 && stats_peer(s.resident, e) == s.resident->entries);
    assert(!stats_peer(s.closed, &s.resident->entries[1]));
    command("history_clear", 0);
    assert(s.generation != history_generation && e->upload_bytes == 2 * sample.upload_bytes);
    stats_free(&s);
    extra_keys = 0;

    for (unsigned i = 1; i <= 5; i++) {
        fail_at = i;
        assert(stats_build(&s) == -ENOMEM && !s.resident && !s.closed && !s.active);
    }
    scans = 0;
    changes = 1;
    extra_keys = 65;
    fail_at = 6; /* The retry must reuse all five allocations. */
    assert(!stats_build(&s) && scans == 2 && !s.raced);
    assert(fail_at == 1);
    fail_at = 0;
    assert(s.closed->used == 1 && s.closed->entries[0].connections == 1);
    assert(s.resident->used == 64 && s.resident->entries[0].connections == 2 && s.active[0] == 1);
    assert(s.resident->insert_failed == 2 && s.resident->overflow_upload_bytes == 2 * sample.upload_bytes);
    stats_free(&s);
    extra_keys = 0;
    scans = 0;
    changes = 2;
    assert(!stats_build(&s) && scans == 2 && s.raced);
    assert(s.closed->entries[0].connections == 2 && history_table->entries[0].connections == 3);
    assert(s.resident->entries[0].connections == 2 && s.active[0] == 1);
    check_rows(&s);
    stats_free(&s);

    command("history_enable=0", 0);
    assert(!stats_build(&s) && !s.enabled && !s.raced && s.closed->entries[0].connections == 3);
    stats_free(&s);
    command("history_clear", 0);
    assert(!stats_build(&s) && !s.enabled && !s.closed && s.resident->used == 1);
    assert(!stats_peer(s.closed, s.resident->entries));
    stats_free(&s);
    command("history_enable=1", 0);
}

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

int main(void)
{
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
    snapshots();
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
    assert(!history_active && !history_table && !history_device && !stats_device);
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
    print("PASS DPI history and snapshots: collisions, overflow, retries, pause, clear and concurrency")
