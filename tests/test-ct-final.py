#!/usr/bin/env python3
"""Exercise shared DPI attribution and the optional conntrack unlink observer."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]
source = (root / "natflow_conntrack.c").read_text()
types = (root / "natflow_history.h").read_text()
prod = types[types.index("enum natflow_flow_state {"):types.index("extern const char")]
prod += "".join(line for line in (root / "natflow.h").read_text().splitlines(True)
                if line.startswith("#define NF_FF_QUIC_DIAG_"))
prod += r"""
#if NF_CT_UNLINK_API_VERSION == 1
static struct natflow_final_flow history[3];
static unsigned records, unknown_records;
static void natflow_unknown_init(void) { assert(active); }
static void natflow_unknown_exit(void) { assert(!active); }
static void natflow_unknown_account(const struct nf_conntrack_tuple *t,
                                    const struct natflow_final_flow *flow, unsigned upload)
{
    assert(!locked && t->dst.protonum == IPPROTO_UDP && upload == 1);
    assert(flow->state == NATFLOW_FLOW_UNKNOWN && flow->end == NATFLOW_DPI_END_BUDGET);
    assert(flow->host_miss == 2 && flow->quic_diag == 4 && flow->upload_bytes == 80);
    ++unknown_records;
}
static bool started, stopped;
static void natflow_history_init(void)
{
    assert(active && refs == 1 && !started);
    started = true;
}
static void natflow_history_account(const struct natflow_final_flow *flow)
{
    assert(active && !locked && records < ARRAY_SIZE(history));
    history[records++] = *flow;
}
static void natflow_history_exit(void)
{
    assert(!active && refs == 1);
    stopped = true;
}
#endif
"""
prod += source[source.index("const char * const natflow_flow_states[]"):source.index("static unsigned int conntrackinfo_print_dpi")]
prod += source[source.index("#if defined(CONFIG_NATFLOW_DPI) && defined(NF_CT_UNLINK_API_VERSION)"):
               source.index("/* read one and clear one */")]
header = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CONFIG_NATFLOW_DPI 1
#define NATFLOW_DPI_APP_UNKNOWN 0
#define NF_FF_DPI_USE 1
#define NF_FF_L7_DPI_PACKET_DONE 2
struct seq_file { FILE *f; };
#define seq_printf(m, ...) fprintf((m)->f, __VA_ARGS__)
#define seq_puts(m, s) fputs(s, (m)->f)

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64, atomic64_t;
union nf_inet_addr { u32 ip; struct in6_addr in6; };

#define atomic64_read(p) (*(p))
#define atomic64_add(n, p) (*(p) += (n))
#define atomic64_inc(p) (++*(p))
#define READ_ONCE(x) (x)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define IP_CT_DIR_ORIGINAL 0
#define IP_CT_DIR_REPLY 1
#define IPS_NATFLOW_USER 1
#define IPS_NATCAP_PEER 2
#define IPS_DYING 4
typedef struct { u32 app_id, status, dpi_automaton; } natflow_t;
struct nf_conntrack_tuple {
    struct { union nf_inet_addr u3; int l3num; } src;
    struct { int protonum; } dst;
};
struct nf_conn_acct { struct { u64 packets, bytes; } counter[2]; };
struct nf_conn {
    int *net, status;
    int lock;
    struct nf_conn *master;
    struct { struct nf_conntrack_tuple tuple; } tuplehash[2];
    struct nf_conn_acct *acct;
    natflow_t *session;
};
static int *locked;
static natflow_t *completing;
static void spin_lock_bh(int *lock)
{
    assert(!locked);
    /* A packet finishes classification just before the observer gets the lock. */
    if (completing) {
        completing->app_id = 4;
        completing->status = NF_FF_L7_DPI_PACKET_DONE;
        completing = NULL;
    }
    locked = lock;
}
static void spin_unlock_bh(int *lock)
{
    assert(locked == lock);
    locked = NULL;
}
#define natflow_session_get_safe(ct) ((ct)->session)

static int init_net;
#define net_eq(a, b) ((a) == (b))
#define nf_ct_net(ct) ((ct)->net)
#define nf_conn_acct_find(ct) ((ct)->acct)
#define ipv6_addr_equal(a, b) (!memcmp(a, b, sizeof(struct in6_addr)))

#if NF_CT_UNLINK_API_VERSION == 1
typedef void (*observer)(struct nf_conn *);
static observer active;
static bool available, busy;
static int refs;
static int register_cb(observer fn)
{
    assert(refs == 1 && !active);
    if (busy)
        return -1;
    active = fn;
    return 0;
}
static void unregister_cb(observer fn)
{
    assert(refs == 1 && active == fn);
    active = NULL;
}
static struct nf_ct_unlink_api {
    unsigned version;
    int (*register_cb)(observer);
    void (*unregister_cb)(observer);
} nf_ct_unlink_api = {1, register_cb, unregister_cb};
#define symbol_get(sym) (available ? (refs++, &(sym)) : NULL)
#define symbol_put(sym) do { assert(!active && refs == 1); refs--; } while (0)
#endif
"""

tests = r"""
static void expect(const char *expected)
{
    char buf[1024];
    struct seq_file m = {fmemopen(buf, sizeof(buf), "w")};
    assert(m.f);
    natflow_ct_final_show(&m);
    fclose(m.f);
    if (strcmp(buf, expected)) {
        fprintf(stderr, "Unexpected output:\n%s", buf);
        assert(0);
    }
}

/* The listing uses the same user and direction even without the unlink API. */
static void check_attribution(void)
{
    struct natflow_final_flow flow = {};
    struct nf_conn user = {.status = IPS_NATFLOW_USER | IPS_DYING};
    struct nf_conn parent = {.master = &user};
    struct nf_conn ct = {.net = &init_net, .master = &user};
    struct nf_conntrack_tuple *orig = &ct.tuplehash[0].tuple, *reply = &ct.tuplehash[1].tuple;
    struct nf_conntrack_tuple *id = &user.tuplehash[0].tuple;
    orig->dst.protonum = IPPROTO_TCP;
    orig->src.l3num = reply->src.l3num = AF_INET;
    orig->src.u3.ip = 1;
    reply->src.u3.ip = 2;
    id->src = orig->src;
    assert(natflow_ct_business(&ct) && natflow_ct_user(&ct, &flow));
    assert(flow.family == AF_INET && flow.user_ip.ip == 1);
    assert(natflow_ct_upload_dir(&ct, &flow) == IP_CT_DIR_ORIGINAL);
    id->src = reply->src;
    assert(natflow_ct_user(&ct, &flow) && natflow_ct_upload_dir(&ct, &flow) == IP_CT_DIR_REPLY);
    orig->src = reply->src;
    assert(natflow_ct_upload_dir(&ct, &flow) == -EINVAL);
    ct.master = &parent;
    orig->dst.protonum = IPPROTO_UDP;
    orig->src.l3num = reply->src.l3num = AF_INET6;
    assert(inet_pton(AF_INET6, "2001:db8::1", &orig->src.u3.in6) == 1);
    assert(inet_pton(AF_INET6, "2001:db8::2", &reply->src.u3.in6) == 1);
    assert(natflow_ct_upload_dir(&ct, &flow) == -EINVAL);
    id->src = reply->src;
    assert(natflow_ct_user(&ct, &flow) && flow.family == AF_INET6);
    assert(natflow_ct_upload_dir(&ct, &flow) == IP_CT_DIR_REPLY);
    parent.master = NULL;
    assert(!natflow_ct_user(&ct, &flow));
    ct.net = NULL;
    assert(!natflow_ct_business(&ct));
    ct.net = &init_net;
    orig->dst.protonum = IPPROTO_ICMP;
    assert(!natflow_ct_business(&ct));
}

int main(void)
{
    check_attribution();
    struct natflow_final_flow flow = {.app_id = 4};
    struct nf_conn empty = {0};
    assert(natflow_ct_dpi_state(&empty, &flow) == NATFLOW_FLOW_UNTRACKED);
    assert(!flow.app_id && !locked);
    assert(!strcmp(natflow_flow_states[natflow_flow_state(0, 0)], "untracked"));
    assert(!strcmp(natflow_flow_states[natflow_flow_state(0, NF_FF_DPI_USE)], "pending"));
    assert(!strcmp(natflow_flow_states[natflow_flow_state(0, NF_FF_DPI_USE | NF_FF_L7_DPI_PACKET_DONE)], "unknown"));
    assert(!strcmp(natflow_flow_states[natflow_flow_state(4, NF_FF_L7_DPI_PACKET_DONE)], "matched"));
    natflow_ct_unlink_init();
    expect("ct_final=unsupported\n");
    natflow_ct_unlink_exit();
#if NF_CT_UNLINK_API_VERSION == 1
    assert(!refs && !active);
    available = true;
    nf_ct_unlink_api.version = 2;
    natflow_ct_unlink_init();
    expect("ct_final=unsupported\n");
    nf_ct_unlink_api.version = 1;
    nf_ct_unlink_api.unregister_cb = NULL;
    natflow_ct_unlink_init();
    expect("ct_final=unsupported\n");
    nf_ct_unlink_api.unregister_cb = unregister_cb;
    busy = true;
    natflow_ct_unlink_init();
    expect("ct_final=busy\n");
    natflow_ct_unlink_exit();
    assert(!refs && !active);
    busy = false;
    natflow_ct_unlink_init();
    assert(refs == 1 && active);

    natflow_t nf = {.status = NF_FF_DPI_USE};
    struct nf_conn_acct acct = {.counter = {{10, 5000000000ULL}, {2, 80}}};
    struct nf_conn user = {.status = IPS_NATFLOW_USER | IPS_DYING};
    struct nf_conn parent = {.master = &user};
    struct nf_conn ct = {.net = &init_net, .master = &user, .status = IPS_DYING,
                         .session = &nf, .acct = &acct};
    struct nf_conntrack_tuple *orig = &ct.tuplehash[0].tuple, *reply = &ct.tuplehash[1].tuple;
    struct nf_conntrack_tuple *id = &user.tuplehash[0].tuple;
    orig->dst.protonum = IPPROTO_TCP;
    orig->src.l3num = reply->src.l3num = AF_INET;
    orig->src.u3.ip = 1;
    reply->src.u3.ip = 2;
    id->src = orig->src;
    completing = &nf;
    active(&ct);  /* IPv4, matched, direct dying user */
    assert(!completing && !locked);
    /* A late write by another reference must not change the settled record. */
    acct.counter[0].bytes += 40;
    assert(records == 1 && history[0].user_ip.ip == 1 && history[0].family == AF_INET);
    assert(history[0].app_id == 4 && history[0].state == NATFLOW_FLOW_MATCHED);
    assert(history[0].upload_bytes == 5000000000ULL && history[0].download_bytes == 80);
    acct.counter[0].bytes -= 40;
    nf.app_id = 0;
    nf.status |= 4U << NF_FF_QUIC_DIAG_SHIFT;
    nf.dpi_automaton = (NATFLOW_DPI_END_BUDGET << 24) | (2U << 16);
    ct.master = &parent;
    orig->dst.protonum = IPPROTO_UDP;
    orig->src.l3num = reply->src.l3num = AF_INET6;
    assert(inet_pton(AF_INET6, "2001:db8::1", &orig->src.u3.in6) == 1);
    assert(inet_pton(AF_INET6, "2001:db8::2", &reply->src.u3.in6) == 1);
    id->src = reply->src;
    active(&ct);  /* IPv6, unknown, reply direction uploads */
    nf.status = NF_FF_DPI_USE;
    active(&ct);  /* pending */
    assert(records == 3 && history[1].family == AF_INET6);
    assert(ipv6_addr_equal(&history[1].user_ip.in6, &reply->src.u3.in6));
    assert(!history[1].app_id && history[1].state == NATFLOW_FLOW_UNKNOWN);
    assert(!history[2].app_id && history[2].state == NATFLOW_FLOW_PENDING);
    assert(history[1].upload_packets == 2 && history[1].download_packets == 10);

    ct.acct = NULL;
    active(&ct);  /* no accounting */
    orig->src = reply->src;
    active(&ct);  /* both match */
    id->src.l3num = AF_INET;
    active(&ct);  /* neither matches */
    parent.master = NULL;
    active(&ct);  /* no user */
    ct.status |= IPS_NATCAP_PEER;
    active(&ct);
    ct.status = IPS_NATFLOW_USER;
    active(&ct);
    ct.status = 0;
    ct.net = NULL;
    active(&ct);
    ct.net = &init_net;
    orig->dst.protonum = IPPROTO_ICMP;
    active(&ct);
    orig->dst.protonum = IPPROTO_UDP;
    nf.status = 0;
    active(&ct);
    ct.session = NULL;
    active(&ct);
    expect("ct_final=ready\nct_final_matched=1\nct_final_unknown=1\nct_final_pending=1\n"
           "ct_final_no_user=1\nct_final_bad_direction=2\nct_final_no_acct=1\n"
           "ct_final_upload_packets=14\nct_final_upload_bytes=5000000160\n"
           "ct_final_download_packets=22\nct_final_download_bytes=10000000080\n");
    assert(records == 3 && unknown_records == 1 && started && !stopped);
    natflow_ct_unlink_exit();
    assert(!refs && !active && stopped);
#endif
    return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp) / "ct-final.c"
    src.write_text(header + prod + tests)
    cc = shlex.split(os.environ.get("CC", "cc"))
    for version, flags in (
        ("absent", []),
        ("final put only", ["-DNF_CT_FINAL_API_VERSION=1"]),
        ("v1", ["-DNF_CT_UNLINK_API_VERSION=1"]),
        ("incompatible", ["-DNF_CT_UNLINK_API_VERSION=2"]),
    ):
        exe = Path(tmp) / "ct-final"
        subprocess.run([*cc, "-std=gnu11", "-Wall", "-Wextra", "-Werror", *flags,
                        str(src), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
        print(f"PASS conntrack unlink observer, API {version}")
