#!/usr/bin/env python3
"""Exercise the fastnat retirement code with colliding and reused slots."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


source = (Path(__file__).resolve().parents[1] / "natflow_path.c").read_text()
header = (Path(__file__).resolve().parents[1] / "natflow.h").read_text()
helpers = header[header.index("static inline int simple_test_bit("):
                 header.index("static inline unsigned int uintmindiff(")]
helpers += header[header.index("static __always_inline __be32 natflow_port_pair("):
                  header.index("static __always_inline u32 natflow_hash_mix(")]
fastnat = (Path(__file__).resolve().parents[1] / "natflow_fastnat.h").read_text()
helpers += fastnat[fastnat.index("static __always_inline bool natflow_fastnat_match4_ports("):
                   fastnat.index("struct natflow_fastnat_output {")]
helpers += source[source.index("static inline void natflow_fastnat_retire("):
                 source.index("static bool natflow_pppoe_route")]

user = (Path(__file__).resolve().parents[1] / "natflow_user.h").read_text()
helpers += user[user.index("static inline bool natflow_user_sync_token_ctrl"):
                user.index("#define NATFLOW_USERINFO_EVENT_VERSION")]
start = source.index("static int natflow_fastnat_user_policy")
helpers += source[start:source.index("\n}\n", start) + 3]

helpers += source[source.index("static inline void natflow_fastnat_defer"):
                  source.index("static noinline int natflow_fastnat_publish")]

# Run both production publication loops up to hardware setup. The test already
# has matching slots, so only the slot selection and timestamp need publishing.
helpers += r"""
static int natflow_fastnat_publish(struct nf_conn *ct, const natflow_t *nf,
                                   int dir, u16 magic, u32 *hash)
{
    bool expired;
    int slot = natflow_fastnat_select_slot(&ct->tuplehash[dir].tuple, *hash, jiffies, &expired);
    if (slot < 0) return slot;
    *hash = slot;
    natflow_fast_nat_table[slot].magic = magic;
    natflow_fast_nat_table[slot].jiffies = jiffies;
    return 0;
}
"""
for family, label in ((4, "fastnat_check:"), (6, "fastnat_check6:")):
    start = source.rindex("for (d = 0; d < NF_FF_DIR_MAX; d++) {", 0, source.index(label))
    end = source.index("} /* for (d = 0; d < NF_FF_DIR_MAX; d++) */", start)
    helpers += f"static void publish{family}(struct nf_conn *ct, natflow_t *nf, u16 path_magic)\n"
    helpers += "{\n    int d;\n" + source[start:end + 1] + "\n}\n"

fixture = r"""
#include <errno.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <netinet/in.h>
typedef uint8_t u8;
typedef uint16_t u16, __be16;
typedef uint32_t u32, __be32;
#define noinline __attribute__((noinline))
#define READ_ONCE(v) __atomic_load_n(&(v), __ATOMIC_RELAXED)
#define WRITE_ONCE(v, x) __atomic_store_n(&(v), x, __ATOMIC_RELAXED)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define natflow_hash_skip(hash) false
#define FASTNAT_L3NUM_IPV6 0x40
#define FASTNAT_PROTO_TCP 0x10
#define FASTNAT_PROTO_UDP 0x20
#define NFN_PROTO_ENC(p) ((p) == IPPROTO_TCP ? FASTNAT_PROTO_TCP : FASTNAT_PROTO_UDP)
#define NATFLOW_FF_TIMEOUT_LOW (25 * HZ)
#define NATFLOW_FF_TIMEOUT_HIGH 3000
#define IP_CT_DIR_ORIGINAL 0
#define IP_CT_DIR_REPLY 1
#define NF_FF_USER_USE_BIT 1
#define NATFLOW_USER_BYPASS_BIT 2
#define clear_bit(n, p) (*(p) &= ~(1UL << (n)))
#define ipv6_addr_equal(a, b) (!memcmp(a, b, sizeof(struct in6_addr)))
union addr { u32 ip, ip6[4]; struct in6_addr in6; };
struct endpoint { union addr u3; struct { u16 all; } u; u8 l3num; union { u8 protonum, protocol, nexthdr; }; };
struct nf_conntrack_tuple { struct endpoint src, dst; };
struct nf_conn {
    struct { struct nf_conntrack_tuple tuple; } tuplehash[2];
    unsigned long status;
    struct { struct { struct { u8 flags; } seen[2]; } tcp; } proto;
};
#define IP_CT_TCP_FLAG_BE_LIBERAL 1
#define iph (&ct->tuplehash[0].tuple.dst)
#define IPV6H iph
#define swap(a, b) do { __typeof__(a) tmp = a; a = b; b = tmp; } while (0)
typedef struct { unsigned int status; u16 qos_id, ff_fail_second; } natflow_t;
typedef struct { unsigned long status; int auth_status; } natflow_fakeuser_t;
#define NF_FF_TOKEN_CTRL_BIT 5
#define NF_FF_TOKEN_CTRL (1U << NF_FF_TOKEN_CTRL_BIT)
#define NF_FF_ORIGINAL_CHECK_BIT 12
#define NF_FF_REPLY_CHECK_BIT 13
#define NF_FF_ORIGINAL_CHECK (1U << NF_FF_ORIGINAL_CHECK_BIT)
#define NF_FF_REPLY_CHECK (1U << NF_FF_REPLY_CHECK_BIT)
#define NF_FF_DIR_ORIGINAL 0
#define NF_FF_DIR_MAX 2
#define NF_FF_FAIL_BIT 14
#define NF_FF_FAIL (1U << NF_FF_FAIL_BIT)
#define HZ 100
#define unlikely(x) (x)
#define IPS_NATFLOW_USER_TOKEN_CTRL_BIT 17
#define test_bit(n, p) (!!(*(p) & (1UL << (n))))
#define natflow_fakeuser_data(u) (u)
#define AUTH_BLOCK 6
#define NATFLOW_INFO(...) ((void)0)
typedef struct {
    u32 saddr, daddr, saddr6[4], daddr6[4];
    u16 magic, ifindex, owner_cpu;
    union {
        struct { u16 source, dest; };
        u32 ports;
    };
    unsigned long jiffies, keepalive_jiffies;
    u8 flags;
} natflow_fastnat_node_t;
static unsigned long jiffies = 10000;
static natflow_fastnat_node_t natflow_fast_nat_table[2 * NATFLOW_FASTNAT_TABLE_WAYS];
/* Map each direction into a known bucket so every other way can be occupied. */
#define natflow_hash_v4(s, d, sp, dp) (((sp) & 1) * NATFLOW_FASTNAT_TABLE_WAYS)
#define natflow_hash_v6(s, d, sp, dp) natflow_hash_v4(s, d, sp, dp)
"""

cases = r"""
static void run(int family, int protocol, u16 magic)
{
    struct nf_conn ct = {.status = 1 << NATFLOW_USER_BYPASS_BIT};
    natflow_t nf = {};
    const unsigned int ways = NATFLOW_FASTNAT_TABLE_WAYS;
    natflow_fastnat_node_t *orig = &natflow_fast_nat_table[ways - 1];
    natflow_fastnat_node_t *reply = &natflow_fast_nat_table[2 * ways - 1];
    natflow_fastnat_node_t unrelated;
    for (int d = 0; d < 2; d++) {
        struct nf_conntrack_tuple *t = &ct.tuplehash[d].tuple;
        t->src.l3num = family; t->dst.protonum = protocol;
        t->src.u.all = 40 + d; t->dst.u.all = 41 - d;
        t->src.u3.ip6[0] = 1 + d; t->dst.u3.ip6[0] = 2 - d;
        t->src.u3.ip6[3] = 123 + d; t->dst.u3.ip6[3] = 234 - d;
        for (unsigned int w = 0; w < ways; w++) {
            natflow_fastnat_node_t *n = &natflow_fast_nat_table[d * ways + w];
            *n = (natflow_fastnat_node_t){.magic = magic, .jiffies = jiffies, .ifindex = 7,
                .source = t->src.u.all, .dest = t->dst.u.all,
                .saddr = t->src.u3.ip, .daddr = t->dst.u3.ip,
                .flags = NFN_PROTO_ENC(protocol) | (family == AF_INET6 ? FASTNAT_L3NUM_IPV6 : 0)};
            memcpy(n->saddr6, t->src.u3.ip6, sizeof(n->saddr6));
            memcpy(n->daddr6, t->dst.u3.ip6, sizeof(n->daddr6));
            if (w + 1 < ways) n->flags ^= FASTNAT_L3NUM_IPV6;
        }
    }
    /* TRY_OFFLOAD reopens just the sampled direction. A busy but valid peer
     * stays installed. An expired peer must be rebuilt even on one-way traffic. */
    void (*publish)(struct nf_conn *, natflow_t *, u16) = family == AF_INET ? publish4 : publish6;
    const unsigned int both = NF_FF_ORIGINAL_CHECK | NF_FF_REPLY_CHECK;
    for (int d = 0; d < 2; ++d) {
        natflow_fastnat_node_t *peer = d ? orig : reply;
        const unsigned int peer_check = d ? NF_FF_ORIGINAL_CHECK : NF_FF_REPLY_CHECK;
        nf.status = peer_check;
        peer->owner_cpu = 1;
        peer->jiffies = jiffies - NATFLOW_FF_TIMEOUT_LOW + 1;
        publish(&ct, &nf, magic);
        assert(nf.status == both && peer->jiffies == jiffies && peer->owner_cpu == 1);
        nf.status = peer_check;
        peer->magic++;
        publish(&ct, &nf, magic);
        assert(nf.status == (both & ~peer_check) && natflow_fastnat_may_publish(&nf));
        peer->owner_cpu = 0;
        publish(&ct, &nf, magic);
        assert(nf.status == both && peer->magic == magic);
        nf.status = peer_check;
        peer->jiffies = jiffies - NATFLOW_FF_TIMEOUT_LOW;
        publish(&ct, &nf, magic);
        if (d == IP_CT_DIR_REPLY) {
            /* The original direction has already been visited this time. */
            assert(nf.status == NF_FF_REPLY_CHECK && natflow_fastnat_may_publish(&nf));
            publish(&ct, &nf, magic);
        }
        assert(nf.status == both && peer->jiffies == jiffies);
    }
    nf.status = 0;
    assert(!natflow_fastnat_expire_tuple(&ct.tuplehash[0].tuple, magic, 8));
    assert(!natflow_fastnat_expire_tuple(&ct.tuplehash[0].tuple, (u16)(magic + 1), 7));
    /* Same family, ports and protocol, but a different address in the bucket. */
    struct nf_conntrack_tuple miss = ct.tuplehash[1].tuple;
    miss.dst.u3.ip6[family == AF_INET6 ? 3 : 0] ^= 1;
    assert(!natflow_fastnat_expire_tuple(&miss, magic, -1));
    /* The matching way is busy, with a hole before it. Never duplicate it. */
    bool expired;
    const struct nf_conntrack_tuple *key = &ct.tuplehash[0].tuple;
    const unsigned int last = ways - 1;
    assert(natflow_fastnat_select_slot(&miss, 0, jiffies, &expired) == -ENOSPC);
    natflow_fast_nat_table[0].jiffies = 0;
    orig->owner_cpu = 2;
    assert(natflow_fastnat_select_slot(key, 0, jiffies, &expired) == -EAGAIN);
    orig->jiffies = 0;
    assert(natflow_fastnat_select_slot(key, 0, jiffies, &expired) == -EAGAIN);
    assert(natflow_fastnat_select_slot(&miss, 0, jiffies, &expired) == 0 && expired);
    natflow_fast_nat_table[0].jiffies = jiffies;
    assert(natflow_fastnat_select_slot(&miss, 0, jiffies, &expired) == -EAGAIN);
    orig->owner_cpu = 0;
    assert(natflow_fastnat_select_slot(&miss, 0, jiffies, &expired) == (int)last && expired);
    orig->jiffies = jiffies;
    assert(natflow_fastnat_select_slot(key, 0, jiffies, &expired) == (int)last && !expired);
    /* Last probed reverse way belongs to another protocol. */
    reply->flags ^= FASTNAT_PROTO_TCP | FASTNAT_PROTO_UDP;
    memcpy(&unrelated, reply, sizeof(unrelated));
    natflow_fastnat_block_conn(&ct, &nf, magic);
    assert(nf.status == 1U << NF_FF_USER_USE_BIT && ct.status == 0);
    assert(orig->magic != magic && orig->jiffies < jiffies - NATFLOW_FF_TIMEOUT_HIGH);
    assert(!memcmp(reply, &unrelated, sizeof(*reply)));
    for (unsigned int i = 0; i < 2 * ways; i++) {
        if (&natflow_fast_nat_table[i] == orig) continue;
        assert(natflow_fast_nat_table[i].magic == magic && natflow_fast_nat_table[i].jiffies == jiffies);
    }
    /* The retired slot has since been reused by a flow with another destination port. */
    orig->dest++;
    orig->magic = magic;
    orig->jiffies = jiffies;
    reply->flags ^= FASTNAT_PROTO_TCP | FASTNAT_PROTO_UDP;
    natflow_fastnat_block_conn(&ct, NULL, magic);
    assert(orig->magic == magic && orig->jiffies == jiffies);
    assert(reply->magic != magic && reply->jiffies < jiffies - NATFLOW_FF_TIMEOUT_HIGH);
    orig->dest--;
    reply->magic = magic;
    reply->jiffies = jiffies;
    natflow_fastnat_block_conn(&ct, &nf, magic);
    assert(orig->magic != magic && reply->magic != magic);

    orig->magic = reply->magic = magic;
    nf.status = (1U << NF_FF_ORIGINAL_CHECK_BIT) | (1U << NF_FF_REPLY_CHECK_BIT);
    natflow_fakeuser_t user = {.status = 1UL << IPS_NATFLOW_USER_TOKEN_CTRL_BIT};
    assert(natflow_fastnat_user_policy(&ct, &nf, &user, magic) < 0);
    assert(orig->magic != magic && reply->magic != magic);
    assert(nf.status & NF_FF_TOKEN_CTRL);
    user.status = 0;
    nf.qos_id = 1;
    assert(natflow_user_sync_token_ctrl(&nf, &user));
    nf.qos_id = 0;
    assert(!natflow_user_sync_token_ctrl(&nf, &user));
    assert(nf.status == 0);
}
static void retry(void)
{
    const unsigned int both = NF_FF_ORIGINAL_CHECK | NF_FF_REPLY_CHECK;
    natflow_t nf = {.status = both};

    natflow_fastnat_slot_failed(&nf, 1, -EAGAIN);
    assert(natflow_fastnat_may_publish(&nf) && nf.status == NF_FF_ORIGINAL_CHECK);
    nf.status = both;
    jiffies = 65534UL * HZ;
    natflow_fastnat_slot_failed(&nf, 0, -ENOSPC);
    jiffies += 7 * HZ;
    assert(!natflow_fastnat_may_publish(&nf));
    jiffies += HZ;
    assert(natflow_fastnat_may_publish(&nf) && nf.status == NF_FF_REPLY_CHECK);
    nf.status = both;
    natflow_fastnat_slot_failed(&nf, 0, -ENOSPC);
    natflow_fastnat_slot_failed(&nf, 1, -ENOSPC);
    jiffies += 15 * HZ;
    assert(natflow_fastnat_may_publish(&nf) && !nf.status);
    nf.status = both;
    natflow_fastnat_defer(&nf);
    jiffies += 8 * HZ;
    assert(natflow_fastnat_may_publish(&nf) && nf.status == NF_FF_REPLY_CHECK);
}
int main(void)
{
    retry();
    run(AF_INET, IPPROTO_TCP, 42); run(AF_INET6, IPPROTO_TCP, 0);
    run(AF_INET, IPPROTO_UDP, 0); run(AF_INET6, IPPROTO_UDP, 42);
    return 0;
}
"""

with tempfile.TemporaryDirectory() as directory:
    test = Path(directory) / "expiry"
    for ways in (2, 4):
        subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-std=gnu11", "-O2", "-Wall", "-Werror",
                        f"-DNATFLOW_FASTNAT_TABLE_WAYS={ways}", "-x", "c", "-", "-o", test],
                       input=fixture + helpers + cases, text=True, check=True)
        subprocess.run([test], check=True)
        print(f"PASS {ways}-way IPv4/IPv6 TCP/UDP retirement, collision, token policy, peer retry and owned slot reuse")
