#!/usr/bin/env python3
"""Exercise the real PPPoE ingress correction with mocked conntrack and PPP devices."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
header = (root / 'natflow.h').read_text()
types = header[header.index('typedef struct natflow_route_t {'):header.index('struct nf_conn;')]
path = (root / 'natflow_path.c').read_text()
route = path[path.index('static bool natflow_pppoe_route('):path.index('static void natflow_ppp_learn(')]
route += path[path.index('static const natflow_route_t *natflow_ingress_route('):
              path.index('\n#endif\n\nconst struct net_device *natflow_session_ingress_dev(')]
route += path[path.index('static bool natflow_pppoe_ingress('):
              path.index('\n#endif\n\nvoid natflow_session_learn(')]
code = path[path.index('static bool natflow_pppoe_rx_match('):
            path.index('static inline void natflow_fastnat_prepare_learn(')]
actions = (root / 'natflow_fastnat.h').read_text()
actions = actions[actions.index('enum natflow_fastnat_action {'):actions.index('static __always_inline bool')]

fixture = r"""
#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16, __be16;
typedef int64_t s64;
#define noinline __attribute__((noinline))
#define NF_ACCEPT 1
#define NF_DROP 0
#define ARPHRD_PPP 512
#define IFF_PPPOE (1U << 25)
#define PPP_IP 0x0021
#define PPP_IPV6 0x0057
#define ETH_HLEN 14
#define PPPOE_SES_HLEN 8
#define ETH_P_PPP_SES 0x8864
#define IP_CT_DIR_ORIGINAL 0
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define smp_rmb() ((void)0)
struct ethhdr { u8 h_dest[6], h_source[6]; u16 h_proto; };
#define ETH(p) ((struct ethhdr *)(p))
struct net { int id; } init_net, other_net;
struct net_device {
    int type, ifindex;
    unsigned flags;
    bool up;
    struct net *net;
};
static struct net_device wan = {.net=&init_net}, ppp;
#define dev_net(d) ((d)->net)
#define net_eq(a,b) ((a)==(b))
#define netif_running(d) ((d)->up)
#define netif_carrier_ok(d) ((d)->up)
enum ip_conntrack_info { ORIG, REPLY };
struct nf_conn_counter { s64 packets, bytes; };
struct nf_conn_acct { struct nf_conn_counter counter[2]; };
struct nf_conntrack_tuple { int dummy; };
struct nf_conn {
    bool confirmed, dying;
    struct nf_conn_acct acct;
    natflow_t *nf;
    struct { struct nf_conntrack_tuple tuple; } tuplehash[2];
};
struct sk_buff {
    struct net_device *dev;
    int len, protocol, nexthdr;
    unsigned char *head, *network;
    struct nf_conn *ct;
};
struct nf_conntrack_tuple_hash { unsigned dir; } hash;
static struct nf_conn ct, other;
static bool enabled, found, ignore, drop, changed, extra, reset_bytes, reverse;
static int refs, calls, closes, lookups, acct_reads;
static u8 expected_family;
#define ip_hdr(s) (s)
#define ipv6_hdr(s) (s)
#define skb_network_header(s) ((s)->network)
#define nf_ct_get_tuplepr(s,o,f,n,t) ((void)(t), (n) != NULL && (f) == expected_family)
#define natflow_nf_conntrack_find_get(n,t) (++lookups, found ? (++refs, &hash) : NULL)
static struct nf_conn *nf_ct_tuplehash_to_ctrack(struct nf_conntrack_tuple_hash *h)
{
    assert(h == &hash);
    return &ct;
}
#define NF_CT_DIRECTION(h) ((h)->dir)
#define natflow_session_get_safe(c) ((c)->confirmed ? (c)->nf : NULL)
#define nf_ct_is_dying(c) ((c)->dying)
#define nf_conn_acct_find(c) (++acct_reads, enabled ? &(c)->acct : NULL)
#define nf_ct_put(c) assert(--refs == 0)
#define nf_ct_get(s,i) (*(i) = hash.dir ^ reverse, (s)->ct)
#define CTINFO2DIR(i) ((unsigned int)(i))
#define atomic64_read(p) (*(p))
static s64 atomic64_cmpxchg(s64 *p, s64 old, s64 val)
{
    if (reset_bytes && p == &ct.acct.counter[hash.dir].bytes)
        *p = 0;
    return __sync_val_compare_and_swap(p, old, val);
}
static unsigned int track(struct sk_buff *s)
{
    ++calls;
    if (drop)
        return NF_DROP;
    s->ct = changed ? &other : &ct;
    if (enabled && !ignore) {
        struct nf_conn_counter *c = &s->ct->acct.counter[hash.dir ^ reverse];
        c->packets += 1 + extra;
        c->bytes += s->len * (1 + extra);
    }
    return NF_ACCEPT;
}
#define nf_conntrack_in_compat(n,f,h,s) (assert((f) == expected_family), track(s))
#define natflow_session_ingress_dev(c,d) (&wan)
static bool natflow_fastnat_expire_tuple(struct nf_conntrack_tuple *t, u16 magic, int ifindex)
{
    assert(magic == 7 && refs == found);
    if (ifindex == -1)
        assert(t == &ct.tuplehash[!hash.dir].tuple);
    ++closes;
    return true;
}
"""

cases = r"""
enum scenario {
    NORMAL, CLOSE, PPP_CLOSE, TRANSIT, NO_ACCT, DYING, FIRST, ZEROED, NO_SESSION,
    WRONG_DIR, STALE, BRIDGED, NO_WIRE_ROUTE, WRONG_IFINDEX, NON_PPP,
    WRONG_NET, DOWN, FLAG_ONLY, FLAG_NO_ROUTE, WRONG_PROTO, SHORT_HEAD,
    NO_PPP_WORD, NO_ETHER_TYPE,
    RESET_BYTES, DROP_SECOND, TCP_IGNORE, TCP_MISS, TCP_CHANGED, TCP_DIR, TCP_CLOSE_MISS, TCP_CLOSE_DROP, TCP_RACE
};
static void check(int which, bool tcp)
{
    unsigned int dir = hash.dir;
    int len = expected_family == AF_INET ? 1028 : 1048;
    u8 proto[2] = {0, expected_family == AF_INET ? PPP_IP : PPP_IPV6};
    struct sk_buff s = {.dev=&wan, .len=len, .head=proto, .network=proto+2,
                        .protocol=tcp ? IPPROTO_TCP : IPPROTO_UDP};
    natflow_t nf = {.magic=7, .status=dir ? NF_FF_ORIGINAL_OK : NF_FF_REPLY_OK};
    natflow_route_t *r = &nf.rroute[!dir];
    struct nf_conn_counter *c = &ct.acct.counter[dir];
    int action = which == CLOSE ? NATFLOW_FF_TCP_CLOSE : NATFLOW_FF_NO_ACTION;

    s.nexthdr = s.protocol;
    r->l2_head_len = ETH_HLEN + PPPOE_SES_HLEN;
    ETH(r->l2_head)->h_proto = htons(ETH_P_PPP_SES);
    ppp = (struct net_device){.type=ARPHRD_PPP, .net=&init_net, .ifindex=23, .up=true};
    nf.ppp[!dir] = ppp.ifindex;
    ct = (struct nf_conn){.confirmed=true, .nf=&nf};
    other = ct;
    calls = closes = lookups = acct_reads = 0;
    found = enabled = true;
    drop = ignore = changed = extra = reset_bytes = reverse = false;
    if (which == NO_ACCT) enabled = false;

    /* Only FIN/RST expiry needs a lookup at the physical device. */
    assert(natflow_ingress_track(&s, expected_family, 7, action) == NF_ACCEPT);
    assert(calls == 1 && refs == 0 && lookups == (which == CLOSE));
    assert(!acct_reads && closes == 2 * (which == CLOSE));
    lookups = closes = 0;
    assert(c->packets == enabled && c->bytes == enabled*len);
    if (which == TRANSIT) return;

    s.dev = &ppp;
    s.ct = NULL;
    switch (which) {
    case DYING: ct.dying = true; break;
    case FIRST: ct.confirmed = false; break;
    case ZEROED: *c = (struct nf_conn_counter){}; break;
    case NO_SESSION: ct.nf = NULL; break;
    case WRONG_DIR: nf.status = dir ? NF_FF_REPLY_OK : NF_FF_ORIGINAL_OK; break;
    case STALE: nf.magic++; break;
    case BRIDGED: nf.status |= NF_FF_BRIDGE; break;
    case NO_WIRE_ROUTE: r->l2_head_len = ETH_HLEN; break;
    case WRONG_IFINDEX: nf.ppp[!dir]++; break;
    case NON_PPP: ppp.type = 1; ppp.flags = IFF_PPPOE; break;
    case WRONG_NET: ppp.net = &other_net; break;
    case DOWN: ppp.up = false; break;
    case FLAG_ONLY: ppp.flags = IFF_PPPOE; s.head = s.network; break;
    case FLAG_NO_ROUTE: ppp.flags = IFF_PPPOE; r->l2_head_len = ETH_HLEN; break;
    case WRONG_PROTO: proto[1] = 0xfd; break;
    case SHORT_HEAD: s.head++; break;
    case NO_PPP_WORD: s.head = s.network; break;
    case NO_ETHER_TYPE: ETH(r->l2_head)->h_proto = htons(0x0800); break;
    case RESET_BYTES: reset_bytes = true; break;
    case DROP_SECOND: drop = true; break;
    case TCP_IGNORE: ignore = true; *c = (struct nf_conn_counter){8,8*len}; break;
    case TCP_CLOSE_MISS: case TCP_MISS: found = false; break;
    case TCP_CLOSE_DROP: drop = true; break;
    case TCP_CHANGED: changed = true; break;
    case TCP_DIR: reverse = true; break;
    case TCP_RACE: extra = true; break;
    default: break;
    }
    bool close = which == PPP_CLOSE || which == TCP_CLOSE_MISS || which == TCP_CLOSE_DROP;
    action = close ? NATFLOW_FF_TCP_CLOSE : NATFLOW_FF_NO_ACTION;
    assert(natflow_ingress_track(&s, expected_family, 7, action) ==
           (drop ? NF_DROP : NF_ACCEPT));
    assert(calls == 2 && refs == 0 && lookups <= 1 && (tcp || !lookups));
    assert(closes == (close ? 1 + found : 0));
    assert(acct_reads <= 1);
    if (which == NORMAL || which == PPP_CLOSE) assert(lookups == tcp && acct_reads == 1);
    if (which == WRONG_PROTO || which == SHORT_HEAD || which == NO_PPP_WORD ||
        which == WRONG_NET || which == NON_PPP || which == DOWN)
        assert(!lookups && !acct_reads);
    switch (which) {
    case NORMAL: case CLOSE: case PPP_CLOSE: case FLAG_ONLY: case ZEROED:
    case DROP_SECOND: case TCP_CHANGED: case TCP_DIR: case TCP_CLOSE_DROP:
        assert(c->packets == 1 && c->bytes == len); break;
    case NO_ACCT: assert(!c->packets && !c->bytes); break;
    case RESET_BYTES: assert(c->packets == 2 && !c->bytes); break;
    case TCP_IGNORE: assert(c->packets == 8 && c->bytes == 8*len); break;
    case TCP_RACE: assert(c->packets == 3 && c->bytes == 3*len); break;
    default: assert(c->packets == 2 && c->bytes == 2*len); break;
    }
    assert(ct.acct.counter[!dir].packets == reverse);
    assert(other.acct.counter[dir].packets == changed);
}
int main(void)
{
    for (int v6=0; v6<2; ++v6) {
        expected_family = v6 ? AF_INET6 : AF_INET;
        for (hash.dir=0; hash.dir<2; ++hash.dir)
            for (int i=NORMAL; i<=TCP_RACE; ++i) {
                check(i, true);
                if (i<TCP_IGNORE && i!=CLOSE && i!=PPP_CLOSE) check(i, false);
            }
    }
}
"""
with tempfile.TemporaryDirectory() as tmp:
    source = Path(tmp) / 'pppoe.c'
    binary = Path(tmp) / 'pppoe'
    source.write_text('\n'.join((types, fixture, actions, route, code, cases)))
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) + [
        '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-O1', '-g',
        '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
        str(source), '-o', str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print('PPPoE ingress: dual-stack accounting, PPP flag, protocol fallback and reverse route PASS')
