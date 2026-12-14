#!/usr/bin/env python3
"""Exercise the production ingress dispatcher up to the fastnat and slow-path calls."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]
path = (root / "natflow_path.c").read_text()
header = (root / "natflow_fastnat.h").read_text()
start = header.index("enum natflow_fastnat_action {")
actions = header[start:header.index("};", start) + 2]
start = path.index("enum natflow_path_stage {")
dispatcher = path[start:path.index("#endif /* CONFIG_NETFILTER_INGRESS */", start)]
fixture = r"""
#include <assert.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t u8;
#define noinline __attribute__((noinline))
#define unlikely(x) (x)
#define NFPROTO_NETDEV 5
#define NF_ACCEPT 1
#define NF_DROP 0
#define NF_STOLEN 2
#define PPP_IP 0x21
#define PPP_IPV6 0x57
#define PPPOE_SES_HLEN 8
#define PACKET_BROADCAST 1
#define PACKET_MULTICAST 2
#define NATFLOW_PATH_MAGIC_MASK 0xffff
#define atomic_read_acquire(p) 0x12345678
static int disabled;
enum ip_conntrack_info { UNUSED };
struct nf_hook_state { int pf; };
struct sk_buff {
    u16 protocol, ppp;
    unsigned len, network_header, transport_header, pkt_type;
    bool tracked, nonlinear, gso;
    union { struct iphdr v4; struct ipv6hdr v6; };
};
#define pppoe_proto(s) ((s)->ppp)
#define pskb_may_pull(s,n) ((s)->len >= (n))
#define skb_pull_rcsum(s,n) ((s)->len -= (n))
#define pskb_trim_rcsum(s,n) ((s)->len = (n), 0)
#define nf_ct_get(s,info) ((void)(info), (s)->tracked ? (s) : NULL)
#define ip_hdr(s) (&(s)->v4)
#define ipv6_hdr(s) (&(s)->v6)
#define IPV6H ((struct ipv6hdr *)iph)
#define ip_is_fragment(h) ((h)->frag_off)
#define ip_fast_csum(p,n) 0
#define ipv4_is_multicast(a) 0
#define ipv4_is_lbcast(a) 0
#define ipv6_addr_is_multicast(a) 0
#define natflow_user_ingress_ifname_learn_ipv4(s) ((void)0)
#define natflow_user_ingress_ifname_learn_ipv6(s) ((void)0)
#define natflow_user_ingress_ifname_learn(s,a,f) ((void)0)
#define skb_is_nonlinear(s) ((s)->nonlinear)
#define skb_is_gso(s) ((s)->gso)
static unsigned fast, slow, verdict, expected_pad;
static enum natflow_fastnat_action action;
static unsigned ingress(struct sk_buff *s, u16 magic, unsigned pad, enum natflow_fastnat_action *result, int v6)
{
    fast++;
    assert(fast == 1 && magic == 0x5678 && pad == expected_pad);
    assert(s->network_header == pad && s->transport_header == pad + (v6 ? 40 : 20));
    assert(s->protocol == htons(v6 ? ETH_P_IPV6 : ETH_P_IP));
    assert(s->len == 60);
    *result = action;
    return verdict;
}
#define natflow_fastnat_ingress4(s,m,p,r) ingress(s,m,p,r,0)
#define natflow_fastnat_ingress6(s,m,p,r) ingress(s,m,p,r,1)
"""
cases = r"""
static enum natflow_path_stage expected;
static unsigned natflow_path_slow(struct sk_buff *s, const struct nf_hook_state *state,
        u16 magic, unsigned pad, enum natflow_fastnat_action actual, enum natflow_path_stage stage)
{
    slow++;
    assert(slow == 1 && stage == expected && magic == 0x5678);
    assert(pad == expected_pad && s->network_header == pad);
    assert(actual == (fast ? action : NATFLOW_FF_NO_ACTION));
    return 42;
}
int main(void)
{
    for (int v6 = 0; v6 < 2; v6++)
    for (int ppp = 0; ppp < 2; ppp++)
    for (int mode = 0; mode < 16; mode++) {
        struct nf_hook_state state = {.pf = NFPROTO_NETDEV};
        struct sk_buff s = {.protocol = htons(ppp ? ETH_P_PPP_SES : (v6 ? ETH_P_IPV6 : ETH_P_IP)),
                            .ppp = htons(v6 ? PPP_IPV6 : PPP_IP), .len = 64 + ppp * 8};
        if (v6) {
            s.v6.version = 6;
            s.v6.payload_len = htons(20);
            s.v6.nexthdr = IPPROTO_TCP;
        } else {
            s.v4.version = 4;
            s.v4.ihl = 5;
            s.v4.tot_len = htons(60);
            s.v4.protocol = IPPROTO_TCP;
        }
        fast = slow = disabled = 0;
        verdict = NF_ACCEPT;
        action = NATFLOW_FF_NO_ACTION;
        expected_pad = ppp * 8;
        expected = v6 ? NATFLOW_PATH_CT6 : NATFLOW_PATH_CT4;
        unsigned result = 42, lookup = 1;
        switch (mode) {
        case 0: break;
        case 1: result = verdict = NF_STOLEN; break;
        case 2: result = verdict = NF_DROP; break;
        case 3: action = NATFLOW_FF_RELEARN; break;
        case 4: action = NATFLOW_FF_TRY_OFFLOAD; break;
        case 5: action = NATFLOW_FF_CLEAR_OFFLOAD; break;
        case 6: s.nonlinear = true; lookup = 0; break;
        case 7: s.nonlinear = s.gso = true; break;
        case 8: s.tracked = true; lookup = 0; expected = v6 ? NATFLOW_PATH_VLINE6 : NATFLOW_PATH_VLINE4; break;
        case 9: s.pkt_type = PACKET_MULTICAST; lookup = 0;
                expected = v6 ? NATFLOW_PATH_VLINE6 : NATFLOW_PATH_VLINE4; break;
        case 10: s.len = expected_pad + 12; lookup = 0; result = NF_DROP; break;
        case 11: state.pf = v6 ? AF_INET6 : AF_INET; expected_pad = lookup = 0;
                 expected = NATFLOW_PATH_PRE_ROUTING; break;
        case 12: disabled = 1; lookup = 0; result = NF_ACCEPT; break;
        case 13: action = NATFLOW_FF_TCP_CLOSE; break;
        case 14:
        case 15:
            if (v6) s.v6.nexthdr = IPPROTO_UDP;
            else s.v4.protocol = IPPROTO_UDP;
            if (mode == 15) {
                s.nonlinear = s.gso = true;
                lookup = 0;
            }
            break;
        }
        assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == result);
        assert(fast == lookup && slow == (result == 42));
    }
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "ingress"
    subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-std=gnu11", "-Wall", "-Werror",
                    "-O2", "-x", "c", "-", "-o", exe],
                   input=actions + "\n" + fixture + dispatcher + cases, text=True, check=True)
    subprocess.run([exe], check=True)
    print("PASS IPv4/IPv6 fastnat dispatch, verdicts, PPPoE offsets and slow-path handoff")
