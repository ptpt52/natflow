#!/usr/bin/env python3
"""Exercise the ingress dispatcher, including marked packets returned by the PPE."""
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
start = header.index("static __always_inline void natflow_fastnat_put_vlan(")
vlan_and_gso = header[start:header.index("void natflow_fastnat_sample(", start)]
start = path.rindex("#if NATFLOW_HAVE_HW_OFFLOAD", 0, path.index("bool natflow_ppe_returned("))
dispatcher = path[start:path.index("#endif /* CONFIG_NETFILTER_INGRESS */", start)]
fixture = r"""
#include <assert.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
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
#if NATFLOW_HAVE_HW_OFFLOAD
    struct net_device *dev;
    struct ethhdr eth;
    u32 hash;
    union {
        u32 vlan_all;
        struct { u16 vlan_proto, vlan_tci; };
    };
    u16 gso_size, pushed;
    bool tagged;
#endif
};
#define pppoe_proto(s) ((s)->ppp)
#define pskb_may_pull(s,n) ((s)->len >= (n))
#define skb_pull_rcsum(s,n) ((s)->len -= (n))
#define pskb_trim_rcsum(s,n) ((s)->len = (n), 0)
#define nf_ct_get(s,info) ((void)(info), (s)->tracked ? (s) : NULL)
#define ip_hdr(s) (&(s)->v4)
#define ipv6_hdr(s) (&(s)->v6)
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
static unsigned fast, slow, verdict, expected_pad, expected_len;
static enum natflow_fastnat_action action;
static unsigned ingress(struct sk_buff *s, u16 magic, unsigned pad, enum natflow_fastnat_action *result, int v6)
{
    fast++;
    assert(fast == 1 && magic == 0x5678 && pad == expected_pad);
    assert(s->network_header == pad && s->transport_header == pad + (v6 ? 40 : 20));
    assert(s->protocol == htons(v6 ? ETH_P_IPV6 : ETH_P_IP));
    assert(s->len == expected_len);
    *result = action;
    return verdict;
}
#define natflow_fastnat_ingress4(s,m,p,r) ingress(s,m,p,r,0)
#define natflow_fastnat_ingress6(s,m,p,r) ingress(s,m,p,r,1)
"""
ppe_fixture = r"""
#define HWNAT_QUEUE_MAPPING_MAGIC 0x8000
#define HWNAT_QUEUE_MAPPING_MAGIC_MASK 0xe000
#define HWNAT_QUEUE_MAPPING_HASH_MASK 0x1fff
#define NATFLOW_FASTNAT_TABLE_SIZE 8
#define NATFLOW_FF_TIMEOUT_LOW 25
#define FASTNAT_PROTO_TCP 0x10
#define FASTNAT_PROTO_UDP 0x20
#define FASTNAT_L3NUM_IPV6 0x40
#define FASTNAT_NO_ARP 4
#define FASTNAT_BRIDGE_FWD 8
#define FF_ETH_P_8021Q 0
#define FF_ETH_P_8021AD 1
#define FLOW_OFFLOAD_PATH_ETHERNET 1
#define FLOW_OFFLOAD_PATH_DEL 2
#define READ_ONCE(x) (x)
#define ulongmindiff(a,b) ((a) - (b))
#ifdef TEST_VLAN_ALL
#define skb_vlan_tag_present(s) (!!(s)->vlan_all)
#define __vlan_hwaccel_clear_tag(s) ((s)->vlan_all = 0)
#else
#define skb_vlan_tag_present(s) ((s)->tagged)
#define __vlan_hwaccel_clear_tag(s) ((s)->tagged = false)
#endif
#define eth_hdr(s) (&(s)->eth)
#define skb_network_header(s) ((s)->network_header)
#define skb_mac_header(s) 0
#define skb_push(s,n) ((s)->pushed = (n))
#define skb_reset_mac_header(s) ((void)0)
#define skb_shinfo(s) (s)
#define skb_cloned(s) false
#define pskb_expand_head(s,h,t,gfp) 0
static void __vlan_hwaccel_put_tag(struct sk_buff *s, u16 proto, u16 tci)
{
    s->tagged = true;
    s->vlan_proto = proto;
    s->vlan_tci = tci;
}
typedef struct { struct net_device *dev; u16 flags, vlan_proto, vlan_id; } flow_offload_hw_path_t;
struct net_device_ops {
    bool ndo_flow_offload;
    void (*ndo_flow_offload_check)(flow_offload_hw_path_t *);
};
struct net_device { const struct net_device_ops *netdev_ops; };
struct natflow_fastnat_output {
    struct net_device *outdev;
    u8 flags, vlan_proto;
    bool vlan_present;
    u16 vlan_tci, mtu;
};
typedef struct {
    unsigned long jiffies;
    u16 magic;
    struct natflow_fastnat_output output;
} natflow_fastnat_node_t;
static natflow_fastnat_node_t natflow_fast_nat_table[NATFLOW_FASTNAT_TABLE_SIZE];
#define natflow_fastnat_read_output(n,o,gso) (*(o) = (n)->output)
static const unsigned long jiffies = 100;
static bool hwnat, expect_ipv6;
#ifdef CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH
static bool hwnat_wed_disabled;
#endif
static unsigned sent, listed, deleted;
static struct net_device input_dev, output_dev;
static void dev_queue_xmit(struct sk_buff *s)
{
    assert(s->dev == &output_dev && s->pushed == ETH_HLEN);
    sent++;
}
static unsigned natflow_fastnat_xmit_list(struct sk_buff *s, struct natflow_fastnat_output *out,
        natflow_fastnat_node_t *node, unsigned long now, unsigned long last)
{
    assert(out->outdev == &output_dev && !node && !now && !last);
    listed++;
    return NF_STOLEN;
}
static natflow_fastnat_node_t *lookup_peer(natflow_fastnat_node_t *node, bool ipv6)
{
    assert(node == &natflow_fast_nat_table[3] && ipv6 == expect_ipv6);
    return &natflow_fast_nat_table[5];
}
#define nfn_invert_get(n) lookup_peer(n, false)
#define nfn_invert_get6(n) lookup_peer(n, true)
static void delete_pair(flow_offload_hw_path_t *del)
{
    assert(del->dev == &input_dev && del->flags == (FLOW_OFFLOAD_PATH_ETHERNET | FLOW_OFFLOAD_PATH_DEL));
    assert(del->vlan_proto == 3 && del->vlan_id == 5);
    deleted++;
}
static const struct net_device_ops ppe_ops = {true, delete_pair};
"""
ppe_cases = r"""
static void check_ppe(bool ipv6, bool ppp)
{
    struct nf_hook_state state = {.pf = NFPROTO_NETDEV};
    struct sk_buff packet = {
        .dev = &input_dev, .hash = HWNAT_QUEUE_MAPPING_MAGIC | 3, .vlan_tci = HWNAT_QUEUE_MAPPING_MAGIC,
        .protocol = htons(ppp ? ETH_P_PPP_SES : (ipv6 ? ETH_P_IPV6 : ETH_P_IP)),
        .ppp = htons(ipv6 ? PPP_IPV6 : PPP_IP), .len = 64, .network_header = ETH_HLEN,
    };
    natflow_fastnat_node_t *node = &natflow_fast_nat_table[3];
    *node = (natflow_fastnat_node_t){
        .jiffies = jiffies - NATFLOW_FF_TIMEOUT_LOW, .magic = 0x5678,
        .output = {.outdev = &output_dev, .flags = FASTNAT_PROTO_TCP | (ipv6 ? FASTNAT_L3NUM_IPV6 : 0),
                   .vlan_present = true, .vlan_proto = ipv6 ? FF_ETH_P_8021AD : FF_ETH_P_8021Q,
                   .vlan_tci = 42, .mtu = 1500},
    };
    input_dev.netdev_ops = &ppe_ops;
    hwnat = true;
    expect_ipv6 = ipv6;
    fast = slow = sent = listed = deleted = 0;

    /* Accept the last valid tick. Restore only a missing VLAN tag. */
    struct sk_buff s = packet;
    if (ppp)
        s.len = PPPOE_SES_HLEN + (ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr));
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_STOLEN);
    assert(sent == 1 && skb_vlan_tag_present(&s) && s.vlan_tci == 42);
    assert(s.protocol == packet.protocol && s.network_header == ETH_HLEN);
    assert(s.vlan_proto == htons(ipv6 ? ETH_P_8021AD : ETH_P_8021Q));
    s = packet;
    __vlan_hwaccel_put_tag(&s, htons(ETH_P_8021Q), HWNAT_QUEUE_MAPPING_MAGIC | 7);
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_STOLEN);
    assert(sent == 2 && skb_vlan_tag_present(&s) && s.vlan_tci == 7);
    assert(s.vlan_proto == htons(ETH_P_8021Q));

    /* A real priority tag with VID 0 is still present after removing the mark. */
    s = packet;
    __vlan_hwaccel_put_tag(&s, htons(ETH_P_8021AD), HWNAT_QUEUE_MAPPING_MAGIC);
    natflow_ppe_restore_vlan(&s, &node->output);
    assert(skb_vlan_tag_present(&s) && !s.vlan_tci && s.vlan_proto == htons(ETH_P_8021AD));

    s = packet;
#ifdef CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH
    hwnat_wed_disabled = true;
    s.tagged = true;
    s.hash = HWNAT_QUEUE_MAPPING_MAGIC;
    s.vlan_tci = HWNAT_QUEUE_MAPPING_MAGIC | 3;
#else
    s.eth.h_proto = htons(ETH_P_8021Q);
#endif
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_STOLEN);
    /* Kernels with a separate presence bit can leave the index in the TCI. */
    assert(sent == 3 && !skb_vlan_tag_present(&s));
    assert(!(s.vlan_tci & HWNAT_QUEUE_MAPPING_MAGIC));
#ifdef CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH
    hwnat_wed_disabled = false;
#endif

    /* Only GSO and NO_ARP need the list transmit path. */
    s = packet;
    s.gso = true;
    s.gso_size = 2000;
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_STOLEN);
    assert(listed == 1 && s.gso_size == (ipv6 ? 1440 : 1460));
    assert(skb_vlan_tag_present(&s) && s.vlan_tci == 42);
    assert(s.protocol == htons(ipv6 ? ETH_P_IPV6 : ETH_P_IP));
    assert(s.network_header == ETH_HLEN + (ppp ? PPPOE_SES_HLEN : 0));
    assert(s.len == 64 - (ppp ? PPPOE_SES_HLEN : 0));

    /* UDP GSO must not be clamped with the TCP header size. */
    node->output.flags = FASTNAT_PROTO_UDP | (ipv6 ? FASTNAT_L3NUM_IPV6 : 0);
    s = packet;
    s.gso = true;
    s.gso_size = 1472;
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_STOLEN);
    assert(listed == 2 && s.gso_size == 1472);

    /* Truncated or non-IP PPPoE PPE returns drop immediately. */
    if (ppp) {
        s = packet;
        s.len = PPPOE_SES_HLEN - 1;
        assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_DROP);
        s = packet;
        s.ppp = htons(0xc021);
        assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_DROP);
        s = packet;
        s.len = PPPOE_SES_HLEN + (ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr)) - 1;
        assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_DROP);
        s.gso = true;
        assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_DROP);
        s.gso = false;
        node->output.flags |= FASTNAT_NO_ARP;
        assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_DROP);
        assert(sent == 3 && listed == 2 && !deleted);
    }

    node->output.flags = FASTNAT_PROTO_TCP | (ipv6 ? FASTNAT_L3NUM_IPV6 : 0);
    node->output.mtu = 40;
    s = packet;
    s.gso = true;
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_DROP);
    node->output.flags |= FASTNAT_NO_ARP;
    node->output.mtu = 1500;
    s = packet;
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_STOLEN);
    assert(listed == 3 && deleted == 0);
    assert(skb_vlan_tag_present(&s) && s.vlan_tci == 42);
    assert(s.protocol == htons(ipv6 ? ETH_P_IPV6 : ETH_P_IP));
    assert(s.network_header == ETH_HLEN + (ppp ? PPPOE_SES_HLEN : 0));

    /* Retire a stale pair only when the slot still has our address family. */
    s = packet;
    node->jiffies--;
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_DROP && deleted == 1);
    s = packet;
    node->jiffies++;
    node->magic++;
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_DROP && deleted == 2);
    s = packet;
    node->magic--;
    node->output.flags ^= FASTNAT_L3NUM_IPV6;
    assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == NF_DROP && deleted == 2);
    assert(!fast && !slow && sent == 3 && listed == 3);
}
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
    for (int mode = 0; mode < 18; mode++) {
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
        expected_len = 60;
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
        case 16:
        case 17:
            expected_len = ETH_DATA_LEN - expected_pad + (mode == 17);
            s.len = expected_len + expected_pad;
            if (v6) s.v6.payload_len = htons(expected_len - sizeof(s.v6));
            else s.v4.tot_len = htons(expected_len);
            lookup = mode == 16;
            break;
        }
#if NATFLOW_HAVE_HW_OFFLOAD
        /* A single mark must not bypass normal ingress. */
        hwnat = true;
        input_dev.netdev_ops = &ppe_ops;
        s.dev = &input_dev;
        if (mode == 0) s.hash = HWNAT_QUEUE_MAPPING_MAGIC | 3;
        if (mode == 1) s.vlan_tci = HWNAT_QUEUE_MAPPING_MAGIC | 3;
#endif
        assert(natflow_path_pre_ct_in_hook(NULL, &s, &state) == result);
        assert(fast == lookup && slow == (result == 42));
    }
#if NATFLOW_HAVE_HW_OFFLOAD
    for (int v6 = 0; v6 < 2; v6++)
        for (int ppp = 0; ppp < 2; ppp++)
            check_ppe(v6, ppp);
#endif
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "ingress"
    cc = [*shlex.split(os.environ.get("CC", "cc")), "-std=gnu11", "-Wall", "-Werror", "-O2"]
    for mode in ("software", "ppe", "ppe-vlan-hash", "ppe-vlan-all", "ppe-vlan-hash-vlan-all"):
        source = [actions, fixture]
        flags = []
        if mode == "software":
            source.append(dispatcher)
        else:
            flags.append("-DNATFLOW_HAVE_HW_OFFLOAD=1")
            source.extend([ppe_fixture, vlan_and_gso, dispatcher, ppe_cases])
        if "vlan-hash" in mode:
            flags.append("-DCONFIG_HWNAT_EXTDEV_USE_VLAN_HASH")
        if "vlan-all" in mode:
            flags.append("-DTEST_VLAN_ALL")
        source.append(cases)
        subprocess.run([*cc, *flags, "-x", "c", "-", "-o", exe],
                       input="\n".join(source), text=True, check=True)
        subprocess.run([exe], check=True)
        print(f"PASS IPv4/IPv6 fastnat dispatch, PPPoE and verdicts ({mode})")
