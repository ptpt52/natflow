#!/usr/bin/env python3
"""Check fastnat single-frame and list output, including segmented PPPoE."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]
source = (root / "natflow_fastnat.c").read_text()
header = (root / "natflow_fastnat.h").read_text()
path = (root / "natflow_path.c").read_text()
restore_vlan = path[path.index("static inline void natflow_ppe_restore_vlan("):
                    path.index("static noinline void natflow_ppe_retire_stale(")]
encap = header[header.index("static __always_inline void natflow_pppoe_prepare_xmit("):
               header.index("static __always_inline bool natflow_fastnat_clamp_gso(")]
output_vlan = source[source.index("static __always_inline void natflow_fastnat_output_vlan("):
                     source.index("static __always_inline void natflow_fastnat_write_eth(")]
write_eth = source[source.index("static __always_inline void natflow_fastnat_write_eth("):
                   source.index("noinline unsigned int natflow_fastnat_xmit_list(")]
xmit_list = source[source.index("noinline unsigned int natflow_fastnat_xmit_list("):
                   source.index("static __always_inline unsigned int natflow_fastnat_xmit(")]
start = source.index("unsigned int natflow_fastnat_xmit(")
xmit = source[source.rindex("static ", 0, start):source.index("\n#if NATFLOW_HAVE_HW_OFFLOAD", start)]

fixture = r"""
#include <assert.h>
#include <stdbool.h>
#include <string.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#define noinline __attribute__((noinline))
#define unlikely(x) (x)
#define FASTNAT_NO_ARP 4
#define FASTNAT_L2_FWD 1
#define FASTNAT_PPPOE_FLAG 2
#define FASTNAT_L3NUM_IPV6 64
#define NF_STOLEN 2
struct sk_buff {
    unsigned char buf[96], *data, *mac;
    unsigned int len, mac_len;
    bool gso, vlan, cloned;
    void *dev, *next;
};
struct natflow_fastnat_output {
    unsigned int flags;
    bool vlan_present;
    void *outdev;
    unsigned char h_dest[ETH_ALEN], h_source[ETH_ALEN];
};
typedef unsigned int natflow_fastnat_node_t;
#define skb_is_gso(s) ((s)->gso)
#define skb_vlan_tag_present(s) ((s)->vlan)
#define skb_header_cloned(s) ((s)->cloned)
#define skb_headroom(s) ((s)->data - (s)->buf)
#define skb_reset_mac_header(s) ((s)->mac = (s)->data)
static void *__skb_push(struct sk_buff *s, unsigned int len)
{
    assert(skb_headroom(s) >= len);
    s->len += len;
    return s->data -= len;
}
static unsigned int sent, bytes;
static void natflow_fastnat_account(unsigned int *n, unsigned long now, unsigned long last,
                                    unsigned int len)
{
    assert(now == 20 && last == 11 && !sent && n == &bytes);
    *n += len;
}
static void dev_queue_xmit(struct sk_buff *s)
{
    assert(bytes == 60 && s->len == 74 && !s->next);
    sent++;
}
static unsigned int natflow_fastnat_xmit_list(struct sk_buff *s, const struct natflow_fastnat_output *o,
                                             unsigned int *n, unsigned long now, unsigned long last)
{
    assert(now == 20 && last == 11);
    return 42;
}
"""
cases = r"""
int main(void)
{
    for (int v6 = 0; v6 < 2; v6++) {
        for (int mode = 0; mode < 10; mode++) {
            struct sk_buff skb = {.len = 60, .data = skb.buf + ETH_HLEN};
            struct natflow_fastnat_output out = {.flags = v6 ? FASTNAT_L3NUM_IPV6 : 0,
                .outdev = &out, .h_dest = {2,3,4,5,6,7}, .h_source = {8,9,10,11,12,13}};
            sent = bytes = 0;
            switch (mode) {
            case 1: skb.gso = true; break;
            case 2: skb.next = &out; break;
            case 3: skb.data--; break;
            case 4: skb.cloned = true; break;
            case 5: skb.vlan = true; break;
            case 6: out.vlan_present = true; break;
            case 7: out.flags |= FASTNAT_NO_ARP; break;
            case 8: out.flags |= FASTNAT_L2_FWD; break;
            case 9: out.flags |= FASTNAT_PPPOE_FLAG; break;
            }
            struct sk_buff original;
            memcpy(&original, &skb, sizeof(skb));
            assert(natflow_fastnat_xmit(&skb, &out, NULL, 20, 11) == 42);
            assert(!memcmp(&original, &skb, sizeof(skb)) && !sent && !bytes);
            unsigned int verdict = natflow_fastnat_xmit(&skb, &out, &bytes, 20, 11);
            if (mode) {
                assert(verdict == 42 && !sent && !bytes && !memcmp(&original, &skb, sizeof(skb)));
                continue;
            }
            assert(verdict == NF_STOLEN && sent == 1 && bytes == 60);
            assert(skb.dev == &out && skb.data == skb.buf && skb.mac == skb.buf && skb.mac_len == ETH_HLEN);
            const struct ethhdr *eth = (const struct ethhdr *)skb.mac;
            assert(!memcmp(eth->h_dest, out.h_dest, ETH_ALEN));
            assert(!memcmp(eth->h_source, out.h_source, ETH_ALEN));
            assert(eth->h_proto == htons(v6 ? ETH_P_IPV6 : ETH_P_IP));
        }
    }
    return 0;
}
"""
list_fixture = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <netinet/in.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint16_t __be16;
typedef uint8_t __u8;
#define noinline __attribute__((noinline))
#define ARPHRD_ETHER 1
#define HWNAT_QUEUE_MAPPING_MAGIC 0x8000
#define PPPOE_SES_HLEN 8
#define PPP_IP 0x21
#define PPP_IPV6 0x57
#define FASTNAT_L2_FWD 1
#define FASTNAT_PPPOE_FLAG 2
#define FASTNAT_NO_ARP 4
#define FASTNAT_PROTO_TCP 0x10
#define FASTNAT_L3NUM_IPV6 0x40
#define FF_ETH_P_8021Q 0
#define FF_ETH_P_8021AD 1
#define NF_DROP 0
#define NF_STOLEN 2
#define IS_ERR(p) 0
struct net_device { unsigned short type; };
struct pppoe_hdr { uint8_t vt, code; __be16 sid, length; };
struct sk_buff {
    unsigned char buf[160], *data, *mac, *network;
    unsigned int len, mac_len;
    __be16 protocol;
    union {
        uint32_t vlan_all;
        struct { __be16 vlan_proto; u16 vlan_tci; };
    };
    bool gso;
    struct net_device *dev;
    struct sk_buff *next;
};
struct natflow_fastnat_output {
    struct net_device *outdev;
    u8 flags, vlan_proto;
    bool vlan_present;
    u16 vlan_tci;
    __be16 pppoe_sid;
    unsigned char h_dest[ETH_ALEN], h_source[ETH_ALEN];
};
typedef unsigned int natflow_fastnat_node_t;
#define skb_is_gso(s) ((s)->gso)
#define skb_vlan_tag_present(s) (!!(s)->vlan_all)
#define skb_headroom(s) ((unsigned int)((s)->data - (s)->buf))
#define skb_reset_mac_header(s) ((s)->mac = (s)->data)
#define skb_set_network_header(s,n) ((s)->network = (s)->data + (n))
#define eth_hdr(s) ((struct ethhdr *)(s)->mac)
#define ip_hdr(s) ((struct iphdr *)(s)->network)
#define ipv6_hdr(s) ((struct ipv6hdr *)(s)->network)
static void *skb_push(struct sk_buff *s, unsigned int len)
{
    assert(skb_headroom(s) >= len);
    s->len += len;
    return s->data -= len;
}
static int skb_cow_head(struct sk_buff *s, unsigned int headroom) { return 0; }
static void kfree_skb_list(struct sk_buff *s) {}
static void __vlan_hwaccel_put_tag(struct sk_buff *s, __be16 proto, u16 tci)
{
    s->vlan_proto = proto;
    s->vlan_tci = tci;
}
static void __vlan_hwaccel_clear_tag(struct sk_buff *s)
{
    s->vlan_all = 0;
}
static bool last_gso_vlan;
static struct sk_buff segments[2];
static struct sk_buff *natflow_prepare_gso(struct sk_buff *skb, const struct net_device *outdev,
        struct net_device *segment_dev, bool ethernet_tcp, bool vlan_present, u8 family)
{
    last_gso_vlan = vlan_present;
    if (ethernet_tcp)
        return skb;

    /* Software segmentation produces independent heads starting at L3. */
    for (int i = 0; i < 2; i++) {
        struct sk_buff *s = &segments[i];
        *s = *skb;
        s->gso = false;
        s->data = s->mac = s->network = s->buf + 32;
        s->mac_len = 0;
        s->next = i ? NULL : &segments[1];
        s->len = i ? 68 : 84;
        if (family == AF_INET6)
            ipv6_hdr(s)->payload_len = htons(s->len - sizeof(struct ipv6hdr));
        else
            ip_hdr(s)->tot_len = htons(s->len);
    }
    return segments;
}
static unsigned int list_sent, list_bytes;
static void natflow_fastnat_account(unsigned int *n, unsigned long now, unsigned long last,
                                    unsigned int len)
{
    *n += len;
}
static void dev_queue_xmit(struct sk_buff *s) { assert(!s->next); list_sent++; }
"""
list_cases = r"""
static void check_pppoe(struct net_device *dev, bool ipv6, bool ppe)
{
    struct natflow_fastnat_output out = {.outdev = dev, .pppoe_sid = htons(313),
        .vlan_present = ppe, .vlan_proto = FF_ETH_P_8021Q, .vlan_tci = 42,
        .flags = FASTNAT_PROTO_TCP | FASTNAT_PPPOE_FLAG | FASTNAT_L2_FWD |
                 (ipv6 ? FASTNAT_L3NUM_IPV6 : 0)};
    struct sk_buff skb = {.data = skb.buf + 32, .network = skb.buf + 32, .gso = true,
        .len = ipv6 ? 92 : 112, .protocol = htons(ipv6 ? ETH_P_IPV6 : ETH_P_IP)};
    if (ppe) {
        skb.mac = skb.data - PPPOE_SES_HLEN - ETH_HLEN;
        eth_hdr(&skb)->h_proto = htons(ETH_P_PPP_SES);
        skb.vlan_tci = HWNAT_QUEUE_MAPPING_MAGIC;
        natflow_ppe_restore_vlan(&skb, &out);
    }
    list_sent = list_bytes = 0;
    assert(natflow_fastnat_xmit_list(&skb, &out, ppe ? NULL : &list_bytes, 20, 11) == NF_STOLEN);
    assert(list_sent == 2 && list_bytes == (ppe ? 0 : skb.len) && last_gso_vlan == ppe);
    for (int i = 0; i < 2; i++) {
        struct sk_buff *s = &segments[i];
        const struct pppoe_hdr *ph = (const void *)s->network;
        assert(s->mac == s->data && s->mac_len == ETH_HLEN && s->network == s->mac + ETH_HLEN);
        assert(s->protocol == htons(ETH_P_PPP_SES) && eth_hdr(s)->h_proto == s->protocol);
        assert(ph->vt == 0x11 && !ph->code && ph->sid == out.pppoe_sid);
        assert(ntohs(ph->length) == s->len - ETH_HLEN - sizeof(*ph));
        assert(*(const __be16 *)(ph + 1) == htons(ipv6 ? PPP_IPV6 : PPP_IP));
        assert(skb_vlan_tag_present(s) == ppe && (!ppe || s->vlan_tci == 42));
    }
}

int main(void)
{
    struct net_device dev = {.type = ARPHRD_ETHER};
    struct natflow_fastnat_output out = {.outdev = &dev, .flags = FASTNAT_PROTO_TCP,
        .vlan_present = true, .vlan_proto = FF_ETH_P_8021Q, .vlan_tci = 42};

    /* PPE return (nfn == NULL) preserves already cleared VLAN tags. */
    struct sk_buff skb = {.data = skb.buf + 32, .len = 60, .gso = true};
    list_sent = list_bytes = 0;
    last_gso_vlan = true;
    assert(natflow_fastnat_xmit_list(&skb, &out, NULL, 0, 0) == NF_STOLEN);
    assert(list_sent == 1 && !list_bytes && !last_gso_vlan && !skb_vlan_tag_present(&skb));

    /* PPE return (nfn == NULL) preserves existing DSA/hwaccel VLAN tags when output has none. */
    out.vlan_present = false;
    skb = (struct sk_buff){.data = skb.buf + 32, .len = 60, .gso = true,
                           .vlan_proto = htons(ETH_P_8021Q), .vlan_tci = 7};
    assert(natflow_fastnat_xmit_list(&skb, &out, NULL, 0, 0) == NF_STOLEN);
    assert(list_sent == 2 && last_gso_vlan && skb_vlan_tag_present(&skb) && skb.vlan_tci == 7);

    /* Software fastnat (nfn != NULL) still sets and clears VLAN tags from output. */
    out.vlan_present = true;
    skb = (struct sk_buff){.data = skb.buf + 32, .len = 60, .gso = true};
    assert(natflow_fastnat_xmit_list(&skb, &out, &list_bytes, 20, 11) == NF_STOLEN);
    assert(list_sent == 3 && list_bytes == 60 && last_gso_vlan && skb.mac_len == ETH_HLEN);
    assert(skb_vlan_tag_present(&skb) && skb.vlan_tci == 42);

    out.vlan_present = false;
    skb = (struct sk_buff){.data = skb.buf + 32, .len = 60, .vlan_proto = htons(ETH_P_8021Q), .vlan_tci = 7};
    assert(natflow_fastnat_xmit_list(&skb, &out, &list_bytes, 20, 11) == NF_STOLEN);
    assert(list_sent == 4 && list_bytes == 120 && !skb_vlan_tag_present(&skb));
    for (int v6 = 0; v6 < 2; v6++) {
        check_pppoe(&dev, v6, false);
        check_pppoe(&dev, v6, true);
    }
    return 0;
}
"""
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / "xmit"
    subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-std=gnu11", "-Wall", "-Werror",
                    "-O2", "-x", "c", "-", "-o", exe],
                   input=fixture + write_eth + xmit + cases, text=True, check=True)
    subprocess.run([exe], check=True)
    list_exe = Path(tmp) / "xmit-list"
    subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-std=gnu11", "-Wall", "-Werror",
                    "-O2", "-x", "c", "-", "-o", list_exe],
                   input=list_fixture + encap + restore_vlan + output_vlan + write_eth + xmit_list + list_cases,
                   text=True, check=True)
    subprocess.run([list_exe], check=True)
    print("PASS IPv4/IPv6 fastnat transmit, VLAN, PPPoE segment headers and accounting")
