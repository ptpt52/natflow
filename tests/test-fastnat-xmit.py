#!/usr/bin/env python3
"""Check single-frame fastnat output and unmodified handoff to the list path."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


source = (Path(__file__).resolve().parents[1] / "natflow_fastnat.c").read_text()
header = (Path(__file__).resolve().parents[1] / "natflow_fastnat.h").read_text()
put_vlan = header[header.index("static __always_inline void natflow_fastnat_put_vlan("):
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
    unsigned char buf[128], *data, *mac;
    unsigned int len, mac_len;
    __be16 protocol, vlan_proto;
    u16 vlan_tci;
    bool gso, tagged;
    struct net_device *dev;
    struct sk_buff *next;
    struct iphdr v4;
    struct ipv6hdr v6;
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
#define skb_vlan_tag_present(s) ((s)->tagged)
#define skb_headroom(s) ((unsigned int)((s)->data - (s)->buf))
#define skb_reset_mac_header(s) ((s)->mac = (s)->data)
#define eth_hdr(s) ((struct ethhdr *)(s)->mac)
#define ip_hdr(s) (&(s)->v4)
#define ipv6_hdr(s) (&(s)->v6)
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
    s->tagged = true;
    s->vlan_proto = proto;
    s->vlan_tci = tci;
}
static void __vlan_hwaccel_clear_tag(struct sk_buff *s)
{
    s->tagged = false;
    s->vlan_tci = 0;
}
static bool last_gso_vlan;
static struct sk_buff *natflow_prepare_gso(struct sk_buff *skb, const struct net_device *outdev,
        struct net_device *segment_dev, bool ethernet_tcp, bool vlan_present, u8 family)
{
    last_gso_vlan = vlan_present;
    return skb;
}
static unsigned int list_sent, list_bytes;
static void natflow_fastnat_account(unsigned int *n, unsigned long now, unsigned long last,
                                    unsigned int len)
{
    *n += len;
}
static void dev_queue_xmit(struct sk_buff *s) { list_sent++; }
"""
list_cases = r"""
int main(void)
{
    struct net_device dev = {.type = ARPHRD_ETHER};
    struct natflow_fastnat_output out = {.outdev = &dev, .flags = FASTNAT_PROTO_TCP,
        .vlan_present = true, .vlan_proto = FF_ETH_P_8021Q, .vlan_tci = 42};

    /* PPE return (nfn == NULL) preserves already cleared VLAN tags. */
    struct sk_buff skb = {.data = skb.buf + 32, .len = 60, .gso = true, .tagged = false};
    list_sent = list_bytes = 0;
    last_gso_vlan = true;
    assert(natflow_fastnat_xmit_list(&skb, &out, NULL, 0, 0) == NF_STOLEN);
    assert(list_sent == 1 && !list_bytes && !last_gso_vlan && !skb.tagged);

    /* PPE return (nfn == NULL) preserves existing DSA/hwaccel VLAN tags when output has none. */
    out.vlan_present = false;
    skb = (struct sk_buff){.data = skb.buf + 32, .len = 60, .gso = true,
                           .tagged = true, .vlan_proto = htons(ETH_P_8021Q), .vlan_tci = 7};
    assert(natflow_fastnat_xmit_list(&skb, &out, NULL, 0, 0) == NF_STOLEN);
    assert(list_sent == 2 && last_gso_vlan && skb.tagged && skb.vlan_tci == 7);

    /* Software fastnat (nfn != NULL) still sets and clears VLAN tags from output. */
    out.vlan_present = true;
    skb = (struct sk_buff){.data = skb.buf + 32, .len = 60, .gso = true, .tagged = false};
    assert(natflow_fastnat_xmit_list(&skb, &out, &list_bytes, 20, 11) == NF_STOLEN);
    assert(list_sent == 3 && list_bytes == 60 && last_gso_vlan && skb.tagged && skb.vlan_tci == 42 && skb.mac_len == ETH_HLEN);

    out.vlan_present = false;
    skb = (struct sk_buff){.data = skb.buf + 32, .len = 60, .tagged = true, .vlan_tci = 7};
    assert(natflow_fastnat_xmit_list(&skb, &out, &list_bytes, 20, 11) == NF_STOLEN);
    assert(list_sent == 4 && list_bytes == 120 && !skb.tagged);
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
                   input=list_fixture + put_vlan + output_vlan + write_eth + xmit_list + list_cases,
                   text=True, check=True)
    subprocess.run([list_exe], check=True)
    print("PASS IPv4/IPv6 single-frame fastnat transmit, accounting and list fallback")
