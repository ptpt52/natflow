#!/usr/bin/env python3
"""Check single-frame fastnat output and unmodified handoff to the list path."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


source = (Path(__file__).resolve().parents[1] / "natflow_path.c").read_text()
write_eth = source[source.index("static __always_inline void natflow_fastnat_write_eth("):
                   source.index("static noinline unsigned int natflow_fastnat_xmit_list(")]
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
    unsigned int len;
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
            assert(skb.dev == &out && skb.data == skb.buf && skb.mac == skb.buf);
            const struct ethhdr *eth = (const struct ethhdr *)skb.mac;
            assert(!memcmp(eth->h_dest, out.h_dest, ETH_ALEN));
            assert(!memcmp(eth->h_source, out.h_source, ETH_ALEN));
            assert(eth->h_proto == htons(v6 ? ETH_P_IPV6 : ETH_P_IP));
        }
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
    print("PASS IPv4/IPv6 single-frame fastnat transmit, accounting and list fallback")
