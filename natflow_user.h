/*
 * Author: Chen Minqiang <ptpt52@gmail.com>
 *  Date : Wed, 27 Jun 2018 22:13:17 +0800
 */
#ifndef _NATFLOW_USER_H_
#define _NATFLOW_USER_H_
#include <linux/types.h>
#include <linux/bitops.h>
#include <linux/compiler.h>
#include <linux/atomic.h>
#include <linux/if.h>
#include <linux/if_ether.h>
#include <net/netfilter/nf_conntrack.h>
#include <linux/netfilter/ipset/ip_set.h>
#include <net/ip.h>
#include <net/tcp.h>
#include <net/udp.h>
#include <net/ip6_checksum.h>
#include "natflow.h"
#include "natflow_qos.h"

struct token_ctrl {
	spinlock_t lock;
	int tokens;
	int tokens_per_jiffy;
	uint32_t jiffies;
	u64 next_send;
	u32 schedule_generation;
};

/* Keep full-width jiffies until after division on 64-bit kernels. */
struct natflow_speed {
	atomic_long_t updated;
	atomic_t packets[4];
	atomic64_t bytes[4];
};

static inline unsigned int natflow_speed_bin(unsigned long now)
{
	return (now / (2 * HZ)) & 3;
}

static inline unsigned int natflow_speed_advance(struct natflow_speed *speed,
        unsigned long now)
{
	unsigned long last = atomic_long_read(&speed->updated);
	unsigned int bin = natflow_speed_bin(now);
	unsigned int count;

	/* Concurrent callbacks may have sampled jiffies in the opposite order. */
	if (last == now || (time_before(now, last) && last - now < 8 * HZ))
		return bin;
	if (atomic_long_cmpxchg(&speed->updated, last, now) != last)
		return bin;
	count = (bin - natflow_speed_bin(last)) & 3;
	if (now - last >= 8 * HZ || (!count && now - last >= 6 * HZ))
		count = 4;
	while (count) {
		unsigned int i = (bin - --count) & 3;

		atomic64_set(&speed->bytes[i], 0);
		atomic_set(&speed->packets[i], 0);
	}
	return bin;
}

static inline void natflow_speed_add(struct natflow_speed *speed, unsigned long now,
                                     u64 bytes, unsigned int packets)
{
	unsigned int bin = natflow_speed_advance(speed, now);

	atomic64_add(bytes, &speed->bytes[bin]);
	atomic_add(packets, &speed->packets[bin]);
}

/* Allow one complete interval for deferred fastnat accounting. */
static inline unsigned long natflow_speed_window_start(unsigned long now)
{
	return now - now % (2 * HZ) - 4 * HZ;
}

static inline void natflow_speed_read(const struct natflow_speed *speed,
                                      unsigned long now, unsigned int *bytes, unsigned int *packets)
{
	unsigned long last = atomic_long_read(&speed->updated);
	unsigned int bin = (natflow_speed_bin(now) + 2) & 3;
	u64 total;

	/* Without a writer, the same bin still holds the previous rotation. */
	if (ulongmindiff(now, last) > 8 * HZ ||
	        time_before(last, natflow_speed_window_start(now))) {
		*bytes = *packets = 0;
		return;
	}
	total = atomic64_read(&speed->bytes[bin]);
	*bytes = min_t(u64, (total + 1) / 2, U32_MAX);
	*packets = ((u64)(u32)atomic_read(&speed->packets[bin]) + 1) / 2;
}

typedef struct fakeuser_data_t {
	uint32_t timestamp;
	uint8_t macaddr[ETH_ALEN];
#if defined(__LITTLE_ENDIAN_BITFIELD)
	uint8_t vline_lan:1,
	        auth_type:7;
#elif defined (__BIG_ENDIAN_BITFIELD)
	uint8_t auth_type:7,
	        vline_lan:1;
#else
#error  "Please fix <asm/byteorder.h>"
#endif
	uint8_t auth_status;
	uint16_t auth_rule_id;
	uint16_t auth_rule_magic;
	struct natflow_speed speed[2]; /* download, upload */
	struct {
		struct token_ctrl rx;
		struct token_ctrl tx;
	} tc;
	char ifname[IFNAMSIZ];
} fakeuser_data_t;

typedef struct nf_conn natflow_fakeuser_t;

/* A rule and a per-user limit independently require the token path. */
static inline bool natflow_user_sync_token_ctrl(natflow_t *nf, natflow_fakeuser_t *user)
{
	bool limited = test_bit(IPS_NATFLOW_USER_TOKEN_CTRL_BIT, &user->status) ||
	               (nf && READ_ONCE(nf->qos_id));

	if (nf && limited != !!(READ_ONCE(nf->status) & NF_FF_TOKEN_CTRL)) {
		if (limited) {
			simple_set_bit(NF_FF_TOKEN_CTRL_BIT, &nf->status);
		} else {
			/* An expired slot may already have been reused by another flow. */
			simple_clear_bit(NF_FF_ORIGINAL_CHECK_BIT, &nf->status);
			simple_clear_bit(NF_FF_REPLY_CHECK_BIT, &nf->status);
			simple_clear_bit(NF_FF_TOKEN_CTRL_BIT, &nf->status);
		}
	}
	return limited;
}

#define NATFLOW_USERINFO_EVENT_VERSION 3

struct natflow_userinfo_event_hdr {
	__u16 version;
	__u16 header_len;
	__u16 record_len;
	__u16 family;
	__u32 idle_time;
	__u8 ip[16];
	__u8 mac[ETH_ALEN];
	__u8 auth_type;
	__u8 auth_status;
	__u16 auth_rule_id;
	__u64 rx_packets;
	__u64 rx_bytes;
	__u64 tx_packets;
	__u64 tx_bytes;
	__u32 rx_speed_packets;
	__u32 rx_speed_bytes;
	__u32 tx_speed_packets;
	__u32 tx_speed_bytes;
	__u8 ifname[IFNAMSIZ];
} __packed;

extern int rx_token_ctrl(struct sk_buff *skb, struct fakeuser_data_t *fud, natflow_t *nf, struct natflow_qos_stamp *stamp);
extern int tx_token_ctrl(struct sk_buff *skb, struct fakeuser_data_t *fud, natflow_t *nf, struct natflow_qos_stamp *stamp);

extern natflow_fakeuser_t *natflow_user_get(struct nf_conn *ct);

extern void natflow_user_timeout_touch(natflow_fakeuser_t *nfu);
/* Traffic or a validated offload keepalive refreshes an existing user. */
extern void natflow_user_keepalive(natflow_fakeuser_t *user);

#if NATFLOW_HAVE_ZTE_NPPT
bool natflow_user_zte_allowed(natflow_fakeuser_t *user);
int natflow_zte_policy_begin(void);
void natflow_zte_policy_end(void);
#else
static inline int natflow_zte_policy_begin(void) {
	return 0;
}
static inline void natflow_zte_policy_end(void) {}
#endif

extern int natflow_user_init(void);
extern void natflow_user_exit(void);

extern void natflow_user_disabled_set(int v);
extern int natflow_user_disabled_get(void);

static inline struct fakeuser_data_t *natflow_fakeuser_data(natflow_fakeuser_t *nfu)
{
	return (void *)nfu->ext + nfu->ext->len;
}
#define FAKEUSER_IPADDR(u) ((natflow_fakeuser_t *)(u)->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u3.ip)

static inline unsigned int timestamp_offset(unsigned int a, unsigned int b)
{
	if (b > a)
		return b - a;
	return a - b;
}

struct auth_rule_t {
#define INVALID_AUTH_RULE_ID 255
	unsigned int id;
	unsigned int src_zone_id;
#define AUTH_TYPE_UNKNOWN 0
#define AUTH_TYPE_AUTO 1
#define AUTH_TYPE_WEB 2
	unsigned int auth_type;
	char src_ipgrp_name[IPSET_MAXNAMELEN];
	char src_whitelist_name[IPSET_MAXNAMELEN];
	char mac_whitelist_name[IPSET_MAXNAMELEN];
};

struct auth_conf {
	u16 magic;
	unsigned int num;
	char dst_bypasslist_name[IPSET_MAXNAMELEN];
	char src_bypasslist_name[IPSET_MAXNAMELEN];
#define MAX_AUTH 16
	struct auth_rule_t auth[MAX_AUTH];
};

typedef enum {
	AUTH_NONE = 0,
	AUTH_OK = 1,
	AUTH_BYPASS = 2,
	AUTH_REQ = 3,
	AUTH_NOAUTH = 4,
	AUTH_VIP = 5,
	AUTH_BLOCK = 6,
	AUTH_UNKNOWN = 15,
} auth_status_t;

extern void natflow_user_release_put(natflow_fakeuser_t *user);
extern natflow_fakeuser_t *natflow_user_in(struct nf_conn *ct, int dir);
extern natflow_fakeuser_t *natflow_user_find_get(__be32 ip);
extern natflow_fakeuser_t *natflow_user_find_get6(const union nf_inet_addr *u3);
extern natflow_fakeuser_t *natflow_user_in_get(__be32 ip, const uint8_t *macaddr);
extern natflow_fakeuser_t *natflow_user_in_get6(const union nf_inet_addr *u3,
        const uint8_t *macaddr);
extern void natflow_user_ingress_ifname_learn(struct sk_buff *skb,
        const union nf_inet_addr *saddr, u_int16_t l3num);

/* Finalize a private reply skb after constructing its headers and checksums. */
static inline void natflow_tcp_reply_prepare(struct sk_buff *skb, const struct tcphdr *tcph)
{
	skb_set_transport_header(skb, (const unsigned char *)tcph - skb->data);
	skb_shinfo(skb)->gso_size = 0;
	skb_shinfo(skb)->gso_segs = 0;
	skb_shinfo(skb)->gso_type = 0;
	skb->ip_summed = CHECKSUM_NONE;
	skb->csum = 0;
}

static inline int natflow_auth_convert_tcprst(struct sk_buff *skb, int bridge)
{
	unsigned int thoff, len;
	struct iphdr *iph;
	struct tcphdr *tcph;

	if ((bridge && skb_headroom(skb) < PPPOE_SES_HLEN) ||
	        !pskb_may_pull(skb, sizeof(struct iphdr)))
		return -EINVAL;
	iph = ip_hdr(skb);
	if (iph->version != 4 || iph->ihl < 5 || iph->protocol != IPPROTO_TCP)
		return -EINVAL;
	thoff = iph->ihl * 4;
	len = thoff + sizeof(struct tcphdr);
	if (skb->len < ntohs(iph->tot_len) || ntohs(iph->tot_len) < len ||
	        !pskb_may_pull(skb, len))
		return -EINVAL;
	/* GSO metadata lives in shared_info: unshare even a writable clone header. */
	if ((skb_cloned(skb) && pskb_expand_head(skb, 0, 0, GFP_ATOMIC)) ||
	        pskb_trim(skb, len))
		return -ENOMEM;
	iph = ip_hdr(skb);
	tcph = (void *)iph + thoff;
	skb_set_transport_header(skb, thoff);

	tcph->res1 = 0;
	tcph->doff = 5;
	tcph->syn = 0;
	tcph->rst = 1;
	tcph->psh = 0;
	tcph->ack = 0;
	tcph->fin = 0;
	tcph->urg = 0;
	tcph->ece = 0;
	tcph->cwr = 0;
	tcph->window = __constant_htons(0);
	tcph->check = 0;
	tcph->urg_ptr = 0;

	iph->tot_len = htons(skb->len);
	iph->id = __constant_htons(0xDEAD);
	iph->frag_off = 0;

	len = ntohs(iph->tot_len);
	if (skb->ip_summed == CHECKSUM_PARTIAL) {
		iph->check = 0;
		iph->check = ip_fast_csum(iph, iph->ihl);
		tcph->check = 0;
		tcph->check = ~csum_tcpudp_magic(iph->saddr, iph->daddr, skb->len - iph->ihl * 4, IPPROTO_TCP, 0);
		skb->csum_start = (unsigned char *)tcph - skb->head;
		skb->csum_offset = offsetof(struct tcphdr, check);
	} else {
		skb->ip_summed = CHECKSUM_NONE;
		iph->check = 0;
		iph->check = ip_fast_csum(iph, iph->ihl);
		skb->csum = 0;
		tcph->check = 0;
		skb->csum = skb_checksum(skb, iph->ihl * 4, len - iph->ihl * 4, 0);
		tcph->check = csum_tcpudp_magic(iph->saddr, iph->daddr, len - iph->ihl * 4, iph->protocol, skb->csum);
	}
	skb_shinfo(skb)->gso_size = 0;
	skb_shinfo(skb)->gso_segs = 0;
	skb_shinfo(skb)->gso_type = 0;
	if (bridge)
		PPPOEH(skb_network_header(skb) - PPPOE_SES_HLEN)->length = htons(skb->len + 2);
	return 0;
}

static inline int natflow_auth_convert_tcprst6(struct sk_buff *skb, int bridge)
{
	struct ipv6hdr *ip6h;
	struct tcphdr *tcph;
	unsigned int tcphoff = sizeof(struct ipv6hdr);

	if ((bridge && skb_headroom(skb) < PPPOE_SES_HLEN) ||
	        !pskb_may_pull(skb, tcphoff))
		return -EINVAL;
	ip6h = ipv6_hdr(skb);
	if (ip6h->version != 6 || ip6h->nexthdr != IPPROTO_TCP ||
	        ntohs(ip6h->payload_len) < sizeof(struct tcphdr) ||
	        skb->len < tcphoff + ntohs(ip6h->payload_len) ||
	        !pskb_may_pull(skb, tcphoff + sizeof(struct tcphdr)))
		return -EINVAL;
	if ((skb_cloned(skb) && pskb_expand_head(skb, 0, 0, GFP_ATOMIC)) ||
	        pskb_trim(skb, tcphoff + sizeof(struct tcphdr)))
		return -ENOMEM;
	ip6h = ipv6_hdr(skb);
	tcph = (void *)ip6h + tcphoff;
	skb_set_transport_header(skb, tcphoff);

	tcph->res1 = 0;
	tcph->doff = 5;
	tcph->syn = 0;
	tcph->rst = 1;
	tcph->psh = 0;
	tcph->ack = 0;
	tcph->fin = 0;
	tcph->urg = 0;
	tcph->ece = 0;
	tcph->cwr = 0;
	tcph->window = __constant_htons(0);
	tcph->check = 0;
	tcph->urg_ptr = 0;

	ip6h->payload_len = htons(sizeof(struct tcphdr));

	if (skb->ip_summed == CHECKSUM_PARTIAL) {
		tcph->check = 0;
		tcph->check = ~csum_ipv6_magic(&ip6h->saddr, &ip6h->daddr,
		                               sizeof(struct tcphdr), IPPROTO_TCP, 0);
		skb->csum_start = (unsigned char *)tcph - skb->head;
		skb->csum_offset = offsetof(struct tcphdr, check);
	} else {
		skb->ip_summed = CHECKSUM_NONE;
		skb->csum = 0;
		tcph->check = 0;
		skb->csum = skb_checksum(skb, tcphoff, sizeof(struct tcphdr), 0);
		tcph->check = csum_ipv6_magic(&ip6h->saddr, &ip6h->daddr,
		                              sizeof(struct tcphdr), IPPROTO_TCP, skb->csum);
	}
	skb_shinfo(skb)->gso_size = 0;
	skb_shinfo(skb)->gso_segs = 0;
	skb_shinfo(skb)->gso_type = 0;
	if (bridge)
		PPPOEH(skb_network_header(skb) - PPPOE_SES_HLEN)->length = htons(skb->len + 2);
	return 0;
}

#endif /* _NATFLOW_USER_H_ */
