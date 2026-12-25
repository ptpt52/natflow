/* Fastnat lookup, packet rewrite and transmit. */
#ifdef CONFIG_NETFILTER_INGRESS
#include <linux/if_arp.h>
#include <linux/ppp_defs.h>
#include <net/ipv6.h>
#include "natflow_fastnat.h"
#include "natflow_user.h"

static __always_inline void natflow_fastnat_account(natflow_fastnat_node_t *nfn,
        unsigned long now, unsigned long last, unsigned int bytes)
{
	unsigned int index = natflow_speed_bin(now);

	if (unlikely(time_after_eq(now, last + NATFLOW_FF_JIFFIES_REFRESH)))
		cmpxchg(&nfn->jiffies, last, now);
	nfn->speed_bytes[index] += bytes;
	nfn->speed_packets[index]++;
	nfn->flow_bytes += bytes;
}

static inline bool natflow_fastnat_sample_due(const natflow_fastnat_node_t *nfn, unsigned long now)
{
	/* Leave headroom for the final skb in the 32-bit per-slot counters. */
	return now - READ_ONCE(nfn->sample_jiffies) >= NATFLOW_FF_SAMPLE_TIME * HZ ||
	       nfn->flow_bytes >= (1U << 31);
}

static __always_inline void natflow_fastnat_output_vlan(struct sk_buff *skb,
        const struct natflow_fastnat_output *output)
{
	if (output->vlan_present)
		natflow_fastnat_put_vlan(skb, output);
	else if (skb_vlan_tag_present(skb))
		__vlan_hwaccel_clear_tag(skb);
}

static __always_inline void natflow_fastnat_write_eth(struct ethhdr *eth,
        const struct natflow_fastnat_output *output, __be16 protocol)
{
	memcpy(eth->h_dest, output->h_dest, ETH_ALEN);
	memcpy(eth->h_source, output->h_source, ETH_ALEN);
	eth->h_proto = protocol;
}

noinline unsigned int natflow_fastnat_xmit_list(struct sk_buff *skb,
        const struct natflow_fastnat_output *output, natflow_fastnat_node_t *nfn,
        unsigned long now, unsigned long last)
{
	struct net_device *outdev = output->outdev;
	bool ipv6 = output->flags & FASTNAT_L3NUM_IPV6;
	bool pppoe = output->flags & FASTNAT_PPPOE_FLAG;
	unsigned int l2_len = pppoe ? ETH_HLEN + PPPOE_SES_HLEN :
	                      (output->flags & FASTNAT_NO_ARP ? 0 : ETH_HLEN);
	bool fake_eth = !l2_len && outdev->type == ARPHRD_ETHER;
	unsigned int headroom = fake_eth ? ETH_HLEN : l2_len;
	bool rewrite_l2 = l2_len && !(output->flags & FASTNAT_L2_FWD);
	unsigned int bytes = skb->len;
	struct sk_buff *list = skb;
	__be16 protocol = pppoe ? htons(ETH_P_PPP_SES) :
	                  (ipv6 ? htons(ETH_P_IPV6) : htons(ETH_P_IP));

	if (skb_is_gso(skb)) {
		bool vlan_present = nfn ? output->vlan_present : skb_vlan_tag_present(skb);

		list = natflow_prepare_gso(skb, outdev, outdev,
		                           (output->flags & FASTNAT_PROTO_TCP) && l2_len == ETH_HLEN,
		                           vlan_present, ipv6 ? AF_INET6 : AF_INET);
		if (IS_ERR(list))
			return NF_DROP;
		/* Segmentation starts at L3. New heads need their own Ethernet header. */
		if (l2_len && (pppoe || list != skb || list->next))
			rewrite_l2 = true;
	}

	/* Prepare every segment before handing any of them to the driver.
	 * On failure we still own the whole list, even after segmentation.
	 */
	for (skb = list; skb; skb = skb->next) {
		if ((rewrite_l2 || fake_eth || headroom > skb_headroom(skb)) &&
		        skb_cow_head(skb, headroom)) {
			kfree_skb_list(list);
			return NF_STOLEN;
		}
		skb_push(skb, headroom);
		skb_reset_mac_header(skb);
		if (rewrite_l2) {
			struct ethhdr *eth = eth_hdr(skb);

			natflow_fastnat_write_eth(eth, output, protocol);
			if (pppoe) {
				struct pppoe_hdr *ph = (void *)eth + ETH_HLEN;
				unsigned int ip_len = ipv6 ?
				                      ntohs(ipv6_hdr(skb)->payload_len) + sizeof(struct ipv6hdr) :
				                      ntohs(ip_hdr(skb)->tot_len);

				*(__u8 *)ph = 0x11;
				ph->code = 0;
				ph->sid = output->pppoe_sid;
				ph->length = htons(ip_len + 2);
				*(__be16 *)((void *)ph + sizeof(*ph)) = ipv6 ? htons(PPP_IPV6) : htons(PPP_IP);
			} else {
				skb->mac_len = ETH_HLEN;
			}
		}
		if (fake_eth) {
			skb->mac_len = ETH_HLEN;
			eth_hdr(skb)->h_proto = protocol;
		}
		if (pppoe)
			natflow_pppoe_prepare_xmit(skb);
		skb->dev = outdev;
		if (nfn)
			natflow_fastnat_output_vlan(skb, output);
	}
	if (nfn)
		natflow_fastnat_account(nfn, now, last, bytes);
	skb = list;
	do {
		struct sk_buff *next = skb->next;

		skb->next = NULL;
		dev_queue_xmit(skb);
		skb = next;
	} while (skb);
	return NF_STOLEN;
}

static __always_inline unsigned int natflow_fastnat_xmit(struct sk_buff *skb,
        const struct natflow_fastnat_output *output, natflow_fastnat_node_t *nfn,
        unsigned long now, unsigned long last)
{
	struct ethhdr *eth;
	unsigned int bytes = skb->len;

	/* A single untagged Ethernet frame with private header space needs
	 * neither segmentation nor a second walk to submit the prepared list.
	 */
	if (unlikely(!nfn || skb_is_gso(skb) || skb->next ||
	             (output->flags & (FASTNAT_NO_ARP | FASTNAT_PPPOE_FLAG | FASTNAT_L2_FWD)) ||
	             output->vlan_present || skb_vlan_tag_present(skb) ||
	             skb_headroom(skb) < ETH_HLEN || skb_header_cloned(skb)))
		return natflow_fastnat_xmit_list(skb, output, nfn, now, last);

	eth = (struct ethhdr *)__skb_push(skb, ETH_HLEN);
	skb_reset_mac_header(skb);
	skb->mac_len = ETH_HLEN;
	natflow_fastnat_write_eth(eth, output, output->flags & FASTNAT_L3NUM_IPV6 ?
	                          htons(ETH_P_IPV6) : htons(ETH_P_IP));
	skb->dev = output->outdev;
	natflow_fastnat_account(nfn, now, last, bytes);
	dev_queue_xmit(skb);
	return NF_STOLEN;
}

#if NATFLOW_HAVE_HW_OFFLOAD
static noinline unsigned int natflow_fastnat_hw_xmit(struct sk_buff *skb,
        const struct natflow_fastnat_output *output, natflow_fastnat_node_t *nfn,
        unsigned long now, unsigned long last, unsigned int ingress_pad_len)
{
	unsigned int bytes = skb->len;
	bool fake_eth = skb->mac_len != ETH_HLEN && skb->mac_len != ETH_HLEN + PPPOE_SES_HLEN;

	if (fake_eth && skb_cow_head(skb, ETH_HLEN))
		return NF_DROP;
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH) && !defined(CONFIG_HWNAT_EXTDEV_DISABLED)
	if (hwnat_wed_disabled)
		__vlan_hwaccel_clear_tag(skb);
	else
		natflow_fastnat_output_vlan(skb, output);
	skb->dev = output->outdev;
#else
	{
		struct net_device *local_ppe_dev = rcu_dereference(natflow_ppe_dev);

		if (output->vlan_present || !local_ppe_dev)
			natflow_fastnat_output_vlan(skb, output);
		else if (!skb_vlan_tag_present(skb))
			__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q), 1);
		skb->dev = local_ppe_dev ? : output->outdev;
	}
#endif
	if (fake_eth) {
		skb_push(skb, ETH_HLEN);
		skb->mac_len = ETH_HLEN;
		skb_reset_mac_header(skb);
		eth_hdr(skb)->h_proto = output->flags & FASTNAT_L3NUM_IPV6 ? htons(ETH_P_IPV6) : htons(ETH_P_IP);
	} else {
		skb_push(skb, skb_network_header(skb) - skb_mac_header(skb));
		skb_reset_mac_header(skb);
	}
	if (unlikely(ingress_pad_len == PPPOE_SES_HLEN))
		natflow_pppoe_prepare_xmit(skb);
	skb->mark = HWNAT_QUEUE_MAPPING_MAGIC;
	skb->hash = HWNAT_QUEUE_MAPPING_MAGIC;
	natflow_fastnat_account(nfn, now, last, bytes);
	dev_queue_xmit(skb);
	return NF_STOLEN;
}
#endif

static __always_inline unsigned int natflow_fastnat_ingress(struct sk_buff *skb, bool ipv6,
        u16 path_magic, unsigned int ingress_pad_len, enum natflow_fastnat_action *action)
{
	struct iphdr *iph = ip_hdr(skb);
	struct ipv6hdr *ip6h = ipv6_hdr(skb);
	bool tcp = (ipv6 ? ip6h->nexthdr : iph->protocol) == IPPROTO_TCP;
	unsigned int ip_len = ipv6 ? sizeof(*ip6h) : iph->ihl * 4;
	unsigned int hdr_len = ip_len + (tcp ? sizeof(struct tcphdr) : sizeof(struct udphdr));
	u8 proto = tcp ? FASTNAT_PROTO_TCP : FASTNAT_PROTO_UDP;
	unsigned long now, last;
	u32 hash, age;
	unsigned int way;
	natflow_fastnat_node_t *nfn;
	struct natflow_fastnat_output output;
	union nf_inet_addr nat_saddr, nat_daddr;
	__wsum diff_addr, diff_all;
	__be16 nat_source, nat_dest;
	__be16 *ports;
	__be32 port_pair;
	bool rewrite_l3, route;
	bool hw_offloaded = false;

	if (!pskb_may_pull(skb, hdr_len))
		return NF_DROP;
	iph = ip_hdr(skb);
	ip6h = ipv6_hdr(skb);
	/* Both transport headers start with source and destination ports. */
	ports = (void *)(skb_network_header(skb) + ip_len);
	memcpy(&port_pair, ports, sizeof(port_pair));
	hash = ipv6 ? natflow_hash_v6_ports(ip6h->saddr.s6_addr32, ip6h->daddr.s6_addr32, port_pair) :
	       natflow_hash_v4_ports(iph->saddr, iph->daddr, port_pair);

	for (way = 0; way < NATFLOW_FASTNAT_TABLE_WAYS; way++, hash++) {
		bool match;

		nfn = &natflow_fast_nat_table[hash];
		match = ipv6 ? natflow_fastnat_match6_ports(nfn, &ip6h->saddr, &ip6h->daddr, port_pair, proto) :
		        natflow_fastnat_match4_ports(nfn, iph->saddr, iph->daddr, port_pair, proto);
		if (match)
			break;
	}
	if (way == NATFLOW_FASTNAT_TABLE_WAYS)
		return NF_ACCEPT;
	if (unlikely(READ_ONCE(nfn->magic) != path_magic)) {
		/* Relearn a retired tuple if policy later allows the connection again. */
		*action = NATFLOW_FF_RELEARN;
		return NF_ACCEPT;
	}

	now = jiffies;
	last = READ_ONCE(nfn->jiffies);
	age = (u32)ulongmindiff(now, last);
	/* Check age before ifindex so a stale flow can move to a new port. */
	if (unlikely(age > NATFLOW_FF_TIMEOUT_LOW)) {
		*action = NATFLOW_FF_RELEARN;
		return NF_ACCEPT;
	}
	if (READ_ONCE(nfn->ifindex) != (u16)skb->dev->ifindex)
		return NF_ACCEPT;
	if (tcp && unlikely(TCPH(ports)->fin || TCPH(ports)->rst)) {
		*action = NATFLOW_FF_TCP_CLOSE;
		return NF_ACCEPT;
	}

	/* Only the owner can sample or write this direction. A migrated flow
	 * uses conntrack until the old CPU has drained its batch.
	 */
	if (unlikely(READ_ONCE(nfn->owner_cpu) != smp_processor_id() + 1) &&
	        !natflow_fastnat_claim(hash, path_magic, skb, ipv6, port_pair, proto))
		return NF_ACCEPT;

#if NATFLOW_HAVE_HW_OFFLOAD
	hw_offloaded = READ_ONCE(nfn->hw_offloaded);
	if (unlikely(hw_offloaded && age > 14 * HZ)) {
		WRITE_ONCE(nfn->hw_offloaded, 0);
		hw_offloaded = false;
	}
#endif
	if (unlikely(natflow_fastnat_sample_due(nfn, now))) {
		natflow_fastnat_sample(nfn, now, action);
		return NF_ACCEPT;
	}

	natflow_fastnat_read_output(nfn, &output, skb_is_gso(skb));
	if (unlikely(!output.outdev))
		return NF_ACCEPT;
	route = !(output.flags & FASTNAT_BRIDGE_FWD);
	/* Leave fragmentation and PMTU feedback to the IP stack, before NAT. */
	if (route && unlikely(skb->len > output.mtu) && !skb_is_gso(skb))
		return NF_ACCEPT;
	rewrite_l3 = !(output.flags & FASTNAT_L3_FWD);
#if NATFLOW_HAVE_HW_OFFLOAD
	if (hw_offloaded)
		rewrite_l3 = false;
#endif
	if (rewrite_l3) {
		if (ipv6) {
			memcpy(&nat_saddr.in6, nfn->nat_saddr6, sizeof(nat_saddr.in6));
			memcpy(&nat_daddr.in6, nfn->nat_daddr6, sizeof(nat_daddr.in6));
		} else {
			nat_saddr.ip = READ_ONCE(nfn->nat_saddr);
			nat_daddr.ip = READ_ONCE(nfn->nat_daddr);
		}
		nat_source = READ_ONCE(nfn->nat_source);
		nat_dest = READ_ONCE(nfn->nat_dest);
		diff_addr = READ_ONCE(nfn->csum_diff_addr);
		diff_all = READ_ONCE(nfn->csum_diff_all);
	}
	if (!hw_offloaded && route && unlikely((ipv6 ? ip6h->hop_limit : iph->ttl) <= 1))
		return NF_DROP;
	if (tcp && !natflow_fastnat_clamp_gso(skb, &output))
		return NF_DROP;
#if NATFLOW_HAVE_HW_OFFLOAD
	if (hw_offloaded)
		return natflow_fastnat_hw_xmit(skb, &output, nfn, now, last, ingress_pad_len);
#endif

	/* Both GSO clamping and copy-on-write can relocate the headers. */
	if ((route || rewrite_l3) && skb_try_make_writable(skb, hdr_len))
		return NF_DROP;
	iph = ip_hdr(skb);
	ip6h = ipv6_hdr(skb);
	ports = (void *)(skb_network_header(skb) + ip_len);

	if (route) {
		if (ipv6)
			ip6h->hop_limit--;
		else
			ip_decrease_ttl(iph);
	}
	if (rewrite_l3) {
		ports[0] = nat_source;
		ports[1] = nat_dest;
		if (ipv6) {
			ip6h->saddr = nat_saddr.in6;
			ip6h->daddr = nat_daddr.in6;
		} else {
			iph->saddr = nat_saddr.ip;
			iph->daddr = nat_daddr.ip;
			natflow_csum_replace_l3(&iph->check, diff_addr);
		}
		if (tcp)
			natflow_csum_replace_tcp(&TCPH(ports)->check, skb, diff_addr, diff_all, ipv6);
		else
			natflow_csum_replace_udp(&UDPH(ports)->check, skb, diff_addr, diff_all, ipv6);
	}
	return natflow_fastnat_xmit(skb, &output, nfn, now, last);
}

/* Isolate fastnat from the conntrack/vline hook's register pressure while
 * keeping the address family constant in each copy of the shared code.
 */
noinline unsigned int natflow_fastnat_ingress4(struct sk_buff *skb, u16 path_magic,
        unsigned int ingress_pad_len, enum natflow_fastnat_action *action)
{
	return natflow_fastnat_ingress(skb, false, path_magic, ingress_pad_len, action);
}

noinline unsigned int natflow_fastnat_ingress6(struct sk_buff *skb, u16 path_magic,
        unsigned int ingress_pad_len, enum natflow_fastnat_action *action)
{
	return natflow_fastnat_ingress(skb, true, path_magic, ingress_pad_len, action);
}
#endif
