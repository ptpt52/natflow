/* Internal interface between path learning and fastnat forwarding. */
#ifndef _NATFLOW_FASTNAT_H_
#define _NATFLOW_FASTNAT_H_

#include "natflow_path.h"

/* On error the caller still owns skb. A new segment list replaces and
 * consumes the original skb. Otherwise the original skb is returned.
 */
struct sk_buff *natflow_prepare_gso(struct sk_buff *skb,
                                    const struct net_device *outdev, struct net_device *segment_dev,
                                    bool ethernet_tcp, bool vlan_present, u8 family);

#ifdef CONFIG_NETFILTER_INGRESS
extern natflow_fastnat_node_t *natflow_fast_nat_table;
bool natflow_fastnat_claim(u32 hash, u16 magic, struct sk_buff *skb,
                           bool ipv6, __be32 ports, u8 proto);
#if NATFLOW_HAVE_HW_OFFLOAD
extern struct net_device __rcu *natflow_ppe_dev;
#endif

/* NF_ACCEPT hands the packet back to the path hook. This action tells
 * conntrack processing what to do with the existing fastnat state.
 */
enum natflow_fastnat_action {
	NATFLOW_FF_NO_ACTION,
	NATFLOW_FF_RELEARN,
	NATFLOW_FF_TRY_OFFLOAD,
	NATFLOW_FF_CLEAR_OFFLOAD,
	NATFLOW_FF_TCP_CLOSE,
};

static __always_inline bool natflow_fastnat_match4_ports(const natflow_fastnat_node_t *nfn,
        __be32 saddr, __be32 daddr, __be32 ports, u8 proto_flag)
{
	return (READ_ONCE(nfn->flags) & (FASTNAT_L3NUM_IPV6 | proto_flag)) == proto_flag &&
	       READ_ONCE(nfn->saddr) == saddr && READ_ONCE(nfn->daddr) == daddr &&
	       READ_ONCE(nfn->ports) == ports;
}

static __always_inline bool natflow_fastnat_match4(const natflow_fastnat_node_t *nfn,
        __be32 saddr, __be32 daddr, __be16 source, __be16 dest, u8 proto_flag)
{
	return natflow_fastnat_match4_ports(nfn, saddr, daddr, natflow_port_pair(source, dest), proto_flag);
}

static __always_inline bool natflow_fastnat_match6_ports(const natflow_fastnat_node_t *nfn,
        const struct in6_addr *saddr, const struct in6_addr *daddr,
        __be32 ports, u8 proto_flag)
{
	u8 flags = FASTNAT_L3NUM_IPV6 | proto_flag;

	return (READ_ONCE(nfn->flags) & flags) == flags &&
	       READ_ONCE(nfn->ports) == ports &&
	       ipv6_addr_equal((const struct in6_addr *)nfn->saddr6, saddr) &&
	       ipv6_addr_equal((const struct in6_addr *)nfn->daddr6, daddr);
}

static __always_inline bool natflow_fastnat_match6(const natflow_fastnat_node_t *nfn,
        const struct in6_addr *saddr, const struct in6_addr *daddr,
        __be16 source, __be16 dest, u8 proto_flag)
{
	return natflow_fastnat_match6_ports(nfn, saddr, daddr, natflow_port_pair(source, dest), proto_flag);
}

/* Copy the fields needed for transmit before making the skb writable.
 * L2 forwarding reuses the incoming MACs unless GSO creates new heads.
 */
struct natflow_fastnat_output {
	struct net_device *outdev;
	u8 flags;
	bool vlan_present;
	u8 vlan_proto;
	u16 vlan_tci;
	__be16 pppoe_sid;
	u16 mtu;
	u8 h_dest[ETH_ALEN];
	u8 h_source[ETH_ALEN];
};

static __always_inline void natflow_fastnat_read_output(const natflow_fastnat_node_t *nfn,
        struct natflow_fastnat_output *output, bool gso)
{
	output->outdev = READ_ONCE(nfn->outdev);
	output->flags = READ_ONCE(nfn->flags);
	output->vlan_present = nfn->vlan_present;
	output->vlan_proto = nfn->vlan_proto;
	output->vlan_tci = nfn->vlan_tci;
	output->pppoe_sid = READ_ONCE(nfn->pppoe_sid);
	output->mtu = READ_ONCE(nfn->mtu);
	if (!(output->flags & FASTNAT_NO_ARP) &&
	        (!(output->flags & FASTNAT_L2_FWD) || gso)) {
		memcpy(output->h_dest, nfn->h_dest, ETH_ALEN);
		memcpy(output->h_source, nfn->h_source, ETH_ALEN);
	}
}

/* Call after reading the inner IP length, with skb->data at the Ethernet header. */
static __always_inline void natflow_pppoe_prepare_xmit(struct sk_buff *skb)
{
	skb->protocol = htons(ETH_P_PPP_SES);
	skb_set_network_header(skb, ETH_HLEN);
	skb->mac_len = ETH_HLEN;
}

static __always_inline void natflow_fastnat_put_vlan(struct sk_buff *skb,
        const struct natflow_fastnat_output *output)
{
	if (output->vlan_proto == FF_ETH_P_8021Q)
		__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q), output->vlan_tci);
	else if (output->vlan_proto == FF_ETH_P_8021AD)
		__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021AD), output->vlan_tci);
}

static __always_inline bool natflow_fastnat_clamp_gso(struct sk_buff *skb,
        const struct natflow_fastnat_output *output)
{
	unsigned int headers, mss;

	if ((output->flags & FASTNAT_BRIDGE_FWD) || !skb_is_gso(skb))
		return true;
	headers = (output->flags & FASTNAT_L3NUM_IPV6 ? sizeof(struct ipv6hdr) :
	           sizeof(struct iphdr)) + sizeof(struct tcphdr);
	if (unlikely(output->mtu <= headers))
		return false;
	mss = output->mtu - headers;
	if (unlikely(skb_shinfo(skb)->gso_size > mss)) {
		if (skb_cloned(skb) && pskb_expand_head(skb, 0, 0, GFP_ATOMIC))
			return false;
		skb_shinfo(skb)->gso_size = mss;
	}
	return true;
}

void natflow_fastnat_sample(natflow_fastnat_node_t *nfn, unsigned long now,
                            enum natflow_fastnat_action *action);

/* PPE return traffic passes a NULL node; accounting and VLAN setup are already done. */
unsigned int natflow_fastnat_xmit_list(struct sk_buff *skb,
                                       const struct natflow_fastnat_output *output, natflow_fastnat_node_t *nfn,
                                       unsigned long now, unsigned long last);

unsigned int natflow_fastnat_ingress4(struct sk_buff *skb, u16 path_magic,
                                      unsigned int ingress_pad_len, enum natflow_fastnat_action *action);
unsigned int natflow_fastnat_ingress6(struct sk_buff *skb, u16 path_magic,
                                      unsigned int ingress_pad_len, enum natflow_fastnat_action *action);
#endif /* CONFIG_NETFILTER_INGRESS */
#endif /* _NATFLOW_FASTNAT_H_ */
