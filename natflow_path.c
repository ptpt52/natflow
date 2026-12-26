/*
 * Author: Chen Minqiang <ptpt52@gmail.com>
 *  Date : Mon, 14 May 2018 14:49:40 +0800
 */
#include <linux/ctype.h>
#include <linux/cpu.h>
#include <linux/device.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_arp.h>
#include <linux/init.h>
#include <linux/ip.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/notifier.h>
#include <linux/workqueue.h>
#include <linux/rcupdate.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/in6.h>
#include <linux/inetdevice.h>
#include <linux/netfilter.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/version.h>
#include <linux/netfilter.h>
#include <linux/netfilter_bridge.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
#include <net/netdev_lock.h>
#endif
#include <net/ndisc.h>
#include <net/ip.h>
#include <net/ip6_route.h>
#include <net/ipv6.h>
#include <net/ip6_checksum.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_helper.h>
#include <net/netfilter/nf_conntrack_extend.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <linux/bitops.h>
#include <linux/if_pppox.h>
#include <linux/ppp_defs.h>
#include "natflow_compat.h"
#if NATFLOW_HAVE_CPUHP_STATE
#include <linux/cpuhotplug.h>
#endif
#if NATFLOW_HAVE_HW_OFFLOAD
#include <net/netfilter/nf_flow_table.h>
#endif
#include "natflow_common.h"
#include "natflow_path.h"
#include "natflow_user.h"
#include "natflow_fastnat.h"

#ifndef ARPHRD_RAWIP
#define ARPHRD_RAWIP 519
#endif

#define VLINE_FWD_MAX_NUM 64
#define VLINE_FWD_MAP_CONFIG_NUM 8
static struct net_device __rcu *vline_fwd_map[VLINE_FWD_MAX_NUM];
static unsigned char vline_fwd_map_config[VLINE_FWD_MAP_CONFIG_NUM][2][IFNAMSIZ];
static unsigned char vline_fwd_map_family_config[VLINE_FWD_MAP_CONFIG_NUM];

static noinline unsigned int natflow_skb_dst_mtu(struct sk_buff *skb, bool is_ipv6)
{
	if (is_ipv6)
		return ip6_skb_dst_mtu(skb);

#if !NATFLOW_IP_SKB_DST_MTU_TAKES_NET
	return ip_skb_dst_mtu(skb);
#else
	return ip_skb_dst_mtu(NULL, skb);
#endif
}

static inline void vline_fwd_flags_clear(struct net_device *dev)
{
	dev->flags &= ~(IFF_VLINE_IS_LAN | IFF_VLINE_L2_PORT | IFF_VLINE_FAMILY_IPV4 |
	                IFF_VLINE_FAMILY_IPV6 | IFF_VLINE_RELAY);
}

const char *vline_fwd_family_name(unsigned char family)
{
	if (family == VLINE_FAMILY_IPV4)
		return "ipv4";
	if (family == VLINE_FAMILY_IPV6)
		return "ipv6";
	return "all";
}

unsigned char vline_fwd_family_parse(const char *family_str)
{
	if (strcmp(family_str, "ipv4") == 0)
		return VLINE_FAMILY_IPV4;
	if (strcmp(family_str, "ipv6") == 0)
		return VLINE_FAMILY_IPV6;
	if (strcmp(family_str, "all") == 0)
		return VLINE_FAMILY_ALL;
	return VLINE_FAMILY_MASK;
}

static inline void vline_fwd_family_flags_set(struct net_device *dev, unsigned char family)
{
	dev->flags &= ~(IFF_VLINE_FAMILY_IPV4 | IFF_VLINE_FAMILY_IPV6);
	if (family == VLINE_FAMILY_IPV4)
		dev->flags |= IFF_VLINE_FAMILY_IPV4;
	else if (family == VLINE_FAMILY_IPV6)
		dev->flags |= IFF_VLINE_FAMILY_IPV6;
}

#ifdef CONFIG_NETFILTER_INGRESS
static noinline int vline_fwd_family_ipv4_enabled(const struct net_device *dev)
{
	return !(dev->flags & IFF_VLINE_FAMILY_IPV6);
}

static noinline int vline_fwd_family_ipv6_enabled(const struct net_device *dev)
{
	return !(dev->flags & IFF_VLINE_FAMILY_IPV4);
}

static noinline int vline_fwd_prepare_noarp_to_ether6_head(struct sk_buff *skb)
{
	if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
		return -EINVAL;

	if (skb_cow_head(skb, ETH_HLEN))
		return -ENOMEM;

	return 0;
}

static noinline int vline_fwd_is_local_ether_frame(struct sk_buff *skb)
{
	struct net_device *upper_dev;

	if ((skb->dev->flags & IFF_NOARP))
		return 0;

	if ((skb->dev->flags & IFF_VLINE_L2_PORT)) {
		upper_dev = netdev_master_upper_dev_get_rcu(skb->dev);
		return upper_dev &&
		       ether_addr_equal(upper_dev->dev_addr, eth_hdr(skb)->h_dest);
	}

	return ether_addr_equal(skb->dev->dev_addr, eth_hdr(skb)->h_dest);
}

static noinline int vline_fwd_is_ndisc6(struct sk_buff *skb)
{
	struct ipv6hdr *ipv6h;
	struct icmp6hdr *icmp6h;

	if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
		return 0;

	ipv6h = ipv6_hdr(skb);
	if (ipv6h->nexthdr != IPPROTO_ICMPV6)
		return 0;

	if (!pskb_may_pull(skb, sizeof(struct ipv6hdr) + sizeof(struct icmp6hdr)))
		return 0;

	ipv6h = ipv6_hdr(skb);
	icmp6h = (struct icmp6hdr *)((void *)ipv6h + sizeof(struct ipv6hdr));

	return icmp6h->icmp6_type == NDISC_NEIGHBOUR_SOLICITATION ||
	       icmp6h->icmp6_type == NDISC_NEIGHBOUR_ADVERTISEMENT ||
	       icmp6h->icmp6_type == NDISC_ROUTER_SOLICITATION ||
	       icmp6h->icmp6_type == NDISC_ROUTER_ADVERTISEMENT;
}

static noinline int vline_fwd_is_non_ndisc_icmpv6(struct sk_buff *skb)
{
	struct ipv6hdr *ipv6h;

	if (!pskb_may_pull(skb, sizeof(struct ipv6hdr)))
		return 0;

	ipv6h = ipv6_hdr(skb);
	return ipv6h->nexthdr == IPPROTO_ICMPV6 && !vline_fwd_is_ndisc6(skb);
}
#endif

static inline int vline_fwd_map_update(struct net_device *in_dev,
                                       struct net_device *out_dev,
                                       const char *master_name)
{
	if (in_dev->ifindex >= VLINE_FWD_MAX_NUM) {
		if (master_name) {
			NATFLOW_println("failed to update %s(%s)->%s, ifindex(%u) >= %u",
			                in_dev->name, master_name, out_dev->name,
			                in_dev->ifindex, VLINE_FWD_MAX_NUM);
		} else {
			NATFLOW_println("failed to update %s->%s, ifindex(%u) >= %u",
			                in_dev->name, out_dev->name,
			                in_dev->ifindex, VLINE_FWD_MAX_NUM);
		}
		return -EINVAL;
	}

	rcu_assign_pointer(vline_fwd_map[in_dev->ifindex], out_dev);
	if (master_name)
		NATFLOW_println("update %s(%s)->%s", in_dev->name, master_name, out_dev->name);
	else
		NATFLOW_println("update %s->%s", in_dev->name, out_dev->name);

	return 0;
}

static inline int vline_fwd_endpoint_validate(struct net_device *dev,
        const char *role,
        const unsigned char *src_ifname,
        const unsigned char *dst_ifname,
        unsigned char family)
{
	if (netdev_master_upper_dev_get_rcu(dev)) {
		NATFLOW_println("invalid vline config for %s %s,%s,%s",
		                role, src_ifname, dst_ifname, vline_fwd_family_name(family));
		return -EINVAL;
	}
	if ((dev->flags & IFF_NOARP) && family != VLINE_FAMILY_IPV6) {
		NATFLOW_println("invalid vline config for %s %s,%s,%s: should not be IFF_NOARP, or family should be ipv6 only",
		                role, src_ifname, dst_ifname, vline_fwd_family_name(family));
		return -EINVAL;
	}

	return 0;
}

static void vline_fwd_state_clear(void)
{
	int i;
	struct net_device *dev;

	for (i = 0; i < VLINE_FWD_MAX_NUM; i++) {
		RCU_INIT_POINTER(vline_fwd_map[i], NULL);
	}

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		vline_fwd_flags_clear(dev);
	}
	rcu_read_unlock();
}

unsigned char (*vline_fwd_map_config_get(unsigned int idx, unsigned char *family))[2][IFNAMSIZ]
{
	if  (idx >= VLINE_FWD_MAP_CONFIG_NUM || vline_fwd_map_config[idx][0][0] == 0)
		return NULL;
	*family = vline_fwd_map_family_config[idx];
	return &vline_fwd_map_config[idx];
}

int vline_fwd_map_config_add(const unsigned char *dst_ifname, const unsigned char *src_ifname, unsigned char family)
{
	int i;
	for (i = 0; i < VLINE_FWD_MAP_CONFIG_NUM; i++) {
		if (vline_fwd_map_config[i][0][0] == 0) {
			natflow_ifname_copy(vline_fwd_map_config[i][0], src_ifname);
			natflow_ifname_copy(vline_fwd_map_config[i][1], dst_ifname);
			vline_fwd_map_family_config[i] = family;
			return 0;
		}
	}
	return -ENOMEM;
}

void vline_fwd_map_config_clear(void)
{
	int i;
	vline_fwd_state_clear();
	for (i = 0; i < VLINE_FWD_MAP_CONFIG_NUM; i++) {
		memset(vline_fwd_map_config[i], 0, sizeof(vline_fwd_map_config[i]));
		vline_fwd_map_family_config[i] = 0;
	}
}

static inline int vline_fwd_map_add(const unsigned char *dst_ifname, const unsigned char *src_ifname, unsigned char family, int is_relay)
{
	int ret = 0;
	struct net_device *dev;
	struct net_device *dst_dev = NULL, *src_dev = NULL;

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		if (strncmp(dev->name, dst_ifname, IFNAMSIZ) == 0) {
			ret = vline_fwd_endpoint_validate(dev, "dst", src_ifname, dst_ifname, family);
			if (ret != 0) {
				rcu_read_unlock();
				return ret;
			}
			dst_dev = dev;
		} else if (strncmp(dev->name, src_ifname, IFNAMSIZ) == 0) {
			ret = vline_fwd_endpoint_validate(dev, "src", src_ifname, dst_ifname, family);
			if (ret != 0) {
				rcu_read_unlock();
				return ret;
			}
			src_dev = dev;
		}
		if (src_dev && dst_dev) {
			break;
		}
	}

	if (src_dev && dst_dev) {
		/* Runtime forwarding is bidirectional: src ingress maps to dst, and dst ingress maps back to src. */
		src_dev->flags |= IFF_VLINE_IS_LAN;
		dst_dev->flags &= ~IFF_VLINE_IS_LAN;
		if ((src_dev->flags & IFF_NOARP)) {
			rcu_read_unlock();
			NATFLOW_println("invalid vline config for %s,%s,%s: src_dev should not be IFF_NOARP",
			                src_ifname, dst_ifname, vline_fwd_family_name(family));
			return -EINVAL;
		}

		if (is_relay) {
			if ((dst_dev->flags & IFF_NOARP)) {
				rcu_read_unlock();
				NATFLOW_println("invalid vline relay config for %s,%s,%s: dst_dev should not be IFF_NOARP",
				                src_ifname, dst_ifname, vline_fwd_family_name(family));
				return -EINVAL;
			}
			src_dev->flags |= IFF_VLINE_RELAY;
			dst_dev->flags |= IFF_VLINE_RELAY;
		} else {
			src_dev->flags &= ~IFF_VLINE_RELAY;
			dst_dev->flags &= ~IFF_VLINE_RELAY;
		}

		vline_fwd_family_flags_set(src_dev, family);
		vline_fwd_family_flags_set(dst_dev, family);

		/*
		 * vline forwarding is keyed by the ingress device ifindex. When a
		 * configured endpoint is a bridge master, packets arrive on slave
		 * ports, so install map entries on each lower port instead.
		 */
		if (netif_is_bridge_master(src_dev)) {
			struct net_device *upper_dev;
			for_each_netdev_rcu(&init_net, dev) {
				upper_dev = netdev_master_upper_dev_get_rcu(dev);
				if (upper_dev == src_dev) {
					dev->flags |= IFF_VLINE_IS_LAN;
					dev->flags |= IFF_VLINE_L2_PORT;
					vline_fwd_family_flags_set(dev, family);
					ret = vline_fwd_map_update(dev, dst_dev, src_dev->name);
					if (ret != 0) {
						rcu_read_unlock();
						return ret;
					}
				}
			}
		} else {
			src_dev->flags &= ~IFF_VLINE_L2_PORT;
			ret = vline_fwd_map_update(src_dev, dst_dev, NULL);
			if (ret != 0) {
				rcu_read_unlock();
				return ret;
			}
		}

		if (netif_is_bridge_master(dst_dev)) {
			struct net_device *upper_dev;
			for_each_netdev_rcu(&init_net, dev) {
				upper_dev = netdev_master_upper_dev_get_rcu(dev);
				if (upper_dev == dst_dev) {
					dev->flags &= ~IFF_VLINE_IS_LAN;
					dev->flags |= IFF_VLINE_L2_PORT;
					vline_fwd_family_flags_set(dev, family);
					ret = vline_fwd_map_update(dev, src_dev, dst_dev->name);
					if (ret != 0) {
						rcu_read_unlock();
						return ret;
					}
				}
			}
		} else {
			dst_dev->flags &= ~IFF_VLINE_L2_PORT;
			ret = vline_fwd_map_update(dst_dev, src_dev, NULL);
			if (ret != 0) {
				rcu_read_unlock();
				return ret;
			}
		}
	} else {
		ret = -ENODEV;
	}
	rcu_read_unlock();

	return ret;
}

int vline_fwd_map_config_apply(void)
{
	int i;
	int err = 0, ret = 0;
	vline_fwd_state_clear();
	NATFLOW_println("apply config");
	for (i = 0; i < VLINE_FWD_MAP_CONFIG_NUM; i++) {
		if (vline_fwd_map_config[i][0][0] == 0) {
			break;
		}
		err = vline_fwd_map_add(vline_fwd_map_config[i][1], vline_fwd_map_config[i][0],
		                        vline_fwd_map_family_config[i] & VLINE_FAMILY_MASK,
		                        !!(vline_fwd_map_family_config[i] & VLINE_RELAY_MASK));
		if (err != 0)
			ret = err;
	}
	return ret;
}

static inline int vline_fwd_map_ifup_handle(struct net_device *dev)
{
	int i;
	struct net_device *upper_dev;

	/*
	if (netif_is_bridge_master(dev) || netif_is_bond_master(dev) || netif_is_team_master(dev) || netif_is_ovs_master(dev)) {
		return -EINVAL;
	}
	*/

	rcu_read_lock();
	upper_dev = netdev_master_upper_dev_get_rcu(dev);
	for (i = 0; i < VLINE_FWD_MAP_CONFIG_NUM; i++) {
		if (vline_fwd_map_config[i][0][0] == 0) {
			break;
		}
		if (upper_dev) {
			if (strncmp(upper_dev->name, vline_fwd_map_config[i][0], IFNAMSIZ) == 0 ||
			        strncmp(upper_dev->name, vline_fwd_map_config[i][1], IFNAMSIZ) == 0) {
				rcu_read_unlock();
				NATFLOW_println("handle event for dev=%s", dev->name);
				return vline_fwd_map_add(vline_fwd_map_config[i][1], vline_fwd_map_config[i][0],
				                         vline_fwd_map_family_config[i] & VLINE_FAMILY_MASK,
				                         !!(vline_fwd_map_family_config[i] & VLINE_RELAY_MASK));
			}
		}
		if (strncmp(dev->name, vline_fwd_map_config[i][0], IFNAMSIZ) == 0 ||
		        strncmp(dev->name, vline_fwd_map_config[i][1], IFNAMSIZ) == 0) {
			rcu_read_unlock();
			NATFLOW_println("handle event for dev=%s", dev->name);
			return vline_fwd_map_add(vline_fwd_map_config[i][1], vline_fwd_map_config[i][0],
			                         vline_fwd_map_family_config[i] & VLINE_FAMILY_MASK,
			                         !!(vline_fwd_map_family_config[i] & VLINE_RELAY_MASK));
		}
	}
	rcu_read_unlock();

	return 0;
}

static inline int vline_fwd_map_unregister_handle(struct net_device *dev)
{
	int i;
	int handled = 0;

	vline_fwd_flags_clear(dev);
	if (dev->ifindex < VLINE_FWD_MAX_NUM &&
	        rcu_access_pointer(vline_fwd_map[dev->ifindex]) != NULL) {
		RCU_INIT_POINTER(vline_fwd_map[dev->ifindex], NULL);
		handled = 1;
	}

	/* A device with a large ifindex can still be stored as an outdev value. */
	for (i = 0; i < VLINE_FWD_MAX_NUM; i++) {
		if (rcu_access_pointer(vline_fwd_map[i]) == dev) {
			RCU_INIT_POINTER(vline_fwd_map[i], NULL);
			handled = 1;
		}
	}

	if (handled)
		NATFLOW_println("handle event for dev=%s", dev->name);

	return 0;
}

void list_net_device_debug(void)
{
	struct net_device *dev;
	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		NATFLOW_println("dev=%s (%d): flags=0x%08x", dev->name, dev->ifindex, dev->flags);
	}
	rcu_read_unlock();
}

static inline struct net_device *vlan_find_dev_rcu(struct net_device *real_dev,
        __be16 vlan_proto, u16 vlan_id)
{
	if (real_dev->vlan_info)
		return __vlan_find_dev_deep_rcu(real_dev, vlan_proto, vlan_id);
	return NULL;
}

#define FASTNAT_FOR_ALL 0
#define FASTNAT_IFNAME_GROUP_ONLY 1
#define FASTNAT_IFNAME_GROUP_BYPASS 2
int ifname_group_type = FASTNAT_FOR_ALL;

int ifname_group_add(const unsigned char *ifname)
{
	int ret = -ENOENT;
	struct net_device *dev;

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		if (strncmp(dev->name, ifname, IFNAMSIZ) == 0) {
			dev->flags |= IFF_IFNAME_GROUP;
			NATFLOW_println("successfully added ifname_group %s", ifname);
			ret = 0;
			break;
		}
	}
	rcu_read_unlock();

	return ret;
}

void ifname_group_clear(void)
{
	struct net_device *dev = NULL;

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		if ((dev->flags & IFF_IFNAME_GROUP)) {
			dev->flags &= ~IFF_IFNAME_GROUP;
		}
	}
	rcu_read_unlock();
}

struct net_device *ifname_group_get(int idx)
{
	int idx_cnt = 0;
	struct net_device *dev = NULL;

	rcu_read_lock();
	for_each_netdev_rcu(&init_net, dev) {
		if ((dev->flags & IFF_IFNAME_GROUP)) {
			idx_cnt++;
			if (idx_cnt == idx + 1) {
				dev_hold(dev);
				rcu_read_unlock();
				return dev;
			}
		}
	}
	rcu_read_unlock();

	return NULL;
}

#if NATFLOW_HAVE_ANY_HW_OFFLOAD
unsigned short hwnat = 1;
#if defined(CONFIG_NET_MEDIATEK_SOC_WED) || defined(NATFLOW_OFFLOAD_AIROHA_NPU)
unsigned short hwnat_wed_disabled = 0;
#else
unsigned short hwnat_wed_disabled = 1;
#endif
#endif
unsigned int delay_pkts = 0;
unsigned int go_slowpath_if_no_qos = 0;

#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
static int natflow_async_drain(bool disconnect);
#endif
#ifdef CONFIG_NETFILTER_INGRESS
static void natflow_fastnat_drain_all(void);
static DEFINE_MUTEX(natflow_async_control_lock);
static bool natflow_async_flushing;
#endif

static int disabled = 1;
int natflow_disabled_set(int v)
{
	int ret = 0;

#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	mutex_lock(&natflow_async_control_lock);
#endif
#if NATFLOW_HAVE_ZTE_NPPT
	if (!v)
		nf_ct_set_acct(&init_net, true);
#endif
	WRITE_ONCE(disabled, v);
#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	if (v) {
		natflow_update_magic(0);
		synchronize_net();
		ret = natflow_async_drain(false);
	}
	mutex_unlock(&natflow_async_control_lock);
#endif
	return ret;
}
#if NATFLOW_HAVE_ANY_HW_OFFLOAD
int natflow_hwnat_set(unsigned int value)
{
	int ret = 0;

#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	mutex_lock(&natflow_async_control_lock);
#endif
	WRITE_ONCE(hwnat, value);
#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	natflow_update_magic(0);
	if (!value) {
		synchronize_net();
		ret = natflow_async_drain(false);
	}
	mutex_unlock(&natflow_async_control_lock);
#endif
	return ret;
}
#endif
int natflow_disabled_get(void)
{
	return disabled;
}

static atomic_t natflow_path_magic = ATOMIC_INIT(0);

void natflow_update_magic(int init)
{
	if (init) {
		atomic_set(&natflow_path_magic, jiffies + get_random_u32());
	} else {
		atomic_inc_return_release(&natflow_path_magic);
	}
}

/* Run from the privileged conntrack control path, never from the iterator. */
int natflow_path_kickall_begin(void)
{
#ifdef CONFIG_NETFILTER_INGRESS
#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	int ret;
#endif
	mutex_lock(&natflow_async_control_lock);
	WRITE_ONCE(natflow_async_flushing, true);
	synchronize_net();
#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	ret = natflow_async_drain(false);
	if (ret) {
		WRITE_ONCE(natflow_async_flushing, false);
		mutex_unlock(&natflow_async_control_lock);
		return ret;
	}
#endif
	/* The cleanup iterator can emit DESTROY before the last reference drops. */
	natflow_fastnat_drain_all();
#endif
	return 0;
}

void natflow_path_kickall_end(void)
{
	/* Cover slots learned during the walk and wait out pre-flush readers. */
	natflow_update_magic(0);
	synchronize_net();
#ifdef CONFIG_NETFILTER_INGRESS
	WRITE_ONCE(natflow_async_flushing, false);
	mutex_unlock(&natflow_async_control_lock);
#endif
}

#ifdef CONFIG_NETFILTER_INGRESS
natflow_fastnat_node_t *natflow_fast_nat_table;
/* Claiming a batch and publishing a slot exclude one another. Subsequent
 * packets on the owner CPU do not acquire the bucket bit.
 */
static DECLARE_BITMAP(natflow_fastnat_building, NATFLOW_FASTNAT_TABLE_SIZE / NATFLOW_FASTNAT_TABLE_WAYS);

struct natflow_fastnat_scan {
	struct delayed_work work;
	unsigned int cursor;
	unsigned int pending;
	unsigned int cpu;
	bool online;
};

static DEFINE_PER_CPU(struct natflow_fastnat_scan, natflow_scans);

static inline void natflow_fastnat_retire(natflow_fastnat_node_t *nfn, u16 path_magic)
{
	/* An in-flight keepalive can refresh jiffies. Revoke this path as well. */
	WRITE_ONCE(nfn->magic, (u16)(path_magic - 1));
	WRITE_ONCE(nfn->jiffies, jiffies - NATFLOW_FF_TIMEOUT_HIGH - 1);
}

static noinline bool natflow_fastnat_expire_tuple(const struct nf_conntrack_tuple *tuple,
        u16 path_magic, int ifindex)
{
	bool ipv6 = tuple->src.l3num == AF_INET6;
	u8 proto = NFN_PROTO_ENC(tuple->dst.protonum);
	__be16 source = tuple->src.u.all, dest = tuple->dst.u.all;
	u32 hash = ipv6 ? natflow_hash_v6(tuple->src.u3.ip6, tuple->dst.u3.ip6, source, dest) :
	           natflow_hash_v4(tuple->src.u3.ip, tuple->dst.u3.ip, source, dest);
	unsigned int way;
	bool found = false;

	for (way = 0; way < NATFLOW_FASTNAT_TABLE_WAYS; way++) {
		natflow_fastnat_node_t *nfn = &natflow_fast_nat_table[hash + way];

		if (READ_ONCE(nfn->magic) != path_magic ||
		        (ifindex >= 0 && READ_ONCE(nfn->ifindex) != (u16)ifindex))
			continue;
		if (ipv6 ? natflow_fastnat_match6(nfn, &tuple->src.u3.in6, &tuple->dst.u3.in6, source, dest, proto) :
		        natflow_fastnat_match4(nfn, tuple->src.u3.ip, tuple->dst.u3.ip, source, dest, proto)) {
			natflow_fastnat_retire(nfn, path_magic);
			found = true;
		}
	}
	return found;
}

static void natflow_fastnat_expire_conn(struct nf_conn *ct, u16 path_magic)
{
	natflow_fastnat_expire_tuple(&ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple, path_magic, -1);
	natflow_fastnat_expire_tuple(&ct->tuplehash[IP_CT_DIR_REPLY].tuple, path_magic, -1);
}

static void natflow_fastnat_block_conn(struct nf_conn *ct, natflow_t *nf, u16 path_magic)
{
	if (nf)
		simple_set_bit(NF_FF_USER_USE_BIT, &nf->status);
	clear_bit(NATFLOW_USER_BYPASS_BIT, &ct->status);
	natflow_fastnat_expire_conn(ct, path_magic);
}

static bool natflow_pppoe_route(const natflow_route_t *route)
{
	return route->l2_head_len == ETH_HLEN + PPPOE_SES_HLEN &&
	       ETH(route->l2_head)->h_proto == htons(ETH_P_PPP_SES);
}

static bool natflow_ppp_endpoint(const struct net_device *dev)
{
	return dev && dev->type == ARPHRD_PPP && net_eq(dev_net(dev), &init_net) &&
	       netif_running(dev) && netif_carrier_ok(dev);
}

static void natflow_ppp_learn(natflow_t *nf, int dir, const struct net_device *dev)
{
	if (natflow_ppp_endpoint(dev))
		WRITE_ONCE(nf->ppp[dir], dev->ifindex);
}

static void natflow_ppp_account(natflow_t *nf, int dir,
                                unsigned long bytes, unsigned long packets,
                                unsigned short path_magic, int ingress_ifindex)
{
	int side;

	if (!nf || !(nf->status & NF_FF_ROUTE) || (nf->status & NF_FF_BRIDGE) ||
	        (!bytes && !packets) ||
	        (!natflow_pppoe_route(&nf->rroute[0]) &&
	         !natflow_pppoe_route(&nf->rroute[1])))
		return;

	rcu_read_lock();
	/* Keepalive callbacks can race with endpoint relearning. */
	if (path_magic != (NATFLOW_PATH_MAGIC_MASK & atomic_read_acquire(&natflow_path_magic)) ||
	        READ_ONCE(nf->magic) != path_magic)
		goto out;
	for (side = 0; side < NF_FF_DIR_MAX; side++) {
		struct net_device *dev;
		struct pcpu_sw_netstats __percpu *tstats;
		struct pcpu_sw_netstats *stats;
		int ifindex = READ_ONCE(nf->ppp[side]);

		if (!natflow_pppoe_route(&nf->rroute[side]) ||
		        !ifindex)
			continue;
		/* A sampled packet can already have crossed native PPP receive. */
		if (side != dir && ifindex == ingress_ifindex)
			continue;
		dev = dev_get_by_index_rcu(&init_net, ifindex);
		/* Older PPP implementations keep counters in private storage.
		 * Do not guess that layout or write dev->stats instead.
		 */
		tstats = dev ? READ_ONCE(dev->tstats) : NULL;
		if (!dev || dev->type != ARPHRD_PPP || !netif_running(dev) ||
		        !netif_carrier_ok(dev) || !tstats)
			continue;
		stats = get_cpu_ptr(tstats);
		u64_stats_update_begin(&stats->syncp);
		if (side == dir) {
			compat_u64_stats_add(&stats->tx_bytes, bytes);
			compat_u64_stats_add(&stats->tx_packets, packets);
		} else {
			compat_u64_stats_add(&stats->rx_bytes, bytes);
			compat_u64_stats_add(&stats->rx_packets, packets);
		}
		u64_stats_update_end(&stats->syncp);
		put_cpu_ptr(stats);
	}
out:
	rcu_read_unlock();
}
#else
static inline void natflow_ppp_learn(natflow_t *nf, int dir, const struct net_device *dev)
{
}
#endif

#ifdef CONFIG_NETFILTER_INGRESS
static inline void natflow_update_ct_timeout(struct nf_conn *ct, unsigned long extra_jiffies)
{
	if (!nf_ct_is_confirmed(ct)) {
		/* nothing to do */
	} else {
		natflow_ct_timeout_extend(ct, extra_jiffies);
	}
}

#if NATFLOW_HAVE_HW_OFFLOAD
static noinline natflow_fastnat_node_t *nfn_invert_get(natflow_fastnat_node_t *nfn) {
	unsigned short path_magic = ((unsigned short)(NATFLOW_PATH_MAGIC_MASK & atomic_read_acquire(&natflow_path_magic)));
	unsigned int hash;
	unsigned long diff_jiffies;
	struct nf_conntrack_tuple tuple;
	struct nf_conntrack_tuple_hash *h;

	memset(&tuple, 0, sizeof(tuple));
	tuple.src.u3.ip = nfn->saddr;
	tuple.src.u.all = nfn->source;
	tuple.dst.u3.ip = nfn->daddr;
	tuple.dst.u.all = nfn->dest;
	tuple.src.l3num = PF_INET;
	tuple.dst.protonum = NFN_PROTO_DEC(nfn->flags);
	h = natflow_nf_conntrack_find_get(&init_net, &tuple);
	if (h) {
		struct nf_conn *ct = nf_ct_tuplehash_to_ctrack(h);
		int d = !NF_CT_DIRECTION(h);
		__be32 saddr = ct->tuplehash[d].tuple.src.u3.ip;
		__be32 daddr = ct->tuplehash[d].tuple.dst.u3.ip;
		__be16 source = ct->tuplehash[d].tuple.src.u.all;
		__be16 dest = ct->tuplehash[d].tuple.dst.u.all;
		__be16 protonum = ct->tuplehash[d].tuple.dst.protonum;

		hash = natflow_hash_v4(saddr, daddr, source, dest);
		nfn = &natflow_fast_nat_table[hash];
		if (!natflow_fastnat_match4(nfn, saddr, daddr, source, dest, NFN_PROTO_ENC(protonum))) {
			hash += 1;
			nfn = &natflow_fast_nat_table[hash];
		}
#if NATFLOW_FASTNAT_TABLE_WAYS >= 4
		if (!natflow_fastnat_match4(nfn, saddr, daddr, source, dest, NFN_PROTO_ENC(protonum))) {
			hash += 1;
			nfn = &natflow_fast_nat_table[hash];
		}
		if (!natflow_fastnat_match4(nfn, saddr, daddr, source, dest, NFN_PROTO_ENC(protonum))) {
			hash += 1;
			nfn = &natflow_fast_nat_table[hash];
		}
#endif
		diff_jiffies = ulongmindiff(jiffies, nfn->jiffies);
		if (nfn->magic == path_magic &&
		        (u32)diff_jiffies < NATFLOW_FF_TIMEOUT_LOW &&
		        natflow_fastnat_match4(nfn, saddr, daddr, source, dest, NFN_PROTO_ENC(protonum))) {
			nf_ct_put(ct);
			return nfn;
		}
		nf_ct_put(ct);
	}

	return NULL;
}

static noinline natflow_fastnat_node_t *nfn_invert_get6(natflow_fastnat_node_t *nfn) {
	unsigned short path_magic = ((unsigned short)(NATFLOW_PATH_MAGIC_MASK & atomic_read_acquire(&natflow_path_magic)));
	unsigned int hash;
	unsigned long diff_jiffies;
	struct nf_conntrack_tuple tuple;
	struct nf_conntrack_tuple_hash *h;

	memset(&tuple, 0, sizeof(tuple));
	memcpy(tuple.src.u3.ip6, nfn->saddr6, 16);
	tuple.src.u.all = nfn->source;
	memcpy(tuple.dst.u3.ip6, nfn->daddr6, 16);
	tuple.dst.u.all = nfn->dest;
	tuple.src.l3num = AF_INET6;
	tuple.dst.protonum = NFN_PROTO_DEC(nfn->flags);
	h = natflow_nf_conntrack_find_get(&init_net, &tuple);
	if (h) {
		struct nf_conn *ct = nf_ct_tuplehash_to_ctrack(h);
		int d = !NF_CT_DIRECTION(h);
		struct in6_addr saddr = ct->tuplehash[d].tuple.src.u3.in6;
		struct in6_addr daddr = ct->tuplehash[d].tuple.dst.u3.in6;
		__be16 source = ct->tuplehash[d].tuple.src.u.all;
		__be16 dest = ct->tuplehash[d].tuple.dst.u.all;
		__be16 protonum = ct->tuplehash[d].tuple.dst.protonum;

		hash = natflow_hash_v6(saddr.s6_addr32, daddr.s6_addr32, source, dest);
		nfn = &natflow_fast_nat_table[hash];
		if (!natflow_fastnat_match6(nfn, &saddr, &daddr, source, dest, NFN_PROTO_ENC(protonum))) {
			hash += 1;
			nfn = &natflow_fast_nat_table[hash];
		}
#if NATFLOW_FASTNAT_TABLE_WAYS >= 4
		if (!natflow_fastnat_match6(nfn, &saddr, &daddr, source, dest, NFN_PROTO_ENC(protonum))) {
			hash += 1;
			nfn = &natflow_fast_nat_table[hash];
		}
		if (!natflow_fastnat_match6(nfn, &saddr, &daddr, source, dest, NFN_PROTO_ENC(protonum))) {
			hash += 1;
			nfn = &natflow_fast_nat_table[hash];
		}
#endif
		diff_jiffies = ulongmindiff(jiffies, nfn->jiffies);
		if (nfn->magic == path_magic &&
		        (u32)diff_jiffies < NATFLOW_FF_TIMEOUT_LOW &&
		        natflow_fastnat_match6(nfn, &saddr, &daddr, source, dest, NFN_PROTO_ENC(protonum))) {
			nf_ct_put(ct);
			return nfn;
		}
		nf_ct_put(ct);
	}

	return NULL;
}

#endif

static void natflow_speed_merge(struct natflow_speed *speed, unsigned long now,
                                unsigned long bytes, unsigned long packets,
                                unsigned int *speed_bytes, unsigned int *speed_packets, int hw)
{
	unsigned int i;

	if (speed_bytes && speed_packets) {
		natflow_speed_advance(speed, now);
		for (i = 0; i < 4; i++) {
			atomic64_add(speed_bytes[i], &speed->bytes[i]);
			atomic_add(speed_packets[i], &speed->packets[i]);
			speed_bytes[i] = speed_packets[i] = 0;
		}
	} else if (hw == 2) {
		/* Split a hardware interval once, preserving both totals. */
		unsigned int elapsed = now % (2 * HZ);
		u64 part = div_u64((u64)bytes * elapsed, 2 * HZ);
		unsigned int pkts = div_u64((u64)packets * elapsed, 2 * HZ);

		natflow_speed_add(speed, now, part, pkts);
		i = (natflow_speed_bin(now) + 3) & 3;
		atomic64_add(bytes - part, &speed->bytes[i]);
		atomic_add(packets - pkts, &speed->packets[i]);
	}
}

static int natflow_fastnat_user_policy(struct nf_conn *ct, natflow_t *nf,
                                       natflow_fakeuser_t *user, u16 path_magic)
{
	if (READ_ONCE(natflow_fakeuser_data(user)->auth_status) == AUTH_BLOCK) {
		natflow_fastnat_block_conn(ct, nf, path_magic);
		NATFLOW_INFO("keepalive user is AUTH_BLOCK\n");
		return -1;
	}
	if (natflow_user_sync_token_ctrl(nf, user)) {
		natflow_fastnat_expire_conn(ct, path_magic);
		return -1;
	}
	return 0;
}

/* Both software and hardware keepalives look up the connection only while
 * settling counters. The caller releases the temporary reference.
 */
static struct nf_conntrack_tuple_hash *natflow_fastnat_lookup(const natflow_fastnat_node_t *nfn)
{
	struct nf_conntrack_tuple tuple = {};

	tuple.src.l3num = NFN_L3NUM_DEC(nfn->flags);
	tuple.dst.protonum = NFN_PROTO_DEC(nfn->flags);
	tuple.src.u.all = nfn->source;
	tuple.dst.u.all = nfn->dest;
	if (tuple.src.l3num == AF_INET6) {
		memcpy(tuple.src.u3.ip6, nfn->saddr6, 16);
		memcpy(tuple.dst.u3.ip6, nfn->daddr6, 16);
	} else {
		tuple.src.u3.ip = nfn->saddr;
		tuple.dst.u3.ip = nfn->daddr;
	}
	return natflow_nf_conntrack_find_get(&init_net, &tuple);
}

static void natflow_fastnat_refresh(natflow_fastnat_node_t *nfn, struct nf_conn *ct,
                                    int dir, u16 magic, unsigned long now)
{
	const struct nf_conntrack_tuple *peer = &ct->tuplehash[!dir].tuple;
	bool ipv6 = peer->src.l3num == AF_INET6;
	u8 proto = NFN_PROTO_ENC(peer->dst.protonum);
	__be16 src = peer->src.u.all, dst = peer->dst.u.all;
	unsigned long elapsed;
	unsigned int way;
	u32 hash;

	nfn->jiffies = now;
	if (dir == IP_CT_DIR_ORIGINAL) {
		elapsed = ulongmindiff(now, nfn->keepalive_jiffies);
		nfn->keepalive_jiffies = now;
		natflow_update_ct_timeout(ct, elapsed);
	}

	hash = ipv6 ? natflow_hash_v6(peer->src.u3.in6.s6_addr32, peer->dst.u3.in6.s6_addr32, src, dst) :
	       natflow_hash_v4(peer->src.u3.ip, peer->dst.u3.ip, src, dst);
	for (way = 0; way < NATFLOW_FASTNAT_TABLE_WAYS; way++) {
		nfn = &natflow_fast_nat_table[hash + way];
		if (!(ipv6 ? natflow_fastnat_match6(nfn, &peer->src.u3.in6, &peer->dst.u3.in6, src, dst, proto) :
		        natflow_fastnat_match4(nfn, peer->src.u3.ip, peer->dst.u3.ip, src, dst, proto)))
			continue;
		if (READ_ONCE(nfn->magic) == magic &&
		        ulongmindiff(now, READ_ONCE(nfn->jiffies)) < NATFLOW_FF_TIMEOUT_LOW) {
			nfn->jiffies = now;
			if (dir == IP_CT_DIR_REPLY) {
				elapsed = ulongmindiff(now, nfn->keepalive_jiffies);
				nfn->keepalive_jiffies = now;
				natflow_update_ct_timeout(ct, elapsed);
			}
		}
		break;
	}
}

static void natflow_fastnat_account_dev(natflow_t *nf, int dir, unsigned long bytes,
                                        unsigned long packets, int hw)
{
	int side;

	for (side = 0; side < NF_FF_DIR_MAX; side++) {
		const natflow_route_t *route = &nf->rroute[side];
		struct net_device *dev = route->outdev;
		struct vlan_pcpu_stats *stats;

		if (!dev)
			continue;
#if NATFLOW_HAVE_HW_OFFLOAD
		if (hw && (nf->status & (side == NF_FF_DIR_ORIGINAL ? NF_FF_ORIGINAL_DSA : NF_FF_REPLY_DSA))) {
			if (side == dir) {
				dev->stats.tx_bytes += bytes;
				dev->stats.tx_packets += packets;
			} else {
				dev->stats.rx_bytes += bytes;
				dev->stats.rx_packets += packets;
			}
		}
#endif
		if (!route->vlan_present)
			continue;
		rcu_read_lock();
		dev = vlan_lookup_dev(dev, route->vlan_proto, route->vlan_tci);
		if (dev) {
			stats = this_cpu_ptr(vlan_dev_priv(dev)->vlan_pcpu_stats);
			u64_stats_update_begin(&stats->syncp);
			if (side == dir) {
				compat_u64_stats_add(&stats->tx_bytes, bytes);
				compat_u64_stats_add(&stats->tx_packets, packets);
			} else {
				compat_u64_stats_add(&stats->rx_bytes, bytes);
				compat_u64_stats_add(&stats->rx_packets, packets);
			}
			u64_stats_update_end(&stats->syncp);
		}
		rcu_read_unlock();
	}
}

/* A delayed credit is not new traffic. Only a live packet or hardware
 * notification may refresh either slot, extend a timeout or enforce policy.
 */
static int natflow_fastnat_credit(struct nf_conntrack_tuple_hash *h, natflow_t *nf,
                                  unsigned long bytes, unsigned long packets,
                                  unsigned int *speed_bytes, unsigned int *speed_packets,
                                  int hw, unsigned long now, u16 magic, bool account_netdev,
                                  bool live)
{
	struct nf_conn *ct = nf_ct_tuplehash_to_ctrack(h);
	int dir = NF_CT_DIRECTION(h);
	struct nf_conn_acct *acct = nf_conn_acct_find(ct);
	natflow_fakeuser_t *user;
	int up;

	if (acct) {
		atomic64_add(packets, &acct->counter[dir].packets);
		atomic64_add(bytes, &acct->counter[dir].bytes);
	}

	/* A retired device or route must not be followed by the delayed scan. */
	if (nf && READ_ONCE(nf->magic) == magic &&
	        magic == (atomic_read_acquire(&natflow_path_magic) & NATFLOW_PATH_MAGIC_MASK)) {
		natflow_ppp_account(nf, dir, bytes, packets, magic, 0);
		if (account_netdev)
			natflow_fastnat_account_dev(nf, dir, bytes, packets, hw);
	}

	user = natflow_user_get(ct);
	if (!user)
		return 0;
	if (live)
		natflow_user_keepalive(user);
	if (h->tuple.src.l3num == AF_INET6)
		up = ipv6_addr_equal(&user->tuplehash[0].tuple.src.u3.in6, &h->tuple.src.u3.in6);
	else
		up = user->tuplehash[0].tuple.src.u3.ip == h->tuple.src.u3.ip;
	acct = nf_conn_acct_find(user);
	if (acct) {
		atomic64_add(packets, &acct->counter[up].packets);
		atomic64_add(bytes, &acct->counter[up].bytes);
	}
	natflow_speed_merge(&natflow_fakeuser_data(user)->speed[up], now,
	                    bytes, packets, speed_bytes, speed_packets, hw);
	return live ? natflow_fastnat_user_policy(ct, nf, user, magic) : 0;
}

#if NATFLOW_HAVE_HW_OFFLOAD || NATFLOW_HAVE_QCA_PPE
static int natflow_offload_keepalive_ex(unsigned int hash, unsigned long bytes, unsigned long packets, unsigned int *speed_bytes, unsigned int *speed_packets, int hw, unsigned long current_jiffies, int account_netdev, struct nf_conn *expected_ct)
{
	natflow_fastnat_node_t *nfn = &natflow_fast_nat_table[hash % NATFLOW_FASTNAT_TABLE_SIZE];
	u16 magic = atomic_read_acquire(&natflow_path_magic) & NATFLOW_PATH_MAGIC_MASK;
	unsigned long age = ulongmindiff(current_jiffies, READ_ONCE(nfn->jiffies));
	struct nf_conntrack_tuple_hash *h;
	struct nf_conn *ct;
	int ret;

	if (READ_ONCE(nfn->magic) != magic ||
	        (age >= NATFLOW_FF_TIMEOUT_LOW && (hw || age != NATFLOW_FF_TIMEOUT_LOW)))
		return -2;

	h = natflow_fastnat_lookup(nfn);
	if (!h) {
		nfn->jiffies = jiffies - NATFLOW_FF_TIMEOUT_HIGH;
		return -1;
	}
	ct = nf_ct_tuplehash_to_ctrack(h);
	if (expected_ct && ct != expected_ct) {
		nf_ct_put(ct);
		return -ESTALE;
	}
	natflow_fastnat_refresh(nfn, ct, NF_CT_DIRECTION(h), magic, current_jiffies);
	ret = natflow_fastnat_credit(h, natflow_session_get(ct), bytes, packets, speed_bytes, speed_packets,
	                             hw, current_jiffies, magic, account_netdev, true);
	nf_ct_put(ct);
	return ret;
}
#endif

#if NATFLOW_HAVE_HW_OFFLOAD
static int natflow_offload_keepalive(unsigned int hash, unsigned long bytes, unsigned long packets, unsigned int *speed_bytes, unsigned int *speed_packets, int hw, unsigned long current_jiffies)
{
	return natflow_offload_keepalive_ex(hash, bytes, packets, speed_bytes, speed_packets, hw, current_jiffies, 1, NULL);
}
#endif

#include "natflow_async.h"

static inline void natflow_fastnat_defer(natflow_t *nf)
{
	WRITE_ONCE(nf->ff_fail_second, (u16)(jiffies / HZ));
	simple_set_bit(NF_FF_FAIL_BIT, &nf->status);
}

static inline void natflow_fastnat_slot_failed(natflow_t *nf, int dir, int err)
{
	if (err == -ENOSPC)
		natflow_fastnat_defer(nf);
	simple_clear_bit(dir == NF_FF_DIR_ORIGINAL ? NF_FF_ORIGINAL_CHECK_BIT :
	                 NF_FF_REPLY_CHECK_BIT, &nf->status);
}

static inline bool natflow_fastnat_may_publish(natflow_t *nf)
{
	if (nf->status & NF_FF_TOKEN_CTRL)
		return false;
	if (unlikely(nf->status & NF_FF_FAIL)) {
		/* Sparse flows can miss a fixed retry window indefinitely. */
		if ((u16)(jiffies / HZ - READ_ONCE(nf->ff_fail_second)) < 8)
			return false;
		/* Hardware failure left both software slots populated. Recheck
		 * one direction to reach offload setup without rebuilding both.
		 */
		if ((nf->status & NF_FF_ORIGINAL_CHECK) && (nf->status & NF_FF_REPLY_CHECK))
			simple_clear_bit(NF_FF_ORIGINAL_CHECK_BIT, &nf->status);
		simple_clear_bit(NF_FF_FAIL_BIT, &nf->status);
	}
	return true;
}

/* Called under the bucket bit. A matching slot takes precedence over an
 * earlier empty way, even while its previous batch is being settled.
 */
static inline int natflow_fastnat_select_slot(const struct nf_conntrack_tuple *tuple,
        u32 base, unsigned long now, bool *expired)
{
	bool ipv6 = tuple->src.l3num == AF_INET6;
	u8 proto = NFN_PROTO_ENC(tuple->dst.protonum);
	unsigned int hash;
	int free_slot = -ENOSPC;

	for (hash = base; hash < base + NATFLOW_FASTNAT_TABLE_WAYS; hash++) {
		const natflow_fastnat_node_t *nfn = &natflow_fast_nat_table[hash];
		bool match;

		if (natflow_hash_skip(hash))
			continue;
		match = ipv6 ? natflow_fastnat_match6(nfn, &tuple->src.u3.in6, &tuple->dst.u3.in6,
		                                      tuple->src.u.all, tuple->dst.u.all, proto) :
		        natflow_fastnat_match4(nfn, tuple->src.u3.ip, tuple->dst.u3.ip,
		                               tuple->src.u.all, tuple->dst.u.all, proto);
		*expired = !READ_ONCE(nfn->flags) ||
		           ulongmindiff(now, READ_ONCE(nfn->jiffies)) > NATFLOW_FF_TIMEOUT_HIGH;
		if (!match && !*expired)
			continue;
		if (smp_load_acquire(&nfn->owner_cpu)) {
			if (match)
				return -EAGAIN;
			if (free_slot < 0)
				free_slot = -EAGAIN;
		} else if (match) {
			return hash;
		} else if (free_slot < 0) {
			free_slot = hash;
		}
	}
	*expired = true;
	return free_slot;
}

static noinline int natflow_fastnat_publish(struct nf_conn *ct, const natflow_t *nf,
        int dir, u16 path_magic, u32 *hash)
{
	const struct nf_conntrack_tuple *tuple = &ct->tuplehash[dir].tuple;
	const struct nf_conntrack_tuple *reverse = &ct->tuplehash[!dir].tuple;
	const natflow_route_t *route = &nf->rroute[dir];
	const natflow_route_t *peer = &nf->rroute[!dir];
	const struct ethhdr *eth = ETH(route->l2_head);
	const struct ethhdr *peer_eth = ETH(peer->l2_head);
	bool ipv6 = tuple->src.l3num == AF_INET6;
	u8 proto = NFN_PROTO_ENC(tuple->dst.protonum);
	u8 flags = proto | (ipv6 ? FASTNAT_L3NUM_IPV6 : 0);
	const unsigned int bucket = *hash / NATFLOW_FASTNAT_TABLE_WAYS;
	unsigned long now;
	natflow_fastnat_node_t *nfn;
	__wsum diff_addr = 0;
	__wsum diff_all;
	bool same_addr, expired;
	natflow_fakeuser_t *user;
	int slot, ret = 0;

	if (test_and_set_bit_lock(bucket, natflow_fastnat_building))
		return -EAGAIN;
	now = jiffies;
	slot = natflow_fastnat_select_slot(tuple, *hash, now, &expired);
	if (slot < 0) {
		ret = slot;
		goto out;
	}
	*hash = slot;
	nfn = &natflow_fast_nat_table[slot];
	natflow_async_write_begin(*hash);
	/* Unowned slots have no outstanding counters. */
	if (READ_ONCE(nfn->magic) != path_magic || expired)
		WRITE_ONCE(nfn->sample_jiffies, now);

	WRITE_ONCE(nfn->ports, natflow_port_pair(tuple->src.u.all, tuple->dst.u.all));
	nfn->nat_source = reverse->dst.u.all;
	nfn->nat_dest = reverse->src.u.all;
	if (ipv6) {
		unsigned int i;

		memcpy(nfn->saddr6, &tuple->src.u3.in6, sizeof(nfn->saddr6));
		memcpy(nfn->daddr6, &tuple->dst.u3.in6, sizeof(nfn->daddr6));
		memcpy(nfn->nat_saddr6, &reverse->dst.u3.in6, sizeof(nfn->nat_saddr6));
		memcpy(nfn->nat_daddr6, &reverse->src.u3.in6, sizeof(nfn->nat_daddr6));
		same_addr = ipv6_addr_equal(&tuple->src.u3.in6, &reverse->dst.u3.in6) &&
		            ipv6_addr_equal(&tuple->dst.u3.in6, &reverse->src.u3.in6);
		for (i = 0; i < ARRAY_SIZE(nfn->saddr6); i++) {
			diff_addr = natflow_csum_diff4(nfn->saddr6[i], nfn->nat_saddr6[i], diff_addr);
			diff_addr = natflow_csum_diff4(nfn->daddr6[i], nfn->nat_daddr6[i], diff_addr);
		}
	} else {
		nfn->saddr = tuple->src.u3.ip;
		nfn->daddr = tuple->dst.u3.ip;
		nfn->nat_saddr = reverse->dst.u3.ip;
		nfn->nat_daddr = reverse->src.u3.ip;
		same_addr = nfn->saddr == nfn->nat_saddr && nfn->daddr == nfn->nat_daddr;
		diff_addr = natflow_csum_diff4(nfn->saddr, nfn->nat_saddr, 0);
		diff_addr = natflow_csum_diff4(nfn->daddr, nfn->nat_daddr, diff_addr);
	}
	diff_all = natflow_csum_diff2(nfn->source, nfn->nat_source, diff_addr);
	diff_all = natflow_csum_diff2(nfn->dest, nfn->nat_dest, diff_all);
	nfn->csum_diff_addr = diff_addr;
	nfn->csum_diff_all = diff_all;

	nfn->outdev = route->outdev;
	nfn->ifindex = (u16)peer->outdev->ifindex;
	nfn->mtu = route->mtu;
	nfn->pppoe_sid = 0;
	if (route->l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
		const struct pppoe_hdr *ph = (const void *)(route->l2_head + ETH_HLEN);

		nfn->pppoe_sid = ph->sid;
		flags |= FASTNAT_PPPOE_FLAG;
	} else if (route->l2_head_len != ETH_HLEN) {
		flags |= FASTNAT_NO_ARP;
	}
	if (!(flags & FASTNAT_NO_ARP)) {
		memcpy(nfn->h_dest, eth->h_dest, ETH_ALEN);
		memcpy(nfn->h_source, eth->h_source, ETH_ALEN);
	}
	if (simple_test_bit(NF_FF_BRIDGE_BIT, &nf->status))
		flags |= FASTNAT_BRIDGE_FWD;

	if (same_addr && nfn->source == nfn->nat_source && nfn->dest == nfn->nat_dest) {
		flags |= FASTNAT_L3_FWD;
		if (!(flags & FASTNAT_NO_ARP) && route->l2_head_len == peer->l2_head_len &&
		        ether_addr_equal(eth->h_dest, peer_eth->h_source) &&
		        ether_addr_equal(eth->h_source, peer_eth->h_dest)) {
			const struct pppoe_hdr *peer_ph = (const void *)(peer->l2_head + ETH_HLEN);

			if (!(flags & FASTNAT_PPPOE_FLAG) || nfn->pppoe_sid == peer_ph->sid)
				flags |= FASTNAT_L2_FWD;
		}
	}

	nfn->vlan_present = route->vlan_present;
	nfn->vlan_proto = route->vlan_proto;
	nfn->vlan_tci = route->vlan_tci;
	WRITE_ONCE(nfn->hw_offloaded, 0);
	WRITE_ONCE(nfn->flags, flags);
	WRITE_ONCE(nfn->magic, path_magic);
	WRITE_ONCE(nfn->jiffies, now);
	nfn->keepalive_jiffies = now;
	user = natflow_user_get(ct);
	if (unlikely(nf_ct_is_dying(ct) ||
	             (proto == FASTNAT_PROTO_TCP && READ_ONCE(ct->proto.tcp.state) != TCP_CONNTRACK_ESTABLISHED) ||
	             (READ_ONCE(nf->status) & (NF_FF_USER_USE | NF_FF_TOKEN_CTRL)) ||
	             (user && (test_bit(IPS_NATFLOW_USER_TOKEN_CTRL_BIT, &user->status) ||
	                       READ_ONCE(natflow_fakeuser_data(user)->auth_status) == AUTH_BLOCK)))) {
		natflow_fastnat_expire_tuple(tuple, path_magic, -1);
		ret = -EAGAIN;
	}
	natflow_async_write_end();
out:
	clear_bit_unlock(bucket, natflow_fastnat_building);
	return ret;
}

#if NATFLOW_HAVE_HW_OFFLOAD
struct net_device __rcu *natflow_ppe_dev;
#define PPE_DEV_CACHE_NUM 4
static struct net_device *ppe_dev_cache[PPE_DEV_CACHE_NUM] = {NULL, NULL, NULL, NULL};
static DEFINE_MUTEX(ppe_dev_cache_lock);
#if defined(NATFLOW_OFFLOAD_HWNAT_FAKE)
#else
typedef struct flow_offload flow_offload_t;
typedef struct flow_offload_tuple flow_offload_tuple_t;
typedef struct flow_offload_hw_path flow_offload_hw_path_t;
typedef enum flow_offload_type flow_offload_type_t;
#endif
struct natflow_offload {
	flow_offload_t flow;
};

static struct natflow_offload *natflow_offload;
static unsigned int natflow_offload_cpu_num;

static inline int natflow_offload_init(void)
{
	natflow_offload_cpu_num = nr_cpu_ids;
	natflow_offload = kcalloc(natflow_offload_cpu_num, sizeof(*natflow_offload), GFP_KERNEL);
	if (natflow_offload == NULL)
		return -ENOMEM;

	return 0;
}

static inline void natflow_offload_cleanup(void)
{
	kfree(natflow_offload);
	natflow_offload = NULL;
	natflow_offload_cpu_num = 0;
}

static struct natflow_offload *natflow_offload_alloc(struct nf_conn *ct, natflow_t *nf)
{
	int dir;
	flow_offload_tuple_t *ft;
	struct nf_conntrack_tuple *ctt;
	int cpu = smp_processor_id();
	struct natflow_offload *natflow;
	flow_offload_t *flow;
	int orig_hash, reply_hash;
	natflow_fastnat_node_t *nfn;

	if (unlikely(cpu >= natflow_offload_cpu_num))
		cpu = 0;

	natflow = &natflow_offload[cpu];
	flow = &natflow->flow;

	dir = 0;
	ft = &flow->tuplehash[dir].tuple;
	ctt = &ct->tuplehash[dir].tuple;
	if (ctt->src.l3num == AF_INET) {
		ft->src_v4 = ctt->src.u3.in;
		ft->dst_v4 = ctt->dst.u3.in;
	} else {
		ft->src_v6 = ctt->src.u3.in6;
		ft->dst_v6 = ctt->dst.u3.in6;
	}
	ft->l3proto = ctt->src.l3num;
	ft->l4proto = ctt->dst.protonum;
	ft->src_port = ctt->src.u.all;
	ft->dst_port = ctt->dst.u.all;

	if (ctt->src.l3num == AF_INET) {
		orig_hash = natflow_hash_v4(ft->src_v4.s_addr, ft->dst_v4.s_addr, ft->src_port, ft->dst_port);
		nfn = &natflow_fast_nat_table[orig_hash];
		if ((nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        nfn->saddr != ft->src_v4.s_addr || nfn->daddr != ft->dst_v4.s_addr ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			orig_hash += 1;
			nfn = &natflow_fast_nat_table[orig_hash];
		}
#if NATFLOW_FASTNAT_TABLE_WAYS >= 4
		if ((nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        nfn->saddr != ft->src_v4.s_addr || nfn->daddr != ft->dst_v4.s_addr ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			orig_hash += 1;
			nfn = &natflow_fast_nat_table[orig_hash];
		}
		if ((nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        nfn->saddr != ft->src_v4.s_addr || nfn->daddr != ft->dst_v4.s_addr ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			orig_hash += 1;
			nfn = &natflow_fast_nat_table[orig_hash];
		}
#endif
	} else {
		orig_hash = natflow_hash_v6(ft->src_v6.s6_addr32, ft->dst_v6.s6_addr32, ft->src_port, ft->dst_port);
		nfn = &natflow_fast_nat_table[orig_hash];
		if (!(nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        memcmp(nfn->saddr6, ft->src_v6.s6_addr32, 16) || memcmp(nfn->daddr6, ft->dst_v6.s6_addr32, 16) ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			orig_hash += 1;
			nfn = &natflow_fast_nat_table[orig_hash];
		}
#if NATFLOW_FASTNAT_TABLE_WAYS >= 4
		if (!(nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        memcmp(nfn->saddr6, ft->src_v6.s6_addr32, 16) || memcmp(nfn->daddr6, ft->dst_v6.s6_addr32, 16) ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			orig_hash += 1;
			nfn = &natflow_fast_nat_table[orig_hash];
		}
		if (!(nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        memcmp(nfn->saddr6, ft->src_v6.s6_addr32, 16) || memcmp(nfn->daddr6, ft->dst_v6.s6_addr32, 16) ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			orig_hash += 1;
			nfn = &natflow_fast_nat_table[orig_hash];
		}
#endif
	}

	dir = 1;
	ft = &flow->tuplehash[dir].tuple;
	ctt = &ct->tuplehash[dir].tuple;
	if (ctt->src.l3num == AF_INET) {
		ft->src_v4 = ctt->src.u3.in;
		ft->dst_v4 = ctt->dst.u3.in;
	} else {
		ft->src_v6 = ctt->src.u3.in6;
		ft->dst_v6 = ctt->dst.u3.in6;
	}
	ft->l3proto = ctt->src.l3num;
	ft->l4proto = ctt->dst.protonum;
	ft->src_port = ctt->src.u.all;
	ft->dst_port = ctt->dst.u.all;

	if (ctt->src.l3num == AF_INET) {
		reply_hash = natflow_hash_v4(ft->src_v4.s_addr, ft->dst_v4.s_addr, ft->src_port, ft->dst_port);
		nfn = &natflow_fast_nat_table[reply_hash];
		if ((nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        nfn->saddr != ft->src_v4.s_addr || nfn->daddr != ft->dst_v4.s_addr ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			reply_hash += 1;
			nfn = &natflow_fast_nat_table[reply_hash];
		}
#if NATFLOW_FASTNAT_TABLE_WAYS >= 4
		if ((nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        nfn->saddr != ft->src_v4.s_addr || nfn->daddr != ft->dst_v4.s_addr ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			reply_hash += 1;
			nfn = &natflow_fast_nat_table[reply_hash];
		}
		if ((nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        nfn->saddr != ft->src_v4.s_addr || nfn->daddr != ft->dst_v4.s_addr ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			reply_hash += 1;
			nfn = &natflow_fast_nat_table[reply_hash];
		}
#endif
	} else {
		reply_hash = natflow_hash_v6(ft->src_v6.s6_addr32, ft->dst_v6.s6_addr32, ft->src_port, ft->dst_port);
		nfn = &natflow_fast_nat_table[reply_hash];
		if (!(nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        memcmp(nfn->saddr6, ft->src_v6.s6_addr32, 16) || memcmp(nfn->daddr6, ft->dst_v6.s6_addr32, 16) ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			reply_hash += 1;
			nfn = &natflow_fast_nat_table[reply_hash];
		}
#if NATFLOW_FASTNAT_TABLE_WAYS >= 4
		if (!(nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        memcmp(nfn->saddr6, ft->src_v6.s6_addr32, 16) || memcmp(nfn->daddr6, ft->dst_v6.s6_addr32, 16) ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			reply_hash += 1;
			nfn = &natflow_fast_nat_table[reply_hash];
		}
		if (!(nfn->flags & FASTNAT_L3NUM_IPV6) ||
		        memcmp(nfn->saddr6, ft->src_v6.s6_addr32, 16) || memcmp(nfn->daddr6, ft->dst_v6.s6_addr32, 16) ||
		        nfn->source != ft->src_port || nfn->dest != ft->dst_port ||
		        NFN_PROTO_DEC(nfn->flags) != ft->l4proto)
		{
			reply_hash += 1;
			nfn = &natflow_fast_nat_table[reply_hash];
		}
#endif
	}

	/* Note: PPE doesn't actually care about flags */
	flow->flags = 0;
	if ((void *)flow->priv != (void *)natflow_offload_keepalive) {
		flow->priv = (void *)natflow_offload_keepalive;
	}

	flow->timeout = (orig_hash << 16) | reply_hash;

	return natflow;
}
#endif
#endif

#ifdef CONFIG_NETFILTER_INGRESS
/* Use the same PPP ingress test for reverse learning and accounting. */
static bool natflow_pppoe_ingress(const struct sk_buff *skb)
{
	__be16 proto;

	if (skb->dev->type != ARPHRD_PPP)
		return false;
	if (skb->dev->flags & IFF_PPPOE)
		return true;
	if (skb_network_header(skb) - skb->head < 2)
		return false;
	memcpy(&proto, skb_network_header(skb) - 2, sizeof(proto));
	return proto == htons(PPP_IP) || proto == htons(PPP_IPV6);
}
#endif

void natflow_session_learn(struct sk_buff *skb, struct nf_conn *ct, natflow_t *nf, int dir)
{
	unsigned short path_magic = ((unsigned short)(NATFLOW_PATH_MAGIC_MASK & atomic_read_acquire(&natflow_path_magic)));
	struct iphdr *iph = ip_hdr(skb);
	struct net_device *dev = skb->dev;

	if (!dev || !netif_running(dev) || !netif_carrier_ok(dev)) {
		return;
	}
	natflow_ppp_learn(nf, !dir, dev);
#ifdef CONFIG_NETFILTER_INGRESS
	if (netif_is_bridge_master(dev) ||
	        netif_is_ovs_master(dev) ||
	        netif_is_bond_master(dev) ||
	        netif_is_macvlan(dev)) {
		return;
	}
	if (natflow_pppoe_ingress(skb))
		return;
#endif
	if (nf->magic != path_magic) {
		simple_clear_bit(NF_FF_ORIGINAL_CHECK_BIT, &nf->status);
		simple_clear_bit(NF_FF_REPLY_OK_BIT, &nf->status);
		simple_clear_bit(NF_FF_REPLY_BIT, &nf->status);

		simple_clear_bit(NF_FF_REPLY_CHECK_BIT, &nf->status);
		simple_clear_bit(NF_FF_ORIGINAL_OK_BIT, &nf->status);
		simple_clear_bit(NF_FF_ORIGINAL_BIT, &nf->status);
		smp_mb();
		nf->magic = path_magic;
	}

	if (dir == IP_CT_DIR_ORIGINAL) {
		if (!(nf->status & NF_FF_REPLY) && !simple_test_and_set_bit(NF_FF_REPLY_BIT, &nf->status)) {
			void *l2 = (void *)skb_mac_header(skb);
			int l2_len = (void *)iph - l2;
			if (dev->type == ARPHRD_PPP || dev->type == ARPHRD_NONE) {
				l2_len = 0;
			}
			if (l2_len >= 0 && l2_len <= NF_L2_MAX_LEN) {
				nf->rroute[NF_FF_DIR_REPLY].l2_head_len = l2_len;
				if (l2_len >= ETH_HLEN) {
					memcpy(ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_source, ETH(l2)->h_dest, ETH_ALEN);
					memcpy(ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_dest, ETH(l2)->h_source, ETH_ALEN);
					ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_proto = ETH(l2)->h_proto;
					memcpy(nf->rroute[NF_FF_DIR_REPLY].l2_head + ETH_HLEN, l2 + ETH_HLEN, l2_len - ETH_HLEN);
				}
				nf->rroute[NF_FF_DIR_REPLY].outdev = dev;
				nf->rroute[NF_FF_DIR_REPLY].vlan_present = 0;
				nf->rroute[NF_FF_DIR_REPLY].vlan_proto = FF_ETH_P_8021Q;
				nf->rroute[NF_FF_DIR_REPLY].vlan_tci = 0;
				if ((dev->flags & IFF_IFNAME_GROUP)) {
					nf->rroute[NF_FF_DIR_REPLY].ifname_group = 1;
				}
				if (skb_vlan_tag_present(skb)) {
					struct net_device *vlan_dev = vlan_find_dev_rcu(dev, skb->vlan_proto, skb_vlan_tag_get_id(skb));
					if (vlan_dev && (vlan_dev->flags & IFF_IFNAME_GROUP)) {
						nf->rroute[NF_FF_DIR_REPLY].ifname_group = 1;
					}
					nf->rroute[NF_FF_DIR_REPLY].vlan_present = 1;
					nf->rroute[NF_FF_DIR_REPLY].vlan_tci = skb_vlan_tag_get_id(skb);
					if (skb->vlan_proto == htons(ETH_P_8021Q))
						nf->rroute[NF_FF_DIR_REPLY].vlan_proto = FF_ETH_P_8021Q;
					else if (skb->vlan_proto == htons(ETH_P_8021AD))
						nf->rroute[NF_FF_DIR_REPLY].vlan_proto = FF_ETH_P_8021AD;
				}
				nf->rroute[NF_FF_DIR_REPLY].ttl_in = iph->version == 4 ? ip_hdr(skb)->ttl : ipv6_hdr(skb)->hop_limit;
				simple_set_bit(NF_FF_REPLY_OK_BIT, &nf->status);
			}
		}
	} else {
		if (!(nf->status & NF_FF_ORIGINAL) && !simple_test_and_set_bit(NF_FF_ORIGINAL_BIT, &nf->status)) {
			void *l2 = (void *)skb_mac_header(skb);
			int l2_len = (void *)iph - l2;
			if (dev->type == ARPHRD_PPP || dev->type == ARPHRD_NONE) {
				l2_len = 0;
			}
			if (l2_len >= 0 && l2_len <= NF_L2_MAX_LEN) {
				nf->rroute[NF_FF_DIR_ORIGINAL].l2_head_len = l2_len;
				if (l2_len >= ETH_HLEN) {
					memcpy(ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_source, ETH(l2)->h_dest, ETH_ALEN);
					memcpy(ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_dest, ETH(l2)->h_source, ETH_ALEN);
					ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_proto = ETH(l2)->h_proto;
					memcpy(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head + ETH_HLEN, l2 + ETH_HLEN, l2_len - ETH_HLEN);
				}
				nf->rroute[NF_FF_DIR_ORIGINAL].outdev = dev;
				nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present = 0;
				nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto = FF_ETH_P_8021Q;
				nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci = 0;
				if ((dev->flags & IFF_IFNAME_GROUP)) {
					nf->rroute[NF_FF_DIR_ORIGINAL].ifname_group = 1;
				}
				if (skb_vlan_tag_present(skb)) {
					struct net_device *vlan_dev = vlan_find_dev_rcu(dev, skb->vlan_proto, skb_vlan_tag_get_id(skb));
					if (vlan_dev && (vlan_dev->flags & IFF_IFNAME_GROUP)) {
						nf->rroute[NF_FF_DIR_ORIGINAL].ifname_group = 1;
					}
					nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present = 1;
					nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci = skb_vlan_tag_get_id(skb);
					if (skb->vlan_proto == htons(ETH_P_8021Q))
						nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto = FF_ETH_P_8021Q;
					else if (skb->vlan_proto == htons(ETH_P_8021AD))
						nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto = FF_ETH_P_8021AD;
				}
				nf->rroute[NF_FF_DIR_ORIGINAL].ttl_in = iph->version == 4 ? ip_hdr(skb)->ttl : ipv6_hdr(skb)->hop_limit;
				simple_set_bit(NF_FF_ORIGINAL_OK_BIT, &nf->status);
			}
		}
	}
}

#ifdef CONFIG_NETFILTER_INGRESS
static const natflow_route_t *natflow_ingress_route(const natflow_t *nf, int dir, u16 magic)
{
	unsigned int ok = dir == IP_CT_DIR_ORIGINAL ? NF_FF_REPLY_OK : NF_FF_ORIGINAL_OK;

	if (!nf || READ_ONCE(nf->magic) != magic || !(READ_ONCE(nf->status) & ok))
		return NULL;
	smp_rmb();
	return &nf->rroute[!dir];
}
#endif

const struct net_device *natflow_session_ingress_dev(struct nf_conn *ct, int dir)
{
#ifdef CONFIG_NETFILTER_INGRESS
	const natflow_route_t *route;
	u16 magic;

	if (!ct || disabled || (dir != IP_CT_DIR_ORIGINAL && dir != IP_CT_DIR_REPLY))
		return NULL;
	magic = NATFLOW_PATH_MAGIC_MASK & atomic_read_acquire(&natflow_path_magic);
	route = natflow_ingress_route(natflow_session_get(ct), dir, magic);
	return route ? READ_ONCE(route->outdev) : NULL;
#else
	(void)ct;
	(void)dir;
	return NULL;
#endif
}

#ifdef CONFIG_NETFILTER_INGRESS
static noinline void natflow_user_ingress_ifname_learn_ipv4(struct sk_buff *skb)
{
	struct iphdr *iph = ip_hdr(skb);
	u32 len = ntohs(iph->tot_len);

	if (skb->len < len || len < iph->ihl * 4)
		return;
	if (!pskb_may_pull(skb, iph->ihl * 4))
		return;

	iph = ip_hdr(skb);
	if (unlikely(ip_fast_csum((u8 *)iph, iph->ihl)))
		return;

	natflow_user_ingress_ifname_learn(skb,
	                                  (const union nf_inet_addr *)&iph->saddr,
	                                  AF_INET);
}

static noinline void natflow_user_ingress_ifname_learn_ipv6(struct sk_buff *skb)
{
	struct ipv6hdr *ip6h = ipv6_hdr(skb);
	u32 len = ntohs(ip6h->payload_len) + sizeof(struct ipv6hdr);

	if (skb->len < len)
		return;

	natflow_user_ingress_ifname_learn(skb,
	                                  (const union nf_inet_addr *)&ip6h->saddr,
	                                  AF_INET6);
}
#endif

/* The conntrack-assisted path keeps skb->dev for ingress PPP accounting. */
noinline struct sk_buff *natflow_prepare_gso(struct sk_buff *skb,
        const struct net_device *outdev, struct net_device *segment_dev,
        bool ethernet_tcp, bool vlan_present, u8 family)
{
	struct sk_buff *segs;

	if (ethernet_tcp) {
		netdev_features_t features = outdev->features;
		netdev_features_t tso = family == AF_INET6 ? NETIF_F_TSO6 : NETIF_F_TSO;
		netdev_features_t csum = family == AF_INET6 ? NETIF_F_IPV6_CSUM : NETIF_F_IP_CSUM;

		if (vlan_present)
			features = netdev_intersect_features(features, outdev->vlan_features |
			                                     NETIF_F_HW_VLAN_CTAG_TX | NETIF_F_HW_VLAN_STAG_TX);
		if ((features & tso) && (features & (NETIF_F_HW_CSUM | csum)))
			return skb;
	}

	skb->ip_summed = CHECKSUM_PARTIAL;
	if (segment_dev)
		skb->dev = segment_dev;
	segs = skb_gso_segment(skb, 0);
	if (!segs)
		return skb;
	if (!IS_ERR(segs))
		consume_skb(skb);
	return segs;
}

#ifdef CONFIG_NETFILTER_INGRESS
/* Only CPUs with pending counters scan nodes. Packet processing and the
 * local scan run BH-off, with one writer per direction.
 */
#define NATFLOW_SCAN_BATCH 256
#define NATFLOW_SCAN_DELAY msecs_to_jiffies(20)
#define NATFLOW_SCAN_AGE ((NATFLOW_FF_SAMPLE_TIME + 1) * HZ)
#define NATFLOW_SCAN_MAX_AGE (8 * HZ)

bool natflow_fastnat_claim(u32 hash, u16 magic, struct sk_buff *skb,
                           bool ipv6, __be32 ports, u8 proto)
{
	struct natflow_fastnat_scan *scan = this_cpu_ptr(&natflow_scans);
	unsigned int bucket = hash / NATFLOW_FASTNAT_TABLE_WAYS;
	natflow_fastnat_node_t *nfn = &natflow_fast_nat_table[hash];
	bool claimed = false;

	if (READ_ONCE(nfn->owner_cpu) || !READ_ONCE(scan->online) ||
	        READ_ONCE(natflow_async_flushing) ||
	        test_and_set_bit_lock(bucket, natflow_fastnat_building))
		return false;

	/* A publisher may have reused the slot since ingress matched the skb. */
	if (smp_load_acquire(&nfn->owner_cpu) ||
	        READ_ONCE(nfn->magic) != magic || nfn->ifindex != (u16)skb->dev->ifindex ||
	        ulongmindiff(jiffies, READ_ONCE(nfn->jiffies)) > NATFLOW_FF_TIMEOUT_LOW)
		goto out;
	if (ipv6) {
		if (!natflow_fastnat_match6_ports(nfn, &ipv6_hdr(skb)->saddr, &ipv6_hdr(skb)->daddr, ports, proto))
			goto out;
	} else if (!natflow_fastnat_match4_ports(nfn, ip_hdr(skb)->saddr, ip_hdr(skb)->daddr, ports, proto)) {
		goto out;
	}

	WRITE_ONCE(nfn->owner_cpu, scan->cpu + 1);
	if (!scan->pending++)
		schedule_delayed_work_on(scan->cpu, &scan->work, NATFLOW_SCAN_DELAY);
	claimed = true;
out:
	clear_bit_unlock(bucket, natflow_fastnat_building);
	return claimed;
}

static bool natflow_fastnat_settle(natflow_fastnat_node_t *nfn, unsigned long now,
                                   unsigned long start, bool live)
{
	struct nf_conntrack_tuple_hash *h = natflow_fastnat_lookup(nfn);
	u16 magic = READ_ONCE(nfn->magic);
	struct nf_conn *ct;
	natflow_t *nf;
	unsigned int packets;
	bool recent;

	if (!h)
		goto stale;
	ct = nf_ct_tuplehash_to_ctrack(h);
	nf = natflow_session_get_safe(ct);
	if (!nf || nf_ct_is_dying(ct)) {
		nf_ct_put(ct);
		goto stale;
	}

	if (magic != (atomic_read_acquire(&natflow_path_magic) & NATFLOW_PATH_MAGIC_MASK))
		live = false;
	if (live)
		natflow_fastnat_refresh(nfn, ct, NF_CT_DIRECTION(h), magic, now);
	/* Sum before the rate merge consumes the bins, including stale windows. */
	packets = nfn->speed_packets[0] + nfn->speed_packets[1] +
	          nfn->speed_packets[2] + nfn->speed_packets[3];
	recent = time_before(natflow_speed_window_start(now), start + NATFLOW_FF_SAMPLE_TIME * HZ);
	natflow_fastnat_credit(h, nf, nfn->flow_bytes, packets,
	                       recent ? nfn->speed_bytes : NULL, recent ? nfn->speed_packets : NULL,
	                       0, now, magic, true, live);
	nf_ct_put(ct);
	return live;
stale:
	if (magic == (atomic_read_acquire(&natflow_path_magic) & NATFLOW_PATH_MAGIC_MASK))
		natflow_fastnat_retire(nfn, magic);
	return false;
}

noinline void natflow_fastnat_sample(natflow_fastnat_node_t *nfn,
                                     unsigned long now, enum natflow_fastnat_action *action)
{
	unsigned long start = READ_ONCE(nfn->sample_jiffies);

	/* Never replay an overdue batch, even if a packet beats the scanner. */
	if ((!action && !nfn->flow_bytes) ||
	        (nfn->flow_bytes && now - start > NATFLOW_SCAN_MAX_AGE))
		goto release;
	if (action)
		WRITE_ONCE(nfn->sample_jiffies, now);
	if (!natflow_fastnat_settle(nfn, now, start, action != NULL))
		goto release;

#if NATFLOW_HAVE_HW_OFFLOAD
	if (action) {
		const unsigned int high_bytes = NATFLOW_FF_SAMPLE_TIME * (4 * 1024 * 1024 / 8);
		const unsigned int low_bytes = NATFLOW_FF_SAMPLE_TIME * (1024 * 1024 / 8);

		if (nfn->flow_bytes >= high_bytes) {
			if (hwnat && !READ_ONCE(nfn->hw_offloaded))
				*action = NATFLOW_FF_TRY_OFFLOAD;
		} else if (nfn->flow_bytes < low_bytes) {
			*action = NATFLOW_FF_CLEAR_OFFLOAD;
		}
	}
#endif
release:
	nfn->flow_bytes = 0;
	memset(nfn->speed_bytes, 0, sizeof(nfn->speed_bytes));
	memset(nfn->speed_packets, 0, sizeof(nfn->speed_packets));
	per_cpu_ptr(&natflow_scans, nfn->owner_cpu - 1)->pending--;
	smp_store_release(&nfn->owner_cpu, 0);
}

static void natflow_fastnat_scan_batch(struct natflow_fastnat_scan *scan, bool drain)
{
	unsigned long now = jiffies;
	u16 magic = atomic_read_acquire(&natflow_path_magic) & NATFLOW_PATH_MAGIC_MASK;
	unsigned int i, end = min_t(unsigned int, scan->cursor + NATFLOW_SCAN_BATCH,
	                            NATFLOW_FASTNAT_TABLE_SIZE);

	rcu_read_lock();
	for (i = scan->cursor; i < end && scan->pending; i++) {
		natflow_fastnat_node_t *nfn = &natflow_fast_nat_table[i];

		if (READ_ONCE(nfn->owner_cpu) != scan->cpu + 1)
			continue;
		if (drain || !nfn->flow_bytes || READ_ONCE(nfn->magic) != magic ||
		        now - nfn->sample_jiffies >= NATFLOW_SCAN_AGE)
			natflow_fastnat_sample(nfn, now, NULL);
	}
	rcu_read_unlock();
	scan->cursor = end % NATFLOW_FASTNAT_TABLE_SIZE;
}

static void natflow_fastnat_scan_work(struct work_struct *work)
{
	struct natflow_fastnat_scan *scan = container_of(work, struct natflow_fastnat_scan, work.work);

	local_bh_disable();
	if (scan->cpu == smp_processor_id() && READ_ONCE(scan->online) && scan->pending) {
		natflow_fastnat_scan_batch(scan, false);
		if (scan->pending)
			schedule_delayed_work_on(scan->cpu, &scan->work, NATFLOW_SCAN_DELAY);
	}
	local_bh_enable();
}

static int natflow_fastnat_cpu_online(unsigned int cpu)
{
	struct natflow_fastnat_scan *scan = per_cpu_ptr(&natflow_scans, cpu);

	WRITE_ONCE(scan->online, true);
	return 0;
}

/* No new claims can start during a CPU drain. Run the same bounded chunks
 * as the periodic worker, allowing softirqs between them.
 */
static long natflow_fastnat_drain_cpu(void *arg)
{
	struct natflow_fastnat_scan *scan = arg;
	unsigned int i;

	cancel_delayed_work_sync(&scan->work);
	for (i = 0; i < NATFLOW_FASTNAT_TABLE_SIZE && scan->pending; i += NATFLOW_SCAN_BATCH) {
		local_bh_disable();
		natflow_fastnat_scan_batch(scan, true);
		local_bh_enable();
	}
	return 0;
}

static int natflow_fastnat_cpu_offline(unsigned int cpu)
{
	struct natflow_fastnat_scan *scan = per_cpu_ptr(&natflow_scans, cpu);

	WRITE_ONCE(scan->online, false);
	return natflow_fastnat_drain_cpu(scan);
}

static void natflow_fastnat_drain_all(void)
{
	unsigned int cpu;

#if NATFLOW_HAVE_CPUS_READ_LOCK
	cpus_read_lock();
#else
	get_online_cpus();
#endif
	for_each_online_cpu(cpu) {
		struct natflow_fastnat_scan *scan = per_cpu_ptr(&natflow_scans, cpu);

		if (READ_ONCE(scan->pending))
			work_on_cpu(cpu, natflow_fastnat_drain_cpu, scan);
	}
#if NATFLOW_HAVE_CPUS_READ_LOCK
	cpus_read_unlock();
#else
	put_online_cpus();
#endif
}

#if NATFLOW_HAVE_CPUHP_STATE
static int natflow_scan_hp_state;
#else
static int natflow_scan_cpu_event(struct notifier_block *nb, unsigned long event, void *arg)
{
	unsigned int cpu = (unsigned long)arg;

	switch (event & ~CPU_TASKS_FROZEN) {
	case CPU_ONLINE:
		natflow_fastnat_cpu_online(cpu);
		break;
	case CPU_DEAD:
		natflow_fastnat_cpu_offline(cpu);
		break;
	}
	return NOTIFY_OK;
}

static struct notifier_block natflow_scan_notifier = {
	.notifier_call = natflow_scan_cpu_event,
};
#endif

static int natflow_fastnat_scan_init(void)
{
	unsigned int cpu;

	BUILD_BUG_ON(NR_CPUS > U16_MAX);
	for_each_possible_cpu(cpu) {
		struct natflow_fastnat_scan *scan = per_cpu_ptr(&natflow_scans, cpu);

		scan->cpu = cpu;
		INIT_DELAYED_WORK(&scan->work, natflow_fastnat_scan_work);
	}
#if NATFLOW_HAVE_CPUHP_STATE
	natflow_scan_hp_state = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "net/natflow:online",
	                        natflow_fastnat_cpu_online, natflow_fastnat_cpu_offline);
	if (natflow_scan_hp_state < 0)
		return natflow_scan_hp_state;
#else
	get_online_cpus();
	for_each_online_cpu(cpu) {
		natflow_fastnat_cpu_online(cpu);
	}
	__register_cpu_notifier(&natflow_scan_notifier);
	put_online_cpus();
#endif
	return 0;
}

static void natflow_fastnat_scan_exit(void)
{
#if NATFLOW_HAVE_CPUHP_STATE
	cpuhp_remove_state(natflow_scan_hp_state);
#else
	unsigned int cpu;

	get_online_cpus();
	__unregister_cpu_notifier(&natflow_scan_notifier);
	for_each_online_cpu(cpu) {
		natflow_fastnat_cpu_offline(cpu);
	}
	put_online_cpus();
#endif
}

/* A PPP protocol word alone does not identify the underlying tunnel.
 * Require the PPPoE reverse route learned at this direction's wire ingress.
 */
static bool natflow_pppoe_rx_match(const struct sk_buff *skb, const natflow_t *nf, int dir, u16 magic)
{
	const natflow_route_t *route = natflow_ingress_route(nf, dir, magic);

	return route && !(READ_ONCE(nf->status) & NF_FF_BRIDGE) &&
	       READ_ONCE(nf->ppp[!dir]) == skb->dev->ifindex && natflow_pppoe_route(route);
}

/* A TCP close may remove the connection. Share its lookup and reference
 * with PPP accounting. Ordinary Ethernet and PPP UDP need no extra lookup.
 */
static noinline unsigned int natflow_track_slow(struct sk_buff *skb, u8 family,
        u16 magic, bool close)
{
	struct net *net = dev_net(skb->dev);
	struct nf_conntrack_tuple tuple;
	struct nf_conn *held = NULL, *ct;
	struct nf_conn_acct *acct = NULL;
	struct nf_conn_counter *counter;
	enum ip_conntrack_info info;
	unsigned int ret, dir = 0, len = skb->len;
	int ifindex = skb->dev->ifindex;
	bool learned = false;
	bool pppoe = natflow_ppp_endpoint(skb->dev) && natflow_pppoe_ingress(skb);
	bool tcp = (family == PF_INET ? ip_hdr(skb)->protocol : ipv6_hdr(skb)->nexthdr) == IPPROTO_TCP;
	s64 packets = 0, bytes = 0;

	if (close || (pppoe && tcp)) {
		struct nf_conntrack_tuple_hash *h;

		if (!nf_ct_get_tuplepr(skb, skb_network_offset(skb), family, net, &tuple))
			return nf_conntrack_in_compat(net, family, NF_INET_PRE_ROUTING, skb);
		h = natflow_nf_conntrack_find_get(net, &tuple);
		if (h) {
			held = nf_ct_tuplehash_to_ctrack(h);
			dir = NF_CT_DIRECTION(h);
			if (close)
				learned = natflow_session_ingress_dev(held, dir) == skb->dev;
			if (pppoe)
				acct = nf_conn_acct_find(held);
			if (acct) {
				counter = &acct->counter[dir];
				packets = atomic64_read(&counter->packets) + 1;
				bytes = atomic64_read(&counter->bytes) + len;
			}
		}
	}

	ret = nf_conntrack_in_compat(net, family, NF_INET_PRE_ROUTING, skb);
	if (close && (natflow_fastnat_expire_tuple(&tuple, magic, ifindex) || learned) && held)
		natflow_fastnat_expire_tuple(&held->tuplehash[!dir].tuple, magic, -1);
	if (!pppoe || ret != NF_ACCEPT)
		goto out;
	ct = nf_ct_get(skb, &info);
	if (!ct || nf_ct_is_dying(ct) || (tcp && (ct != held || dir != CTINFO2DIR(info))))
		goto out;
	dir = CTINFO2DIR(info);
	if (!tcp)
		acct = nf_conn_acct_find(ct);
	if (!acct || !natflow_pppoe_rx_match(skb, natflow_session_get_safe(ct), dir, magic))
		goto out;
	counter = &acct->counter[dir];
	/* TCP may accept without charging. Compare against the expected
	 * increment. UDP always charges an accepted, tracked datagram.
	 */
	if (!tcp) {
		packets = atomic64_read(&counter->packets);
		bytes = atomic64_read(&counter->bytes);
	}
	if (packets < 2 || bytes < 2LL * len ||
	        atomic64_cmpxchg(&counter->packets, packets, packets - 1) != packets)
		goto out;
	if (atomic64_cmpxchg(&counter->bytes, bytes, bytes - len) != bytes)
		atomic64_cmpxchg(&counter->packets, packets - 1, packets);
out:
	if (held)
		nf_ct_put(held);
	return ret;
}

static inline unsigned int natflow_ingress_track(struct sk_buff *skb, u8 family,
        u16 magic, enum natflow_fastnat_action action)
{
	bool close = action == NATFLOW_FF_TCP_CLOSE;

	if (unlikely(close) || skb->dev->type == ARPHRD_PPP)
		return natflow_track_slow(skb, family, magic, close);
	return nf_conntrack_in_compat(dev_net(skb->dev), family, NF_INET_PRE_ROUTING, skb);
}

static inline void natflow_fastnat_prepare_learn(natflow_t *nf, int dir,
        enum natflow_fastnat_action action)
{
	if (action == NATFLOW_FF_RELEARN) {
		/* The ingress device teaches the reverse route. Invalidate that
		 * route only, but let both directions retry fastnat installation.
		 */
		if (dir == NF_FF_DIR_ORIGINAL) {
			simple_clear_bit(NF_FF_REPLY_CHECK_BIT, &nf->status);
			simple_clear_bit(NF_FF_REPLY_OK_BIT, &nf->status);
			simple_clear_bit(NF_FF_REPLY_BIT, &nf->status);
			simple_clear_bit(NF_FF_ORIGINAL_CHECK_BIT, &nf->status);
		} else {
			simple_clear_bit(NF_FF_ORIGINAL_CHECK_BIT, &nf->status);
			simple_clear_bit(NF_FF_ORIGINAL_OK_BIT, &nf->status);
			simple_clear_bit(NF_FF_ORIGINAL_BIT, &nf->status);
			simple_clear_bit(NF_FF_REPLY_CHECK_BIT, &nf->status);
		}
		return;
	}
#if NATFLOW_HAVE_HW_OFFLOAD
	if (action == NATFLOW_FF_TRY_OFFLOAD) {
		if (nf->status & (NF_FF_ORIGINAL_OFFLOAD | NF_FF_REPLY_OFFLOAD))
			return;
		/* Re-enter offload setup through the sampled direction. Rebuilding
		 * the busy peer on every sample can starve bidirectional flows.
		 */
		simple_clear_bit(dir == NF_FF_DIR_ORIGINAL ? NF_FF_ORIGINAL_CHECK_BIT :
		                 NF_FF_REPLY_CHECK_BIT, &nf->status);
	} else if (action == NATFLOW_FF_CLEAR_OFFLOAD) {
		/* Only the sampled direction fell below the offload threshold. */
		if (dir == NF_FF_DIR_ORIGINAL) {
			if (nf->status & NF_FF_ORIGINAL_OFFLOAD)
				simple_clear_bit(NF_FF_ORIGINAL_OFFLOAD_BIT, &nf->status);
		} else if (nf->status & NF_FF_REPLY_OFFLOAD) {
			simple_clear_bit(NF_FF_REPLY_OFFLOAD_BIT, &nf->status);
		}
	}
#endif
}

#if NATFLOW_HAVE_HW_OFFLOAD
/* The PPE sends already translated packets back to the CPU for delivery
 * to an external device. Both marks must be present before using its index.
 */
static __always_inline bool natflow_ppe_returned(const struct sk_buff *skb)
{
	return hwnat && skb->dev->netdev_ops->ndo_flow_offload &&
	       (skb->vlan_tci & HWNAT_QUEUE_MAPPING_MAGIC_MASK) == HWNAT_QUEUE_MAPPING_MAGIC &&
	       (skb->hash & HWNAT_QUEUE_MAPPING_MAGIC_MASK) == HWNAT_QUEUE_MAPPING_MAGIC;
}

static inline void natflow_ppe_restore_vlan(struct sk_buff *skb,
        const struct natflow_fastnat_output *output)
{
	/* The index is consumed. On vlan_all kernels the mark alone looks like a tag. */
	skb->vlan_tci &= ~HWNAT_QUEUE_MAPPING_MAGIC;
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH) && !defined(CONFIG_HWNAT_EXTDEV_DISABLED)
	if (hwnat_wed_disabled) {
		__vlan_hwaccel_clear_tag(skb);
		return;
	}
#else
	/* With RX VLAN stripping disabled, the tag is already in the frame. */
	if (eth_hdr(skb)->h_proto == htons(ETH_P_8021Q))
		return;
#endif
	/* DSA may have removed the tag. Restore it only if the skb has none. */
	if (!skb_vlan_tag_present(skb) && output->vlan_present)
		natflow_fastnat_put_vlan(skb, output);
}

static noinline void natflow_ppe_retire_stale(struct net_device *dev,
        natflow_fastnat_node_t *nfn, u32 index, bool ipv6)
{
	natflow_fastnat_node_t *peer;

	if (!dev->netdev_ops->ndo_flow_offload_check)
		return;
	peer = ipv6 ? nfn_invert_get6(nfn) : nfn_invert_get(nfn);
	if (peer) {
		/* The delete callback carries the two slot indices in the VLAN fields. */
		flow_offload_hw_path_t del = {
			.dev = dev,
			.flags = FLOW_OFFLOAD_PATH_ETHERNET | FLOW_OFFLOAD_PATH_DEL,
			.vlan_proto = (unsigned short)index,
			.vlan_id = (unsigned short)(peer - natflow_fast_nat_table),
		};

		dev->netdev_ops->ndo_flow_offload_check(&del);
	}
}

/* Keep PPE output and stale deletion state off the software ingress frame. */
static noinline unsigned int natflow_ppe_reinject(struct sk_buff *skb, u16 path_magic)
{
	struct natflow_fastnat_output output;
	natflow_fastnat_node_t *nfn;
	u32 index, age;
	bool path_match, family_match;
	bool ipv6 = skb->protocol == htons(ETH_P_IPV6);

	/* Check both direct and list returns before looking up a hardware slot. */
	if (skb->protocol == htons(ETH_P_PPP_SES)) {
		__be16 proto;
		unsigned int ip_hdr_len;

		if (unlikely(!pskb_may_pull(skb, PPPOE_SES_HLEN)))
			return NF_DROP;
		proto = pppoe_proto(skb);
		if (proto != htons(PPP_IP) && proto != htons(PPP_IPV6))
			return NF_DROP;
		ipv6 = proto == htons(PPP_IPV6);
		ip_hdr_len = ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
		if (unlikely(!pskb_may_pull(skb, PPPOE_SES_HLEN + ip_hdr_len)))
			return NF_DROP;
	}

	index = (skb->hash & HWNAT_QUEUE_MAPPING_HASH_MASK) % NATFLOW_FASTNAT_TABLE_SIZE;
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH) && !defined(CONFIG_HWNAT_EXTDEV_DISABLED)
	if (hwnat_wed_disabled && !index)
		index = (skb->vlan_tci & HWNAT_QUEUE_MAPPING_HASH_MASK) % NATFLOW_FASTNAT_TABLE_SIZE;
#endif
	nfn = &natflow_fast_nat_table[index];
	age = (u32)ulongmindiff(jiffies, READ_ONCE(nfn->jiffies));
	path_match = READ_ONCE(nfn->magic) == path_magic;
	natflow_fastnat_read_output(nfn, &output, skb_is_gso(skb));
	family_match = !!(output.flags & FASTNAT_L3NUM_IPV6) == ipv6;

	if (path_match && output.outdev && age <= NATFLOW_FF_TIMEOUT_LOW && family_match) {
		if ((output.flags & FASTNAT_PROTO_TCP) && !natflow_fastnat_clamp_gso(skb, &output))
			return NF_DROP;
		natflow_ppe_restore_vlan(skb, &output);
		if (skb_is_gso(skb) || (output.flags & FASTNAT_NO_ARP)) {
			if (skb->protocol == htons(ETH_P_PPP_SES)) {
				skb_pull_rcsum(skb, PPPOE_SES_HLEN);
				skb->network_header += PPPOE_SES_HLEN;
				skb->protocol = ipv6 ? htons(ETH_P_IPV6) : htons(ETH_P_IP);
			}
			return natflow_fastnat_xmit_list(skb, &output, NULL, 0, 0);
		}
		skb->dev = output.outdev;
		skb_push(skb, skb_network_header(skb) - skb_mac_header(skb));
		skb_reset_mac_header(skb);
		dev_queue_xmit(skb);
		return NF_STOLEN;
	}

	/* The packet has already been translated. Do not feed it through NAT
	 * again or look up the reverse tuple using the wrong address family.
	 */
	if (family_match)
		natflow_ppe_retire_stale(skb->dev, nfn, index, ipv6);
	return NF_DROP;
}
#endif

static __always_inline bool natflow_ingress_vlan_unsupported(const struct sk_buff *skb)
{
#if NATFLOW_HAVE_HW_OFFLOAD && defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH) && !defined(CONFIG_HWNAT_EXTDEV_DISABLED)
	/* MT7622 cannot offload VLAN-tagged external traffic with WED disabled. */
	return hwnat_wed_disabled && skb_vlan_tag_present(skb) &&
	       !skb->dev->netdev_ops->ndo_flow_offload && !skb->dev->netdev_ops->ndo_flow_offload_check;
#else
	return false;
#endif
}

/* Keep the conntrack and vline stack frame off the NETDEV hit path. */
enum natflow_path_stage {
	NATFLOW_PATH_PRE_ROUTING,
	NATFLOW_PATH_CT4,
	NATFLOW_PATH_CT6,
	NATFLOW_PATH_VLINE4,
	NATFLOW_PATH_VLINE6,
};

static noinline unsigned int natflow_path_slow(struct sk_buff *skb, const struct nf_hook_state *state,
        u16 path_magic, unsigned int ingress_pad_len, enum natflow_fastnat_action action,
        enum natflow_path_stage stage);

#if NATFLOW_NF_HOOK_OPS_HAVE_STATE_ARG
static unsigned int natflow_path_pre_ct_in_hook(const struct nf_hook_ops *ops,
#else
static unsigned int natflow_path_pre_ct_in_hook(void *priv,
#endif
        struct sk_buff *skb, const struct nf_hook_state *state)
{
	enum natflow_fastnat_action action = NATFLOW_FF_NO_ACTION;
	unsigned int ingress_pad_len = 0;
	enum ip_conntrack_info ctinfo;
	unsigned int ret;
	u16 path_magic;

	if (disabled)
		return NF_ACCEPT;
	path_magic = NATFLOW_PATH_MAGIC_MASK & atomic_read_acquire(&natflow_path_magic);
	if (state->pf != NFPROTO_NETDEV)
		return natflow_path_slow(skb, state, path_magic, 0, NATFLOW_FF_NO_ACTION, NATFLOW_PATH_PRE_ROUTING);

	{
		struct iphdr *iph;
		u32 packet_len;

#if NATFLOW_HAVE_HW_OFFLOAD
		if (natflow_ppe_returned(skb))
			return natflow_ppe_reinject(skb, path_magic);
#endif

		if (skb->protocol == __constant_htons(ETH_P_PPP_SES)) {
			__be16 ppp_proto;

			if (!pskb_may_pull(skb, PPPOE_SES_HLEN))
				goto out6;
			ppp_proto = pppoe_proto(skb);
			if (ppp_proto != __constant_htons(PPP_IP) && ppp_proto != __constant_htons(PPP_IPV6))
				goto out6;
			ingress_pad_len = PPPOE_SES_HLEN;
			if (ppp_proto == __constant_htons(PPP_IPV6))
				goto ingress6;
		} else if (skb->protocol != __constant_htons(ETH_P_IP)) {
			if (skb->protocol == __constant_htons(ETH_P_ARP))
				goto out;
			if (skb->protocol == __constant_htons(ETH_P_IPV6))
				goto ingress6;
			goto out6;
		}

		if (ingress_pad_len > 0) {
			if (unlikely(ingress_pad_len > skb->len)) {
				return NF_DROP;
			}
			skb_pull_rcsum(skb, ingress_pad_len);
			skb->network_header += ingress_pad_len;
		}

		if (unlikely(nf_ct_get(skb, &ctinfo) != NULL)) {
			goto out;
		}

		if (!pskb_may_pull(skb, sizeof(struct iphdr))) {
			return NF_DROP;
		}
		iph = ip_hdr(skb);

		if (iph->ihl < 5 || iph->version != 4 || ip_is_fragment(iph)) {
			goto out;
		}

		if (skb->pkt_type == PACKET_BROADCAST ||
		        skb->pkt_type == PACKET_MULTICAST ||
		        ipv4_is_multicast(iph->daddr) || ipv4_is_lbcast(iph->daddr)) {
			natflow_user_ingress_ifname_learn_ipv4(skb);
			goto out;
		}

		packet_len = ntohs(iph->tot_len);
		if (skb->len < packet_len || packet_len < (iph->ihl * 4)) {
			goto out;
		}
		if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP) {
			if (iph->protocol == IPPROTO_ICMP)
				natflow_user_ingress_ifname_learn_ipv4(skb);
			goto out;
		}

		if (unlikely(iph->ihl > 5)) {
			if (!pskb_may_pull(skb, iph->ihl * 4)) {
				return NF_DROP;
			}
			iph = ip_hdr(skb);
		}
		if (unlikely(ip_fast_csum((u8 *)iph, iph->ihl))) {
			return NF_DROP;
		}

		if (pskb_trim_rcsum(skb, packet_len)) {
			return NF_DROP;
		}
		iph = ip_hdr(skb);

		skb->protocol = __constant_htons(ETH_P_IP);
		skb->transport_header = skb->network_header + iph->ihl * 4;

		if (natflow_ingress_vlan_unsupported(skb))
			goto out;

		/* Only TCP GSO can use fastnat for nonlinear or oversized packets. */
		if (skb_is_nonlinear(skb) || packet_len > ETH_DATA_LEN - ingress_pad_len) {
			if (iph->protocol == IPPROTO_UDP || !skb_is_gso(skb))
				goto slow_fastpath;
		}

		ret = natflow_fastnat_ingress4(skb, path_magic, ingress_pad_len, &action);
		if (ret != NF_ACCEPT)
			return ret;
	}
slow_fastpath:
	return natflow_path_slow(skb, state, path_magic, ingress_pad_len, action, NATFLOW_PATH_CT4);
out:
	return natflow_path_slow(skb, state, path_magic, ingress_pad_len, NATFLOW_FF_NO_ACTION, NATFLOW_PATH_VLINE4);

ingress6:
	{
		struct ipv6hdr *ip6h;
		u32 packet_len;

		/* The ingress dispatcher has already identified the PPPoE header. */
		if (ingress_pad_len > 0) {
			if (unlikely(ingress_pad_len > skb->len)) {
				return NF_DROP;
			}
			skb_pull_rcsum(skb, ingress_pad_len);
			skb->network_header += ingress_pad_len;
		}

		if (unlikely(nf_ct_get(skb, &ctinfo) != NULL)) {
			goto out6;
		}

		if (!pskb_may_pull(skb, sizeof(struct ipv6hdr))) {
			return NF_DROP;
		}
		ip6h = ipv6_hdr(skb);

		if (ip6h->version != 6) {
			goto out6;
		}

		if (skb->pkt_type == PACKET_BROADCAST ||
		        skb->pkt_type == PACKET_MULTICAST ||
		        ipv6_addr_is_multicast(&ip6h->daddr)) {
			natflow_user_ingress_ifname_learn_ipv6(skb);
			goto out6;
		}

		packet_len = ntohs(ip6h->payload_len) + sizeof(struct ipv6hdr);
		if (skb->len < packet_len) {
			goto out6;
		}
		if (ip6h->nexthdr != IPPROTO_TCP && ip6h->nexthdr != IPPROTO_UDP) {
			if (ip6h->nexthdr == IPPROTO_ICMPV6)
				natflow_user_ingress_ifname_learn(skb,
				                                  (const union nf_inet_addr *)&ip6h->saddr, AF_INET6);
			goto out6;
		}

		if (pskb_trim_rcsum(skb, packet_len)) {
			return NF_DROP;
		}
		ip6h = ipv6_hdr(skb);

		skb->protocol = __constant_htons(ETH_P_IPV6);
		skb->transport_header = skb->network_header + sizeof(struct ipv6hdr);

		if (natflow_ingress_vlan_unsupported(skb))
			goto out6;

		/* Only TCP GSO can use fastnat for nonlinear or oversized packets. */
		if (skb_is_nonlinear(skb) || packet_len > ETH_DATA_LEN - ingress_pad_len) {
			if (ip6h->nexthdr == IPPROTO_UDP || !skb_is_gso(skb))
				goto slow_fastpath6;
		}

		ret = natflow_fastnat_ingress6(skb, path_magic, ingress_pad_len, &action);
		if (ret != NF_ACCEPT)
			return ret;
	}
slow_fastpath6:
	return natflow_path_slow(skb, state, path_magic, ingress_pad_len, action, NATFLOW_PATH_CT6);
out6:
	return natflow_path_slow(skb, state, path_magic, ingress_pad_len, NATFLOW_FF_NO_ACTION, NATFLOW_PATH_VLINE6);
}
#endif /* CONFIG_NETFILTER_INGRESS */

#ifdef CONFIG_NETFILTER_INGRESS
static noinline unsigned int natflow_path_slow(struct sk_buff *skb, const struct nf_hook_state *state,
        u16 path_magic, unsigned int ingress_pad_len, enum natflow_fastnat_action action,
        enum natflow_path_stage stage)
{
	u8 pf = state->pf;
	unsigned int hooknum = state->hook;
#if !NATFLOW_HAVE_IP_SET_STATE_API
	const struct net_device *in = state->in, *out = state->out;
#endif
#elif NATFLOW_NF_HOOK_OPS_HAVE_HOOKNUM_ARG
static unsigned int natflow_path_pre_ct_in_hook(unsigned int hooknum,
        struct sk_buff *skb,
        const struct net_device *in,
        const struct net_device *out,
        int (*okfn)(struct sk_buff *))
{
	u_int8_t pf = PF_INET;
#elif NATFLOW_NF_HOOK_OPS_HAVE_DEV_ARGS
static unsigned int natflow_path_pre_ct_in_hook(const struct nf_hook_ops *ops,
        struct sk_buff *skb,
        const struct net_device *in,
        const struct net_device *out,
        int (*okfn)(struct sk_buff *))
{
	u_int8_t pf = ops->pf;
	unsigned int hooknum = ops->hooknum;
#elif NATFLOW_NF_HOOK_OPS_HAVE_STATE_ARG
static unsigned int natflow_path_pre_ct_in_hook(const struct nf_hook_ops *ops,
        struct sk_buff *skb,
        const struct nf_hook_state *state)
{
	u_int8_t pf = state->pf;
	unsigned int hooknum = state->hook;
#else
static unsigned int natflow_path_pre_ct_in_hook(void *priv,
        struct sk_buff *skb,
        const struct nf_hook_state *state)
{
	u_int8_t pf = state->pf;
	unsigned int hooknum = state->hook;
#endif
	struct natflow_qos_stamp qos_stamp = { 0 };
	int dir = 0;
	enum ip_conntrack_info ctinfo;
	struct nf_conn_acct *acct;
	struct nf_conn *ct;
	struct iphdr *iph;
	void *l4;
	natflow_t *nf;
	int ret = NF_ACCEPT;
	int d;
#ifdef CONFIG_NETFILTER_INGRESS
	/* Early exits still need the matching vline and PPPoE cleanup. */
	if (stage == NATFLOW_PATH_VLINE4)
		goto out;
	if (stage == NATFLOW_PATH_VLINE6)
		goto out6;
	if (stage == NATFLOW_PATH_CT6)
		goto __hook_ipv6_main;
	if (stage == NATFLOW_PATH_CT4) {
		ret = natflow_ingress_track(skb, PF_INET, path_magic, action);
		if (ret != NF_ACCEPT) {
			goto out;
		}
	}
#else
	int bridge = 0;
	unsigned int ingress_pad_len = 0;
	unsigned short path_magic;

	if (disabled)
		return NF_ACCEPT;
	path_magic = NATFLOW_PATH_MAGIC_MASK & atomic_read_acquire(&natflow_path_magic);

	if (skb->protocol == __constant_htons(ETH_P_PPP_SES)) {
		if (!pskb_may_pull(skb, PPPOE_SES_HLEN)) {
			return NF_DROP;
		}

		if (pppoe_proto(skb) == __constant_htons(PPP_IP)) {
			skb_pull(skb, PPPOE_SES_HLEN);
			skb->protocol = __constant_htons(ETH_P_IP);
			skb->network_header += PPPOE_SES_HLEN;
			bridge = 1;
		} else if (pppoe_proto(skb) == __constant_htons(PPP_IPV6)) {
			skb_pull(skb, PPPOE_SES_HLEN);
			skb->protocol = __constant_htons(ETH_P_IPV6);
			skb->network_header += PPPOE_SES_HLEN;
			bridge = 1;
		} else {
			goto out;
		}
	} else if (skb->protocol != __constant_htons(ETH_P_IP) && skb->protocol != __constant_htons(ETH_P_IPV6)) {
		goto out;
	}
#endif
	if (skb->protocol == __constant_htons(ETH_P_IPV6)) {
		goto __hook_ipv6_main;
	}

	if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST)
		goto out;

	if (skb->protocol != __constant_htons(ETH_P_IP))
		goto out;

	iph = ip_hdr(skb);
	if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP) {
		goto out;
	}
	l4 = (void *)iph + iph->ihl * 4;
	if (ipv4_is_multicast(iph->daddr) || ipv4_is_lbcast(iph->daddr)) {
		goto out;
	}

	ct = nf_ct_get(skb, &ctinfo);
	if (NULL == ct) {
		goto out;
	}
	if (iph->protocol == IPPROTO_TCP && (TCPH(l4)->fin || TCPH(l4)->rst)) {
		goto out;
	}
	/*
	 * XXX: FIXME:
	 * we assume ct->ext->len > 24(=NATFLOW_MAX_OFF / NATFLOW_FACTOR) is always true
	 * after the nf_conntrack_in() call
	 * ct->ext->len <= 24 means natflow_session is ready
	 */
	nf = natflow_session_in(ct);
	if (NULL == nf) {
		goto out;
	}

	dir = CTINFO2DIR(ctinfo);
#ifdef CONFIG_NETFILTER_INGRESS
	natflow_fastnat_prepare_learn(nf, dir, action);
#endif
	natflow_session_learn(skb, ct, nf, dir);
	if (!nf_ct_is_confirmed(ct)) {
		goto out;
	}

	if ((ct->status & IPS_NATFLOW_FF_STOP) || (nf->status & NF_FF_BUSY_USE)) {
		goto out;
	}
	if (iph->protocol == IPPROTO_TCP && ct->proto.tcp.state != TCP_CONNTRACK_ESTABLISHED) {
		goto out;
	}

	//if (!(nf->status & NF_FF_OFFLOAD)) {
	if (!(nf->status & NF_FF_REPLY_OK) || !(nf->status & NF_FF_ORIGINAL_OK)) {
		switch (iph->protocol) {
		case IPPROTO_TCP:
			NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT ": dir=%d reply:%d original:%d, dev=%s\n", DEBUG_TCP_ARG(iph, l4), dir,
			              !!(nf->status & NF_FF_REPLY_OK), !!(nf->status & NF_FF_ORIGINAL_OK), skb->dev->name);
			break;
		case IPPROTO_UDP:
			NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT ": dir=%d reply:%d original:%d, dev=%s\n", DEBUG_UDP_ARG(iph, l4), dir,
			              !!(nf->status & NF_FF_REPLY_OK), !!(nf->status & NF_FF_ORIGINAL_OK), skb->dev->name);
			break;
		}
		goto out;
	}
	if (nf->magic != path_magic) {
		goto out;
	}
	acct = nf_conn_acct_find(ct);
	if (acct) {
		struct nf_conn_counter *counter = acct->counter;
		int packets = atomic64_read(&counter[0].packets) + atomic64_read(&counter[1].packets);
		if (delay_pkts && packets <= delay_pkts) {
			goto out;
		}
		/* skip 1/256 packets to slow path */
		if (packets % 256 == 63) {
			goto out;
		}
	}

	if (!(nf->status & NF_FF_TOKEN_CTRL)) {
		if (ifname_group_type != FASTNAT_FOR_ALL && !simple_test_and_set_bit(NF_FF_IFNAME_MATCH_BIT, &nf->status)) {
			if (
			    (ifname_group_type == FASTNAT_IFNAME_GROUP_ONLY &&
			     !(nf->rroute[NF_FF_DIR_ORIGINAL].ifname_group == 1 &&
			       nf->rroute[NF_FF_DIR_REPLY].ifname_group == 1))
			    ||
			    (ifname_group_type == FASTNAT_IFNAME_GROUP_BYPASS &&
			     (nf->rroute[NF_FF_DIR_ORIGINAL].ifname_group == 1 &&
			      nf->rroute[NF_FF_DIR_REPLY].ifname_group == 1))
			) {
				/* ifname not matched, skip fastnat for this conn */
				struct nf_conn_help *help = nfct_help(ct);
				if (help && !help->helper) {
					/* this conn do not need helper, clear it for nss */
					ct->ext->offset[NF_CT_EXT_HELPER] = 0;
				}

				switch (iph->protocol) {
				case IPPROTO_TCP:
					NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT ": ifname filter orig dev=%s(vlan:%d) reply dev=%s(vlan:%d) go slowpath\n",
					             DEBUG_TCP_ARG(iph, l4),
					             nf->rroute[NF_FF_DIR_ORIGINAL].outdev->name,
					             nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present ? (int)nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci : -1,
					             nf->rroute[NF_FF_DIR_REPLY].outdev->name,
					             nf->rroute[NF_FF_DIR_REPLY].vlan_present ? (int)nf->rroute[NF_FF_DIR_REPLY].vlan_tci : -1);
					break;
				case IPPROTO_UDP:
					NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT ": ifname filter orig dev=%s(vlan:%d) reply dev=%s(vlan:%d) go slowpath\n",
					             DEBUG_UDP_ARG(iph, l4),
					             nf->rroute[NF_FF_DIR_ORIGINAL].outdev->name,
					             nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present ? (int)nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci : -1,
					             nf->rroute[NF_FF_DIR_REPLY].outdev->name,
					             nf->rroute[NF_FF_DIR_REPLY].vlan_present ? (int)nf->rroute[NF_FF_DIR_REPLY].vlan_tci : -1);
					break;
				}
				set_bit(IPS_NATFLOW_FF_STOP_BIT, &ct->status);
				goto out;
			}

			simple_set_bit(NF_FF_FORCE_FASTNAT_BIT, &nf->status);
		}

		if (go_slowpath_if_no_qos && !(nf->status & NF_FF_FORCE_FASTNAT)) {
			struct nf_conn_help *help = nfct_help(ct);
			if (help && !help->helper) {
				/* this conn do not need helper, clear it for nss */
				ct->ext->offset[NF_CT_EXT_HELPER] = 0;
			}
			set_bit(IPS_NATFLOW_FF_STOP_BIT, &ct->status);
			goto out;
		}
	}

	/* skip for defrag-skb or large packets */
	if (skb_is_nonlinear(skb) || ntohs(iph->tot_len) > 1500 - ingress_pad_len) {
		if (iph->protocol == IPPROTO_UDP || !skb_is_gso(skb))
			goto out;
	}

	if (!simple_test_bit(NF_FF_BRIDGE_BIT, &nf->status)) {
		/* Only IPv4 input has initialized IPCB; ingress cb is private data. */
		bool frag_pmtu = pf == NFPROTO_IPV4 && hooknum == NF_INET_PRE_ROUTING &&
		                 (IPCB(skb)->flags & IPSKB_FRAG_PMTU);

		if ((skb->len > nf->rroute[dir].mtu || frag_pmtu) && !skb_is_gso(skb)) {
			switch (iph->protocol) {
			case IPPROTO_TCP:
				NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT ": pmtu=%u FRAG=%d\n",
				              DEBUG_TCP_ARG(iph, l4), nf->rroute[dir].mtu, frag_pmtu);
				break;
			case IPPROTO_UDP:
				NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT ": pmtu=%u FRAG=%d\n",
				              DEBUG_UDP_ARG(iph, l4), nf->rroute[dir].mtu, frag_pmtu);
				break;
			}
			goto out;
		}

		if (iph->ttl <= 1) {
			return NF_DROP;
		}
	}

	{
		unsigned int hdr_len = iph->ihl * 4 +
		                       (iph->protocol == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr));
		if (!pskb_may_pull(skb, hdr_len) || skb_try_make_writable(skb, hdr_len)) {
			return NF_DROP;
		}
		if (!simple_test_bit(NF_FF_BRIDGE_BIT, &nf->status) && skb_is_gso(skb) &&
		        unlikely(skb_shinfo(skb)->gso_size > nf->rroute[dir].mtu - sizeof(struct iphdr) - sizeof(struct tcphdr))) {
			if (skb_cloned(skb) && pskb_expand_head(skb, 0, 0, GFP_ATOMIC))
				return NF_DROP;
			skb_shinfo(skb)->gso_size = nf->rroute[dir].mtu - sizeof(struct iphdr) - sizeof(struct tcphdr);
		}
		iph = ip_hdr(skb);
		l4 = (void *)iph + iph->ihl * 4;
	}

	if (!simple_test_bit(NF_FF_BRIDGE_BIT, &nf->status)) {
		ip_decrease_ttl(iph);
	}

	do {
		natflow_fakeuser_t *user;
		struct fakeuser_data_t *fud;
		user = natflow_user_get(ct);
		if (NULL == user) {
			break;
		}
		if (user->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u3.ip != ct->tuplehash[dir].tuple.src.u3.ip) {
			d = 0;
		} else {
			d = 1;
		}

		natflow_user_sync_token_ctrl(nf, user);
		fud = natflow_fakeuser_data(user);
		if (d == 0) {
			if (rx_token_ctrl(skb, fud, nf, &qos_stamp) < 0)
				return NF_DROP;
		} else if (tx_token_ctrl(skb, fud, nf, &qos_stamp) < 0) {
			return NF_DROP;
		}
		natflow_speed_add(&fud->speed[d], jiffies, skb->len, 1);

		acct = nf_conn_acct_find(user);
		if (acct) {
			struct nf_conn_counter *counter = acct->counter;
			atomic64_inc(&counter[d].packets);
			atomic64_add(skb->len, &counter[d].bytes);
		}
		natflow_user_keepalive(user);
	} while (0);

	if ((ct->status & IPS_DST_NAT)) {
		if (dir == NF_FF_DIR_ORIGINAL) {
			//do DNAT
			if (natflow_do_dnat(skb, ct, dir) != 0) {
				return NF_DROP;
			}
		} else {
			//do SNAT
			if (natflow_do_snat(skb, ct, dir) != 0) {
				return NF_DROP;
			}
		}
	}

	if ((ct->status & IPS_SRC_NAT)) {
		if (dir == NF_FF_DIR_ORIGINAL) {
			//do SNAT
			if (natflow_do_snat(skb, ct, dir) != 0) {
				return NF_DROP;
			}
		} else {
			//do DNAT
			if (natflow_do_dnat(skb, ct, dir) != 0) {
				return NF_DROP;
			}
		}
	}

	/* XXX I just confirm it first  */
	ret = nf_conntrack_confirm(skb);
	if (ret != NF_ACCEPT) {
		goto out;
	}

#ifdef CONFIG_NETFILTER_INGRESS
	if (natflow_fastnat_may_publish(nf)) {
		for (d = 0; d < NF_FF_DIR_MAX; d++) {
			if (d == NF_FF_DIR_ORIGINAL) {
				if (!(nf->status & NF_FF_ORIGINAL_CHECK) && !simple_test_and_set_bit(NF_FF_ORIGINAL_CHECK_BIT, &nf->status)) {
fastnat_check:
					do {
						__be32 saddr = ct->tuplehash[d].tuple.src.u3.ip;
						__be32 daddr = ct->tuplehash[d].tuple.dst.u3.ip;
						__be16 source = ct->tuplehash[d].tuple.src.u.all;
						__be16 dest = ct->tuplehash[d].tuple.dst.u.all;
						__be16 protonum = ct->tuplehash[d].tuple.dst.protonum;
						u32 hash = natflow_hash_v4(saddr, daddr, source, dest);
						natflow_fastnat_node_t *nfn;
						int slot_ret = natflow_fastnat_publish(ct, nf, d, path_magic, &hash);

						if (unlikely(slot_ret)) {
							natflow_fastnat_slot_failed(nf, d, slot_ret);
							if (slot_ret == -EAGAIN)
								break;
							switch (iph->protocol) {
							case IPPROTO_TCP:
								NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT ": dir=%d skip hash=%d\n", DEBUG_TCP_ARG(iph, l4), d, hash);
								break;
							case IPPROTO_UDP:
								NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT ": dir=%d skip hash=%d\n", DEBUG_UDP_ARG(iph, l4), d, hash);
								break;
							}
							break;
						}
						nfn = &natflow_fast_nat_table[hash];
						switch (iph->protocol) {
						case IPPROTO_TCP:
							NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT ": dir=%d use hash=%d outdev=%s(vlan:%d pppoe=%d) l2_len=%d\n",
							             DEBUG_TCP_ARG(iph, l4), d, hash, nfn->outdev->name,
							             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
							             (nfn->flags & FASTNAT_PPPOE_FLAG) ? (int)ntohs(nfn->pppoe_sid) : -1, nf->rroute[d].l2_head_len);
							break;
						case IPPROTO_UDP:
							NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT ": dir=%d use hash=%d outdev=%s(vlan:%d pppoe=%d) l2_len=%d\n",
							             DEBUG_UDP_ARG(iph, l4), d, hash, nfn->outdev->name,
							             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
							             (nfn->flags & FASTNAT_PPPOE_FLAG) ? (int)ntohs(nfn->pppoe_sid) : -1, nf->rroute[d].l2_head_len);
							break;
						}

						if ((nf->status & NF_FF_ORIGINAL_CHECK) && (nf->status & NF_FF_REPLY_CHECK)) {
							if (nfn->magic == path_magic &&
							        ulongmindiff(jiffies, nfn->jiffies) < NATFLOW_FF_TIMEOUT_LOW &&
							        (natflow_fastnat_match4(nfn, saddr, daddr, source, dest, NFN_PROTO_ENC(protonum)))) {
								natflow_fastnat_node_t *nfn_i;
								saddr = ct->tuplehash[!d].tuple.src.u3.ip;
								daddr = ct->tuplehash[!d].tuple.dst.u3.ip;
								source = ct->tuplehash[!d].tuple.src.u.all;
								dest = ct->tuplehash[!d].tuple.dst.u.all;
								protonum = ct->tuplehash[!d].tuple.dst.protonum;
								hash = natflow_hash_v4(saddr, daddr, source, dest);
								nfn_i = &natflow_fast_nat_table[hash];

								if (!natflow_fastnat_match4(nfn_i, saddr, daddr, source, dest, NFN_PROTO_ENC(protonum))) {
									hash += 1;
									nfn_i = &natflow_fast_nat_table[hash];
								}
#if NATFLOW_FASTNAT_TABLE_WAYS >= 4
								if (!natflow_fastnat_match4(nfn_i, saddr, daddr, source, dest, NFN_PROTO_ENC(protonum))) {
									hash += 1;
									nfn_i = &natflow_fast_nat_table[hash];
								}
								if (!natflow_fastnat_match4(nfn_i, saddr, daddr, source, dest, NFN_PROTO_ENC(protonum))) {
									hash += 1;
									nfn_i = &natflow_fast_nat_table[hash];
								}
#endif
								if (nfn_i->magic == path_magic && ulongmindiff(jiffies, nfn_i->jiffies) < NATFLOW_FF_TIMEOUT_LOW &&
								        (natflow_fastnat_match4(nfn_i, saddr, daddr, source, dest, NFN_PROTO_ENC(protonum)))) {
									nfn_i->jiffies = jiffies;
									nfn_i->keepalive_jiffies = jiffies;
									if (ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.protonum == IPPROTO_TCP) {
										ct->proto.tcp.seen[0].flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
										ct->proto.tcp.seen[1].flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
									}
									/* Keep nfn on the original tuple and nfn_i on the reply. */
									if (d != NF_FF_DIR_ORIGINAL)
										swap(nfn, nfn_i);
#if NATFLOW_HAVE_HW_OFFLOAD
									if (hwnat && (action == NATFLOW_FF_TRY_OFFLOAD || iph->protocol == IPPROTO_UDP)) {
										/* hwnat enabled */
										struct net_device *orig_dev = get_vlan_real_dev(nf->rroute[NF_FF_DIR_ORIGINAL].outdev);
										struct net_device *reply_dev = get_vlan_real_dev(nf->rroute[NF_FF_DIR_REPLY].outdev);
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH) && !defined(CONFIG_HWNAT_EXTDEV_DISABLED)
										__be16 orig_vid = get_vlan_vid(nf->rroute[NF_FF_DIR_ORIGINAL].outdev);
										__be16 reply_vid = get_vlan_vid(nf->rroute[NF_FF_DIR_REPLY].outdev);
#endif
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD /* no dsa support before kernel 5.4 in openwrt */
										/* hwnat ready to go */
										u16 orig_dsa_port = 0xffff;
										u16 reply_dsa_port = 0xffff;
										if (!orig_dev->netdev_ops->ndo_flow_offload && orig_dev->netdev_ops->ndo_flow_offload_check) {
											flow_offload_hw_path_t orig = {
												.dev = orig_dev,
												.flags = FLOW_OFFLOAD_PATH_ETHERNET,
											};
											orig_dev->netdev_ops->ndo_flow_offload_check(&orig);
											if (orig.dev != orig_dev) {
												orig_dev = orig.dev;
												orig_dsa_port = orig.dsa_port;
											}
											if ((orig.flags & FLOW_OFFLOAD_PATH_DSA))
												simple_set_bit(NF_FF_ORIGINAL_DSA_BIT, &nf->status);
										}
										if (!reply_dev->netdev_ops->ndo_flow_offload && reply_dev->netdev_ops->ndo_flow_offload_check) {
											flow_offload_hw_path_t reply = {
												.dev = reply_dev,
												.flags = FLOW_OFFLOAD_PATH_ETHERNET,
											};
											reply_dev->netdev_ops->ndo_flow_offload_check(&reply);
											if (reply.dev != reply_dev) {
												reply_dev = reply.dev;
												reply_dsa_port = reply.dsa_port;
											}
											if ((reply.flags & FLOW_OFFLOAD_PATH_DSA))
												simple_set_bit(NF_FF_REPLY_DSA_BIT, &nf->status);
										}
#endif
										simple_set_bit(NF_FF_ORIGINAL_OFFLOAD_BIT, &nf->status);
										simple_set_bit(NF_FF_REPLY_OFFLOAD_BIT, &nf->status);

										if (orig_dev->netdev_ops->ndo_flow_offload) {
											/* Note: orig_dev has the offload API */
											if (orig_dev == reply_dev || reply_dev->netdev_ops->ndo_flow_offload) {
												/* Note: both orig_dev and reply_dev have the offload API */
												struct natflow_offload *natflow = natflow_offload_alloc(ct, nf);
												flow_offload_hw_path_t orig = {
													.dev = orig_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = orig_dsa_port,
#endif
												};
												flow_offload_hw_path_t reply = {
													.dev = reply_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = reply_dsa_port,
#endif
												};
												if ((nfn->flags & FASTNAT_BRIDGE_FWD)) {
													orig.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
													reply.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
												}
												memcpy(orig.eth_src, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_source, ETH_ALEN);
												memcpy(orig.eth_dest, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_dest, ETH_ALEN);
												memcpy(reply.eth_src, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_source, ETH_ALEN);
												memcpy(reply.eth_dest, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_dest, ETH_ALEN);

												if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
													orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
													orig.vlan_proto =
													    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
												}
												if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto =
													    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
												}

												if (nf->rroute[NF_FF_DIR_ORIGINAL].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													orig.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													orig.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head + ETH_HLEN)->sid);
												}
												if (nf->rroute[NF_FF_DIR_REPLY].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													reply.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													reply.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_REPLY].l2_head + ETH_HLEN)->sid);
												}
												if (orig_dev->netdev_ops->ndo_flow_offload(
												            FLOW_OFFLOAD_ADD, &natflow->flow, &reply, &orig) == 0) {
													NATFLOW_INFO("(PCO) set hwnat offload1 for dir%d orig=[%s(vlan:%d pppoe:%d)"
													             " %pI4:%u->%pI4:%u] reply=[%s(vlan:%d pppoe:%d)"
													             " %pI4:%u->%pI4:%u]\n",
													             dir, nfn_i->outdev->name,
													             nfn_i->vlan_present ? (int)nfn_i->vlan_tci : -1,
													             (nfn_i->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn_i->pppoe_sid) : -1,
													             &nfn->saddr, ntohs(nfn->source), &nfn->daddr, ntohs(nfn->dest),
													             nfn->outdev->name,
													             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
													             (nfn->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn->pppoe_sid) : -1,
													             &nfn_i->saddr, ntohs(nfn_i->source),
													             &nfn_i->daddr, ntohs(nfn_i->dest));
												} else {
													natflow_fastnat_defer(nf);
													switch (iph->protocol) {
													case IPPROTO_TCP:
														NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT
														             ": failed to set hwnat offload1 for dir%d\n",
														             DEBUG_TCP_ARG(iph, l4), dir);
														break;
													case IPPROTO_UDP:
														NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT
														             ": failed to set hwnat offload1 for dir%d\n",
														             DEBUG_UDP_ARG(iph, l4), dir);
														break;
													}
												}
												/* end: both orig_dev and reply_dev has offload api */
											}
#if !defined(CONFIG_HWNAT_EXTDEV_DISABLED)
											else
											{
												/* Note: only orig_dev has the offload API */
												struct natflow_offload *natflow = natflow_offload_alloc(ct, nf);
												flow_offload_hw_path_t orig = {
													.dev = orig_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = orig_dsa_port,
#endif
												};
												flow_offload_hw_path_t reply = {
													.dev = reply_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET
#if defined(CONFIG_NET_MEDIATEK_SOC_WED) || defined(NATFLOW_OFFLOAD_AIROHA_NPU)
													| (hwnat_wed_disabled * FLOW_OFFLOAD_PATH_WED_DIS)
#else
													| FLOW_OFFLOAD_PATH_WED_DIS
#endif
													,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = reply_dsa_port,
#endif
												};
												/* no vlan for ext dev */
												reply_dev = nf->rroute[NF_FF_DIR_REPLY].outdev;
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
												if (hwnat_wed_disabled) {
													reply_vid = (natflow->flow.timeout) & 0xffff;
												}
#endif
												if ((nfn->flags & FASTNAT_BRIDGE_FWD)) {
													orig.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
													reply.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
												}
												memcpy(orig.eth_src, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_source, ETH_ALEN);
												memcpy(orig.eth_dest, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_dest, ETH_ALEN);
												memcpy(reply.eth_src, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_source, ETH_ALEN);
												memcpy(reply.eth_dest, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_dest, ETH_ALEN);
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
												if (hwnat_wed_disabled) {
													if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
														orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
														orig.vlan_proto =
														    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
														    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
														orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
													}
													/* must set reply_vid */
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto = htons(ETH_P_8021Q);
													reply.vlan_id = reply_vid;
												} else {
#endif
													if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
														orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
														orig.vlan_proto =
														    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
														    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
														orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
													}
													if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
														reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
														reply.vlan_proto =
														    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
														    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
														reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
													}
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
												}
#endif
												if (nf->rroute[NF_FF_DIR_ORIGINAL].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													orig.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													orig.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head + ETH_HLEN)->sid);
												}
												if (nf->rroute[NF_FF_DIR_REPLY].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													reply.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													reply.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_REPLY].l2_head + ETH_HLEN)->sid);
												}
												if (orig_dev->netdev_ops->ndo_flow_offload(
												            FLOW_OFFLOAD_ADD, &natflow->flow, &reply, &orig) == 0) {
													NATFLOW_INFO("(PCO) set hwnat offload2 for dir%d orig=[%s(vlan:%d pppoe:%d)"
													             " %pI4:%u->%pI4:%u] reply=[%s(vlan:%d pppoe:%d)"
													             " %pI4:%u->%pI4:%u]\n",
													             dir, nfn_i->outdev->name,
													             nfn_i->vlan_present ? (int)nfn_i->vlan_tci : -1,
													             (nfn_i->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn_i->pppoe_sid) : -1,
													             &nfn->saddr, ntohs(nfn->source), &nfn->daddr, ntohs(nfn->dest),
													             nfn->outdev->name,
													             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
													             (nfn->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn->pppoe_sid) : -1,
													             &nfn_i->saddr, ntohs(nfn_i->source),
													             &nfn_i->daddr, ntohs(nfn_i->dest));
													if (nf->rroute[NF_FF_DIR_REPLY].outdev == nfn->outdev) {
														WRITE_ONCE(nfn_i->hw_offloaded, 1);
													} else {
														WRITE_ONCE(nfn->hw_offloaded, 1);
													}
												} else {
													natflow_fastnat_defer(nf);
													switch (iph->protocol) {
													case IPPROTO_TCP:
														NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT
														             ": failed to set hwnat offload2 for dir%d\n",
														             DEBUG_TCP_ARG(iph, l4), dir);
														break;
													case IPPROTO_UDP:
														NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT
														             ": failed to set hwnat offload2 for dir%d\n",
														             DEBUG_UDP_ARG(iph, l4), dir);
														break;
													}
												}
												/* end: only orig_dev has the offload API */
											}
											/* end: orig_dev has offload api */
										} else if (reply_dev->netdev_ops->ndo_flow_offload) {
											/* Note: only reply_dev has the offload API */
											struct natflow_offload *natflow = natflow_offload_alloc(ct, nf);
											flow_offload_hw_path_t orig = {
												.dev = orig_dev,
												.flags = FLOW_OFFLOAD_PATH_ETHERNET
#if defined(CONFIG_NET_MEDIATEK_SOC_WED) || defined(NATFLOW_OFFLOAD_AIROHA_NPU)
												| (hwnat_wed_disabled * FLOW_OFFLOAD_PATH_WED_DIS)
#else
												| FLOW_OFFLOAD_PATH_WED_DIS
#endif
												,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
												.dsa_port = orig_dsa_port,
#endif
											};
											flow_offload_hw_path_t reply = {
												.dev = reply_dev,
												.flags = FLOW_OFFLOAD_PATH_ETHERNET,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
												.dsa_port = reply_dsa_port,
#endif
											};
											/* no vlan for ext dev */
											orig_dev = nf->rroute[NF_FF_DIR_ORIGINAL].outdev;
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
											if (hwnat_wed_disabled) {
												orig_vid = (natflow->flow.timeout >> 16) & 0xffff;
											}
#endif
											if ((nfn->flags & FASTNAT_BRIDGE_FWD)) {
												orig.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
												reply.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
											}
											memcpy(orig.eth_src, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_source, ETH_ALEN);
											memcpy(orig.eth_dest, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_dest, ETH_ALEN);
											memcpy(reply.eth_src, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_source, ETH_ALEN);
											memcpy(reply.eth_dest, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_dest, ETH_ALEN);
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
											if (hwnat_wed_disabled) {
												if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto =
													    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
												}
												/* must set orig_vid */
												orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
												orig.vlan_proto = htons(ETH_P_8021Q);
												orig.vlan_id = orig_vid;
											} else {
#endif
												if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
													orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
													orig.vlan_proto =
													    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
												}
												if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto =
													    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
												}
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
											}
#endif
											if (nf->rroute[NF_FF_DIR_ORIGINAL].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
												orig.flags |= FLOW_OFFLOAD_PATH_PPPOE;
												orig.pppoe_sid =
												    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head + ETH_HLEN)->sid);
											}
											if (nf->rroute[NF_FF_DIR_REPLY].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
												reply.flags |= FLOW_OFFLOAD_PATH_PPPOE;
												reply.pppoe_sid =
												    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_REPLY].l2_head + ETH_HLEN)->sid);
											}
											if (reply_dev->netdev_ops->ndo_flow_offload(
											            FLOW_OFFLOAD_ADD, &natflow->flow, &reply, &orig) == 0) {
												NATFLOW_INFO("(PCO) set hwnat offload3 for dir%d orig=[%s(vlan:%d pppoe:%d)"
												             " %pI4:%u->%pI4:%u] reply=[%s(vlan:%d pppoe:%d)"
												             " %pI4:%u->%pI4:%u]\n",
												             dir, nfn_i->outdev->name,
												             nfn_i->vlan_present ? (int)nfn_i->vlan_tci : -1,
												             (nfn_i->flags & FASTNAT_PPPOE_FLAG) ?
												             (int)ntohs(nfn_i->pppoe_sid) : -1,
												             &nfn->saddr, ntohs(nfn->source), &nfn->daddr, ntohs(nfn->dest),
												             nfn->outdev->name,
												             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
												             (nfn->flags & FASTNAT_PPPOE_FLAG) ?
												             (int)ntohs(nfn->pppoe_sid) : -1,
												             &nfn_i->saddr, ntohs(nfn_i->source),
												             &nfn_i->daddr, ntohs(nfn_i->dest));
												if (nf->rroute[NF_FF_DIR_ORIGINAL].outdev == nfn->outdev) {
													WRITE_ONCE(nfn_i->hw_offloaded, 1);
												} else {
													WRITE_ONCE(nfn->hw_offloaded, 1);
												}
											} else {
												natflow_fastnat_defer(nf);
												switch (iph->protocol) {
												case IPPROTO_TCP:
													NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT
													             ": failed to set hwnat offload3 for dir%d\n",
													             DEBUG_TCP_ARG(iph, l4), dir);
													break;
												case IPPROTO_UDP:
													NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT
													             ": failed to set hwnat offload3 for dir%d\n",
													             DEBUG_UDP_ARG(iph, l4), dir);
													break;
												}
											}
											/* end: only reply_dev has offload api */
										} else {
#endif /* !defined(CONFIG_HWNAT_EXTDEV_DISABLED) */
											/* Note: neither orig_dev nor reply_dev has the offload API */
											if (flow_offload_add_extdev &&
											        (orig_dev->netdev_ops->ndo_fill_forward_path ||
											         reply_dev->netdev_ops->ndo_fill_forward_path)) {
												struct natflow_offload *natflow = natflow_offload_alloc(ct, nf);
												flow_offload_hw_path_t orig = {
													.dev = orig_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET
#if defined(CONFIG_NET_MEDIATEK_SOC_WED) || defined(NATFLOW_OFFLOAD_AIROHA_NPU)
													| (hwnat_wed_disabled * FLOW_OFFLOAD_PATH_WED_DIS)
#else
													| FLOW_OFFLOAD_PATH_WED_DIS
#endif
													,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = orig_dsa_port,
#endif
												};
												flow_offload_hw_path_t reply = {
													.dev = reply_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET
#if defined(CONFIG_NET_MEDIATEK_SOC_WED) || defined(NATFLOW_OFFLOAD_AIROHA_NPU)
													| (hwnat_wed_disabled * FLOW_OFFLOAD_PATH_WED_DIS)
#else
													| FLOW_OFFLOAD_PATH_WED_DIS
#endif
													,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = reply_dsa_port,
#endif
												};
												if ((nfn->flags & FASTNAT_BRIDGE_FWD)) {
													orig.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
													reply.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
												}
												memcpy(orig.eth_src, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_source, ETH_ALEN);
												memcpy(orig.eth_dest, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_dest, ETH_ALEN);
												memcpy(reply.eth_src, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_source, ETH_ALEN);
												memcpy(reply.eth_dest, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_dest, ETH_ALEN);

												if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
													orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
													orig.vlan_proto =
													    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
												}
												if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto =
													    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
												}

												if (nf->rroute[NF_FF_DIR_ORIGINAL].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													orig.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													orig.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head + ETH_HLEN)->sid);
												}
												if (nf->rroute[NF_FF_DIR_REPLY].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													reply.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													reply.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_REPLY].l2_head + ETH_HLEN)->sid);
												}
												if (flow_offload_add_extdev && flow_offload_add_extdev(
												            FLOW_OFFLOAD_ADD, &natflow->flow, &reply, &orig) == 0) {
													NATFLOW_INFO("(PCO) set hwnat offload4 for dir%d orig=[%s(vlan:%d pppoe:%d)"
													             " %pI4:%u->%pI4:%u] reply=[%s(vlan:%d pppoe:%d)"
													             " %pI4:%u->%pI4:%u]\n",
													             dir, nfn_i->outdev->name,
													             nfn_i->vlan_present ? (int)nfn_i->vlan_tci : -1,
													             (nfn_i->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn_i->pppoe_sid) : -1,
													             &nfn->saddr, ntohs(nfn->source), &nfn->daddr, ntohs(nfn->dest),
													             nfn->outdev->name,
													             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
													             (nfn->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn->pppoe_sid) : -1,
													             &nfn_i->saddr, ntohs(nfn_i->source),
													             &nfn_i->daddr, ntohs(nfn_i->dest));
													WRITE_ONCE(nfn_i->hw_offloaded, 1);
													WRITE_ONCE(nfn->hw_offloaded, 1);
												} else {
													natflow_fastnat_defer(nf);
													switch (iph->protocol) {
													case IPPROTO_TCP:
														NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT
														             ": failed to set hwnat offload4 for dir%d\n",
														             DEBUG_TCP_ARG(iph, l4), dir);
														break;
													case IPPROTO_UDP:
														NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT
														             ": failed to set hwnat offload4 for dir%d\n",
														             DEBUG_UDP_ARG(iph, l4), dir);
														break;
													}
												}
											}
											/* end: neither orig_dev nor reply_dev has offload api */
										}
									} else {
										/* hwnat is not enabled */
									}
#endif
								} else {
									/* The peer CHECK can outlive its slot. Retry without backoff. */
									natflow_fastnat_slot_failed(nf, !d, -EAGAIN);
								}
							} else {
								/* nfn is not ready */
							}
						} else {
							/* either NF_FF_ORIGINAL_CHECK or NF_FF_REPLY_CHECK is not ready */
						}
					} while (0);
				}
			} else {
				if (!(nf->status & NF_FF_REPLY_CHECK) && !simple_test_and_set_bit(NF_FF_REPLY_CHECK_BIT, &nf->status)) {
					goto fastnat_check;
				}
			}
		} /* for (d = 0; d < NF_FF_DIR_MAX; d++) */
		natflow_async_try(ct, nf);
	}
#endif

	if (skb_is_gso(skb)) {
		skb = natflow_prepare_gso(skb, nf->rroute[dir].outdev, NULL,
		                          iph->protocol == IPPROTO_TCP && nf->rroute[dir].l2_head_len == ETH_HLEN,
		                          nf->rroute[dir].vlan_present, AF_INET);
		if (IS_ERR(skb))
			return NF_DROP;
	}

	do {
		struct sk_buff *next = skb->next;
		if (nf->rroute[dir].l2_head_len > skb_headroom(skb) && pskb_expand_head(skb, nf->rroute[dir].l2_head_len, skb_tailroom(skb), GFP_ATOMIC)) {
			kfree_skb_list(skb);
			return NF_STOLEN;
		}
#ifdef CONFIG_NETFILTER_INGRESS
		/* This slow-fast/sample packet was not in nfn->flow_bytes. */
		natflow_ppp_account(nf, dir, skb->len, 1, path_magic,
		                    skb->dev->type == ARPHRD_PPP ? skb->dev->ifindex : 0);
#endif
		skb_push(skb, nf->rroute[dir].l2_head_len);
		skb_reset_mac_header(skb);
		memcpy(skb_mac_header(skb), nf->rroute[dir].l2_head, nf->rroute[dir].l2_head_len);
		skb->dev = nf->rroute[dir].outdev;
		if (nf->rroute[dir].l2_head_len == 0 && skb->dev->type == ARPHRD_ETHER) {
			skb_push(skb, ETH_HLEN);
			skb->mac_len = ETH_HLEN;
			skb_reset_mac_header(skb);
			eth_hdr(skb)->h_proto = __constant_htons(ETH_P_IP);
		}
		if ((nf->status & NF_FF_TOKEN_CTRL)) { /* for tc working on bridge interface */
			struct net_device *upper = netdev_master_upper_dev_get_rcu(skb->dev);
			if (upper && (netif_is_bridge_master(upper) ||
			              netif_is_bond_master(upper) ||
			              netif_is_macvlan(upper))) {
				skb->dev = upper;
			}
		}
#ifdef CONFIG_NETFILTER_INGRESS
		if (nf->rroute[dir].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
			struct pppoe_hdr *ph = (struct pppoe_hdr *)((void *)eth_hdr(skb) + ETH_HLEN);
			ph->length = htons(ntohs(ip_hdr(skb)->tot_len) + 2);
			natflow_pppoe_prepare_xmit(skb);
		}
		if (nf->rroute[dir].vlan_present) {
			if (nf->rroute[dir].vlan_proto == FF_ETH_P_8021Q)
				__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q), nf->rroute[dir].vlan_tci);
			else if (nf->rroute[dir].vlan_proto == FF_ETH_P_8021AD)
				__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021AD), nf->rroute[dir].vlan_tci);
		} else if (skb_vlan_tag_present(skb))
			__vlan_hwaccel_clear_tag(skb);
#endif
		skb->next = NULL;
		natflow_qos_xmit(skb, &qos_stamp);
		skb = next;
	} while (skb);

	return NF_STOLEN;

out:
#ifdef CONFIG_NETFILTER_INGRESS
	if (pf == NFPROTO_NETDEV) {
		struct net_device *outdev;
		int vline_filter = 0;

		if (skb->protocol == __constant_htons(ETH_P_IP) && skb->dev->ifindex < VLINE_FWD_MAX_NUM && (outdev = rcu_dereference(vline_fwd_map[skb->dev->ifindex])) != NULL) {
			if (IP_SET_test_dst_netport(state, in, out, skb, "vline_filter_dst_netport") > 0 ||
			        IP_SET_test_dst_ip(state, in, out, skb, "vline_filter_dst") > 0 ||
			        IP_SET_test_src_ip(state, in, out, skb, "vline_filter_src") > 0 ||
			        IP_SET_test_src_mac(state, in, out, skb, "vline_filter_src_mac") > 0) {
				vline_filter = 1;
			}
		}

		if (ingress_pad_len == PPPOE_SES_HLEN) {
			skb->protocol = cpu_to_be16(ETH_P_PPP_SES);
			skb_push_rcsum(skb, PPPOE_SES_HLEN);
			skb->network_header -= PPPOE_SES_HLEN;
		}
		if (vline_filter) {
			return ret;
		}
		/* vline forwarding */
		if (skb->dev->ifindex < VLINE_FWD_MAX_NUM && (outdev = rcu_dereference(vline_fwd_map[skb->dev->ifindex])) != NULL) {
			if (vline_fwd_family_ipv4_enabled(skb->dev)) {
				/* Note: handle relay logic */
				if ((outdev->flags & IFF_VLINE_RELAY)) {
					natflow_fakeuser_t *user;
					if (skb->protocol == __constant_htons(ETH_P_IP) &&
					        pskb_may_pull(skb, sizeof(struct iphdr))) {
						unsigned int ip_hdr_len;
						unsigned int ip_len;
						unsigned int udp_end;

						iph = (void *)ip_hdr(skb);
						if (iph->version == 4 && iph->ihl >= 5) {
							ip_hdr_len = iph->ihl * 4;
							ip_len = ntohs(iph->tot_len);
							udp_end = ip_hdr_len + sizeof(struct udphdr);

							if (ip_len >= udp_end && skb->len >= udp_end && pskb_may_pull(skb, udp_end)) {
								iph = (void *)ip_hdr(skb);
								l4 = (void *)iph + iph->ihl * 4;
								/* DHCP Discover/Request: change unicast to broadcast. */
								if (iph->protocol == IPPROTO_UDP && UDPH(l4)->dest == htons(67)) {
									unsigned char *flags_ptr;
									unsigned int flags_off = ip_hdr_len + sizeof(struct udphdr) + 10;
									unsigned int flags_end = flags_off + sizeof(__be16);

									if (ip_len >= flags_end && skb->len >= flags_end) {
										if (!pskb_may_pull(skb, flags_end) || skb_try_make_writable(skb, flags_end)) {
											return NF_DROP;
										}
										iph = (void *)ip_hdr(skb);
										l4 = (void *)iph + iph->ihl * 4;
										flags_ptr = l4 + sizeof(struct udphdr) + 10;
										if (flags_ptr[0] == 0x00 && flags_ptr[1] == 0x00) {
											flags_ptr[0] = 0x80; /* Set MSB to 1: 0x8000. */
											/* Update UDP checksum. */
											if (UDPH(l4)->check || skb->ip_summed == CHECKSUM_PARTIAL) {
												inet_proto_csum_replace2(&UDPH(l4)->check, skb, htons(0x0000),
												                         htons(0x8000), false);
												if (!UDPH(l4)->check)
													UDPH(l4)->check = CSUM_MANGLED_0;
											}
										}
									}
								}
							}
						}
					}
					if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST ||
					        skb->protocol == __constant_htons(ETH_P_ARP)) {
						if (skb->protocol == __constant_htons(ETH_P_ARP)) {
							struct arphdr *arph;
							unsigned int arp_len = sizeof(struct arphdr) + 2 * ETH_ALEN + 2 * sizeof(__be32);

							if (!pskb_may_pull(skb, sizeof(struct arphdr))) {
								return ret;
							}
							arph = arp_hdr(skb);
							if (arph->ar_hrd != htons(ARPHRD_ETHER) || arph->ar_pro != htons(ETH_P_IP) ||
							        arph->ar_hln != ETH_ALEN || arph->ar_pln != sizeof(__be32) ||
							        skb->len < arp_len) {
								return ret;
							}
						}
						if (!pskb_may_pull(skb, skb->len) || skb_try_make_writable(skb, skb->len)) {
							return NF_DROP;
						}
						skb = skb_copy(skb, GFP_ATOMIC);
						if (!skb) {
							return ret;
						}

						do {
							uint8_t macaddr[ETH_ALEN];
							__be32 ipaddr;
							struct ethhdr *eth = eth_hdr(skb);
							ether_addr_copy(eth->h_source, outdev->dev_addr);
							if (skb->protocol == __constant_htons(ETH_P_ARP)) {
								struct arphdr *arph = arp_hdr(skb);
								ipaddr = get_byte4((void *)arph + 8 + ETH_ALEN); /* sip */
								get_byte6((void *)arph + 8, macaddr); /* sha */
								user = natflow_user_in_get(ipaddr, macaddr); /* Learn or update MAC cache. */
								if (user) {
									struct fakeuser_data_t *fud = natflow_fakeuser_data(user);
									if ((skb->dev->flags & IFF_VLINE_IS_LAN)) {
										if (fud->vline_lan != 1) fud->vline_lan = 1;
									} else {
										if (fud->vline_lan != 0) fud->vline_lan = 0;
									}
								}
								natflow_user_release_put(user);
								if (arph->ar_op == htons(ARPOP_REPLY)) {
									ipaddr = get_byte4((void *)arph + 8 + ETH_ALEN + 4 + ETH_ALEN); /* tip */
									user = natflow_user_find_get(ipaddr);
									if (user) {
										struct fakeuser_data_t *fud = natflow_fakeuser_data(user);
										ether_addr_copy((void *)arph + 8 + ETH_ALEN + 4, fud->macaddr); /* tha */
										ether_addr_copy(eth->h_dest, fud->macaddr);
										natflow_user_release_put(user);
									}
								} else if (arph->ar_op == htons(ARPOP_REQUEST)) {
									if (skb->pkt_type != PACKET_BROADCAST) {
										ipaddr = get_byte4((void *)arph + 8 + ETH_ALEN + 4 + ETH_ALEN); /* tip */
										user = natflow_user_find_get(ipaddr);
										if (user) {
											struct fakeuser_data_t *fud = natflow_fakeuser_data(user);
											ether_addr_copy(eth->h_dest, fud->macaddr);
											natflow_user_release_put(user);
										} else {
											skb->pkt_type = PACKET_BROADCAST;
											ether_addr_copy(eth->h_dest, "\xff\xff\xff\xff\xff\xff");
										}
									}
								}
								ether_addr_copy((void *)arph + 8, outdev->dev_addr);
							}
						} while (0);
						skb_push(skb, ETH_HLEN);
						skb_reset_mac_header(skb);
						skb->dev = outdev;
						dev_queue_xmit(skb);
						return ret;
					}

					iph = (void *)ip_hdr(skb);
					user = natflow_user_find_get(iph->daddr);
					if (user) {
						struct fakeuser_data_t *fud = natflow_fakeuser_data(user);
						if (((skb->dev->flags & IFF_VLINE_IS_LAN) && fud->vline_lan == 0) ||
						        (!(skb->dev->flags & IFF_VLINE_IS_LAN) && fud->vline_lan == 1)) {
							struct ethhdr *eth = eth_hdr(skb);
							ether_addr_copy(eth->h_dest, fud->macaddr);
							natflow_user_release_put(user);
						} else {
							/* Go through kernel route path. */
							natflow_user_release_put(user);
							return ret;
						}
					} else {
						/* Go through kernel route path. */
						return ret;
					}

					ct = nf_ct_get(skb, &ctinfo);
					if (ct) {
						unsigned int mtu;
						dir = CTINFO2DIR(ctinfo);
						nf = natflow_session_get(ct);
						if (nf) {
							if (!(nf->status & (NF_FF_BRIDGE | NF_FF_ROUTE))) {
								simple_set_bit(NF_FF_BRIDGE_BIT, &nf->status);
							}
							if (skb_dst(skb)) {
								mtu = natflow_skb_dst_mtu(skb, false);
								if (nf->rroute[dir].mtu != mtu) {
									nf->rroute[dir].mtu = mtu;
								}
							}
						}
					}

					ret = nf_conntrack_confirm(skb);
					if (ret != NF_ACCEPT) {
						return ret;
					}

					skb_push(skb, ETH_HLEN);
					skb_reset_mac_header(skb);
					skb->dev = outdev;
					do {
						struct ethhdr *eth = eth_hdr(skb);
						ether_addr_copy(eth->h_source, outdev->dev_addr);
					} while (0);
					dev_queue_xmit(skb);
					return NF_STOLEN;
				}

				/* Note: handle vline logic */
				if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST ||
				        skb->protocol == __constant_htons(ETH_P_ARP)) {
					skb = skb_clone(skb, GFP_ATOMIC);
					if (!skb) {
						return ret;
					}
					skb_push(skb, ETH_HLEN);
					skb_reset_mac_header(skb);
					skb->dev = outdev;
					dev_queue_xmit(skb);
					return ret;
				}

				if (vline_fwd_is_local_ether_frame(skb)) {
					return ret;
				}

				ct = nf_ct_get(skb, &ctinfo);
				if (ct) {
					unsigned int mtu;
					dir = CTINFO2DIR(ctinfo);
					nf = natflow_session_get(ct);
					if (nf) {
						if (!(nf->status & (NF_FF_BRIDGE | NF_FF_ROUTE))) {
							simple_set_bit(NF_FF_BRIDGE_BIT, &nf->status);
						}
						if (skb_dst(skb)) {
							mtu = natflow_skb_dst_mtu(skb, false);
							if (nf->rroute[dir].mtu != mtu) {
								nf->rroute[dir].mtu = mtu;
							}
						}
					}
				}

				ret = nf_conntrack_confirm(skb);
				if (ret != NF_ACCEPT) {
					return ret;
				}

				skb_push(skb, ETH_HLEN);
				skb_reset_mac_header(skb);
				skb->dev = outdev;
				dev_queue_xmit(skb);
				return NF_STOLEN;
			}
		}
	}
#else
	if (bridge) {
		skb->network_header -= PPPOE_SES_HLEN;
		skb->protocol = __constant_htons(ETH_P_PPP_SES);
		skb_push(skb, PPPOE_SES_HLEN);
	}
#endif
	return ret;

	/*
	 * Note: IPv6 main hook
	 */
__hook_ipv6_main:

#ifdef CONFIG_NETFILTER_INGRESS
	if (stage == NATFLOW_PATH_CT6) {
		ret = natflow_ingress_track(skb, AF_INET6, path_magic, action);
		if (ret != NF_ACCEPT) {
			goto out6;
		}
	}
#endif
	if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST)
		goto out6;

	iph = (void *)ipv6_hdr(skb);
	if (IPV6H->nexthdr != IPPROTO_TCP && IPV6H->nexthdr != IPPROTO_UDP) {
		goto out6;
	}
	l4 = (void *)iph + sizeof(struct ipv6hdr);
	if (ipv6_addr_is_multicast(&IPV6H->daddr)) {
		goto out6;
	}

	ct = nf_ct_get(skb, &ctinfo);
	if (NULL == ct) {
		goto out6;
	}
	if (IPV6H->nexthdr == IPPROTO_TCP && (TCPH(l4)->fin || TCPH(l4)->rst)) {
		goto out6;
	}

	nf = natflow_session_in(ct);
	if (NULL == nf) {
		goto out6;
	}

	dir = CTINFO2DIR(ctinfo);
#ifdef CONFIG_NETFILTER_INGRESS
	natflow_fastnat_prepare_learn(nf, dir, action);
#endif
	natflow_session_learn(skb, ct, nf, dir);
	if (!nf_ct_is_confirmed(ct)) {
		goto out6;
	}

	if ((ct->status & IPS_NATFLOW_FF_STOP) || (nf->status & NF_FF_BUSY_USE)) {
		goto out6;
	}
	if (IPV6H->nexthdr == IPPROTO_TCP && ct->proto.tcp.state != TCP_CONNTRACK_ESTABLISHED) {
		goto out6;
	}

	if (!(nf->status & NF_FF_REPLY_OK) || !(nf->status & NF_FF_ORIGINAL_OK)) {
		switch (IPV6H->nexthdr) {
		case IPPROTO_TCP:
			NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT6 ": dir=%d reply:%d original:%d, dev=%s\n", DEBUG_TCP_ARG6(iph, l4), dir,
			              !!(nf->status & NF_FF_REPLY_OK), !!(nf->status & NF_FF_ORIGINAL_OK), skb->dev->name);
			break;
		case IPPROTO_UDP:
			NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT6 ": dir=%d reply:%d original:%d, dev=%s\n", DEBUG_UDP_ARG6(iph, l4), dir,
			              !!(nf->status & NF_FF_REPLY_OK), !!(nf->status & NF_FF_ORIGINAL_OK), skb->dev->name);
			break;
		}
		goto out6;
	}
	if (nf->magic != path_magic) {
		goto out6;
	}
	acct = nf_conn_acct_find(ct);
	if (acct) {
		struct nf_conn_counter *counter = acct->counter;
		int packets = atomic64_read(&counter[0].packets) + atomic64_read(&counter[1].packets);
		if (delay_pkts && packets <= delay_pkts) {
			goto out6;
		}
		/* skip 1/256 packets to slow path */
		if (packets % 256 == 63) {
			goto out6;
		}
	}

	if (!(nf->status & NF_FF_TOKEN_CTRL)) {
		if (ifname_group_type != FASTNAT_FOR_ALL && !simple_test_and_set_bit(NF_FF_IFNAME_MATCH_BIT, &nf->status)) {
			if (
			    (ifname_group_type == FASTNAT_IFNAME_GROUP_ONLY &&
			     !(nf->rroute[NF_FF_DIR_ORIGINAL].ifname_group == 1 &&
			       nf->rroute[NF_FF_DIR_REPLY].ifname_group == 1))
			    ||
			    (ifname_group_type == FASTNAT_IFNAME_GROUP_BYPASS &&
			     (nf->rroute[NF_FF_DIR_ORIGINAL].ifname_group == 1 &&
			      nf->rroute[NF_FF_DIR_REPLY].ifname_group == 1))
			) {
				/* ifname not matched, skip fastnat for this conn */
				struct nf_conn_help *help = nfct_help(ct);
				if (help && !help->helper) {
					/* this conn do not need helper, clear it for nss */
					ct->ext->offset[NF_CT_EXT_HELPER] = 0;
				}

				switch (IPV6H->nexthdr) {
				case IPPROTO_TCP:
					NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT6 ": ifname filter orig dev=%s(vlan:%d) reply dev=%s(vlan:%d) not matched\n",
					             DEBUG_TCP_ARG6(iph, l4),
					             nf->rroute[NF_FF_DIR_ORIGINAL].outdev->name,
					             nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present ? (int)nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci : -1,
					             nf->rroute[NF_FF_DIR_REPLY].outdev->name,
					             nf->rroute[NF_FF_DIR_REPLY].vlan_present ? (int)nf->rroute[NF_FF_DIR_REPLY].vlan_tci : -1);
					break;
				case IPPROTO_UDP:
					NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT6 ": ifname filter orig dev=%s(vlan:%d) reply dev=%s(vlan:%d) not matched\n",
					             DEBUG_UDP_ARG6(iph, l4),
					             nf->rroute[NF_FF_DIR_ORIGINAL].outdev->name,
					             nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present ? (int)nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci : -1,
					             nf->rroute[NF_FF_DIR_REPLY].outdev->name,
					             nf->rroute[NF_FF_DIR_REPLY].vlan_present ? (int)nf->rroute[NF_FF_DIR_REPLY].vlan_tci : -1);
					break;
				}
				set_bit(IPS_NATFLOW_FF_STOP_BIT, &ct->status);
				goto out6;
			}

			simple_set_bit(NF_FF_FORCE_FASTNAT_BIT, &nf->status);
		}

		if (go_slowpath_if_no_qos && !(nf->status & NF_FF_FORCE_FASTNAT)) {
			struct nf_conn_help *help = nfct_help(ct);
			if (help && !help->helper) {
				/* this conn do not need helper, clear it for nss */
				ct->ext->offset[NF_CT_EXT_HELPER] = 0;
			}
			set_bit(IPS_NATFLOW_FF_STOP_BIT, &ct->status);
			goto out6;
		}
	}

	/* skip for defrag-skb or large packets */
	if (skb_is_nonlinear(skb) || ntohs(IPV6H->payload_len) + sizeof(struct ipv6hdr) > 1500 - ingress_pad_len) {
		if (IPV6H->nexthdr == IPPROTO_UDP || !skb_is_gso(skb))
			goto out6;
	}

	if (!simple_test_bit(NF_FF_BRIDGE_BIT, &nf->status)) {
		if (skb->len > nf->rroute[dir].mtu && !skb_is_gso(skb)) {
			switch (IPV6H->nexthdr) {
			case IPPROTO_TCP:
				NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT6 ": pmtu=%u len=%u\n",
				              DEBUG_TCP_ARG6(iph, l4), nf->rroute[dir].mtu, skb->len);
				break;
			case IPPROTO_UDP:
				NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT6 ": pmtu=%u len=%u\n",
				              DEBUG_UDP_ARG6(iph, l4), nf->rroute[dir].mtu, skb->len);
				break;
			}
			goto out6;
		}

		if (IPV6H->hop_limit <= 1) {
			return NF_DROP;
		}
	}

	{
		unsigned int hdr_len = sizeof(struct ipv6hdr) +
		                       (IPV6H->nexthdr == IPPROTO_TCP ? sizeof(struct tcphdr) : sizeof(struct udphdr));
		if (!pskb_may_pull(skb, hdr_len) || skb_try_make_writable(skb, hdr_len)) {
			return NF_DROP;
		}
		if (!simple_test_bit(NF_FF_BRIDGE_BIT, &nf->status) && skb_is_gso(skb) &&
		        unlikely(skb_shinfo(skb)->gso_size > nf->rroute[dir].mtu - sizeof(struct ipv6hdr) - sizeof(struct tcphdr))) {
			if (skb_cloned(skb) && pskb_expand_head(skb, 0, 0, GFP_ATOMIC))
				return NF_DROP;
			skb_shinfo(skb)->gso_size = nf->rroute[dir].mtu - sizeof(struct ipv6hdr) - sizeof(struct tcphdr);
		}
		iph = (void *)ipv6_hdr(skb);
		l4 = (void *)iph + sizeof(struct ipv6hdr);
	}

	if (!simple_test_bit(NF_FF_BRIDGE_BIT, &nf->status)) {
		IPV6H->hop_limit--;
	}

	do {
		natflow_fakeuser_t *user;
		struct fakeuser_data_t *fud;
		user = natflow_user_get(ct);
		if (NULL == user) {
			break;
		}
		if (memcmp(&user->tuplehash[IP_CT_DIR_ORIGINAL].tuple.src.u3, &ct->tuplehash[dir].tuple.src.u3, sizeof(union nf_inet_addr)) != 0) {
			d = 0;
		} else {
			d = 1;
		}

		natflow_user_sync_token_ctrl(nf, user);
		fud = natflow_fakeuser_data(user);
		if (d == 0) {
			if (rx_token_ctrl(skb, fud, nf, &qos_stamp) < 0)
				return NF_DROP;
		} else if (tx_token_ctrl(skb, fud, nf, &qos_stamp) < 0) {
			return NF_DROP;
		}
		natflow_speed_add(&fud->speed[d], jiffies, skb->len, 1);

		acct = nf_conn_acct_find(user);
		if (acct) {
			struct nf_conn_counter *counter = acct->counter;
			atomic64_inc(&counter[d].packets);
			atomic64_add(skb->len, &counter[d].bytes);
		}
		natflow_user_keepalive(user);
	} while (0);

	if ((ct->status & IPS_DST_NAT)) {
		if (dir == NF_FF_DIR_ORIGINAL) {
			//do DNAT
			if (natflow_do_dnat6(skb, ct, dir) != 0) {
				return NF_DROP;
			}
		} else {
			//do SNAT
			if (natflow_do_snat6(skb, ct, dir) != 0) {
				return NF_DROP;
			}
		}
	}

	if ((ct->status & IPS_SRC_NAT)) {
		if (dir == NF_FF_DIR_ORIGINAL) {
			//do SNAT
			if (natflow_do_snat6(skb, ct, dir) != 0) {
				return NF_DROP;
			}
		} else {
			//do DNAT
			if (natflow_do_dnat6(skb, ct, dir) != 0) {
				return NF_DROP;
			}
		}
	}

	/* XXX I just confirm it first  */
	ret = nf_conntrack_confirm(skb);
	if (ret != NF_ACCEPT) {
		goto out6;
	}

#ifdef CONFIG_NETFILTER_INGRESS
	if (natflow_fastnat_may_publish(nf)) {
		for (d = 0; d < NF_FF_DIR_MAX; d++) {
			if (d == NF_FF_DIR_ORIGINAL) {
				if (!(nf->status & NF_FF_ORIGINAL_CHECK) && !simple_test_and_set_bit(NF_FF_ORIGINAL_CHECK_BIT, &nf->status)) {
fastnat_check6:
					do {
						struct in6_addr saddr = ct->tuplehash[d].tuple.src.u3.in6;
						struct in6_addr daddr = ct->tuplehash[d].tuple.dst.u3.in6;
						__be16 source = ct->tuplehash[d].tuple.src.u.all;
						__be16 dest = ct->tuplehash[d].tuple.dst.u.all;
						__be16 protonum = ct->tuplehash[d].tuple.dst.protonum;
						u32 hash = natflow_hash_v6(saddr.s6_addr32, daddr.s6_addr32, source, dest);
						natflow_fastnat_node_t *nfn;
						int slot_ret = natflow_fastnat_publish(ct, nf, d, path_magic, &hash);

						if (unlikely(slot_ret)) {
							natflow_fastnat_slot_failed(nf, d, slot_ret);
							if (slot_ret == -EAGAIN)
								break;
							switch (IPV6H->nexthdr) {
							case IPPROTO_TCP:
								NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT6 ": dir=%d skip hash=%d\n", DEBUG_TCP_ARG6(iph, l4), d, hash);
								break;
							case IPPROTO_UDP:
								NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT6 ": dir=%d skip hash=%d\n", DEBUG_UDP_ARG6(iph, l4), d, hash);
								break;
							}
							break;
						}
						nfn = &natflow_fast_nat_table[hash];
						switch (IPV6H->nexthdr) {
						case IPPROTO_TCP:
							NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT6 ": dir=%d use hash=%d outdev=%s(vlan:%d pppoe=%d)\n",
							             DEBUG_TCP_ARG6(iph, l4), d, hash, nfn->outdev->name,
							             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
							             (nfn->flags & FASTNAT_PPPOE_FLAG) ? (int)ntohs(nfn->pppoe_sid) : -1);
							break;
						case IPPROTO_UDP:
							NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT6 ": dir=%d use hash=%d outdev=%s(vlan:%d pppoe=%d)\n",
							             DEBUG_UDP_ARG6(iph, l4), d, hash, nfn->outdev->name,
							             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
							             (nfn->flags & FASTNAT_PPPOE_FLAG) ? (int)ntohs(nfn->pppoe_sid) : -1);
							break;
						}

						if ((nf->status & NF_FF_ORIGINAL_CHECK) && (nf->status & NF_FF_REPLY_CHECK)) {
							if (nfn->magic == path_magic && ulongmindiff(jiffies, nfn->jiffies) < NATFLOW_FF_TIMEOUT_LOW &&
							        (natflow_fastnat_match6(nfn, &saddr, &daddr, source, dest, NFN_PROTO_ENC(protonum)))) {
								natflow_fastnat_node_t *nfn_i;
								saddr = ct->tuplehash[!d].tuple.src.u3.in6;
								daddr = ct->tuplehash[!d].tuple.dst.u3.in6;
								source = ct->tuplehash[!d].tuple.src.u.all;
								dest = ct->tuplehash[!d].tuple.dst.u.all;
								protonum = ct->tuplehash[!d].tuple.dst.protonum;
								hash = natflow_hash_v6(saddr.s6_addr32, daddr.s6_addr32, source, dest);
								nfn_i = &natflow_fast_nat_table[hash];

								if (!natflow_fastnat_match6(nfn_i, &saddr, &daddr, source, dest, NFN_PROTO_ENC(protonum))) {
									hash += 1;
									nfn_i = &natflow_fast_nat_table[hash];
								}
#if NATFLOW_FASTNAT_TABLE_WAYS >= 4
								if (!natflow_fastnat_match6(nfn_i, &saddr, &daddr, source, dest, NFN_PROTO_ENC(protonum))) {
									hash += 1;
									nfn_i = &natflow_fast_nat_table[hash];
								}
								if (!natflow_fastnat_match6(nfn_i, &saddr, &daddr, source, dest, NFN_PROTO_ENC(protonum))) {
									hash += 1;
									nfn_i = &natflow_fast_nat_table[hash];
								}
#endif
								if (nfn_i->magic == path_magic && ulongmindiff(jiffies, nfn_i->jiffies) < NATFLOW_FF_TIMEOUT_LOW &&
								        (natflow_fastnat_match6(nfn_i, &saddr, &daddr, source, dest, NFN_PROTO_ENC(protonum)))) {
									nfn_i->jiffies = jiffies;
									nfn_i->keepalive_jiffies = jiffies;
									if (ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple.dst.protonum == IPPROTO_TCP) {
										ct->proto.tcp.seen[0].flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
										ct->proto.tcp.seen[1].flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
									}
									/* Keep nfn on the original tuple and nfn_i on the reply. */
									if (d != NF_FF_DIR_ORIGINAL)
										swap(nfn, nfn_i);
#if NATFLOW_HAVE_HW_OFFLOAD
									if (hwnat && (action == NATFLOW_FF_TRY_OFFLOAD || IPV6H->nexthdr == IPPROTO_UDP) &&
									        !(ct->status & (IPS_DST_NAT | IPS_SRC_NAT))) {
										/* hwnat enabled */
										struct net_device *orig_dev = get_vlan_real_dev(nf->rroute[NF_FF_DIR_ORIGINAL].outdev);
										struct net_device *reply_dev = get_vlan_real_dev(nf->rroute[NF_FF_DIR_REPLY].outdev);
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH) && !defined(CONFIG_HWNAT_EXTDEV_DISABLED)
										__be16 orig_vid = get_vlan_vid(nf->rroute[NF_FF_DIR_ORIGINAL].outdev);
										__be16 reply_vid = get_vlan_vid(nf->rroute[NF_FF_DIR_REPLY].outdev);
#endif
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD /* no dsa support before kernel 5.4 in openwrt */
										/* hwnat ready to go */
										u16 orig_dsa_port = 0xffff;
										u16 reply_dsa_port = 0xffff;
										if (!orig_dev->netdev_ops->ndo_flow_offload && orig_dev->netdev_ops->ndo_flow_offload_check) {
											flow_offload_hw_path_t orig = {
												.dev = orig_dev,
												.flags = FLOW_OFFLOAD_PATH_ETHERNET,
											};
											orig_dev->netdev_ops->ndo_flow_offload_check(&orig);
											if (orig.dev != orig_dev) {
												orig_dev = orig.dev;
												orig_dsa_port = orig.dsa_port;
											}
											if ((orig.flags & FLOW_OFFLOAD_PATH_DSA))
												simple_set_bit(NF_FF_ORIGINAL_DSA_BIT, &nf->status);
										}
										if (!reply_dev->netdev_ops->ndo_flow_offload && reply_dev->netdev_ops->ndo_flow_offload_check) {
											flow_offload_hw_path_t reply = {
												.dev = reply_dev,
												.flags = FLOW_OFFLOAD_PATH_ETHERNET,
											};
											reply_dev->netdev_ops->ndo_flow_offload_check(&reply);
											if (reply.dev != reply_dev) {
												reply_dev = reply.dev;
												reply_dsa_port = reply.dsa_port;
											}
											if ((reply.flags & FLOW_OFFLOAD_PATH_DSA))
												simple_set_bit(NF_FF_REPLY_DSA_BIT, &nf->status);
										}
#endif
										simple_set_bit(NF_FF_ORIGINAL_OFFLOAD_BIT, &nf->status);
										simple_set_bit(NF_FF_REPLY_OFFLOAD_BIT, &nf->status);

										if (orig_dev->netdev_ops->ndo_flow_offload) {
											/* Note: orig_dev has the offload API */
											if (orig_dev == reply_dev || reply_dev->netdev_ops->ndo_flow_offload) {
												/* Note: both orig_dev and reply_dev have the offload API */
												struct natflow_offload *natflow = natflow_offload_alloc(ct, nf);
												flow_offload_hw_path_t orig = {
													.dev = orig_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = orig_dsa_port,
#endif
												};
												flow_offload_hw_path_t reply = {
													.dev = reply_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = reply_dsa_port,
#endif
												};
												if ((nfn->flags & FASTNAT_BRIDGE_FWD)) {
													orig.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
													reply.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
												}
												memcpy(orig.eth_src, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_source, ETH_ALEN);
												memcpy(orig.eth_dest, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_dest, ETH_ALEN);
												memcpy(reply.eth_src, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_source, ETH_ALEN);
												memcpy(reply.eth_dest, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_dest, ETH_ALEN);

												if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
													orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
													orig.vlan_proto =
													    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
												}
												if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto =
													    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
												}

												if (nf->rroute[NF_FF_DIR_ORIGINAL].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													orig.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													orig.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head + ETH_HLEN)->sid);
												}
												if (nf->rroute[NF_FF_DIR_REPLY].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													reply.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													reply.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_REPLY].l2_head + ETH_HLEN)->sid);
												}
												if (orig_dev->netdev_ops->ndo_flow_offload(
												            FLOW_OFFLOAD_ADD, &natflow->flow, &reply, &orig) == 0) {
													NATFLOW_INFO("(PCO) set hwnat offload1 for dir%d orig=[%s(vlan:%d pppoe:%d)"
													             " [%pI6c]:%u->[%pI6c]:%u] reply=[%s(vlan:%d pppoe:%d)"
													             " [%pI6c]:%u->[%pI6c]:%u]\n",
													             dir, nfn_i->outdev->name,
													             nfn_i->vlan_present ? (int)nfn_i->vlan_tci : -1,
													             (nfn_i->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn_i->pppoe_sid) : -1,
													             nfn->saddr6, ntohs(nfn->source), nfn->daddr6, ntohs(nfn->dest),
													             nfn->outdev->name,
													             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
													             (nfn->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn->pppoe_sid) : -1,
													             nfn_i->saddr6, ntohs(nfn_i->source),
													             nfn_i->daddr6, ntohs(nfn_i->dest));
												} else {
													natflow_fastnat_defer(nf);
													switch (IPV6H->nexthdr) {
													case IPPROTO_TCP:
														NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT6
														             ": failed to set hwnat offload1 for dir%d\n",
														             DEBUG_TCP_ARG6(iph, l4), dir);
														break;
													case IPPROTO_UDP:
														NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT6
														             ": failed to set hwnat offload1 for dir%d\n",
														             DEBUG_UDP_ARG6(iph, l4), dir);
														break;
													}
												}
												/* end: both orig_dev and reply_dev has offload api */
											}
#if !defined(CONFIG_HWNAT_EXTDEV_DISABLED)
											else
											{
												/* Note: only orig_dev has the offload API */
												struct natflow_offload *natflow = natflow_offload_alloc(ct, nf);
												flow_offload_hw_path_t orig = {
													.dev = orig_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = orig_dsa_port,
#endif
												};
												flow_offload_hw_path_t reply = {
													.dev = reply_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET
#if defined(CONFIG_NET_MEDIATEK_SOC_WED) || defined(NATFLOW_OFFLOAD_AIROHA_NPU)
													| (hwnat_wed_disabled * FLOW_OFFLOAD_PATH_WED_DIS)
#else
													| FLOW_OFFLOAD_PATH_WED_DIS
#endif
													,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = reply_dsa_port,
#endif
												};
												/* no vlan for ext dev */
												reply_dev = nf->rroute[NF_FF_DIR_REPLY].outdev;
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
												if (hwnat_wed_disabled) {
													reply_vid = (natflow->flow.timeout) & 0xffff;
												}
#endif
												if ((nfn->flags & FASTNAT_BRIDGE_FWD)) {
													orig.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
													reply.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
												}
												memcpy(orig.eth_src, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_source, ETH_ALEN);
												memcpy(orig.eth_dest, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_dest, ETH_ALEN);
												memcpy(reply.eth_src, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_source, ETH_ALEN);
												memcpy(reply.eth_dest, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_dest, ETH_ALEN);
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
												if (hwnat_wed_disabled) {
													if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
														orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
														orig.vlan_proto =
														    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
														    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
														orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
													}
													/* must set reply_vid */
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto = htons(ETH_P_8021Q);
													reply.vlan_id = reply_vid;
												} else {
#endif
													if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
														orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
														orig.vlan_proto =
														    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
														    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
														orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
													}
													if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
														reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
														reply.vlan_proto =
														    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
														    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
														reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
													}
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
												}
#endif
												if (nf->rroute[NF_FF_DIR_ORIGINAL].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													orig.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													orig.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head + ETH_HLEN)->sid);
												}
												if (nf->rroute[NF_FF_DIR_REPLY].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													reply.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													reply.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_REPLY].l2_head + ETH_HLEN)->sid);
												}
												if (orig_dev->netdev_ops->ndo_flow_offload(
												            FLOW_OFFLOAD_ADD, &natflow->flow, &reply, &orig) == 0) {
													NATFLOW_INFO("(PCO) set hwnat offload2 for dir%d orig=[%s(vlan:%d pppoe:%d)"
													             " [%pI6c]:%u->[%pI6c]:%u] reply=[%s(vlan:%d pppoe:%d)"
													             " [%pI6c]:%u->[%pI6c]:%u]\n",
													             dir, nfn_i->outdev->name,
													             nfn_i->vlan_present ? (int)nfn_i->vlan_tci : -1,
													             (nfn_i->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn_i->pppoe_sid) : -1,
													             nfn->saddr6, ntohs(nfn->source), nfn->daddr6, ntohs(nfn->dest),
													             nfn->outdev->name,
													             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
													             (nfn->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn->pppoe_sid) : -1,
													             nfn_i->saddr6, ntohs(nfn_i->source),
													             nfn_i->daddr6, ntohs(nfn_i->dest));
													if (nf->rroute[NF_FF_DIR_REPLY].outdev == nfn->outdev) {
														WRITE_ONCE(nfn_i->hw_offloaded, 1);
													} else {
														WRITE_ONCE(nfn->hw_offloaded, 1);
													}
												} else {
													natflow_fastnat_defer(nf);
													switch (IPV6H->nexthdr) {
													case IPPROTO_TCP:
														NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT6
														             ": failed to set hwnat offload2 for dir%d\n",
														             DEBUG_TCP_ARG6(iph, l4), dir);
														break;
													case IPPROTO_UDP:
														NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT6
														             ": failed to set hwnat offload2 for dir%d\n",
														             DEBUG_UDP_ARG6(iph, l4), dir);
														break;
													}
												}
												/* end: only orig_dev has the offload API */
											}
											/* end: orig_dev has offload api */
										} else if (reply_dev->netdev_ops->ndo_flow_offload) {
											/* Note: only reply_dev has the offload API */
											struct natflow_offload *natflow = natflow_offload_alloc(ct, nf);
											flow_offload_hw_path_t orig = {
												.dev = orig_dev,
												.flags = FLOW_OFFLOAD_PATH_ETHERNET
#if defined(CONFIG_NET_MEDIATEK_SOC_WED) || defined(NATFLOW_OFFLOAD_AIROHA_NPU)
												| (hwnat_wed_disabled * FLOW_OFFLOAD_PATH_WED_DIS)
#else
												| FLOW_OFFLOAD_PATH_WED_DIS
#endif
												,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
												.dsa_port = orig_dsa_port,
#endif
											};
											flow_offload_hw_path_t reply = {
												.dev = reply_dev,
												.flags = FLOW_OFFLOAD_PATH_ETHERNET,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
												.dsa_port = reply_dsa_port,
#endif
											};
											/* no vlan for ext dev */
											orig_dev = nf->rroute[NF_FF_DIR_ORIGINAL].outdev;
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
											if (hwnat_wed_disabled) {
												orig_vid = (natflow->flow.timeout >> 16) & 0xffff;
											}
#endif
											if ((nfn->flags & FASTNAT_BRIDGE_FWD)) {
												orig.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
												reply.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
											}
											memcpy(orig.eth_src, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_source, ETH_ALEN);
											memcpy(orig.eth_dest, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_dest, ETH_ALEN);
											memcpy(reply.eth_src, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_source, ETH_ALEN);
											memcpy(reply.eth_dest, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_dest, ETH_ALEN);
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
											if (hwnat_wed_disabled) {
												if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto =
													    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
												}
												/* must set orig_vid */
												orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
												orig.vlan_proto = htons(ETH_P_8021Q);
												orig.vlan_id = orig_vid;
											} else {
#endif
												if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
													orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
													orig.vlan_proto =
													    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
												}
												if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto =
													    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
												}
#if defined(CONFIG_HWNAT_EXTDEV_USE_VLAN_HASH)
											}
#endif
											if (nf->rroute[NF_FF_DIR_ORIGINAL].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
												orig.flags |= FLOW_OFFLOAD_PATH_PPPOE;
												orig.pppoe_sid =
												    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head + ETH_HLEN)->sid);
											}
											if (nf->rroute[NF_FF_DIR_REPLY].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
												reply.flags |= FLOW_OFFLOAD_PATH_PPPOE;
												reply.pppoe_sid =
												    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_REPLY].l2_head + ETH_HLEN)->sid);
											}
											if (reply_dev->netdev_ops->ndo_flow_offload(
											            FLOW_OFFLOAD_ADD, &natflow->flow, &reply, &orig) == 0) {
												NATFLOW_INFO("(PCO) set hwnat offload3 for dir%d orig=[%s(vlan:%d pppoe:%d)"
												             " [%pI6c]:%u->[%pI6c]:%u] reply=[%s(vlan:%d pppoe:%d)"
												             " [%pI6c]:%u->[%pI6c]:%u]\n",
												             dir, nfn_i->outdev->name,
												             nfn_i->vlan_present ? (int)nfn_i->vlan_tci : -1,
												             (nfn_i->flags & FASTNAT_PPPOE_FLAG) ?
												             (int)ntohs(nfn_i->pppoe_sid) : -1,
												             nfn->saddr6, ntohs(nfn->source), nfn->daddr6, ntohs(nfn->dest),
												             nfn->outdev->name,
												             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
												             (nfn->flags & FASTNAT_PPPOE_FLAG) ?
												             (int)ntohs(nfn->pppoe_sid) : -1,
												             nfn_i->saddr6, ntohs(nfn_i->source),
												             nfn_i->daddr6, ntohs(nfn_i->dest));
												if (nf->rroute[NF_FF_DIR_ORIGINAL].outdev == nfn->outdev) {
													WRITE_ONCE(nfn_i->hw_offloaded, 1);
												} else {
													WRITE_ONCE(nfn->hw_offloaded, 1);
												}
											} else {
												natflow_fastnat_defer(nf);
												switch (IPV6H->nexthdr) {
												case IPPROTO_TCP:
													NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT6
													             ": failed to set hwnat offload3 for dir%d\n",
													             DEBUG_TCP_ARG6(iph, l4), dir);
													break;
												case IPPROTO_UDP:
													NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT6
													             ": failed to set hwnat offload3 for dir%d\n",
													             DEBUG_UDP_ARG6(iph, l4), dir);
													break;
												}
											}
											/* end: only reply_dev has offload api */
										} else {
#endif /* !defined(CONFIG_HWNAT_EXTDEV_DISABLED) */
											/* Note: neither orig_dev nor reply_dev has the offload API */
											if (flow_offload_add_extdev &&
											        (orig_dev->netdev_ops->ndo_fill_forward_path ||
											         reply_dev->netdev_ops->ndo_fill_forward_path)) {
												struct natflow_offload *natflow = natflow_offload_alloc(ct, nf);
												flow_offload_hw_path_t orig = {
													.dev = orig_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET
#if defined(CONFIG_NET_MEDIATEK_SOC_WED) || defined(NATFLOW_OFFLOAD_AIROHA_NPU)
													| (hwnat_wed_disabled * FLOW_OFFLOAD_PATH_WED_DIS)
#else
													| FLOW_OFFLOAD_PATH_WED_DIS
#endif
													,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = orig_dsa_port,
#endif
												};
												flow_offload_hw_path_t reply = {
													.dev = reply_dev,
													.flags = FLOW_OFFLOAD_PATH_ETHERNET
#if defined(CONFIG_NET_MEDIATEK_SOC_WED) || defined(NATFLOW_OFFLOAD_AIROHA_NPU)
													| (hwnat_wed_disabled * FLOW_OFFLOAD_PATH_WED_DIS)
#else
													| FLOW_OFFLOAD_PATH_WED_DIS
#endif
													,
#if NATFLOW_HAVE_OPENWRT_DSA_FLOW_OFFLOAD
													.dsa_port = reply_dsa_port,
#endif
												};
												if ((nfn->flags & FASTNAT_BRIDGE_FWD)) {
													orig.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
													reply.flags |= FLOW_OFFLOAD_PATH_BRIDGE;
												}
												memcpy(orig.eth_src, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_source, ETH_ALEN);
												memcpy(orig.eth_dest, ETH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head)->h_dest, ETH_ALEN);
												memcpy(reply.eth_src, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_source, ETH_ALEN);
												memcpy(reply.eth_dest, ETH(nf->rroute[NF_FF_DIR_REPLY].l2_head)->h_dest, ETH_ALEN);

												if (nf->rroute[NF_FF_DIR_ORIGINAL].vlan_present) {
													orig.flags |= FLOW_OFFLOAD_PATH_VLAN;
													orig.vlan_proto =
													    nf->rroute[NF_FF_DIR_ORIGINAL].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													orig.vlan_id = nf->rroute[NF_FF_DIR_ORIGINAL].vlan_tci;
												}
												if (nf->rroute[NF_FF_DIR_REPLY].vlan_present) {
													reply.flags |= FLOW_OFFLOAD_PATH_VLAN;
													reply.vlan_proto =
													    nf->rroute[NF_FF_DIR_REPLY].vlan_proto == FF_ETH_P_8021Q ?
													    htons(ETH_P_8021Q) : htons(ETH_P_8021AD);
													reply.vlan_id = nf->rroute[NF_FF_DIR_REPLY].vlan_tci;
												}

												if (nf->rroute[NF_FF_DIR_ORIGINAL].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													orig.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													orig.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_ORIGINAL].l2_head + ETH_HLEN)->sid);
												}
												if (nf->rroute[NF_FF_DIR_REPLY].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
													reply.flags |= FLOW_OFFLOAD_PATH_PPPOE;
													reply.pppoe_sid =
													    ntohs(PPPOEH(nf->rroute[NF_FF_DIR_REPLY].l2_head + ETH_HLEN)->sid);
												}
												if (flow_offload_add_extdev && flow_offload_add_extdev(
												            FLOW_OFFLOAD_ADD, &natflow->flow, &reply, &orig) == 0) {
													NATFLOW_INFO("(PCO) set hwnat offload4 for dir%d orig=[%s(vlan:%d pppoe:%d)"
													             " [%pI6c]:%u->[%pI6c]:%u] reply=[%s(vlan:%d pppoe:%d)"
													             " [%pI6c]:%u->[%pI6c]:%u]\n",
													             dir, nfn_i->outdev->name,
													             nfn_i->vlan_present ? (int)nfn_i->vlan_tci : -1,
													             (nfn_i->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn_i->pppoe_sid) : -1,
													             nfn->saddr6, ntohs(nfn->source), nfn->daddr6, ntohs(nfn->dest),
													             nfn->outdev->name,
													             nfn->vlan_present ? (int)nfn->vlan_tci : -1,
													             (nfn->flags & FASTNAT_PPPOE_FLAG) ?
													             (int)ntohs(nfn->pppoe_sid) : -1,
													             nfn_i->saddr6, ntohs(nfn_i->source),
													             nfn_i->daddr6, ntohs(nfn_i->dest));
													WRITE_ONCE(nfn_i->hw_offloaded, 1);
													WRITE_ONCE(nfn->hw_offloaded, 1);
												} else {
													natflow_fastnat_defer(nf);
													switch (IPV6H->nexthdr) {
													case IPPROTO_TCP:
														NATFLOW_INFO("(PCO)" DEBUG_TCP_FMT6
														             ": failed to set hwnat offload4 for dir%d\n",
														             DEBUG_TCP_ARG6(iph, l4), dir);
														break;
													case IPPROTO_UDP:
														NATFLOW_INFO("(PCO)" DEBUG_UDP_FMT6
														             ": failed to set hwnat offload4 for dir%d\n",
														             DEBUG_UDP_ARG6(iph, l4), dir);
														break;
													}
												}
											}
											/* end: neither orig_dev nor reply_dev has offload api */
										}
									} else {
										/* hwnat is not enabled */
									}
#endif
								} else {
									/* The peer CHECK can outlive its slot. Retry without backoff. */
									natflow_fastnat_slot_failed(nf, !d, -EAGAIN);
								}
							} else {
								/* nfn is not ready */
							}
						} else {
							/* either NF_FF_ORIGINAL_CHECK or NF_FF_REPLY_CHECK is not ready */
						}
					} while (0);
				}
			} else {
				if (!(nf->status & NF_FF_REPLY_CHECK) && !simple_test_and_set_bit(NF_FF_REPLY_CHECK_BIT, &nf->status)) {
					goto fastnat_check6;
				}
			}
		} /* for (d = 0; d < NF_FF_DIR_MAX; d++) */
	}
#endif

	if (skb_is_gso(skb)) {
		skb = natflow_prepare_gso(skb, nf->rroute[dir].outdev, NULL,
		                          IPV6H->nexthdr == IPPROTO_TCP && nf->rroute[dir].l2_head_len == ETH_HLEN,
		                          nf->rroute[dir].vlan_present, AF_INET6);
		if (IS_ERR(skb))
			return NF_DROP;
	}

	do {
		struct sk_buff *next = skb->next;
		if (nf->rroute[dir].l2_head_len > skb_headroom(skb) && pskb_expand_head(skb, nf->rroute[dir].l2_head_len, skb_tailroom(skb), GFP_ATOMIC)) {
			kfree_skb_list(skb);
			return NF_STOLEN;
		}
#ifdef CONFIG_NETFILTER_INGRESS
		/* This slow-fast/sample packet was not in nfn->flow_bytes. */
		natflow_ppp_account(nf, dir, skb->len, 1, path_magic,
		                    skb->dev->type == ARPHRD_PPP ? skb->dev->ifindex : 0);
#endif
		skb_push(skb, nf->rroute[dir].l2_head_len);
		skb_reset_mac_header(skb);
		memcpy(skb_mac_header(skb), nf->rroute[dir].l2_head, nf->rroute[dir].l2_head_len);
		skb->dev = nf->rroute[dir].outdev;
		if (nf->rroute[dir].l2_head_len == 0 && skb->dev->type == ARPHRD_ETHER) {
			skb_push(skb, ETH_HLEN);
			skb->mac_len = ETH_HLEN;
			skb_reset_mac_header(skb);
			eth_hdr(skb)->h_proto = __constant_htons(ETH_P_IPV6);
		}
		if ((nf->status & NF_FF_TOKEN_CTRL)) { /* for tc working on bridge interface */
			struct net_device *upper = netdev_master_upper_dev_get_rcu(skb->dev);
			if (upper && (netif_is_bridge_master(upper) ||
			              netif_is_bond_master(upper) ||
			              netif_is_macvlan(upper))) {
				skb->dev = upper;
			}
		}
#ifdef CONFIG_NETFILTER_INGRESS
		if (nf->rroute[dir].l2_head_len == ETH_HLEN + PPPOE_SES_HLEN) {
			struct pppoe_hdr *ph = (struct pppoe_hdr *)((void *)eth_hdr(skb) + ETH_HLEN);
			ph->length = htons(ntohs(ipv6_hdr(skb)->payload_len) + sizeof(struct ipv6hdr) + 2);
			natflow_pppoe_prepare_xmit(skb);
		}
		if (nf->rroute[dir].vlan_present) {
			if (nf->rroute[dir].vlan_proto == FF_ETH_P_8021Q)
				__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021Q), nf->rroute[dir].vlan_tci);
			else if (nf->rroute[dir].vlan_proto == FF_ETH_P_8021AD)
				__vlan_hwaccel_put_tag(skb, htons(ETH_P_8021AD), nf->rroute[dir].vlan_tci);
		} else if (skb_vlan_tag_present(skb))
			__vlan_hwaccel_clear_tag(skb);
#endif
		skb->next = NULL;
		natflow_qos_xmit(skb, &qos_stamp);
		skb = next;
	} while (skb);

	return NF_STOLEN;

out6:
#ifdef CONFIG_NETFILTER_INGRESS
	if (pf == NFPROTO_NETDEV) {
		struct net_device *outdev;
		int vline_filter = 0;

		if (skb->protocol == __constant_htons(ETH_P_IPV6) && skb->dev->ifindex < VLINE_FWD_MAX_NUM && (outdev = rcu_dereference(vline_fwd_map[skb->dev->ifindex])) != NULL) {
			if (IP_SET_test_dst_netport(state, in, out, skb, "vline_filter6_dst_netport") > 0 ||
			        IP_SET_test_dst_ip(state, in, out, skb, "vline_filter6_dst") > 0 ||
			        IP_SET_test_src_ip(state, in, out, skb, "vline_filter6_src") > 0 ||
			        IP_SET_test_src_mac(state, in, out, skb, "vline_filter_src_mac") > 0) {
				vline_filter = 1;
			}
		}

		if (ingress_pad_len == PPPOE_SES_HLEN) {
			skb->protocol = cpu_to_be16(ETH_P_PPP_SES);
			skb_push_rcsum(skb, PPPOE_SES_HLEN);
			skb->network_header -= PPPOE_SES_HLEN;
		}
		if (vline_filter) {
			return ret;
		}
		/* vline forwarding */
		if (skb->dev->ifindex < VLINE_FWD_MAX_NUM && (outdev = rcu_dereference(vline_fwd_map[skb->dev->ifindex])) != NULL) {
			if (vline_fwd_family_ipv6_enabled(skb->dev) ||
			        skb->protocol == __constant_htons(ETH_P_PPP_DISC) ||
			        skb->protocol == __constant_htons(ETH_P_PPP_SES) ||
			        skb->protocol != __constant_htons(ETH_P_IPV6) /* for unknown packets */) {
				/* Note: handle relay logic */
				if ((outdev->flags & IFF_VLINE_RELAY)) {
					natflow_fakeuser_t *user;
					if (skb->protocol == __constant_htons(ETH_P_IPV6)) {
						if (vline_fwd_is_ndisc6(skb)) {
							struct ethhdr *eth;
							iph = (void *)ipv6_hdr(skb);
							l4 = (void *)iph + sizeof(struct ipv6hdr);

							user = natflow_user_find_get6((const union nf_inet_addr *)&IPV6H->daddr);
							if (user) {
								struct fakeuser_data_t *fud = natflow_fakeuser_data(user);
								if (((skb->dev->flags & IFF_VLINE_IS_LAN) && fud->vline_lan == 0) ||
								        (!(skb->dev->flags & IFF_VLINE_IS_LAN) && fud->vline_lan == 1)) {
									eth = eth_hdr(skb);
									ether_addr_copy(eth->h_dest, fud->macaddr);
									natflow_user_release_put(user);
									ret = NF_STOLEN;
								} else {
									skb = skb_copy(skb, GFP_ATOMIC);
									if (!skb) {
										natflow_user_release_put(user);
										return ret;
									}
									eth = eth_hdr(skb);
									ether_addr_copy(eth->h_dest, fud->macaddr);
									natflow_user_release_put(user);
								}
							} else {
								skb = skb_copy(skb, GFP_ATOMIC);
								if (!skb) {
									return ret;
								}
							}

							if (!pskb_may_pull(skb, skb->len) || skb_try_make_writable(skb, skb->len)) {
								/* Own either the stolen original or a private copy. */
								kfree_skb(skb);
								return ret;
							}
							iph = (void *)ipv6_hdr(skb);
							l4 = (void *)iph + sizeof(struct ipv6hdr);

							do {
								unsigned char *opt_ptr;
								unsigned int opt_off = 8; /* RS fixed header. */
								unsigned int payload_len = ntohs(IPV6H->payload_len);
								unsigned int opt_left;
								eth = eth_hdr(skb);
								user = natflow_user_in_get6((const union nf_inet_addr *)&IPV6H->saddr,
								                            eth->h_source);
								if (user) {
									struct fakeuser_data_t *fud = natflow_fakeuser_data(user);
									if ((skb->dev->flags & IFF_VLINE_IS_LAN)) {
										if (fud->vline_lan != 1) fud->vline_lan = 1;
									} else {
										if (fud->vline_lan != 0) fud->vline_lan = 0;
									}
								}
								natflow_user_release_put(user);
								ether_addr_copy(eth->h_source, outdev->dev_addr);

								if (ICMP6H(l4)->icmp6_type == NDISC_ROUTER_ADVERTISEMENT) {
									opt_off = 16;
								} else if (ICMP6H(l4)->icmp6_type == NDISC_NEIGHBOUR_SOLICITATION ||
								           ICMP6H(l4)->icmp6_type == NDISC_NEIGHBOUR_ADVERTISEMENT) {
									opt_off = 24;
								}
								if (payload_len < opt_off ||
								        payload_len > skb->len - sizeof(struct ipv6hdr))
									break;
								opt_ptr = (unsigned char *)l4 + opt_off;
								opt_left = payload_len - opt_off;

								while (opt_left >= 2) {
									u8 opt_type = opt_ptr[0];
									unsigned int opt_len = opt_ptr[1] * 8;
									if (opt_len == 0 || opt_len > opt_left)
										break;
									if ((opt_type == 1 || opt_type == 2 /* NA */) && opt_len >= 8) {
										memcpy(opt_ptr + 2, outdev->dev_addr, ETH_ALEN);
										skb->ip_summed = CHECKSUM_NONE;
										ICMP6H(l4)->icmp6_cksum = 0;
										ICMP6H(l4)->icmp6_cksum = csum_ipv6_magic(&IPV6H->saddr,
										                          &IPV6H->daddr,
										                          payload_len,
										                          IPPROTO_ICMPV6,
										                          csum_partial(l4, payload_len, 0));
										break;
									}
									opt_ptr += opt_len;
									opt_left -= opt_len;
								}
							} while (0);
							skb_push(skb, ETH_HLEN);
							skb_reset_mac_header(skb);
							skb->dev = outdev;
							dev_queue_xmit(skb);
							return ret;
						}
					}

					if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST) {
						if (!pskb_may_pull(skb, skb->len) || skb_try_make_writable(skb, skb->len)) {
							return NF_DROP;
						}
						skb = skb_copy(skb, GFP_ATOMIC);
						if (!skb) {
							return ret;
						}
						skb_push(skb, ETH_HLEN);
						skb_reset_mac_header(skb);
						skb->dev = outdev;
						do {
							struct ethhdr *eth = eth_hdr(skb);
							ether_addr_copy(eth->h_source, outdev->dev_addr);
						} while (0);
						dev_queue_xmit(skb);
						return ret;
					}

					if (skb->protocol == __constant_htons(ETH_P_IPV6)) {
						iph = (void *)ipv6_hdr(skb);
						user = natflow_user_find_get6((const union nf_inet_addr *)&IPV6H->daddr);
						if (user) {
							struct fakeuser_data_t *fud = natflow_fakeuser_data(user);
							if (((skb->dev->flags & IFF_VLINE_IS_LAN) && fud->vline_lan == 0) ||
							        (!(skb->dev->flags & IFF_VLINE_IS_LAN) && fud->vline_lan == 1)) {
								struct ethhdr *eth = eth_hdr(skb);
								ether_addr_copy(eth->h_dest, fud->macaddr);
								natflow_user_release_put(user);
							} else {
								/* Go through kernel route path. */
								natflow_user_release_put(user);
								return ret;
							}
						} else {
							/* Go through kernel route path. */
							return ret;
						}
					}

					ct = nf_ct_get(skb, &ctinfo);
					if (ct) {
						unsigned int mtu;
						dir = CTINFO2DIR(ctinfo);
						nf = natflow_session_get(ct);
						if (nf) {
							if (!(nf->status & (NF_FF_BRIDGE | NF_FF_ROUTE))) {
								simple_set_bit(NF_FF_BRIDGE_BIT, &nf->status);
							}
							if (skb_dst(skb)) {
								mtu = natflow_skb_dst_mtu(skb, true);
								if (nf->rroute[dir].mtu != mtu) {
									nf->rroute[dir].mtu = mtu;
								}
							}
						}
					}

					ret = nf_conntrack_confirm(skb);
					if (ret != NF_ACCEPT) {
						return ret;
					}

					skb_push(skb, ETH_HLEN);
					skb_reset_mac_header(skb);
					skb->dev = outdev;
					do {
						struct ethhdr *eth = eth_hdr(skb);
						ether_addr_copy(eth->h_source, outdev->dev_addr);
					} while (0);
					dev_queue_xmit(skb);
					return NF_STOLEN;
				}

				/* Note: handle vline logic */
				if (!(skb->dev->flags & IFF_NOARP) && unlikely(is_link_local_ether_addr(eth_hdr(skb)->h_dest))) {
					switch (eth_hdr(skb)->h_dest[5]) {
					case 0x01: /* IEEE MAC (Pause) */
						return ret;
					case 0x00: /* Bridge Group Address */
					case 0x0E: /* 802.1AB LLDP */
					default: /* Allow selective forwarding for most other protocols */
						if (!(outdev->flags & IFF_NOARP)) {
							skb_push(skb, ETH_HLEN);
							skb_reset_mac_header(skb);
							skb->dev = outdev;
							dev_queue_xmit(skb);
							return NF_STOLEN;
						}
					}
					return ret;
				}

				if ((skb->dev->flags & IFF_NOARP)) {
					if (!(outdev->flags & IFF_NOARP)) { /* in:IFF_NOARP --> out:!IFF_NOARP */
						if (skb->protocol == __constant_htons(ETH_P_IPV6)) {
							int dest_found = 0;
							struct ethhdr *eth;

							if (vline_fwd_prepare_noarp_to_ether6_head(skb))
								return NF_DROP;

							iph = (void *)ipv6_hdr(skb);
							eth = (void *)((unsigned char *)iph - ETH_HLEN);

							eth->h_proto = __constant_htons(ETH_P_IPV6);
							if (IPV6H->saddr.s6_addr16[0] == __constant_htons(0xfe80)
							        /* && IPV6H->saddr.s6_addr[11] == 0xff */
							        /* && IPV6H->saddr.s6_addr[12] == 0xfe -- fake EUI-64 even when it is not. */
							   ) {
								eth->h_source[0] = IPV6H->saddr.s6_addr[8] ^ 0x02;
								eth->h_source[1] = IPV6H->saddr.s6_addr[9];
								eth->h_source[2] = IPV6H->saddr.s6_addr[10];
								eth->h_source[3] = IPV6H->saddr.s6_addr[13];
								eth->h_source[4] = IPV6H->saddr.s6_addr[14];
								eth->h_source[5] = IPV6H->saddr.s6_addr[15];
							} else {
								ether_addr_copy(eth->h_source, outdev->dev_addr);
							}

							if (IPV6H->daddr.s6_addr[11] == 0xff && IPV6H->daddr.s6_addr[12] == 0xfe) {
								eth->h_dest[0] = IPV6H->daddr.s6_addr[8] ^ 0x02;
								eth->h_dest[1] = IPV6H->daddr.s6_addr[9];
								eth->h_dest[2] = IPV6H->daddr.s6_addr[10];
								eth->h_dest[3] = IPV6H->daddr.s6_addr[13];
								eth->h_dest[4] = IPV6H->daddr.s6_addr[14];
								eth->h_dest[5] = IPV6H->daddr.s6_addr[15];
								skb->pkt_type = PACKET_MULTICAST; /* fake PACKET_MULTICAST */
								dest_found = 1;
							} else if (ipv6_addr_is_multicast(&IPV6H->daddr)) {
								eth->h_dest[0] = 0x33;
								eth->h_dest[1] = 0x33;
								eth->h_dest[2] = IPV6H->daddr.s6_addr[12];
								eth->h_dest[3] = IPV6H->daddr.s6_addr[13];
								eth->h_dest[4] = IPV6H->daddr.s6_addr[14];
								eth->h_dest[5] = IPV6H->daddr.s6_addr[15];
								skb->pkt_type = PACKET_MULTICAST;
								dest_found = 1;
							}

							do {
								/* try fetch h_dest from user info */
								natflow_fakeuser_t *user;
								struct fakeuser_data_t *fud;
								user = natflow_user_find_get6((const union nf_inet_addr *)&IPV6H->daddr);
								if (user) {
									fud = natflow_fakeuser_data(user);
									ether_addr_copy(eth->h_dest, fud->macaddr);
									natflow_user_release_put(user);
								} else if (dest_found == 0) {
									return ret;
								}
							} while (0);
						}
					}
				}

				if ((outdev->flags & IFF_NOARP)) {
					do {
						/* Received Neighbor Solicitation. */
						/* Fake and reply Neighbor Advertisement for link-local address. */
						if (skb->protocol == __constant_htons(ETH_P_IPV6)) {
							unsigned char *ta;
							iph = (void *)ipv6_hdr(skb);
							l4 = (void *)iph + sizeof(struct ipv6hdr);
							if (!pskb_may_pull(skb, sizeof(struct ipv6hdr) +
							                   sizeof(struct icmp6hdr))) {
								break;
							}
							iph = (void *)ipv6_hdr(skb);
							l4 = (void *)iph + sizeof(struct ipv6hdr);
							if (IPV6H->nexthdr != IPPROTO_ICMPV6 ||
							        ICMP6H(l4)->icmp6_type != NDISC_NEIGHBOUR_SOLICITATION ||
							        ICMP6H(l4)->icmp6_code != 0 || IPV6H->hop_limit != 255 ||
							        ntohs(IPV6H->payload_len) < 24 ||
							        ntohs(IPV6H->payload_len) > skb->len - sizeof(struct ipv6hdr)) {
								break;
							}

							if (!pskb_may_pull(skb, skb->len) || skb_try_make_writable(skb, skb->len)) {
								return NF_DROP;
							}
							iph = (void *)ipv6_hdr(skb);
							l4 = (void *)iph + sizeof(struct ipv6hdr);

							if (skb->len >= sizeof(struct ipv6hdr) + 8 + 16) {
								struct ethhdr *eth;
								unsigned int na_len = sizeof(struct ipv6hdr) + 8 + 16 + 8;
								int dad;

								ta = l4 + 8;
								if (!(ta[0] == 0xfe && ta[1] == 0x80 && ta[11] == 0xff && ta[12] == 0xfe)) {
									break;
								}
								if (skb->len < na_len) {
									unsigned int extra = na_len - skb->len;
									if (skb_tailroom(skb) < extra &&
									        pskb_expand_head(skb, 0, extra - skb_tailroom(skb), GFP_ATOMIC))
										return NF_DROP;
									skb_put(skb, extra);
								} else {
									skb_trim(skb, na_len);
								}
								iph = (void *)ipv6_hdr(skb);
								l4 = (void *)iph + sizeof(struct ipv6hdr);
								ta = l4 + 8;
								eth = eth_hdr(skb);
								dad = ipv6_addr_any(&IPV6H->saddr);

								ICMP6H(l4)->icmp6_type = NDISC_NEIGHBOUR_ADVERTISEMENT;
								ICMP6H(l4)->icmp6_code = 0;
								ICMP6H(l4)->icmp6_cksum = 0;

								ICMP6H(l4)->icmp6_router = 1;
								ICMP6H(l4)->icmp6_solicited = !dad;
								ICMP6H(l4)->icmp6_override = 0;
								ICMP6H(l4)->icmp6_ndiscreserved = 0;

								if (dad) {
									/* DAD has no unicast source: advertise to all nodes. */
									memset(&IPV6H->daddr, 0, sizeof(IPV6H->daddr));
									IPV6H->daddr.s6_addr[0] = 0xff;
									IPV6H->daddr.s6_addr[1] = 0x02;
									IPV6H->daddr.s6_addr[15] = 0x01;
								} else {
									IPV6H->daddr = IPV6H->saddr;
								}
								memcpy(&IPV6H->saddr, ta, 16);
								IPV6H->payload_len = htons(na_len - sizeof(struct ipv6hdr));
								IPV6H->hop_limit = 255;

								if (dad) {
									memset(eth->h_dest, 0, ETH_ALEN);
									eth->h_dest[0] = 0x33;
									eth->h_dest[1] = 0x33;
									eth->h_dest[5] = 0x01;
								} else {
									ether_addr_copy(eth->h_dest, eth->h_source);
								}
								eth->h_source[0] = ta[8] ^ 0x02;
								eth->h_source[1] = ta[9];
								eth->h_source[2] = ta[10];
								eth->h_source[3] = ta[13];
								eth->h_source[4] = ta[14];
								eth->h_source[5] = ta[15];

								ta[16] = ND_OPT_TARGET_LL_ADDR;
								ta[17] = 1; /* Length: 8 bytes. */
								ether_addr_copy(ta + 18, eth->h_source);

								skb->ip_summed = CHECKSUM_NONE;
								ICMP6H(l4)->icmp6_cksum = csum_ipv6_magic(&IPV6H->saddr,
								                          &IPV6H->daddr,
								                          skb->len - sizeof(struct ipv6hdr),
								                          IPPROTO_ICMPV6,
								                          csum_partial(l4, skb->len - sizeof(struct ipv6hdr), 0));

								skb_push(skb, ETH_HLEN);
								dev_queue_xmit(skb);
								return NF_STOLEN;
							}
						}
					} while (0);
				}

				if (skb->pkt_type == PACKET_BROADCAST || skb->pkt_type == PACKET_MULTICAST) {
					skb = skb_clone(skb, GFP_ATOMIC);
					if (!skb) {
						return ret;
					}
					if (!(outdev->flags & IFF_NOARP)) {
						skb_push(skb, ETH_HLEN);
						skb_reset_mac_header(skb);
					}
					skb->dev = outdev;
					dev_queue_xmit(skb);
					return ret;
				}

				if (vline_fwd_is_local_ether_frame(skb)) {
					return ret;
				}

				if (skb->protocol == __constant_htons(ETH_P_IPV6)) {
					natflow_fakeuser_t *user;
					struct fakeuser_data_t *fud;

					iph = (void *)ipv6_hdr(skb);
					l4 = (void *)iph + sizeof(struct ipv6hdr);

					if ((skb->dev->flags & IFF_VLINE_IS_LAN)) {
						struct inet6_dev *idev;
						struct inet6_ifaddr *ifp;

						idev = __in6_dev_get(outdev);
						if (idev) {
							read_lock_bh(&idev->lock);
							list_for_each_entry(ifp, &idev->addr_list, if_list) {
								if (ifp->addr.s6_addr16[0] == __constant_htons(0xfe80)) {
									continue;
								}
								if (ipv6_prefix_equal(&IPV6H->daddr, &ifp->addr, ifp->prefix_len)) {
									read_unlock_bh(&idev->lock);
									return ret;
								}
							}
							read_unlock_bh(&idev->lock);
						}
					}

					user = natflow_user_find_get6((const union nf_inet_addr *)&IPV6H->saddr);
					if (user) {
						fud = natflow_fakeuser_data(user);
						if ((skb->dev->flags & IFF_VLINE_IS_LAN)) {
							if (fud->vline_lan != 1) fud->vline_lan = 1;
						} else {
							if (fud->vline_lan != 0) fud->vline_lan = 0;
						}
						natflow_user_release_put(user);
					}

					user = natflow_user_find_get6((const union nf_inet_addr *)&IPV6H->daddr);
					if (user) {
						fud = natflow_fakeuser_data(user);
						if (((skb->dev->flags & IFF_VLINE_IS_LAN) && fud->vline_lan == 1)
						        || (!(skb->dev->flags & IFF_VLINE_IS_LAN) && fud->vline_lan == 0)) {
							natflow_user_release_put(user);
							return ret;
						}
						natflow_user_release_put(user);
					}

					if (vline_fwd_is_ndisc6(skb)) {
						/* Flood NS/NA/RS/RA packets. */
						skb = skb_clone(skb, GFP_ATOMIC);
						if (!skb) {
							return ret;
						}
						if (!(outdev->flags & IFF_NOARP)) {
							skb_push(skb, ETH_HLEN);
							skb_reset_mac_header(skb);
						}
						skb->dev = outdev;
						dev_queue_xmit(skb);
						return ret;
					}
				}

				ct = nf_ct_get(skb, &ctinfo);
				if (!ct) {
					if (skb->protocol == __constant_htons(ETH_P_IPV6)) {
						if (vline_fwd_is_non_ndisc_icmpv6(skb)) {
							ret = nf_conntrack_in_compat(dev_net(skb->dev), AF_INET6, NF_INET_PRE_ROUTING, skb);
							if (ret != NF_ACCEPT) {
								return ret;
							}
							ct = nf_ct_get(skb, &ctinfo);
						}
					}
				}
				if (ct) {
					unsigned int mtu;
					dir = CTINFO2DIR(ctinfo);
					nf = natflow_session_get(ct);
					if (nf) {
						if (!(nf->status & (NF_FF_BRIDGE | NF_FF_ROUTE))) {
							simple_set_bit(NF_FF_BRIDGE_BIT, &nf->status);
						}
						if (skb_dst(skb)) {
							mtu = natflow_skb_dst_mtu(skb, true);
							if (nf->rroute[dir].mtu != mtu) {
								nf->rroute[dir].mtu = mtu;
							}
						}
					}
					if ((skb->dev->flags & IFF_VLINE_IS_LAN)) {
						natflow_fakeuser_t *user;
						struct fakeuser_data_t *fud;

						user = natflow_user_in(ct, dir);
						if (user) {
							fud = natflow_fakeuser_data(user);
							if (timestamp_offset(READ_ONCE(fud->timestamp), jiffies) >= 8 * HZ) {
								if (memcmp(eth_hdr(skb)->h_source, fud->macaddr, ETH_ALEN) != 0) {
									memcpy(fud->macaddr, eth_hdr(skb)->h_source, ETH_ALEN);
								}
								WRITE_ONCE(fud->timestamp, (u32)jiffies);
								natflow_user_timeout_touch(user);
							}
						}
					}
				}

				ret = nf_conntrack_confirm(skb);
				if (ret != NF_ACCEPT) {
					return ret;
				}

				if (!(outdev->flags & IFF_NOARP)) {
					skb_push(skb, ETH_HLEN);
					skb_reset_mac_header(skb);
				}
				skb->dev = outdev;
				dev_queue_xmit(skb);
				return NF_STOLEN;
			}
		}
	}
#else
	if (bridge) {
		skb->network_header -= PPPOE_SES_HLEN;
		skb->protocol = __constant_htons(ETH_P_PPP_SES);
		skb_push(skb, PPPOE_SES_HLEN);
	}
#endif
	return ret;
}

#if NATFLOW_NF_HOOK_OPS_HAVE_HOOKNUM_ARG
static unsigned int natflow_path_post_ct_out_hook(unsigned int hooknum,
        struct sk_buff *skb,
        const struct net_device *in,
        const struct net_device *out,
        int (*okfn)(struct sk_buff *))
{
	u_int8_t pf = PF_INET;
#elif NATFLOW_NF_HOOK_OPS_HAVE_DEV_ARGS
static unsigned int natflow_path_post_ct_out_hook(const struct nf_hook_ops *ops,
        struct sk_buff *skb,
        const struct net_device *in,
        const struct net_device *out,
        int (*okfn)(struct sk_buff *))
{
	u_int8_t pf = ops->pf;
	unsigned int hooknum = ops->hooknum;
#elif NATFLOW_NF_HOOK_OPS_HAVE_STATE_ARG
static unsigned int natflow_path_post_ct_out_hook(const struct nf_hook_ops *ops,
        struct sk_buff *skb,
        const struct nf_hook_state *state)
{
	u_int8_t pf = state->pf;
	unsigned int hooknum = state->hook;
	//const struct net_device *in = state->in;
	const struct net_device *out = state->out;
#else
static unsigned int natflow_path_post_ct_out_hook(void *priv,
        struct sk_buff *skb,
        const struct nf_hook_state *state)
{
	u_int8_t pf = state->pf;
	unsigned int hooknum = state->hook;
	//const struct net_device *in = state->in;
	const struct net_device *out = state->out;
#endif
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct;
	struct iphdr *iph;
	void *l4;
	natflow_t *nf;
	unsigned int mtu;
	int dir = 0;
	int ret = NF_ACCEPT;
	int bridge = 0;

	if (disabled)
		return NF_ACCEPT;

	if (skb->protocol == __constant_htons(ETH_P_PPP_SES)) {
		if (!pskb_may_pull(skb, PPPOE_SES_HLEN)) {
			return NF_DROP;
		}

		if (pppoe_proto(skb) == __constant_htons(PPP_IP)) {
			skb_pull(skb, PPPOE_SES_HLEN);
			skb->protocol = __constant_htons(ETH_P_IP);
			skb->network_header += PPPOE_SES_HLEN;
			bridge = 1;
		} else if (pppoe_proto(skb) == __constant_htons(PPP_IPV6)) {
			skb_pull(skb, PPPOE_SES_HLEN);
			skb->protocol = __constant_htons(ETH_P_IPV6);
			skb->network_header += PPPOE_SES_HLEN;
			bridge = 1;
		} else {
			return NF_ACCEPT;
		}
	} else if (skb->protocol != __constant_htons(ETH_P_IP) && skb->protocol != __constant_htons(ETH_P_IPV6)) {
		return NF_ACCEPT;
	}

	ct = nf_ct_get(skb, &ctinfo);
	if (NULL == ct) {
		goto out;
	}
	nf = natflow_session_get(ct);
	if (NULL == nf) {
#ifdef CONFIG_NETFILTER_INGRESS
		/* A local socket has no ingress session. Remember the PPP endpoint
		 * before confirmation so replies can learn their wire route.
		 */
		if (!nf_ct_is_confirmed(ct) && (pf == NFPROTO_IPV4 || pf == NFPROTO_IPV6) &&
		        natflow_ppp_endpoint(out) &&
		        (nf_ct_protonum(ct) == IPPROTO_TCP || nf_ct_protonum(ct) == IPPROTO_UDP) &&
		        nf_conn_acct_find(ct)) {
			nf = natflow_session_in(ct);
			if (nf)
				natflow_ppp_learn(nf, CTINFO2DIR(ctinfo), out);
		}
#endif
		goto out;
	}

	/* XXX I just confirm it first  */
	ret = nf_conntrack_confirm(skb);
	if (ret != NF_ACCEPT) {
		goto out;
	}
	/* must reload ct after confirm */
	ct = nf_ct_get(skb, &ctinfo);
	if (NULL == ct) {
		goto out;
	}
	nf = natflow_session_get(ct);
	if (NULL == nf) {
		goto out;
	}
	iph = (void *)skb_network_header(skb);
	l4 = (void *)iph + (iph->version == 4 ? iph->ihl * 4 : sizeof(struct ipv6hdr));

	dir = CTINFO2DIR(ctinfo);
	if (!bridge && (pf == NFPROTO_IPV4 || pf == NFPROTO_IPV6))
		natflow_ppp_learn(nf, dir, out);
	if (!((dir == IP_CT_DIR_ORIGINAL && (nf->status & NF_FF_REPLY_OK)) ||
	        (dir == IP_CT_DIR_REPLY && (nf->status & NF_FF_ORIGINAL_OK))))
		goto out;

	/* fastnat in learning state */
	if (!(nf->status & (NF_FF_BRIDGE | NF_FF_ROUTE))) {
		struct nf_conn_help *help = nfct_help(ct);
		if (help && help->helper) {
			/* this conn need helper */
			set_bit(IPS_NATFLOW_FF_STOP_BIT, &ct->status);
		}
		if (iph->version == 4) {
			if (nf->rroute[!dir].ttl_in == iph->ttl) {
				/* ttl no change, so assume bridge forward */
				simple_set_bit(NF_FF_BRIDGE_BIT, &nf->status);
				switch (iph->protocol) {
				case IPPROTO_TCP:
					NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT ": dir=%d ttl %d -> %d no change, pf=%d\n",
					              DEBUG_TCP_ARG(iph, l4), dir, nf->rroute[!dir].ttl_in, iph->ttl, pf);
					break;
				case IPPROTO_UDP:
					NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT ": dir=%d ttl %d -> %d no change, pf=%d\n",
					              DEBUG_UDP_ARG(iph, l4), dir, nf->rroute[!dir].ttl_in, iph->ttl, pf);
					break;
				}
			} else {
				simple_set_bit(NF_FF_ROUTE_BIT, &nf->status);
				switch (iph->protocol) {
				case IPPROTO_TCP:
					NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT ": dir=%d ttl %d -> %d, pf=%d\n",
					              DEBUG_TCP_ARG(iph, l4), dir, nf->rroute[!dir].ttl_in, iph->ttl, pf);
					break;
				case IPPROTO_UDP:
					NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT ": dir=%d ttl %d -> %d, pf=%d\n",
					              DEBUG_UDP_ARG(iph, l4), dir, nf->rroute[!dir].ttl_in, iph->ttl, pf);
					break;
				}
			}
		} else {
			if (nf->rroute[!dir].ttl_in == IPV6H->hop_limit) {
				/* ttl no change, so assume bridge forward */
				simple_set_bit(NF_FF_BRIDGE_BIT, &nf->status);
				switch (IPV6H->nexthdr) {
				case IPPROTO_TCP:
					NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT6 ": dir=%d hoplimit %d -> %d no change, pf=%d\n",
					              DEBUG_TCP_ARG6(iph, l4), dir, nf->rroute[!dir].ttl_in, IPV6H->hop_limit, pf);
					break;
				case IPPROTO_UDP:
					NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT6 ": dir=%d hoplimit %d -> %d no change, pf=%d\n",
					              DEBUG_UDP_ARG6(iph, l4), dir, nf->rroute[!dir].ttl_in, IPV6H->hop_limit, pf);
					break;
				}
			} else {
				simple_set_bit(NF_FF_ROUTE_BIT, &nf->status);
				switch (IPV6H->nexthdr) {
				case IPPROTO_TCP:
					NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT6 ": dir=%d hoplimit %d -> %d, pf=%d\n",
					              DEBUG_TCP_ARG6(iph, l4), dir, nf->rroute[!dir].ttl_in, IPV6H->hop_limit, pf);
					break;
				case IPPROTO_UDP:
					NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT6 ": dir=%d hoplimit %d -> %d, pf=%d\n",
					              DEBUG_UDP_ARG6(iph, l4), dir, nf->rroute[!dir].ttl_in, IPV6H->hop_limit, pf);
					break;
				}
			}
		}
	}

	if (!skb_dst(skb))
		goto out;

	mtu = natflow_skb_dst_mtu(skb, iph->version == 6);
	if (nf->rroute[dir].mtu != mtu) {
		if (iph->version == 4) {
			switch (iph->protocol) {
			case IPPROTO_TCP:
				NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT ": update pmtu from %u to %u\n", DEBUG_TCP_ARG(iph, l4), nf->rroute[dir].mtu, mtu);
				break;
			case IPPROTO_UDP:
				NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT ": update pmtu from %u to %u\n", DEBUG_UDP_ARG(iph, l4), nf->rroute[dir].mtu, mtu);
				break;
			}
		} else {
			switch (IPV6H->nexthdr) {
			case IPPROTO_TCP:
				NATFLOW_DEBUG("(PCO)" DEBUG_TCP_FMT6 ": update pmtu from %u to %u\n", DEBUG_TCP_ARG6(iph, l4), nf->rroute[dir].mtu, mtu);
				break;
			case IPPROTO_UDP:
				NATFLOW_DEBUG("(PCO)" DEBUG_UDP_FMT6 ": update pmtu from %u to %u\n", DEBUG_UDP_ARG6(iph, l4), nf->rroute[dir].mtu, mtu);
				break;
			}
		}
		nf->rroute[dir].mtu = mtu;
	}

out:
	if (bridge) {
		skb->network_header -= PPPOE_SES_HLEN;
		skb->protocol = __constant_htons(ETH_P_PPP_SES);
		skb_push(skb, PPPOE_SES_HLEN);
	}
	return ret;
}

#if NATFLOW_HAVE_HW_OFFLOAD
static void natflow_hwnat_stop(struct net_device *dev)
{

	flow_offload_hw_path_t stop = {
		.dev = dev,
		.flags = FLOW_OFFLOAD_PATH_ETHERNET | FLOW_OFFLOAD_PATH_STOP,
	};

	if (dev->netdev_ops && dev->netdev_ops->ndo_flow_offload && dev->netdev_ops->ndo_flow_offload_check) {
		dev->netdev_ops->ndo_flow_offload_check(&stop);
	}
}
#endif

#if defined(NATFLOW_OFFLOAD_AIROHA_NPU) && NATFLOW_HAVE_HW_OFFLOAD
static DEFINE_MUTEX(natflow_wlan_mode_lock);

/* Called with natflow_wlan_mode_lock held; dev is protected by RCU/RTNL. */
static int natflow_hwnat_wed_disabled_sync(struct net_device *dev)
{
	flow_offload_hw_path_t path = {
		.dev = dev,
		.flags = FLOW_OFFLOAD_PATH_ETHERNET | FLOW_OFFLOAD_PATH_WLAN_CHANGE,
	};

	if (hwnat_wed_disabled)
		path.flags |= FLOW_OFFLOAD_PATH_WED_DIS;
	if (dev && dev->netdev_ops->ndo_flow_offload_check)
		return dev->netdev_ops->ndo_flow_offload_check(&path);
	return 0;
}

int natflow_hwnat_wed_disabled_set(unsigned int value)
{
	struct net_device *dev;
	int err;

	mutex_lock(&natflow_wlan_mode_lock);
	WRITE_ONCE(hwnat_wed_disabled, !!value);
	/* Retire old software associations as well as the NPU BINDs. */
	natflow_update_magic(0);
	rcu_read_lock();
	dev = rcu_dereference(natflow_ppe_dev);
	err = natflow_hwnat_wed_disabled_sync(dev);
	rcu_read_unlock();
	mutex_unlock(&natflow_wlan_mode_lock);
	return err;
}
#elif defined(CONFIG_NET_MEDIATEK_SOC_WED) && NATFLOW_HAVE_HW_OFFLOAD
static DEFINE_MUTEX(natflow_wlan_mode_lock);

int natflow_hwnat_wed_disabled_set(unsigned int value)
{
	value = !!value;
	mutex_lock(&natflow_wlan_mode_lock);
	if (READ_ONCE(hwnat_wed_disabled) != value) {
		WRITE_ONCE(hwnat_wed_disabled, value);
		/* Old FOEs are retired by keepalive; software paths must relearn
		 * instead of reusing the previous WED/extdev associations.
		 */
		natflow_update_magic(0);
	}
	mutex_unlock(&natflow_wlan_mode_lock);
	return 0;
}
#endif

static struct nf_hook_ops path_hooks[] = {
	{
#if NATFLOW_NF_HOOK_OPS_HAVE_OWNER
		.owner = THIS_MODULE,
#endif
		.hook = natflow_path_post_ct_out_hook,
		.pf = PF_INET,
		.hooknum = NF_INET_POST_ROUTING,
		.priority = NF_IP_PRI_LAST - 10 + 8,
	},
	{
#if NATFLOW_NF_HOOK_OPS_HAVE_OWNER
		.owner = THIS_MODULE,
#endif
		.hook = natflow_path_post_ct_out_hook,
		.pf = AF_INET6,
		.hooknum = NF_INET_POST_ROUTING,
		.priority = NF_IP_PRI_LAST - 10 + 8,
	},
	{
#if NATFLOW_NF_HOOK_OPS_HAVE_OWNER
		.owner = THIS_MODULE,
#endif
		.hook = natflow_path_post_ct_out_hook,
		.pf = NFPROTO_BRIDGE,
		.hooknum = NF_INET_POST_ROUTING,
		.priority = NF_IP_PRI_LAST - 10 + 8,
	},
	{
#if NATFLOW_NF_HOOK_OPS_HAVE_OWNER
		.owner = THIS_MODULE,
#endif
		.hook = natflow_path_pre_ct_in_hook,
		.pf = PF_INET,
		.hooknum = NF_INET_PRE_ROUTING,
		.priority = NF_IP_PRI_CONNTRACK + 1,
	},
	{
#if NATFLOW_NF_HOOK_OPS_HAVE_OWNER
		.owner = THIS_MODULE,
#endif
		.hook = natflow_path_pre_ct_in_hook,
		.pf = AF_INET6,
		.hooknum = NF_INET_PRE_ROUTING,
		.priority = NF_IP_PRI_CONNTRACK + 1,
	},
#ifndef CONFIG_NETFILTER_INGRESS
	{
#if NATFLOW_NF_HOOK_OPS_HAVE_OWNER
		.owner = THIS_MODULE,
#endif
		.hook = natflow_path_pre_ct_in_hook,
		.pf = NFPROTO_BRIDGE,
		.hooknum = NF_INET_PRE_ROUTING,
		.priority = NF_IP_PRI_CONNTRACK + 1,
	},
#endif
};

#ifdef CONFIG_NETFILTER_INGRESS
struct natflow_hook_t {
	struct hlist_node list;
	struct nf_hook_ops ops;
};

static HLIST_HEAD(natflow_hooks);
static DEFINE_SPINLOCK(natflow_hooks_lock);

static struct natflow_hook_t *natflow_lookup_hook(struct net_device *dev)
{
	struct natflow_hook_t *hook;

	hlist_for_each_entry(hook, &natflow_hooks, list) {
		if (hook->ops.dev == dev)
			return hook;
	}

	return NULL;
}

static void natflow_check_device(struct net_device *dev)
{
	struct nf_hook_ops *ops = NULL;
	struct natflow_hook_t *hook;

	spin_lock_bh(&natflow_hooks_lock);
	hook = natflow_lookup_hook(dev);
	if (!hook) {
		hook = kzalloc(sizeof(*hook), GFP_ATOMIC);
		if (hook) {
			ops = &hook->ops;
			ops->pf = NFPROTO_NETDEV;
			ops->hooknum = NF_NETDEV_INGRESS;
			ops->priority = 9;
			ops->hook = natflow_path_pre_ct_in_hook;
			ops->dev = dev;

			hlist_add_head(&hook->list, &natflow_hooks);
		}
	}
	spin_unlock_bh(&natflow_hooks_lock);

	if (ops)
		nf_register_net_hook(dev_net(dev), ops);
}

static void natflow_unhook_device(struct net_device *dev)
{
	struct natflow_hook_t *hook;
	spin_lock_bh(&natflow_hooks_lock);
	hook = natflow_lookup_hook(dev);
	if (hook) {
		hlist_del(&hook->list);
	}
	spin_unlock_bh(&natflow_hooks_lock);
	if (hook) {
		nf_unregister_net_hook(dev_net(dev), &hook->ops);
		kfree(hook);
	}
}
#endif

struct netdev_hold_wq {
	struct work_struct work;
	struct net_device *dev;
};

static void netdev_hold_workfn(struct work_struct *work)
{
	struct netdev_hold_wq *wq = container_of(work, struct netdev_hold_wq, work);

	synchronize_net();
	dev_put(wq->dev);
	kfree(wq);
}

static struct workqueue_struct *natflow_netdev_wq;

#if !defined(NETIF_F_GRO_FRAGLIST)
#define NETIF_F_GRO_FRAGLIST 0
#endif

#define NATFLOW_NETDEV_OFFLOAD_FEATURES \
	(NETIF_F_GRO | NETIF_F_GRO_FRAGLIST | NETIF_F_GSO | NETIF_F_ALL_TSO)

#ifdef CONFIG_NETFILTER_INGRESS
struct netdev_features_wq {
	struct work_struct work;
	struct net_device *dev;
};

static void netdev_features_workfn(struct work_struct *work)
{
	struct netdev_features_wq *wq = container_of(work, struct netdev_features_wq, work);
	struct net_device *dev = wq->dev;
	netdev_features_t mask;

	rtnl_lock();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	netdev_lock_ops(dev);
#endif
	if (dev->reg_state != NETREG_REGISTERED || !netif_running(dev))
		goto out_unlock;

	/* Match ethtool's feature-set semantics: only change bits exposed in
	 * hw_features, then let the networking core and driver fix/apply them.
	 * Running this outside NETDEV_UP also avoids changing upper-device
	 * feature propagation while the notifier chain is still in progress.
	 */
	mask = NATFLOW_NETDEV_OFFLOAD_FEATURES & dev->hw_features;
	if ((dev->features | dev->wanted_features) & mask) {
		dev->wanted_features &= ~mask;
		netdev_update_features(dev);
		NATFLOW_println("updated GRO/GRO_FRAGLIST/GSO/TSO for dev=%s (active=%d,%d,%d)",
		                dev->name,
		                !!(dev->features & (NETIF_F_GRO | NETIF_F_GRO_FRAGLIST)),
		                !!(dev->features & NETIF_F_GSO),
		                !!(dev->features & NETIF_F_ALL_TSO));
	}

out_unlock:
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
	netdev_unlock_ops(dev);
#endif
	rtnl_unlock();
	dev_put(dev);
	kfree(wq);
}

static void natflow_disable_netdev_features(struct net_device *dev)
{
	struct netdev_features_wq *wq;
	netdev_features_t mask = NATFLOW_NETDEV_OFFLOAD_FEATURES & dev->hw_features;

	if (!((dev->features | dev->wanted_features) & mask))
		return;

	wq = kzalloc(sizeof(*wq), GFP_KERNEL);
	if (!wq) {
		NATFLOW_println("failed to allocate feature work for dev=%s", dev->name);
		return;
	}

	dev_hold(dev);
	wq->dev = dev;
	INIT_WORK(&wq->work, netdev_features_workfn);
	if (!queue_work(natflow_netdev_wq, &wq->work)) {
		NATFLOW_println("failed to queue feature work for dev=%s", dev->name);
		dev_put(dev);
		kfree(wq);
	}
}
#endif

static int natflow_netdev_event(struct notifier_block *this, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (event == NETDEV_CHANGEMTU)
		natflow_update_magic(0);
#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	if (event == NETDEV_GOING_DOWN || event == NETDEV_DOWN ||
	        event == NETDEV_CHANGEUPPER || event == NETDEV_CHANGEADDR ||
	        event == NETDEV_UP || event == NETDEV_CHANGE)
		natflow_update_magic(0);
#endif
	if (event == NETDEV_UP || event == NETDEV_CHANGE) {
#if NATFLOW_HAVE_HW_OFFLOAD
		if (dev->type == ARPHRD_PPP && dev->netdev_ops->ndo_flow_offload_check) {
			flow_offload_hw_path_t path = {
				.dev = dev,
				.flags = FLOW_OFFLOAD_PATH_ETHERNET,
			};
			dev->netdev_ops->ndo_flow_offload_check(&path);
			if ((path.flags & FLOW_OFFLOAD_PATH_PPPOE)) {
				dev->flags |= IFF_PPPOE;
				NATFLOW_println("caught event %s for dev=%s: set flags IFF_PPPOE", event == NETDEV_UP ? "NETDEV_UP" : "NETDEV_CHANGE", dev->name);
			}
		}
		if (dev->netdev_ops->ndo_flow_offload) {
			int i;
#if defined(NATFLOW_OFFLOAD_AIROHA_NPU)
			bool added = false;
#endif
			if (netif_running(dev) && netif_carrier_ok(dev)) {
				mutex_lock(&ppe_dev_cache_lock);
				for (i = 0; i < PPE_DEV_CACHE_NUM; i++) {
					if (ppe_dev_cache[i] == dev)
						break;
					if (ppe_dev_cache[i] == NULL) {
						ppe_dev_cache[i] = dev;
#if defined(NATFLOW_OFFLOAD_AIROHA_NPU)
						added = true;
#endif
						break;
					}
				}
				rcu_assign_pointer(natflow_ppe_dev, ppe_dev_cache[0]);
				NATFLOW_println("caught event %s for dev=%s: set ppe=%s", event == NETDEV_UP ? "NETDEV_UP" : "NETDEV_CHANGE", dev->name, ppe_dev_cache[0] ? ppe_dev_cache[0]->name : "(null)");
				mutex_unlock(&ppe_dev_cache_lock);
#if defined(NATFLOW_OFFLOAD_AIROHA_NPU)
				/* Reconcile persistent PPE state after module reload or
				 * when no native interface was up at the last switch.
				 */
				if (added) {
					int err;

					mutex_lock(&natflow_wlan_mode_lock);
					err = natflow_hwnat_wed_disabled_sync(dev);
					mutex_unlock(&natflow_wlan_mode_lock);
					if (err)
						NATFLOW_println("failed to sync wireless offload mode for %s: %d", dev->name, err);
				}
#endif
			} else {
				mutex_lock(&ppe_dev_cache_lock);
				for (i = 0; i < PPE_DEV_CACHE_NUM;) {
					if (ppe_dev_cache[i] == dev) {
						while (i + 1 < PPE_DEV_CACHE_NUM) {
							ppe_dev_cache[i] = ppe_dev_cache[i + 1];
							++i;
						}
						ppe_dev_cache[i] = NULL;
						break;
					}
					++i;
				}
				rcu_assign_pointer(natflow_ppe_dev, ppe_dev_cache[0]);
				NATFLOW_println("caught event %s for dev=%s: set ppe=%s", event == NETDEV_UP ? "NETDEV_UP" : "NETDEV_CHANGE", dev->name, ppe_dev_cache[0] ? ppe_dev_cache[0]->name : "(null)");
				mutex_unlock(&ppe_dev_cache_lock);
			}
		}
#else
		if (dev->type == ARPHRD_PPP &&
		        (dev->name[0] == 'p' && dev->name[1] == 'p' && dev->name[2] == 'p' && dev->name[3] == 'o' && dev->name[4] == 'e')) {
			dev->flags |= IFF_PPPOE;
			NATFLOW_println("caught event %s for dev=%s: set flags IFF_PPPOE", event == NETDEV_UP ? "NETDEV_UP" : "NETDEV_CHANGE", dev->name);
		}
#endif
		vline_fwd_map_ifup_handle(dev);
	} else if (event == NETDEV_DOWN) {
#if NATFLOW_HAVE_HW_OFFLOAD
		if (dev->netdev_ops->ndo_flow_offload) {
			int i;
			mutex_lock(&ppe_dev_cache_lock);
			for (i = 0; i < PPE_DEV_CACHE_NUM;) {
				if (ppe_dev_cache[i] == dev) {
					while (i + 1 < PPE_DEV_CACHE_NUM) {
						ppe_dev_cache[i] = ppe_dev_cache[i + 1];
						++i;
					}
					ppe_dev_cache[i] = NULL;
					break;
				}
				++i;
			}
			rcu_assign_pointer(natflow_ppe_dev, ppe_dev_cache[0]);
			NATFLOW_println("caught event NETDEV_DOWN for dev=%s: set ppe=%s", dev->name, ppe_dev_cache[0] ? ppe_dev_cache[0]->name : "(null)");
			mutex_unlock(&ppe_dev_cache_lock);
		}
#endif
	} else if (event == NETDEV_CHANGEUPPER) {
		vline_fwd_map_ifup_handle(dev);
	}

#ifdef CONFIG_NETFILTER_INGRESS
	if (event == NETDEV_UP) {
		if (!((dev->flags & IFF_LOOPBACK) ||
		        netif_is_bridge_master(dev) ||
		        netif_is_ovs_master(dev) ||
		        netif_is_bond_master(dev) ||
		        netif_is_macvlan(dev)) ||
		        dev->type == ARPHRD_RAWIP) {
			netdev_features_t features = dev->features;
			netdev_features_t vlan_features = netdev_intersect_features(features, dev->vlan_features | NETIF_F_HW_VLAN_CTAG_TX | NETIF_F_HW_VLAN_STAG_TX);
			natflow_disable_netdev_features(dev);
			NATFLOW_println("caught event NETDEV_UP for dev=%s(tso=%d,%d,hw_csum=%d,%d), added ingress hook",
			                dev->name,
			                !!(features & NETIF_F_TSO),
			                !!(vlan_features & NETIF_F_TSO),
			                !!(features & (NETIF_F_HW_CSUM | NETIF_F_IP_CSUM)),
			                !!(vlan_features & (NETIF_F_HW_CSUM | NETIF_F_IP_CSUM)));
			natflow_check_device(dev);
		}
		return NOTIFY_DONE;
	}
#endif

	if (event != NETDEV_UNREGISTER)
		return NOTIFY_DONE;

	/* Invalidate every cached path before any fallible cleanup step. */
	natflow_update_magic(0);

#ifdef CONFIG_NETFILTER_INGRESS
	natflow_unhook_device(dev);
#endif

#if NATFLOW_HAVE_HW_OFFLOAD
	natflow_hwnat_stop(dev);
#endif
	vline_fwd_map_unregister_handle(dev);

	NATFLOW_println("caught event NETDEV_UNREGISTER for dev=%s", dev->name);

	do {
		struct netdev_hold_wq *wq = kzalloc(sizeof(*wq), GFP_KERNEL);

		if (!wq) {
			NATFLOW_println("failed to allocate dev hold workqueue for dev=%s", dev->name);
			synchronize_net();
			break;
		}

		dev_hold(dev);
		wq->dev = dev;
		INIT_WORK(&wq->work, &netdev_hold_workfn);
		if (!queue_work(natflow_netdev_wq, &wq->work)) {
			NATFLOW_println("failed to queue dev hold work for dev=%s", dev->name);
			synchronize_net();
			dev_put(dev);
			kfree(wq);
		}
	} while (0);

	return NOTIFY_DONE;
}

static struct notifier_block natflow_netdev_notifier = {
	.notifier_call  = natflow_netdev_event,
};

int natflow_path_init(void)
{
	int ret = 0;

	BUILD_BUG_ON(offsetof(struct natflow_fastnat_node_t, ports) != 32);
	BUILD_BUG_ON(offsetof(struct natflow_fastnat_node_t, dest) != 34);
	BUILD_BUG_ON(offsetof(struct natflow_fastnat_node_t, keepalive_jiffies) != 64);
	BUILD_BUG_ON(offsetof(struct natflow_fastnat_node_t, owner_cpu) != 84);
	BUILD_BUG_ON(offsetof(natflow_route_t, outdev) != 32);
	BUILD_BUG_ON(offsetof(struct natflow_fastnat_node_t, saddr6) != 128);
	BUILD_BUG_ON(offsetof(struct natflow_fastnat_node_t, nat_daddr6) +
	             sizeof(((struct natflow_fastnat_node_t *)0)->nat_daddr6) != 192);
	BUILD_BUG_ON(sizeof(struct natflow_fastnat_node_t) !=
	             ALIGN(192, SMP_CACHE_BYTES));

	natflow_netdev_wq = alloc_workqueue("natflow_netdev_wq", WQ_UNBOUND, 0);
	if (natflow_netdev_wq == NULL) {
		return -ENOMEM;
	}

#if NATFLOW_HAVE_HW_OFFLOAD
	ret = natflow_offload_init();
	if (ret != 0)
		goto natflow_offload_init_failed;
#endif

#ifdef CONFIG_NETFILTER_INGRESS
	natflow_fast_nat_table = kcalloc(NATFLOW_FASTNAT_TABLE_SIZE, sizeof(*natflow_fast_nat_table), GFP_KERNEL);
	if (natflow_fast_nat_table == NULL) {
		ret = -ENOMEM;
		goto alloc_natflow_fast_nat_table_failed;
	}
#endif

#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	ret = natflow_async_init();
	if (ret)
		goto natflow_async_init_failed;
#endif

#ifdef CONFIG_NETFILTER_INGRESS
	ret = natflow_fastnat_scan_init();
	if (ret)
		goto scan_init_failed;
#endif
	vline_fwd_map_config_clear();
	vline_fwd_map_config_apply();
	need_conntrack();
	natflow_update_magic(1);

	ret = register_netdevice_notifier(&natflow_netdev_notifier);
	if (ret != 0) {
		NATFLOW_println("failed to register netdevice notifier, error=%d", ret);
		goto register_netdevice_notifier_failed;
	}

	ret = nf_register_hooks(path_hooks, ARRAY_SIZE(path_hooks));
	if (ret != 0)
		goto nf_register_hooks_failed;

	return 0;
nf_register_hooks_failed:
	unregister_netdevice_notifier(&natflow_netdev_notifier);
register_netdevice_notifier_failed:
#ifdef CONFIG_NETFILTER_INGRESS
	synchronize_net();
	natflow_fastnat_scan_exit();
scan_init_failed:
#endif
#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	natflow_async_free();
natflow_async_init_failed:
#endif
#ifdef CONFIG_NETFILTER_INGRESS
	kfree(natflow_fast_nat_table);
alloc_natflow_fast_nat_table_failed:
#endif
#if NATFLOW_HAVE_HW_OFFLOAD
	natflow_offload_cleanup();
natflow_offload_init_failed:
#endif
	destroy_workqueue(natflow_netdev_wq);
	return ret;
}

void natflow_path_exit(void)
{
#if NATFLOW_HAVE_HW_OFFLOAD
	struct net_device *local_ppe_dev;
#endif
	disabled = 1;
	nf_unregister_hooks(path_hooks, ARRAY_SIZE(path_hooks));
	unregister_netdevice_notifier(&natflow_netdev_notifier);
#ifdef CONFIG_NETFILTER_INGRESS
	synchronize_net();
	natflow_fastnat_scan_exit();
#endif

	if (natflow_netdev_wq) {
		flush_workqueue(natflow_netdev_wq);
		destroy_workqueue(natflow_netdev_wq);
	}

#ifdef CONFIG_NETFILTER_INGRESS
	synchronize_rcu();
#if NATFLOW_HAVE_HW_OFFLOAD
	rcu_read_lock();
	local_ppe_dev = rcu_dereference(natflow_ppe_dev);
	if (local_ppe_dev)
		dev_hold(local_ppe_dev);
	rcu_read_unlock();
	if (local_ppe_dev) {
		int i;
		flow_offload_hw_path_t del = {
			.dev = local_ppe_dev,
			.flags = FLOW_OFFLOAD_PATH_ETHERNET | FLOW_OFFLOAD_PATH_DEL,
		};
		natflow_hwnat_stop(local_ppe_dev);
		for (i = 0; i < NATFLOW_FASTNAT_TABLE_SIZE / 2; i++) {
			del.vlan_id = (unsigned short)i;
			del.vlan_proto = NATFLOW_FASTNAT_TABLE_SIZE - 1 - i;
			local_ppe_dev->netdev_ops->ndo_flow_offload_check(&del);
		}
		dev_put(local_ppe_dev);
		synchronize_rcu();
	}
#endif
#if NATFLOW_HAVE_ASYNC_HW_OFFLOAD
	if (natflow_async_drain(true))
		pr_warn("natflow: hardware rules remain quarantined after unload\n");
	natflow_async_free();
#endif
	kfree(natflow_fast_nat_table);
#else
	synchronize_rcu();
#endif
#if NATFLOW_HAVE_HW_OFFLOAD
	natflow_offload_cleanup();
#endif
}
