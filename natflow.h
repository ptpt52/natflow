/*
 * Author: Chen Minqiang <ptpt52@gmail.com>
 *  Date : Fri, 11 May 2018 14:20:46 +0800
 */
#ifndef _NATFLOW_H_
#define _NATFLOW_H_

#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/netdevice.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>
#include <linux/if_pppox.h>
#include "natflow_compat.h"

#define MAX_IOCTL_LEN 256

typedef struct natflow_route_t {
	/* max L2 len supported
	 * mac + pppoe (=14 + 8)
	 */
#define NF_L2_MAX_LEN (14 + 8)
	unsigned short mtu;
#define FF_ETH_P_8021Q 0
#define FF_ETH_P_8021AD 1
	unsigned short vlan_present:1;
	unsigned short vlan_proto:3;
	unsigned short vlan_tci:12;
	unsigned char l2_head[NF_L2_MAX_LEN];
	unsigned short l2_head_len;
	unsigned short ifname_group:2;
	unsigned short ttl_in:14;
	struct net_device *outdev;
} natflow_route_t;

#define NF_FF_ORIGINAL_DSA_BIT 1
#define NF_FF_ORIGINAL_DSA (1 << NF_FF_ORIGINAL_DSA_BIT)

#define NF_FF_REPLY_DSA_BIT 2
#define NF_FF_REPLY_DSA (1 << NF_FF_REPLY_DSA_BIT)

#define NF_FF_ORIGINAL_OFFLOAD_BIT 3
#define NF_FF_ORIGINAL_OFFLOAD (1 << NF_FF_ORIGINAL_OFFLOAD_BIT)

#define NF_FF_REPLY_OFFLOAD_BIT 4
#define NF_FF_REPLY_OFFLOAD (1 << NF_FF_REPLY_OFFLOAD_BIT)

#define NF_FF_TOKEN_CTRL_BIT 5
#define NF_FF_TOKEN_CTRL (1 << NF_FF_TOKEN_CTRL_BIT)

#define NF_FF_QOS_TESTED_BIT 6
#define NF_FF_QOS_TESTED (1 << NF_FF_QOS_TESTED_BIT)

#define NF_FF_FORCE_FASTNAT_BIT 7
#define NF_FF_FORCE_FASTNAT (1 << NF_FF_FORCE_FASTNAT_BIT)

#define NF_FF_ORIGINAL_BIT 8
#define NF_FF_ORIGINAL (1 << NF_FF_ORIGINAL_BIT)
#define NF_FF_REPLY_BIT 9
#define NF_FF_REPLY (1 << NF_FF_REPLY_BIT)
#define NF_FF_ORIGINAL_OK_BIT 10
#define NF_FF_ORIGINAL_OK (1 << NF_FF_ORIGINAL_OK_BIT)
#define NF_FF_REPLY_OK_BIT 11
#define NF_FF_REPLY_OK (1 << NF_FF_REPLY_OK_BIT)

#define NF_FF_ORIGINAL_CHECK_BIT 12
#define NF_FF_ORIGINAL_CHECK (1 << NF_FF_ORIGINAL_CHECK_BIT)
#define NF_FF_REPLY_CHECK_BIT 13
#define NF_FF_REPLY_CHECK (1 << NF_FF_REPLY_CHECK_BIT)

#define NF_FF_FAIL_BIT 14
#define NF_FF_FAIL (1 << NF_FF_FAIL_BIT)

#define NF_FF_BRIDGE_BIT 15
#define NF_FF_BRIDGE (1 << NF_FF_BRIDGE_BIT)

#define NF_FF_ROUTE_BIT 16
#define NF_FF_ROUTE (1 << NF_FF_ROUTE_BIT)

/* Retired periodic retry flag. Keep the bit reserved. */
#define NF_FF_RETRY_BIT 17
#define NF_FF_RETRY (1 << NF_FF_RETRY_BIT)

#define NF_FF_USER_USE_BIT 18
#define NF_FF_USER_USE (1 << NF_FF_USER_USE_BIT)

#define NF_FF_L7_USE_BIT 19
#define NF_FF_L7_USE (1 << NF_FF_L7_USE_BIT)

#define NF_FF_IFNAME_MATCH_BIT 20
#define NF_FF_IFNAME_MATCH (1 << NF_FF_IFNAME_MATCH_BIT)

#define NF_FF_DPI_USE_BIT 21
#define NF_FF_DPI_USE (1 << NF_FF_DPI_USE_BIT)

#define NF_FF_L7_URL_DONE_BIT 22
#define NF_FF_L7_URL_DONE (1 << NF_FF_L7_URL_DONE_BIT)

#define NF_FF_L7_DPI_DOMAIN_DONE_BIT 23
#define NF_FF_L7_DPI_DOMAIN_DONE (1 << NF_FF_L7_DPI_DOMAIN_DONE_BIT)

#define NF_FF_L7_DPI_PACKET_DONE_BIT 24
#define NF_FF_L7_DPI_PACKET_DONE (1 << NF_FF_L7_DPI_PACKET_DONE_BIT)

/* UDP/443 parser progress. Older cores ignore these bits. */
#define NF_FF_QUIC_DIAG_SHIFT 25
#define NF_FF_QUIC_DIAG_MASK (7U << NF_FF_QUIC_DIAG_SHIFT)

/* Note: ALL DONE */
#define NF_FF_BUSY_USE (NF_FF_USER_USE | NF_FF_L7_USE | NF_FF_DPI_USE)

typedef struct natflow_t {
	unsigned short magic;
	unsigned short qos_id;
	unsigned int status;
#define NF_FF_DIR_ORIGINAL 0
#define NF_FF_DIR_REPLY 1
#define NF_FF_DIR_MAX 2
	struct natflow_route_t rroute[NF_FF_DIR_MAX];
	/* Logical PPP statistics endpoints, indexed like rroute[]. No dev refs. */
	int ppp[NF_FF_DIR_MAX];
	unsigned int app_id;
	unsigned short dpi_byte_count[NF_FF_DIR_MAX];
	unsigned char dpi_packet_count[NF_FF_DIR_MAX];
	unsigned short ff_fail_second;
	/* Low 16 bits belong to the classifier. High 16 bits are core diagnostics. */
	unsigned int dpi_automaton;
} natflow_t;

struct nf_conn;
const struct net_device *natflow_session_ingress_dev(struct nf_conn *ct, int dir);

/*XXX don't change */
#define NATCAP_MAGIC 0x43415099
struct nat_key_t {
	unsigned int magic;
	unsigned int ext_magic;
	unsigned int len;
	unsigned short natcap_off;
	unsigned short natflow_off;
};

/* indicate ct is connected user */
#define IPS_NATFLOW_MASTER_BIT 31
#define IPS_NATFLOW_MASTER (1 << IPS_NATFLOW_MASTER_BIT)

#define IPS_NATCAP_SESSION_BIT 30
#define IPS_NATCAP_SESSION (1 << IPS_NATCAP_SESSION_BIT)

#define IPS_NATFLOW_SESSION_BIT 29
#define IPS_NATFLOW_SESSION (1 << IPS_NATFLOW_SESSION_BIT)

/*XXX refer to drivers/nos/src/nos.h */
#define IPS_NATFLOW_USER_BIT 16
#define IPS_NATFLOW_USER (1 << IPS_NATFLOW_USER_BIT)

/* used only by user status */
#define IPS_NATFLOW_USER_TOKEN_CTRL_BIT 17
#define IPS_NATFLOW_USER_TOKEN_CTRL (1 << IPS_NATFLOW_USER_TOKEN_CTRL_BIT)

/* Reuse conntrack bit 15 (IPS_HW_OFFLOAD) for user policy bypass. */
#define NATFLOW_USER_BYPASS_BIT 15
#define NATFLOW_USER_BYPASS (1UL << NATFLOW_USER_BYPASS_BIT)

#define IPS_NATFLOW_CT_DROP_BIT 17
#define IPS_NATFLOW_CT_DROP (1 << IPS_NATFLOW_CT_DROP_BIT)

#define IPS_NATFLOW_FF_STOP_BIT 18
#define IPS_NATFLOW_FF_STOP (1 << IPS_NATFLOW_FF_STOP_BIT)

#define IPS_NATFLOW_L7_HANDLED_BIT 19
#define IPS_NATFLOW_L7_HANDLED (1 << IPS_NATFLOW_L7_HANDLED_BIT)

#define IPS_NATFLOW_SKIP_BRIDGE_BIT 20
#define IPS_NATFLOW_SKIP_BRIDGE (1 << IPS_NATFLOW_SKIP_BRIDGE_BIT)

/*XXX refer to natcap/natcap.h */
#define IPS_NATCAP_PEER_BIT 22
#define IPS_NATCAP_PEER (1 << IPS_NATCAP_PEER_BIT)

#define IPS_NATCAP_BIT 25
#define IPS_NATCAP (1 << IPS_NATCAP_BIT)

static inline int simple_test_bit(int nr, const unsigned int *addr)
{
	return 1U & (addr[nr/32] >> (nr & (32-1)));
}

static inline void simple_clear_bit(int nr, unsigned int *addr)
{
	unsigned int mask = (1U << ((nr) % 32));
	unsigned int *p = ((unsigned int *)addr) + nr/32;
	*p &= ~mask;
}

static inline void simple_set_bit(int nr, unsigned int *addr)
{
	unsigned int mask = (1U << ((nr) % 32));
	unsigned int *p = ((unsigned int *)addr) + nr/32;
	*p |= mask;
}

static inline int simple_test_and_set_bit(int nr, unsigned int *addr)
{
	unsigned int mask = (1U << ((nr) % 32));
	unsigned int *p = ((unsigned int *)addr) + nr/32;
	unsigned int old;
	old = *p;
	*p |= mask;
	return (old & mask) != 0;
}

static inline unsigned long ulongmindiff(unsigned long a, unsigned long b)
{
	return ((long)((b) - (a)) < 0) ? (a - b) : (b - a);
}

static inline unsigned int uintmindiff(unsigned int a, unsigned int b)
{
	return ((int)((b) - (a)) < 0) ? (a - b) : (b - a);
}

static inline unsigned short ushortmindiff(unsigned short a, unsigned short b)
{
	return ((short)((b) - (a)) < 0) ? (a - b) : (b - a);
}

typedef struct natflow_fastnat_node_t natflow_fastnat_node_t;

struct natflow_fastnat_node_t {
	union {
		struct net_device *outdev;
		unsigned int _pad0[2];
	};
	union {
		unsigned long jiffies;
		unsigned int _pad1[2];
	};
	unsigned short magic;
	unsigned short vlan_present:1;
	unsigned short vlan_proto:3;
	unsigned short vlan_tci:12;
#define FASTNAT_L2_FWD      0x01
#define FASTNAT_PPPOE_FLAG 0x02
#define FASTNAT_NO_ARP     0x04
#define FASTNAT_BRIDGE_FWD 0x08
#define FASTNAT_PROTO_TCP  0x10
#define FASTNAT_PROTO_UDP  0x20
#define FASTNAT_L3NUM_IPV6 0x40
#define FASTNAT_L3_FWD      0x80
#define NFN_PROTO_DEC(flags)    (((flags) & FASTNAT_PROTO_TCP) ? IPPROTO_TCP : IPPROTO_UDP)
#define NFN_PROTO_ENC(protonum) ((protonum) == IPPROTO_TCP ? FASTNAT_PROTO_TCP : FASTNAT_PROTO_UDP)
#define NFN_L3NUM_DEC(flags)    (((flags) & FASTNAT_L3NUM_IPV6) ? AF_INET6 : AF_INET)
	unsigned char flags;
	unsigned char hw_offloaded;
	unsigned short ifindex;
	__be32 saddr,
	       daddr;
	union {
		struct {
			__be16 source, dest;
		};
		__be32 ports;
	};
	__be16 nat_source,
	       nat_dest;
	__be32 nat_saddr,
	       nat_daddr;
	unsigned char h_dest[ETH_ALEN];
	unsigned char h_source[ETH_ALEN];
	__be16 pppoe_sid;
	u16 mtu;
	/* Note: exactly 64 bytes above this point */
	union {
		unsigned long keepalive_jiffies;
		unsigned int _pad2[2];
	};
	union {
		unsigned long sample_jiffies;
		unsigned int _pad3[2];
	};
	unsigned int flow_bytes;
	/* Zero when idle, otherwise the CPU number + 1. Sum packet bins at settlement. */
	u16 owner_cpu;
	unsigned int speed_bytes[4];
	unsigned int speed_packets[4];
	__wsum csum_diff_addr;
	__wsum csum_diff_all;
	/* Note: exactly 64 bytes above this point */
	__be32 saddr6[4];
	__be32 daddr6[4];
	__be32 nat_saddr6[4];
	__be32 nat_daddr6[4];
} __attribute__((__aligned__(SMP_CACHE_BYTES)));

#define NATFLOW_FF_TIMEOUT_HIGH (30 * HZ)
#define NATFLOW_FF_TIMEOUT_LOW (25 * HZ)
#define NATFLOW_FF_JIFFIES_REFRESH ((HZ / 4) ? (HZ / 4) : 1)
#define NATFLOW_FF_SAMPLE_TIME 2

/* MAX 65536; table ways control adjacent-slot collision probing. */
#if (defined(CONFIG_PINCTRL_MT7988) || defined(CONFIG_PINCTRL_MT7987) || \
     defined(CONFIG_PINCTRL_MT7986) || defined(CONFIG_PINCTRL_MT7981)) && \
	NATFLOW_HAVE_HW_OFFLOAD
#define NATFLOW_FASTNAT_MTK_HWNAT_4WAY 1
#else
#define NATFLOW_FASTNAT_MTK_HWNAT_4WAY 0
#endif

#if defined(NATFLOW_OFFLOAD_AN7563_SRAM_HASH)
#define NATFLOW_FASTNAT_TABLE_SIZE 512
#define NATFLOW_FASTNAT_TABLE_WAYS 4
#elif defined(NATFLOW_OFFLOAD_MTK_HNAT_16K_4WAY)
#define NATFLOW_FASTNAT_TABLE_SIZE 16384
#define NATFLOW_FASTNAT_TABLE_WAYS 4
#elif defined(NATFLOW_OFFLOAD_MTK_HNAT_8K_4WAY)
#define NATFLOW_FASTNAT_TABLE_SIZE 8192
#define NATFLOW_FASTNAT_TABLE_WAYS 4
#elif NATFLOW_FASTNAT_MTK_HWNAT_4WAY || defined(CONFIG_X86) || defined(CONFIG_X86_64)
#define NATFLOW_FASTNAT_TABLE_SIZE 16384
#define NATFLOW_FASTNAT_TABLE_WAYS 4
#elif defined(CONFIG_64BIT) || defined(CONFIG_ARM) || defined(CONFIG_ARM64)
#define NATFLOW_FASTNAT_TABLE_SIZE 8192
#define NATFLOW_FASTNAT_TABLE_WAYS 2
#elif defined(CONFIG_ATH79) || defined(CONFIG_SOC_MT7620)
#define NATFLOW_FASTNAT_TABLE_SIZE 4096
#define NATFLOW_FASTNAT_TABLE_WAYS 2
#else
#define NATFLOW_FASTNAT_TABLE_SIZE 8192
#define NATFLOW_FASTNAT_TABLE_WAYS 2
#endif

/* Preserve the wire order of the adjacent TCP/UDP port fields. */
static __always_inline __be32 natflow_port_pair(__be16 source, __be16 dest)
{
	__be16 ports[2] = {source, dest};
	__be32 pair;

	memcpy(&pair, ports, sizeof(pair));
	return pair;
}

static __always_inline u32 natflow_hash_mix(u32 hv1, u32 hv2, u32 hv3)
{
	u32 hash;

	hash = (hv1 & hv2) | ((~hv1) & hv3);
	hash = (hash >> 24) | ((hash & 0xffffff) << 8);
	hash ^= hv1 ^ hv2 ^ hv3;
#if defined(NATFLOW_OFFLOAD_AN7563_SRAM_HASH)
	hash = (hash & 0x7f) ^
	       ((hash >> 7) & 0x7f) ^
	       ((hash >> 14) & 0x7f) ^
	       ((hash >> 21) & 0x7f) ^
	       (hash >> 28);
#else
	hash ^= hash >> 16;
#endif
#if NATFLOW_FASTNAT_TABLE_WAYS >= 4
	hash <<= 2;
#else
	hash <<= 1;
#endif
	hash &= NATFLOW_FASTNAT_TABLE_SIZE - 1;

	return hash;
}

static __always_inline u32 natflow_hash_v4_ports(__be32 saddr, __be32 daddr, __be32 ports)
{
	return natflow_hash_mix(ntohl(ports), ntohl(daddr), ntohl(saddr));
}

static inline u32 natflow_hash_v4(__be32 saddr, __be32 daddr, __be16 source, __be16 dest)
{
	return natflow_hash_v4_ports(saddr, daddr, natflow_port_pair(source, dest));
}

static __always_inline u32 natflow_hash_v6_ports(const __be32 saddr6[4], const __be32 daddr6[4], __be32 ports)
{
	return natflow_hash_mix(ntohl(saddr6[3] ^ daddr6[3] ^ ports),
	                        ntohl(saddr6[2] ^ daddr6[2] ^ daddr6[0]),
	                        ntohl(saddr6[1] ^ daddr6[1] ^ saddr6[0]));
}

static inline u32 natflow_hash_v6(const __be32 saddr6[4], const __be32 daddr6[4], __be16 source, __be16 dest)
{
	return natflow_hash_v6_ports(saddr6, daddr6, natflow_port_pair(source, dest));
}

static inline int natflow_hash_skip(u32 hash)
{
#if NATFLOW_HAVE_HW_OFFLOAD && !defined(NATFLOW_OFFLOAD_AN7563_SRAM_HASH)
	static const u8 skip[] = { 12, 25, 38, 51, 76, 89, 102 };
	u32 i = hash % 128;
	int k;

	if (!IS_ENABLED(CONFIG_SOC_MT7621))
		return 0;

	for (k = 0; k < ARRAY_SIZE(skip); k++) {
		if (i == skip[k]) {
			return 1;
		}
	}
#endif

	return 0;
}

#if NATFLOW_HAVE_HW_OFFLOAD
#if NATFLOW_FASTNAT_TABLE_SIZE > 8192
#define HWNAT_QUEUE_MAPPING_MAGIC      0x8000
#define HWNAT_QUEUE_MAPPING_MAGIC_MASK 0xc000
#define HWNAT_QUEUE_MAPPING_HASH_MASK  0x3fff
#else
#define HWNAT_QUEUE_MAPPING_MAGIC      0x8000
#define HWNAT_QUEUE_MAPPING_MAGIC_MASK 0xe000
#define HWNAT_QUEUE_MAPPING_HASH_MASK  0x1fff
#endif
#endif

#if !NATFLOW_VLAN_HWACCEL_CLEAR_TAG_IS_EXPORTED
static inline void __vlan_hwaccel_clear_tag(struct sk_buff *skb)
{
	skb->vlan_tci &= ~VLAN_TAG_PRESENT;
}
#endif

#endif /* _NATFLOW_H_ */
