/* Interface between the resident DPI core and one replaceable classifier. */
#ifndef _NATFLOW_DPI_LIB_H_
#define _NATFLOW_DPI_LIB_H_

#include <linux/types.h>
#include <linux/stddef.h>

#define NATFLOW_DPI_LIB_ABI 1
#define NATFLOW_DPI_STATE_VERSION 1
#define NATFLOW_DPI_NAME_LEN 48
#define NATFLOW_DPI_CATALOG_MAX 4096
#define NATFLOW_DPI_PAYLOAD_INSPECT_MAX 96
#define NATFLOW_DPI_INSPECT_LIMIT 512
#define NATFLOW_DPI_AUTOMATON_CLAIMED 0x8000u

struct natflow_dpi_app_meta {
	u32 app_id;
	u32 category_id;
	u32 proto;
	char name[NATFLOW_DPI_NAME_LEN];
};

static inline const struct natflow_dpi_app_meta *
natflow_dpi_find(const struct natflow_dpi_app_meta *apps, unsigned int count, u32 id)
{
	unsigned int lo = 0, hi = count;

	while (lo < hi) {
		unsigned int mid = lo + (hi - lo) / 2;

		if (id == apps[mid].app_id)
			return &apps[mid];
		if (id < apps[mid].app_id)
			hi = mid;
		else
			lo = mid + 1;
	}
	return NULL;
}

/* Payload is borrowed for this call only. Only inspect_len bytes are readable.
 * Ports are from the original tuple in network byte order. Direction uses
 * NATFLOW_L7_DIR_*. A claimed state suppresses the core DNS probe.
 */
struct natflow_dpi_packet {
	const unsigned char *payload;
	u32 payload_len;
	u16 inspect_len;
	u16 state;
	__be16 client_port;
	__be16 server_port;
	u8 l4proto;
	u8 direction;
};

struct natflow_dpi_result {
	u32 app_id;
	u16 source; /* With app_id == 0, HTTP reports a Host lookup miss only. */
	u16 state; /* Pending if nonzero and no match. Zero ends detection. */
};

/* Callbacks run inside rcu_read_lock(), possibly with ct->lock held.
 * All fields and the sorted catalog must remain immutable until unregister.
 */
struct natflow_dpi_ops {
	u32 abi_version;
	u32 state_version;
	u32 library_version;
	u32 catalog_revision;
	u32 app_count;
	const struct natflow_dpi_app_meta *apps;
	u32 (*match_host)(const unsigned char *host, unsigned int len);
	void (*match_packet)(const struct natflow_dpi_packet *packet,
	                     struct natflow_dpi_result *result);
	unsigned int (*pull_len)(u8 l4proto, unsigned int payload_len);
};

int natflow_dpi_register(const struct natflow_dpi_ops *ops);
void natflow_dpi_unregister(const struct natflow_dpi_ops *ops);

#endif
