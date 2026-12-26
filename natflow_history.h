/* DPI state and by-value accounting at conntrack unlink. */
#ifndef _NATFLOW_HISTORY_H_
#define _NATFLOW_HISTORY_H_

#include <linux/netfilter.h>

enum natflow_flow_state {
	NATFLOW_FLOW_UNTRACKED,
	NATFLOW_FLOW_MATCHED,
	NATFLOW_FLOW_UNKNOWN,
	NATFLOW_FLOW_PENDING,
};

/* High half of dpi_automaton: host evidence, then the terminal reason.
 * Zero also covers pre-upgrade connections that have no such evidence. */
#define NATFLOW_DPI_MISS_SHIFT 16
#define NATFLOW_DPI_MISS_SOURCE 0x7fU
#define NATFLOW_DPI_MISS_NO_SNI 0x80U
#define NATFLOW_DPI_MISS_MASK (0xffU << NATFLOW_DPI_MISS_SHIFT)
#define NATFLOW_DPI_END_SHIFT 24

enum natflow_dpi_end {
	NATFLOW_DPI_END_NONE,
	NATFLOW_DPI_END_BUDGET,
	NATFLOW_DPI_END_TRANSPORT,
	NATFLOW_DPI_END_ACCT_LIMIT,
	NATFLOW_DPI_END_NO_CANDIDATE,
	NATFLOW_DPI_END_ABORTED,
};

/* Only copy values. Borrowed pointers expire when the callback returns. */
struct natflow_final_flow {
	union nf_inet_addr user_ip;
	u32 app_id;
	u8 family;
	u8 host_miss, end, quic_diag;
	enum natflow_flow_state state;
	u64 upload_packets, upload_bytes;
	u64 download_packets, download_bytes;
};

extern const char * const natflow_flow_states[];

struct seq_file;
void natflow_history_init(void);
void natflow_history_account(const struct natflow_final_flow *flow);
int natflow_history_control(const char *cmd);
void natflow_history_show(struct seq_file *m);
void natflow_history_exit(void);

#endif /* _NATFLOW_HISTORY_H_ */
