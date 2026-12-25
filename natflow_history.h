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

/* Only copy values. Borrowed pointers expire when the callback returns. */
struct natflow_final_flow {
	union nf_inet_addr user_ip;
	u32 app_id;
	u8 family;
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
