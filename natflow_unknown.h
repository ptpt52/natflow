/* Optional diagnostics, independent of history accounting. */
#ifndef _NATFLOW_UNKNOWN_H_
#define _NATFLOW_UNKNOWN_H_

struct nf_conntrack_tuple;
struct natflow_final_flow;
struct seq_file;

const char *natflow_unknown_end(unsigned int reason);
const char *natflow_unknown_miss(unsigned int source);
const char *natflow_unknown_reason(unsigned int end, unsigned int miss);
const char *natflow_unknown_quic(unsigned int end, unsigned int miss, unsigned int diag);
int natflow_unknown_control(const char *value);
void natflow_unknown_show(struct seq_file *m);
void natflow_unknown_init(void);
void natflow_unknown_exit(void);
void natflow_unknown_account(const struct nf_conntrack_tuple *tuple,
                             const struct natflow_final_flow *flow, unsigned int upload);
#endif
