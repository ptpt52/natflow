/* Private to natflow.ko. */
#ifndef _NATFLOW_DPI_PROVIDER_H_
#define _NATFLOW_DPI_PROVIDER_H_

#include <linux/rcupdate.h>
#include "natflow_dpi_lib.h"

extern const struct natflow_dpi_ops __rcu *natflow_dpi_library;
/* Keep the RCU read lock that supplied ops until the last use of the result. */
const struct natflow_dpi_app_meta *
natflow_dpi_active_app_rcu(const struct natflow_dpi_ops *ops, u32 id);
int natflow_dpi_provider_init(void);
void natflow_dpi_provider_exit(void);
struct seq_file;
void natflow_dpi_provider_show(struct seq_file *m);

#endif
