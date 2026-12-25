/* Private to natflow.ko. */
#ifndef _NATFLOW_DPI_PROVIDER_H_
#define _NATFLOW_DPI_PROVIDER_H_

#include <linux/rcupdate.h>
#include "natflow_dpi_lib.h"

extern const struct natflow_dpi_ops __rcu *natflow_dpi_library;
int natflow_dpi_provider_init(void);
void natflow_dpi_provider_exit(void);
struct seq_file;
void natflow_dpi_provider_show(struct seq_file *m);

#endif
