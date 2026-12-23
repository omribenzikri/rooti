#ifndef _ROOTI_HIDING_PROC_H
#define _ROOTI_HIDING_PROC_H

#include <linux/types.h>
#include <linux/list.h>

extern struct list_head rooti_hidden_pids;

bool rooti_proc_is_hidden(pid_t pid);

#endif
