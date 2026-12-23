#ifndef _ROOTI_STATE_H
#define _ROOTI_STATE_H

#include <linux/types.h>
#include <linux/list.h>

int rooti_pid_add(struct list_head *list, pid_t pid);
bool rooti_pid_present(struct list_head *list, pid_t pid);
void rooti_pid_delete(struct list_head *list, pid_t pid);
void rooti_pid_clear(struct list_head *list);

#endif
