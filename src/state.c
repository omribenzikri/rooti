#include <linux/types.h>
#include <linux/list.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/rcutree.h>
#include <linux/slab.h>
#include "utils.h"
#include "state.h"

struct rooti_pid_node {
    pid_t pid;
    struct list_head list;
    struct rcu_head rcu;
};

DEFINE_MUTEX(rooti_state_mutex);

int rooti_pid_add(struct list_head *list, pid_t pid)
{
    struct rooti_pid_node *node;
    int ret = 0;

    mutex_lock(&rooti_state_mutex);

    // Nothing should be done if PID is already present
    list_for_each_entry(node, list, list) {
        if (node->pid == pid)
            goto out;
    }

    node = kmalloc(sizeof(*node), GFP_KERNEL);
    if (node == NULL) {
        ROOTI_DEBUG("failed to allocate memory");
        ret = -ENOMEM;
        goto out;
    }

    node->pid = pid;
    INIT_LIST_HEAD(&node->list);
    list_add_tail_rcu(&node->list, list);
    mutex_unlock(&rooti_state_mutex);

out:
    mutex_unlock(&rooti_state_mutex);
    return ret;
}

bool rooti_pid_present(struct list_head *list, pid_t pid)
{
    struct rooti_pid_node *node;
    bool found = false;

    rcu_read_lock();
    list_for_each_entry_rcu(node, list, list) {
        if (node->pid == pid) {
            found = true;
            break;
        }
    }
    rcu_read_unlock();

    return found;
}

void rooti_pid_delete(struct list_head *list, pid_t pid)
{
    struct rooti_pid_node *node;

    mutex_lock(&rooti_state_mutex);
    list_for_each_entry(node, list, list) {
        if (node->pid == pid) {
            list_del_rcu(&node->list);
            kfree_rcu(node, rcu);
            break;
        }
    }
    mutex_unlock(&rooti_state_mutex);
}

void rooti_pid_clear(struct list_head *list)
{
    struct rooti_pid_node *node;
    struct rooti_pid_node *tmp;

    mutex_lock(&rooti_state_mutex);
    list_for_each_entry_safe(node, tmp, list, list) {
        list_del_rcu(&node->list);
        kfree_rcu(node, rcu);
    }
    mutex_unlock(&rooti_state_mutex);
}
