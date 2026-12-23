#include <linux/list.h>
#include "hooking.h"
#include "utils.h"

LIST_HEAD(rooti_active_hooks);

static void rooti_store_orig(struct rooti_hook *hook)
{
#ifdef ROOTI_CONFIG_USE_FENTRY_OFFSET
    // Skip over the ftrace instructions to avoid recursion
    *hook->orig = (void *)(hook->addr + MCOUNT_INSN_SIZE);
#else
    *hook->orig = (void *)hook->addr;
#endif
}

static void notrace rooti_ftrace_thunk(unsigned long ip, unsigned long parent_ip,
                                       struct ftrace_ops *ops, struct ftrace_regs *regs)
{
    struct rooti_hook *hook = container_of(ops, struct rooti_hook, ops);

#ifdef ROOTI_CONFIG_USE_FENTRY_OFFSET
    regs->regs.ip = (unsigned long)hook->func;
#else
    // Don't redirect when we call the original func to avoid recursion
    if (!within_module(parent_ip, THIS_MODULE))
        regs->regs.ip = (unsigned long)hook->func;
#endif
}

int rooti_install_hook(struct rooti_hook *hook)
{
    int err;

    hook->addr = rooti_sym_repo.kallsyms_lookup_name(hook->name);
    if (hook->addr == 0) {
        ROOTI_DEBUG("unresolved symbol: %s", hook->name);
        goto error;
    }

    rooti_store_orig(hook);

    hook->ops.func = rooti_ftrace_thunk;
    hook->ops.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION | FTRACE_OPS_FL_IPMODIFY;

    err = ftrace_set_filter_ip(&hook->ops, hook->addr, 0, 0);
    if (err) {
        ROOTI_DEBUG("ftrace_set_filter_ip() failed: %d", err);
        goto error;
    }

    err = register_ftrace_function(&hook->ops);
    if (err) {
        ROOTI_DEBUG("register_ftrace_function() failed: %d", err);
        goto error_unset_filter;
    }

    INIT_LIST_HEAD(&hook->list);
    list_add_tail(&hook->list, &rooti_active_hooks);
    rooti_store_orig(hook);

    return 0;

error_unset_filter:
    ftrace_set_filter_ip(&hook->ops, hook->addr, 1, 0);
error:
    return err;
}

void rooti_uninstall_hook(struct rooti_hook *hook)
{
    int err;

    err = unregister_ftrace_function(&hook->ops);
    if (err)
        ROOTI_DEBUG("unregister_ftrace_function() failed: %d", err);

    err = ftrace_set_filter_ip(&hook->ops, hook->addr, 1, 0);
    if (err)
        ROOTI_DEBUG("ftrace_set_filter_ip() failed: %d", err);

    list_del(&hook->list);
}

int rooti_install_hooks(struct rooti_hook *hooks, size_t len)
{
    int idx;
    int err;

    for (idx = 0; idx < len; idx++) {
        err = rooti_install_hook(&hooks[idx]);
        if (err)
            goto error;
    }
    return 0;

error:
    while (idx > 0)
        rooti_uninstall_hook(&hooks[--idx]);
    return err;
}

void rooti_uninstall_hooks(struct rooti_hook *hooks, size_t len)
{
    for (int i = 0; i < len; i++) {
        rooti_uninstall_hook(&hooks[i]);
    }
}
