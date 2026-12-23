#ifndef _ROOTI_HOOKING_H
#define _ROOTI_HOOKING_H

#include <linux/ftrace.h>
#include <linux/list.h>
#include "config.h"

#ifndef ROOTI_USE_FENTRY_OFFSET
#pragma GCC optimize("-fno-optimize-sibling-calls")
#endif

// On 64 bit systems, the syscall handler symbols are prefixed with '__x64_'.
#ifdef CONFIG_X86_64
#define ROOTI_SYSCALL_NAME(name) ("__x64_" name)
#else
#define ROOTI_SYSCALL_NAME(name) (name)
#endif

#define ROOTI_HOOK(_name, _hook, _orig) \
{ \
    .name = (_name),            \
    .func = (void *)(_hook),    \
    .orig = (void **)(_orig)    \
}

struct rooti_hook {
    char *name;
    void *func;
    void **orig;
    unsigned long addr;
    struct ftrace_ops ops;
    struct list_head list;
};

int rooti_install_hook(struct rooti_hook *hook);
int rooti_install_hooks(struct rooti_hook *hooks, size_t len);
void rooti_uninstall_hook(struct rooti_hook *hook);
void rooti_uninstall_hooks(struct rooti_hook *hooks, size_t len);

extern struct list_head rooti_active_hooks;

#endif
