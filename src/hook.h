#ifndef _ROOTI_HOOK_H
#define _ROOTI_HOOK_H

#include <linux/types.h>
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

#define ROOTI_HOOK(_name, _func, _orig) \
{ \
    .name = (_name),            \
    .func = (void *)(_func),    \
    .orig = (void **)(_orig)    \
}

struct rooti_hook {
    const char *name;
    void *func;
    void **orig;
    unsigned long addr;
    struct ftrace_ops ops;
    struct list_head list;
};

int rooti_hook_install(struct rooti_hook *hook);
void rooti_hook_uninstall(struct rooti_hook *hook);

int rooti_hooks_install(struct rooti_hook *hooks, size_t len);
void rooti_hooks_uninstall(struct rooti_hook *hooks, size_t len);

bool rooti_hook_exists_for_addr(unsigned long addr);

#endif
