#ifndef _ROOTI_UTILS_H
#define _ROOTI_UTILS_H

#include <linux/printk.h>
#include <linux/mutex_types.h>
#include <linux/notifier.h>
#include <linux/seq_file.h>
#include <linux/bpf.h>
#include <linux/module.h>
#include <net/sock.h>
#include "config.h"

#ifdef ROOTI_DEBUG_LOGGING
#define ROOTI_DEBUG(fmt, ...) printk(KERN_DEBUG "rooti: " fmt "\n", ##__VA_ARGS__)
#else
#define ROOTI_DEBUG(fmt, ...) ((void)0)
#endif

struct rooti_sym_repo {
    unsigned long *tainted_mask;
    struct seq_operations *kallsyms_op;
    struct seq_operations *show_ftrace_seq_ops;
    struct mutex *module_mutex;
    struct blocking_notifier_head *module_notify_list;

    unsigned long (*kallsyms_lookup_name)(const char *);
    int (*do_syslog)(int, char *, int, int);
    void (*mod_sysfs_teardown)(struct module *);
    void (*module_arch_cleanup)(struct module *);
    void (*module_unload_free)(struct module *);
    void (*module_destroy_params)(const struct kernel_param *, unsigned);
    void (*mod_tree_remove)(struct module *);
    void (*module_bug_cleanup)(struct module *);
    void (*module_arch_freeing_init)(struct module *);
   	void (*klp_module_going)(struct module *);
	void (*ftrace_release_mod)(struct module *);
	int (*__sk_attach_prog)(struct bpf_prog *, struct sock *);
};

extern struct rooti_sym_repo rooti_sym_repo;

int rooti_resolve_syms(void);

void rooti_unprotect_memory(void);
void rooti_protect_memory(void);

#endif
