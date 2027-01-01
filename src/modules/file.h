#ifndef _ROOTI_MODULES_FILE_H
#define _ROOTI_MODULES_FILE_H

#include <linux/list.h>
#include <linux/path.h>

struct rooti_file_ref {
    struct list_head list;
    struct path path;
};

struct rooti_file_trace_ops {
    struct list_head list;
    struct rooti_file_ref ref;
    struct {
        int (*read)(char *buf, size_t *size);
    } cbs;
};

struct rooti_file_ref *rooti_file_reference(const char *name);
void rooti_file_release(struct rooti_file_ref *ref);

void rooti_file_hide(struct rooti_file_ref *ref);
void rooti_file_unhide(struct rooti_file_ref *ref);

void rooti_file_trace(struct rooti_file_trace_ops *ops);
void rooti_file_untrace(struct rooti_file_trace_ops *ops);

int rooti_file_module_load(void);
void rooti_file_module_unload(void);

#endif
