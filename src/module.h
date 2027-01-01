#ifndef _ROOTI_MODULE_H
#define _ROOTI_MODULE_H

#include <linux/types.h>

#define ROOTI_MODULE(_name, _load, _unload) \
{ \
    .name = (_name),    \
    .load = (_load),    \
    .unload = (_unload) \
}

struct rooti_module {
    const char *name;
    int (*load)(void);
    void (*unload)(void);
};

int rooti_module_load(struct rooti_module *module);
void rooti_module_unload(struct rooti_module *module);

int rooti_modules_load(struct rooti_module *modules, size_t len);
void rooti_modules_unload(struct rooti_module *modules, size_t len);

#endif
