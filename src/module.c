#include <linux/types.h>
#include "utils.h"
#include "module.h"

int rooti_module_load(struct rooti_module *module)
{
    int err;

    if (module->load == NULL)
        return 0;

    err = module->load();
    if (err) {
        ROOTI_DEBUG("failed to initialize module: '%s': %d", module->name, err);
        return err;
    }

    return 0;
}

void rooti_module_unload(struct rooti_module *module)
{
    if (module->unload == NULL)
        return;

    module->unload();
}

int rooti_modules_load(struct rooti_module *modules, size_t len)
{
    int idx;
    int err;

    for (idx = 0; idx < len; idx++) {
        err = rooti_module_load(&modules[idx]);
        if (err)
            goto error;
    }

    return 0;

error:
    while (idx > 0)
        rooti_module_unload(&modules[--idx]);
    return err;
}

void rooti_modules_unload(struct rooti_module *modules, size_t len)
{
    for (int i = 0; i < len; i++)
        rooti_module_unload(&modules[i]);
}
