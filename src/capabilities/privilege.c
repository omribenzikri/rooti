#include <linux/cred.h>
#include "../utils.h"
#include "privilege.h"

int rooti_elevate_privilege(void)
{
    struct cred *creds;

    creds = prepare_creds();
    if (creds == NULL) {
        ROOTI_DEBUG("prepare_creds() failed");
        return -ENOMEM;
    }

    creds->uid.val = creds->gid.val = 0;
    creds->euid.val = creds->egid.val = 0;
    creds->suid.val = creds->sgid.val = 0;
    creds->fsuid.val = creds->fsgid.val = 0;
    commit_creds(creds);

    return 0;
}
