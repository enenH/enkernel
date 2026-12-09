#ifndef INSTALL_H
#define INSTALL_H

#include <linux/cred.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/user_namespace.h>

static inline bool dfm_is_initial_root(void)
{
    const struct cred *cred = current_cred();

    return cred->user_ns == &init_user_ns &&
           uid_eq(cred->uid, GLOBAL_ROOT_UID) &&
           uid_eq(cred->euid, GLOBAL_ROOT_UID);
}

int install_fd_to_user(int __user *outp);

#endif /* INSTALL_H */
