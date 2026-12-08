#define pr_fmt(fmt) KBUILD_MODNAME ": file_io: " fmt

#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fadvise.h>
#include <linux/fdtable.h>
#include <linux/kdev_t.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init_task.h>
#include <linux/kernel.h>
#include <linux/kallsyms.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/version.h>
#include <linux/xarray.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#include <linux/filelock.h>
#endif

#include "abi.h"
#include "file_io.h"

#define DFM_FILE_ROOT "/data/adb"
#define DFM_FILE_PREFIX DFM_FILE_ROOT "/"
#define DFM_MODEL_ROOT DFM_FILE_ROOT "/model"
#define DFM_MODEL_PREFIX DFM_MODEL_ROOT "/"
#define DFM_FILE_WRITE_FLAGS \
    (DFM_FILE_WRITE_CREATE | DFM_FILE_WRITE_TRUNCATE)

/* Newer kernels provide an explicit helper after removing the open flag.
 * Resolve it through the symbol lookup already required by this module. */
#ifndef __FMODE_NONOTIFY
static struct file *(*g_dentry_open_nonotify)(const struct path *, int,
                                             const struct cred *);
#endif

static struct cred *g_file_cred;
static DEFINE_MUTEX(g_file_io_lock);

static bool valid_leaf_name(const char *name)
{
    return name[0] != '\0' && !strchr(name, '/') &&
           strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
}

/* Only writes retain the historical /data/adb leaf restriction. */
static int validate_path(struct dfm_file_io_req *req, bool writing,
                         bool *model_path)
{
    const char *path;
    const char *name;
    size_t prefix_len = sizeof(DFM_FILE_PREFIX) - 1;

    if (model_path) *model_path = false;
    if (!memchr(req->path, '\0', sizeof(req->path))) return -ENAMETOOLONG;
    path = req->path;
    if (!writing) return path[0] == '/' ? 0 : -EINVAL;

    if (strncmp(path, DFM_FILE_PREFIX, prefix_len) != 0 ||
        path[prefix_len] == '\0')
        return -EACCES;

    name = path + prefix_len;
    if (!valid_leaf_name(name))
        return -EACCES;
    return 0;
}

static int validate_buffer(const struct dfm_file_io_req *req, bool writing)
{
    if (writing && req->size > DFM_FILE_IO_MAX)
        return -E2BIG;
    if (req->offset > LLONG_MAX ||
        req->size > (uint64_t)LLONG_MAX - req->offset)
        return -EOVERFLOW;
    if (req->size != 0 &&
        (req->buf == 0 ||
         !access_ok(u64_to_user_ptr(req->buf),
                    (size_t)req->size)))
        return -EFAULT;
    return 0;
}

static struct file *open_resolved_file(const struct path *resolved, int flags)
{
    struct inode *inode = d_inode(resolved->dentry);
    struct file_lock_context *flctx = smp_load_acquire(&inode->i_flctx);
    int mask = MAY_WRITE, ret;

    /* Reject leased files before dentry_open -> break_lease can signal the holder. */
    if (flctx && !list_empty_careful(&flctx->flc_lease))
        return ERR_PTR(-EWOULDBLOCK);
    /* Read has no extra inode-type or permission prechecks. WRITE retains them. */
    if ((flags & O_ACCMODE) != O_RDONLY) {
        if (!S_ISREG(inode->i_mode)) return ERR_PTR(-EINVAL);
        if (IS_APPEND(inode) || IS_IMMUTABLE(inode)) return ERR_PTR(-EPERM);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
        ret = inode_permission(mnt_idmap(resolved->mnt), inode, mask);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
        ret = inode_permission(mnt_user_ns(resolved->mnt), inode, mask);
#else
        ret = inode_permission(inode, mask);
#endif
        if (ret) return ERR_PTR(ret);
    }
#ifdef __FMODE_NONOTIFY
    return dentry_open(resolved, flags | __FMODE_NONOTIFY, current_cred());
#else
    if (!g_dentry_open_nonotify) return ERR_PTR(-EOPNOTSUPP);
    return g_dentry_open_nonotify(resolved, flags, current_cred());
#endif
}

static struct file *open_config_file(const char *path, int flags)
{
    struct path resolved;
    struct file *file;
    int ret = kern_path(path, (flags & O_ACCMODE) == O_RDONLY ? LOOKUP_FOLLOW : 0, &resolved);
    if (ret) return ERR_PTR(ret);
    if ((flags & O_ACCMODE) != O_RDONLY && S_ISLNK(d_inode(resolved.dentry)->i_mode)) file = ERR_PTR(-ELOOP);
    else file = open_resolved_file(&resolved, flags);
    path_put(&resolved);
    return file;
}

static long copy_result_to_user(void __user *arg,
                                struct dfm_file_io_req *req)
{
    if (copy_to_user(arg, req, sizeof(*req)))
        return -EFAULT;
    return 0;
}

static struct file *target_file(int pid, unsigned int fd)
{
    struct task_struct *task;
    struct file *file = NULL;
    struct files_struct *files;
    struct fdtable *table;
    int ret;

    rcu_read_lock();
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (task)
        get_task_struct(task);
    rcu_read_unlock();
    if (!task)
        return ERR_PTR(-ESRCH);

    /* Match KGSL_QUERY's delegated driver-fd authorization and locked lookup.
     * Never refcount a file from a lockless, potentially recycled fdtable slot. */
    ret = mutex_lock_killable(&task->signal->cred_guard_mutex);
    if (ret)
        goto out;
    ret = -EBADF;
    task_lock(task);
    files = task->files;
    if (files) {
        spin_lock(&files->file_lock);
        table = files_fdtable(files);
        if (fd < table->max_fds) {
            file = rcu_dereference_raw(table->fd[fd]);
            if (file)
                get_file(file);
        }
        spin_unlock(&files->file_lock);
    } else {
        ret = -ESRCH;
    }
    task_unlock(task);
    mutex_unlock(&task->signal->cred_guard_mutex);
out:
    put_task_struct(task);
    return file ? file : ERR_PTR(ret);
}

static void clear_read_output(struct dfm_file_io_req *req)
{
    req->out_size = req->out_file_size = req->out_position = 0;
    req->out_inode = req->out_device = req->out_max_offset = 0;
    req->out_mode = req->out_access = req->out_errno = 0;
}

static int validate_read_request(struct dfm_file_io_req *req)
{
    bool info = req->flags & DFM_FILE_READ_INFO;
    if (req->abi_version != DFM_FILE_IO_ABI_VERSION || req->reserved ||
        (req->flags & ~(DFM_FILE_READ_INFO | DFM_FILE_READ_SOURCE_FD))) return -EINVAL;
    if (info && (req->size || req->buf || req->offset)) return -EINVAL;
    if (req->flags & DFM_FILE_READ_SOURCE_FD) {
        if (req->pid <= 0 || req->target_fd > INT_MAX ||
            memchr_inv(req->path, 0, sizeof(req->path))) return -EINVAL;
    } else {
        int ret;
        if (req->pid || req->target_fd) return -EINVAL;
        ret = validate_path(req, false, NULL);
        if (ret) return ret;
    }
    return validate_buffer(req, false);
}

static void sample_file(struct dfm_file_io_req *req, struct file *file)
{
    struct inode *inode = file_inode(file);
    mutex_lock(&file->f_pos_lock);
    req->out_position = file->f_pos;
    mutex_unlock(&file->f_pos_lock);
    req->out_file_size = i_size_read(inode);
    req->out_inode = inode->i_ino;
    req->out_device = new_encode_dev(inode->i_sb->s_dev);
    req->out_mode = inode->i_mode;
    req->out_max_offset = inode->i_sb->s_maxbytes;
    req->out_access = ((file->f_mode & FMODE_READ) ? DFM_FILE_ACCESS_READ : 0) |
        ((file->f_mode & FMODE_PREAD) ? DFM_FILE_ACCESS_PREAD : 0) |
        ((file->f_mode & FMODE_LSEEK) ? DFM_FILE_ACCESS_SEEK : 0);
}

long dfm_file_read(void __user *arg)
{
    struct dfm_file_io_req req;
    const struct cred *saved;
    struct file *target = NULL, *file = NULL;
    void *buffer = NULL;
    loff_t pos;
    u64 done = 0;
    long ret;
    if (copy_from_user(&req, arg, sizeof(req))) return -EFAULT;
    clear_read_output(&req);
    ret = validate_read_request(&req);
    if (ret) goto reply;
    if (!g_file_cred) { ret = -ENODEV; goto reply; }
    if (req.flags & DFM_FILE_READ_SOURCE_FD) {
        target = target_file(req.pid, req.target_fd);
        if (IS_ERR(target)) {
            ret = PTR_ERR(target); target = NULL;
            if (ret == -EBADF) { req.out_errno = EBADF; ret = 0; }
            goto reply;
        }
        sample_file(&req, target);
        if (req.flags & DFM_FILE_READ_INFO) { ret = 0; goto cleanup; }
    }
    saved = override_creds(g_file_cred);
    file = target ? open_resolved_file(&target->f_path, O_RDONLY | O_NOATIME | O_NONBLOCK | O_CLOEXEC) :
        open_config_file(req.path, O_RDONLY | O_NOATIME | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (IS_ERR(file) && PTR_ERR(file) == -EPERM) {
        file = target ? open_resolved_file(&target->f_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC) :
            open_config_file(req.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    }
    if (IS_ERR(file)) {
        req.out_errno = -PTR_ERR(file); file = NULL; ret = 0; goto restore;
    }
    if (!target) sample_file(&req, file);
    /* Opening may run filesystem callbacks, but no target flags/private state
     * or f_pos are ever mutated; the separate file already has NONOTIFY. */
    if ((req.flags & DFM_FILE_READ_INFO) || !req.size) { ret = 0; goto restore; }
    file->f_mode |= FMODE_RANDOM;
    buffer = kmalloc(PAGE_SIZE, GFP_KERNEL);
    if (!buffer) { ret = -ENOMEM; goto restore; }
    pos = req.offset;
    ret = 0;
    {
        bool reg = S_ISREG(file_inode(file)->i_mode) && file->f_mapping;
        bool has_pending_evict = false;
        pgoff_t pending_evict_idx = 0;

        while (done < req.size) {
            size_t chunk = min_t(u64, req.size - done, PAGE_SIZE);
            pgoff_t first_idx = pos >> PAGE_SHIFT;
            pgoff_t last_idx = (pos + chunk - 1) >> PAGE_SHIFT;
            bool evict_first = false, evict_last = false;
            ssize_t count;

            if (signal_pending(current)) { ret = -EINTR; break; }
            if (reg) {
                if (has_pending_evict && pending_evict_idx == first_idx) {
                    evict_first = true;
                    has_pending_evict = false;
                } else {
                    if (has_pending_evict) {
                        vfs_fadvise(file, (loff_t)pending_evict_idx << PAGE_SHIFT,
                                    PAGE_SIZE, POSIX_FADV_DONTNEED);
                        has_pending_evict = false;
                    }
                    rcu_read_lock();
                    evict_first = xa_load(&file->f_mapping->i_pages, first_idx) == NULL;
                    rcu_read_unlock();
                }
                if (last_idx != first_idx) {
                    rcu_read_lock();
                    evict_last = xa_load(&file->f_mapping->i_pages, last_idx) == NULL;
                    rcu_read_unlock();
                }
            }
            count = kernel_read(file, buffer, chunk, &pos);
            if (reg) {
                if (count <= 0) {
                    if (evict_first)
                        vfs_fadvise(file, (loff_t)first_idx << PAGE_SHIFT,
                                    PAGE_SIZE, POSIX_FADV_DONTNEED);
                    if (last_idx != first_idx && evict_last)
                        vfs_fadvise(file, (loff_t)last_idx << PAGE_SHIFT,
                                    PAGE_SIZE, POSIX_FADV_DONTNEED);
                } else {
                    pgoff_t next_idx = pos >> PAGE_SHIFT;
                    if (next_idx == first_idx) {
                        if (evict_first) {
                            has_pending_evict = true;
                            pending_evict_idx = first_idx;
                        }
                        if (last_idx != first_idx && evict_last)
                            vfs_fadvise(file, (loff_t)last_idx << PAGE_SHIFT,
                                        PAGE_SIZE, POSIX_FADV_DONTNEED);
                    } else {
                        if (evict_first)
                            vfs_fadvise(file, (loff_t)first_idx << PAGE_SHIFT,
                                        PAGE_SIZE, POSIX_FADV_DONTNEED);
                        if (last_idx != first_idx && evict_last) {
                            if (next_idx == last_idx) {
                                has_pending_evict = true;
                                pending_evict_idx = last_idx;
                            } else {
                                vfs_fadvise(file, (loff_t)last_idx << PAGE_SHIFT,
                                            PAGE_SIZE, POSIX_FADV_DONTNEED);
                            }
                        }
                    }
                }
            }
            if (count < 0) { req.out_errno = -count; break; }
            if (!count) break;
            if ((size_t)count > chunk) { ret = -EIO; break; }
            if (copy_to_user(u64_to_user_ptr(req.buf + done), buffer, count)) {
                ret = -EFAULT; break;
            }
            done += count;
            if ((size_t)count < chunk) break;
            cond_resched();
        }
        if (reg && has_pending_evict)
            vfs_fadvise(file, (loff_t)pending_evict_idx << PAGE_SHIFT,
                        PAGE_SIZE, POSIX_FADV_DONTNEED);
    }
    if (!ret && !req.out_errno) req.out_size = done;
restore:
    if (file) filp_close(file, NULL);
    revert_creds(saved);
cleanup:
    if (target) fput(target);
    kfree(buffer);
reply:
    if (ret || req.out_errno) {
        int error = req.out_errno;
        clear_read_output(&req); req.out_errno = error;
    }
    if (copy_to_user(arg, &req, sizeof(req))) return -EFAULT;
    return ret;
}

long dfm_file_write(void __user *arg)
{
    struct dfm_file_io_req req;
    const struct cred *old_cred;
    struct file *file = NULL;
    char *buffer = NULL;
    loff_t pos;
    uint64_t done = 0;
    int open_flags = O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    long ret;

    if (copy_from_user(&req, arg, sizeof(req)))
        return -EFAULT;
    req.out_size = 0;
    req.out_file_size = 0;

    if (__kuid_val(current_uid()) != 0 && __kuid_val(current_uid()) != 1000)
        return -EACCES;
    if (req.abi_version != DFM_FILE_IO_ABI_VERSION || req.pid || req.target_fd ||
        (req.flags & ~DFM_FILE_WRITE_FLAGS) != 0 || req.reserved != 0)
        return -EINVAL;
    /* Creation and truncation emit inode/directory events independently of
     * the file's NONOTIFY mode. Reject them before lookup or mutation. */
    if (req.flags & DFM_FILE_WRITE_FLAGS)
        return -EOPNOTSUPP;
    ret = validate_path(&req, true, NULL);
    if (ret)
        return ret;
    ret = validate_buffer(&req, true);
    if (ret)
        return ret;
    if (!g_file_cred)
        return -ENODEV;

    if (req.size != 0) {
        buffer = kmalloc(min_t(size_t, (size_t)req.size, PAGE_SIZE),
                         GFP_KERNEL);
        if (!buffer)
            return -ENOMEM;
    }

    mutex_lock(&g_file_io_lock);
    old_cred = override_creds(g_file_cred);
    file = open_config_file(req.path, open_flags);
    if (IS_ERR(file)) {
        ret = PTR_ERR(file);
        file = NULL;
        goto out;
    }
    if (!S_ISREG(file_inode(file)->i_mode)) {
        ret = -EINVAL;
        goto out;
    }

    pos = (loff_t)req.offset;
    while (done < req.size) {
        size_t chunk = min_t(uint64_t, req.size - done, PAGE_SIZE);
        ssize_t count;

        if (copy_from_user(buffer,
                           u64_to_user_ptr(req.buf + done),
                           chunk)) {
            ret = -EFAULT;
            goto out;
        }
        count = kernel_write(file, buffer, chunk, &pos);
        if (count < 0) {
            ret = count;
            goto out;
        }
        if (count == 0) {
            ret = -EIO;
            goto out;
        }
        done += count;
    }

    req.out_size = done;
    req.out_file_size = (uint64_t)i_size_read(file_inode(file));
    ret = 0;

out:
    if (file)
        filp_close(file, NULL);
    revert_creds(old_cred);
    mutex_unlock(&g_file_io_lock);
    kfree(buffer);
    if (ret)
        return ret;
    return copy_result_to_user(arg, &req);
}

int dfm_file_io_init(void)
{
    struct cred *cred;
    const char *secctx = "u:r:ksu:s0";
    int ret;

#ifndef __FMODE_NONOTIFY
    g_dentry_open_nonotify = (void *)kallsyms_lookup_name(
        "dentry_open_nonotify.cfi_jt");
    if (!g_dentry_open_nonotify)
        g_dentry_open_nonotify = (void *)kallsyms_lookup_name(
            "dentry_open_nonotify");
    /* Keep the module's other services available on vendor kernels without
     * this helper. File requests fail explicitly instead of opening noisily. */
    if (!g_dentry_open_nonotify)
        pr_warn("nonotify open unavailable; file I/O returns EOPNOTSUPP\n");
#endif

    cred = prepare_kernel_cred(&init_task);
    if (!cred)
        return -ENOMEM;

    /* Keep init_task's root identity, but use the root manager's SELinux
     * domain for file I/O. An unknown context returns -EINVAL; do not
     * treat allocation or permission failures as a missing KSU domain. */
    ret = set_security_override_from_ctx(cred, secctx);
    if (ret == -EINVAL) {
        secctx = "u:r:magisk:s0";
        ret = set_security_override_from_ctx(cred, secctx);
    }
    if (ret == -EINVAL) {
        secctx = "u:r:su:s0";
        ret = set_security_override_from_ctx(cred, secctx);
    }
    if (ret) {
        pr_err("failed to set file I/O context %s: %d\n", secctx, ret);
    }

    g_file_cred = cred;
    pr_info("file I/O context: %s\n", secctx);
    return 0;
}

void dfm_file_io_exit(void)
{
    if (g_file_cred) {
        put_cred(g_file_cred);
        g_file_cred = NULL;
    }
}
