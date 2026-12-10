#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/cred.h>
#include <linux/uidgid.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/version.h>
#include <linux/anon_inodes.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/proc_fs.h>
#include <linux/task_work.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/syscalls.h>

#include "abi.h"
#include "install.h"
#include "kgsl.h"
#include "mem.h"
#include "process_mem.h"
#include "syscall.h"
#include "touch.h"
#include "touch_v2.h"
#include "dfm_hwb.h"
#include "udp_capture.h"
#include "file_io.h"
#include "sf_groups.h"
#include "futex.h"
#include "pte_bp.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("DFM");
MODULE_DESCRIPTION("DFM lab debug module");

/* ---- ioctl dispatcher ---- */

static long drv_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    void __user *argp = (void __user *)arg;

    switch (cmd) {
    case DFM_IOCTL_PTE_INFO:
        return dfm_pte_info(argp);
    case DFM_IOCTL_PTE_SET:
        return dfm_pte_set(filp, argp);
    case DFM_IOCTL_PTE_READ:
        return dfm_pte_read(filp, argp);
    case DFM_IOCTL_PTE_RULES:
        return dfm_pte_rules(filp, argp);
    case DFM_IOCTL_PTE_CLEAR:
        return dfm_pte_clear(filp);
    case MEM_IOC_CAPABILITIES:
        return dfm_capabilities(argp);
    case MEM_IOC_FUTEX_WAITERS:
        return dfm_futex_waiters(filp, argp);
    case MEM_IOC_FUTEX_VALIDATE:
        return dfm_futex_validate(filp, argp);
    case UDP_IOC_BIND_FD:
        return udp_capture_bind_fd(argp);
    case UDP_IOC_READ_V2:
        return udp_capture_read_v2(argp);
    case MEM_IOC_OPEN_PROCESS_MEM:
        return mem_open_process_mem(filp, argp);
    case MEM_IOC_READ:
        return mem_read(argp);
    case MEM_IOC_READ_CACHE:
        return mem_read_cache(argp);
    case MEM_IOC_GET_PID:
        return mem_get_pid(argp);
    case MEM_IOC_GET_PIDS:
        return mem_get_pids(argp);
    case MEM_IOC_GET_MODULE_BASE:
        return mem_get_module_base(argp);
    case MEM_IOC_GET_MODULE_BASE2:
        return mem_get_module_base2(argp);
    case MEM_IOC_GET_MODULE_PATH:
        return mem_get_module_path(argp);
    case MEM_IOC_QUERY_MAPPING:
        return mem_query_mapping(argp);
    case MEM_IOC_QUERY_ACCESS:
        return mem_query_access(argp);
    case MEM_IOC_QUERY_SIGNAL:
        return mem_query_signal(argp);
    case TOUCH_IOC_INIT:
        return touch_init();
    case TOUCH_IOC_EVENT:
        return touch_event(argp);
    case TOUCH_IOC_INIT_V2:
        return touch_v2_init();
    case TOUCH_IOC_EVENT_V2:
        return touch_v2_event(argp);
    case TOUCH_IOC_GET_STATUS:
        return touch_get_status(argp);
    case MEM_IOC_GET_TLS:
        return mem_get_tls(argp);
    case MEM_IOC_GET_THREAD_TID:
        return mem_get_thread_tid(argp);
    case MEM_IOC_GET_THREAD_TIDS:
        return mem_get_thread_tids(argp);
    case MEM_IOC_GET_THREAD_STACK:
        return mem_get_thread_stack(argp);
    case MEM_IOC_EXECUTE_PACGA:
        return mem_execute_pacga(argp);
    case DFM_IOCTL_HWB_INFO:
        return dfm_hwb_info(argp);
    case DFM_IOCTL_HWB_SLOTS:
        return dfm_hwb_slots(argp);
    case DFM_IOCTL_HWB_SET:
        return dfm_hwb_set(filp, argp);
    case DFM_IOCTL_HWB_READ:
        return dfm_hwb_read(argp);
    case DFM_IOCTL_HWB_CLEAR:
        return dfm_hwb_clear();
    case DFM_IOCTL_KGSL_SYNCSOURCE_PEEK:
        return kgsl_syncsource_peek(argp);
    case DFM_IOCTL_KGSL_QUERY:
        return kgsl_query(argp);
    case UDP_IOC_INIT:
        return udp_capture_init(argp);
    case UDP_IOC_READ:
        return udp_capture_read(argp);
    case UDP_IOC_STOP:
        return udp_capture_stop();
    case DFM_FILE_IOC_READ:
        return dfm_file_read(argp);
    case DFM_FILE_IOC_WRITE:
        return dfm_file_write(argp);
    case DFM_CRED_IOC_ACQUIRE_SF_GROUPS:
        return dfm_sf_groups_acquire(argp);
    case DFM_CPU_CLOCK_IOC_SET_TARGET:
        return syscall_cpu_clock_set_target(argp);
    default:
        return -ENOTTY;
    }
}

static int drv_release(struct inode *inode, struct file *filp)
{
    dfm_pte_release(filp);
    dfm_futex_release(filp);
    dfm_hwb_release_owner(filp);
    udp_capture_stop();
    touch_v2_release_all();
    touch_release_all();
    return 0;
}

static const struct file_operations drv_fops = {
    .owner          = THIS_MODULE,
    .unlocked_ioctl = drv_ioctl,
    .compat_ioctl   = drv_ioctl,
    .release        = drv_release,
};

static int g_reboot_kprobe_registered;

/* ---- fd installation ---- */

int install_fd_to_user(int __user *outp)
{
    struct file *filp;
    int fd;

    if (!outp)
        return -EFAULT;

    if (!dfm_is_initial_root())
        return -EPERM;

    fd = get_unused_fd_flags(O_CLOEXEC);
    if (fd < 0) {
        if (copy_to_user(outp, &fd, sizeof(fd)))
            return -EFAULT;
        return fd;
    }

    filp = anon_inode_getfile("[dfm]", &drv_fops, NULL,
                              O_RDWR | O_CLOEXEC);
    if (IS_ERR(filp)) {
        int err = PTR_ERR(filp);

        put_unused_fd(fd);
        if (copy_to_user(outp, &err, sizeof(err)))
            return -EFAULT;
        return err;
    }

    if (copy_to_user(outp, &fd, sizeof(fd))) {
        pr_err("install fd copy_to_user failed\n");
        put_unused_fd(fd);
        fput(filp);
        return -EFAULT;
    }

    fd_install(fd, filp);
    return 0;
}

/* ---- task_work callback to install fd from process context ---- */

struct install_tw {
    struct callback_head cb;
    int __user *outp;
};

static void install_fd_tw_func(struct callback_head *cb)
{
    struct install_tw *tw =
        container_of(cb, struct install_tw, cb);

    install_fd_to_user(tw->outp);

    kfree(tw);
}

/* ---- reboot kprobe handler ---- */

static int reboot_handler_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *real_regs;
    int magic1, magic2;
    unsigned long arg4;
    struct install_tw *tw;

    if (!regs || !dfm_is_initial_root())
        return 0;

    /* ARM64 syscall wrapper: first arg is pointer to user pt_regs */
    real_regs = (struct pt_regs *)regs->regs[0];
    if (!real_regs)
        return 0;

    magic1 = (int)real_regs->regs[0];
    magic2 = (int)real_regs->regs[1];

    if (magic1 != INSTALL_MAGIC1 || magic2 != INSTALL_MAGIC2)
        return 0;

    arg4 = (unsigned long)real_regs->regs[3];

    tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
    if (!tw)
        return 0;

    tw->outp = (int __user *)arg4;
    tw->cb.func = install_fd_tw_func;

    if (task_work_add(current, &tw->cb, TWA_RESUME)) {
        kfree(tw);
        pr_warn("task_work_add failed\n");
    }

    return 0;
}

static struct kprobe kp_reboot = {
    .symbol_name = "__arm64_sys_reboot",
    .pre_handler = reboot_handler_pre,
};

/* ---- module init/exit ---- */

static bool __init proc_entry_exists(const char *name)
{
    struct path path;

    if (kern_path(name, 0, &path))
        return false;
    path_put(&path);
    return true;
}

static void __init remove_inte_proc_entries(void)
{
    /* Best-effort existence checks avoid removing already absent entries.
     * Checking existence only looks up the path; it does not open/read it. */
    if (proc_entry_exists("/proc/inte_ko"))
        remove_proc_entry("inte_ko", NULL);
    if (proc_entry_exists("/proc/inte_systbl"))
        remove_proc_entry("inte_systbl", NULL);
    if (proc_entry_exists("/proc/inte_status"))
        remove_proc_entry("inte_status", NULL);
}

static int __init mod_init(void)
{
    int ret;
    int syscall_ret;
    int reboot_ret;

    ret = mem_core_init();
    if (ret < 0) {
        pr_err("mem_core_init failed: %d\n", ret);
        return ret;
    }

    ret = dfm_file_io_init();
    if (ret < 0) {
        pr_err("dfm_file_io_init failed: %d\n", ret);
        mem_core_exit();
        return ret;
    }

    syscall_ret = syscall_hook_init();
    if (syscall_ret < 0)
        pr_warn("syscall install hook unavailable: %d\n", syscall_ret);

    reboot_ret = register_kprobe(&kp_reboot);
    if (reboot_ret < 0) {
        pr_warn("failed to register kprobe on reboot: %d\n", reboot_ret);
    } else {
        g_reboot_kprobe_registered = 1;
    }

    if (syscall_ret < 0 && reboot_ret < 0) {
        pr_err("no fd install entry registered\n");
        syscall_hook_exit();
        dfm_file_io_exit();
        mem_core_exit();
        return reboot_ret;
    }

    ret = syscall_cpu_clock_init();
    if (ret < 0)
        pr_warn("CPU-clock mitigation unavailable: %d\n", ret);

    ret = kgsl_hide_init();
    if (ret < 0)
        pr_warn("kgsl hide unavailable: %d\n", ret);

    ret = kgsl_hook_init();
    if (ret < 0)
        pr_warn("kgsl gpuobj hook unavailable: %d\n", ret);

    remove_inte_proc_entries();

    kobject_del(&THIS_MODULE->mkobj.kobj);

    pr_info("module loaded, syscall_nr=%d reboot_fallback=%d\n",
            syscall_hook_nr(), g_reboot_kprobe_registered);
    return 0;
}

static void __exit mod_exit(void)
{
    dfm_pte_exit();
    syscall_cpu_clock_exit();
    kgsl_hook_exit();
    kgsl_hide_exit();
    if (g_reboot_kprobe_registered) {
        unregister_kprobe(&kp_reboot);
        g_reboot_kprobe_registered = 0;
    }
    syscall_hook_exit();
    udp_capture_exit();
    dfm_hwb_exit();
    touch_v2_release_all();
    touch_exit();
    touch_v2_exit();
    dfm_file_io_exit();
    mem_core_exit();
    pr_info("module unloaded\n");
}

module_init(mod_init);
module_exit(mod_exit);
