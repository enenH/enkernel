// SPDX-License-Identifier: GPL-2.0-only
#define pr_fmt(fmt) KBUILD_MODNAME ": sf_avc: " fmt

#include <linux/errno.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "sf_avc.h"

#ifndef __nocfi
#define __nocfi
#endif

#if defined(CONFIG_SECURITY_SELINUX) && defined(CONFIG_KRETPROBES)
/* Use the target kernel's declarations, including its gfp_t/CFI types. */
#include "avc.h"
#include "ss/services.h"
#include "ss/conditional.h"

static const char sf_context[] = "u:r:surfaceflinger:s0";
static const char netd_context[] = "u:r:netd:s0";
static const char display_context[] = "u:object_r:display_service:s0";
static char service_manager_class[] = "service_manager";
static u32 sf_sid;
static u32 netd_sid;
static bool sf_registered;
static struct kretprobe sf_probe;
static struct kretprobe display_probe;
static bool display_registered;
static bool display_wanted;
static bool display_cache_dirty;
static DEFINE_MUTEX(sf_lifecycle_lock);
static struct selinux_state *sf_state;
static typeof(&security_get_classes) sf_get_classes;
static typeof(&security_get_permissions) sf_get_permissions;
static typeof(&security_set_bools) sf_set_bools;

struct sf_display_config {
    u32 source;
    u32 target;
    u32 find;
    u32 seqno;
    u16 tclass;
    bool enabled;
};

struct sf_display_call {
    struct av_decision *avd;
    u32 source;
    u32 target;
    u16 tclass;
};

static DEFINE_SPINLOCK(display_config_lock);
static struct sf_display_config display_config;
static void sf_display_refresh_workfn(struct work_struct *work);
static DECLARE_WORK(display_refresh_work, sf_display_refresh_workfn);

/* The selinux_state argument was removed in Linux 6.4. The supported GKI
 * families are 5.10/5.15/6.1 and 6.6/6.12/6.18 respectively. Check the public
 * AVC declaration at build time as well, so a backport cannot silently use
 * the wrong SID registers. Only the source and target SIDs are read. */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
#define DFM_AVC_SSID_REG 1
typedef int (*dfm_avc_noaudit_t)(struct selinux_state *, u32, u32, u16,
                               u32, unsigned int, struct av_decision *);
typedef void (*dfm_compute_av_user_t)(struct selinux_state *, u32, u32,
                                    u16, struct av_decision *);
#else
#define DFM_AVC_SSID_REG 0
typedef int (*dfm_avc_noaudit_t)(u32, u32, u16, u32, unsigned int,
                               struct av_decision *);
typedef void (*dfm_compute_av_user_t)(u32, u32, u16, struct av_decision *);
#endif
static_assert(__same_type(typeof(&avc_has_perm_noaudit), dfm_avc_noaudit_t),
              "Unsupported SELinux AVC argument layout");
static_assert(__same_type(typeof(&security_compute_av_user), dfm_compute_av_user_t),
              "Unsupported SELinux userspace AVC argument layout");

/* Resolve and verify the exact context in sleepable module-init context.
 * No allocation, policy lookup, credential change or name lookup occurs in
 * either probe handler. A pre-policy fallback SID must not be accepted. */
static int __nocfi sf_resolve_sid(const char *expected_context,
                                u32 expected_length, u32 *sid)
{
    typeof(&security_context_to_sid) context_to_sid;
    typeof(&security_sid_to_context) sid_to_context;
    char *context = NULL;
    u32 context_len = 0;
    int ret;

    context_to_sid = (void *)kallsyms_lookup_name("security_context_to_sid");
    sid_to_context = (void *)kallsyms_lookup_name("security_sid_to_context");
    if (!context_to_sid || !sid_to_context)
        return -ENOENT;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
    ret = context_to_sid(sf_state, expected_context, expected_length, sid, GFP_KERNEL);
#else
    ret = context_to_sid(expected_context, expected_length, sid, GFP_KERNEL);
#endif
    if (ret)
        return ret;
    if (!*sid || *sid == SECSID_WILD)
        return -EINVAL;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
    ret = sid_to_context(sf_state, *sid, &context, &context_len);
#else
    ret = sid_to_context(*sid, &context, &context_len);
#endif
    if (!ret && (!context || context_len != expected_length ||
                 memcmp(context, expected_context, expected_length)))
        ret = -EINVAL;
    kfree(context);
    return ret;
}

static struct sf_display_config sf_display_snapshot(void)
{
    struct sf_display_config config;
    unsigned long flags;

    spin_lock_irqsave(&display_config_lock, flags);
    config = display_config;
    spin_unlock_irqrestore(&display_config_lock, flags);
    return config;
}

static void sf_display_publish(struct sf_display_config config)
{
    unsigned long flags;

    spin_lock_irqsave(&display_config_lock, flags);
    display_config = config;
    spin_unlock_irqrestore(&display_config_lock, flags);
}

static void sf_display_request_refresh(void)
{
    unsigned long flags;

    /* Serialize capability-reader scheduling with the stop publication, too:
     * unregister_kretprobe only drains probe handlers, not ioctl readers. */
    spin_lock_irqsave(&display_config_lock, flags);
    if (READ_ONCE(display_wanted))
        schedule_work(&display_refresh_work);
    spin_unlock_irqrestore(&display_config_lock, flags);
}

static void sf_free_names(char **names, u32 count)
{
    u32 i;

    for (i = 0; i < count; ++i)
        kfree(names[i]);
    kfree(names);
}

/* policy_mutex pins the policy while the native helpers enumerate its raw
 * class/permission numbers. service_manager is a userspace class: kernel
 * SECCLASS_* / permission constants are not its policy numbering. */
static int __nocfi sf_display_resolve(struct selinux_policy *policy,
                                    struct sf_display_config *config)
{
    char **names = NULL;
    u32 count = 0;
    u32 i;
    int ret;

    ret = sf_resolve_sid(sf_context, sizeof(sf_context), &config->source);
    if (ret)
        return ret;
    ret = sf_resolve_sid(display_context, sizeof(display_context), &config->target);
    if (ret)
        return ret;

    /* Supported trees use either int* or u32* for these 32-bit counts.
     * Keep each function pointer's exact native type, including CFI. */
    ret = sf_get_classes(policy, &names, (void *)&count);
    if (ret)
        return ret; /* Native helper owns partial-allocation cleanup. */
    for (i = 0; i < count; ++i) {
        if (names[i] && !strcmp(names[i], service_manager_class) && i < 65535)
            config->tclass = i + 1;
    }
    sf_free_names(names, count);
    if (!config->tclass)
        return -ENOENT;

    ret = sf_get_permissions(policy, service_manager_class, &names, (void *)&count);
    if (ret)
        return ret;
    for (i = 0; i < count; ++i) {
        if (names[i] && !strcmp(names[i], "find") && i < 32)
            config->find = 1U << i;
    }
    sf_free_names(names, count);
    return config->find ? 0 : -ENOENT;
}

/* Recommit the unchanged boolean values using SELinux's own RCU policy-copy
 * operation. It advances the real latest_granting sequence and sends BOTH
 * netlink and mmap-status notifications, as well as flushing kernel caches.
 * Merely sending a synthetic sequence would make future decisions stale;
 * merely flushing the kernel AVC would leave ServiceManager's cache intact.
 * No allow rule, boolean value, enforcing mode or task credential is changed.
 * Caller holds policy_mutex; policy can be freed by a successful call. */
static int __nocfi sf_recommit_policy(struct selinux_policy *policy)
{
    u32 count = policy->policydb.p_bools.nprim;
    int *values = NULL;
    u32 i;
    int ret;

    if (policy->latest_granting == U32_MAX)
        return -EOVERFLOW;
    if (count) {
        values = kcalloc(count, sizeof(*values), GFP_KERNEL);
        if (!values)
            return -ENOMEM;
        for (i = 0; i < count; ++i)
            values[i] = policy->policydb.bool_val_to_struct[i]->state;
    }
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
    ret = sf_set_bools(sf_state, count, values);
#else
    ret = sf_set_bools(count, values);
#endif
    kfree(values);
    return ret;
}

static struct selinux_policy *sf_locked_policy(void)
{
    return rcu_dereference_protected(sf_state->policy,
                                    lockdep_is_held(&sf_state->policy_mutex));
}

static int sf_display_activate(struct selinux_policy *policy)
{
    struct sf_display_config config = {};
    int ret = sf_display_resolve(policy, &config);

    if (ret)
        return ret;
    if (policy->latest_granting == U32_MAX)
        return -EOVERFLOW;
    config.seqno = policy->latest_granting + 1;
    config.enabled = true;
    /* Publish before the new policy and its notifications become visible.
     * Old in-flight decisions cannot match this new sequence. */
    sf_display_publish(config);
    ret = sf_recommit_policy(policy);
    if (ret) {
        sf_display_publish((struct sf_display_config){});
        return ret;
    }
    WRITE_ONCE(display_cache_dirty, true);
    pr_info("display find enabled: source=%u target=%u class=%u mask=0x%x seq=%u\n",
            config.source, config.target, config.tclass, config.find, config.seqno);
    return 0;
}

static void sf_display_refresh_workfn(struct work_struct *work)
{
    struct selinux_policy *policy;
    struct sf_display_config config;
    int ret = 0;

    mutex_lock(&sf_state->policy_mutex);
    if (!READ_ONCE(display_wanted))
        goto out;
    policy = sf_locked_policy();
    config = sf_display_snapshot();
    if (policy && config.enabled && config.seqno == policy->latest_granting)
        goto out;
    sf_display_publish((struct sf_display_config){});
    ret = policy ? sf_display_activate(policy) : -EAGAIN;
out:
    mutex_unlock(&sf_state->policy_mutex);
    if (ret)
        pr_warn_ratelimited("display policy refresh failed: %d; grant disabled\n", ret);
}

static int sf_display_enter(struct kretprobe_instance *instance, struct pt_regs *regs)
{
    struct sf_display_call *call = (void *)instance->data;

    if (!READ_ONCE(display_wanted))
        return 1;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
    if ((void *)regs->regs[0] != sf_state)
        return 1;
#endif
    call->source = (u32)regs->regs[DFM_AVC_SSID_REG];
    call->target = (u32)regs->regs[DFM_AVC_SSID_REG + 1];
    call->tclass = (u16)regs->regs[DFM_AVC_SSID_REG + 2];
    call->avd = (void *)regs->regs[DFM_AVC_SSID_REG + 3];
    return call->avd ? 0 : 1;
}
NOKPROBE_SYMBOL(sf_display_enter);

static int sf_display_return(struct kretprobe_instance *instance, struct pt_regs *regs)
{
    const struct sf_display_call *call = (void *)instance->data;
    struct sf_display_config config;

    if (!READ_ONCE(display_wanted))
        return 0;
    config = sf_display_snapshot();
    if (!config.enabled || call->avd->seqno != config.seqno) {
        /* A policy reload may renumber userspace classes and permissions.
         * Fail closed until sleepable work resolves and publishes a new set. */
        sf_display_request_refresh();
        return 0;
    }
    if (call->source == config.source && call->target == config.target &&
        call->tclass == config.tclass)
        call->avd->allowed |= config.find;
    return 0;
}
NOKPROBE_SYMBOL(sf_display_return);

static int sf_avc_enter(struct kretprobe_instance *instance, struct pt_regs *regs)
{
    const u32 sid = READ_ONCE(sf_sid);
    const u32 network_sid = READ_ONCE(netd_sid);
    const u32 source = (u32)regs->regs[DFM_AVC_SSID_REG];

    /* Match the AVC subject, not current->comm/current credentials or tsid:
     * socket/file subjects may differ from the currently executing task. */
    if (sid && source == sid)
        return 0;
    /* fwmarkd must receive and operate on SF-labelled socket descriptors.
     * The explicitly supported reverse direction covers every AVC class
     * and permission, but only the exact netd source and SF target pair. */
    return sid && network_sid && source == network_sid &&
           (u32)regs->regs[DFM_AVC_SSID_REG + 1] == sid ? 0 : 1;
}
NOKPROBE_SYMBOL(sf_avc_enter);

static int sf_avc_return(struct kretprobe_instance *instance, struct pt_regs *regs)
{
    /* Entry admitted the SF source or the exact netd->SF SID pair.
     * As in kernel_draw's VFS probe, keep the native ABI/PAC return path and
     * leave av_decision, AVC caches, policy and audit handling untouched. */
    if ((int)regs_return_value(regs) == -EACCES)
        regs_set_return_value(regs, 0);
    return 0;
}
NOKPROBE_SYMBOL(sf_avc_return);

static void sf_stop_probes(void)
{
    WRITE_ONCE(display_wanted, false);
    sf_display_publish((struct sf_display_config){});
    if (display_registered) {
        unregister_kretprobe(&display_probe);
        display_registered = false;
        if (display_probe.nmissed || display_probe.kp.nmissed)
            pr_warn("display missed return=%d entry=%lu; original decisions retained\n",
                    display_probe.nmissed, display_probe.kp.nmissed);
    }
    /* No probe can queue more work after unregister has drained its handlers.
     * Do not hold policy_mutex while waiting for the refresh worker. */
    cancel_work_sync(&display_refresh_work);
    sf_display_publish((struct sf_display_config){});
    if (sf_registered) {
        WRITE_ONCE(sf_registered, false);
        unregister_kretprobe(&sf_probe);
        if (sf_probe.nmissed || sf_probe.kp.nmissed)
            pr_warn("AVC missed return=%d entry=%lu; original decisions retained\n",
                    sf_probe.nmissed, sf_probe.kp.nmissed);
    }
    WRITE_ONCE(sf_sid, 0);
    WRITE_ONCE(netd_sid, 0);
}

int dfm_sf_avc_init(void)
{
    struct selinux_policy *policy;
    u32 sid = 0;
    u32 network_sid = 0;
    int ret = 0;

    mutex_lock(&sf_lifecycle_lock);
    if (sf_registered) {
        ret = dfm_sf_avc_ready() ? 0 : -EAGAIN;
        goto out;
    }
    if (display_cache_dirty) {
        ret = -EBUSY;
        goto out;
    }
    sf_state = (void *)kallsyms_lookup_name("selinux_state");
    sf_get_classes = (void *)kallsyms_lookup_name("security_get_classes");
    sf_get_permissions = (void *)kallsyms_lookup_name("security_get_permissions");
    sf_set_bools = (void *)kallsyms_lookup_name("security_set_bools");
    if (!sf_state || !sf_get_classes || !sf_get_permissions || !sf_set_bools) {
        pr_err("display policy helpers unavailable\n");
        ret = -ENOENT;
        goto out;
    }
    mutex_lock(&sf_state->policy_mutex);
    policy = sf_locked_policy();
    if (!policy || !policy->latest_granting) {
        ret = -EAGAIN;
        goto unlock_policy;
    }
    ret = sf_resolve_sid(sf_context, sizeof(sf_context), &sid);
    if (ret) {
        pr_err("cannot resolve %s: %d\n", sf_context, ret);
        goto unlock_policy;
    }
    ret = sf_resolve_sid(netd_context, sizeof(netd_context), &network_sid);
    if (ret) {
        pr_err("cannot resolve %s: %d\n", netd_context, ret);
        goto unlock_policy;
    }
    WRITE_ONCE(sf_sid, sid);
    WRITE_ONCE(netd_sid, network_sid);
    sf_probe = (struct kretprobe) {
        .kp.symbol_name = "avc_denied",
        .entry_handler = sf_avc_enter,
        .handler = sf_avc_return,
        /* Exhaustion retains the original denial; it never broadens scope. */
        .maxactive = 256,
    };
    ret = register_kretprobe(&sf_probe);
    if (ret) {
        pr_err("avc_denied probe registration failed: %d\n", ret);
        goto unlock_policy;
    }
    WRITE_ONCE(sf_registered, true);
    display_probe = (struct kretprobe) {
        .kp.symbol_name = "security_compute_av_user",
        .entry_handler = sf_display_enter,
        .handler = sf_display_return,
        .data_size = sizeof(struct sf_display_call),
        .maxactive = 256,
    };
    WRITE_ONCE(display_wanted, true);
    ret = register_kretprobe(&display_probe);
    if (ret) {
        pr_err("security_compute_av_user probe registration failed: %d\n", ret);
        goto unlock_policy;
    }
    display_registered = true;
    ret = sf_display_activate(policy);
    if (ret)
        goto unlock_policy;
    pr_info("avc_denied enabled for source %s (sid=%u), "
            "netd (sid=%u) socket handoff ready\n", sf_context, sid,
            network_sid);
unlock_policy:
    mutex_unlock(&sf_state->policy_mutex);
    if (ret)
        sf_stop_probes();
out:
    mutex_unlock(&sf_lifecycle_lock);
    return ret;
}

int dfm_sf_avc_exit(void)
{
    struct selinux_policy *policy;
    int ret = 0;

    mutex_lock(&sf_lifecycle_lock);
    sf_stop_probes();
    if (display_cache_dirty) {
        mutex_lock(&sf_state->policy_mutex);
        policy = sf_locked_policy();
        ret = policy ? sf_recommit_policy(policy) : -EAGAIN;
        mutex_unlock(&sf_state->policy_mutex);
        if (!ret)
            WRITE_ONCE(display_cache_dirty, false);
        else
            pr_err("display cache revocation failed: %d; unload must retry\n", ret);
    }
    mutex_unlock(&sf_lifecycle_lock);
    return ret;
}

bool dfm_sf_avc_ready(void)
{
    struct sf_display_config config;
    struct selinux_policy *policy;
    bool ready;

    if (!READ_ONCE(sf_registered) || !READ_ONCE(display_wanted))
        return false;
    config = sf_display_snapshot();
    rcu_read_lock();
    policy = rcu_dereference(sf_state->policy);
    ready = policy && config.enabled &&
            READ_ONCE(policy->latest_granting) == config.seqno;
    rcu_read_unlock();
    if (!ready)
        sf_display_request_refresh();
    return ready;
}
#else
int dfm_sf_avc_init(void)
{
    pr_err("SELinux and return probes are required\n");
    return -EOPNOTSUPP;
}

int dfm_sf_avc_exit(void) { return 0; }
bool dfm_sf_avc_ready(void) { return false; }
#endif
