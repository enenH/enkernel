/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef DFM_PTE_BP_H
#define DFM_PTE_BP_H
#include <linux/types.h>
struct file;
struct mm_struct;
long dfm_pte_info(void __user *arg);
long dfm_pte_set(struct file *owner, void __user *arg);
long dfm_pte_read(struct file *owner, void __user *arg);
long dfm_pte_rules(struct file *owner, void __user *arg);
long dfm_pte_clear(struct file *owner);
/* Return zero if this exact mm/page is an active BRK shadow and copied from
 * its saved clean image; return -ENOENT when the range is not shadowed. */
int dfm_pte_copy_original_page(struct mm_struct *mm, unsigned long address,
                               void *buffer, size_t length);
void dfm_pte_release(struct file *owner);
void dfm_pte_exit(void);
#endif
