/*
 * Ported from KernelPatch kernel/patch/include/selinux_sepolicy.h
 *
 * KernelSU-style deep copy of the clean SELinux policy: serialize the still
 * stock live policy with security_read_policy(), rebuild a fully independent
 * policydb from the blob with policydb_read() and load the initial SIDs into our
 * own sidtab.  context/access/setprocattr queries then answer against that copy
 * instead of the (post-reload) live one.
 *
 * This header is deliberately free of the native SELinux wrappers: the module
 * declares the ss/ ABI itself, so there is no clash with security.h's
 * kfunc-based inline wrappers.
 */

#ifndef __SELINUX_HOOK_SEPOLICY_H
#define __SELINUX_HOOK_SEPOLICY_H

#include <ktypes.h>

struct av_decision;

/* vmalloc/vfree with the *_noprof fallback (GKI 6.12 renamed them). */
void *kp_vmalloc(unsigned long size);
void kp_vfree(const void *addr);

void kp_kernel_str_free(void *p);

/* Resolve the ss/ symbols and install the query redirects for this kernel. */
int selinux_sepolicy_init(void);

/* KernelSU-style deep copy of the current clean policy.  Called from the
 * post-fs-data "before" event, where the live policy is still untouched. */
int selinux_sepolicy_snapshot(void);

/* Idempotent: make sure the security_load_policy capture hook is in place, so
 * the boot-time platform policy loads are recorded. */
void selinux_sepolicy_install_load_hook(void);

bool selinux_sepolicy_backup_ready(void);

bool selinux_sepolicy_snapshot_dirty(void);

/* True while we are serializing the policy ourselves: the /policy read hook
 * must not answer that call with a copy of an older blob. */
bool selinux_sepolicy_internal_read(void);

#define KP_CLEAN_EVAL_NONE 0
#define KP_CLEAN_EVAL_QUERY 1
#define KP_CLEAN_EVAL_SETPROCATTR 2

int selinux_sepolicy_clean_eval_enter(int mode);
void selinux_sepolicy_clean_eval_leave(void);

bool selinux_sepolicy_query_hooks_ready(void);
void selinux_sepolicy_flush_sidtab_sync(void);

/* Query helpers that answer against the deep copy. */
int selinux_sepolicy_context_to_sid(const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp);
int selinux_sepolicy_context_str_to_sid(const char *scontext, u32 *out_sid, gfp_t gfp);
int selinux_sepolicy_sid_to_context(u32 sid, char **scontext, u32 *scontext_len);
int selinux_sepolicy_live_context_to_sid(const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp);
void selinux_sepolicy_compute_av_user(u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd);

void *selinux_sepolicy_policydb(void);
void *selinux_sepolicy_sidtab(void);
u32 selinux_sepolicy_init_max_sid(void);

u32 selinux_sepolicy_clean_seq(void);
u32 selinux_sepolicy_clean_policyload(void);
#define KP_AVD_CLEAN_SEQNO 1

int selinux_sepolicy_clean_deny_unknown(void);

#endif /* __SELINUX_HOOK_SEPOLICY_H */
