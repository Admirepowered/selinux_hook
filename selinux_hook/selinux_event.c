/*
 * post-fs-data event driver — ported from KernelPatch's
 * kernel/patch/common/user_event.c + selinux_hide_post_fs_data().
 *
 * KernelPatch drives the SELinux work from the reported boot events instead of
 * guessing a moment: "post-fs-data"/"before" fires while the live policy is
 * still the untouched boot policy, which is exactly when the KernelSU-style
 * deep copy must be taken.  A bare "post-fs-data" (no args, older managers) is
 * treated like "before"; "after" is the finalize point where the filters are
 * switched on, once apd/Magisk have finished reloading the policy.
 *
 * Reports arrive through `su ... event <name> <args>` (KernelPatch supercmd),
 * which lands in report_user_event() and then reaches the .kpm.event section
 * callback below.
 */

#include <selinux_event.h>
#include <selinux_sepolicy.h>
#include <selinux_hook.h>
#include <kp_log.h>

#include <ktypes.h>
#include <common.h>
#include <log.h>
#include <ksyms.h>
#include <kallsyms.h>
#include <kpmodule.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/string.h>
#include <uapi/asm-generic/errno.h>
#include <uapi/asm-generic/fcntl.h>

/* KernelPatch's builtin selinux_hide gates the whole feature on this file; we
 * keep the same contract so a manager can opt in per device. */
#define KP_SELINUX_HIDE_FILE "/data/adb/ap/selinux_hook"
#define KP_SELINUX_HIDE_STRICT_FILE "/data/adb/ap/selinux_hook_strict"
/* Also accept the KernelPatch builtin naming, so an existing setup keeps working. */
#define KP_SELINUX_HIDE_FILE_ALT "/data/adb/ap/selinux_hide"
#define KP_SELINUX_HIDE_STRICT_FILE_ALT "/data/adb/ap/selinux_hide_strict"

#define KP_O_RDONLY 0

typedef struct file *(*kp_filp_open_fn)(const char *filename, int flags, umode_t mode);
typedef int (*kp_filp_close_fn)(struct file *filp, fl_owner_t id);

static kp_filp_open_fn kp_filp_open;
static kp_filp_close_fn kp_filp_close;

static bool g_event_inited;
static bool g_hooks_installed;
static bool g_approved;          /* opt-in file seen at "before" */
static bool g_pending_install;   /* "before" ran, "after" not seen yet */
static bool g_saw_before;
static bool g_saw_after;
static bool g_saw_boot_completed;
static u32 g_event_count;

static bool kp_streq_base(const char *a, const char *b)
{
    size_t i;

    if (!a || !b) return 0;
    for (i = 0; b[i]; i++) {
        if (a[i] != b[i]) return false;
    }
    return a[i] == 0;
}

static void kp_event_init_symbols(void)
{
    if (g_event_inited) return;
    g_event_inited = true;

    kp_filp_open = (kp_filp_open_fn)kallsyms_lookup_name("filp_open");
    kp_filp_close = (kp_filp_close_fn)kallsyms_lookup_name("filp_close");
    if (!kp_filp_open || !kp_filp_close)
        kp_logw("[selinux_hook] event: filp_open/filp_close unresolved open=%px close=%px\n",
                (void *)kp_filp_open, (void *)kp_filp_close);
}

static bool kp_file_exists(const char *path)
{
    struct file *filp;

    if (!kp_filp_open || !kp_filp_close || !path) return false;
    filp = kp_filp_open(path, KP_O_RDONLY, 0);
    if (!filp || IS_ERR(filp)) return false;
    kp_filp_close(filp, 0);
    return true;
}

static bool kp_opt_in_present(void)
{
    return kp_file_exists(KP_SELINUX_HIDE_FILE) || kp_file_exists(KP_SELINUX_HIDE_FILE_ALT);
}

static bool kp_strict_present(void)
{
    return kp_file_exists(KP_SELINUX_HIDE_STRICT_FILE) || kp_file_exists(KP_SELINUX_HIDE_STRICT_FILE_ALT);
}

/* "garbage"/"off" style opt-out: the live behaviour of the filters is decided
 * by selinux_hook.c, so only the enable path lives here. */
static void kp_event_before(void)
{
    int rc;

    kp_logi("[selinux_hook] event: post-fs-data before\n");
    g_saw_before = true;

    /* Resolve ss/ symbols FIRST: the snapshot below needs the resolved
     * policydb_read/policydb_load_isids. */
    selinux_sepolicy_init();

    /* The live policy is still the untouched boot policy here: deep-copy it so
     * the context/access/setprocattr hooks answer against the clean policy even
     * after apd/Magisk reload it. */
    rc = selinux_sepolicy_snapshot();
    kp_logi("[selinux_hook] sepolicy: snapshot rc=%d\n", rc);

    if (selinux_sepolicy_snapshot_dirty() && kp_strict_present()) {
        kp_logw("[selinux_hook] event: strict file present and the snapshot already carries a manager "
                "domain, refusing to enable\n");
        return;
    }

    if (rc == 0) {
        g_approved = true;
        g_pending_install = true;
        kp_logi("[selinux_hook] event: post-fs-data before done (ready=%d dirty=%d)\n",
                selinux_sepolicy_backup_ready() ? 1 : 0, selinux_sepolicy_snapshot_dirty() ? 1 : 0);
    }
}

static void kp_event_after(void)
{
    int rc;

    kp_logi("[selinux_hook] event: post-fs-data after\n");
    g_saw_after = true;

    if (!g_pending_install) {
        kp_logi("[selinux_hook] event: no snapshot taken at before, nothing to finalize\n");
        return;
    }
    if (!g_approved) {
        kp_logi("[selinux_hook] event: snapshot was not approved, skip\n");
        return;
    }

    rc = selinux_hook_enable_clean_policy();
    if (rc) kp_logw("[selinux_hook] event: enable clean policy rc=%d\n", rc);
    else g_hooks_installed = true;

    g_pending_install = false;
    kp_logi("[selinux_hook] event: post-fs-data after done (installed=%d)\n", g_hooks_installed ? 1 : 0);
}

static void kp_event_boot_completed(void)
{
    kp_logi("[selinux_hook] event: boot-completed\n");
    g_saw_boot_completed = true;

    /* Anything still queued against the clean sidtab is pushed into the live one
     * once the system is up, so later sidtab_hash_stats reads stay believable. */
    selinux_sepolicy_flush_sidtab_sync();
}

static long kp_event_dispatch(const char *event, const char *args)
{
    if (!event) return -EINVAL;
    args = args ? args : "";

    /* Plain increment: an atomic RMW here would be lowered into an
     * __aarch64_ldadd4 libcall, which the KPM loader cannot resolve. */
    *(volatile u32 *)&g_event_count = *(volatile u32 *)&g_event_count + 1;

    if (kp_streq_base(event, "post-fs-data")) {
        if (kp_streq_base(args, "before") || args[0] == '\0')
            kp_event_before();
        else if (kp_streq_base(args, "after"))
            kp_event_after();
        else
            kp_logi("[selinux_hook] event: post-fs-data args=%s (ignored)\n", args);
        return 0;
    }

    if (kp_streq_base(event, "boot-completed")) {
        kp_event_boot_completed();
        return 0;
    }

    if (kp_streq_base(event, "services") || kp_streq_base(event, "late-init") ||
        kp_streq_base(event, "early-init") || kp_streq_base(event, "init")) {
        /* Boot ordering is only interesting for the log here. */
        kp_logi("[selinux_hook] event: %s args=%s\n", event, args);
        return 0;
    }

    if (kp_streq_base(event, "uid_listener") && kp_streq_base(args, "package-list-updated")) {
        kp_logi("[selinux_hook] event: package-list-updated\n");
        return 0;
    }

    kp_logi("[selinux_hook] event: %s args=%s (no handler)\n", event, args);
    return 0;
}

static long selinux_hook_event(const char *event, const char *args, void *__user reserved)
{
    (void)reserved;
    return kp_event_dispatch(event, args);
}

KPM_EVENT(selinux_hook_event);

/* Called from selinux_hook's init() so the opt-in file helper is resolved and
 * the load-capture hook is in place before init's own policy loads. */
int selinux_hook_event_init(void)
{
    kp_event_init_symbols();
    selinux_sepolicy_init();
    selinux_sepolicy_install_load_hook();
    kp_logi("[selinux_hook] event: init done (opt_in=%d)\n", kp_opt_in_present() ? 1 : 0);
    return 0;
}

/* The platform policy is loaded by userspace init long before post-fs-data, so
 * the capture hook must already be installed when the module loads. */
int selinux_hook_event_boot_init(void)
{
    kp_event_init_symbols();
    selinux_sepolicy_install_load_hook();
    return 0;
}

bool selinux_hook_event_saw_post_fs_data(void)
{
    return g_saw_before && g_saw_after;
}

const char *selinux_hook_event_state(void)
{
    if (g_saw_after) return "after";
    if (g_saw_before) return "before";
    if (g_saw_boot_completed) return "boot-completed";
    return "idle";
}
