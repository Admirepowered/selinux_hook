/*
 * Rate/level gate for every log line this module emits.
 *
 * Default level is 0: the module prints NOTHING.  A probe-heavy device (one
 * zygote-spawned detector can retry a SELinux check thousands of times a
 * second) otherwise floods dmesg and pushes real kernel faults out of the ring.
 *
 * Enable output on demand through ctl0:
 *     su ... ctl0 <kpm> "log 1"    errors only
 *     su ... ctl0 <kpm> "log 2"    errors + warnings
 *     su ... ctl0 <kpm> "log 3"    full diagnostics
 *     su ... ctl0 <kpm> "log 0"    silent again (default)
 *
 * Load-failure paths (and only those) also honour level 0 textually: if the
 * module cannot even install its hooks, the reason must still be visible, so
 * kp_log_err() at level 0 is dropped too -- use "log 1" when debugging a load.
 */

#ifndef __SELINUX_HOOK_LOG_H
#define __SELINUX_HOOK_LOG_H

#include <ktypes.h>
#include <log.h>

#define KP_LOG_SILENT 0
#define KP_LOG_ERROR 1
#define KP_LOG_WARN 2
#define KP_LOG_INFO 3

extern int kp_log_level;

static inline bool kp_log_at_least(int level)
{
    return kp_log_level >= level;
}

/* Keep these variadic macros thin: the format string is still compiled, so a
 * level-0 build cannot hide a type error. */
#define kp_loge(fmt, ...)                     \
    do {                                      \
        if (kp_log_at_least(KP_LOG_ERROR))    \
            printk("[selinux_hook] " fmt, ##__VA_ARGS__); \
    } while (0)

#define kp_logw(fmt, ...)                     \
    do {                                      \
        if (kp_log_at_least(KP_LOG_WARN))     \
            printk("[selinux_hook] " fmt, ##__VA_ARGS__); \
    } while (0)

#define kp_logi(fmt, ...)                     \
    do {                                      \
        if (kp_log_at_least(KP_LOG_INFO))     \
            printk("[selinux_hook] " fmt, ##__VA_ARGS__); \
    } while (0)

/* Verbose, single-shot or bounded diagnostics. */
#define kp_logd(fmt, ...) kp_logi(fmt, ##__VA_ARGS__)

#endif /* __SELINUX_HOOK_LOG_H */
