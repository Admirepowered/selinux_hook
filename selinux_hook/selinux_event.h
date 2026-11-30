/*
 * post-fs-data event driver (ported from KernelPatch user_event.c /
 * selinux_hide_post_fs_data).  See selinux_event.c.
 */

#ifndef __SELINUX_HOOK_EVENT_H
#define __SELINUX_HOOK_EVENT_H

#include <ktypes.h>
#include <stdbool.h>

/* Resolve helpers and install the policy-load capture hook.  Safe to call
 * repeatedly. */
int selinux_hook_event_init(void);
int selinux_hook_event_boot_init(void);

bool selinux_hook_event_saw_post_fs_data(void);
const char *selinux_hook_event_state(void);

#endif /* __SELINUX_HOOK_EVENT_H */
