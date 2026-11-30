/*
 * Ported from KernelPatch kernel/patch/common/selinux_sepolicy.c
 *
 * KernelSU-style deep copy of the clean SELinux policy, in the spirit of
 * KernelSU's ksu_dup_sepolicy()/backup_sepolicy: serialize the (still stock)
 * live policy with security_read_policy(), rebuild a fully independent policydb
 * from the blob with policydb_read(), restore the serialized length and load the
 * initial SIDs into our own sidtab.  policydb_read() rebuilds every inner table
 * (symtabs, val_to_struct maps, avtabs, hashtabs, ebitmaps, cond lists), so the
 * copy owns all of its pointers and needs no fixup loops -- unlike a shallow
 * struct copy, which would share them with the live policy.
 *
 * The copy is consumed through the ss/ wrappers below (policydb + sidtab passed
 * explicitly), so the same code serves every supported kernel; no fake
 * struct selinux_state is involved.
 *
 * NOTE: we deliberately do NOT use security_load_policy() for the copy -- it
 * starts an async sidtab-conversion workqueue that cannot be safely cancelled
 * and wedges the workqueue pool, freezing the system.
 */

#include <selinux_sepolicy.h>
#include <selinux_hook.h>
#include <kp_log.h>

#include <ktypes.h>
#include <common.h>
#include <log.h>
#include <ksyms.h>
#include <kallsyms.h>
#include <hook.h>
#include <kputils.h>
#include <asm/current.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <uapi/asm-generic/errno.h>
#include <security/selinux/include/security.h>
#include <security/selinux/include/avc.h>

/* ---- constants ---- */

/* struct selinux_policy { struct sidtab *sidtab; struct policydb policydb; ... } */
#define KP_POLICYDB_OFFSET (sizeof(void *))
/* Generous margins: kernel code writes the structs at its own compiled offsets
 * and the real structs may be larger than any layout we could declare. */
#define KP_BACKUP_POLICY_SIZE 0x8000
#define KP_BACKUP_SIDTAB_SIZE 0x4000
#define KP_GFP_KERNEL 0xcc0u /* __GFP_RECLAIM | __GFP_IO | __GFP_FS */
#define KP_CONTEXT_PAYLOAD_LIMIT 4096
#define KP_POLICYDB_MAGIC 0xf97cff8cU

/* opaque: only ever passed back to the kernel as a pointer */
struct policydb;
struct sidtab;

/* ---- struct context (needs a real layout: the kernel fills it in) ---- */

enum
{
    SELINUX_EBITMAP_NODE_SIZE = 64,
    SELINUX_EBITMAP_UNIT_BITS = sizeof(unsigned long) * 8,
    SELINUX_EBITMAP_UNIT_NUMS = (SELINUX_EBITMAP_NODE_SIZE - sizeof(void *) - sizeof(u32)) /
                                sizeof(unsigned long),
};

struct ebitmap_node
{
    struct ebitmap_node *next;
    unsigned long maps[SELINUX_EBITMAP_UNIT_NUMS];
    u32 startbit;
};

struct ebitmap
{
    struct ebitmap_node *node;
    u32 highbit;
};

struct mls_level
{
    u32 sens;
    struct ebitmap cat;
};

struct mls_range
{
    struct mls_level level[2];
};

struct context
{
    u32 user;
    u32 role;
    u32 type;
    u32 len;
    struct mls_range range;
    char *str;
    u32 hash;
};

struct policy_file
{
    char *data;
    size_t len;
};

/* 5.5+ sidtab_entry leading fields: u32 sid; u32 hash; struct context context; */
struct sidtab_entry_prefix
{
    u32 sid;
    u32 hash;
};

/* ---- local mem helpers (no out-of-line libcalls in a KPM image) ---- */

static void kp_memcpy(void *dst, const void *src, size_t n)
{
    volatile char *d = (volatile char *)dst;
    const volatile char *s = (const volatile char *)src;
    size_t i;

    if (!d || !s) return;
    for (i = 0; i < n; i++) d[i] = s[i];
}

static void kp_memset0(void *dst, size_t n)
{
    volatile char *d = (volatile char *)dst;
    size_t i;

    if (!d) return;
    for (i = 0; i < n; i++) d[i] = 0;
}

static size_t kp_strlen(const char *s)
{
    const volatile char *p = (const volatile char *)s;
    size_t n = 0;

    if (!s) return 0;
    while (p[n]) n++;
    return n;
}

/* ---- allocators ---- */

typedef void *(*kp_vmalloc_fn)(unsigned long);
typedef void (*kp_vfree_fn)(const void *);
typedef void *(*kp_kmalloc_fn)(size_t, gfp_t);
typedef void (*kp_kfree_fn)(const void *);

static kp_vmalloc_fn kp_vmalloc_ptr;
static kp_vfree_fn kp_vfree_ptr;
static kp_kmalloc_fn kp_payload_kmalloc;
static kp_kfree_fn kp_payload_kfree;
static bool kp_payload_resolved;

void *kp_vmalloc(unsigned long size)
{
    if (!kp_vmalloc_ptr) {
        kp_vmalloc_ptr = (kp_vmalloc_fn)kallsyms_lookup_name("vmalloc");
        if (!kp_vmalloc_ptr) kp_vmalloc_ptr = (kp_vmalloc_fn)kallsyms_lookup_name("vmalloc_noprof");
    }
    if (!kp_vmalloc_ptr || !size) return 0;
    return kp_vmalloc_ptr(size);
}

void kp_vfree(const void *addr)
{
    if (!kp_vfree_ptr) kp_vfree_ptr = (kp_vfree_fn)kallsyms_lookup_name("vfree");
    if (kp_vfree_ptr && addr) kp_vfree_ptr(addr);
}

/* kvfree() for buffers handed out by security_read_policy() */
static void kp_kvfree(void *p)
{
    static kp_vfree_fn kp_kvfree_ptr;
    static bool tried;

    if (!p) return;
    if (!tried) {
        tried = true;
        kp_kvfree_ptr = (kp_vfree_fn)kallsyms_lookup_name("kvfree");
    }
    if (kp_kvfree_ptr) kp_kvfree_ptr(p);
    else kp_vfree(p);
}

static void kp_payload_resolve(void)
{
    if (kp_payload_resolved) return;
    kp_payload_resolved = true;

    kp_payload_kmalloc = (kp_kmalloc_fn)kallsyms_lookup_name("__kmalloc");
    if (!kp_payload_kmalloc) kp_payload_kmalloc = (kp_kmalloc_fn)kallsyms_lookup_name("__kmalloc_noprof");
    if (!kp_payload_kmalloc) kp_payload_kmalloc = (kp_kmalloc_fn)kallsyms_lookup_name("kmalloc");
    kp_payload_kfree = (kp_kfree_fn)kallsyms_lookup_name("kfree");
    kp_logi("[selinux_hook] sepolicy: payload allocator: %s, free: %s\n",
            kp_payload_kmalloc ? "kmalloc" : "vmalloc", kp_payload_kfree ? "kfree" : "none");
}

static void *kp_payload_alloc(size_t size, gfp_t gfp, bool *via_vmalloc)
{
    kp_payload_resolve();
    if (kp_payload_kmalloc && kp_payload_kfree) {
        *via_vmalloc = false;
        return kp_payload_kmalloc(size, gfp);
    }
    *via_vmalloc = true;
    return kp_vmalloc(size);
}

static void kp_payload_free(void *p, bool via_vmalloc)
{
    if (!p) return;
    if (via_vmalloc) kp_vfree(p);
    else if (kp_payload_kfree) kp_payload_kfree(p);
}

void kp_kernel_str_free(void *p)
{
    static bool warned;

    if (!p) return;
    kp_payload_resolve();
    if (kp_payload_kfree) {
        kp_payload_kfree(p);
        return;
    }
    if (!warned) {
        warned = true;
        kp_logw("[selinux_hook] sepolicy: kfree unresolved, kernel strings cannot be released\n");
    }
}

/* ---- symbol resolution (exact, then LLVM LTO suffix walk) ---- */

typedef int (*policydb_read_fn)(struct policydb *p, struct policy_file *fp);
typedef int (*policydb_load_isids_fn)(struct policydb *p, void *s);
typedef void (*policydb_destroy_fn)(struct policydb *p);
typedef int (*string_to_context_struct_fn)(struct policydb *pol, void *sidtab, char *scontext,
                                           struct context *ctx, u32 def_sid);
typedef int (*sidtab_context_to_sid_fn)(void *s, struct context *context, u32 *out_sid);
typedef void *(*sidtab_search_entry_fn)(void *s, u32 sid);
typedef int (*sidtab_sid2str_get_fn)(void *s, void *entry, char **out, u32 *out_len);
typedef void (*sidtab_sid2str_put_fn)(void *s, void *entry, char *str, u32 str_len);
typedef int (*context_struct_to_string_fn)(struct policydb *p, struct context *context, char **scontext,
                                           u32 *scontext_len);
typedef void *(*sidtab_search_core_fn)(void *s, u32 sid, int force);
typedef void (*context_struct_compute_av_fn)(struct policydb *policydb, struct context *scontext,
                                             struct context *tcontext, u16 tclass, struct av_decision *avd,
                                             struct extended_perms *xperms);
typedef int (*security_read_policy_plain_fn)(void **data, size_t *len);
typedef int (*security_read_policy_state_fn)(void *state, void **data, size_t *len);

static policydb_read_fn kp_policydb_read;
static policydb_load_isids_fn kp_policydb_load_isids;
static policydb_destroy_fn kp_policydb_destroy;
static string_to_context_struct_fn kp_string_to_context_struct;
static sidtab_context_to_sid_fn kp_sidtab_context_to_sid;
static sidtab_search_entry_fn kp_sidtab_search_entry;
static sidtab_sid2str_get_fn kp_sidtab_sid2str_get;
static sidtab_sid2str_put_fn kp_sidtab_sid2str_put;
static context_struct_to_string_fn kp_context_struct_to_string;
static sidtab_search_core_fn kp_sidtab_search_core;
static context_struct_compute_av_fn kp_context_struct_compute_av;

static security_read_policy_plain_fn kp_security_read_policy_plain;
static security_read_policy_state_fn kp_security_read_policy_state;
static unsigned long kp_security_load_policy_addr;
static unsigned long kp_selinux_state;

/* live policy query, used to keep the real sidtab in step */
typedef int (*security_context_to_sid_fn)(const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp);
static security_context_to_sid_fn kp_live_context_to_sid;

struct kp_want_sym
{
    const char *base;
    unsigned long addr;
    bool exact;
};

static struct kp_want_sym kp_wanted[] = {
    { "policydb_read", 0, false },
    { "policydb_load_isids", 0, false },
    { "policydb_destroy", 0, false },
    { "string_to_context_struct", 0, false },
    { "sidtab_context_to_sid", 0, false },
    { "sidtab_search_entry", 0, false },
    { "sidtab_search_core", 0, false },
    { "sidtab_sid2str_get", 0, false },
    { "sidtab_sid2str_put", 0, false },
    { "context_struct_to_string", 0, false },
    { "context_struct_compute_av", 0, false },
    { "security_read_policy", 0, false },
    { "security_load_policy", 0, false },
    { "security_context_to_sid_core", 0, false },
    { "security_sid_to_context_core", 0, false },
    { "security_compute_av_user", 0, false },
    { "security_context_to_sid", 0, false },
};

#define KP_WANTED_COUNT (sizeof(kp_wanted) / sizeof(kp_wanted[0]))

static bool kp_sym_walk_done;

static bool kp_prefix_matches(const char *name, const char *base, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        if (name[i] != base[i]) return false;
    }
    return true;
}

static bool kp_suffix_is_usable(const char *suffix)
{
    size_t i;

    if (!suffix || !suffix[0]) return false;
    if (suffix[0] != '.' && suffix[0] != '$') return false;

    /* Skip CFI stub variants: they redirect to the real function. */
    for (i = 0; suffix[i]; i++) {
        if (suffix[i] == 'c' && suffix[i + 1] == 'f' && suffix[i + 2] == 'i' &&
            (i == 0 || suffix[i - 1] == '.' || suffix[i - 1] == '$') &&
            (!suffix[i + 3] || suffix[i + 3] == '.' || suffix[i + 3] == '$'))
            return false;
    }
    return true;
}

static void kp_sym_note(const char *name, unsigned long addr)
{
    size_t i;

    if (!name || !addr) return;

    for (i = 0; i < KP_WANTED_COUNT; i++) {
        struct kp_want_sym *w = &kp_wanted[i];
        size_t len;

        if (!w->base || w->exact) continue;
        len = kp_strlen(w->base);
        if (!len) continue;

        if (kp_prefix_matches(name, w->base, len) && name[len] == '\0') {
            w->addr = addr;
            w->exact = true;
            continue;
        }
        if (!w->addr && kp_prefix_matches(name, w->base, len) && kp_suffix_is_usable(name + len))
            w->addr = addr;
    }
}

static int kp_sym_walk_cb(void *data, const char *name, struct module *mod, unsigned long addr)
{
    (void)data;
    (void)mod;
    kp_sym_note(name, addr);
    return 0;
}

static int kp_sym_walk_cb_nomod(void *data, const char *name, unsigned long addr)
{
    (void)data;
    kp_sym_note(name, addr);
    return 0;
}

static unsigned long kp_resolve(const char *base)
{
    unsigned long addr;
    size_t i;
    size_t len;

    if (!base) return 0;

    addr = kallsyms_lookup_name(base);
    if (addr) return addr;

    if (!kallsyms_on_each_symbol) return 0;

    if (!kp_sym_walk_done) {
        kp_sym_walk_done = true;
        if (kver <= VERSION(6, 1, 0))
            kallsyms_on_each_symbol(kp_sym_walk_cb, 0);
        else
            ((int (*)(int (*)(void *, const char *, unsigned long), void *))kallsyms_on_each_symbol)(
                kp_sym_walk_cb_nomod, 0);
    }

    len = kp_strlen(base);
    for (i = 0; i < KP_WANTED_COUNT; i++) {
        if (kp_prefix_matches(base, kp_wanted[i].base, len) && kp_wanted[i].base[len] == '\0')
            return kp_wanted[i].addr;
    }
    return 0;
}

/* ---- clean-eval scope (per-task nesting) ---- */

/* The KPM loader resolves symbols from KernelPatch's export table only, so the
 * compiler must not lower these into out-of-line __aarch64_* libcalls.  LL/SC
 * inline asm keeps every atomic in-image. */
static void *kp_cas_ptr(void **p, void *expected, void *new_value)
{
    void *prev;
    unsigned int fail;

    asm volatile("1:\n"
                 "ldaxr %0, [%2]\n"
                 "cmp   %0, %3\n"
                 "b.ne  2f\n"
                 "stxr  %w1, %4, [%2]\n"
                 "cbnz  %w1, 1b\n"
                 "2:\n"
                 : "=&r"(prev), "=&r"(fail)
                 : "r"(p), "r"(expected), "r"(new_value)
                 : "memory", "cc");
    return prev;
}

static void kp_atomic_inc(int *p)
{
    int old, new_value;
    unsigned int fail;

    asm volatile("1:\n"
                 "ldaxr %w0, [%2]\n"
                 "add   %w1, %w0, #1\n"
                 "stxr  %w3, %w1, [%2]\n"
                 "cbnz  %w3, 1b\n"
                 : "=&r"(old), "=&r"(new_value), "+r"(p), "=&r"(fail)
                 :
                 : "memory", "cc");
}

static void kp_atomic_dec(int *p)
{
    int old, new_value;
    unsigned int fail;

    asm volatile("1:\n"
                 "ldaxr %w0, [%2]\n"
                 "sub   %w1, %w0, #1\n"
                 "stxr  %w3, %w1, [%2]\n"
                 "cbnz  %w3, 1b\n"
                 : "=&r"(old), "=&r"(new_value), "+r"(p), "=&r"(fail)
                 :
                 : "memory", "cc");
}

static int kp_atomic_read(int *p)
{
    return *(volatile int *)p;
}

#define KP_CLEAN_EVAL_SLOTS 32

static struct
{
    void *task;
    u32 depth;
    int mode;
} clean_eval_slots[KP_CLEAN_EVAL_SLOTS];

static bool kp_clean_eval_enter(int mode)
{
    int i;

    for (i = 0; i < KP_CLEAN_EVAL_SLOTS; i++) {
        if (*(void *volatile *)&clean_eval_slots[i].task == current) {
            clean_eval_slots[i].depth++;
            clean_eval_slots[i].mode = mode;
            return true;
        }
    }
    for (i = 0; i < KP_CLEAN_EVAL_SLOTS; i++) {
        if (kp_cas_ptr((void **)&clean_eval_slots[i].task, 0, current) == 0) {
            clean_eval_slots[i].mode = mode;
            clean_eval_slots[i].depth = 1;
            return true;
        }
    }
    return false;
}

static void kp_clean_eval_leave(void)
{
    int i;

    for (i = 0; i < KP_CLEAN_EVAL_SLOTS; i++) {
        if (*(void *volatile *)&clean_eval_slots[i].task != current) continue;
        if (clean_eval_slots[i].depth > 1) {
            clean_eval_slots[i].depth--;
        } else {
            clean_eval_slots[i].depth = 0;
            clean_eval_slots[i].mode = KP_CLEAN_EVAL_NONE;
            kp_cas_ptr((void **)&clean_eval_slots[i].task, current, 0);
        }
        return;
    }
}

static int kp_clean_eval_mode(void)
{
    int i;

    for (i = 0; i < KP_CLEAN_EVAL_SLOTS; i++) {
        if (*(void *volatile *)&clean_eval_slots[i].task == current && clean_eval_slots[i].depth)
            return clean_eval_slots[i].mode;
    }
    return KP_CLEAN_EVAL_NONE;
}

static bool kp_clean_eval_active(void)
{
    return kp_clean_eval_mode() != KP_CLEAN_EVAL_NONE;
}

int selinux_sepolicy_clean_eval_enter(int mode)
{
    return kp_clean_eval_enter(mode) ? 0 : -EAGAIN;
}

void selinux_sepolicy_clean_eval_leave(void)
{
    kp_clean_eval_leave();
}

/* ---- state ---- */

static bool g_backup_ready;
static bool g_query_hooks_ready;
static void *g_backup_policy; /* our own struct selinux_policy-equivalent (heap) */
static bool g_backup_allow_unknown;
static bool g_snapshot_dirty;
static bool g_sep_inited;
static u32 g_init_max_sid = 31;

/* Non-zero while we serialize the policy ourselves, so the /policy read hook in
 * selinux_hook.c does not answer our own security_read_policy() call with a copy
 * of an older blob. */
static int g_internal_read_depth;

bool selinux_sepolicy_internal_read(void)
{
    return kp_atomic_read(&g_internal_read_depth) > 0;
}

/* ---- lazy sidtab sync queue ----
 * Valid contexts resolved for app uids are answered from the clean snapshot;
 * newly created clean SIDs are queued here and flushed into the live sidtab so
 * sidtab_hash_stats keeps the exact live growth pattern.
 */
#define KP_SID_SYNC_MAX 256
#define KP_SID_SYNC_STR 512
#define KP_SEEN_SID_WORDS 128

struct kp_sid_sync_slot
{
    u16 len;
    char str[KP_SID_SYNC_STR];
};

static struct kp_sid_sync_slot *g_sync_ring;
static u32 g_sync_head;
static u32 g_sync_tail;
static u32 g_sync_count;
static u64 g_seen_sids[KP_SEEN_SID_WORDS];
static u32 g_overflow_max_sid;

typedef void (*kp_raw_lock_fn)(void *lock);
static kp_raw_lock_fn kp_raw_lock;
static kp_raw_lock_fn kp_raw_unlock;
static unsigned int g_sync_lock_word;

static unsigned long kp_sync_lock(void)
{
    if (kp_raw_lock) kp_raw_lock(&g_sync_lock_word);
    return 0;
}

static void kp_sync_unlock(unsigned long flags)
{
    (void)flags;
    if (kp_raw_unlock) kp_raw_unlock(&g_sync_lock_word);
}

static bool kp_sid_already_seen(u32 sid)
{
    if (sid <= g_init_max_sid) return true;
    if (sid < KP_SEEN_SID_WORDS * 64) {
        u32 idx = sid >> 6;
        u64 bit = 1ULL << (sid & 63);
        return (*(volatile u64 *)&g_seen_sids[idx] & bit) != 0;
    }
    return sid <= *(volatile u32 *)&g_overflow_max_sid;
}

static bool kp_pop_pending_sid_sync(char *out, u16 *out_len)
{
    unsigned long flags;
    bool ok = false;

    if (!g_sync_ring) return false;
    flags = kp_sync_lock();
    if (g_sync_count > 0) {
        struct kp_sid_sync_slot *slot = &g_sync_ring[g_sync_head];
        u16 len = slot->len;
        if (len > 0 && len < KP_SID_SYNC_STR) {
            kp_memcpy(out, slot->str, len);
            out[len] = '\0';
            *out_len = len;
            ok = true;
        }
        g_sync_head = (g_sync_head + 1) % KP_SID_SYNC_MAX;
        g_sync_count--;
    }
    kp_sync_unlock(flags);
    return ok;
}

static void kp_record_new_sid_sync(u32 sid, const char *s, size_t len)
{
    char evicted[KP_SID_SYNC_STR];
    u16 evicted_len = 0;
    bool have_evicted = false;
    bool is_new = false;
    unsigned long flags;

    if (!g_sync_ring || !s || !len || len >= KP_SID_SYNC_STR) return;
    if (kp_sid_already_seen(sid)) return;

    flags = kp_sync_lock();
    if (sid < KP_SEEN_SID_WORDS * 64) {
        u32 idx = sid >> 6;
        u64 bit = 1ULL << (sid & 63);
        if ((g_seen_sids[idx] & bit) == 0) {
            g_seen_sids[idx] |= bit;
            is_new = true;
        }
    } else if (sid > g_overflow_max_sid) {
        g_overflow_max_sid = sid;
        is_new = true;
    }

    if (is_new) {
        if (g_sync_count == KP_SID_SYNC_MAX) {
            struct kp_sid_sync_slot *old = &g_sync_ring[g_sync_head];
            evicted_len = old->len;
            if (evicted_len > 0 && evicted_len < KP_SID_SYNC_STR) {
                kp_memcpy(evicted, old->str, evicted_len);
                evicted[evicted_len] = '\0';
                have_evicted = true;
            }
            g_sync_head = (g_sync_head + 1) % KP_SID_SYNC_MAX;
            g_sync_count--;
        }
        {
            struct kp_sid_sync_slot *slot = &g_sync_ring[g_sync_tail];
            slot->len = (u16)len;
            kp_memcpy(slot->str, s, len);
            slot->str[len] = '\0';
            g_sync_tail = (g_sync_tail + 1) % KP_SID_SYNC_MAX;
            g_sync_count++;
        }
    }
    kp_sync_unlock(flags);

    /* Queue overflow: push the dropped context into the live sidtab right away
     * so the hash-stat growth stays believable.  Deliberately outside the
     * clean-eval scope so the call reaches the real policy. */
    if (have_evicted && !kp_clean_eval_active() && kp_live_context_to_sid) {
        u32 live_sid = SECSID_NULL;
        (void)kp_live_context_to_sid(evicted, (u32)evicted_len, &live_sid, KP_GFP_KERNEL);
    }
}

void selinux_sepolicy_flush_sidtab_sync(void)
{
    char buf[KP_SID_SYNC_STR];
    u16 len = 0;

    if (kp_clean_eval_active() || !kp_live_context_to_sid) return;
    while (kp_pop_pending_sid_sync(buf, &len)) {
        u32 live_sid = SECSID_NULL;
        (void)kp_live_context_to_sid(buf, (u32)len, &live_sid, KP_GFP_KERNEL);
    }
}

/* ---- helpers over the deep copy ---- */

static struct policydb *kp_backup_policydb(void)
{
    if (is_bad_address(g_backup_policy)) return 0;
    return (struct policydb *)((char *)g_backup_policy + KP_POLICYDB_OFFSET);
}

static void *kp_backup_sidtab(void)
{
    if (is_bad_address(g_backup_policy)) return 0;
    return *(void **)g_backup_policy;
}

void *selinux_sepolicy_policydb(void)
{
    return kp_backup_policydb();
}

void *selinux_sepolicy_sidtab(void)
{
    return kp_backup_sidtab();
}

u32 selinux_sepolicy_init_max_sid(void)
{
    return g_init_max_sid;
}

/* struct sidtab_entry grew a hash field with the 5.5 sidtab rework. */
static struct context *kp_entry_context(void *entry)
{
    size_t off = (kver >= VERSION(5, 5, 0)) ? sizeof(struct sidtab_entry_prefix) : sizeof(u32);

    return (struct context *)((char *)entry + off);
}

static bool g_ctx_offset_warned;

static int kp_context_to_sid_with_policy(const char *scontext, u32 scontext_len, u32 *out_sid,
                                         u32 def_sid, gfp_t gfp, bool record_sync)
{
    struct policydb *policydb = kp_backup_policydb();
    void *sidtab = kp_backup_sidtab();
    struct context context;
    char stack_buf[128];
    char *scontext2;
    size_t orig_len = 0;
    bool via_vmalloc = false;
    bool need_sync = false;
    int rc;

    if (!policydb || !sidtab || !out_sid || !scontext || !scontext_len) return -EINVAL;
    if (!kp_string_to_context_struct || !kp_sidtab_context_to_sid) return -ENOSYS;
    if (scontext_len >= KP_CONTEXT_PAYLOAD_LIMIT) return -EINVAL;

    if (scontext_len < sizeof(stack_buf)) {
        scontext2 = stack_buf;
    } else {
        scontext2 = kp_payload_alloc(scontext_len + 1, gfp, &via_vmalloc);
        if (!scontext2) return -ENOMEM;
    }
    kp_memcpy(scontext2, scontext, scontext_len);
    scontext2[scontext_len] = '\0';
    if (record_sync) orig_len = kp_strlen(scontext2);

    kp_memset0(&context, sizeof(context));
    rc = kp_string_to_context_struct(policydb, sidtab, scontext2, &context, def_sid);
    if (!rc) {
        rc = kp_sidtab_context_to_sid(sidtab, &context, out_sid);
        if (!rc && record_sync && !kp_sid_already_seen(*out_sid)) need_sync = true;
    }

    if (need_sync) kp_record_new_sid_sync(*out_sid, scontext, orig_len);

    if (scontext2 != stack_buf) kp_payload_free(scontext2, via_vmalloc);
    (void)g_ctx_offset_warned;
    return rc;
}

static void *kp_sidtab_lookup(void *sidtab, u32 sid)
{
    if (kp_sidtab_search_entry) return kp_sidtab_search_entry(sidtab, sid);
    if (kp_sidtab_search_core) return kp_sidtab_search_core(sidtab, sid, 0);
    return 0;
}

static int kp_sid_to_context_with_policy(u32 sid, char **scontext, u32 *scontext_len)
{
    struct policydb *policydb = kp_backup_policydb();
    void *sidtab = kp_backup_sidtab();
    void *entry;
    int rc;

    if (scontext) *scontext = 0;
    if (scontext_len) *scontext_len = 0;
    if (!policydb || !sidtab) return -EINVAL;

    entry = kp_sidtab_lookup(sidtab, sid);
    if (!entry) return -EINVAL;

    if (kp_sidtab_sid2str_get) {
        rc = kp_sidtab_sid2str_get(sidtab, entry, scontext, scontext_len);
        if (rc != -ENOENT) return rc;
    }
    if (!kp_context_struct_to_string) return -EINVAL;

    rc = kp_context_struct_to_string(policydb, kp_entry_context(entry), scontext, scontext_len);
    if (!rc && scontext && *scontext && kp_sidtab_sid2str_put)
        kp_sidtab_sid2str_put(sidtab, entry, *scontext, *scontext_len);
    return rc;
}

static void kp_compute_av_user_with_policy(u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd)
{
    struct policydb *policydb = kp_backup_policydb();
    void *sidtab = kp_backup_sidtab();
    void *se, *te;

    if (!policydb || !sidtab || !kp_context_struct_compute_av || !avd) return;
    if (!kp_sidtab_search_entry && !kp_sidtab_search_core) return;

    avd->allowed = 0;
    avd->auditallow = 0;
    avd->auditdeny = 0xffffffff;
    avd->seqno = KP_AVD_CLEAN_SEQNO;
    avd->flags = 0;

    se = kp_sidtab_lookup(sidtab, ssid);
    if (!se) return;
    te = kp_sidtab_lookup(sidtab, tsid);
    if (!te) return;

    if (unlikely(!tclass)) {
        if (g_backup_allow_unknown) avd->allowed = 0xffffffff;
        return;
    }

    kp_context_struct_compute_av(policydb, kp_entry_context(se), kp_entry_context(te), tclass, avd, 0);
}

/* ---- >= 5.5 services.c query redirects ---- */

static void kp_handle_context_to_sid(void *a7, const char *scontext, u32 scontext_len, u32 *out_sid,
                                     u32 def_sid, gfp_t gfp, int force)
{
    hook_fargs7_t *a = (hook_fargs7_t *)a7;
    int mode = kp_clean_eval_mode();

    if (!mode || !g_backup_ready || force) return;

    if (mode == KP_CLEAN_EVAL_SETPROCATTR) {
        u32 tmp_sid = SECSID_NULL;
        int rc = kp_context_to_sid_with_policy(scontext, scontext_len, &tmp_sid, def_sid, gfp, false);
        if (rc) {
            a->skip_origin = 1;
            a->ret = (uint64_t)(long)rc;
        }
        return;
    }

    if (mode == KP_CLEAN_EVAL_QUERY) {
        int rc = kp_context_to_sid_with_policy(scontext, scontext_len, out_sid, def_sid, gfp, true);
        a->skip_origin = 1;
        a->ret = (uint64_t)(long)rc;
    }
}

static void before_context_to_sid_core_state(hook_fargs7_t *a, void *u)
{
    kp_handle_context_to_sid(a, (const char *)a->arg1, (u32)a->arg2, (u32 *)a->arg3, (u32)a->arg4,
                             (gfp_t)a->arg5, (int)a->arg6);
}

static void before_context_to_sid_core_nostate(hook_fargs6_t *a, void *u)
{
    kp_handle_context_to_sid(a, (const char *)a->arg0, (u32)a->arg1, (u32 *)a->arg2, (u32)a->arg3,
                             (gfp_t)a->arg4, (int)a->arg5);
}

static void before_context_to_sid_state(hook_fargs5_t *a, void *u)
{
    kp_handle_context_to_sid(a, (const char *)a->arg1, (u32)a->arg2, (u32 *)a->arg3, SECSID_NULL,
                             (gfp_t)a->arg4, 0);
}

static void before_context_to_sid_nostate(hook_fargs4_t *a, void *u)
{
    kp_handle_context_to_sid(a, (const char *)a->arg0, (u32)a->arg1, (u32 *)a->arg2, SECSID_NULL,
                             (gfp_t)a->arg3, 0);
}

static void kp_handle_sid_to_context(void *a6, u32 sid, char **scontext, u32 *scontext_len, int force,
                                     int only_invalid)
{
    hook_fargs6_t *a = (hook_fargs6_t *)a6;

    if (kp_clean_eval_mode() != KP_CLEAN_EVAL_QUERY || !g_backup_ready) return;
    if (force || only_invalid) return;
    a->skip_origin = 1;
    a->ret = (uint64_t)(long)kp_sid_to_context_with_policy(sid, scontext, scontext_len);
}

static void before_sid_to_context_core_state(hook_fargs6_t *a, void *u)
{
    kp_handle_sid_to_context(a, (u32)a->arg1, (char **)a->arg2, (u32 *)a->arg3, (int)a->arg4,
                             (int)a->arg5);
}

static void before_sid_to_context_core_nostate(hook_fargs5_t *a, void *u)
{
    kp_handle_sid_to_context(a, (u32)a->arg0, (char **)a->arg1, (u32 *)a->arg2, (int)a->arg3,
                             (int)a->arg4);
}

static void before_sid_to_context_state(hook_fargs4_t *a, void *u)
{
    kp_handle_sid_to_context(a, (u32)a->arg1, (char **)a->arg2, (u32 *)a->arg3, 0, 0);
}

static void before_sid_to_context_nostate(hook_fargs3_t *a, void *u)
{
    kp_handle_sid_to_context(a, (u32)a->arg0, (char **)a->arg1, (u32 *)a->arg2, 0, 0);
}

static void before_compute_av_user_state(hook_fargs5_t *a, void *u)
{
    struct av_decision *avd = (struct av_decision *)a->arg4;

    if (kp_clean_eval_mode() != KP_CLEAN_EVAL_QUERY || !g_backup_ready || !avd) return;
    kp_compute_av_user_with_policy((u32)a->arg1, (u32)a->arg2, (u16)a->arg3, avd);
    avd->seqno = KP_AVD_CLEAN_SEQNO;
    a->skip_origin = 1;
}

static void before_compute_av_user_nostate(hook_fargs4_t *a, void *u)
{
    struct av_decision *avd = (struct av_decision *)a->arg3;

    if (kp_clean_eval_mode() != KP_CLEAN_EVAL_QUERY || !g_backup_ready || !avd) return;
    kp_compute_av_user_with_policy((u32)a->arg0, (u32)a->arg1, (u16)a->arg2, avd);
    avd->seqno = KP_AVD_CLEAN_SEQNO;
    a->skip_origin = 1;
}

/* ---- <= 5.4 policydb redirects ---- */

static void before_context_struct_compute_av_redirect(hook_fargs6_t *a, void *u)
{
    struct policydb *clean;

    if (!kp_clean_eval_active() || !g_backup_ready) return;
    clean = kp_backup_policydb();
    if (!is_bad_address(clean)) a->arg0 = (uint64_t)clean;
}

static void before_string_to_context_struct(hook_fargs5_t *a, void *u)
{
    struct policydb *clean;

    if (!kp_clean_eval_active() || !g_backup_ready) return;
    clean = kp_backup_policydb();
    if (!is_bad_address(clean)) a->arg0 = (uint64_t)clean;
}

static void before_context_struct_to_string_redirect(hook_fargs4_t *a, void *u)
{
    struct policydb *clean;

    if (kp_clean_eval_mode() != KP_CLEAN_EVAL_QUERY || !g_backup_ready) return;
    clean = kp_backup_policydb();
    if (!is_bad_address(clean)) a->arg0 = (uint64_t)clean;
}

/* ---- clean-policy blob scan ---- */

static int kp_blob_count(const unsigned char *blob, size_t len, const char *needle)
{
    size_t n = kp_strlen(needle);
    int count = 0;
    size_t i;

    if (!n || len < n) return 0;
    for (i = 0; i + n <= len && count < 999; i++) {
        size_t j;
        for (j = 0; j < n; j++) {
            if (blob[i + j] != (unsigned char)needle[j]) break;
        }
        if (j == n) count++;
    }
    return count;
}

/* Names that only appear in a policy once a root manager patched it -- the same
 * set the on-device detectors probe for. */
static bool kp_blob_is_clean(const void *blob, size_t len)
{
    int n;

    n = kp_blob_count(blob, len, "magisk");
    if (n) {
        kp_logi("[selinux_hook] sepolicy: policy blob carries 'magisk' x%d\n", n);
        return false;
    }
    n = kp_blob_count(blob, len, "ksu");
    if (n) {
        kp_logi("[selinux_hook] sepolicy: policy blob carries 'ksu' x%d\n", n);
        return false;
    }
    n = kp_blob_count(blob, len, "apatch");
    if (n) {
        kp_logi("[selinux_hook] sepolicy: policy blob carries 'apatch' x%d\n", n);
        return false;
    }
    n = kp_blob_count(blob, len, "supolicy");
    if (n) {
        kp_logi("[selinux_hook] sepolicy: policy blob carries 'supolicy' x%d\n", n);
        return false;
    }
    n = kp_blob_count(blob, len, "lsposed");
    if (n) {
        kp_logi("[selinux_hook] sepolicy: policy blob carries 'lsposed' x%d\n", n);
        return false;
    }
    n = kp_blob_count(blob, len, "xposed");
    if (n) {
        kp_logi("[selinux_hook] sepolicy: policy blob carries 'xposed' x%d\n", n);
        return false;
    }
    return true;
}

static bool kp_blob_looks_valid(const void *blob, size_t len)
{
    u32 magic = 0;

    if (!blob || len < 4096 || len > (16u << 20)) return false;
    kp_memcpy(&magic, blob, sizeof(magic));
    return magic == KP_POLICYDB_MAGIC;
}

static bool kp_blob_config_word(const void *blob, size_t len, u32 *config)
{
    u32 magic = 0, slen = 0;
    size_t off;

    if (!blob || !config || len < 32) return false;
    kp_memcpy(&magic, blob, sizeof(magic));
    if (magic != KP_POLICYDB_MAGIC) return false;
    kp_memcpy(&slen, (const char *)blob + 4, sizeof(slen));
    if (!slen || slen > 64) return false;
    off = 8 + (size_t)slen + sizeof(u32);
    if (off + sizeof(u32) > len) return false;
    kp_memcpy(config, (const char *)blob + off, sizeof(*config));
    return true;
}

static int kp_sepolicy_read(void **data, size_t *len)
{
    bool without_state = kver >= VERSION(6, 6, 0);
    int rc;

    if (!kp_security_read_policy_plain && !kp_security_read_policy_state) return -ENOENT;

    kp_atomic_inc(&g_internal_read_depth);
    if (without_state) {
        rc = kp_security_read_policy_plain ? kp_security_read_policy_plain(data, len) : -ENOENT;
    } else {
        if (!kp_selinux_state) {
            kp_atomic_dec(&g_internal_read_depth);
            kp_logw("[selinux_hook] sepolicy: selinux_state not found, the policy cannot be serialized\n");
            return -ENOENT;
        }
        rc = kp_security_read_policy_state
                 ? kp_security_read_policy_state((void *)kp_selinux_state, data, len)
                 : -ENOENT;
    }
    kp_atomic_dec(&g_internal_read_depth);
    return rc;
}

/* ---- policy-load capture ----
 *
 * Android loads the policy more than once: first-stage init loads the platform
 * policy, second-stage init the full one (vendor/odm included), and only then do
 * the root managers reload it with their patches.  Snapshotting at a fixed time
 * can therefore copy an earlier epoch.  So keep the last blob whose scan is
 * clean and stop replacing it once a marker-carrying load shows up: at boot that
 * yields the full platform policy, and the manager's later reload cannot
 * overwrite it.
 */
static void *g_clean_blob; /* last marker-free policy blob (as loaded) */
static size_t g_clean_blob_len;
static u32 g_clean_policyload;
static bool g_clean_locked;

static void kp_log_blob_diag(const char *tag, const void *blob, size_t len)
{
    u32 vers = 0;

    if (len >= 20) kp_memcpy(&vers, (const char *)blob + 16, sizeof(vers));
    kp_logi("[selinux_hook] sepolicy: %s scan (len %zu, vers %u)\n", tag, len, vers);
    kp_logi("[selinux_hook] sepolicy:   root names: magisk=%d ksu=%d apatch=%d lsposed=%d xposed=%d\n",
            kp_blob_count(blob, len, "magisk"), kp_blob_count(blob, len, "ksu"),
            kp_blob_count(blob, len, "apatch"), kp_blob_count(blob, len, "lsposed"),
            kp_blob_count(blob, len, "xposed"));
}

static void kp_capture_policy_load(uint64_t ret)
{
    void *data = 0;
    size_t len = 0;
    void *copy;
    int rc;

    if ((int)ret != 0 || g_clean_locked) return;

    /* Never read the hooked function's arguments: security_load_policy's ABI
     * differs across versions and LTO can fold it.  Serialize whatever is
     * active now instead -- right after a successful load that is exactly the
     * policy that was just installed. */
    rc = kp_sepolicy_read(&data, &len);
    if (rc == -ENOENT) return;
    if (rc || !data || !len) {
        if (data) kp_kvfree(data);
        return;
    }
    if (!kp_blob_looks_valid(data, len)) {
        kp_logw("[selinux_hook] sepolicy: serialized policy rejected (len %zu), ignoring this load\n", len);
        kp_kvfree(data);
        return;
    }

    if (!kp_blob_is_clean(data, len)) {
        g_clean_locked = true;
        kp_logi("[selinux_hook] sepolicy: loaded policy len %zu carries root markers, keeping the %zu byte clean blob\n",
                len, g_clean_blob_len);
        kp_log_blob_diag("rejected", data, len);
    } else {
        copy = kp_vmalloc(len);
        if (copy) {
            kp_memcpy(copy, data, len);
            if (g_clean_blob) kp_vfree(g_clean_blob);
            g_clean_blob = copy;
            g_clean_blob_len = len;
            g_clean_policyload++;
            kp_logi("[selinux_hook] sepolicy: captured clean policy blob from a load (len %zu, load #%u)\n",
                    len, g_clean_policyload);
        }
    }
    kp_kvfree(data);
}

static void after_security_load_policy_3(hook_fargs3_t *a, void *u)
{
    kp_capture_policy_load(a->ret);
}

static void after_security_load_policy_4(hook_fargs4_t *a, void *u)
{
    kp_capture_policy_load(a->ret);
}

static bool g_load_hook_installed;

/* Idempotent: installed from init() so the platform policy loads (first and
 * second stage init) are seen; the post-fs-data path calls it too in case the
 * boot-time call could not resolve the symbol yet. */
static void kp_install_load_hook(void)
{
    if (g_load_hook_installed || !kp_security_load_policy_addr) return;

    if (kver >= VERSION(6, 4, 0))
        hook_wrap3((void *)kp_security_load_policy_addr, 0, after_security_load_policy_3, 0);
    else
        hook_wrap4((void *)kp_security_load_policy_addr, 0, after_security_load_policy_4, 0);
    g_load_hook_installed = true;
    kp_logi("[selinux_hook] sepolicy: hooked security_load_policy @ %lx\n", kp_security_load_policy_addr);
}

/* ---- KernelSU-style deep copy of the clean policy ---- */

static void kp_probe_one(const char *ctx, int *hits)
{
    u32 sid = 0;
    int rc = kp_context_to_sid_with_policy(ctx, (u32)kp_strlen(ctx), &sid, SECSID_NULL, KP_GFP_KERNEL,
                                           false);

    if (!rc) {
        (*hits)++;
        kp_logw("[selinux_hook] sepolicy: snapshot resolves %s -> sid %u; it already carries a manager domain, hiding it is ineffective\n",
                ctx, sid);
    }
}

static void kp_probe_snapshot_domains(void)
{
    int hits = 0;

    if (!g_backup_ready) return;
    kp_probe_one("u:r:su:s0", &hits);
    kp_probe_one("u:r:ksu:s0", &hits);
    kp_probe_one("u:r:magisk:s0", &hits);
    kp_probe_one("u:r:lsposed:s0", &hits);
    if (hits) g_snapshot_dirty = true;
    else kp_logi("[selinux_hook] sepolicy: snapshot answers no manager domain (clean)\n");
}

bool selinux_sepolicy_snapshot_dirty(void)
{
    return g_snapshot_dirty;
}

static int kp_dup_sepolicy(void)
{
    struct policy_file fp;
    struct policydb *pdb;
    void *data = 0;
    void *pol;
    void *sidtab;
    size_t len = 0;
    bool owned = false;
    int rc;

    if (!kp_policydb_read || !kp_policydb_load_isids) {
        kp_logi("[selinux_hook] sepolicy: policydb_read/policydb_load_isids not resolved\n");
        return -ENOENT;
    }

    if (g_clean_blob && g_clean_blob_len) {
        /* The load path captured the full platform policy before any manager
         * patched it: parse THAT, not whatever is live now. */
        data = g_clean_blob;
        len = g_clean_blob_len;
        kp_logi("[selinux_hook] sepolicy: using the captured clean policy blob (%zu bytes)\n", len);
    } else {
        rc = kp_sepolicy_read(&data, &len);
        if (rc || !data || !len) {
            kp_logi("[selinux_hook] sepolicy: security_read_policy failed rc=%d\n", rc);
            if (data) kp_kvfree(data);
            return rc ? rc : -EINVAL;
        }
        if (!kp_blob_looks_valid(data, len)) {
            kp_logw("[selinux_hook] sepolicy: serialized policy rejected (len %zu), no snapshot\n", len);
            kp_kvfree(data);
            return -EINVAL;
        }
        owned = true;
        kp_logi("[selinux_hook] sepolicy: live blob scan (len %zu), clean=%d\n", len,
                kp_blob_is_clean(data, len));
    }

    /* policydb_read()/policydb_load_isids() require zero-initialized targets
     * with room for the real structs, which may be larger than the layouts we
     * declare; hence the generous heap blocks. */
    pol = kp_vmalloc(KP_BACKUP_POLICY_SIZE);
    sidtab = kp_vmalloc(KP_BACKUP_SIDTAB_SIZE);
    if (!pol || !sidtab) {
        kp_logi("[selinux_hook] sepolicy: copy allocation failed\n");
        rc = -ENOMEM;
        goto out_free;
    }
    kp_memset0(pol, KP_BACKUP_POLICY_SIZE);
    kp_memset0(sidtab, KP_BACKUP_SIDTAB_SIZE);

    pdb = (struct policydb *)((char *)pol + KP_POLICYDB_OFFSET);
    fp.data = data;
    fp.len = len;
    rc = kp_policydb_read(pdb, &fp);
    if (rc) {
        kp_logi("[selinux_hook] sepolicy: policydb_read failed rc=%d\n", rc);
        goto out_free;
    }

    {
        u32 config = 0;

        if (kp_blob_config_word(data, len, &config))
            g_backup_allow_unknown = (config & 0x4) != 0;
        else
            kp_logw("[selinux_hook] sepolicy: policy header unparsable, assuming deny_unknown\n");
    }

    rc = kp_policydb_load_isids(pdb, sidtab);
    if (rc) {
        kp_logi("[selinux_hook] sepolicy: policydb_load_isids failed rc=%d\n", rc);
        if (kp_policydb_destroy) kp_policydb_destroy(pdb);
        goto out_free;
    }

    *(void **)pol = sidtab; /* policy->sidtab @0 */
    g_backup_policy = pol;

    if (!g_sync_ring) {
        g_sync_ring = kp_vmalloc(KP_SID_SYNC_MAX * sizeof(struct kp_sid_sync_slot));
        if (g_sync_ring) kp_memset0(g_sync_ring, KP_SID_SYNC_MAX * sizeof(struct kp_sid_sync_slot));
    }

    {
        void *unlabeled = kp_sidtab_lookup(sidtab, 64);
        u32 i, max_isid = 0;

        for (i = 1; i < 64; i++) {
            void *e = kp_sidtab_lookup(sidtab, i);
            if (e && e != unlabeled) max_isid = i;
        }
        if (max_isid) g_init_max_sid = max_isid;
    }

    g_backup_ready = true;
    kp_logi("[selinux_hook] sepolicy: deep copy ready (blob len %zu, allow_unknown %d, init_sid<=%u, pdb %px, sidtab %px)\n",
            len, g_backup_allow_unknown, g_init_max_sid, pdb, sidtab);
    kp_probe_snapshot_domains();
    rc = 0;
    goto out;

out_free:
    if (pol) kp_vfree(pol);
    if (sidtab) kp_vfree(sidtab);
out:
    if (owned && data) kp_kvfree(data);
    return rc;
}

int selinux_sepolicy_snapshot(void)
{
    if (g_backup_ready) return 0;
    return kp_dup_sepolicy();
}

bool selinux_sepolicy_backup_ready(void)
{
    return g_backup_ready;
}

bool selinux_sepolicy_query_hooks_ready(void)
{
    return g_query_hooks_ready;
}

/* ---- public query dispatch ---- */

int selinux_sepolicy_context_to_sid(const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp)
{
    if (!g_backup_ready) return -ENOSYS;
    return kp_context_to_sid_with_policy(scontext, scontext_len, out_sid, SECSID_NULL, gfp, true);
}

int selinux_sepolicy_context_str_to_sid(const char *scontext, u32 *out_sid, gfp_t gfp)
{
    if (!g_backup_ready || !scontext) return -ENOSYS;
    return kp_context_to_sid_with_policy(scontext, (u32)kp_strlen(scontext), out_sid, SECSID_NULL, gfp,
                                        true);
}

int selinux_sepolicy_sid_to_context(u32 sid, char **scontext, u32 *scontext_len)
{
    if (!g_backup_ready) return -ENOSYS;
    return kp_sid_to_context_with_policy(sid, scontext, scontext_len);
}

void selinux_sepolicy_compute_av_user(u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd)
{
    if (!g_backup_ready) return;
    kp_compute_av_user_with_policy(ssid, tsid, tclass, avd);
}

u32 selinux_sepolicy_clean_policyload(void)
{
    return kver >= VERSION(6, 10, 0) ? 1 : 0;
}

u32 selinux_sepolicy_clean_seq(void)
{
    return kver >= VERSION(6, 10, 0) ? 4 : 0;
}

int selinux_sepolicy_clean_deny_unknown(void)
{
    if (!g_backup_ready) return 1;
    return g_backup_allow_unknown ? 0 : 1;
}

/* ---- init ---- */

int selinux_sepolicy_init(void)
{
    unsigned long addr;
    bool ctx2sid_ok = false, sid2ctx_ok = false, av_ok = false;
    bool nostate;

    if (g_sep_inited) return 0;
    g_sep_inited = true;

    kp_policydb_read = (policydb_read_fn)kp_resolve("policydb_read");
    kp_policydb_load_isids = (policydb_load_isids_fn)kp_resolve("policydb_load_isids");
    kp_policydb_destroy = (policydb_destroy_fn)kp_resolve("policydb_destroy");
    kp_string_to_context_struct = (string_to_context_struct_fn)kp_resolve("string_to_context_struct");
    kp_sidtab_context_to_sid = (sidtab_context_to_sid_fn)kp_resolve("sidtab_context_to_sid");
    kp_sidtab_search_entry = (sidtab_search_entry_fn)kp_resolve("sidtab_search_entry");
    kp_sidtab_sid2str_get = (sidtab_sid2str_get_fn)kp_resolve("sidtab_sid2str_get");
    kp_sidtab_sid2str_put = (sidtab_sid2str_put_fn)kp_resolve("sidtab_sid2str_put");
    kp_context_struct_to_string = (context_struct_to_string_fn)kp_resolve("context_struct_to_string");
    kp_sidtab_search_core = (sidtab_search_core_fn)kp_resolve("sidtab_search_core");
    kp_context_struct_compute_av = (context_struct_compute_av_fn)kp_resolve("context_struct_compute_av");

    kp_security_read_policy_plain = (security_read_policy_plain_fn)kp_resolve("security_read_policy");
    kp_security_read_policy_state = (security_read_policy_state_fn)kp_security_read_policy_plain;
    kp_security_load_policy_addr = kp_resolve("security_load_policy");
    kp_selinux_state = kallsyms_lookup_name("selinux_state");
    kp_live_context_to_sid =
        (security_context_to_sid_fn)(kver >= VERSION(6, 6, 0) ? kp_resolve("security_context_to_sid")
                                                              : kp_resolve("security_context_to_sid_core"));

    kp_raw_lock = (kp_raw_lock_fn)kallsyms_lookup_name("_raw_spin_lock");
    kp_raw_unlock = (kp_raw_lock_fn)kallsyms_lookup_name("_raw_spin_unlock");
    kp_payload_resolve();

    kp_logi("[selinux_hook] sepolicy: read=%lx load=%lx state=%lx\n", (unsigned long)kp_security_read_policy_plain,
            kp_security_load_policy_addr, kp_selinux_state);
    kp_logi("[selinux_hook] sepolicy: pdb_read=%lx load_isids=%lx str2ctx=%lx ctx2sid=%lx\n",
            (unsigned long)kp_policydb_read, (unsigned long)kp_policydb_load_isids,
            (unsigned long)kp_string_to_context_struct, (unsigned long)kp_sidtab_context_to_sid);
    kp_logi("[selinux_hook] sepolicy: search=%lx sid2str=%lx ctx2str=%lx compute_av=%lx\n",
            (unsigned long)kp_sidtab_search_entry, (unsigned long)kp_sidtab_sid2str_get,
            (unsigned long)kp_context_struct_to_string, (unsigned long)kp_context_struct_compute_av);

    nostate = kver >= VERSION(6, 6, 0);

    if (kver >= VERSION(5, 5, 0)) {
        addr = kp_resolve("security_context_to_sid_core");
        if (addr) {
            hook_err_t err = nostate ? hook_wrap6((void *)addr, before_context_to_sid_core_nostate, 0, 0)
                                     : hook_wrap7((void *)addr, before_context_to_sid_core_state, 0, 0);
            if (err == HOOK_NO_ERR) {
                ctx2sid_ok = true;
                kp_logi("[selinux_hook] sepolicy: hooked security_context_to_sid_core @ %lx argc=%d\n", addr,
                        nostate ? 6 : 7);
            }
        } else {
            addr = kp_resolve("security_context_to_sid");
            if (addr) {
                hook_err_t err = nostate ? hook_wrap4((void *)addr, before_context_to_sid_nostate, 0, 0)
                                         : hook_wrap5((void *)addr, before_context_to_sid_state, 0, 0);
                if (err == HOOK_NO_ERR) {
                    ctx2sid_ok = true;
                    kp_logi("[selinux_hook] sepolicy: hooked security_context_to_sid @ %lx argc=%d\n", addr,
                            nostate ? 4 : 5);
                }
            }
        }

        addr = kp_resolve("security_sid_to_context_core");
        if (addr) {
            hook_err_t err = nostate ? hook_wrap5((void *)addr, before_sid_to_context_core_nostate, 0, 0)
                                     : hook_wrap6((void *)addr, before_sid_to_context_core_state, 0, 0);
            if (err == HOOK_NO_ERR) {
                sid2ctx_ok = true;
                kp_logi("[selinux_hook] sepolicy: hooked security_sid_to_context_core @ %lx argc=%d\n", addr,
                        nostate ? 5 : 6);
            }
        } else {
            addr = kp_resolve("security_sid_to_context");
            if (addr) {
                hook_err_t err = nostate ? hook_wrap3((void *)addr, before_sid_to_context_nostate, 0, 0)
                                         : hook_wrap4((void *)addr, before_sid_to_context_state, 0, 0);
                if (err == HOOK_NO_ERR) {
                    sid2ctx_ok = true;
                    kp_logi("[selinux_hook] sepolicy: hooked security_sid_to_context @ %lx argc=%d\n", addr,
                            nostate ? 3 : 4);
                }
            }
        }

        addr = kp_resolve("security_compute_av_user");
        if (addr) {
            hook_err_t err = nostate ? hook_wrap4((void *)addr, before_compute_av_user_nostate, 0, 0)
                                     : hook_wrap5((void *)addr, before_compute_av_user_state, 0, 0);
            if (err == HOOK_NO_ERR) {
                av_ok = true;
                kp_logi("[selinux_hook] sepolicy: hooked security_compute_av_user @ %lx argc=%d\n", addr,
                        nostate ? 4 : 5);
            }
        }

        g_query_hooks_ready = ctx2sid_ok && sid2ctx_ok && av_ok && kp_string_to_context_struct &&
                              kp_sidtab_context_to_sid &&
                              (kp_sidtab_search_entry || kp_sidtab_search_core) &&
                              kp_context_struct_to_string && kp_context_struct_compute_av;
    } else {
        addr = kp_resolve("context_struct_compute_av");
        if (addr && hook_wrap6((void *)addr, before_context_struct_compute_av_redirect, 0, 0) == HOOK_NO_ERR) {
            av_ok = true;
            kp_logi("[selinux_hook] sepolicy: hooked context_struct_compute_av @ %lx\n", addr);
        }
        addr = kp_resolve("string_to_context_struct");
        if (addr && hook_wrap5((void *)addr, before_string_to_context_struct, 0, 0) == HOOK_NO_ERR) {
            ctx2sid_ok = true;
            kp_logi("[selinux_hook] sepolicy: hooked string_to_context_struct @ %lx\n", addr);
        }
        addr = kp_resolve("context_struct_to_string");
        if (addr && hook_wrap4((void *)addr, before_context_struct_to_string_redirect, 0, 0) == HOOK_NO_ERR) {
            sid2ctx_ok = true;
            kp_logi("[selinux_hook] sepolicy: hooked context_struct_to_string @ %lx\n", addr);
        }
        g_query_hooks_ready = av_ok && ctx2sid_ok;
    }

    kp_logi("[selinux_hook] sepolicy: query_hooks_ready=%d (ctx2sid=%d sid2ctx=%d av=%d)\n",
            g_query_hooks_ready, ctx2sid_ok, sid2ctx_ok, av_ok);

    /* Capture policy blobs as they are loaded, so the clean copy comes from the
     * full platform policy and not from an earlier (or later, patched) epoch. */
    kp_install_load_hook();
    return 0;
}

void selinux_sepolicy_install_load_hook(void)
{
    kp_install_load_hook();
}

/* Live-policy context lookup, used by selinux_hook.c for its LIVE fallback. */
int selinux_sepolicy_live_context_to_sid(const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp)
{
    if (!kp_live_context_to_sid) return -ENOSYS;
    return kp_live_context_to_sid(scontext, scontext_len, out_sid, gfp);
}
