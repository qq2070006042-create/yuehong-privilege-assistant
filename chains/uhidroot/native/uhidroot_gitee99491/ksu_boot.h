#ifndef KSU_BOOT_H
#define KSU_BOOT_H

/*
 * KernelSU bootstrap for the 5.15 endgame.
 *
 * The caller runs with fsuid 0 and the patched capability set while the
 * parent's AVC grant holds the shell domain's setenforce decision open.
 * The load is the official `ksud late-load` path: the manager's ksud,
 * staged in /data/local/tmp, extracts the KMI module embedded in its own
 * binary and resolves symbols from /proc/kallsyms.  The profile only
 * supplies the import addresses vrpatch/hdpatch need (patch.syms).
 */

/* Copy the installed manager's libksud.so to /data/local/tmp/ksud-late so the
 * shell domain can execute it. */
int ksu_prepare_ksud(char *out, size_t cap);

/* Extract the KMI module embedded in the staged manager ksud and copy it to
 * /data/local/tmp/ksu-embedded.ko.  This is the fallback image for the
 * self-relink path when ksud cannot parse /proc/kallsyms (OS7 restores
 * kptr_restrict=2).  Returns 0 on success. */
int ksu_stage_embedded_ko(const char *ksud_path);

/* Profile link-time address of an import used by vrpatch.ko/hdpatch.ko or by
 * the embedded kernelsu.ko.  All consumers share the profile's single
 * "syms" table; the relinker adds the KASLR slide.  0 means the profile did
 * not carry it. */
int cve_patch_sym_lookup(const char *name, unsigned long long *addr);

/* True when the profile describes a vendor module-load guard (the Neo9-style
 * kprobe/notifier gate or the hooks_defend kptr restorer).  On such firmware
 * ksud's kallsyms parse is the fragile step the embedded-ko fallback covers. */
int cve_cfg_vendor_guard_present(void);

/* Vendor module-load gate (the kprobe/notifier pair that vetoes load_module
 * on the OS7 firmware).  Only profiles carrying the gate trio answer true;
 * on those the shared load path probes the gate right before the first
 * finit_module and stops when it is still closed (errno 1 = veto armed,
 * 8 = ENOEXEC, i.e. the load reaches module parsing). */
int cve_cfg_gate_present(void);
int cve_gate_probe(void);

/* Per-profile vr values owned by exp.c (0 when the stage is disabled). */
unsigned long long cve_cfg_vr_detect_off(void);
/* vr's credential deep check (returns 0 = not root); patching it to always
 * allow lets real uid 0 credentials survive.  0 keeps it unpatched. */
unsigned long long cve_cfg_vr_cred_off(void);
/* offsetof(struct module, core_layout.base); 0 = let userspace read
 * /proc/modules as before. */
unsigned long long cve_cfg_module_core_base_off(void);
/* Profile link-time address of kptr_restrict (0 when absent).  Callers add
 * the KASLR slide to obtain the runtime address. */
unsigned long long cve_cfg_kptr_restrict(void);

/* Path of the KMI module ksu_stage_embedded_ko() wrote (may not exist). */
const char *ksu_embedded_ko(void);

/* Release vivo's hooks_defend ("bsp_security") guard before the module
 * load: /sys/kernel/bsp_security/khs_num = "1" and write_hash = the
 * 32-byte SHA-256 of the module about to be loaded (raw bytes, not hex).
 * Must run in the fsuid-0 permissive child; both nodes are root-owned and
 * missing on firmware without hooks_defend (the calls then just log). */
void ksu_bsp_release(const char *ko);

/* Up to three restore stores (phmdscts / phmdop / phksop).  Each entry
 * carries the module-relative offset and the two expected instruction
 * words used as a fingerprint before patching. */
struct cve_hd_site {
    unsigned long long off;
    unsigned long long expect0;
    unsigned long long expect1;
};
int cve_cfg_hd_sites(struct cve_hd_site *out, int max);

/* Recover hooks_defend's text base: reuse the base already recorded in this
 * boot's persistent marker, otherwise scan downwards from the guard's
 * kprobe/notifier anchors and fingerprint the restore-store instructions.
 * Cached for ksu_deploy_hdpatch(). */
int ksu_capture_hd_base(unsigned long long slide);
/* Scan for the guard module base; returns 0 when not found. */
unsigned long long cve_scan_hd_base(unsigned long long slide,
                                    unsigned long long coresize);

/* Read one u64 through the tracefs brk kprobe (permissive window only).
 * Used to fingerprint module text before patching it. */
int cve_kread_u64(unsigned long long addr, unsigned long long *out);
/* Exact "vermagic=" value for this firmware.  A profile without it is a
 * hard error: vermagic is never probed from /vendor modules. */
const char *cve_cfg_vermagic(void);

/* Run `ksud late-load` inside the permissive window.  ksud uses the KMI
 * module embedded in its own binary and resolves symbols from
 * /proc/kallsyms.  If that path fails and ksu_stage_embedded_ko() produced
 * an image, the payload relinks and loads the same module itself.  Forks a
 * watchdog that restores Enforcing as soon as /proc/modules shows kernelsu
 * (or on timeout).
 *
 * parent_handshake: 1 when a parent process re-zeroes kptr_restrict and sets
 * hd.ok after hdpatch (the 99491 chain), 0 when this call owns the whole
 * stage (the 99235 handover, where no parent exists to release the flag). */
int ksu_ksud_late_load(unsigned long long slide, const char *ksud_path,
                       int parent_handshake);

#endif
