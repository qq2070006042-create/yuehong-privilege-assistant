/* agent - stays alive after exec so the parent can patch and command it */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include "W61821_ksu_syms.h"
#include <unistd.h>

#define CMD_PATH "/data/local/tmp/agent.cmd"
#define RES_PATH "/data/local/tmp/agent.res"

static int res_fd = -1;

static void wres(const char *fmt, ...) {
    char b[512];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (n > 0 && res_fd >= 0 && write(res_fd, b, (size_t)n) < 0) { /* ignore */ }
}

static void report_ids(void) {
    char b[4096];
    int fd = open("/proc/self/status", O_RDONLY);
    ssize_t n;

    if (fd < 0) {
        wres("ID open status failed errno=%d\n", errno);
        return;
    }
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0) {
        wres("ID read status failed\n");
        return;
    }
    b[n] = 0;
    {
        char *u = strstr(b, "Uid:");
        char *g = strstr(b, "Gid:");
        char *c = strstr(b, "CapEff:");

        wres("ID uid=[%s] gid=[%s] capeff=[%s]\n",
             u ? strtok(u, "\n") : "?", g ? strtok(g, "\n") : "?",
             c ? strtok(c, "\n") : "?");
    }
}

static void stoprisk(void) {
    char v[PROP_VALUE_MAX] = { 0 };
    int fd = open("/proc/self/attr/current", O_WRONLY);
    const char *ctx = "u:r:system_server:s0";
    int rc;

    if (fd >= 0) {
        ssize_t n = write(fd, ctx, strlen(ctx));

        close(fd);
        wres("STOPRISK ctx write=%zd\n", n);
    } else {
        wres("STOPRISK ctx open failed errno=%d\n", errno);
    }
    rc = __system_property_set("ctl.stop", "riskdetect");
    wres("STOPRISK rc=%d\n", rc);
    __system_property_get("init.svc.riskdetect", v);
    wres("STOPRISK state=[%s]\n", v);
}

static void run_cmd(char *line) {
    char *argv[16];
    int argc = 0;
    char *save = NULL;
    pid_t p;
    int st = 0;

    for (char *t = strtok_r(line, " ", &save); t && argc < 15;
         t = strtok_r(NULL, " ", &save))
        argv[argc++] = t;
    argv[argc] = NULL;
    if (argc == 0)
        return;
    p = fork();
    if (p == 0) {
        if (res_fd >= 0) {
            dup2(res_fd, 1);
            dup2(res_fd, 2);
        }
        execv(argv[0], argv);
        _exit(127);
    }
    if (p > 0) {
        waitpid(p, &st, 0);
        wres("RUN rc=%d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    }
}

static void unloadguard(void) {
    const char *names[] = { "oplus_secure_guard_new", "oplus_secure_guard" };

    for (int i = 0; i < 2; i++) {
        long rc = syscall(106, names[i], 0);

        wres("UNLOADGUARD %s rc=%ld errno=%d\n", names[i], rc, errno);
    }
}


static int elf_shidx(const unsigned char *b, const char *name) {
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)b;
    const Elf64_Shdr *sh;
    const char *strs;

    if (eh->e_shstrndx >= eh->e_shnum || !eh->e_shoff)
        return -1;
    sh = (const Elf64_Shdr *)(b + eh->e_shoff);
    strs = (const char *)(b + sh[eh->e_shstrndx].sh_offset);
    for (int i = 0; i < eh->e_shnum; i++)
        if (!strcmp(strs + sh[i].sh_name, name))
            return i;
    return -1;
}

static void reloadpolicy(void) {
    struct stat st;
    unsigned char *buf;
    size_t off = 0;
    int fd, wf;

    fd = open("/sys/fs/selinux/policy", O_RDONLY);
    if (fd < 0 || fstat(fd, &st) || st.st_size <= 0) {
        wres("RELOADPOLICY read open failed errno=%d\n", errno);
        if (fd >= 0)
            close(fd);
        return;
    }
    buf = malloc((size_t)st.st_size);
    if (!buf) {
        close(fd);
        return;
    }
    while (off < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + off, (size_t)st.st_size - off);

        if (n <= 0)
            break;
        off += (size_t)n;
    }
    close(fd);
    wf = open("/sys/fs/selinux/load", O_WRONLY);
    if (wf < 0) {
        wres("RELOADPOLICY load open failed errno=%d\n", errno);
        free(buf);
        return;
    }
    {
        ssize_t wr = write(wf, buf, off);

        wres("RELOADPOLICY wr=%zd len=%zu errno=%d\n", wr, off, errno);
    }
    close(wf);
    free(buf);
}

static void dumppolicy(const char *path) {
    struct stat st;
    unsigned char *buf;
    size_t off = 0;
    int fd, wf;

    fd = open("/sys/fs/selinux/policy", O_RDONLY);
    if (fd < 0 || fstat(fd, &st) || st.st_size <= 0) {
        wres("DUMPPOLICY read failed errno=%d\n", errno);
        if (fd >= 0)
            close(fd);
        return;
    }
    buf = malloc((size_t)st.st_size);
    if (!buf) {
        close(fd);
        return;
    }
    while (off < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + off, (size_t)st.st_size - off);

        if (n <= 0)
            break;
        off += (size_t)n;
    }
    close(fd);
    wf = open(path, O_WRONLY | O_TRUNC);
    if (wf < 0) {
        wres("DUMPPOLICY write open failed errno=%d\n", errno);
        free(buf);
        return;
    }
    {
        ssize_t wr = write(wf, buf, off);

        wres("DUMPPOLICY wr=%zd len=%zu errno=%d\n", wr, off, errno);
    }
    close(wf);
    free(buf);
}

static void klog_dump(const char *tag) {
    static char *buf;
    long n;
    char *p2;

    if (!buf) {
        buf = malloc(1 << 20);
        if (!buf)
            return;
    }
    n = syscall(SYS_syslog, 3, buf, 1 << 20);
    if (n <= 0) {
        wres("%s klog read failed n=%ld errno=%d\n", tag, n, errno);
        return;
    }
    buf[(size_t)n < (1 << 20) ? (size_t)n : (1 << 20) - 1] = 0;
    p2 = buf;
    while ((p2 = strstr(p2, "KernelSU")) != NULL) {
        char *nl = strchr(p2, '\n');

        if (nl) {
            *nl = 0;
            wres("%s %s\n", tag, p2);
            p2 = nl + 1;
        } else {
            wres("%s %s\n", tag, p2);
            break;
        }
    }
}

static void unloadksu(void) {
    long rc = syscall(106, "kernelsu", 0);

    wres("UNLOADKSU rc=%ld errno=%d\n", rc, errno);
}

static void loadksu(const char *arg) {
    char *end = NULL;
    unsigned long long slide = strtoull(arg, &end, 0);
    const char *params = "";
    while (end && (*end == ' ' || *end == '\t'))
        end++;
    if (end && *end)
        params = end;
    unsigned char *buf;
    struct stat st;
    int fd, si, ti, bound = 0, missing = 0;
    const Elf64_Ehdr *eh;
    const Elf64_Shdr *sh, *sym, *str;
    ssize_t n;
    size_t off = 0;
    long rc;
    int e;

    fd = open("/data/local/tmp/ksu.ko", O_RDONLY);
    if (fd < 0 || fstat(fd, &st) || st.st_size <= 0) {
        wres("LOADKSU open failed errno=%d\n", errno);
        if (fd >= 0)
            close(fd);
        return;
    }
    buf = malloc((size_t)st.st_size);
    while (buf && off < (size_t)st.st_size) {
        n = read(fd, buf + off, (size_t)st.st_size - off);
        if (n <= 0)
            break;
        off += (size_t)n;
    }
    close(fd);
    if (!buf || off != (size_t)st.st_size) {
        wres("LOADKSU read failed\n");
        free(buf);
        return;
    }
    eh = (const Elf64_Ehdr *)buf;
    si = elf_shidx(buf, ".symtab");
    ti = elf_shidx(buf, ".strtab");
    if (si < 0 || ti < 0) {
        wres("LOADKSU no symtab\n");
        free(buf);
        return;
    }
    sh = (const Elf64_Shdr *)(buf + eh->e_shoff);
    sym = &sh[si];
    str = &sh[ti];
    for (size_t s = 0; s + sizeof(Elf64_Sym) <= sym->sh_size;
         s += sizeof(Elf64_Sym)) {
        Elf64_Sym *e2 = (Elf64_Sym *)(buf + sym->sh_offset + s);
        const char *name;
        int hit = 0;

        if (e2->st_shndx != SHN_UNDEF || !e2->st_name)
            continue;
        name = (const char *)(buf + str->sh_offset + e2->st_name);
        for (size_t k = 0; k < KSU_SYM_COUNT; k++)
            if (!strcmp(name, ksu_syms[k].n)) {
                e2->st_shndx = SHN_ABS;
                e2->st_value = ksu_syms[k].a + slide;
                bound++;
                hit = 1;
                break;
            }
        if (!hit)
            missing++;
    }
    fd = (int)syscall(SYS_memfd_create, "ksu", 0);
    if (fd < 0) {
        wres("LOADKSU memfd failed errno=%d\n", errno);
        free(buf);
        return;
    }
    if (write(fd, buf, (size_t)st.st_size) != (ssize_t)st.st_size) {
        wres("LOADKSU memfd write failed\n");
        close(fd);
        free(buf);
        return;
    }
    free(buf);
    rc = syscall(SYS_finit_module, fd, params, 0);
    e = errno;
    wres("LOADKSU slide=%#llx params=[%s] bound=%d missing=%d rc=%ld errno=%d\n",
         slide, params, bound, missing, rc, e);
    close(fd);
    klog_dump("KLOG");
    fd = open("/sys/fs/selinux/enforce", O_WRONLY);
    if (fd >= 0) {
        ssize_t w = write(fd, "1", 1);

        wres("ENFORCE_RESTORE wr=%zd errno=%d\n", w, errno);
        close(fd);
    } else {
        wres("ENFORCE_RESTORE open failed errno=%d\n", errno);
    }
}

static unsigned long long g_slide_syms;

static void bindko_cmd(const char *arg) {
    char out[256];
    unsigned char *buf;
    struct stat st;
    int fd, si, ti, bound = 0, missing = 0, wf;
    const Elf64_Ehdr *eh;
    const Elf64_Shdr *sh, *sym, *str;
    ssize_t n;
    size_t off = 0;

    while (*arg == ' ')
        arg++;
    snprintf(out, sizeof(out), "%s", arg);
    {
        char *nl = strchr(out, '\n');

        if (nl)
            *nl = 0;
    }
    if (!out[0]) {
        wres("BINDKO rc=-1 no path\n");
        return;
    }
    fd = open("/data/local/tmp/ksu.ko", O_RDONLY);
    if (fd < 0 || fstat(fd, &st) || st.st_size <= 0) {
        wres("BINDKO rc=-1 open errno=%d\n", errno);
        if (fd >= 0)
            close(fd);
        return;
    }
    buf = malloc((size_t)st.st_size);
    while (buf && off < (size_t)st.st_size) {
        n = read(fd, buf + off, (size_t)st.st_size - off);
        if (n <= 0)
            break;
        off += (size_t)n;
    }
    close(fd);
    if (!buf || off != (size_t)st.st_size) {
        wres("BINDKO rc=-1 read\n");
        free(buf);
        return;
    }
    eh = (const Elf64_Ehdr *)buf;
    si = elf_shidx(buf, ".symtab");
    ti = elf_shidx(buf, ".strtab");
    if (si < 0 || ti < 0) {
        wres("BINDKO rc=-1 no symtab\n");
        free(buf);
        return;
    }
    sh = (const Elf64_Shdr *)(buf + eh->e_shoff);
    sym = &sh[si];
    str = &sh[ti];
    for (size_t s = 0; s + sizeof(Elf64_Sym) <= sym->sh_size;
         s += sizeof(Elf64_Sym)) {
        Elf64_Sym *e2 = (Elf64_Sym *)(buf + sym->sh_offset + s);
        const char *name;
        int hit = 0;

        if (e2->st_shndx != SHN_UNDEF || !e2->st_name)
            continue;
        name = (const char *)(buf + str->sh_offset + e2->st_name);
        for (size_t k = 0; k < KSU_SYM_COUNT; k++)
            if (!strcmp(name, ksu_syms[k].n)) {
                e2->st_shndx = SHN_ABS;
                e2->st_value = ksu_syms[k].a + g_slide_syms;
                bound++;
                hit = 1;
                break;
            }
        if (!hit)
            missing++;
    }
    wf = open(out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (wf < 0) {
        wres("BINDKO rc=-1 out open errno=%d\n", errno);
        free(buf);
        return;
    }
    if (write(wf, buf, (size_t)st.st_size) != (ssize_t)st.st_size) {
        close(wf);
        wres("BINDKO rc=-1 out write\n");
        free(buf);
        return;
    }
    close(wf);
    free(buf);
    wres("BINDKO rc=0 bound=%d missing=%d path=%s\n", bound, missing, out);
}

static void loadmod(void) {
    int fd = open("/data/local/tmp/hold", O_RDONLY);
    long rc;
    int e;

    if (fd < 0) {
        wres("LOADMOD open failed errno=%d\n", errno);
        return;
    }
    rc = syscall(273, fd, "", 0);
    e = errno;
    close(fd);
    wres("LOADMOD rc=%ld errno=%d\n", rc, e);
}

static void enforce0(void) {
    int fd = open("/sys/fs/selinux/enforce", O_WRONLY);
    ssize_t n;
    char b[32];

    if (fd < 0) {
        wres("ENFORCE open failed errno=%d\n", errno);
        return;
    }
    n = write(fd, "0", 1);
    wres("ENFORCE write rc=%zd errno=%d\n", n, errno);
    close(fd);
    fd = open("/sys/fs/selinux/enforce", O_RDONLY);
    if (fd >= 0) {
        n = read(fd, b, sizeof(b) - 1);
        close(fd);
        if (n > 0) {
            b[n] = 0;
            wres("ENFORCE now=[%s]\n", b);
        }
    }
}

int main(void) {
    int cmd_fd;
    char buf[256];
    size_t used = 0;

    signal(SIGHUP, SIG_IGN);
    setsid();
    res_fd = open(RES_PATH, O_WRONLY | O_CREAT | O_APPEND, 0666);
    cmd_fd = open(CMD_PATH, O_RDWR | O_CREAT, 0666);
    chmod(CMD_PATH, 0666);
    wres("READY pid=%d cmd=%d res=%d\n", (int)getpid(), cmd_fd, res_fd);
    for (;;) {
        ssize_t n;

        lseek(cmd_fd, 0, SEEK_SET);
        n = read(cmd_fd, buf + used, sizeof(buf) - 1 - used);

        if (n > 0) {
            char *nl;

            ftruncate(cmd_fd, 0);
            used += (size_t)n;
            buf[used] = 0;
            while ((nl = strchr(buf, '\n')) != NULL) {
                *nl = 0;
                if (!strncmp(buf, "id", 2))
                    report_ids();
                else if (!strncmp(buf, "enforce0", 8))
                    enforce0();
                else if (!strncmp(buf, "loadmod", 7))
                    loadmod();
                else if (!strncmp(buf, "stoprisk", 8))
                    stoprisk();
                else if (!strncmp(buf, "run ", 4))
                    run_cmd(buf + 4);
                else if (!strncmp(buf, "unloadguard", 11))
                    unloadguard();
                else if (!strncmp(buf, "loadksu ", 8))
                    loadksu(buf + 8);
                else if (!strncmp(buf, "setslide ", 9))
                    g_slide_syms = strtoull(buf + 9, NULL, 0);
                else if (!strncmp(buf, "bindko ", 7))
                    bindko_cmd(buf + 7);
                else if (!strncmp(buf, "unloadksu", 9))
                    unloadksu();
                else if (!strncmp(buf, "reloadpolicy", 12))
                    reloadpolicy();
                else if (!strncmp(buf, "dumppolicy ", 11))
                    dumppolicy(buf + 11);
                else if (!strncmp(buf, "q", 1)) {
                    wres("BYE\n");
                    return 0;
                } else if (buf[0])
                    wres("UNKNOWN [%s]\n", buf);
                used = strlen(buf + (nl - buf) + 1);
                memmove(buf, nl + 1, used + 1);
            }
            if (used >= sizeof(buf) - 1)
                used = 0;
            continue;
        }
        usleep(20000);
    }
}
