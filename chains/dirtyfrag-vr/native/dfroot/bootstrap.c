#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define BLKROSET   0x125d
#define KSUD_STAGE "/data/user_de/0/roro.stellar.yuehong/ksud"
#define KSUD       "/data/adb/ksud"
#define PREFS_PATH "/data/user_de/0/roro.stellar.yuehong/shared_prefs/dfroot.xml"
#define MODULES_DIR "/data/adb/modules"
#define SAFE_RESULT_PATH "/data/user_de/0/roro.stellar.yuehong/files/dfroot/safe_flag.txt"
#define POST_ROOT_RESULT_PATH "/data/user_de/0/roro.stellar.yuehong/files/dfroot/post_root.txt"
#define SAFETY_RES_PATH "/data/user_de/0/roro.stellar.yuehong/files/dfroot/yh_safety.res"

static int pref_true(const char *buf, const char *key)
{
    char needle[64];
    snprintf(needle, sizeof(needle), "name=\"%s\"", key);
    char *p = strstr(buf, needle);
    if (!p) return 0;
    char *tag_end = strchr(p, '>');
    char *v = strstr(p, "value=\"true\"");
    return v && tag_end && v < tag_end;
}

static int read_prefs(char *su_manager, size_t su_manager_size, int *soft_reboot,
                      int *disable_modules, int *safe_flag,
                      int *stop_riskdetect, int *rmmod_guard,
                      char *safety_script, size_t safety_script_size)
{
    int fd = open(PREFS_PATH, O_RDONLY);
    if (fd < 0) return -1;

    char buf[4096];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    char *p = strstr(buf, "name=\"su_manager\">");
    if (!p) return -1;
    p += strlen("name=\"su_manager\">");
    char *end = strchr(p, '<');
    if (!end) return -1;
    size_t len = end - p;
    if (len == 0 || len >= su_manager_size) return -1;
    memcpy(su_manager, p, len);
    su_manager[len] = '\0';

    *soft_reboot = pref_true(buf, "soft_reboot");
    *disable_modules = pref_true(buf, "disable_modules");
    *safe_flag = pref_true(buf, "safe_flag");
    *stop_riskdetect = pref_true(buf, "stop_riskdetect");
    *rmmod_guard = pref_true(buf, "rmmod_guard");

    safety_script[0] = '\0';
    char *sp = strstr(buf, "name=\"safety_script\">");
    if (sp) {
        sp += strlen("name=\"safety_script\">");
        char *send = strchr(sp, '<');
        if (send) {
            size_t slen = (size_t)(send - sp);
            if (slen > 0 && slen < safety_script_size) {
                memcpy(safety_script, sp, slen);
                safety_script[slen] = '\0';
            }
        }
    }

    return 0;
}

static int adopt_zygote_env(void)
{
    FILE *f = popen("pidof zygote64 zygote", "r");
    if (!f) return -1;
    int pid = 0;
    fscanf(f, "%d", &pid);
    pclose(f);
    if (!pid) return -1;

    char path[32];
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    static char buf[16384];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    for (char *p = buf, *end = buf + n; p < end; p += strlen(p) + 1)
        putenv(p);
    return 0;
}

static int should_ro(const char *name)
{
    size_t len = strlen(name);
    if (!strcmp(name, "super"))  return 1;
    if (!strcmp(name, "misc"))   return 1;
    if (!strcmp(name, "steady")) return 1;
    if (len >= 2 && name[len - 2] == '_' &&
        (name[len - 1] == 'a' || name[len - 1] == 'b'))
        return 1;
    return 0;
}

static int set_partitions_ro(void)
{
    DIR *dir = opendir("/dev/block/by-name");
    if (!dir)
        return -1;

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (!should_ro(ent->d_name))
            continue;

        char path[128];
        snprintf(path, sizeof(path), "/dev/block/by-name/%s", ent->d_name);

        int fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;

        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
            int on = 1;
            ioctl(fd, BLKROSET, &on);
        }
        close(fd);
    }

    closedir(dir);
    return 0;
}

static int late_load_running(void)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    struct dirent *e;
    char path[64], buf[256];
    int found = 0;
    while ((e = readdir(d)) != NULL) {
        char *end;
        strtol(e->d_name, &end, 10);
        if (*end) continue;
        snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        int n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        for (int i = 0; i < n; i++)
            if (!buf[i]) buf[i] = ' ';
        if (strstr(buf, "ksud") && strstr(buf, "late-load")) {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static int run_ctx(const char *ctx, char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (ctx) {
            int fd = open("/proc/self/attr/exec", O_WRONLY);
            if (fd >= 0) { write(fd, ctx, strlen(ctx)); close(fd); }
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int run_ctx_timeout(const char *ctx, char *const argv[], unsigned timeout_seconds)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (ctx) {
            int fd = open("/proc/self/attr/exec", O_WRONLY);
            if (fd < 0)
                _exit(126);
            ssize_t written = write(fd, ctx, strlen(ctx));
            close(fd);
            if (written != (ssize_t)strlen(ctx))
                _exit(126);
        }
        execv(argv[0], argv);
        _exit(127);
    }

    int status;
    unsigned attempts = timeout_seconds * 100;
    for (unsigned i = 0; i < attempts; i++) {
        pid_t result = waitpid(pid, &status, WNOHANG);
        if (result == pid)
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (result < 0 && errno != EINTR) {
            kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) { }
            return -1;
        }
        usleep(10000);
    }

    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) { }
    return -1;
}

static void touch(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY, 0666);
    if (fd >= 0)
        close(fd);
}

/* Mark every installed module disabled before ksud runs. A broken module
 * otherwise loads on the next boot and bootloops the device. */
static int disable_modules(void)
{
    DIR *dir = opendir(MODULES_DIR);
    if (!dir) {
        /* A manager that has never had a module installed has no MODULES_DIR at all, and this step
         * exists only so that no module is left enabled - which an absent directory already
         * satisfies. Returning -1 here used to cost the entire root: main() touches dfme1 and exits
         * before ksud is ever started, so a user who switched the Modules card off on such a device
         * could not get root at all, and KernelSU with no modules installed is the ordinary state of
         * an untouched install. Anything other than ENOENT - permission, I/O - is a real failure and
         * still aborts. Nothing is logged: bootstrap has no stdout channel, its only voice is the
         * dfm and dfme nodes exp.c polls, and "there was nothing to disable" has nothing to say. */
        if (errno == ENOENT)
            return 0;
        return -1;
    }

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (ent->d_name[0] == '.')
            continue;
        char path[256];
        snprintf(path, sizeof(path), MODULES_DIR "/%s/disable", ent->d_name);
        touch(path);
    }
    closedir(dir);
    return 0;
}

/* Canonical workbench safety script (assets/workbench/yh_safety.sh, staged by
 * DirtyFragVrRunner into the DE files dir) — the SAME file every mode runs,
 * here in the uid-0 pre-late-load context, strictly BEFORE KernelSU activation.
 * Safe mode marks /data/adb/modules/<id>/disable per module (never the global
 * /data/adb/ksu/disable); off is a no-op, markers are never deleted. The two
 * post-root actions are verified by the script itself (init.svc.riskdetect /
 * /sys/module). Best-effort: never aborts the root chain. The machine-readable
 * YH_SAFETY_RES file is translated into the same 0666 result files the app
 * already parses (safe_flag.txt / post_root.txt). */
static int parse_res_int(const char *buf, const char *key)
{
    char needle[32];
    snprintf(needle, sizeof(needle), "%s:", key);
    const char *p = strstr(buf, needle);
    if (!p) return -1;
    return atoi(p + strlen(needle));
}

static void run_safety_script(const char *script, int safe, int stop, int rmmod,
                              int *flag_code, int *risk_code, int *guard_code)
{
    *flag_code = *risk_code = *guard_code = -1;
    if (!script || !script[0] || access(script, R_OK) != 0)
        return;
    static char res_env[160];
    snprintf(res_env, sizeof(res_env), "YH_SAFETY_RES=%s", SAFETY_RES_PATH);
    putenv(res_env);
    unlink(SAFETY_RES_PATH);
    char *argv[] = { "/system/bin/sh", (char *)script,
                     safe ? "1" : "0", stop ? "1" : "0", rmmod ? "1" : "0", NULL };
    if (run_ctx_timeout(NULL, argv, 30) != 0)
        return;
    int fd = open(SAFETY_RES_PATH, O_RDONLY);
    if (fd < 0)
        return;
    char buf[512];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = '\0';
    if (!strstr(buf, "done"))
        return;
    *flag_code = parse_res_int(buf, "flag");
    *risk_code = parse_res_int(buf, "risk");
    *guard_code = parse_res_int(buf, "guard");
}

static void report_safe_flag(int ok)
{
    int fd = open(SAFE_RESULT_PATH, O_CREAT | O_WRONLY | O_TRUNC, 0666);
    if (fd < 0)
        return;
    const char *line = ok ? "1\n" : "0\n";
    ssize_t written = write(fd, line, strlen(line));
    (void)written;
    close(fd);
}

/* Workbench post-root commands, applied here in the pre-late-load root context
 * (SELinux still permissive, uid 0) BEFORE KernelSU activation: the post-run su
 * path is not authorized for the assistant UID, and on Oplus devices the guard
 * module / riskdetect must be gone before ksud runs. -1 means "not requested".
 * Best-effort - never aborts the root chain. Same 0666 result-file pattern as
 * safe_flag.txt so the unprivileged app can read the outcome. */
static void report_post_root(int risk_code, int guard_code)
{
    int fd = open(POST_ROOT_RESULT_PATH, O_CREAT | O_WRONLY | O_TRUNC, 0666);
    if (fd < 0)
        return;
    char line[96];
    int n = snprintf(line, sizeof(line), "riskdetect:%d\nguard:%d\n",
                     risk_code, guard_code);
    if (n > 0) {
        ssize_t written = write(fd, line, (size_t)n);
        (void)written;
    }
    close(fd);
}

int main(void)
{
    touch("/dev/dfm1");
    char su_manager[256];
    char safety_script[256];
    int soft_reboot, disable_mods, safe_flag, stop_riskdetect, rmmod_guard;
    if (read_prefs(su_manager, sizeof(su_manager), &soft_reboot, &disable_mods,
                   &safe_flag, &stop_riskdetect, &rmmod_guard,
                   safety_script, sizeof(safety_script)) != 0) {
        touch("/dev/dfme0");
        return 1;
    }

    touch("/dev/dfm2");
    if (adopt_zygote_env())
        touch("/dev/dfmw0");

    touch("/dev/dfm3");
    if (set_partitions_ro())
        touch("/dev/dfmw1");

    if (disable_mods) {
        touch("/dev/dfm4");
        if (disable_modules()) {
            touch("/dev/dfme1");
            return 1;
        }
    }

    /* One shared invocation for all three settings, strictly before the ksud
     * late-load below (the guard kills root processes; riskdetect must be gone
     * before activation). Safe mode off is a no-op inside the script. */
    int flag_code = -1, risk_code = -1, guard_code = -1;
    if (safe_flag || stop_riskdetect || rmmod_guard) {
        run_safety_script(safety_script, safe_flag, stop_riskdetect, rmmod_guard,
                          &flag_code, &risk_code, &guard_code);
    }
    if (safe_flag)
        report_safe_flag(flag_code == 0);
    report_post_root(stop_riskdetect ? risk_code : -1,
                     rmmod_guard ? guard_code : -1);

    touch("/dev/dfm5");
    // ksu only allows init to switch to ksud context and we are in kernel context now
    // once ksu starts, selinux is enforcing, but here its still permissive
    // switch our context while we still can
    pid_t pid = fork();
    if (pid < 0)
        return 1;
    if (pid == 0) {
        int fd = open("/proc/self/attr/current", O_WRONLY);
        if (fd >= 0) {
            const char *ctx = "u:r:init:s0";
            write(fd, ctx, strlen(ctx));
            close(fd);
        }
        if (run_ctx(NULL, (char *[]){ KSUD_STAGE, "late-load", "--package-name", su_manager, NULL }) == 0) {
            touch("/dev/dfm6");
            if (run_ctx_timeout("u:r:init:s0", (char *[]){
                    "/system/bin/load_policy", "/sys/fs/selinux/policy", NULL
                }, 8) == 0) {
                touch("/dev/dfm7");
            } else {
                touch("/dev/dfme3");
            }
            if (soft_reboot) {
                while (late_load_running()) sleep(1);
                run_ctx("u:r:ksu:s0", (char *[]){ KSUD, "soft-reboot", NULL });
            }
        } else {
            touch("/dev/dfme2");
        }
        _exit(0);
    }
    int status;
    waitpid(pid, &status, 0);

    return 0;
}
