/*
 * UHIDRoot single-ELF dispatcher.
 * Selects exactly one source implementation by exact kernel release and,
 * for the Prague build, exact device code. This is not a fallback chain.
 */
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/system_properties.h>
#include <sys/utsname.h>

extern int uhidroot_realcred_main(int argc, char **argv);
extern int uhidroot_yunnijian_61821_main(int argc, char **argv);
extern int uhidroot_yunnijian_61258_main(int argc, char **argv);
extern int uhidroot_prague_main(int argc, char **argv);
extern int uhidroot_ghost61_main(int argc, char **argv);
extern int ko_patch_cli(int argc, char **argv);

static const char *const w61821_releases[] = {
    "6.18.21-android17-5-g7fcbffcad3e1-ab16353812-4k",
    "6.18.21-android17-5-g5489049a8442-ab16881216-4k",
};

static const char w61258_release[] =
    "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k";
static const char prague_release[] =
    "6.12.69-android16-6-g586bfab1b9c5-abogki536749445-4k";

/*
 * ExtractKit-99491 ghost6.1 chain: auto-dispatch is limited to the calibrated
 * build below. 6.1.157-android14-11-g19a495a97bff is calibrated upstream too,
 * but the wacom profile for that exact release wins (wacom main chain first);
 * the remaining map_6.1.h builds are uncalibrated and stay on the profiled
 * real_cred path instead of a guaranteed-refusal branch. ghost61_main itself
 * still refuses any uncalibrated build with exit 2 (upstream semantics).
 */
static const char ghost61_release[] =
    "6.1.128-android14-11-g8a4968670f1c";

static int release_prefix(const char *release, const char *prefix) {
    size_t n = strlen(prefix);
    return strncmp(release, prefix, n) == 0 &&
           (release[n] == '\0' || release[n] == '-');
}

static int release_in(const char *release, const char *const *set, size_t count) {
    size_t i;
    for (i = 0; i < count; ++i) {
        if (strcmp(release, set[i]) == 0)
            return 1;
    }
    return 0;
}

static int is_prague_device(const char *device) {
    return strcasecmp(device, "prague") == 0 || strcasecmp(device, "yili") == 0;
}

int main(int argc, char **argv) {
    struct utsname kernel;
    char device[PROP_VALUE_MAX] = {0};
    char *yunnijian_argv[] = {argv[0], (char *)"run", NULL};
    char *prague_argv[] = {argv[0], NULL};
    char *ghost61_argv[] = {argv[0], NULL};

    /* Explicit subcommand: the assistant launches `uhidroot ghost61` with
     * EXTRACTKIT_MGR / EXTRACTKIT_STAGE / EXTRACTKIT_KSUD_PATH in the env. */
    if (argc > 1 && strcmp(argv[1], "ghost61") == 0)
        return uhidroot_ghost61_main(argc - 1, argv + 1);
    /* ko-patch: on-device KernelSU .ko symbol/vermagic patcher (GPL-2.0,
     * ExtractKit-99491 payload/wacom-src/ko_patch.c). MISSING>0 stays a hard
     * failure inside ko_patch_cli; no output file is produced then. */
    if (argc > 1 && strcmp(argv[1], "ko-patch") == 0)
        return ko_patch_cli(argc - 1, argv + 1);

    if (uname(&kernel) != 0) {
        UHIDROOT_PERROR("UHIDRoot: uname");
        return 125;
    }
    (void)__system_property_get("ro.product.device", device);

    if (release_in(kernel.release, w61821_releases,
                   sizeof(w61821_releases) / sizeof(w61821_releases[0]))) {
        UHIDROOT_LOG_ERR( "[UHIDRoot] kernel match=%s strategy=yunnijian-61821\n", kernel.release);
        return uhidroot_yunnijian_61821_main(2, yunnijian_argv);
    }
    if (strcmp(kernel.release, w61258_release) == 0) {
        UHIDROOT_LOG_ERR( "[UHIDRoot] kernel match=%s strategy=yunnijian-61258\n", kernel.release);
        return uhidroot_yunnijian_61258_main(2, yunnijian_argv);
    }
    if (strcmp(kernel.release, prague_release) == 0 && is_prague_device(device)) {
        UHIDROOT_LOG_ERR( "[UHIDRoot] kernel/device match=%s/%s strategy=prague\n",
                kernel.release, device);
        return uhidroot_prague_main(1, prague_argv);
    }
    if (release_prefix(kernel.release, ghost61_release)) {
        UHIDROOT_LOG_ERR( "[UHIDRoot] kernel match=%s strategy=extractkit-ghost61\n",
                kernel.release);
        return uhidroot_ghost61_main(1, ghost61_argv);
    }

    UHIDROOT_LOG_ERR( "[UHIDRoot] kernel match=%s device=%s strategy=profiled-realcred\n",
            kernel.release, device[0] ? device : "unknown");
    return uhidroot_realcred_main(argc, argv);
}
