package roro.stellar.yuehong.uhidroot

/** Internal implementation selected from the exact running kernel identity. */
enum class UhidRootStrategy(
    val id: String,
    val label: String,
    val requiresProfile: Boolean,
    val defaultKmi: String? = null,
) {
    REALCRED("realcred", "通用 real_cred", requiresProfile = true),
    GITEE_CVE99491(
        "gitee-cve99491", "UHIDRoot", requiresProfile = true,
    ),
    YUNNIJIAN_61821(
        "yunnijian-61821", "Yunnijian 6.18.21", requiresProfile = false,
        defaultKmi = "android17-6.18",
    ),
    YUNNIJIAN_61258(
        "yunnijian-61258", "Yunnijian 6.12.58", requiresProfile = false,
        defaultKmi = "android16-6.12",
    ),
    PRAGUE_K90_MAX_KPAD2(
        "prague-k90-max-kpad2", "prague REDMI K90 Max / K Pad 2",
        requiresProfile = false,
    ),
    EXTRACTKIT_GHOST61(
        "extractkit-ghost61", "ExtractKit ghost 6.1", requiresProfile = false,
        defaultKmi = "android14-6.1",
    );

    companion object {
        // These routing constants are mirrored by the native dispatcher table in
        // manager/src/main/jni/uhidroot/entry.c. They are exposed internal so
        // UhidRootReleaseParityTest can assert the two copies never drift; entry.c
        // is the authoritative table the single-ELF backend actually routes on.
        internal val w61821Releases = setOf(
            "6.18.21-android17-5-g7fcbffcad3e1-ab16353812-4k",
            "6.18.21-android17-5-g5489049a8442-ab16881216-4k",
        )
        internal const val W61258_RELEASE =
            "6.12.58-android16-6-gdf8d34cadbf7-abogki584560711-4k"
        internal const val PRAGUE_RELEASE =
            "6.12.69-android16-6-g586bfab1b9c5-abogki536749445-4k"
        internal val pragueDevices = setOf("prague", "yili")

        /** Exact releases shipped by the Gitee CVE-2026-99491 backend. */
        internal val gitee99491Releases = setOf(
            "5.10.246-android12-9-g11655343c38d-dirty",
            "5.10.246-android12-9-gd5faf9da6030-dirty",
            "5.10.246-android12-9-gf4d996ab8924-dirty",
            "5.10.246-gki-g2b5b84b1610d-dirty",
            "5.10.246-gki-g330ba0707d1c",
            "5.15.178-g844f85161cd7-dirty",
            "5.15.178-g9f2c5111fa14-dirty",
            "5.15.197-android13-8-g67abcf699b4c-dirty",
            "5.15.197-android13-8-ga2b1d577c179-dirty",
            "5.15.197-g00fefc828120-dirty",
            "5.15.197-g010122ca4b79-dirty",
            "5.15.197-g1076abcb9e15-dirty",
            "5.15.197-g2a1abbbbf570-dirty",
            "5.15.197-g2f21931e81c3-dirty",
            "5.15.197-g346b1c36bd5c-dirty",
            "5.15.197-g5446bd9c6649-dirty",
            "5.15.197-g5458198d6511-dirty",
            "5.15.197-g57dc069d9709-dirty",
            "5.15.197-g6f69fe82fbfe-dirty",
            "5.15.197-g7f6cc9256dde-dirty",
            "5.15.197-g8cac88b27b18-dirty",
            "5.15.197-g94c15ec73c04-dirty",
            "5.15.197-gacd8ec4871c0-dirty",
            "5.15.197-gb2d0b3be1943-dirty",
            "5.15.197-gb74e9b79ac02-dirty",
            "5.15.197-gc6c99cf1cdc5-dirty",
            "5.15.197-ge0d433900846-dirty",
            "5.15.197-gf694bc06e61e-dirty",
            "5.15.197-gf7e9c3efed1a-dirty",
        )

        /**
         * ExtractKit-99491 ghost6.1 calibrated build. The other calibrated
         * upstream build (6.1.157-android14-11-g19a495a97bff) deliberately
         * stays on REALCRED: its wacom profile is the preferred main chain.
         * Uncalibrated map_6.1.h builds also stay on REALCRED so the existing
         * boot/OTA calibration path keeps working for them.
         */
        internal const val GHOST61_RELEASE_PREFIX = "6.1.128-android14-11-g8a4968670f1c"

        private fun ghost61Matches(release: String): Boolean =
            release.startsWith(GHOST61_RELEASE_PREFIX) &&
                (release.length == GHOST61_RELEASE_PREFIX.length ||
                    release[GHOST61_RELEASE_PREFIX.length] == '-')

        /**
         * Pick one internal implementation; the UI never exposes these choices.
         * Exact release matching intentionally avoids assuming a whole kernel series is compatible.
         */
        fun forRuntime(kernelRelease: String, device: String = ""): UhidRootStrategy = when {
            kernelRelease.trim() in gitee99491Releases -> GITEE_CVE99491
            kernelRelease.trim() in w61821Releases -> YUNNIJIAN_61821
            kernelRelease.trim() == W61258_RELEASE -> YUNNIJIAN_61258
            kernelRelease.trim() == PRAGUE_RELEASE && device.trim().lowercase() in pragueDevices ->
                PRAGUE_K90_MAX_KPAD2
            ghost61Matches(kernelRelease.trim()) -> EXTRACTKIT_GHOST61
            else -> REALCRED
        }

        fun compatibilityError(
            strategy: UhidRootStrategy,
            kernelRelease: String,
            device: String,
        ): String? {
            val release = kernelRelease.trim()
            val deviceCode = device.trim().lowercase()
            return when (strategy) {
                REALCRED -> null // The full profile validator checks release, ABI, and page size.
                GITEE_CVE99491 -> if (release in gitee99491Releases) null else
                    "Gitee CVE-2026-99491 requires an exact bundled kernel profile"
                YUNNIJIAN_61821 -> if (release in w61821Releases) null else
                    "Yunnijian 6.18.21 implementation requires an exact upstream kernel build"
                YUNNIJIAN_61258 -> if (release == W61258_RELEASE) null else
                    "Yunnijian 6.12.58 implementation requires an exact upstream kernel build"
                PRAGUE_K90_MAX_KPAD2 -> when {
                    release != PRAGUE_RELEASE -> "Prague implementation requires its exact kernel build"
                    deviceCode !in pragueDevices -> "Prague implementation requires device code prague/yili"
                    else -> null
                }
                EXTRACTKIT_GHOST61 -> if (ghost61Matches(release)) null else
                    "ExtractKit ghost 6.1 implementation requires its calibrated kernel build"
            }
        }
    }
}
