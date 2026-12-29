package roro.stellar.yuehong.uhidroot

import android.content.Context
import android.os.Build
import java.io.File
import java.io.IOException
import org.json.JSONObject

/** Exact, grouped profile support for the Gitee CVE-2026-99491 backend. */
internal object Gitee99491Profile {
    const val PROFILE_DIR = "uhidroot_gitee99491/profiles_source"
    const val MODULE_DIR = "uhidroot_gitee99491/modules"
    const val PAYLOAD_LIBRARY = "libuhidroot_gitee99491.so"
    const val VRPATCH_ASSET = "$MODULE_DIR/vrpatch.ko"
    const val HDPATCH_ASSET = "$MODULE_DIR/hdpatch-5.15.ko"

    private val requiredExploit = listOf(
        "uhid_worker", "evdev_events", "evdev_events_jt", "selinux_blob_sizes",
        "selinux_state", "kptr_restrict", "cred_site_low21", "blob_site_low21",
        "avc_site_low21",
    )
    private val requiredStructs = listOf(
        "cred_size", "cred_uid", "cred_euid", "cred_sgid", "cred_fsuid",
        "cred_cap_inheritable", "cred_cap_permitted", "cred_cap_effective",
        "cred_cap_bset", "cred_cap_ambient", "input_evbit", "input_swbit",
        "input_sw", "input_event", "input_grab", "input_num_vals",
        "input_max_vals", "input_vals", "uhid_waitq", "uhid_worker_index",
        "avc_node_size", "avc_flags", "blob_req_min", "blob_req_max",
    )

    data class Validation(val ready: Boolean, val release: String, val errors: List<String>)

    fun isVivoDevice(): Boolean = listOf(
        Build.MANUFACTURER, Build.BRAND, Build.PRODUCT, Build.DEVICE,
    ).map { it.orEmpty().trim().lowercase() }.any {
        it == "vivo" || it == "iqoo" || it.startsWith("vivo_") || it.startsWith("iqoo_")
    }

    fun profileAsset(context: Context, release: String): String? {
        val asset = "$PROFILE_DIR/$release.json"
        return runCatching {
            context.assets.open(asset).use { }
            asset
        }.getOrNull()
    }

    fun profileReleases(context: Context): Set<String> = context.assets.list(PROFILE_DIR).orEmpty()
        .filter { it.endsWith(".json") }
        .map { it.removeSuffix(".json") }
        .toSet()

    /** Reads one original built-in JSON profile expected by the runner. */
    fun readProfile(context: Context, release: String): String? = runCatching {
        val asset = profileAsset(context, release)
            ?: throw IOException("Gitee 99491 profile asset missing: $release")
        context.assets.open(asset).bufferedReader().use { it.readText() }
    }.getOrNull()

    fun kmiFor(release: String): String? = when {
        release.startsWith("5.10.") -> "android12-5.10"
        release.startsWith("5.15.") -> "android13-5.15"
        else -> null
    }

    fun validate(jsonText: String, runtime: UhidRootRuntime): Validation = runCatching {
        val root = JSONObject(jsonText)
        val errors = ArrayList<String>()
        if (root.optString("schema") != "1") errors += "Gitee profile schema 不匹配"
        if (!isVivoDevice()) errors += "CVE-2026-99491 仅适配 vivo/iQOO 设备"
        val kernel = root.optJSONObject("kernel")
        val exploit = root.optJSONObject("exploit")
        val structs = root.optJSONObject("structs")
        val release = kernel?.optString("release").orEmpty()
        if (release.isBlank()) errors += "profile 缺少 kernel.release"
        if (release.isNotBlank() && release !in UhidRootStrategy.gitee99491Releases) {
            errors += "profile release 不在 Gitee 99491 精确适配矩阵"
        }
        if (release != runtime.kernelRelease) {
            errors += "profile release 与当前内核不匹配：$release / ${runtime.kernelRelease}"
        }
        val pageSize = kernel?.optString("page_size")?.toLongOrNullFlexible()
        if (pageSize != runtime.pageSize.toLong()) {
            errors += "profile page_size 与当前设备不匹配"
        }
        if (!kernel?.optString("vermagic").orEmpty().contains("aarch64")) {
            errors += "profile vermagic 不是 arm64"
        }
        requiredExploit.filter { exploit == null || exploit.optString(it).toLongOrNullFlexible() == null }
            .forEach { errors += "exploit 缺少 $it" }
        requiredStructs.filter { structs == null || structs.optString(it).toLongOrNullFlexible() == null }
            .forEach { errors += "structs 缺少 $it" }
        if (root.optJSONObject("syms")?.length()?.let { it > 0 } != true) {
            errors += "profile 缺少 syms"
        }
        Validation(errors.isEmpty(), release, errors.distinct())
    }.getOrElse {
        Validation(false, "", listOf("Gitee profile JSON 无效：${it.message ?: it.javaClass.simpleName}"))
    }

    fun copyModules(context: Context): List<File> {
        val dir = File(context.cacheDir, "uhidroot-gitee99491-modules").apply { mkdirs() }
        return listOf(
            VRPATCH_ASSET to "vrpatch.ko",
            HDPATCH_ASSET to "hdpatch-5.15.ko",
        ).mapNotNull { (asset, name) ->
            val target = File(dir, name)
            runCatching {
                context.assets.open(asset).use { input -> target.outputStream().use { input.copyTo(it) } }
                target
            }.getOrNull()
        }
    }

    private fun String.toLongOrNullFlexible(): Long? = runCatching {
        trim().removePrefix("0x").removePrefix("0X").let {
            if (trim().startsWith("0x", ignoreCase = true)) it.toLong(16) else it.toLong()
        }
    }.getOrNull()
}
