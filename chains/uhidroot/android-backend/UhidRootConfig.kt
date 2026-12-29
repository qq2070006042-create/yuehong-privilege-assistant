package roro.stellar.yuehong.uhidroot

import android.os.Build
import org.json.JSONObject

/** Runtime identity used to match one exact kernel profile. */
data class UhidRootRuntime(
    val kernelRelease: String,
    val arch: String,
    val pageSize: Int,
)

data class UhidRootValidation(
    val ready: Boolean,
    val release: String = "",
    val label: String = "",
    val verified: Boolean = false,
    val errors: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
) {
    val summary: String
        get() = buildString {
            if (release.isNotBlank()) append("release=").append(release).append(' ')
            if (label.isNotBlank()) append("label=").append(label).append(' ')
            append(if (verified) "verified" else "candidate")
            if (errors.isNotEmpty()) append("; errors=").append(errors.size)
            if (warnings.isNotEmpty()) append("; warnings=").append(warnings.size)
        }.trim()
}

/**
 * Strict, dependency-free validation of the Yunnijian-style flat profile.
 * Imported profiles never supply manager paths or commands; those come from
 * the assistant's current manager selection and are validated separately.
 */
object UhidRootConfigValidator {
    internal val requiredNumericFields = listOf(
        "format",
        "verified",
        "page_size",
        "sym_uhid_worker",
        "sym_ihe_default",
        "sym_inject_event",
        "sym_selinux_state",
        "sym_init_cred",
        "sym_per_cpu_offset",
        "sym_runqueues",
        "sym_input_dev_list",
        "cred_site_low21",
        "kcfi_handle_events",
        "kcfi_handler_event",
        "c_off_h",
        "c_off_p",
        "c_off_d",
        "c_off_e",
        "c_off_scratch",
        "c_off_fake",
        "ts_off_cred",
        "ts_off_real_cred",
        "ts_off_comm",
        "rq_off_curr",
        "rq_off_idle",
        "uhid_input_buf_data_off",
        "uhid_waitq_head_off",
        "uhid_outq_off",
        "uhid_worker_off",
        "uhid_worker_func_off",
        "uhid_serial_read_base_off",
        "uhid_waitq_self",
        "input_dev_size",
        "input_dev_evbit_off",
        "input_dev_swbit_off",
        "input_dev_grab_off",
        "input_dev_event_lock_off",
        "input_dev_num_vals_off",
        "input_dev_max_vals_off",
        "input_dev_vals_off",
        "input_dev_absbit_off",
        "input_dev_absinfo_off",
        "input_dev_event_off",
        "input_dev_hlist_off",
        "input_dev_inhibited_off",
        "input_dev_id_off",
        "input_dev_node_off",
        "absinfo_size",
        "input_handle_size",
        "input_handle_dev_off",
        "input_handle_handler_off",
        "input_handle_events_off",
        "input_handler_event_off",
        "cred_req",
        "cred_bytes",
        "cred_uid_off",
        "cred_euid_off",
        "cred_securebits_off",
        "cred_cap_permitted_off",
        "cred_cap_effective_off",
        "cred_cap_bset_off",
        "cred_security_off",
        "cred_user_off",
        "cred_user_ns_off",
        "cred_rcu_off",
        "cred_rcu_size",
        "selinux_enforcing_off",
        "selinux_initialized_off",
        "selinux_restore_value",
        "cap_last_cap",
        "cap_full_mask",
        "spray_pairs",
        "spray_len",
        "spray_count",
        "spray_spread_ms",
        "spray_burst_min",
        "spray_burst_step",
        "spray_wait_ms",
        "spray_hold_wait_ms",
        "spray_fill",
        "spray_trigger_rounds",
        "spray_respray_rounds",
        "spray_cpu",
        "spray_skb_req",
        "pm_txn_get_application_info",
        "pm_txn_get_package_info",
        "pm_user_id"
    )

    internal val requiredStringFields = listOf("cve", "release", "arch", "label", "selinux_shell_domain")

    private val optionalImportedFields = setOf(
        "ksu_ksu_bin_dir",
        "ksu_ksud_name",
        "ksu_ksud_path",
        "ksu_lib_subpath",
        "ksu_lib_subpath_v8a",
        "ksu_manager",
        "ksu_manager_apk_root",
        "ksu_module_name",
        "ksu_modules_dir",
        "ksu_workdir",
        "pm_binder_lib",
        "pm_interface",
        "pm_service"
    )

    fun runtimeSnapshot(): UhidRootRuntime {
        val release = System.getProperty("os.version").orEmpty().trim()
        val abi = Build.SUPPORTED_ABIS.firstOrNull().orEmpty().ifBlank { "unknown" }
        val pageSize = runCatching {
            android.system.Os.sysconf(android.system.OsConstants._SC_PAGESIZE).toInt()
        }.getOrDefault(4096)
        return UhidRootRuntime(release, normalizeArch(abi), pageSize)
    }

    fun validate(
        jsonText: String,
        runtime: UhidRootRuntime,
        managerPackage: String,
        managerKsudPath: String,
    ): UhidRootValidation {
        val profile = validateProfile(jsonText, runtime)
        val errors = profile.errors.toMutableList()
        if (managerPackage.isBlank()) errors += "未选择 KernelSU 管理器"
        if (managerKsudPath.isBlank()) errors += "当前管理器没有可用的 ksud 路径"
        return profile.copy(ready = errors.isEmpty(), errors = errors.distinct())
    }

    /** Profile preparation is independent of manager discovery and historical device results. */
    fun validateProfile(jsonText: String, runtime: UhidRootRuntime): UhidRootValidation {
        val errors = mutableListOf<String>()
        val warnings = mutableListOf<String>()
        val json = runCatching { JSONObject(jsonText) }.getOrElse {
            return UhidRootValidation(false, errors = errors + "配置不是有效 JSON：${it.message ?: "parse error"}")
        }
        val release = readString(json, "release", errors)
        val arch = readString(json, "arch", errors)
        val label = readString(json, "label", errors)
        val format = readInteger(json, "format", errors)
        val pageSize = readInteger(json, "page_size", errors)
        val verified = readInteger(json, "verified", errors)
        requiredNumericFields.filterNot { it in setOf("format", "page_size", "verified") }.forEach {
            readInteger(json, it, errors)
        }
        requiredStringFields.filterNot { it in setOf("release", "arch", "label") }.forEach {
            readString(json, it, errors)
        }
        if (format != 1L) errors += "不支持的配置 format：${format ?: "缺失"}"
        if (release.isNotBlank() && runtime.kernelRelease.isNotBlank() && release != runtime.kernelRelease) {
            errors += "内核 release 不匹配：配置=$release，当前=${runtime.kernelRelease}"
        }
        if (arch.isNotBlank() && normalizeArch(arch) != normalizeArch(runtime.arch)) {
            errors += "架构不匹配：配置=$arch，当前=${runtime.arch}"
        }
        if (pageSize != null && runtime.pageSize > 0 && pageSize != runtime.pageSize.toLong()) {
            errors += "页大小不匹配：配置=$pageSize，当前=${runtime.pageSize}"
        }
        if (verified != null && verified !in setOf(0L, 1L)) errors += "verified 必须为 0 或 1"
        if (verified == 0L) warnings += "配置尚无真机成功记录；不代表本次运行结果"
        // 内嵌管理器/路径/命令字段一律忽略（只接受工作台当前选择）。合并为单条汇总，
        // 避免内置精确配置含全部字段时每次运行刷 13 条 WARNING；仍保留安全可见性。
        val ignoredImportedFields = optionalImportedFields.filter(json::has)
        if (ignoredImportedFields.isNotEmpty()) {
            warnings += "忽略配置中的管理器/路径/命令字段（${ignoredImportedFields.joinToString("、")}）；只接受助手当前选择"
        }
        if (release.isBlank() || runtime.kernelRelease.isBlank()) {
            errors += "无法取得完整内核身份，不允许仅按大版本匹配"
        }
        return UhidRootValidation(
            ready = errors.isEmpty(),
            release = release,
            label = label,
            verified = verified == 1L,
            errors = errors.distinct(),
            warnings = warnings.distinct(),
        )
    }

    private fun readString(json: JSONObject, key: String, errors: MutableList<String>): String {
        val value = json.opt(key)
        if (value == null || value == JSONObject.NULL || value !is String || value.isBlank()) {
            errors += "缺少或无效字段：$key（字符串）"
            return ""
        }
        return value.trim()
    }

    private fun readInteger(json: JSONObject, key: String, errors: MutableList<String>): Long? {
        val value = json.opt(key)
        if (value == null || value == JSONObject.NULL) {
            errors += "缺少字段：$key"
            return null
        }
        val parsed = when (value) {
            is Number -> value.toLong().takeIf { value.toDouble() == it.toDouble() }
            is String -> value.trim().let { token ->
                if (token.startsWith("0x", true)) token.substring(2).toULongOrNull(16)?.toLong()
                else token.toLongOrNull()
            }
            else -> null
        }
        if (parsed == null) errors += "字段类型无效：$key（整数或十六进制字符串）"
        return parsed
    }

    private fun normalizeArch(arch: String): String = when (arch.lowercase()) {
        "arm64", "aarch64", "arm64-v8a" -> "arm64"
        else -> arch.lowercase()
    }
}
