package roro.stellar.yuehong.shell

import android.content.Context
import roro.stellar.Stellar
import java.io.BufferedReader
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.util.concurrent.atomic.AtomicReference

/**
 * Applies the global workbench safety settings for every privilege mode.
 * Every mode executes the SAME canonical script (assets/workbench/yh_safety.sh)
 * inside its own uid-0 root context BEFORE KernelSU activation:
 *  - safe mode: per-module /data/adb/modules/<id>/disable markers (the same
 *    mechanism the manager's module switch uses; effective at the next module
 *    load / reboot). OFF is a no-op: markers are never deleted. The global
 *    /data/adb/ksu/disable flag is deliberately NOT written.
 *  - disable security alerts: stop riskdetect, verified via init.svc.riskdetect.
 *  - unload kernel guard: rmmod oplus_secure_guard*, verified via /sys/module.
 * Upstream skips the two post-root actions on vivo (incl. iQOO) and Motorola.
 * Every action is best-effort and never changes a mode's success verdict.
 */
object WorkbenchSafetyActions {
    const val SCRIPT_ASSET = "workbench/yh_safety.sh"
    const val SCRIPT_NAME = "yh_safety.sh"
    private const val SHELL_ENV_PATH = "PATH=/system/bin:/system/xbin:/data/adb/ksu/bin"
    private const val LOG_PREFIX = "[设置] "

    data class PlannedCommand(val label: String, val command: String)

    /**
     * The three workbench safety decisions for one run, already brand-gated.
     * Every mode applies this plan inside its own root context BEFORE KernelSU
     * activation (ksud late-load / install), never through a post-run su.
     */
    data class SafetyPlan(
        val safeFlag: Boolean,
        val stopRiskdetect: Boolean,
        val rmmodGuard: Boolean,
    )

    fun plan(
        snapshot: WorkbenchSettings.Snapshot,
        brandOrManufacturer: String?,
    ): SafetyPlan {
        val commands = postRootCommands(snapshot, brandOrManufacturer)
        return SafetyPlan(
            safeFlag = snapshot.safeModeModules,
            stopRiskdetect = commands.any { it.command == "stop riskdetect" },
            rmmodGuard = commands.any { it.command == "rmmod oplus_secure_guard_new" },
        )
    }

    fun brandSkipped(brandOrManufacturer: String?): Boolean {
        val value = brandOrManufacturer?.trim()?.lowercase() ?: return false
        return value.contains("vivo") || value.contains("iqoo") ||
            value.contains("motorola") || value == "moto"
    }

    /**
     * Brand gate for the two post-root defaults: OPPO / OnePlus / realme devices
     * auto-enable them, every other brand auto-disables. Checks both BRAND and
     * MANUFACTURER (realme/OnePlus devices may report either). An explicit user
     * choice persists and overrides this default.
     */
    fun oplusAutoOn(brand: String?, manufacturer: String?): Boolean {
        fun hit(value: String?): Boolean {
            val v = value?.trim()?.lowercase() ?: return false
            return v.contains("oppo") || v.contains("oneplus") || v.contains("realme")
        }
        return hit(brand) || hit(manufacturer)
    }

    fun postRootCommands(
        snapshot: WorkbenchSettings.Snapshot,
        brandOrManufacturer: String?,
    ): List<PlannedCommand> {
        if (brandSkipped(brandOrManufacturer)) return emptyList()
        val commands = mutableListOf<PlannedCommand>()
        if (snapshot.disableSecurityAlerts) {
            commands += PlannedCommand("停用安全警告", "stop riskdetect")
        }
        if (snapshot.unloadKernelGuard) {
            commands += PlannedCommand("卸载内核安全防护", "rmmod oplus_secure_guard_new")
        }
        return commands
    }

    /**
     * Stage the canonical safety script into [dir]. Returns the staged file, or
     * null when staging failed (callers report that honestly and skip).
     */
    fun stageScript(context: Context, dir: File): File? = runCatching {
        if (!dir.isDirectory && !dir.mkdirs()) return null
        val target = File(dir, SCRIPT_NAME)
        context.assets.open(SCRIPT_ASSET).use { input ->
            target.outputStream().use { input.copyTo(it) }
        }
        target.setExecutable(true, false)
        target.setReadable(true, false)
        if (target.length() > 0L) target else null
    }.getOrNull()

    /** Positional arguments of the canonical script: <safe> <stop> <rmmod>. */
    fun scriptArgs(plan: SafetyPlan): String =
        (if (plan.safeFlag) "1" else "0") + " " +
            (if (plan.stopRiskdetect) "1" else "0") + " " +
            (if (plan.rmmodGuard) "1" else "0")

    /** The single shared invocation every mode runs in its root context. */
    fun scriptCommand(scriptPath: String, plan: SafetyPlan): String =
        "sh " + quote(scriptPath) + " " + scriptArgs(plan)

    /**
     * Best-effort pre-run guarantee through the Stellar shell (safe mode only).
     * Before a run the shell may lack permission for /data/adb/modules; the
     * in-mode root application guarantees the markers again with root.
     * Safe mode off is a no-op: markers are never deleted.
     */
    fun ensureSafeFlagLocal(context: Context, enabled: Boolean): Boolean {
        if (!enabled) return true
        val script = stageScript(context, context.filesDir) ?: return false
        val command = scriptCommand(
            script.absolutePath,
            SafetyPlan(safeFlag = true, stopRiskdetect = false, rmmodGuard = false),
        )
        if (runShell(command, asRoot = false).first == 0) return true
        return runShell(command, asRoot = true).first == 0
    }

    /** Post-root application for local modes; returns terminal log lines. */
    fun applyPostRootLocal(
        context: Context,
        snapshot: WorkbenchSettings.Snapshot,
        brandOrManufacturer: String?,
    ): List<String> {
        val script = stageScript(context, context.filesDir)
            ?: return listOf(LOG_PREFIX + "安全设置脚本部署失败（不影响提权结果）")
        return applyWithExecutor(plan(snapshot, brandOrManufacturer), script.absolutePath) { command ->
            runShell(command, asRoot = true)
        }
    }

    /**
     * Applies a pre-computed plan through a caller-supplied root executor (a
     * confirmed temporary su, a native root stage, ...). Every mode runs the
     * same canonical script; returns its terminal log lines verbatim.
     */
    fun applyWithExecutor(
        plan: SafetyPlan,
        scriptPath: String?,
        execute: (String) -> Pair<Int, String>,
    ): List<String> {
        if (scriptPath.isNullOrBlank()) {
            return listOf(LOG_PREFIX + "安全设置脚本缺失（跳过，不影响提权结果）")
        }
        val (code, output) = execute(scriptCommand(scriptPath, plan))
        val lines = output.lineSequence().map(String::trim).filter(String::isNotEmpty).toList()
        if (lines.isNotEmpty()) return lines
        return listOf(
            LOG_PREFIX + if (code == 0) "安全设置已执行（无输出）"
            else "安全设置执行失败(exit=$code，不影响提权结果)",
        )
    }

    /**
     * The two post-root actions without the safe-mode step. Used by DirtyFrag
     * when the native bootstrap already applied the settings in its root stage
     * and the runner logged the exact result.
     */
    fun applyPostRootCommandsOnly(
        context: Context,
        snapshot: WorkbenchSettings.Snapshot,
        brandOrManufacturer: String?,
    ): List<String> {
        val planned = postRootCommands(snapshot, brandOrManufacturer)
        if (planned.isEmpty()) {
            if (brandSkipped(brandOrManufacturer) &&
                (snapshot.disableSecurityAlerts || snapshot.unloadKernelGuard)
            ) {
                return listOf(LOG_PREFIX + "当前品牌跳过停用安全警告与卸载内核安全防护")
            }
            return emptyList()
        }
        val script = stageScript(context, context.filesDir)
            ?: return listOf(LOG_PREFIX + "安全设置脚本部署失败（不影响提权结果）")
        val plan = plan(snapshot, brandOrManufacturer).copy(safeFlag = false)
        return applyWithExecutor(plan, script.absolutePath) { command ->
            runShell(command, asRoot = true)
        }
    }

    private fun runShell(command: String, asRoot: Boolean): Pair<Int, String> {
        val wrapped = if (asRoot) "su -c ${quote(command)}" else command
        return try {
            val process = Stellar.newProcess(
                arrayOf("sh", "-c", wrapped),
                arrayOf(SHELL_ENV_PATH, "HOME=/"),
                "/",
            )
            try {
                val stdout = AtomicReference("")
                val stderr = AtomicReference("")
                val outThread = Thread({ stdout.set(readAll(process.inputStream)) }, "safety-stdout")
                val errThread = Thread({ stderr.set(readAll(process.errorStream)) }, "safety-stderr")
                outThread.start()
                errThread.start()
                process.outputStream.close()
                val code = process.waitFor()
                outThread.join(2_000)
                errThread.join(2_000)
                code to listOf(stdout.get(), stderr.get())
                    .filter(String::isNotBlank)
                    .joinToString("\n")
            } finally {
                runCatching { process.destroy() }
            }
        } catch (error: Throwable) {
            -1 to (error.message ?: error.javaClass.simpleName)
        }
    }

    private fun readAll(stream: InputStream): String =
        stream.use { BufferedReader(InputStreamReader(it, Charsets.UTF_8)).readText() }

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
