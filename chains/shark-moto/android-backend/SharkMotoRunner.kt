package roro.stellar.yuehong.shell

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.system.Os
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import roro.stellar.Stellar
import roro.stellar.StellarRemoteProcess
import roro.stellar.shared.nativepayload.NativePayload
import com.ghostlock.app.data.ota.OtaPayloadExtractor
import kotlinx.coroutines.runBlocking
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

enum class SharkMotoStage {
    Idle,
    CheckingPermission,
    Preparing,
    Executing,
    CheckingRoot,
    Done,
    Failed,
}

/**
 * Known releases run with the offsets compiled into the local runner; unknown
 * releases carry a boot/OTA-derived dynamic profile passed via PYB110_* env.
 */
internal sealed class SharkMotoRunPlan {
    abstract val engine: String
    abstract val release: String

    data class Known(override val engine: String, override val release: String) : SharkMotoRunPlan()

    data class Dynamic(val profile: SharkMotoProfile) : SharkMotoRunPlan() {
        override val engine: String get() = profile.engine
        override val release: String get() = profile.release
    }
}

/** Runs Shark-Moto as an isolated mode through the existing Stellar shell. */
class SharkMotoRunner(
    context: Context,
    private val shell: StellarShellController,
) : AutoCloseable {
    private val appContext = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val executor: ExecutorService = Executors.newSingleThreadExecutor()
    private val stopRequested = AtomicBoolean(false)

    @Volatile
    private var activeProcess: StellarRemoteProcess? = null

    var stage by mutableStateOf(SharkMotoStage.Idle)
        private set
    var running by mutableStateOf(false)
        private set
    var isParsingBoot by mutableStateOf(false)
        private set
    var parsedBootProfile by mutableStateOf<SharkMotoProfile?>(null)
        private set
    var successGeneration by mutableStateOf(0)
        private set
    val logs = mutableStateListOf<String>()

    fun start(managerPackage: String, ksudPath: String, otaUrl: String) {
        if (running) return
        val manager = runCatching {
            SharkMotoManagerRuntime.fromWorkbench(managerPackage, ksudPath)
        }.getOrElse { error ->
            post {
                logs.clear()
                logs.add("[Shark-Moto] ERROR: ${error.message ?: "管理器选择无效"}")
                stage = SharkMotoStage.Failed
            }
            return
        }
        stopRequested.set(false)
        val bootProfile = parsedBootProfile
        val manualOtaUrl = otaUrl.trim()
        post {
            logs.clear()
            stage = SharkMotoStage.CheckingPermission
            running = true
        }
        shell.ensurePermission(
            onGranted = { executor.execute { run(manager, manualOtaUrl, bootProfile) } },
            onDenied = {
                append("[Shark-Moto] Stellar 权限未就绪，已停止。")
                finish(SharkMotoStage.Failed)
            },
        )
    }

    /** Workbench local boot parsing: generate and cache a profile without starting the runner. */
    fun parseLocalBoot(uri: Uri) = parseWorkbenchSource(uri, "") { _, _ -> }

    /** Parse a boot image or OTA for the unified offset picker without starting the runner. */
    fun parseWorkbenchSource(uri: Uri?, otaUrl: String, onResult: (Boolean, String) -> Unit) {
        if (running || isParsingBoot) {
            post { onResult(false, "Shark-Moto 正在执行其他操作") }
            return
        }
        isParsingBoot = true
        append(if (uri != null) "[Shark-Moto] 开始解析本地 boot.img" else "[Shark-Moto] 开始解析 OTA boot.img")
        executor.execute {
            try {
                val release = runCatching { Os.uname().release.trim() }.getOrDefault("")
                require(release.isNotBlank()) { "读取当前内核版本失败" }
                val profile = if (uri != null) {
                    val name = queryDisplayName(uri) ?: uri.lastPathSegment?.substringAfterLast('/') ?: "boot.img"
                    val bytes = readBoundedImage {
                        appContext.contentResolver.openInputStream(uri) ?: error("无法打开所选 boot.img")
                    }
                    importAndValidateImage(name, bytes, release)
                } else {
                    require(otaUrl.isNotBlank()) { "缺少 OTA 链接" }
                    importOtaBoot(otaUrl.trim(), release)
                }
                post {
                    parsedBootProfile = profile
                    isParsingBoot = false
                    append("[Shark-Moto] boot profile 已解析并缓存：${profile.release}")
                    onResult(true, profile.release)
                }
            } catch (error: Throwable) {
                val message = error.message?.takeIf(String::isNotBlank) ?: error.javaClass.simpleName
                append("[Shark-Moto] boot 解析失败：$message")
                post {
                    isParsingBoot = false
                    onResult(false, message)
                }
            }
        }
    }

    fun stop() {
        if (!running) return
        stopRequested.set(true)
        runCatching { activeProcess?.destroy() }
        append("[Shark-Moto] 正在停止…")
    }

    private fun run(manager: SharkMotoManagerRuntime, otaUrl: String, bootProfile: SharkMotoProfile?) {
        var remoteDir: String? = null
        var runnerTemp: File? = null
        try {
            check(!stopRequested.get()) { "已停止" }
            val release = runCatching { Os.uname().release.trim() }.getOrDefault("")
            require(release.isNotBlank()) { "读取当前内核版本失败" }
            val plan = resolveProfile(release, otaUrl, bootProfile)
            val runnerName = SharkMotoEngines.runnerLibrary(plan.engine, plan.release)
                ?: error("Shark-Moto 不支持引擎：${plan.engine}")

            updateStage(SharkMotoStage.Preparing)
            append("[Shark-Moto] 内核：$release")
            when (plan) {
                is SharkMotoRunPlan.Known ->
                    append("[Shark-Moto] 内置引擎：${plan.engine}（runner 内置偏移）")
                is SharkMotoRunPlan.Dynamic ->
                    append("[Shark-Moto] 动态 profile：${plan.profile.model} / ${plan.engine}")
            }
            require(File(manager.ksudPath).isFile) { "工作台所选 ksud 已失效：${manager.ksudPath}" }
            append("[Shark-Moto] 工作台管理器：${manager.packageName}")

            runnerTemp = NativePayload.extractToTemp(appContext, runnerName, "shark-moto-")
            val runner = runnerTemp
            require(runner.isFile && runner.length() > 0L) { "内置 runner 缺失：$runnerName" }
            remoteDir = SharkMotoWorkDir.REMOTE_DIR
            prepareRemoteDir(remoteDir)
            copyRemote(runner, "$remoteDir/$runnerName")
            // Canonical workbench safety script; the runner applies it in its own
            // root context before KernelSU activation (same file as every mode).
            val safetyBytes = appContext.assets.open(WorkbenchSafetyActions.SCRIPT_ASSET).use { it.readBytes() }
            copyRemoteBytes(safetyBytes, "$remoteDir/" + WorkbenchSafetyActions.SCRIPT_NAME)
            if (plan.engine == "CVE61") {
                val ko = appContext.assets.open("shark_moto/android14-6.1_kernelsu.ko").use { it.readBytes() }
                copyRemoteBytes(ko, "$remoteDir/android14-6.1_kernelsu.ko")
                copyRemoteBytes(ko, "$remoteDir/ko.bin")
            }

            val env = buildEnvironment(plan, remoteDir, manager)
            val exports = env.entries.joinToString(" && ") { (key, value) ->
                "export $key=${quote(value)}"
            }
            // Both bundled upstream runner families expose a read-only `ksud` query.
            // Confirm that their own resolver selected the exact workbench target.
            val ksudCheck = runRemote("$exports && ${quote("$remoteDir/$runnerName")} ksud")
            appendOutput(ksudCheck.output)
            check(ksudCheck.exitCode == 0) { "上游 runner 未找到工作台所选管理器的 ksud" }
            val resolvedKsud = SharkMotoManagerRuntime.resolvedKsudPath(ksudCheck.output)
            check(resolvedKsud == manager.ksudPath) {
                "上游 runner 解析的 ksud 与工作台所选路径不一致：${resolvedKsud ?: "未返回路径"}"
            }
            val command = "$exports && exec ${quote("$remoteDir/$runnerName")} run"
            updateStage(SharkMotoStage.Executing)
            append("[Shark-Moto] 启动独立 runner：$runnerName")
            // Stream the runner's flushed stdout/stderr line-by-line so the workbench
            // terminal updates live instead of dumping everything after the process exits.
            val execution = runRemote(command, onLine = { append("[Shark-Moto] $it") })
            append("[Shark-Moto] runner exit=${execution.exitCode}")
            check(!stopRequested.get()) { "已停止" }

            updateStage(SharkMotoStage.CheckingRoot)
            // Independent activation gate. The runner's own stdout is NOT an activation
            // signal: the upstream exploit prints uid=0 from its transient root even when
            // KernelSU never became live (LATE_LOAD_FAIL). Re-check the device ourselves —
            // the kernelsu module in /proc/modules, or the manager's persistent su answering
            // uid=0 — both independent of the runner output (mirrors UhidRootRunner).
            val module = runRemote("grep -E '^(kernelsu|kernelsu_next)[[:space:]]' /proc/modules 2>/dev/null")
            appendOutput(module.output)
            val rootCheck = runRemote("su -c id")
            appendOutput(rootCheck.output)
            check(
                sharkMotoActivationVerified(
                    runnerExitCode = execution.exitCode,
                    moduleExitCode = module.exitCode,
                    moduleLine = module.output.trim(),
                    suExitCode = rootCheck.exitCode,
                    suOutput = rootCheck.output,
                )
            ) { "runner 未确认 KernelSU 激活（/proc/modules 无 kernelsu，且 su -c id 未返回 uid=0）" }
            append("[Shark-Moto] KernelSU 激活已确认")
            finish(SharkMotoStage.Done, success = true)
        } catch (error: Throwable) {
            append("[Shark-Moto] ERROR: ${error.message?.takeIf(String::isNotBlank) ?: error.javaClass.simpleName}")
            finish(SharkMotoStage.Failed)
        } finally {
            remoteDir?.let { runCatching { runRemote("rm -rf ${quote(it)}") } }
            runnerTemp?.let { runCatching { it.delete() } }
            activeProcess = null
        }
    }

    /**
     * Workbench priority: exact built-in engine (runner built-in offsets), then for
     * unknown releases a dynamic profile from explicitly parsed local boot, manually
     * entered OTA URL, cached imported profile, then fail closed when no explicit source is available.
     */
    private fun resolveProfile(
        release: String,
        otaUrl: String,
        bootProfile: SharkMotoProfile?,
    ): SharkMotoRunPlan {
        SharkMotoEngines.kindFor(release)?.let { engine ->
            append("[Shark-Moto] 命中内置引擎：$engine")
            return SharkMotoRunPlan.Known(engine, release)
        }
        return SharkMotoRunPlan.Dynamic(resolveDynamicProfile(release, otaUrl, bootProfile))
    }

    private fun resolveDynamicProfile(
        release: String,
        otaUrl: String,
        bootProfile: SharkMotoProfile?,
    ): SharkMotoProfile {
        bootProfile?.let {
            require(it.release == release) {
                "已解析的本地 boot profile ${it.release} 与当前内核 $release 不匹配，请重新解析"
            }
            append("[Shark-Moto] 使用已解析的本地 boot profile：${it.release}")
            return it
        }
        if (otaUrl.isNotBlank()) {
            append("[Shark-Moto] 内置引擎未命中，使用手动 OTA 链接")
            return importOtaBoot(otaUrl, release)
        }
        SharkMotoProfileStore.resolveImported(appContext, release)?.let {
            append("[Shark-Moto] 命中已导入 profile 缓存：${it.release}")
            return it
        }
        error("[Shark-Moto] 未命中内置、已解析或缓存 profile；请提供 OTA 链接")
    }

    private fun importOtaBoot(url: String, expectedRelease: String): SharkMotoProfile {
        val scheme = Uri.parse(url).scheme?.lowercase(Locale.ROOT)
        require(scheme == "https" || scheme == "http") { "OTA 链接必须是 HTTP 或 HTTPS 地址" }
        val workDir = File(appContext.cacheDir, "shark-moto-ota").apply { mkdirs() }
        val extracted = runBlocking {
            OtaPayloadExtractor.extractPartitions(url, workDir) { line ->
                append("[Shark-Moto] $line")
            }
        }
        return try {
            val bytes = readBoundedImage { extracted.bootFile.inputStream() }
            importAndValidateImage(extracted.bootFile.name, bytes, expectedRelease)
        } finally {
            extracted.bootFile.delete()
            extracted.xblConfigFile?.delete()
        }
    }

    private fun importAndValidateImage(
        imageName: String,
        bytes: ByteArray,
        expectedRelease: String,
    ): SharkMotoProfile {
        append("[Shark-Moto] boot.img 读取完成 (${bytes.size} bytes)，开始生成 profile")
        val profile = when (val outcome = SharkMotoBootParser.parseBytes(bytes, imageName)) {
            is SharkMotoParseResult.Error -> error(outcome.message)
            is SharkMotoParseResult.Success -> outcome.profile
        }
        require(profile.release == expectedRelease) {
            "boot.img 内核版本 ${profile.release} 与当前内核 $expectedRelease 不匹配"
        }
        SharkMotoProfiles.requireValid(profile)
        SharkMotoProfileStore.save(appContext, profile)
        append("[Shark-Moto] boot.img profile 已校验并缓存：${profile.release}")
        return profile
    }

    private fun queryDisplayName(uri: Uri): String? = runCatching {
        appContext.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            }
    }.getOrNull()

    private fun readBoundedImage(open: () -> InputStream): ByteArray {
        val maxBytes = 256L * 1024L * 1024L
        val output = ByteArrayOutputStream()
        open().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (output.size().toLong() + count > maxBytes) {
                    error("boot.img 超过 256 MiB，停止读取以避免内存耗尽")
                }
                output.write(buffer, 0, count)
            }
        }
        return output.toByteArray()
    }

    private fun buildEnvironment(
        plan: SharkMotoRunPlan,
        remoteDir: String,
        manager: SharkMotoManagerRuntime,
    ): Map<String, String> {
        val env = linkedMapOf(
            "PATH" to "/system/bin:/system/xbin:/data/adb/ksu/bin",
            "HOME" to "/",
            "PYB110_DIR" to remoteDir,
            "PYB110_KMI" to SharkMotoEngines.kmi(plan.engine, plan.release),
            "PYB110_MANAGER" to manager.managerName,
            "PYB110_MANAGER_PKG" to manager.packageName,
            "PYB110_KSUD" to manager.ksudPath,
            // 打偏后追页重试：默认开启，工作台不显示开关。
            "PYB110_CHASE" to "1",
            "PYB110_FILES_DIR" to remoteDir,
            "PYB110_GATE" to if (SharkMotoEngines.isGateKernel(plan.engine, plan.release)) "1" else "0",
        )
        // Known releases use the offsets compiled into the runner; only unknown
        // releases pass a boot/OTA-derived dynamic profile.
        if (plan is SharkMotoRunPlan.Dynamic) {
            val profile = plan.profile
            env["PYB110_DYNAMIC_PROFILE"] = "1"
            env["PYB110_TIMER_SITE"] = profile.timerSite
            env["PYB110_TIMER_LOW21"] = profile.timerLow21
            env["PYB110_COPY_LOW21"] = profile.copyLow21
            env["PYB110_SELINUX_STATE"] = profile.selinuxState
            env["PYB110_PANIC_ON_WARN"] = profile.panicOnWarn
            env["PYB110_ROOT_USER"] = profile.rootUser
            env["PYB110_INIT_USER_NS"] = profile.initUserNs
            env["PYB110_INIT_UCOUNTS"] = profile.initUcounts
            env["PYB110_INIT_GROUPS"] = profile.initGroups
            env["PYB110_SITE_MASK"] = profile.siteMask
        }
        // Global workbench safety settings, applied by the runner in its own
        // root context before KernelSU activation (brand-gated like every mode).
        val safety = WorkbenchSafetyActions.plan(
            WorkbenchSettings.snapshot(appContext),
            Build.MANUFACTURER,
        )
        env["PYB110_YH_SAFE_FLAG"] = if (safety.safeFlag) "1" else "0"
        env["PYB110_YH_STOP_RISKDETECT"] = if (safety.stopRiskdetect) "1" else "0"
        env["PYB110_YH_RMMOD_GUARD"] = if (safety.rmmodGuard) "1" else "0"
        env["PYB110_YH_SAFETY"] = "$remoteDir/" + WorkbenchSafetyActions.SCRIPT_NAME
        return env
    }

    private fun copyRemote(source: File, destination: String) {
        copyRemoteBytes(source.readBytes(), destination)
    }

    private fun copyRemoteBytes(bytes: ByteArray, destination: String) {
        checkRemote("cat > ${quote(destination)} && chmod 0755 ${quote(destination)}", bytes)
    }

    private fun checkRemote(command: String, input: ByteArray? = null) {
        val result = runRemote(command, input)
        check(result.exitCode == 0) {
            "远端命令失败(${result.exitCode})：${result.output.trim().take(300)}"
        }
    }

    /**
     * Shell owns the work dir, but the gate route's root worker leaves
     * ko.bin / ko_bound.bin with an unlabeled SELinux label when it is killed
     * mid-run.  Remove the live directory when possible; if removal is denied,
     * rename it only when it actually exists, then start from a fresh directory.
     *
     * The old implementation chained `rm -rf && mkdir` and unconditionally
     * attempted `mv` after any failure.  When the directory was absent but the
     * parent denied mkdir, that produced a misleading second error:
     * `mv: ... No such file or directory`, hiding the real permission failure.
     */
    private fun prepareRemoteDir(remoteDir: String) {
        val stale = SharkMotoWorkDir.staleDir(remoteDir, System.currentTimeMillis())
        val command = buildString {
            append("if [ -e ").append(quote(remoteDir))
            append(" ] || [ -L ").append(quote(remoteDir)).append(" ]; then ")
            append("rm -rf ").append(quote(remoteDir)).append(" || {")
            append(" mv ").append(quote(remoteDir)).append(' ').append(quote(stale))
            append(" || exit 74; }")
            append("; fi; mkdir -p ").append(quote(remoteDir))
        }
        val reset = runRemote(command)
        if (reset.exitCode == 0) return
        appendOutput(reset.output)
        throw IllegalStateException(
            "Shark-Moto 工作目录准备失败：$remoteDir；${reset.output.trim().take(300)}",
        )
    }

    private fun runRemote(
        command: String,
        input: ByteArray? = null,
        onLine: ((String) -> Unit)? = null,
    ): RemoteResult {
        check(!stopRequested.get()) { "已停止" }
        val process = Stellar.newProcess(arrayOf("sh", "-c", command), null, "/")
        activeProcess = process
        val stdout = AtomicReference("")
        val stderr = AtomicReference("")
        val outThread = Thread({ stdout.set(readSharkMotoStream(process.inputStream, MAX_OUTPUT_BYTES, onLine)) }, "shark-stdout")
        val errThread = Thread({ stderr.set(readSharkMotoStream(process.errorStream, MAX_OUTPUT_BYTES, onLine)) }, "shark-stderr")
        outThread.start()
        errThread.start()
        try {
            if (input != null) {
                process.outputStream.use { it.write(input) }
            } else {
                process.outputStream.close()
            }
            val exitCode = process.waitFor()
            outThread.join(2_000)
            errThread.join(2_000)
            val output = listOf(stdout.get(), stderr.get())
                .filter(String::isNotBlank)
                .joinToString("\n")
            return RemoteResult(exitCode, output)
        } finally {
            runCatching { process.destroy() }
            activeProcess = null
        }
    }

    private fun appendOutput(output: String) {
        output.lineSequence().filter(String::isNotBlank).forEach { append("[Shark-Moto] $it") }
    }

    private fun append(message: String) = post { logs.add(message) }

    private fun updateStage(value: SharkMotoStage) = post { stage = value }

    private fun finish(value: SharkMotoStage, success: Boolean = false) = post {
        stage = value
        running = false
        if (success) successGeneration++
    }

    private fun post(action: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) action() else mainHandler.post(action)
    }

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

    override fun close() {
        stop()
        executor.shutdownNow()
    }

    private data class RemoteResult(val exitCode: Int, val output: String)

    private companion object {
        const val MAX_OUTPUT_BYTES = 128 * 1024
    }
}

/**
 * Reads a remote process stream line-by-line. When [onLine] is set, each non-blank
 * line is emitted as soon as it is read (live terminal streaming); the complete
 * output is still accumulated up to [maxBytes] for exit-code/root checks.
 */
internal fun readSharkMotoStream(
    input: InputStream,
    maxBytes: Int,
    onLine: ((String) -> Unit)?,
): String = input.use { stream ->
    val reader = BufferedReader(InputStreamReader(stream, Charsets.UTF_8))
    val full = StringBuilder()
    while (true) {
        val line = reader.readLine() ?: break
        if (onLine != null && line.isNotBlank()) onLine(line)
        val remaining = maxBytes - full.length
        if (remaining > 0) {
            full.append(line, 0, minOf(line.length, remaining))
            if (full.length < maxBytes) full.append('\n')
        }
    }
    full.toString()
}

/**
 * Independent KernelSU activation gate for the Shark-Moto runner.
 *
 * The runner's own stdout is deliberately excluded: the upstream exploit prints
 * uid=0 from its transient root even when the module never became live
 * (LATE_LOAD_FAIL). Activation is confirmed only by signals re-read from the
 * device after the runner exits — the kernelsu/kernelsu_next module present in
 * /proc/modules, or the manager's persistent su answering uid=0 with exit 0.
 * A non-zero runner exit never verifies. susfs alone is not KernelSU activation.
 */
internal fun sharkMotoActivationVerified(
    runnerExitCode: Int,
    moduleExitCode: Int,
    moduleLine: String,
    suExitCode: Int,
    suOutput: String,
): Boolean {
    if (runnerExitCode != 0) return false
    val moduleLive = moduleExitCode == 0 &&
        Regex("^(kernelsu|kernelsu_next)\\s").containsMatchIn(moduleLine)
    val suRoot = suExitCode == 0 && Regex("uid=0(?:\\D|$)").containsMatchIn(suOutput)
    return moduleLive || suRoot
}
