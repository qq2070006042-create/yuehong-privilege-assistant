package roro.stellar.yuehong.uhidroot

import android.content.Context
import android.os.Build
import roro.stellar.Stellar
import roro.stellar.shared.nativepayload.NativePayload
import roro.stellar.yuehong.shell.WorkbenchSafetyActions
import roro.stellar.yuehong.shell.WorkbenchSettings
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** Runs the single source-built UHIDRoot executable through Stellar's shell. */
object UhidRootRunner {
    private const val REMOTE_ROOT = "/data/local/tmp/uhidroot"
    private const val ROOT_VERIFY_ATTEMPTS = 10
    private const val ROOT_VERIFY_DELAY_MS = 1_500L
    private const val KSU_MODULE_GREP =
        "grep -E '^(kernelsu|kernelsu_next|susfs|7kimisu|bakasu|sukisu_nova|sukisu_ultra|finasu|sevenk)[[:space:]]' /proc/modules 2>/dev/null || true"

    /** Stop the currently owned Stellar process; this does not claim to undo a kernel-side stage. */
    class RunControl {
        private val stopped = AtomicBoolean(false)
        private val active = AtomicReference<Process?>(null)
        val isStopped: Boolean get() = stopped.get()

        fun stop() {
            stopped.set(true)
            runCatching { active.get()?.destroy() }
        }

        internal fun ensureRunning() {
            if (isStopped) throw CancellationException("UHIDRoot run stopped")
        }

        internal fun track(process: Process) {
            if (!active.compareAndSet(null, process)) {
                process.destroy()
                throw IllegalStateException("another UHIDRoot process is active")
            }
            if (isStopped) {
                active.compareAndSet(process, null)
                process.destroy()
                ensureRunning()
            }
        }

        internal fun untrack(process: Process) {
            active.compareAndSet(process, null)
        }
    }

    data class Result(
        val exitCode: Int,
        val output: String,
        val moduleCheck: String,
        val handoffVerified: Boolean,
    )

    @Suppress("DEPRECATION")
    fun run(
        context: Context,
        profileText: String,
        managerPackage: String,
        ksudPath: String,
        onOutput: (String) -> Unit,
        runControl: RunControl = RunControl(),
        strategy: UhidRootStrategy,
        upstreamTool: Boolean = false,
    ): Result {
        runControl.ensureRunning()
        val runtime = UhidRootConfigValidator.runtimeSnapshot()
        val actualStrategy = UhidRootStrategy.forRuntime(runtime.kernelRelease, Build.DEVICE)
        require(strategy == actualStrategy) {
            "kernel identity changed before execution; expected=${strategy.id}, actual=${actualStrategy.id}"
        }
        UhidRootStrategy.compatibilityError(strategy, runtime.kernelRelease, Build.DEVICE)?.let {
            throw IllegalArgumentException(it)
        }
        if (strategy.requiresProfile) require(profileText.isNotBlank()) { "profile is empty" }
        require(managerPackage.isNotBlank()) { "KernelSU manager is not selected" }
        require(ksudPath.isNotBlank()) { "selected manager has no ksud path" }
        check(Stellar.pingBinder() && Stellar.checkSelfPermission()) {
            "Stellar permission is not granted"
        }
        if (strategy == UhidRootStrategy.GITEE_CVE99491) {
            return runGitee99491(
                context = context,
                profileText = profileText,
                managerPackage = managerPackage,
                ksudPath = ksudPath,
                onOutput = onOutput,
                runControl = runControl,
            )
        }
        if (upstreamTool) {
            return runAapplleTool(
                context,
                profileText,
                managerPackage,
                ksudPath,
                WorkbenchSafetyActions.plan(WorkbenchSettings.snapshot(context), Build.MANUFACTURER),
                onOutput,
                runControl,
            )
        }
        val remoteDir = REMOTE_ROOT
        val remoteBinary = "$remoteDir/uhidroot"
        val remoteProfile = "$remoteDir/profile.json"
        val remoteSafety = "$remoteDir/" + WorkbenchSafetyActions.SCRIPT_NAME
        /* ghost6.1 and prague hand uid=0 over through the shared stage script;
         * ksud is pinned to the selected manager via EXTRACTKIT_KSUD_PATH. */
        val remoteStage =
            if (strategy == UhidRootStrategy.EXTRACTKIT_GHOST61 ||
                strategy == UhidRootStrategy.PRAGUE_K90_MAX_KPAD2
            ) "$remoteDir/ksu_stage.sh" else null

        val binary = File.createTempFile("uhidroot-", ".bin", context.cacheDir)
        try {
            binary.writeBytes(NativePayload.extract(context, "libuhidroot.so"))
            val prepared = runRemote(
                buildString {
                    append("mkdir -p ").append(quote(remoteDir)).append(" && rm -f ")
                    append(quote(remoteBinary)).append(' ').append(quote(remoteProfile))
                    append(' ').append(quote(remoteSafety))
                    if (remoteStage != null) {
                        append(' ').append(quote(remoteStage))
                        // Drop stale cross-run CLI hints; the script must resolve
                        // ksud from this run's selected-manager hint only.
                        append("; rm -f /data/local/tmp/ksu.cli")
                    }
                },
                onOutput,
                runControl,
            )
            check(prepared.exitCode == 0) { "unable to prepare UHIDRoot staging directory" }
            check(upload(binary, remoteBinary, "0700", runControl).exitCode == 0) {
                "unable to upload the source-built UHIDRoot executable"
            }
            if (strategy.requiresProfile) {
                check(uploadText(profileText, remoteProfile, "0600", runControl).exitCode == 0) {
                    "unable to upload the selected kernel profile"
                }
            }
            context.assets.open(WorkbenchSafetyActions.SCRIPT_ASSET).use { input ->
                check(upload(input, remoteSafety, "0755", runControl).exitCode == 0) {
                    "unable to upload the workbench safety script"
                }
            }
            if (remoteStage != null) {
                context.assets.open("uhidroot_stage/ksu_stage.sh").use { input ->
                    check(upload(input, remoteStage, "0755", runControl).exitCode == 0) {
                        "unable to upload the KSU stage script"
                    }
                }
            }

            val command = buildCommand(
                strategy = strategy,
                managerPackage = managerPackage,
                ksudPath = ksudPath,
                remoteDir = remoteDir,
                remoteBinary = remoteBinary,
                remoteProfile = remoteProfile,
                remoteStage = remoteStage,
                remoteSafety = remoteSafety,
                safetyPlan = WorkbenchSafetyActions.plan(
                    WorkbenchSettings.snapshot(context),
                    Build.MANUFACTURER,
                ),
            )
            onOutput("[UHIDRoot] matched implementation=${strategy.label}; launching the single Native backend\n")
            val execution = runRemote(command, onOutput, runControl)
            val verification = verifyKernelSuHandoff(managerPackage, runControl, onOutput)
            return Result(
                execution.exitCode,
                execution.output,
                verification.moduleLine,
                verification.verified,
            )
        } finally {
            runCatching { binary.delete() }
            runCatching {
                runRemote(
                    buildString {
                        append("rm -f ").append(quote(remoteBinary)).append(' ').append(quote(remoteProfile))
                        append(' ').append(quote(remoteSafety))
                        if (remoteStage != null) append(' ').append(quote(remoteStage))
                        append("; rmdir ").append(quote(remoteDir)).append(" 2>/dev/null || true")
                    },
                    onOutput = {},
                )
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun runGitee99491(
        context: Context,
        profileText: String,
        managerPackage: String,
        ksudPath: String,
        onOutput: (String) -> Unit,
        runControl: RunControl,
    ): Result {
        val runtime = UhidRootConfigValidator.runtimeSnapshot()
        val kmi = Gitee99491Profile.kmiFor(runtime.kernelRelease)
            ?: throw IllegalArgumentException("Gitee 99491 没有当前内核的 KMI 配置")
        val stamp = System.currentTimeMillis()
        val remoteDir = "/data/local/tmp/uhidroot-gitee99491-$stamp"
        val remoteBinary = "$remoteDir/cve99491"
        val remoteProfile = "$remoteDir/profile.json"
        val remoteVr = "$remoteDir/vrpatch.ko"
        val remoteHd = "$remoteDir/hdpatch-5.15.ko"
        val binary = File.createTempFile("uhidroot-gitee99491-", ".bin", context.cacheDir)
        try {
            val probe = runRemote(
                "${quote(ksudPath)} late-load --help 2>&1",
                onOutput,
                runControl,
            )
            check(probe.exitCode == 0) { "所选 ksud 不支持 late-load --help" }

            binary.writeBytes(NativePayload.extract(context, Gitee99491Profile.PAYLOAD_LIBRARY))
            check(runRemote("mkdir -p ${quote(remoteDir)}", onOutput, runControl).exitCode == 0) {
                "无法准备 Gitee 99491 远端目录"
            }
            check(upload(binary, remoteBinary, "0700", runControl).exitCode == 0) {
                "无法上传 Gitee 99491 payload"
            }
            check(uploadText(profileText, remoteProfile, "0600", runControl).exitCode == 0) {
                "无法上传 Gitee 99491 profile"
            }
            val hasVr = uploadAssetIfPresent(context, Gitee99491Profile.VRPATCH_ASSET, remoteVr, runControl)
            val hasHd = if (runtime.kernelRelease.startsWith("5.15.")) {
                uploadAssetIfPresent(context, Gitee99491Profile.HDPATCH_ASSET, remoteHd, runControl)
            } else false

            val command = buildString {
                if (hasVr) append("export CVE99491_VRPATCH=").append(quote(remoteVr)).append("; ")
                if (hasHd) append("export CVE99491_HDPATCH=").append(quote(remoteHd)).append("; ")
                append("export CVE99491_MANAGER=").append(quote(managerPackage)).append("; ")
                append("export KO_NAME='kernelsu'; ")
                append("export CVE99491_KMI=").append(quote(kmi)).append("; ")
                append("export CVE99491_PROFILE=").append(quote(remoteProfile)).append("; ")
                append("cd ").append(quote(remoteDir)).append(" && ./cve99491")
                append(" 2>&1")
            }
            onOutput("[UHIDRoot] 已选择匹配档案，开始执行内部提权链\n")
            val execution = runRemote(command, onOutput, runControl)
            val verification = verifyKernelSuHandoff(managerPackage, runControl, onOutput)
            return Result(
                execution.exitCode,
                execution.output,
                verification.moduleLine,
                verification.verified,
            )
        } finally {
            runCatching { binary.delete() }
            runCatching {
                runRemote(
                    "rm -f ${quote(remoteBinary)} ${quote(remoteProfile)} ${quote(remoteVr)} ${quote(remoteHd)}; rmdir ${quote(remoteDir)} 2>/dev/null || true",
                    onOutput = {},
                )
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun uploadAssetIfPresent(
        context: Context,
        asset: String,
        destination: String,
        control: RunControl,
    ): Boolean = runCatching {
        context.assets.open(asset).use { input ->
            check(upload(input, destination, "0600", control).exitCode == 0)
        }
        true
    }.getOrDefault(false)

    /**
     * aapplle 6.6 SM8750 path: run the unmodified upstream precompiled UDP tool with the
     * byte-identical upstream preset. The source-built libuhidroot.so is NOT used here;
     * its socketpair geometry (spray_len >= input_dev_size, events_off != 0) does not apply
     * to the UDP payload. Staging mirrors upstream Cve99491Backend/Cve99491Command.
     */
    private fun runAapplleTool(
        context: Context,
        profileText: String,
        managerPackage: String,
        ksudPath: String,
        safetyPlan: WorkbenchSafetyActions.SafetyPlan,
        onOutput: (String) -> Unit,
        runControl: RunControl,
    ): Result {
        val workDir = AapplleToolCommand.WORK_DIR
        val remoteTool = "$workDir/tool"
        val remoteProfile = "$workDir/profile.json"
        val remoteLateLoad = "$workDir/late-load.sh"
        val remoteSafety = "$workDir/" + WorkbenchSafetyActions.SCRIPT_NAME
        try {
            /* Unlink old inodes before recreating: a parked holder may still map the previous
             * tool, and writing it in place would fail with ETXTBSY. Never kill the holder. */
            val prepared = runRemote(
                buildString {
                    append("mkdir -p ").append(quote(workDir)).append(" && rm -f ")
                    append(quote(remoteTool)).append(' ').append(quote(remoteProfile)).append(' ').append(quote(remoteLateLoad))
                    append(' ').append(quote(remoteSafety))
                    append("; rm -f /data/local/tmp/ksud.* 2>/dev/null")
                },
                onOutput,
                runControl,
            )
            check(prepared.exitCode == 0) { "unable to prepare the aapplle tool staging directory" }
            ByteArrayInputStream(NativePayload.extract(context, "aapplle_tool")).use { input ->
                check(upload(input, remoteTool, "0755", runControl).exitCode == 0) {
                    "unable to upload the upstream aapplle tool"
                }
            }
            context.assets.open("uhidroot_bin/aapplle/late-load.sh").use { input ->
                check(upload(input, remoteLateLoad, "0755", runControl).exitCode == 0) {
                    "unable to upload the upstream late-load.sh"
                }
            }
            context.assets.open(WorkbenchSafetyActions.SCRIPT_ASSET).use { input ->
                check(upload(input, remoteSafety, "0755", runControl).exitCode == 0) {
                    "unable to upload the workbench safety script"
                }
            }
            check(uploadText(profileText, remoteProfile, "0600", runControl).exitCode == 0) {
                "unable to upload the aapplle kernel profile"
            }
            val cpu = AapplleToolCommand.primeCore()
            onOutput("[UHIDRoot] aapplle 6.6 upstream precompiled tool; CPU bind=cpu$cpu; launching UDP payload\n")
            val command = AapplleToolCommand.build(workDir, managerPackage, cpu, ksudPath = ksudPath, safetyPlan = safetyPlan)
            val execution = runRemote(command, onOutput, runControl)
            val verification = verifyKernelSuHandoff(managerPackage, runControl, onOutput)
            return Result(
                execution.exitCode,
                execution.output,
                verification.moduleLine,
                verification.verified,
            )
        } finally {
            runCatching {
                runRemote(
                    buildString {
                        append("rm -f ").append(quote(remoteTool)).append(' ').append(quote(remoteProfile)).append(' ').append(quote(remoteLateLoad))
                        append(' ').append(quote(remoteSafety))
                        append("; rmdir ").append(quote(workDir)).append(" 2>/dev/null || true")
                    },
                    onOutput = {},
                )
            }
        }
    }

    private fun buildCommand(
        strategy: UhidRootStrategy,
        managerPackage: String,
        ksudPath: String,
        remoteDir: String,
        remoteBinary: String,
        remoteProfile: String,
        remoteStage: String?,
        remoteSafety: String,
        safetyPlan: WorkbenchSafetyActions.SafetyPlan,
    ): String = buildString {
        when (strategy) {
            UhidRootStrategy.GITEE_CVE99491 ->
                error("Gitee CVE-2026-99491 uses its dedicated backend")
            UhidRootStrategy.REALCRED -> {
                append("export CVE99491_KSU_LIB=").append(quote(ksudPath))
                append("; ").append(safetyExports("YH_", safetyPlan))
                append("; export YH_SAFETY_SCRIPT=").append(quote(remoteSafety))
                append("; cd ").append(quote(remoteDir))
                append(" && ./").append(remoteBinary.substringAfterLast('/'))
                append(" --mode=real_cred --profile ").append(quote(remoteProfile))
                append(" --workdir ").append(quote(remoteDir))
                append(" --manager ").append(quote(managerPackage))
            }
            UhidRootStrategy.YUNNIJIAN_61821, UhidRootStrategy.YUNNIJIAN_61258 -> {
                append("export PYB110_MANAGER=").append(quote(managerPackage))
                append("; export PYB110_KSUD=").append(quote(ksudPath))
                append("; export PYB110_KMI=").append(quote(strategy.defaultKmi!!))
                append("; ").append(safetyExports("PYB110_YH_", safetyPlan))
                append("; export PYB110_YH_SAFETY=").append(quote(remoteSafety))
                append("; cd ").append(quote(remoteDir))
                append(" && ./").append(remoteBinary.substringAfterLast('/')).append(" run")
            }
            UhidRootStrategy.PRAGUE_K90_MAX_KPAD2 -> {
                check(remoteStage != null)
                append("export EXTRACTKIT_MGR=").append(quote(managerPackage))
                append("; export EXTRACTKIT_KSUD_PATH=").append(quote(ksudPath))
                append("; export EXTRACTKIT_STAGE=").append(quote(remoteStage))
                append("; export EXTRACTKIT_SAFE_MODE=").append(if (safetyPlan.safeFlag) "1" else "0")
                append("; ").append(safetyExports("EXTRACTKIT_YH_", safetyPlan))
                append("; export EXTRACTKIT_YH_SAFETY=").append(quote(remoteSafety))
                append("; cd ").append(quote(remoteDir))
                append(" && ./").append(remoteBinary.substringAfterLast('/'))
            }
            UhidRootStrategy.EXTRACTKIT_GHOST61 -> {
                check(remoteStage != null)
                append("export EXTRACTKIT_MGR=").append(quote(managerPackage))
                append("; export EXTRACTKIT_KSUD_PATH=").append(quote(ksudPath))
                append("; export EXTRACTKIT_STAGE=").append(quote(remoteStage))
                append("; export EXTRACTKIT_SAFE_MODE=").append(if (safetyPlan.safeFlag) "1" else "0")
                append("; ").append(safetyExports("EXTRACTKIT_YH_", safetyPlan))
                append("; export EXTRACTKIT_YH_SAFETY=").append(quote(remoteSafety))
                append("; cd ").append(quote(remoteDir))
                append(" && ./").append(remoteBinary.substringAfterLast('/')).append(" ghost61")
            }
        }
        append(" 2>&1")
    }

    /**
     * Workbench safety plan as shell exports; every backend reads its own prefix
     * and applies the three actions in its root context before KernelSU activation.
     */
    private fun safetyExports(prefix: String, plan: WorkbenchSafetyActions.SafetyPlan): String =
        "export " + prefix + "SAFE_FLAG=" + (if (plan.safeFlag) "1" else "0") +
            "; export " + prefix + "STOP_RISKDETECT=" + (if (plan.stopRiskdetect) "1" else "0") +
            "; export " + prefix + "RMMOD_GUARD=" + (if (plan.rmmodGuard) "1" else "0")

    /**
     * Match upstream success semantics: the native process exit code is diagnostic only.
     * A successful hand-off requires a live KernelSU module and a real shell-side uid=0
     * result. When the module is live but userspace has not initialized yet, launch the
     * selected manager and retry the same state checks.
     */
    private fun verifyKernelSuHandoff(
        managerPackage: String,
        control: RunControl,
        onOutput: (String) -> Unit,
    ): HandoffVerification {
        var verification = readKernelSuHandoff(control)
        if (verification.moduleLive && !verification.rootOk) {
            onOutput("[UHIDRoot] KernelSU 模块已加载，启动管理器等待用户态初始化\n")
            try {
                runRemote(
                    managerLaunchCommand(managerPackage),
                    onOutput = {},
                    control = control,
                )
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                onOutput("[UHIDRoot] 管理器启动提示：${error.message ?: error.javaClass.simpleName}\n")
            }
            for (attempt in 0 until ROOT_VERIFY_ATTEMPTS) {
                control.ensureRunning()
                if (attempt > 0) {
                    try {
                        Thread.sleep(ROOT_VERIFY_DELAY_MS)
                    } catch (error: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw CancellationException("KernelSU verification interrupted")
                    }
                }
                verification = readKernelSuHandoff(control)
                if (verification.verified) break
            }
        }

        if (verification.verified) {
            onOutput(
                "[UHIDRoot] KernelSU hand-off 已确认：${verification.moduleLine}; " +
                    "${verification.rootOutput}\n",
            )
        } else {
            onOutput(
                "[UHIDRoot] hand-off 未确认：module=${verification.moduleLive} " +
                    "root=${verification.rootOk}; ${verification.rootOutput}\n",
            )
        }
        return verification
    }

    private fun readKernelSuHandoff(control: RunControl): HandoffVerification {
        val module = runRemote(KSU_MODULE_GREP, onOutput = {}, control = control)
        val moduleLine = module.output.trim()
        if (moduleLine.isBlank()) {
            return HandoffVerification(
                moduleLine = "",
                rootOutput = "KernelSU module missing from /proc/modules",
                moduleLive = false,
                rootOk = false,
            )
        }

        var rootOutput = ""
        var rootOk = false
        for (command in listOf("su -c id 2>&1", "/system/bin/su -c id 2>&1")) {
            val root = runRemote(command, onOutput = {}, control = control)
            rootOutput = root.output.trim()
            if (root.exitCode == 0 && rootOutput.contains("uid=0")) {
                rootOk = true
                break
            }
        }
        return HandoffVerification(
            moduleLine = moduleLine,
            rootOutput = rootOutput.ifBlank { "su produced no output" },
            moduleLive = true,
            rootOk = rootOk,
        )
    }

    private fun managerLaunchCommand(managerPackage: String): String =
        "monkey -p ${quote(managerPackage)} -c android.intent.category.LAUNCHER 1 " +
            ">/dev/null 2>&1 || " +
            "am start -a android.intent.action.MAIN " +
            "-c android.intent.category.LAUNCHER -p ${quote(managerPackage)} " +
            ">/dev/null 2>&1"

    @Suppress("DEPRECATION")
    private fun upload(source: File, destination: String, mode: String, control: RunControl): RemoteResult {
        control.ensureRunning()
        return source.inputStream().use { input -> upload(input, destination, mode, control) }
    }

    @Suppress("DEPRECATION")
    private fun upload(input: java.io.InputStream, destination: String, mode: String, control: RunControl): RemoteResult {
        control.ensureRunning()
        val remote = Stellar.newProcess(
            arrayOf("sh", "-c", "cat > ${quote(destination)} && chmod $mode ${quote(destination)}"),
            null,
            "/",
        )
        control.track(remote)
        return try {
            remote.outputStream.use { output -> input.copyTo(output) }
            val output = remote.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val errors = remote.errorStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val result = RemoteResult(remote.waitFor(), output + errors)
            control.ensureRunning()
            result
        } finally {
            control.untrack(remote)
            runCatching { remote.destroy() }
        }
    }

    @Suppress("DEPRECATION")
    private fun uploadText(text: String, destination: String, mode: String, control: RunControl): RemoteResult {
        control.ensureRunning()
        val remote = Stellar.newProcess(
            arrayOf("sh", "-c", "cat > ${quote(destination)} && chmod $mode ${quote(destination)}"),
            null,
            "/",
        )
        control.track(remote)
        return try {
            remote.outputStream.use { it.write(text.toByteArray(StandardCharsets.UTF_8)) }
            val output = remote.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val errors = remote.errorStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val result = RemoteResult(remote.waitFor(), output + errors)
            control.ensureRunning()
            result
        } finally {
            control.untrack(remote)
            runCatching { remote.destroy() }
        }
    }

    @Suppress("DEPRECATION")
    private fun runRemote(command: String, onOutput: (String) -> Unit, control: RunControl? = null): RemoteResult {
        control?.ensureRunning()
        val remote = Stellar.newProcess(arrayOf("sh", "-c", command), null, "/")
        control?.track(remote)
        return try {
            val output = remote.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                buildString {
                    reader.forEachLine { line ->
                        append(line).append('\n')
                        onOutput(line + "\n")
                    }
                }
            }
            val result = RemoteResult(remote.waitFor(), output)
            control?.ensureRunning()
            result
        } finally {
            control?.untrack(remote)
            runCatching { remote.destroy() }
        }
    }

    private data class RemoteResult(val exitCode: Int, val output: String)

    private data class HandoffVerification(
        val moduleLine: String,
        val rootOutput: String,
        val moduleLive: Boolean,
        val rootOk: Boolean,
    ) {
        val verified: Boolean get() = moduleLive && rootOk
    }

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
