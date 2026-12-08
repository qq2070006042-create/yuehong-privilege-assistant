package roro.stellar.yuehong.uhidroot

import android.content.Context
import android.os.Build
import org.json.JSONObject
import roro.stellar.Stellar
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Runs the single source-built UHIDRoot executable through Stellar's shell. */
object UhidRootRunner {
    private const val PAYLOAD_MANIFEST = "uhidroot_enc/manifest.json"

    private const val REMOTE_ROOT = "/data/local/tmp/uhidroot"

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

    private fun loadEncryptedPayload(context: Context): ByteArray {
        val manifest = JSONObject(
            context.assets.open(PAYLOAD_MANIFEST).use { it.readBytes() }.toString(StandardCharsets.UTF_8),
        )
        require(manifest.optString("scheme") == "aes-256-gcm-xor-key-shards-v1") {
            "unsupported UHIDRoot payload scheme"
        }
        val keyShards = manifest.getJSONArray("key_shards")
        require(keyShards.length() >= 2) { "UHIDRoot key must be split into multiple shards" }
        val key = ByteArray(32)
        for (i in 0 until keyShards.length()) {
            val shard = context.assets.open(keyShards.getString(i)).use { it.readBytes() }
            require(shard.size == key.size) { "invalid UHIDRoot key shard size" }
            for (j in key.indices) {
                key[j] = (key[j].toInt() xor shard[j].toInt()).toByte()
            }
            shard.fill(0)
        }

        val parts = manifest.getJSONArray("payload_parts")
        require(parts.length() >= 2) { "UHIDRoot payload must be split into multiple files" }
        val stream = ByteArrayOutputStream()
        for (i in 0 until parts.length()) {
            context.assets.open(parts.getString(i)).use { stream.write(it.readBytes()) }
        }
        val blob = stream.toByteArray()
        val ivBytes = manifest.optInt("iv_bytes", 12)
        require(ivBytes == 12 && blob.size > ivBytes + 16) { "invalid UHIDRoot sealed payload" }
        val iv = blob.copyOfRange(0, ivBytes)
        val sealed = blob.copyOfRange(ivBytes, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        val plain = cipher.doFinal(sealed)
        key.fill(0)

        val expected = manifest.optString("plaintext_sha256", "")
        if (expected.isNotEmpty()) {
            val digest = MessageDigest.getInstance("SHA-256").digest(plain)
            val actual = buildString(digest.size * 2) {
                for (b in digest) {
                    val v = b.toInt() and 0xff
                    append("0123456789abcdef"[v ushr 4])
                    append("0123456789abcdef"[v and 0x0f])
                }
            }
            require(actual == expected) { "UHIDRoot payload digest mismatch" }
        }
        require(
            plain.size >= 4 &&
                plain[0] == 0x7f.toByte() &&
                plain[1] == 'E'.code.toByte() &&
                plain[2] == 'L'.code.toByte() &&
                plain[3] == 'F'.code.toByte(),
        ) { "decrypted UHIDRoot payload is not an ELF executable" }
        return plain
    }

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
        if (upstreamTool) {
            return runAapplleTool(context, profileText, managerPackage, onOutput, runControl)
        }
        val remoteDir = REMOTE_ROOT
        val remoteBinary = "$remoteDir/uhidroot"
        val remoteProfile = "$remoteDir/profile.json"
        /* ghost6.1 and prague hand uid=0 over through the shared stage script;
         * ksud is pinned to the selected manager via EXTRACTKIT_KSUD_PATH. */
        val remoteStage =
            if (strategy == UhidRootStrategy.EXTRACTKIT_GHOST61 ||
                strategy == UhidRootStrategy.PRAGUE_K90_MAX_KPAD2
            ) "$remoteDir/ksu_stage.sh" else null

        val binary = File.createTempFile("uhidroot-", ".bin", context.cacheDir)
        try {
            binary.writeBytes(loadEncryptedPayload(context))
            val prepared = runRemote(
                buildString {
                    append("mkdir -p ").append(quote(remoteDir)).append(" && rm -f ")
                    append(quote(remoteBinary)).append(' ').append(quote(remoteProfile))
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
            )
            onOutput("[UHIDRoot] matched implementation=${strategy.label}; launching the single Native backend\n")
            val execution = runRemote(command, onOutput, runControl)
            val module = runRemote(
                "grep -E '^(kernelsu|kernelsu_next|susfs|7kimisu)[[:space:]]' /proc/modules 2>/dev/null",
                onOutput = {},
                control = runControl,
            )
            val moduleLine = module.output.trim()
            val verified = execution.exitCode == 0 && module.exitCode == 0 && moduleLine.isNotBlank()
            onOutput(
                if (verified) {
                    "[UHIDRoot] manager hand-off observed in /proc/modules: $moduleLine\n"
                } else {
                    "[UHIDRoot] hand-off could not be independently verified; exit=${execution.exitCode}\n"
                },
            )
            return Result(execution.exitCode, execution.output, moduleLine, verified)
        } finally {
            runCatching { binary.delete() }
            runCatching {
                runRemote(
                    buildString {
                        append("rm -f ").append(quote(remoteBinary)).append(' ').append(quote(remoteProfile))
                        if (remoteStage != null) append(' ').append(quote(remoteStage))
                        append("; rmdir ").append(quote(remoteDir)).append(" 2>/dev/null || true")
                    },
                    onOutput = {},
                )
            }
        }
    }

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
        onOutput: (String) -> Unit,
        runControl: RunControl,
    ): Result {
        val workDir = AapplleToolCommand.WORK_DIR
        val remoteTool = "$workDir/tool"
        val remoteProfile = "$workDir/profile.json"
        val remoteLateLoad = "$workDir/late-load.sh"
        try {
            /* Unlink old inodes before recreating: a parked holder may still map the previous
             * tool, and writing it in place would fail with ETXTBSY. Never kill the holder. */
            val prepared = runRemote(
                buildString {
                    append("mkdir -p ").append(quote(workDir)).append(" && rm -f ")
                    append(quote(remoteTool)).append(' ').append(quote(remoteProfile)).append(' ').append(quote(remoteLateLoad))
                    append("; rm -f /data/local/tmp/ksud.* 2>/dev/null")
                },
                onOutput,
                runControl,
            )
            check(prepared.exitCode == 0) { "unable to prepare the aapplle tool staging directory" }
            context.assets.open("uhidroot_bin/aapplle/tool").use { input ->
                check(upload(input, remoteTool, "0755", runControl).exitCode == 0) {
                    "unable to upload the upstream aapplle tool"
                }
            }
            context.assets.open("uhidroot_bin/aapplle/late-load.sh").use { input ->
                check(upload(input, remoteLateLoad, "0755", runControl).exitCode == 0) {
                    "unable to upload the upstream late-load.sh"
                }
            }
            check(uploadText(profileText, remoteProfile, "0600", runControl).exitCode == 0) {
                "unable to upload the aapplle kernel profile"
            }
            val cpu = AapplleToolCommand.primeCore()
            onOutput("[UHIDRoot] aapplle 6.6 upstream precompiled tool; CPU bind=cpu$cpu; launching UDP payload\n")
            val command = AapplleToolCommand.build(workDir, managerPackage, cpu)
            val execution = runRemote(command, onOutput, runControl)
            val module = runRemote(
                "grep -E '^(kernelsu|kernelsu_next|susfs|7kimisu)[[:space:]]' /proc/modules 2>/dev/null",
                onOutput = {},
                control = runControl,
            )
            val moduleLine = module.output.trim()
            val verified = execution.exitCode == 0 && module.exitCode == 0 && moduleLine.isNotBlank()
            onOutput(
                if (verified) {
                    "[UHIDRoot] manager hand-off observed in /proc/modules: $moduleLine\n"
                } else {
                    "[UHIDRoot] hand-off could not be independently verified; exit=${execution.exitCode}\n"
                },
            )
            return Result(execution.exitCode, execution.output, moduleLine, verified)
        } finally {
            runCatching {
                runRemote(
                    buildString {
                        append("rm -f ").append(quote(remoteTool)).append(' ').append(quote(remoteProfile)).append(' ').append(quote(remoteLateLoad))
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
    ): String = buildString {
        when (strategy) {
            UhidRootStrategy.REALCRED -> {
                append("export CVE99491_KSU_LIB=").append(quote(ksudPath))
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
                append("; cd ").append(quote(remoteDir))
                append(" && ./").append(remoteBinary.substringAfterLast('/')).append(" run")
            }
            UhidRootStrategy.PRAGUE_K90_MAX_KPAD2 -> {
                check(remoteStage != null)
                append("export EXTRACTKIT_MGR=").append(quote(managerPackage))
                append("; export EXTRACTKIT_KSUD_PATH=").append(quote(ksudPath))
                append("; export EXTRACTKIT_STAGE=").append(quote(remoteStage))
                append("; cd ").append(quote(remoteDir))
                append(" && ./").append(remoteBinary.substringAfterLast('/'))
            }
            UhidRootStrategy.EXTRACTKIT_GHOST61 -> {
                check(remoteStage != null)
                append("export EXTRACTKIT_MGR=").append(quote(managerPackage))
                append("; export EXTRACTKIT_KSUD_PATH=").append(quote(ksudPath))
                append("; export EXTRACTKIT_STAGE=").append(quote(remoteStage))
                append("; cd ").append(quote(remoteDir))
                append(" && ./").append(remoteBinary.substringAfterLast('/')).append(" ghost61")
            }
        }
        append(" 2>&1")
    }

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

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
