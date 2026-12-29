package roro.stellar.yuehong.uhidroot

import android.content.Context
import android.net.Uri
import android.os.Build
import java.io.File
import java.io.IOException
import java.net.URI
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.json.JSONObject
import com.ghostlock.app.data.ota.OtaPayloadExtractor
import roro.stellar.yuehong.uhidroot.calib.WacomCalib

/** Boot/OTA preparation only: never starts a process or reports an activation result. */
class UhidRootPreparation(context: Context) {
    private val appContext = context.applicationContext
    private val calibrator = UhidRootCalibrator(appContext)
    private val giteeParser = Gitee99491BootParser(appContext)
    private val cache = UhidRootPreparedCache(File(appContext.filesDir, "uhidroot_prepared_profiles"))
    private val giteeCache = Gitee99491PreparedCache(
        File(appContext.filesDir, "uhidroot_gitee99491_profiles"),
    )
    @Volatile private var localBoot: UhidRootPreparedCache.Attempt? = null
    @Volatile private var localGiteeBoot: Gitee99491PreparedCache.Attempt? = null

    data class PreparedProfile(
        val json: String,
        val source: String,
        val release: String,
        /** True when the matched profile belongs to the aapplle precompiled-tool library. */
        val upstreamTool: Boolean = false,
        val backend: UhidRootProfileBackend = UhidRootProfileBackend.FLAT_UHIDROOT,
    )

    fun parseLocalBoot(uri: Uri, runtime: UhidRootRuntime, onLog: (String) -> Unit): PreparedProfile {
        localBoot = null
        localGiteeBoot = null
        val flatAttempt = cache.begin(runtime)
        val giteeAttempt = giteeCache.begin(runtime)
        return withMaterializedBoot(uri, onLog) { file ->
            parseBootFile(
                file = file,
                source = "本地 boot",
                runtime = runtime,
                flatAttempt = flatAttempt,
                giteeAttempt = giteeAttempt,
                onLog = onLog,
            ).also {
                localBoot = if (it.backend == UhidRootProfileBackend.FLAT_UHIDROOT) flatAttempt else null
                localGiteeBoot = if (it.backend == UhidRootProfileBackend.GITEE_CVE99491) giteeAttempt else null
            }
        }
    }

    suspend fun prepareForRun(
        otaUrl: String,
        runtime: UhidRootRuntime,
        onLog: (String) -> Unit,
    ): PreparedProfile = withContext(Dispatchers.IO) {
        currentCoroutineContext().ensureActive()
        require(runtime.kernelRelease.isNotBlank()) { "无法读取当前完整内核版本" }
        val strategy = UhidRootStrategy.forRuntime(runtime.kernelRelease, Build.DEVICE)
        // A profile produced by the current boot is preferred for this backend;
        // the user never needs to understand which internal parser produced it.
        val local = if (strategy == UhidRootStrategy.GITEE_CVE99491) {
            localGiteeBoot?.let { selected ->
                check(selected.runtime == runtime) { "已解析的本地 boot 与当前设备状态不匹配，请重新解析" }
                readGiteeCache(runtime, selected, onLog)
            }
        } else {
            localBoot?.let { selected ->
                check(selected.runtime == runtime) { "已解析的本地 boot 与当前设备状态不匹配，请重新解析" }
                readCache(runtime, onLog, selected)
            }
        }
        val builtin = builtinFor(runtime.kernelRelease, strategy)?.let { candidate ->
            runCatching { checkedCandidate(candidate, runtime) }
                .onFailure { onLog("[UHIDRoot] 忽略无效内置配置：${it.message}\n") }
                .getOrNull()
        }
        val cached = if (local == null && builtin == null && otaUrl.isBlank()) {
            if (strategy == UhidRootStrategy.GITEE_CVE99491) {
                readGiteeCache(runtime, null, onLog)
            } else {
                readCache(runtime, onLog)
            }
        } else null
        when (UhidRootSourcePolicy.choose(builtin != null, local != null, otaUrl, cached != null)) {
            UhidRootSourcePolicy.Source.BUILTIN -> builtin!!
            UhidRootSourcePolicy.Source.LOCAL_BOOT -> local!!
            UhidRootSourcePolicy.Source.CACHE -> cached!!
            UhidRootSourcePolicy.Source.MANUAL_OTA -> fromOta(otaUrl.trim(), "手动 OTA", runtime, onLog)
            UhidRootSourcePolicy.Source.UNSUPPORTED -> error("没有可用的内置档案、boot 或 OTA 输入")
        }
    }

    private suspend fun fromOta(
        url: String,
        source: String,
        runtime: UhidRootRuntime,
        onLog: (String) -> Unit,
    ): PreparedProfile {
        val uri = runCatching { URI(url) }.getOrElse { throw IOException("OTA 链接格式无效", it) }
        require(uri.scheme in setOf("http", "https") && !uri.host.isNullOrBlank()) { "OTA 链接必须是 HTTP/HTTPS 地址" }
        val work = File.createTempFile("uhidroot-ota-", ".work", appContext.cacheDir)
        check(work.delete() && work.mkdir()) { "无法创建 OTA 临时目录" }
        val flatAttempt = cache.begin(runtime)
        val giteeAttempt = giteeCache.begin(runtime)
        try {
            val coroutine = currentCoroutineContext()
            val progress: (String) -> Unit = { line ->
                coroutine.ensureActive()
                onLog("[UHIDRoot] $line\n")
            }
            onLog("[UHIDRoot] 从 $source 提取 boot（${uri.host}）…\n")
            val boot = OtaPayloadExtractor.extractPartitions(url, work, progress).bootFile
            coroutine.ensureActive()
            return parseBootFile(
                file = boot,
                source = source,
                runtime = runtime,
                flatAttempt = flatAttempt,
                giteeAttempt = giteeAttempt,
                onLog = { message ->
                    coroutine.ensureActive()
                    onLog(message)
                },
            )
        } finally {
            // Only the unique directory created above is owned by this preparation.
            work.deleteRecursively()
        }
    }

    private fun <T> withMaterializedBoot(uri: Uri, onLog: (String) -> Unit, block: (File) -> T): T {
        val path = uri.path
        if (uri.scheme == "file" && path != null) return block(File(path))
        val tmp = File.createTempFile("uhidroot-boot-", ".img", appContext.cacheDir)
        try {
            val input = appContext.contentResolver.openInputStream(uri)
                ?: throw IOException("无法读取所选 boot 文件")
            input.use { source -> tmp.outputStream().use { out ->
                val buffer = ByteArray(1 shl 20)
                var copied = 0L
                while (true) {
                    val count = source.read(buffer)
                    if (count < 0) break
                    copied += count
                    require(copied <= 512L * 1024 * 1024) { "boot 镜像超过 512 MiB" }
                    out.write(buffer, 0, count)
                }
            } }
            onLog("[UHIDRoot] boot 文件已准备，开始并行生成内部档案\n")
            return block(tmp)
        } finally {
            tmp.delete()
        }
    }

    private fun parseBootFile(
        file: File,
        source: String,
        runtime: UhidRootRuntime,
        flatAttempt: UhidRootPreparedCache.Attempt,
        giteeAttempt: Gitee99491PreparedCache.Attempt,
        onLog: (String) -> Unit,
    ): PreparedProfile {
        val flat = runCatching {
            val progress: (String) -> Unit = { line -> onLog("[UHIDRoot] $line\n") }
            val outcome = calibrator.run(file, calibrationTemplateFor(runtime.kernelRelease), progress) { release ->
                flatBuiltinFor(release)?.json ?: calibrationTemplateFor(release)
            }
            finishCalibration(outcome, source, runtime, flatAttempt, onLog)
        }.onFailure { onLog("[UHIDRoot] flat profile 未就绪：${it.message}\n") }.getOrNull()

        val gitee = runCatching {
            val outcome = giteeParser.run(file, runtime) { line -> onLog("[UHIDRoot] $line\n") }
            finishGitee(outcome, source, runtime, giteeAttempt, onLog)
        }.onFailure { onLog("[UHIDRoot] Gitee 99491 profile 未就绪：${it.message}\n") }.getOrNull()

        return when (UhidRootStrategy.forRuntime(runtime.kernelRelease, Build.DEVICE)) {
            UhidRootStrategy.GITEE_CVE99491 -> gitee
                ?: throw IllegalStateException("当前内核的 Gitee 99491 档案未生成完整")
            else -> flat ?: throw IllegalStateException(
                "当前内核的 UHIDRoot 档案未生成完整" +
                    if (gitee != null) "；Gitee 档案仅供其精确内核链使用" else "",
            )
        }
    }

    private fun finishCalibration(
        outcome: UhidRootCalibrator.Outcome,
        source: String,
        runtime: UhidRootRuntime,
        attempt: UhidRootPreparedCache.Attempt,
        onLog: (String) -> Unit,
    ): PreparedProfile {
        check(outcome.ok && !outcome.json.isNullOrBlank()) {
            outcome.problems.joinToString("；").ifBlank { "boot 无法生成完整配置" }
        }
        val prepared = checkedCandidate(
            PreparedProfile(outcome.json!!, source, outcome.release),
            runtime,
        )
        onLog("[UHIDRoot] 镜像静态检查完成，正在保存；不代表真机成功。\n")
        cache.publish(attempt, prepared.json, outcome.meta)
        return prepared
    }

    private fun finishGitee(
        outcome: Gitee99491BootParser.Outcome,
        source: String,
        runtime: UhidRootRuntime,
        attempt: Gitee99491PreparedCache.Attempt,
        onLog: (String) -> Unit,
    ): PreparedProfile {
        check(outcome.ok && !outcome.json.isNullOrBlank()) {
            outcome.problems.joinToString("；").ifBlank { "Gitee 99491 boot 无法生成完整配置" }
        }
        val prepared = checkedCandidate(
            PreparedProfile(
                json = outcome.json!!,
                source = source,
                release = outcome.release,
                backend = UhidRootProfileBackend.GITEE_CVE99491,
            ),
            runtime,
        )
        giteeCache.publish(attempt, prepared.json)
        onLog("[UHIDRoot] Gitee 99491 profile 已保存；不代表真机成功。\n")
        return prepared
    }

    private fun checkedCandidate(profile: PreparedProfile, runtime: UhidRootRuntime): PreparedProfile {
        if (profile.backend == UhidRootProfileBackend.GITEE_CVE99491) {
            val validation = Gitee99491Profile.validate(profile.json, runtime)
            check(validation.ready) { validation.errors.joinToString("；") }
            return profile
        }
        val validation = UhidRootConfigValidator.validateProfile(profile.json, runtime)
        check(validation.ready) { validation.errors.joinToString("；") }
        val layoutErrors = WacomCalib.validate(profile.json, udpSpray = profile.upstreamTool)
        check(layoutErrors.isEmpty()) { layoutErrors.joinToString("；") }
        return profile
    }

    private fun readCache(
        runtime: UhidRootRuntime,
        onLog: (String) -> Unit,
        selected: UhidRootPreparedCache.Attempt? = null,
    ): PreparedProfile? = try {
        cache.read(runtime, selected)?.let { json ->
            checkedCandidate(
                PreparedProfile(json, if (selected == null) "已解析缓存" else "本地 boot", runtime.kernelRelease),
                runtime,
            )
        }
    } catch (error: Exception) {
        onLog("[UHIDRoot] 忽略无效配置缓存：${error.message}\n")
        null
    }

    private fun readGiteeCache(
        runtime: UhidRootRuntime,
        selected: Gitee99491PreparedCache.Attempt?,
        onLog: (String) -> Unit,
    ): PreparedProfile? = try {
        giteeCache.read(runtime, selected)?.let { json ->
            checkedCandidate(
                PreparedProfile(
                    json = json,
                    source = if (selected == null) "已解析缓存" else "本地 boot",
                    release = runtime.kernelRelease,
                    backend = UhidRootProfileBackend.GITEE_CVE99491,
                ),
                runtime,
            )
        }
    } catch (error: Exception) {
        onLog("[UHIDRoot] 忽略无效 Gitee 99491 缓存：${error.message}\n")
        null
    }

    private fun builtinFor(release: String, strategy: UhidRootStrategy): PreparedProfile? =
        if (strategy == UhidRootStrategy.GITEE_CVE99491) giteeBuiltinFor(release)
        else flatBuiltinFor(release)

    private fun flatBuiltinFor(release: String): PreparedProfile? {
        for (assetPath in profileAssetPaths()) {
            val text = appContext.assets.open(assetPath).bufferedReader().use { it.readText() }
            val identity = runCatching { JSONObject(text).optString("release") }.getOrNull()
            if (identity == release) {
                val upstream = assetPath.startsWith("uhidroot_profiles/aapplle/")
                return PreparedProfile(text, "内置精确配置", release, upstreamTool = upstream)
            }
        }
        return null
    }

    private fun giteeBuiltinFor(release: String): PreparedProfile? {
        val text = Gitee99491Profile.readProfile(appContext, release) ?: return null
        return PreparedProfile(
            json = text,
            source = "内置精确配置",
            release = release,
            backend = UhidRootProfileBackend.GITEE_CVE99491,
        )
    }

    /** Includes the aapplle profile library while ignoring its JSON index metadata. */
    private fun profileAssetPaths(): List<String> {
        val root = "uhidroot_profiles"
        return appContext.assets.list(root).orEmpty().sorted().flatMap { name ->
            val path = "$root/$name"
            when {
                name == "template.json" || name == "index.json" -> emptyList()
                name.endsWith(".json") -> listOf(path)
                else -> appContext.assets.list(path).orEmpty().sorted()
                    .filter { it.endsWith(".json") && it != "index.json" }
                    .map { "$path/$it" }
            }
        }
    }

    /**
     * Calibration seed only: an exact-release asset wins; otherwise the generic template supplies
     * schema/defaults. WacomCalib rejects target-kernel fields that cannot be derived from BTF.
     */
    private fun calibrationTemplateFor(release: String): String = flatBuiltinFor(release)?.json
        ?: appContext.assets.open("uhidroot_profiles/template.json").bufferedReader().use { it.readText() }
}
