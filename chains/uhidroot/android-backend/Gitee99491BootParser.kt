package roro.stellar.yuehong.uhidroot

import android.content.Context
import java.io.File
import com.kernelelevate.main.cve99491.CveExtractor

/** Boot-image adapter that emits the Gitee grouped schema, not the flat UHIDRoot schema. */
internal class Gitee99491BootParser(context: Context) {
    private val appContext = context.applicationContext

    data class Outcome(
        val ok: Boolean,
        val json: String?,
        val release: String,
        val problems: List<String>,
    )

    fun run(file: File, runtime: UhidRootRuntime, onLog: (String) -> Unit): Outcome {
        if (!file.isFile) return Outcome(false, null, "", listOf("boot 文件不存在"))
        onLog("<i> Gitee 99491：启动独立 profile 提取器")
        val modules = Gitee99491Profile.copyModules(appContext)
        val (text, error) = runCatching {
            CveExtractor.extract(
                bootPath = file.absolutePath,
                vendorBootPath = null,
                modulePaths = modules.map { it.absolutePath },
            )
        }.getOrElse { null to (it.message ?: it.javaClass.simpleName) }
        if (text == null) {
            return Outcome(false, null, "", listOf(error ?: "Gitee profile 提取失败"))
        }
        val validation = Gitee99491Profile.validate(text, runtime)
        if (!validation.ready) {
            validation.errors.take(8).forEach { onLog("<w> Gitee 99491：$it") }
            return Outcome(false, null, validation.release, validation.errors)
        }
        onLog("<i> Gitee 99491 profile 完整：${validation.release}")
        return Outcome(true, text, validation.release, emptyList())
    }
}
