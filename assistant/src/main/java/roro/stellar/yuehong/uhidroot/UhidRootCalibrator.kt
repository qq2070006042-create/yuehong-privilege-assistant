package roro.stellar.yuehong.uhidroot

import android.content.Context
import android.net.Uri
import roro.stellar.yuehong.uhidroot.calib.BootImage
import roro.stellar.yuehong.uhidroot.calib.Btf
import roro.stellar.yuehong.uhidroot.calib.KallsymsFinder
import roro.stellar.yuehong.uhidroot.calib.WacomCalib
import kotlinx.coroutines.CancellationException
import java.io.File
import java.io.FileInputStream

/** 从 boot.img 生成本项目配置档：boot 头 → 内核解压 → kallsyms → BTF → 落值。 */
class UhidRootCalibrator(private val context: Context) {

    data class Outcome(
        val ok: Boolean,
        val json: String?,
        val release: String,
        val derived: Int,
        val problems: List<String>,
        val notes: List<String>,
        /** 标定元数据（sidecar）：字段级 status/evidence、派生/继承清单、kernel_key。 */
        val meta: String? = null,
    )

    /** content:// 才需要落盘；OTA 已解出的 file:// 直接读，避免 64–192 MB 的二次拷贝。 */
    fun run(
        uri: Uri,
        templateJson: String,
        onLog: (String) -> Unit,
        templateFor: ((String) -> String?)? = null,
    ): Outcome {
        val path = uri.path
        if (uri.scheme == "file" && path != null) return run(File(path), templateJson, onLog, templateFor)
        val tmp = runCatching {
            File.createTempFile("parse-input-", ".img", context.cacheDir)
        }.getOrElse {
            return Outcome(false, null, "?", 0, listOf("无法创建临时文件：" + (it.message ?: "")), emptyList())
        }
        try {
            val input = runCatching { context.contentResolver.openInputStream(uri) }.getOrNull()
                ?: return Outcome(false, null, "?", 0, listOf("无法读取所选文件"), emptyList())
            input.use { source -> tmp.outputStream().use { out ->
                val buffer = ByteArray(1 shl 20)
                var copied = 0L
                while (true) {
                    val count = source.read(buffer)
                    if (count < 0) break
                    copied += count
                    require(copied <= 512L * 1024 * 1024) { "boot 镜像超过 512 MiB" }
                    out.write(buffer, 0, count)
                    if (copied % (16L * 1024 * 1024) < count) onLog("<i> 已读取 ${copied / 1048576} MiB")
                }
            } }
            return run(tmp, templateJson, onLog, templateFor)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Throwable) {
            onLog("<e> " + (error.message ?: error.javaClass.simpleName))
            return Outcome(false, null, "?", 0, listOf(error.message ?: error.javaClass.simpleName), emptyList())
        } finally {
            runCatching { tmp.delete() }
        }
    }

    /** 字段级来源报告（sidecar）。profile.json 的 105 键 schema 一字不动，元数据只写在这里。 */
    private fun buildMeta(
        json: String,
        templateJson: String,
        release: String,
        kernelKey: String,
        pageSize: Int,
        templateRelease: String,
        derived: Int,
        problems: List<String>,
        notes: List<String>,
    ): String? = runCatching {
        val out = org.json.JSONObject(json)
        val tpl = org.json.JSONObject(templateJson)
        val fields = org.json.JSONObject()
        val inherited = org.json.JSONArray()
        val derivedKeys = org.json.JSONArray()
        val keys = out.keys().asSequence().toList()
        for (key in keys) {
            val value = out.get(key)
            val fromTemplate = tpl.has(key) && tpl.get(key).toString() == value.toString()
            val status = when {
                key == "release" || key == "label" -> "identity"
                key.startsWith("sym_") -> "derived/kallsyms"
                !tpl.has(key) -> "derived"
                fromTemplate -> "checks-or-inherited"
                else -> "derived/btf"
            }
            fields.put(key, org.json.JSONObject().put("value", value.toString()).put("status", status))
            if (fromTemplate) inherited.put(key) else derivedKeys.put(key)
        }
        org.json.JSONObject()
            .put("schema", 2)
            .put("release", release)
            .put("kernel_key", kernelKey)
            .put("page_size", pageSize)
            .put("template_release", templateRelease)
            .put("template_release_matches", templateRelease.isNotEmpty() && templateRelease == release)
            .put("derived_count", derived)
            .put("derived_keys", derivedKeys)
            .put("inherited_keys", inherited)
            .put("problems", org.json.JSONArray(problems))
            .put("notes", org.json.JSONArray(notes))
            .toString(2)
    }.getOrNull()

    fun run(
        file: File,
        templateJson: String,
        onLog: (String) -> Unit,
        /** 拿到 release 后选择模板：返回 null 表示沿用 templateJson。 */
        templateFor: ((String) -> String?)? = null,
    ): Outcome {
        if (!file.isFile) return Outcome(false, null, "?", 0, listOf("文件不存在：" + file.name), emptyList())
        var release = "?"
        try {
            onLog("<i> 镜像：" + (file.length() / 1048576) + " MB")
            val head = ByteArray(4096)
            val headRead = FileInputStream(file).use { it.read(head) }
            if (headRead <= 0) return Outcome(false, null, release, 0, listOf("镜像为空"), emptyList())
            val info = runCatching { BootImage.parseHeader(head, file.length()) }
                .getOrElse { error ->
                    val container = BootImage.containerOf(head)
                    val hint = if (container != null) BootImage.containerHint(container)
                    else error.message ?: "boot 头不合法"
                    return Outcome(false, null, release, 0, listOf(hint), emptyList())
                }
            if (info == null) {
                val container = BootImage.containerOf(head)
                val hint = if (container != null) BootImage.containerHint(container)
                else "不是 Android boot 镜像（没有 ANDROID! 头）"
                return Outcome(false, null, release, 0, listOf(hint), emptyList())
            }
            onLog("<i> boot v=" + info.headerVersion + " kernel=" + info.kernelSize + " page=" + info.pageSize)
            if (info.kernelSize <= 0) {
                return Outcome(
                    false, null, release, 0,
                    listOf("该镜像不含内核（init_boot 只有 ramdisk），请选择 boot.img"),
                    emptyList(),
                )
            }
            val seg = FileInputStream(file).use { BootImage.readKernel(it, info) }
            if (seg.isEmpty()) {
                return Outcome(false, null, release, 0, listOf("读取内核段失败"), emptyList())
            }
            val inflated = BootImage.inflateKernel(seg)
            val kern = inflated.first
            inflated.second?.let { onLog("<i> 解压：" + it + " → " + (kern.size / 1048576) + " MB") }
            release = BootImage.kernelRelease(kern) ?: "?"
            onLog("<i> release=" + release)
            /* 单遍解析：release 在解压后就能拿到，没必要"先用兜底模板跑一遍、再换同内核模板重算"。
             * 选中同内核内置档时直接用它，省掉整条管线第二遍（解压 + BTF + kallsyms）。 */
            val chosen = runCatching { templateFor?.invoke(release) }.getOrNull()?.takeIf { it.isNotBlank() }
            val template = chosen ?: templateJson
            if (chosen != null && chosen != templateJson) {
                onLog("<i> 已为镜像版本 " + release + " 选择参考模板；不代表镜像相同")
            }
            val templateRelease = runCatching { org.json.JSONObject(template).optString("release", "") }
                .getOrDefault("")
            if (templateRelease != release) {
                onLog("<w> 标定参考模板 release=" + templateRelease.ifBlank { "?" } +
                    " 与镜像 " + release + " 不同；模板仅供字段/布局参考，目标内核字段无法推导时将判失败")
            }
            val found = KallsymsFinder.find(kern) { msg -> onLog("<k> " + msg) }
                ?: return Outcome(false, null, release, 0, listOf("内核里找不到 kallsyms 表（定位失败，详见日志）"), emptyList())
            /* 定位成功的最低证据：这三条必须在表里，否则算定位未通过而不是"勉强能标"。 */
            val mustHave = listOf("_text", "_end", "load_module")
            val lacking = mustHave.filter { (found.symbols[it] ?: 0L) == 0L }
            if (lacking.isNotEmpty()) {
                return Outcome(
                    false, null, release, 0,
                    listOf("kallsyms 定位可疑：缺少必备符号 " + lacking.joinToString(", ")),
                    emptyList(),
                )
            }
            val btfBytes = BootImage.extractBtf(kern)
            val btf = btfBytes?.let { bytes -> runCatching { Btf.parse(bytes) }.getOrNull() }
            onLog("<i> btf=" + (btfBytes?.size ?: 0) + " 字节")
            /* 页大小：优先取内核内嵌 .config，取不到才回退 boot 头（容器页大小） */
            val configPageSize = BootImage.kernelPageSizeFromConfig(kern)
            val pageSize = configPageSize ?: info.pageSize
            onLog("<i> 页大小=" + pageSize + "（来源=" + (if (configPageSize != null) "内核 .config" else "boot 头") + "）")
            val built = WacomCalib.build(
                template = template,
                release = release,
                pageSize = pageSize,
                image = kern,
                relativeBase = found.relativeBase,
                symbols = found.symbols,
                btf = btf,
                udpSpray = false,
            )
            onLog("<i> 生成字段 " + built.derived + " 项，ok=" + built.ok)
            built.problems.take(8).forEach { onLog("<w> " + it) }
            built.notes.take(8).forEach { onLog("<i> " + it) }
            val kernelKey = Regex("g([0-9a-f]{12})").find(release)?.groupValues?.getOrNull(1) ?: ""
            val meta = buildMeta(
                json = built.json,
                templateJson = template,
                release = release,
                kernelKey = kernelKey,
                pageSize = pageSize,
                templateRelease = templateRelease,
                derived = built.derived,
                problems = built.problems,
                notes = built.notes,
            )
            onLog(
                "<i> kernel_key=" + kernelKey.ifBlank { "?" } +
                    " 模板=" + templateRelease.ifBlank { "?" } +
                    " 模板版本串相同=" + (templateRelease.isNotEmpty() && templateRelease == release),
            )
            /* built.ok=false 时绝不入库、绝不自动激活：上层只看这个 ok。 */
            return Outcome(built.ok, built.json.takeIf { built.ok }, release, built.derived, built.problems, built.notes, meta)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (t: Throwable) {
            onLog("<e> " + (t.message ?: t.javaClass.simpleName))
            return Outcome(false, null, release, 0, listOf(t.message ?: t.javaClass.simpleName), emptyList())
        }
    }
}
