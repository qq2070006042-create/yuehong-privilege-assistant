package com.GhostKey.app.data.ek

import android.content.Context
import android.util.Log
import org.json.JSONObject

/**
 * ExtractKit 内核档案目录（assets/ghostkey/kernel_profiles_ek，136 条 JSON + index.json）。
 *
 * 匹配语义移植上游 ConfigGen.profileFor：先 kernelKey（版本 + g哈希前12位）精确，
 * 再 prefix 前缀回退；本库所有 prefix 都含 build 哈希（生成时已校验），前缀回退
 * 不会跨 build 套用常量。
 *
 * **needsCalibration（offsets-only / 缺锚点，15 条）一律跳过**：这些数据只作
 * 后续补标定的底料，不可直接下发（PLAN §2）。旧 13 conf 仍走原 uaf_plant 链，
 * 本目录只服务 ekcore 第二实现；98260 域内三者零精确重复（S0 已核）。
 */
class EkProfileCatalog(private val read: (String) -> String?) {

    constructor(context: Context) : this({ path ->
        runCatching {
            context.assets.open(path).bufferedReader(Charsets.UTF_8).use { it.readText() }
        }.getOrNull()
    })

    data class IndexEntry(
        val file: String,
        val name: String,
        val release: String,
        val kernelKey: String,
        val prefix: String,
        val source: String,
        val offsetsOnly: Boolean,
        val needsCalibration: Boolean,
    )

    private val index: List<IndexEntry> by lazy { loadIndex() }
    private val cache = HashMap<String, EkProfile?>()

    fun entries(): List<IndexEntry> = index

    fun knownReleases(): List<String> = index.filter { !it.needsCalibration }.map { it.release }

    /** 当前 release 能直接下发（非 needsCalibration）的档案；未命中 null。 */
    fun match(release: String): EkProfile? {
        if (release.isBlank()) return null
        val key = EkConfigGen.kernelKey(release)
        val candidates = index.filter { !it.needsCalibration }
        val exact = candidates.filter { it.kernelKey == key }
        val hits = exact.ifEmpty { candidates.filter { release.startsWith(it.prefix) } }
        for (h in hits) {
            val p = load(h.file) ?: continue
            if (p.needsCalibration) continue
            return p
        }
        return null
    }

    /** 全量加载（诊断/测试用）；解析失败的条目跳过并记日志。 */
    fun all(): List<EkProfile> = index.mapNotNull { load(it.file) }

    @Synchronized
    private fun load(file: String): EkProfile? {
        if (cache.containsKey(file)) return cache[file]
        val text = read("$DIR/$file")
        val profile = if (text == null) {
            Log.w(TAG, "读取 $file 失败")
            null
        } else {
            runCatching { EkProfile.fromJson(JSONObject(text)) }
                .onFailure { Log.w(TAG, "解析 $file 失败: ${it.message}") }
                .getOrNull()
        }
        cache[file] = profile
        return profile
    }

    private fun loadIndex(): List<IndexEntry> {
        val text = read("$DIR/index.json") ?: return emptyList()
        return runCatching {
            val root = JSONObject(text)
            val arr = root.getJSONArray("profiles")
            val out = ArrayList<IndexEntry>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                out.add(
                    IndexEntry(
                        file = o.getString("file"),
                        name = o.optString("name", ""),
                        release = o.getString("release"),
                        kernelKey = o.optString("kernelKey", EkConfigGen.kernelKey(o.getString("release"))),
                        prefix = o.optString("prefix", ""),
                        source = o.optString("source", "unknown"),
                        offsetsOnly = o.optBoolean("offsetsOnly", false),
                        needsCalibration = o.optBoolean("needsCalibration", false),
                    ),
                )
            }
            out
        }.onFailure { Log.w(TAG, "index.json 解析失败: ${it.message}") }.getOrDefault(emptyList())
    }

    companion object {
        private const val TAG = "EkProfileCatalog"
        const val DIR = "ghostkey/kernel_profiles_ek"
    }
}
