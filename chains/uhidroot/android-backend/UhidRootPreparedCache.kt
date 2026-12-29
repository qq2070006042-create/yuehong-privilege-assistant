package roro.stellar.yuehong.uhidroot

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.security.MessageDigest
import java.util.UUID
import org.json.JSONObject

/** Private, disposable cache. A failed replacement must never reveal the previous result. */
internal class UhidRootPreparedCache(root: File) {
    data class Attempt internal constructor(val runtime: UhidRootRuntime, val id: String)

    private companion object {
        const val VERSION = 2
        const val MAX_BYTES = 2 * 1024 * 1024
        val lock = Any()
        // Shared by workbench instances in this process, including a cancelled/recreated screen.
        val pending = mutableMapOf<File, String>()
    }

    private val directory = File(root, "v$VERSION").absoluteFile // Never import old loose JSON/sidecars.

    private fun slot(runtime: UhidRootRuntime): File {
        val identity = listOf(runtime.kernelRelease, runtime.arch, runtime.pageSize).joinToString("|")
        val hash = MessageDigest.getInstance("SHA-256").digest(identity.toByteArray(Charsets.UTF_8))
        return File(directory, hash.joinToString("") { "%02x".format(it) } + ".json")
    }

    fun begin(runtime: UhidRootRuntime): Attempt = synchronized(lock) {
        val file = slot(runtime)
        val attempt = Attempt(runtime, UUID.randomUUID().toString())
        pending[file] = attempt.id
        // Revoke before any input/OTA work. On I/O failure don't parse; this process stays blocked.
        check(!file.isDirectory) { "缓存位置不是文件" }
        Files.deleteIfExists(file.toPath())
        attempt
    }

    private fun checkMeta(meta: JSONObject, runtime: UhidRootRuntime) {
        require(meta.opt("schema") == 2 && meta.opt("release") == runtime.kernelRelease &&
            meta.getJSONArray("problems").length() == 0) { "标定元数据不可用或不属于当前结果" }
    }

    fun publish(attempt: Attempt, profile: String, metadata: String?) {
        require(profile.isNotBlank() && !metadata.isNullOrBlank()) { "缺少配置或元数据，未保存" }
        val meta = JSONObject(metadata)
        checkMeta(meta, attempt.runtime)
        val bytes = JSONObject().put("version", VERSION).put("id", attempt.id)
            .put("profile", profile).put("metadata", meta).toString().toByteArray(Charsets.UTF_8)
        require(bytes.size in 1..MAX_BYTES) { "缓存记录大小无效" }
        synchronized(lock) {
            val file = slot(attempt.runtime)
            check(pending[file] == attempt.id) { "解析结果已经过期，未保存" }
            Files.createDirectories(directory.toPath())
            val tmp = File.createTempFile(".pending-", ".tmp", directory)
            try {
                FileOutputStream(tmp).use { out -> out.write(bytes); out.fd.sync() }
                // Same directory/filesystem. If atomic publication isn't supported, fail closed.
                Files.move(tmp.toPath(), file.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
                pending.remove(file)
            } finally {
                tmp.delete() // A leftover temporary file is never a readable cache entry.
            }
        }
    }

    fun read(runtime: UhidRootRuntime, selected: Attempt? = null): String? = synchronized(lock) {
        val file = slot(runtime)
        if (file in pending || !file.isFile) return@synchronized null
        require(file.length() in 1..MAX_BYTES.toLong()) { "缓存记录大小无效" }
        val record = JSONObject(file.readText(Charsets.UTF_8))
        require(record.opt("version") == VERSION) { "缓存校验版本不匹配" }
        val id = record.opt("id") as? String
        require(!id.isNullOrBlank()) { "缓存缺少解析批次" }
        if (selected != null && (selected.runtime != runtime || selected.id != id)) return@synchronized null
        checkMeta(record.getJSONObject("metadata"), runtime)
        (record.get("profile") as? String)?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("缓存缺少配置正文")
    }
}
