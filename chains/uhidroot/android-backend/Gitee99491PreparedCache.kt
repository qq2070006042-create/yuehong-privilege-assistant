package roro.stellar.yuehong.uhidroot

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.security.MessageDigest
import java.util.UUID
import org.json.JSONObject

/** Separate cache for the Gitee grouped schema; it never shares flat profiles. */
internal class Gitee99491PreparedCache(root: File) {
    class Attempt internal constructor(val runtime: UhidRootRuntime, val id: String)

    private companion object {
        const val VERSION = 1
        const val MAX_BYTES = 16 * 1024 * 1024
        val lock = Any()
        val pending = mutableMapOf<File, String>()
    }

    private val directory = File(root, "v$VERSION").absoluteFile

    private fun slot(runtime: UhidRootRuntime): File {
        val identity = listOf(runtime.kernelRelease, runtime.arch, runtime.pageSize).joinToString("|")
        val hash = MessageDigest.getInstance("SHA-256").digest(identity.toByteArray(Charsets.UTF_8))
        return File(directory, hash.joinToString("") { "%02x".format(it) } + ".json")
    }

    fun begin(runtime: UhidRootRuntime): Attempt = synchronized(lock) {
        val file = slot(runtime)
        val attempt = Attempt(runtime, UUID.randomUUID().toString())
        pending[file] = attempt.id
        Files.deleteIfExists(file.toPath())
        attempt
    }

    fun publish(attempt: Attempt, profile: String) = synchronized(lock) {
        require(profile.isNotBlank()) { "Gitee profile 为空，未保存" }
        val file = slot(attempt.runtime)
        check(pending[file] == attempt.id) { "Gitee 解析结果已经过期，未保存" }
        val bytes = JSONObject()
            .put("version", VERSION)
            .put("id", attempt.id)
            .put("release", attempt.runtime.kernelRelease)
            .put("sha256", sha256(profile))
            .put("profile", profile)
            .toString()
            .toByteArray(Charsets.UTF_8)
        require(bytes.size in 1..MAX_BYTES) { "Gitee 缓存记录大小无效" }
        Files.createDirectories(directory.toPath())
        val tmp = File.createTempFile(".pending-", ".tmp", directory)
        try {
            FileOutputStream(tmp).use { out -> out.write(bytes); out.fd.sync() }
            Files.move(tmp.toPath(), file.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
            pending.remove(file)
        } finally {
            tmp.delete()
        }
    }

    fun read(runtime: UhidRootRuntime, selected: Attempt? = null): String? = synchronized(lock) {
        val file = slot(runtime)
        if (file in pending || !file.isFile) return@synchronized null
        require(file.length() in 1..MAX_BYTES.toLong()) { "Gitee 缓存记录大小无效" }
        val record = JSONObject(file.readText(Charsets.UTF_8))
        require(record.optInt("version", -1) == VERSION) { "Gitee 缓存版本不匹配" }
        require(record.optString("release") == runtime.kernelRelease) { "Gitee 缓存内核不匹配" }
        val id = record.optString("id")
        if (selected != null && (selected.runtime != runtime || selected.id != id)) return@synchronized null
        val profile = record.optString("profile")
        require(profile.isNotBlank() && record.optString("sha256") == sha256(profile)) {
            "Gitee 缓存摘要校验失败"
        }
        profile
    }

    private fun sha256(value: String): String = MessageDigest.getInstance("SHA-256")
        .digest(value.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
}
