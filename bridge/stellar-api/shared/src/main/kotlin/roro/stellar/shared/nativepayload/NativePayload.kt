package roro.stellar.shared.nativepayload

import android.content.Context
import org.json.JSONObject
import org.tukaani.xz.XZInputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Shared runtime reader for workbench native payloads (scheme lzma-v1).
 *
 * The APK ships strip-unneeded ELF executables compressed with XZ/LZMA2 as
 * assets. Compression is a size measure, not protection: an APK holder can
 * decompress the payload. UHIDRoot's libuhidroot.so and the upstream aapplle
 * tool also use this reader (scheme lzma-v1); the aapplle tool is compressed
 * without stripping so the uploaded bytes stay identical to upstream.
 */
object NativePayload {
    const val SCHEME = "lzma-v1"
    const val LOADER_LIBRARY = "libpayloadloader.so"

    fun assetRoot(libraryName: String): String = "native_payload/$libraryName"

    fun loaderFile(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, LOADER_LIBRARY)

    /**
     * Builds an app-process command for an unpacked executable payload.
     * The loader stays in nativeLibraryDir; the payload itself is a readable
     * temporary data file. argv0 is preserved for /proc/self/cmdline users.
     */
    fun loaderCommand(
        context: Context,
        payload: File,
        argv0: String,
        args: List<String>,
    ): List<String> {
        val loader = loaderFile(context)
        require(loader.isFile) { "missing native payload loader: ${loader.absolutePath}" }
        return buildList {
            add(loader.absolutePath)
            add(payload.absolutePath)
            add(argv0)
            addAll(args)
        }
    }

    fun extract(context: Context, libraryName: String): ByteArray {
        val root = assetRoot(libraryName)
        val manifest = JSONObject(
            context.assets.open("$root/manifest.json").use { it.readBytes() }
                .toString(StandardCharsets.UTF_8),
        )
        require(manifest.optString("scheme") == SCHEME) {
            "unsupported native payload scheme: $libraryName"
        }
        val payloadPath = manifest.optString("payload", "")
        require(payloadPath.isNotEmpty()) { "native payload path missing: $libraryName" }
        val compressed = context.assets.open(payloadPath).use { it.readBytes() }
        val plain = XZInputStream(compressed.inputStream()).use { it.readBytes() }

        val expected = manifest.optString("raw_sha256", "")
        require(expected.isNotEmpty()) { "native payload digest missing: $libraryName" }
        val digest = MessageDigest.getInstance("SHA-256").digest(plain)
        val actual = buildString(digest.size * 2) {
            for (b in digest) {
                val v = b.toInt() and 0xff
                append("0123456789abcdef"[v ushr 4])
                append("0123456789abcdef"[v and 0x0f])
            }
        }
        require(actual == expected) { "native payload digest mismatch: $libraryName" }
        val expectedSize = manifest.optInt("raw_size", -1)
        require(expectedSize < 0 || plain.size == expectedSize) {
            "native payload size mismatch: $libraryName"
        }
        require(
            plain.size >= 4 &&
                plain[0] == 0x7f.toByte() &&
                plain[1] == 'E'.code.toByte() &&
                plain[2] == 'L'.code.toByte() &&
                plain[3] == 'F'.code.toByte(),
        ) { "unpacked native payload is not ELF: $libraryName" }
        return plain
    }

    fun extractToFile(context: Context, libraryName: String, target: File): File {
        target.parentFile?.mkdirs()
        target.writeBytes(extract(context, libraryName))
        target.setExecutable(true, false)
        target.setReadable(true, false)
        return target
    }

    fun extractToTemp(context: Context, libraryName: String, prefix: String): File {
        val target = File.createTempFile(prefix, ".bin", context.cacheDir)
        return try {
            extractToFile(context, libraryName, target)
        } catch (error: Throwable) {
            target.delete()
            throw error
        }
    }
}
