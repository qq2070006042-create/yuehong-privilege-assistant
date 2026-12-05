package roro.stellar.yuehong.uhidroot.ota

import com.ghostlock.app.data.ota.XzDecoder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest

/**
 * xz --arm64（ARM64 BCJ + LZMA2）解码回归。
 *
 * 夹具由 `xz --format=xz --arm64 --lzma2=preset=9` 压缩真实内核段得到，
 * 期望值是原数据的 sha256 —— 只有 BCJ 反变换正确才能对上。
 */
class XzArm64BcjTest {

    private fun fixture(name: String): ByteArray {
        val candidates = listOf(
            java.io.File("src/test/resources/bcj/" + name),
            java.io.File("app/src/test/resources/bcj/" + name),
        )
        val file = candidates.firstOrNull { it.isFile } ?: error("找不到夹具 " + name)
        return file.readBytes()
    }

    @Test
    fun `decodes arm64 bcj xz stream`() {
        val out = XzDecoder.decode(fixture("arm64_sample.xz"))
        assertEquals(262144, out.size)
        val sha = MessageDigest.getInstance("SHA-256").digest(out).joinToString("") { "%02x".format(it) }
        assertEquals("cae5997fc14d0074a9e41ba2439dc1a1958b816616d3234e403a610a4d8f02ed", sha)
    }

    @Test
    fun `plain lzma2 stream still decodes`() {
        val plain = java.io.File("src/test/resources/bcj/plain_sample.xz")
        val alt = java.io.File("app/src/test/resources/bcj/plain_sample.xz")
        val file = if (plain.isFile) plain else alt
        val out = XzDecoder.decode(file.readBytes())
        assertEquals(262144, out.size)
    }
}
