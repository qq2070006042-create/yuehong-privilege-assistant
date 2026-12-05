package roro.stellar.yuehong.uhidroot.ota

import com.github.luben.zstd.Zstd
import com.ghostlock.app.data.ota.OtaPayloadExtractor
import roro.stellar.yuehong.uhidroot.ota.LocalHttpServer as HttpServer
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Exercises the real HTTP Range -> manifest -> boot file path against synthetic local firmware. */
class OtaDownloadIntegrationTest {
    @get:Rule val temporary = TemporaryFolder()
    private val boot = ByteArray(4096) { (it % 251).toByte() }.apply { "ANDROID!".toByteArray().copyInto(this) }

    private fun varint(n: Long): ByteArray {
        var value = n
        val out = ByteArrayOutputStream()
        while (value >= 128) { out.write(((value and 127) or 128).toInt()); value = value ushr 7 }
        out.write(value.toInt())
        return out.toByteArray()
    }
    private fun number(field: Int, value: Long) = varint((field shl 3).toLong()) + varint(value)
    private fun bytes(field: Int, value: ByteArray) = varint(((field shl 3) or 2).toLong()) + varint(value.size.toLong()) + value

    private fun payload(zstd: Boolean = false, partitionName: String = "boot"): ByteArray {
        val data = if (zstd) Zstd.compress(boot) else boot
        val extent = number(1, 0) + number(2, 1)
        val op = number(1, if (zstd) 14 else 0) + number(2, 0) + number(3, data.size.toLong()) + bytes(6, extent)
        val partition = bytes(1, partitionName.toByteArray()) + bytes(8, op)
        val manifest = number(3, 4096) + bytes(13, partition)
        val header = ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN)
            .put("CrAU".toByteArray()).putLong(2).putLong(manifest.size.toLong()).putInt(0).array()
        return header + manifest + data
    }
    private fun storedZip(payload: ByteArray): ByteArray = ByteArrayOutputStream().also { out ->
        ZipOutputStream(out).use { zip ->
            val entry = ZipEntry("payload.bin").apply {
                method = ZipEntry.STORED; size = payload.size.toLong(); compressedSize = size
                crc = CRC32().apply { update(payload) }.value
            }
            zip.putNextEntry(entry); zip.write(payload); zip.closeEntry()
        }
    }.toByteArray()

    private fun withServer(contents: ByteArray, body: (String) -> Unit) {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/firmware") { exchange ->
            try {
                exchange.responseHeaders.set("Accept-Ranges", "bytes")
                if (exchange.requestMethod == "HEAD") {
                    exchange.responseHeaders.set("Content-Length", contents.size.toString())
                    exchange.sendResponseHeaders(200, -1)
                } else {
                    val range = exchange.requestHeaders.getFirst("Range")
                    val pair = range?.removePrefix("bytes=")?.split('-')
                    val start = pair?.getOrNull(0)?.toIntOrNull() ?: 0
                    val end = (pair?.getOrNull(1)?.toIntOrNull() ?: (contents.size - 1)).coerceAtMost(contents.size - 1)
                    val data = contents.copyOfRange(start, end + 1)
                    if (range != null) exchange.responseHeaders.set("Content-Range", "bytes $start-$end/${contents.size}")
                    exchange.sendResponseHeaders(if (range == null) 200 else 206, data.size.toLong())
                    exchange.responseBody.use { it.write(data) }
                }
            } finally { exchange.close() }
        }
        server.start()
        try { body("http://127.0.0.1:${server.address.port}/firmware") } finally { server.stop(0) }
    }
    private fun verifyDownload(contents: ByteArray) {
        val work = temporary.newFolder()
        val logs = mutableListOf<String>()
        withServer(contents) { url ->
            val extracted = runBlocking {
                OtaPayloadExtractor.extractPartitions(url, work, logs::add).bootFile
            }
            assertArrayEquals(boot, extracted.readBytes())
            assertTrue(logs.toString(), logs.any { it.contains("extracted boot=") })
        }
    }
    @Test fun directPayloadIsReadThroughRealRangeRequests() = verifyDownload(payload())
    @Test fun storedOtaZipIsLocatedAndBootExtracted() = verifyDownload(storedZip(payload()))
    @Test fun zstdReplacementProducesExactBootBytes() = verifyDownload(payload(zstd = true))
    @Test fun firmwareWithoutBootIsRejectedWithoutOutput() {
        val work = temporary.newFolder()
        var rejected = false
        withServer(payload(partitionName = "vendor_boot")) { url ->
            try { runBlocking { OtaPayloadExtractor.extractPartitions(url, work) {} } }
            catch (error: java.io.IOException) { rejected = error.message.orEmpty().contains("does not contain 'boot'") }
        }
        assertTrue(rejected)
        assertTrue(work.listFiles().orEmpty().isEmpty())
    }
}
