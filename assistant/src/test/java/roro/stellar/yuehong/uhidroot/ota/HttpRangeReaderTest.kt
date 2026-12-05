package roro.stellar.yuehong.uhidroot.ota

import com.ghostlock.app.data.ota.HttpRangeReader
import roro.stellar.yuehong.uhidroot.ota.LocalHttpServer as HttpServer
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.IOException
import java.net.InetSocketAddress

class HttpRangeReaderTest {
    private lateinit var server: HttpServer
    private lateinit var base: String

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.start()
        base = "http://127.0.0.1:" + server.address.port
    }

    @After
    fun tearDown() {
        server.stop(0)
    }

    @Test
    fun `fileLength reads the total from content-range`() = runBlocking {
        server.createContext("/len") { exchange ->
            exchange.responseHeaders.add("Content-Range", "bytes 0-0/12345")
            exchange.sendResponseHeaders(206, 1)
            exchange.responseBody.use { it.write(byteArrayOf(0)) }
        }
        val reader = HttpRangeReader(connectTimeoutMs = 2_000, readTimeoutMs = 2_000)
        assertEquals(12_345L, reader.fileLength(base + "/len"))
    }

    @Test
    fun `read rejects a server that ignores the range header`() = runBlocking {
        server.createContext("/ignore") { exchange ->
            exchange.sendResponseHeaders(200, 4)
            exchange.responseBody.use { it.write("abcd".toByteArray()) }
        }
        val reader = HttpRangeReader(connectTimeoutMs = 2_000, readTimeoutMs = 2_000)
        val error = runCatching { reader.read(base + "/ignore", 2, 4) }.exceptionOrNull()
        assertTrue(error is IOException)
    }

    @Test
    fun `read returns data when Content-Range matches the request`() = runBlocking {
        server.createContext("/ok") { exchange ->
            exchange.responseHeaders.add("Content-Range", "bytes 0-3/4")
            exchange.sendResponseHeaders(206, 4)
            exchange.responseBody.use { it.write("abcd".toByteArray()) }
        }
        val reader = HttpRangeReader(connectTimeoutMs = 2_000, readTimeoutMs = 2_000)
        assertEquals("abcd", String(reader.read(base + "/ok", 0, 4)!!))
    }

    @Test
    fun `read rejects a 206 with a mismatched Content-Range`() = runBlocking {
        server.createContext("/wrong") { exchange ->
            exchange.responseHeaders.add("Content-Range", "bytes 100-103/1000")
            exchange.sendResponseHeaders(206, 4)
            exchange.responseBody.use { it.write("abcd".toByteArray()) }
        }
        val reader = HttpRangeReader(connectTimeoutMs = 2_000, readTimeoutMs = 2_000)
        val error = runCatching { reader.read(base + "/wrong", 0, 4) }.exceptionOrNull()
        assertTrue(error is IOException)
    }

    @Test
    fun `read rejects a range wider than requested`() = runBlocking {
        server.createContext("/wide") { exchange ->
            exchange.responseHeaders.add("Content-Range", "bytes 0-7/8")
            exchange.sendResponseHeaders(206, 8)
            exchange.responseBody.use { it.write("abcdefgh".toByteArray()) }
        }
        val reader = HttpRangeReader(connectTimeoutMs = 2_000, readTimeoutMs = 2_000)
        val error = runCatching { reader.read(base + "/wide", 0, 4) }.exceptionOrNull()
        assertTrue(error is IOException)
    }

    @Test
    fun `read rejects a total length that contradicts the range`() = runBlocking {
        server.createContext("/badtotal") { exchange ->
            exchange.responseHeaders.add("Content-Range", "bytes 0-3/2")
            exchange.sendResponseHeaders(206, 4)
            exchange.responseBody.use { it.write("abcd".toByteArray()) }
        }
        val reader = HttpRangeReader(connectTimeoutMs = 2_000, readTimeoutMs = 2_000)
        val error = runCatching { reader.read(base + "/badtotal", 0, 4) }.exceptionOrNull()
        assertTrue(error is IOException)
    }

    @Test
    fun `read accepts a case-insensitive content range with surrounding spaces`() = runBlocking {
        server.createContext("/case") { exchange ->
            exchange.responseHeaders.add("Content-Range", "  Bytes 0-3/8  ")
            exchange.sendResponseHeaders(206, 4)
            exchange.responseBody.use { it.write("abcd".toByteArray()) }
        }
        val reader = HttpRangeReader(connectTimeoutMs = 2_000, readTimeoutMs = 2_000)
        assertEquals("abcd", String(reader.read(base + "/case", 0, 4)!!))
    }

    @Test
    fun `read rejects a short body instead of returning truncated data`() = runBlocking {
        server.createContext("/short") { exchange ->
            exchange.responseHeaders.add("Content-Range", "bytes 0-9/10")
            exchange.sendResponseHeaders(206, 10)
            exchange.responseBody.use { it.write("abcd".toByteArray()) }
        }
        val reader = HttpRangeReader(connectTimeoutMs = 2_000, readTimeoutMs = 2_000)
        val error = runCatching { reader.read(base + "/short", 0, 10) }.exceptionOrNull()
        assertTrue(error is IOException)
    }
}
