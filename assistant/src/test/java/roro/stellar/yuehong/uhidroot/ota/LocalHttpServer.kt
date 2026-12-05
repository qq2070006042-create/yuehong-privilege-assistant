package roro.stellar.yuehong.uhidroot.ota

import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread

/** A loopback-only HTTP fixture using Java SE APIs present on the Android test compile path. */
internal class LocalHttpServer private constructor(address: InetSocketAddress, backlog: Int) {
    private val listener = ServerSocket().apply { bind(address, if (backlog > 0) backlog else 20) }
    private val handlers = ConcurrentHashMap<String, (Exchange) -> Unit>()
    private var worker: Thread? = null
    val address = InetSocketAddress(listener.inetAddress, listener.localPort)

    class Headers {
        private val entries = TreeMap<String, String>(String.CASE_INSENSITIVE_ORDER)
        fun add(name: String, value: String) { entries[name] = value }
        fun set(name: String, value: String) { entries[name] = value }
        fun getFirst(name: String): String? = entries[name]
        fun all(): Map<String, String> = entries
    }
    class Exchange(private val socket: Socket, val requestMethod: String, val requestURI: URI, val requestHeaders: Headers) {
        val responseHeaders = Headers()
        val responseBody = ByteArrayOutputStream()
        private var status = 404
        private var closed = false
        fun sendResponseHeaders(code: Int, length: Long) {
            status = code
            if (length >= 0) responseHeaders.set("Content-Length", length.toString())
        }
        fun close() {
            if (closed) return
            closed = true
            responseHeaders.set("Connection", "close")
            if (responseHeaders.getFirst("Content-Length") == null) responseHeaders.set("Content-Length", responseBody.size().toString())
            val header = buildString {
                append("HTTP/1.1 ").append(status).append(" Test\r\n")
                for ((name, value) in responseHeaders.all()) append(name).append(": ").append(value).append("\r\n")
                append("\r\n")
            }
            socket.getOutputStream().apply {
                write(header.toByteArray(Charsets.ISO_8859_1))
                if (requestMethod != "HEAD") write(responseBody.toByteArray())
                flush()
            }
        }
    }
    fun createContext(path: String, handler: (Exchange) -> Unit) { handlers[path] = handler }
    fun start() {
        worker = thread(isDaemon = true, name = "uhidroot-test-http") {
            while (!listener.isClosed) {
                try {
                    listener.accept().use { client ->
                        client.soTimeout = 2000
                        val reader = client.getInputStream().bufferedReader(Charsets.ISO_8859_1)
                        val request = reader.readLine()?.split(' ') ?: return@use
                        val headers = Headers()
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            val colon = line.indexOf(':')
                            if (colon > 0) headers.add(line.substring(0, colon), line.substring(colon + 1).trim())
                        }
                        val exchange = Exchange(client, request[0], URI(request[1]), headers)
                        try { handlers[exchange.requestURI.path]?.invoke(exchange) } finally { exchange.close() }
                    }
                } catch (error: java.io.IOException) {
                    if (!listener.isClosed) throw error
                }
            }
        }
    }
    fun stop(delay: Int) { listener.close(); worker?.join(2500) }
    companion object { fun create(address: InetSocketAddress, backlog: Int) = LocalHttpServer(address, backlog) }
}
