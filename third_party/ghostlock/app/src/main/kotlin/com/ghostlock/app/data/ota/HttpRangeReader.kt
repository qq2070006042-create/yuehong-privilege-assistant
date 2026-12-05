package com.ghostlock.app.data.ota

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

/**
 * Reads byte ranges of a remote file over HTTP Range requests using standard HttpURLConnection.
 */
class HttpRangeReader(
    private val connectTimeoutMs: Int = 15000,
    private val readTimeoutMs: Int = 30000,
    private val userAgent: String = "Dalvik/2.1.0 (Linux; W; Android 17; Android Build/CP2A.260605.016)"
) {

    private fun openConnectionWithRedirects(
        urlStr: String, headers: Map<String, String>
    ): HttpURLConnection {
        var currentUrl = urlStr
        var redirects = 0
        while (redirects < 6) {
            val url = URL(currentUrl)
            val conn = url.openConnection() as HttpURLConnection
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutMs
            conn.instanceFollowRedirects = true
            conn.setRequestProperty("User-Agent", userAgent)
            val host = url.host?.lowercase().orEmpty()
            if (host.endsWith("allawntech.com")) {
                conn.setRequestProperty("userId", "oplus-ota|16002018")
                conn.setRequestProperty("User-Agent", "Dalvik/2.1.0 (Linux; Android 16)")
            }
            for ((k, v) in headers) {
                conn.setRequestProperty(k, v)
            }
            conn.connect()
            val code = conn.responseCode
            if (code in 301..303 || code in 307..308) {
                val location = conn.getHeaderField("Location")
                conn.disconnect()
                if (!location.isNullOrBlank()) {
                    currentUrl = if (location.startsWith(
                            "http://", ignoreCase = true
                        ) || location.startsWith("https://", ignoreCase = true)
                    ) {
                        location
                    } else {
                        URL(url, location).toString()
                    }
                    redirects++
                    continue
                }
            }
            return conn
        }
        throw IOException("Too many redirects: $urlStr")
    }

    suspend fun fileLength(url: String): Long? = withContext(Dispatchers.IO) {
        val conn = try {
            openConnectionWithRedirects(url, mapOf("Range" to "bytes=0-0"))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw IOException("Unable to connect to OTA URL: ${e.message ?: url}", e)
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) throw IOException("HTTP $code while reading OTA file length")
            val contentRange = conn.getHeaderField("Content-Range")
            if (contentRange != null) {
                val slash = contentRange.lastIndexOf('/')
                if (slash != -1) {
                    contentRange.substring(slash + 1).trim().toLongOrNull()
                        ?.takeIf { it > 0 }?.let { return@withContext it }
                }
            }
            val length = conn.contentLengthLong
            if (length > 0) length
            else throw IOException("Server returned no valid Content-Length or Content-Range")
        } finally {
            conn.disconnect()
        }
    }

    private val contentRangeRegex = Regex(
        """^bytes\s+(\d+)-(\d+)/(\d+|\*)$""",
        RegexOption.IGNORE_CASE,
    )

    suspend fun read(url: String, start: Long, size: Int): ByteArray? = withContext(Dispatchers.IO) {
        if (size == 0) return@withContext ByteArray(0)
        if (size < 0 || start < 0) throw IOException("Invalid Range: start=$start size=$size")

        val conn = try {
            val end = start + size - 1
            openConnectionWithRedirects(url, mapOf("Range" to "bytes=$start-$end"))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw IOException("HTTP Range connection failed: start=$start size=$size", e)
        }
        try {
            val code = conn.responseCode
            if (code == 416) throw IOException("Server rejected Range bytes=$start-${start + size - 1}")
            if (code == 200 && start > 0) {
                throw IOException("Server ignored Range and returned the file from offset zero")
            }
            if (code !in 200..299) throw IOException("HTTP $code for Range bytes=$start-${start + size - 1}")
            if (code == 206) {
                val contentRange = conn.getHeaderField("Content-Range")?.trim()
                    ?: throw IOException("206 response has no Content-Range")
                val match = contentRangeRegex.find(contentRange)
                    ?: throw IOException("Invalid Content-Range: $contentRange")
                val rangeStart = match.groupValues[1].toLongOrNull()
                val rangeEnd = match.groupValues[2].toLongOrNull()
                val totalRaw = match.groupValues[3]
                val requestedEnd = start + size - 1
                if (rangeStart != start || rangeEnd != requestedEnd) {
                    throw IOException("Content-Range does not match requested bytes=$start-$requestedEnd: $contentRange")
                }
                if (totalRaw != "*") {
                    val total = totalRaw.toLongOrNull()
                    if (total == null || total <= rangeEnd) throw IOException("Invalid Content-Range total: $contentRange")
                }
            }
            val buffer = ByteArray(size)
            var totalRead = 0
            conn.inputStream.use { stream ->
                while (totalRead < size) {
                    val count = stream.read(buffer, totalRead, size - totalRead)
                    if (count < 0) break
                    totalRead += count
                }
            }
            if (totalRead != size) {
                throw IOException("Short Range read: requested $size bytes, received $totalRead at offset $start")
            }
            buffer
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (e is IOException) throw e
            throw IOException("HTTP Range read failed: start=$start size=$size", e)
        } finally {
            conn.disconnect()
        }
    }
}
