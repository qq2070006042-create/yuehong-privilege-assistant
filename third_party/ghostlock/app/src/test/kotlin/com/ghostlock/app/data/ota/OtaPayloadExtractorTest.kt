package com.ghostlock.app.data.ota

import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class OtaPayloadExtractorTest {
    private val temp = File.createTempFile("ghostlock-extents-", ".img")

    @After
    fun tearDown() {
        temp.delete()
    }

    @Test
    fun `writeExtents refuses data shorter than the declared extents`() {
        RandomAccessFile(temp, "rw").use { raf ->
            raf.setLength(4096)
            val error = runCatching {
                OtaPayloadExtractor.writeExtents(
                    raf,
                    ByteArray(100),
                    listOf(PayloadBinUtils.Extent(startBlock = 0, numBlocks = 1)),
                    blockSize = 4096,
                )
            }.exceptionOrNull()
            assertTrue(error is IOException)
        }
    }

    @Test
    fun `writeExtents writes every declared byte`() {
        val data = ByteArray(4096) { (it % 251).toByte() }
        RandomAccessFile(temp, "rw").use { raf ->
            raf.setLength(8192)
            OtaPayloadExtractor.writeExtents(
                raf,
                data,
                listOf(PayloadBinUtils.Extent(startBlock = 0, numBlocks = 1)),
                blockSize = 4096,
            )
            raf.seek(0)
            val read = ByteArray(4096)
            raf.readFully(read)
            assertArrayEquals(data, read)
        }
    }
}
