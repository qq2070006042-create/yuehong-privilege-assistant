package roro.stellar.yuehong.uhidroot.calib

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** File-backed tests call the production pure-Kotlin reader, without Android or Robolectric. */
class BootImageReadBoundsTest {
    @get:Rule
    val temporaryFolder = TemporaryFolder()

    @Test
    fun readsExactlyTheCompleteKernelAtItsDeclaredOffset() {
        val prefix = ByteArray(4096) { 0x5a.toByte() }
        val expected = ByteArray(8193) { index -> ((index * 37 + 11) and 0xff).toByte() }
        val suffix = ByteArray(64) { 0x6b.toByte() }
        val image = temporaryFolder.newFile("complete-boot.img").apply {
            writeBytes(prefix + expected + suffix)
        }
        val info = BootImage.Info(
            headerVersion = 3,
            kernelOffset = prefix.size.toLong(),
            kernelSize = expected.size,
            pageSize = 4096,
        )

        image.inputStream().use { stream ->
            val actual = BootImage.readKernel(stream, info, maxBytes = expected.size)

            assertArrayEquals(expected, actual)
            assertEquals(prefix.size.toLong() + expected.size, stream.channel.position())
        }
    }

    @Test
    fun rejectsATruncatedKernelInsteadOfReturningAPartialImage() {
        val prefix = ByteArray(64) { 0x33.toByte() }
        val partialKernel = ByteArray(11) { it.toByte() }
        val image = temporaryFolder.newFile("truncated-boot.img").apply {
            writeBytes(prefix + partialKernel)
        }
        val info = BootImage.Info(
            headerVersion = 3,
            kernelOffset = prefix.size.toLong(),
            kernelSize = 32,
            pageSize = 4096,
        )

        image.inputStream().use { stream ->
            val error = assertThrows(IllegalArgumentException::class.java) {
                BootImage.readKernel(stream, info)
            }

            assertTrue(error.message.orEmpty().contains("截断"))
            assertTrue(error.message.orEmpty().contains("11 / 32"))
        }
    }

    @Test
    fun rejectsAKernelLargerThanMaxBeforeReadingTheFile() {
        val prefix = ByteArray(64) { 0x22.toByte() }
        val kernel = ByteArray(17) { it.toByte() }
        val image = temporaryFolder.newFile("oversize-boot.img").apply {
            writeBytes(prefix + kernel)
        }
        val info = BootImage.Info(
            headerVersion = 3,
            kernelOffset = prefix.size.toLong(),
            kernelSize = kernel.size,
            pageSize = 4096,
        )

        image.inputStream().use { stream ->
            assertThrows(IllegalArgumentException::class.java) {
                BootImage.readKernel(stream, info, maxBytes = 16)
            }

            assertEquals(0L, stream.channel.position())
        }
    }
}
