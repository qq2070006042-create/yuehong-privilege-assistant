package roro.stellar.yuehong.uhidroot.calib

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPOutputStream

class BootImagePageSizeTest {

    private fun kernelWithConfig(config: String, gzip: Boolean = true): ByteArray {
        val raw = config.toByteArray()
        val payload = if (gzip) {
            ByteArrayOutputStream().also { out -> GZIPOutputStream(out).use { it.write(raw) } }.toByteArray()
        } else {
            raw
        }
        return ByteArray(64) + "IKCFG_ST".toByteArray() + payload + "IKCFG_ED".toByteArray() + ByteArray(64)
    }

    @Test
    fun `4k config is detected`() {
        assertEquals(4096, BootImage.kernelPageSizeFromConfig(kernelWithConfig("CONFIG_ARM64_4K_PAGES=y\n")))
    }

    @Test
    fun `16k config is detected`() {
        assertEquals(16384, BootImage.kernelPageSizeFromConfig(kernelWithConfig("CONFIG_ARM64_16K_PAGES=y\n")))
    }

    @Test
    fun `64k config is detected`() {
        assertEquals(65536, BootImage.kernelPageSizeFromConfig(kernelWithConfig("CONFIG_ARM64_64K_PAGES=y\n")))
    }

    @Test
    fun `missing or unparsable config yields null`() {
        assertNull(BootImage.kernelPageSizeFromConfig(ByteArray(256)))
        assertNull(
            BootImage.kernelPageSizeFromConfig(
                ByteArray(64) + "IKCFG_ST".toByteArray() + ByteArray(8) + "IKCFG_ED".toByteArray(),
            ),
        )
    }

}
