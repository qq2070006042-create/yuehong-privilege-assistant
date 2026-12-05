package roro.stellar.yuehong.uhidroot.ota

import com.ghostlock.app.data.ota.ZipFileUtils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class ZipFileUtilsTest {

    @Test
    fun `local payload offset survives a large 4k-alignment extra field`() {
        val name = "payload.bin".toByteArray()
        val extra = ByteArray(300)
        val header = ByteArray(30 + name.size + extra.size)
        val buf = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0x50); buf.put(0x4B); buf.put(0x03); buf.put(0x04)
        buf.putShort(26, name.size.toShort())
        buf.putShort(28, extra.size.toShort())
        name.copyInto(header, 30)
        val offset = ZipFileUtils.locateLocalFileOffset(header)
        assertEquals((30 + name.size + extra.size).toLong(), offset)
        /* 旧实现拿 256B 探测窗口当上界，这个合法偏移会被误拒。 */
        assertTrue(offset > 256)
    }

    @Test
    fun `non local header is rejected`() {
        assertEquals(-1L, ZipFileUtils.locateLocalFileOffset(ByteArray(64)))
    }
}
